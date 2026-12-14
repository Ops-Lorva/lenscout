//! Mosaïque d'un enregistreur Hikvision (NVR/DVR) par ISAPI, en images
//! fixes : de quoi cadrer les caméras d'un site dont l'enregistreur est trop
//! vieux pour sa propre page web. Lecture seule stricte : uniquement des
//! `GET`, jamais un réglage.
//!
//! Relevé sur un vrai DS-9616NI-ST (firmware V3.4.3, 2016, Digest) :
//! - `GET /ISAPI/System/deviceInfo` : 200 (modèle, firmware) ;
//! - `GET /ISAPI/ContentMgmt/InputProxy/channels` et `.../channels/status` :
//!   200 (canaux IP, noms, en ligne) ;
//! - `GET /ISAPI/ContentMgmt/StreamingProxy/channels/<N>01/picture` et
//!   `GET /ISAPI/Streaming/channels/<N>01/picture` : 200, JPEG 704x576 ;
//! - `/ISAPI/Streaming/channels` et `httpPreview` : 403 — on n'en dépend pas.
//!
//! Les canaux analogiques (`/ISAPI/System/Video/inputs/channels`, DVR) sont
//! lus d'après la documentation ISAPI, NON VÉRIFIÉ sur un vrai DVR.
//!
//! L'enregistreur est du matériel ancien, en production. Le même
//! DS-9616NI-ST a cessé de répondre après ~25 s d'une mosaïque à deux
//! requêtes en parallèle, 16 canaux toutes les 5 s, trois connexions par
//! image : hypothèse, son petit serveur web saturait. D'où : une requête à
//! la fois, sur une connexion gardée (`http_client::RecorderHttp`), une
//! image toutes les `MOSAIC_GAP` au plus, les canaux sans image laissés une
//! minute, un disjoncteur (`Breaker`) qui se tait dès que l'enregistreur ne
//! répond plus, et jamais plus de `MAX_AUTH_FAILURES` refus
//! d'authentification d'affilée (Hikvision verrouille le compte après
//! quelques échecs, le bon mot de passe compris).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use serde::Serialize;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::transport::{CameraHttp, Credentials, HttpRequest, Method, NetError};

/// Mosaïque : une image toutes les 1,25 s, quel que soit le nombre de
/// canaux ; un tour de 16 canaux prend 20 s, un tour de 4 canaux 5 s.
pub const MOSAIC_GAP: Duration = Duration::from_millis(1250);
/// Une image par seconde pour le canal agrandi (la mosaïque est arrêtée).
pub const FOCUS_EVERY: Duration = Duration::from_secs(1);
/// Un canal sans image (refus, 404, pas un JPEG) attend une minute avant
/// l'essai suivant, sur l'URL suivante : il n'occupe pas l'enregistreur.
pub const NO_PICTURE_RETRY: Duration = Duration::from_secs(60);
/// Échecs réseau d'affilée (tous canaux confondus) qui ouvrent le disjoncteur.
pub const BREAKER_FAILURES: u32 = 2;
/// Première pause du disjoncteur, doublée à chaque essai raté, plafonnée.
pub const BREAKER_FIRST_PAUSE: Duration = Duration::from_secs(30);
pub const BREAKER_MAX_PAUSE: Duration = Duration::from_secs(300);
/// Délai maximal d'une requête, défi Digest compris.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
/// Refus d'authentification d'affilée tolérés sur un même enregistreur.
pub const MAX_AUTH_FAILURES: u32 = 2;

/// Compte des refus d'authentification d'affilée d'un enregistreur, pour
/// des identifiants donnés. Au-delà de `MAX_AUTH_FAILURES`, plus rien ne
/// part : il faut d'autres identifiants (un autre portillon).
#[derive(Default, Debug)]
pub struct AuthGate(AtomicU32);

impl AuthGate {
    pub fn allowed(&self) -> bool {
        self.0.load(Ordering::SeqCst) < MAX_AUTH_FAILURES
    }
    fn failed(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn succeeded(&self) {
        self.0.store(0, Ordering::SeqCst);
    }
}

#[derive(Default, Debug)]
struct BreakerState {
    failures: u32,
    /// Dernière pause infligée ; `None` tant qu'un succès l'a effacée.
    pause: Option<Duration>,
    until: Option<Instant>,
}

/// Disjoncteur d'un enregistreur : après `BREAKER_FAILURES` échecs réseau
/// d'affilée (connexion impossible, délai dépassé, connexion coupée), plus
/// AUCUNE requête pendant `BREAKER_FIRST_PAUSE`. La pause passée, une seule
/// requête d'essai (les requêtes partent une à une) : un échec rouvre la
/// pause, doublée jusqu'à `BREAKER_MAX_PAUSE` ; un succès remet tout à zéro.
/// Un enregistreur qui ne répond plus est sans doute saturé : insister
/// l'empêcherait de s'en remettre. Le disjoncteur vit plus longtemps qu'un
/// suivi : ni l'agrandi ni « Actualiser » ne le contournent.
#[derive(Default, Debug)]
pub struct Breaker(Mutex<BreakerState>);

impl Breaker {
    fn state(&self) -> std::sync::MutexGuard<'_, BreakerState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Temps restant de la pause en cours.
    pub fn paused_for(&self) -> Option<Duration> {
        let until = self.state().until?;
        let now = Instant::now();
        (until > now).then(|| until - now)
    }

    fn failed(&self) {
        let mut s = self.state();
        s.failures += 1;
        if s.failures >= BREAKER_FAILURES {
            let pause = s.pause.map_or(BREAKER_FIRST_PAUSE, |p| (p * 2).min(BREAKER_MAX_PAUSE));
            s.pause = Some(pause);
            s.until = Some(Instant::now() + pause);
        }
    }

    fn succeeded(&self) {
        *self.state() = BreakerState::default();
    }
}

/// Ce qui protège un enregistreur : le portillon des identifiants essayés et
/// le disjoncteur de l'appareil.
#[derive(Default, Debug, Clone)]
pub struct Guards {
    pub gate: Arc<AuthGate>,
    pub breaker: Arc<Breaker>,
}

/// Clé du disjoncteur : l'enregistreur seul, quels que soient les identifiants.
pub fn breaker_key(base: &str) -> String {
    base.trim_end_matches('/').to_ascii_lowercase()
}

/// Clé du portillon : l'enregistreur et les identifiants essayés (le mot de
/// passe haché, gardé en mémoire seulement). D'autres identifiants ouvrent
/// un autre portillon ; les mêmes retrouvent leur compte d'échecs, qu'ils
/// viennent d'un enregistreur enregistré ou d'une saisie directe.
pub fn gate_key(base: &str, creds: &Credentials) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(creds.login.as_bytes());
    h.update([0]);
    h.update(creds.password.expose().as_bytes());
    let hash: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("{} {hash}", base.trim_end_matches('/').to_ascii_lowercase())
}

#[derive(thiserror::Error, Debug)]
pub enum NvrError {
    /// Identifiants refusés : tout s'arrête, sans nouvel essai.
    #[error("authentification refusée")]
    Auth,
    /// Trop de refus d'affilée : plus aucune requête avec ces identifiants.
    #[error("trop de refus d'authentification")]
    Locked,
    /// Répond, mais pas comme un enregistreur ISAPI.
    #[error("pas un enregistreur ISAPI")]
    NotARecorder,
    /// Aucune des URL d'image n'a rendu un JPEG (statut de la dernière).
    #[error("image indisponible")]
    NoPicture,
    /// Disjoncteur ouvert : rien n'est parti ; reste de la pause.
    #[error("enregistreur en pause")]
    Paused(Duration),
    #[error(transparent)]
    Net(#[from] NetError),
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Ip,
    Analog,
}

/// Un canal de l'enregistreur. `online` : `None` quand l'enregistreur ne le
/// dit pas.
#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct Channel {
    pub id: u32,
    pub kind: ChannelKind,
    pub name: Option<String>,
    pub online: Option<bool>,
}

#[derive(Serialize, Clone, PartialEq, Debug, Default)]
pub struct RecorderInfo {
    pub name: Option<String>,
    pub model: Option<String>,
    pub firmware: Option<String>,
}

#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct Listing {
    pub info: RecorderInfo,
    pub channels: Vec<Channel>,
}

/// Texte du premier `<tag>…</tag>` (ISAPI : pas de préfixe d'espace de noms).
fn tag(xml: &str, name: &str) -> Option<String> {
    let start = xml.find(&format!("<{name}>"))? + name.len() + 2;
    let end = start + xml[start..].find(&format!("</{name}>"))?;
    Some(xml[start..end].trim().to_string()).filter(|s| !s.is_empty())
}

/// Les blocs `<name …>…</name>` ; `<nameList>` n'en est pas un.
fn blocks<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}");
    let close = format!("</{name}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        if !after.starts_with(['>', ' ', '\t', '\r', '\n']) {
            rest = after;
            continue;
        }
        let Some(j) = after.find(&close) else { break };
        out.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    out
}

/// `GET` sous le disjoncteur et le portillon. Disjoncteur ouvert : rien ne
/// part. Un échec réseau compte pour le disjoncteur, toute réponse le remet
/// à zéro. Un 401 (ou le refus du client réel) compte un échec au portillon
/// et arrête l'appelant ; toute autre réponse remet son compte à zéro.
async fn get(http: &dyn CameraHttp, url: String, creds: &Credentials, guards: &Guards) -> Result<(u16, Vec<u8>), NvrError> {
    let (gate, breaker) = (&guards.gate, &guards.breaker);
    if let Some(left) = breaker.paused_for() {
        return Err(NvrError::Paused(left));
    }
    if !gate.allowed() {
        return Err(NvrError::Locked);
    }
    let req = HttpRequest { method: Method::Get, url, body: None, content_type: None };
    let resp = match tokio::time::timeout(REQUEST_TIMEOUT, http.send(req, Some(creds))).await {
        Err(_) => {
            breaker.failed();
            return Err(NetError::Timeout.into());
        }
        Ok(Err(e @ (NetError::Timeout | NetError::Unreachable(_) | NetError::Io(_)))) => {
            breaker.failed();
            return Err(e.into());
        }
        Ok(Err(NetError::Auth)) => {
            breaker.succeeded();
            gate.failed();
            return Err(NvrError::Auth);
        }
        Ok(r) => r?,
    };
    breaker.succeeded();
    if resp.status == 401 {
        gate.failed();
        return Err(NvrError::Auth);
    }
    gate.succeeded();
    Ok((resp.status, resp.body))
}

fn url(base: &str, path: &str) -> String {
    format!("{}{path}", base.trim_end_matches('/'))
}

/// Liste optionnelle : 200 rend le corps, un refus ou une absence (403,
/// 404…) rend `None` — un vieux firmware n'a pas tout.
async fn optional(http: &dyn CameraHttp, base: &str, path: &str, creds: &Credentials, gate: &Guards) -> Result<Option<String>, NvrError> {
    let (status, body) = get(http, url(base, path), creds, gate).await?;
    Ok((status == 200).then(|| String::from_utf8_lossy(&body).into_owned()))
}

/// Identité et canaux, requêtes une à une : `deviceInfo` d'abord, qui
/// arrête tout au premier refus (un seul essai d'authentification perdu).
pub async fn list(http: &dyn CameraHttp, base: &str, creds: &Credentials, gate: &Guards) -> Result<Listing, NvrError> {
    let (status, body) = get(http, url(base, "/ISAPI/System/deviceInfo"), creds, gate).await?;
    let xml = String::from_utf8_lossy(&body);
    if status == 403 {
        return Err(NetError::Status(403).into());
    }
    if status != 200 || !xml.contains("<DeviceInfo") {
        return Err(NvrError::NotARecorder);
    }
    let info = RecorderInfo { name: tag(&xml, "deviceName"), model: tag(&xml, "model"), firmware: tag(&xml, "firmwareVersion") };

    let mut channels = Vec::new();
    if let Some(xml) = optional(http, base, "/ISAPI/ContentMgmt/InputProxy/channels", creds, gate).await? {
        for b in blocks(&xml, "InputProxyChannel") {
            if let Some(id) = tag(b, "id").and_then(|s| s.parse().ok()) {
                channels.push(Channel { id, kind: ChannelKind::Ip, name: tag(b, "name"), online: None });
            }
        }
    }
    if !channels.is_empty()
        && let Some(xml) = optional(http, base, "/ISAPI/ContentMgmt/InputProxy/channels/status", creds, gate).await?
    {
        for b in blocks(&xml, "InputProxyChannelStatus") {
            let id: Option<u32> = tag(b, "id").and_then(|s| s.parse().ok());
            if let Some(c) = channels.iter_mut().find(|c| Some(c.id) == id) {
                c.online = tag(b, "online").map(|o| o.eq_ignore_ascii_case("true"));
            }
        }
    }
    if let Some(xml) = optional(http, base, "/ISAPI/System/Video/inputs/channels", creds, gate).await? {
        for b in blocks(&xml, "VideoInputChannel") {
            if tag(b, "videoInputEnabled").is_some_and(|v| v.eq_ignore_ascii_case("false")) {
                continue;
            }
            if let Some(id) = tag(b, "id").and_then(|s| s.parse().ok()) {
                // `resDesc` « NO VIDEO » : rien n'est branché sur l'entrée.
                let online = tag(b, "resDesc").map(|r| !r.eq_ignore_ascii_case("NO VIDEO"));
                channels.push(Channel { id, kind: ChannelKind::Analog, name: tag(b, "name"), online });
            }
        }
    }
    Ok(Listing { info, channels })
}

/// Chemin ISAPI d'une image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Via {
    /// `ContentMgmt/StreamingProxy` : numéroté comme `InputProxy`, donc juste
    /// pour un canal IP même sur un enregistreur hybride.
    Proxy,
    Streaming,
}

/// D'où vient l'image d'un canal : chemin et flux, principal (`<N>01`) ou
/// secondaire (`<N>02`). Hypothèse : un vieil enregistreur ne sait pas
/// toujours tirer une image fixe du flux principal d'une caméra récente
/// (codec, résolution), quand le secondaire passe.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Source {
    pub via: Via,
    pub sub: bool,
}

fn picture_url(base: &str, channel: u32, source: Source) -> String {
    let path = match source.via {
        Via::Proxy => "/ISAPI/ContentMgmt/StreamingProxy/channels",
        Via::Streaming => "/ISAPI/Streaming/channels",
    };
    let stream = if source.sub { 2 } else { 1 };
    url(base, &format!("{path}/{channel}0{stream}/picture"))
}

/// Sources essayées tour à tour, une par essai : flux principal par chaque
/// chemin, puis flux secondaire.
fn rotation(kind: ChannelKind) -> Vec<Source> {
    let vias: &[Via] = match kind {
        ChannelKind::Ip => &[Via::Proxy, Via::Streaming],
        ChannelKind::Analog => &[Via::Streaming],
    };
    [false, true].iter().flat_map(|&sub| vias.iter().map(move |&via| Source { via, sub })).collect()
}

/// Image fixe d'un canal par UNE requête sur `source`.
pub async fn picture(http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards, channel: u32, source: Source) -> Result<Bytes, NvrError> {
    let (status, body) = get(http, picture_url(base, channel, source), creds, guards).await?;
    if status == 200 && body.starts_with(&[0xFF, 0xD8]) {
        return Ok(Bytes::from(body));
    }
    Err(NvrError::NoPicture)
}

/// Ce que la boucle remonte.
#[derive(Debug)]
pub enum Event {
    Frame { channel: u32, jpeg: Bytes },
    /// Pas d'image pour ce canal (l'enregistreur a répondu) ; les autres
    /// continuent.
    Failed { channel: u32, error: NvrError },
    /// Disjoncteur ouvert : plus rien ne part avant `retry_in`. Un état de
    /// l'enregistreur, pas d'un canal : les vignettes gardent leur image.
    Paused { retry_in: Duration },
}

/// L'enregistreur visé et ce qu'on en a appris (source d'image par canal).
pub struct Target<'a> {
    pub http: &'a dyn CameraHttp,
    pub base: &'a str,
    pub creds: &'a Credentials,
    pub guards: &'a Guards,
    pub sources: &'a Mutex<HashMap<u32, Source>>,
}

/// Rafraîchit les images jusqu'à l'annulation (`Ok`), une requête à la fois.
/// Mosaïque (`focus` absent) : les canaux non hors ligne tour à tour, une
/// image toutes les `MOSAIC_GAP`. Agrandi : le seul canal `focus`, toutes les
/// `FOCUS_EVERY`. Un canal sans image attend `NO_PICTURE_RETRY` et passe à
/// la source suivante ; un échec réseau ne touche aucune vignette, il compte
/// pour le disjoncteur, dont la pause suspend tout. Un refus
/// d'authentification arrête tout (`Err`).
pub async fn watch(
    target: &Target<'_>,
    channels: &[Channel],
    focus: Option<u32>,
    cancel: CancellationToken,
    mut on_event: impl FnMut(Event) + Send,
) -> Result<(), NvrError> {
    let list: Vec<&Channel> = match focus {
        Some(id) => channels.iter().filter(|c| c.id == id).collect(),
        None => channels.iter().filter(|c| c.online != Some(false)).collect(),
    };
    if list.is_empty() {
        cancel.cancelled().await;
        return Ok(());
    }
    let gap = if focus.is_some() { FOCUS_EVERY } else { MOSAIC_GAP };
    let period = gap * list.len() as u32;
    let start = Instant::now();
    let mut due: Vec<Instant> = (0..list.len()).map(|i| start + gap * i as u32).collect();
    // Prochain essai de chaque canal dans `rotation`, tant qu'aucune source
    // ne lui est connue ; `None` : pas encore essayé.
    let mut cursor: Vec<Option<usize>> = vec![None; list.len()];
    // Source qui a marché en dernier ici, ou départ des canaux jamais
    // essayés : un chemin refusé à l'un ne l'est sans doute pas qu'à lui.
    let mut hint: Option<Source> = target.sources.lock().unwrap_or_else(|e| e.into_inner()).values().next().copied();
    let mut first_try = 0usize;
    let mut not_before = start;
    loop {
        if let Some(retry_in) = target.guards.breaker.paused_for() {
            on_event(Event::Paused { retry_in });
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(retry_in) => continue,
            }
        }
        let i = (0..list.len()).min_by_key(|&i| due[i]).unwrap_or(0);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep_until(due[i].max(not_before)) => {}
        }
        let ch = list[i];
        let options = rotation(ch.kind);
        let known = target.sources.lock().unwrap_or_else(|e| e.into_inner()).get(&ch.id).copied();
        let k = match (known, cursor[i]) {
            (Some(s), _) => options.iter().position(|o| *o == s).unwrap_or(0),
            (None, Some(k)) => k % options.len(),
            (None, None) => hint.and_then(|h| options.iter().position(|o| *o == h)).unwrap_or(first_try % options.len()),
        };
        let source = options[k];
        let started = Instant::now();
        not_before = started + gap;
        let r = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            r = picture(target.http, target.base, target.creds, target.guards, ch.id, source) => r,
        };
        match r {
            Ok(jpeg) => {
                target.sources.lock().unwrap_or_else(|e| e.into_inner()).insert(ch.id, source);
                hint = Some(source);
                due[i] = started + period;
                on_event(Event::Frame { channel: ch.id, jpeg });
            }
            Err(e @ (NvrError::Auth | NvrError::Locked)) => return Err(e),
            // Disjoncteur ouvert entre-temps : le canal garde son tour.
            Err(NvrError::Paused(_)) => {}
            Err(NvrError::Net(_)) => due[i] = started + period,
            Err(error) => {
                target.sources.lock().unwrap_or_else(|e| e.into_inner()).remove(&ch.id);
                cursor[i] = Some(k + 1);
                if hint.is_none() && known.is_none() {
                    first_try = first_try.max(k + 1);
                }
                if hint == Some(source) {
                    hint = None;
                }
                due[i] = Instant::now() + NO_PICTURE_RETRY;
                on_event(Event::Failed { channel: ch.id, error });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;
    use crate::testing::FakeHttp;
    use crate::transport::{ByteStream, HttpResponse};
    use async_trait::async_trait;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    const BASE: &str = "http://192.0.2.40";

    const DEVICE_INFO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<DeviceInfo version="1.0" xmlns="http://www.hikvision.com/ver10/XMLSchema">
<deviceName>Network Video Recorder</deviceName>
<model>DS-9616NI-ST</model>
<firmwareVersion>V3.4.3</firmwareVersion>
</DeviceInfo>"#;

    const CHANNELS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<InputProxyChannelList version="1.0" xmlns="http://www.hikvision.com/ver10/XMLSchema">
<InputProxyChannel version="1.0" xmlns="http://www.hikvision.com/ver10/XMLSchema">
<id>1</id>
<name>Entrée</name>
<sourceInputPortDescriptor><proxyProtocol>HIKVISION</proxyProtocol><ipAddress>192.0.2.101</ipAddress><srcInputPort>1</srcInputPort></sourceInputPortDescriptor>
</InputProxyChannel>
<InputProxyChannel version="1.0" xmlns="http://www.hikvision.com/ver10/XMLSchema">
<id>2</id>
<name>Quai</name>
</InputProxyChannel>
<InputProxyChannel version="1.0" xmlns="http://www.hikvision.com/ver10/XMLSchema">
<id>3</id>
</InputProxyChannel>
</InputProxyChannelList>"#;

    const STATUS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<InputProxyChannelStatusList version="1.0" xmlns="http://www.hikvision.com/ver10/XMLSchema">
<InputProxyChannelStatus version="1.0"><id>1</id><online>true</online></InputProxyChannelStatus>
<InputProxyChannelStatus version="1.0"><id>2</id><online>false</online></InputProxyChannelStatus>
<InputProxyChannelStatus version="1.0"><id>3</id><online>true</online></InputProxyChannelStatus>
</InputProxyChannelStatusList>"#;

    const ANALOG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<VideoInputChannelList version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<VideoInputChannel version="2.0"><id>1</id><inputPort>1</inputPort><videoInputEnabled>true</videoInputEnabled><name>Parking</name><resDesc>1080P25</resDesc></VideoInputChannel>
<VideoInputChannel version="2.0"><id>2</id><inputPort>2</inputPort><videoInputEnabled>true</videoInputEnabled><name>Camera 02</name><resDesc>NO VIDEO</resDesc></VideoInputChannel>
<VideoInputChannel version="2.0"><id>3</id><inputPort>3</inputPort><videoInputEnabled>false</videoInputEnabled><name>Camera 03</name></VideoInputChannel>
</VideoInputChannelList>"#;

    fn jpeg() -> Vec<u8> {
        vec![0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9]
    }

    fn creds() -> Credentials {
        Credentials { login: "admin".into(), password: Secret::new("x".into()) }
    }

    fn ip(id: u32, online: Option<bool>) -> Channel {
        Channel { id, kind: ChannelKind::Ip, name: None, online }
    }

    fn only_gets(http: &FakeHttp) {
        assert!(http.requests().iter().all(|r| r.method == Method::Get), "{:?}", http.requests());
    }

    #[tokio::test]
    async fn listing_reads_identity_ip_channels_and_their_state() {
        let http = FakeHttp::new()
            .on(Method::Get, "/ISAPI/System/deviceInfo", 200, DEVICE_INFO)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels/status", 200, STATUS)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 200, CHANNELS)
            .on(Method::Get, "/ISAPI/System/Video/inputs/channels", 403, "");
        let l = list(&http, BASE, &creds(), &guards()).await.unwrap();
        assert_eq!(l.info.model.as_deref(), Some("DS-9616NI-ST"));
        assert_eq!(l.info.firmware.as_deref(), Some("V3.4.3"));
        assert_eq!(
            l.channels,
            vec![
                Channel { id: 1, kind: ChannelKind::Ip, name: Some("Entrée".into()), online: Some(true) },
                Channel { id: 2, kind: ChannelKind::Ip, name: Some("Quai".into()), online: Some(false) },
                Channel { id: 3, kind: ChannelKind::Ip, name: None, online: Some(true) },
            ]
        );
        assert_eq!(http.requests().len(), 4);
        assert!(http.requests().iter().all(|r| r.login.as_deref() == Some("admin")));
        only_gets(&http);
    }

    #[tokio::test]
    async fn listing_reads_analog_inputs_and_tolerates_missing_lists() {
        let http = FakeHttp::new()
            .on(Method::Get, "/ISAPI/System/deviceInfo", 200, DEVICE_INFO)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 404, "")
            .on(Method::Get, "/ISAPI/System/Video/inputs/channels", 200, ANALOG);
        let l = list(&http, BASE, &creds(), &guards()).await.unwrap();
        assert_eq!(
            l.channels,
            vec![
                Channel { id: 1, kind: ChannelKind::Analog, name: Some("Parking".into()), online: Some(true) },
                Channel { id: 2, kind: ChannelKind::Analog, name: Some("Camera 02".into()), online: Some(false) },
            ]
        );
        // Sans canal IP, l'état des canaux IP n'est pas demandé.
        assert!(!http.requests().iter().any(|r| r.url.ends_with("/status")));
    }

    #[tokio::test]
    async fn listing_stops_at_the_first_refusal() {
        let gate = guards();
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 401, "");
        assert!(matches!(list(&http, BASE, &creds(), &gate).await, Err(NvrError::Auth)));
        assert_eq!(http.requests().len(), 1);
        // Un second refus d'affilée, puis plus rien ne part.
        assert!(matches!(list(&http, BASE, &creds(), &gate).await, Err(NvrError::Auth)));
        assert!(matches!(list(&http, BASE, &creds(), &gate).await, Err(NvrError::Locked)));
        assert_eq!(http.requests().len(), 2);
    }

    #[tokio::test]
    async fn a_success_resets_the_refusal_count() {
        let gate = guards();
        let refused = FakeHttp::new().on(Method::Get, "/ISAPI/", 401, "");
        let _ = list(&refused, BASE, &creds(), &gate).await;
        let ok = FakeHttp::new().on(Method::Get, "/ISAPI/System/deviceInfo", 200, DEVICE_INFO).on(Method::Get, "/ISAPI/", 404, "");
        list(&ok, BASE, &creds(), &gate).await.unwrap();
        let _ = list(&refused, BASE, &creds(), &gate).await;
        assert!(gate.gate.allowed());
    }

    #[test]
    fn gate_key_depends_on_recorder_and_credentials_never_shows_the_password() {
        let other = Credentials { login: "admin".into(), password: Secret::new("y".into()) };
        let k = gate_key(BASE, &creds());
        assert_eq!(k, gate_key("HTTP://192.0.2.40/", &creds()));
        assert_ne!(k, gate_key(BASE, &other));
        assert_ne!(k, gate_key("http://192.0.2.41", &creds()));
        let secret = Credentials { login: "admin".into(), password: Secret::new("S3cr3t-Unique!".into()) };
        assert!(!gate_key(BASE, &secret).contains("S3cr3t"));
    }

    #[tokio::test]
    async fn something_else_than_a_recorder_is_refused() {
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/System/deviceInfo", 200, "<html>box</html>");
        assert!(matches!(list(&http, BASE, &creds(), &guards()).await, Err(NvrError::NotARecorder)));
        let http = FakeHttp::new().on(Method::Get, "/", 404, "");
        assert!(matches!(list(&http, BASE, &creds(), &guards()).await, Err(NvrError::NotARecorder)));
    }

    #[test]
    fn rotation_tries_main_streams_then_sub_streams() {
        let ip_list = rotation(ChannelKind::Ip);
        let urls: Vec<String> = ip_list.iter().map(|s| picture_url(BASE, 7, *s)).collect();
        assert_eq!(
            urls,
            vec![
                "http://192.0.2.40/ISAPI/ContentMgmt/StreamingProxy/channels/701/picture",
                "http://192.0.2.40/ISAPI/Streaming/channels/701/picture",
                "http://192.0.2.40/ISAPI/ContentMgmt/StreamingProxy/channels/702/picture",
                "http://192.0.2.40/ISAPI/Streaming/channels/702/picture",
            ]
        );
        let analog: Vec<String> = rotation(ChannelKind::Analog).iter().map(|s| picture_url(BASE, 1, *s)).collect();
        assert_eq!(analog, vec!["http://192.0.2.40/ISAPI/Streaming/channels/101/picture", "http://192.0.2.40/ISAPI/Streaming/channels/102/picture"]);
    }

    #[tokio::test]
    async fn picture_is_one_request_on_one_url() {
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/Streaming/channels/101/picture", 200, "pas une image");
        let s = Source { via: Via::Streaming, sub: false };
        assert!(matches!(picture(&http, BASE, &creds(), &guards(), 1, s).await, Err(NvrError::NoPicture)));
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/ContentMgmt/StreamingProxy/channels/702/picture", 200, jpeg());
        let s = Source { via: Via::Proxy, sub: true };
        assert_eq!(&picture(&http, BASE, &creds(), &guards(), 7, s).await.unwrap()[..], &jpeg()[..]);
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn picture_refusal_is_an_auth_error() {
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 401, "");
        let s = Source { via: Via::Proxy, sub: false };
        assert!(matches!(picture(&http, BASE, &creds(), &guards(), 1, s).await, Err(NvrError::Auth)));
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn breaker_pauses_after_two_network_failures_and_doubles_up_to_five_minutes() {
        let b = Breaker::default();
        assert_eq!(b.paused_for(), None);
        b.failed();
        assert_eq!(b.paused_for(), None);
        b.failed();
        assert_eq!(b.paused_for(), Some(Duration::from_secs(30)));
        let mut pauses = Vec::new();
        for _ in 0..6 {
            tokio::time::advance(b.paused_for().unwrap()).await;
            assert_eq!(b.paused_for(), None);
            // Un seul essai : un échec suffit à rouvrir la pause, doublée.
            b.failed();
            pauses.push(b.paused_for().unwrap().as_secs());
        }
        assert_eq!(pauses, vec![60, 120, 240, 300, 300, 300]);
        tokio::time::advance(Duration::from_secs(300)).await;
        b.succeeded();
        b.failed();
        assert_eq!(b.paused_for(), None);
        b.failed();
        assert_eq!(b.paused_for(), Some(Duration::from_secs(30)));
    }

    #[tokio::test(start_paused = true)]
    async fn get_is_silent_while_paused_and_only_network_failures_count() {
        let g = guards();
        let refused = FakeHttp::new().on(Method::Get, "/", 404, "");
        // Une réponse, même 404, n'est pas un échec réseau.
        for _ in 0..3 {
            let _ = get(&refused, url(BASE, "/x"), &creds(), &g).await;
        }
        assert_eq!(g.breaker.paused_for(), None);
        let down = FakeHttp::new();
        for _ in 0..2 {
            assert!(matches!(get(&down, url(BASE, "/x"), &creds(), &g).await, Err(NvrError::Net(_))));
        }
        assert!(matches!(get(&down, url(BASE, "/x"), &creds(), &g).await, Err(NvrError::Paused(_))));
        assert_eq!(down.requests().len(), 2);
    }

    /// Réponse du faux enregistreur programmable.
    type Reply = Result<(u16, Vec<u8>), fn() -> NetError>;
    type Replier = Box<dyn Fn(&str, Instant) -> Reply + Send + Sync>;

    /// Faux enregistreur : `reply(url, instant)` décide de chaque réponse ;
    /// compte les requêtes simultanées et date chaque départ.
    struct Recorder {
        delay: Duration,
        reply: Replier,
        now: AtomicUsize,
        max: AtomicUsize,
        urls: Mutex<Vec<(Instant, String)>>,
    }

    impl Recorder {
        fn new(delay: Duration, reply: impl Fn(&str, Instant) -> Reply + Send + Sync + 'static) -> Arc<Self> {
            Arc::new(Recorder { delay, reply: Box::new(reply), now: AtomicUsize::new(0), max: AtomicUsize::new(0), urls: Mutex::new(Vec::new()) })
        }
        fn images(delay: Duration) -> Arc<Self> {
            Self::new(delay, |_, _| Ok((200, jpeg())))
        }
        fn count(&self, needle: &str) -> usize {
            self.urls.lock().unwrap().iter().filter(|(_, u)| u.contains(needle)).count()
        }
        fn times(&self, needle: &str) -> Vec<Instant> {
            self.urls.lock().unwrap().iter().filter(|(_, u)| u.contains(needle)).map(|(t, _)| *t).collect()
        }
        fn all(&self) -> Vec<(Instant, String)> {
            self.urls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl CameraHttp for Recorder {
        async fn send(&self, req: HttpRequest, _: Option<&Credentials>) -> Result<HttpResponse, NetError> {
            assert_eq!(req.method, Method::Get);
            let t = Instant::now();
            self.urls.lock().unwrap().push((t, req.url.clone()));
            let n = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.max.fetch_max(n, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.now.fetch_sub(1, Ordering::SeqCst);
            let (status, body) = (self.reply)(&req.url, t).map_err(|e| e())?;
            Ok(HttpResponse { status, headers: vec![], body })
        }
        async fn stream(&self, _: HttpRequest, _: Option<&Credentials>) -> Result<(HttpResponse, ByteStream), NetError> {
            unreachable!()
        }
    }

    fn guards() -> Guards {
        Guards::default()
    }

    /// Fait tourner `watch` `secs` secondes de temps virtuel ; rend les événements.
    async fn run_with(http: &dyn CameraHttp, g: &Guards, channels: &[Channel], focus: Option<u32>, secs: u64) -> (Result<(), NvrError>, Vec<(Instant, Event)>) {
        let creds = creds();
        let sources = Mutex::new(HashMap::new());
        let target = Target { http, base: BASE, creds: &creds, guards: g, sources: &sources };
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            stop.cancel();
        });
        let mut events = Vec::new();
        let r = watch(&target, channels, focus, cancel, |e| events.push((Instant::now(), e))).await;
        (r, events)
    }

    async fn run(http: &dyn CameraHttp, channels: &[Channel], focus: Option<u32>, secs: u64) -> (Result<(), NvrError>, Vec<(Instant, Event)>) {
        run_with(http, &guards(), channels, focus, secs).await
    }

    /// Écarts entre deux départs de requête consécutifs.
    fn gaps(times: &[Instant]) -> Vec<Duration> {
        times.windows(2).map(|w| w[1] - w[0]).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn mosaic_asks_one_image_at_a_time_sixteen_channels_in_twenty_seconds() {
        let http = Recorder::images(Duration::from_millis(300));
        let channels: Vec<Channel> = (1..=16).map(|i| ip(i, Some(true))).chain([ip(17, Some(false))]).collect();
        let (r, events) = run(http.as_ref(), &channels, None, 59).await;
        assert!(r.is_ok());
        assert_eq!(http.max.load(Ordering::SeqCst), 1);
        let all: Vec<Instant> = http.all().iter().map(|(t, _)| *t).collect();
        assert!(gaps(&all).iter().all(|g| *g >= MOSAIC_GAP), "{:?}", gaps(&all));
        // Une minute : trois tours complets, pas plus.
        assert_eq!(all.len(), 48);
        for i in 1..=16 {
            let t = http.times(&format!("/channels/{i}01/"));
            assert_eq!(t.len(), 3, "canal {i}");
            assert!(gaps(&t).iter().all(|g| *g >= Duration::from_secs(20)), "canal {i} : {:?}", gaps(&t));
        }
        assert_eq!(http.count("/channels/1701/"), 0);
        assert!(events.iter().all(|(_, e)| matches!(e, Event::Frame { .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn few_channels_never_get_more_than_one_image_per_second() {
        let http = Recorder::images(Duration::from_millis(50));
        let (_, _) = run(http.as_ref(), &[ip(1, Some(true)), ip(2, None)], None, 30).await;
        let all: Vec<Instant> = http.all().iter().map(|(t, _)| *t).collect();
        assert!(gaps(&all).iter().all(|g| *g >= Duration::from_secs(1)), "{:?}", gaps(&all));
        assert!(all.len() <= 30, "{}", all.len());
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_recorder_still_gets_one_request_at_a_time() {
        let http = Recorder::images(Duration::from_secs(3));
        let channels: Vec<Channel> = (1..=16).map(|i| ip(i, Some(true))).collect();
        let (_, events) = run(http.as_ref(), &channels, None, 30).await;
        assert_eq!(http.max.load(Ordering::SeqCst), 1);
        assert!(!events.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn focus_refreshes_one_channel_once_a_second_and_nothing_else() {
        let http = Recorder::images(Duration::from_millis(100));
        let channels: Vec<Channel> = (1..=4).map(|i| ip(i, Some(true))).collect();
        let (_, events) = run(http.as_ref(), &channels, Some(3), 10).await;
        assert_eq!(http.max.load(Ordering::SeqCst), 1);
        let n = http.count("/channels/301/");
        assert!((9..=11).contains(&n), "{n} images en 10 s");
        assert_eq!(http.all().len(), n);
        assert!(events.iter().all(|(_, e)| matches!(e, Event::Frame { channel: 3, .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn a_channel_without_image_is_retried_once_a_minute_one_url_per_try() {
        let http = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("/channels/2") { Ok((404, vec![])) } else { Ok((200, jpeg())) }
        });
        let (r, events) = run(http.as_ref(), &[ip(1, Some(true)), ip(2, Some(true))], None, 250).await;
        assert!(r.is_ok());
        let tries: Vec<(Instant, String)> = http.all().into_iter().filter(|(_, u)| u.contains("/channels/2")).collect();
        let paths: Vec<&str> = tries.iter().map(|(_, u)| u.trim_start_matches(BASE)).collect();
        // Une URL par essai, chacune à son tour : flux principal, puis secondaire.
        assert_eq!(
            paths,
            vec![
                "/ISAPI/ContentMgmt/StreamingProxy/channels/201/picture",
                "/ISAPI/Streaming/channels/201/picture",
                "/ISAPI/ContentMgmt/StreamingProxy/channels/202/picture",
                "/ISAPI/Streaming/channels/202/picture",
                "/ISAPI/ContentMgmt/StreamingProxy/channels/201/picture",
            ]
        );
        let t: Vec<Instant> = tries.iter().map(|(t, _)| *t).collect();
        assert!(gaps(&t).iter().all(|g| *g >= NO_PICTURE_RETRY), "{:?}", gaps(&t));
        let failed = events.iter().filter(|(_, e)| matches!(e, Event::Failed { channel: 2, error: NvrError::NoPicture })).count();
        assert_eq!(failed, 5);
        // L'autre canal suit son rythme.
        assert!(http.count("/channels/101/") >= 12);
    }

    #[tokio::test(start_paused = true)]
    async fn the_sub_stream_is_used_and_kept_when_the_main_one_has_no_image() {
        let http = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.ends_with("/ISAPI/Streaming/channels/102/picture") { Ok((200, jpeg())) } else { Ok((500, vec![])) }
        });
        let (_, events) = run(http.as_ref(), &[ip(1, Some(true))], None, 300).await;
        let paths: Vec<String> = http.all().into_iter().map(|(_, u)| u.trim_start_matches(BASE).to_string()).collect();
        assert_eq!(paths[..3], ["/ISAPI/ContentMgmt/StreamingProxy/channels/101/picture", "/ISAPI/Streaming/channels/101/picture", "/ISAPI/ContentMgmt/StreamingProxy/channels/102/picture"]);
        // Trouvé au quatrième essai, puis seule cette URL, au rythme normal.
        assert!(paths[3..].iter().all(|p| p == "/ISAPI/Streaming/channels/102/picture"), "{paths:?}");
        assert!(paths.len() > 10, "{}", paths.len());
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Frame { channel: 1, .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn a_working_source_is_tried_first_by_the_next_channels() {
        // Proxy refusé partout : dès qu'un canal trouve Streaming, les suivants y vont d'emblée.
        let http = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("StreamingProxy") { Ok((403, vec![])) } else { Ok((200, jpeg())) }
        });
        let channels: Vec<Channel> = (1..=4).map(|i| ip(i, Some(true))).collect();
        let (_, _) = run(http.as_ref(), &channels, None, 6).await;
        assert_eq!(http.count("StreamingProxy"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_breaker_silences_the_recorder_then_tries_once_and_doubles() {
        // En panne de 0 à 100 s : connexion refusée.
        let http = Recorder::new(Duration::from_millis(100), |_, _| Err(|| NetError::Unreachable("x".into())));
        let channels: Vec<Channel> = (1..=16).map(|i| ip(i, Some(true))).collect();
        let (r, events) = run(http.as_ref(), &channels, None, 200).await;
        assert!(r.is_ok());
        let t0 = http.all()[0].0;
        let at: Vec<u64> = http.all().iter().map(|(t, _)| (*t - t0).as_secs()).collect();
        // 2 échecs, 30 s de silence, 1 essai, 60 s, 1 essai, 120 s (> fin du test).
        assert_eq!(at.len(), 4, "{at:?}");
        assert_eq!(at[0..2], [0, 1]);
        assert!((31..=32).contains(&at[2]), "{at:?}");
        assert!((91..=92).contains(&at[3]), "{at:?}");
        // Pas un « injoignable » par vignette : un état unique de l'enregistreur.
        assert!(events.iter().all(|(_, e)| matches!(e, Event::Paused { .. })), "{events:?}");
        let pauses: Vec<u64> = events.iter().filter_map(|(_, e)| match e {
            Event::Paused { retry_in } => Some(retry_in.as_secs()),
            _ => None,
        }).collect();
        assert_eq!(pauses, vec![30, 60, 120]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_after_a_pause_resumes_the_normal_pace() {
        let start = Instant::now();
        let http = Recorder::new(Duration::from_millis(100), move |_, t| {
            if t - start < Duration::from_secs(20) { Err(|| NetError::Timeout) } else { Ok((200, jpeg())) }
        });
        let g = guards();
        let channels: Vec<Channel> = (1..=4).map(|i| ip(i, Some(true))).collect();
        let (_, events) = run_with(http.as_ref(), &g, &channels, None, 60).await;
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Paused { .. })));
        assert!(events.iter().filter(|(_, e)| matches!(e, Event::Frame { .. })).count() >= 15);
        assert_eq!(g.breaker.paused_for(), None);
        // À la reprise, tous les canaux sont en retard : pas de rafale pour autant.
        let all: Vec<Instant> = http.all().iter().map(|(t, _)| *t).collect();
        assert!(gaps(&all).iter().all(|g| *g >= MOSAIC_GAP), "{:?}", gaps(&all));
        // Une seule pause de 30 s : le succès a remis le compte à zéro.
        assert_eq!(events.iter().filter(|(_, e)| matches!(e, Event::Paused { .. })).count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_pause_outlives_the_watch_that_tripped_it() {
        let g = guards();
        let down = Recorder::new(Duration::from_millis(100), |_, _| Err(|| NetError::Timeout));
        let channels = [ip(1, Some(true)), ip(2, Some(true))];
        let _ = run_with(down.as_ref(), &g, &channels, None, 5).await;
        assert_eq!(down.all().len(), 2);
        // Un nouveau suivi (agrandi, actualisation) ne contourne pas la pause.
        let up = Recorder::images(Duration::from_millis(100));
        let _ = run_with(up.as_ref(), &g, &channels, Some(1), 10).await;
        assert!(up.all().is_empty());
        assert!(matches!(list(up.as_ref(), BASE, &creds(), &g).await, Err(NvrError::Paused(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_stops_the_whole_mosaic_after_two_attempts_at_most() {
        let http = Recorder::new(Duration::from_millis(300), |_, _| Ok((401, vec![])));
        let channels: Vec<Channel> = (1..=16).map(|i| ip(i, Some(true))).collect();
        let g = guards();
        let (r, _) = run_with(http.as_ref(), &g, &channels, None, 60).await;
        assert!(matches!(r, Err(NvrError::Auth)));
        let (r, _) = run_with(http.as_ref(), &g, &channels, None, 60).await;
        assert!(matches!(r, Err(NvrError::Auth)));
        let (r, _) = run_with(http.as_ref(), &g, &channels, None, 60).await;
        assert!(matches!(r, Err(NvrError::Locked)));
        assert_eq!(http.all().len(), MAX_AUTH_FAILURES as usize);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_to_show_waits_for_the_stop() {
        let http = FakeHttp::new();
        let (r, events) = run(&http, &[ip(1, Some(false))], None, 30).await;
        assert!(r.is_ok() && events.is_empty() && http.requests().is_empty());
    }
}
