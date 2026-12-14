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
//! L'enregistreur est du matériel ancien, en production : peu de requêtes,
//! étalées, deux à la fois au plus, délais courts, et jamais plus de
//! `MAX_AUTH_FAILURES` refus d'authentification d'affilée (Hikvision
//! verrouille le compte après quelques échecs, le bon mot de passe compris).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde::Serialize;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::transport::{CameraHttp, Credentials, HttpRequest, Method, NetError};

/// Une image par canal toutes les 5 s dans la mosaïque.
pub const MOSAIC_EVERY: Duration = Duration::from_secs(5);
/// Deux images par seconde pour le canal agrandi.
pub const FOCUS_EVERY: Duration = Duration::from_millis(500);
/// Requêtes simultanées au plus dans la mosaïque (une seule en agrandi).
pub const MOSAIC_PARALLEL: usize = 2;
/// Après un échec (canal muet, image refusée), le canal attend avant un
/// nouvel essai : un canal en panne ne doit pas occuper l'enregistreur.
const MOSAIC_RETRY: Duration = Duration::from_secs(15);
const FOCUS_RETRY: Duration = Duration::from_secs(2);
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

/// `GET` sous le portillon : un 401 (ou le refus du client réel) compte un
/// échec et arrête l'appelant ; toute autre réponse remet le compte à zéro.
async fn get(http: &dyn CameraHttp, url: String, creds: &Credentials, gate: &AuthGate) -> Result<(u16, Vec<u8>), NvrError> {
    if !gate.allowed() {
        return Err(NvrError::Locked);
    }
    let req = HttpRequest { method: Method::Get, url, body: None, content_type: None };
    let resp = match tokio::time::timeout(REQUEST_TIMEOUT, http.send(req, Some(creds))).await {
        Err(_) => return Err(NetError::Timeout.into()),
        Ok(Err(NetError::Auth)) => {
            gate.failed();
            return Err(NvrError::Auth);
        }
        Ok(r) => r?,
    };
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
async fn optional(http: &dyn CameraHttp, base: &str, path: &str, creds: &Credentials, gate: &AuthGate) -> Result<Option<String>, NvrError> {
    let (status, body) = get(http, url(base, path), creds, gate).await?;
    Ok((status == 200).then(|| String::from_utf8_lossy(&body).into_owned()))
}

/// Identité et canaux, requêtes une à une : `deviceInfo` d'abord, qui
/// arrête tout au premier refus (un seul essai d'authentification perdu).
pub async fn list(http: &dyn CameraHttp, base: &str, creds: &Credentials, gate: &AuthGate) -> Result<Listing, NvrError> {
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

/// D'où vient l'image d'un canal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// `ContentMgmt/StreamingProxy` : numéroté comme `InputProxy`, donc juste
    /// pour un canal IP même sur un enregistreur hybride.
    Proxy,
    Streaming,
}

/// URL d'image du flux principal (`<N>01`).
fn picture_url(base: &str, channel: u32, source: Source) -> String {
    let path = match source {
        Source::Proxy => "/ISAPI/ContentMgmt/StreamingProxy/channels",
        Source::Streaming => "/ISAPI/Streaming/channels",
    };
    url(base, &format!("{path}/{channel}01/picture"))
}

/// Ordre d'essai : la source qui a déjà marché d'abord, puis les autres.
fn sources(kind: ChannelKind, known: Option<Source>) -> Vec<Source> {
    let all: &[Source] = match kind {
        ChannelKind::Ip => &[Source::Proxy, Source::Streaming],
        ChannelKind::Analog => &[Source::Streaming],
    };
    let mut out: Vec<Source> = known.into_iter().filter(|k| all.contains(k)).collect();
    out.extend(all.iter().copied().filter(|s| Some(*s) != known));
    out
}

/// Image fixe d'un canal : essaie les sources dans l'ordre, s'arrête au
/// premier JPEG (rendu avec sa source, à retenir) ou au premier refus
/// d'authentification.
pub async fn picture(
    http: &dyn CameraHttp,
    base: &str,
    creds: &Credentials,
    gate: &AuthGate,
    channel: &Channel,
    known: Option<Source>,
) -> Result<(Bytes, Source), NvrError> {
    for source in sources(channel.kind, known) {
        let (status, body) = get(http, picture_url(base, channel.id, source), creds, gate).await?;
        if status == 200 && body.starts_with(&[0xFF, 0xD8]) {
            return Ok((Bytes::from(body), source));
        }
    }
    Err(NvrError::NoPicture)
}

/// Ce que la boucle remonte, canal par canal.
#[derive(Debug)]
pub enum Event {
    Frame { channel: u32, jpeg: Bytes },
    /// L'erreur d'un canal ; les autres continuent.
    Failed { channel: u32, error: NvrError },
}

/// L'enregistreur visé et ce qu'on en a appris (source d'image par canal).
pub struct Target<'a> {
    pub http: &'a dyn CameraHttp,
    pub base: &'a str,
    pub creds: &'a Credentials,
    pub gate: &'a AuthGate,
    pub sources: &'a Mutex<HashMap<u32, Source>>,
}

/// Rafraîchit les images jusqu'à l'annulation (`Ok`). Mosaïque (`focus`
/// absent) : chaque canal non hors ligne toutes les `MOSAIC_EVERY`, départs
/// étalés sur la période, `MOSAIC_PARALLEL` requêtes à la fois. Agrandi : le
/// seul canal `focus`, toutes les `FOCUS_EVERY`, une requête à la fois. Un
/// refus d'authentification arrête tout (`Err`) ; une autre erreur ne touche
/// que son canal, réessayé plus tard.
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
    let (period, retry, parallel) = match focus {
        Some(_) => (FOCUS_EVERY, FOCUS_RETRY, 1),
        None => (MOSAIC_EVERY, MOSAIC_RETRY, MOSAIC_PARALLEL),
    };
    let n = list.len().max(1) as u32;
    let start = Instant::now();
    let mut due: Vec<Instant> = (0..list.len()).map(|i| start + period * i as u32 / n).collect();
    let mut busy = vec![false; list.len()];
    let mut inflight = FuturesUnordered::new();
    loop {
        let now = Instant::now();
        while inflight.len() < parallel {
            let Some(i) = (0..list.len()).filter(|&i| !busy[i] && due[i] <= now).min_by_key(|&i| due[i]) else { break };
            busy[i] = true;
            let ch = list[i];
            let known = target.sources.lock().unwrap_or_else(|e| e.into_inner()).get(&ch.id).copied();
            inflight.push(async move {
                let started = Instant::now();
                (i, started, picture(target.http, target.base, target.creds, target.gate, ch, known).await)
            });
        }
        // Plus de place : seule une réponse peut relancer la boucle (sinon une
        // échéance déjà passée la ferait tourner à vide).
        let next = match inflight.len() < parallel {
            true => (0..list.len()).filter(|&i| !busy[i]).map(|i| due[i]).min(),
            false => None,
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            Some((i, started, r)) = inflight.next(), if !inflight.is_empty() => {
                busy[i] = false;
                let channel = list[i].id;
                match r {
                    Ok((jpeg, source)) => {
                        target.sources.lock().unwrap_or_else(|e| e.into_inner()).insert(channel, source);
                        due[i] = started + period;
                        on_event(Event::Frame { channel, jpeg });
                    }
                    Err(e @ (NvrError::Auth | NvrError::Locked)) => return Err(e),
                    Err(error) => {
                        due[i] = Instant::now() + retry;
                        on_event(Event::Failed { channel, error });
                    }
                }
            }
            _ = sleep_until(next) => {}
        }
    }
}

/// Attend `at`, ou pour toujours sans échéance.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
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
        let l = list(&http, BASE, &creds(), &AuthGate::default()).await.unwrap();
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
        let l = list(&http, BASE, &creds(), &AuthGate::default()).await.unwrap();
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
        let gate = AuthGate::default();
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
        let gate = AuthGate::default();
        let refused = FakeHttp::new().on(Method::Get, "/ISAPI/", 401, "");
        let _ = list(&refused, BASE, &creds(), &gate).await;
        let ok = FakeHttp::new().on(Method::Get, "/ISAPI/System/deviceInfo", 200, DEVICE_INFO).on(Method::Get, "/ISAPI/", 404, "");
        list(&ok, BASE, &creds(), &gate).await.unwrap();
        let _ = list(&refused, BASE, &creds(), &gate).await;
        assert!(gate.allowed());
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
        assert!(matches!(list(&http, BASE, &creds(), &AuthGate::default()).await, Err(NvrError::NotARecorder)));
        let http = FakeHttp::new().on(Method::Get, "/", 404, "");
        assert!(matches!(list(&http, BASE, &creds(), &AuthGate::default()).await, Err(NvrError::NotARecorder)));
    }

    #[tokio::test]
    async fn picture_falls_back_to_the_second_url_and_remembers_it() {
        let http = FakeHttp::new()
            .on(Method::Get, "/ISAPI/ContentMgmt/StreamingProxy/", 403, "")
            .on(Method::Get, "/ISAPI/Streaming/channels/701/picture", 200, jpeg());
        let (img, source) = picture(&http, BASE, &creds(), &AuthGate::default(), &ip(7, Some(true)), None).await.unwrap();
        assert_eq!(&img[..], &jpeg()[..]);
        assert_eq!(source, Source::Streaming);
        let urls: Vec<_> = http.requests().into_iter().map(|r| r.url).collect();
        assert_eq!(
            urls,
            vec![
                "http://192.0.2.40/ISAPI/ContentMgmt/StreamingProxy/channels/701/picture",
                "http://192.0.2.40/ISAPI/Streaming/channels/701/picture",
            ]
        );
        // La source retenue passe en premier : une seule requête.
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/Streaming/channels/701/picture", 200, jpeg());
        picture(&http, BASE, &creds(), &AuthGate::default(), &ip(7, None), Some(Source::Streaming)).await.unwrap();
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn analog_channels_use_the_streaming_url_only() {
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/Streaming/channels/101/picture", 200, "pas une image");
        let ch = Channel { id: 1, kind: ChannelKind::Analog, name: None, online: None };
        assert!(matches!(picture(&http, BASE, &creds(), &AuthGate::default(), &ch, None).await, Err(NvrError::NoPicture)));
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn picture_refusal_stops_without_trying_the_other_url() {
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 401, "");
        assert!(matches!(picture(&http, BASE, &creds(), &AuthGate::default(), &ip(1, None), None).await, Err(NvrError::Auth)));
        assert_eq!(http.requests().len(), 1);
    }

    /// Faux enregistreur lent : compte les requêtes simultanées.
    struct Slow {
        delay: Duration,
        status: u16,
        now: AtomicUsize,
        max: AtomicUsize,
        urls: Mutex<Vec<(Instant, String)>>,
    }

    impl Slow {
        fn new(delay: Duration, status: u16) -> Arc<Self> {
            Arc::new(Slow { delay, status, now: AtomicUsize::new(0), max: AtomicUsize::new(0), urls: Mutex::new(Vec::new()) })
        }
        fn count(&self, needle: &str) -> usize {
            self.urls.lock().unwrap().iter().filter(|(_, u)| u.contains(needle)).count()
        }
    }

    #[async_trait]
    impl CameraHttp for Slow {
        async fn send(&self, req: HttpRequest, _: Option<&Credentials>) -> Result<HttpResponse, NetError> {
            assert_eq!(req.method, Method::Get);
            self.urls.lock().unwrap().push((Instant::now(), req.url.clone()));
            let n = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.max.fetch_max(n, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.now.fetch_sub(1, Ordering::SeqCst);
            Ok(HttpResponse { status: self.status, headers: vec![], body: if self.status == 200 { jpeg() } else { vec![] } })
        }
        async fn stream(&self, _: HttpRequest, _: Option<&Credentials>) -> Result<(HttpResponse, ByteStream), NetError> {
            unreachable!()
        }
    }

    /// Fait tourner `watch` `secs` secondes de temps virtuel ; rend les événements.
    async fn run(http: &dyn CameraHttp, channels: &[Channel], focus: Option<u32>, secs: u64) -> (Result<(), NvrError>, Vec<Event>) {
        let creds = creds();
        let gate = AuthGate::default();
        let sources = Mutex::new(HashMap::new());
        let target = Target { http, base: BASE, creds: &creds, gate: &gate, sources: &sources };
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            stop.cancel();
        });
        let mut events = Vec::new();
        let r = watch(&target, channels, focus, cancel, |e| events.push(e)).await;
        (r, events)
    }

    #[tokio::test(start_paused = true)]
    async fn mosaic_refreshes_each_channel_every_five_seconds_two_at_a_time() {
        let http = Slow::new(Duration::from_millis(800), 200);
        let channels: Vec<Channel> = (1..=8).map(|i| ip(i, Some(true))).chain([ip(9, Some(false))]).collect();
        let (r, events) = run(http.as_ref(), &channels, None, 20).await;
        assert!(r.is_ok());
        assert!(http.max.load(Ordering::SeqCst) <= MOSAIC_PARALLEL);
        for i in 1..=8 {
            let n = http.count(&format!("/channels/{i}01/"));
            assert!((4..=5).contains(&n), "canal {i} : {n} images en 20 s");
        }
        // Hors ligne : jamais demandé.
        assert_eq!(http.count("/channels/901/"), 0);
        // Départs étalés : jamais deux requêtes au même instant au premier tour.
        let firsts: Vec<Instant> = http.urls.lock().unwrap().iter().take(8).map(|(t, _)| *t).collect();
        assert!(firsts.windows(2).all(|w| w[1] > w[0]), "{firsts:?}");
        assert!(events.iter().all(|e| matches!(e, Event::Frame { .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_recorder_never_gets_more_than_two_requests_at_once() {
        let http = Slow::new(Duration::from_secs(3), 200);
        let channels: Vec<Channel> = (1..=16).map(|i| ip(i, Some(true))).collect();
        let (_, events) = run(http.as_ref(), &channels, None, 30).await;
        assert_eq!(http.max.load(Ordering::SeqCst), MOSAIC_PARALLEL);
        assert!(!events.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn focus_refreshes_one_channel_twice_a_second() {
        let http = Slow::new(Duration::from_millis(100), 200);
        let channels: Vec<Channel> = (1..=4).map(|i| ip(i, Some(true))).collect();
        let (_, events) = run(http.as_ref(), &channels, Some(3), 10).await;
        assert_eq!(http.max.load(Ordering::SeqCst), 1);
        let n = http.count("/channels/301/");
        assert!((19..=21).contains(&n), "{n} images en 10 s");
        assert_eq!(http.urls.lock().unwrap().len(), n);
        assert!(events.iter().all(|e| matches!(e, Event::Frame { channel: 3, .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_channel_waits_and_does_not_block_the_others() {
        let http = FakeHttp::new()
            .on(Method::Get, "/ISAPI/ContentMgmt/StreamingProxy/channels/201/", 500, "")
            .on(Method::Get, "/ISAPI/Streaming/channels/201/", 500, "")
            .on(Method::Get, "/ISAPI/ContentMgmt/StreamingProxy/channels/101/", 200, jpeg());
        let (r, events) = run(&http, &[ip(1, Some(true)), ip(2, None)], None, 20).await;
        assert!(r.is_ok());
        let frames = events.iter().filter(|e| matches!(e, Event::Frame { channel: 1, .. })).count();
        let failures = events.iter().filter(|e| matches!(e, Event::Failed { channel: 2, error: NvrError::NoPicture })).count();
        assert!((4..=5).contains(&frames), "{frames}");
        // Essayé à 2,5 s puis 15 s plus tard : deux échecs en 20 s.
        assert_eq!(failures, 2);
        only_gets(&http);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_stops_the_whole_mosaic_after_two_attempts_at_most() {
        let http = Slow::new(Duration::from_millis(300), 401);
        let channels: Vec<Channel> = (1..=16).map(|i| ip(i, Some(true))).collect();
        let (r, _) = run(http.as_ref(), &channels, None, 60).await;
        assert!(matches!(r, Err(NvrError::Auth)));
        assert!(http.urls.lock().unwrap().len() <= MAX_AUTH_FAILURES as usize);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_to_show_waits_for_the_stop() {
        let http = FakeHttp::new();
        let (r, events) = run(&http, &[ip(1, Some(false))], None, 30).await;
        assert!(r.is_ok() && events.is_empty() && http.requests().is_empty());
    }
}
