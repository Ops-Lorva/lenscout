//! Mosaïque d'un enregistreur (NVR/DVR), Hikvision par ISAPI, en images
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
//!
//! Sur ce même DS-9616NI-ST, trois canaux (caméras récentes) répondent
//! `ResponseStatus` `deviceError` aux quatre voies d'image : l'enregistreur
//! ne sait pas en tirer une image fixe. Repli (`Fallback`) : l'image prise sur
//! la caméra elle-même, adresse lue dans `InputProxy/channels`, avec les
//! identifiants du compte, sous les protections des commandes caméra.
//!
//! Autres marques (`dahua.rs`, `uniview.rs`, `onvif.rs`), NON ESSAYÉES sur
//! du vrai matériel, d'après leur documentation : même boucle, mêmes
//! protections (`Device` ne change que les chemins). La marque se détecte à
//! l'ouverture (`open`), une requête par marque, et s'arrête au premier
//! refus. Pas de repli sur les caméras hors Hikvision. ONVIF lit en `POST`
//! (enveloppes SOAP `Get…`), seule exception aux `GET`.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::transport::{CameraHttp, Credentials, HttpRequest, Method, NetError, answered_challenge};

mod dahua;
mod onvif;
mod uniview;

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
///
/// Une image refusée (401) juste après que les identifiants ont été
/// acceptés n'est pas un mauvais mot de passe mais un droit qui manque sur
/// ce canal : elle n'est pas comptée et son URL n'est plus demandée tant que
/// l'application tourne (le portillon vit autant qu'elle). Une indulgence
/// par preuve seulement : un mot de passe changé sur l'appareil ne vaut pas
/// un 401 à chacun de ses canaux.
#[derive(Default, Debug)]
pub struct AuthGate {
    failures: AtomicU32,
    accepted: AtomicBool,
    denied: Mutex<HashSet<String>>,
}

impl AuthGate {
    pub fn allowed(&self) -> bool {
        self.failures.load(Ordering::SeqCst) < MAX_AUTH_FAILURES
    }
    fn failed(&self) {
        self.accepted.store(false, Ordering::SeqCst);
        self.failures.fetch_add(1, Ordering::SeqCst);
    }
    /// Seulement sur une réponse qui prouve les identifiants.
    fn succeeded(&self) {
        self.failures.store(0, Ordering::SeqCst);
        self.accepted.store(true, Ordering::SeqCst);
    }
    fn denied(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.denied.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Un refus sur `url` : un droit qui manque si les identifiants viennent
    /// d'être acceptés (l'indulgence est consommée), sinon un refus compté.
    fn refused(&self, url: &str, image: bool) -> NvrError {
        if image && self.accepted.swap(false, Ordering::SeqCst) {
            self.denied().insert(url.to_string());
            return NvrError::NoPicture;
        }
        self.failed();
        NvrError::Auth
    }
    #[cfg(test)]
    fn failures(&self) -> u32 {
        self.failures.load(Ordering::SeqCst)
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
    /// `ResponseStatus` `deviceError` : l'enregistreur a répondu qu'il ne
    /// sait pas tirer d'image de ce canal. Une réponse, pas une panne.
    #[error("l'enregistreur ne sait pas")]
    DeviceError,
    /// La caméra du canal a refusé les identifiants du compte : plus aucun
    /// essai sur elle avant une nouvelle ouverture.
    #[error("refus de la caméra")]
    CameraRefused,
    /// La requête a servi à préparer l'image (ONVIF : son URI), qui viendra
    /// au tour suivant. Ni un échec, ni une image.
    #[error("image en préparation")]
    Pending,
    #[error(transparent)]
    Net(#[from] NetError),
}

/// Langage d'un enregistreur, détecté à l'ouverture et rangé avec lui
/// (`recorders.rs`). Seul Hikvision a été relevé sur du vrai matériel.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Brand {
    /// ISAPI.
    Hikvision,
    /// CGI HTTP (`/cgi-bin/…`).
    Dahua,
    /// LAPI (`/LAPI/V1.0/…`).
    Uniview,
    /// Toute autre marque, par ONVIF.
    Onvif,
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
    pub brand: Brand,
    pub channels: Vec<Channel>,
    /// Caméra de chaque canal IP, quand l'enregistreur la donne : pour le
    /// repli (`Fallback`), jamais envoyé au front.
    #[serde(skip)]
    pub cameras: HashMap<u32, CameraAddr>,
}

/// Langage d'une caméra pour une image fixe.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Api {
    /// Hikvision : `GET /ISAPI/Streaming/channels/101/picture`.
    Isapi,
    /// Axis : `GET /axis-cgi/jpg/image.cgi`.
    Vapix,
}

/// Caméra derrière un canal IP, lue dans `sourceInputPortDescriptor`.
/// `api` : `None` quand le protocole déclaré ne dit pas la marque (ONVIF…).
#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub struct CameraAddr {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub api: Option<Api>,
}

/// Adresse de la caméra d'un bloc `InputProxyChannel`, d'après la
/// documentation ISAPI (`sourceInputPortDescriptor`) : `ipAddress`,
/// `managePortNo`, et le protocole dans `proxyProtocol` (`adminProtocol` sur
/// les vieux firmwares). Le relevé du DS-9616NI-ST ne garde pas ce bloc :
/// NON VÉRIFIÉ sur un vrai enregistreur. Un nom d'hôte (`hostName`) ou une
/// IPv6 n'est pas lu : la garde de sous-réseau ne juge qu'une IPv4.
/// `HIKVISION` : `managePortNo` est le port SDK (8000), l'image passe par le
/// port web, 80 ; un autre protocole (ONVIF…) y met son port HTTP.
fn camera_of(channel: &str) -> Option<CameraAddr> {
    let desc = *blocks(channel, "sourceInputPortDescriptor").first()?;
    let ip: Ipv4Addr = tag(desc, "ipAddress")?.parse().ok()?;
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return None;
    }
    let protocol = tag(desc, "proxyProtocol").or_else(|| tag(desc, "adminProtocol")).unwrap_or_default().to_ascii_uppercase();
    let api = match protocol.as_str() {
        "HIKVISION" => Some(Api::Isapi),
        "AXIS" => Some(Api::Vapix),
        _ => None,
    };
    let declared = tag(desc, "managePortNo").and_then(|p| p.parse::<u16>().ok()).filter(|p| *p != 0);
    let port = if api == Some(Api::Isapi) { 80 } else { declared.unwrap_or(80) };
    Some(CameraAddr { ip, port, api })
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
/// et arrête l'appelant. Seule une réponse qui prouve les identifiants
/// (identité reconnue, image) remet le portillon à zéro, chez l'appelant :
/// un 404 ou une page d'accueil sans authentification n'en prouvent rien, et
/// la détection de marque en reçoit avant d'essayer la bonne.
async fn get(http: &dyn CameraHttp, url: String, creds: &Credentials, guards: &Guards) -> Result<(u16, Vec<u8>), NvrError> {
    send(http, HttpRequest { method: Method::Get, url, body: None, content_type: None }, creds, guards).await
}

/// `get` pour une requête quelconque (ONVIF : un `POST` qui ne fait que lire).
async fn send(http: &dyn CameraHttp, req: HttpRequest, creds: &Credentials, guards: &Guards) -> Result<(u16, Vec<u8>), NvrError> {
    exchange(http, req, creds, guards, false).await.map(|a| (a.status, a.body))
}

/// Réponse d'un échange ; `challenged` : obtenue en répondant à un défi
/// d'authentification, elle prouve les identifiants.
struct Answer {
    status: u16,
    body: Vec<u8>,
    challenged: bool,
}

/// `get` d'une image : une URL refusée malgré des identifiants acceptés
/// ne repart plus (voir `AuthGate`).
async fn image(http: &dyn CameraHttp, url: String, creds: &Credentials, guards: &Guards) -> Result<Answer, NvrError> {
    if guards.gate.denied().contains(&url) {
        return Err(NvrError::NoPicture);
    }
    exchange(http, HttpRequest { method: Method::Get, url, body: None, content_type: None }, creds, guards, true).await
}

async fn exchange(http: &dyn CameraHttp, req: HttpRequest, creds: &Credentials, guards: &Guards, image: bool) -> Result<Answer, NvrError> {
    let (gate, breaker) = (&guards.gate, &guards.breaker);
    if let Some(left) = breaker.paused_for() {
        return Err(NvrError::Paused(left));
    }
    if !gate.allowed() {
        return Err(NvrError::Locked);
    }
    let target = req.url.clone();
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
            return Err(gate.refused(&target, image));
        }
        Ok(r) => r?,
    };
    breaker.succeeded();
    if resp.status == 401 {
        return Err(gate.refused(&target, image));
    }
    let challenged = answered_challenge(&resp);
    Ok(Answer { status: resp.status, body: resp.body, challenged })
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
    gate.gate.succeeded();
    let info = RecorderInfo { name: tag(&xml, "deviceName"), model: tag(&xml, "model"), firmware: tag(&xml, "firmwareVersion") };

    let mut channels = Vec::new();
    let mut cameras = HashMap::new();
    if let Some(xml) = optional(http, base, "/ISAPI/ContentMgmt/InputProxy/channels", creds, gate).await? {
        for b in blocks(&xml, "InputProxyChannel") {
            if let Some(id) = tag(b, "id").and_then(|s| s.parse().ok()) {
                channels.push(Channel { id, kind: ChannelKind::Ip, name: tag(b, "name"), online: None });
                if let Some(cam) = camera_of(b) {
                    cameras.insert(id, cam);
                }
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
    Ok(Listing { info, brand: Brand::Hikvision, channels, cameras })
}

/// Chemin ISAPI d'une image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Via {
    /// `ContentMgmt/StreamingProxy` : numéroté comme `InputProxy`, donc juste
    /// pour un canal IP même sur un enregistreur hybride.
    Proxy,
    Streaming,
    /// Repli : la caméra du canal elle-même (`Fallback`), dans son langage.
    Camera(Api),
    /// Dahua, Uniview, ONVIF : la seule voie d'image de la marque.
    Native,
}

impl Source {
    fn is_camera(&self) -> bool {
        matches!(self.via, Via::Camera(_))
    }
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
        // Une source caméra ou d'une autre marque ne passe pas par ici.
        Via::Streaming | Via::Camera(_) | Via::Native => "/ISAPI/Streaming/channels",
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

/// `ResponseStatus` d'erreur d'appareil (`subStatusCode` `deviceError`, ou
/// `statusCode` 3), quel que soit le statut HTTP. Relevé sur le
/// DS-9616NI-ST pour les canaux dont il ne sait pas tirer d'image fixe.
fn device_error(body: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&body[..body.len().min(4096)]);
    head.contains("<ResponseStatus")
        && (tag(&head, "subStatusCode").is_some_and(|s| s.eq_ignore_ascii_case("deviceError")) || tag(&head, "statusCode").as_deref() == Some("3"))
}

/// JPEG d'une réponse ; sinon `DeviceError` ou `NoPicture`.
fn jpeg_of(status: u16, body: Vec<u8>) -> Result<Bytes, NvrError> {
    if status == 200 && body.starts_with(&[0xFF, 0xD8]) {
        return Ok(Bytes::from(body));
    }
    if device_error(&body) {
        return Err(NvrError::DeviceError);
    }
    Err(NvrError::NoPicture)
}

/// Image fixe d'un canal par UNE requête sur `source`.
pub async fn picture(http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards, channel: u32, source: Source) -> Result<Bytes, NvrError> {
    let Answer { status, body, .. } = image(http, picture_url(base, channel, source), creds, guards).await?;
    proven(guards, jpeg_of(status, body))
}

/// Une image prouve les identifiants : le portillon repart de zéro.
/// Hikvision, Dahua, Uniview : leurs images exigent l'authentification ;
/// ONVIF a sa règle (voir `onvif::picture`).
fn proven(guards: &Guards, r: Result<Bytes, NvrError>) -> Result<Bytes, NvrError> {
    if r.is_ok() {
        guards.gate.succeeded();
    }
    r
}

/// Un enregistreur ouvert, dans son langage : de quoi tirer ses images.
pub enum Device {
    Hikvision,
    Dahua,
    Uniview,
    Onvif(onvif::Link),
}

impl Device {
    pub fn brand(&self) -> Brand {
        match self {
            Device::Hikvision => Brand::Hikvision,
            Device::Dahua => Brand::Dahua,
            Device::Uniview => Brand::Uniview,
            Device::Onvif(_) => Brand::Onvif,
        }
    }

    /// Sources d'un canal, essayées tour à tour. Dahua : une seule
    /// (`snapshot.cgi` ne choisit pas le flux) ; Uniview, ONVIF : flux
    /// principal, puis secondaire.
    fn rotation(&self, kind: ChannelKind) -> Vec<Source> {
        match self {
            Device::Hikvision => rotation(kind),
            Device::Dahua => vec![Source { via: Via::Native, sub: false }],
            Device::Uniview | Device::Onvif(_) => [false, true].map(|sub| Source { via: Via::Native, sub }).to_vec(),
        }
    }

    /// Image fixe d'un canal par UNE requête sur `source` (ONVIF : `Pending`
    /// quand cette requête a servi à demander l'URI d'image).
    async fn picture(&self, http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards, channel: u32, source: Source) -> Result<Bytes, NvrError> {
        let path = match self {
            Device::Hikvision => return picture(http, base, creds, guards, channel, source).await,
            // ONVIF : preuve par le défi seulement (voir `onvif::picture`).
            Device::Onvif(link) => return onvif::picture(link, http, base, creds, guards, channel, source.sub).await,
            Device::Dahua => dahua::picture_path(channel),
            Device::Uniview => uniview::picture_path(channel, source.sub),
        };
        let Answer { status, body, .. } = image(http, url(base, &path), creds, guards).await?;
        proven(guards, jpeg_of(status, body))
    }

    /// Une image du premier canal qui n'est pas hors ligne, par sa première
    /// source (deux requêtes au plus : ONVIF demande d'abord son URI). Pour
    /// « Tester » : identité et une image, rien de plus.
    pub async fn first_picture(&self, http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards, channels: &[Channel]) -> Result<Bytes, NvrError> {
        let ch = channels.iter().find(|c| c.online != Some(false)).ok_or(NvrError::NoPicture)?;
        let source = self.rotation(ch.kind)[0];
        match self.picture(http, base, creds, guards, ch.id, source).await {
            Err(NvrError::Pending) => self.picture(http, base, creds, guards, ch.id, source).await,
            r => r,
        }
    }
}

/// Un enregistreur ouvert : ce que l'écran en voit, et de quoi le suivre.
pub struct Opened {
    pub listing: Listing,
    pub device: Device,
}

/// Ordre d'essai : la marque rangée d'abord, puis Hikvision, Dahua, Uniview,
/// ONVIF en dernier recours.
fn detection_order(known: Option<Brand>) -> Vec<Brand> {
    let all = [Brand::Hikvision, Brand::Dahua, Brand::Uniview, Brand::Onvif];
    known.into_iter().chain(all.into_iter().filter(|b| Some(*b) != known)).collect()
}

/// Ouvre l'enregistreur : marque (détectée, ou `known` rangée avec lui
/// essayée d'abord), identité et canaux, requêtes une à une. Une marque
/// coûte sa première requête, qui dit si c'est elle (404, autre réponse :
/// la suivante). Un refus, une pause, un silence arrêtent TOUT : jamais le
/// même mot de passe essayé sur une autre marque après un refus. Un 403
/// (compte sans droit) l'emporte sur « pas reconnu ».
pub async fn open(http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards, known: Option<Brand>) -> Result<Opened, NvrError> {
    let mut forbidden = false;
    for brand in detection_order(known) {
        let r = match brand {
            Brand::Hikvision => list(http, base, creds, guards).await.map(|l| (l, Device::Hikvision)),
            Brand::Dahua => dahua::list(http, base, creds, guards).await.map(|l| (l, Device::Dahua)),
            Brand::Uniview => uniview::list(http, base, creds, guards).await.map(|l| (l, Device::Uniview)),
            Brand::Onvif => onvif::list(http, base, creds, guards).await.map(|(l, link)| (l, Device::Onvif(link))),
        };
        match r {
            Ok((listing, device)) => return Ok(Opened { listing, device }),
            Err(NvrError::NotARecorder) => {}
            Err(NvrError::Net(NetError::Status(403))) => forbidden = true,
            Err(e) => return Err(e),
        }
    }
    Err(if forbidden { NetError::Status(403).into() } else { NvrError::NotARecorder })
}

/// Une caméra hors d'atteinte (garde, réseau, pas d'image) attend une
/// minute avant l'essai suivant.
pub const CAMERA_RETRY: Duration = Duration::from_secs(60);

/// Image fixe d'une caméra, sur son port web, en HTTP (comme le cadrage,
/// `mjpeg.rs`). Hikvision : l'image du flux principal, comme `mjpeg.rs` la
/// demande quand `httpPreview` manque. Axis : l'image fixe VAPIX, une
/// requête, plutôt qu'un flux MJPEG ouvert pour une image.
fn camera_url(cam: &CameraAddr, api: Api) -> String {
    let host = if cam.port == 80 { cam.ip.to_string() } else { format!("{}:{}", cam.ip, cam.port) };
    let path = match api {
        Api::Isapi => "/ISAPI/Streaming/channels/101/picture",
        Api::Vapix => "/axis-cgi/jpg/image.cgi",
    };
    format!("http://{host}{path}")
}

/// Ce qu'on sait d'une caméra le temps d'une ouverture.
#[derive(Default)]
struct CamState {
    /// Son client, créé au premier essai : une connexion, un défi Digest.
    http: Option<Arc<dyn CameraHttp>>,
    guards: Guards,
    /// Un refus d'identifiants : plus jamais d'essai sur cette ouverture.
    refused: bool,
    /// Une requête en cours (une seule à la fois par caméra).
    busy: bool,
    retry_at: Option<Instant>,
}

/// Repli d'un enregistreur ouvert depuis un compte : l'image d'un canal
/// prise sur sa caméra, avec les identifiants du COMPTE (jamais ceux de
/// l'enregistreur), quand il a répondu `deviceError` ou que toutes ses
/// voies ont échoué.
/// Vit autant que l'ouverture : un refus tient jusqu'à la suivante.
pub struct Fallback {
    creds: Credentials,
    access: Arc<dyn CameraAccess>,
    cameras: HashMap<u32, CameraAddr>,
    state: Mutex<HashMap<CameraAddr, CamState>>,
}

/// Essai sur une caméra : parti, caméra occupée par un autre canal, ou à
/// laisser (pause d'une minute, refus).
enum Begin {
    Go(CameraAddr, Arc<dyn CameraHttp>, Guards),
    Busy,
    Wait,
}

impl Fallback {
    pub fn new(creds: Credentials, access: Arc<dyn CameraAccess>, cameras: HashMap<u32, CameraAddr>) -> Self {
        Fallback { creds, access, cameras, state: Mutex::new(HashMap::new()) }
    }

    fn cams(&self) -> std::sync::MutexGuard<'_, HashMap<CameraAddr, CamState>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Langages à essayer sur la caméra du canal, marque inconnue : ISAPI
    /// d'abord. Rien sans caméra connue ou après un refus.
    fn apis(&self, channel: u32) -> Vec<Api> {
        let Some(cam) = self.cameras.get(&channel) else { return Vec::new() };
        if self.cams().get(cam).is_some_and(|s| s.refused) {
            return Vec::new();
        }
        match cam.api {
            Some(api) => vec![api],
            None => vec![Api::Isapi, Api::Vapix],
        }
    }

    fn begin(&self, channel: u32) -> Begin {
        let Some(cam) = self.cameras.get(&channel) else { return Begin::Wait };
        let mut cams = self.cams();
        let s = cams.entry(cam.clone()).or_default();
        if s.refused || s.retry_at.is_some_and(|t| t > Instant::now()) {
            return Begin::Wait;
        }
        if s.busy {
            return Begin::Busy;
        }
        s.busy = true;
        let http = s.http.get_or_insert_with(|| self.access.http()).clone();
        Begin::Go(cam.clone(), http, s.guards.clone())
    }

    fn end(&self, cam: &CameraAddr, r: Option<&Result<Bytes, NvrError>>) {
        if let Some(s) = self.cams().get_mut(cam) {
            s.busy = false;
            match r {
                None => {}
                Some(Ok(_)) => s.retry_at = None,
                Some(Err(NvrError::CameraRefused)) => s.refused = true,
                Some(Err(_)) => s.retry_at = Some(Instant::now() + CAMERA_RETRY),
            }
        }
    }
}

/// Libère la caméra même si l'essai est abandonné (suivi arrêté).
struct Turn {
    fallback: Arc<Fallback>,
    cam: CameraAddr,
    outcome: Option<Result<Bytes, NvrError>>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.fallback.end(&self.cam, self.outcome.as_ref());
    }
}

/// UNE image prise sur la caméra, garde de sous-réseau et anti-verrouillage
/// d'abord (rien ne part s'ils refusent). Un 401 est un refus : noté pour
/// l'anti-verrouillage partagé, et la caméra n'est plus essayée.
async fn camera_picture(fallback: Arc<Fallback>, cam: CameraAddr, api: Api, http: Arc<dyn CameraHttp>, guards: Guards) -> Result<Bytes, NvrError> {
    let mut turn = Turn { fallback: fallback.clone(), cam: cam.clone(), outcome: None };
    let r = if !fallback.access.allowed(cam.ip).await {
        Err(NetError::Unreachable("hors garde de sous-réseau".into()).into())
    } else if !fallback.access.may_try(cam.ip) {
        Err(NvrError::CameraRefused)
    } else {
        match get(http.as_ref(), camera_url(&cam, api), &fallback.creds, &guards).await {
            Ok((status, body)) => proven(&guards, jpeg_of(status, body)),
            Err(NvrError::Auth) => {
                fallback.access.denied(cam.ip);
                Err(NvrError::CameraRefused)
            }
            Err(NvrError::Locked) => Err(NvrError::CameraRefused),
            Err(e) => Err(e),
        }
    };
    turn.outcome = Some(match &r {
        Ok(jpeg) => Ok(jpeg.clone()),
        Err(NvrError::CameraRefused) => Err(NvrError::CameraRefused),
        Err(_) => Err(NvrError::NoPicture),
    });
    r
}

/// Ce que le poste permet vers une caméra : garde de sous-réseau,
/// anti-verrouillage partagé, client HTTP.
#[async_trait]
pub trait CameraAccess: Send + Sync {
    /// Le mot de passe du compte peut-il partir vers `ip` (garde des commandes caméra) ?
    async fn allowed(&self, ip: Ipv4Addr) -> bool;
    /// Assez peu de refus récents sur cette caméra pour un essai.
    fn may_try(&self, ip: Ipv4Addr) -> bool;
    /// La caméra vient de refuser les identifiants.
    fn denied(&self, ip: Ipv4Addr);
    /// Un client neuf, gardé pour une seule caméra.
    fn http(&self) -> Arc<dyn CameraHttp>;
}

/// Ce que la boucle remonte.
#[derive(Debug)]
pub enum Event {
    /// `direct` : image prise sur la caméra, pas sur l'enregistreur.
    Frame { channel: u32, jpeg: Bytes, direct: bool },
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
    /// Repli sur les caméras : `None` pour un enregistreur saisi sans compte.
    pub fallback: Option<&'a Arc<Fallback>>,
    /// Sa marque, et ce qu'elle a appris à l'ouverture.
    pub device: &'a Device,
}

/// Image demandée à une caméra : place du canal dans le suivi, source,
/// départ, issue.
type Asked = (usize, Source, Instant, Result<Bytes, NvrError>);

/// Rafraîchit les images jusqu'à l'annulation (`Ok`), une requête à la fois
/// vers l'enregistreur. Mosaïque (`focus` absent) : les canaux non hors
/// ligne tour à tour, une image toutes les `MOSAIC_GAP`. Agrandi : le seul
/// canal `focus`, toutes les `FOCUS_EVERY`. Un canal sans image attend
/// `NO_PICTURE_RETRY` et passe à la source suivante ; un échec réseau ne
/// touche aucune vignette, il compte pour le disjoncteur, dont la pause
/// suspend tout. Un refus d'authentification arrête tout (`Err`).
///
/// Repli (`target.fallback`) : la caméra du canal vient après les voies de
/// l'enregistreur, une source de plus dans la rotation ; dès le tour suivant
/// si l'enregistreur a répondu `deviceError` (il dit ne pas savoir), ses
/// autres voies essayées ensuite une par `NO_PICTURE_RETRY`, la première qui
/// répond reprenant le canal. Sa requête part à
/// côté (une à la fois par caméra) : une caméra muette ne retarde ni
/// l'enregistreur ni les autres canaux, et ne compte pas pour son
/// disjoncteur. Une caméra qui refuse n'est plus essayée.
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
    // Prochain essai de chaque canal dans ses sources, tant qu'aucune ne lui
    // est connue ; `None` : pas encore essayé.
    let mut cursor: Vec<Option<usize>> = vec![None; list.len()];
    // Source de l'enregistreur qui a marché en dernier ici, ou départ des
    // canaux jamais essayés : un chemin refusé à l'un ne l'est sans doute pas
    // qu'à lui. Jamais une caméra : elle ne vaut que pour son canal.
    let mut hint: Option<Source> = target.sources.lock().unwrap_or_else(|e| e.into_inner()).values().find(|s| !s.is_camera()).copied();
    let mut first_try = 0usize;
    let mut not_before = start;
    // Images demandées aux caméras, en cours ; abandonnées à l'arrêt.
    let mut asked: tokio::task::JoinSet<Asked> = tokio::task::JoinSet::new();
    let mut waiting = vec![false; list.len()];
    // Voies de l'enregistreur ratées d'affilée par canal : la caméra attend
    // qu'elles l'aient toutes été, d'où que parte la rotation. Puis ses
    // langages un par un (`spoken`), avant un nouveau tour de l'enregistreur.
    let mut misses = vec![0usize; list.len()];
    let mut spoken = vec![0usize; list.len()];
    // `deviceError` depuis la dernière image de l'enregistreur : la caméra
    // sans attendre. Canal servi par sa caméra : quand redemander à
    // l'enregistreur (`slow`), une fois par `NO_PICTURE_RETRY`.
    let mut denied = vec![false; list.len()];
    let mut slow: Vec<Instant> = vec![start + NO_PICTURE_RETRY; list.len()];
    let mut announced = false;
    loop {
        let paused = target.guards.breaker.paused_for();
        if let Some(retry_in) = paused
            && !announced
        {
            announced = true;
            on_event(Event::Paused { retry_in });
        }
        announced &= paused.is_some();
        let next = (0..list.len()).filter(|&i| !waiting[i]).min_by_key(|&i| due[i]);
        let wake = match (paused, next) {
            (Some(left), _) => Instant::now() + left,
            (None, Some(i)) => due[i].max(not_before),
            (None, None) => Instant::now() + NO_PICTURE_RETRY,
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            Some(done) = asked.join_next(), if !asked.is_empty() => {
                let Ok((i, source, started, r)) = done else { continue };
                waiting[i] = false;
                let ch = list[i];
                match r {
                    Ok(jpeg) => {
                        target.sources.lock().unwrap_or_else(|e| e.into_inner()).insert(ch.id, source);
                        due[i] = started + period;
                        on_event(Event::Frame { channel: ch.id, jpeg, direct: true });
                    }
                    Err(error) => {
                        target.sources.lock().unwrap_or_else(|e| e.into_inner()).remove(&ch.id);
                        spoken[i] += 1;
                        let apis = target.fallback.map_or(0, |fb| fb.apis(ch.id).len());
                        if apis == 0 || spoken[i].is_multiple_of(apis) {
                            misses[i] = 0;
                        }
                        due[i] = Instant::now() + NO_PICTURE_RETRY;
                        let error = if matches!(error, NvrError::CameraRefused) { error } else { NvrError::NoPicture };
                        on_event(Event::Failed { channel: ch.id, error });
                    }
                }
                continue;
            }
            _ = tokio::time::sleep_until(wake) => {}
        }
        let (None, Some(i)) = (paused, next) else { continue };
        let ch = list[i];
        let recorder = target.device.rotation(ch.kind);
        let apis = target.fallback.map_or_else(Vec::new, |fb| fb.apis(ch.id));
        let known = target.sources.lock().unwrap_or_else(|e| e.into_inner()).get(&ch.id).copied();
        let by_camera = known.is_some_and(|s| s.is_camera());
        // L'enregistreur est redemandé à son rythme lent.
        let owed = (denied[i] || by_camera) && Instant::now() >= slow[i];
        let camera = match known {
            Some(Source { via: Via::Camera(api), .. }) if apis.contains(&api) && !owed => Some(api),
            _ if !apis.is_empty() && !owed && (misses[i] >= recorder.len() || denied[i]) => Some(apis[spoken[i] % apis.len()]),
            _ => None,
        };
        if let (Some(api), Some(fb)) = (camera, target.fallback) {
            match fb.begin(ch.id) {
                Begin::Go(cam, http, guards) => {
                    waiting[i] = true;
                    let started = Instant::now();
                    let source = Source { via: Via::Camera(api), sub: false };
                    let fb = fb.clone();
                    asked.spawn(async move { (i, source, started, camera_picture(fb, cam, api, http, guards).await) });
                }
                // Même caméra qu'un autre canal, déjà en cours : un peu plus tard.
                Begin::Busy => due[i] = Instant::now() + gap,
                // Caméra en pause ou qui a refusé : retour à l'enregistreur, tout de suite.
                Begin::Wait => {
                    target.sources.lock().unwrap_or_else(|e| e.into_inner()).remove(&ch.id);
                    misses[i] = 0;
                    // Après `deviceError` : l'enregistreur à son heure, pas avant.
                    if denied[i] {
                        due[i] = slow[i];
                    }
                }
            }
            continue;
        }
        let known = known.filter(|s| !s.is_camera());
        let k = match (known, cursor[i]) {
            (Some(s), _) => recorder.iter().position(|o| *o == s).unwrap_or(0),
            (None, Some(k)) => k % recorder.len(),
            (None, None) => hint.and_then(|h| recorder.iter().position(|o| *o == h)).unwrap_or(first_try % recorder.len()),
        };
        let source = recorder[k];
        let started = Instant::now();
        not_before = started + gap;
        slow[i] = started + NO_PICTURE_RETRY;
        let r = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            r = target.device.picture(target.http, target.base, target.creds, target.guards, ch.id, source) => r,
        };
        match r {
            Ok(jpeg) => {
                target.sources.lock().unwrap_or_else(|e| e.into_inner()).insert(ch.id, source);
                hint = Some(source);
                misses[i] = 0;
                denied[i] = false;
                due[i] = started + period;
                on_event(Event::Frame { channel: ch.id, jpeg, direct: false });
            }
            Err(e @ (NvrError::Auth | NvrError::Locked)) => return Err(e),
            // Disjoncteur ouvert entre-temps : le canal garde son tour.
            Err(NvrError::Paused(_)) => {}
            // Requête préparatoire (URI d'image ONVIF) : l'image au créneau suivant.
            Err(NvrError::Pending) => due[i] = started + gap,
            Err(NvrError::Net(_)) => due[i] = started + period,
            Err(error) => {
                cursor[i] = Some(k + 1);
                misses[i] += 1;
                denied[i] |= matches!(error, NvrError::DeviceError);
                let soon = (denied[i] || by_camera) && !apis.is_empty();
                due[i] = if soon { started + period } else { Instant::now() + NO_PICTURE_RETRY };
                // Image venue de la caméra entre-temps : elle reste affichée.
                if by_camera {
                    continue;
                }
                target.sources.lock().unwrap_or_else(|e| e.into_inner()).remove(&ch.id);
                if hint.is_none() && known.is_none() {
                    first_try = first_try.max(k + 1);
                }
                if hint == Some(source) {
                    hint = None;
                }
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
        logins: Mutex<Vec<Option<String>>>,
    }

    impl Recorder {
        fn new(delay: Duration, reply: impl Fn(&str, Instant) -> Reply + Send + Sync + 'static) -> Arc<Self> {
            Arc::new(Recorder {
                delay,
                reply: Box::new(reply),
                now: AtomicUsize::new(0),
                max: AtomicUsize::new(0),
                urls: Mutex::new(Vec::new()),
                logins: Mutex::new(Vec::new()),
            })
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
        async fn send(&self, req: HttpRequest, creds: Option<&Credentials>) -> Result<HttpResponse, NetError> {
            // Lecture seule : des `GET`, sauf les actions SOAP d'ONVIF (`Get…` en `POST`).
            assert!(req.method == Method::Get || req.url.contains("/onvif/"), "{req:?}");
            let t = Instant::now();
            self.urls.lock().unwrap().push((t, req.url.clone()));
            self.logins.lock().unwrap().push(creds.map(|c| c.login.clone()));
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
        run_full(http, g, None, channels, focus, secs).await
    }

    async fn run_full(
        http: &dyn CameraHttp,
        g: &Guards,
        fallback: Option<&Arc<Fallback>>,
        channels: &[Channel],
        focus: Option<u32>,
        secs: u64,
    ) -> (Result<(), NvrError>, Vec<(Instant, Event)>) {
        run_sources(http, g, fallback, &Mutex::new(HashMap::new()), channels, focus, secs).await
    }

    /// `run_full` sur des sources déjà apprises (même ouverture, autre suivi).
    async fn run_sources(
        http: &dyn CameraHttp,
        g: &Guards,
        fallback: Option<&Arc<Fallback>>,
        sources: &Mutex<HashMap<u32, Source>>,
        channels: &[Channel],
        focus: Option<u32>,
        secs: u64,
    ) -> (Result<(), NvrError>, Vec<(Instant, Event)>) {
        run_device(http, &Device::Hikvision, g, fallback, sources, channels, focus, secs).await
    }

    /// `run_sources` pour un enregistreur d'une marque donnée.
    #[allow(clippy::too_many_arguments)]
    async fn run_device(
        http: &dyn CameraHttp,
        device: &Device,
        g: &Guards,
        fallback: Option<&Arc<Fallback>>,
        sources: &Mutex<HashMap<u32, Source>>,
        channels: &[Channel],
        focus: Option<u32>,
        secs: u64,
    ) -> (Result<(), NvrError>, Vec<(Instant, Event)>) {
        let creds = creds();
        let target = Target { http, base: BASE, creds: &creds, guards: g, sources, fallback, device };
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

    const DEVICE_ERROR: &str = r#"<ResponseStatus xmlns="urn:psialliance-org" version="1.0"><requestURL>/ISAPI/Streaming/channels/202/picture</requestURL><statusCode>3</statusCode><statusString>Device Error</statusString><subStatusCode>deviceError</subStatusCode></ResponseStatus>"#;

    /// Canaux et caméras, variantes de balises comprises (`adminProtocol` des
    /// vieux firmwares, nom d'hôte, adresse vide).
    const CAMERAS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<InputProxyChannelList version="1.0" xmlns="http://www.hikvision.com/ver10/XMLSchema">
<InputProxyChannel version="1.0"><id>1</id><name>A</name><sourceInputPortDescriptor>
<proxyProtocol>HIKVISION</proxyProtocol><addressingFormatType>ipaddress</addressingFormatType><ipAddress>192.0.2.101</ipAddress>
<managePortNo>8000</managePortNo><srcInputPort>1</srcInputPort><userName>admin</userName><streamType>auto</streamType>
</sourceInputPortDescriptor></InputProxyChannel>
<InputProxyChannel version="1.0"><id>2</id><sourceInputPortDescriptor>
<adminProtocol>ONVIF</adminProtocol><ipAddress> 192.0.2.102 </ipAddress><managePortNo>8080</managePortNo>
</sourceInputPortDescriptor></InputProxyChannel>
<InputProxyChannel version="1.0"><id>3</id><sourceInputPortDescriptor>
<proxyProtocol>axis</proxyProtocol><ipAddress>192.0.2.103</ipAddress><managePortNo>80</managePortNo>
</sourceInputPortDescriptor></InputProxyChannel>
<InputProxyChannel version="1.0"><id>4</id><sourceInputPortDescriptor>
<proxyProtocol>HIKVISION</proxyProtocol><addressingFormatType>hostname</addressingFormatType><hostName>cam4.example</hostName>
</sourceInputPortDescriptor></InputProxyChannel>
<InputProxyChannel version="1.0"><id>5</id><sourceInputPortDescriptor>
<proxyProtocol>HIKVISION</proxyProtocol><ipAddress>0.0.0.0</ipAddress>
</sourceInputPortDescriptor></InputProxyChannel>
<InputProxyChannel version="1.0"><id>6</id></InputProxyChannel>
</InputProxyChannelList>"#;

    #[tokio::test]
    async fn listing_reads_the_camera_behind_each_ip_channel() {
        let http = FakeHttp::new()
            .on(Method::Get, "/ISAPI/System/deviceInfo", 200, DEVICE_INFO)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels/status", 404, "")
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 200, CAMERAS)
            .on(Method::Get, "/ISAPI/System/Video/inputs/channels", 404, "");
        let l = list(&http, BASE, &creds(), &guards()).await.unwrap();
        assert_eq!(l.channels.len(), 6);
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        // HIKVISION : `managePortNo` est le port SDK (8000), l'image passe par le port web.
        assert_eq!(l.cameras.get(&1), Some(&CameraAddr { ip: ip("192.0.2.101"), port: 80, api: Some(Api::Isapi) }));
        assert_eq!(l.cameras.get(&2), Some(&CameraAddr { ip: ip("192.0.2.102"), port: 8080, api: None }));
        assert_eq!(l.cameras.get(&3), Some(&CameraAddr { ip: ip("192.0.2.103"), port: 80, api: Some(Api::Vapix) }));
        assert_eq!(l.cameras.len(), 3);
        // Aucune requête de plus, et l'adresse des caméras ne part pas au front.
        assert_eq!(http.requests().len(), 4);
        let json = serde_json::to_string(&l).unwrap();
        assert!(!json.contains("192.0.2.10"), "{json}");
    }

    #[tokio::test]
    async fn device_error_is_an_answer_whatever_the_status() {
        let g = guards();
        let s = Source { via: Via::Streaming, sub: true };
        for status in [200, 400, 403, 500, 503] {
            let http = FakeHttp::new().on(Method::Get, "/ISAPI/", status, DEVICE_ERROR);
            assert!(matches!(picture(&http, BASE, &creds(), &g, 2, s).await, Err(NvrError::DeviceError)), "{status}");
        }
        assert_eq!(g.breaker.paused_for(), None);
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 500, "<html>erreur</html>");
        assert!(matches!(picture(&http, BASE, &creds(), &g, 2, s).await, Err(NvrError::NoPicture)));
    }

    /// Le compte du site : identifiants des caméras, distincts de ceux de l'enregistreur.
    fn account() -> Credentials {
        Credentials { login: "compte".into(), password: Secret::new("y".into()) }
    }

    struct Access {
        http: Arc<Recorder>,
        allowed: bool,
        may: bool,
        denied: Mutex<Vec<Ipv4Addr>>,
    }

    #[async_trait]
    impl CameraAccess for Access {
        async fn allowed(&self, _: Ipv4Addr) -> bool {
            self.allowed
        }
        fn may_try(&self, _: Ipv4Addr) -> bool {
            self.may
        }
        fn denied(&self, ip: Ipv4Addr) {
            self.denied.lock().unwrap().push(ip);
        }
        fn http(&self) -> Arc<dyn CameraHttp> {
            self.http.clone()
        }
    }

    fn access(camera: Arc<Recorder>) -> Access {
        Access { http: camera, allowed: true, may: true, denied: Mutex::new(Vec::new()) }
    }

    fn cam(last: u8) -> CameraAddr {
        CameraAddr { ip: Ipv4Addr::new(192, 0, 2, last), port: 80, api: Some(Api::Isapi) }
    }

    fn fallback(a: Access, cameras: &[(u32, CameraAddr)]) -> (Arc<Fallback>, Arc<Access>) {
        let a = Arc::new(a);
        let fb = Fallback::new(account(), a.clone(), cameras.iter().cloned().collect());
        (Arc::new(fb), a)
    }

    /// Enregistreur dont le canal 2 ne sait pas faire d'image, les autres oui.
    fn recorder_failing_channel_2() -> Arc<Recorder> {
        Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("/channels/2") { Ok((500, DEVICE_ERROR.into())) } else { Ok((200, jpeg())) }
        })
    }

    fn frames(events: &[(Instant, Event)], channel: u32, from_camera: bool) -> usize {
        events.iter().filter(|(_, e)| matches!(e, Event::Frame { channel: c, direct, .. } if *c == channel && *direct == from_camera)).count()
    }

    #[tokio::test(start_paused = true)]
    async fn device_error_sends_the_next_round_to_the_camera() {
        let nvr = recorder_failing_channel_2();
        let camera = Recorder::images(Duration::from_millis(100));
        let (fb, _) = fallback(access(camera.clone()), &[(2, cam(102)), (3, cam(103))]);
        let channels = [ip(1, Some(true)), ip(2, Some(true)), ip(3, Some(true))];
        let (r, events) = run_full(nvr.as_ref(), &guards(), Some(&fb), &channels, None, 400).await;
        assert!(r.is_ok());
        // Un `deviceError`, et la caméra au tour suivant (3 canaux : 3,75 s).
        let nvr2 = nvr.times("/channels/2");
        let cam_urls = camera.all();
        assert!(cam_urls.iter().all(|(_, u)| u == "http://192.0.2.102/ISAPI/Streaming/channels/101/picture"), "{cam_urls:?}");
        assert!(cam_urls[0].0 > nvr2[0] && cam_urls[0].0 - nvr2[0] <= MOSAIC_GAP * 3 + Duration::from_millis(200), "{:?}", cam_urls[0].0 - nvr2[0]);
        // L'enregistreur reste essayé pour ce canal, une voie par minute, toutes à leur tour.
        assert!((6..=8).contains(&nvr2.len()), "{}", nvr2.len());
        assert!(gaps(&nvr2).iter().all(|g| *g >= NO_PICTURE_RETRY), "{:?}", gaps(&nvr2));
        let mut paths: Vec<String> = nvr.all().into_iter().filter(|(_, u)| u.contains("/channels/2")).map(|(_, u)| u).collect();
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), 4, "{paths:?}");
        // L'image vient de la caméra au rythme du tour, une requête à la fois.
        let t: Vec<Instant> = cam_urls.iter().map(|(t, _)| *t).collect();
        assert!(t.len() > 90, "{}", t.len());
        assert!(gaps(&t).iter().all(|g| *g >= MOSAIC_GAP * 3), "{:?}", gaps(&t));
        assert_eq!(camera.max.load(Ordering::SeqCst), 1);
        assert_eq!(frames(&events, 2, true), t.len());
        assert_eq!(frames(&events, 2, false), 0);
        // Les nouveaux `deviceError` ne viennent pas effacer l'image de la caméra.
        let failed: Vec<Instant> = events.iter().filter(|(_, e)| matches!(e, Event::Failed { channel: 2, .. })).map(|(t, _)| *t).collect();
        assert!(failed.iter().all(|f| *f < t[0]), "{failed:?}");
        assert!(frames(&events, 1, false) > 50 && frames(&events, 1, true) == 0);
        // Identifiants du compte vers la caméra, ceux de l'enregistreur vers lui seul.
        assert!(camera.logins.lock().unwrap().iter().all(|l| l.as_deref() == Some("compte")));
        assert!(nvr.logins.lock().unwrap().iter().all(|l| l.as_deref() == Some("admin")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_recorder_path_that_answers_takes_the_channel_back() {
        // Seul le flux secondaire en `Streaming` sait faire l'image du canal 2.
        let nvr = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("/Streaming/channels/202/") || !u.contains("/channels/2") { Ok((200, jpeg())) } else { Ok((500, DEVICE_ERROR.into())) }
        });
        let camera = Recorder::images(Duration::from_millis(100));
        let (fb, _) = fallback(access(camera.clone()), &[(2, cam(102))]);
        let channels = [ip(1, Some(true)), ip(2, Some(true)), ip(3, Some(true))];
        let (_, events) = run_full(nvr.as_ref(), &guards(), Some(&fb), &channels, None, 600).await;
        let back = nvr.times("/Streaming/channels/202/")[0];
        assert!(!camera.all().is_empty());
        assert!(camera.all().iter().all(|(t, _)| *t < back), "caméra encore demandée après la reprise");
        assert!(nvr.times("/Streaming/channels/202/").len() > 50);
        assert!(frames(&events, 2, false) > 50);
    }

    #[tokio::test(start_paused = true)]
    async fn a_channel_served_by_its_camera_still_asks_the_recorder_after_a_view_change() {
        // Agrandi puis retour à la mosaïque : la caméra reste la source
        // apprise, l'enregistreur reste redemandé une fois par minute.
        let nvr = recorder_failing_channel_2();
        let camera = Recorder::images(Duration::from_millis(100));
        let (fb, _) = fallback(access(camera.clone()), &[(2, cam(102))]);
        let sources = Mutex::new(HashMap::new());
        let channels = [ip(1, Some(true)), ip(2, Some(true)), ip(3, Some(true))];
        let _ = run_sources(nvr.as_ref(), &guards(), Some(&fb), &sources, &channels, Some(2), 30).await;
        assert!(sources.lock().unwrap().get(&2).is_some_and(|s| s.is_camera()));
        let before = nvr.count("/channels/2");
        let shown = camera.all().len();
        let (_, events) = run_sources(nvr.as_ref(), &guards(), Some(&fb), &sources, &channels, None, 300).await;
        let again = nvr.times("/channels/2").split_off(before);
        assert!((4..=6).contains(&again.len()), "{again:?}");
        assert!(gaps(&again).iter().all(|g| *g >= NO_PICTURE_RETRY), "{:?}", gaps(&again));
        // Et la caméra garde le rythme du tour, sans image effacée.
        let t: Vec<Instant> = camera.all().into_iter().skip(shown).map(|(t, _)| t).collect();
        assert!(t.len() > 70, "{}", t.len());
        assert!(!events.iter().any(|(_, e)| matches!(e, Event::Failed { channel: 2, .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn other_failures_still_wait_for_the_four_recorder_paths() {
        // 404 sur le canal 3 : pas de `deviceError`, la caméra attend les quatre voies.
        // StreamingProxy refusé partout : le canal 3 commence par `Streaming`,
        // appris des autres canaux, et doit quand même essayer les quatre voies.
        let nvr = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("/channels/3") { Ok((404, vec![])) }
            else if u.contains("StreamingProxy") { Ok((403, vec![])) }
            else { Ok((200, jpeg())) }
        });
        let camera = Recorder::images(Duration::from_millis(100));
        let (fb, _) = fallback(access(camera.clone()), &[(3, cam(103))]);
        let channels = [ip(1, Some(true)), ip(2, Some(true)), ip(3, Some(true))];
        let _ = run_full(nvr.as_ref(), &guards(), Some(&fb), &channels, None, 400).await;
        let first = camera.all()[0].0;
        let mut before: Vec<String> = nvr.all().into_iter().filter(|(t, u)| *t < first && u.contains("/channels/3")).map(|(_, u)| u).collect();
        assert_eq!(before.len(), 4, "{before:?}");
        before.sort();
        before.dedup();
        assert_eq!(before.len(), 4, "{before:?}");
        // Puis l'enregistreur une fois par minute seulement, la caméra au rythme du tour.
        let after: Vec<Instant> = nvr.times("/channels/3").into_iter().filter(|t| *t > first).collect();
        assert!(gaps(&after).iter().all(|g| *g >= NO_PICTURE_RETRY), "{:?}", gaps(&after));
        assert!(camera.all().len() > 30, "{}", camera.all().len());
    }

    #[tokio::test(start_paused = true)]
    async fn a_single_refusal_stops_every_try_on_that_camera() {
        let camera = Recorder::new(Duration::from_millis(100), |_, _| Ok((401, vec![])));
        // Deux canaux sur la même caméra : un seul refus en tout.
        let (fb, a) = fallback(access(camera.clone()), &[(2, cam(102)), (3, cam(102))]);
        let nvr3 = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("/channels/2") || u.contains("/channels/3") { Ok((500, DEVICE_ERROR.into())) } else { Ok((200, jpeg())) }
        });
        let channels = [ip(1, Some(true)), ip(2, Some(true)), ip(3, Some(true))];
        let (r, events) = run_full(nvr3.as_ref(), &guards(), Some(&fb), &channels, None, 1800).await;
        assert!(r.is_ok(), "un refus de caméra n'arrête pas la mosaïque");
        assert_eq!(camera.all().len(), 1);
        assert_eq!(*a.denied.lock().unwrap(), vec![Ipv4Addr::new(192, 0, 2, 102)]);
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Failed { error: NvrError::CameraRefused, .. })));
        // Un autre suivi (agrandi) sur la même ouverture : toujours rien.
        let _ = run_full(nvr3.as_ref(), &guards(), Some(&fb), &channels, Some(2), 600).await;
        assert_eq!(camera.all().len(), 1);
        // L'enregistreur continue d'être essayé pour ces canaux, à son rythme.
        assert!(nvr3.count("/channels/2") > 10);
    }

    #[tokio::test(start_paused = true)]
    async fn a_camera_out_of_reach_is_retried_once_a_minute_and_slows_nobody() {
        let nvr = recorder_failing_channel_2();
        // Ne répond pas : 5 s avant l'échec.
        let camera = Recorder::new(Duration::from_secs(5), |_, _| Err(|| NetError::Timeout));
        let (fb, _) = fallback(access(camera.clone()), &[(2, cam(102))]);
        let channels = [ip(1, Some(true)), ip(2, Some(true)), ip(3, Some(true)), ip(4, Some(true))];
        let g = guards();
        let (r, events) = run_full(nvr.as_ref(), &g, Some(&fb), &channels, None, 900).await;
        assert!(r.is_ok());
        let t: Vec<Instant> = camera.all().iter().map(|(t, _)| *t).collect();
        assert!(!t.is_empty());
        assert!(gaps(&t).iter().all(|g| *g >= Duration::from_secs(60)), "{:?}", gaps(&t));
        // Les autres canaux gardent leur rythme (4 canaux : 5 s), et l'enregistreur n'est pas mis en pause.
        for c in [1, 3, 4] {
            let t = nvr.times(&format!("/channels/{c}01/"));
            assert!(gaps(&t).iter().all(|g| *g <= Duration::from_millis(5300)), "canal {c} : {:?}", gaps(&t));
        }
        assert_eq!(g.breaker.paused_for(), None);
        assert!(!events.iter().any(|(_, e)| matches!(e, Event::Paused { .. })));
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Failed { channel: 2, error: NvrError::NoPicture })));
    }

    #[tokio::test(start_paused = true)]
    async fn a_camera_out_of_reach_waits_a_minute_whichever_channel_asks() {
        // Deux canaux sur la même caméra muette (encodeur multivoie, doublon) :
        // la minute vaut pour la caméra, pas pour le canal.
        let nvr = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("/channels/2") || u.contains("/channels/3") { Ok((500, DEVICE_ERROR.into())) } else { Ok((200, jpeg())) }
        });
        let camera = Recorder::new(Duration::from_millis(200), |_, _| Err(|| NetError::Unreachable("x".into())));
        let (fb, _) = fallback(access(camera.clone()), &[(2, cam(102)), (3, cam(102))]);
        let channels = [ip(1, Some(true)), ip(2, Some(true)), ip(3, Some(true))];
        let _ = run_full(nvr.as_ref(), &guards(), Some(&fb), &channels, None, 1200).await;
        let t: Vec<Instant> = camera.all().iter().map(|(t, _)| *t).collect();
        assert!(t.len() >= 2, "{}", t.len());
        assert!(gaps(&t).iter().all(|g| *g >= CAMERA_RETRY), "{:?}", gaps(&t));
    }

    #[tokio::test(start_paused = true)]
    async fn a_camera_the_guard_refuses_gets_no_request() {
        let nvr = recorder_failing_channel_2();
        let camera = Recorder::images(Duration::from_millis(100));
        let (fb, _) = fallback(Access { allowed: false, ..access(camera.clone()) }, &[(2, cam(102))]);
        let (_, events) = run_full(nvr.as_ref(), &guards(), Some(&fb), &[ip(1, Some(true)), ip(2, Some(true))], None, 900).await;
        assert!(camera.all().is_empty());
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Failed { channel: 2, .. })));
        assert_eq!(frames(&events, 2, true), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_camera_already_refused_elsewhere_is_not_tried() {
        let nvr = recorder_failing_channel_2();
        let camera = Recorder::images(Duration::from_millis(100));
        let (fb, a) = fallback(Access { may: false, ..access(camera.clone()) }, &[(2, cam(102))]);
        let (_, events) = run_full(nvr.as_ref(), &guards(), Some(&fb), &[ip(1, Some(true)), ip(2, Some(true))], None, 900).await;
        assert!(camera.all().is_empty());
        assert!(a.denied.lock().unwrap().is_empty());
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Failed { channel: 2, error: NvrError::CameraRefused })));
    }

    #[tokio::test(start_paused = true)]
    async fn focus_on_a_camera_channel_is_one_image_a_second_at_most() {
        let nvr = recorder_failing_channel_2();
        let camera = Recorder::images(Duration::from_millis(100));
        let (fb, _) = fallback(access(camera.clone()), &[(2, cam(102))]);
        let (_, events) = run_full(nvr.as_ref(), &guards(), Some(&fb), &[ip(1, Some(true)), ip(2, Some(true))], Some(2), 300).await;
        let t: Vec<Instant> = camera.all().iter().map(|(t, _)| *t).collect();
        assert!(t.len() > 30, "{}", t.len());
        assert!(gaps(&t).iter().all(|g| *g >= FOCUS_EVERY), "{:?}", gaps(&t));
        assert_eq!(nvr.count("/channels/1"), 0);
        assert!(frames(&events, 2, true) > 30);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unknown_brand_gets_isapi_first_then_vapix() {
        let nvr = recorder_failing_channel_2();
        let camera = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("/axis-cgi/jpg/image.cgi") { Ok((200, jpeg())) } else { Ok((404, vec![])) }
        });
        let onvif = CameraAddr { ip: Ipv4Addr::new(192, 0, 2, 102), port: 8080, api: None };
        let (fb, _) = fallback(access(camera.clone()), &[(2, onvif)]);
        let (_, events) = run_full(nvr.as_ref(), &guards(), Some(&fb), &[ip(1, Some(true)), ip(2, Some(true))], None, 600).await;
        let urls: Vec<String> = camera.all().into_iter().map(|(_, u)| u).collect();
        assert_eq!(urls[0], "http://192.0.2.102:8080/ISAPI/Streaming/channels/101/picture");
        assert_eq!(urls[1], "http://192.0.2.102:8080/axis-cgi/jpg/image.cgi");
        assert!(urls[2..].iter().all(|u| u.ends_with("/axis-cgi/jpg/image.cgi")), "{urls:?}");
        assert!(frames(&events, 2, true) > 10);
    }

    // ---- Marques : détection et mosaïque ---------------------------------

    const DAHUA_SYSTEM: &str = "deviceType=DHI-NVR4216-4KS2\r\nserialNumber=FAKE1\r\n";
    const DAHUA_TITLES: &str = "table.ChannelTitle[0].Name=A\r\ntable.ChannelTitle[1].Name=B\r\n";
    const UNIVIEW_INFO: &str = r#"{"Response":{"ResponseCode":0,"Data":{"DeviceName":"N","DeviceModel":"NVR302-16S","FirmwareVersion":"B1","DeviceType":1}}}"#;
    const UNIVIEW_CHANNELS: &str = r#"{"Response":{"ResponseCode":0,"Data":{"Nums":1,"DetailInfos":[{"ID":1,"Name":"A","Status":1}]}}}"#;

    /// Un Dahua : 404 sur tout ce qui n'est pas à lui (identifiants acceptés).
    fn dahua() -> FakeHttp {
        FakeHttp::new()
            .on(Method::Get, "/cgi-bin/magicBox.cgi?action=getSystemInfo", 200, DAHUA_SYSTEM)
            .on(Method::Get, "/cgi-bin/magicBox.cgi?action=getSoftwareVersion", 200, "version=4.0\r\n")
            .on(Method::Get, "/cgi-bin/configManager.cgi", 200, DAHUA_TITLES)
            .on(Method::Get, "/cgi-bin/snapshot.cgi", 200, jpeg())
            .on(Method::Get, "/", 404, "")
            .on(Method::Post, "/", 404, "")
    }

    fn paths(http: &FakeHttp) -> Vec<String> {
        http.requests().into_iter().map(|r| r.url.trim_start_matches(BASE).to_string()).collect()
    }

    #[tokio::test]
    async fn detection_tries_hikvision_then_dahua_one_request_each() {
        let http = dahua();
        let o = open(&http, BASE, &creds(), &guards(), None).await.unwrap();
        assert_eq!((o.listing.brand, o.device.brand()), (Brand::Dahua, Brand::Dahua));
        assert_eq!(o.listing.channels.len(), 2);
        assert_eq!(
            paths(&http),
            [
                "/ISAPI/System/deviceInfo",
                "/cgi-bin/magicBox.cgi?action=getSystemInfo",
                "/cgi-bin/magicBox.cgi?action=getSoftwareVersion",
                "/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle",
            ]
        );
    }

    #[tokio::test]
    async fn a_remembered_brand_is_asked_first_and_a_stale_one_falls_back() {
        let http = dahua();
        let o = open(&http, BASE, &creds(), &guards(), Some(Brand::Dahua)).await.unwrap();
        assert_eq!(o.listing.brand, Brand::Dahua);
        assert!(!paths(&http).iter().any(|p| p.starts_with("/ISAPI")));
        assert_eq!(http.requests().len(), 3);
        // Marque rangée périmée (appareil remplacé) : elle d'abord, puis l'ordre habituel sans elle.
        let http = dahua();
        let o = open(&http, BASE, &creds(), &guards(), Some(Brand::Uniview)).await.unwrap();
        assert_eq!(o.listing.brand, Brand::Dahua);
        assert_eq!(paths(&http)[..3], ["/LAPI/V1.0/System/DeviceInfo", "/ISAPI/System/deviceInfo", "/cgi-bin/magicBox.cgi?action=getSystemInfo"]);
    }

    #[tokio::test]
    async fn uniview_then_onvif_come_last() {
        let http = FakeHttp::new()
            .on(Method::Get, "/LAPI/V1.0/System/DeviceInfo", 200, UNIVIEW_INFO)
            .on(Method::Get, "/LAPI/V1.0/Channels/System/ChannelDetailInfos", 200, UNIVIEW_CHANNELS)
            .on(Method::Get, "/", 404, "");
        let o = open(&http, BASE, &creds(), &guards(), None).await.unwrap();
        assert_eq!(o.listing.brand, Brand::Uniview);
        assert_eq!(paths(&http).len(), 4);
        // Rien de reconnu : une requête par marque, ONVIF compris, et rien d'autre.
        let http = FakeHttp::new().on(Method::Get, "/", 404, "").on(Method::Post, "/", 404, "");
        assert!(matches!(open(&http, BASE, &creds(), &guards(), None).await, Err(NvrError::NotARecorder)));
        assert_eq!(
            paths(&http),
            ["/ISAPI/System/deviceInfo", "/cgi-bin/magicBox.cgi?action=getSystemInfo", "/LAPI/V1.0/System/DeviceInfo", "/onvif/device_service"]
        );
    }

    #[tokio::test]
    async fn a_refusal_during_detection_stops_before_the_next_brand() {
        // Le premier essai refusé : rien d'autre.
        let http = FakeHttp::new().on(Method::Get, "/", 401, "").on(Method::Post, "/", 401, "");
        assert!(matches!(open(&http, BASE, &creds(), &guards(), None).await, Err(NvrError::Auth)));
        assert_eq!(http.requests().len(), 1);
        // Refus à la deuxième marque : pas de troisième.
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 404, "").on(Method::Get, "/", 401, "").on(Method::Post, "/", 401, "");
        assert!(matches!(open(&http, BASE, &creds(), &guards(), None).await, Err(NvrError::Auth)));
        assert_eq!(paths(&http), ["/ISAPI/System/deviceInfo", "/cgi-bin/magicBox.cgi?action=getSystemInfo"]);
    }

    #[tokio::test]
    async fn refusals_add_up_across_detections_even_when_another_brand_answered_first() {
        // Les sondes des autres marques (404) ne prouvent pas le mot de passe :
        // elles ne remettent pas le compte des refus à zéro.
        let g = guards();
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 404, "").on(Method::Get, "/", 401, "");
        assert!(matches!(open(&http, BASE, &creds(), &g, None).await, Err(NvrError::Auth)));
        assert!(matches!(open(&http, BASE, &creds(), &g, None).await, Err(NvrError::Auth)));
        assert!(matches!(open(&http, BASE, &creds(), &g, None).await, Err(NvrError::Locked)));
        assert_eq!(http.requests().iter().filter(|r| r.url.contains("/cgi-bin/")).count(), MAX_AUTH_FAILURES as usize);
        // Une page quelconque (200 sans authentification) ne les remet pas à zéro non plus.
        let g = guards();
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 200, "<html>accueil</html>").on(Method::Get, "/", 401, "");
        let _ = open(&http, BASE, &creds(), &g, None).await;
        let _ = open(&http, BASE, &creds(), &g, None).await;
        assert!(matches!(open(&http, BASE, &creds(), &g, None).await, Err(NvrError::Locked)));
    }

    #[tokio::test]
    async fn forbidden_wins_over_not_recognised_and_a_silent_recorder_stops_detection() {
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 403, "").on(Method::Get, "/", 404, "").on(Method::Post, "/", 404, "");
        assert!(matches!(open(&http, BASE, &creds(), &guards(), None).await, Err(NvrError::Net(NetError::Status(403)))));
        assert_eq!(http.requests().len(), 4);
        let http = FakeHttp::new();
        assert!(matches!(open(&http, BASE, &creds(), &guards(), None).await, Err(NvrError::Net(_))));
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn hikvision_keeps_its_listing_and_cameras() {
        let http = FakeHttp::new()
            .on(Method::Get, "/ISAPI/System/deviceInfo", 200, DEVICE_INFO)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels/status", 200, STATUS)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 200, CHANNELS)
            .on(Method::Get, "/ISAPI/System/Video/inputs/channels", 403, "");
        let o = open(&http, BASE, &creds(), &guards(), None).await.unwrap();
        assert_eq!(o.device.brand(), Brand::Hikvision);
        assert_eq!(o.listing.cameras.len(), 1);
        assert_eq!(http.requests().len(), 4);
    }

    /// Mosaïque d'une marque : mêmes cadences que Hikvision, une requête à la fois.
    async fn mosaic_of(device: Device, http: Arc<Recorder>) -> Vec<(Instant, String)> {
        let channels: Vec<Channel> = (1..=16).map(|i| ip(i, Some(true))).collect();
        let (r, events) = run_device(http.as_ref(), &device, &guards(), None, &Mutex::new(HashMap::new()), &channels, None, 59).await;
        assert!(r.is_ok());
        assert_eq!(http.max.load(Ordering::SeqCst), 1);
        let all: Vec<Instant> = http.all().iter().map(|(t, _)| *t).collect();
        assert!(gaps(&all).iter().all(|g| *g >= MOSAIC_GAP), "{:?}", gaps(&all));
        assert!(all.len() <= 48, "{}", all.len());
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Frame { direct: false, .. })));
        http.all()
    }

    #[tokio::test(start_paused = true)]
    async fn a_dahua_mosaic_has_the_same_pace_one_snapshot_url_per_channel() {
        let urls = mosaic_of(Device::Dahua, Recorder::images(Duration::from_millis(300))).await;
        assert_eq!(urls.len(), 48);
        assert_eq!(urls[0].1, "http://192.0.2.40/cgi-bin/snapshot.cgi?channel=1");
        assert_eq!(urls[15].1, "http://192.0.2.40/cgi-bin/snapshot.cgi?channel=16");
    }

    #[tokio::test(start_paused = true)]
    async fn a_uniview_mosaic_tries_the_sub_stream_after_the_main_one() {
        let http = Recorder::new(Duration::from_millis(100), |u, _| {
            if u.contains("/Channels/2/Media/Video/Streams/0/") { Ok((500, vec![])) } else { Ok((200, jpeg())) }
        });
        mosaic_of(Device::Uniview, http.clone()).await;
        // Le flux secondaire une minute après l'échec du principal, puis gardé.
        let (_, events) = run_device(http.as_ref(), &Device::Uniview, &guards(), None, &Mutex::new(HashMap::new()), &[ip(1, Some(true)), ip(2, Some(true))], None, 200).await;
        let ch2: Vec<String> = http.all().into_iter().filter(|(_, u)| u.contains("/Channels/2/")).map(|(_, u)| u.trim_start_matches(BASE).to_string()).collect();
        assert_eq!(ch2[1..3], ["/LAPI/V1.0/Channels/2/Media/Video/Streams/0/Snapshot", "/LAPI/V1.0/Channels/2/Media/Video/Streams/1/Snapshot"]);
        assert!(ch2[3..].iter().all(|u| u.contains("/Streams/1/")), "{ch2:?}");
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Frame { channel: 2, .. })));
    }

    #[tokio::test(start_paused = true)]
    async fn an_onvif_mosaic_asks_each_uri_in_its_own_slot_then_keeps_the_pace() {
        let uri = r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><MediaUri><Uri>http://192.0.2.40/snap</Uri></MediaUri></s:Body></s:Envelope>"#;
        let http = Recorder::new(Duration::from_millis(100), move |u, _| {
            if u.contains("/onvif/") { Ok((200, uri.as_bytes().to_vec())) } else { Ok((200, jpeg())) }
        });
        let all = mosaic_of(Device::Onvif(onvif::Link::for_test(16)), http.clone()).await;
        // Une URI par canal, une fois, chacune dans un créneau de la mosaïque.
        assert_eq!(all.iter().filter(|(_, u)| u.contains("/onvif/")).count(), 16);
        assert!(all.iter().skip(32).all(|(_, u)| u == "http://192.0.2.40/snap"));
        assert!(all.len() >= 40, "{}", all.len());
    }

    /// Identité acceptée, image d'un canal refusée (401) : un droit qui
    /// manque, pas un mauvais mot de passe. Ni compté, ni redemandé.
    #[tokio::test]
    async fn an_image_refused_right_after_the_password_was_accepted_is_a_missing_right() {
        let http = FakeHttp::new()
            .on(Method::Get, "/ISAPI/System/deviceInfo", 200, DEVICE_INFO)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels/status", 200, STATUS)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 200, CHANNELS)
            .on(Method::Get, "/ISAPI/System/Video/inputs/channels", 403, "")
            .on(Method::Get, "/ISAPI/ContentMgmt/StreamingProxy", 401, "")
            .on(Method::Get, "/ISAPI/Streaming", 401, "");
        let g = guards();
        let refused = |http: &FakeHttp| http.requests().iter().filter(|r| r.url.contains("/picture")).count();
        for _ in 0..4 {
            let o = open(&http, BASE, &creds(), &g, None).await.unwrap();
            let r = o.device.first_picture(&http, BASE, &creds(), &g, &o.listing.channels).await;
            assert!(matches!(r, Err(NvrError::NoPicture)), "{r:?}");
        }
        // Une seule fois sur l'appareil, rien de compté.
        assert_eq!(refused(&http), 1);
        assert_eq!(g.gate.failures(), 0);
        // Une indulgence par preuve : une seconde image refusée sans preuve
        // entre-temps est un refus compté (le mot de passe a pu changer sur
        // l'appareil), sinon tous ses canaux recevraient un 401.
        let main = Source { via: Via::Streaming, sub: false };
        assert!(matches!(picture(&http, BASE, &creds(), &g, 1, main).await, Err(NvrError::NoPicture)));
        assert_eq!(g.gate.failures(), 0);
        let sub = Source { via: Via::Streaming, sub: true };
        assert!(matches!(picture(&http, BASE, &creds(), &g, 1, sub).await, Err(NvrError::Auth)));
        assert_eq!(g.gate.failures(), 1);
    }

    #[tokio::test]
    async fn an_image_refusal_without_accepted_credentials_still_counts() {
        let http = FakeHttp::new().on(Method::Get, "/ISAPI/", 401, "");
        let g = guards();
        let s = Source { via: Via::Proxy, sub: false };
        assert!(matches!(picture(&http, BASE, &creds(), &g, 1, s).await, Err(NvrError::Auth)));
        assert!(matches!(picture(&http, BASE, &creds(), &g, 1, s).await, Err(NvrError::Auth)));
        assert!(matches!(picture(&http, BASE, &creds(), &g, 1, s).await, Err(NvrError::Locked)));
        assert_eq!(http.requests().len(), 2);
    }

    /// En mosaïque : le canal refusé ne coûte qu'une requête par source, les
    /// autres continuent, aucun refus compté.
    #[tokio::test(start_paused = true)]
    async fn a_mosaic_channel_without_the_right_is_asked_once_per_source() {
        let http = Recorder::new(Duration::from_millis(100), |u, _| if u.contains("/Channels/2/") { Ok((401, vec![])) } else { Ok((200, jpeg())) });
        let g = guards();
        g.gate.succeeded();
        let (r, events) = run_device(http.as_ref(), &Device::Uniview, &g, None, &Mutex::new(HashMap::new()), &[ip(1, Some(true)), ip(2, Some(true))], None, 300).await;
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(http.count("/Channels/2/"), 2, "{:?}", http.all());
        assert_eq!(g.gate.failures(), 0);
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Failed { channel: 2, error: NvrError::NoPicture })));
        assert!(events.iter().filter(|(_, e)| matches!(e, Event::Frame { channel: 1, .. })).count() > 50);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dahua_channel_without_image_is_retried_once_a_minute() {
        let http = Recorder::new(Duration::from_millis(100), |u, _| if u.ends_with("channel=2") { Ok((400, vec![])) } else { Ok((200, jpeg())) });
        let (_, events) = run_device(http.as_ref(), &Device::Dahua, &guards(), None, &Mutex::new(HashMap::new()), &[ip(1, Some(true)), ip(2, Some(true))], None, 200).await;
        let t = http.times("channel=2");
        assert_eq!(t.len(), 4, "{t:?}");
        assert!(gaps(&t).iter().all(|g| *g >= NO_PICTURE_RETRY), "{:?}", gaps(&t));
        assert!(events.iter().any(|(_, e)| matches!(e, Event::Failed { channel: 2, error: NvrError::NoPicture })));
    }
}
