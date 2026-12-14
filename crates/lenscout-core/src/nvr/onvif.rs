//! Enregistreur d'une autre marque, par ONVIF (SOAP 1.2). NON ESSAYÉ sur
//! du vrai matériel : d'après les spécifications, rien de plus.
//!
//! ONVIF ne lit qu'en `POST` (une enveloppe SOAP par action) ; seules des
//! actions de lecture partent d'ici (`Get…`), jamais un réglage.
//!
//! Sources :
//! - ONVIF Core Specification (v26.06) : §8.3.6 `GetSystemDateAndTime`
//!   (classe d'accès PRE_AUTH : sans authentification, d'où la sonde),
//!   §8.3.1 `GetDeviceInformation` (`Manufacturer`, `Model`,
//!   `FirmwareVersion`), §8.1.2.4 `GetCapabilities` (catégorie `Media`,
//!   `XAddr` du service média), service de l'appareil à
//!   `/onvif/device_service` (point d'entrée fixé par la norme, §5.1.1) ;
//! - même spécification, §5.9.1 et figure 4 : authentification HTTP Digest
//!   d'abord (401) ; un appareil « ancien » qui n'accepte que le
//!   WS-UsernameToken répond HTTP 400 et une faute `ter:NotAuthorized` à une
//!   requête sans identifiants. Ne jamais fournir les deux à la fois ;
//! - ONVIF Media Service Specification (v24.12) : §5.2.2 `GetProfiles`,
//!   §5.16.1 `GetSnapshotUri` (URI stable d'un JPEG, lu en `GET`) ;
//! - WS-Security UsernameToken Profile 1.0 (OASIS) : `PasswordDigest` =
//!   Base64(SHA-1(nonce + created + mot de passe)).
//!
//! Choix prudents :
//! - Digest seul tant que l'appareil ne réclame pas le jeton ; le jeton
//!   ensuite, UNE fois : une faute `NotAuthorized` avec le jeton est un refus
//!   (portillon), sans autre essai ;
//! - `Created` du jeton à l'heure de l'appareil (écart lu par la sonde) : une
//!   horloge décalée ne passe pas pour un mauvais mot de passe ;
//! - adresses rendues par l'appareil (`XAddr`, URI d'image) ramenées sur
//!   l'hôte de l'enregistreur : les identifiants ne partent jamais ailleurs.
//!   Le service média est joint par le port saisi ; l'URI d'image garde son
//!   port (souvent le port web, distinct du port ONVIF) ;
//! - canaux = sources vidéo des profils, dans l'ordre ; flux principal = le
//!   profil de plus grande résolution, secondaire = le plus petit. Pas de nom
//!   de canal ni d'état en ligne : ONVIF n'en donne pas de fiable.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;

use super::{Brand, Channel, ChannelKind, Guards, Listing, NvrError, RecorderInfo, exchange, image, jpeg_of, send, url};
use crate::transport::{CameraHttp, Credentials, HttpRequest, Method, NetError};

pub(super) const DEVICE_SERVICE: &str = "/onvif/device_service";
const DEVICE_NS: &str = "http://www.onvif.org/ver10/device/wsdl";
const MEDIA_NS: &str = "http://www.onvif.org/ver10/media/wsdl";

/// Ce qu'une ouverture ONVIF a appris : service média, façon de
/// s'authentifier, profils par canal, URI d'image déjà demandées.
pub struct Link {
    media: String,
    soap: Soap,
    streams: HashMap<u32, Streams>,
    /// Profil → URI d'image (sur l'hôte de l'enregistreur).
    uris: Mutex<HashMap<String, String>>,
}

#[cfg(test)]
impl Link {
    /// `n` canaux d'un profil chacun, service média sur l'enregistreur de test.
    pub(super) fn for_test(n: u32) -> Self {
        let streams = (1..=n).map(|id| (id, Streams { main: format!("p{id}"), sub: None })).collect();
        Link { media: "http://192.0.2.40/onvif/Media".into(), soap: Soap::default(), streams, uris: Mutex::new(HashMap::new()) }
    }
}

/// Profils d'un canal : principal, et secondaire s'il en a un autre.
#[derive(Debug, PartialEq)]
struct Streams {
    main: String,
    sub: Option<String>,
}

#[derive(Default)]
struct Soap {
    /// Secondes à ajouter à notre horloge pour avoir celle de l'appareil.
    offset: i64,
    /// L'appareil réclame le WS-UsernameToken (il n'a pas demandé de Digest).
    token: AtomicBool,
}

// ---- XML (préfixes d'espace de noms quelconques) ----------------------------

/// Éléments de nom local `name` : (attributs, contenu). Pas d'imbrication
/// d'éléments de même nom dans ce qu'on lit.
fn elements<'a>(xml: &'a str, name: &str) -> Vec<(&'a str, &'a str)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(i) = xml[pos..].find('<') {
        let start = pos + i + 1;
        let rest = &xml[start..];
        let qlen = rest.find(|c: char| c.is_whitespace() || c == '>' || c == '/').unwrap_or(rest.len());
        let qname = &rest[..qlen];
        if qname.is_empty() || qname.rsplit(':').next() != Some(name) {
            pos = start;
            continue;
        }
        let Some(gt) = rest.find('>') else { break };
        let attrs = &rest[qlen..gt];
        if let Some(attrs) = attrs.strip_suffix('/') {
            out.push((attrs, ""));
            pos = start + gt + 1;
            continue;
        }
        let close = format!("</{qname}>");
        let inner = start + gt + 1;
        let Some(j) = xml[inner..].find(&close) else { break };
        out.push((attrs, &xml[inner..inner + j]));
        pos = inner + j + close.len();
    }
    out
}

fn first<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    elements(xml, name).first().map(|(_, inner)| *inner)
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

fn text(xml: &str, name: &str) -> Option<String> {
    first(xml, name).map(|t| unescape(t.trim())).filter(|t| !t.is_empty())
}

fn attr(attrs: &str, name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let key = format!("{name}={quote}");
        if let Some(i) = attrs.find(&key).filter(|&i| i == 0 || attrs[..i].ends_with(char::is_whitespace)) {
            let rest = &attrs[i + key.len()..];
            return rest.find(quote).map(|j| unescape(&rest[..j]));
        }
    }
    None
}

// ---- Heure (UTC, sans dépendance) ---------------------------------------------

/// Jours depuis le 1970-01-01 (algorithme de H. Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `2026-12-14T07:00:00Z`.
fn utc(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", t / 3600, t % 3600 / 60, t % 60)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// `UTCDateTime` d'une réponse `GetSystemDateAndTime`, en secondes Unix.
fn device_time(xml: &str) -> Option<i64> {
    let utc = first(xml, "UTCDateTime")?;
    let (date, time) = (first(utc, "Date")?, first(utc, "Time")?);
    let n = |x: &str, k: &str| text(x, k)?.parse::<i64>().ok();
    let days = days_from_civil(n(date, "Year")?, n(date, "Month")?, n(date, "Day")?);
    Some(days * 86_400 + n(time, "Hour")? * 3600 + n(time, "Minute")? * 60 + n(time, "Second")?)
}

// ---- SOAP --------------------------------------------------------------------

/// En-tête WS-Security : `PasswordDigest` = Base64(SHA-1(nonce + created + mot de passe)).
fn security(creds: &Credentials, created: &str, nonce: &[u8]) -> String {
    use base64::Engine;
    use sha1::{Digest, Sha1};
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut h = Sha1::new();
    h.update(nonce);
    h.update(created.as_bytes());
    h.update(creds.password.expose().as_bytes());
    format!(
        concat!(
            r#"<Security s:mustUnderstand="1" xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">"#,
            "<UsernameToken><Username>{}</Username>",
            r#"<Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{}</Password>"#,
            r#"<Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-soap-message-security-1.0#Base64Binary">{}</Nonce>"#,
            r#"<Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">{}</Created>"#,
            "</UsernameToken></Security>"
        ),
        escape(&creds.login),
        b64.encode(h.finalize()),
        b64.encode(nonce),
        created
    )
}

fn envelope(body: &str, header: Option<&str>) -> String {
    let header = header.map(|h| format!("<s:Header>{h}</s:Header>")).unwrap_or_default();
    format!(r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">{header}<s:Body>{body}</s:Body></s:Envelope>"#)
}

fn request(endpoint: &str, ns: &str, action: &str, body: &str, header: Option<&str>) -> HttpRequest {
    HttpRequest {
        method: Method::Post,
        url: endpoint.to_string(),
        body: Some(envelope(body, header).into_bytes()),
        content_type: Some(format!(r#"application/soap+xml; charset=utf-8; action="{ns}/{action}""#)),
    }
}

/// Faute SOAP de refus (`ter:NotAuthorized`, raison « Sender not Authorized »).
fn not_authorized(xml: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    lower.contains("fault") && (lower.contains("notauthorized") || lower.contains("not authorized"))
}

/// Réponse d'une action authentifiée ; `None` : l'appareil répond, mais pas
/// par un 200 SOAP (action inconnue, faute). Un refus avec le jeton (ou sans
/// rien réclamer d'autre) compte au portillon et arrête l'appelant.
///
/// Beaucoup d'appareils rendent identité et capacités sans authentification :
/// un 200 ne prouve les identifiants (portillon remis à zéro) que si
/// l'appareil les a exigés dans cet échange, par un défi Digest ou par une
/// faute de refus avant le jeton.
#[allow(clippy::too_many_arguments)]
async fn call(
    http: &dyn CameraHttp,
    soap: &Soap,
    endpoint: &str,
    ns: &str,
    action: &str,
    body: &str,
    creds: &Credentials,
    guards: &Guards,
) -> Result<Option<String>, NvrError> {
    let mut demanded = false;
    loop {
        let token = soap.token.load(Ordering::SeqCst);
        let header = token.then(|| security(creds, &utc(now() + soap.offset), &rand::random::<[u8; 16]>()));
        let answer = exchange(http, request(endpoint, ns, action, body, header.as_deref()), creds, guards, false).await?;
        let xml = String::from_utf8_lossy(&answer.body).into_owned();
        if not_authorized(&xml) {
            if token {
                guards.gate.failed();
                return Err(NvrError::Auth);
            }
            // Pas de défi Digest, une faute de refus : l'appareil veut le jeton.
            soap.token.store(true, Ordering::SeqCst);
            demanded = true;
            continue;
        }
        let answered = answer.status == 200 && xml.contains("Envelope");
        if answered && (answer.challenged || demanded) {
            guards.gate.succeeded();
        }
        return Ok(answered.then_some(xml));
    }
}

/// Une adresse rendue par l'appareil, ramenée sur l'hôte de l'enregistreur
/// (`base`), sans identifiants incrustés. `same_port` : garde son port s'il
/// est annoncé dans le schéma de `base` ; sinon schéma et port de `base`.
/// Jamais de passage de https à http : le Digest partirait en clair.
fn on_recorder(addr: &str, base: &str, same_port: bool) -> Option<String> {
    let mut u = reqwest::Url::parse(addr.trim()).ok()?;
    let b = reqwest::Url::parse(base).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.set_username("").ok()?;
    u.set_password(None).ok()?;
    u.set_host(b.host_str()).ok()?;
    if !same_port || u.scheme() != b.scheme() {
        u.set_scheme(b.scheme()).ok()?;
        u.set_port(b.port()).ok()?;
    }
    Some(u.to_string())
}

/// Canaux d'une réponse `GetProfiles` : une source vidéo par canal, dans
/// l'ordre ; ses profils classés par résolution.
fn streams_of(xml: &str) -> Vec<Streams> {
    let mut sources: Vec<(String, Vec<(String, u64)>)> = Vec::new();
    for (attrs, inner) in elements(xml, "Profiles") {
        let Some(token) = attr(attrs, "token") else { continue };
        let Some(source) = first(inner, "VideoSourceConfiguration").and_then(|v| text(v, "SourceToken")) else { continue };
        let area = first(inner, "VideoEncoderConfiguration")
            .and_then(|v| first(v, "Resolution"))
            .and_then(|r| Some(text(r, "Width")?.parse::<u64>().ok()? * text(r, "Height")?.parse::<u64>().ok()?))
            .unwrap_or(0);
        match sources.iter_mut().find(|(s, _)| *s == source) {
            Some((_, list)) => list.push((token, area)),
            None => sources.push((source, vec![(token, area)])),
        }
    }
    sources
        .into_iter()
        .map(|(_, list)| {
            let main = list.iter().rev().max_by_key(|(_, a)| *a).map(|(t, _)| t.clone()).unwrap_or_default();
            let sub = list.iter().min_by_key(|(_, a)| *a).map(|(t, _)| t.clone()).filter(|t| *t != main);
            Streams { main, sub }
        })
        .collect()
}

/// Identité et canaux, requêtes une à une : l'heure de l'appareil d'abord,
/// sans identifiants (dit si l'appareil parle ONVIF), puis identité, service
/// média et profils. Rien après un refus.
pub(super) async fn list(http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards) -> Result<(Listing, Link), NvrError> {
    let device = url(base, DEVICE_SERVICE);
    let time = request(&device, DEVICE_NS, "GetSystemDateAndTime", &format!(r#"<GetSystemDateAndTime xmlns="{DEVICE_NS}"/>"#), None);
    let (status, body) = send(http, time, creds, guards).await?;
    let xml = String::from_utf8_lossy(&body);
    if status == 403 {
        return Err(NetError::Status(403).into());
    }
    if !xml.contains("Envelope") {
        return Err(NvrError::NotARecorder);
    }
    let offset = if status == 200 { device_time(&xml).map_or(0, |t| t - now()) } else { 0 };
    let soap = Soap { offset, token: AtomicBool::new(false) };

    let info = call(http, &soap, &device, DEVICE_NS, "GetDeviceInformation", &format!(r#"<GetDeviceInformation xmlns="{DEVICE_NS}"/>"#), creds, guards)
        .await?
        .ok_or(NvrError::NotARecorder)?;
    let maker = text(&info, "Manufacturer");
    let model = match (maker, text(&info, "Model")) {
        (Some(m), Some(model)) if !model.to_lowercase().starts_with(&m.to_lowercase()) => Some(format!("{m} {model}")),
        (maker, model) => model.or(maker),
    };
    let info = RecorderInfo { name: None, model, firmware: text(&info, "FirmwareVersion") };

    let caps_body = format!(r#"<GetCapabilities xmlns="{DEVICE_NS}"><Category>Media</Category></GetCapabilities>"#);
    let caps = call(http, &soap, &device, DEVICE_NS, "GetCapabilities", &caps_body, creds, guards).await?.ok_or(NvrError::NotARecorder)?;
    let media = first(&caps, "Media").and_then(|m| text(m, "XAddr")).and_then(|x| on_recorder(&x, base, false)).ok_or(NvrError::NotARecorder)?;

    let profiles = call(http, &soap, &media, MEDIA_NS, "GetProfiles", &format!(r#"<GetProfiles xmlns="{MEDIA_NS}"/>"#), creds, guards)
        .await?
        .ok_or(NvrError::NotARecorder)?;
    let streams: HashMap<u32, Streams> = streams_of(&profiles).into_iter().zip(1..).map(|(s, id)| (id, s)).collect();
    let mut channels: Vec<Channel> = streams.keys().map(|&id| Channel { id, kind: ChannelKind::Ip, name: None, online: None }).collect();
    channels.sort_by_key(|c| c.id);
    let listing = Listing { info, brand: Brand::Onvif, channels, cameras: Default::default() };
    Ok((listing, Link { media, soap, streams, uris: Mutex::new(HashMap::new()) }))
}

/// Image d'un canal par UNE requête : l'URI d'image du profil si on la
/// connaît, sinon sa demande (`GetSnapshotUri`), et `Pending` : l'image
/// viendra au tour suivant. Une image ne prouve les identifiants que si
/// l'appareil les a exigés (défi) : bien des URI d'image sont publiques.
pub(super) async fn picture(link: &Link, http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards, channel: u32, sub: bool) -> Result<Bytes, NvrError> {
    let streams = link.streams.get(&channel).ok_or(NvrError::NoPicture)?;
    let profile = if sub { streams.sub.as_ref().ok_or(NvrError::NoPicture)? } else { &streams.main };
    let known = link.uris.lock().unwrap_or_else(|e| e.into_inner()).get(profile).cloned();
    if let Some(uri) = known {
        let answer = image(http, uri, creds, guards).await?;
        let r = jpeg_of(answer.status, answer.body);
        if r.is_ok() && answer.challenged {
            guards.gate.succeeded();
        }
        return r;
    }
    let body = format!(r#"<GetSnapshotUri xmlns="{MEDIA_NS}"><ProfileToken>{}</ProfileToken></GetSnapshotUri>"#, escape(profile));
    let xml = call(http, &link.soap, &link.media, MEDIA_NS, "GetSnapshotUri", &body, creds, guards).await?.ok_or(NvrError::NoPicture)?;
    let uri = text(&xml, "Uri").and_then(|u| on_recorder(&u, base, true)).ok_or(NvrError::NoPicture)?;
    link.uris.lock().unwrap_or_else(|e| e.into_inner()).insert(profile.clone(), uri);
    Err(NvrError::Pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;
    use crate::testing::FakeHttp;

    const BASE: &str = "http://192.0.2.40:8080";

    fn creds() -> Credentials {
        Credentials { login: "admin".into(), password: Secret::new("S3cr3t".into()) }
    }

    fn soap(body: &str) -> String {
        format!(r#"<?xml version="1.0"?><env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:tt="http://www.onvif.org/ver10/schema"><env:Body>{body}</env:Body></env:Envelope>"#)
    }

    fn time_at(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> String {
        soap(&format!(
            "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:DateTimeType>NTP</tt:DateTimeType>\
             <tt:UTCDateTime><tt:Time><tt:Hour>{h}</tt:Hour><tt:Minute>{mi}</tt:Minute><tt:Second>{s}</tt:Second></tt:Time>\
             <tt:Date><tt:Year>{y}</tt:Year><tt:Month>{mo}</tt:Month><tt:Day>{d}</tt:Day></tt:Date></tt:UTCDateTime>\
             </tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>"
        ))
    }

    fn info() -> String {
        soap("<tds:GetDeviceInformationResponse><tds:Manufacturer>Acme</tds:Manufacturer><tds:Model>NVR-8</tds:Model>\
              <tds:FirmwareVersion>1.2.3</tds:FirmwareVersion><tds:SerialNumber>X</tds:SerialNumber></tds:GetDeviceInformationResponse>")
    }

    fn caps() -> String {
        soap("<tds:GetCapabilitiesResponse><tds:Capabilities><tt:Media><tt:XAddr>http://10.9.9.9:80/onvif/Media</tt:XAddr>\
              </tt:Media></tds:Capabilities></tds:GetCapabilitiesResponse>")
    }

    fn profile(token: &str, source: &str, w: u32, h: u32) -> String {
        format!(
            r#"<trt:Profiles token="{token}" fixed="true"><tt:Name>{token}</tt:Name><tt:VideoSourceConfiguration token="vsc-{source}"><tt:Name>V</tt:Name>
            <tt:SourceToken>{source}</tt:SourceToken><tt:Bounds x="0" y="0" width="1920" height="1080"/></tt:VideoSourceConfiguration>
            <tt:VideoEncoderConfiguration token="e-{token}"><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>{w}</tt:Width><tt:Height>{h}</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles>"#
        )
    }

    fn profiles() -> String {
        soap(&format!(
            "<trt:GetProfilesResponse>{}{}{}{}</trt:GetProfilesResponse>",
            profile("sub1", "src1", 640, 360),
            profile("main1", "src1", 1920, 1080),
            profile("main2", "src2", 2560, 1440),
            profile("main3", "src3", 1280, 720)
        ))
    }

    const NOT_AUTHORIZED: &str = r#"<?xml version="1.0"?><env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:ter="http://www.onvif.org/ver10/error"><env:Body><env:Fault><env:Code><env:Value>env:Sender</env:Value><env:Subcode><env:Value>ter:NotAuthorized</env:Value></env:Subcode></env:Code><env:Reason><env:Text xml:lang="en">Sender not Authorized</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>"#;

    fn device() -> FakeHttp {
        FakeHttp::new()
            .on_body(Method::Post, DEVICE_SERVICE, "GetSystemDateAndTime", 200, time_at(2030, 1, 2, 3, 4, 5))
            .on_body(Method::Post, DEVICE_SERVICE, "GetDeviceInformation", 200, info())
            .on_body(Method::Post, DEVICE_SERVICE, "GetCapabilities", 200, caps())
            .on_body(Method::Post, "/onvif/Media", "GetProfiles", 200, profiles())
            .on_body(
                Method::Post,
                "/onvif/Media",
                "GetSnapshotUri",
                200,
                soap("<trt:GetSnapshotUriResponse><trt:MediaUri><tt:Uri>http://user:pw@10.9.9.9/cgi/snap?ch=1&amp;s=0</tt:Uri></trt:MediaUri></trt:GetSnapshotUriResponse>"),
            )
            .on(Method::Get, "/cgi/snap", 200, vec![0xFF, 0xD8, 7])
    }

    #[test]
    fn utc_dates_round_trip() {
        assert_eq!(utc(1_797_231_600), "2026-12-14T07:00:00Z");
        assert_eq!(utc(951_868_799), "2000-02-29T23:59:59Z");
        assert_eq!(days_from_civil(2030, 1, 2) * 86_400 + 3 * 3600 + 4 * 60 + 5, 1_893_553_445);
        assert_eq!(device_time(&time_at(2030, 1, 2, 3, 4, 5)), Some(1_893_553_445));
    }

    #[test]
    fn password_digest_follows_the_username_token_profile() {
        let s = security(&creds(), "2026-12-14T07:00:00Z", b"0123456789abcdef");
        // Base64(SHA-1(nonce + created + mot de passe)), calculé à part.
        assert!(s.contains(">KM+a21KBaqL1wCVx7Ps5HtL00xY=</Password>"), "{s}");
        assert!(s.contains(">MDEyMzQ1Njc4OWFiY2RlZg==</Nonce>"), "{s}");
        assert!(s.contains("<Username>admin</Username>"));
        assert!(!s.contains("S3cr3t"));
        let odd = Credentials { login: "a<b".into(), password: Secret::new("x".into()) };
        assert!(security(&odd, "t", b"n").contains("<Username>a&lt;b</Username>"));
    }

    #[test]
    fn xml_is_read_whatever_the_prefixes() {
        assert_eq!(text("<a:X>1</a:X><X>2</X>", "X").as_deref(), Some("1"));
        assert_eq!(text("<XAddr>http://h/a?b=1&amp;c=2</XAddr>", "XAddr").as_deref(), Some("http://h/a?b=1&c=2"));
        assert_eq!(elements(r#"<p:Profiles token="t1"/><p:Profiles token='t2'>x</p:Profiles>"#, "Profiles").len(), 2);
        assert_eq!(attr(r#" fixed="true" token="t1""#, "token").as_deref(), Some("t1"));
        assert_eq!(attr(r#" xtoken="no""#, "token"), None);
        assert!(text("<a:Xy>1</a:Xy>", "X").is_none());
    }

    #[test]
    fn device_addresses_are_brought_back_to_the_recorder() {
        assert_eq!(on_recorder("http://10.9.9.9:80/onvif/Media", BASE, false).as_deref(), Some("http://192.0.2.40:8080/onvif/Media"));
        assert_eq!(on_recorder("http://u:p@10.9.9.9:81/snap?a=1", BASE, true).as_deref(), Some("http://192.0.2.40:81/snap?a=1"));
        assert_eq!(on_recorder("http://192.0.2.40/snap", BASE, true).as_deref(), Some("http://192.0.2.40/snap"));
        assert_eq!(on_recorder("rtsp://10.9.9.9/x", BASE, true), None);
        assert_eq!(on_recorder("pas une url", BASE, true), None);
    }

    #[test]
    fn a_picture_never_leaves_https_and_keeps_its_port_only_on_the_same_scheme() {
        const TLS: &str = "https://192.0.2.40:8443";
        // Enregistreur en https, image annoncée en clair : https, port de l'enregistreur.
        assert_eq!(on_recorder("http://10.9.9.9:8080/snap", TLS, true).as_deref(), Some("https://192.0.2.40:8443/snap"));
        assert_eq!(on_recorder("http://10.9.9.9/snap", TLS, true).as_deref(), Some("https://192.0.2.40:8443/snap"));
        // Même schéma : son port.
        assert_eq!(on_recorder("https://10.9.9.9:444/snap", TLS, true).as_deref(), Some("https://192.0.2.40:444/snap"));
        assert_eq!(on_recorder("https://10.9.9.9/snap", TLS, true).as_deref(), Some("https://192.0.2.40/snap"));
        // Enregistreur en clair, image annoncée en https : celui de l'enregistreur.
        assert_eq!(on_recorder("https://10.9.9.9:444/snap", BASE, true).as_deref(), Some("http://192.0.2.40:8080/snap"));
        // Hôte : toujours l'enregistreur, même avec une autorité piégée.
        assert_eq!(on_recorder(r"http://evil.example\@192.0.2.40/snap", TLS, true).as_deref().map(|u| u.starts_with("https://192.0.2.40:8443/")), Some(true));
    }

    /// Identité et capacités sans authentification, profils réservés : aucun
    /// 200 n'a prouvé le mot de passe, les refus s'additionnent.
    #[tokio::test]
    async fn anonymous_answers_prove_nothing_a_challenge_answered_does() {
        let g = Guards::default();
        g.gate.failed();
        list(&device(), BASE, &creds(), &g).await.unwrap();
        assert_eq!(g.gate.failures(), 1);
        list(&device().challenging(), BASE, &creds(), &g).await.unwrap();
        assert_eq!(g.gate.failures(), 0);
        // Images : de même.
        let (_, link) = list(&device(), BASE, &creds(), &g).await.unwrap();
        g.gate.failed();
        let _ = picture(&link, &device(), BASE, &creds(), &g, 1, false).await;
        assert_eq!(&picture(&link, &device(), BASE, &creds(), &g, 1, false).await.unwrap()[..], &[0xFF, 0xD8, 7]);
        assert_eq!(g.gate.failures(), 1);
        assert_eq!(&picture(&link, &device().challenging(), BASE, &creds(), &g, 1, false).await.unwrap()[..], &[0xFF, 0xD8, 7]);
        assert_eq!(g.gate.failures(), 0);
    }

    #[tokio::test]
    async fn the_token_accepted_after_a_refusal_proves_the_password() {
        let http = TokenOnly { inner: device(), seen: Mutex::new(Vec::new()) };
        let g = Guards::default();
        g.gate.failed();
        list(&http, BASE, &creds(), &g).await.unwrap();
        assert_eq!(g.gate.failures(), 0);
    }

    #[test]
    fn one_channel_per_video_source_main_is_the_largest() {
        let s = streams_of(&profiles());
        assert_eq!(
            s,
            vec![
                Streams { main: "main1".into(), sub: Some("sub1".into()) },
                Streams { main: "main2".into(), sub: None },
                Streams { main: "main3".into(), sub: None },
            ]
        );
    }

    #[tokio::test]
    async fn listing_is_four_requests_digest_only() {
        let http = device();
        let (l, link) = list(&http, BASE, &creds(), &Guards::default()).await.unwrap();
        assert_eq!(l.brand, Brand::Onvif);
        assert_eq!(l.info, RecorderInfo { name: None, model: Some("Acme NVR-8".into()), firmware: Some("1.2.3".into()) });
        assert_eq!(l.channels.iter().map(|c| c.id).collect::<Vec<_>>(), [1, 2, 3]);
        assert!(l.channels.iter().all(|c| c.name.is_none() && c.online.is_none()));
        let reqs = http.requests();
        assert_eq!(reqs.len(), 4);
        assert!(reqs.iter().all(|r| r.method == Method::Post));
        assert_eq!(reqs[3].url, "http://192.0.2.40:8080/onvif/Media");
        // Jamais le jeton tant que l'appareil ne le réclame pas, jamais le mot de passe en clair.
        assert!(reqs.iter().all(|r| !String::from_utf8_lossy(&r.body).contains("UsernameToken")));
        assert!(reqs.iter().all(|r| !String::from_utf8_lossy(&r.body).contains("S3cr3t")));
        assert!(!link.soap.token.load(Ordering::SeqCst));
        // L'horloge de l'appareil (2030) est retenue pour un éventuel jeton.
        assert!(link.soap.offset > 3 * 365 * 86_400);
    }

    /// Appareil qui n'accepte que le jeton : sans lui, faute `NotAuthorized`.
    struct TokenOnly {
        inner: FakeHttp,
        seen: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CameraHttp for TokenOnly {
        async fn send(&self, req: HttpRequest, creds: Option<&Credentials>) -> Result<crate::transport::HttpResponse, NetError> {
            let body = String::from_utf8_lossy(req.body.as_deref().unwrap_or_default()).into_owned();
            self.seen.lock().unwrap().push(body.clone());
            if !body.contains("GetSystemDateAndTime") && !body.contains("<UsernameToken>") {
                return Ok(crate::transport::HttpResponse { status: 400, headers: vec![], body: NOT_AUTHORIZED.into() });
            }
            self.inner.send(req, creds).await
        }
        async fn stream(&self, _: HttpRequest, _: Option<&Credentials>) -> Result<(crate::transport::HttpResponse, crate::transport::ByteStream), NetError> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn a_device_that_wants_the_token_gets_it_dated_on_its_clock() {
        let http = TokenOnly { inner: device(), seen: Mutex::new(Vec::new()) };
        let g = Guards::default();
        let (l, link) = list(&http, BASE, &creds(), &g).await.unwrap();
        assert_eq!(l.channels.len(), 3);
        let seen = http.seen.lock().unwrap().clone();
        // Sonde, essai sans jeton (aucun mot de passe présenté), puis le jeton pour tout le reste.
        assert_eq!(seen.len(), 5);
        assert!(!seen[1].contains("UsernameToken"));
        assert!(seen[2..].iter().all(|b| b.contains("<UsernameToken>")));
        assert!(seen[2].contains(r#"<Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">2030-01-02T"#), "{}", seen[2]);
        assert!(link.soap.token.load(Ordering::SeqCst));
        assert!(g.gate.allowed());
        // L'URI d'image aussi se demande avec le jeton.
        assert!(matches!(picture(&link, &http, BASE, &creds(), &g, 1, false).await, Err(NvrError::Pending)));
        assert_eq!(http.seen.lock().unwrap().len(), 6);
    }

    #[tokio::test]
    async fn a_refusal_with_the_token_stops_at_once() {
        let http = FakeHttp::new()
            .on_body(Method::Post, DEVICE_SERVICE, "GetSystemDateAndTime", 200, time_at(2026, 1, 1, 0, 0, 0))
            .on(Method::Post, DEVICE_SERVICE, 400, NOT_AUTHORIZED);
        let g = Guards::default();
        assert!(matches!(list(&http, BASE, &creds(), &g).await, Err(NvrError::Auth)));
        // Sonde, essai sans jeton (aucun mot de passe présenté), essai avec : un seul refus compté.
        assert_eq!(http.requests().len(), 3);
        assert!(g.gate.allowed());
        assert!(matches!(list(&http, BASE, &creds(), &g).await, Err(NvrError::Auth)));
        assert!(matches!(list(&http, BASE, &creds(), &g).await, Err(NvrError::Locked)));
        assert_eq!(http.requests().len(), 6);
    }

    #[tokio::test]
    async fn a_digest_refusal_stops_at_once() {
        let http = FakeHttp::new()
            .on_body(Method::Post, DEVICE_SERVICE, "GetSystemDateAndTime", 200, time_at(2026, 1, 1, 0, 0, 0))
            .on(Method::Post, DEVICE_SERVICE, 401, "");
        let g = Guards::default();
        assert!(matches!(list(&http, BASE, &creds(), &g).await, Err(NvrError::Auth)));
        assert_eq!(http.requests().len(), 2);
    }

    #[tokio::test]
    async fn not_onvif_costs_one_request() {
        for (status, body) in [(404, ""), (200, "<html/>"), (405, "")] {
            let http = FakeHttp::new().on(Method::Post, "/", status, body);
            assert!(matches!(list(&http, BASE, &creds(), &Guards::default()).await, Err(NvrError::NotARecorder)));
            assert_eq!(http.requests().len(), 1);
        }
    }

    #[tokio::test]
    async fn a_picture_asks_its_uri_once_then_one_get_per_image() {
        let http = device();
        let g = Guards::default();
        let (_, link) = list(&http, BASE, &creds(), &g).await.unwrap();
        let before = http.requests().len();
        assert!(matches!(picture(&link, &http, BASE, &creds(), &g, 1, false).await, Err(NvrError::Pending)));
        assert_eq!(&picture(&link, &http, BASE, &creds(), &g, 1, false).await.unwrap()[..], &[0xFF, 0xD8, 7]);
        assert_eq!(&picture(&link, &http, BASE, &creds(), &g, 1, false).await.unwrap()[..], &[0xFF, 0xD8, 7]);
        let reqs = http.requests().split_off(before);
        assert_eq!(reqs.len(), 3);
        assert!(String::from_utf8_lossy(&reqs[0].body).contains("<ProfileToken>main1</ProfileToken>"));
        // L'URI rendue (autre hôte, identifiants incrustés) ramenée sur l'enregistreur.
        assert_eq!(reqs[1].url, "http://192.0.2.40/cgi/snap?ch=1&s=0");
        assert_eq!(reqs[1].method, Method::Get);
        // Pas de flux secondaire, canal inconnu : rien ne part.
        assert!(matches!(picture(&link, &http, BASE, &creds(), &g, 2, true).await, Err(NvrError::NoPicture)));
        assert!(matches!(picture(&link, &http, BASE, &creds(), &g, 9, false).await, Err(NvrError::NoPicture)));
        assert_eq!(http.requests().len(), before + 3);
    }
}
