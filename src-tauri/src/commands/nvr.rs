//! Mosaïque d'un enregistreur (onglet NVR du Cadrage). Les enregistreurs
//! eux-mêmes sont rangés dans les comptes (`accounts.rs`). Lecture seule :
//! rien ici n'écrit sur un appareil.
//!
//! Pas de garde de sous-réseau comme pour une caméra (`stream::reachable`) :
//! cette garde empêche le mot de passe d'un compte de partir vers une
//! adresse quelconque venue du front. Ici, l'adresse et les identifiants
//! vont ensemble : enregistrés côte à côte, ou saisis ensemble pour une
//! seule ouverture ; et l'enregistreur est souvent joint de loin (VPN).
//!
//! Le repli sur les caméras (`nvr::Fallback`), lui, envoie le mot de passe
//! du COMPTE vers des adresses que donne l'enregistreur : mêmes protections
//! que les commandes caméra (`SiteAccess`). Hikvision seulement.
//!
//! La marque de l'enregistreur se détecte à l'ouverture (`nvr::open`) et se
//! range avec lui : la fois suivante, elle est essayée d'abord.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use lenscout_core::accounts::{AccountBook, AccountError};
use lenscout_core::discovery::arp::ScanInterface;
use lenscout_core::http_client::RecorderHttp;
use lenscout_core::login_test::DenialLog;
use lenscout_core::nvr::{
    self, AuthGate, Brand, Breaker, CameraAccess, Channel, Device, Event, Fallback, Guards, Listing, NvrError, RecorderInfo, Source, Target,
};
use lenscout_core::recorders::parse_address;
use lenscout_core::route::{Routes, SystemRoutes};
use lenscout_core::secret::Secret;
use lenscout_core::transport::{CameraHttp, Credentials, NetError};
use serde::{Deserialize, Serialize};
use tauri::State;
use tauri::ipc::{Channel as IpcChannel, InvokeResponseBody};
use tokio_util::sync::CancellationToken;

use super::discovery::ScanState;
use super::join::JoinState;
use super::login_test::{LOGIN_GUARD, LoginTestState};
use super::stream::{guard_interfaces_now, reachable};

/// Connexion et attente de données : courts, l'enregistreur est sur le LAN
/// ou au bout d'un VPN, pas à l'autre bout du monde.
const HTTP_TIMEOUT: Duration = Duration::from_secs(4);

/// Codes d'une ouverture refusée avant toute requête : `not_found`,
/// `bad_address`, `empty_field`, `internal`.
fn book_code(e: AccountError) -> String {
    match e {
        AccountError::NotFound => "not_found",
        AccountError::BadAddress => "bad_address",
        AccountError::EmptyField => "empty_field",
        _ => "internal",
    }
    .to_string()
}

/// Code d'une erreur d'enregistreur ; jamais son texte (il porterait l'URL).
fn nvr_code(e: &NvrError) -> &'static str {
    match e {
        NvrError::Auth => "auth_failed",
        NvrError::Locked => "auth_locked",
        NvrError::NotARecorder => "not_a_recorder",
        NvrError::NoPicture => "no_picture",
        NvrError::Paused(_) => "paused",
        NvrError::DeviceError => "no_picture",
        NvrError::CameraRefused => "camera_refused",
        // Jamais remonté par la boucle ; une image pas encore là.
        NvrError::Pending => "no_picture",
        NvrError::Net(NetError::InsecureBasic) => "auth_insecure",
        NvrError::Net(NetError::Status(403)) => "forbidden",
        NvrError::Net(NetError::Status(_)) => "not_a_recorder",
        NvrError::Net(_) => "unreachable",
    }
}

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, String> {
    m.lock().map_err(|_| "internal".to_string())
}

/// Enregistreur saisi dans le Cadrage sans être enregistré.
#[derive(Deserialize, Debug)]
pub struct Direct {
    pub address: String,
    #[serde(default)]
    pub https: bool,
    pub login: String,
    pub password: Secret,
}

/// L'enregistreur ouvert : identifiants en mémoire le temps de la visite,
/// marque et canaux lus à l'ouverture, source d'image apprise par canal, et
/// le client HTTP de l'ouverture, gardé pour tous les suivis (une connexion,
/// un défi Digest : voir `RecorderHttp`).
struct Session {
    http: Arc<dyn CameraHttp>,
    device: Device,
    base: String,
    creds: Credentials,
    guards: Guards,
    channels: Vec<Channel>,
    sources: Mutex<HashMap<u32, Source>>,
    /// Repli sur les caméras : seulement pour un enregistreur d'un compte.
    fallback: Option<Arc<Fallback>>,
}

/// Les protections des commandes caméra, pour le repli sur les caméras
/// d'un site, figées à l'ouverture (« Actualiser » les relit) :
/// - garde de sous-réseau de `stream::reachable` : la caméra est sur le
///   réseau d'une interface active, ou routée et entendue au balayage routé
///   du dernier scan ; sinon rien ne part (accès distant à l'enregistreur,
///   caméras sur son réseau PoE interne) ;
/// - anti-verrouillage du test de login (`DenialLog`, `LOGIN_GUARD`),
///   partagé : clé = l'IP, celle d'une caméra dont on ne connaît pas la MAC ;
/// - un client par caméra (`RecorderHttp` : une connexion, une requête à la
///   fois, défi Digest gardé, Basic refusé en clair).
pub(crate) struct SiteAccess {
    ifaces: Vec<ScanInterface>,
    seen_routed: Vec<Ipv4Addr>,
    routes: Arc<dyn Routes>,
    denials: Arc<Mutex<DenialLog>>,
    client: Box<dyn Fn() -> Arc<dyn CameraHttp> + Send + Sync>,
}

impl SiteAccess {
    pub(crate) fn new(
        ifaces: Vec<ScanInterface>,
        seen_routed: Vec<Ipv4Addr>,
        routes: Arc<dyn Routes>,
        denials: Arc<Mutex<DenialLog>>,
        client: impl Fn() -> Arc<dyn CameraHttp> + Send + Sync + 'static,
    ) -> Self {
        SiteAccess { ifaces, seen_routed, routes, denials, client: Box::new(client) }
    }
}

#[async_trait]
impl CameraAccess for SiteAccess {
    async fn allowed(&self, ip: Ipv4Addr) -> bool {
        reachable(&self.ifaces, &self.seen_routed, self.routes.as_ref(), ip).await
    }

    fn may_try(&self, ip: Ipv4Addr) -> bool {
        self.denials.lock().unwrap_or_else(|e| e.into_inner()).allows(&ip.to_string(), std::time::Instant::now(), LOGIN_GUARD)
    }

    fn denied(&self, ip: Ipv4Addr) {
        self.denials.lock().unwrap_or_else(|e| e.into_inner()).record(&ip.to_string(), std::time::Instant::now());
    }

    fn http(&self) -> Arc<dyn CameraHttp> {
        (self.client)()
    }
}

/// Portillons d'authentification (par enregistreur et identifiants) et
/// disjoncteurs (par enregistreur), toute la vie de l'app ; session ouverte,
/// rafraîchissement en cours.
#[derive(Default)]
pub struct NvrState {
    gates: Mutex<HashMap<String, Arc<AuthGate>>>,
    breakers: Mutex<HashMap<String, Arc<Breaker>>>,
    session: Mutex<Option<Arc<Session>>>,
    watch: Mutex<Option<CancellationToken>>,
}

impl NvrState {
    fn guards(&self, base: &str, creds: &Credentials) -> Guards {
        let gate = self.gates.lock().unwrap_or_else(|e| e.into_inner()).entry(nvr::gate_key(base, creds)).or_default().clone();
        let breaker = self.breakers.lock().unwrap_or_else(|e| e.into_inner()).entry(nvr::breaker_key(base)).or_default().clone();
        Guards { gate, breaker }
    }

    /// Arrête le rafraîchissement en cours et rend le jeton du suivant.
    fn replace_watch(&self) -> CancellationToken {
        let token = CancellationToken::new();
        if let Some(old) = self.watch.lock().unwrap_or_else(|e| e.into_inner()).replace(token.clone()) {
            old.cancel();
        }
        token
    }

    fn stop(&self) {
        if let Some(old) = self.watch.lock().unwrap_or_else(|e| e.into_inner()).take() {
            old.cancel();
        }
    }

    /// Arrêt, et les identifiants quittent la mémoire.
    fn close(&self) {
        self.stop();
        self.session.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    fn current(&self) -> Option<Arc<Session>> {
        self.session.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Ouvre l'enregistreur : la session précédente se ferme d'abord, puis
/// marque (`known` essayée d'abord), identité et canaux sont lus (requêtes
/// une à une, arrêt au premier refus). Disjoncteur ouvert : `paused`, sans
/// requête et sans rien fermer (« Actualiser » ne contourne pas la pause).
/// `cameras` : identifiants du compte et accès aux caméras, pour le repli
/// d'un Hikvision ; `None` en saisie directe.
pub(crate) async fn open_with(
    state: &NvrState,
    http: Arc<dyn CameraHttp>,
    base: String,
    creds: Credentials,
    cameras: Option<(Credentials, Arc<dyn CameraAccess>)>,
    known: Option<Brand>,
) -> Result<Listing, String> {
    let guards = state.guards(&base, &creds);
    if guards.breaker.paused_for().is_some() {
        return Err("paused".into());
    }
    state.close();
    let nvr::Opened { listing, device } = nvr::open(http.as_ref(), &base, &creds, &guards, known).await.map_err(|e| nvr_code(&e).to_string())?;
    let fallback = cameras
        .filter(|_| device.brand() == Brand::Hikvision)
        .map(|(account, access)| Arc::new(Fallback::new(account, access, listing.cameras.clone())));
    let session = Session { http, device, base, creds, guards, channels: listing.channels.clone(), sources: Mutex::new(HashMap::new()), fallback };
    *state.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(session));
    Ok(listing)
}

/// Message d'un canal vers le front : 4 octets (n° de canal, gros-boutiste),
/// 1 octet d'origine (0 : l'enregistreur, 1 : la caméra), puis le JPEG.
pub(crate) fn frame_message(channel: u32, direct: bool, jpeg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + jpeg.len());
    out.extend_from_slice(&channel.to_be_bytes());
    out.push(u8::from(direct));
    out.extend_from_slice(jpeg);
    out
}

/// Échec d'un canal vers le front, en JSON.
pub(crate) fn failure_message(channel: u32, e: &NvrError) -> String {
    serde_json::json!({ "channel": channel, "error": nvr_code(e) }).to_string()
}

/// Pause du disjoncteur vers le front, en JSON : secondes restantes,
/// arrondies au-dessus.
pub(crate) fn pause_message(retry_in: Duration) -> String {
    serde_json::json!({ "paused": retry_in.as_millis().div_ceil(1000) as u64 }).to_string()
}

/// Rafraîchit la session ouverte, avec son client, jusqu'à l'arrêt ou au
/// remplacement (`Ok`) ; un refus d'authentification rend son code. `send`
/// rend `Err` quand le webview n'est plus là : tout s'arrête.
pub(crate) async fn watch_with(
    state: &NvrState,
    focus: Option<u32>,
    mut send: impl FnMut(InvokeResponseBody) -> Result<(), ()> + Send,
) -> Result<(), String> {
    let token = state.replace_watch();
    let Some(s) = state.current() else {
        state.stop();
        return Err("not_found".into());
    };
    let target = Target {
        http: s.http.as_ref(),
        base: &s.base,
        creds: &s.creds,
        guards: &s.guards,
        sources: &s.sources,
        fallback: s.fallback.as_ref(),
        device: &s.device,
    };
    let gone = token.clone();
    nvr::watch(&target, &s.channels, focus, token, |e| {
        let msg = match e {
            Event::Frame { channel, jpeg, direct } => InvokeResponseBody::Raw(frame_message(channel, direct, &jpeg)),
            Event::Failed { channel, error } => InvokeResponseBody::Json(failure_message(channel, &error)),
            Event::Paused { retry_in } => InvokeResponseBody::Json(pause_message(retry_in)),
        };
        if send(msg).is_err() {
            gone.cancel();
        }
    })
    .await
    .map_err(|e| nvr_code(&e).to_string())
}

/// Ouvre un enregistreur enregistré (`id`) ou saisi (`direct`) et rend son
/// identité et ses canaux. Codes : ceux de `nvr_code` et de `book_code`.
/// Enregistré : sa marque rangée essayée d'abord, la marque détectée rangée
/// ensuite ; le repli sur les caméras d'un Hikvision, avec les identifiants
/// de son compte (sans eux, compte à ressaisir : pas de repli).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn cmd_nvr_open(
    id: Option<String>,
    direct: Option<Direct>,
    accounts: State<'_, Mutex<AccountBook>>,
    nvr: State<'_, NvrState>,
    scan: State<'_, ScanState>,
    join: State<'_, JoinState>,
    logins: State<'_, LoginTestState>,
) -> Result<Listing, String> {
    let mut cameras = None;
    let mut known = None;
    let (base, creds) = match (&id, direct) {
        (Some(id), _) => {
            let (recorder, creds, account) = {
                let book = lock(&accounts)?;
                let (recorder, creds) = book.recorder(id).map_err(book_code)?;
                (recorder, creds, book.cameras_credentials(id).ok())
            };
            known = recorder.brand;
            if let Some(account) = account {
                let held = join.temp();
                let ifaces = tauri::async_runtime::spawn_blocking(move || guard_interfaces_now(held))
                    .await
                    .map_err(|_| "internal".to_string())?;
                let access = SiteAccess::new(ifaces, scan.seen().routed, Arc::new(SystemRoutes), logins.denial_log(), || {
                    Arc::new(RecorderHttp::new(HTTP_TIMEOUT)) as Arc<dyn CameraHttp>
                });
                cameras = Some((account, Arc::new(access) as Arc<dyn CameraAccess>));
            }
            (recorder.base_url(), creds)
        }
        (None, Some(d)) => {
            if d.login.trim().is_empty() || d.password.expose().is_empty() {
                return Err("empty_field".into());
            }
            let (address, https) = parse_address(&d.address, d.https).map_err(book_code)?;
            let scheme = if https { "https" } else { "http" };
            (format!("{scheme}://{address}"), Credentials { login: d.login.trim().to_string(), password: d.password })
        }
        (None, None) => return Err("not_found".into()),
    };
    let listing = open_with(&nvr, Arc::new(RecorderHttp::new(HTTP_TIMEOUT)), base, creds, cameras, known).await?;
    if let Some(id) = id
        && known != Some(listing.brand)
    {
        // Pas rangée (carnet illisible…) : elle sera redétectée, rien de plus.
        let _ = lock(&accounts)?.set_recorder_brand(&id, listing.brand);
    }
    Ok(listing)
}

/// Résultat de « Tester » : marque, identité, nombre de canaux, et une image
/// (JPEG en base64) ou le code de son échec.
#[derive(Serialize, Debug, PartialEq)]
pub struct Tested {
    pub brand: Brand,
    pub info: RecorderInfo,
    pub channels: usize,
    pub image: Option<String>,
    pub image_error: Option<String>,
}

/// Teste un enregistreur sans l'ouvrir : marque, identité, puis UNE image
/// du premier canal (deux requêtes pour un ONVIF, qui demande d'abord son
/// URI). Mêmes protections que l'ouverture (portillon, disjoncteur, client
/// à une connexion), session ouverte laissée telle quelle. Un refus sur
/// l'image arrête comme un refus à l'identité.
pub(crate) async fn test_with(state: &NvrState, http: Arc<dyn CameraHttp>, base: String, creds: Credentials, known: Option<Brand>) -> Result<Tested, String> {
    let guards = state.guards(&base, &creds);
    if guards.breaker.paused_for().is_some() {
        return Err("paused".into());
    }
    let code = |e: NvrError| nvr_code(&e).to_string();
    let nvr::Opened { listing, device } = nvr::open(http.as_ref(), &base, &creds, &guards, known).await.map_err(code)?;
    let (image, image_error) = match device.first_picture(http.as_ref(), &base, &creds, &guards, &listing.channels).await {
        Ok(jpeg) => {
            use base64::Engine;
            (Some(base64::engine::general_purpose::STANDARD.encode(&jpeg)), None)
        }
        Err(e @ (NvrError::Auth | NvrError::Locked)) => return Err(code(e)),
        Err(e) => (None, Some(code(e))),
    };
    Ok(Tested { brand: listing.brand, info: listing.info, channels: listing.channels.len(), image, image_error })
}

/// « Tester » de la fiche du compte, sur la ligne telle que saisie : sans
/// mot de passe, celui rangé de l'enregistreur `id`. La marque trouvée est
/// rangée si l'adresse n'a pas bougé.
#[tauri::command]
pub async fn cmd_nvr_test(
    id: Option<String>,
    address: String,
    https: bool,
    login: String,
    password: Option<Secret>,
    accounts: State<'_, Mutex<AccountBook>>,
    nvr: State<'_, NvrState>,
) -> Result<Tested, String> {
    let (address, https) = parse_address(&address, https).map_err(book_code)?;
    let login = login.trim().to_string();
    let (password, stored) = {
        let book = lock(&accounts)?;
        let stored = id.as_deref().and_then(|id| book.recorder(id).ok());
        let password = match (password.filter(|p| !p.expose().is_empty()), &stored) {
            (Some(p), _) => p,
            (None, Some((_, c))) => c.password.clone(),
            (None, None) => return Err("empty_field".into()),
        };
        (password, stored.map(|(r, _)| r).filter(|r| r.address == address && r.https == https))
    };
    if login.is_empty() {
        return Err("empty_field".into());
    }
    let scheme = if https { "https" } else { "http" };
    let known = stored.as_ref().and_then(|r| r.brand);
    let tested = test_with(&nvr, Arc::new(RecorderHttp::new(HTTP_TIMEOUT)), format!("{scheme}://{address}"), Credentials { login, password }, known).await?;
    if let Some(r) = stored
        && r.brand != Some(tested.brand)
    {
        let _ = lock(&accounts)?.set_recorder_brand(&r.id, tested.brand);
    }
    Ok(tested)
}

/// Rafraîchit la mosaïque (`focus` absent) ou un canal agrandi, jusqu'à
/// l'arrêt ; ne rend la main qu'à la fin. Images en octets bruts (voir
/// `frame_message`), échecs par canal et pause en JSON.
#[tauri::command]
pub async fn cmd_nvr_watch(focus: Option<u32>, on_frame: IpcChannel<InvokeResponseBody>, nvr: State<'_, NvrState>) -> Result<(), String> {
    watch_with(&nvr, focus, move |m| on_frame.send(m).map_err(|_| ())).await
}

#[tauri::command]
pub fn cmd_nvr_stop(nvr: State<'_, NvrState>) {
    nvr.stop();
}

/// Sortie de l'écran : arrêt, et les identifiants quittent la mémoire.
#[tauri::command]
pub fn cmd_nvr_close(nvr: State<'_, NvrState>) {
    nvr.close();
}

#[cfg(test)]
mod tests {
    use super::*;
    use lenscout_core::discovery::arp::ScanInterface;
    use lenscout_core::login_test::DenialLog;
    use lenscout_core::route::Route;
    use lenscout_core::testing::{FakeHttp, FakeRoutes};
    use lenscout_core::transport::Method;
    use super::super::login_test::LOGIN_GUARD;

    const BASE: &str = "http://192.0.2.40";
    const INFO: &str = "<DeviceInfo><model>DS-9616NI-ST</model></DeviceInfo>";
    const CHANNELS: &str = "<InputProxyChannelList><InputProxyChannel><id>1</id><name>A</name></InputProxyChannel>\
        <InputProxyChannel><id>2</id></InputProxyChannel></InputProxyChannelList>";

    fn creds(pw: &str) -> Credentials {
        Credentials { login: "admin".into(), password: Secret::new(pw.into()) }
    }

    fn recorder() -> FakeHttp {
        FakeHttp::new()
            .on(Method::Get, "/ISAPI/System/deviceInfo", 200, INFO)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels/status", 404, "")
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 200, CHANNELS)
            .on(Method::Get, "/ISAPI/System/Video/", 403, "")
            .on(Method::Get, "/ISAPI/ContentMgmt/StreamingProxy/channels/101/picture", 200, vec![0xFF, 0xD8, 1])
            .on(Method::Get, "/ISAPI/", 404, "")
    }

    #[test]
    fn codes_are_stable_and_never_carry_text() {
        assert_eq!(book_code(AccountError::Io("/home/x".into())), "internal");
        assert_eq!(book_code(AccountError::BadAddress), "bad_address");
        assert_eq!(nvr_code(&NvrError::Auth), "auth_failed");
        assert_eq!(nvr_code(&NvrError::Locked), "auth_locked");
        assert_eq!(nvr_code(&NetError::Unreachable("http://192.0.2.40".into()).into()), "unreachable");
        assert_eq!(nvr_code(&NetError::Status(403).into()), "forbidden");
        assert_eq!(failure_message(3, &NvrError::NoPicture), r#"{"channel":3,"error":"no_picture"}"#);
        assert_eq!(nvr_code(&NvrError::Paused(Duration::from_secs(3))), "paused");
        // L'enregistreur qui ne sait pas : « Image impossible », comme un canal sans image.
        assert_eq!(nvr_code(&NvrError::DeviceError), "no_picture");
        assert_eq!(failure_message(2, &NvrError::CameraRefused), r#"{"channel":2,"error":"camera_refused"}"#);
        // Secondes entières, arrondies au-dessus : jamais « 0 s » tant que la pause dure.
        assert_eq!(pause_message(Duration::from_millis(29_200)), r#"{"paused":30}"#);
    }

    #[test]
    fn frame_messages_carry_the_channel_then_the_origin() {
        assert_eq!(frame_message(258, false, &[0xFF, 0xD8]), vec![0, 0, 1, 2, 0, 0xFF, 0xD8]);
        assert_eq!(frame_message(3, true, &[0xFF, 0xD8]), vec![0, 0, 0, 3, 1, 0xFF, 0xD8]);
    }

    #[tokio::test(start_paused = true)]
    async fn open_then_watch_streams_frames_and_failures() {
        let state = NvrState::default();
        let http = Arc::new(recorder());
        let listing = open_with(&state, http.clone(), BASE.into(), creds("pw"), None, None).await.unwrap();
        assert_eq!(listing.channels.len(), 2);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let seen = sent.clone();
        let state = Arc::new(state);
        let s2 = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(6)).await;
            s2.stop();
        });
        let r = watch_with(&state, None, move |m| {
            seen.lock().unwrap().push(match m {
                InvokeResponseBody::Raw(b) => format!("raw {:?}", &b[..5]),
                InvokeResponseBody::Json(j) => j,
            });
            Ok(())
        })
        .await;
        assert_eq!(r, Ok(()));
        let sent = sent.lock().unwrap().clone();
        assert!(sent.contains(&"raw [0, 0, 0, 1, 0]".to_string()), "{sent:?}");
        assert!(sent.contains(&r#"{"channel":2,"error":"no_picture"}"#.to_string()), "{sent:?}");
        assert!(http.requests().iter().all(|r| r.method == Method::Get));
    }

    #[tokio::test]
    async fn two_refusals_lock_these_credentials_until_others_are_given() {
        let state = NvrState::default();
        let refused = Arc::new(FakeHttp::new().on(Method::Get, "/", 401, ""));
        assert_eq!(open_with(&state, refused.clone(), BASE.into(), creds("bad"), None, None).await, Err("auth_failed".to_string()));
        assert_eq!(open_with(&state, refused.clone(), BASE.into(), creds("bad"), None, None).await, Err("auth_failed".to_string()));
        assert_eq!(open_with(&state, refused.clone(), BASE.into(), creds("bad"), None, None).await, Err("auth_locked".to_string()));
        assert_eq!(refused.requests().len(), 2);
        // Un autre mot de passe : un autre essai.
        assert!(open_with(&state, Arc::new(recorder()), BASE.into(), creds("good"), None, None).await.is_ok());
        // Un refus ferme la session précédente.
        assert!(state.current().is_some());
        let _ = open_with(&state, refused.clone(), BASE.into(), creds("other"), None, None).await;
        assert!(state.current().is_none());
    }

    #[tokio::test]
    async fn watch_without_an_open_recorder_is_not_found() {
        let state = NvrState::default();
        assert_eq!(watch_with(&state, None, |_| Ok(())).await, Err("not_found".to_string()));
    }

    #[tokio::test]
    async fn a_gone_webview_stops_the_watch() {
        let state = NvrState::default();
        open_with(&state, Arc::new(recorder()), BASE.into(), creds("pw"), None, None).await.unwrap();
        let r = tokio::time::timeout(Duration::from_secs(5), watch_with(&state, Some(1), |_| Err(()))).await;
        assert_eq!(r.unwrap(), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_recorder_pauses_and_refresh_does_not_get_around_it() {
        let state = Arc::new(NvrState::default());
        let up = Arc::new(recorder());
        open_with(&state, up.clone(), BASE.into(), creds("pw"), None, None).await.unwrap();
        // L'enregistreur se tait : on remplace le client de la session par un muet.
        let down = Arc::new(FakeHttp::new());
        state.session.lock().unwrap().as_mut().map(|s| Arc::get_mut(s).map(|s| s.http = down.clone()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let seen = sent.clone();
        let s2 = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            s2.stop();
        });
        watch_with(&state, None, move |m| {
            if let InvokeResponseBody::Json(j) = m {
                seen.lock().unwrap().push(j);
            }
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(down.requests().len(), 2);
        assert_eq!(sent.lock().unwrap().clone(), vec![r#"{"paused":30}"#.to_string()]);
        // « Actualiser » : refusé sans requête, et la session reste ouverte.
        let before = up.requests().len();
        assert_eq!(open_with(&state, up.clone(), BASE.into(), creds("pw"), None, None).await, Err("paused".to_string()));
        assert_eq!(up.requests().len(), before);
        assert!(state.current().is_some());
        // Même avec d'autres identifiants : la pause est celle de l'appareil.
        assert_eq!(open_with(&state, up.clone(), BASE.into(), creds("autre"), None, None).await, Err("paused".to_string()));
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(open_with(&state, up.clone(), BASE.into(), creds("pw"), None, None).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn the_watch_uses_the_client_of_the_open_session() {
        let state = Arc::new(NvrState::default());
        let http = Arc::new(recorder());
        open_with(&state, http.clone(), BASE.into(), creds("pw"), None, None).await.unwrap();
        let s2 = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            s2.stop();
        });
        watch_with(&state, None, |_| Ok(())).await.unwrap();
        assert!(http.requests().iter().any(|r| r.url.ends_with("/picture")));
    }

    const CAM_CHANNELS: &str = "<InputProxyChannelList><InputProxyChannel><id>1</id></InputProxyChannel>\
        <InputProxyChannel><id>2</id><sourceInputPortDescriptor><proxyProtocol>HIKVISION</proxyProtocol>\
        <ipAddress>192.0.2.102</ipAddress><managePortNo>8000</managePortNo></sourceInputPortDescriptor></InputProxyChannel>\
        </InputProxyChannelList>";
    const DEVICE_ERROR: &str = "<ResponseStatus><statusCode>3</statusCode><subStatusCode>deviceError</subStatusCode></ResponseStatus>";

    /// Enregistreur dont le canal 2 ne sait pas faire d'image.
    fn old_recorder() -> FakeHttp {
        FakeHttp::new()
            .on(Method::Get, "/ISAPI/System/deviceInfo", 200, INFO)
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels/status", 404, "")
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 200, CAM_CHANNELS)
            .on(Method::Get, "/ISAPI/System/Video/", 404, "")
            .on(Method::Get, "/ISAPI/ContentMgmt/StreamingProxy/channels/101/picture", 200, vec![0xFF, 0xD8, 1])
            .on(Method::Get, "/ISAPI/", 500, DEVICE_ERROR)
    }

    fn iface() -> ScanInterface {
        ScanInterface { name: "eth0".into(), ip: "192.0.2.10".parse().unwrap(), mask: "255.255.255.0".parse().unwrap() }
    }

    /// Accès aux caméras sur le réseau de `iface`, client de caméra `camera`.
    fn site(camera: Arc<FakeHttp>, denials: Arc<Mutex<DenialLog>>) -> SiteAccess {
        let http: Arc<dyn CameraHttp> = camera;
        SiteAccess::new(vec![iface()], vec![], Arc::new(FakeRoutes::new(Route::Unknown)), denials, move || http.clone())
    }

    fn account() -> Credentials {
        Credentials { login: "compte".into(), password: Secret::new("cam".into()) }
    }

    /// Suit la mosaïque `secs` secondes ; rend les messages (images : leurs 5 premiers octets).
    async fn watch_for(state: &Arc<NvrState>, secs: u64) -> Vec<String> {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let seen = sent.clone();
        let s2 = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            s2.stop();
        });
        watch_with(state, None, move |m| {
            seen.lock().unwrap().push(match m {
                InvokeResponseBody::Raw(b) => format!("raw {:?}", &b[..5]),
                InvokeResponseBody::Json(j) => j,
            });
            Ok(())
        })
        .await
        .unwrap();
        sent.lock().unwrap().clone()
    }

    #[tokio::test(start_paused = true)]
    async fn a_recorder_of_an_account_falls_back_on_the_camera_with_the_account() {
        let state = Arc::new(NvrState::default());
        let nvr = Arc::new(old_recorder());
        let camera = Arc::new(FakeHttp::new().on(Method::Get, "/ISAPI/Streaming/channels/101/picture", 200, vec![0xFF, 0xD8, 2]));
        let access: Arc<dyn CameraAccess> = Arc::new(site(camera.clone(), Default::default()));
        open_with(&state, nvr.clone(), BASE.into(), creds("pw"), Some((account(), access)), None).await.unwrap();
        let sent = watch_for(&state, 400).await;
        // Image de l'enregistreur (0) pour le canal 1, de la caméra (1) pour le canal 2.
        assert!(sent.contains(&"raw [0, 0, 0, 1, 0]".to_string()), "{sent:?}");
        assert!(sent.contains(&"raw [0, 0, 0, 2, 1]".to_string()), "{sent:?}");
        let to_camera = camera.requests();
        assert!(!to_camera.is_empty());
        assert!(to_camera.iter().all(|r| r.url == "http://192.0.2.102/ISAPI/Streaming/channels/101/picture" && r.login.as_deref() == Some("compte")));
        assert!(nvr.requests().iter().all(|r| r.login.as_deref() == Some("admin")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_recorder_typed_without_account_never_falls_back() {
        let state = Arc::new(NvrState::default());
        let nvr = Arc::new(old_recorder());
        open_with(&state, nvr.clone(), BASE.into(), creds("pw"), None, None).await.unwrap();
        assert!(state.current().unwrap().fallback.is_none());
        let sent = watch_for(&state, 400).await;
        assert!(!sent.iter().any(|m| m.starts_with("raw [0, 0, 0, 2")), "{sent:?}");
        assert!(sent.contains(&r#"{"channel":2,"error":"no_picture"}"#.to_string()), "{sent:?}");
        assert!(nvr.requests().iter().all(|r| !r.url.contains("192.0.2.102")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_camera_refusal_holds_until_the_recorder_is_opened_again() {
        let state = Arc::new(NvrState::default());
        let camera = Arc::new(FakeHttp::new().on(Method::Get, "/", 401, ""));
        let denials: Arc<Mutex<DenialLog>> = Default::default();
        let access: Arc<dyn CameraAccess> = Arc::new(site(camera.clone(), denials.clone()));
        open_with(&state, Arc::new(old_recorder()), BASE.into(), creds("pw"), Some((account(), access.clone())), None).await.unwrap();
        let sent = watch_for(&state, 900).await;
        assert!(sent.contains(&r#"{"channel":2,"error":"camera_refused"}"#.to_string()), "{sent:?}");
        assert_eq!(camera.requests().len(), 1);
        let _ = watch_for(&state, 900).await;
        assert_eq!(camera.requests().len(), 1);
        // Nouvelle ouverture : un essai de plus, le dernier que l'anti-verrouillage partagé permet.
        for _ in 0..3 {
            open_with(&state, Arc::new(old_recorder()), BASE.into(), creds("pw"), Some((account(), access.clone())), None).await.unwrap();
            let _ = watch_for(&state, 900).await;
        }
        assert_eq!(camera.requests().len(), 2);
        assert!(!denials.lock().unwrap().allows("192.0.2.102", std::time::Instant::now(), LOGIN_GUARD));
    }

    #[tokio::test]
    async fn site_access_applies_the_camera_subnet_guard() {
        let a = site(Arc::new(FakeHttp::new()), Default::default());
        assert!(a.allowed("192.0.2.102".parse().unwrap()).await);
        // Hors du réseau du poste et pas entendue au balayage routé : rien ne part.
        assert!(!a.allowed("198.51.100.7".parse().unwrap()).await);
        assert!(!a.allowed("10.20.30.40".parse().unwrap()).await);
    }

    #[test]
    fn site_access_shares_the_login_test_denials() {
        let denials: Arc<Mutex<DenialLog>> = Default::default();
        let a = site(Arc::new(FakeHttp::new()), denials.clone());
        let ip = "192.0.2.102".parse().unwrap();
        assert!(a.may_try(ip));
        // Deux refus au test de login (clé : l'IP d'une caméra sans MAC connue).
        denials.lock().unwrap().record("192.0.2.102", std::time::Instant::now());
        a.denied(ip);
        assert!(!a.may_try(ip));
        assert!(a.may_try("192.0.2.103".parse().unwrap()));
    }

    /// Un Dahua de 2 canaux : 404 sur tout ce qui n'est pas à lui.
    fn dahua() -> FakeHttp {
        FakeHttp::new()
            .on(Method::Get, "/cgi-bin/magicBox.cgi?action=getSystemInfo", 200, "deviceType=DHI-NVR4216\r\n")
            .on(Method::Get, "/cgi-bin/magicBox.cgi?action=getSoftwareVersion", 200, "version=4.0\r\n")
            .on(Method::Get, "/cgi-bin/configManager.cgi", 200, "table.ChannelTitle[0].Name=A\r\ntable.ChannelTitle[1].Name=B\r\n")
            .on(Method::Get, "/cgi-bin/snapshot.cgi?channel=1", 200, vec![0xFF, 0xD8, 9])
            .on(Method::Get, "/", 404, "")
            .on(Method::Post, "/", 404, "")
    }

    #[tokio::test]
    async fn another_brand_opens_without_camera_fallback() {
        let state = NvrState::default();
        let access: Arc<dyn CameraAccess> = Arc::new(site(Arc::new(FakeHttp::new()), Default::default()));
        let listing = open_with(&state, Arc::new(dahua()), BASE.into(), creds("pw"), Some((account(), access)), None).await.unwrap();
        assert_eq!(listing.brand, Brand::Dahua);
        let session = state.current().unwrap();
        assert!(session.fallback.is_none());
        assert_eq!(session.device.brand(), Brand::Dahua);
        let json = serde_json::to_value(&listing).unwrap();
        assert_eq!(json["brand"], "dahua");
    }

    #[tokio::test]
    async fn the_known_brand_is_asked_first() {
        let state = NvrState::default();
        let http = Arc::new(dahua());
        open_with(&state, http.clone(), BASE.into(), creds("pw"), None, Some(Brand::Dahua)).await.unwrap();
        assert!(http.requests().iter().all(|r| r.url.contains("/cgi-bin/")));
    }

    #[tokio::test]
    async fn test_gives_brand_identity_and_one_image_in_a_few_requests() {
        let state = NvrState::default();
        let http = Arc::new(dahua());
        let t = test_with(&state, http.clone(), BASE.into(), creds("pw"), None).await.unwrap();
        assert_eq!((t.brand, t.info.model.as_deref(), t.channels), (Brand::Dahua, Some("DHI-NVR4216"), 2));
        assert_eq!(t.image.as_deref(), Some("/9gJ"));
        assert_eq!(t.image_error, None);
        // Sonde Hikvision, trois requêtes d'identité et de canaux, une image.
        assert_eq!(http.requests().len(), 5);
        assert_eq!(http.requests().iter().filter(|r| r.url.contains("snapshot")).count(), 1);
        // Rien d'ouvert pour autant.
        assert!(state.current().is_none());
    }

    #[tokio::test]
    async fn a_test_without_image_still_gives_the_identity() {
        let state = NvrState::default();
        let http = Arc::new(FakeHttp::new().on(Method::Get, "/ISAPI/System/deviceInfo", 200, INFO).on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels/status", 404, "")
            .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 200, CHANNELS).on(Method::Get, "/ISAPI/", 404, ""));
        let t = test_with(&state, http.clone(), BASE.into(), creds("pw"), None).await.unwrap();
        assert_eq!((t.brand, t.image, t.image_error.as_deref()), (Brand::Hikvision, None, Some("no_picture")));
        assert_eq!(http.requests().iter().filter(|r| r.url.ends_with("/picture")).count(), 1);
    }

    #[tokio::test]
    async fn test_and_open_share_the_refusal_count() {
        let state = NvrState::default();
        let refused = Arc::new(FakeHttp::new().on(Method::Get, "/", 401, "").on(Method::Post, "/", 401, ""));
        assert_eq!(test_with(&state, refused.clone(), BASE.into(), creds("bad"), None).await, Err("auth_failed".to_string()));
        assert_eq!(open_with(&state, refused.clone(), BASE.into(), creds("bad"), None, None).await, Err("auth_failed".to_string()));
        assert_eq!(test_with(&state, refused.clone(), BASE.into(), creds("bad"), None).await, Err("auth_locked".to_string()));
        assert_eq!(refused.requests().len(), 2);
    }
}
