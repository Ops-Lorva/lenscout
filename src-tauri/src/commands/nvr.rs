//! Enregistreurs (onglet NVR des Comptes) et leur mosaïque (onglet NVR du
//! Cadrage). Lecture seule : rien ici n'écrit sur un appareil.
//!
//! Pas de garde de sous-réseau comme pour une caméra (`stream::reachable`) :
//! cette garde empêche le mot de passe d'un compte de partir vers une
//! adresse quelconque venue du front. Ici, l'adresse et les identifiants
//! vont ensemble : enregistrés côte à côte, ou saisis ensemble pour une
//! seule ouverture ; et l'enregistreur est souvent joint de loin (VPN).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lenscout_core::http_client::ReqwestCameraHttp;
use lenscout_core::nvr::{self, AuthGate, Channel, Event, Listing, NvrError, Source, Target};
use lenscout_core::recorders::{Recorder, RecorderBook, RecorderError, RecorderInput, parse_address};
use lenscout_core::secret::Secret;
use lenscout_core::transport::{CameraHttp, Credentials, NetError};
use serde::{Deserialize, Serialize};
use tauri::State;
use tauri::ipc::{Channel as IpcChannel, InvokeResponseBody};
use tokio_util::sync::CancellationToken;

/// Connexion et attente de données : courts, l'enregistreur est sur le LAN
/// ou au bout d'un VPN, pas à l'autre bout du monde.
const HTTP_TIMEOUT: Duration = Duration::from_secs(4);

/// Codes stables : `not_found`, `empty_field`, `duplicate_name`,
/// `bad_address`, `io`, traduits par le front.
fn code(e: RecorderError) -> String {
    match e {
        RecorderError::NotFound => "not_found",
        RecorderError::EmptyField => "empty_field",
        RecorderError::DuplicateName => "duplicate_name",
        RecorderError::BadAddress => "bad_address",
        RecorderError::Io(_) => "io",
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
        NvrError::Net(NetError::InsecureBasic) => "auth_insecure",
        NvrError::Net(NetError::Status(403)) => "forbidden",
        NvrError::Net(NetError::Status(_)) => "not_a_recorder",
        NvrError::Net(_) => "unreachable",
    }
}

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, String> {
    m.lock().map_err(|_| "internal".to_string())
}

/// Mot de passe montré dans la fiche Modifier : sérialisé pour le front,
/// jamais par `Debug`.
pub struct RevealedPassword(Secret);

impl Serialize for RevealedPassword {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.expose())
    }
}

impl std::fmt::Debug for RevealedPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

/// Champs de la fiche, tels que le front les envoie.
#[derive(Deserialize, Debug)]
pub struct RecorderFields {
    #[serde(default)]
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub https: bool,
    pub login: String,
}

impl RecorderFields {
    fn input(&self) -> RecorderInput<'_> {
        RecorderInput { name: &self.name, address: &self.address, https: self.https, login: &self.login }
    }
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
/// canaux lus à l'ouverture, source d'image apprise par canal.
struct Session {
    base: String,
    creds: Credentials,
    gate: Arc<AuthGate>,
    channels: Vec<Channel>,
    sources: Mutex<HashMap<u32, Source>>,
}

/// Portillons d'authentification (par enregistreur et identifiants, toute
/// la vie de l'app), session ouverte, rafraîchissement en cours.
#[derive(Default)]
pub struct NvrState {
    gates: Mutex<HashMap<String, Arc<AuthGate>>>,
    session: Mutex<Option<Arc<Session>>>,
    watch: Mutex<Option<CancellationToken>>,
}

impl NvrState {
    fn gate(&self, base: &str, creds: &Credentials) -> Arc<AuthGate> {
        let mut gates = self.gates.lock().unwrap_or_else(|e| e.into_inner());
        gates.entry(nvr::gate_key(base, creds)).or_default().clone()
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
/// identité et canaux sont lus (requêtes une à une, arrêt au premier refus).
pub(crate) async fn open_with(state: &NvrState, http: &dyn CameraHttp, base: String, creds: Credentials) -> Result<Listing, String> {
    state.close();
    let gate = state.gate(&base, &creds);
    let listing = nvr::list(http, &base, &creds, &gate).await.map_err(|e| nvr_code(&e).to_string())?;
    let session = Session { base, creds, gate, channels: listing.channels.clone(), sources: Mutex::new(HashMap::new()) };
    *state.session.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(session));
    Ok(listing)
}

/// Message d'un canal vers le front : 4 octets (n° de canal, gros-boutiste)
/// puis le JPEG.
pub(crate) fn frame_message(channel: u32, jpeg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + jpeg.len());
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(jpeg);
    out
}

/// Échec d'un canal vers le front, en JSON.
pub(crate) fn failure_message(channel: u32, e: &NvrError) -> String {
    serde_json::json!({ "channel": channel, "error": nvr_code(e) }).to_string()
}

/// Rafraîchit la session ouverte jusqu'à l'arrêt ou au remplacement (`Ok`) ;
/// un refus d'authentification rend son code. `send` rend `Err` quand le
/// webview n'est plus là : tout s'arrête.
pub(crate) async fn watch_with(
    state: &NvrState,
    http: &dyn CameraHttp,
    focus: Option<u32>,
    mut send: impl FnMut(InvokeResponseBody) -> Result<(), ()> + Send,
) -> Result<(), String> {
    let token = state.replace_watch();
    let Some(s) = state.current() else {
        state.stop();
        return Err("not_found".into());
    };
    let target = Target { http, base: &s.base, creds: &s.creds, gate: &s.gate, sources: &s.sources };
    let gone = token.clone();
    nvr::watch(&target, &s.channels, focus, token, |e| {
        let msg = match e {
            Event::Frame { channel, jpeg } => InvokeResponseBody::Raw(frame_message(channel, &jpeg)),
            Event::Failed { channel, error } => InvokeResponseBody::Json(failure_message(channel, &error)),
        };
        if send(msg).is_err() {
            gone.cancel();
        }
    })
    .await
    .map_err(|e| nvr_code(&e).to_string())
}

#[tauri::command]
pub async fn cmd_recorders_list(state: State<'_, Mutex<RecorderBook>>) -> Result<Vec<Recorder>, String> {
    Ok(lock(&state)?.list())
}

#[tauri::command]
pub async fn cmd_recorder_create(
    fields: RecorderFields,
    password: Secret,
    state: State<'_, Mutex<RecorderBook>>,
) -> Result<Recorder, String> {
    lock(&state)?.create(fields.input(), password).map_err(code)
}

/// `password` absent : celui d'avant reste.
#[tauri::command]
pub async fn cmd_recorder_update(
    id: String,
    fields: RecorderFields,
    password: Option<Secret>,
    state: State<'_, Mutex<RecorderBook>>,
) -> Result<Recorder, String> {
    lock(&state)?.update(&id, fields.input(), password).map_err(code)
}

/// Déchiffre le mot de passe d'UN enregistreur, à l'ouverture de sa fiche.
#[tauri::command]
pub async fn cmd_recorder_password(id: String, state: State<'_, Mutex<RecorderBook>>) -> Result<RevealedPassword, String> {
    lock(&state)?.password(&id).map(RevealedPassword).map_err(code)
}

#[tauri::command]
pub async fn cmd_recorder_remove(id: String, state: State<'_, Mutex<RecorderBook>>) -> Result<(), String> {
    lock(&state)?.remove(&id).map_err(code)
}

/// Ouvre un enregistreur enregistré (`id`) ou saisi (`direct`) et rend son
/// identité et ses canaux. Codes : ceux de `nvr_code` et de `code`.
#[tauri::command]
pub async fn cmd_nvr_open(
    id: Option<String>,
    direct: Option<Direct>,
    book: State<'_, Mutex<RecorderBook>>,
    nvr: State<'_, NvrState>,
) -> Result<Listing, String> {
    let (base, creds) = match (id, direct) {
        (Some(id), _) => {
            let book = lock(&book)?;
            (book.get(&id).map_err(code)?.base_url(), book.credentials(&id).map_err(code)?)
        }
        (None, Some(d)) => {
            if d.login.trim().is_empty() || d.password.expose().is_empty() {
                return Err("empty_field".into());
            }
            let (address, https) = parse_address(&d.address, d.https).map_err(code)?;
            let scheme = if https { "https" } else { "http" };
            (format!("{scheme}://{address}"), Credentials { login: d.login.trim().to_string(), password: d.password })
        }
        (None, None) => return Err("not_found".into()),
    };
    open_with(&nvr, &ReqwestCameraHttp::new(HTTP_TIMEOUT), base, creds).await
}

/// Rafraîchit la mosaïque (`focus` absent) ou un canal agrandi, jusqu'à
/// l'arrêt ; ne rend la main qu'à la fin. Images en octets bruts (voir
/// `frame_message`), échecs par canal en JSON.
#[tauri::command]
pub async fn cmd_nvr_watch(focus: Option<u32>, on_frame: IpcChannel<InvokeResponseBody>, nvr: State<'_, NvrState>) -> Result<(), String> {
    let http = ReqwestCameraHttp::new(HTTP_TIMEOUT);
    watch_with(&nvr, &http, focus, move |m| on_frame.send(m).map_err(|_| ())).await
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
    use lenscout_core::testing::FakeHttp;
    use lenscout_core::transport::Method;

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
        assert_eq!(nvr_code(&NvrError::Auth), "auth_failed");
        assert_eq!(nvr_code(&NvrError::Locked), "auth_locked");
        assert_eq!(nvr_code(&NetError::Unreachable("http://192.0.2.40".into()).into()), "unreachable");
        assert_eq!(nvr_code(&NetError::Status(403).into()), "forbidden");
        assert_eq!(code(RecorderError::Io("/home/x".into())), "io");
        assert_eq!(code(RecorderError::BadAddress), "bad_address");
        assert_eq!(failure_message(3, &NvrError::NoPicture), r#"{"channel":3,"error":"no_picture"}"#);
    }

    #[test]
    fn frame_messages_carry_the_channel_first() {
        assert_eq!(frame_message(258, &[0xFF, 0xD8]), vec![0, 0, 1, 2, 0xFF, 0xD8]);
    }

    #[test]
    fn revealed_password_is_hidden_from_debug() {
        let p = RevealedPassword(Secret::new("S3cr3t-Unique!".into()));
        assert_eq!(format!("{p:?}"), "***");
        assert_eq!(serde_json::to_string(&p).unwrap(), r#""S3cr3t-Unique!""#);
    }

    #[tokio::test(start_paused = true)]
    async fn open_then_watch_streams_frames_and_failures() {
        let state = NvrState::default();
        let http = recorder();
        let listing = open_with(&state, &http, BASE.into(), creds("pw")).await.unwrap();
        assert_eq!(listing.channels.len(), 2);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let seen = sent.clone();
        let state = Arc::new(state);
        let s2 = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(6)).await;
            s2.stop();
        });
        let r = watch_with(&state, &http, None, move |m| {
            seen.lock().unwrap().push(match m {
                InvokeResponseBody::Raw(b) => format!("raw {:?}", &b[..4]),
                InvokeResponseBody::Json(j) => j,
            });
            Ok(())
        })
        .await;
        assert_eq!(r, Ok(()));
        let sent = sent.lock().unwrap().clone();
        assert!(sent.contains(&"raw [0, 0, 0, 1]".to_string()), "{sent:?}");
        assert!(sent.contains(&r#"{"channel":2,"error":"no_picture"}"#.to_string()), "{sent:?}");
        assert!(http.requests().iter().all(|r| r.method == Method::Get));
    }

    #[tokio::test]
    async fn two_refusals_lock_these_credentials_until_others_are_given() {
        let state = NvrState::default();
        let refused = FakeHttp::new().on(Method::Get, "/", 401, "");
        assert_eq!(open_with(&state, &refused, BASE.into(), creds("bad")).await, Err("auth_failed".to_string()));
        assert_eq!(open_with(&state, &refused, BASE.into(), creds("bad")).await, Err("auth_failed".to_string()));
        assert_eq!(open_with(&state, &refused, BASE.into(), creds("bad")).await, Err("auth_locked".to_string()));
        assert_eq!(refused.requests().len(), 2);
        // Un autre mot de passe : un autre essai.
        assert!(open_with(&state, &recorder(), BASE.into(), creds("good")).await.is_ok());
        // Un refus ferme la session précédente.
        assert!(state.current().is_some());
        let _ = open_with(&state, &refused, BASE.into(), creds("other")).await;
        assert!(state.current().is_none());
    }

    #[tokio::test]
    async fn watch_without_an_open_recorder_is_not_found() {
        let state = NvrState::default();
        assert_eq!(watch_with(&state, &FakeHttp::new(), None, |_| Ok(())).await, Err("not_found".to_string()));
    }

    #[tokio::test]
    async fn a_gone_webview_stops_the_watch() {
        let state = NvrState::default();
        let http = recorder();
        open_with(&state, &http, BASE.into(), creds("pw")).await.unwrap();
        let r = tokio::time::timeout(Duration::from_secs(5), watch_with(&state, &http, Some(1), |_| Err(()))).await;
        assert_eq!(r.unwrap(), Ok(()));
    }
}
