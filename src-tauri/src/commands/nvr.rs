//! Mosaïque d'un enregistreur (onglet NVR du Cadrage). Les enregistreurs
//! eux-mêmes sont rangés dans les comptes (`accounts.rs`). Lecture seule :
//! rien ici n'écrit sur un appareil.
//!
//! Pas de garde de sous-réseau comme pour une caméra (`stream::reachable`) :
//! cette garde empêche le mot de passe d'un compte de partir vers une
//! adresse quelconque venue du front. Ici, l'adresse et les identifiants
//! vont ensemble : enregistrés côte à côte, ou saisis ensemble pour une
//! seule ouverture ; et l'enregistreur est souvent joint de loin (VPN).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lenscout_core::http_client::RecorderHttp;
use lenscout_core::nvr::{self, AuthGate, Breaker, Channel, Event, Guards, Listing, NvrError, Source, Target};
use lenscout_core::accounts::{AccountBook, AccountError};
use lenscout_core::recorders::parse_address;
use lenscout_core::secret::Secret;
use lenscout_core::transport::{CameraHttp, Credentials, NetError};
use serde::Deserialize;
use tauri::State;
use tauri::ipc::{Channel as IpcChannel, InvokeResponseBody};
use tokio_util::sync::CancellationToken;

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
/// canaux lus à l'ouverture, source d'image apprise par canal, et le client
/// HTTP de l'ouverture, gardé pour tous les suivis (une connexion, un défi
/// Digest : voir `RecorderHttp`).
struct Session {
    http: Arc<dyn CameraHttp>,
    base: String,
    creds: Credentials,
    guards: Guards,
    channels: Vec<Channel>,
    sources: Mutex<HashMap<u32, Source>>,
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
/// identité et canaux sont lus (requêtes une à une, arrêt au premier refus).
/// Disjoncteur ouvert : `paused`, sans requête et sans rien fermer
/// (« Actualiser » ne contourne pas la pause).
pub(crate) async fn open_with(state: &NvrState, http: Arc<dyn CameraHttp>, base: String, creds: Credentials) -> Result<Listing, String> {
    let guards = state.guards(&base, &creds);
    if guards.breaker.paused_for().is_some() {
        return Err("paused".into());
    }
    state.close();
    let listing = nvr::list(http.as_ref(), &base, &creds, &guards).await.map_err(|e| nvr_code(&e).to_string())?;
    let session = Session { http, base, creds, guards, channels: listing.channels.clone(), sources: Mutex::new(HashMap::new()) };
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
    let target = Target { http: s.http.as_ref(), base: &s.base, creds: &s.creds, guards: &s.guards, sources: &s.sources };
    let gone = token.clone();
    nvr::watch(&target, &s.channels, focus, token, |e| {
        let msg = match e {
            Event::Frame { channel, jpeg } => InvokeResponseBody::Raw(frame_message(channel, &jpeg)),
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
#[tauri::command]
pub async fn cmd_nvr_open(
    id: Option<String>,
    direct: Option<Direct>,
    accounts: State<'_, Mutex<AccountBook>>,
    nvr: State<'_, NvrState>,
) -> Result<Listing, String> {
    let (base, creds) = match (id, direct) {
        (Some(id), _) => {
            let (recorder, creds) = lock(&accounts)?.recorder(&id).map_err(book_code)?;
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
    open_with(&nvr, Arc::new(RecorderHttp::new(HTTP_TIMEOUT)), base, creds).await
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
        assert_eq!(book_code(AccountError::Io("/home/x".into())), "internal");
        assert_eq!(book_code(AccountError::BadAddress), "bad_address");
        assert_eq!(nvr_code(&NvrError::Auth), "auth_failed");
        assert_eq!(nvr_code(&NvrError::Locked), "auth_locked");
        assert_eq!(nvr_code(&NetError::Unreachable("http://192.0.2.40".into()).into()), "unreachable");
        assert_eq!(nvr_code(&NetError::Status(403).into()), "forbidden");
        assert_eq!(failure_message(3, &NvrError::NoPicture), r#"{"channel":3,"error":"no_picture"}"#);
        assert_eq!(nvr_code(&NvrError::Paused(Duration::from_secs(3))), "paused");
        // Secondes entières, arrondies au-dessus : jamais « 0 s » tant que la pause dure.
        assert_eq!(pause_message(Duration::from_millis(29_200)), r#"{"paused":30}"#);
    }

    #[test]
    fn frame_messages_carry_the_channel_first() {
        assert_eq!(frame_message(258, &[0xFF, 0xD8]), vec![0, 0, 1, 2, 0xFF, 0xD8]);
    }

    #[tokio::test(start_paused = true)]
    async fn open_then_watch_streams_frames_and_failures() {
        let state = NvrState::default();
        let http = Arc::new(recorder());
        let listing = open_with(&state, http.clone(), BASE.into(), creds("pw")).await.unwrap();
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
        let refused = Arc::new(FakeHttp::new().on(Method::Get, "/", 401, ""));
        assert_eq!(open_with(&state, refused.clone(), BASE.into(), creds("bad")).await, Err("auth_failed".to_string()));
        assert_eq!(open_with(&state, refused.clone(), BASE.into(), creds("bad")).await, Err("auth_failed".to_string()));
        assert_eq!(open_with(&state, refused.clone(), BASE.into(), creds("bad")).await, Err("auth_locked".to_string()));
        assert_eq!(refused.requests().len(), 2);
        // Un autre mot de passe : un autre essai.
        assert!(open_with(&state, Arc::new(recorder()), BASE.into(), creds("good")).await.is_ok());
        // Un refus ferme la session précédente.
        assert!(state.current().is_some());
        let _ = open_with(&state, refused.clone(), BASE.into(), creds("other")).await;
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
        open_with(&state, Arc::new(recorder()), BASE.into(), creds("pw")).await.unwrap();
        let r = tokio::time::timeout(Duration::from_secs(5), watch_with(&state, Some(1), |_| Err(()))).await;
        assert_eq!(r.unwrap(), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_recorder_pauses_and_refresh_does_not_get_around_it() {
        let state = Arc::new(NvrState::default());
        let up = Arc::new(recorder());
        open_with(&state, up.clone(), BASE.into(), creds("pw")).await.unwrap();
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
        assert_eq!(open_with(&state, up.clone(), BASE.into(), creds("pw")).await, Err("paused".to_string()));
        assert_eq!(up.requests().len(), before);
        assert!(state.current().is_some());
        // Même avec d'autres identifiants : la pause est celle de l'appareil.
        assert_eq!(open_with(&state, up.clone(), BASE.into(), creds("autre")).await, Err("paused".to_string()));
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(open_with(&state, up.clone(), BASE.into(), creds("pw")).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn the_watch_uses_the_client_of_the_open_session() {
        let state = Arc::new(NvrState::default());
        let http = Arc::new(recorder());
        open_with(&state, http.clone(), BASE.into(), creds("pw")).await.unwrap();
        let s2 = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            s2.stop();
        });
        watch_with(&state, None, |_| Ok(())).await.unwrap();
        assert!(http.requests().iter().any(|r| r.url.ends_with("/picture")));
    }
}
