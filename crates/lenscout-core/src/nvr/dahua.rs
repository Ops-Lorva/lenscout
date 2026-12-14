//! Enregistreur Dahua, par son API HTTP CGI. NON ESSAYÉ sur du vrai
//! matériel : chemins lus dans la documentation, rien de plus.
//!
//! Sources :
//! - « Dahua HTTP API for IPC » v1.40 (2013) et « Dahua IPC HTTP API » : §9.8.7
//!   `GET /cgi-bin/magicBox.cgi?action=getSystemInfo` (`deviceType=…`,
//!   `serialNumber=…`), §9.8.9 `…?action=getSoftwareVersion` (`version=…`),
//!   §4.7.1 `GET /cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle`
//!   (`table.ChannelTitle[<index>].Name=…`), §4.1.3
//!   `GET /cgi-bin/snapshot.cgi?channel=<n>` (un JPEG) ; §3.2 : Digest.
//! - Numérotation : `ChannelTitle[i]` part de 0, `snapshot.cgi` de 1
//!   (canal = index + 1), comme le font deux clients libres de Dahua
//!   (intégration Home Assistant `rroller/dahua`, `DahuaBridge`). La doc v1.40
//!   dit « channel 0 par défaut » sans préciser : la numérotation à partir
//!   de 1 est retenue, la plus répandue ; un firmware qui compterait de 0
//!   montrerait une image décalée d'un canal (NON VÉRIFIÉ).
//! - Un nom de canal peut arriver encodé (`Channel%201`) : décodé.
//!
//! L'état en ligne des canaux n'est pas lu (pas de chemin documenté sûr pour
//! un NVR dans ces sources) : un canal sans caméra est un canal sans image,
//! réessayé une fois par minute.

use super::{Channel, ChannelKind, Guards, Listing, NvrError, RecorderInfo, get, url};
use crate::transport::{CameraHttp, Credentials, NetError};

pub(super) const SYSTEM_INFO: &str = "/cgi-bin/magicBox.cgi?action=getSystemInfo";
const SOFTWARE_VERSION: &str = "/cgi-bin/magicBox.cgi?action=getSoftwareVersion";
const CHANNEL_TITLE: &str = "/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle";

/// Lignes `clé=valeur` d'une réponse CGI.
fn key_values(body: &str) -> Vec<(&str, &str)> {
    body.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim(), v.trim())).collect()
}

fn value(kv: &[(&str, &str)], key: &str) -> Option<String> {
    kv.iter().find(|(k, _)| *k == key).map(|(_, v)| v.to_string()).filter(|v| !v.is_empty())
}

/// `%XX` décodés ; un `%` mal formé reste tel quel.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && let (Some(h), Some(l)) = (b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Canaux de `ChannelTitle` : `table.ChannelTitle[i].Name=…` → canal i + 1.
fn channels_of(body: &str) -> Vec<Channel> {
    let mut out: Vec<Channel> = Vec::new();
    for (k, v) in key_values(body) {
        let Some(rest) = k.strip_prefix("table.ChannelTitle[") else { continue };
        let Some((index, field)) = rest.split_once(']') else { continue };
        let Ok(index) = index.parse::<u32>() else { continue };
        if field != ".Name" || out.iter().any(|c| c.id == index + 1) {
            continue;
        }
        let name = Some(percent_decode(v)).filter(|n| !n.trim().is_empty());
        out.push(Channel { id: index + 1, kind: ChannelKind::Ip, name, online: None });
    }
    out.sort_by_key(|c| c.id);
    out
}

/// Identité et canaux, requêtes une à une : `getSystemInfo` d'abord, qui
/// dit si c'est un Dahua et arrête tout au premier refus.
pub(super) async fn list(http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards) -> Result<Listing, NvrError> {
    let (status, body) = get(http, url(base, SYSTEM_INFO), creds, guards).await?;
    let text = String::from_utf8_lossy(&body);
    let kv = key_values(&text);
    if status == 403 {
        return Err(NetError::Status(403).into());
    }
    let model = value(&kv, "deviceType");
    if status != 200 || (model.is_none() && value(&kv, "serialNumber").is_none()) {
        return Err(NvrError::NotARecorder);
    }
    guards.gate.succeeded();
    let (status, body) = get(http, url(base, SOFTWARE_VERSION), creds, guards).await?;
    let firmware = (status == 200)
        .then(|| value(&key_values(&String::from_utf8_lossy(&body)), "version"))
        .flatten()
        .map(|v| v.split(",build").next().unwrap_or_default().to_string());
    let (status, body) = get(http, url(base, CHANNEL_TITLE), creds, guards).await?;
    let channels = if status == 200 { channels_of(&String::from_utf8_lossy(&body)) } else { Vec::new() };
    let info = RecorderInfo { name: None, model, firmware };
    Ok(Listing { info, brand: super::Brand::Dahua, channels, cameras: Default::default() })
}

/// Chemin de l'image fixe d'un canal (une seule voie chez Dahua).
pub(super) fn picture_path(channel: u32) -> String {
    format!("/cgi-bin/snapshot.cgi?channel={channel}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nvr::Brand;
    use crate::secret::Secret;
    use crate::testing::FakeHttp;
    use crate::transport::Method;

    const BASE: &str = "http://192.0.2.40";

    const SYSTEM: &str = "appAutoStart=true\r\ndeviceType=DHI-NVR4216-4KS2\r\nhardwareVersion=1.00\r\nserialNumber=FAKE000000001\r\n";
    const VERSION: &str = "version=4.001.0000000.1.R,build:2020-11-02\r\n";
    const TITLES: &str = "table.ChannelTitle[0].Name=Entrée\r\ntable.ChannelTitle[1].Name=Channel%202\r\n\
        table.ChannelTitle[2].Name=\r\ntable.ChannelTitle[3].Name=Quai+3\r\n";

    fn creds() -> Credentials {
        Credentials { login: "admin".into(), password: Secret::new("x".into()) }
    }

    fn recorder() -> FakeHttp {
        FakeHttp::new()
            .on(Method::Get, "/cgi-bin/magicBox.cgi?action=getSystemInfo", 200, SYSTEM)
            .on(Method::Get, "/cgi-bin/magicBox.cgi?action=getSoftwareVersion", 200, VERSION)
            .on(Method::Get, "/cgi-bin/configManager.cgi?action=getConfig&name=ChannelTitle", 200, TITLES)
    }

    #[tokio::test]
    async fn listing_reads_identity_and_channel_titles_numbered_from_one() {
        let http = recorder();
        let l = list(&http, BASE, &creds(), &Guards::default()).await.unwrap();
        assert_eq!(l.brand, Brand::Dahua);
        assert_eq!(l.info.model.as_deref(), Some("DHI-NVR4216-4KS2"));
        assert_eq!(l.info.firmware.as_deref(), Some("4.001.0000000.1.R"));
        let ch = |id, name: Option<&str>| Channel { id, kind: ChannelKind::Ip, name: name.map(str::to_string), online: None };
        assert_eq!(l.channels, vec![ch(1, Some("Entrée")), ch(2, Some("Channel 2")), ch(3, None), ch(4, Some("Quai+3"))]);
        assert!(l.cameras.is_empty());
        let urls: Vec<String> = http.requests().into_iter().map(|r| r.url).collect();
        assert_eq!(urls, vec![url(BASE, SYSTEM_INFO), url(BASE, SOFTWARE_VERSION), url(BASE, CHANNEL_TITLE)]);
        assert!(http.requests().iter().all(|r| r.method == Method::Get && r.login.as_deref() == Some("admin")));
    }

    #[tokio::test]
    async fn another_device_costs_one_request_and_a_refusal_stops_everything() {
        for (status, body) in [(404, ""), (200, "<html>box</html>"), (400, "Error\r\nBad Request!\r\n")] {
            let http = FakeHttp::new().on(Method::Get, "/", status, body);
            assert!(matches!(list(&http, BASE, &creds(), &Guards::default()).await, Err(NvrError::NotARecorder)), "{status}");
            assert_eq!(http.requests().len(), 1);
        }
        let http = FakeHttp::new().on(Method::Get, "/", 401, "");
        assert!(matches!(list(&http, BASE, &creds(), &Guards::default()).await, Err(NvrError::Auth)));
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn missing_version_or_titles_still_open() {
        let http = FakeHttp::new().on(Method::Get, "/cgi-bin/magicBox.cgi?action=getSystemInfo", 200, SYSTEM).on(Method::Get, "/", 404, "");
        let l = list(&http, BASE, &creds(), &Guards::default()).await.unwrap();
        assert_eq!((l.info.firmware, l.channels.len()), (None, 0));
    }

    #[test]
    fn picture_path_is_the_one_based_channel() {
        assert_eq!(picture_path(1), "/cgi-bin/snapshot.cgi?channel=1");
        assert_eq!(picture_path(16), "/cgi-bin/snapshot.cgi?channel=16");
    }

    #[test]
    fn percent_decoding_is_lenient() {
        assert_eq!(percent_decode("A%20B%2"), "A B%2");
        assert_eq!(percent_decode("%C3%A9t%C3%A9"), "été");
        assert_eq!(percent_decode("100%"), "100%");
    }
}
