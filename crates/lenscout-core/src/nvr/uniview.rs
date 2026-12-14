//! Enregistreur Uniview, par son API LAPI (JSON). NON ESSAYÉ sur du vrai
//! matériel : chemins lus dans la documentation, rien de plus.
//!
//! Source : « LightAPI InterFace » v3.00 (Uniview, guide utilisateur) :
//! - réponse commune `{"Response": {"ResponseCode": 0, …, "Data": {…}}}`,
//!   `ResponseCode` 0 = réussite (« Introductions ») ;
//! - `GET /LAPI/V1.0/System/DeviceInfo` (« DeviceInfo ») : `DeviceName`,
//!   `DeviceModel`, `FirmwareVersion`, `DeviceType` (0 caméra, 1 NVR…) ;
//! - `GET /LAPI/V1.0/Channels/System/ChannelDetailInfos` (« ChannelInfos »,
//!   NVR) : `DetailInfos[]` avec `ID`, `Name`, `Status` (0 hors ligne,
//!   1 en ligne, 2 libre : aucun appareil sur le canal) ;
//! - `GET /LAPI/V1.0/Channels/<ID>/Media/Video/Streams/<ID>/Snapshot`
//!   (« Snapshot », IPC et NVR) : un JPEG ; flux 0 principal, 1 secondaire.
//!
//! Incertain : que l'`ID` de `ChannelDetailInfos` soit celui qu'attend
//! `Snapshot` (le guide les nomme tous deux « video channel ID », exemple 1).
//! Une caméra seule (`DeviceType` 0, pas de liste de canaux) : un canal, 1.

use serde_json::Value;

use super::{Brand, Channel, ChannelKind, Guards, Listing, NvrError, RecorderInfo, get, url};
use crate::transport::{CameraHttp, Credentials, NetError};

pub(super) const DEVICE_INFO: &str = "/LAPI/V1.0/System/DeviceInfo";
const CHANNELS: &str = "/LAPI/V1.0/Channels/System/ChannelDetailInfos";

/// `Response.Data` d'une réponse LAPI réussie (`ResponseCode` 0).
fn data(status: u16, body: &[u8]) -> Option<Value> {
    if status != 200 {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    let r = v.get("Response")?;
    (r.get("ResponseCode")?.as_u64()? == 0).then(|| r.get("Data").cloned()).flatten()
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key)?.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn channels_of(data: &Value) -> Vec<Channel> {
    let list = data.get("DetailInfos").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut out: Vec<Channel> = list
        .iter()
        .filter_map(|c| {
            let id = u32::try_from(c.get("ID")?.as_u64()?).ok()?;
            let online = match c.get("Status").and_then(Value::as_u64) {
                Some(2) => return None,
                Some(s) => Some(s == 1),
                None => None,
            };
            Some(Channel { id, kind: ChannelKind::Ip, name: text(c, "Name"), online })
        })
        .collect();
    out.sort_by_key(|c| c.id);
    out.dedup_by_key(|c| c.id);
    out
}

/// Identité et canaux, requêtes une à une : `DeviceInfo` d'abord, qui dit
/// si c'est un Uniview et arrête tout au premier refus.
pub(super) async fn list(http: &dyn CameraHttp, base: &str, creds: &Credentials, guards: &Guards) -> Result<Listing, NvrError> {
    let (status, body) = get(http, url(base, DEVICE_INFO), creds, guards).await?;
    if status == 403 {
        return Err(NetError::Status(403).into());
    }
    let Some(dev) = data(status, &body).filter(|d| d.get("DeviceModel").is_some()) else {
        return Err(NvrError::NotARecorder);
    };
    guards.gate.succeeded();
    let info = RecorderInfo { name: text(&dev, "DeviceName"), model: text(&dev, "DeviceModel"), firmware: text(&dev, "FirmwareVersion") };
    let camera = dev.get("DeviceType").and_then(Value::as_u64) == Some(0);
    let channels = if camera {
        vec![Channel { id: 1, kind: ChannelKind::Ip, name: None, online: None }]
    } else {
        let (status, body) = get(http, url(base, CHANNELS), creds, guards).await?;
        data(status, &body).map(|d| channels_of(&d)).unwrap_or_default()
    };
    Ok(Listing { info, brand: Brand::Uniview, channels, cameras: Default::default() })
}

/// Chemin de l'image fixe d'un canal : flux principal (0) ou secondaire (1).
pub(super) fn picture_path(channel: u32, sub: bool) -> String {
    format!("/LAPI/V1.0/Channels/{channel}/Media/Video/Streams/{}/Snapshot", u8::from(sub))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;
    use crate::testing::FakeHttp;
    use crate::transport::Method;

    const BASE: &str = "http://192.0.2.40";

    const INFO: &str = r#"{"Response":{"ResponseURL":"/LAPI/V1.0/System/DeviceInfo","CreatedID":-1,"ResponseCode":0,"SubResponseCode":0,
        "ResponseString":"Succeed","StatusCode":0,"StatusString":"Succeed","Data":{"ID":0,"DeviceName":"NVR Accueil","DeviceType":1,
        "DeviceCode":12,"DeviceModel":"NVR302-16S","SerialNumber":"FAKE0000000001","FirmwareVersion":"NVR-B3801.20.10.200414","HardwareID":"A","UbootVersion":"V1.4"}}}"#;
    const CHANNEL_LIST: &str = r#"{"Response":{"ResponseURL":"/LAPI/V1.0/Channels/System/ChannelDetailInfos","ResponseCode":0,"SubResponseCode":0,
        "ResponseString":"Succeed","StatusCode":0,"Data":{"Nums":4,"DetailInfos":[
        {"ID":2,"Name":"Quai","Status":0,"IsPoEPort":1},
        {"ID":1,"Name":"Entrée","Status":1,"IsPoEPort":1,"AddressInfo":{"Address":"192.0.2.101","Port":80}},
        {"ID":3,"Name":"","Status":2,"IsPoEPort":0},
        {"ID":4,"Name":"IP Camera 04","Status":1,"IsPoEPort":0}]}}}"#;

    fn creds() -> Credentials {
        Credentials { login: "admin".into(), password: Secret::new("x".into()) }
    }

    fn recorder() -> FakeHttp {
        FakeHttp::new().on(Method::Get, DEVICE_INFO, 200, INFO).on(Method::Get, CHANNELS, 200, CHANNEL_LIST)
    }

    #[tokio::test]
    async fn listing_reads_identity_and_used_channels_with_their_state() {
        let http = recorder();
        let l = list(&http, BASE, &creds(), &Guards::default()).await.unwrap();
        assert_eq!(l.brand, Brand::Uniview);
        assert_eq!(l.info, RecorderInfo { name: Some("NVR Accueil".into()), model: Some("NVR302-16S".into()), firmware: Some("NVR-B3801.20.10.200414".into()) });
        let ch = |id, name: &str, online| Channel { id, kind: ChannelKind::Ip, name: Some(name.into()), online: Some(online) };
        // Canal libre (Status 2) : écarté.
        assert_eq!(l.channels, vec![ch(1, "Entrée", true), ch(2, "Quai", false), ch(4, "IP Camera 04", true)]);
        // L'adresse des caméras n'est pas lue : pas de repli hors Hikvision.
        assert!(l.cameras.is_empty());
        assert_eq!(http.requests().len(), 2);
        assert!(http.requests().iter().all(|r| r.method == Method::Get && r.login.as_deref() == Some("admin")));
    }

    #[tokio::test]
    async fn a_camera_alone_is_one_channel_without_more_requests() {
        let http = FakeHttp::new().on(Method::Get, DEVICE_INFO, 200, INFO.replace(r#""DeviceType":1"#, r#""DeviceType":0"#));
        let l = list(&http, BASE, &creds(), &Guards::default()).await.unwrap();
        assert_eq!(l.channels, vec![Channel { id: 1, kind: ChannelKind::Ip, name: None, online: None }]);
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn another_device_costs_one_request_and_a_refusal_stops_everything() {
        let failed = r#"{"Response":{"ResponseCode":4,"ResponseString":"Not Exist","Data":null}}"#;
        for (status, body) in [(404, ""), (200, "<html>box</html>"), (200, failed), (200, r#"{"Response":{"ResponseCode":0,"Data":{}}}"#)] {
            let http = FakeHttp::new().on(Method::Get, "/", status, body);
            assert!(matches!(list(&http, BASE, &creds(), &Guards::default()).await, Err(NvrError::NotARecorder)), "{status} {body}");
            assert_eq!(http.requests().len(), 1);
        }
        let http = FakeHttp::new().on(Method::Get, "/", 401, "");
        assert!(matches!(list(&http, BASE, &creds(), &Guards::default()).await, Err(NvrError::Auth)));
        assert_eq!(http.requests().len(), 1);
    }

    #[test]
    fn picture_path_names_the_stream() {
        assert_eq!(picture_path(3, false), "/LAPI/V1.0/Channels/3/Media/Video/Streams/0/Snapshot");
        assert_eq!(picture_path(3, true), "/LAPI/V1.0/Channels/3/Media/Video/Streams/1/Snapshot");
    }
}
