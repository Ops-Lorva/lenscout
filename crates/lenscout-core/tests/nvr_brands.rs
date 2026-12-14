//! `nvr`, marques : refus qui ne doivent pas s'enchaîner, adresses ONVIF.
//! Nécessite `--features testing`.
#![cfg(feature = "testing")]

use lenscout_core::nvr::{open, Guards, NvrError, MAX_AUTH_FAILURES};
use lenscout_core::secret::Secret;
use lenscout_core::testing::FakeHttp;
use lenscout_core::transport::{Credentials, Method};

fn creds() -> Credentials {
    Credentials { login: "admin".into(), password: Secret::new("mauvais".into()) }
}

fn soap(body: &str) -> String {
    format!(r#"<?xml version="1.0"?><env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:tt="http://www.onvif.org/ver10/schema" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:trt="http://www.onvif.org/ver10/media/wsdl"><env:Body>{body}</env:Body></env:Envelope>"#)
}

const TIME: &str = "<tds:GetSystemDateAndTimeResponse><tt:UTCDateTime><tt:Time><tt:Hour>1</tt:Hour><tt:Minute>2</tt:Minute><tt:Second>3</tt:Second></tt:Time><tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>14</tt:Day></tt:Date></tt:UTCDateTime></tds:GetSystemDateAndTimeResponse>";
const INFO: &str = "<tds:GetDeviceInformationResponse><tds:Manufacturer>Acme</tds:Manufacturer><tds:Model>N</tds:Model></tds:GetDeviceInformationResponse>";

fn caps(xaddr: &str) -> String {
    soap(&format!("<tds:GetCapabilitiesResponse><tds:Capabilities><tt:Media><tt:XAddr>{xaddr}</tt:XAddr></tt:Media></tds:Capabilities></tds:GetCapabilitiesResponse>"))
}

fn profiles() -> String {
    soap(r#"<trt:GetProfilesResponse><trt:Profiles token="p1"><tt:VideoSourceConfiguration><tt:SourceToken>s1</tt:SourceToken></tt:VideoSourceConfiguration><tt:VideoEncoderConfiguration><tt:Resolution><tt:Width>640</tt:Width><tt:Height>480</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles></trt:GetProfilesResponse>"#)
}

/// ONVIF qui rend l'identité et les capacités SANS authentification (fréquent),
/// mais réclame le mot de passe pour les profils.
fn lax_onvif() -> FakeHttp {
    FakeHttp::new()
        .on_body(Method::Post, "/onvif/device_service", "GetSystemDateAndTime", 200, soap(TIME))
        .on_body(Method::Post, "/onvif/device_service", "GetDeviceInformation", 200, soap(INFO))
        .on_body(Method::Post, "/onvif/device_service", "GetCapabilities", 200, caps("http://10.9.9.9/onvif/Media"))
        .on_body(Method::Post, "/onvif/Media", "GetProfiles", 401, "")
        .on(Method::Get, "/", 404, "")
}

#[tokio::test]
async fn onvif_refusals_must_not_chain_when_early_actions_are_anonymous() {
    let http = lax_onvif();
    let g = Guards::default();
    let mut results = Vec::new();
    for _ in 0..6 {
        results.push(format!("{:?}", open(&http, "http://192.0.2.40", &creds(), &g, None).await.err()));
    }
    let refused = http.requests().iter().filter(|r| String::from_utf8_lossy(&r.body).contains("GetProfiles")).count();
    println!("ouvertures : {results:?}\nGetProfiles refusés (401) : {refused} pour 6 ouvertures");
    assert!(refused <= MAX_AUTH_FAILURES as usize, "{refused} requêtes authentifiées refusées avant arrêt (max {MAX_AUTH_FAILURES})");
}

#[tokio::test]
async fn onvif_addresses_stay_on_recorder_host_and_scheme() {
    let mut bad: Vec<String> = Vec::new();
    for uri in ["http://10.9.9.9:8080/snap", "http://evil.example/snap?x=1", "http://192.0.2.40@evil.example/snap", "http://evil.example\\@192.0.2.40/snap"] {
        let http = FakeHttp::new()
            .on_body(Method::Post, "/onvif/device_service", "GetSystemDateAndTime", 200, soap(TIME))
            .on_body(Method::Post, "/onvif/device_service", "GetDeviceInformation", 200, soap(INFO))
            .on_body(Method::Post, "/onvif/device_service", "GetCapabilities", 200, caps("http://10.9.9.9:80/onvif/Media"))
            .on_body(Method::Post, "/onvif/Media", "GetProfiles", 200, profiles())
            .on_body(Method::Post, "/onvif/Media", "GetSnapshotUri", 200, soap(&format!("<trt:GetSnapshotUriResponse><trt:MediaUri><tt:Uri>{}</tt:Uri></trt:MediaUri></trt:GetSnapshotUriResponse>", uri.replace('&', "&amp;"))))
            .on(Method::Get, "/", 200, vec![0xFF, 0xD8, 1])
            .on(Method::Get, "/ISAPI", 404, "");
        let g = Guards::default();
        // https : l'enregistreur est joint en https, rien ne doit en sortir en clair ni vers un autre hôte.
        let o = open(&http, "https://192.0.2.40:8443", &creds(), &g, None).await.unwrap_or_else(|e| panic!("{e:?}"));
        let _ = o.device.first_picture(&http, "https://192.0.2.40:8443", &creds(), &g, &o.listing.channels).await;
        let urls: Vec<String> = http.requests().into_iter().filter(|r| r.login.is_some()).map(|r| r.url).collect();
        println!("URI de l'appareil {uri:?} -> requêtes : {urls:?}");
        for u in &urls {
            if !u.starts_with("https://192.0.2.40") {
                bad.push(format!("{u} (URI annoncée {uri})"));
            }
        }
    }
    assert!(bad.is_empty(), "identifiants présentés à : {bad:#?}");
}

/// « Tester » à répétition : identité acceptée, image refusée (401).
#[tokio::test]
async fn hikvision_identity_ok_image_401_repeated_test() {
    let http = FakeHttp::new()
        .on(Method::Get, "/ISAPI/System/deviceInfo", 200, "<DeviceInfo><model>X</model></DeviceInfo>")
        .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels/status", 404, "")
        .on(Method::Get, "/ISAPI/ContentMgmt/InputProxy/channels", 200, "<InputProxyChannelList><InputProxyChannel><id>1</id><name>a</name></InputProxyChannel></InputProxyChannelList>")
        .on(Method::Get, "/ISAPI/System/Video", 404, "")
        .on(Method::Get, "/ISAPI/ContentMgmt/StreamingProxy", 401, "");
    let g = Guards::default();
    let mut outcomes = Vec::new();
    for _ in 0..6 {
        let o = open(&http, "http://192.0.2.40", &creds(), &g, None).await.unwrap();
        outcomes.push(format!("{:?}", o.device.first_picture(&http, "http://192.0.2.40", &creds(), &g, &o.listing.channels).await.err()));
    }
    let refused = http.requests().iter().filter(|r| r.url.contains("StreamingProxy")).count();
    println!("{outcomes:?}\nimages refusées : {refused} pour 6 tests");
    assert!(matches!(open(&http, "http://192.0.2.40", &creds(), &g, None).await.map(|_| ()), Ok(()) | Err(NvrError::Locked)));
    assert!(refused <= MAX_AUTH_FAILURES as usize, "{refused} refus avant arrêt");
}
