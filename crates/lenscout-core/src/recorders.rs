//! Enregistreurs (NVR) d'un compte : adresse, identifiant et mot de passe,
//! rangés avec le compte dans le carnet (`accounts.rs`), identifiant et mot
//! de passe scellés (`seal`) comme ceux du compte. Ils suivent le compte :
//! export, import, suppression.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::accounts::AccountError;
use crate::nvr::Brand;
use crate::seal;
use crate::secret::Secret;

/// Ce que l'écran voit d'un enregistreur : jamais le mot de passe.
/// `address` = `hôte[:port]`, normalisée par `parse_address`. `brand` :
/// détectée à la première ouverture (`None` avant, ou depuis que l'adresse a
/// changé).
#[derive(Serialize, Clone, PartialEq)]
pub struct Recorder {
    pub id: String,
    pub name: String,
    pub address: String,
    pub https: bool,
    pub login: String,
    pub brand: Option<Brand>,
}

// Comme `Account` : l'identifiant est scellé dans le fichier, il ne sort pas
// non plus dans un journal.
impl fmt::Debug for Recorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recorder")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("address", &self.address)
            .field("https", &self.https)
            .field("login", &"***")
            .field("brand", &self.brand)
            .finish()
    }
}

impl Recorder {
    /// `http(s)://hôte[:port]`, sans barre finale.
    pub fn base_url(&self) -> String {
        format!("{}://{}", if self.https { "https" } else { "http" }, self.address)
    }
}

/// Un enregistreur tel que la fiche du compte l'envoie. `id` absent : nouveau
/// (mot de passe obligatoire) ; `password` absent : celui d'avant reste.
#[derive(Deserialize, Clone)]
pub struct RecorderIn {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub https: bool,
    pub login: String,
    #[serde(default)]
    pub password: Option<Secret>,
}

impl fmt::Debug for RecorderIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecorderIn")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("address", &self.address)
            .field("https", &self.https)
            .field("login", &"***")
            .field("password", &self.password)
            .finish()
    }
}

/// Un enregistreur du carnet, avec son mot de passe.
#[derive(Clone)]
pub(crate) struct Stored {
    pub recorder: Recorder,
    pub password: Secret,
}

/// Adresse saisie → (`hôte[:port]`, https). Accepte une IPv4 ou un nom, un
/// port facultatif, et un `http://` / `https://` collé depuis un navigateur
/// (il l'emporte sur la case https). Rien d'autre n'entre dans l'URL : ni
/// chemin, ni `user@`, ni requête — l'adresse finit telle quelle dans les
/// URL ISAPI.
pub fn parse_address(input: &str, https: bool) -> Result<(String, bool), AccountError> {
    let bad = || AccountError::BadAddress;
    let mut s = input.trim();
    let mut https = https;
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") {
        https = true;
        s = &s[8..];
    } else if lower.starts_with("http://") {
        https = false;
        s = &s[7..];
    }
    let s = s.strip_suffix('/').unwrap_or(s);
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    let label_ok = |l: &str| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if host.is_empty() || host.len() > 253 || !host.split('.').all(label_ok) {
        return Err(bad());
    }
    // Tout en chiffres et points : ce doit être une IPv4 entière.
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') && host.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(bad());
    }
    let host = host.to_ascii_lowercase();
    let address = match port {
        None => host,
        Some(p) => {
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            let n: u16 = p.parse().map_err(|_| bad())?;
            if n == 0 {
                return Err(bad());
            }
            format!("{host}:{n}")
        }
    };
    Ok((address, https))
}

/// La liste envoyée par la fiche, vérifiée contre celle du carnet : adresse
/// lisible, identifiant présent, mot de passe pour un nouveau, noms uniques
/// dans le compte (un nom vide prend l'adresse). Un `id` inconnu est traité
/// comme un nouveau. La marque détectée reste tant que l'adresse et le
/// schéma ne bougent pas.
pub(crate) fn resolve(existing: &[Stored], list: Vec<RecorderIn>) -> Result<Vec<Stored>, AccountError> {
    let mut out: Vec<Stored> = Vec::new();
    for r in list {
        let login = r.login.trim();
        if r.address.trim().is_empty() || login.is_empty() {
            return Err(AccountError::EmptyField);
        }
        let (address, https) = parse_address(&r.address, r.https)?;
        let name = match r.name.trim() {
            "" => address.clone(),
            n => n.to_string(),
        };
        if out.iter().any(|o| o.recorder.name.to_lowercase() == name.to_lowercase()) {
            return Err(AccountError::DuplicateRecorder);
        }
        let before = r.id.as_deref().and_then(|id| existing.iter().find(|e| e.recorder.id == id));
        let password = match (r.password.filter(|p| !p.expose().is_empty()), before) {
            (Some(p), _) => p,
            (None, Some(b)) => b.password.clone(),
            (None, None) => return Err(AccountError::EmptyField),
        };
        let id = before.map_or_else(|| uuid::Uuid::new_v4().to_string(), |b| b.recorder.id.clone());
        let brand = before.filter(|b| b.recorder.address == address && b.recorder.https == https).and_then(|b| b.recorder.brand);
        out.push(Stored { recorder: Recorder { id, name, address, https, login: login.to_string(), brand }, password });
    }
    Ok(out)
}

/// Pour le fichier du carnet (`with_id`) ou l'export (sans id : l'import en
/// donne de nouveaux).
pub(crate) fn to_json(list: &[Stored], with_id: bool) -> serde_json::Value {
    list.iter()
        .map(|s| {
            let mut v = serde_json::json!({
                "name": s.recorder.name,
                "address": s.recorder.address,
                "https": s.recorder.https,
                "login": seal::seal(s.recorder.login.as_bytes()),
                "password": seal::seal(s.password.expose().as_bytes()),
            });
            if with_id {
                v["id"] = s.recorder.id.clone().into();
            }
            if let Some(brand) = s.recorder.brand {
                v["brand"] = serde_json::to_value(brand).unwrap_or_default();
            }
            v
        })
        .collect()
}

/// Enregistreurs d'un compte lu (`recorders`, absent des fichiers plus
/// anciens). Un enregistreur illisible (scellé abîmé, adresse refusée) est
/// écarté plutôt que de faire échouer tout le carnet. Sans id : un neuf.
/// Marque absente ou inconnue de cette version : à détecter.
pub(crate) fn read_json(a: &serde_json::Value) -> Vec<Stored> {
    let open = |v: &serde_json::Value| v.as_str().and_then(|s| String::from_utf8(seal::open(s).ok()?).ok());
    a.get("recorders")
        .and_then(serde_json::Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|r| {
                    let (address, https) = parse_address(r["address"].as_str()?, r["https"].as_bool().unwrap_or(false)).ok()?;
                    let login = open(&r["login"]).filter(|l| !l.is_empty())?;
                    let password = Secret::new(open(&r["password"]).filter(|p| !p.is_empty())?);
                    let id = r["id"].as_str().map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_string);
                    let name = r["name"].as_str().map(str::trim).filter(|n| !n.is_empty()).map_or_else(|| address.clone(), str::to_string);
                    let brand = serde_json::from_value(r["brand"].clone()).ok();
                    Some(Stored { recorder: Recorder { id, name, address, https, login, brand }, password })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Import : ajoute les enregistreurs dont l'adresse et l'identifiant manquent
/// au compte (un nom déjà pris reçoit un suffixe). Rend vrai si la liste change.
pub(crate) fn merge(list: &mut Vec<Stored>, incoming: Vec<Stored>) -> bool {
    let mut changed = false;
    for mut r in incoming {
        if list.iter().any(|e| e.recorder.address == r.recorder.address && e.recorder.login == r.recorder.login) {
            continue;
        }
        let taken = |n: &str, l: &[Stored]| l.iter().any(|e| e.recorder.name.to_lowercase() == n.to_lowercase());
        if taken(&r.recorder.name, list) {
            let base = r.recorder.name.clone();
            r.recorder.name = (2..).map(|n| format!("{base} {n}")).find(|c| !taken(c, list)).expect("suffixe libre");
        }
        list.push(r);
        changed = true;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::{AccountBook, AccountNetwork, Choice};
    use crate::nvr::Brand;
    use crate::testing::TmpDir;
    use std::collections::HashMap;

    const PWD: &str = "S3cr3t-Unique!";

    fn rin(name: &str, address: &str, password: Option<&str>) -> RecorderIn {
        RecorderIn {
            id: None,
            name: name.into(),
            address: address.into(),
            https: false,
            login: "admin".into(),
            password: password.map(|p| Secret::new(p.into())),
        }
    }

    fn book(dir: &TmpDir) -> AccountBook {
        AccountBook::load(dir.join("accounts.json")).unwrap()
    }

    #[test]
    fn addresses_are_host_and_optional_port_only() {
        assert_eq!(parse_address(" 192.168.1.20 ", false).unwrap(), ("192.168.1.20".into(), false));
        assert_eq!(parse_address("192.168.1.20:8080", false).unwrap(), ("192.168.1.20:8080".into(), false));
        assert_eq!(parse_address("NVR-1.site.local", true).unwrap(), ("nvr-1.site.local".into(), true));
        // Collée depuis un navigateur : le schéma l'emporte, la barre finale tombe.
        assert_eq!(parse_address("https://192.168.1.20/", false).unwrap(), ("192.168.1.20".into(), true));
        assert_eq!(parse_address("HTTP://192.168.1.20:81", true).unwrap(), ("192.168.1.20:81".into(), false));
        for bad in [
            "", "192.168.1.300", "192.168.1", "admin@192.168.1.20", "192.168.1.20/doc", "192.168.1.20?x=1",
            "192.168.1.20:0", "192.168.1.20:99999", "192.168.1.20:", "192.168.1.20:+80", "nvr site", "-nvr", "[fe80::1]", "a..b",
        ] {
            assert!(matches!(parse_address(bad, false), Err(AccountError::BadAddress)), "{bad}");
        }
    }

    #[test]
    fn recorders_are_saved_with_the_account_sealed() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut b = book(&dir);
        let acc = b
            .create_full("Site A", "root", Secret::new("x".into()), AccountNetwork::default(), vec![
                rin("Entrepôt", "192.168.1.20:8080", Some(PWD)),
                rin("", "192.168.1.21", Some(PWD)),
            ])
            .unwrap();
        let raw = std::fs::read_to_string(dir.join("accounts.json")).unwrap();
        assert!(!raw.contains(PWD) && !raw.contains("\"admin\""), "{raw}");
        let again = book(&dir);
        let list = again.recorders(&acc.id).unwrap();
        assert_eq!(list.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["Entrepôt", "192.168.1.21"]);
        assert_eq!(list[0].base_url(), "http://192.168.1.20:8080");
        let (r, c) = again.recorder(&list[0].id).unwrap();
        assert_eq!((r.name.as_str(), c.login.as_str(), c.password.expose()), ("Entrepôt", "admin", PWD));
        assert_eq!(again.recorder_password(&list[1].id).unwrap().expose(), PWD);
        assert!(matches!(again.recorder("zzz"), Err(AccountError::NotFound)));
    }

    #[test]
    fn the_cameras_of_a_recorder_use_the_credentials_of_its_account() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut b = book(&dir);
        b.create_full("Site A", "root", Secret::new("a".into()), AccountNetwork::default(), vec![rin("A", "10.0.0.5", Some(PWD))]).unwrap();
        let acc = b
            .create_full("Site B", "viewer", Secret::new("cam-b".into()), AccountNetwork::default(), vec![rin("B", "10.0.0.6", Some(PWD))])
            .unwrap();
        let id = &b.recorders(&acc.id).unwrap()[0].id;
        let c = book(&dir).cameras_credentials(id).unwrap();
        assert_eq!((c.login.as_str(), c.password.expose()), ("viewer", "cam-b"));
        assert!(matches!(b.cameras_credentials("zzz"), Err(AccountError::NotFound)));
    }

    #[test]
    fn update_keeps_unchanged_passwords_and_drops_removed_recorders() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut b = book(&dir);
        let acc = b
            .create_full("Site A", "root", Secret::new("x".into()), AccountNetwork::default(), vec![
                rin("A", "10.0.0.5", Some(PWD)),
                rin("B", "10.0.0.6", Some(PWD)),
            ])
            .unwrap();
        let ids: Vec<String> = b.recorders(&acc.id).unwrap().into_iter().map(|r| r.id).collect();
        let keep = RecorderIn { id: Some(ids[0].clone()), https: true, ..rin("A", "10.0.0.7", None) };
        b.update_full(&acc.id, "Site A", "root", None, AccountNetwork::default(), Some(vec![keep, rin("C", "10.0.0.8", Some("autre"))]))
            .unwrap();
        let list = book(&dir).recorders(&acc.id).unwrap();
        assert_eq!(list.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["A", "C"]);
        assert_eq!(list[0].id, ids[0]);
        assert_eq!(list[0].base_url(), "https://10.0.0.7");
        assert_eq!(b.recorder_password(&ids[0]).unwrap().expose(), PWD);
        // Sans liste (ancien front) : rien ne change.
        b.update_full(&acc.id, "Site A", "root", None, AccountNetwork::default(), None).unwrap();
        assert_eq!(b.recorders(&acc.id).unwrap().len(), 2);
        b.update(&acc.id, "Site A", "root", None, AccountNetwork::default()).unwrap();
        assert_eq!(b.recorders(&acc.id).unwrap().len(), 2);
    }

    #[test]
    fn invalid_lists_change_nothing() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut b = book(&dir);
        let acc = b.create("Site A", "root", Secret::new("x".into()), AccountNetwork::default()).unwrap();
        let try_with = |b: &mut AccountBook, list: Vec<RecorderIn>| {
            b.update_full(&acc.id, "Renommé", "root", None, AccountNetwork::default(), Some(list)).unwrap_err()
        };
        assert!(matches!(try_with(&mut b, vec![rin("A", "10.0.0.5", None)]), AccountError::EmptyField));
        assert!(matches!(try_with(&mut b, vec![rin("A", "10.0.0.5/x", Some(PWD))]), AccountError::BadAddress));
        assert!(matches!(
            try_with(&mut b, vec![rin("A", "10.0.0.5", Some(PWD)), rin("a", "10.0.0.6", Some(PWD))]),
            AccountError::DuplicateRecorder
        ));
        assert!(matches!(try_with(&mut b, vec![RecorderIn { login: " ".into(), ..rin("A", "10.0.0.5", Some(PWD)) }]), AccountError::EmptyField));
        // Le compte n'a pas été renommé : tout ou rien.
        assert_eq!(book(&dir).list()[0].name, "Site A");
    }

    #[test]
    fn a_recorder_can_be_added_to_an_account_and_leaves_with_it() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut b = book(&dir);
        let acc = b.create("Site A", "root", Secret::new("x".into()), AccountNetwork::default()).unwrap();
        let r = b.add_recorder(&acc.id, rin("", "10.0.0.5", Some(PWD))).unwrap();
        assert_eq!(r.name, "10.0.0.5");
        assert!(matches!(b.add_recorder(&acc.id, rin("", "10.0.0.5", Some(PWD))), Err(AccountError::DuplicateRecorder)));
        assert!(matches!(b.add_recorder("zzz", rin("", "10.0.0.6", Some(PWD))), Err(AccountError::NotFound)));
        b.remove(&acc.id).unwrap();
        assert!(matches!(book(&dir).recorder(&r.id), Err(AccountError::NotFound)));
    }

    #[test]
    fn export_and_import_carry_recorders_sealed() {
        let src_dir = TmpDir::new("lenscout-recorders");
        let mut src = book(&src_dir);
        src.create_full("Site A", "root", Secret::new("x".into()), AccountNetwork::default(), vec![rin("NVR", "10.0.0.5", Some(PWD))])
            .unwrap();
        let file = src.export();
        assert!(!file.contains(PWD) && !file.contains("\"id\""), "{file}");
        // Nouveau compte : il arrive avec ses enregistreurs.
        let dst_dir = TmpDir::new("lenscout-recorders");
        let mut dst = book(&dst_dir);
        dst.import_apply(&file, &HashMap::new()).unwrap();
        let acc = dst.list()[0].clone();
        let list = dst.recorders(&acc.id).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(dst.recorder(&list[0].id).unwrap().1.password.expose(), PWD);
        // Compte identique : un enregistreur déjà là n'est pas doublé, un nouveau s'ajoute.
        let mut mine = book(&dst_dir);
        mine.add_recorder(&acc.id, rin("NVR bis", "10.0.0.9", Some(PWD))).unwrap();
        mine.import_apply(&file, &HashMap::from([("Site A".to_string(), Choice::Replace)])).unwrap();
        let names: Vec<String> = mine.recorders(&acc.id).unwrap().into_iter().map(|r| r.name).collect();
        assert_eq!(names, ["NVR", "NVR bis"]);
        let other_dir = TmpDir::new("lenscout-recorders");
        let mut other = book(&other_dir);
        let o = other.create("Site A", "root", Secret::new("x".into()), AccountNetwork::default()).unwrap();
        other.add_recorder(&o.id, rin("NVR", "10.0.0.9", Some(PWD))).unwrap();
        other.import_apply(&file, &HashMap::new()).unwrap();
        let names: Vec<String> = other.recorders(&o.id).unwrap().into_iter().map(|r| r.name).collect();
        assert_eq!(names, ["NVR", "NVR 2"]);
    }

    #[test]
    fn the_detected_brand_is_kept_with_the_recorder_until_its_address_changes() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut b = book(&dir);
        let acc = b
            .create_full("Site A", "root", Secret::new("x".into()), AccountNetwork::default(), vec![
                rin("A", "10.0.0.5", Some(PWD)),
                rin("B", "10.0.0.6", Some(PWD)),
            ])
            .unwrap();
        let ids: Vec<String> = b.recorders(&acc.id).unwrap().into_iter().map(|r| r.id).collect();
        // Fichier d'avant : pas de marque.
        assert_eq!(b.recorders(&acc.id).unwrap()[0].brand, None);
        b.set_recorder_brand(&ids[0], Brand::Dahua).unwrap();
        b.set_recorder_brand(&ids[1], Brand::Onvif).unwrap();
        assert!(matches!(b.set_recorder_brand("zzz", Brand::Dahua), Err(AccountError::NotFound)));
        let again = book(&dir);
        let list = again.recorders(&acc.id).unwrap();
        assert_eq!((list[0].brand, list[1].brand), (Some(Brand::Dahua), Some(Brand::Onvif)));
        // La fiche renvoie la liste : même adresse, marque gardée ; autre adresse, à redétecter.
        let mut b = again;
        let keep = RecorderIn { id: Some(ids[0].clone()), ..rin("A", "10.0.0.5", None) };
        let moved = RecorderIn { id: Some(ids[1].clone()), ..rin("B", "10.0.0.9", None) };
        b.update_full(&acc.id, "Site A", "root", None, AccountNetwork::default(), Some(vec![keep, moved])).unwrap();
        let list = book(&dir).recorders(&acc.id).unwrap();
        assert_eq!((list[0].brand, list[1].brand), (Some(Brand::Dahua), None));
        // HTTPS coché : un autre service, redétecté aussi.
        let https = RecorderIn { id: Some(ids[0].clone()), https: true, ..rin("A", "10.0.0.5", None) };
        b.update_full(&acc.id, "Site A", "root", None, AccountNetwork::default(), Some(vec![https])).unwrap();
        assert_eq!(book(&dir).recorders(&acc.id).unwrap()[0].brand, None);
    }

    #[test]
    fn a_brand_unknown_to_this_version_reads_as_undetected() {
        let a = serde_json::json!({ "recorders": [
            { "id": "r1", "name": "A", "address": "10.0.0.5", "login": seal::seal(b"admin"), "password": seal::seal(PWD.as_bytes()), "brand": "inconnue" },
            { "id": "r2", "name": "B", "address": "10.0.0.6", "login": seal::seal(b"admin"), "password": seal::seal(PWD.as_bytes()), "brand": "uniview" },
        ] });
        let list = read_json(&a);
        assert_eq!(list.len(), 2);
        assert_eq!((list[0].recorder.brand, list[1].recorder.brand), (None, Some(Brand::Uniview)));
        assert_eq!(to_json(&list, true)[1]["brand"], "uniview");
        assert!(to_json(&list, true)[0].get("brand").is_none());
    }

    #[test]
    fn debug_never_shows_login_or_password() {
        let r = Recorder { id: "1".into(), name: "A".into(), address: "10.0.0.5".into(), https: false, login: "installateur".into(), brand: None };
        let i = rin("A", "10.0.0.5", Some(PWD));
        let shown = format!("{r:?} {i:?}");
        assert!(!shown.contains("installateur") && !shown.contains("admin") && !shown.contains(PWD), "{shown}");
    }
}
