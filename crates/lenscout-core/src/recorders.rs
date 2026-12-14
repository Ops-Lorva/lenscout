//! Enregistreurs (NVR) : adresse, identifiant et mot de passe, rangés à part
//! des comptes de caméras dans `recorders.json`. Identifiant et mot de passe
//! sont scellés (`seal`), comme dans le carnet des comptes ; le mot de passe
//! est un `Secret`, il ne sort ni par `Debug` ni par `Serialize`.

use std::fmt;
use std::path::PathBuf;

use serde::Serialize;

use crate::accounts::write_file_private;
use crate::seal;
use crate::secret::Secret;
use crate::transport::Credentials;

/// Ce que l'écran voit d'un enregistreur : jamais le mot de passe.
/// `address` = `hôte[:port]`, normalisée par `parse_address`.
#[derive(Serialize, Clone, PartialEq)]
pub struct Recorder {
    pub id: String,
    pub name: String,
    pub address: String,
    pub https: bool,
    pub login: String,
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
            .finish()
    }
}

impl Recorder {
    /// `http(s)://hôte[:port]`, sans barre finale.
    pub fn base_url(&self) -> String {
        format!("{}://{}", if self.https { "https" } else { "http" }, self.address)
    }
}

#[derive(thiserror::Error, Debug, PartialEq)]
pub enum RecorderError {
    #[error("enregistreur introuvable")]
    NotFound,
    #[error("champ vide")]
    EmptyField,
    #[error("nom déjà utilisé")]
    DuplicateName,
    #[error("adresse illisible")]
    BadAddress,
    #[error("fichier : {0}")]
    Io(String),
}

/// Adresse saisie → (`hôte[:port]`, https). Accepte une IPv4 ou un nom, un
/// port facultatif, et un `http://` / `https://` collé depuis un navigateur
/// (il l'emporte sur la case https). Rien d'autre n'entre dans l'URL : ni
/// chemin, ni `user@`, ni requête — l'adresse finit telle quelle dans les
/// URL ISAPI.
pub fn parse_address(input: &str, https: bool) -> Result<(String, bool), RecorderError> {
    let bad = || RecorderError::BadAddress;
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
            let n: u16 = p.parse().map_err(|_| bad())?;
            if n == 0 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            format!("{host}:{n}")
        }
    };
    Ok((address, https))
}

#[derive(Clone)]
struct Entry {
    recorder: Recorder,
    password: Secret,
}

pub struct RecorderBook {
    path: PathBuf,
    entries: Vec<Entry>,
    read_only: bool,
}

impl fmt::Debug for RecorderBook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecorderBook")
            .field("path", &self.path)
            .field("recorders", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Champs saisis dans la fiche d'un enregistreur.
pub struct RecorderInput<'a> {
    pub name: &'a str,
    pub address: &'a str,
    pub https: bool,
    pub login: &'a str,
}

fn open_text(sealed: &str) -> Option<String> {
    String::from_utf8(seal::open(sealed).ok()?).ok()
}

/// Comme `accounts::load_or_quarantine` : un fichier illisible est renommé
/// (jamais supprimé ni écrasé) et l'on repart d'une liste vide ; si même le
/// renommage échoue, la liste reste en mémoire seule.
pub fn load_or_quarantine(path: PathBuf) -> RecorderBook {
    if let Ok(book) = RecorderBook::load(path.clone()) {
        return book;
    }
    let stamp = crate::accounts::unix_now();
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".corrupt-{stamp}"));
    let moved = path.with_file_name(name);
    let read_only = std::fs::rename(&path, &moved).is_err();
    RecorderBook { path, entries: Vec::new(), read_only }
}

impl RecorderBook {
    pub fn load(path: PathBuf) -> Result<Self, RecorderError> {
        let io = |e: String| RecorderError::Io(e);
        let mut book = RecorderBook { path, entries: Vec::new(), read_only: false };
        let raw = match std::fs::read(&book.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(book),
            Err(e) => return Err(io(e.to_string())),
        };
        // Messages fixes : un message de serde peut citer le contenu du fichier.
        let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| io("JSON illisible".into()))?;
        if v["version"] != 1 {
            return Err(io("version de fichier inconnue".into()));
        }
        for r in v["recorders"].as_array().ok_or_else(|| io("enregistreurs absents".into()))? {
            let field = |key: &str| r[key].as_str().map(str::to_string).ok_or_else(|| io(format!("{key} absent")));
            let text = |key: &str| r[key].as_str().and_then(open_text).ok_or_else(|| io(format!("{key} illisible")));
            book.entries.push(Entry {
                recorder: Recorder {
                    id: field("id")?,
                    name: field("name")?,
                    address: field("address")?,
                    https: r["https"].as_bool().unwrap_or(false),
                    login: text("login")?,
                },
                password: Secret::new(text("password")?),
            });
        }
        Ok(book)
    }

    pub fn list(&self) -> Vec<Recorder> {
        self.entries.iter().map(|e| e.recorder.clone()).collect()
    }

    pub fn get(&self, id: &str) -> Result<Recorder, RecorderError> {
        Ok(self.entries[self.index_of(id)?].recorder.clone())
    }

    /// Nom vide : l'adresse en tient lieu.
    pub fn create(&mut self, input: RecorderInput<'_>, password: Secret) -> Result<Recorder, RecorderError> {
        if password.expose().is_empty() {
            return Err(RecorderError::EmptyField);
        }
        let recorder = self.checked(uuid::Uuid::new_v4().to_string(), &input, None)?;
        let mut next = self.entries.clone();
        next.push(Entry { recorder: recorder.clone(), password });
        self.write(&next)?;
        self.entries = next;
        Ok(recorder)
    }

    /// `password` absent : celui d'avant reste.
    pub fn update(&mut self, id: &str, input: RecorderInput<'_>, password: Option<Secret>) -> Result<Recorder, RecorderError> {
        let index = self.index_of(id)?;
        if password.as_ref().is_some_and(|p| p.expose().is_empty()) {
            return Err(RecorderError::EmptyField);
        }
        let recorder = self.checked(id.to_string(), &input, Some(id))?;
        let mut next = self.entries.clone();
        next[index].recorder = recorder.clone();
        if let Some(p) = password {
            next[index].password = p;
        }
        self.write(&next)?;
        self.entries = next;
        Ok(recorder)
    }

    pub fn remove(&mut self, id: &str) -> Result<(), RecorderError> {
        let index = self.index_of(id)?;
        let mut next = self.entries.clone();
        next.remove(index);
        self.write(&next)?;
        self.entries = next;
        Ok(())
    }

    pub fn credentials(&self, id: &str) -> Result<Credentials, RecorderError> {
        let e = &self.entries[self.index_of(id)?];
        Ok(Credentials { login: e.recorder.login.clone(), password: e.password.clone() })
    }

    /// Pour la fiche Modifier, qui le montre à la demande.
    pub fn password(&self, id: &str) -> Result<Secret, RecorderError> {
        Ok(self.entries[self.index_of(id)?].password.clone())
    }

    fn checked(&self, id: String, input: &RecorderInput<'_>, except: Option<&str>) -> Result<Recorder, RecorderError> {
        let login = input.login.trim();
        if input.address.trim().is_empty() || login.is_empty() {
            return Err(RecorderError::EmptyField);
        }
        let (address, https) = parse_address(input.address, input.https)?;
        let name = match input.name.trim() {
            "" => address.clone(),
            n => n.to_string(),
        };
        let wanted = name.to_lowercase();
        if self.entries.iter().any(|e| Some(e.recorder.id.as_str()) != except && e.recorder.name.to_lowercase() == wanted) {
            return Err(RecorderError::DuplicateName);
        }
        Ok(Recorder { id, name, address, https, login: login.to_string() })
    }

    fn index_of(&self, id: &str) -> Result<usize, RecorderError> {
        self.entries.iter().position(|e| e.recorder.id == id).ok_or(RecorderError::NotFound)
    }

    /// Écriture atomique, fichier lisible par l'utilisateur seul.
    fn write(&self, entries: &[Entry]) -> Result<(), RecorderError> {
        let io = |e: std::io::Error| RecorderError::Io(e.to_string());
        if self.read_only {
            return Err(RecorderError::Io("lecture seule".into()));
        }
        let recorders: Vec<_> = entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "id": e.recorder.id,
                    "name": e.recorder.name,
                    "address": e.recorder.address,
                    "https": e.recorder.https,
                    "login": seal::seal(e.recorder.login.as_bytes()),
                    "password": seal::seal(e.password.expose().as_bytes()),
                })
            })
            .collect();
        let json = serde_json::to_vec_pretty(&serde_json::json!({ "version": 1, "recorders": recorders }))
            .map_err(|e| RecorderError::Io(e.to_string()))?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        write_file_private(&self.path, &json).map_err(io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TmpDir;

    const PWD: &str = "S3cr3t-Unique!";

    fn input<'a>(name: &'a str, address: &'a str) -> RecorderInput<'a> {
        RecorderInput { name, address, https: false, login: "admin" }
    }

    #[test]
    fn addresses_are_host_and_optional_port_only() {
        assert_eq!(parse_address(" 192.168.1.20 ", false), Ok(("192.168.1.20".into(), false)));
        assert_eq!(parse_address("192.168.1.20:8080", false), Ok(("192.168.1.20:8080".into(), false)));
        assert_eq!(parse_address("NVR-1.site.local", true), Ok(("nvr-1.site.local".into(), true)));
        // Collée depuis un navigateur : le schéma l'emporte, la barre finale tombe.
        assert_eq!(parse_address("https://192.168.1.20/", false), Ok(("192.168.1.20".into(), true)));
        assert_eq!(parse_address("HTTP://192.168.1.20:81", true), Ok(("192.168.1.20:81".into(), false)));
        for bad in [
            "", "192.168.1.300", "192.168.1", "admin@192.168.1.20", "192.168.1.20/doc", "192.168.1.20?x=1",
            "192.168.1.20:0", "192.168.1.20:99999", "192.168.1.20:", "nvr site", "-nvr", "[fe80::1]", "a..b",
        ] {
            assert_eq!(parse_address(bad, false), Err(RecorderError::BadAddress), "{bad}");
        }
    }

    #[test]
    fn recorders_are_saved_sealed_and_reloaded() {
        let dir = TmpDir::new("lenscout-recorders");
        let path = dir.join("recorders.json");
        let mut book = RecorderBook::load(path.clone()).unwrap();
        let r = book.create(input("Entrepôt", "192.168.1.20:8080"), Secret::new(PWD.into())).unwrap();
        assert_eq!(r.base_url(), "http://192.168.1.20:8080");
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(PWD) && !raw.contains("admin"), "{raw}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let again = RecorderBook::load(path).unwrap();
        assert_eq!(again.list(), vec![r.clone()]);
        let c = again.credentials(&r.id).unwrap();
        assert_eq!((c.login.as_str(), c.password.expose()), ("admin", PWD));
    }

    #[test]
    fn name_defaults_to_address_and_must_be_unique() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut book = RecorderBook::load(dir.join("recorders.json")).unwrap();
        let r = book.create(input(" ", "10.0.0.5"), Secret::new(PWD.into())).unwrap();
        assert_eq!(r.name, "10.0.0.5");
        assert_eq!(
            book.create(input("10.0.0.5", "10.0.0.6"), Secret::new(PWD.into())).unwrap_err(),
            RecorderError::DuplicateName
        );
        assert_eq!(book.create(input("B", "10.0.0.6"), Secret::new(String::new())).unwrap_err(), RecorderError::EmptyField);
        assert_eq!(
            book.create(RecorderInput { login: " ", ..input("B", "10.0.0.6") }, Secret::new(PWD.into())).unwrap_err(),
            RecorderError::EmptyField
        );
        assert_eq!(book.create(input("B", "10.0.0.6/x"), Secret::new(PWD.into())).unwrap_err(), RecorderError::BadAddress);
        assert_eq!(book.list().len(), 1);
    }

    #[test]
    fn update_keeps_the_password_unless_a_new_one_is_given() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut book = RecorderBook::load(dir.join("recorders.json")).unwrap();
        let r = book.create(input("A", "10.0.0.5"), Secret::new(PWD.into())).unwrap();
        let u = book.update(&r.id, RecorderInput { https: true, ..input("A", "10.0.0.7") }, None).unwrap();
        assert_eq!(u.base_url(), "https://10.0.0.7");
        assert_eq!(book.password(&r.id).unwrap().expose(), PWD);
        book.update(&r.id, input("A", "10.0.0.7"), Some(Secret::new("autre".into()))).unwrap();
        assert_eq!(book.credentials(&r.id).unwrap().password.expose(), "autre");
        assert_eq!(book.update("zzz", input("A", "10.0.0.7"), None).unwrap_err(), RecorderError::NotFound);
        book.remove(&r.id).unwrap();
        assert!(book.list().is_empty());
        assert_eq!(book.remove(&r.id).unwrap_err(), RecorderError::NotFound);
    }

    #[test]
    fn debug_never_shows_login_or_password() {
        let dir = TmpDir::new("lenscout-recorders");
        let mut book = RecorderBook::load(dir.join("recorders.json")).unwrap();
        let r = book.create(RecorderInput { login: "installateur", ..input("A", "10.0.0.5") }, Secret::new(PWD.into())).unwrap();
        let shown = format!("{r:?} {book:?} {:?}", book.credentials(&r.id).unwrap());
        assert!(!shown.contains("installateur") && !shown.contains(PWD), "{shown}");
    }

    #[test]
    fn unreadable_file_is_set_aside_never_overwritten() {
        let dir = TmpDir::new("lenscout-recorders");
        let path = dir.join("recorders.json");
        std::fs::write(&path, b"{pas du json").unwrap();
        let mut book = load_or_quarantine(path.clone());
        assert!(book.list().is_empty());
        let aside: Vec<_> = std::fs::read_dir(&*dir).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
        assert!(aside.iter().any(|n| n.to_string_lossy().starts_with("recorders.json.corrupt-")), "{aside:?}");
        book.create(input("A", "10.0.0.5"), Secret::new(PWD.into())).unwrap();
        assert_eq!(RecorderBook::load(path).unwrap().list().len(), 1);
    }
}
