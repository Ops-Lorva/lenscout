//! Tout ce qui touche le réseau passe par ces traits ; les tests les
//! remplacent par des faux (`testing.rs`).

use std::net::SocketAddr;
use std::pin::Pin;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::Stream;

use crate::secret::Secret;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
}

/// Un mot de passe envoyé à une caméra va dans `body`, jamais dans `url`.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    pub url: String,
    pub body: Option<Vec<u8>>,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// En-tête ajouté par le client (jamais reçu de l'appareil : écrasé s'il y
/// est) à une réponse obtenue en répondant à un défi d'authentification
/// dans le même échange : l'appareil a exigé les identifiants et les a
/// acceptés.
pub const ANSWERED_CHALLENGE: &str = "x-lenscout-answered-challenge";

/// La réponse prouve les identifiants (voir `ANSWERED_CHALLENGE`).
pub fn answered_challenge(resp: &HttpResponse) -> bool {
    resp.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(ANSWERED_CHALLENGE))
}

#[derive(Clone)]
pub struct Credentials {
    pub login: String,
    pub password: Secret,
}

// Ni l'identifiant ni le mot de passe ne sortent dans un journal.
impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("login", &"***")
            .field("password", &self.password)
            .finish()
    }
}

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, NetError>> + Send>>;

#[async_trait]
pub trait CameraHttp: Send + Sync {
    async fn send(
        &self,
        req: HttpRequest,
        creds: Option<&Credentials>,
    ) -> Result<HttpResponse, NetError>;

    /// Réponse en flux ; le `body` de la `HttpResponse` rendue est vide.
    async fn stream(
        &self,
        req: HttpRequest,
        creds: Option<&Credentials>,
    ) -> Result<(HttpResponse, ByteStream), NetError>;
}

#[async_trait]
pub trait Datagram: Send + Sync {
    async fn send_to(&self, buf: &[u8], dest: SocketAddr) -> Result<(), NetError>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), NetError>;
}

#[derive(thiserror::Error, Debug)]
pub enum NetError {
    #[error("timeout")]
    Timeout,
    #[error("injoignable : {0}")]
    Unreachable(String),
    #[error("authentification refusée")]
    Auth,
    #[error("authentification Basic refusée en HTTP")]
    InsecureBasic,
    #[error("statut HTTP {0}")]
    Status(u16),
    #[error("erreur réseau : {0}")]
    Io(String),
    #[error("annulé")]
    Cancelled,
    /// Envoi refusé par le système (EPERM, EHOSTUNREACH) : sur macOS, le
    /// signe d'une permission « Réseau local » refusée à l'app.
    #[error("accès au réseau local refusé")]
    Denied,
}
