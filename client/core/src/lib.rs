//! portti client core.
//!
//! Everything a portti client does that is not UI or OS plumbing: talking to the
//! gateway portal (`https://login.portti`), the native IdP (identity token +
//! IdP refresh token), the token exchange that gives this device's channel a
//! person's session, and keeping that alive. Front ends (a CLI today, a GUI or
//! a mobile app later) use it through a small C ABI ([`ffi`]) where every
//! operation is `method name + JSON args -> JSON result`; the same commands are
//! what a privileged local service would accept over IPC.
//!
//! Device enrollment (key pair made here) and the tunnel are in [`device`]. A
//! tunnel is WireGuard ([`wg`]: one model, kernel or userspace backend) plus
//! the OS network side ([`net`]: address, default route).

pub mod agent;
pub mod api;
pub mod device;
pub mod ffi;
pub mod heartbeat;
pub mod ipc;
pub mod net;
pub mod probe;
pub mod state;
pub mod tunnel_ops;
pub mod wg;

pub use api::{Client, Config};

/// Error classes a front end can act on without parsing messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// No usable identity: a person has to log in (`login`).
    LoginNeeded,
    /// Credentials or token refused.
    Denied,
    /// Too many failed attempts; retry later.
    Throttled,
    /// The gateway / auth service could not be reached or answered oddly.
    Unavailable,
    /// The call itself was wrong (bad args, unknown method, bad config).
    Invalid,
    /// Local storage problem.
    Io,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::LoginNeeded => "login_needed",
            Kind::Denied => "denied",
            Kind::Throttled => "throttled",
            Kind::Unavailable => "unavailable",
            Kind::Invalid => "invalid",
            Kind::Io => "io",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Error {
    pub kind: Kind,
    pub message: String,
}

impl Error {
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Error {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind.as_str(), self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
