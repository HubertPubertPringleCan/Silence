use thiserror::Error;

/// Errors from the core. Messages never contain secrets (tokens, passwords, session keys).
#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration: {0}")]
    Config(String),
    #[error("site name: {0}")]
    Domain(String),
    #[error("password generator: {0}")]
    Password(String),
    #[error("network: {0}")]
    Http(String),
    #[error("alias service {provider}: {msg}")]
    Alias { provider: String, msg: String },
    #[error("vault {vault}: {msg}")]
    Vault { vault: String, msg: String },
    #[error("vault {vault} is locked")]
    VaultLocked { vault: String },
    #[error("VPN {vpn}: {msg}")]
    Vpn { vpn: String, msg: String },
    #[error("kill switch: {0}")]
    KillSwitch(String),
    #[error("browser: {0}")]
    Browser(String),
    #[error("browser {key} is not installed{}", alternatives_text(.alternatives))]
    BrowserMissing { key: String, alternatives: Vec<String> },
    #[error("index: {0}")]
    Index(String),
    #[error("keyring: {0}")]
    Keyring(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

fn alternatives_text(alts: &[String]) -> String {
    if alts.is_empty() {
        String::new()
    } else {
        format!(" (same-family browsers you have: {})", alts.join(", "))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn alias(provider: &str, msg: impl Into<String>) -> Self {
        Error::Alias { provider: provider.to_string(), msg: msg.into() }
    }
    pub fn vault(vault: &str, msg: impl Into<String>) -> Self {
        Error::Vault { vault: vault.to_string(), msg: msg.into() }
    }
    pub fn vpn(vpn: &str, msg: impl Into<String>) -> Self {
        Error::Vpn { vpn: vpn.to_string(), msg: msg.into() }
    }
}
