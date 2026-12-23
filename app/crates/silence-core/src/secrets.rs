//! API keys and the mailbox password.
//!
//! First choice: the OS keyring (Secret Service on Linux, Keychain on macOS, Credential Manager
//! on Windows), service `silence`, account = provider name. When there is no keyring to talk to
//! (sandboxed apps such as Flatpaks without the portal, minimal desktops), keys are kept inside
//! Silence's own encrypted vault instead — saving or reading them then needs the vault unlocked.

use crate::localvault::LocalVault;
use crate::vault::{VaultBackend, VaultState};
use crate::{Error, Result};
use secrecy::SecretString;
use std::path::PathBuf;
use std::sync::Mutex;

pub const SERVICE: &str = "silence";
/// The app's previous name; tokens saved under it are moved on first use.
const OLD_SERVICE: &str = "idhub";

/// Where a key is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Where {
    Env,
    Keyring,
    /// Inside the Silence vault (the keyring wasn't available).
    Vault,
    /// Inside the Silence vault, which is locked right now.
    VaultLocked,
}

impl Where {
    pub fn label(self) -> &'static str {
        match self {
            Where::Env => "from the environment",
            Where::Keyring => "in your system keyring",
            Where::Vault => "in your encrypted Silence vault",
            Where::VaultLocked => "in your Silence vault (locked: unlock it to use the key)",
        }
    }
}

static VAULT_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Which vault file holds keys when there's no keyring (set when the vault is opened).
pub fn set_vault_path(p: PathBuf) {
    *VAULT_PATH.lock().unwrap() = Some(p);
}

fn vault() -> Option<LocalVault> {
    let p = VAULT_PATH.lock().unwrap().clone().or_else(|| crate::config::Paths::discover().ok().map(|p| p.vault_file()))?;
    Some(LocalVault::new(p))
}

// The real system's keyring through `secret-tool` (libsecret), for when Silence runs in a
// sandbox that can't talk to it directly. The key goes in through the program's input.
fn system_tool() -> bool {
    crate::host::sandboxed() && crate::proc::which("secret-tool").is_some()
}

fn st(args: &[&str], input: Option<&str>) -> Option<crate::proc::Output> {
    let mut c = std::process::Command::new("secret-tool");
    c.args(args);
    crate::proc::run(&mut c, input.map(|s| zeroize::Zeroizing::new(s.to_string())), std::time::Duration::from_secs(20)).ok()
}

fn st_lookup(account: &str) -> Option<String> {
    if !system_tool() {
        return None;
    }
    st(&["lookup", "service", SERVICE, "account", account], None)
        .filter(|o| o.success)
        .map(|o| o.stdout.trim_end_matches(['\r', '\n']).to_string())
        .filter(|t| !t.is_empty())
}

fn st_store(account: &str, token: &str) -> bool {
    system_tool()
        && st(&["store", "--label", &format!("Silence: {account}"), "service", SERVICE, "account", account], Some(token)).is_some_and(|o| o.success)
        && st_lookup(account).as_deref() == Some(token)
}

fn entry(account: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(SERVICE, account).map_err(|e| Error::Keyring(e.to_string()))
}

/// Saves a key: the keyring when there is one, otherwise the (unlocked) Silence vault.
pub fn set_token(account: &str, token: &str) -> Result<Where> {
    let token = token.trim();
    if token.is_empty() {
        return Err(Error::Keyring("the key is empty".into()));
    }
    let keyring_err = match entry(account).and_then(|e| e.set_password(token).map_err(|e| Error::Keyring(e.to_string()))) {
        Ok(()) => {
            // Make sure the keyring really kept it (some setups accept and drop writes).
            if matches!(entry(account).and_then(|e| e.get_password().map_err(|e| Error::Keyring(e.to_string()))), Ok(ref t) if t == token) {
                return Ok(Where::Keyring);
            }
            "the system keyring didn't keep it".to_string()
        }
        Err(e) => e.to_string(),
    };
    if st_store(account, token) {
        return Ok(Where::Keyring);
    }
    let v = vault().ok_or_else(|| Error::Keyring(format!("no keyring here ({keyring_err}) and no Silence vault")))?;
    match v.state() {
        VaultState::Unlocked => {
            v.set_secret(account, token)?;
            Ok(Where::Vault)
        }
        VaultState::NeedsSetup => Err(Error::Keyring(
            "this computer's keyring isn't reachable from Silence, so keys are kept in your Silence vault — create the vault first (Password vault step)".into(),
        )),
        _ => Err(Error::Keyring(
            "this computer's keyring isn't reachable from Silence, so keys are kept in your Silence vault — unlock the vault first, then save again".into(),
        )),
    }
}

/// The stored key, or `None` when there isn't one.
pub fn get_token(account: &str) -> Result<Option<SecretString>> {
    let keyring_failed = match entry(account).map(|e| e.get_password()) {
        Ok(Ok(t)) => return Ok(Some(SecretString::from(t))),
        Ok(Err(keyring::Error::NoEntry)) => {
            // Saved while the app was still called idhub: move it to the new name.
            if let Ok(old) = keyring::Entry::new(OLD_SERVICE, account) {
                if let Ok(t) = old.get_password() {
                    let _ = set_token(account, &t);
                    let _ = old.delete_credential();
                    return Ok(Some(SecretString::from(t)));
                }
            }
            false
        }
        _ => true,
    };
    if let Some(t) = st_lookup(account) {
        return Ok(Some(SecretString::from(t)));
    }
    let Some(v) = vault() else { return Ok(None) };
    match v.state() {
        VaultState::Unlocked => v.get_secret(account),
        VaultState::Locked if v.has_secret(account) => Err(Error::Keyring(format!(
            "the {account} key is kept in your Silence vault, which is locked: unlock it first"
        ))),
        _ if keyring_failed => Ok(None),
        _ => Ok(None),
    }
}

/// Where a key is kept, without reading it (`None`: not saved anywhere).
pub fn token_location(account: &str) -> Option<Where> {
    let var = format!("SILENCE_TOKEN_{}", account.to_ascii_uppercase().replace('-', "_"));
    if std::env::var(&var).is_ok_and(|t| !t.trim().is_empty()) {
        return Some(Where::Env);
    }
    if matches!(entry(account).map(|e| e.get_password()), Ok(Ok(_))) || st_lookup(account).is_some() {
        return Some(Where::Keyring);
    }
    let v = vault()?;
    if !v.has_secret(account) {
        return None;
    }
    Some(if v.state() == VaultState::Unlocked { Where::Vault } else { Where::VaultLocked })
}

pub fn delete_token(account: &str) -> Result<()> {
    if let Ok(e) = entry(account) {
        let _ = e.delete_credential();
    }
    if system_tool() {
        let _ = st(&["clear", "service", SERVICE, "account", account], None);
    }
    if let Some(v) = vault() {
        if v.state() == VaultState::Unlocked {
            v.delete_secret(account)?;
        } else if v.has_secret(account) {
            return Err(Error::Keyring("unlock your Silence vault to remove the key kept in it".into()));
        }
    }
    Ok(())
}

/// Key for a provider: the `SILENCE_TOKEN_<PROVIDER>` environment variable (handy for scripts and
/// tests) first, then the keyring, then the Silence vault.
pub fn token_for(provider: &str) -> Result<SecretString> {
    let var = format!("SILENCE_TOKEN_{}", provider.to_ascii_uppercase().replace('-', "_"));
    if let Ok(t) = std::env::var(&var) {
        if !t.trim().is_empty() {
            return Ok(SecretString::from(t.trim().to_string()));
        }
    }
    get_token(provider)?.ok_or_else(|| {
        Error::Keyring(format!("no API key for {provider} yet: add it in Get started > Email aliases, or with `silence config set-token {provider}`"))
    })
}

/// `••••••••3f9a`: enough to recognise a key without showing it.
pub fn masked(token: &str) -> String {
    let n = token.chars().count();
    let tail: String = token.chars().skip(n.saturating_sub(4)).collect();
    format!("{}{tail}", "•".repeat(n.saturating_sub(4).clamp(4, 12)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falls_back_to_the_vault_without_a_keyring() {
        use crate::localvault::KdfParams;
        use secrecy::ExposeSecret;
        let dir = std::env::temp_dir().join(format!("silence-sec-{}", crate::index::Identity::new_id()));
        let path = dir.join("vault.json");
        set_vault_path(path.clone());
        if system_tool() {
            // The real system's keyring is reachable: never write test keys into it.
            return;
        }
        let account = format!("silence-test-{}", crate::index::Identity::new_id());
        let v = LocalVault::with_params(path.clone(), KdfParams { m_kib: 1024, t: 1, p: 1 });
        // No vault yet and no keyring: a clear reason, not silence.
        let first = set_token(&account, "key-0001");
        if matches!(first, Ok(Where::Keyring)) {
            // This computer has a working keyring: nothing to fall back from. Clean up.
            let _ = delete_token(&account);
            return;
        }
        assert!(first.unwrap_err().to_string().contains("create the vault first"));
        v.setup(&SecretString::from("correct horse battery".to_string())).unwrap();
        assert_eq!(set_token(&account, "  key-abcd1234  ").unwrap(), Where::Vault);
        assert_eq!(get_token(&account).unwrap().unwrap().expose_secret(), "key-abcd1234");
        assert_eq!(token_location(&account), Some(Where::Vault));
        v.lock();
        assert_eq!(token_location(&account), Some(Where::VaultLocked), "still counts as saved while locked");
        assert!(get_token(&account).unwrap_err().to_string().contains("locked"));
        assert!(set_token(&account, "x").unwrap_err().to_string().contains("unlock the vault"));
        v.unlock(&SecretString::from("correct horse battery".to_string())).unwrap();
        delete_token(&account).unwrap();
        assert_eq!(token_location(&account), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn masks_keys() {
        assert_eq!(masked("abcdefgh1234"), "••••••••1234");
        assert_eq!(masked("ab"), "••••ab");
    }
}
