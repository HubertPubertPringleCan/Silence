//! The on-computer vault: one encrypted file in Silence's data folder. Nothing is sent anywhere.
//!
//! The master password is stretched with Argon2id (64 MiB, 3 passes) into a 256-bit key, and the
//! logins are sealed with XChaCha20-Poly1305 (fresh random nonce on every save). Both come from
//! the RustCrypto project; Silence doesn't implement any cryptography itself. Only the derived key
//! is kept in memory while unlocked, and `lock()` forgets it.

use crate::fsutil::{now_unix, write_private_atomic};
use crate::vault::{LoginEntry, VaultBackend, VaultState};
use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const FORMAT: &str = "silence-vault-1";
const NAME: &str = "local";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { m_kib: 64 * 1024, t: 3, p: 1 }
    }
}

#[derive(Serialize, Deserialize)]
struct VaultFile {
    format: String,
    kdf: KdfParams,
    salt: String,
    nonce: String,
    data: String,
    /// Which API keys are kept inside (names only, e.g. "addy"), so Silence can tell a key is
    /// saved while the vault is locked. The keys themselves are in the encrypted part.
    #[serde(default)]
    key_names: Vec<String>,
}

/// One saved login. Wiped from memory when dropped.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Item {
    pub id: String,
    pub name: String,
    pub username: String,
    pub password: String,
    pub uri: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub created: u64,
}

/// An API key kept in the vault (when the system keyring isn't available).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyItem {
    pub account: String,
    pub value: String,
}

#[derive(Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Contents {
    items: Vec<Item>,
    #[serde(default)]
    keys: Vec<KeyItem>,
}

struct Unlocked {
    key: Zeroizing<[u8; 32]>,
    salt: Vec<u8>,
    kdf: KdfParams,
}

type Shared = Arc<Mutex<Option<Unlocked>>>;

pub struct LocalVault {
    path: PathBuf,
    kdf: KdfParams,
    /// Shared by every `LocalVault` for the same file in this program, so unlocking it once
    /// (e.g. in the window) also opens the API keys kept in it.
    state: Shared,
}

fn shared_state(path: &Path) -> Shared {
    static OPEN: OnceLock<Mutex<HashMap<PathBuf, Shared>>> = OnceLock::new();
    let mut map = OPEN.get_or_init(Default::default).lock().unwrap();
    map.entry(path.to_path_buf()).or_insert_with(|| Arc::new(Mutex::new(None))).clone()
}

fn derive(password: &str, salt: &[u8], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|e| Error::vault(NAME, format!("key settings: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| Error::vault(NAME, format!("key derivation: {e}")))?;
    Ok(key)
}

fn b64d(s: &str, what: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| Error::vault(NAME, format!("the vault file is damaged ({what})")))
}

impl LocalVault {
    pub fn new(path: PathBuf) -> Self {
        let state = shared_state(&path);
        Self { path, kdf: KdfParams::default(), state }
    }

    /// Cheaper key settings, for tests only.
    pub fn with_params(path: PathBuf, kdf: KdfParams) -> Self {
        let state = shared_state(&path);
        Self { path, kdf, state }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_file(&self) -> Result<VaultFile> {
        let text = std::fs::read_to_string(&self.path)?;
        let f: VaultFile = serde_json::from_str(&text).map_err(|_| Error::vault(NAME, "the vault file is damaged"))?;
        if f.format != FORMAT {
            return Err(Error::vault(NAME, format!("unknown vault format {:?}", f.format)));
        }
        Ok(f)
    }

    fn open_with(&self, key: &[u8; 32], f: &VaultFile) -> Result<Contents> {
        let nonce = b64d(&f.nonce, "nonce")?;
        let data = b64d(&f.data, "data")?;
        if nonce.len() != 24 {
            return Err(Error::vault(NAME, "the vault file is damaged (nonce)"));
        }
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
        let plain = Zeroizing::new(
            cipher
                .decrypt(XNonce::from_slice(&nonce), Payload { msg: &data, aad: FORMAT.as_bytes() })
                .map_err(|_| Error::vault(NAME, "wrong master password (or the vault file was changed)"))?,
        );
        serde_json::from_slice(&plain).map_err(|_| Error::vault(NAME, "the vault contents are damaged"))
    }

    fn seal(&self, u: &Unlocked, contents: &Contents) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(contents).map_err(|e| Error::vault(NAME, e.to_string()))?);
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(u.key.as_ref()));
        let data = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: FORMAT.as_bytes() })
            .map_err(|_| Error::vault(NAME, "encryption failed"))?;
        let file = VaultFile {
            format: FORMAT.into(),
            kdf: u.kdf,
            salt: B64.encode(&u.salt),
            nonce: B64.encode(nonce),
            data: B64.encode(data),
            key_names: contents.keys.iter().map(|k| k.account.clone()).collect(),
        };
        let text = serde_json::to_string_pretty(&file).map_err(|e| Error::vault(NAME, e.to_string()))?;
        write_private_atomic(&self.path, text.as_bytes())
    }

    /// Reads the current contents with the key in memory. Re-read on every use, so the window
    /// and the browser extension's helper (separate programs) both see each other's saves.
    fn with_contents<T>(&self, f: impl FnOnce(&Unlocked, &mut Contents) -> Result<T>) -> Result<T> {
        let guard = self.state.lock().unwrap();
        let u = guard.as_ref().ok_or_else(|| Error::VaultLocked { vault: NAME.into() })?;
        let file = self.read_file()?;
        let mut contents = self.open_with(&u.key, &file)?;
        f(u, &mut contents)
    }

    /// Keeps an API key in the vault (replacing an older one for the same account).
    pub fn set_secret(&self, account: &str, value: &str) -> Result<()> {
        self.with_contents(|u, c| {
            c.keys.retain(|k| k.account != account);
            c.keys.push(KeyItem { account: account.into(), value: value.into() });
            self.seal(u, c)
        })
    }

    pub fn get_secret(&self, account: &str) -> Result<Option<SecretString>> {
        self.with_contents(|_, c| Ok(c.keys.iter().find(|k| k.account == account).map(|k| SecretString::from(k.value.clone()))))
    }

    pub fn delete_secret(&self, account: &str) -> Result<()> {
        self.with_contents(|u, c| {
            let before = c.keys.len();
            c.keys.retain(|k| k.account != account);
            if c.keys.len() != before {
                self.seal(u, c)?;
            }
            Ok(())
        })
    }

    /// Whether a key for `account` is kept inside (readable while locked: names only).
    pub fn has_secret(&self, account: &str) -> bool {
        self.read_file().map(|f| f.key_names.iter().any(|n| n == account)).unwrap_or(false)
    }

    /// Every saved login (for the extension's list and search).
    pub fn items(&self) -> Result<Vec<Item>> {
        self.with_contents(|_, c| Ok(c.items.clone()))
    }
}

impl VaultBackend for LocalVault {
    fn name(&self) -> &str {
        NAME
    }

    fn state(&self) -> VaultState {
        if !self.path.exists() {
            VaultState::NeedsSetup
        } else if self.state.lock().unwrap().is_some() {
            VaultState::Unlocked
        } else {
            VaultState::Locked
        }
    }

    fn ensure_unlocked(&self) -> Result<()> {
        match self.state() {
            VaultState::Unlocked => Ok(()),
            VaultState::NeedsSetup => Err(Error::VaultLocked { vault: NAME.into() }),
            _ => Err(Error::VaultLocked { vault: NAME.into() }),
        }
    }

    fn setup(&self, master_password: &SecretString) -> Result<()> {
        if self.path.exists() {
            return Err(Error::vault(NAME, "a vault already exists; unlock it instead"));
        }
        if master_password.expose_secret().chars().count() < 8 {
            return Err(Error::vault(NAME, "use a master password of at least 8 characters"));
        }
        let mut salt = vec![0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let key = derive(master_password.expose_secret(), &salt, self.kdf)?;
        let u = Unlocked { key, salt, kdf: self.kdf };
        self.seal(&u, &Contents::default())?;
        *self.state.lock().unwrap() = Some(u);
        Ok(())
    }

    fn unlock(&self, master_password: &SecretString) -> Result<()> {
        if !self.path.exists() {
            return Err(Error::vault(NAME, "no vault yet: create one with a master password first"));
        }
        let file = self.read_file()?;
        let salt = b64d(&file.salt, "salt")?;
        let key = derive(master_password.expose_secret(), &salt, file.kdf)?;
        // Opening proves the password is right.
        drop(self.open_with(&key, &file)?);
        *self.state.lock().unwrap() = Some(Unlocked { key, salt, kdf: file.kdf });
        Ok(())
    }

    fn lock(&self) {
        *self.state.lock().unwrap() = None;
    }

    fn save_login(&self, entry: &LoginEntry) -> Result<String> {
        self.with_contents(|u, c| {
            let mut idb = [0u8; 8];
            OsRng.fill_bytes(&mut idb);
            let id: String = idb.iter().map(|b| format!("{b:02x}")).collect();
            c.items.push(Item {
                id: id.clone(),
                name: entry.name.clone(),
                username: entry.username.clone(),
                password: entry.password.expose_secret().to_string(),
                uri: entry.uri.clone(),
                notes: entry.notes.clone(),
                created: now_unix(),
            });
            self.seal(u, c)?;
            Ok(id)
        })
    }

    fn exists_for_site(&self, site: &str) -> Result<bool> {
        self.with_contents(|_, c| Ok(c.items.iter().any(|i| i.name == site)))
    }

    fn get_password(&self, item_id: &str) -> Result<SecretString> {
        self.with_contents(|_, c| {
            c.items
                .iter()
                .find(|i| i.id == item_id)
                .map(|i| SecretString::from(i.password.clone()))
                .ok_or_else(|| Error::vault(NAME, "that login isn't in the vault"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quick(path: PathBuf) -> LocalVault {
        LocalVault::with_params(path, KdfParams { m_kib: 1024, t: 1, p: 1 })
    }

    fn entry(pw: &str) -> LoginEntry {
        LoginEntry {
            name: "example.com".into(),
            username: "a@b.c".into(),
            password: SecretString::from(pw.to_string()),
            uri: "https://example.com".into(),
            notes: String::new(),
        }
    }

    #[test]
    fn setup_save_lock_unlock() {
        let dir = std::env::temp_dir().join(format!("silence-lv-{}", crate::index::Identity::new_id()));
        let path = dir.join("vault.json");
        let v = quick(path.clone());
        assert_eq!(v.state(), VaultState::NeedsSetup);
        assert!(v.setup(&SecretString::from("short".to_string())).is_err());
        v.setup(&SecretString::from("correct horse battery".to_string())).unwrap();
        let id = v.save_login(&entry("pa55-W0rd!")).unwrap();
        assert!(v.exists_for_site("example.com").unwrap());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("pa55") && !text.contains("example.com") && !text.contains("a@b.c"), "plaintext leaked into the file");

        // A second program (the extension's helper) unlocks the same file and sees the login.
        let other = quick(path.clone());
        assert!(other.unlock(&SecretString::from("wrong password!".to_string())).is_err());
        other.unlock(&SecretString::from("correct horse battery".to_string())).unwrap();
        assert_eq!(other.get_password(&id).unwrap().expose_secret(), "pa55-W0rd!");
        other.save_login(&entry("second")).unwrap();
        assert_eq!(v.items().unwrap().len(), 2);

        v.lock();
        assert!(matches!(v.get_password(&id), Err(Error::VaultLocked { .. })));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn keeps_api_keys_when_there_is_no_keyring() {
        let dir = std::env::temp_dir().join(format!("silence-lv-{}", crate::index::Identity::new_id()));
        let path = dir.join("vault.json");
        let v = quick(path.clone());
        v.setup(&SecretString::from("correct horse battery".to_string())).unwrap();
        v.set_secret("addy", "tok-1234").unwrap();
        v.set_secret("addy", "tok-5678").unwrap();
        assert!(v.has_secret("addy"));
        assert!(!v.has_secret("simplelogin"));
        // Another handle on the same file in this program shares the unlocked state.
        let w = quick(path.clone());
        assert_eq!(w.state(), VaultState::Unlocked);
        assert_eq!(w.get_secret("addy").unwrap().unwrap().expose_secret(), "tok-5678");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("tok-5678"), "the key is encrypted");
        v.lock();
        assert!(w.has_secret("addy"), "the name is readable while locked");
        assert!(w.get_secret("addy").is_err());
        w.unlock(&SecretString::from("correct horse battery".to_string())).unwrap();
        w.delete_secret("addy").unwrap();
        assert!(!v.has_secret("addy"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tampering_is_detected() {
        let dir = std::env::temp_dir().join(format!("silence-lv-{}", crate::index::Identity::new_id()));
        let path = dir.join("vault.json");
        let v = quick(path.clone());
        v.setup(&SecretString::from("correct horse battery".to_string())).unwrap();
        v.save_login(&entry("x")).unwrap();
        let mut f: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut data = B64.decode(f["data"].as_str().unwrap()).unwrap();
        data[0] ^= 1;
        f["data"] = B64.encode(data).into();
        std::fs::write(&path, f.to_string()).unwrap();
        let w = quick(path);
        w.lock();
        assert!(w.unlock(&SecretString::from("correct horse battery".to_string())).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
