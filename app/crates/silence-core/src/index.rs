//! The local index: which alias belongs to which site. A single JSON file, readable by this user
//! only, holding no passwords or tokens.

use crate::alias::AliasStats;
use crate::browser::Family;
use crate::fsutil::{now_unix, write_private_atomic};
use crate::{Error, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Identity {
    pub id: String,
    pub domain: String,
    pub alias_email: String,
    pub alias_id: String,
    pub alias_provider: String,
    #[serde(default = "yes")]
    pub alias_active: bool,
    pub vault: String,
    pub vault_item_id: String,
    /// Browser key (e.g. "firefox", "brave"); `None` until the identity is first opened.
    #[serde(default)]
    pub browser: Option<String>,
    #[serde(default)]
    pub browser_family: Option<Family>,
    /// The isolated profile folder for this identity.
    #[serde(default)]
    pub browser_profile: Option<String>,
    #[serde(default)]
    pub use_vpn: bool,
    pub created_at: u64,
    #[serde(default)]
    pub last_opened: Option<u64>,
    #[serde(default)]
    pub stats: Option<AliasStats>,
    #[serde(default)]
    pub stats_at: Option<u64>,
}

fn yes() -> bool {
    true
}

impl Identity {
    pub fn new_id() -> String {
        let mut b = [0u8; 8];
        OsRng.fill_bytes(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Mail received (forwarded + blocked), when stats are known.
    pub fn mail_volume(&self) -> Option<u64> {
        self.stats.as_ref().map(|s| s.forwarded + s.blocked)
    }

    /// Gets mail but the site hasn't been opened through Silence for `stale_days`: maybe leaked or sold.
    pub fn looks_leaked(&self, stale_days: u32, now: u64) -> bool {
        let Some(vol) = self.mail_volume() else { return false };
        if vol == 0 || stale_days == 0 {
            return false;
        }
        let last = self.last_opened.unwrap_or(self.created_at);
        now.saturating_sub(last) > u64::from(stale_days) * 86_400
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct IndexFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    identities: Vec<Identity>,
    /// Last public IP seen with the VPN off: lets the kill switch compare even when the VPN was
    /// already connected before Silence started. Only an IP address, kept locally.
    #[serde(default)]
    last_real_ip: Option<String>,
}

pub struct Index {
    path: Option<PathBuf>,
    file: IndexFile,
}

impl Index {
    /// An index that is never written (tests, demo data).
    pub fn in_memory(identities: Vec<Identity>) -> Self {
        Self { path: None, file: IndexFile { version: 1, identities, last_real_ip: None } }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file = match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| Error::Index(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => IndexFile { version: 1, ..Default::default() },
            Err(e) => return Err(e.into()),
        };
        Ok(Self { path: Some(path.to_path_buf()), file })
    }

    /// Re-reads the file: the window, the command line and the browser extension's helper are
    /// separate programs that all write it, so each change starts from the newest version.
    pub fn reload(&mut self) -> Result<()> {
        if let Some(path) = &self.path {
            if path.exists() {
                let fresh = Index::load(path)?;
                self.file = fresh.file;
            }
        }
        Ok(())
    }

    /// When the file last changed (to notice changes made by the other programs).
    pub fn modified(&self) -> Option<std::time::SystemTime> {
        self.path.as_ref().and_then(|p| std::fs::metadata(p).ok()).and_then(|m| m.modified().ok())
    }

    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        let mut file = self.file.clone();
        file.version = 1;
        let text = serde_json::to_string_pretty(&file).map_err(|e| Error::Index(e.to_string()))?;
        write_private_atomic(path, text.as_bytes())
    }

    pub fn identities(&self) -> &[Identity] {
        &self.file.identities
    }

    pub fn find(&self, domain: &str) -> Option<&Identity> {
        self.file.identities.iter().find(|i| i.domain == domain)
    }

    /// The identity for a page's host: the exact domain, or the closest parent domain
    /// (a login at accounts.example.com uses the example.com identity).
    pub fn find_for_host(&self, host: &str) -> Option<&Identity> {
        self.file
            .identities
            .iter()
            .filter(|i| host == i.domain || host.ends_with(&format!(".{}", i.domain)))
            .max_by_key(|i| i.domain.len())
    }

    pub fn find_mut(&mut self, domain: &str) -> Option<&mut Identity> {
        self.file.identities.iter_mut().find(|i| i.domain == domain)
    }

    /// Adds or replaces (by domain) and saves.
    pub fn upsert(&mut self, identity: Identity) -> Result<()> {
        self.reload()?;
        match self.file.identities.iter_mut().find(|i| i.domain == identity.domain) {
            Some(existing) => *existing = identity,
            None => self.file.identities.push(identity),
        }
        self.file.identities.sort_by(|a, b| a.domain.cmp(&b.domain));
        self.save()
    }

    pub fn update<F: FnOnce(&mut Identity)>(&mut self, domain: &str, f: F) -> Result<()> {
        self.reload()?;
        let id = self.find_mut(domain).ok_or_else(|| Error::Index(format!("no identity for {domain}")))?;
        f(id);
        self.save()
    }

    pub fn remove(&mut self, domain: &str) -> Result<Option<Identity>> {
        self.reload()?;
        let pos = self.file.identities.iter().position(|i| i.domain == domain);
        let removed = pos.map(|p| self.file.identities.remove(p));
        self.save()?;
        Ok(removed)
    }

    pub fn last_real_ip(&self) -> Option<&str> {
        self.file.last_real_ip.as_deref()
    }

    pub fn set_last_real_ip(&mut self, ip: &str) -> Result<()> {
        self.reload()?;
        if self.file.last_real_ip.as_deref() != Some(ip) {
            self.file.last_real_ip = Some(ip.to_string());
            self.save()?;
        }
        Ok(())
    }

    pub fn touch_opened(&mut self, domain: &str) -> Result<()> {
        self.update(domain, |i| i.last_opened = Some(now_unix()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(domain: &str) -> Identity {
        Identity {
            id: Identity::new_id(),
            domain: domain.into(),
            alias_email: format!("x@{domain}"),
            alias_id: "1".into(),
            alias_provider: "addy".into(),
            alias_active: true,
            vault: "bitwarden".into(),
            vault_item_id: "v1".into(),
            browser: None,
            browser_family: None,
            browser_profile: None,
            use_vpn: false,
            created_at: 1000,
            last_opened: None,
            stats: None,
            stats_at: None,
        }
    }

    #[test]
    fn round_trip_and_private_file() {
        let dir = std::env::temp_dir().join(format!("silence-index-{}", Identity::new_id()));
        let path = dir.join("index.json");
        let mut idx = Index::load(&path).unwrap();
        idx.upsert(sample("b.com")).unwrap();
        idx.upsert(sample("a.com")).unwrap();
        let again = Index::load(&path).unwrap();
        assert_eq!(again.identities().len(), 2);
        assert_eq!(again.identities()[0].domain, "a.com");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.to_lowercase().contains("password"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn two_programs_dont_overwrite_each_other() {
        let dir = std::env::temp_dir().join(format!("silence-index-{}", Identity::new_id()));
        let path = dir.join("index.json");
        let mut window = Index::load(&path).unwrap();
        let mut helper = Index::load(&path).unwrap();
        window.upsert(sample("a.com")).unwrap();
        helper.upsert(sample("b.com")).unwrap();
        window.update("a.com", |i| i.use_vpn = true).unwrap();
        let fin = Index::load(&path).unwrap();
        assert_eq!(fin.identities().len(), 2);
        assert!(fin.find("a.com").unwrap().use_vpn);
        assert_eq!(fin.find_for_host("login.b.com").unwrap().domain, "b.com");
        assert!(fin.find_for_host("notb.com").is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn leak_heuristic() {
        let mut i = sample("a.com");
        assert!(!i.looks_leaked(90, 1000 + 200 * 86_400));
        i.stats = Some(AliasStats { forwarded: 5, ..Default::default() });
        assert!(i.looks_leaked(90, 1000 + 200 * 86_400));
        i.last_opened = Some(1000 + 150 * 86_400);
        assert!(!i.looks_leaked(90, 1000 + 200 * 86_400));
    }
}
