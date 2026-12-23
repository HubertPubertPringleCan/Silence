//! Password vaults (open source), driven through their official command-line tools so Silence never
//! reimplements their crypto: Bitwarden/Vaultwarden via `bw`, KeePassXC via `keepassxc-cli`.
//! Master passwords go to them through stdin or the environment, never the command line.

use crate::proc::{run, which, Output};
use crate::{Error, Result};
use base64::Engine;
use secrecy::{ExposeSecret, SecretString};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(90);

/// One login to store. The password is a `SecretString`: zeroized on drop, redacted in `Debug`.
pub struct LoginEntry {
    pub name: String,
    pub username: String,
    pub password: SecretString,
    pub uri: String,
    pub notes: String,
}

impl std::fmt::Debug for LoginEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginEntry")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("uri", &self.uri)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultState {
    /// The tool isn't installed or not found.
    Missing,
    /// Bitwarden: not logged in (`bw login` first).
    LoggedOut,
    /// The on-computer vault doesn't exist yet: choose a master password to create it.
    NeedsSetup,
    Locked,
    Unlocked,
}

pub trait VaultBackend: Send + Sync {
    fn name(&self) -> &str;
    fn ensure_unlocked(&self) -> Result<()>;
    fn save_login(&self, entry: &LoginEntry) -> Result<String>;
    fn exists_for_site(&self, site: &str) -> Result<bool>;
    /// Reads a saved password back (for "Copy password").
    fn get_password(&self, item_id: &str) -> Result<SecretString>;
    fn state(&self) -> VaultState;
    /// Unlocks with a master password typed by the person; kept in memory only.
    fn unlock(&self, master_password: &SecretString) -> Result<()>;
    /// Forgets the in-memory session.
    fn lock(&self);
    /// Creates a new vault protected by this master password (on-computer vault only).
    fn setup(&self, _master_password: &SecretString) -> Result<()> {
        Err(Error::vault(self.name(), "this vault is created with its own app"))
    }
}

fn fail(vault: &str, what: &str, out: &Output) -> Error {
    Error::vault(vault, format!("{what} failed: {}", out.reason()))
}

// ---------------------------------------------------------------- Bitwarden / Vaultwarden

pub struct Bitwarden {
    bw: String,
    folder_id: Option<String>,
    /// `BW_SESSION`, in memory only.
    session: Mutex<Option<SecretString>>,
}

impl Bitwarden {
    pub fn new(bw_path: &str, folder_id: Option<String>) -> Self {
        Self { bw: bw_path.to_string(), folder_id, session: Mutex::new(None) }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.bw);
        c.args(args).arg("--nointeraction");
        if let Some(s) = self.session.lock().unwrap().as_ref() {
            c.env("BW_SESSION", s.expose_secret());
        }
        c
    }

    fn exec(&self, args: &[&str], stdin: Option<Zeroizing<String>>) -> Result<Output> {
        run(&mut self.cmd(args), stdin, TIMEOUT).map_err(|e| Error::vault("bitwarden", format!("could not run {}: {e}", self.bw)))
    }

    fn status_json(&self) -> Result<serde_json::Value> {
        let out = self.exec(&["status"], None)?;
        // `bw status` prints JSON even when locked; take the last JSON line (update notices may precede it).
        let line = out.stdout.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("");
        serde_json::from_str(line).map_err(|_| fail("bitwarden", "bw status", &out))
    }

    pub fn build_item_json(&self, entry: &LoginEntry) -> Zeroizing<String> {
        let item = serde_json::json!({
            "type": 1,
            "name": entry.name,
            "notes": entry.notes,
            "favorite": false,
            "folderId": self.folder_id,
            "organizationId": null,
            "fields": [],
            "reprompt": 0,
            "login": {
                "username": entry.username,
                "password": entry.password.expose_secret(),
                "uris": [ { "match": null, "uri": entry.uri } ],
                "totp": null
            }
        });
        Zeroizing::new(item.to_string())
    }
}

impl VaultBackend for Bitwarden {
    fn name(&self) -> &str {
        "bitwarden"
    }

    fn state(&self) -> VaultState {
        if which(&self.bw).is_none() {
            return VaultState::Missing;
        }
        match self.status_json() {
            Ok(v) => match v.get("status").and_then(|s| s.as_str()) {
                Some("unlocked") => VaultState::Unlocked,
                Some("locked") => VaultState::Locked,
                Some("unauthenticated") => VaultState::LoggedOut,
                _ => VaultState::Locked,
            },
            Err(_) => VaultState::Missing,
        }
    }

    fn ensure_unlocked(&self) -> Result<()> {
        match self.state() {
            VaultState::Unlocked => Ok(()),
            VaultState::Locked | VaultState::NeedsSetup => Err(Error::VaultLocked { vault: "bitwarden".into() }),
            VaultState::LoggedOut => Err(Error::vault(
                "bitwarden",
                "not logged in: run `bw login` once (for Vaultwarden first `bw config server <url>`)",
            )),
            VaultState::Missing => Err(Error::vault("bitwarden", format!("the Bitwarden CLI ({}) was not found", self.bw))),
        }
    }

    fn unlock(&self, master_password: &SecretString) -> Result<()> {
        // The password travels in an environment variable read by `--passwordenv`, never argv.
        let mut c = Command::new(&self.bw);
        c.args(["unlock", "--raw", "--nointeraction", "--passwordenv", "SILENCE_BW_PASSWORD"])
            .env("SILENCE_BW_PASSWORD", master_password.expose_secret())
            .env_remove("BW_SESSION");
        let out = run(&mut c, None, TIMEOUT).map_err(|e| Error::vault("bitwarden", format!("could not run bw: {e}")))?;
        let key = out.stdout.trim().to_string();
        if !out.success || key.is_empty() || key.contains(' ') {
            return Err(Error::vault("bitwarden", format!("unlock failed: {}", out.reason())));
        }
        *self.session.lock().unwrap() = Some(SecretString::from(key));
        Ok(())
    }

    fn lock(&self) {
        *self.session.lock().unwrap() = None;
    }

    fn save_login(&self, entry: &LoginEntry) -> Result<String> {
        let json = self.build_item_json(entry);
        let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(json.as_bytes()));
        let out = self.exec(&["create", "item"], Some(encoded))?;
        if !out.success {
            return Err(fail("bitwarden", "bw create item", &out));
        }
        let line = out.stdout.lines().rev().find(|l| l.trim_start().starts_with('{')).unwrap_or("");
        let v: serde_json::Value = serde_json::from_str(line).map_err(|_| fail("bitwarden", "bw create item", &out))?;
        let id = v.get("id").and_then(|i| i.as_str()).ok_or_else(|| Error::vault("bitwarden", "no item id in answer"))?;
        // Best effort: a failed sync doesn't undo the saved item; the next sync uploads it.
        let _ = self.exec(&["sync"], None);
        Ok(id.to_string())
    }

    fn exists_for_site(&self, site: &str) -> Result<bool> {
        let out = self.exec(&["list", "items", "--search", site], None)?;
        if !out.success {
            return Err(fail("bitwarden", "bw list items", &out));
        }
        let v: serde_json::Value = serde_json::from_str(out.stdout.trim()).unwrap_or(serde_json::Value::Null);
        let items = v.as_array().cloned().unwrap_or_default();
        Ok(items.iter().any(|it| {
            it.get("name").and_then(|n| n.as_str()) == Some(site)
                || it
                    .pointer("/login/uris")
                    .and_then(|u| u.as_array())
                    .map(|uris| uris.iter().any(|u| u.get("uri").and_then(|x| x.as_str()).is_some_and(|x| uri_matches(x, site))))
                    .unwrap_or(false)
        }))
    }

    fn get_password(&self, item_id: &str) -> Result<SecretString> {
        let out = self.exec(&["get", "password", item_id], None)?;
        if !out.success {
            return Err(fail("bitwarden", "bw get password", &out));
        }
        Ok(SecretString::from(out.stdout.trim_end_matches(['\r', '\n']).to_string()))
    }
}

fn uri_matches(uri: &str, site: &str) -> bool {
    crate::domain::normalize_site(uri).map(|d| d == site || d.ends_with(&format!(".{site}"))).unwrap_or(false)
}

// ---------------------------------------------------------------- KeePassXC

pub struct KeePassXc {
    cli: String,
    database: PathBuf,
    group: String,
    /// The database password, typed by the person, in memory only.
    db_password: Mutex<Option<SecretString>>,
}

impl KeePassXc {
    pub fn new(cli_path: &str, database: PathBuf, group: &str) -> Self {
        Self { cli: cli_path.to_string(), database, group: group.trim_matches('/').to_string(), db_password: Mutex::new(None) }
    }

    fn exec(&self, args: &[&str], extra_stdin: Option<&str>) -> Result<Output> {
        let pw = self.db_password.lock().unwrap().as_ref().map(|p| p.expose_secret().to_string());
        let pw = pw.ok_or_else(|| Error::VaultLocked { vault: "keepassxc".into() })?;
        let mut input = Zeroizing::new(pw);
        input.push('\n');
        if let Some(more) = extra_stdin {
            input.push_str(more);
            input.push('\n');
        }
        let words = shell_words::split(&self.cli).unwrap_or_else(|_| vec![self.cli.clone()]);
        let (prog, pre) = words.split_first().ok_or_else(|| Error::vault("keepassxc", "cli_path is empty"))?;
        let mut c = Command::new(prog);
        c.args(pre).arg(args[0]).arg("-q").arg(&self.database).args(&args[1..]);
        run(&mut c, Some(input), TIMEOUT).map_err(|e| Error::vault("keepassxc", format!("could not run {}: {e}", self.cli)))
    }

    fn program(&self) -> String {
        shell_words::split(&self.cli).ok().and_then(|w| w.into_iter().next()).unwrap_or_else(|| self.cli.clone())
    }

    fn entry_path(&self, name: &str) -> String {
        if self.group.is_empty() {
            name.to_string()
        } else {
            format!("{}/{name}", self.group)
        }
    }
}

impl VaultBackend for KeePassXc {
    fn name(&self) -> &str {
        "keepassxc"
    }

    fn state(&self) -> VaultState {
        if which(&self.program()).is_none() || !self.database.exists() {
            return VaultState::Missing;
        }
        if self.db_password.lock().unwrap().is_some() {
            VaultState::Unlocked
        } else {
            VaultState::Locked
        }
    }

    fn ensure_unlocked(&self) -> Result<()> {
        match self.state() {
            VaultState::Unlocked => Ok(()),
            VaultState::Missing if which(&self.program()).is_none() => {
                Err(Error::vault("keepassxc", format!("{} was not found (install KeePassXC)", self.cli)))
            }
            VaultState::Missing => Err(Error::vault(
                "keepassxc",
                format!("database {} not found (create it in KeePassXC first)", self.database.display()),
            )),
            _ => Err(Error::VaultLocked { vault: "keepassxc".into() }),
        }
    }

    fn unlock(&self, master_password: &SecretString) -> Result<()> {
        *self.db_password.lock().unwrap() = Some(master_password.clone());
        // Check it by listing the root group.
        let out = self.exec(&["ls"], None)?;
        if !out.success {
            self.lock();
            return Err(fail("keepassxc", "opening the database", &out));
        }
        Ok(())
    }

    fn lock(&self) {
        *self.db_password.lock().unwrap() = None;
    }

    fn save_login(&self, entry: &LoginEntry) -> Result<String> {
        // Don't overwrite an older entry with the same name: add a number.
        let mut name = entry.name.clone();
        let mut n = 2;
        while self.exec(&["show", &self.entry_path(&name)], None)?.success {
            name = format!("{} ({n})", entry.name);
            n += 1;
        }
        let path = self.entry_path(&name);
        let out = self.exec(
            &["add", &path, "-u", &entry.username, "--url", &entry.uri, "--notes", &entry.notes, "-p"],
            Some(entry.password.expose_secret()),
        )?;
        if !out.success {
            return Err(fail("keepassxc", "keepassxc-cli add", &out));
        }
        Ok(path)
    }

    fn exists_for_site(&self, site: &str) -> Result<bool> {
        let out = self.exec(&["search", site], None)?;
        Ok(out.success && out.stdout.lines().any(|l| !l.trim().is_empty()))
    }

    fn get_password(&self, item_id: &str) -> Result<SecretString> {
        let out = self.exec(&["show", "-a", "password", item_id], None)?;
        if !out.success {
            return Err(fail("keepassxc", "keepassxc-cli show", &out));
        }
        Ok(SecretString::from(out.stdout.trim_end_matches(['\r', '\n']).to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> LoginEntry {
        LoginEntry {
            name: "example.com".into(),
            username: "abc@anonaddy.me".into(),
            password: SecretString::from("s3cr3t-P@ss".to_string()),
            uri: "https://example.com".into(),
            notes: "created by Silence".into(),
        }
    }

    #[test]
    fn debug_redacts_password() {
        let s = format!("{:?}", entry());
        assert!(!s.contains("s3cr3t"));
        assert!(s.contains("redacted"));
    }

    #[test]
    fn bitwarden_item_shape() {
        let bw = Bitwarden::new("bw", None);
        let json = bw.build_item_json(&entry());
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["type"], 1);
        assert_eq!(v["name"], "example.com");
        assert_eq!(v["login"]["username"], "abc@anonaddy.me");
        assert_eq!(v["login"]["password"], "s3cr3t-P@ss");
        assert_eq!(v["login"]["uris"][0]["uri"], "https://example.com");
        assert_eq!(v["notes"], "created by Silence");
    }

    #[cfg(unix)]
    #[test]
    fn bitwarden_with_fake_cli_never_puts_secrets_in_argv() {
        // A fake `bw` that records its arguments and stdin.
        let dir = std::env::temp_dir().join(format!("silence-bw-{}", crate::index::Identity::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("log");
        let script = format!(
            "#!/bin/sh\necho \"ARGS $*\" >> '{log}'\ncase \"$1\" in\n status) echo '{{\"status\":\"unlocked\"}}';;\n unlock) echo \"ENV $SILENCE_BW_PASSWORD\" >> '{log}'; echo SESSIONKEY;;\n create) echo \"STDIN $(cat)\" >> '{log}'; echo '{{\"id\":\"item-1\"}}';;\n get) echo 'pw-from-vault';;\n list) echo '[{{\"name\":\"example.com\"}}]';;\n sync) echo ok;;\nesac\n",
            log = log.display()
        );
        let bw_path = dir.join("bw");
        std::fs::write(&bw_path, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bw_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bw = Bitwarden::new(bw_path.to_str().unwrap(), None);
        bw.unlock(&SecretString::from("master-pw".to_string())).unwrap();
        bw.ensure_unlocked().unwrap();
        assert_eq!(bw.save_login(&entry()).unwrap(), "item-1");
        assert!(bw.exists_for_site("example.com").unwrap());
        assert_eq!(bw.get_password("item-1").unwrap().expose_secret(), "pw-from-vault");

        let text = std::fs::read_to_string(&log).unwrap();
        for line in text.lines().filter(|l| l.starts_with("ARGS")) {
            assert!(!line.contains("master-pw") && !line.contains("s3cr3t"), "secret in argv: {line}");
        }
        assert!(text.contains("ENV master-pw"));
        let stdin_line = text.lines().find(|l| l.starts_with("STDIN ")).unwrap();
        let decoded = base64::engine::general_purpose::STANDARD.decode(stdin_line[6..].trim()).unwrap();
        assert!(String::from_utf8(decoded).unwrap().contains("s3cr3t-P@ss"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
