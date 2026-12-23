//! `config.toml` in the platform config folder. No secrets are ever stored in it: API tokens live
//! in the OS keyring, vault passwords are typed in and kept in memory only.

use crate::browser::Family;
use crate::{Error, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const EXAMPLE: &str = include_str!("../../../config.example.toml");

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub alias: AliasConfigs,
    #[serde(default)]
    pub vault: VaultConfigs,
    /// The VPN plug-in slot: any number of named entries.
    #[serde(default)]
    pub vpn: BTreeMap<String, VpnConfig>,
    #[serde(default)]
    pub ip_check: IpCheckConfig,
    #[serde(default)]
    pub browsers: BrowsersConfig,
    /// Per-browser overrides and custom browsers.
    #[serde(default)]
    pub browser: BTreeMap<String, BrowserConfig>,
    #[serde(default)]
    pub gui: GuiConfig,
    #[serde(default)]
    pub breaches: BreachConfig,
    /// Your mailbox (read-only) and your mail app.
    #[serde(default)]
    pub mail: crate::mail::MailConfig,
    /// The Data brokers window (f*ck_data_brokers).
    #[serde(default)]
    pub brokers: BrokersConfig,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BrokersConfig {
    /// The person accepted the tool's policy (asked once).
    pub accepted_policy: bool,
}

/// Data-breach checks (Have I Been Pwned's public breach list and Pwned Passwords).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BreachConfig {
    /// Check by itself when Silence starts and once a day after that.
    pub auto_check: bool,
    pub check_every_days: u32,
    /// Also check saved passwords (only a 5-character hash prefix is sent).
    pub check_passwords: bool,
    pub breaches_url: String,
    pub range_url: String,
    pub account_url: String,
}

impl Default for BreachConfig {
    fn default() -> Self {
        Self {
            auto_check: true,
            check_every_days: 1,
            check_passwords: true,
            breaches_url: "https://haveibeenpwned.com/api/v3/breaches".into(),
            range_url: "https://api.pwnedpasswords.com/range".into(),
            account_url: "https://haveibeenpwned.com/api/v3/breachedaccount".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Defaults {
    pub alias_provider: String,
    pub vault: String,
    /// Name of an entry under `[vpn.*]`, or "none".
    pub vpn: String,
    /// Browser key; empty means "first installed one from [browsers].preference".
    pub browser: String,
    pub use_vpn_for_new: bool,
    /// Every sign-up and every autofill goes through the VPN (and its IP check).
    pub always_vpn: bool,
    /// Each identity's browser leaves from its own VPN server, so several can be open at once
    /// (Mullvad). Off: the whole computer moves to the server of the site being opened.
    pub per_browser_server: bool,
    /// The browser extension offers Silence on sign-up pages.
    pub prompt_on_signup: bool,
    /// The browser extension fills saved logins by itself.
    pub autofill: bool,
    pub password_length: usize,
    pub passphrase_words: usize,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            alias_provider: "addy".into(),
            vault: "local".into(),
            vpn: "none".into(),
            browser: String::new(),
            use_vpn_for_new: true,
            always_vpn: true,
            per_browser_server: true,
            prompt_on_signup: true,
            autofill: true,
            password_length: 24,
            passphrase_words: 6,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AliasConfigs {
    #[serde(default)]
    pub addy: AddyConfig,
    #[serde(default)]
    pub simplelogin: SimpleLoginConfig,
    #[serde(default)]
    pub domain: DomainAliasConfig,
}

/// Aliases on a domain you own with catch-all forwarding: made on this computer, no service asked.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainAliasConfig {
    /// e.g. "mail.example.org"; every address @ this domain must reach your inbox.
    pub domain: String,
    /// More domains you own with the same catch-all forwarding. Each new alias uses one of all
    /// the domains at random, so no single domain ties all your accounts together.
    pub more_domains: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AddyConfig {
    pub base_url: String,
    /// Empty: the account's default alias domain.
    pub domain: String,
    pub format: String,
}

impl Default for AddyConfig {
    fn default() -> Self {
        Self { base_url: "https://app.addy.io".into(), domain: "anonaddy.me".into(), format: "random_characters".into() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SimpleLoginConfig {
    pub base_url: String,
}

impl Default for SimpleLoginConfig {
    fn default() -> Self {
        Self { base_url: "https://app.simplelogin.io".into() }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VaultConfigs {
    #[serde(default)]
    pub local: LocalVaultConfig,
    #[serde(default)]
    pub bitwarden: BitwardenConfig,
    #[serde(default)]
    pub keepassxc: KeePassXcConfig,
}

/// The on-computer vault (an encrypted file; nothing leaves the computer).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalVaultConfig {
    /// Where the encrypted file lives; empty = Silence's data folder (vault.json).
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BitwardenConfig {
    pub bw_path: String,
    /// Optional folder id to file Silence logins under (must already exist in the vault).
    pub folder_id: Option<String>,
}

impl Default for BitwardenConfig {
    fn default() -> Self {
        Self { bw_path: "bw".into(), folder_id: None }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct KeePassXcConfig {
    pub cli_path: String,
    pub database: String,
    /// Group the entries go into (must exist); empty means the root group.
    pub group: String,
}

impl Default for KeePassXcConfig {
    fn default() -> Self {
        Self { cli_path: "keepassxc-cli".into(), database: "~/Passwords/silence.kdbx".into(), group: String::new() }
    }
}

/// How a VPN is plugged in.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum VpnConfig {
    /// Any VPN with a command line: three commands and what "connected" looks like.
    Command {
        /// `{location}` is replaced by the chosen location (or dropped when none is given).
        connect: String,
        disconnect: String,
        status: String,
        /// Chooses the server ahead of connecting, for VPNs whose connect command doesn't take
        /// one; `{location}` may be several words. Known already for Mullvad.
        #[serde(default)]
        set_location: Option<String>,
        /// Text in the status output that means connected (matched at a word start, case-sensitive).
        #[serde(default)]
        connected_match: Option<String>,
        /// Or a regular expression; its first capture group (if any) is shown as the server.
        #[serde(default)]
        connected_regex: Option<String>,
        /// How long connect/disconnect may take (default 60 s).
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// `wg-quick up/down`. Needs administrator rights: see `elevate`.
    #[serde(rename = "wireguard")]
    WireGuard {
        interface: String,
        /// Path of the .conf file; default: the interface name (wg-quick looks in /etc/wireguard).
        #[serde(default)]
        config: Option<String>,
        /// "none" (a polkit rule or capabilities handle it), "sudo" (`sudo -n`, needs a sudoers
        /// entry for exactly these commands) or "pkexec".
        #[serde(default = "default_elevate")]
        elevate: String,
    },
    /// `nmcli connection up/down id <name>` (OpenVPN and WireGuard profiles on Linux desktops).
    #[serde(rename = "networkmanager")]
    NetworkManager { connection: String },
}

fn default_elevate() -> String {
    "sudo".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct IpCheckConfig {
    pub url: String,
    /// The kill switch: refuse to open the browser when the IP didn't change after connecting.
    pub require_change: bool,
}

impl Default for IpCheckConfig {
    fn default() -> Self {
        Self { url: "https://api.ipify.org?format=json".into(), require_change: true }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowsersConfig {
    pub preference: Vec<String>,
}

impl Default for BrowsersConfig {
    fn default() -> Self {
        Self {
            preference: [
                "librewolf",
                "firefox",
                "mullvad-browser",
                "brave",
                "chromium",
                "ungoogled-chromium",
                "chrome",
                "vivaldi",
                "edge",
                "opera",
                "waterfox",
                "floorp",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BrowserConfig {
    pub family: Option<Family>,
    pub name: Option<String>,
    pub binary: Option<String>,
    pub flatpak: Option<String>,
    /// For family "other": arguments with `{profile_dir}` and `{url}`.
    pub args: Option<Vec<String>>,
    /// Firefox family: write a privacy `user.js` into new profiles (default on).
    pub hardened_user_js: Option<bool>,
    /// Firefox family: resistFingerprinting (default off; it breaks some sites).
    pub resist_fingerprinting: Option<bool>,
    /// Chromium family: seed new profiles with third-party cookies blocked (default on).
    pub block_third_party_cookies: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiConfig {
    /// Refresh alias stats every N minutes; 0 = only when asked (the default, keeps CPU idle).
    pub refresh_minutes: u32,
    /// Dashboard: an alias that gets mail but whose site wasn't opened for this many days is flagged.
    pub stale_days: u32,
    /// The "Get started" guide was finished or dismissed (it opens by itself until then).
    pub guide_done: bool,
    /// How anonymous the person wants to be (see `level`): "everyday", "separate", "maximum",
    /// "custom" for settings of their own, or empty when they haven't been asked yet.
    pub anonymity: String,
    /// How the guide explains things: "beginner" or "experienced".
    pub experience: String,
    /// Look for new versions (on github.com) and download them by themselves.
    pub auto_update: bool,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self { refresh_minutes: 0, stale_days: 90, guide_done: false, anonymity: String::new(), experience: "beginner".into(), auto_update: true }
    }
}

/// Where Silence keeps its files.
#[derive(Clone, Debug)]
pub struct Paths {
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
}

impl Paths {
    pub fn discover() -> Result<Self> {
        if let Ok(dir) = std::env::var("SILENCE_HOME") {
            let dir = PathBuf::from(dir);
            return Ok(Self { config_file: dir.join("config.toml"), data_dir: dir.join("data") });
        }
        let pd = ProjectDirs::from("org", "silence", "silence")
            .ok_or_else(|| Error::Config("could not find a home folder".into()))?;
        // The app used to be called idhub: move its folders over once, so nothing is lost.
        if let Some(old) = ProjectDirs::from("org", "idhub", "idhub") {
            for (from, to) in [(old.config_dir(), pd.config_dir()), (old.data_dir(), pd.data_dir())] {
                if from.exists() && !to.exists() {
                    if let Some(parent) = to.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::rename(from, to);
                }
            }
        }
        Ok(Self { config_file: pd.config_dir().join("config.toml"), data_dir: pd.data_dir().to_path_buf() })
    }
    pub fn index_file(&self) -> PathBuf {
        self.data_dir.join("index.json")
    }
    pub fn profiles_dir(&self) -> PathBuf {
        self.data_dir.join("profiles")
    }
    /// The last mailbox check (per alias: counts, senders, a few subjects).
    pub fn mail_report(&self) -> PathBuf {
        self.data_dir.join("mail-report.json")
    }
    pub fn breach_cache(&self) -> PathBuf {
        self.data_dir.join("breach-list.json")
    }
    /// The last breach check's results (sites and breach names; no passwords).
    pub fn breach_report(&self) -> PathBuf {
        self.data_dir.join("breach-report.json")
    }
    pub fn vault_file(&self) -> PathBuf {
        self.data_dir.join("vault.json")
    }
    /// Tools Silence downloaded for the person (e.g. the Bitwarden CLI).
    pub fn bin_dir(&self) -> PathBuf {
        self.data_dir.join("bin")
    }
    /// The browser extension's files, written out for "load unpacked".
    pub fn extension_dir(&self) -> PathBuf {
        self.data_dir.join("extension")
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads the file, or the built-in defaults when it doesn't exist yet.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes the commented example as a starting config (never overwrites).
    pub fn write_example(path: &Path) -> Result<bool> {
        if path.exists() {
            return Ok(false);
        }
        if let Some(dir) = path.parent() {
            crate::fsutil::ensure_private_dir(dir)?;
        }
        std::fs::write(path, EXAMPLE)?;
        Ok(true)
    }

    pub fn validate(&self) -> Result<()> {
        check_base_url(&self.alias.addy.base_url)?;
        check_base_url(&self.alias.simplelogin.base_url)?;
        check_base_url(&self.ip_check.url)?;
        check_base_url(&self.breaches.breaches_url)?;
        check_base_url(&self.breaches.range_url)?;
        check_base_url(&self.breaches.account_url)?;
        let v = &self.defaults.vpn;
        if v != "none" && !v.is_empty() && !self.vpn.contains_key(v) {
            return Err(Error::Config(format!("defaults.vpn = {v:?} but there is no [vpn.{v}] entry")));
        }
        for (name, vpn) in &self.vpn {
            if let VpnConfig::Command { connected_match, connected_regex, connect, disconnect, status, set_location, .. } = vpn {
                if connected_match.is_none() && connected_regex.is_none() {
                    return Err(Error::Config(format!("[vpn.{name}] needs connected_match or connected_regex")));
                }
                if let Some(re) = connected_regex {
                    regex::Regex::new(re).map_err(|e| Error::Config(format!("[vpn.{name}] connected_regex: {e}")))?;
                }
                for (field, cmd) in [("connect", connect), ("disconnect", disconnect), ("status", status)]
                    .into_iter()
                    .chain(set_location.as_ref().map(|s| ("set_location", s)))
                {
                    let words =
                        shell_words::split(cmd).map_err(|e| Error::Config(format!("[vpn.{name}] {field}: {e}")))?;
                    if words.is_empty() {
                        return Err(Error::Config(format!("[vpn.{name}] {field} is empty")));
                    }
                }
            }
        }
        for (key, b) in &self.browser {
            if b.family == Some(Family::Other) && b.args.is_none() {
                return Err(Error::Config(format!("[browser.{key}] family \"other\" needs args")));
            }
        }
        Ok(())
    }

    /// Whether the VPN must be on for this identity (`use_vpn`) given the settings.
    pub fn vpn_required(&self, identity_uses_vpn: bool) -> bool {
        self.default_vpn().is_some() && (self.defaults.always_vpn || identity_uses_vpn)
    }

    /// The same for an identity, which may have its own VPN.
    pub fn vpn_required_for(&self, i: &crate::index::Identity) -> bool {
        (i.route.vpn.is_some() || self.default_vpn().is_some()) && (self.defaults.always_vpn || i.use_vpn)
    }

    /// The VPN entry to use by default, if any.
    pub fn default_vpn(&self) -> Option<&str> {
        let v = self.defaults.vpn.as_str();
        (v != "none" && !v.is_empty()).then_some(v)
    }
}

/// Sets `key = value` under [defaults] in the config file, keeping everything else as written.
pub fn set_default_value(path: &Path, key: &str, value: &str) -> Result<()> {
    set_section_value(path, "defaults", key, value)
}

/// Sets `key = value` under `[section]`, keeping everything else as written.
pub fn set_section_value(path: &Path, section: &str, key: &str, value: &str) -> Result<()> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let new = set_in_text(&text, section, key, value);
    Config::parse(&new)?;
    if let Some(dir) = path.parent() {
        crate::fsutil::ensure_private_dir(dir)?;
    }
    std::fs::write(path, new)?;
    Ok(())
}

/// Sets several keys of one section at once, checking the whole file before it's saved (a VPN
/// entry is only valid once all of its commands are there).
pub fn set_section_values(path: &Path, section: &str, pairs: &[(&str, String)]) -> Result<()> {
    let mut text = std::fs::read_to_string(path).unwrap_or_default();
    for (k, v) in pairs {
        text = set_in_text(&text, section, k, v);
    }
    Config::parse(&text)?;
    if let Some(dir) = path.parent() {
        crate::fsutil::ensure_private_dir(dir)?;
    }
    std::fs::write(path, text)?;
    Ok(())
}

/// Sets values in several sections at once (section, key, TOML value): all of them or, when the
/// result wouldn't be a valid config, none.
pub fn set_values(path: &Path, values: &[(String, &str, String)]) -> Result<()> {
    let mut text = std::fs::read_to_string(path).unwrap_or_default();
    for (section, key, value) in values {
        text = set_in_text(&text, section, key, value);
    }
    Config::parse(&text)?;
    if let Some(dir) = path.parent() {
        crate::fsutil::ensure_private_dir(dir)?;
    }
    std::fs::write(path, text)?;
    Ok(())
}

/// A TOML string value, quoted and escaped.
pub fn toml_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn set_default_in_text(text: &str, key: &str, value: &str) -> String {
    set_in_text(text, "defaults", key, value)
}

pub fn set_in_text(text: &str, section: &str, key: &str, value: &str) -> String {
    let header = format!("[{section}]");
    let mut out: Vec<String> = Vec::new();
    let mut in_defaults = false;
    let mut done = false;
    let mut saw_defaults = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if in_defaults && !done {
                out.push(format!("{key} = {value}"));
                done = true;
            }
            in_defaults = t == header;
            saw_defaults |= in_defaults;
        } else if in_defaults && !done {
            let k = t.split('=').next().unwrap_or("").trim();
            if k == key && !t.starts_with('#') {
                out.push(format!("{key} = {value}"));
                done = true;
                continue;
            }
        }
        out.push(line.to_string());
    }
    if !done {
        if saw_defaults {
            out.push(format!("{key} = {value}"));
        } else {
            out.push(format!("\n{header}\n{key} = {value}"));
        }
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// HTTPS only; plain http is allowed for this computer (self-hosted test instances).
pub fn check_base_url(url: &str) -> Result<()> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        let host = rest.split(['/', '?']).next().unwrap_or("");
        let host = if host.starts_with('[') {
            host.split(']').next().unwrap_or("").trim_start_matches('[').to_string()
        } else {
            host.split(':').next().unwrap_or("").to_string()
        };
        if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
            return Ok(());
        }
        return Err(Error::Config(format!("{url} uses plain http; only https is allowed (except localhost)")));
    }
    Err(Error::Config(format!("{url} is not an https address")))
}

/// `~/x` > `$HOME/x`.
pub fn expand_home(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = directories::BaseDirs::new() {
            return home.home_dir().join(rest);
        }
    }
    PathBuf::from(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_parses() {
        let cfg = Config::parse(EXAMPLE).unwrap();
        assert_eq!(cfg.defaults.alias_provider, "addy");
        assert!(matches!(cfg.vpn.get("mullvad"), Some(VpnConfig::Command { .. })));
        assert!(matches!(cfg.vpn.get("wg-home"), Some(VpnConfig::WireGuard { .. })));
        assert!(matches!(cfg.vpn.get("office"), Some(VpnConfig::NetworkManager { .. })));
        assert_eq!(cfg.browser.get("brave").unwrap().family, Some(Family::Chromium));
        assert_eq!(cfg.browser.get("my-custom").unwrap().family, Some(Family::Other));
    }

    #[test]
    fn empty_config_has_defaults() {
        let cfg = Config::parse("").unwrap();
        assert_eq!(cfg.defaults.vault, "local");
        assert!(cfg.defaults.always_vpn);
        assert_eq!(cfg.default_vpn(), None);
        assert!(cfg.ip_check.require_change);
    }

    #[test]
    fn rejects_http_and_unknown_vpn() {
        assert!(Config::parse("[alias.addy]\nbase_url = \"http://example.com\"").is_err());
        assert!(Config::parse("[alias.addy]\nbase_url = \"http://localhost:8000\"").is_ok());
        assert!(Config::parse("[defaults]\nvpn = \"nope\"").is_err());
        assert!(Config::parse("[vpn.x]\ntype = \"command\"\nconnect = \"a\"\ndisconnect = \"b\"\nstatus = \"c\"").is_err());
    }

    #[test]
    fn set_default_keeps_the_rest() {
        let t = "# hi\n[defaults]\nvault = \"local\" # c\nalways_vpn = true\n\n[vpn.x]\ntype = \"networkmanager\"\nconnection = \"a\"\n";
        let n = set_default_in_text(t, "always_vpn", "false");
        assert!(n.contains("always_vpn = false") && n.contains("# hi") && n.contains("[vpn.x]"));
        let n = set_default_in_text(t, "autofill", "false");
        assert!(n.contains("autofill = false"));
        assert!(Config::parse(&n).unwrap().defaults.always_vpn);
        let n = set_default_in_text("", "autofill", "false");
        assert!(!Config::parse(&n).unwrap().defaults.autofill);
        let n = set_in_text(t, "breaches", "auto_check", "false");
        let c = Config::parse(&n).unwrap();
        assert!(!c.breaches.auto_check && c.defaults.always_vpn);
    }

    #[test]
    fn writes_a_whole_vpn_entry() {
        let dir = std::env::temp_dir().join(format!("silence-cfg-{}", crate::index::Identity::new_id()));
        let path = dir.join("config.toml");
        // One key at a time would fail (the entry isn't valid until it's complete); all at once works.
        assert!(set_section_value(&path, "vpn.mine", "type", &toml_str("command")).is_err());
        set_section_values(
            &path,
            "vpn.mine",
            &[
                ("type", toml_str("command")),
                ("connect", toml_str("myvpn up --server \"fast one\"")),
                ("disconnect", toml_str("myvpn down")),
                ("status", toml_str("myvpn status")),
                ("connected_match", toml_str("Connected")),
            ],
        )
        .unwrap();
        set_default_value(&path, "vpn", &toml_str("mine")).unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.default_vpn(), Some("mine"));
        match c.vpn.get("mine").unwrap() {
            VpnConfig::Command { connect, .. } => assert_eq!(connect, "myvpn up --server \"fast one\""),
            _ => panic!(),
        }
        assert!(!c.gui.guide_done);
        set_section_value(&path, "gui", "guide_done", "true").unwrap();
        assert!(Config::load(&path).unwrap().gui.guide_done);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn base_url_rules() {
        assert!(check_base_url("https://app.addy.io").is_ok());
        assert!(check_base_url("http://127.0.0.1:9000").is_ok());
        assert!(check_base_url("http://[::1]:9000/x").is_ok());
        assert!(check_base_url("http://localhost.evil.com").is_err());
        assert!(check_base_url("ftp://x").is_err());
    }
}
