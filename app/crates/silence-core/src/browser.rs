//! Browsers: detection (native, Flatpak, Snap, .desktop files, macOS apps, Windows install folders
//! and App Paths) and launching each identity in its own isolated profile.

use crate::config::{BrowserConfig, Config};
use crate::index::Identity;
use crate::proc::{spawn_detached, which};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Firefox,
    Chromium,
    Safari,
    Tor,
    Other,
}

impl Family {
    pub fn label(self) -> &'static str {
        match self {
            Family::Firefox => "Firefox family",
            Family::Chromium => "Chromium family",
            Family::Safari => "Safari",
            Family::Tor => "Tor Browser",
            Family::Other => "custom",
        }
    }
    /// Whether identities get their own profile folder.
    pub fn isolates(self) -> bool {
        matches!(self, Family::Firefox | Family::Chromium | Family::Other)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Launch {
    Native(PathBuf),
    Flatpak(String),
    /// `open -a Safari <url>` (macOS).
    SafariApp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Native,
    Flatpak,
    Snap,
    App,
    Config,
}

impl Source {
    pub fn label(&self) -> &'static str {
        match self {
            Source::Native => "native",
            Source::Flatpak => "flatpak",
            Source::Snap => "snap",
            Source::App => "app",
            Source::Config => "config",
        }
    }
}

#[derive(Clone, Debug)]
pub struct InstalledBrowser {
    pub key: String,
    pub name: String,
    pub family: Family,
    pub launch: Launch,
    pub source: Source,
    pub settings: BrowserConfig,
}

impl InstalledBrowser {
    pub fn location(&self) -> String {
        match &self.launch {
            Launch::Native(p) => p.display().to_string(),
            Launch::Flatpak(id) => format!("flatpak run {id}"),
            Launch::SafariApp => "/Applications/Safari.app".into(),
        }
    }
}

struct Known {
    key: &'static str,
    name: &'static str,
    family: Family,
    bins: &'static [&'static str],
    flatpaks: &'static [&'static str],
    mac_apps: &'static [&'static str],
    win_paths: &'static [&'static str],
}

const KNOWN: &[Known] = &[
    Known { key: "firefox", name: "Firefox", family: Family::Firefox, bins: &["firefox", "firefox-esr"], flatpaks: &["org.mozilla.firefox"], mac_apps: &["Firefox"], win_paths: &[r"Mozilla Firefox\firefox.exe"] },
    Known { key: "librewolf", name: "LibreWolf", family: Family::Firefox, bins: &["librewolf"], flatpaks: &["io.gitlab.librewolf-community"], mac_apps: &["LibreWolf"], win_paths: &[r"LibreWolf\librewolf.exe"] },
    Known { key: "waterfox", name: "Waterfox", family: Family::Firefox, bins: &["waterfox"], flatpaks: &["net.waterfox.waterfox"], mac_apps: &["Waterfox"], win_paths: &[r"Waterfox\waterfox.exe"] },
    Known { key: "floorp", name: "Floorp", family: Family::Firefox, bins: &["floorp"], flatpaks: &["one.ablaze.floorp"], mac_apps: &["Floorp"], win_paths: &[r"Ablaze Floorp\floorp.exe"] },
    Known { key: "mullvad-browser", name: "Mullvad Browser", family: Family::Firefox, bins: &["mullvad-browser"], flatpaks: &["net.mullvad.MullvadBrowser"], mac_apps: &["Mullvad Browser"], win_paths: &[r"Mullvad\Mullvad Browser\Browser\mullvadbrowser.exe"] },
    Known { key: "chrome", name: "Google Chrome", family: Family::Chromium, bins: &["google-chrome", "google-chrome-stable"], flatpaks: &["com.google.Chrome"], mac_apps: &["Google Chrome"], win_paths: &[r"Google\Chrome\Application\chrome.exe"] },
    Known { key: "chromium", name: "Chromium", family: Family::Chromium, bins: &["chromium", "chromium-browser"], flatpaks: &["org.chromium.Chromium"], mac_apps: &["Chromium"], win_paths: &[r"Chromium\Application\chrome.exe"] },
    Known { key: "ungoogled-chromium", name: "ungoogled-chromium", family: Family::Chromium, bins: &["ungoogled-chromium"], flatpaks: &["io.github.ungoogled_software.ungoogled_chromium"], mac_apps: &[], win_paths: &[] },
    Known { key: "brave", name: "Brave", family: Family::Chromium, bins: &["brave-browser", "brave", "brave-browser-stable"], flatpaks: &["com.brave.Browser"], mac_apps: &["Brave Browser"], win_paths: &[r"BraveSoftware\Brave-Browser\Application\brave.exe"] },
    Known { key: "edge", name: "Microsoft Edge", family: Family::Chromium, bins: &["microsoft-edge", "microsoft-edge-stable"], flatpaks: &["com.microsoft.Edge"], mac_apps: &["Microsoft Edge"], win_paths: &[r"Microsoft\Edge\Application\msedge.exe"] },
    Known { key: "vivaldi", name: "Vivaldi", family: Family::Chromium, bins: &["vivaldi", "vivaldi-stable"], flatpaks: &["com.vivaldi.Vivaldi"], mac_apps: &["Vivaldi"], win_paths: &[r"Vivaldi\Application\vivaldi.exe"] },
    Known { key: "opera", name: "Opera", family: Family::Chromium, bins: &["opera"], flatpaks: &["com.opera.Opera"], mac_apps: &["Opera"], win_paths: &[r"Programs\Opera\opera.exe", r"Opera\opera.exe"] },
    Known { key: "tor-browser", name: "Tor Browser", family: Family::Tor, bins: &["torbrowser-launcher", "tor-browser", "start-tor-browser"], flatpaks: &["org.torproject.torbrowser-launcher"], mac_apps: &["Tor Browser"], win_paths: &[] },
];

/// Display name for a known key.
pub fn known_name(key: &str) -> Option<&'static str> {
    KNOWN.iter().find(|k| k.key == key).map(|k| k.name)
}

pub fn known_family(key: &str) -> Option<Family> {
    KNOWN.iter().find(|k| k.key == key).map(|k| k.family)
}

fn home() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
}

fn flatpak_installed(app_id: &str) -> bool {
    crate::tools::flatpak_installed(app_id)
}

/// Executables named in .desktop files (e.g. /opt/brave.com/brave/brave), by file name.
fn desktop_executables() -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    if !cfg!(target_os = "linux") {
        return out;
    }
    let mut dirs = vec![PathBuf::from("/usr/share/applications"), PathBuf::from("/usr/local/share/applications")];
    if let Some(h) = home() {
        dirs.push(h.join(".local/share/applications"));
    }
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else { continue };
            for line in text.lines() {
                if let Some(exec) = line.strip_prefix("Exec=") {
                    if let Some(first) = shell_words::split(exec).ok().and_then(|w| w.into_iter().next()) {
                        let path = PathBuf::from(&first);
                        if path.is_absolute() && crate::proc::is_executable(&path) {
                            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                                out.entry(name.to_string()).or_insert(path);
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    out
}

fn mac_app_executable(app: &str) -> Option<PathBuf> {
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(h) = home() {
        roots.push(h.join("Applications"));
    }
    for r in roots {
        let macos = r.join(format!("{app}.app")).join("Contents/MacOS");
        let Ok(rd) = std::fs::read_dir(&macos) else { continue };
        let files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
        let lower = app.to_lowercase().replace(' ', "");
        if let Some(p) = files.iter().find(|p| {
            p.file_name().and_then(|n| n.to_str()).map(|n| n.to_lowercase().replace(' ', "") == lower).unwrap_or(false)
        }) {
            return Some(p.clone());
        }
        if let Some(p) = files.iter().find(|p| p.file_name().and_then(|n| n.to_str()) == Some("firefox")) {
            return Some(p.clone());
        }
        if files.len() == 1 {
            return Some(files[0].clone());
        }
    }
    None
}

#[cfg(windows)]
fn windows_executable(rel_paths: &[&str]) -> Option<PathBuf> {
    let mut roots = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(v) = std::env::var_os(var) {
            roots.push(PathBuf::from(v));
        }
    }
    for rel in rel_paths {
        for r in &roots {
            let p = r.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
        // The App Paths registry key that installers fill in.
        if let Some(exe) = Path::new(rel).file_name().and_then(|n| n.to_str()) {
            for hive in ["HKLM", "HKCU"] {
                let key = format!(r"{hive}\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}");
                if let Ok(out) = Command::new("reg").args(["query", &key, "/ve"]).output() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    for line in text.lines() {
                        if let Some(pos) = line.find("REG_SZ") {
                            let p = PathBuf::from(line[pos + 6..].trim().trim_matches('"'));
                            if p.is_file() {
                                return Some(p);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn windows_executable(_rel_paths: &[&str]) -> Option<PathBuf> {
    None
}

fn launch_from_config(c: &BrowserConfig) -> Option<(Launch, Source)> {
    if let Some(id) = &c.flatpak {
        return flatpak_installed(id).then(|| (Launch::Flatpak(id.clone()), Source::Flatpak));
    }
    if let Some(bin) = &c.binary {
        let found = which(&crate::config::expand_home(bin).to_string_lossy())?;
        let src = if found.starts_with("/snap/") { Source::Snap } else { Source::Config };
        return Some((Launch::Native(found), src));
    }
    None
}

/// Every installed browser Silence can use, in a stable order.
pub fn detect(cfg: &Config) -> Vec<InstalledBrowser> {
    let desktop = desktop_executables();
    let mut out = Vec::new();
    for k in KNOWN {
        let settings = cfg.browser.get(k.key).cloned().unwrap_or_default();
        let mut found = launch_from_config(&settings);
        if found.is_none() {
            for b in k.bins {
                if let Some(p) = which(b) {
                    let src = if p.starts_with("/snap/") { Source::Snap } else { Source::Native };
                    found = Some((Launch::Native(p), src));
                    break;
                }
                if let Some(p) = desktop.get(*b) {
                    found = Some((Launch::Native(p.clone()), Source::Native));
                    break;
                }
            }
        }
        if found.is_none() && cfg!(target_os = "linux") {
            for b in k.bins {
                let snap = Path::new("/snap/bin").join(b);
                if snap.exists() {
                    found = Some((Launch::Native(snap), Source::Snap));
                    break;
                }
            }
        }
        if found.is_none() {
            found = k.flatpaks.iter().find(|id| flatpak_installed(id)).map(|id| (Launch::Flatpak(id.to_string()), Source::Flatpak));
        }
        if found.is_none() && cfg!(target_os = "macos") {
            found = k.mac_apps.iter().find_map(|a| mac_app_executable(a)).map(|p| (Launch::Native(p), Source::App));
        }
        if found.is_none() {
            found = windows_executable(k.win_paths).map(|p| (Launch::Native(p), Source::App));
        }
        if let Some((launch, source)) = found {
            out.push(InstalledBrowser {
                key: k.key.into(),
                name: settings.name.clone().unwrap_or_else(|| k.name.into()),
                family: settings.family.unwrap_or(k.family),
                launch,
                source,
                settings,
            });
        }
    }
    if cfg!(target_os = "macos") && Path::new("/Applications/Safari.app").exists() {
        out.push(InstalledBrowser {
            key: "safari".into(),
            name: "Safari".into(),
            family: Family::Safari,
            launch: Launch::SafariApp,
            source: Source::App,
            settings: cfg.browser.get("safari").cloned().unwrap_or_default(),
        });
    }
    // Custom browsers from the config.
    for (key, c) in &cfg.browser {
        if KNOWN.iter().any(|k| k.key == key) || key == "safari" {
            continue;
        }
        if let Some((launch, source)) = launch_from_config(c) {
            out.push(InstalledBrowser {
                key: key.clone(),
                name: c.name.clone().unwrap_or_else(|| key.clone()),
                family: c.family.unwrap_or(Family::Other),
                launch,
                source,
                settings: c.clone(),
            });
        }
    }
    out
}

/// The default browser: `defaults.browser` if installed, else the first installed from the
/// preference list, else any isolating browser. Safari is never picked by default.
pub fn choose_default<'a>(browsers: &'a [InstalledBrowser], cfg: &Config) -> Option<&'a InstalledBrowser> {
    let usable = |b: &&InstalledBrowser| b.family != Family::Safari;
    let by_key = |k: &str| browsers.iter().filter(usable).find(|b| b.key == k);
    if !cfg.defaults.browser.is_empty() {
        if let Some(b) = by_key(&cfg.defaults.browser) {
            return Some(b);
        }
    }
    for k in &cfg.browsers.preference {
        if let Some(b) = by_key(k) {
            return Some(b);
        }
    }
    browsers.iter().filter(usable).find(|b| b.family.isolates())
}

/// What a launch would run (also used in tests and shown in the GUI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchPlan {
    pub program: String,
    pub args: Vec<String>,
    pub profile_dir: Option<PathBuf>,
    /// The time zone the browser reports (its VPN server's); `None` = the computer's own.
    pub timezone: Option<String>,
}

pub trait BrowserLauncher: Send + Sync {
    /// Gives the identity a browser (the one named, or the identity's own, or the default) and a
    /// profile folder. Returns warnings to show (e.g. Safari isn't isolated).
    fn assign(&self, identity: &mut Identity, browser: Option<&str>) -> Result<Vec<String>>;
    fn open(&self, identity: &Identity, url: &str) -> Result<()>;
    /// Whether this identity's browser can be sent through a proxy of its own.
    fn can_proxy(&self, _identity: &Identity) -> bool {
        false
    }
}

pub struct ProfileLauncher {
    pub browsers: Vec<InstalledBrowser>,
    profiles_root: PathBuf,
    default_key: Option<String>,
    /// The silence extension, carried into every isolated profile so autofill works there too.
    extension_dir: Option<PathBuf>,
    extension_xpi: Option<PathBuf>,
    native_host: Option<PathBuf>,
}

pub const SAFARI_WARNING: &str =
    "Safari can't keep separate profiles from the command line: this identity is NOT isolated from your other Safari browsing.";
pub const TOR_NOTE: &str = "Tor Browser hides your IP itself, so the VPN step and IP check are skipped. Many sites block sign-ups over Tor.";

impl ProfileLauncher {
    pub fn new(cfg: &Config, profiles_root: PathBuf) -> Self {
        let browsers = detect(cfg);
        let default_key = choose_default(&browsers, cfg).map(|b| b.key.clone());
        let data = profiles_root.parent().map(Path::to_path_buf).unwrap_or_default();
        let ext = data.join("extension");
        let xpi = data.join("silence-extension.xpi");
        Self {
            browsers,
            profiles_root,
            default_key,
            extension_dir: ext.join("manifest.json").exists().then_some(ext),
            extension_xpi: xpi.exists().then_some(xpi),
            native_host: crate::extension::host_program(),
        }
    }

    pub fn with_browsers(browsers: Vec<InstalledBrowser>, profiles_root: PathBuf, default_key: Option<String>) -> Self {
        Self { browsers, profiles_root, default_key, extension_dir: None, extension_xpi: None, native_host: None }
    }

    /// Carry the extension into isolated profiles (set after "Connect browsers").
    pub fn with_extension(mut self, dir: Option<PathBuf>, xpi: Option<PathBuf>, host: Option<PathBuf>) -> Self {
        self.extension_dir = dir;
        self.extension_xpi = xpi;
        self.native_host = host;
        self
    }

    pub fn default_key(&self) -> Option<&str> {
        self.default_key.as_deref()
    }

    pub fn get(&self, key: &str) -> Option<&InstalledBrowser> {
        self.browsers.iter().find(|b| b.key == key)
    }

    fn same_family(&self, family: Family) -> Vec<String> {
        self.browsers.iter().filter(|b| b.family == family).map(|b| b.key.clone()).collect()
    }

    fn missing(&self, identity: &Identity, key: &str) -> Error {
        let family = identity.browser_family.or_else(|| known_family(key));
        Error::BrowserMissing { key: key.into(), alternatives: family.map(|f| self.same_family(f)).unwrap_or_default() }
    }

    /// Where an identity's profile lives for this browser.
    pub fn profile_dir_for(&self, identity: &Identity, b: &InstalledBrowser) -> PathBuf {
        let fam = match b.family {
            Family::Firefox => "firefox",
            Family::Chromium => "chromium",
            _ => "other",
        };
        let leaf = format!("{}-{fam}", identity.domain);
        match (&b.launch, home()) {
            // Inside the Flatpak's own data folder, which it can always reach.
            (Launch::Flatpak(id), Some(h)) => h.join(".var/app").join(id).join("silence-profiles").join(leaf),
            _ => self.profiles_root.join(leaf),
        }
    }

    pub fn plan(&self, identity: &Identity, url: &str) -> Result<LaunchPlan> {
        let key = identity.browser.as_deref().ok_or_else(|| Error::Browser("this identity has no browser yet".into()))?;
        let b = self.get(key).ok_or_else(|| self.missing(identity, key))?;
        let profile = if b.family.isolates() {
            Some(identity.browser_profile.as_ref().map(PathBuf::from).unwrap_or_else(|| self.profile_dir_for(identity, b)))
        } else {
            None
        };
        let pdir = profile.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let mut args: Vec<String> = match b.family {
            Family::Firefox => vec!["--profile".into(), pdir.clone(), "--no-remote".into(), url.into()],
            Family::Chromium => {
                let mut a = vec![format!("--user-data-dir={pdir}"), "--no-first-run".into(), "--no-default-browser-check".into()];
                if let Some(proxy) = &identity.route.proxy {
                    a.push(format!("--proxy-server=socks5://{proxy}"));
                    // Names are looked up by the proxy. Anything that would still look one up
                    // here fails instead, and calls can't go around the proxy.
                    let host = proxy.rsplit_once(':').map_or(proxy.as_str(), |(h, _)| h);
                    a.push(format!("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {host}"));
                    a.push("--webrtc-ip-handling-policy=disable_non_proxied_udp".into());
                }
                if let Some(ext) = &self.extension_dir {
                    // Chromium, Brave, Vivaldi, Edge... load it; branded Google Chrome ignores the flag.
                    a.push(format!("--load-extension={}", ext.display()));
                }
                a.push(url.into());
                a
            }
            Family::Tor | Family::Safari => vec![url.into()],
            Family::Other => b
                .settings
                .args
                .clone()
                .unwrap_or_else(|| vec!["{url}".into()])
                .into_iter()
                .map(|a| a.replace("{profile_dir}", &pdir).replace("{url}", url))
                .collect(),
        };
        // Tor Browser and Mullvad Browser give every user the same time zone themselves.
        let own_timezone = b.family == Family::Tor || b.key == "mullvad-browser";
        let timezone = identity.route.timezone.clone().filter(|_| !own_timezone);
        let program = match &b.launch {
            Launch::Native(p) => p.to_string_lossy().into_owned(),
            Launch::SafariApp => {
                args = vec!["-a".into(), "Safari".into(), url.into()];
                "open".into()
            }
            Launch::Flatpak(id) => {
                let mut fl = vec!["run".to_string()];
                if let Some(tz) = &timezone {
                    fl.push(format!("--env=TZ={tz}"));
                }
                if let Some(p) = &profile {
                    let own = home().map(|h| p.starts_with(h.join(".var/app").join(id))).unwrap_or(false);
                    if !own {
                        // A profile kept from another install of the same family: let this
                        // sandbox reach it for this run only.
                        fl.push(format!("--filesystem={}", p.display()));
                    }
                }
                fl.push(id.clone());
                fl.extend(args);
                args = fl;
                "flatpak".into()
            }
        };
        Ok(LaunchPlan { program, args, profile_dir: profile, timezone })
    }

    /// Creates the profile folder (0700) and seeds privacy settings the first time.
    pub fn prepare_profile(&self, b: &InstalledBrowser, dir: &Path) -> Result<()> {
        // A Flatpak browser's profile sits in its own folder, which Silence may only reach through
        // the sandbox bridge (`host`), so every file goes through it.
        use crate::host;
        host::ensure_dir(dir)?;
        match b.family {
            Family::Firefox => {
                let user_js = dir.join("user.js");
                if b.key == "mullvad-browser" {
                    // Its own settings make all its users look alike; ours would undo that.
                    // Profiles made before this get the one that mattered back.
                    let resist = "user_pref(\"privacy.resistFingerprinting\", ";
                    let wrong = format!("{resist}false);");
                    match host::read_to_string(&user_js) {
                        Some(t) if t.starts_with(USER_JS_HEADER) && t.contains(&wrong) && b.settings.resist_fingerprinting.is_none() => {
                            host::write(&user_js, &t.replace(&wrong, &format!("{resist}true);")), 0o600)?;
                        }
                        _ => {}
                    }
                } else if b.settings.hardened_user_js.unwrap_or(true) {
                    if !host::exists(&user_js) {
                        host::write(&user_js, &firefox_user_js(b.settings.resist_fingerprinting.unwrap_or(false)), 0o600)?;
                    } else if !host::read_to_string(&user_js).unwrap_or_default().contains("permissions.default.geo") {
                        // Profiles made before Silence blocked location requests.
                        host::append(&user_js, NO_LOCATION)?;
                    }
                }
                if let Some(xpi) = &self.extension_xpi {
                    // Installed with the profile. Release Firefox only runs signed add-ons; LibreWolf,
                    // Developer Edition, Nightly and ESR accept it with the pref below.
                    host::copy(xpi, &dir.join("extensions").join(format!("{}.xpi", crate::extension::FIREFOX_ID)))?;
                    let current = host::read_to_string(&user_js).unwrap_or_default();
                    if !current.contains("silence-extension") {
                        host::append(
                            &user_js,
                            "// silence-extension: let the Silence add-on run in this profile\n\
                             user_pref(\"xpinstall.signatures.required\", false);\n\
                             user_pref(\"extensions.autoDisableScopes\", 0);\n\
                             user_pref(\"extensions.enabledScopes\", 15);\n",
                        )?;
                    }
                }
            }
            Family::Chromium => {
                let prefs = dir.join("Default").join("Preferences");
                if b.settings.block_third_party_cookies.unwrap_or(true) && !host::exists(&prefs) {
                    host::write(&prefs, CHROMIUM_PREFERENCES, 0o600)?;
                }
                // With its own user-data-dir, Chromium looks for the extension's helper here.
                if let Some(native) = &self.native_host {
                    let file = dir.join("NativeMessagingHosts").join(format!("{}.json", crate::native::HOST_NAME));
                    host::write(&file, &crate::extension::chromium_manifest(native), 0o644)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Moves an identity to another browser. Same family keeps the profile; another family gets
    /// a fresh one (the old folder stays on disk). Returns what happened, in words.
    pub fn switch(&self, identity: &mut Identity, new_key: &str) -> Result<String> {
        let b = self.get(new_key).ok_or_else(|| Error::BrowserMissing { key: new_key.into(), alternatives: vec![] })?;
        let same = identity.browser_family == Some(b.family) && b.family.isolates() && identity.browser_profile.is_some();
        identity.browser = Some(b.key.clone());
        identity.browser_family = Some(b.family);
        if same {
            return Ok(format!("{} now opens in {} with the same profile.", identity.domain, b.name));
        }
        identity.browser_profile = b.family.isolates().then(|| self.profile_dir_for(identity, b).to_string_lossy().into_owned());
        let mut msg = format!("{} now opens in {}", identity.domain, b.name);
        if b.family.isolates() {
            msg.push_str(" with a fresh profile (a different browser family can't reuse the old one; it's kept on disk).");
        } else {
            msg.push('.');
        }
        if b.family == Family::Safari {
            msg.push(' ');
            msg.push_str(SAFARI_WARNING);
        }
        Ok(msg)
    }
}

impl BrowserLauncher for ProfileLauncher {
    fn assign(&self, identity: &mut Identity, browser: Option<&str>) -> Result<Vec<String>> {
        let key = browser
            .map(str::to_string)
            .or_else(|| identity.browser.clone())
            .or_else(|| self.default_key.clone())
            .ok_or_else(|| Error::Browser("no supported browser was found; install one or add it under [browser.*]".into()))?;
        let b = self.get(&key).ok_or_else(|| self.missing(identity, &key))?;
        let mut warnings = Vec::new();
        if identity.browser.as_deref() != Some(b.key.as_str()) || identity.browser_family != Some(b.family) {
            if identity.browser.is_some() {
                warnings.push(self.switch(identity, &key)?);
            } else {
                identity.browser = Some(b.key.clone());
                identity.browser_family = Some(b.family);
                identity.browser_profile =
                    b.family.isolates().then(|| self.profile_dir_for(identity, b).to_string_lossy().into_owned());
            }
        }
        match b.family {
            Family::Safari => warnings.push(SAFARI_WARNING.into()),
            Family::Tor => warnings.push(TOR_NOTE.into()),
            _ => {}
        }
        Ok(warnings)
    }

    fn can_proxy(&self, identity: &Identity) -> bool {
        // Mullvad Browser has its own proxy settings and should stay like everyone else's.
        let key = identity.browser.as_deref().unwrap_or_default();
        key != "mullvad-browser" && self.get(key).is_some_and(|b| matches!(b.family, Family::Firefox | Family::Chromium))
    }

    fn open(&self, identity: &Identity, url: &str) -> Result<()> {
        let plan = self.plan(identity, url)?;
        let key = identity.browser.as_deref().unwrap_or_default();
        let b = self.get(key).ok_or_else(|| self.missing(identity, key))?;
        if let Some(dir) = &plan.profile_dir {
            self.prepare_profile(b, dir)?;
            if b.family == Family::Firefox {
                set_firefox_proxy(&dir.join("user.js"), identity.route.proxy.as_deref())?;
            }
        }
        let mut cmd = Command::new(&plan.program);
        cmd.args(&plan.args);
        if let Some(tz) = &plan.timezone {
            cmd.env("TZ", tz);
        }
        spawn_detached(&mut cmd)
            .map_err(|e| Error::Browser(format!("could not start {}: {e}", b.name)))
    }
}

const PROXY_START: &str = "// silence-proxy: this browser's own VPN server; rewritten each time the site is opened";
const PROXY_END: &str = "// silence-proxy end";

/// The text of a `user.js` with Silence's proxy part set, or put back to normal. Only the lines
/// between its two markers ever change; a file that never had one stays as it is without a proxy.
fn with_proxy(text: &str, proxy: Option<&str>) -> String {
    let (mut before, mut after, mut had) = (text.to_string(), String::new(), false);
    if let Some(a) = text.find(PROXY_START) {
        had = true;
        before = text[..a].to_string();
        after = text[a..].find(PROXY_END).map(|b| text[a + b + PROXY_END.len()..].trim_start_matches('\n').to_string()).unwrap_or_default();
    }
    let prefs = match proxy.and_then(|p| p.rsplit_once(':')) {
        Some((host, port)) => format!(
            r#"user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "{host}");
user_pref("network.proxy.socks_port", {port});
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);
user_pref("network.proxy.socks5_remote_dns", true);
user_pref("network.proxy.no_proxies_on", "");
user_pref("network.proxy.failover_direct", false);
user_pref("network.proxy.allow_bypass", false);
user_pref("network.dns.disablePrefetch", true);
user_pref("media.peerconnection.ice.proxy_only", true);
"#
        ),
        // The settings are remembered by the browser, so they have to be set back.
        None if had => "user_pref(\"network.proxy.type\", 5);\nuser_pref(\"media.peerconnection.ice.proxy_only\", false);\n".into(),
        None => return text.to_string(),
    };
    if !before.is_empty() && !before.ends_with('\n') {
        before.push('\n');
    }
    format!("{before}{PROXY_START}\n{prefs}{PROXY_END}\n{after}")
}

fn set_firefox_proxy(user_js: &Path, proxy: Option<&str>) -> Result<()> {
    use crate::host;
    let old = host::read_to_string(user_js);
    if old.is_none() && host::exists(user_js) {
        return Err(Error::Browser(format!("{} can't be read, so the browser's VPN server can't be set", user_js.display())));
    }
    let old = old.unwrap_or_default();
    let new = with_proxy(&old, proxy);
    if new != old {
        host::write(user_js, &new, 0o600)?;
    }
    Ok(())
}

const USER_JS_HEADER: &str = "// Written by Silence for this identity's profile.";

/// Sites can't ask for the computer's location (it would give away more than the VPN hides).
const NO_LOCATION: &str = "// silence: sites can't ask where you are\nuser_pref(\"permissions.default.geo\", 2);\n";

/// Privacy defaults for new Firefox-family profiles. The person can edit the file afterwards;
/// Silence never overwrites it.
pub fn firefox_user_js(resist_fingerprinting: bool) -> String {
    format!(
        r#"// Written by Silence for this identity's profile. Edit freely; Silence won't overwrite it.
user_pref("browser.contentblocking.category", "strict");
user_pref("privacy.trackingprotection.enabled", true);
user_pref("privacy.trackingprotection.socialtracking.enabled", true);
user_pref("network.cookie.cookieBehavior", 5);
user_pref("privacy.resistFingerprinting", {resist_fingerprinting});
user_pref("permissions.default.geo", 2);
user_pref("media.peerconnection.ice.default_address_only", true);
user_pref("media.peerconnection.ice.no_host", true);
user_pref("signon.rememberSignons", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("app.shield.optoutstudies.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
"#
    )
}

/// Seed for new Chromium-family profiles: third-party cookies blocked, password saving off
/// (the vault's extension fills logins), no default-browser nag.
pub const CHROMIUM_PREFERENCES: &str = r#"{"profile":{"block_third_party_cookies":true,"cookie_controls_mode":1,"password_manager_enabled":false,"default_content_setting_values":{"geolocation":2}},"credentials_enable_service":false,"browser":{"check_default_browser":false},"webrtc":{"ip_handling_policy":"disable_non_proxied_udp"}}"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn ident(domain: &str) -> Identity {
        Identity {
            id: "i".into(),
            domain: domain.into(),
            alias_email: "a@b.c".into(),
            alias_id: "1".into(),
            alias_provider: "addy".into(),
            alias_active: true,
            vault: "bitwarden".into(),
            vault_item_id: "v".into(),
            browser: None,
            browser_family: None,
            browser_profile: None,
            use_vpn: false,
            needs_phone: false,
            phone_label: None,
            route: Default::default(),
            created_at: 0,
            last_opened: None,
            stats: None,
            stats_at: None,
        }
    }

    fn browser(key: &str, family: Family, launch: Launch) -> InstalledBrowser {
        InstalledBrowser { key: key.into(), name: key.into(), family, launch, source: Source::Native, settings: BrowserConfig::default() }
    }

    fn launcher() -> ProfileLauncher {
        ProfileLauncher::with_browsers(
            vec![
                browser("firefox", Family::Firefox, Launch::Native("/usr/bin/firefox".into())),
                browser("librewolf", Family::Firefox, Launch::Flatpak("io.gitlab.librewolf-community".into())),
                browser("brave", Family::Chromium, Launch::Native("/usr/bin/brave-browser".into())),
                browser("tor-browser", Family::Tor, Launch::Native("/usr/bin/torbrowser-launcher".into())),
                InstalledBrowser {
                    settings: BrowserConfig { args: Some(vec!["-P".into(), "{profile_dir}".into(), "{url}".into()]), ..Default::default() },
                    ..browser("custom", Family::Other, Launch::Native("/opt/x/run".into()))
                },
            ],
            PathBuf::from("/data/profiles"),
            Some("firefox".into()),
        )
    }

    #[test]
    fn firefox_and_chromium_plans() {
        let l = launcher();
        let mut a = ident("example.com");
        l.assign(&mut a, None).unwrap();
        let p = l.plan(&a, "https://example.com").unwrap();
        assert_eq!(p.program, "/usr/bin/firefox");
        assert_eq!(p.args, ["--profile", "/data/profiles/example.com-firefox", "--no-remote", "https://example.com"]);

        let mut b = ident("shop.com");
        l.assign(&mut b, Some("brave")).unwrap();
        let p = l.plan(&b, "https://shop.com").unwrap();
        assert_eq!(p.args[0], "--user-data-dir=/data/profiles/shop.com-chromium");
        assert!(p.args.contains(&"--no-first-run".to_string()));
        assert_ne!(a.browser_profile, b.browser_profile);
    }

    #[test]
    fn flatpak_tor_and_custom() {
        let l = launcher();
        let mut a = ident("example.com");
        l.assign(&mut a, Some("librewolf")).unwrap();
        let p = l.plan(&a, "https://example.com").unwrap();
        assert_eq!(p.program, "flatpak");
        assert_eq!(p.args[0], "run");
        assert!(p.args.contains(&"io.gitlab.librewolf-community".to_string()));
        assert!(a.browser_profile.as_ref().unwrap().contains(".var/app/io.gitlab.librewolf-community/silence-profiles"));

        let mut t = ident("t.com");
        let w = l.assign(&mut t, Some("tor-browser")).unwrap();
        assert!(w.iter().any(|x| x.contains("Tor")));
        assert_eq!(l.plan(&t, "https://t.com").unwrap().args, ["https://t.com"]);
        assert_eq!(t.browser_profile, None);

        let mut c = ident("c.com");
        l.assign(&mut c, Some("custom")).unwrap();
        assert_eq!(l.plan(&c, "https://c.com").unwrap().args, ["-P", "/data/profiles/c.com-other", "https://c.com"]);
    }

    #[test]
    fn time_zone_follows_the_server() {
        let l = launcher();
        let mut a = ident("example.com");
        l.assign(&mut a, Some("librewolf")).unwrap();
        assert!(!l.plan(&a, "https://example.com").unwrap().args.iter().any(|x| x.contains("TZ")));
        a.route.timezone = Some("America/Los_Angeles".into());
        let p = l.plan(&a, "https://example.com").unwrap();
        assert_eq!(p.args[1], "--env=TZ=America/Los_Angeles");
        let mut t = ident("t.com");
        l.assign(&mut t, Some("tor-browser")).unwrap();
        t.route.timezone = Some("America/Los_Angeles".into());
        assert_eq!(l.plan(&t, "https://t.com").unwrap().timezone, None);
    }

    #[test]
    fn proxy_per_browser() {
        let l = launcher();
        let mut b = ident("shop.com");
        l.assign(&mut b, Some("brave")).unwrap();
        assert!(!l.plan(&b, "https://shop.com").unwrap().args.iter().any(|a| a.contains("proxy")));
        b.route.proxy = Some("10.124.2.108:1080".into());
        let args = l.plan(&b, "https://shop.com").unwrap().args;
        assert!(args.contains(&"--proxy-server=socks5://10.124.2.108:1080".to_string()));
        assert!(args.contains(&"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 10.124.2.108".to_string()));
        assert_eq!(args.last().unwrap(), "https://shop.com");
        assert!(l.can_proxy(&b));
        let mut t = ident("t.com");
        l.assign(&mut t, Some("tor-browser")).unwrap();
        assert!(!l.can_proxy(&t));

        let mine = "// mine\nuser_pref(\"a\", 1);\n";
        assert_eq!(with_proxy(mine, None), mine);
        let on = with_proxy(mine, Some("10.124.2.108:1080"));
        assert!(on.starts_with(mine) && on.contains("\"network.proxy.socks\", \"10.124.2.108\"") && on.contains("failover_direct\", false"));
        let moved = with_proxy(&format!("{on}// after\n"), Some("10.124.1.190:1080"));
        assert!(!moved.contains("10.124.2.108") && moved.ends_with("// after\n"));
        assert_eq!(moved.matches(PROXY_START).count(), 1);
        let off = with_proxy(&moved, None);
        assert!(off.contains("\"network.proxy.type\", 5") && !off.contains("10.124") && off.starts_with(mine));
    }

    struct Seen {
        page: Option<String>,
        by_name: bool,
        around: Vec<String>,
    }

    /// Runs one real browser (hidden, in a throwaway profile) with a stand-in proxy ("proxied"),
    /// a proxy that isn't there ("gone") or none ("control"), and listens beside the proxy.
    fn watch(l: &ProfileLauncher, key: &str, phase: &str) -> Seen {
        use std::io::{Read, Write};
        use std::net::{TcpListener, UdpSocket};
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        // This computer's own address: browsers don't use a proxy for "localhost", but do for this.
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        probe.connect("192.0.2.1:9").unwrap();
        let lan = probe.local_addr().unwrap().ip();
        let around: Arc<Mutex<Vec<String>>> = Default::default();
        let direct = TcpListener::bind((lan, 0)).unwrap();
        let direct_port = direct.local_addr().unwrap().port();
        let log = around.clone();
        std::thread::spawn(move || {
            for s in direct.incoming().flatten() {
                log.lock().unwrap().push("web page".into());
                drop(s);
            }
        });
        let stun = UdpSocket::bind((lan, 0)).unwrap();
        let stun_port = stun.local_addr().unwrap().port();
        let log = around.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 1500];
            while stun.recv_from(&mut b).is_ok() {
                log.lock().unwrap().push("WebRTC".into());
            }
        });
        let page = format!(
            r#"<!doctype html><link rel=dns-prefetch href="//prefetch.leak-check.example"><script>
(async()=>{{let c=[];try{{const p=new RTCPeerConnection({{iceServers:[{{urls:"stun:{lan}:{stun_port}"}}]}});p.createDataChannel("x");
p.onicecandidate=e=>e.candidate&&c.push(e.candidate.candidate);await p.setLocalDescription(await p.createOffer());}}catch(e){{c.push("off")}}
fetch("http://{lan}:{direct_port}/x",{{mode:"no-cors"}}).catch(()=>0);
let g="none";try{{g=(await navigator.permissions.query({{name:"geolocation"}})).state}}catch(e){{}}
await new Promise(r=>setTimeout(r,4000));
fetch("/done?tz="+Intl.DateTimeFormat().resolvedOptions().timeZone+"&geo="+g+"&webrtc="+encodeURIComponent(c.join("|")));}})()</script>"#
        );
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        // (how the address was given, address, request line)
        let through: Arc<Mutex<Vec<(u8, String, String)>>> = Default::default();
        let log = through.clone();
        std::thread::spawn(move || {
            for mut s in proxy.incoming().flatten() {
                let (log, page) = (log.clone(), page.clone());
                std::thread::spawn(move || -> std::io::Result<()> {
                    s.set_read_timeout(Some(Duration::from_secs(20)))?;
                    let mut n = [0u8; 2];
                    s.read_exact(&mut n)?;
                    s.read_exact(&mut vec![0u8; n[1] as usize])?;
                    s.write_all(&[5, 0])?;
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h)?;
                    let host = match h[3] {
                        3 => {
                            let mut l = [0u8; 1];
                            s.read_exact(&mut l)?;
                            let mut v = vec![0u8; l[0] as usize];
                            s.read_exact(&mut v)?;
                            String::from_utf8_lossy(&v).into_owned()
                        }
                        k => {
                            let mut v = vec![0u8; if k == 1 { 4 } else { 16 }];
                            s.read_exact(&mut v)?;
                            format!("{v:?}")
                        }
                    };
                    s.read_exact(&mut [0u8; 2])?;
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
                    let mut b = [0u8; 4096];
                    let got = s.read(&mut b)?;
                    let line = String::from_utf8_lossy(&b[..got]).lines().next().unwrap_or_default().to_string();
                    let html = line.starts_with("GET / ");
                    log.lock().unwrap().push((h[3], host, line));
                    let body = if html { page.as_str() } else { "" };
                    write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                });
            }
        });

        let site = format!("silence-leak-check-{}.example", Identity::new_id());
        let mut i = ident(&site);
        l.assign(&mut i, Some(key)).unwrap();
        i.route.timezone = Some("Europe/Stockholm".into());
        let (proxy, url) = match phase {
            "proxied" => (Some(proxy_addr.to_string()), format!("http://{site}/")),
            "gone" => (Some("127.0.0.1:9".into()), format!("http://{lan}:{direct_port}/")),
            _ => (None, format!("http://{lan}:{direct_port}/")),
        };
        i.route.proxy = proxy;
        let plan = l.plan(&i, &url).unwrap();
        let b = l.get(key).unwrap();
        let dir = plan.profile_dir.clone().unwrap();
        l.prepare_profile(b, &dir).unwrap();
        if b.family == Family::Firefox {
            let js = dir.join("user.js");
            set_firefox_proxy(&js, i.route.proxy.as_deref()).unwrap();
            // The stand-in proxy only speaks plain http.
            crate::host::append(&js, "user_pref(\"dom.security.https_only_mode\", false);\nuser_pref(\"dom.security.https_first\", false);\n").unwrap();
        }
        let mut c = Command::new("timeout");
        c.args(["-k", "3", "40", plan.program.as_str()]).args(&plan.args[..plan.args.len() - 1]).arg("--headless").arg(&url);
        crate::host::spawn_detached(&c).unwrap();
        let t = Instant::now();
        let limit = Duration::from_secs(if phase == "proxied" { 30 } else { 15 });
        let done = loop {
            let d = through.lock().unwrap().iter().find(|x| x.2.contains("/done?")).map(|d| d.2.clone());
            if d.is_some() || t.elapsed() > limit || (phase == "control" && !around.lock().unwrap().is_empty()) {
                break d;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        std::thread::sleep(Duration::from_secs(2));
        // Stops and removes only what this run made: the random name is in both.
        // Two steps: the folder's name in the second would make the first stop itself.
        let host = |script: &str, arg: &std::ffi::OsStr| {
            let spawn = crate::host::sandboxed();
            let mut c = Command::new(if spawn { "flatpak-spawn" } else { "env" });
            c.args(spawn.then_some("--host")).args(["sh", "-c", script, "sh"]).arg(arg);
            let _ = crate::proc::run_local(&mut c, None, Duration::from_secs(10));
        };
        // The site's random name is only on the command lines of the browser started above.
        let stop = "ids=$(pgrep -f -- \"$1\"); [ -z \"$ids\" ] || { kill $ids; sleep 1; ids=$(pgrep -f -- \"$1\"); [ -z \"$ids\" ] || kill -9 $ids; }";
        host(stop, format!("[s]{}", &site[1..]).as_ref());
        host("case \"$1\" in */silence-leak-check-*) rm -rf -- \"${1:?}\";; esac", dir.as_os_str());
        let by_name = through.lock().unwrap().iter().any(|x| x.0 == 3 && x.1 == site);
        let around = around.lock().unwrap().clone();
        Seen { page: done, by_name, around }
    }

    /// Real LibreWolf, Firefox and Brave must stay in their proxy, also when it goes away. By hand:
    /// `cargo test -p silence-core real_browsers -- --ignored --nocapture`
    #[test]
    #[ignore = "starts real browsers"]
    fn real_browsers_stay_in_their_proxy() {
        let l = ProfileLauncher::new(&Config::default(), std::env::temp_dir().join("silence-leak-check"));
        let mut wrong = vec![];
        for phase in ["control", "proxied", "gone"] {
            std::thread::scope(|s| {
                let keys = ["librewolf", "firefox", "brave"].into_iter().filter(|k| l.get(k).is_some());
                let runs: Vec<_> = keys.map(|key| (key, s.spawn(|| watch(&l, key, phase)))).collect();
                for (key, r) in runs {
                    let r = r.join().unwrap();
                    println!("{phase:<8} {key:<10} around it: {:?} | name looked up by the proxy: {} | {}", r.around, r.by_name, r.page.as_deref().unwrap_or("-"));
                    let ok = match phase {
                        // Without a proxy the listener must notice, or the other checks mean nothing.
                        "control" => !r.around.is_empty(),
                        "proxied" => r.page.is_some() && r.by_name && r.around.is_empty(),
                        _ => r.around.is_empty(),
                    };
                    if !ok {
                        wrong.push(format!("{key} {phase}"));
                    }
                }
            });
        }
        assert!(wrong.is_empty(), "problems: {wrong:?}");
    }

    #[test]
    fn profile_settings_per_browser() {
        let l = launcher();
        let dir = std::env::temp_dir().join(format!("silence-prof-{}", Identity::new_id()));
        let read = |d: &Path| std::fs::read_to_string(d.join("user.js")).unwrap_or_default();
        // An older profile gets the location block added once; the rest stays as the person left it.
        let wolf = l.get("librewolf").unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("user.js"), "// mine\n").unwrap();
        l.prepare_profile(wolf, &dir).unwrap();
        l.prepare_profile(wolf, &dir).unwrap();
        assert!(read(&dir).starts_with("// mine\n"));
        assert_eq!(read(&dir).matches("permissions.default.geo").count(), 1);
        // Mullvad Browser keeps its own settings, and an older profile is put right.
        let mullvad = browser("mullvad-browser", Family::Firefox, Launch::Native("/usr/bin/mullvad-browser".into()));
        let fresh = dir.join("fresh");
        l.prepare_profile(&mullvad, &fresh).unwrap();
        assert!(!fresh.join("user.js").exists());
        std::fs::write(fresh.join("user.js"), firefox_user_js(false)).unwrap();
        l.prepare_profile(&mullvad, &fresh).unwrap();
        assert!(read(&fresh).contains("resistFingerprinting\", true"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn switching_keeps_profile_only_within_family() {
        let l = launcher();
        let mut a = ident("example.com");
        l.assign(&mut a, Some("firefox")).unwrap();
        let first = a.browser_profile.clone();
        let msg = l.switch(&mut a, "librewolf").unwrap();
        assert!(msg.contains("same profile"));
        assert_eq!(a.browser_profile, first);
        // The flatpak gets access to the kept profile for that run.
        assert!(l.plan(&a, "https://example.com").unwrap().args.iter().any(|x| x.starts_with("--filesystem=/data/profiles")));
        let msg = l.switch(&mut a, "brave").unwrap();
        assert!(msg.contains("fresh profile"));
        assert_ne!(a.browser_profile, first);
    }

    #[test]
    fn missing_browser_offers_same_family() {
        let l = launcher();
        let mut a = ident("example.com");
        a.browser = Some("waterfox".into());
        a.browser_family = Some(Family::Firefox);
        match l.plan(&a, "https://example.com").unwrap_err() {
            Error::BrowserMissing { key, alternatives } => {
                assert_eq!(key, "waterfox");
                assert_eq!(alternatives, ["firefox", "librewolf"]);
            }
            e => panic!("{e}"),
        }
    }

    #[test]
    fn default_never_safari() {
        let mut cfg = Config::default();
        cfg.browsers.preference = vec!["safari".into(), "brave".into()];
        let bs = vec![
            browser("safari", Family::Safari, Launch::SafariApp),
            browser("brave", Family::Chromium, Launch::Native("/b".into())),
        ];
        assert_eq!(choose_default(&bs, &cfg).unwrap().key, "brave");
        cfg.defaults.browser = "safari".into();
        assert_eq!(choose_default(&bs, &cfg).unwrap().key, "brave");
    }

    #[test]
    fn isolated_profiles_carry_the_extension() {
        let dir = std::env::temp_dir().join(format!("silence-extprof-{}", Identity::new_id()));
        let xpi = dir.join("silence-extension.xpi");
        crate::extension::write_xpi(&xpi).unwrap();
        let l = launcher().with_extension(Some(dir.join("extension")), Some(xpi), Some(PathBuf::from("/opt/silence/silence-native-host")));
        let mut a = ident("shop.com");
        l.assign(&mut a, Some("brave")).unwrap();
        let p = l.plan(&a, "https://shop.com").unwrap();
        assert!(p.args.iter().any(|x| x.starts_with("--load-extension=")));
        assert_eq!(p.args.last().unwrap(), "https://shop.com");
        l.prepare_profile(&l.browsers[2], &dir.join("c")).unwrap();
        assert!(dir.join("c/NativeMessagingHosts/org.silence.native.json").exists());
        l.prepare_profile(&l.browsers[0], &dir.join("f")).unwrap();
        assert!(dir.join("f/extensions/silence@silence.local.xpi").exists());
        assert!(std::fs::read_to_string(dir.join("f/user.js")).unwrap().contains("xpinstall.signatures.required"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prepares_private_profile_with_user_js() {
        let l = launcher();
        let dir = std::env::temp_dir().join(format!("silence-prof-{}", Identity::new_id()));
        l.prepare_profile(&l.browsers[0], &dir).unwrap();
        let js = std::fs::read_to_string(dir.join("user.js")).unwrap();
        assert!(js.contains("\"privacy.resistFingerprinting\", false"));
        l.prepare_profile(&l.browsers[2], &dir.join("c")).unwrap();
        assert!(dir.join("c/Default/Preferences").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
