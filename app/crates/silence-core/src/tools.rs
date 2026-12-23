//! The open-source programs Silence works with, whether they're installed, and how to get the
//! missing ones: the system's own installers (Flatpak, winget, Homebrew, npm) or, for the
//! Bitwarden CLI, its official GitHub release, checked against the SHA-256 GitHub publishes.
//! Nothing is installed without the person asking for it.

use crate::config::{Config, Paths};
use crate::http::Http;
use crate::proc::{run, which};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// A way to install a tool on this computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    /// `flatpak install --user flathub <id>` (Linux).
    Flatpak(&'static str),
    /// The official release on GitHub: repository, tag prefix, asset name prefix (per OS) and the
    /// program inside the zip.
    GithubRelease { repo: &'static str, tag_prefix: &'static str, asset_prefix: &'static str, program: &'static str },
    /// `winget install --id <id>` (Windows).
    Winget(&'static str),
    /// `brew install [--cask] <name>` (macOS).
    Brew { name: &'static str, cask: bool },
    /// `npm install -g <package>`.
    Npm(&'static str),
    /// Only a page to visit (or a command needing administrator rights, shown not run).
    Manual { url: &'static str, note: &'static str },
}

impl Method {
    pub fn label(&self) -> String {
        match self {
            Method::Flatpak(_) => "Install with Flatpak".into(),
            Method::GithubRelease { .. } => "Download from GitHub".into(),
            Method::Winget(_) => "Install with winget".into(),
            Method::Brew { .. } => "Install with Homebrew".into(),
            Method::Npm(_) => "Install with npm".into(),
            Method::Manual { .. } => "Show how".into(),
        }
    }

    /// Whether this method can be used here (right OS, its installer present).
    pub fn available(&self) -> bool {
        match self {
            Method::Flatpak(_) => cfg!(target_os = "linux") && which("flatpak").is_some(),
            Method::GithubRelease { .. } => asset_os().is_some(),
            Method::Winget(_) => cfg!(windows) && which("winget").is_some(),
            Method::Brew { .. } => cfg!(target_os = "macos") && which("brew").is_some(),
            Method::Npm(_) => which("npm").is_some(),
            Method::Manual { .. } => true,
        }
    }
}

/// What a tool is for. Silence needs one working tool in each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    Vpn,
    Vault,
    Anonymizer,
}

impl Category {
    pub const ALL: [Category; 3] = [Category::Vpn, Category::Vault, Category::Anonymizer];

    pub fn title(self) -> &'static str {
        match self {
            Category::Vpn => "VPN",
            Category::Vault => "Password vault",
            Category::Anonymizer => "Anonymizer",
        }
    }

    pub fn why(self) -> &'static str {
        match self {
            Category::Vpn => "Hides your real IP address from the sites you sign up to. One is needed for the kill switch and \"always use the VPN\".",
            Category::Vault => "Keeps each site's password. One is needed; Silence's own encrypted vault is built in.",
            Category::Anonymizer => "Gives every site its own email address (an alias) so sites and data brokers can't link you. One alias source is needed; privacy browsers are extra protection.",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Tool {
    pub key: &'static str,
    pub category: Category,
    pub name: &'static str,
    pub purpose: &'static str,
    pub project: &'static str,
    pub methods: Vec<Method>,
}

#[derive(Clone, Debug)]
pub struct ToolStatus {
    pub tool: Tool,
    /// Where it was found, if installed.
    pub found: Option<String>,
    /// Whether the current settings use it.
    pub needed: bool,
}

pub fn catalog() -> Vec<Tool> {
    use Category::*;
    vec![
        // ------------------------------------------------ VPN
        Tool {
            key: "mullvad",
            category: Vpn,
            name: "Mullvad VPN",
            purpose: "Open-source VPN app with a command line Silence plugs in (no account email needed)",
            project: "https://github.com/mullvad/mullvadvpn-app",
            methods: vec![
                Method::Brew { name: "mullvad-vpn", cask: true },
                Method::Winget("MullvadVPN.MullvadVPN"),
                Method::Manual { url: "https://mullvad.net/download", note: "Linux: install the .deb/.rpm from the download page (it needs administrator rights)." },
            ],
        },
        Tool {
            key: "protonvpn",
            category: Vpn,
            name: "Proton VPN",
            purpose: "Open-source VPN app with a free plan",
            project: "https://github.com/ProtonVPN",
            methods: vec![
                Method::Flatpak("com.protonvpn.www"),
                Method::Brew { name: "protonvpn", cask: true },
                Method::Winget("Proton.ProtonVPN"),
            ],
        },
        Tool {
            key: "wireguard-tools",
            category: Vpn,
            name: "WireGuard tools",
            purpose: "wg-quick, for any WireGuard VPN config file",
            project: "https://git.zx2c4.com/wireguard-tools",
            methods: vec![
                Method::Brew { name: "wireguard-tools", cask: false },
                Method::Manual {
                    url: "https://www.wireguard.com/install/",
                    note: "Linux: install the package \"wireguard-tools\" with your system's package manager (administrator rights needed).",
                },
            ],
        },
        Tool {
            key: "networkmanager",
            category: Vpn,
            name: "NetworkManager (nmcli)",
            purpose: "Uses VPN profiles you already set up in your Linux network settings (OpenVPN, WireGuard)",
            project: "https://gitlab.freedesktop.org/NetworkManager/NetworkManager",
            methods: vec![Method::Manual {
                url: "https://networkmanager.dev",
                note: "Comes with most Linux desktops. Add the VPN in your network settings, then name it under [vpn.<name>] type = \"networkmanager\".",
            }],
        },
        // ------------------------------------------------ password vault
        Tool {
            key: "silence-vault",
            category: Vault,
            name: "silence vault (built in)",
            purpose: "Encrypted file on this computer: nothing to install, nothing sent anywhere",
            project: "https://github.com/RustCrypto",
            methods: vec![],
        },
        Tool {
            key: "bitwarden-cli",
            category: Vault,
            name: "Bitwarden CLI",
            purpose: "Saves logins in Bitwarden or your own Vaultwarden server",
            project: "https://github.com/bitwarden/clients",
            methods: vec![
                Method::GithubRelease { repo: "bitwarden/clients", tag_prefix: "cli-v", asset_prefix: "bw-oss-", program: "bw" },
                Method::Npm("@bitwarden/cli"),
                Method::Brew { name: "bitwarden-cli", cask: false },
                Method::Winget("Bitwarden.CLI"),
            ],
        },
        Tool {
            key: "keepassxc",
            category: Vault,
            name: "KeePassXC",
            purpose: "Saves logins in a .kdbx file on this computer",
            project: "https://github.com/keepassxreboot/keepassxc",
            methods: vec![
                Method::Flatpak("org.keepassxc.KeePassXC"),
                Method::Brew { name: "keepassxc", cask: true },
                Method::Winget("KeePassXCTeam.KeePassXC"),
            ],
        },
        // ------------------------------------------------ anonymizer
        Tool {
            key: "addy",
            category: Anonymizer,
            name: "addy.io email aliases",
            purpose: "Open-source alias service (free plan, or self-host it); needs its API token",
            project: "https://github.com/anonaddy/anonaddy",
            methods: vec![Method::Manual {
                url: "https://app.addy.io/register",
                note: "Make a free account (or self-host it from github.com/anonaddy/anonaddy), create an API token in its settings, then paste it under Setup > Alias service tokens.",
            }],
        },
        Tool {
            key: "simplelogin",
            category: Anonymizer,
            name: "SimpleLogin email aliases",
            purpose: "Open-source alias service (free plan, or self-host it); needs its API key",
            project: "https://github.com/simple-login/app",
            methods: vec![Method::Manual {
                url: "https://app.simplelogin.io/auth/register",
                note: "Make a free account (or self-host it from github.com/simple-login/app), create an API key in its settings, then paste it under Setup > Alias service tokens.",
            }],
        },
        Tool {
            key: "own-domain",
            category: Anonymizer,
            name: "Your own domain",
            purpose: "Aliases made on this computer for a domain whose mail server forwards every address",
            project: "https://en.wikipedia.org/wiki/Email_alias",
            methods: vec![Method::Manual {
                url: "https://en.wikipedia.org/wiki/Email_alias",
                note: "Turn on catch-all forwarding at your mail host, then set [alias.domain] domain = \"your.domain\" and alias_provider = \"domain\" in the config.",
            }],
        },
        Tool {
            key: "mullvad-browser",
            category: Anonymizer,
            name: "Mullvad Browser",
            purpose: "Firefox-family browser built with the Tor Project to resist fingerprinting",
            project: "https://github.com/mullvad/mullvad-browser",
            methods: vec![
                Method::Flatpak("net.mullvad.MullvadBrowser"),
                Method::Brew { name: "mullvad-browser", cask: true },
                Method::Winget("MullvadVPN.MullvadBrowser"),
            ],
        },
        Tool {
            key: "librewolf",
            category: Anonymizer,
            name: "LibreWolf",
            purpose: "Privacy-focused Firefox-family browser",
            project: "https://codeberg.org/librewolf",
            methods: vec![
                Method::Flatpak("io.gitlab.librewolf-community"),
                Method::Brew { name: "librewolf", cask: true },
                Method::Winget("LibreWolf.LibreWolf"),
            ],
        },
        Tool {
            key: "brave",
            category: Anonymizer,
            name: "Brave",
            purpose: "Privacy-focused Chromium-family browser",
            project: "https://github.com/brave/brave-browser",
            methods: vec![
                Method::Flatpak("com.brave.Browser"),
                Method::Brew { name: "brave-browser", cask: true },
                Method::Winget("Brave.Brave"),
            ],
        },
        Tool {
            key: "ungoogled-chromium",
            category: Anonymizer,
            name: "ungoogled-chromium",
            purpose: "Chromium without Google's services",
            project: "https://github.com/ungoogled-software/ungoogled-chromium",
            methods: vec![
                Method::Flatpak("io.github.ungoogled_software.ungoogled_chromium"),
                Method::Brew { name: "ungoogled-chromium", cask: true },
            ],
        },
        Tool {
            key: "tor-browser",
            category: Anonymizer,
            name: "Tor Browser",
            purpose: "Routes through Tor instead of a VPN (many sites block sign-ups over Tor)",
            project: "https://gitlab.torproject.org/tpo/applications/tor-browser",
            methods: vec![
                Method::Flatpak("org.torproject.torbrowser-launcher"),
                Method::Brew { name: "tor-browser", cask: true },
                Method::Winget("TorProject.TorBrowser"),
            ],
        },
    ]
}

/// A program name as configured, or Silence's own download of it, or a Flatpak that provides it.
pub fn resolve_program(name: &str) -> String {
    if which(name).is_some() {
        return name.to_string();
    }
    if let Ok(paths) = Paths::discover() {
        let mine = paths.bin_dir().join(exe(name));
        if mine.is_file() {
            return mine.to_string_lossy().into_owned();
        }
    }
    name.to_string()
}

fn exe(name: &str) -> String {
    if cfg!(windows) && !name.ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

pub fn flatpak_installed(app_id: &str) -> bool {
    let mut roots = vec![PathBuf::from("/var/lib/flatpak/app")];
    if let Some(b) = directories::BaseDirs::new() {
        roots.push(b.home_dir().join(".local/share/flatpak/app"));
    }
    roots.iter().any(|r| r.join(app_id).join("current").exists()) || crate::host::host_flatpaks().iter().any(|a| a == app_id)
}

fn find_tool(t: &Tool, cfg: &Config, browsers: &[crate::browser::InstalledBrowser]) -> Option<String> {
    let found_prog = |p: &str| which(&resolve_program(p)).map(|x| x.display().to_string());
    let token = |p: &str| crate::secrets::token_location(p).map(|w| format!("API key saved {}", w.label()));
    match t.key {
        "silence-vault" => Some("built in".into()),
        "bitwarden-cli" => found_prog(&cfg.vault.bitwarden.bw_path),
        "keepassxc" => found_prog("keepassxc-cli")
            .or_else(|| flatpak_installed("org.keepassxc.KeePassXC").then(|| "flatpak org.keepassxc.KeePassXC".into())),
        "mullvad" => found_prog("mullvad"),
        "protonvpn" => found_prog("protonvpn-cli")
            .or_else(|| found_prog("protonvpn"))
            .or_else(|| flatpak_installed("com.protonvpn.www").then(|| "flatpak com.protonvpn.www".into())),
        "wireguard-tools" => found_prog("wg-quick"),
        "networkmanager" => found_prog("nmcli"),
        "addy" | "simplelogin" => token(t.key),
        "own-domain" => (!cfg.alias.domain.domain.is_empty()).then(|| cfg.alias.domain.domain.clone()),
        _ => browsers.iter().find(|b| b.key == t.key).map(|b| b.location()),
    }
}

/// Every tool with whether it's here and whether the settings use it.
pub fn status(cfg: &Config) -> Vec<ToolStatus> {
    let vpn_programs: Vec<String> = cfg
        .default_vpn()
        .and_then(|n| crate::services::vpn_provider(cfg, n).ok())
        .map(|v| v.required_programs())
        .unwrap_or_default();
    let browsers = crate::browser::detect(cfg);
    catalog()
        .into_iter()
        .map(|tool| {
            let needed = match tool.key {
                "silence-vault" => cfg.defaults.vault == "local",
                "bitwarden-cli" => cfg.defaults.vault == "bitwarden",
                "keepassxc" => cfg.defaults.vault == "keepassxc",
                "mullvad" => vpn_programs.iter().any(|p| p == "mullvad"),
                "protonvpn" => vpn_programs.iter().any(|p| p.starts_with("protonvpn")),
                "wireguard-tools" => vpn_programs.iter().any(|p| p == "wg-quick"),
                "networkmanager" => vpn_programs.iter().any(|p| p == "nmcli"),
                "addy" => cfg.defaults.alias_provider == "addy",
                "simplelogin" => cfg.defaults.alias_provider == "simplelogin",
                "own-domain" => cfg.defaults.alias_provider == "domain",
                _ => false,
            };
            ToolStatus { found: find_tool(&tool, cfg, &browsers), tool, needed }
        })
        .collect()
}

/// One section of the tools list: what it's for, whether it's covered, and its tools.
#[derive(Clone, Debug)]
pub struct CategoryStatus {
    pub category: Category,
    /// Something in this section works with the current settings.
    pub ready: bool,
    /// One plain sentence: what's set up, or what's still needed.
    pub summary: String,
    pub tools: Vec<ToolStatus>,
}

/// The tools sorted into VPN, password vault and anonymizer, each saying whether it's covered.
pub fn by_category(cfg: &Config) -> Vec<CategoryStatus> {
    let all = status(cfg);
    group(cfg, all)
}

pub fn group(cfg: &Config, all: Vec<ToolStatus>) -> Vec<CategoryStatus> {
    Category::ALL
        .iter()
        .map(|&category| {
            let tools: Vec<ToolStatus> = all.iter().filter(|t| t.tool.category == category).cloned().collect();
            let in_use = tools.iter().find(|t| t.needed);
            let (ready, summary) = match category {
                Category::Vpn => match (cfg.default_vpn(), in_use) {
                    (None, _) => {
                        let installed: Vec<&str> = tools.iter().filter(|t| t.found.is_some()).map(|t| t.tool.name).collect();
                        if installed.is_empty() {
                            (false, "Needed: install a VPN below, then add it under [vpn.<name>] in the config.".to_string())
                        } else {
                            {
                                let verb = if installed.len() > 1 { "are" } else { "is" };
                                (false, format!("Needed: {} {verb} installed but not plugged in yet — plug one in under Get started > VPN.", installed.join(", ")))
                            }
                        }
                    }
                    (Some(name), Some(t)) if t.found.is_none() => (false, format!("Needed: the VPN \"{name}\" uses {}, which isn't installed.", t.tool.name)),
                    (Some(name), _) => (true, format!("Ready: \"{name}\" is plugged in.")),
                },
                Category::Vault => match in_use {
                    Some(t) if t.found.is_some() => (true, format!("Ready: logins go to {}.", t.tool.name)),
                    Some(t) => (false, format!("Needed: your settings use {}, which isn't installed.", t.tool.name)),
                    None => (true, "Ready: Silence's built-in vault.".to_string()),
                },
                Category::Anonymizer => match in_use {
                    Some(t) if t.found.is_some() => (true, format!("Ready: aliases come from {}.", t.tool.name)),
                    Some(t) => (false, format!("Needed: {} isn't set up yet — see below.", t.tool.name)),
                    None => (false, "Needed: choose an alias source below.".to_string()),
                },
            };
            CategoryStatus { category, ready, summary, tools }
        })
        .collect()
}

fn asset_os() -> Option<&'static str> {
    if cfg!(target_os = "linux") && cfg!(target_arch = "x86_64") {
        Some("linux")
    } else if cfg!(target_os = "macos") {
        Some("macos")
    } else if cfg!(windows) {
        Some("windows")
    } else {
        None
    }
}

/// Installs a tool with the chosen method. Returns what happened, in words.
pub fn install(tool: &Tool, method: &Method, paths: &Paths) -> Result<String> {
    let long = Duration::from_secs(1800);
    let ok = |out: crate::proc::Output, what: &str| -> Result<String> {
        if out.success {
            Ok(format!("{} installed ({what}).", tool.name))
        } else {
            Err(Error::Other(format!("{what} failed: {}", out.reason())))
        }
    };
    // Whatever gets installed, look again afterwards.
    crate::host::forget();
    match method {
        Method::Flatpak(id) => {
            // Make sure the Flathub remote exists for this user, then install for this user only
            // (no administrator rights needed).
            let _ = run(
                Command::new("flatpak").args(["remote-add", "--user", "--if-not-exists", "flathub", "https://dl.flathub.org/repo/flathub.flatpakrepo"]),
                None,
                Duration::from_secs(120),
            );
            let out = run(Command::new("flatpak").args(["install", "--user", "--noninteractive", "-y", "flathub", id]), None, long)?;
            let r = ok(out, "Flatpak")?;
            if *id == "org.keepassxc.KeePassXC" {
                return Ok(format!(
                    "{r} Set cli_path = \"flatpak run --command=keepassxc-cli org.keepassxc.KeePassXC\" under [vault.keepassxc] to use it."
                ));
            }
            Ok(r)
        }
        Method::Winget(id) => ok(
            run(Command::new("winget").args(["install", "--id", id, "-e", "--accept-source-agreements", "--accept-package-agreements"]), None, long)?,
            "winget",
        ),
        Method::Brew { name, cask } => {
            let mut c = Command::new("brew");
            c.arg("install");
            if *cask {
                c.arg("--cask");
            }
            c.arg(name);
            ok(run(&mut c, None, long)?, "Homebrew")
        }
        Method::Npm(pkg) => ok(run(Command::new("npm").args(["install", "-g", pkg]), None, long)?, "npm"),
        Method::Manual { url, note } => Ok(format!("{}: {note} Download page: {url}", tool.name)),
        Method::GithubRelease { repo, tag_prefix, asset_prefix, program } => {
            let dest = github_install(repo, tag_prefix, asset_prefix, program, &paths.bin_dir())?;
            Ok(format!("{} downloaded from github.com/{repo}, checksum verified, saved to {}.", tool.name, dest.display()))
        }
    }
}

/// Picks the newest non-prerelease whose tag starts with `tag_prefix` and its zip for this OS.
pub fn pick_release_asset(releases: &serde_json::Value, tag_prefix: &str, asset_prefix: &str, os: &str) -> Option<(String, String, Option<String>, Vec<(String, String)>)> {
    let want = format!("{asset_prefix}{os}-");
    for rel in releases.as_array()? {
        let tag = rel.get("tag_name")?.as_str()?;
        if !tag.starts_with(tag_prefix) || rel.get("prerelease").and_then(|p| p.as_bool()).unwrap_or(false) {
            continue;
        }
        let assets = rel.get("assets")?.as_array()?;
        let all: Vec<(String, String)> = assets
            .iter()
            .filter_map(|a| Some((a.get("name")?.as_str()?.to_string(), a.get("browser_download_url")?.as_str()?.to_string())))
            .collect();
        for a in assets {
            let name = a.get("name")?.as_str()?;
            if name.starts_with(&want) && name.ends_with(".zip") && !name.contains("sha256") {
                let url = a.get("browser_download_url")?.as_str()?.to_string();
                let digest = a.get("digest").and_then(|d| d.as_str()).and_then(|d| d.strip_prefix("sha256:")).map(str::to_string);
                return Some((name.to_string(), url, digest, all));
            }
        }
    }
    None
}

fn github_install(repo: &str, tag_prefix: &str, asset_prefix: &str, program: &str, bin_dir: &Path) -> Result<PathBuf> {
    let os = asset_os().ok_or_else(|| Error::Other("no download for this kind of computer".into()))?;
    let http = Http::new();
    let api = format!("https://api.github.com/repos/{repo}/releases?per_page=40");
    let resp = http.request("GET", &api, &[("Accept", "application/vnd.github+json")], None)?;
    if !resp.ok() {
        return Err(Error::Http(format!("GitHub: {}", resp.reason())));
    }
    let releases = resp.json()?;
    let (name, url, digest, all) = pick_release_asset(&releases, tag_prefix, asset_prefix, os)
        .ok_or_else(|| Error::Other(format!("no {asset_prefix}{os} download in {repo}'s releases")))?;
    // The expected checksum: GitHub's own digest, else the project's published sha256 file.
    let expected = match digest {
        Some(d) => d,
        None => {
            let sum_url = all
                .iter()
                .find(|(n, _)| n.starts_with(&format!("{asset_prefix}{os}-sha256")) || n == &format!("{name}.sha256"))
                .map(|(_, u)| u.clone())
                .ok_or_else(|| Error::Other(format!("{name} has no published checksum, so Silence won't install it")))?;
            let r = download(&sum_url)?;
            String::from_utf8_lossy(&r).split_whitespace().next().unwrap_or("").to_lowercase()
        }
    };
    let bytes = download(&url)?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if actual != expected.to_lowercase() {
        return Err(Error::Other(format!("checksum mismatch for {name}: refusing to install it")));
    }
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| Error::Other(format!("{name}: {e}")))?;
    let wanted = exe(program);
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|e| Error::Other(e.to_string()))?;
        let fname = Path::new(f.name()).file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        if fname == wanted && f.is_file() {
            let mut data = Vec::new();
            f.read_to_end(&mut data)?;
            crate::fsutil::ensure_private_dir(bin_dir)?;
            let dest = bin_dir.join(&wanted);
            std::fs::write(&dest, data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))?;
            }
            return Ok(dest);
        }
    }
    Err(Error::Other(format!("{wanted} wasn't inside {name}")))
}

pub fn download(url: &str) -> Result<Vec<u8>> {
    if !url.starts_with("https://") {
        return Err(Error::Http("only https downloads".into()));
    }
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(600))).user_agent("silence/0.2").build(),
    );
    let mut resp = agent.get(url).call().map_err(|e| Error::Http(e.to_string()))?;
    resp.body_mut()
        .with_config()
        .limit(300 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| Error::Http(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_cli_release_for_this_os() {
        let rel = serde_json::json!([
            {"tag_name": "web-v2026.1.0", "prerelease": false, "assets": [{"name": "web.zip", "browser_download_url": "https://x/web.zip"}]},
            {"tag_name": "cli-v2026.2.0", "prerelease": true, "assets": []},
            {"tag_name": "cli-v2026.1.0", "prerelease": false, "assets": [
                {"name": "bw-linux-2026.1.0.zip", "browser_download_url": "https://x/bw-linux.zip"},
                {"name": "bw-oss-linux-sha256-2026.1.0.txt", "browser_download_url": "https://x/sum.txt"},
                {"name": "bw-oss-linux-2026.1.0.zip", "browser_download_url": "https://x/bw-oss-linux.zip", "digest": "sha256:abc"}
            ]}
        ]);
        let (name, url, digest, _) = pick_release_asset(&rel, "cli-v", "bw-oss-", "linux").unwrap();
        assert_eq!(name, "bw-oss-linux-2026.1.0.zip");
        assert_eq!(url, "https://x/bw-oss-linux.zip");
        assert_eq!(digest.as_deref(), Some("abc"));
        assert!(pick_release_asset(&rel, "cli-v", "bw-oss-", "windows").is_none());
    }

    #[test]
    fn catalog_has_ways_to_install() {
        for t in catalog() {
            assert!(!t.methods.is_empty() || t.key == "silence-vault", "{}", t.key);
        }
        for c in Category::ALL {
            assert!(catalog().iter().any(|t| t.category == c), "{c:?} has no tools");
        }
        let st = status(&Config::default());
        assert_eq!(st.len(), catalog().len());
        // The default (on-computer) vault needs no extra program.
        assert!(!st.iter().any(|s| s.needed && (s.tool.key == "bitwarden-cli" || s.tool.key == "keepassxc")));
    }

    fn fake(key: &str, found: bool, needed: bool) -> ToolStatus {
        let tool = catalog().into_iter().find(|t| t.key == key).unwrap();
        ToolStatus { tool, found: found.then(|| "here".into()), needed }
    }

    #[test]
    fn sections_say_what_is_needed() {
        let mut cfg = Config::default();
        // Nothing set up: VPN and anonymizer needed, the built-in vault is ready.
        let g = group(&cfg, vec![fake("mullvad", false, false), fake("silence-vault", true, true), fake("addy", false, true)]);
        assert_eq!(g.len(), 3);
        assert!(!g[0].ready && g[0].summary.starts_with("Needed"));
        assert!(g[1].ready);
        assert!(!g[2].ready && g[2].summary.contains("addy"));
        // A VPN plugged in, a token saved, Bitwarden chosen but missing.
        cfg.defaults.vpn = "mullvad".into();
        cfg.vpn.insert("mullvad".into(), crate::config::VpnConfig::NetworkManager { connection: "x".into() });
        cfg.defaults.vault = "bitwarden".into();
        let g = group(&cfg, vec![fake("networkmanager", true, true), fake("bitwarden-cli", false, true), fake("addy", true, true)]);
        assert!(g[0].ready);
        assert!(!g[1].ready && g[1].summary.contains("Bitwarden"));
        assert!(g[2].ready);
    }
}
