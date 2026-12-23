//! `silence doctor`: is everything Silence relies on installed and set up?

use crate::browser::{choose_default, detect};
use crate::config::{expand_home, Config, Paths};
use crate::ipcheck::IpChecker;
use crate::proc::which;
use crate::services;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Clone, Debug)]
pub struct Check {
    pub area: &'static str,
    pub name: String,
    pub level: Level,
    pub detail: String,
}

fn check(area: &'static str, name: impl Into<String>, level: Level, detail: impl Into<String>) -> Check {
    Check { area, name: name.into(), level, detail: detail.into() }
}

/// Runs every check. `check_network` also contacts the IP check address.
pub fn run(cfg: &Config, paths: &Paths, check_network: bool) -> Vec<Check> {
    let mut out = Vec::new();

    out.push(if paths.config_file.exists() {
        check("setup", "config file", Level::Ok, paths.config_file.display().to_string())
    } else {
        check("setup", "config file", Level::Warn, format!("not created yet; defaults in use ({})", paths.config_file.display()))
    });

    // Running inside a sandbox (e.g. started from Craft Anything, or as a Flatpak)?
    if crate::host::sandboxed() {
        out.push(check("setup", "sandbox", Level::Ok, "Silence runs in a sandbox and reaches your system's programs, Flatpak apps and keyring through flatpak-spawn"));
    } else if crate::host::blocked_sandbox() {
        out.push(check(
            "setup",
            "sandbox",
            Level::Fail,
            "Silence runs in a Flatpak sandbox that may not reach your system: allow it with `flatpak override --user --talk-name=org.freedesktop.Flatpak <app-id>`",
        ));
    }

    // Alias tokens.
    for p in services::TOKEN_PROVIDERS {
        let used = cfg.defaults.alias_provider == p;
        let level_missing = if used { Level::Fail } else { Level::Warn };
        out.push(match crate::secrets::token_location(p) {
            Some(w @ crate::secrets::Where::VaultLocked) => check("alias", format!("{p} key"), Level::Warn, format!("saved {}", w.label())),
            Some(w) => check("alias", format!("{p} key"), Level::Ok, format!("saved {}", w.label())),
            None => check("alias", format!("{p} key"), level_missing, format!("missing: Get started > Email aliases, or silence config set-token {p}")),
        });
    }

    // The on-computer vault.
    if cfg.defaults.vault == "local" {
        out.push(match services::vault_backend(cfg, "local").map(|v| v.state()) {
            Ok(crate::vault::VaultState::NeedsSetup) => check("vault", "on-computer vault", Level::Warn, "not created yet: choose a master password"),
            Ok(_) => check("vault", "on-computer vault", Level::Ok, paths.vault_file().display().to_string()),
            Err(e) => check("vault", "on-computer vault", Level::Fail, e.to_string()),
        });
    }
    out.push(if crate::extension::is_connected() {
        check("browser", "browser extension", Level::Ok, "helper registered with your browsers")
    } else {
        check("browser", "browser extension", Level::Warn, "not connected: Setup > Connect browsers (or silence extension install)")
    });

    // Vault tools.
    let bw = &cfg.vault.bitwarden.bw_path;
    let bw_used = cfg.defaults.vault == "bitwarden";
    out.push(match which(bw) {
        Some(p) => check("vault", "Bitwarden CLI (bw)", Level::Ok, p.display().to_string()),
        None => check("vault", "Bitwarden CLI (bw)", if bw_used { Level::Fail } else { Level::Warn }, "not found: install the Bitwarden CLI"),
    });
    let kp = &cfg.vault.keepassxc;
    let kp_used = cfg.defaults.vault == "keepassxc";
    out.push(match which(&kp.cli_path) {
        Some(p) => {
            let db = expand_home(&kp.database);
            if db.exists() || !kp_used {
                check("vault", "keepassxc-cli", Level::Ok, p.display().to_string())
            } else {
                check("vault", "keepassxc-cli", Level::Fail, format!("database {} not found", db.display()))
            }
        }
        None => check("vault", "keepassxc-cli", if kp_used { Level::Fail } else { Level::Warn }, "not found: install KeePassXC"),
    });

    // VPNs.
    if cfg.vpn.is_empty() {
        out.push(check("vpn", "VPN", Level::Warn, "none configured: add one under [vpn.<name>]"));
    }
    for name in cfg.vpn.keys() {
        let used = cfg.default_vpn() == Some(name.as_str());
        out.push(match services::vpn_provider(cfg, name) {
            Ok(v) => {
                let missing = crate::vpn::missing_programs(v.as_ref());
                if missing.is_empty() {
                    check("vpn", name.clone(), Level::Ok, format!("needs {}", v.required_programs().join(", ")))
                } else {
                    check("vpn", name.clone(), if used { Level::Fail } else { Level::Warn }, format!("not found: {}", missing.join(", ")))
                }
            }
            Err(e) => check("vpn", name.clone(), Level::Fail, e.to_string()),
        });
    }

    // Browsers.
    let browsers = detect(cfg);
    if browsers.is_empty() {
        out.push(check("browser", "browsers", Level::Fail, "no supported browser found"));
    } else {
        let default = choose_default(&browsers, cfg).map(|b| b.name.clone()).unwrap_or_else(|| "none".into());
        let names: Vec<String> = browsers.iter().map(|b| format!("{} ({})", b.name, b.source.label())).collect();
        out.push(check("browser", "browsers", Level::Ok, format!("default {default}; found {}", names.join(", "))));
    }

    // IP check.
    if check_network {
        out.push(match services::ip_checker(cfg).and_then(|c| c.public_ip()) {
            Ok(ip) => check("network", "IP check", Level::Ok, format!("reachable; your public IP is {ip}")),
            Err(e) => check("network", "IP check", Level::Fail, e.to_string()),
        });
    }
    out
}
