//! Builds the configured providers. The CLI and GUI get trait objects and never see which
//! implementation is behind them.

use crate::alias::{Addy, AliasProvider, SimpleLogin};
use crate::config::{expand_home, Config};
use crate::ipcheck::HttpIpChecker;
use crate::secrets::token_for;
use crate::vault::{Bitwarden, KeePassXc, VaultBackend};
use crate::vpn::{self, VpnProvider};
use crate::{Error, Result};

pub const ALIAS_PROVIDERS: [&str; 3] = ["addy", "simplelogin", "domain"];
/// Providers that need an API token.
pub const TOKEN_PROVIDERS: [&str; 2] = ["addy", "simplelogin"];
/// Keyring account for an optional Have I Been Pwned API key (to look up aliases themselves).
pub const HIBP_KEY: &str = "hibp";
pub const VAULTS: [&str; 3] = ["local", "bitwarden", "keepassxc"];

pub fn alias_provider(cfg: &Config, name: &str) -> Result<Box<dyn AliasProvider>> {
    match name {
        "addy" | "addy.io" | "anonaddy" => {
            let c = &cfg.alias.addy;
            Ok(Box::new(Addy::new(&c.base_url, &c.domain, &c.format, token_for("addy")?)?))
        }
        "simplelogin" => Ok(Box::new(SimpleLogin::new(&cfg.alias.simplelogin.base_url, token_for("simplelogin")?)?)),
        "domain" => {
            if cfg.alias.domain.domain.is_empty() {
                return Err(Error::Config("set [alias.domain] domain = \"your.domain\" to make aliases on your own domain".into()));
            }
            Ok(Box::new(crate::alias::OwnDomain::pool(&cfg.alias.domain.domain, &cfg.alias.domain.more_domains)?))
        }
        other => Err(Error::Config(format!("unknown alias provider {other:?} (use addy, simplelogin or domain)"))),
    }
}

pub fn vault_backend(cfg: &Config, name: &str) -> Result<Box<dyn VaultBackend>> {
    match name {
        "local" | "computer" => {
            let path = if cfg.vault.local.path.is_empty() {
                crate::config::Paths::discover()?.vault_file()
            } else {
                expand_home(&cfg.vault.local.path)
            };
            crate::secrets::set_vault_path(path.clone());
            Ok(Box::new(crate::localvault::LocalVault::new(path)))
        }
        "bitwarden" | "vaultwarden" | "bw" => {
            let bw = crate::tools::resolve_program(&cfg.vault.bitwarden.bw_path);
            Ok(Box::new(Bitwarden::new(&bw, cfg.vault.bitwarden.folder_id.clone())))
        }
        "keepassxc" | "keepass" => {
            let c = &cfg.vault.keepassxc;
            Ok(Box::new(KeePassXc::new(&c.cli_path, expand_home(&c.database), &c.group)))
        }
        other => Err(Error::Config(format!("unknown vault {other:?} (use local, bitwarden or keepassxc)"))),
    }
}

pub fn vpn_provider(cfg: &Config, name: &str) -> Result<Box<dyn VpnProvider>> {
    let c = cfg.vpn.get(name).ok_or_else(|| Error::Config(format!("no [vpn.{name}] entry in the config")))?;
    vpn::build(name, c)
}

/// The default VPN, if one is set.
pub fn default_vpn(cfg: &Config) -> Result<Option<Box<dyn VpnProvider>>> {
    cfg.default_vpn().map(|n| vpn_provider(cfg, n)).transpose()
}

/// The VPN for an identity: its own if it has one, else the default.
pub fn vpn_for(cfg: &Config, route: &crate::index::Route) -> Result<Option<Box<dyn VpnProvider>>> {
    match &route.vpn {
        Some(n) => vpn_provider(cfg, n).map(Some),
        None => default_vpn(cfg),
    }
}

/// The VPN Silence connected last, when it's a different one: it has to go off first.
pub fn previous_vpn(cfg: &Config, index: &crate::index::Index, now: &str) -> Option<Box<dyn VpnProvider>> {
    let (last, _) = index.last_vpn().filter(|(n, _)| *n != now)?;
    vpn_provider(cfg, last).ok()
}

pub fn ip_checker(cfg: &Config) -> Result<HttpIpChecker> {
    HttpIpChecker::new(&cfg.ip_check.url)
}
