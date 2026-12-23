//! The browser extension's side door into Silence: the native-messaging protocol (4-byte length +
//! JSON, over stdin/stdout of `silence-native-host`, which the browser starts) and what each
//! request does. Everything happens on this computer; the extension never talks to a server.

use crate::alias::AliasProvider;
use crate::browser::{BrowserLauncher, Family, ProfileLauncher};
use crate::config::{Config, Paths};
use crate::domain::normalize_site;
use crate::flow::{self, NewOptions, NewOutcome, OpenServices, Services, Step, StepState};
use crate::index::{Identity, Index};
use crate::ipcheck::IpChecker;
use crate::password::{PasswordMode, PasswordSpec};
use crate::vault::{VaultBackend, VaultState};
use crate::vpn::{VpnProvider, VpnStatus};
use crate::{services, Error, Result};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;

pub const HOST_NAME: &str = "org.silence.native";
/// Browsers allow 1 MB from the helper; requests are far smaller, cap them too.
const MAX_MESSAGE: usize = 1024 * 1024;

/// Reads one message; `None` when the browser closed the connection.
pub fn read_message(r: &mut impl Read) -> std::io::Result<Option<Value>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_ne_bytes(len) as usize;
    if n > MAX_MESSAGE {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "message too large"));
    }
    let mut buf = zeroize::Zeroizing::new(vec![0u8; n]);
    r.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map(Some).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub fn write_message(w: &mut impl Write, v: &Value) -> std::io::Result<()> {
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(v)?);
    if bytes.len() > MAX_MESSAGE {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "answer too large"));
    }
    w.write_all(&(bytes.len() as u32).to_ne_bytes())?;
    w.write_all(&bytes)?;
    w.flush()
}

type VaultMaker = Box<dyn Fn(&Config, &str) -> Result<Box<dyn VaultBackend>> + Send>;
type AliasMaker = Box<dyn Fn(&Config, &str) -> Result<Box<dyn AliasProvider>> + Send>;

pub struct Host {
    pub cfg: Config,
    config_path: Option<PathBuf>,
    report_path: Option<PathBuf>,
    index: Index,
    vaults: BTreeMap<String, Box<dyn VaultBackend>>,
    make_vault: VaultMaker,
    make_alias: AliasMaker,
    vpn: Option<Box<dyn VpnProvider>>,
    ip: Box<dyn IpChecker>,
    launcher: Box<dyn BrowserLauncher>,
}

fn state_code(s: &VaultState) -> &'static str {
    match s {
        VaultState::Unlocked => "unlocked",
        VaultState::Locked => "locked",
        VaultState::NeedsSetup => "needs_setup",
        VaultState::LoggedOut => "logged_out",
        VaultState::Missing => "missing",
    }
}

fn fail(code: &str, error: impl std::fmt::Display) -> Value {
    json!({ "ok": false, "code": code, "error": error.to_string() })
}

impl Host {
    /// The real thing: the person's config, index, vaults, VPN and browsers.
    pub fn from_system() -> Result<Self> {
        let paths = Paths::discover()?;
        let cfg = Config::load(&paths.config_file)?;
        let index = Index::load(&paths.index_file())?;
        let vpn = services::default_vpn(&cfg)?;
        let ip = Box::new(services::ip_checker(&cfg)?);
        let launcher = Box::new(ProfileLauncher::new(&cfg, paths.profiles_dir()));
        Ok(Self {
            cfg,
            config_path: Some(paths.config_file.clone()),
            report_path: Some(paths.breach_report()),
            index,
            vaults: BTreeMap::new(),
            make_vault: Box::new(|c, n| services::vault_backend(c, n)),
            make_alias: Box::new(|c, n| services::alias_provider(c, n)),
            vpn,
            ip,
            launcher,
        })
    }

    /// For tests and demos: everything given.
    #[allow(clippy::too_many_arguments)]
    pub fn with(
        cfg: Config,
        index: Index,
        make_vault: VaultMaker,
        make_alias: AliasMaker,
        vpn: Option<Box<dyn VpnProvider>>,
        ip: Box<dyn IpChecker>,
        launcher: Box<dyn BrowserLauncher>,
    ) -> Self {
        Self { cfg, config_path: None, report_path: None, index, vaults: BTreeMap::new(), make_vault, make_alias, vpn, ip, launcher }
    }

    fn vault(&mut self, name: &str) -> Result<&dyn VaultBackend> {
        if !self.vaults.contains_key(name) {
            let v = (self.make_vault)(&self.cfg, name)?;
            self.vaults.insert(name.to_string(), v);
        }
        Ok(self.vaults[name].as_ref())
    }

    fn default_vault(&self) -> String {
        self.cfg.defaults.vault.clone()
    }

    /// Answers one request. Never panics on bad input; errors come back as `ok: false`.
    pub fn handle(&mut self, req: &Value) -> Value {
        let _ = self.index.reload();
        let mut out = match req.get("type").and_then(|t| t.as_str()).unwrap_or("") {
            "hello" => self.hello(),
            "unlock" => self.unlock(req, false),
            "setup_vault" => self.unlock(req, true),
            "lock" => {
                for v in self.vaults.values() {
                    v.lock();
                }
                json!({ "ok": true })
            }
            "lookup" => self.lookup(req.get("site").and_then(|s| s.as_str()).unwrap_or(""), false),
            "create" => self.create(req),
            "list" => self.list(),
            "open_isolated" => self.open_isolated(req),
            "vpn_status" => self.vpn_status(),
            "vpn_connect" => self.vpn_connect(),
            "set_always_vpn" => self.set_always_vpn(req),
            other => fail("bad_request", format!("unknown request {other:?}")),
        };
        if let (Some(id), Some(o)) = (req.get("id"), out.as_object_mut()) {
            o.insert("id".into(), id.clone());
        }
        out
    }

    fn vpn_json(&self) -> Value {
        match &self.vpn {
            None => json!({ "configured": false }),
            Some(v) => match v.status() {
                Ok(VpnStatus::Connected { server }) => json!({ "configured": true, "name": v.name(), "connected": true, "server": server }),
                Ok(VpnStatus::Disconnected) => json!({ "configured": true, "name": v.name(), "connected": false }),
                Err(e) => json!({ "configured": true, "name": v.name(), "connected": false, "error": e.to_string() }),
            },
        }
    }

    fn hello(&mut self) -> Value {
        let name = self.default_vault();
        let state = match self.vault(&name) {
            Ok(v) => state_code(&v.state()).to_string(),
            Err(_) => "missing".into(),
        };
        json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "vault": name,
            "vault_label": vault_label(&name),
            "vault_state": state,
            "vpn": self.vpn_json(),
            "always_vpn": self.cfg.defaults.always_vpn,
            "identities": self.index.identities().len(),
        })
    }

    fn unlock(&mut self, req: &Value, setup: bool) -> Value {
        let pw = SecretString::from(req.get("password").and_then(|p| p.as_str()).unwrap_or("").to_string());
        if pw.expose_secret().is_empty() {
            return fail("bad_request", "type the master password");
        }
        let name = self.default_vault();
        let r = self.vault(&name).and_then(|v| if setup { v.setup(&pw) } else { v.unlock(&pw) });
        match r {
            Ok(()) => json!({ "ok": true }),
            Err(e) => fail("unlock_failed", e),
        }
    }

    /// VPN check before anything is filled or created. `Ok(Some(text))` describes it.
    fn ensure_vpn(&mut self, ident: &Identity) -> std::result::Result<Option<String>, Value> {
        if !self.cfg.vpn_required_for(ident) {
            if self.cfg.defaults.always_vpn && self.vpn.is_none() {
                return Ok(Some("no VPN is set up in Silence".into()));
            }
            return Ok(None);
        }
        let r = self.own_vpn(ident).and_then(|own| {
            let vpn = own.as_deref().or(self.vpn.as_deref()).ok_or_else(|| Error::Config("no VPN is set up".into()))?;
            let previous = services::previous_vpn(&self.cfg, &self.index, vpn.name());
            // A browser on its own server doesn't need the computer to move.
            let location = ident.route.location.as_deref().filter(|_| ident.route.proxy.is_none());
            let require = self.cfg.ip_check.require_change;
            flow::secure_connection(&mut self.index, vpn, previous.as_deref(), self.ip.as_ref(), location, require, false)
        });
        r.map(|s| Some(s.detail)).map_err(|e| json!({ "ok": false, "code": "vpn", "error": e.to_string(), "has_identity": true }))
    }

    /// The identity's own VPN, when it isn't the default one.
    fn own_vpn(&self, ident: &Identity) -> Result<Option<Box<dyn VpnProvider>>> {
        match &ident.route.vpn {
            Some(n) if self.vpn.as_ref().is_none_or(|v| v.name() != n) => services::vpn_provider(&self.cfg, n).map(Some),
            _ => Ok(None),
        }
    }

    fn lookup(&mut self, site: &str, existed: bool) -> Value {
        let host = match normalize_site(site) {
            Ok(h) => h,
            Err(e) => return fail("bad_request", e),
        };
        let Some(ident) = self.index.find_for_host(&host).cloned() else {
            return json!({ "ok": true, "found": false });
        };
        let tor = ident.browser_family == Some(Family::Tor);
        let vpn = if tor { None } else {
            match self.ensure_vpn(&ident) {
                Ok(v) => v,
                Err(e) => return e,
            }
        };
        let vault = match self.vault(&ident.vault) {
            Ok(v) => v,
            Err(e) => return fail("other", e),
        };
        if let Err(e) = vault.ensure_unlocked() {
            let code = match vault.state() {
                VaultState::NeedsSetup => "needs_setup",
                VaultState::Locked => "locked",
                _ => "vault",
            };
            return json!({ "ok": false, "code": code, "error": e.to_string(), "has_identity": true });
        }
        match vault.get_password(&ident.vault_item_id) {
            Ok(pw) => {
                let _ = self.index.touch_opened(&ident.domain);
                json!({
                    "ok": true, "found": true, "existed": existed,
                    "site": ident.domain, "alias": ident.alias_email, "password": pw.expose_secret(),
                    "vpn": vpn,
                    "breach": self.breach_note(&ident.domain),
                })
            }
            Err(e) => fail("vault", e),
        }
    }

    /// The last breach check's verdict for a site, when it says to act.
    fn breach_note(&self, domain: &str) -> Value {
        let Some(report) = self.report_path.as_ref().and_then(|p| crate::breach::Report::load(p)) else { return Value::Null };
        match report.site(domain) {
            Some(s) if s.risk >= crate::breach::Risk::Medium => {
                let f = s.findings.first();
                json!({
                    "risk": s.risk.label(),
                    "title": f.map(|f| f.title.clone()),
                    "date": f.map(|f| f.breach_date.clone()),
                    "password_leaks": s.password_leaks,
                    "advice": s.advice(),
                })
            }
            _ => Value::Null,
        }
    }

    fn create(&mut self, req: &Value) -> Value {
        let site = req.get("site").and_then(|s| s.as_str()).unwrap_or("");
        let override_same_ip = req.get("override_same_ip").and_then(|b| b.as_bool()).unwrap_or(false);
        let host = match normalize_site(site) {
            Ok(h) => h,
            Err(e) => return fail("bad_request", e),
        };
        if self.index.find_for_host(&host).is_some() {
            return self.lookup(&host, true);
        }
        let vault_name = self.default_vault();
        // Make sure the vault is open before anything is created.
        match self.vault(&vault_name) {
            Ok(v) => {
                if v.ensure_unlocked().is_err() {
                    let st = v.state();
                    let msg = if st == VaultState::NeedsSetup {
                        "create your on-computer vault first (choose a master password)".to_string()
                    } else {
                        format!("the {} is locked", vault_label(&vault_name))
                    };
                    return json!({ "ok": false, "code": state_code(&st), "error": msg });
                }
            }
            Err(e) => return fail("other", e),
        }
        let alias = match (self.make_alias)(&self.cfg, &self.cfg.defaults.alias_provider.clone()) {
            Ok(a) => a,
            Err(e) => return fail("alias_setup", format!("{e} (set it up in the Silence app: Setup)")),
        };
        let d = &self.cfg.defaults;
        let opts = NewOptions {
            site: host.clone(),
            use_vpn: self.cfg.vpn_required(d.use_vpn_for_new),
            vpn_location: None,
            pin_server: true,
            open_browser: false,
            browser: None,
            password: PasswordMode::Chars(PasswordSpec { length: d.password_length.clamp(8, 128), ..Default::default() }),
            force: false,
            override_same_ip,
            note: "created from the browser extension".into(),
        };
        let mut vpn_text: Option<String> =
            (self.cfg.defaults.always_vpn && self.vpn.is_none()).then(|| "no VPN is set up in Silence".to_string());
        let result = {
            let vault = self.vaults[&vault_name].as_ref();
            let previous = self.vpn.as_ref().and_then(|v| services::previous_vpn(&self.cfg, &self.index, v.name()));
            let svc = Services {
                alias: alias.as_ref(),
                vault,
                vpn: self.vpn.as_deref(),
                previous_vpn: previous.as_deref(),
            per_browser: self.cfg.defaults.per_browser_server,
                browser: None,
                ip: self.ip.as_ref(),
                require_ip_change: self.cfg.ip_check.require_change,
            };
            let mut progress = |s: Step, st: StepState| {
                if let (Step::Vpn, StepState::Done(t)) = (s, &st) {
                    vpn_text = Some(t.clone());
                }
            };
            flow::run_new(&mut self.index, &svc, &opts, &mut progress)
        };
        match result {
            Ok(NewOutcome::Created(c)) => json!({
                "ok": true, "existed": false, "site": c.identity.domain, "alias": c.identity.alias_email,
                "password": c.password.expose_secret(), "vpn": vpn_text,
            }),
            Ok(NewOutcome::AlreadyExists(i)) => self.lookup(&i.domain, true),
            Ok(NewOutcome::VaultHasLogin(d)) => fail("exists", format!("your vault already has a login for {d} that Silence didn't make")),
            Err(e) => {
                let code = match &e.error {
                    Error::VaultLocked { .. } => "locked",
                    Error::KillSwitch(_) | Error::Vpn { .. } => "vpn",
                    _ => "other",
                };
                json!({ "ok": false, "code": code, "error": format!("{} failed: {}", e.step.label(), e.error), "created": e.created })
            }
        }
    }

    fn list(&self) -> Value {
        let items: Vec<Value> = self
            .index
            .identities()
            .iter()
            .map(|i| json!({ "site": i.domain, "alias": i.alias_email, "active": i.alias_active, "vpn": i.use_vpn }))
            .collect();
        json!({ "ok": true, "identities": items })
    }

    fn open_isolated(&mut self, req: &Value) -> Value {
        let site = req.get("site").and_then(|s| s.as_str()).unwrap_or("");
        let ident = normalize_site(site).ok().and_then(|d| self.index.find(&d).cloned());
        let own = match ident.as_ref().map(|i| self.own_vpn(i)).transpose() {
            Ok(v) => v.flatten(),
            Err(e) => return fail("vpn", e),
        };
        let vpn = own.as_deref().or(self.vpn.as_deref());
        let previous = vpn.and_then(|v| services::previous_vpn(&self.cfg, &self.index, v.name()));
        let svc = OpenServices {
            browser: self.launcher.as_ref(),
            vpn,
            previous_vpn: previous.as_deref(),
            per_browser: self.cfg.defaults.per_browser_server,
            ip: self.ip.as_ref(),
            require_ip_change: self.cfg.ip_check.require_change,
            always_vpn: self.cfg.defaults.always_vpn,
        };
        match flow::open_identity(&mut self.index, &svc, site, None, false) {
            Ok(notes) => json!({ "ok": true, "notes": notes }),
            Err(e) => fail("other", e),
        }
    }

    fn vpn_status(&self) -> Value {
        json!({ "ok": true, "vpn": self.vpn_json() })
    }

    fn vpn_connect(&mut self) -> Value {
        let Some(vpn) = self.vpn.as_deref() else { return fail("vpn", "no VPN is set up in Silence") };
        let previous = services::previous_vpn(&self.cfg, &self.index, vpn.name());
        match flow::secure_connection(&mut self.index, vpn, previous.as_deref(), self.ip.as_ref(), None, self.cfg.ip_check.require_change, false) {
            Ok(s) => json!({ "ok": true, "detail": s.detail }),
            Err(e) => fail("vpn", e),
        }
    }

    fn set_always_vpn(&mut self, req: &Value) -> Value {
        let on = req.get("on").and_then(|b| b.as_bool()).unwrap_or(true);
        if let Some(p) = &self.config_path {
            if let Err(e) = crate::config::set_default_value(p, "always_vpn", if on { "true" } else { "false" }) {
                return fail("other", e);
            }
        }
        self.cfg.defaults.always_vpn = on;
        json!({ "ok": true, "always_vpn": on })
    }
}

pub fn vault_label(name: &str) -> String {
    match name {
        "local" => "on-computer vault".into(),
        "bitwarden" => "Bitwarden vault".into(),
        "keepassxc" => "KeePassXC database".into(),
        other => other.into(),
    }
}

/// Runs the helper until the browser closes the connection.
pub fn serve(host: &mut Host, input: &mut impl Read, output: &mut impl Write) -> std::io::Result<()> {
    while let Some(req) = read_message(input)? {
        let answer = host.handle(&req);
        write_message(output, &answer)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::*;
    use std::sync::Arc;

    // Mocks shared between the test and the host (the host owns boxes).
    struct SharedVault(Arc<MockVault>);
    impl VaultBackend for SharedVault {
        fn name(&self) -> &str {
            "local"
        }
        fn ensure_unlocked(&self) -> Result<()> {
            self.0.ensure_unlocked()
        }
        fn save_login(&self, e: &crate::vault::LoginEntry) -> Result<String> {
            self.0.save_login(e)
        }
        fn exists_for_site(&self, s: &str) -> Result<bool> {
            self.0.exists_for_site(s)
        }
        fn get_password(&self, id: &str) -> Result<SecretString> {
            self.0.get_password(id)
        }
        fn state(&self) -> VaultState {
            self.0.state()
        }
        fn unlock(&self, p: &SecretString) -> Result<()> {
            self.0.unlock(p)
        }
        fn lock(&self) {
            self.0.lock()
        }
    }

    struct SharedVpn(Arc<MockVpn>);
    impl VpnProvider for SharedVpn {
        fn name(&self) -> &str {
            "mullvad"
        }
        fn connect(&self, l: Option<&str>) -> Result<()> {
            self.0.connect(l)
        }
        fn disconnect(&self) -> Result<()> {
            self.0.disconnect()
        }
        fn status(&self) -> Result<VpnStatus> {
            self.0.status()
        }
        fn required_programs(&self) -> Vec<String> {
            vec![]
        }
    }

    struct VpnAwareIp(Arc<MockVpn>);
    impl IpChecker for VpnAwareIp {
        fn public_ip(&self) -> Result<String> {
            Ok(if self.0.is_connected() { "9.9.9.9".into() } else { "1.1.1.1".into() })
        }
    }

    fn host(vault: Arc<MockVault>, vpn: Arc<MockVpn>, ip_follows_vpn: bool) -> Host {
        let mut cfg = Config::default();
        cfg.defaults.vault = "local".into();
        cfg.defaults.vpn = "mullvad".into();
        cfg.vpn.insert("mullvad".into(), crate::config::VpnConfig::NetworkManager { connection: "x".into() });
        let v = vault.clone();
        let ip: Box<dyn IpChecker> = if ip_follows_vpn { Box::new(VpnAwareIp(vpn.clone())) } else { Box::new(MockIp::new(&["1.1.1.1"])) };
        Host::with(
            cfg,
            Index::in_memory(vec![]),
            Box::new(move |_, _| Ok(Box::new(SharedVault(v.clone())) as Box<dyn VaultBackend>)),
            Box::new(|_, _| Ok(Box::new(MockAlias::default()) as Box<dyn AliasProvider>)),
            Some(Box::new(SharedVpn(vpn))),
            ip,
            Box::new(MockBrowser::default()),
        )
    }

    #[test]
    fn framing_round_trip() {
        let mut buf = Vec::new();
        write_message(&mut buf, &json!({"type": "hello", "id": 3})).unwrap();
        write_message(&mut buf, &json!({"type": "list"})).unwrap();
        let mut r = std::io::Cursor::new(buf);
        assert_eq!(read_message(&mut r).unwrap().unwrap()["id"], 3);
        assert_eq!(read_message(&mut r).unwrap().unwrap()["type"], "list");
        assert!(read_message(&mut r).unwrap().is_none());
        let mut huge = (u32::MAX).to_ne_bytes().to_vec();
        huge.extend([0u8; 8]);
        assert!(read_message(&mut std::io::Cursor::new(huge)).is_err());
    }

    #[test]
    fn signup_then_login_autofill_with_vpn() {
        let vault = Arc::new(MockVault::default());
        let vpn = Arc::new(MockVpn::default());
        let mut h = host(vault.clone(), vpn.clone(), true);
        let hello = h.handle(&json!({"type": "hello", "id": 1}));
        assert_eq!(hello["id"], 1);
        assert_eq!(hello["vault_state"], "unlocked");
        assert_eq!(hello["vpn"]["connected"], false);

        let c = h.handle(&json!({"type": "create", "site": "www.shop.example.com"}));
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["site"], "shop.example.com");
        assert!(c["password"].as_str().unwrap().len() >= 20);
        assert!(c["vpn"].as_str().unwrap().contains("9.9.9.9"));
        assert!(vpn.is_connected());

        // Logging in later fills the same alias, and turns the VPN back on first.
        vpn.set_connected(false);
        let l = h.handle(&json!({"type": "lookup", "site": "login.shop.example.com"}));
        assert_eq!(l["found"], true);
        assert_eq!(l["alias"], c["alias"]);
        assert_eq!(l["password"], c["password"]);
        assert!(vpn.is_connected());

        // Creating again for the same site returns the existing identity.
        let again = h.handle(&json!({"type": "create", "site": "shop.example.com"}));
        assert_eq!(again["existed"], true);
        assert_eq!(again["alias"], c["alias"]);

        assert_eq!(h.handle(&json!({"type": "lookup", "site": "other.org"}))["found"], false);
        assert_eq!(h.handle(&json!({"type": "list"}))["identities"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn kill_switch_blocks_autofill_and_creation() {
        let vault = Arc::new(MockVault::default());
        let vpn = Arc::new(MockVpn::default());
        let mut h = host(vault, vpn, false); // IP never changes
        let c = h.handle(&json!({"type": "create", "site": "example.com"}));
        assert_eq!(c["ok"], false);
        assert_eq!(c["code"], "vpn");
        assert_eq!(h.handle(&json!({"type": "list"}))["identities"].as_array().unwrap().len(), 0);
        // Explicit override.
        let c = h.handle(&json!({"type": "create", "site": "example.com", "override_same_ip": true}));
        assert_eq!(c["ok"], true, "{c}");
    }

    #[test]
    fn locked_vault_asks_for_password() {
        let vault = Arc::new(MockVault::default());
        vault.set_locked(true);
        let vpn = Arc::new(MockVpn::default());
        let mut h = host(vault.clone(), vpn, true);
        let c = h.handle(&json!({"type": "create", "site": "example.com"}));
        assert_eq!(c["code"], "locked");
        assert_eq!(h.handle(&json!({"type": "unlock", "password": "x"}))["ok"], true);
        assert_eq!(h.handle(&json!({"type": "create", "site": "example.com"}))["ok"], true);
        assert_eq!(h.handle(&json!({"type": "nonsense"}))["code"], "bad_request");
    }
}
