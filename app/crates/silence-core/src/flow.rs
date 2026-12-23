//! The main flow, `silence new <site>`: prepare a fresh identity (alias + password in the vault,
//! optionally behind a VPN and in its own browser profile), then open the site so the person
//! signs up themselves. When a step fails after something was created, the error says exactly
//! what exists, and a failed vault save can be retried with the same alias.

use crate::alias::{Alias, AliasProvider};
use crate::browser::{BrowserLauncher, Family};
use crate::domain::{normalize_site, site_url};
use crate::fsutil::now_unix;
use crate::index::{Identity, Index};
use crate::ipcheck::{verify_changed, IpChecker};
use crate::password::{generate, PasswordMode};
use crate::vault::{LoginEntry, VaultBackend};
use crate::vpn::{VpnProvider, VpnStatus};
use crate::{Error, Result};
use secrecy::SecretString;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Normalize,
    Existing,
    Vpn,
    Alias,
    Password,
    Vault,
    Index,
    Browser,
}

impl Step {
    pub const ALL: [Step; 8] =
        [Step::Normalize, Step::Existing, Step::Vpn, Step::Alias, Step::Password, Step::Vault, Step::Index, Step::Browser];

    pub fn label(self) -> &'static str {
        match self {
            Step::Normalize => "Read the site's domain",
            Step::Existing => "Check for an existing identity",
            Step::Vpn => "Connect the VPN and check the IP",
            Step::Alias => "Create the email alias",
            Step::Password => "Generate a strong password",
            Step::Vault => "Save the login in the vault",
            Step::Index => "Record the identity",
            Step::Browser => "Open the site in its own profile",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepState {
    Running,
    Done(String),
    Skipped(String),
    Failed(String),
}

pub trait Progress {
    fn update(&mut self, step: Step, state: StepState);
}

impl<F: FnMut(Step, StepState)> Progress for F {
    fn update(&mut self, step: Step, state: StepState) {
        self(step, state)
    }
}

/// Progress that goes nowhere.
pub struct Quiet;
impl Progress for Quiet {
    fn update(&mut self, _: Step, _: StepState) {}
}

#[derive(Clone, Debug)]
pub struct NewOptions {
    pub site: String,
    pub use_vpn: bool,
    pub vpn_location: Option<String>,
    pub open_browser: bool,
    pub browser: Option<String>,
    pub password: PasswordMode,
    pub force: bool,
    /// Go on even if the IP didn't change after connecting (explicit override of the kill switch).
    pub override_same_ip: bool,
    pub note: String,
}

impl NewOptions {
    pub fn new(site: &str) -> Self {
        Self {
            site: site.into(),
            use_vpn: false,
            vpn_location: None,
            open_browser: true,
            browser: None,
            password: PasswordMode::default(),
            force: false,
            override_same_ip: false,
            note: String::new(),
        }
    }
}

pub struct Services<'a> {
    pub alias: &'a dyn AliasProvider,
    pub vault: &'a dyn VaultBackend,
    pub vpn: Option<&'a dyn VpnProvider>,
    pub browser: Option<&'a dyn BrowserLauncher>,
    pub ip: &'a dyn IpChecker,
    pub require_ip_change: bool,
}

#[derive(Debug)]
pub struct Created {
    pub identity: Identity,
    /// Handed back once so the caller can put it on the clipboard (auto-cleared); then dropped.
    pub password: SecretString,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum NewOutcome {
    Created(Created),
    /// Silence already has an identity for this domain (use force to make another).
    AlreadyExists(Identity),
    /// The vault already holds a login for this site that Silence doesn't know about.
    VaultHasLogin(String),
}

/// What's left to finish after a failed vault save, to retry with the same alias.
#[derive(Debug)]
pub struct Pending {
    pub domain: String,
    pub alias: Alias,
    pub alias_provider: String,
    pub password: SecretString,
    pub draft: Identity,
    pub open_browser: bool,
}

#[derive(Debug)]
pub struct FlowError {
    pub step: Step,
    pub error: Error,
    /// What exists despite the failure, in plain words.
    pub created: Vec<String>,
    pub pending: Option<Pending>,
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed: {}", self.step.label(), self.error)?;
        if self.created.is_empty() {
            write!(f, " (nothing was created)")
        } else {
            write!(f, " — already created: {}", self.created.join("; "))
        }
    }
}

impl std::error::Error for FlowError {}

fn fail(step: Step, error: Error, created: Vec<String>, pending: Option<Pending>, p: &mut dyn Progress) -> FlowError {
    p.update(step, StepState::Failed(error.to_string()));
    FlowError { step, error, created, pending }
}

/// Makes sure traffic goes through the VPN: connects if needed and checks that the public IP is
/// no longer the real one. Returns a description for the progress list.
pub fn secure_connection(
    index: &mut Index,
    vpn: &dyn VpnProvider,
    ip: &dyn IpChecker,
    location: Option<&str>,
    require_change: bool,
    override_same_ip: bool,
) -> Result<String> {
    match vpn.status()? {
        VpnStatus::Disconnected => {
            let before = ip.public_ip()?;
            let _ = index.set_last_real_ip(&before);
            vpn.connect(location)?;
            let after = ip.public_ip()?;
            verify_changed(&before, &after, require_change, override_same_ip)?;
            let server = match vpn.status()? {
                VpnStatus::Connected { server: Some(s) } => format!(" via {s}"),
                _ => String::new(),
            };
            Ok(format!("{} connected{server}; IP changed {before} > {after}", vpn.name()))
        }
        VpnStatus::Connected { server } => {
            let after = ip.public_ip()?;
            match index.last_real_ip() {
                Some(real) => {
                    let real = real.to_string();
                    verify_changed(&real, &after, require_change, override_same_ip)?;
                    Ok(format!(
                        "{} already connected{}; IP {after} differs from your real one",
                        vpn.name(),
                        server.map(|s| format!(" via {s}")).unwrap_or_default()
                    ))
                }
                None => Ok(format!(
                    "{} already connected (IP {after}); no earlier real IP to compare against",
                    vpn.name()
                )),
            }
        }
    }
}

pub fn run_new(index: &mut Index, svc: &Services, opts: &NewOptions, p: &mut dyn Progress) -> std::result::Result<NewOutcome, FlowError> {
    // 1. Domain.
    p.update(Step::Normalize, StepState::Running);
    let domain = normalize_site(&opts.site).map_err(|e| fail(Step::Normalize, e, vec![], None, p))?;
    p.update(Step::Normalize, StepState::Done(domain.clone()));

    // 2. Existing identity in the index or the vault.
    p.update(Step::Existing, StepState::Running);
    if let Some(existing) = index.find(&domain) {
        if !opts.force {
            p.update(Step::Existing, StepState::Done(format!("{domain} already has an identity")));
            return Ok(NewOutcome::AlreadyExists(existing.clone()));
        }
    }
    svc.vault.ensure_unlocked().map_err(|e| fail(Step::Existing, e, vec![], None, p))?;
    if !opts.force && index.find(&domain).is_none() {
        let in_vault = svc.vault.exists_for_site(&domain).map_err(|e| fail(Step::Existing, e, vec![], None, p))?;
        if in_vault {
            p.update(Step::Existing, StepState::Done(format!("{} already has a login for {domain}", svc.vault.name())));
            return Ok(NewOutcome::VaultHasLogin(domain));
        }
    }
    p.update(Step::Existing, StepState::Done("none yet".into()));

    // Password settings are checked before anything is created.
    let password = generate(&opts.password).map_err(|e| fail(Step::Password, e, vec![], None, p))?;

    let mut draft = Identity {
        id: Identity::new_id(),
        domain: domain.clone(),
        alias_email: String::new(),
        alias_id: String::new(),
        alias_provider: svc.alias.name().into(),
        alias_active: true,
        vault: svc.vault.name().into(),
        vault_item_id: String::new(),
        browser: None,
        browser_family: None,
        browser_profile: None,
        use_vpn: opts.use_vpn,
        needs_phone: false,
        phone_label: None,
        created_at: now_unix(),
        last_opened: None,
        stats: None,
        stats_at: None,
    };
    let mut warnings = Vec::new();

    // Pick the browser first: a missing browser stops here, before anything exists; Tor skips the VPN.
    if let Some(launcher) = svc.browser {
        if opts.open_browser || opts.browser.is_some() {
            let w = launcher.assign(&mut draft, opts.browser.as_deref()).map_err(|e| fail(Step::Browser, e, vec![], None, p))?;
            warnings.extend(w);
        }
    }
    let tor = draft.browser_family == Some(Family::Tor);

    // 3. VPN + kill switch.
    if !opts.use_vpn {
        p.update(Step::Vpn, StepState::Skipped("VPN not used for this identity".into()));
    } else if tor {
        p.update(Step::Vpn, StepState::Skipped("Tor Browser hides the IP itself".into()));
    } else {
        p.update(Step::Vpn, StepState::Running);
        let vpn = svc.vpn.ok_or_else(|| {
            fail(Step::Vpn, Error::Config("a VPN was asked for but none is set up (defaults.vpn)".into()), vec![], None, p)
        })?;
        let detail = secure_connection(index, vpn, svc.ip, opts.vpn_location.as_deref(), svc.require_ip_change, opts.override_same_ip)
            .map_err(|e| fail(Step::Vpn, e, vec![], None, p))?;
        p.update(Step::Vpn, StepState::Done(detail));
    }

    // 4. Alias.
    p.update(Step::Alias, StepState::Running);
    let note = if opts.note.is_empty() { "created by Silence".to_string() } else { opts.note.clone() };
    let alias = svc.alias.create_alias(&domain, &note).map_err(|e| fail(Step::Alias, e, vec![], None, p))?;
    p.update(Step::Alias, StepState::Done(alias.email.clone()));
    draft.alias_email = alias.email.clone();
    draft.alias_id = alias.id.clone();

    // 5. Password (already generated above).
    p.update(Step::Password, StepState::Done(describe_password(&opts.password)));

    let pending = Pending {
        domain,
        alias_provider: svc.alias.name().into(),
        alias,
        password,
        draft,
        open_browser: opts.open_browser,
    };
    finish(index, svc, pending, warnings, p)
}

/// Steps 6–9, also used to retry after a failed vault save.
pub fn finish(
    index: &mut Index,
    svc: &Services,
    pending: Pending,
    mut warnings: Vec<String>,
    p: &mut dyn Progress,
) -> std::result::Result<NewOutcome, FlowError> {
    let alias_note = format!("alias {} ({})", pending.alias.email, pending.alias_provider);

    // 6. Vault.
    p.update(Step::Vault, StepState::Running);
    let entry = LoginEntry {
        name: pending.domain.clone(),
        username: pending.alias.email.clone(),
        password: pending.password.clone(),
        uri: site_url(&pending.domain),
        notes: "created by Silence".into(),
    };
    let saved = svc.vault.ensure_unlocked().and_then(|_| svc.vault.save_login(&entry));
    drop(entry);
    let item_id = match saved {
        Ok(id) => id,
        Err(e) => {
            let created = vec![format!("{alias_note}, but the login is NOT in the vault yet")];
            return Err(fail(Step::Vault, e, created, Some(pending), p));
        }
    };
    p.update(Step::Vault, StepState::Done(format!("password saved to {}", svc.vault.name())));

    // 7. Index.
    p.update(Step::Index, StepState::Running);
    let mut identity = pending.draft;
    identity.vault_item_id = item_id.clone();
    if let Err(e) = index.upsert(identity.clone()) {
        let created = vec![alias_note, format!("login saved in {} (item {item_id})", svc.vault.name())];
        return Err(fail(Step::Index, e, created, None, p));
    }
    p.update(Step::Index, StepState::Done("added to your identity list".into()));

    // 8. Browser.
    match (svc.browser, pending.open_browser) {
        (Some(launcher), true) => {
            p.update(Step::Browser, StepState::Running);
            match launcher.open(&identity, &site_url(&identity.domain)) {
                Ok(()) => {
                    let _ = index.touch_opened(&identity.domain);
                    identity.last_opened = index.find(&identity.domain).and_then(|i| i.last_opened);
                    p.update(Step::Browser, StepState::Done(format!("opened in {}", identity.browser.clone().unwrap_or_default())));
                }
                Err(e) => {
                    // The identity is complete; only opening failed.
                    p.update(Step::Browser, StepState::Failed(e.to_string()));
                    warnings.push(format!("The identity was created, but the browser didn't open: {e}"));
                }
            }
        }
        _ => p.update(Step::Browser, StepState::Skipped("not opening a browser".into())),
    }

    Ok(NewOutcome::Created(Created { identity, password: pending.password, warnings }))
}

/// `silence open <site>`: VPN (if the identity uses one) + the identity's own browser profile.
pub struct OpenServices<'a> {
    pub browser: &'a dyn BrowserLauncher,
    pub vpn: Option<&'a dyn VpnProvider>,
    pub ip: &'a dyn IpChecker,
    pub require_ip_change: bool,
    /// Use the VPN for every identity, not only those set to use it.
    pub always_vpn: bool,
}

pub fn open_identity(
    index: &mut Index,
    svc: &OpenServices,
    site: &str,
    browser: Option<&str>,
    override_same_ip: bool,
) -> Result<Vec<String>> {
    let domain = normalize_site(site)?;
    let mut identity = index.find(&domain).cloned().ok_or_else(|| Error::Index(format!("no identity for {domain}")))?;
    let launcher = svc.browser;
    let mut notes = launcher.assign(&mut identity, browser)?;
    let wants_vpn = identity.use_vpn || (svc.always_vpn && svc.vpn.is_some());
    if wants_vpn && identity.browser_family != Some(Family::Tor) {
        let vpn = svc.vpn.ok_or_else(|| Error::Config("this identity uses a VPN but none is set up".into()))?;
        notes.push(secure_connection(index, vpn, svc.ip, None, svc.require_ip_change, override_same_ip)?);
    }
    launcher.open(&identity, &site_url(&domain))?;
    identity.last_opened = Some(now_unix());
    index.upsert(identity)?;
    Ok(notes)
}

pub fn describe_password(mode: &PasswordMode) -> String {
    match mode {
        PasswordMode::Chars(s) => {
            let mut kinds = Vec::new();
            if s.upper {
                kinds.push("upper");
            }
            if s.lower {
                kinds.push("lower");
            }
            if s.digits {
                kinds.push("digits");
            }
            if s.symbols {
                kinds.push("symbols");
            }
            format!("{} characters ({})", s.length, kinds.join(" + "))
        }
        PasswordMode::Passphrase { words, .. } => format!("{words}-word passphrase"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::*;
    use secrecy::ExposeSecret;

    struct Rig {
        alias: MockAlias,
        vault: MockVault,
        vpn: MockVpn,
        browser: MockBrowser,
        ip: MockIp,
    }

    impl Rig {
        fn new() -> Self {
            Self { alias: MockAlias::default(), vault: MockVault::default(), vpn: MockVpn::default(), browser: MockBrowser::default(), ip: MockIp::new(&["1.1.1.1", "9.9.9.9"]) }
        }
        fn svc(&self) -> Services<'_> {
            Services { alias: &self.alias, vault: &self.vault, vpn: Some(&self.vpn), browser: Some(&self.browser), ip: &self.ip, require_ip_change: true }
        }
    }

    #[test]
    fn happy_path_with_vpn_and_browser() {
        let rig = Rig::new();
        let mut idx = Index::in_memory(vec![]);
        let mut log = Vec::new();
        let mut prog = |s: Step, st: StepState| log.push((s, st));
        let mut o = NewOptions::new("https://www.Example.com/signup");
        o.use_vpn = true;
        let out = run_new(&mut idx, &rig.svc(), &o, &mut prog).unwrap();
        let NewOutcome::Created(c) = out else { panic!("not created") };
        assert_eq!(c.identity.domain, "example.com");
        assert_eq!(c.identity.alias_email, "alias1@mock.test");
        assert_eq!(c.password.expose_secret().len(), 24);
        assert_eq!(rig.vault.saved().len(), 1);
        assert_eq!(rig.vault.saved()[0].1, "alias1@mock.test");
        assert!(rig.vpn.is_connected());
        assert_eq!(rig.browser.opened(), ["example.com https://example.com"]);
        assert_eq!(idx.identities().len(), 1);
        assert!(idx.identities()[0].last_opened.is_some());
        assert_eq!(idx.last_real_ip(), Some("1.1.1.1"));
        assert!(log.iter().any(|(s, st)| *s == Step::Vpn && matches!(st, StepState::Done(d) if d.contains("9.9.9.9"))));
    }

    #[test]
    fn existing_identity_stops_unless_forced() {
        let rig = Rig::new();
        let mut idx = Index::in_memory(vec![]);
        let mut o = NewOptions::new("example.com");
        o.open_browser = false;
        run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap();
        assert!(matches!(run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap(), NewOutcome::AlreadyExists(_)));
        assert_eq!(rig.alias.created(), 1);
        o.force = true;
        assert!(matches!(run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap(), NewOutcome::Created(_)));
        assert_eq!(rig.alias.created(), 2);
    }

    #[test]
    fn vault_login_unknown_to_idhub_stops() {
        let rig = Rig::new();
        rig.vault.preload("example.com");
        let mut idx = Index::in_memory(vec![]);
        let out = run_new(&mut idx, &rig.svc(), &NewOptions::new("example.com"), &mut Quiet).unwrap();
        assert!(matches!(out, NewOutcome::VaultHasLogin(d) if d == "example.com"));
        assert_eq!(rig.alias.created(), 0);
    }

    #[test]
    fn kill_switch_creates_nothing() {
        let mut rig = Rig::new();
        rig.ip = MockIp::new(&["1.1.1.1", "1.1.1.1"]);
        let mut idx = Index::in_memory(vec![]);
        let mut o = NewOptions::new("example.com");
        o.use_vpn = true;
        let err = run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap_err();
        assert_eq!(err.step, Step::Vpn);
        assert!(matches!(err.error, Error::KillSwitch(_)));
        assert!(err.created.is_empty());
        assert_eq!(rig.alias.created(), 0);
        assert!(rig.browser.opened().is_empty());
        // Explicit override goes on.
        rig.ip = MockIp::new(&["1.1.1.1", "1.1.1.1"]);
        rig.vpn.set_connected(false);
        o.override_same_ip = true;
        assert!(run_new(&mut idx, &rig.svc(), &o, &mut Quiet).is_ok());
    }

    #[test]
    fn vpn_failure_aborts_cleanly() {
        let rig = Rig::new();
        rig.vpn.fail_connect();
        let mut idx = Index::in_memory(vec![]);
        let mut o = NewOptions::new("example.com");
        o.use_vpn = true;
        let err = run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap_err();
        assert_eq!(err.step, Step::Vpn);
        assert_eq!(rig.alias.created(), 0);
        assert!(err.to_string().contains("nothing was created"));
    }

    #[test]
    fn vault_failure_reports_alias_and_can_retry() {
        let rig = Rig::new();
        rig.vault.fail_next_save();
        let mut idx = Index::in_memory(vec![]);
        let mut o = NewOptions::new("example.com");
        o.open_browser = false;
        let err = run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap_err();
        assert_eq!(err.step, Step::Vault);
        assert!(err.to_string().contains("alias alias1@mock.test"));
        assert!(err.to_string().contains("NOT in the vault"));
        assert!(idx.identities().is_empty());
        let pending = err.pending.unwrap();
        let out = finish(&mut idx, &rig.svc(), pending, vec![], &mut Quiet).unwrap();
        let NewOutcome::Created(c) = out else { panic!() };
        assert_eq!(c.identity.alias_email, "alias1@mock.test");
        assert_eq!(rig.alias.created(), 1, "retry must reuse the alias");
        assert_eq!(rig.vault.saved().len(), 1);
    }

    #[test]
    fn alias_failure_creates_nothing() {
        let rig = Rig::new();
        rig.alias.fail_next();
        let mut idx = Index::in_memory(vec![]);
        let err = run_new(&mut idx, &rig.svc(), &NewOptions::new("example.com"), &mut Quiet).unwrap_err();
        assert_eq!(err.step, Step::Alias);
        assert!(err.created.is_empty());
        assert!(rig.vault.saved().is_empty());
    }

    #[test]
    fn locked_vault_stops_before_anything() {
        let rig = Rig::new();
        rig.vault.set_locked(true);
        let mut idx = Index::in_memory(vec![]);
        let err = run_new(&mut idx, &rig.svc(), &NewOptions::new("example.com"), &mut Quiet).unwrap_err();
        assert!(matches!(err.error, Error::VaultLocked { .. }));
        assert_eq!(rig.alias.created(), 0);
    }

    #[test]
    fn browser_failure_is_a_warning() {
        let rig = Rig::new();
        rig.browser.fail_open();
        let mut idx = Index::in_memory(vec![]);
        let out = run_new(&mut idx, &rig.svc(), &NewOptions::new("example.com"), &mut Quiet).unwrap();
        let NewOutcome::Created(c) = out else { panic!() };
        assert!(c.warnings.iter().any(|w| w.contains("didn't open")));
        assert_eq!(idx.identities().len(), 1);
    }

    #[test]
    fn tor_skips_vpn() {
        let rig = Rig::new();
        rig.browser.set_family(Family::Tor);
        let mut idx = Index::in_memory(vec![]);
        let mut o = NewOptions::new("example.com");
        o.use_vpn = true;
        run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap();
        assert!(!rig.vpn.is_connected());
    }

    #[test]
    fn open_uses_vpn_and_records_time() {
        let rig = Rig::new();
        let mut idx = Index::in_memory(vec![]);
        let mut o = NewOptions::new("example.com");
        o.open_browser = false;
        o.use_vpn = true;
        run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap();
        rig.vpn.set_connected(false);
        let ip = MockIp::new(&["1.1.1.1", "8.8.8.8"]);
        let svc = OpenServices { browser: &rig.browser, vpn: Some(&rig.vpn), ip: &ip, require_ip_change: true, always_vpn: false };
        open_identity(&mut idx, &svc, "example.com", None, false).unwrap();
        assert!(rig.vpn.is_connected());
        assert_eq!(rig.browser.opened().len(), 1);
        assert!(idx.find("example.com").unwrap().last_opened.is_some());
    }
}
