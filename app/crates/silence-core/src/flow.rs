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
use crate::signup::Attempt;
use crate::vpn::{at_location, city_of, pin_for, VpnProvider, VpnStatus};
use crate::{Error, Result};
use rand::seq::SliceRandom;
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
    /// Keep using the same VPN and server for this site afterwards.
    pub pin_server: bool,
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
            pin_server: true,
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
    /// Another VPN Silence connected before (`services::previous_vpn`), to turn off first.
    pub previous_vpn: Option<&'a dyn VpnProvider>,
    /// Give each identity's browser its own server where the VPN can (`defaults.per_browser_server`).
    pub per_browser: bool,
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

/// The VPN is on and hides the real IP.
#[derive(Clone, Debug)]
pub struct Secured {
    /// For the progress list.
    pub detail: String,
    /// The server in use, if the VPN tells.
    pub server: Option<String>,
}

/// Makes sure traffic goes through the VPN, at `location` if one is given: connects or moves it
/// if needed and checks that the public IP is no longer the real one.
#[allow(clippy::too_many_arguments)]
pub fn secure_connection(
    index: &mut Index,
    vpn: &dyn VpnProvider,
    previous: Option<&dyn VpnProvider>,
    ip: &dyn IpChecker,
    location: Option<&str>,
    require_change: bool,
    override_same_ip: bool,
) -> Result<Secured> {
    let location = location.map(str::trim).filter(|l| !l.is_empty() && vpn.takes_location());
    if let Some(p) = previous.filter(|p| p.name() != vpn.name()) {
        if p.status().is_ok_and(|s| s.is_connected()) {
            p.disconnect()?;
        }
    }
    match secure_at(index, vpn, ip, location, require_change, override_same_ip) {
        // One exact server can be retired or down: use another in the same city.
        Err(Error::Vpn { vpn: name, msg }) => {
            let Some(city) = location.filter(|l| !l.contains(' ')).and_then(city_of) else {
                return Err(Error::Vpn { vpn: name, msg });
            };
            let mut s = secure_at(index, vpn, ip, Some(&city), require_change, override_same_ip)?;
            s.detail = format!("{} wasn't available, so another server in the same city is used. {}", location.unwrap_or_default(), s.detail);
            Ok(s)
        }
        r => r,
    }
}

fn secure_at(
    index: &mut Index,
    vpn: &dyn VpnProvider,
    ip: &dyn IpChecker,
    location: Option<&str>,
    require_change: bool,
    override_same_ip: bool,
) -> Result<Secured> {
    let mut status = vpn.status()?;
    let mut moved = false;
    if let (VpnStatus::Connected { server }, Some(want)) = (&status, location) {
        // Some VPNs don't say where they are; then go by what was asked for last time.
        let there = at_location(server.as_deref(), want).unwrap_or_else(|| index.last_vpn() == Some((vpn.name(), want)));
        if !there {
            if !vpn.switch(want)? {
                vpn.disconnect()?;
            }
            status = vpn.status()?;
            moved = true;
        }
    }
    let secured = match status {
        VpnStatus::Disconnected => {
            let before = ip.public_ip()?;
            let _ = index.set_last_real_ip(&before);
            vpn.connect(location)?;
            let after = ip.public_ip()?;
            verify_changed(&before, &after, require_change, override_same_ip)?;
            let server = match vpn.status()? {
                VpnStatus::Connected { server } => server,
                VpnStatus::Disconnected => None,
            };
            let via = server.as_ref().map(|s| format!(" via {s}")).unwrap_or_default();
            Secured { detail: format!("{} connected{via}; IP changed {before} > {after}", vpn.name()), server }
        }
        VpnStatus::Connected { server } => {
            let after = ip.public_ip()?;
            let via = server.as_ref().map(|s| format!(" via {s}")).unwrap_or_default();
            let how = if moved { "moved" } else { "already connected" };
            let detail = match index.last_real_ip().map(str::to_string) {
                Some(real) => {
                    verify_changed(&real, &after, require_change, override_same_ip)?;
                    format!("{} {how}{via}; IP {after} differs from your real one", vpn.name())
                }
                None => format!("{} {how}{via} (IP {after}); no earlier real IP to compare against", vpn.name()),
            };
            Secured { detail, server }
        }
    };
    let _ = index.set_last_vpn(vpn.name(), location.unwrap_or_default());
    Ok(secured)
}

/// Like `secure_connection`, but the identity's browser alone goes to its server, through a proxy
/// on it: other open sites stay where they are and the computer's own connection doesn't move.
/// `None` when this VPN or browser can't, or none of the servers answered.
#[allow(clippy::too_many_arguments)]
fn secure_browser(
    index: &mut Index,
    vpn: &dyn VpnProvider,
    previous: Option<&dyn VpnProvider>,
    ip: &dyn IpChecker,
    identity: &mut Identity,
    location: Option<&str>,
    require_change: bool,
    override_same_ip: bool,
) -> Result<Option<Secured>> {
    // The VPN itself has to be on first, wherever it is.
    let base = secure_connection(index, vpn, previous, ip, None, require_change, override_same_ip)?;
    let location = location.map(str::trim).filter(|l| !l.is_empty());
    // Without a place, stay in the city the computer is in (its time zone fits already).
    let Some(place) = location.map(str::to_string).or_else(|| base.server.as_deref().and_then(city_of)) else {
        return Ok(None);
    };
    let exact = pin_for(&place).filter(|p| vpn.browser_proxy(p).is_some());
    let area = exact.as_deref().and_then(city_of).unwrap_or_else(|| place.clone());
    let mut others = vpn.servers(&area);
    others.shuffle(&mut rand::rngs::OsRng);
    // A server no other identity uses keeps accounts from sharing an IP.
    let taken: Vec<String> = index.identities().iter().filter(|i| i.domain != identity.domain).filter_map(|i| i.route.location.clone()).collect();
    others.sort_by_key(|s| taken.contains(s));
    others.retain(|s| Some(s) != exact.as_ref());
    for server in exact.iter().cloned().chain(others).take(3) {
        let Some(proxy) = vpn.browser_proxy(&server) else { continue };
        let Ok((out_ip, address)) = ip.public_ip_via(&proxy) else { continue };
        if let Some(real) = index.last_real_ip() {
            verify_changed(real, &out_ip, require_change, override_same_ip)?;
        }
        identity.route.proxy = Some(address);
        let instead = match &exact {
            Some(e) if *e != server => format!("{e} wasn't available, so another server in the same city is used. "),
            _ => String::new(),
        };
        let detail = format!("{instead}This browser alone goes through {server} (IP {out_ip}); the rest of the computer stays on {}", base.server.as_deref().unwrap_or(vpn.name()));
        return Ok(Some(Secured { detail, server: Some(server) }));
    }
    Ok(None)
}

/// Notes on the identity which server was used, and gives its browser the server's time zone.
fn apply_route(identity: &mut Identity, vpn: &dyn VpnProvider, secured: &Secured) {
    let r = &mut identity.route;
    r.used_vpn = Some(vpn.name().into());
    r.used_server = secured.server.clone();
    r.timezone = secured
        .server
        .as_deref()
        .and_then(crate::tz::for_server)
        .or_else(|| r.location.as_deref().and_then(crate::tz::for_server))
        .map(str::to_string);
}

fn has_proxies(vpn: &dyn VpnProvider) -> bool {
    vpn.browser_proxy("us-lax-wg-001").is_some()
}

/// Says so when a browser of its own server was wanted but the whole computer had to move.
fn not_alone(wanted: bool, mut s: Secured) -> Secured {
    if wanted {
        s.detail = format!("No server for this browser alone answered, so the whole computer is used. {}", s.detail);
    }
    s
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
        route: Default::default(),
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
        let location = opts.vpn_location.as_deref();
        let own = svc.per_browser && svc.browser.is_some_and(|b| b.can_proxy(&draft)) && has_proxies(vpn);
        let (require, same_ip_ok) = (svc.require_ip_change, opts.override_same_ip);
        let alone = if own {
            secure_browser(index, vpn, svc.previous_vpn, svc.ip, &mut draft, location, require, same_ip_ok)
        } else {
            Ok(None)
        };
        let secured = match alone {
            Ok(Some(s)) => Ok(s),
            Ok(None) => secure_connection(index, vpn, svc.previous_vpn, svc.ip, location, require, same_ip_ok).map(|s| not_alone(own, s)),
            Err(e) => Err(e),
        }
        .map_err(|e| fail(Step::Vpn, e, vec![], None, p))?;
        if opts.pin_server {
            draft.route.vpn = Some(vpn.name().into());
            draft.route.location = secured.server.as_deref().and_then(pin_for).or_else(|| opts.vpn_location.clone());
        }
        apply_route(&mut draft, vpn, &secured);
        p.update(Step::Vpn, StepState::Done(secured.detail));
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
    let attempt = Attempt::from_identity(&identity, now_unix(), false);
    if let Err(e) = index.update_signup_log(|log| log.push(attempt)) {
        warnings.push(format!("The sign-up log couldn't be written: {e}"));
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
    /// Another VPN Silence connected before (`services::previous_vpn`), to turn off first.
    pub previous_vpn: Option<&'a dyn VpnProvider>,
    /// Give each identity's browser its own server where the VPN can (`defaults.per_browser_server`).
    pub per_browser: bool,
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
    identity.route.timezone = None;
    identity.route.proxy = None;
    identity.route.used_vpn = None;
    identity.route.used_server = None;
    if wants_vpn && identity.browser_family != Some(Family::Tor) {
        let vpn = svc.vpn.ok_or_else(|| Error::Config("this identity uses a VPN but none is set up".into()))?;
        let location = identity.route.location.clone();
        // An identity without a server of its own goes wherever the computer is.
        let own = svc.per_browser && location.is_some() && launcher.can_proxy(&identity) && has_proxies(vpn);
        let alone = if own {
            secure_browser(index, vpn, svc.previous_vpn, svc.ip, &mut identity, location.as_deref(), svc.require_ip_change, override_same_ip)?
        } else {
            None
        };
        let secured = match alone {
            Some(s) => s,
            None => not_alone(own, secure_connection(index, vpn, svc.previous_vpn, svc.ip, location.as_deref(), svc.require_ip_change, override_same_ip)?),
        };
        if let (Some(pinned), Some(server)) = (&location, &secured.server) {
            // The exact server was replaced by another in its city, or a browser of its own got one
            // at a place ("us lax"): stay with it, so the site keeps seeing the same IP.
            let replaced = city_of(pinned).is_some() && at_location(Some(server), pinned) == Some(false);
            if replaced || identity.route.proxy.is_some() {
                identity.route.location = pin_for(server);
            }
        }
        apply_route(&mut identity, vpn, &secured);
        notes.push(secured.detail);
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
            Services { alias: &self.alias, vault: &self.vault, vpn: Some(&self.vpn), previous_vpn: None, per_browser: true, browser: Some(&self.browser), ip: &self.ip, require_ip_change: true }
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
    fn identity_keeps_its_server_and_time_zone() {
        let rig = Rig::new();
        let mut idx = Index::in_memory(vec![]);
        let mut o = NewOptions::new("a.com");
        o.use_vpn = true;
        o.vpn_location = Some("us lax".into());
        run_new(&mut idx, &rig.svc(), &o, &mut Quiet).unwrap();
        let a = idx.find("a.com").unwrap().clone();
        assert_eq!(a.route.location.as_deref(), Some("us-lax-wg-001"));
        assert_eq!(a.route.timezone.as_deref(), Some("America/Los_Angeles"));

        // The sign-up is in the log with what was used, waiting for "how did it go?".
        let log = idx.signup_log().unwrap();
        assert_eq!((log.len(), log[0].outcome, log[0].later), (1, None, false));
        assert_eq!(log[0].server.as_deref(), Some("us-lax-wg-001"));

        // The VPN is elsewhere by now: opening the site brings it back without dropping it.
        rig.vpn.set_server("se-got-wg-001");
        let ip = MockIp::new(&["9.9.9.9"]);
        let svc = OpenServices { browser: &rig.browser, vpn: Some(&rig.vpn), previous_vpn: None, per_browser: true, ip: &ip, require_ip_change: true, always_vpn: false };
        open_identity(&mut idx, &svc, "a.com", None, false).unwrap();
        assert_eq!(rig.vpn.status().unwrap(), VpnStatus::Connected { server: Some("us-lax-wg-001".into()) });
        assert_eq!(*rig.vpn.disconnects.lock().unwrap(), 0);

        // Its server is retired: another one in the same city takes over and is kept.
        idx.update("a.com", |i| i.route.location = Some("us-lax-wg-999".into())).unwrap();
        rig.vpn.retire("us-lax-wg-999");
        rig.vpn.set_server("se-got-wg-001");
        let notes = open_identity(&mut idx, &svc, "a.com", None, false).unwrap();
        assert!(notes.iter().any(|n| n.contains("same city")), "{notes:?}");
        assert_eq!(idx.find("a.com").unwrap().route.location.as_deref(), Some("us-lax-wg-001"));
    }

    #[test]
    fn each_browser_has_its_own_server_at_once() {
        let rig = Rig::new();
        rig.vpn.with_proxies(&["us-lax-wg-001", "us-lax-wg-002", "us-nyc-wg-301"]);
        rig.vpn.set_server("us-lax-wg-009");
        rig.vpn.set_connected(true);
        let mut idx = Index::in_memory(vec![]);
        idx.set_last_real_ip("1.1.1.1").unwrap();
        let ip = MockIp::new(&["9.9.9.9"]);
        let make = |idx: &mut Index, site: &str, at: Option<&str>| {
            let mut o = NewOptions::new(site);
            o.use_vpn = true;
            o.vpn_location = at.map(str::to_string);
            run_new(idx, &Services { ip: &ip, ..rig.svc() }, &o, &mut Quiet).unwrap();
            idx.find(site).unwrap().route.clone()
        };
        // Without a place: the city the computer is in, on servers no other identity has.
        let (a, b) = (make(&mut idx, "a.com", None), make(&mut idx, "b.com", None));
        let mut used = [a.location.clone().unwrap(), b.location.unwrap()];
        used.sort();
        assert_eq!(used, ["us-lax-wg-001", "us-lax-wg-002"]);
        assert_eq!(a.proxy, a.location.map(|l| format!("proxy-{l}")));
        let c = make(&mut idx, "c.com", Some("us nyc"));
        assert_eq!((c.used_server.as_deref(), c.timezone.as_deref()), (Some("us-nyc-wg-301"), Some("America/New_York")));

        // The computer never moved, neither for sign-ups nor for opening.
        let svc = OpenServices { browser: &rig.browser, vpn: Some(&rig.vpn), previous_vpn: None, per_browser: true, ip: &ip, require_ip_change: true, always_vpn: false };
        let notes = open_identity(&mut idx, &svc, "c.com", None, false).unwrap();
        assert!(notes[0].contains("us-nyc-wg-301") && notes[0].contains("stays on us-lax-wg-009"), "{notes:?}");
        assert_eq!(rig.vpn.status().unwrap(), VpnStatus::Connected { server: Some("us-lax-wg-009".into()) });

        // Turned off: the whole computer moves, and the browser gets no proxy.
        open_identity(&mut idx, &OpenServices { per_browser: false, ..svc }, "c.com", None, false).unwrap();
        assert_eq!(rig.vpn.status().unwrap(), VpnStatus::Connected { server: Some("us-nyc-wg-301".into()) });
        assert_eq!(idx.find("c.com").unwrap().route.proxy, None);
    }

    #[test]
    fn a_place_becomes_one_server_when_opened() {
        let rig = Rig::new();
        rig.vpn.with_proxies(&["us-lax-wg-001", "us-lax-wg-002", "us-lax-wg-003", "us-lax-wg-004"]);
        rig.vpn.set_connected(true);
        let mut idx = Index::in_memory(vec![]);
        idx.set_last_real_ip("1.1.1.1").unwrap();
        let ip = MockIp::new(&["9.9.9.9"]);
        let mut o = NewOptions::new("a.com");
        o.use_vpn = true;
        run_new(&mut idx, &Services { ip: &ip, ..rig.svc() }, &o, &mut Quiet).unwrap();
        idx.update("a.com", |i| i.route.location = Some("us lax".into())).unwrap();
        let svc = OpenServices { browser: &rig.browser, vpn: Some(&rig.vpn), previous_vpn: None, per_browser: true, ip: &ip, require_ip_change: true, always_vpn: false };
        open_identity(&mut idx, &svc, "a.com", None, false).unwrap();
        let first = idx.find("a.com").unwrap().route.location.clone().unwrap();
        assert!(first.starts_with("us-lax-wg-"), "{first}");
        for _ in 0..8 {
            open_identity(&mut idx, &svc, "a.com", None, false).unwrap();
            assert_eq!(idx.find("a.com").unwrap().route.location.as_deref(), Some(first.as_str()));
        }
        // "Any server" again: the browser no longer gets a proxy.
        idx.update("a.com", |i| i.route.location = None).unwrap();
        open_identity(&mut idx, &svc, "a.com", None, false).unwrap();
        assert_eq!(idx.find("a.com").unwrap().route.proxy, None);
    }

    #[test]
    fn a_browser_showing_the_real_ip_is_stopped() {
        let rig = Rig::new();
        rig.vpn.with_proxies(&["us-lax-wg-001"]);
        rig.vpn.set_connected(true);
        let mut idx = Index::in_memory(vec![]);
        idx.set_last_real_ip("7.7.7.7").unwrap();
        let ip = MockIp::new(&["9.9.9.9"]);
        ip.set_via("7.7.7.7");
        let mut o = NewOptions::new("a.com");
        o.use_vpn = true;
        o.vpn_location = Some("us lax".into());
        let e = run_new(&mut idx, &Services { ip: &ip, ..rig.svc() }, &o, &mut Quiet).unwrap_err();
        assert!(matches!(e.error, Error::KillSwitch(_)));
        assert!(idx.find("a.com").is_none());
    }

    #[test]
    fn moving_the_vpn_still_checks_the_ip() {
        let rig = Rig::new();
        let mut idx = Index::in_memory(vec![]);
        idx.set_last_real_ip("1.1.1.1").unwrap();
        rig.vpn.set_connected(true);
        let ip = MockIp::new(&["1.1.1.1"]);
        let r = secure_connection(&mut idx, &rig.vpn, None, &ip, Some("us lax"), true, false);
        assert!(matches!(r, Err(Error::KillSwitch(_))));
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
        let svc = OpenServices { browser: &rig.browser, vpn: Some(&rig.vpn), previous_vpn: None, per_browser: true, ip: &ip, require_ip_change: true, always_vpn: false };
        open_identity(&mut idx, &svc, "example.com", None, false).unwrap();
        assert!(rig.vpn.is_connected());
        assert_eq!(rig.browser.opened().len(), 1);
        assert!(idx.find("example.com").unwrap().last_opened.is_some());
    }
}
