//! The Silence window: state, background tasks and what happens on each click. Drawing is in ui.rs.
//!
//! Slow work (VPN, vault CLI, HTTP) runs on short-lived threads that report back over a channel;
//! the window repaints only when something happens (egui's reactive mode), so it idles at ~0% CPU.

use crate::demo;
use eframe::egui;
use silence_core::alias::AliasProvider;
use silence_core::browser::{BrowserLauncher, ProfileLauncher};
use silence_core::config::{Config, Paths};
use silence_core::doctor::{self, Check};
use silence_core::flow::{self, FlowError, NewOptions, NewOutcome, OpenServices, Pending, Services, Step, StepState};
use silence_core::fsutil::now_unix;
use silence_core::index::{Identity, Index};
use silence_core::ipcheck::IpChecker;
use silence_core::mock::{MockAlias, MockBrowser, MockVault, MockVpn};
use silence_core::password::{PasswordMode, PasswordSpec};
use silence_core::vault::{LoginEntry, VaultBackend, VaultState};
use silence_core::vpn::{VpnProvider, VpnStatus};
use silence_core::{services, Error};
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub const CLIPBOARD_SECS: u64 = 30;

/// Everything the background tasks need, shared read-only.
pub struct Backends {
    pub demo: bool,
    pub cfg: Config,
    vaults: BTreeMap<String, Arc<dyn VaultBackend>>,
    aliases: Mutex<BTreeMap<String, Arc<dyn AliasProvider>>>,
    pub vpns: BTreeMap<String, Arc<dyn VpnProvider>>,
    pub vpn_errors: Vec<String>,
    pub profiles: Arc<ProfileLauncher>,
    pub launcher: Arc<dyn BrowserLauncher>,
    pub ip: Arc<dyn IpChecker>,
}

impl Backends {
    /// `keep`: the previous backends, whose (possibly unlocked) vaults are reused when the
    /// settings are reloaded, so saving a choice doesn't lock the vault again.
    fn real(cfg: Config, paths: &Paths, keep: Option<&Backends>) -> Self {
        let mut vaults: BTreeMap<String, Arc<dyn VaultBackend>> = BTreeMap::new();
        for name in services::VAULTS {
            if let Some(v) = keep.filter(|k| !k.demo).and_then(|k| k.vaults.get(name)) {
                vaults.insert(name.to_string(), v.clone());
            } else if let Ok(v) = services::vault_backend(&cfg, name) {
                vaults.insert(name.to_string(), Arc::from(v));
            }
        }
        let mut vpns: BTreeMap<String, Arc<dyn VpnProvider>> = BTreeMap::new();
        let mut vpn_errors = Vec::new();
        for name in cfg.vpn.keys() {
            match services::vpn_provider(&cfg, name) {
                Ok(v) => {
                    vpns.insert(name.clone(), Arc::from(v));
                }
                Err(e) => vpn_errors.push(e.to_string()),
            }
        }
        let profiles = Arc::new(ProfileLauncher::new(&cfg, paths.profiles_dir()));
        let ip: Arc<dyn IpChecker> = match services::ip_checker(&cfg) {
            Ok(c) => Arc::new(c),
            Err(_) => Arc::new(silence_core::ipcheck::HttpIpChecker::new("https://api.ipify.org?format=json").expect("default IP check")),
        };
        Self {
            demo: false,
            launcher: profiles.clone(),
            profiles,
            vaults,
            aliases: Mutex::new(BTreeMap::new()),
            vpns,
            vpn_errors,
            ip,
            cfg,
        }
    }

    fn demo(cfg: Config, profiles_dir: PathBuf, vault: Arc<MockVault>) -> Self {
        let vpn = Arc::new(MockVpn::default());
        vpn.set_connected(true);
        let mut vaults: BTreeMap<String, Arc<dyn VaultBackend>> = BTreeMap::new();
        for name in services::VAULTS {
            vaults.insert(name.to_string(), vault.clone());
        }
        let mut vpns: BTreeMap<String, Arc<dyn VpnProvider>> = BTreeMap::new();
        vpns.insert("mullvad".into(), vpn.clone());
        let alias: Arc<dyn AliasProvider> = Arc::new(MockAlias::default());
        let mut aliases = BTreeMap::new();
        for p in services::ALIAS_PROVIDERS {
            aliases.insert(p.to_string(), alias.clone());
        }
        let mut cfg = cfg;
        cfg.defaults.vpn = "mullvad".into();
        cfg.defaults.use_vpn_for_new = true;
        Self {
            demo: true,
            profiles: Arc::new(ProfileLauncher::new(&cfg, profiles_dir)),
            launcher: Arc::new(MockBrowser::default()),
            vaults,
            aliases: Mutex::new(aliases),
            vpns,
            vpn_errors: vec![],
            ip: Arc::new(demo::DemoIp(vpn)),
            cfg,
        }
    }

    pub fn vault(&self, name: &str) -> Result<Arc<dyn VaultBackend>, String> {
        self.vaults.get(name).cloned().ok_or_else(|| format!("unknown vault {name:?}"))
    }

    /// The VPN Silence connected last, when it's another one than `now`.
    fn previous_vpn(&self, index: &Index, now: &str) -> Option<Arc<dyn VpnProvider>> {
        index.last_vpn().filter(|(n, _)| *n != now).and_then(|(n, _)| self.vpns.get(n).cloned())
    }

    pub fn alias(&self, name: &str) -> Result<Arc<dyn AliasProvider>, String> {
        let mut map = self.aliases.lock().unwrap();
        if let Some(a) = map.get(name) {
            return Ok(a.clone());
        }
        let built: Arc<dyn AliasProvider> = Arc::from(services::alias_provider(&self.cfg, name).map_err(|e| e.to_string())?);
        map.insert(name.to_string(), built.clone());
        Ok(built)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Guide,
    Identities,
    Dashboard,
    Mail,
    Browsers,
    Setup,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NoticeLevel {
    Info,
    Good,
    Warn,
    Bad,
}

pub struct Notice {
    pub text: String,
    pub level: NoticeLevel,
}

/// What to do after the vault is unlocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum After {
    Nothing,
    NewIdentity,
    RetryVault,
    CopyPassword(String),
    NewPassword(String),
    /// Save the pasted API key (it needs the vault open when there's no keyring).
    SaveKey,
}

pub struct UnlockDialog {
    pub vault: String,
    /// Creating the on-computer vault (choose a password, typed twice).
    pub setup: bool,
    pub confirm: String,
    pub password: String,
    pub error: Option<String>,
    pub busy: bool,
    pub after: After,
}

pub enum NewResult {
    Done(NewOutcome),
    Failed { message: String, created: Vec<String>, pending: Option<Pending> },
}

enum Msg {
    Step(Step, StepState),
    NewFinished(NewResult),
    NeedUnlock(String, After),
    Notice(String, NoticeLevel),
    IndexChanged,
    Vpn(Result<VpnStatus, String>),
    VpnIdle,
    Secret(SecretString, String),
    Unlocked(Result<(), String>, After),
    Doctor(Vec<Check>),
    VaultState(String, VaultState),
    StatsDone,
    Tools(Vec<silence_core::tools::CategoryStatus>),
    ToolDone(Result<String, String>),
    Extension(Result<ExtReport, String>),
    BreachProgress(String),
    MailProgress(String),
    KeySaved(String, Result<(String, String, Result<String, String>), String>),
    KeyLooked(String, Option<(Option<String>, String)>),
    KeyRevealed(String, Result<String, String>),
    KeyChecked(String, Result<String, String>),
    KeyRemoved(String, Result<(), String>),
    MailDone(Result<silence_core::mail::MailReport, String>),
    MailTested(Result<String, String>),
    BreachDone(Result<silence_core::breach::Report, String>),
}

/// What the window knows about a saved API key (never the key itself, unless asked to show it).
#[derive(Clone, Default)]
pub struct KeyInfo {
    /// `••••••••3f9a` once a key is known to be saved.
    pub masked: Option<String>,
    /// Where it's kept, in words.
    pub place: String,
    /// The service's answer when the key was last checked.
    pub check: Option<(String, bool)>,
    /// Why saving failed.
    pub error: Option<String>,
    /// The full key, only while "Show" is on.
    pub revealed: Option<String>,
    pub looked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyClick {
    Show,
    Hide,
    Check,
    Remove,
}

/// What "Connect browsers" did.
#[derive(Clone)]
pub struct ExtReport {
    pub registered: Vec<String>,
    pub notes: Vec<String>,
    pub folder: PathBuf,
}

#[derive(Clone)]
struct Tx {
    tx: Sender<Msg>,
    ctx: egui::Context,
}

impl Tx {
    fn send(&self, m: Msg) {
        let _ = self.tx.send(m);
        self.ctx.request_repaint();
    }
    fn notice(&self, text: impl Into<String>, level: NoticeLevel) {
        self.send(Msg::Notice(text.into(), level));
    }
}

pub struct NewForm {
    pub site: String,
    pub alias_provider: String,
    pub vault: String,
    pub browser: Option<String>,
    pub use_vpn: bool,
    pub location: String,
    /// Keep this server for the site.
    pub pin: bool,
    pub passphrase: bool,
    pub length: usize,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    pub words: usize,
    pub open_browser: bool,
    pub override_same_ip: bool,
    pub steps: Vec<(Step, Option<StepState>)>,
    pub running: bool,
    pub result: Option<FormResult>,
}

pub enum FormResult {
    Created { alias: String, vault: String, warnings: Vec<String>, domain: String },
    Exists(Identity),
    VaultHas(String),
    Failed { message: String, created: Vec<String>, can_retry: bool },
}

impl NewForm {
    fn new(cfg: &Config, vpn_available: bool) -> Self {
        Self {
            site: String::new(),
            alias_provider: cfg.defaults.alias_provider.clone(),
            vault: cfg.defaults.vault.clone(),
            browser: None,
            use_vpn: vpn_available && cfg.defaults.use_vpn_for_new,
            location: String::new(),
            pin: true,
            passphrase: false,
            length: cfg.defaults.password_length.clamp(8, 128),
            symbols: true,
            avoid_ambiguous: false,
            words: cfg.defaults.passphrase_words.clamp(3, 12),
            open_browser: true,
            override_same_ip: false,
            steps: Step::ALL.iter().map(|s| (*s, None)).collect(),
            running: false,
            result: None,
        }
    }

    pub fn password_mode(&self) -> PasswordMode {
        if self.passphrase {
            PasswordMode::Passphrase { words: self.words, separator: "-".into() }
        } else {
            PasswordMode::Chars(PasswordSpec {
                length: self.length,
                symbols: self.symbols,
                avoid_ambiguous: self.avoid_ambiguous,
                ..Default::default()
            })
        }
    }
}

pub struct App {
    pub paths: Option<Paths>,
    pub b: Arc<Backends>,
    pub index: Arc<Mutex<Index>>,
    pub identities: Vec<Identity>,
    /// How sign-ups went.
    pub signup_log: Vec<silence_core::signup::Attempt>,
    index_dirty: bool,
    pub load_error: Option<String>,
    pub tab: Tab,
    pub search: String,
    pub selected: Option<String>,
    pub form: Option<NewForm>,
    pending: Option<Pending>,
    pub vpn_choice: Option<String>,
    pub vpn_status: Option<Result<VpnStatus, String>>,
    pub vpn_busy: bool,
    pub stats_busy: bool,
    pub doctor: Option<Vec<Check>>,
    pub doctor_busy: bool,
    pub vault_states: BTreeMap<String, VaultState>,
    pub unlock: Option<UnlockDialog>,
    pub notice: Option<(Notice, Instant)>,
    pub token_provider: String,
    pub token_input: String,
    /// Saved API keys by account ("addy", "simplelogin").
    pub key_info: BTreeMap<String, KeyInfo>,
    /// The account whose key is being saved or checked.
    pub key_busy: Option<String>,
    clipboard: Option<arboard::Clipboard>,
    clip: Option<(SecretString, Instant, String)>,
    tx: Tx,
    rx: Receiver<Msg>,
    pub(crate) screenshot: Option<PathBuf>,
    index_mtime: Option<std::time::SystemTime>,
    /// Every sign-up, login and opened site goes through the VPN.
    pub always_vpn: bool,
    pub tools: Option<Vec<silence_core::tools::CategoryStatus>>,
    pub tools_busy: Option<String>,
    pub tool_result: Option<(String, bool)>,
    pub ext_busy: bool,
    pub ext_report: Option<Result<ExtReport, String>>,
    /// The last data-breach check (loaded from disk, or the demo's).
    pub breach: Option<silence_core::breach::Report>,
    pub breach_busy: bool,
    pub breach_progress: String,
    pub breach_error: Option<String>,
    pub breach_auto: bool,
    pub hibp_input: String,
    /// The "Get started" guide.
    pub guide: crate::guide::GuideState,
    /// The Data brokers window.
    pub fdb: crate::brokers::FdbState,
    /// Started with `--brokers`: this window is only the Data brokers window.
    pub brokers_only: bool,
    pub egui_ctx: egui::Context,
    pub experienced: bool,
    /// Mailbox settings being edited, and the last mailbox check.
    pub mail_cfg: silence_core::mail::MailConfig,
    pub mail_password: String,
    pub mail_report: Option<silence_core::mail::MailReport>,
    pub mail_busy: bool,
    pub mail_progress: String,
    pub mail_status: Option<(String, bool)>,
    pub mail_show_advanced: bool,
    last_mail_check: Option<Instant>,
    frame: u32,
    shot_requested: bool,
    pub upd: crate::updates::Updates,
    last_auto_refresh: Instant,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, screenshot: Option<PathBuf>, force_demo: bool, tab: Option<String>) -> Self {
        crate::theme::apply(&cc.egui_ctx);
        let (tx, rx) = channel();
        let tx = Tx { tx, ctx: cc.egui_ctx.clone() };

        let mut load_error = None;
        let paths = Paths::discover().map_err(|e| load_error = Some(e.to_string())).ok();
        let cfg = match &paths {
            Some(p) => Config::load(&p.config_file).unwrap_or_else(|e| {
                load_error = Some(format!("{e}. Using the built-in defaults until it's fixed."));
                Config::default()
            }),
            None => Config::default(),
        };
        let index = match &paths {
            Some(p) => Index::load(&p.index_file()).unwrap_or_else(|e| {
                load_error = Some(format!("{e}. Showing nothing rather than overwriting it."));
                Index::in_memory(vec![])
            }),
            None => Index::in_memory(vec![]),
        };
        // A screenshot of an empty list shows nothing useful, so it uses the sample data.
        // (Update tests take screenshots of a real, empty setup instead of the demo.)
        let update_test = std::env::var_os("SILENCE_UPDATE_URL").is_some();
        let demo = force_demo || (screenshot.is_some() && index.identities().is_empty() && !update_test);

        let mut app = Self {
            b: Arc::new(Backends::demo(cfg.clone(), std::env::temp_dir(), Arc::new(MockVault::default()))),
            paths,
            index: Arc::new(Mutex::new(Index::in_memory(vec![]))),
            identities: vec![],
            signup_log: vec![],
            index_dirty: false,
            load_error,
            tab: Tab::Identities,
            search: String::new(),
            selected: None,
            form: None,
            pending: None,
            vpn_choice: None,
            vpn_status: None,
            vpn_busy: false,
            stats_busy: false,
            doctor: None,
            doctor_busy: false,
            vault_states: BTreeMap::new(),
            unlock: None,
            notice: None,
            token_provider: "addy".into(),
            token_input: String::new(),
            key_info: BTreeMap::new(),
            key_busy: None,
            clipboard: None,
            clip: None,
            tx,
            rx,
            screenshot,
            frame: 0,
            shot_requested: false,
            upd: Default::default(),
            last_auto_refresh: Instant::now(),
            index_mtime: None,
            always_vpn: true,
            tools: None,
            tools_busy: None,
            tool_result: None,
            ext_busy: false,
            ext_report: None,
            breach: None,
            breach_busy: false,
            breach_progress: String::new(),
            breach_error: None,
            breach_auto: true,
            hibp_input: String::new(),
            guide: Default::default(),
            fdb: Default::default(),
            brokers_only: false,
            egui_ctx: cc.egui_ctx.clone(),
            experienced: false,
            mail_cfg: Default::default(),
            mail_password: String::new(),
            mail_report: None,
            mail_busy: false,
            mail_progress: String::new(),
            mail_status: None,
            mail_show_advanced: false,
            last_mail_check: None,
        };
        if demo {
            app.enter_demo(cfg);
        } else {
            app.enter_real(cfg, index);
        }
        match tab.as_deref() {
            Some("dashboard") => app.tab = Tab::Dashboard,
            Some("mail") => app.tab = Tab::Mail,
            Some("brokers-only") => app.brokers_only = true,
            // The main window with the Data brokers window open beside it.
            Some("brokers-window") => app.fdb.open = true,
            Some(t) if t.starts_with("brokers-") => {
                // For pictures of one section: `--brokers --tab brokers-letters` isn't possible, so
                // `--tab brokers-<section>` starts as just this window, on that section.
                app.brokers_only = true;
                app.fdb.section = match &t[8..] {
                    "details" => crate::brokers::Section::Details,
                    "list" => crate::brokers::Section::Brokers,
                    "letters" => crate::brokers::Section::Letters,
                    "replies" => crate::brokers::Section::Replies,
                    "personas" => crate::brokers::Section::Personas,
                    _ => crate::brokers::Section::Overview,
                };
            }
            Some(t) if t.starts_with("guide") => {
                app.tab = Tab::Guide;
                app.experienced = t.ends_with("-experienced");
                // `guide-3` etc. opens a given step (for pictures of the guide).
                if let Some(n) = t.split('-').nth(1).and_then(|n| n.parse::<usize>().ok()) {
                    app.guide.step = n;
                }
                // `guide-0-maximum`: that level on the first page.
                app.guide.level = t.split('-').nth(2).and_then(silence_core::level::Level::from_key);
                // `guide-0-maximum-use`: as if its button was pressed (checks that it's saved).
                if t.ends_with("-use") {
                    app.use_level();
                }
            }
            Some("browsers") => app.tab = Tab::Browsers,
            Some("setup") => {
                app.tab = Tab::Setup;
                app.run_doctor();
            }
            Some("new") => {
                app.open_new_form();
                if let Some(f) = &mut app.form {
                    f.site = "https://www.example.com/signup".into();
                }
                app.start_new();
            }
            _ => {}
        }
        app
    }

    fn enter_real(&mut self, cfg: Config, index: Index) {
        let paths = self.paths.clone().unwrap_or(Paths { config_file: PathBuf::from("config.toml"), data_dir: std::env::temp_dir() });
        self.vpn_choice = cfg.default_vpn().map(str::to_string).or_else(|| cfg.vpn.keys().next().cloned());
        self.breach = silence_core::breach::Report::load(&paths.breach_report());
        self.mail_report = silence_core::mail::MailReport::load(&paths.mail_report());
        self.mail_cfg = cfg.mail.clone();
        self.experienced = cfg.gui.experience == "experienced";
        // First start: open the guide. Its first page asks how anonymous the person wants to be,
        // also once for those who used Silence before it asked.
        let first = !cfg.gui.guide_done && index.identities().is_empty();
        if (first || cfg.gui.anonymity.is_empty()) && self.screenshot.is_none() {
            self.tab = Tab::Guide;
        }
        self.b = Arc::new(Backends::real(cfg, &paths, None));
        self.index = Arc::new(Mutex::new(index));
        self.after_switch();
    }

    pub fn enter_demo(&mut self, cfg: Config) {
        let vault = Arc::new(MockVault::default());
        let mut ids = demo::identities();
        for i in &mut ids {
            let pw = silence_core::password::generate(&PasswordMode::default()).expect("password");
            let entry = LoginEntry {
                name: i.domain.clone(),
                username: i.alias_email.clone(),
                password: pw,
                uri: format!("https://{}", i.domain),
                notes: String::new(),
            };
            i.vault_item_id = vault.save_login(&entry).unwrap_or_default();
        }
        let ids_for_report = ids.clone();
        let mut index = Index::in_memory(ids);
        let _ = index.set_last_real_ip(demo::DEMO_REAL_IP);
        let _ = index.update_signup_log(|l| *l = demo::signup_log());
        let profiles_dir = self.paths.as_ref().map(|p| p.profiles_dir()).unwrap_or_else(std::env::temp_dir);
        self.b = Arc::new(Backends::demo(cfg, profiles_dir, vault));
        self.vpn_choice = Some("mullvad".into());
        self.breach = Some(demo::breach_report(&ids_for_report));
        self.mail_report = Some(demo::mail_report(&ids_for_report));
        self.mail_cfg = silence_core::mail::MailConfig {
            provider: "proton-bridge".into(),
            host: "127.0.0.1".into(),
            port: 1143,
            security: "starttls".into(),
            username: "you@proton.me".into(),
            app: "proton-web".into(),
            ..Default::default()
        };
        self.index = Arc::new(Mutex::new(index));
        self.selected = Some("bookshop-example.com".into());
        self.after_switch();
    }

    pub fn leave_demo(&mut self) {
        let cfg = self.paths.as_ref().and_then(|p| Config::load(&p.config_file).ok()).unwrap_or_default();
        let index = self.paths.as_ref().and_then(|p| Index::load(&p.index_file()).ok()).unwrap_or_else(|| Index::in_memory(vec![]));
        self.selected = None;
        self.enter_real(cfg, index);
    }

    fn after_switch(&mut self) {
        self.always_vpn = self.b.cfg.defaults.always_vpn;
        self.form = None;
        self.pending = None;
        self.vpn_status = None;
        self.doctor = None;
        self.vault_states.clear();
        self.reload_index();
        self.refresh_vpn();
        self.check_vault_state();
        self.breach_auto = self.b.cfg.breaches.auto_check;
        self.breach_error = None;
        if self.breach_due() {
            self.run_breach_check();
        }
        self.last_mail_check = None;
        // "All the time, with the VPN": connect when the app starts (not for picture checks).
        if !self.b.demo && self.screenshot.is_none() && self.always_vpn && self.vpn_choice.is_some() {
            self.vpn_connect();
        }
    }

    // ------------------------------------------------------------ background plumbing

    fn spawn(&self, f: impl FnOnce(Tx, Arc<Backends>, Arc<Mutex<Index>>) + Send + 'static) {
        let (tx, b, idx) = (self.tx.clone(), self.b.clone(), self.index.clone());
        std::thread::spawn(move || f(tx, b, idx));
    }

    fn reload_index(&mut self) {
        let mut log_error = None;
        match self.index.try_lock() {
            Ok(mut idx) => {
                let _ = idx.reload();
                self.index_mtime = idx.modified();
                self.identities = idx.identities().to_vec();
                match idx.signup_log() {
                    Ok(l) => self.signup_log = l,
                    Err(e) => log_error = Some(e.to_string()),
                }
                self.index_dirty = false;
            }
            Err(_) => self.index_dirty = true,
        }
        if let Some(e) = log_error {
            self.say(format!("The sign-up log can't be read: {e}"), NoticeLevel::Warn);
        }
    }

    pub fn say(&mut self, text: impl Into<String>, level: NoticeLevel) {
        self.notice = Some((Notice { text: text.into(), level }, Instant::now()));
    }

    fn poll(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Step(step, state) => {
                    if let Some(f) = &mut self.form {
                        if let Some(slot) = f.steps.iter_mut().find(|(s, _)| *s == step) {
                            slot.1 = Some(state);
                        }
                    }
                }
                Msg::NewFinished(r) => self.new_finished(r),
                Msg::NeedUnlock(vault, after) => {
                    if let Some(f) = &mut self.form {
                        f.running = false;
                    }
                    self.open_unlock(vault, after);
                }
                Msg::Notice(t, l) => self.say(t, l),
                Msg::IndexChanged => self.reload_index(),
                Msg::Vpn(s) => {
                    self.vpn_status = Some(s);
                    self.vpn_busy = false;
                }
                Msg::VpnIdle => self.vpn_busy = false,
                Msg::Secret(secret, what) => self.put_on_clipboard(secret, what),
                Msg::Unlocked(r, after) => match r {
                    Ok(()) => {
                        if let Some(u) = &self.unlock {
                            self.vault_states.insert(u.vault.clone(), VaultState::Unlocked);
                        }
                        self.unlock = None;
                        self.say("Vault unlocked (the session stays in memory only).", NoticeLevel::Good);
                        self.run_after(after);
                    }
                    Err(e) => {
                        if let Some(u) = &mut self.unlock {
                            u.busy = false;
                            u.error = Some(e);
                        }
                    }
                },
                Msg::Doctor(c) => {
                    self.doctor = Some(c);
                    self.doctor_busy = false;
                }
                Msg::VaultState(name, st) => {
                    self.vault_states.insert(name, st);
                }
                Msg::StatsDone => self.stats_busy = false,
                Msg::Tools(t) => self.tools = Some(t),
                Msg::ToolDone(r) => {
                    self.tools_busy = None;
                    self.tool_result = Some(match r {
                        Ok(t) => (t, true),
                        Err(e) => (e, false),
                    });
                    self.refresh_tools();
                }
                Msg::BreachProgress(t) => self.breach_progress = t,
                Msg::MailProgress(t) => self.mail_progress = t,
                Msg::KeySaved(account, r) => {
                    self.key_busy = None;
                    let label = account_label(&account);
                    let info = self.key_info.entry(account.clone()).or_default();
                    info.looked = true;
                    match r {
                        Ok((masked, place, check)) => {
                            self.token_input.zeroize();
                            info.masked = Some(masked);
                            info.place = place.clone();
                            info.error = None;
                            info.revealed = None;
                            let (text, ok) = match check {
                                Ok(t) => (t, true),
                                Err(e) => (format!("{label} didn't accept the key: {e}"), false),
                            };
                            info.check = Some((text.clone(), ok));
                            if ok {
                                self.say(format!("{label} key saved {place} — {text}."), NoticeLevel::Good);
                            } else {
                                self.say(format!("Key saved, but {text}"), NoticeLevel::Warn);
                            }
                        }
                        Err(e) => {
                            // No keyring here and the vault is closed: open it, then save.
                            let needs_vault = e.contains("unlock the vault first") || e.contains("create the vault first");
                            info.error = Some(if needs_vault {
                                "this computer's keyring isn't reachable, so the key goes into your Silence vault — enter your master password to finish saving.".into()
                            } else {
                                e.clone()
                            });
                            if needs_vault {
                                self.say("Enter your master password to finish saving the key.", NoticeLevel::Warn);
                                self.open_unlock("local".into(), After::SaveKey);
                            } else {
                                self.say(format!("The {label} key wasn't saved: {e}"), NoticeLevel::Bad);
                            }
                        }
                    }
                    self.refresh_tools();
                }
                Msg::KeyLooked(account, found) => {
                    let info = self.key_info.entry(account).or_default();
                    info.looked = true;
                    match found {
                        Some((masked, place)) => {
                            info.masked = Some(masked.unwrap_or_else(|| "saved (vault locked)".into()));
                            info.place = place;
                        }
                        None => info.masked = None,
                    }
                }
                Msg::KeyRevealed(account, r) => {
                    let info = self.key_info.entry(account).or_default();
                    match r {
                        Ok(k) => info.revealed = Some(k),
                        Err(e) => info.error = Some(e),
                    }
                }
                Msg::KeyChecked(account, r) => {
                    self.key_busy = None;
                    let label = account_label(&account);
                    let info = self.key_info.entry(account).or_default();
                    info.check = Some(match r {
                        Ok(t) => (t, true),
                        Err(e) => (format!("{label} didn't accept the key: {e}"), false),
                    });
                }
                Msg::KeyRemoved(account, r) => {
                    match r {
                        Ok(()) => {
                            self.key_info.insert(account.clone(), KeyInfo { looked: true, ..Default::default() });
                            self.say(format!("{} key removed.", account_label(&account)), NoticeLevel::Info);
                        }
                        Err(e) => self.say(e, NoticeLevel::Bad),
                    }
                    self.refresh_tools();
                }
                Msg::MailDone(r) => {
                    self.mail_busy = false;
                    self.mail_progress.clear();
                    match r {
                        Ok(rep) => {
                            let sold = rep.aliases.iter().filter(|a| a.looks_sold()).count();
                            self.mail_status = Some((format!("Read {} message headers; {} alias(es) get mail from other senders.", rep.scanned, sold), sold == 0));
                            self.mail_report = Some(rep);
                        }
                        Err(e) => self.mail_status = Some((e, false)),
                    }
                }
                Msg::MailTested(r) => {
                    self.mail_busy = false;
                    self.mail_progress.clear();
                    let ok = r.is_ok();
                    self.mail_status = Some(match r {
                        Ok(t) => (t, true),
                        Err(e) => (e, false),
                    });
                    if ok {
                        self.run_mail_check();
                    }
                }
                Msg::BreachDone(r) => {
                    self.breach_busy = false;
                    self.breach_progress.clear();
                    match r {
                        Ok(rep) => {
                            let n = rep.at_risk().len();
                            self.say(
                                if n == 0 { "Breach check done: no known breaches need action.".to_string() } else { format!("Breach check done: {n} site(s) need attention (Dashboard).") },
                                if n == 0 { NoticeLevel::Good } else { NoticeLevel::Warn },
                            );
                            self.breach = Some(rep);
                            self.breach_error = None;
                        }
                        Err(e) => self.breach_error = Some(e),
                    }
                }
                Msg::Extension(r) => {
                    self.ext_busy = false;
                    self.ext_report = Some(r);
                }
            }
        }
    }

    fn run_after(&mut self, after: After) {
        match after {
            After::Nothing => {}
            After::NewIdentity => self.start_new(),
            After::RetryVault => self.retry_vault(),
            After::CopyPassword(d) => self.copy_password(&d),
            After::NewPassword(d) => self.new_password(&d),
            After::SaveKey => self.save_token(),
        }
    }

    // ------------------------------------------------------------ clipboard

    fn put_on_clipboard(&mut self, secret: SecretString, what: String) {
        if self.clipboard.is_none() {
            self.clipboard = arboard::Clipboard::new().ok();
        }
        match self.clipboard.as_mut().map(|c| c.set_text(secret.expose_secret().to_string())) {
            Some(Ok(())) => {
                self.clip = Some((secret, Instant::now(), what.clone()));
                self.say(format!("{what} copied; the clipboard clears in {CLIPBOARD_SECS} s."), NoticeLevel::Good);
            }
            _ => self.say("Couldn't use the clipboard; get it from your vault instead.", NoticeLevel::Warn),
        }
    }

    /// Clears the clipboard 30 s after a secret was put there, if it still holds it.
    fn clipboard_tick(&mut self, ctx: &egui::Context) {
        let Some((secret, at, _)) = &self.clip else { return };
        let left = Duration::from_secs(CLIPBOARD_SECS).saturating_sub(at.elapsed());
        if left.is_zero() {
            if let Some(cb) = self.clipboard.as_mut() {
                if cb.get_text().map(|t| t == secret.expose_secret()).unwrap_or(true) {
                    let _ = cb.set_text(String::new());
                    let _ = cb.clear();
                }
            }
            self.clip = None;
            self.say("Clipboard cleared.", NoticeLevel::Info);
        } else {
            // Wake up once a second for the countdown, then exactly when it's due.
            ctx.request_repaint_after(left.min(Duration::from_secs(1)));
        }
    }

    pub fn clip_countdown(&self) -> Option<(String, u64)> {
        self.clip.as_ref().map(|(_, at, what)| (what.clone(), CLIPBOARD_SECS.saturating_sub(at.elapsed().as_secs())))
    }

    pub fn clear_clipboard_now(&mut self) {
        if let Some((_, at, _)) = &mut self.clip {
            *at = Instant::now() - Duration::from_secs(CLIPBOARD_SECS);
        }
    }

    // ------------------------------------------------------------ actions

    pub fn open_new_form(&mut self) {
        let vpn = self.vpn_choice.is_some();
        self.form = Some(NewForm::new(&self.b.cfg, vpn));
        self.tab = Tab::Identities;
    }

    pub fn start_new(&mut self) {
        let Some(form) = &mut self.form else { return };
        if form.site.trim().is_empty() {
            self.say("Type the site first, e.g. example.com", NoticeLevel::Warn);
            return;
        }
        form.running = true;
        form.result = None;
        for s in &mut form.steps {
            s.1 = None;
        }
        let opts = NewOptions {
            site: form.site.clone(),
            use_vpn: form.use_vpn,
            vpn_location: (!form.location.trim().is_empty()).then(|| form.location.trim().to_string()),
            pin_server: form.pin,
            open_browser: form.open_browser,
            browser: form.browser.clone(),
            password: form.password_mode(),
            force: false,
            override_same_ip: form.override_same_ip,
            note: String::new(),
        };
        let (alias_name, vault_name) = (form.alias_provider.clone(), form.vault.clone());
        let vpn_name = self.vpn_choice.clone();
        self.spawn(move |tx, b, idx| {
            let fail = |m: String| NewResult::Failed { message: m, created: vec![], pending: None };
            let vault = match b.vault(&vault_name) {
                Ok(v) => v,
                Err(e) => return tx.send(Msg::NewFinished(fail(e))),
            };
            let alias = match b.alias(&alias_name) {
                Ok(a) => a,
                Err(e) => return tx.send(Msg::NewFinished(fail(e))),
            };
            let previous = vpn_name.as_deref().and_then(|n| b.previous_vpn(&idx.lock().unwrap(), n));
            let vpn = vpn_name.and_then(|n| b.vpns.get(&n).cloned());
            let svc = Services {
                alias: alias.as_ref(),
                vault: vault.as_ref(),
                vpn: vpn.as_deref(),
                previous_vpn: None,
                per_browser: b.cfg.defaults.per_browser_server,
                browser: Some(b.launcher.as_ref()),
                ip: b.ip.as_ref(),
                require_ip_change: b.cfg.ip_check.require_change,
            };
            let svc = Services { previous_vpn: previous.as_deref(), ..svc };
            let ptx = tx.clone();
            let mut progress = move |s: Step, st: StepState| ptx.send(Msg::Step(s, st));
            let result = {
                let mut index = idx.lock().unwrap();
                flow::run_new(&mut index, &svc, &opts, &mut progress)
            };
            report_new(&tx, result, &vault_name);
        });
    }

    pub fn retry_vault(&mut self) {
        let Some(pending) = self.pending.take() else { return };
        let Some(form) = &mut self.form else { return };
        form.running = true;
        form.result = None;
        let (alias_name, vault_name) = (pending.alias_provider.clone(), form.vault.clone());
        self.spawn(move |tx, b, idx| {
            let (Ok(vault), Ok(alias)) = (b.vault(&vault_name), b.alias(&alias_name)) else {
                return tx.notice("The vault or alias service isn't available.", NoticeLevel::Bad);
            };
            let svc = Services {
                alias: alias.as_ref(),
                vault: vault.as_ref(),
                vpn: None,
                previous_vpn: None,
                per_browser: b.cfg.defaults.per_browser_server,
                browser: Some(b.launcher.as_ref()),
                ip: b.ip.as_ref(),
                require_ip_change: b.cfg.ip_check.require_change,
            };
            let ptx = tx.clone();
            let mut progress = move |s: Step, st: StepState| ptx.send(Msg::Step(s, st));
            let result = {
                let mut index = idx.lock().unwrap();
                flow::finish(&mut index, &svc, pending, vec![], &mut progress)
            };
            report_new(&tx, result, &vault_name);
        });
    }

    fn new_finished(&mut self, r: NewResult) {
        let vault_label = self.form.as_ref().map(|f| vault_label(&f.vault)).unwrap_or_default();
        let Some(form) = &mut self.form else { return };
        form.running = false;
        match r {
            NewResult::Done(NewOutcome::Created(c)) => {
                let domain = c.identity.domain.clone();
                form.result = Some(FormResult::Created {
                    alias: c.identity.alias_email.clone(),
                    vault: vault_label,
                    warnings: c.warnings,
                    domain: domain.clone(),
                });
                self.put_on_clipboard(c.password, "Password".into());
                self.selected = Some(domain);
                self.reload_index();
            }
            NewResult::Done(NewOutcome::AlreadyExists(i)) => form.result = Some(FormResult::Exists(i)),
            NewResult::Done(NewOutcome::VaultHasLogin(d)) => form.result = Some(FormResult::VaultHas(d)),
            NewResult::Failed { message, created, pending } => {
                let can_retry = pending.is_some();
                self.pending = pending;
                form.result = Some(FormResult::Failed { message, created, can_retry });
            }
        }
    }

    pub fn open_unlock(&mut self, vault: String, after: After) {
        // Only the on-computer vault's state is instant to read (a file check).
        let setup = vault == "local" && self.b.vault(&vault).map(|v| v.state() == VaultState::NeedsSetup).unwrap_or(false);
        self.unlock = Some(UnlockDialog { vault, setup, confirm: String::new(), password: String::new(), error: None, busy: false, after });
    }

    pub fn submit_unlock(&mut self) {
        let Some(u) = &mut self.unlock else { return };
        if u.password.is_empty() {
            u.error = Some("Type the password first.".into());
            return;
        }
        if u.setup && u.password != u.confirm {
            u.error = Some("The two passwords are different.".into());
            return;
        }
        u.busy = true;
        u.error = None;
        u.confirm.zeroize();
        let pw = SecretString::from(std::mem::take(&mut u.password));
        u.password.zeroize();
        let (name, after, setup) = (u.vault.clone(), u.after.clone(), u.setup);
        self.spawn(move |tx, b, _| {
            let r = b.vault(&name).and_then(|v| if setup { v.setup(&pw) } else { v.unlock(&pw) }.map_err(|e| e.to_string()));
            tx.send(Msg::Unlocked(r, after));
        });
    }

    pub fn cancel_unlock(&mut self) {
        if let Some(mut u) = self.unlock.take() {
            u.password.zeroize();
            u.confirm.zeroize();
        }
    }

    pub fn lock_vault(&mut self, name: &str) {
        if let Ok(v) = self.b.vault(name) {
            v.lock();
        }
        self.check_vault_state();
        self.say(format!("{} locked; Silence forgot the session.", vault_label(name)), NoticeLevel::Info);
    }

    pub fn check_vault_state(&self) {
        self.spawn(|tx, b, _| {
            for name in services::VAULTS {
                if let Ok(v) = b.vault(name) {
                    tx.send(Msg::VaultState(name.into(), v.state()));
                }
            }
        });
    }

    pub fn copy_alias(&mut self, ctx: &egui::Context, alias: &str) {
        ctx.copy_text(alias.to_string());
        self.say(format!("Copied {alias}"), NoticeLevel::Good);
    }

    pub fn copy_password(&mut self, domain: &str) {
        let Some(ident) = self.identities.iter().find(|i| i.domain == domain).cloned() else { return };
        self.say("Fetching the password from the vault…", NoticeLevel::Info);
        self.spawn(move |tx, b, _| {
            let vault = match b.vault(&ident.vault) {
                Ok(v) => v,
                Err(e) => return tx.notice(e, NoticeLevel::Bad),
            };
            match vault.ensure_unlocked() {
                Ok(()) => {}
                Err(Error::VaultLocked { .. }) => return tx.send(Msg::NeedUnlock(ident.vault.clone(), After::CopyPassword(ident.domain))),
                Err(e) => return tx.notice(e.to_string(), NoticeLevel::Bad),
            }
            match vault.get_password(&ident.vault_item_id) {
                Ok(p) => tx.send(Msg::Secret(p, "Password".into())),
                Err(e) => tx.notice(e.to_string(), NoticeLevel::Bad),
            }
        });
    }

    pub fn set_alias_active(&mut self, domain: &str, active: bool) {
        let Some(ident) = self.identities.iter().find(|i| i.domain == domain).cloned() else { return };
        // Show the change at once; the index follows when the service confirms.
        if let Some(i) = self.identities.iter_mut().find(|i| i.domain == domain) {
            i.alias_active = active;
        }
        self.spawn(move |tx, b, idx| {
            let r = b.alias(&ident.alias_provider).and_then(|a| a.set_active(&ident.alias_id, active).map_err(|e| e.to_string()));
            match r {
                Ok(()) => {
                    let _ = idx.lock().unwrap().update(&ident.domain, |i| i.alias_active = active);
                    if active {
                        tx.notice(format!("{} is active again.", ident.alias_email), NoticeLevel::Good);
                    } else {
                        tx.notice(format!("{} disabled: mail from {} is no longer forwarded.", ident.alias_email, ident.domain), NoticeLevel::Good);
                    }
                }
                Err(e) => tx.notice(format!("Couldn't change {}: {e}", ident.alias_email), NoticeLevel::Bad),
            }
            tx.send(Msg::IndexChanged);
        });
    }

    pub fn open_identity(&mut self, domain: &str) {
        let domain = domain.to_string();
        let own = self.identities.iter().find(|i| i.domain == domain).and_then(|i| i.route.vpn.clone());
        if let Some(n) = own.as_ref().filter(|n| !self.b.vpns.contains_key(*n)) {
            self.say(format!("{domain} uses the VPN {n:?}, which isn't set up any more. Choose another under VPN."), NoticeLevel::Bad);
            return;
        }
        let vpn_name = own.or_else(|| self.vpn_choice.clone());
        let shown = self.vpn_choice.clone();
        let always_vpn = self.always_vpn;
        self.say(format!("Opening {domain}…"), NoticeLevel::Info);
        self.spawn(move |tx, b, idx| {
            let vpn = vpn_name.as_ref().and_then(|n| b.vpns.get(n).cloned());
            let previous = vpn_name.as_deref().and_then(|n| b.previous_vpn(&idx.lock().unwrap(), n));
            let svc = OpenServices {
                browser: b.launcher.as_ref(),
                vpn: vpn.as_deref(),
                previous_vpn: previous.as_deref(),
                per_browser: b.cfg.defaults.per_browser_server,
                ip: b.ip.as_ref(),
                require_ip_change: b.cfg.ip_check.require_change,
                always_vpn,
            };
            let r = {
                let mut index = idx.lock().unwrap();
                flow::open_identity(&mut index, &svc, &domain, None, false)
            };
            match r {
                Ok(notes) => {
                    let extra = if notes.is_empty() { String::new() } else { format!(" ({})", notes.join("; ")) };
                    let demo = if b.demo { " — demo: no browser was really started" } else { "" };
                    tx.notice(format!("Opened {domain} in its own profile{extra}{demo}"), NoticeLevel::Good);
                }
                Err(Error::BrowserMissing { key, alternatives }) if !alternatives.is_empty() => tx.notice(
                    format!("{key} isn't installed any more. Pick {} under Browser to keep this identity's profile.", alternatives.join(" or ")),
                    NoticeLevel::Warn,
                ),
                Err(e) => tx.notice(e.to_string(), NoticeLevel::Bad),
            }
            tx.send(Msg::IndexChanged);
            if let Some(n) = &shown {
                tx.send(Msg::Vpn(vpn_status_of(&b, n)));
            }
        });
    }

    pub fn set_browser(&mut self, domain: &str, key: &str) {
        let Some(mut ident) = self.identities.iter().find(|i| i.domain == domain).cloned() else { return };
        match self.b.profiles.switch(&mut ident, key) {
            Ok(msg) => {
                self.say(msg, NoticeLevel::Good);
                self.save_identity(ident);
            }
            Err(e) => self.say(e.to_string(), NoticeLevel::Bad),
        }
    }

    pub fn set_phone(&mut self, domain: &str, on: bool, label: &str) {
        if let Some(mut ident) = self.identities.iter().find(|i| i.domain == domain).cloned() {
            ident.needs_phone = on;
            ident.phone_label = if on && !label.is_empty() { Some(label.to_string()) } else { None };
            self.save_identity(ident);
        }
    }

    /// The VPN and server an identity keeps ("" = any server).
    pub fn set_route(&mut self, domain: &str, vpn: Option<String>, location: &str) {
        if let Some(mut ident) = self.identities.iter().find(|i| i.domain == domain).cloned() {
            ident.route.vpn = vpn;
            ident.route.location = (!location.trim().is_empty()).then(|| location.trim().to_string());
            self.save_identity(ident);
        }
    }

    /// "How did it go?"
    pub fn record_outcome(&mut self, domain: &str, outcome: silence_core::signup::Outcome, note: String) {
        let domain = domain.to_string();
        self.spawn(move |tx, _, idx| {
            let r = idx.lock().unwrap().record_outcome(&domain, outcome, &note);
            match r {
                Ok(()) => tx.notice(format!("Noted for {domain}: {}", outcome.label()), NoticeLevel::Good),
                Err(e) => tx.notice(e.to_string(), NoticeLevel::Bad),
            }
            tx.send(Msg::IndexChanged);
        });
    }

    pub fn set_use_vpn(&mut self, domain: &str, on: bool) {
        if let Some(mut ident) = self.identities.iter().find(|i| i.domain == domain).cloned() {
            ident.use_vpn = on;
            self.save_identity(ident);
        }
    }

    fn save_identity(&mut self, ident: Identity) {
        if let Some(i) = self.identities.iter_mut().find(|i| i.domain == ident.domain) {
            *i = ident.clone();
        }
        self.spawn(move |tx, _, idx| {
            if let Err(e) = idx.lock().unwrap().upsert(ident) {
                tx.notice(e.to_string(), NoticeLevel::Bad);
            }
            tx.send(Msg::IndexChanged);
        });
    }

    pub fn refresh_stats(&mut self) {
        if self.stats_busy {
            return;
        }
        self.stats_busy = true;
        let list = self.identities.clone();
        self.spawn(move |tx, b, idx| {
            let now = now_unix();
            let mut errors = Vec::new();
            for i in list {
                let r = b.alias(&i.alias_provider).and_then(|a| a.stats(&i.alias_id).map_err(|e| e.to_string()));
                match r {
                    Ok(s) => {
                        let _ = idx.lock().unwrap().update(&i.domain, |x| {
                            if let Some(a) = s.active {
                                x.alias_active = a;
                            }
                            x.stats = Some(s);
                            x.stats_at = Some(now);
                        });
                    }
                    Err(e) => errors.push(format!("{}: {e}", i.domain)),
                }
            }
            if errors.is_empty() {
                tx.notice("Mail counts updated.", NoticeLevel::Good);
            } else {
                tx.notice(format!("Some counts couldn't be read — {}", errors.join("; ")), NoticeLevel::Warn);
            }
            tx.send(Msg::IndexChanged);
            tx.send(Msg::StatsDone);
        });
    }

    pub fn refresh_vpn(&mut self) {
        let Some(name) = self.vpn_choice.clone() else {
            self.vpn_status = None;
            return;
        };
        self.vpn_busy = true;
        self.spawn(move |tx, b, _| tx.send(Msg::Vpn(vpn_status_of(&b, &name))));
    }

    pub fn vpn_connect(&mut self) {
        let Some(name) = self.vpn_choice.clone() else { return };
        self.vpn_busy = true;
        self.spawn(move |tx, b, idx| {
            let Some(vpn) = b.vpns.get(&name).cloned() else { return tx.send(Msg::VpnIdle) };
            let r = {
                let mut index = idx.lock().unwrap();
                let previous = b.previous_vpn(&index, &name);
                flow::secure_connection(&mut index, vpn.as_ref(), previous.as_deref(), b.ip.as_ref(), None, b.cfg.ip_check.require_change, false)
            };
            match r {
                Ok(s) => tx.notice(s.detail, NoticeLevel::Good),
                Err(e) => tx.notice(e.to_string(), NoticeLevel::Bad),
            }
            tx.send(Msg::Vpn(vpn_status_of(&b, &name)));
        });
    }

    pub fn vpn_disconnect(&mut self) {
        let Some(name) = self.vpn_choice.clone() else { return };
        self.vpn_busy = true;
        self.spawn(move |tx, b, _| {
            if let Some(vpn) = b.vpns.get(&name) {
                if let Err(e) = vpn.disconnect() {
                    tx.notice(e.to_string(), NoticeLevel::Bad);
                }
            }
            tx.send(Msg::Vpn(vpn_status_of(&b, &name)));
        });
    }

    pub fn refresh_tools(&self) {
        self.spawn(|tx, b, _| tx.send(Msg::Tools(silence_core::tools::by_category(&b.cfg))));
    }

    pub fn install_tool(&mut self, key: &str, method: usize) {
        let Some(paths) = self.paths.clone() else { return };
        let Some(tool) = silence_core::tools::catalog().into_iter().find(|t| t.key == key) else { return };
        let Some(m) = tool.methods.get(method).cloned() else { return };
        self.tools_busy = Some(key.to_string());
        self.tool_result = None;
        self.spawn(move |tx, _, _| tx.send(Msg::ToolDone(silence_core::tools::install(&tool, &m, &paths).map_err(|e| e.to_string()))));
    }

    pub fn connect_browsers(&mut self) {
        let Some(paths) = self.paths.clone() else { return };
        self.ext_busy = true;
        self.spawn(move |tx, _, _| {
            let r = silence_core::extension::install(&paths)
                .map(|r| ExtReport { registered: r.registered, notes: r.notes, folder: r.unpacked })
                .map_err(|e| e.to_string());
            tx.send(Msg::Extension(r));
        });
    }

    pub fn set_always_vpn(&mut self, on: bool) {
        self.always_vpn = on;
        if self.b.demo {
            return;
        }
        if let Some(p) = &self.paths {
            match silence_core::config::set_default_value(&p.config_file, "always_vpn", if on { "true" } else { "false" }) {
                Ok(()) => self.say(
                    if on { "Every sign-up, login and opened site now goes through the VPN." } else { "The VPN is used only for identities set to use it." },
                    NoticeLevel::Good,
                ),
                Err(e) => self.say(e.to_string(), NoticeLevel::Bad),
            }
        }
    }

    // ------------------------------------------------------------ mail

    /// Saves the mailbox settings (and the password, to the keyring), then signs in to test them.
    pub fn connect_mail(&mut self) {
        if self.mail_cfg.host.trim().is_empty() || self.mail_cfg.username.trim().is_empty() {
            self.mail_status = Some(("Fill in the username (and the server, for “Other”).".into(), false));
            return;
        }
        let password = std::mem::take(&mut self.mail_password);
        self.mail_busy = true;
        self.mail_progress = format!("Signing in to {}…", self.mail_cfg.host);
        if self.b.demo {
            let mut p = password;
            p.zeroize();
            self.spawn(|tx, _, _| {
                std::thread::sleep(Duration::from_millis(700));
                tx.send(Msg::MailTested(Ok("Demo: signed in to Proton Mail Bridge as you@proton.me.".into())));
            });
            return;
        }
        let cfg = self.mail_cfg.clone();
        let config_file = self.paths.as_ref().map(|p| p.config_file.clone());
        self.spawn(move |tx, _, _| {
            let mut password = password;
            let r = (|| -> Result<String, String> {
                if !password.is_empty() {
                    silence_core::secrets::set_token(silence_core::mail::KEYRING_ACCOUNT, &password).map_err(|e| e.to_string())?;
                }
                if let Some(f) = &config_file {
                    silence_core::mail::save_settings(f, &cfg).map_err(|e| e.to_string())?;
                }
                let pw = match silence_core::mail::password().map_err(|e| e.to_string())? {
                    Some(p) => p,
                    None if !password.is_empty() => SecretString::from(password.clone()),
                    None => return Err("Type the mailbox password (or app password).".into()),
                };
                silence_core::mail::test_connection(&cfg, &pw).map_err(|e| e.to_string())
            })();
            password.zeroize();
            tx.send(Msg::MailTested(r));
        });
    }

    /// Reads recent mail headers (read-only) and sorts them by alias.
    pub fn run_mail_check(&mut self) {
        self.last_mail_check = Some(Instant::now());
        if self.mail_busy && !self.mail_progress.starts_with("Signing in") {
            return;
        }
        self.mail_busy = true;
        self.mail_progress = "Starting…".into();
        let ids = self.identities.clone();
        if self.b.demo {
            self.spawn(move |tx, _, _| {
                for m in ["Connecting to 127.0.0.1…", "Reading INBOX (headers only)…", "Sorting mail by alias…"] {
                    tx.send(Msg::MailProgress(m.into()));
                    std::thread::sleep(Duration::from_millis(400));
                }
                let mut r = demo::mail_report(&ids);
                r.checked_at = now_unix();
                tx.send(Msg::MailDone(Ok(r)));
            });
            return;
        }
        let cfg = self.mail_cfg.clone();
        let Some(paths) = self.paths.clone() else { return };
        self.spawn(move |tx, _, _| {
            let r = (|| -> Result<silence_core::mail::MailReport, String> {
                let pw = silence_core::mail::password().map_err(|e| e.to_string())?.ok_or("No mailbox password saved yet.")?;
                let ptx = tx.clone();
                let rep = silence_core::mail::check(&cfg, &pw, &ids, &mut |m| ptx.send(Msg::MailProgress(m))).map_err(|e| e.to_string())?;
                rep.save(&paths.mail_report()).map_err(|e| e.to_string())?;
                Ok(rep)
            })();
            tx.send(Msg::MailDone(r));
        });
    }

    fn mail_due(&self) -> bool {
        if self.b.demo || self.screenshot.is_some() || self.mail_busy || !self.mail_cfg.is_set_up() || self.mail_cfg.check_minutes == 0 {
            return false;
        }
        match self.last_mail_check {
            None => true,
            Some(t) => t.elapsed() >= Duration::from_secs(u64::from(self.mail_cfg.check_minutes) * 60),
        }
    }

    /// Opens the person's mail app, at this alias's mail where the app allows it.
    pub fn open_mail(&mut self, alias: Option<String>) {
        if self.b.demo {
            let a = silence_core::mail::app(&self.mail_cfg.app);
            self.say(format!("Demo: would open {}{}.", a.name, alias.map(|x| format!(" at the mail for {x}")).unwrap_or_default()), NoticeLevel::Info);
            return;
        }
        match silence_core::mail::open_app(&self.mail_cfg.app, alias.as_deref()) {
            Ok(t) => self.say(t, NoticeLevel::Good),
            Err(e) => self.say(e.to_string(), NoticeLevel::Bad),
        }
    }

    pub fn set_mail_app(&mut self, key: &str) {
        self.mail_cfg.app = key.to_string();
        if self.b.demo {
            return;
        }
        if let Some(p) = &self.paths {
            if let Err(e) = silence_core::config::set_section_value(&p.config_file, "mail", "app", &format!("\"{key}\"")) {
                self.say(e.to_string(), NoticeLevel::Bad);
            }
        }
    }

    /// Time for the automatic check (real mode, switched on, not during a picture check).
    fn breach_due(&self) -> bool {
        if self.b.demo || self.screenshot.is_some() || !self.breach_auto || self.breach_busy || self.identities.is_empty() {
            return false;
        }
        let every = u64::from(self.b.cfg.breaches.check_every_days.max(1)) * 86_400;
        match &self.breach {
            None => self.breach_error.is_none(),
            Some(r) => now_unix().saturating_sub(r.checked_at) >= every,
        }
    }

    /// Checks every saved site against known data breaches (and, when the vault is open, the
    /// saved passwords against leaked-password lists).
    pub fn run_breach_check(&mut self) {
        if self.breach_busy {
            return;
        }
        self.breach_busy = true;
        self.breach_error = None;
        self.breach_progress = "Starting…".into();
        let ids = self.identities.clone();
        if self.b.demo {
            self.spawn(move |tx, _, _| {
                for m in ["Downloading the public breach list…", "Matching breaches to your sites…", "Checking passwords…"] {
                    tx.send(Msg::BreachProgress(m.into()));
                    std::thread::sleep(Duration::from_millis(500));
                }
                let mut r = demo::breach_report(&ids);
                r.checked_at = now_unix();
                tx.send(Msg::BreachDone(Ok(r)));
            });
            return;
        }
        let Some(paths) = self.paths.clone() else { return };
        self.spawn(move |tx, b, _| {
            let hibp = match silence_core::breach::Hibp::from_config(&b.cfg) {
                Ok(h) => h,
                Err(e) => return tx.send(Msg::BreachDone(Err(e.to_string()))),
            };
            let check_pw = b.cfg.breaches.check_passwords;
            let get = |i: &Identity| -> Option<SecretString> {
                let v = b.vault(&i.vault).ok()?;
                (v.state() == VaultState::Unlocked).then(|| v.get_password(&i.vault_item_id).ok()).flatten()
            };
            let any_open = check_pw && ids.iter().any(|i| b.vault(&i.vault).map(|v| v.state() == VaultState::Unlocked).unwrap_or(false));
            let key = silence_core::secrets::get_token(services::HIBP_KEY).ok().flatten();
            let inputs = silence_core::breach::CheckInputs { identities: &ids, password_for: if any_open { Some(&get) } else { None }, hibp_key: key };
            let ptx = tx.clone();
            let r = silence_core::breach::run_check(&hibp, &paths.breach_cache(), inputs, &mut |m| ptx.send(Msg::BreachProgress(m)));
            let r = r.and_then(|rep| rep.save(&paths.breach_report()).map(|_| rep)).map_err(|e| e.to_string());
            tx.send(Msg::BreachDone(r));
        });
    }

    pub fn set_breach_auto(&mut self, on: bool) {
        self.breach_auto = on;
        if self.b.demo {
            return;
        }
        if let Some(p) = &self.paths {
            if let Err(e) = silence_core::config::set_section_value(&p.config_file, "breaches", "auto_check", if on { "true" } else { "false" }) {
                self.say(e.to_string(), NoticeLevel::Bad);
            }
        }
    }



    /// After a breach: a fresh password for the site, saved in the vault (the old one is kept as
    /// an older entry) and put on the clipboard so it can be changed on the site.
    pub fn new_password(&mut self, domain: &str) {
        let Some(ident) = self.identities.iter().find(|i| i.domain == domain).cloned() else { return };
        let length = self.b.cfg.defaults.password_length.clamp(8, 128);
        self.spawn(move |tx, b, idx| {
            let vault = match b.vault(&ident.vault) {
                Ok(v) => v,
                Err(e) => return tx.notice(e, NoticeLevel::Bad),
            };
            match vault.ensure_unlocked() {
                Ok(()) => {}
                Err(Error::VaultLocked { .. }) => return tx.send(Msg::NeedUnlock(ident.vault.clone(), After::NewPassword(ident.domain))),
                Err(e) => return tx.notice(e.to_string(), NoticeLevel::Bad),
            }
            let pw = match silence_core::password::generate(&PasswordMode::Chars(PasswordSpec { length, ..Default::default() })) {
                Ok(p) => p,
                Err(e) => return tx.notice(e.to_string(), NoticeLevel::Bad),
            };
            let entry = LoginEntry {
                name: ident.domain.clone(),
                username: ident.alias_email.clone(),
                password: pw.clone(),
                uri: format!("https://{}", ident.domain),
                notes: "new password after a data breach — created by Silence".into(),
            };
            match vault.save_login(&entry) {
                Ok(id) => {
                    let _ = idx.lock().unwrap().update(&ident.domain, |i| i.vault_item_id = id);
                    tx.send(Msg::Secret(pw, "New password".into()));
                    tx.notice(format!("New password saved for {}. It's on the clipboard: open the site and change it there now.", ident.domain), NoticeLevel::Good);
                    tx.send(Msg::IndexChanged);
                }
                Err(e) => tx.notice(format!("Couldn't save the new password: {e}"), NoticeLevel::Bad),
            }
        });
    }

    /// Re-reads the config file after the guide saved a choice, keeping unlocked vaults.
    pub fn reload_config(&mut self) {
        let Some(paths) = self.paths.clone() else { return };
        let cfg = match Config::load(&paths.config_file) {
            Ok(c) => c,
            Err(e) => {
                self.say(e.to_string(), NoticeLevel::Bad);
                return;
            }
        };
        self.vpn_choice = cfg.default_vpn().map(str::to_string).or_else(|| cfg.vpn.keys().next().cloned());
        self.always_vpn = cfg.defaults.always_vpn;
        self.mail_cfg = cfg.mail.clone();
        let old = self.b.clone();
        self.b = Arc::new(Backends::real(cfg, &paths, Some(&old)));
        self.refresh_vpn();
        self.check_vault_state();
        self.refresh_tools();
    }

    pub fn run_doctor(&mut self) {
        let Some(paths) = self.paths.clone() else { return };
        self.doctor_busy = true;
        self.spawn(move |tx, b, _| tx.send(Msg::Doctor(doctor::run(&b.cfg, &paths, true))));
    }

    /// Saves the pasted key (keyring, or the Silence vault when there's no keyring), then asks
    /// the service whether it works. The result shows next to the box and in the status bar.
    pub fn save_token(&mut self) {
        let account = self.token_provider.clone();
        // Kept in the box until it's really saved, so nothing has to be pasted twice.
        let token = self.token_input.clone();
        if token.trim().is_empty() {
            self.key_info.entry(account).or_default().error = Some("Paste the key first.".into());
            return;
        }
        self.key_busy = Some(account.clone());
        let demo = self.b.demo;
        self.spawn(move |tx, b, _| {
            let mut token = token;
            let masked = silence_core::secrets::masked(token.trim());
            let r = if demo {
                Ok((masked, "nowhere (demo mode saves nothing)".into(), Ok("Demo: the service would be asked whether the key works".into())))
            } else {
                match silence_core::secrets::set_token(&account, &token) {
                    Ok(w) => {
                        let check = services::alias_provider(&b.cfg, &account).and_then(|p| p.check_account()).map_err(|e| e.to_string());
                        Ok((masked, w.label().to_string(), check))
                    }
                    Err(e) => Err(e.to_string()),
                }
            };
            token.zeroize();
            tx.send(Msg::KeySaved(account, r));
        });
    }

    /// Finds out whether a key is saved (and shows its last characters).
    pub fn look_up_key(&mut self, account: &str) {
        let info = self.key_info.entry(account.to_string()).or_default();
        if info.looked || self.b.demo {
            info.looked = true;
            return;
        }
        info.looked = true;
        let account = account.to_string();
        self.spawn(move |tx, _, _| {
            use silence_core::secrets::{get_token, masked, token_location, Where};
            let found = token_location(&account).map(|w| {
                let m = if w == Where::VaultLocked {
                    None
                } else {
                    get_token(&account).ok().flatten().map(|t| masked(secrecy::ExposeSecret::expose_secret(&t)))
                };
                (m, w.label().to_string())
            });
            tx.send(Msg::KeyLooked(account, found));
        });
    }

    pub fn key_click(&mut self, account: &str, click: KeyClick) {
        let account = account.to_string();
        match click {
            KeyClick::Hide => {
                if let Some(mut k) = self.key_info.get_mut(&account).and_then(|i| i.revealed.take()) {
                    k.zeroize();
                }
            }
            KeyClick::Show => {
                if self.b.demo {
                    return;
                }
                self.spawn(move |tx, _, _| {
                    let r = silence_core::secrets::get_token(&account)
                        .map_err(|e| e.to_string())
                        .and_then(|t| t.map(|t| secrecy::ExposeSecret::expose_secret(&t).to_string()).ok_or_else(|| "no key saved".to_string()));
                    tx.send(Msg::KeyRevealed(account, r));
                });
            }
            KeyClick::Check => {
                if self.b.demo {
                    return;
                }
                self.key_busy = Some(account.clone());
                self.spawn(move |tx, b, _| {
                    let r = services::alias_provider(&b.cfg, &account).and_then(|p| p.check_account()).map_err(|e| e.to_string());
                    tx.send(Msg::KeyChecked(account, r));
                });
            }
            KeyClick::Remove => {
                if self.b.demo {
                    return;
                }
                self.spawn(move |tx, _, _| {
                    let r = silence_core::secrets::delete_token(&account).map_err(|e| e.to_string());
                    tx.send(Msg::KeyRemoved(account, r));
                });
            }
        }
    }

    /// The saved-key line under a key box: masked key with Show / Check / Remove, where it's
    /// kept, and whether the service accepted it. Returns what was clicked.
    pub fn key_panel(&self, ui: &mut egui::Ui, account: &str) -> Option<KeyClick> {
        use crate::theme::{muted, BAD, GOOD, WARN};
        use eframe::egui::RichText;
        let mut click = None;
        let label = account_label(account);
        if self.key_busy.as_deref() == Some(account) {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Saving the key and checking it with {label}…"));
            });
            return None;
        }
        let Some(info) = self.key_info.get(account) else { return None };
        if let Some(e) = &info.error {
            ui.label(RichText::new(format!("✘ Not saved: {e}")).color(BAD));
        }
        match &info.masked {
            Some(m) => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("✔ Saved key:").color(GOOD).strong());
                    match &info.revealed {
                        Some(full) => {
                            ui.label(RichText::new(full).monospace());
                            if ui.small_button("Hide").clicked() {
                                click = Some(KeyClick::Hide);
                            }
                        }
                        None => {
                            ui.label(RichText::new(m).monospace());
                            if ui.small_button("Show").clicked() {
                                click = Some(KeyClick::Show);
                            }
                        }
                    }
                    if ui.small_button("Check it").clicked() {
                        click = Some(KeyClick::Check);
                    }
                    if ui.small_button("Remove").clicked() {
                        click = Some(KeyClick::Remove);
                    }
                });
                ui.label(muted(format!("Kept {}.", info.place)).size(12.0));
            }
            None if info.looked && info.error.is_none() => {
                ui.label(muted(format!("No {label} key saved yet.")));
            }
            None => {}
        }
        if let Some((t, ok)) = &info.check {
            ui.label(RichText::new(if *ok { format!("✔ {t}") } else { format!("✘ {t}") }).color(if *ok { GOOD } else { WARN }));
        }
        click
    }

    pub fn save_hibp_key(&mut self) {
        let key = std::mem::take(&mut self.hibp_input);
        match silence_core::secrets::set_token(services::HIBP_KEY, &key) {
            Ok(w) => self.say(format!("HIBP key saved {}; the next check also looks up your aliases.", w.label()), NoticeLevel::Good),
            Err(e) => self.say(e.to_string(), NoticeLevel::Bad),
        }
        let mut k = key;
        k.zeroize();
    }

    pub fn create_config(&mut self) {
        let Some(p) = &self.paths else { return };
        match Config::write_example(&p.config_file) {
            Ok(true) => self.say(format!("Wrote {}. Edit it, then restart Silence.", p.config_file.display()), NoticeLevel::Good),
            Ok(false) => self.say("The config file already exists; left as it is.", NoticeLevel::Info),
            Err(e) => self.say(e.to_string(), NoticeLevel::Bad),
        }
    }

    // ------------------------------------------------------------ frame

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(path) = self.screenshot.clone() else { return };
        self.frame += 1;
        // Keep drawing even without focus so the picture comes.
        ctx.request_repaint();
        // SILENCE_SHOT_FRAMES: take it later (tests that wait for something).
        let at = std::env::var("SILENCE_SHOT_FRAMES").ok().and_then(|v| v.parse().ok()).unwrap_or(120);
        if self.frame >= at && !self.shot_requested {
            self.shot_requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        }
        let image = ctx.input(|i| {
            i.raw.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(img) = image {
            let [w, h] = img.size;
            let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            match image::RgbaImage::from_raw(w as u32, h as u32, bytes) {
                Some(buf) => {
                    if let Err(e) = buf.save(&path) {
                        eprintln!("could not save screenshot: {e}");
                    }
                }
                None => eprintln!("screenshot had the wrong size"),
            }
            std::process::exit(0);
        }
    }

    fn auto_refresh(&mut self, ctx: &egui::Context) {
        let mins = self.b.cfg.gui.refresh_minutes;
        if mins == 0 || self.b.demo {
            return;
        }
        let every = Duration::from_secs(u64::from(mins) * 60);
        if self.last_auto_refresh.elapsed() >= every {
            self.last_auto_refresh = Instant::now();
            self.refresh_stats();
            self.refresh_vpn();
        }
        ctx.request_repaint_after(every.saturating_sub(self.last_auto_refresh.elapsed()));
    }
}

fn vpn_status_of(b: &Backends, name: &str) -> Result<VpnStatus, String> {
    match b.vpns.get(name) {
        Some(v) => v.status().map_err(|e| e.to_string()),
        None => Err("not set up".into()),
    }
}

fn report_new(tx: &Tx, result: Result<NewOutcome, FlowError>, vault_name: &str) {
    match result {
        Ok(o) => tx.send(Msg::NewFinished(NewResult::Done(o))),
        Err(FlowError { error: Error::VaultLocked { .. }, pending, .. }) => {
            let after = if pending.is_some() { After::RetryVault } else { After::NewIdentity };
            if let Some(p) = pending {
                // Keep the alias for the retry after unlocking.
                tx.send(Msg::NewFinished(NewResult::Failed {
                    message: "The vault is locked.".into(),
                    created: vec![format!("alias {}", p.alias.email)],
                    pending: Some(p),
                }));
            }
            tx.send(Msg::NeedUnlock(vault_name.to_string(), after));
        }
        Err(e) => {
            let message = format!("{} failed: {}", e.step.label(), e.error);
            tx.send(Msg::NewFinished(NewResult::Failed { message, created: e.created, pending: e.pending }));
        }
    }
    tx.send(Msg::IndexChanged);
}

pub fn vault_label(name: &str) -> String {
    match name {
        "local" => "this computer (encrypted)".into(),
        "bitwarden" => "Bitwarden".into(),
        "keepassxc" => "KeePassXC".into(),
        other => other.into(),
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        // The extension's helper and the command line also write the identity list.
        if self.breach_due() {
            self.run_breach_check();
        }
        if self.mail_due() {
            self.run_mail_check();
        }
        if !self.b.demo {
            let changed = self.index.try_lock().ok().map(|i| i.modified()).is_some_and(|m| m != self.index_mtime);
            if changed {
                self.reload_index();
            }
            ctx.request_repaint_after(Duration::from_secs(3));
        }
        if self.index_dirty {
            self.reload_index();
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        self.clipboard_tick(ctx);
        self.auto_refresh(ctx);
        if self.brokers_only {
            self.brokers_root(ctx);
        } else {
            self.draw(ctx);
            self.brokers_viewport(ctx);
        }
        self.update_upkeep(ctx);
        self.handle_screenshot(ctx);
    }
}

/// "addy.io" / "SimpleLogin" for messages.
pub fn account_label(account: &str) -> &'static str {
    match account {
        "addy" => "addy.io",
        "simplelogin" => "SimpleLogin",
        "hibp" => "Have I Been Pwned",
        "mail" => "your mailbox",
        _ => "the service",
    }
}
