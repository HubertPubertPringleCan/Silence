//! The Data brokers window: everything f*ck_data_brokers (github.com/gary23w/f-ck_data_brokers)
//! does — your details, the broker registries, deletion letters, sending, web forms, replies,
//! chasing, the extra official steps, big platforms and decoy personas — in its own window.

use crate::app::App;
use crate::theme::{self, card, heading, muted, pill, section, ACCENT, BAD, CARD_HI, GOOD, MUTED, WARN};
use eframe::egui::{self, Align, CornerRadius, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Ui};
use serde_json::{json, Value};
use silence_core::brokers::{self as fdb, Installed, Runner};
use silence_core::config::{Config, Paths};
use std::collections::BTreeMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    Overview,
    Details,
    Brokers,
    Letters,
    Forms,
    Replies,
    Chase,
    More,
    Platforms,
    Personas,
}

const SECTIONS: [(Section, &str, &str); 10] = [
    (Section::Overview, "Overview", "Where things stand"),
    (Section::Details, "Your details", "Who the letters are from"),
    (Section::Brokers, "Broker list", "Who gets a letter"),
    (Section::Letters, "Letters", "Write, send, track"),
    (Section::Forms, "Web forms", "Brokers that want a form"),
    (Section::Replies, "Replies", "What they wrote back"),
    (Section::Chase, "Chase", "Reminders and complaints"),
    (Section::More, "More steps", "Official free protections"),
    (Section::Platforms, "Big platforms", "Social media, shops, tech"),
    (Section::Personas, "Personas", "Feed trackers the wrong hobby"),
];

type Job = Box<dyn FnOnce(&Runner) -> Result<Value, String> + Send>;

/// The window's state (kept while Silence runs).
pub struct FdbState {
    pub open: bool,
    pub section: Section,
    installed: Option<Installed>,
    looked: bool,
    busy: Option<String>,
    installing: bool,
    pub results: BTreeMap<String, Result<Value, String>>,
    note: Option<(String, bool)>,
    tx: Sender<(String, Result<Value, String>)>,
    rx: Receiver<(String, Result<Value, String>)>,
    accepted: bool,
    profile_loaded: bool,
    // Your details
    name: String,
    email: String,
    email2: String,
    reply_only: bool,
    city: String,
    region: String,
    country: String,
    place: String,
    // Broker list
    search: String,
    skip_text: String,
    add_name: String,
    add_email: String,
    add_website: String,
    registry_key: String,
    registry_file: String,
    // Letters
    limit: String,
    matching: String,
    refs: String,
    req_filter: String,
    req_page: u32,
    req_hide: bool,
    // Forms
    form_ref: String,
    form_url: String,
    // Replies
    reply_ref: String,
    reply_text: String,
    teach_kind: String,
    teach_phrase: String,
    // Platforms
    apps_text: String,
    // Personas
    persona_name: String,
    persona_minutes: u32,
    persona_file: String,
}

impl Default for FdbState {
    fn default() -> Self {
        let (tx, rx) = channel();
        Self {
            open: false,
            section: Section::Overview,
            installed: None,
            looked: false,
            busy: None,
            installing: false,
            results: BTreeMap::new(),
            note: None,
            tx,
            rx,
            accepted: false,
            profile_loaded: false,
            name: String::new(),
            email: String::new(),
            email2: String::new(),
            reply_only: false,
            city: String::new(),
            region: String::new(),
            country: String::new(),
            place: "us_other".into(),
            search: String::new(),
            skip_text: String::new(),
            add_name: String::new(),
            add_email: String::new(),
            add_website: String::new(),
            registry_key: "or".into(),
            registry_file: String::new(),
            limit: "20".into(),
            matching: String::new(),
            refs: String::new(),
            req_filter: String::new(),
            req_page: 1,
            req_hide: false,
            form_ref: String::new(),
            form_url: String::new(),
            reply_ref: String::new(),
            reply_text: String::new(),
            teach_kind: "use_form".into(),
            teach_phrase: String::new(),
            apps_text: String::new(),
            persona_name: String::new(),
            persona_minutes: 5,
            persona_file: String::new(),
        }
    }
}

/// Clicks collected while drawing, carried out afterwards.
enum Act {
    Go(Section),
    Install,
    Accept,
    Call(&'static str, &'static str, Value, bool),
    Requests,
    Persona(Vec<String>, bool),
    Registry,
    Open(String),
    UseRef(String),
    Copy(String),
}

fn humanize(k: &str) -> String {
    let s = k.replace('_', " ");
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Shows any answer of the tool: fields as rows, lists as cards, links and pages as buttons, and
/// a "Use" button by every request reference to fill it in elsewhere.
fn show_json(ui: &mut Ui, v: &Value, acts: &mut Vec<Act>, depth: usize) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                match val {
                    Value::Null => {}
                    Value::Array(items) if items.is_empty() => {
                        ui.horizontal(|ui| {
                            ui.label(muted(humanize(k)));
                            ui.label(muted("none"));
                        });
                    }
                    Value::Array(items) => {
                        let label = format!("{} ({})", humanize(k), items.len());
                        egui::CollapsingHeader::new(RichText::new(label).strong())
                            .id_salt((k, depth, items.len()))
                            .default_open(depth == 0 && items.len() <= 60)
                            .show(ui, |ui| {
                                for item in items {
                                    if item.is_object() {
                                        egui::Frame::new()
                                            .fill(CARD_HI)
                                            .corner_radius(CornerRadius::same(8))
                                            .inner_margin(Margin::same(8))
                                            .show(ui, |ui| {
                                                ui.set_width(ui.available_width());
                                                show_json(ui, item, acts, depth + 1);
                                            });
                                        ui.add_space(3.0);
                                    } else {
                                        scalar(ui, "", item, acts);
                                    }
                                }
                            });
                    }
                    Value::Object(_) => {
                        egui::CollapsingHeader::new(RichText::new(humanize(k)).strong()).id_salt((k, depth)).default_open(depth < 2).show(ui, |ui| {
                            show_json(ui, val, acts, depth + 1);
                        });
                    }
                    _ => scalar(ui, k, val, acts),
                }
            }
        }
        Value::Array(_) => show_json(ui, &json!({ "items": v }), acts, depth),
        other => scalar(ui, "", other, acts),
    }
}

fn scalar(ui: &mut Ui, key: &str, v: &Value, acts: &mut Vec<Act>) {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "yes" } else { "no" }.into(),
        other => other.to_string(),
    };
    let long = text.len() > 160 || text.contains('\n');
    if long {
        egui::CollapsingHeader::new(if key.is_empty() { "Text".to_string() } else { humanize(key) }).id_salt((key, text.len())).show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(&text).size(12.5)).selectable(true).wrap());
            if ui.small_button("Copy").clicked() {
                acts.push(Act::Copy(text.clone()));
            }
        });
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if !key.is_empty() {
            ui.label(muted(humanize(key)));
        }
        if text.starts_with("http://") || text.starts_with("https://") {
            if ui.link(&text).clicked() {
                acts.push(Act::Open(text.clone()));
            }
        } else if text.ends_with(".html") && text.starts_with('/') {
            ui.label(RichText::new(&text).monospace().size(11.5));
            if ui.add(theme::primary_button("Open page")).clicked() {
                acts.push(Act::Open(format!("file://{text}")));
            }
        } else {
            ui.add(egui::Label::new(RichText::new(&text)).selectable(true).wrap());
            if key == "ref" && text.starts_with("req-") && ui.small_button("Use").on_hover_text("Fill this reference in everywhere").clicked() {
                acts.push(Act::UseRef(text.clone()));
            }
            if (key == "to" || key == "email") && text.contains('@') && ui.small_button("Copy").clicked() {
                acts.push(Act::Copy(text.clone()));
            }
        }
    });
}

fn field(ui: &mut Ui, label: &str, value: &mut String, hint: &str, width: f32) {
    ui.label(muted(label));
    ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(width));
    ui.end_row();
}

impl App {
    /// The window, as its own window next to Silence's.
    pub fn brokers_viewport(&mut self, ctx: &egui::Context) {
        if !self.fdb.open {
            return;
        }
        ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("silence-data-brokers"),
            egui::ViewportBuilder::default().with_title("Silence — Data brokers").with_inner_size([1180.0, 800.0]).with_min_inner_size([860.0, 560.0]),
            |ctx, class| {
                if class == egui::ViewportClass::Embedded {
                    // The system can't open another window: show it inside this one instead.
                    let mut open = true;
                    egui::Window::new("Data brokers").open(&mut open).default_size([1000.0, 680.0]).show(ctx, |ui| self.brokers_body(ui, ctx));
                    if !open {
                        self.fdb.open = false;
                    }
                    return;
                }
                self.brokers_root(ctx);
                if ctx.input(|i| i.viewport().close_requested()) {
                    self.fdb.open = false;
                }
            },
        );
    }

    /// The whole window's contents (also used when Silence starts as just this window).
    pub fn brokers_root(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::PANEL)).show(ctx, |ui| self.brokers_body(ui, ctx));
    }

    fn brokers_body(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        self.fdb_poll(ctx);
        let mut acts: Vec<Act> = Vec::new();
        ui.horizontal(|ui| {
            theme::logo(ui);
            ui.label(RichText::new("Data brokers").size(19.0).strong());
            ui.label(muted("powered by f*ck_data_brokers (open source, MIT)"));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(b) = &self.fdb.busy {
                    ui.label(muted(b));
                    ui.spinner();
                }
            });
        });
        ui.separator();
        ui.horizontal_top(|ui| {
            // Left: sections.
            ui.allocate_ui_with_layout(egui::vec2(220.0, ui.available_height()), Layout::top_down(Align::Min), |ui| {
                ui.set_width(220.0);
                for (s, title, hint) in SECTIONS {
                    let on = self.fdb.section == s;
                    let r = egui::Frame::new()
                        .fill(if on { CARD_HI } else { egui::Color32::TRANSPARENT })
                        .stroke(Stroke::new(1.0_f32, if on { ACCENT.gamma_multiply(0.6) } else { egui::Color32::TRANSPARENT }))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 5))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(title).strong().color(if on { theme::TEXT } else { MUTED }));
                            ui.label(muted(hint).size(11.0));
                        })
                        .response
                        .interact(Sense::click());
                    if r.clicked() {
                        acts.push(Act::Go(s));
                    }
                }
            });
            ui.separator();
            ui.vertical(|ui| {
                ScrollArea::vertical().id_salt("fdb_main").auto_shrink([false, false]).show(ui, |ui| {
                    ui.set_max_width(920.0);
                    if let Some((t, ok)) = &self.fdb.note {
                        ui.label(RichText::new(t).color(if *ok { GOOD } else { BAD }));
                        ui.add_space(4.0);
                    }
                    if !self.fdb_ready(ui, &mut acts) {
                        return;
                    }
                    match self.fdb.section {
                        Section::Overview => self.fdb_overview(ui, &mut acts),
                        Section::Details => self.fdb_details(ui, &mut acts),
                        Section::Brokers => self.fdb_brokers(ui, &mut acts),
                        Section::Letters => self.fdb_letters(ui, &mut acts),
                        Section::Forms => self.fdb_forms(ui, &mut acts),
                        Section::Replies => self.fdb_replies(ui, &mut acts),
                        Section::Chase => self.fdb_simple(ui, &mut acts, "chase", "Chase the quiet ones", "Writes reminders for brokers past their deadline (on your send page, not sent), and lists where to complain about the ones that refused twice or never answered.", "fdb_chase"),
                        Section::More => self.fdb_simple(ui, &mut acts, "more", "Free official steps", "Do-not-call lists, credit freezes and the like for where you live. Each was read on the official page it links to; you do them yourself.", "fdb_more"),
                        Section::Platforms => self.fdb_platforms(ui, &mut acts),
                        Section::Personas => self.fdb_personas(ui, &mut acts),
                    }
                });
            });
        });
        for a in acts {
            self.fdb_apply(ctx, a);
        }
    }

    // ------------------------------------------------------------ plumbing

    fn fdb_paths(&self) -> Option<(Paths, Config)> {
        Some((self.paths.clone()?, self.b.cfg.clone()))
    }

    fn fdb_poll(&mut self, ctx: &egui::Context) {
        if !self.fdb.looked {
            self.fdb.looked = true;
            self.fdb.installed = self.paths.as_ref().and_then(fdb::installed);
            self.fdb.accepted = self.b.cfg.brokers.accepted_policy || self.b.demo;
            if self.b.demo {
                self.fdb.installed = Some(Installed {
                    commit: "0f3228765c54d3".into(),
                    date: "2026-12-13".into(),
                    dir: "/demo".into(),
                    installed_at: 0,
                    version: "fuck_data_brokers 1.0.0".into(),
                });
                for (k, v) in crate::demo::brokers_results() {
                    self.fdb.results.insert(k, Ok(v));
                }
            }
        }
        while let Ok((key, r)) = self.fdb.rx.try_recv() {
            self.fdb.busy = None;
            match key.as_str() {
                "install" => {
                    self.fdb.installing = false;
                    match &r {
                        Ok(_) => {
                            self.fdb.installed = self.paths.as_ref().and_then(fdb::installed);
                            self.fdb.note = Some(("Downloaded from GitHub and ready.".into(), true));
                        }
                        Err(e) => self.fdb.note = Some((format!("The download didn't work: {e}"), false)),
                    }
                }
                "setup" if r.is_ok() => self.fdb.note = Some(("Your details are saved; letters not sent yet were rewritten with them.".into(), true)),
                _ => {}
            }
            // Anything that changes the records refreshes the overview.
            let refresh = !matches!(key.as_str(), "status" | "find" | "requests" | "personas" | "apps" | "more" | "checkform");
            self.fdb.results.insert(key, r);
            if refresh && self.fdb.installed.is_some() {
                self.fdb_call("status", "Updating…", "fdb_status", json!({}), false);
            }
            ctx.request_repaint();
        }
    }

    /// Runs one job on a worker thread; its answer lands in `results[key]`.
    fn fdb_job(&mut self, key: &str, busy: &str, job: Job) {
        if self.b.demo {
            self.fdb.note = Some(("Demo mode: the data-broker tool isn't run, so nothing is written or sent.".into(), true));
            return;
        }
        let (Some((paths, cfg)), Some(inst)) = (self.fdb_paths(), self.fdb.installed.clone()) else { return };
        self.fdb.busy = Some(busy.to_string());
        self.fdb.note = None;
        let tx = self.fdb.tx.clone();
        let key = key.to_string();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let r = Runner::new(&paths, &cfg, &inst).map_err(|e| e.to_string()).and_then(|runner| job(&runner));
            let _ = tx.send((key, r));
            ctx.request_repaint();
        });
    }

    fn fdb_call(&mut self, key: &str, busy: &str, tool: &'static str, args: Value, with_mail: bool) {
        self.fdb_job(
            key,
            busy,
            Box::new(move |r| {
                let secret = if with_mail {
                    Some(fdb::mail_secret().ok_or("Sending and reading replies uses your mailbox: connect it in Silence's Mail tab first (Gmail and most others need an app password).")?)
                } else {
                    None
                };
                r.tool(tool, args, secret.as_ref()).map_err(|e| e.to_string())
            }),
        );
    }

    fn fdb_apply(&mut self, ctx: &egui::Context, a: Act) {
        match a {
            Act::Go(s) => {
                self.fdb.section = s;
                let need = match s {
                    Section::Overview => Some(("status", "fdb_status")),
                    Section::More => Some(("more", "fdb_more")),
                    Section::Platforms => Some(("apps", "fdb_apps")),
                    _ => None,
                };
                if let Some((k, tool)) = need {
                    if !self.fdb.results.contains_key(k) {
                        self.fdb_call(k, "Asking the tool…", tool, json!({}), false);
                    }
                }
                if s == Section::Personas && !self.fdb.results.contains_key("personas") {
                    self.fdb_apply(ctx, Act::Persona(vec!["list".into()], false));
                }
                if s == Section::Details && !self.fdb.profile_loaded {
                    self.fdb_load_profile();
                }
            }
            Act::Install => {
                if self.b.demo {
                    return;
                }
                let Some((paths, cfg)) = self.fdb_paths() else { return };
                self.fdb.installing = true;
                self.fdb.busy = Some("Downloading from GitHub…".into());
                let tx = self.fdb.tx.clone();
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let r = fdb::install(&paths, &cfg).map(|i| json!({"version": i.version, "commit": i.commit})).map_err(|e| e.to_string());
                    let _ = tx.send(("install".into(), r));
                    ctx.request_repaint();
                });
            }
            Act::Accept => {
                self.fdb.accepted = true;
                if let Some(p) = &self.paths {
                    let _ = silence_core::config::set_section_value(&p.config_file, "brokers", "accepted_policy", "true");
                }
                self.fdb_call("status", "Asking the tool…", "fdb_status", json!({}), false);
            }
            Act::Call(key, tool, args, mail) => self.fdb_call(key, "Working…", tool, args, mail),
            Act::Requests => {
                let (t, p, h) = (self.fdb.req_filter.clone(), self.fdb.req_page, self.fdb.req_hide);
                self.fdb_job("requests", "Listing requests…", Box::new(move |r| r.requests(&t, p, h).map_err(|e| e.to_string())));
            }
            Act::Persona(args, run) => {
                let browser = if run {
                    self.b.profiles.browsers.iter().find(|b| b.family == silence_core::browser::Family::Chromium).map(|b| match &b.launch {
                        silence_core::browser::Launch::Native(p) => p.to_string_lossy().into_owned(),
                        silence_core::browser::Launch::Flatpak(id) => id.clone(),
                        silence_core::browser::Launch::SafariApp => String::new(),
                    })
                } else {
                    None
                };
                let mins = u64::from(self.fdb.persona_minutes);
                let key = if run { "persona_run" } else { "personas" };
                let busy = if run { format!("Wearing the persona for {mins} minutes…") } else { "Asking the tool…".into() };
                self.fdb_job(
                    key,
                    &busy,
                    Box::new(move |r| {
                        let a: Vec<&str> = std::iter::once("persona").chain(args.iter().map(String::as_str)).collect();
                        let b = browser.filter(|b| !b.is_empty());
                        r.persona(&a, b.as_deref(), Duration::from_secs(mins * 60 + 180)).map(Value::String).map_err(|e| e.to_string())
                    }),
                );
            }
            Act::Registry => {
                let arg = format!("{}={}", self.fdb.registry_key, self.fdb.registry_file.trim());
                self.fdb_job(
                    "registry",
                    "Reading the registry file…",
                    Box::new(move |r| r.cli(&["update-list", "--from", &arg], None, &[], Duration::from_secs(300)).map(Value::String).map_err(|e| e.to_string())),
                );
            }
            Act::Open(u) => {
                if let Err(e) = silence_core::mail::open_url(&u) {
                    self.fdb.note = Some((e.to_string(), false));
                }
            }
            Act::UseRef(r) => {
                for f in [&mut self.fdb.refs, &mut self.fdb.form_ref, &mut self.fdb.reply_ref] {
                    *f = r.clone();
                }
                self.fdb.note = Some((format!("{r} filled in under Letters, Web forms and Replies."), true));
            }
            Act::Copy(t) => {
                ctx.copy_text(t);
                self.fdb.note = Some(("Copied.".into(), true));
            }
        }
    }

    fn fdb_load_profile(&mut self) {
        self.fdb.profile_loaded = true;
        let Some((paths, cfg)) = self.fdb_paths() else { return };
        let p = self.fdb.installed.as_ref().and_then(|i| Runner::new(&paths, &cfg, i).ok()).map(|r| r.profile()).unwrap_or(Value::Null);
        let get = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        if p.is_object() {
            self.fdb.name = get("name");
            self.fdb.email = get("email");
            self.fdb.email2 = p.get("email2").map(|v| match v {
                Value::Array(a) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "),
                Value::String(s) => s.clone(),
                _ => String::new(),
            }).unwrap_or_default();
            self.fdb.reply_only = p.get("reply_only").and_then(|v| v.as_bool()).unwrap_or(false);
            self.fdb.city = get("city");
            self.fdb.region = get("region");
            self.fdb.country = get("country");
            let place = get("place");
            if !place.is_empty() {
                self.fdb.place = place;
            }
        } else if self.mail_cfg.username.contains('@') {
            self.fdb.email = self.mail_cfg.username.clone();
        }
    }

    fn result_card(&self, ui: &mut Ui, key: &str, acts: &mut Vec<Act>) {
        match self.fdb.results.get(key) {
            None => {}
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(WARN));
            }
            Some(Ok(Value::String(s))) => card(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(s).monospace().size(12.0)).selectable(true).wrap());
            }),
            Some(Ok(v)) => card(ui, |ui| show_json(ui, v, acts, 0)),
        }
    }

    // ------------------------------------------------------------ sections

    /// Download and policy, before anything else. Returns whether the tool is ready.
    fn fdb_ready(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) -> bool {
        if self.fdb.installed.is_none() {
            heading(ui, "Make data brokers delete you");
            card(ui, |ui| {
                ui.label(
                    "Data brokers are companies that collect your name, address, phone number and relatives and sell them to anyone. \
                     More than 900 of them are on official registries. This tool writes each one a legal deletion and opt-out letter \
                     quoting the law where you live, sends them from your own mailbox (or gives you a page to send them yourself), \
                     reads their replies, and chases the ones that go quiet.",
                );
                ui.add_space(4.0);
                ui.label(muted(format!(
                    "Silence downloads the open-source tool from {} into its own folder and runs it here. It needs Python 3 (already on most Linux computers).",
                    fdb::REPO_URL
                )));
                ui.horizontal(|ui| {
                    if self.fdb.installing {
                        ui.spinner();
                        ui.label("Downloading…");
                    } else if ui.add(theme::primary_button("Download the tool")).clicked() {
                        acts.push(Act::Install);
                    }
                    if ui.link("See it on GitHub").clicked() {
                        acts.push(Act::Open(fdb::REPO_URL.into()));
                    }
                });
            });
            return false;
        }
        if !self.fdb.accepted {
            heading(ui, "Before you start");
            card(ui, |ui| {
                ui.label("The tool's authors ask everyone to accept their policy. In short:");
                for l in [
                    "It's free and open source, with no warranty of any kind, and it isn't legal advice.",
                    "You send the letters, in your own name, from your own mailbox, and you're responsible for them.",
                    "Its authors never see your details, letters, passwords or replies — everything stays on this computer.",
                ] {
                    ui.label(format!("• {l}"));
                }
                ui.horizontal(|ui| {
                    if ui.link("Read the full policy").clicked() {
                        acts.push(Act::Open(fdb::POLICY_URL.into()));
                    }
                    if ui.add(theme::primary_button("I accept")).clicked() {
                        acts.push(Act::Accept);
                    }
                });
            });
            return false;
        }
        true
    }

    fn fdb_overview(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        heading(ui, "Overview");
        if let Some(Ok(s)) = self.fdb.results.get("status").cloned() {
            let n = |k: &str| s.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
            ui.columns(4, |c| {
                for (i, (label, val, color)) in [
                    ("Brokers known", n("brokers_known").to_string(), theme::TEXT),
                    ("Requests", n("requests").to_string(), theme::TEXT),
                    ("Overdue", n("overdue").to_string(), if n("overdue") > 0 { WARN } else { GOOD }),
                    ("Letters are from", s.get("you").and_then(|v| v.as_str()).filter(|v| !v.is_empty()).unwrap_or("not set").to_string(), ACCENT),
                ]
                .into_iter()
                .enumerate()
                {
                    card(&mut c[i], |ui| {
                        ui.label(RichText::new(val).size(20.0).strong().color(color));
                        ui.label(muted(label));
                    });
                }
            });
            if let Some(by) = s.get("by_state").and_then(|v| v.as_object()).filter(|m| !m.is_empty()) {
                ui.horizontal_wrapped(|ui| {
                    for (k, v) in by {
                        pill(ui, &format!("{k}: {v}"), MUTED);
                    }
                });
            }
            if let Some(t) = s.get("note").and_then(|v| v.as_str()) {
                ui.label(muted(t));
            }
        } else {
            self.result_card(ui, "status", acts);
        }
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Steps");
            for (n, (sec, text)) in [
                (Section::Details, "Tell it who you are and which law protects you."),
                (Section::Brokers, "Get the list of registered data brokers (and leave out any you choose)."),
                (Section::Letters, "Write the deletion letters, 20 at a time, and send them."),
                (Section::Replies, "When brokers answer, read their replies here; it writes your answer."),
                (Section::Chase, "Now and then, chase the quiet ones."),
            ]
            .into_iter()
            .enumerate()
            {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{}.", n + 1)).strong());
                    ui.label(text);
                    if ui.small_button("Go").clicked() {
                        acts.push(Act::Go(sec));
                    }
                });
            }
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "Do the routine");
            ui.label(muted("One click for everything that needs no decision: refresh the broker list, write the next letters, write reminders for late brokers and rebuild your send page. Sends nothing."));
            ui.horizontal(|ui| {
                ui.label(muted("New letters"));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.limit).desired_width(50.0));
                if ui.add(theme::primary_button("Run the routine")).clicked() {
                    acts.push(Act::Call("routine", "fdb_routine", json!({"limit": self.fdb.limit.trim()}), false));
                }
                if ui.button("Also read replies from my mailbox").clicked() {
                    acts.push(Act::Call("routine", "fdb_routine", json!({"limit": self.fdb.limit.trim(), "read_inbox": "yes"}), true));
                }
            });
            self.result_card(ui, "routine", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "The tool");
            if let Some(i) = &self.fdb.installed {
                ui.label(muted(format!("{} · commit {} ({}) from {}", i.version, &i.commit[..12.min(i.commit.len())], i.date, fdb::REPO_URL)));
                if let Some(p) = &self.paths {
                    ui.label(muted(format!("Your records: {}", fdb::tool_home(p).display())).size(12.0));
                }
            }
            ui.horizontal(|ui| {
                if ui.button("Update from GitHub").clicked() {
                    acts.push(Act::Install);
                }
                if ui.button("Refresh").clicked() {
                    acts.push(Act::Call("status", "fdb_status", json!({}), false));
                }
                if ui.link("Policy").clicked() {
                    acts.push(Act::Open(fdb::POLICY_URL.into()));
                }
            });
        });
    }

    fn fdb_details(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        heading(ui, "Your details");
        ui.label(muted("Letters include your name and email, plus the optional fields you fill in. Never your street address, birthday, phone number or ID."));
        card(ui, |ui| {
            egui::Grid::new("fdb_me").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                field(ui, "Full legal name", &mut self.fdb.name, "as brokers would know you", 340.0);
                field(ui, "Your email", &mut self.fdb.email, "brokers reply here; letters are sent from it", 340.0);
                field(ui, "Other emails", &mut self.fdb.email2, "optional, separated by commas", 340.0);
                ui.label("");
                ui.checkbox(&mut self.fdb.reply_only, "\"Your email\" is a new address only for these requests (brokers know me by the other emails)");
                ui.end_row();
                field(ui, "City or town", &mut self.fdb.city, "optional", 240.0);
                field(ui, "Region / state", &mut self.fdb.region, "optional", 240.0);
                field(ui, "Country", &mut self.fdb.country, "optional", 240.0);
                ui.label(muted("Law that protects you"));
                let current = fdb::PLACES.iter().find(|(k, _)| *k == self.fdb.place).map(|(_, l)| *l).unwrap_or("Choose");
                egui::ComboBox::from_id_salt("fdb_place").selected_text(current).width(340.0).show_ui(ui, |ui| {
                    for (k, l) in fdb::PLACES {
                        ui.selectable_value(&mut self.fdb.place, k.to_string(), *l);
                    }
                });
                ui.end_row();
            });
            ui.label(muted("Tip: a separate address just for this keeps brokers' replies out of your real inbox — the same mailbox you connected in Silence's Mail tab sends and reads them."));
            if ui.add(theme::primary_button("Save my details")).clicked() {
                let mut args = json!({"name": self.fdb.name.trim(), "email": self.fdb.email.trim(), "place": self.fdb.place});
                for (k, v) in [("email2", &self.fdb.email2), ("city", &self.fdb.city), ("region", &self.fdb.region), ("country", &self.fdb.country)] {
                    if !v.trim().is_empty() {
                        args[k] = json!(v.trim());
                    }
                }
                if self.fdb.reply_only {
                    args["reply_only"] = json!("yes");
                }
                acts.push(Act::Call("setup", "fdb_setup", args, false));
            }
        });
        self.result_card(ui, "setup", acts);
    }

    fn fdb_brokers(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        heading(ui, "Broker list");
        card(ui, |ui| {
            ui.label("The official California, Oregon and Texas data-broker registries, reviewed reports, and big platforms.");
            if ui.add(theme::primary_button("Get / refresh the list")).clicked() {
                acts.push(Act::Call("import", "fdb_import_brokers", json!({}), false));
            }
            self.result_card(ui, "import", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "Look through it");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.fdb.search).hint_text("part of a name, e.g. people").desired_width(260.0));
                if ui.add(theme::primary_button("Search")).clicked() {
                    acts.push(Act::Call("find", "fdb_find_brokers", json!({"text": self.fdb.search.trim()}), false));
                }
            });
            if let Some(Ok(v)) = self.fdb.results.get("find").cloned() {
                ui.label(muted(format!("{} matching", v.get("matching").and_then(|m| m.as_u64()).unwrap_or(0))));
                egui::Grid::new("fdb_find").num_columns(4).striped(true).spacing([12.0, 6.0]).show(ui, |ui| {
                    for h in ["Broker", "Privacy email", "Where it stands", ""] {
                        ui.label(RichText::new(h).color(MUTED).strong().size(12.0));
                    }
                    ui.end_row();
                    for b in v.get("brokers").and_then(|b| b.as_array()).cloned().unwrap_or_default() {
                        let s = |k: &str| b.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                        let name = s("name");
                        ui.label(RichText::new(&name).strong());
                        ui.label(RichText::new(if s("email").is_empty() { "form only".to_string() } else { s("email") }).size(12.0));
                        let st = s("status");
                        ui.label(RichText::new(&st).size(12.0).color(if st.contains("skipped") { MUTED } else if st.contains("asked") && !st.contains("not") { GOOD } else { theme::TEXT }));
                        ui.horizontal(|ui| {
                            if st.contains("skipped") {
                                if ui.small_button("Put back").clicked() {
                                    acts.push(Act::Call("skip", "fdb_skip_brokers", json!({"text": name, "undo": "yes"}), false));
                                }
                            } else if ui.small_button("Leave out").clicked() {
                                acts.push(Act::Call("skip", "fdb_skip_brokers", json!({"text": name}), false));
                            }
                            if st == "not asked yet" && ui.small_button("Write letter").clicked() {
                                acts.push(Act::Call("letters", "fdb_write_letters", json!({"limit": "1", "match": name}), false));
                            }
                        });
                        ui.end_row();
                    }
                });
            } else {
                self.result_card(ui, "find", acts);
            }
            self.result_card(ui, "skip", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "Leave out by name");
            ui.label(muted("Every broker whose name contains this text is never written to. Handy for, say, \"advertising\"."));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.fdb.skip_text).hint_text("text, or a req-… reference").desired_width(240.0));
                if ui.button("Leave out").clicked() {
                    acts.push(Act::Call("skip", "fdb_skip_brokers", json!({"text": self.fdb.skip_text.trim()}), false));
                }
                if ui.button("Put back").clicked() {
                    acts.push(Act::Call("skip", "fdb_skip_brokers", json!({"text": self.fdb.skip_text.trim(), "undo": "yes"}), false));
                }
            });
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "Add a broker yourself");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.fdb.add_name).hint_text("name").desired_width(180.0));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.add_email).hint_text("privacy email from their own site").desired_width(240.0));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.add_website).hint_text("website (optional)").desired_width(180.0));
                if ui.button("Add").clicked() {
                    acts.push(Act::Call(
                        "add",
                        "fdb_add_broker",
                        json!({"name": self.fdb.add_name.trim(), "email": self.fdb.add_email.trim(), "website": self.fdb.add_website.trim()}),
                        false,
                    ));
                }
            });
            self.result_card(ui, "add", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "Companies that sell work contacts");
            ui.label(muted("Some sell your name, job, work email and phone to sales teams. They're only written to if you turn this on."));
            ui.horizontal(|ui| {
                if ui.button("Where it stands").clicked() {
                    acts.push(Act::Call("business", "fdb_business", json!({}), false));
                }
                if ui.button("Write to them too").clicked() {
                    acts.push(Act::Call("business", "fdb_business", json!({"on": "yes"}), false));
                }
                if ui.button("Don't").clicked() {
                    acts.push(Act::Call("business", "fdb_business", json!({"on": "no"}), false));
                }
            });
            self.result_card(ui, "business", acts);
        });
        ui.add_space(6.0);
        egui::CollapsingHeader::new("Registry files downloaded by hand (Oregon, Texas)").show(ui, |ui| {
            ui.label(muted("Oregon and Texas don't let programs fetch their lists. Download the file from their official page, then point the tool at it."));
            ui.horizontal(|ui| {
                for (k, l) in fdb::REGISTRY_FILES {
                    ui.selectable_value(&mut self.fdb.registry_key, k.to_string(), *l);
                }
                ui.add(egui::TextEdit::singleline(&mut self.fdb.registry_file).hint_text("/path/to/file.csv").desired_width(260.0));
                if ui.button("Read it").clicked() {
                    acts.push(Act::Registry);
                }
            });
            self.result_card(ui, "registry", acts);
        });
    }

    fn fdb_letters(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        heading(ui, "Letters");
        card(ui, |ui| {
            section(ui, "1. Write");
            ui.horizontal(|ui| {
                ui.label(muted("How many"));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.limit).desired_width(50.0));
                ui.label(muted("only brokers named"));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.matching).hint_text("optional").desired_width(160.0));
                if ui.add(theme::primary_button("Write letters")).clicked() {
                    let mut a = json!({"limit": self.fdb.limit.trim()});
                    if !self.fdb.matching.trim().is_empty() {
                        a["match"] = json!(self.fdb.matching.trim());
                    }
                    acts.push(Act::Call("letters", "fdb_write_letters", a, false));
                }
            });
            ui.label(muted("Nothing is sent yet: each letter waits on your send page."));
            self.result_card(ui, "letters", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "2. Send");
            ui.label("Either open your send page and press one button per letter (it opens your mail app, ready to go) — free and no setup — or let the tool send them from the mailbox you connected in Silence's Mail tab.");
            ui.horizontal(|ui| {
                if let Some(p) = &self.paths {
                    let page = fdb::tool_home(p).join("outbox").join("send.html");
                    if ui.button("Open my send page").clicked() {
                        acts.push(Act::Open(format!("file://{}", page.display())));
                    }
                }
                if ui.add(theme::primary_button("Send from my mailbox")).on_hover_text("Uses your mailbox (app) password from Silence's Mail settings; it's never saved by the tool").clicked() {
                    acts.push(Act::Call("send", "fdb_send", json!({"limit": self.fdb.limit.trim()}), true));
                }
            });
            self.result_card(ui, "send", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "3. Sent them yourself? Tell the tool, so the clock starts");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.fdb.refs).hint_text("req-… references, separated by commas").desired_width(300.0));
                if ui.button("Mark these sent").clicked() {
                    acts.push(Act::Call("marked", "fdb_mark_sent", json!({"refs": self.fdb.refs.trim()}), false));
                }
                if ui.button("Mark all sent").clicked() {
                    acts.push(Act::Call("marked", "fdb_mark_sent", json!({"refs": "all"}), false));
                }
            });
            self.result_card(ui, "marked", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "Every request");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.fdb.req_filter).hint_text("company (optional)").desired_width(200.0));
                ui.add(egui::DragValue::new(&mut self.fdb.req_page).range(1..=999).prefix("page "));
                ui.checkbox(&mut self.fdb.req_hide, "hide company names (to share the list)");
                if ui.button("Show").clicked() {
                    acts.push(Act::Requests);
                }
            });
            if let Some(Ok(v)) = self.fdb.results.get("requests").cloned() {
                ui.label(muted(format!(
                    "{} requests · page {} of {}",
                    v.get("requests").and_then(|x| x.as_u64()).unwrap_or(0),
                    v.get("page").and_then(|x| x.as_u64()).unwrap_or(1),
                    v.get("pages").and_then(|x| x.as_u64()).unwrap_or(1)
                )));
                egui::Grid::new("fdb_reqs").num_columns(5).striped(true).spacing([12.0, 5.0]).show(ui, |ui| {
                    for h in ["Reference", "Company", "Sent", "Where it stands", "Their number"] {
                        ui.label(RichText::new(h).color(MUTED).strong().size(12.0));
                    }
                    ui.end_row();
                    for r in v.get("rows").and_then(|x| x.as_array()).cloned().unwrap_or_default() {
                        let s = |k: &str| r.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                        if ui.link(RichText::new(s("ref")).monospace().size(12.0)).on_hover_text("Fill this reference in everywhere").clicked() {
                            acts.push(Act::UseRef(s("ref")));
                        }
                        ui.label(s("company"));
                        ui.label(muted(s("sent")));
                        ui.label(s("state"));
                        ui.label(muted(s("theirs")));
                        ui.end_row();
                    }
                });
            } else {
                self.result_card(ui, "requests", acts);
            }
        });
    }

    fn fdb_forms(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        heading(ui, "Web forms");
        ui.label(muted("Some brokers won't act on a letter and want their own web form (with a CAPTCHA). You fill it in yourself; the tool gives you the link and exactly what to paste. Never upload a photo of your ID."));
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(muted("How many"));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.limit).desired_width(50.0));
                if ui.add(theme::primary_button("Show the forms")).clicked() {
                    acts.push(Act::Call("forms", "fdb_forms", json!({"limit": self.fdb.limit.trim()}), false));
                }
            });
            self.result_card(ui, "forms", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "Before you fill one in: what does it ask for?");
            ui.label(muted("Reads the form (from the broker's own site, with no cookies and nothing about you) and says what's required, what you can leave empty, and whether it wants more than your letter gave."));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.fdb.form_ref).hint_text("req-…").desired_width(140.0));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.form_url).hint_text("other page of the form (optional)").desired_width(260.0));
                if ui.button("Check the form").clicked() {
                    let mut a = json!({"ref": self.fdb.form_ref.trim()});
                    if !self.fdb.form_url.trim().is_empty() {
                        a["url"] = json!(self.fdb.form_url.trim());
                    }
                    acts.push(Act::Call("checkform", "fdb_check_form", a, false));
                }
            });
            self.result_card(ui, "checkform", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "After");
            ui.horizontal(|ui| {
                if ui.button("I submitted it (mark sent)").clicked() {
                    acts.push(Act::Call("marked", "fdb_mark_sent", json!({"refs": self.fdb.form_ref.trim()}), false));
                }
                if ui.button("It demands my ID").on_hover_text("The request carries on by email without it, or the tool says where to complain").clicked() {
                    acts.push(Act::Call("noid", "fdb_form_demands_id", json!({"ref": self.fdb.form_ref.trim()}), false));
                }
            });
            self.result_card(ui, "marked", acts);
            self.result_card(ui, "noid", acts);
        });
    }

    fn fdb_replies(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        heading(ui, "Replies");
        card(ui, |ui| {
            section(ui, "Read them from my mailbox");
            ui.label(muted("Only looks: read-only, nothing marked read, and only mail about your requests. Answers it writes wait on your send page."));
            if ui.add(theme::primary_button("Check my mailbox")).clicked() {
                acts.push(Act::Call("inbox", "fdb_check_inbox", json!({}), true));
            }
            self.result_card(ui, "inbox", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "Or paste one");
            ui.horizontal(|ui| {
                ui.label(muted("Reference"));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.reply_ref).hint_text("req-… (leave empty if the reply mentions it)").desired_width(280.0));
            });
            ui.add(egui::TextEdit::multiline(&mut self.fdb.reply_text).hint_text("Paste the broker's reply, including its subject line").desired_rows(6).desired_width(f32::INFINITY));
            if ui.add(theme::primary_button("What does it mean?")).clicked() {
                let mut a = json!({"text": self.fdb.reply_text});
                if !self.fdb.reply_ref.trim().is_empty() {
                    a["ref"] = json!(self.fdb.reply_ref.trim());
                }
                acts.push(Act::Call("reply", "fdb_read_reply", a, false));
            }
            ui.label(muted("Never click a link in a broker's email, and never send them your ID."));
            self.result_card(ui, "reply", acts);
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            section(ui, "It misread a reply? Teach it");
            ui.label(muted("Pick what the reply meant and copy 2 to 12 plain words from it that say so (no names, numbers or links). It then reads the next one itself. The rule applies to every broker."));
            ui.horizontal(|ui| {
                let cur = fdb::MEANINGS.iter().find(|(k, _)| *k == self.fdb.teach_kind).map(|(_, l)| *l).unwrap_or("");
                egui::ComboBox::from_id_salt("fdb_teach").selected_text(cur).width(240.0).show_ui(ui, |ui| {
                    for (k, l) in fdb::MEANINGS {
                        ui.selectable_value(&mut self.fdb.teach_kind, k.to_string(), *l);
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut self.fdb.teach_phrase).hint_text("a few words from the reply").desired_width(260.0));
                if ui.button("Teach").clicked() {
                    acts.push(Act::Call("teach", "fdb_teach", json!({"kind": self.fdb.teach_kind, "phrase": self.fdb.teach_phrase.trim()}), false));
                }
            });
            self.result_card(ui, "teach", acts);
        });
    }

    fn fdb_simple(&mut self, ui: &mut Ui, acts: &mut Vec<Act>, key: &'static str, title: &str, about: &str, tool: &'static str) {
        heading(ui, title);
        ui.label(muted(about));
        if ui.add(theme::primary_button(if self.fdb.results.contains_key(key) { "Again" } else { "Go" })).clicked() {
            acts.push(Act::Call(key, tool, json!({}), false));
        }
        self.result_card(ui, key, acts);
    }

    fn fdb_platforms(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        heading(ui, "Big platforms");
        ui.label(muted("Social media, shops and big tech, with each company's own privacy, data-download and account-deletion pages. They're never written to unless you choose one; that letter leaves your account alone."));
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.fdb.apps_text).hint_text("company (optional)").desired_width(220.0));
            if ui.button("Show").clicked() {
                acts.push(Act::Call("apps", "fdb_apps", json!({"text": self.fdb.apps_text.trim()}), false));
            }
            if !self.fdb.apps_text.trim().is_empty() && ui.button("Write them a letter").clicked() {
                acts.push(Act::Call("letters", "fdb_write_letters", json!({"limit": "1", "match": self.fdb.apps_text.trim()}), false));
            }
        });
        self.result_card(ui, "apps", acts);
        self.result_card(ui, "letters", acts);
    }

    fn fdb_personas(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        heading(ui, "Personas");
        ui.label(
            "Deleting is one half; the other is feeding trackers garbage. A browser on your computer quietly reads a made-up person's \
             favourite sites for a few minutes, in its own separate profile, so trackers file your connection under the wrong hobbies.",
        );
        ui.label(muted("It never clicks, types, signs in or downloads. It needs Brave, Chrome, Edge or Chromium. Ads may start to follow the persona, so pick a harmless one."));
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.fdb.persona_name).hint_text("persona, e.g. tractor").desired_width(200.0));
                ui.add(egui::DragValue::new(&mut self.fdb.persona_minutes).range(1..=60).suffix(" min"));
                if ui.add(theme::primary_button("Wear it now")).clicked() {
                    let m = self.fdb.persona_minutes.to_string();
                    acts.push(Act::Persona(vec!["run".into(), self.fdb.persona_name.trim().into(), "--minutes".into(), m], true));
                }
                for (label, a) in [("List", "list"), ("History", "status"), ("Show", "show"), ("Template", "template"), ("Remove", "remove")] {
                    if ui.button(label).clicked() {
                        let mut v = vec![a.to_string()];
                        if matches!(a, "show" | "remove") {
                            v.push(self.fdb.persona_name.trim().into());
                        }
                        acts.push(Act::Persona(v, false));
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label(muted("Your own"));
                ui.add(egui::TextEdit::singleline(&mut self.fdb.persona_file).hint_text("/path/to/persona.json (from Template)").desired_width(300.0));
                if ui.button("Add it").clicked() {
                    acts.push(Act::Persona(vec!["add".into(), self.fdb.persona_file.trim().into()], false));
                }
            });
        });
        self.result_card(ui, "persona_run", acts);
        self.result_card(ui, "personas", acts);
    }
}
