//! "Get started": first how anonymous the person wants to be (see `silence_core::level`) and the
//! settings that go with it, then a step-by-step guide to the tools Silence needs (vault, email aliases, VPN,
//! browsers + extension, optionally mail). Two ways to read it: "I'm new to this" explains each
//! thing and recommends one choice; "I know my way around" shows every option in a few words.
//! Every choice is saved to the config file for the person, so nobody has to edit it by hand.

use crate::app::{After, App, KeyClick, NoticeLevel, Tab};
use crate::theme::{self, card, heading, muted, pill, section, ACCENT, BAD, BORDER, CARD_HI, GOOD, MUTED, WARN};
use eframe::egui::{self, Align, CornerRadius, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Ui};
use silence_core::config::{set_default_value, set_section_value, set_section_values, set_values, toml_str};
use silence_core::level::{self, Change, Level, Todo, LEVELS};
use silence_core::tools::Category;
use silence_core::vault::VaultState;
use silence_core::vpn::VpnStatus;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Level,
    Vault,
    Aliases,
    Vpn,
    Browsers,
    Mail,
    Done,
}

pub const STEPS: [Step; 7] = [Step::Level, Step::Vault, Step::Aliases, Step::Vpn, Step::Browsers, Step::Mail, Step::Done];

impl Step {
    fn title(self) -> &'static str {
        match self {
            Step::Level => "Anonymity level",
            Step::Vault => "Password vault",
            Step::Aliases => "Email aliases",
            Step::Vpn => "VPN",
            Step::Browsers => "Browsers & extension",
            Step::Mail => "Mail (optional)",
            Step::Done => "All set",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Done,
    Todo,
    Optional,
    Checking,
}

/// What the guide is in the middle of (kept while the person moves between steps).
pub struct GuideState {
    pub step: usize,
    /// The level being looked at on the first page (`None`: the saved one, or the middle one).
    pub level: Option<Level>,
    pub vault_choice: String,
    pub kdbx_path: String,
    pub alias_choice: String,
    pub domain_input: String,
    pub vpn_kind: String,
    pub vpn_name: String,
    pub nm_list: Option<Vec<String>>,
    pub nm_pick: String,
    pub wg_interface: String,
    pub wg_elevate: String,
    pub cmd_connect: String,
    pub cmd_disconnect: String,
    pub cmd_status: String,
    pub cmd_match: String,
}

impl Default for GuideState {
    fn default() -> Self {
        Self {
            step: 0,
            level: None,
            vault_choice: "local".into(),
            kdbx_path: "~/Passwords/silence.kdbx".into(),
            alias_choice: "addy".into(),
            domain_input: String::new(),
            vpn_kind: "mullvad".into(),
            vpn_name: String::new(),
            nm_list: None,
            nm_pick: String::new(),
            wg_interface: "wg0".into(),
            wg_elevate: "sudo".into(),
            cmd_connect: String::new(),
            cmd_disconnect: String::new(),
            cmd_status: String::new(),
            cmd_match: "Connected".into(),
        }
    }
}

enum Act {
    Go(usize),
    Explain(bool),
    LookAt(Level),
    UseLevel,
    KeepSettings,
    OpenBrokers,
    VaultDialog,
    SaveVault,
    InstallTool(String, usize),
    SaveAlias,
    OpenUrl(String),
    SaveVpn,
    TestVpn,
    RefreshNm,
    ConnectBrowsers,
    Copy(String),
    OpenMail,
    RunChecks,
    AlwaysVpn(bool),
    Finish(bool),
    Key(String, KeyClick),
    LookUpKey(String),
}

fn slug(s: &str) -> String {
    let s: String = s
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let s = s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    if s.is_empty() {
        "my-vpn".into()
    } else {
        s
    }
}

fn beginner_box(ui: &mut Ui, text: &str) {
    egui::Frame::new()
        .fill(ACCENT.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.4)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).size(13.5));
        });
}

fn numbered(ui: &mut Ui, n: usize, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), Sense::hover());
        ui.painter().circle_filled(rect.center(), 11.0, CARD_HI);
        ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, n.to_string(), egui::FontId::proportional(12.0), theme::TEXT);
        ui.vertical(|ui| add(ui));
    });
    ui.add_space(4.0);
}

impl App {
    fn status_of(&self, step: Step) -> Status {
        let section_ready = |c: Category| self.tools.as_ref().and_then(|t| t.iter().find(|s| s.category == c)).map(|s| s.ready);
        match step {
            Step::Level if self.b.cfg.gui.anonymity.is_empty() => Status::Todo,
            Step::Level => Status::Done,
            Step::Done => Status::Optional,
            Step::Vault => match self.vault_states.get(&self.b.cfg.defaults.vault) {
                Some(VaultState::Unlocked) | Some(VaultState::Locked) => Status::Done,
                Some(_) => Status::Todo,
                None => Status::Checking,
            },
            Step::Aliases => match section_ready(Category::Anonymizer) {
                Some(true) => Status::Done,
                Some(false) => Status::Todo,
                None => Status::Checking,
            },
            Step::Vpn => match section_ready(Category::Vpn) {
                Some(true) => Status::Done,
                Some(false) if self.chosen_level().is_some_and(|l| !l.wants_vpn()) => Status::Optional,
                Some(false) => Status::Todo,
                None => Status::Checking,
            },
            Step::Browsers => {
                if !self.b.profiles.browsers.is_empty() && silence_core::extension::is_connected() {
                    Status::Done
                } else {
                    Status::Todo
                }
            }
            Step::Mail => {
                if self.mail_cfg.is_set_up() {
                    Status::Done
                } else {
                    Status::Optional
                }
            }
        }
    }

    /// The whole "Get started" tab.
    pub fn guide_tab(&mut self, ctx: &egui::Context) {
        if self.tools.is_none() {
            self.tools = Some(Vec::new());
            self.refresh_tools();
        }
        let mut acts: Vec<Act> = Vec::new();
        let current = self.guide.step.min(STEPS.len() - 1);

        egui::SidePanel::left("guide_steps")
            .resizable(false)
            .exact_width(250.0)
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(Margin::same(14)).stroke(Stroke::new(1.0_f32, BORDER)))
            .show(ctx, |ui| {
                ui.label(RichText::new("Get started").size(18.0).strong());
                ui.label(muted("About 10 minutes. Skip anything and come back any time."));
                ui.add_space(10.0);
                for (n, step) in STEPS.iter().enumerate() {
                    let st = self.status_of(*step);
                    let selected = n == current;
                    let resp = egui::Frame::new()
                        .fill(if selected { CARD_HI } else { egui::Color32::TRANSPARENT })
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (rect, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), Sense::hover());
                                let c = rect.center();
                                match st {
                                    Status::Done => {
                                        ui.painter().circle_filled(c, 7.0, GOOD);
                                        let s = Stroke::new(2.0_f32, theme::PANEL);
                                        ui.painter().line_segment([c + egui::vec2(-3.5, 0.0), c + egui::vec2(-1.0, 2.5)], s);
                                        ui.painter().line_segment([c + egui::vec2(-1.0, 2.5), c + egui::vec2(3.5, -2.5)], s);
                                    }
                                    Status::Todo => {
                                        ui.painter().circle_filled(c, 5.0, WARN);
                                    }
                                    Status::Optional | Status::Checking => {
                                        ui.painter().circle_stroke(c, 5.5, Stroke::new(1.5_f32, MUTED));
                                    }
                                }
                                ui.label(RichText::new(step.title()).color(if selected { theme::TEXT } else { MUTED }).strong());
                            });
                        })
                        .response
                        .interact(Sense::click());
                    if resp.clicked() {
                        acts.push(Act::Go(n));
                    }
                }
                ui.add_space(14.0);
                section(ui, "How should I explain things?");
                for (exp, label, hint) in [
                    (false, "I'm new to this", "Plain explanations, one recommended choice"),
                    (true, "I know my way around", "Every option, in a few words"),
                ] {
                    let on = self.experienced == exp;
                    let resp = egui::Frame::new()
                        .fill(if on { ACCENT.gamma_multiply(0.25) } else { egui::Color32::TRANSPARENT })
                        .stroke(Stroke::new(1.0_f32, if on { ACCENT } else { BORDER }))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(label).strong());
                            ui.label(muted(hint).size(11.5));
                        })
                        .response
                        .interact(Sense::click());
                    if resp.clicked() {
                        acts.push(Act::Explain(exp));
                    }
                    ui.add_space(4.0);
                }
            });

        if STEPS[current] == Step::Level {
            // Always in view: the page is longer than most windows.
            let frame = egui::Frame::new().fill(theme::PANEL).inner_margin(Margin::symmetric(8, 10)).stroke(Stroke::new(1.0_f32, BORDER));
            egui::TopBottomPanel::bottom("guide_level").frame(frame).show(ctx, |ui| {
                ui.set_max_width(900.0);
                ui.horizontal(|ui| {
                    let level = self.looked_at_level();
                    if ui.add_sized([210.0, 32.0], theme::primary_button(&format!("Use the {} settings", level.name()))).clicked() {
                        acts.push(Act::UseLevel);
                    }
                    if ui.button("Keep my current settings").clicked() {
                        acts.push(Act::KeepSettings);
                    }
                });
            });
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.set_max_width(900.0);
                ui.add_space(4.0);
                let step = STEPS[current];
                ui.horizontal(|ui| {
                    ui.label(muted(format!("Step {} of {}", current + 1, STEPS.len())));
                    match self.status_of(step) {
                        Status::Done => pill(ui, "done", GOOD),
                        Status::Todo => pill(ui, "to do", WARN),
                        _ => {}
                    }
                });
                heading(ui, if step == Step::Level { "How anonymous do you want to be?" } else { step.title() });
                ui.add_space(4.0);
                match step {
                    Step::Level => self.g_level(ui, &mut acts),
                    Step::Vault => self.g_vault(ui, &mut acts),
                    Step::Aliases => self.g_aliases(ui, &mut acts),
                    Step::Vpn => self.g_vpn(ui, &mut acts),
                    Step::Browsers => self.g_browsers(ui, &mut acts),
                    Step::Mail => self.g_mail(ui, &mut acts),
                    Step::Done => self.g_done(ui, &mut acts),
                }
                if let Some((t, ok)) = &self.tool_result {
                    ui.add_space(4.0);
                    ui.label(RichText::new(t).color(if *ok { GOOD } else { BAD }));
                }
                ui.add_space(14.0);
                if step == Step::Level {
                    return;
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if current > 0 && ui.button("Back").clicked() {
                        acts.push(Act::Go(current - 1));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if current + 1 < STEPS.len() {
                            let done = self.status_of(step) == Status::Done;
                            if ui.add_sized([120.0, 32.0], theme::primary_button("Next")).clicked() {
                                acts.push(Act::Go(current + 1));
                            }
                            if !done && ui.button("Skip for now").clicked() {
                                acts.push(Act::Go(current + 1));
                            }
                        } else if ui.add_sized([200.0, 32.0], theme::primary_button("Make my first identity")).clicked() {
                            acts.push(Act::Finish(true));
                        }
                    });
                });
            });
        });

        for a in acts {
            self.guide_apply(ctx, a);
        }
    }

    fn guide_apply(&mut self, ctx: &egui::Context, a: Act) {
        match a {
            Act::Go(n) => {
                self.guide.step = n.min(STEPS.len() - 1);
                self.tool_result = None;
                if STEPS[self.guide.step] == Step::Vpn && self.guide.nm_list.is_none() {
                    self.guide.nm_list = Some(silence_core::vpn::nm_vpn_connections());
                }
            }
            Act::Explain(exp) => {
                self.experienced = exp;
                self.guide_save(|p| set_section_value(p, "gui", "experience", &toml_str(if exp { "experienced" } else { "beginner" })), None);
            }
            Act::LookAt(l) => self.guide.level = Some(l),
            Act::UseLevel => self.use_level(),
            Act::KeepSettings => {
                self.guide_save(|p| set_section_value(p, "gui", "anonymity", &toml_str(level::CUSTOM)), None);
                self.after_level();
            }
            Act::OpenBrokers => self.fdb.open = true,
            Act::VaultDialog => {
                let v = self.b.cfg.defaults.vault.clone();
                self.open_unlock(v, After::Nothing);
            }
            Act::SaveVault => {
                let choice = self.guide.vault_choice.clone();
                let kdbx = self.guide.kdbx_path.clone();
                self.guide_save(
                    move |p| {
                        if choice == "keepassxc" {
                            set_section_value(p, "vault.keepassxc", "database", &toml_str(&kdbx))?;
                        }
                        set_default_value(p, "vault", &toml_str(&choice))
                    },
                    Some("Vault choice saved."),
                );
            }
            Act::InstallTool(k, m) => self.install_tool(&k, m),
            Act::SaveAlias => {
                let choice = self.guide.alias_choice.clone();
                let choice_is_domain = choice == "domain";
                let domain = self.guide.domain_input.trim().to_string();
                if choice == "domain" && domain.is_empty() {
                    self.say("Type your domain first.", NoticeLevel::Warn);
                    return;
                }
                if choice != "domain" && !self.token_input.trim().is_empty() {
                    self.token_provider = choice.clone();
                    self.save_token();
                }
                self.guide_save(
                    move |p| {
                        if choice == "domain" {
                            set_section_value(p, "alias.domain", "domain", &toml_str(&domain))?;
                        }
                        set_default_value(p, "alias_provider", &toml_str(&choice))
                    },
                    // The key's own message (saved / accepted) shows by the box and in the status bar.
                    if choice_is_domain { Some("Your own domain is set up for aliases.") } else { None },
                );
            }
            Act::OpenUrl(u) => {
                if let Err(e) = silence_core::mail::open_url(&u) {
                    self.say(e.to_string(), NoticeLevel::Bad);
                }
            }
            Act::SaveVpn => self.guide_save_vpn(),
            Act::TestVpn => self.vpn_connect(),
            Act::RefreshNm => self.guide.nm_list = Some(silence_core::vpn::nm_vpn_connections()),
            Act::ConnectBrowsers => self.connect_browsers(),
            Act::Copy(t) => {
                ctx.copy_text(t);
                self.say("Copied.", NoticeLevel::Good);
            }
            Act::OpenMail => self.tab = Tab::Mail,
            Act::RunChecks => self.run_doctor(),
            Act::AlwaysVpn(on) => self.set_always_vpn(on),
            Act::Key(account, k) => self.key_click(&account, k),
            Act::LookUpKey(account) => self.look_up_key(&account),
            Act::Finish(new_identity) => {
                self.guide_save(|p| set_section_value(p, "gui", "guide_done", "true"), None);
                self.tab = Tab::Identities;
                if new_identity {
                    self.open_new_form();
                }
            }
        }
    }

    /// Writes to the config file, then reloads it. Demo mode saves nothing.
    fn guide_save(&mut self, write: impl FnOnce(&std::path::Path) -> silence_core::Result<()>, done: Option<&str>) {
        if self.b.demo {
            if let Some(d) = done {
                self.say(format!("Demo: {d} (nothing is saved in demo mode)"), NoticeLevel::Info);
            }
            return;
        }
        let Some(p) = self.paths.clone() else { return };
        match write(&p.config_file) {
            Ok(()) => {
                self.reload_config();
                if let Some(d) = done {
                    self.say(d.to_string(), NoticeLevel::Good);
                }
            }
            Err(e) => self.say(format!("Couldn't save: {e}"), NoticeLevel::Bad),
        }
    }

    fn guide_save_vpn(&mut self) {
        let g = &self.guide;
        let (name, pairs): (String, Vec<(&str, String)>) = match g.vpn_kind.as_str() {
            "mullvad" => (
                "mullvad".into(),
                vec![
                    ("type", toml_str("command")),
                    ("connect", toml_str("mullvad connect --wait")),
                    ("disconnect", toml_str("mullvad disconnect --wait")),
                    ("status", toml_str("mullvad status")),
                    ("connected_match", toml_str("Connected")),
                ],
            ),
            "nm" => {
                if g.nm_pick.trim().is_empty() {
                    self.say("Pick (or type) the VPN connection's name first.", NoticeLevel::Warn);
                    return;
                }
                (slug(&g.nm_pick), vec![("type", toml_str("networkmanager")), ("connection", toml_str(g.nm_pick.trim()))])
            }
            "wireguard" => {
                if g.wg_interface.trim().is_empty() {
                    self.say("Type the WireGuard interface name (e.g. wg0).", NoticeLevel::Warn);
                    return;
                }
                (
                    slug(&format!("wg-{}", g.wg_interface)),
                    vec![("type", toml_str("wireguard")), ("interface", toml_str(g.wg_interface.trim())), ("elevate", toml_str(&g.wg_elevate))],
                )
            }
            _ => {
                if g.cmd_connect.trim().is_empty() || g.cmd_disconnect.trim().is_empty() || g.cmd_status.trim().is_empty() || g.cmd_match.trim().is_empty() {
                    self.say("Fill in all four: connect, disconnect, status and the \"connected\" text.", NoticeLevel::Warn);
                    return;
                }
                (
                    slug(if g.vpn_name.trim().is_empty() { "my-vpn" } else { &g.vpn_name }),
                    vec![
                        ("type", toml_str("command")),
                        ("connect", toml_str(g.cmd_connect.trim())),
                        ("disconnect", toml_str(g.cmd_disconnect.trim())),
                        ("status", toml_str(g.cmd_status.trim())),
                        ("connected_match", toml_str(g.cmd_match.trim())),
                    ],
                )
            }
        };
        let section = format!("vpn.{name}");
        let n2 = name.clone();
        self.guide_save(
            move |p| {
                set_section_values(p, &section, &pairs)?;
                set_default_value(p, "vpn", &toml_str(&n2))
            },
            Some(&format!("VPN \"{name}\" plugged in. Test it with \"Connect & check my IP\".")),
        );
        if !self.b.demo {
            self.vpn_choice = Some(name);
            self.refresh_vpn();
        }
    }

    /// Install buttons for one tool, from the tools list.
    fn g_tool(&self, ui: &mut Ui, key: &str, acts: &mut Vec<Act>) {
        let Some(st) = self.tools.as_ref().and_then(|t| t.iter().flat_map(|s| s.tools.iter()).find(|t| t.tool.key == key).cloned()) else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(muted("Looking for it…"));
            });
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(st.tool.name).strong());
            match &st.found {
                Some(w) => {
                    pill(ui, "installed", GOOD);
                    ui.label(muted(w).size(11.5));
                }
                None => {
                    pill(ui, "not installed", MUTED);
                    if self.tools_busy.as_deref() == Some(st.tool.key) {
                        ui.spinner();
                        ui.label(muted("Installing…"));
                    } else {
                        let mut any = false;
                        for (i, m) in st.tool.methods.iter().enumerate() {
                            if m.available() {
                                any = true;
                                if ui.add_enabled(self.tools_busy.is_none(), egui::Button::new(m.label())).clicked() {
                                    acts.push(Act::InstallTool(st.tool.key.to_string(), i));
                                }
                            }
                        }
                        if !any && ui.link("Project page").clicked() {
                            acts.push(Act::OpenUrl(st.tool.project.to_string()));
                        }
                    }
                }
            }
        });
        if self.experienced {
            ui.label(muted(st.tool.purpose).size(12.0));
        }
    }

    // ------------------------------------------------------------ steps

    fn chosen_level(&self) -> Option<Level> {
        Level::from_key(&self.b.cfg.gui.anonymity)
    }

    fn looked_at_level(&self) -> Level {
        self.guide.level.or(self.chosen_level()).unwrap_or(Level::Separate)
    }

    /// Puts the settings of the level being looked at in place.
    pub fn use_level(&mut self) {
        let level = self.looked_at_level();
        let mut values: Vec<(String, &str, String)> =
            self.level_changes(level).into_iter().filter(Change::needed).map(|c| (c.section, c.key, c.value)).collect();
        values.push(("gui".into(), "anonymity", toml_str(level.key())));
        self.guide_save(move |p| set_values(p, &values), Some(&format!("{} settings are in place.", level.name())));
        self.after_level();
    }

    fn level_changes(&self, level: Level) -> Vec<Change> {
        let installed: Vec<(String, String)> = self.b.profiles.browsers.iter().map(|b| (b.key.clone(), b.name.clone())).collect();
        level.changes(&self.b.cfg, &installed, self.b.profiles.default_key())
    }

    /// On to the first thing that isn't set up yet.
    fn after_level(&mut self) {
        let next = STEPS.iter().skip(1).position(|s| matches!(self.status_of(*s), Status::Todo | Status::Checking));
        self.guide.step = next.map_or(STEPS.len() - 1, |n| n + 1);
        self.tool_result = None;
    }

    fn g_level(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        ui.label(muted("Silence gives every site its own email address and password. Hiding more takes more effort, so pick what fits you. You can change it any time."));
        ui.add_space(8.0);
        let level = self.looked_at_level();
        let saved = self.chosen_level();
        ui.columns(LEVELS.len(), |cols| {
            for (ui, l) in cols.iter_mut().zip(LEVELS) {
                let on = l == level;
                let resp = egui::Frame::new()
                    .fill(if on { ACCENT.gamma_multiply(0.18) } else { theme::CARD })
                    .stroke(Stroke::new(if on { 2.0_f32 } else { 1.0 }, if on { ACCENT } else { BORDER }))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.set_min_height(150.0);
                        ui.label(RichText::new(l.name()).size(17.0).strong());
                        ui.horizontal(|ui| {
                            pill(ui, l.effort(), [GOOD, WARN, BAD][LEVELS.iter().position(|x| *x == l).unwrap_or(0)]);
                            if saved == Some(l) {
                                pill(ui, "in use", ACCENT);
                            }
                        });
                        // Columns stretch text to both edges; this doesn't.
                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                            ui.label(l.goal());
                            ui.label(muted(l.cost()).size(12.0));
                        });
                    })
                    .response
                    .interact(Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if resp.clicked() {
                    acts.push(Act::LookAt(l));
                }
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            ui.columns(2, |cols| {
                for (ui, (title, lines, color)) in cols.iter_mut().zip([("Hidden", level.hides(), GOOD), ("Still visible", level.shows(), WARN)]) {
                    section(ui, title);
                    for line in lines {
                        ui.horizontal_top(|ui| {
                            theme::dot(ui, color);
                            ui.add(egui::Label::new(*line).wrap());
                        });
                    }
                }
            });
        });
        ui.add_space(8.0);
        let changes = self.level_changes(level);
        card(ui, |ui| {
            section(ui, "Recommended settings");
            let n = changes.iter().filter(|c| c.needed()).count();
            ui.label(muted(match n {
                0 => "You already have all of these.".to_string(),
                1 => "1 setting changes when you press the button.".to_string(),
                n => format!("{n} settings change when you press the button."),
            }));
            for c in &changes {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&c.label).strong());
                    pill(ui, &c.then, if c.needed() { ACCENT } else { GOOD });
                    if c.needed() {
                        ui.label(muted(format!("now: {}", c.now)));
                    }
                });
                ui.add(egui::Label::new(muted(c.why).size(12.0)).wrap());
                ui.add_space(3.0);
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "What you do yourself");
            let (steps, habits): (Vec<_>, Vec<_>) = level.todos().into_iter().partition(|t| t.0 != Todo::Habit);
            for (todo, text) in steps {
                let step = match todo {
                    Todo::Vault => Some(Step::Vault),
                    Todo::Aliases => Some(Step::Aliases),
                    Todo::Vpn => Some(Step::Vpn),
                    Todo::Browsers => Some(Step::Browsers),
                    Todo::Brokers | Todo::Habit => None,
                };
                ui.horizontal_wrapped(|ui| {
                    if let Some(step) = step {
                        let (t, c) = match self.status_of(step) {
                            Status::Done => ("done", GOOD),
                            Status::Todo | Status::Optional => ("to do", WARN),
                            Status::Checking => ("checking…", MUTED),
                        };
                        pill(ui, t, c);
                    } else {
                        pill(ui, "to do", WARN);
                    }
                    ui.label(text);
                    if ui.small_button(if step.is_some() { "Show me" } else { "Open" }).clicked() {
                        acts.push(match step.and_then(|s| STEPS.iter().position(|x| *x == s)) {
                            Some(n) => Act::Go(n),
                            None => Act::OpenBrokers,
                        });
                    }
                });
            }
            if !habits.is_empty() {
                ui.add_space(6.0);
                section(ui, "Habits that matter");
                for (_, text) in habits {
                    ui.horizontal_top(|ui| {
                        theme::dot(ui, MUTED);
                        ui.add(egui::Label::new(text).wrap());
                    });
                }
            }
        });
        if self.experienced {
            if let Some(p) = &self.paths {
                ui.label(muted(format!("Saved in {}", p.config_file.display())).size(12.0));
            }
        }
    }

    fn g_vault(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        let state = self.vault_states.get(&self.b.cfg.defaults.vault).cloned();
        let current = self.b.cfg.defaults.vault.clone();
        if !self.experienced {
            beginner_box(
                ui,
                "A password vault remembers a different strong password for every site, so you never reuse one. \
                 Silence has one built in: an encrypted file that never leaves this computer. You only remember one \
                 \"master password\" that unlocks it.",
            );
            ui.add_space(6.0);
            numbered(ui, 1, |ui| {
                ui.label("Think of a master password: a long sentence you'll remember works well (e.g. four or five random words).");
            });
            numbered(ui, 2, |ui| {
                ui.label(RichText::new("Write it down and keep it somewhere safe. If you forget it, nobody can recover your logins — not even Silence.").color(WARN));
            });
            numbered(ui, 3, |ui| match state {
                Some(VaultState::NeedsSetup) => {
                    if ui.add(theme::primary_button("Create my vault")).clicked() {
                        acts.push(Act::VaultDialog);
                    }
                }
                Some(VaultState::Locked) => {
                    ui.label(RichText::new("✔ Your vault exists.").color(GOOD));
                    if ui.button("Unlock it").clicked() {
                        acts.push(Act::VaultDialog);
                    }
                }
                Some(VaultState::Unlocked) => {
                    ui.label(RichText::new("✔ Your vault is ready and unlocked.").color(GOOD));
                }
                Some(_) => {
                    ui.label(RichText::new(format!("Your settings use {current}, which isn't ready. Switch to \"I know my way around\" to change it.")).color(WARN));
                }
                None => {
                    ui.spinner();
                }
            });
            ui.label(muted("Already use Bitwarden or KeePassXC? Choose \"I know my way around\" on the left to use it instead."));
            return;
        }
        ui.label("Where logins are saved. The built-in vault needs nothing else; the others drive their own command-line tools (master passwords go via env/stdin, never argv).");
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            for (k, l) in [("local", "Built-in (this computer)"), ("bitwarden", "Bitwarden / Vaultwarden"), ("keepassxc", "KeePassXC")] {
                ui.selectable_value(&mut self.guide.vault_choice, k.to_string(), l);
            }
        });
        match self.guide.vault_choice.as_str() {
            "bitwarden" => {
                self.g_tool(ui, "bitwarden-cli", acts);
                ui.label(muted("Then once in a terminal: `bw login` (Vaultwarden: `bw config server https://your.server` first). Silence unlocks it when needed."));
            }
            "keepassxc" => {
                self.g_tool(ui, "keepassxc", acts);
                ui.horizontal(|ui| {
                    ui.label(muted("Database"));
                    ui.add(egui::TextEdit::singleline(&mut self.guide.kdbx_path).desired_width(320.0));
                });
                ui.label(muted("Create the .kdbx in KeePassXC first. Flatpak install: set cli_path = \"flatpak run --command=keepassxc-cli org.keepassxc.KeePassXC\"."));
            }
            _ => {}
        }
        ui.horizontal(|ui| {
            if ui.add(theme::primary_button("Use this vault")).clicked() {
                acts.push(Act::SaveVault);
            }
            ui.label(muted(format!("now: {current} — {}", match &state {
                Some(VaultState::Unlocked) => "unlocked",
                Some(VaultState::Locked) => "locked",
                Some(VaultState::NeedsSetup) => "not created yet",
                Some(VaultState::LoggedOut) => "not logged in",
                Some(VaultState::Missing) => "tool missing",
                None => "checking",
            })));
            if matches!(state, Some(VaultState::NeedsSetup) | Some(VaultState::Locked)) && ui.button(if state == Some(VaultState::NeedsSetup) { "Create…" } else { "Unlock…" }).clicked() {
                acts.push(Act::VaultDialog);
            }
        });
    }

    fn g_aliases(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        let account = if self.experienced { self.guide.alias_choice.clone() } else { "addy".to_string() };
        if account != "domain" && !self.key_info.get(&account).is_some_and(|i| i.looked) {
            acts.push(Act::LookUpKey(account.clone()));
        }
        if !self.experienced {
            beginner_box(
                ui,
                "An email alias is an extra address that forwards to your real inbox — like shop-x7k2@anonaddy.me. Each site gets its \
                 own, so sites can't match you up, and if one starts sending spam you just switch that alias off. \
                 We recommend addy.io: open source, has a free plan, and you can delete aliases any time.",
            );
            ui.add_space(6.0);
            self.guide.alias_choice = "addy".into();
            numbered(ui, 1, |ui| {
                ui.label("Make a free addy.io account (it asks for your real email, where aliases will forward to).");
                if ui.button("Open addy.io sign-up").clicked() {
                    acts.push(Act::OpenUrl("https://app.addy.io/register".into()));
                }
            });
            numbered(ui, 2, |ui| {
                ui.label("In addy.io, open Settings > API, create a new API token (call it \"Silence\") and copy it.");
                if ui.button("Open addy.io API settings").clicked() {
                    acts.push(Act::OpenUrl("https://app.addy.io/settings/api".into()));
                }
            });
            numbered(ui, 3, |ui| {
                ui.label("Paste the token here and press Save. Silence keeps it locked away (in your computer's keyring, or in your encrypted Silence vault) and checks it with addy.io.");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.token_input).password(true).hint_text("addy.io API token").desired_width(320.0));
                    if ui.add_enabled(!self.token_input.trim().is_empty() && self.key_busy.is_none(), theme::primary_button("Save")).clicked() {
                        acts.push(Act::SaveAlias);
                    }
                });
                if let Some(k) = self.key_panel(ui, "addy") {
                    acts.push(Act::Key("addy".into(), k));
                }
                if self.key_info.get("addy").is_some_and(|i| i.check.as_ref().is_some_and(|c| c.1)) {
                    ui.label(RichText::new("All done here: press Next.").strong());
                }
            });
            return;
        }
        ui.label("Where aliases come from. Tokens go to the OS keyring (service \"silence\").");
        ui.horizontal(|ui| {
            for (k, l) in [("addy", "addy.io"), ("simplelogin", "SimpleLogin"), ("domain", "Own catch-all domain")] {
                ui.selectable_value(&mut self.guide.alias_choice, k.to_string(), l);
            }
        });
        match self.guide.alias_choice.as_str() {
            "domain" => {
                ui.label(muted("Aliases are generated locally as word.word123@your.domain; your mail host must forward every address (catch-all). No API calls."));
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.guide.domain_input).hint_text("mail.example.org").desired_width(260.0));
                    if ui.add(theme::primary_button("Use this domain")).clicked() {
                        acts.push(Act::SaveAlias);
                    }
                });
            }
            k => {
                let (api, note) = if k == "addy" {
                    ("https://app.addy.io/settings/api", "Self-hosted: set [alias.addy] base_url and domain in the config.")
                } else {
                    ("https://app.simplelogin.io/dashboard/api_key", "Self-hosted: set [alias.simplelogin] base_url in the config.")
                };
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.token_input).password(true).hint_text("API token / key").desired_width(300.0));
                    if ui.add(theme::primary_button("Save & use")).clicked() {
                        acts.push(Act::SaveAlias);
                    }
                    if ui.link("Get a token").clicked() {
                        acts.push(Act::OpenUrl(api.into()));
                    }
                });
                if let Some(c) = self.key_panel(ui, k) {
                    acts.push(Act::Key(k.to_string(), c));
                }
                ui.label(muted(note));
            }
        }
        ui.label(muted(format!("now: {}", self.b.cfg.defaults.alias_provider)));
    }

    fn g_vpn(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        if !self.experienced {
            beginner_box(
                ui,
                "Every website sees your internet (IP) address, which can reveal roughly where you live and link your visits together. \
                 A VPN sends your traffic through another server first, so sites see that server's address instead. \
                 Silence checks that your address really changed before it fills anything in — if it didn't, it stops.",
            );
            ui.add_space(6.0);
            ui.label(RichText::new("Which describes you?").strong());
        } else {
            ui.label("Plug a VPN into Silence's slot: any CLI, wg-quick, or a NetworkManager profile. Saved as [vpn.<name>] and made the default.");
        }
        ui.horizontal_wrapped(|ui| {
            let options: &[(&str, &str)] = if self.experienced {
                &[("mullvad", "Mullvad CLI"), ("nm", "NetworkManager profile"), ("wireguard", "wg-quick"), ("command", "Custom commands")]
            } else {
                &[("mullvad", "I use (or want) Mullvad VPN"), ("nm", "My VPN is in my network settings"), ("none", "I don't have a VPN yet")]
            };
            for (k, l) in options {
                ui.selectable_value(&mut self.guide.vpn_kind, k.to_string(), *l);
            }
        });
        ui.add_space(4.0);
        card(ui, |ui| match self.guide.vpn_kind.as_str() {
            "mullvad" => {
                if !self.experienced {
                    ui.label("Mullvad is an open-source VPN that needs no email or name to sign up (about €5 a month). Install the app, sign in with your account number, then plug it in here.");
                }
                self.g_tool(ui, "mullvad", acts);
                if ui.add(theme::primary_button("Plug Mullvad into Silence")).clicked() {
                    acts.push(Act::SaveVpn);
                }
            }
            "nm" => {
                if !self.experienced {
                    ui.label("Proton VPN, OpenVPN files and WireGuard files you've added in your computer's network settings show up here. (For Proton VPN, download a WireGuard or OpenVPN file from your Proton account and import it in the network settings.)");
                }
                let list = self.guide.nm_list.clone().unwrap_or_default();
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("nmpick")
                        .selected_text(if self.guide.nm_pick.is_empty() { "Choose a connection" } else { &self.guide.nm_pick })
                        .width(260.0)
                        .show_ui(ui, |ui| {
                            if list.is_empty() {
                                ui.label(muted("No VPN connections found in the network settings."));
                            }
                            for n in &list {
                                ui.selectable_value(&mut self.guide.nm_pick, n.clone(), n);
                            }
                        });
                    if ui.small_button("⟳").on_hover_text("Look again").clicked() {
                        acts.push(Act::RefreshNm);
                    }
                    if self.experienced {
                        ui.add(egui::TextEdit::singleline(&mut self.guide.nm_pick).hint_text("or type its name").desired_width(180.0));
                    }
                });
                if ui.add(theme::primary_button("Use this connection")).clicked() {
                    acts.push(Act::SaveVpn);
                }
            }
            "wireguard" => {
                self.g_tool(ui, "wireguard-tools", acts);
                ui.horizontal(|ui| {
                    ui.label(muted("Interface / config"));
                    ui.add(egui::TextEdit::singleline(&mut self.guide.wg_interface).desired_width(120.0));
                    ui.label(muted("Root via"));
                    for e in ["sudo", "pkexec", "none"] {
                        ui.selectable_value(&mut self.guide.wg_elevate, e.to_string(), e);
                    }
                });
                ui.label(muted("Allow exactly `wg-quick up/down <iface>` in sudoers (NOPASSWD) or a polkit rule — see config.example.toml."));
                if ui.add(theme::primary_button("Save")).clicked() {
                    acts.push(Act::SaveVpn);
                }
            }
            "command" => {
                egui::Grid::new("vpncmd").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                    for (label, field, hint) in [
                        ("Name", &mut self.guide.vpn_name, "my-vpn"),
                        ("Connect", &mut self.guide.cmd_connect, "myvpn connect {location}"),
                        ("Disconnect", &mut self.guide.cmd_disconnect, "myvpn disconnect"),
                        ("Status", &mut self.guide.cmd_status, "myvpn status"),
                        ("\"Connected\" text", &mut self.guide.cmd_match, "Connected"),
                    ] {
                        ui.label(muted(label));
                        ui.add(egui::TextEdit::singleline(field).hint_text(hint).desired_width(340.0));
                        ui.end_row();
                    }
                });
                ui.label(muted("Split like a shell (quotes work) but never run through one. {location} is replaced or dropped."));
                if ui.add(theme::primary_button("Save")).clicked() {
                    acts.push(Act::SaveVpn);
                }
            }
            _ => {
                ui.label("Pick one of these open-source VPNs, install it, make an account in its app, then come back and choose \"I use Mullvad\" or \"My VPN is in my network settings\".");
                self.g_tool(ui, "mullvad", acts);
                self.g_tool(ui, "protonvpn", acts);
                ui.label(muted("Proton VPN has a free plan. Mullvad doesn't ask for an email at all."));
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let (text, color) = match &self.vpn_status {
                Some(Ok(VpnStatus::Connected { server })) => (format!("Connected{}", server.as_ref().map(|s| format!(" · {s}")).unwrap_or_default()), GOOD),
                Some(Ok(VpnStatus::Disconnected)) => ("Disconnected".to_string(), WARN),
                Some(Err(e)) => (format!("Not working yet: {e}"), BAD),
                None => ("No VPN plugged in yet".to_string(), MUTED),
            };
            ui.label(RichText::new(format!("{}: {text}", self.vpn_choice.clone().unwrap_or_else(|| "VPN".into()))).color(color));
            if self.vpn_busy {
                ui.spinner();
            } else if self.vpn_choice.is_some() && ui.button("Connect & check my IP").clicked() {
                acts.push(Act::TestVpn);
            }
        });
        let mut always = self.always_vpn;
        if ui.checkbox(&mut always, "Always use the VPN for sign-ups, autofill and opened sites").changed() {
            acts.push(Act::AlwaysVpn(always));
        }
    }

    fn g_browsers(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        if !self.experienced {
            beginner_box(
                ui,
                "Silence opens each site in its own separate browser profile, so cookies and trackers can't follow you between \
                 accounts. It also adds a small extension to your browser: when you sign up somewhere it asks whether to use a \
                 fresh identity, and later it fills in your login for you.",
            );
            ui.add_space(6.0);
        }
        section(ui, "Your browsers");
        if self.b.profiles.browsers.is_empty() {
            ui.label(RichText::new("No supported browser found. Install a privacy-friendly one:").color(WARN));
            self.g_tool(ui, "librewolf", acts);
            self.g_tool(ui, "brave", acts);
        } else {
            ui.horizontal_wrapped(|ui| {
                for b in &self.b.profiles.browsers {
                    pill(ui, &format!("{} · {}", b.name, b.family.label()), ACCENT);
                }
            });
        }
        ui.add_space(8.0);
        section(ui, "Connect the extension");
        ui.horizontal(|ui| {
            if self.ext_busy {
                ui.spinner();
            } else if ui.add(theme::primary_button("Connect browsers")).clicked() {
                acts.push(Act::ConnectBrowsers);
            }
            if silence_core::extension::is_connected() {
                ui.label(RichText::new("✔ Connected").color(GOOD));
            }
        });
        let folder = match &self.ext_report {
            Some(Ok(r)) => Some(r.folder.display().to_string()),
            _ => self.paths.as_ref().map(|p| p.extension_dir().display().to_string()),
        };
        if let Some(Err(e)) = &self.ext_report {
            ui.label(RichText::new(e).color(BAD));
        }
        let Some(folder) = folder else { return };
        ui.add_space(4.0);
        if self.experienced {
            ui.label(muted(format!(
                "Unpacked: {folder} · Chromium id {} · Firefox id {} · host org.silence.native",
                silence_core::extension::CHROMIUM_ID,
                silence_core::extension::FIREFOX_ID
            )));
            ui.label(muted("Chromium family: Load unpacked + Allow in Incognito. Firefox family: about:debugging temporary add-on, or install the .xpi where unsigned add-ons are allowed."));
            if let Some(Ok(r)) = &self.ext_report {
                for n in &r.notes {
                    if n.contains("flatpak override") {
                        ui.label(muted(format!("• {n}")));
                    }
                }
            }
            return;
        }
        ui.label(RichText::new("Then add the extension to your browser (one time):").strong());
        {
            card(ui, |ui| {
                ui.label(RichText::new("Chrome, Brave, Edge, Vivaldi, Chromium").strong());
                numbered(ui, 1, |ui| {
                    ui.label("In the address bar type chrome://extensions (brave://extensions, edge://extensions…).");
                });
                numbered(ui, 2, |ui| {
                    ui.label("Turn on \"Developer mode\" (top right).");
                });
                numbered(ui, 3, |ui| {
                    ui.label("Click \"Load unpacked\" and choose this folder:");
                    ui.horizontal(|ui| {
                        if ui.small_button("Copy").clicked() {
                            acts.push(Act::Copy(folder.clone()));
                        }
                        ui.add(egui::Label::new(RichText::new(&folder).monospace().size(11.5)).wrap());
                    });
                });
                numbered(ui, 4, |ui| {
                    ui.label("Click \"Details\" on Silence and turn on \"Allow in Incognito\".");
                });
            });
            ui.add_space(6.0);
            card(ui, |ui| {
                ui.label(RichText::new("Firefox, LibreWolf, Floorp, Waterfox").strong());
                numbered(ui, 1, |ui| {
                    ui.label("In the address bar type about:debugging#/runtime/this-firefox");
                });
                numbered(ui, 2, |ui| {
                    ui.label("Click \"Load Temporary Add-on…\" and pick manifest.json in:");
                    ui.horizontal(|ui| {
                        if ui.small_button("Copy").clicked() {
                            acts.push(Act::Copy(folder.clone()));
                        }
                        ui.add(egui::Label::new(RichText::new(&folder).monospace().size(11.5)).wrap());
                    });
                });
                numbered(ui, 3, |ui| {
                    ui.label("Allow it in private windows: about:addons > Silence > \"Run in Private Windows: Allow\".");
                });
                ui.label(muted("Regular Firefox forgets temporary add-ons when it closes; LibreWolf keeps it if you install the .xpi file next to that folder."));
            });
        }
        if let Some(Ok(r)) = &self.ext_report {
            for n in r.notes.iter().filter(|n| n.contains("flatpak override")) {
                ui.label(RichText::new(format!("Flatpak browser: run this once in a terminal — {}", n.split(": ").nth(1).unwrap_or(n))).color(WARN));
            }
        }
    }

    fn g_mail(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        if self.experienced {
            ui.label("Optional: pick a mail app to open from Silence, and connect IMAP (read-only, headers only) to attribute mail per alias, flag aliases mailed by third parties, and surface security emails.");
        } else {
            beginner_box(
                ui,
                "Optional. Silence can open your usual mail app at an alias's mail, and — if you let it read your mailbox (it only \
                 looks at who sent what, never the message text, and changes nothing) — it warns you when an alias starts getting \
                 mail from companies other than the site you gave it to. That usually means your address was sold or leaked.",
            );
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if self.mail_cfg.is_set_up() {
                ui.label(RichText::new(format!("✔ Mailbox connected: {} at {}", self.mail_cfg.username, self.mail_cfg.host)).color(GOOD));
            }
            if ui.add(theme::primary_button("Open the Mail settings")).clicked() {
                acts.push(Act::OpenMail);
            }
        });
    }

    fn g_done(&mut self, ui: &mut Ui, acts: &mut Vec<Act>) {
        let todo: Vec<Step> = [Step::Vault, Step::Aliases, Step::Vpn, Step::Browsers].into_iter().filter(|s| matches!(self.status_of(*s), Status::Todo | Status::Checking)).collect();
        if todo.is_empty() {
            beginner_box(ui, "Everything is set up. Next time you sign up somewhere, your browser will ask whether to use Silence — or make an identity here.");
        } else {
            ui.label(RichText::new("Almost there. Still to do:").strong());
            for s in &todo {
                let n = STEPS.iter().position(|x| x == s).unwrap_or(0);
                ui.horizontal(|ui| {
                    pill(ui, "to do", WARN);
                    ui.label(s.title());
                    if ui.small_button("Go").clicked() {
                        acts.push(Act::Go(n));
                    }
                });
            }
            ui.label(muted("You can still use Silence now; it'll tell you what's missing when it needs it."));
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if self.doctor_busy {
                ui.spinner();
            } else if ui.button("Run health checks").clicked() {
                acts.push(Act::RunChecks);
            }
            if ui.button("Close the guide").clicked() {
                acts.push(Act::Finish(false));
            }
        });
        if let Some(checks) = &self.doctor {
            for c in checks {
                ui.horizontal(|ui| {
                    let (t, col) = match c.level {
                        silence_core::doctor::Level::Ok => ("OK", GOOD),
                        silence_core::doctor::Level::Warn => ("note", WARN),
                        silence_core::doctor::Level::Fail => ("missing", BAD),
                    };
                    pill(ui, t, col);
                    ui.label(RichText::new(&c.name).strong());
                    ui.label(muted(&c.detail).size(12.0));
                });
            }
        }
    }
}
