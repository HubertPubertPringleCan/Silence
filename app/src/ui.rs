//! Drawing the window. Clicks are collected as `Action`s and carried out after drawing.

use crate::app::{vault_label, After, App, FormResult, NoticeLevel, Tab};
use crate::theme::{self, card, heading, muted, pill, section, ACCENT, BAD, BORDER, CARD_HI, GOOD, MUTED, WARN};
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Ui};
use silence_core::breach::{evidence_label, Risk, SiteReport};
use silence_core::browser::Family;
use silence_core::doctor::Level;
use silence_core::flow::{Step, StepState};
use silence_core::fsutil::{format_date, now_unix};
use silence_core::index::Identity;
use silence_core::password::entropy_bits;
use silence_core::signup::{self, Attempt, Outcome};
use silence_core::vault::VaultState;
use silence_core::vpn::VpnStatus;

enum Action {
    Select(String),
    NewForm,
    CloseForm,
    StartNew,
    RetryVault,
    Toggle(String, bool),
    Open(String),
    CopyAlias(String),
    CopyPassword(String),
    SetBrowser(String, String),
    SetUseVpn(String, bool),
    SetPhone(String, bool, String),
    /// Site, VPN (`None` = the default), server or place (empty = any).
    SetRoute(String, Option<String>, String),
    Went(String, Outcome, String),
    RefreshStats,
    VpnConnect,
    VpnDisconnect,
    VpnRefresh,
    VpnChoose(String),
    RunDoctor,
    SaveToken,
    CreateConfig,
    Unlock(String),
    Lock(String),
    SubmitUnlock,
    CancelUnlock,
    EnterDemo,
    LeaveDemo,
    ClearClipboard,
    ConnectBrowsers,
    InstallTool(String, usize),
    RefreshTools,
    SetAlwaysVpn(bool),
    CheckBreaches,
    NewPassword(String),
    SetBreachAuto(bool),
    SaveHibpKey,
    MailOpen(Option<String>),
    Key(String, crate::app::KeyClick),
    LookUpKey(String),
    MailSetApp(String),
    MailConnect,
    MailCheck,
}

fn ago(ts: u64, now: u64) -> String {
    let d = now.saturating_sub(ts);
    match d {
        0..=119 => "just now".into(),
        120..=7199 => format!("{} min ago", d / 60),
        7200..=172_799 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86_400),
    }
}

fn family_label(f: Option<Family>) -> &'static str {
    f.map(|f| f.label()).unwrap_or("—")
}

impl App {
    pub fn draw(&mut self, ctx: &egui::Context) {
        let mut acts: Vec<Action> = Vec::new();
        self.update_bar(ctx);
        self.top_bar(ctx, &mut acts);
        self.status_bar(ctx, &mut acts);
        match self.tab {
            Tab::Identities => {
                self.identity_list(ctx, &mut acts);
                egui::CentralPanel::default().show(ctx, |ui| {
                    ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                        ui.add_space(4.0);
                        if self.form.is_some() {
                            self.new_form_ui(ui, &mut acts);
                        } else if let Some(d) = self.selected.clone() {
                            match self.identities.iter().find(|i| i.domain == d).cloned() {
                                Some(i) => self.details(ui, &i, &mut acts),
                                None => self.empty_state(ui, &mut acts),
                            }
                        } else {
                            self.empty_state(ui, &mut acts);
                        }
                    });
                });
            }
            Tab::Dashboard => {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.dashboard(ui, &mut acts))
                });
            }
            Tab::Guide => self.guide_tab(ctx),
            Tab::Mail => {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.mail_tab(ui, &mut acts))
                });
            }
            Tab::Browsers => {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.browsers(ui))
                });
            }
            Tab::Setup => {
                if self.tools.is_none() {
                    acts.push(Action::RefreshTools);
                }
                egui::CentralPanel::default().show(ctx, |ui| {
                    ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.setup(ui, &mut acts))
                });
            }
        }
        self.unlock_window(ctx, &mut acts);
        for a in acts {
            self.apply(ctx, a);
        }
    }

    fn apply(&mut self, ctx: &egui::Context, a: Action) {
        match a {
            Action::Select(d) => {
                self.selected = Some(d);
                self.form = None;
            }
            Action::NewForm => self.open_new_form(),
            Action::CloseForm => self.form = None,
            Action::StartNew => self.start_new(),
            Action::RetryVault => self.retry_vault(),
            Action::Toggle(d, on) => self.set_alias_active(&d, on),
            Action::Open(d) => self.open_identity(&d),
            Action::CopyAlias(a) => self.copy_alias(ctx, &a),
            Action::CopyPassword(d) => self.copy_password(&d),
            Action::SetBrowser(d, k) => self.set_browser(&d, &k),
            Action::SetUseVpn(d, on) => self.set_use_vpn(&d, on),
            Action::SetPhone(d, on, label) => self.set_phone(&d, on, &label),
            Action::SetRoute(d, vpn, at) => self.set_route(&d, vpn, &at),
            Action::Went(d, o, note) => self.record_outcome(&d, o, note),
            Action::RefreshStats => self.refresh_stats(),
            Action::VpnConnect => self.vpn_connect(),
            Action::VpnDisconnect => self.vpn_disconnect(),
            Action::VpnRefresh => self.refresh_vpn(),
            Action::VpnChoose(n) => {
                self.vpn_choice = Some(n);
                self.refresh_vpn();
            }
            Action::RunDoctor => self.run_doctor(),
            Action::SaveToken => self.save_token(),
            Action::CreateConfig => self.create_config(),
            Action::Unlock(v) => self.open_unlock(v, After::Nothing),
            Action::Lock(v) => self.lock_vault(&v),
            Action::SubmitUnlock => self.submit_unlock(),
            Action::CancelUnlock => self.cancel_unlock(),
            Action::EnterDemo => {
                let cfg = self.b.cfg.clone();
                self.enter_demo(cfg);
                self.say("Demo mode: sample identities and pretend services. Nothing real is created.", NoticeLevel::Info);
            }
            Action::LeaveDemo => self.leave_demo(),
            Action::ClearClipboard => self.clear_clipboard_now(),
            Action::ConnectBrowsers => self.connect_browsers(),
            Action::InstallTool(k, m) => self.install_tool(&k, m),
            Action::RefreshTools => {
                self.tools = Some(Vec::new());
                self.refresh_tools();
            }
            Action::SetAlwaysVpn(on) => self.set_always_vpn(on),
            Action::CheckBreaches => self.run_breach_check(),
            Action::NewPassword(d) => self.new_password(&d),
            Action::SetBreachAuto(on) => self.set_breach_auto(on),
            Action::SaveHibpKey => self.save_hibp_key(),
            Action::MailOpen(a) => self.open_mail(a),
            Action::Key(account, k) => self.key_click(&account, k),
            Action::LookUpKey(account) => self.look_up_key(&account),
            Action::MailSetApp(k) => self.set_mail_app(&k),
            Action::MailConnect => self.connect_mail(),
            Action::MailCheck => self.run_mail_check(),
        }
    }

    // ------------------------------------------------------------ top and bottom bars

    fn top_bar(&mut self, ctx: &egui::Context, acts: &mut Vec<Action>) {
        egui::TopBottomPanel::top("top")
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(Margin::symmetric(14, 10)).stroke(Stroke::new(1.0_f32, BORDER)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    theme::logo(ui);
                    ui.label(RichText::new("Silence").size(18.0).strong());
                    // Makes room for the VPN's server name on the right.
                    if ctx.content_rect().width() >= 1400.0 {
                        ui.label(muted("private identities"));
                    }
                    ui.add_space(18.0);
                    for (tab, label) in [
                        (Tab::Guide, "Get started"),
                        (Tab::Identities, "Identities"),
                        (Tab::Dashboard, "Dashboard"),
                        (Tab::Mail, "Mail"),
                        (Tab::Browsers, "Browsers"),
                        (Tab::Setup, "Setup"),
                    ] {
                        let on = self.tab == tab;
                        let text = RichText::new(label).size(14.0).color(if on { theme::TEXT } else { MUTED });
                        let b = egui::Button::new(text).fill(if on { CARD_HI } else { Color32::TRANSPARENT }).stroke(Stroke::NONE);
                        if ui.add(b).clicked() {
                            self.tab = tab;
                        }
                    }
                    if ui.add(egui::Button::new(RichText::new("Data brokers").size(14.0).color(MUTED)).fill(egui::Color32::TRANSPARENT).stroke(Stroke::NONE))
                        .on_hover_text("Make data brokers delete you (opens its own window)")
                        .clicked()
                    {
                        self.fdb.open = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| self.vpn_controls(ui, acts));
                });
            });
        if self.b.demo || self.load_error.is_some() {
            egui::TopBottomPanel::top("banner")
                .frame(egui::Frame::new().fill(if self.b.demo { ACCENT.gamma_multiply(0.22) } else { BAD.gamma_multiply(0.25) }).inner_margin(Margin::symmetric(14, 6)))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        if self.b.demo {
                            ui.label(RichText::new("Demo mode").strong());
                            ui.label("sample identities and pretend services — nothing is created, contacted or opened.");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Leave demo").clicked() {
                                    acts.push(Action::LeaveDemo);
                                }
                            });
                        } else if let Some(e) = &self.load_error {
                            ui.label(RichText::new("Problem reading your settings:").strong());
                            ui.label(e);
                        }
                    });
                });
        }
    }

    fn vpn_controls(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        let names: Vec<String> = self.b.vpns.keys().cloned().collect();
        if names.is_empty() {
            if ui.button("Add a VPN…").on_hover_text("VPNs plug in through the config file (Setup tab)").clicked() {
                self.tab = Tab::Setup;
            }
            ui.label(muted("VPN not set up"));
            theme::dot(ui, MUTED);
            return;
        }
        let connected = matches!(self.vpn_status, Some(Ok(VpnStatus::Connected { .. })));
        if self.vpn_busy {
            ui.spinner();
        } else if connected {
            if ui.button("Disconnect").clicked() {
                acts.push(Action::VpnDisconnect);
            }
        } else if ui.add(theme::primary_button("Connect")).on_hover_text("Connects and checks that your public IP changed").clicked() {
            acts.push(Action::VpnConnect);
        }
        if ui.small_button("⟳").on_hover_text("Check the VPN status").clicked() {
            acts.push(Action::VpnRefresh);
        }
        let current = self.vpn_choice.clone().unwrap_or_default();
        egui::ComboBox::from_id_salt("vpn_choice").selected_text(current.clone()).width(110.0).show_ui(ui, |ui| {
            for n in &names {
                if ui.selectable_label(*n == current, n).clicked() {
                    acts.push(Action::VpnChoose(n.clone()));
                }
            }
        });
        let (text, color) = match &self.vpn_status {
            Some(Ok(VpnStatus::Connected { server })) => {
                (format!("Connected{}", server.as_ref().map(|s| format!(" · {s}")).unwrap_or_default()), GOOD)
            }
            Some(Ok(VpnStatus::Disconnected)) => ("Disconnected".to_string(), WARN),
            Some(Err(e)) => (format!("Unknown: {}", short(e, 40)), BAD),
            None => ("Checking…".to_string(), MUTED),
        };
        ui.label(RichText::new(text).color(color).strong());
        theme::dot(ui, color);
        ui.label(muted("VPN"));
    }

    fn status_bar(&mut self, ctx: &egui::Context, acts: &mut Vec<Action>) {
        egui::TopBottomPanel::bottom("status")
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(Margin::symmetric(14, 6)).stroke(Stroke::new(1.0_f32, BORDER)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some((n, _)) = &self.notice {
                        let c = match n.level {
                            NoticeLevel::Info => MUTED,
                            NoticeLevel::Good => GOOD,
                            NoticeLevel::Warn => WARN,
                            NoticeLevel::Bad => BAD,
                        };
                        ui.label(RichText::new(&n.text).color(c));
                    } else {
                        ui.label(muted(format!("{} identities · stored on this computer", self.identities.len())));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        self.version_badge(ui);
                        if let Some((what, left)) = self.clip_countdown() {
                            if ui.small_button("Clear now").clicked() {
                                acts.push(Action::ClearClipboard);
                            }
                            ui.label(RichText::new(format!("{what} on clipboard · clears in {left} s")).color(WARN));
                        }
                    });
                });
            });
    }

    // ------------------------------------------------------------ identities

    fn identity_list(&mut self, ctx: &egui::Context, acts: &mut Vec<Action>) {
        egui::SidePanel::left("list")
            .resizable(true)
            .default_width(330.0)
            .min_width(260.0)
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(Margin::same(12)).stroke(Stroke::new(1.0_f32, BORDER)))
            .show(ctx, |ui| {
                if ui.add_sized([ui.available_width(), 32.0], theme::primary_button("+  New identity")).clicked() {
                    acts.push(Action::NewForm);
                }
                ui.add_space(4.0);
                ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("🔍  Search sites or aliases").desired_width(f32::INFINITY));
                ui.add_space(2.0);
                let q = self.search.to_lowercase();
                let now = now_unix();
                let stale = self.b.cfg.gui.stale_days;
                let breached: Vec<(String, Risk)> = self
                    .breach
                    .as_ref()
                    .map(|r| r.at_risk().iter().map(|s| (s.domain.clone(), s.risk)).collect())
                    .unwrap_or_default();
                let shown: Vec<Identity> = self
                    .identities
                    .iter()
                    .filter(|i| q.is_empty() || i.domain.contains(&q) || i.alias_email.to_lowercase().contains(&q))
                    .cloned()
                    .collect();
                section(ui, &format!("{} of {} identities", shown.len(), self.identities.len()));
                ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    if self.identities.is_empty() {
                        ui.add_space(20.0);
                        ui.label(muted("No identities yet.\nMake one for the next site you sign up to."));
                    }
                    for i in shown {
                        let selected = self.form.is_none() && self.selected.as_deref() == Some(i.domain.as_str());
                        let fill = if selected { CARD_HI } else { theme::CARD };
                        let stroke = if selected { Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.8)) } else { Stroke::new(1.0_f32, BORDER) };
                        let resp = egui::Frame::new()
                            .fill(fill)
                            .stroke(stroke)
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&i.domain).strong().size(14.0));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if theme::toggle(ui, i.alias_active)
                                            .on_hover_text(if i.alias_active { "Alias active: click to stop its mail" } else { "Alias disabled: click to turn it back on" })
                                            .clicked()
                                        {
                                            acts.push(Action::Toggle(i.domain.clone(), !i.alias_active));
                                        }
                                    });
                                });
                                ui.label(RichText::new(&i.alias_email).size(12.0).color(MUTED));
                                let breach = breached.iter().find(|(d, _)| *d == i.domain).map(|(_, r)| *r);
                                let leak = i.looks_leaked(stale, now);
                                let sold = self.mail_report.as_ref().and_then(|r| r.alias(&i.domain)).is_some_and(|a| a.looks_sold());
                                if breach.is_some() || leak || sold || i.use_vpn || i.needs_phone || !i.alias_active {
                                    ui.horizontal(|ui| {
                                        if let Some(r) = breach {
                                            pill(ui, if r == Risk::High { "breach — act now" } else { "breach" }, BAD);
                                        }
                                        if sold {
                                            pill(ui, "sold?", BAD);
                                        }
                                        if leak {
                                            pill(ui, "leak?", WARN);
                                        }
                                        if i.use_vpn {
                                            pill(ui, "VPN", GOOD);
                                        }
                                        if i.needs_phone {
                                            pill(ui, "needs a number", WARN);
                                        }
                                        if !i.alias_active {
                                            pill(ui, "alias off", MUTED);
                                        }
                                    });
                                }
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() {
                            acts.push(Action::Select(i.domain.clone()));
                        }
                        ui.add_space(2.0);
                    }
                });
            });
    }

    fn empty_state(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        ui.add_space(40.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("One identity per site").size(24.0).strong());
            ui.add_space(6.0);
            ui.label(muted(
                "Silence gives every site its own email alias and password, can route you through a VPN,\nand opens the site in a separate browser profile — so sites can't link your accounts together.",
            ));
            ui.add_space(14.0);
            if ui.add_sized([220.0, 36.0], theme::primary_button("+  New identity")).clicked() {
                acts.push(Action::NewForm);
            }
            if !self.b.demo {
                ui.add_space(6.0);
                if ui.button("Explore with sample data").clicked() {
                    acts.push(Action::EnterDemo);
                }
            }
        });
    }

    fn details(&mut self, ui: &mut Ui, i: &Identity, acts: &mut Vec<Action>) {
        let now = now_unix();
        let stale = self.b.cfg.gui.stale_days;
        ui.horizontal(|ui| {
            heading(ui, &i.domain);
            if i.use_vpn {
                pill(ui, "VPN", GOOD);
            }
            if i.needs_phone {
                pill(ui, "needs a number", WARN);
            }
            if !i.alias_active {
                pill(ui, "alias off", MUTED);
            }
        });
        ui.label(muted(format!(
            "Created {} · {} · {} alias",
            format_date(i.created_at),
            i.last_opened.map(|t| format!("last opened {}", ago(t, now))).unwrap_or_else(|| "never opened".into()),
            i.alias_provider
        )));
        ui.add_space(6.0);

        if i.looks_leaked(stale, now) {
            egui::Frame::new()
                .fill(WARN.gamma_multiply(0.14))
                .stroke(Stroke::new(1.0_f32, WARN.gamma_multiply(0.6)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("⚠ Possible leak.").color(WARN).strong());
                        ui.label(format!(
                            "This alias still gets mail, but you haven't opened {} in over {stale} days. It may have been sold or leaked.",
                            i.domain
                        ));
                        if i.alias_active && ui.button("Disable alias").clicked() {
                            acts.push(Action::Toggle(i.domain.clone(), false));
                        }
                    });
                });
            ui.add_space(6.0);
        }

        ui.horizontal(|ui| {
            if ui.add_sized([150.0, 34.0], theme::primary_button("Open site")).on_hover_text("VPN (if used) + this identity's own browser profile").clicked() {
                acts.push(Action::Open(i.domain.clone()));
            }
            if ui.add_sized([120.0, 34.0], egui::Button::new("Copy alias")).clicked() {
                acts.push(Action::CopyAlias(i.alias_email.clone()));
            }
            if ui.add_sized([140.0, 34.0], egui::Button::new("Copy password")).on_hover_text("Read from the vault; the clipboard clears after 30 s").clicked() {
                acts.push(Action::CopyPassword(i.domain.clone()));
            }
            let (label, on) = if i.alias_active { ("Disable alias", false) } else { ("Enable alias", true) };
            if ui.add_sized([130.0, 34.0], egui::Button::new(label)).clicked() {
                acts.push(Action::Toggle(i.domain.clone(), on));
            }
        });
        ui.add_space(8.0);

        // A sign-up without an answer asks first; the results move further down once there is one.
        let waiting = self.signup_log.iter().any(|a| a.site == i.domain && a.outcome.is_none());
        if waiting {
            card(ui, |ui| outcome_ui(ui, &i.domain, &self.signup_log, acts));
            ui.add_space(8.0);
        }

        card(ui, |ui| {
            section(ui, "Login");
            egui::Grid::new("login").num_columns(2).spacing([18.0, 8.0]).show(ui, |ui| {
                ui.label(muted("Alias"));
                ui.label(RichText::new(&i.alias_email).strong().monospace());
                ui.end_row();
                ui.label(muted("Password"));
                ui.label(format!("•••••••••••• stored in {}", vault_label(&i.vault)));
                ui.end_row();
                ui.label(muted("Site"));
                ui.label(format!("https://{}", i.domain));
                ui.end_row();
            });
        });
        ui.add_space(8.0);

        card(ui, |ui| {
            section(ui, "Isolation");
            egui::Grid::new("iso").num_columns(2).spacing([18.0, 8.0]).show(ui, |ui| {
                ui.label(muted("Browser"));
                ui.horizontal(|ui| {
                    let current = i.browser.clone().unwrap_or_default();
                    let name = self.b.profiles.get(&current).map(|b| b.name.clone()).or_else(|| silence_core::browser::known_name(&current).map(String::from)).unwrap_or(current.clone());
                    egui::ComboBox::from_id_salt("browser_pick").selected_text(if name.is_empty() { "default".into() } else { name }).show_ui(ui, |ui| {
                        if self.b.profiles.browsers.is_empty() {
                            ui.label(muted("No browsers found on this computer"));
                        }
                        for b in &self.b.profiles.browsers {
                            let same = Some(b.family) == i.browser_family;
                            let label = format!("{}{}", b.name, if same { "  (keeps profile)" } else { "" });
                            if ui.selectable_label(b.key == current, label).clicked() && b.key != current {
                                acts.push(Action::SetBrowser(i.domain.clone(), b.key.clone()));
                            }
                        }
                    });
                    ui.label(muted(family_label(i.browser_family)));
                    if self.b.profiles.get(&current).is_none() && !current.is_empty() && !self.b.demo {
                        pill(ui, "not installed", WARN);
                    }
                });
                ui.end_row();
                ui.label(muted("Profile"));
                ui.label(RichText::new(i.browser_profile.clone().unwrap_or_else(|| "none (this browser can't isolate profiles)".into())).monospace().size(12.0));
                ui.end_row();
                ui.label(muted("VPN"));
                let mut v = i.use_vpn;
                let label = format!("Route this identity through the VPN{}", self.vpn_choice.as_ref().map(|n| format!(" ({n})")).unwrap_or_default());
                if ui.checkbox(&mut v, label).changed() {
                    acts.push(Action::SetUseVpn(i.domain.clone(), v));
                }
                ui.end_row();
                if v || self.always_vpn {
                    ui.label(muted("Server"));
                    self.server_row(ui, i, acts);
                    ui.end_row();
                }
                ui.label(muted("Phone"));
                ui.vertical(|ui| {
                    let mut needs = i.needs_phone;
                    let mut commit = ui.checkbox(&mut needs, "This site asks for a phone number").changed();
                    let buf_id = egui::Id::new(("phone-label", i.domain.as_str()));
                    let mut label: String = ui.data_mut(|d| d.get_temp::<String>(buf_id)).unwrap_or_else(|| i.phone_label.clone().unwrap_or_default());
                    if needs {
                        let resp = ui.add(egui::TextEdit::singleline(&mut label).hint_text("nickname of the number you used (never the number)").desired_width(300.0));
                        ui.data_mut(|d| d.insert_temp(buf_id, label.clone()));
                        if resp.lost_focus() && label.trim() != i.phone_label.clone().unwrap_or_default().trim() {
                            commit = true;
                        }
                        let shared: Vec<&str> = self.identities.iter().filter(|o| o.domain != i.domain && !label.trim().is_empty() && o.phone_label.as_deref().is_some_and(|l| l.trim().eq_ignore_ascii_case(label.trim()))).map(|o| o.domain.as_str()).collect();
                        if !shared.is_empty() {
                            ui.label(RichText::new(format!("Also used for {}. Sites can link these accounts through the shared number.", shared.join(", "))).color(WARN).size(12.0));
                        }
                    }
                    if commit {
                        acts.push(Action::SetPhone(i.domain.clone(), needs, label.trim().to_string()));
                    }
                });
                ui.end_row();
            });
            if i.browser_family == Some(Family::Safari) {
                ui.label(RichText::new(silence_core::browser::SAFARI_WARNING).color(WARN));
            }
        });
        ui.add_space(8.0);

        if !waiting {
            card(ui, |ui| outcome_ui(ui, &i.domain, &self.signup_log, acts));
            ui.add_space(8.0);
        }

        self.site_breach_card(ui, i, acts);
        ui.add_space(8.0);
        self.alias_mail_card(ui, i, acts);
        ui.add_space(8.0);

        card(ui, |ui| {
            ui.horizontal(|ui| {
                section(ui, "Mail to this alias");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.stats_busy {
                        ui.spinner();
                    } else if ui.small_button("Refresh").clicked() {
                        acts.push(Action::RefreshStats);
                    }
                });
            });
            match &i.stats {
                Some(s) => {
                    ui.horizontal(|ui| {
                        stat(ui, "Forwarded", s.forwarded, theme::TEXT);
                        stat(ui, "Blocked", s.blocked, if s.blocked > 0 { WARN } else { theme::TEXT });
                        stat(ui, "Replied", s.replied, theme::TEXT);
                    });
                    if let Some(t) = i.stats_at {
                        ui.label(muted(format!("Updated {}", ago(t, now))));
                    }
                }
                None => {
                    ui.label(muted("No counts yet. Refresh to ask the alias service."));
                }
            }
        });
    }

    /// The VPN and server this identity keeps.
    fn server_row(&mut self, ui: &mut Ui, i: &Identity, acts: &mut Vec<Action>) {
        let pinned = i.route.location.clone().unwrap_or_default();
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                if self.b.vpns.len() > 1 || i.route.vpn.as_ref().is_some_and(|n| !self.b.vpns.contains_key(n)) {
                    let shown = i.route.vpn.clone().unwrap_or_else(|| "Default VPN".into());
                    egui::ComboBox::from_id_salt(("route-vpn", i.domain.as_str())).selected_text(shown).show_ui(ui, |ui| {
                        if ui.selectable_label(i.route.vpn.is_none(), "Default VPN").clicked() {
                            acts.push(Action::SetRoute(i.domain.clone(), None, String::new()));
                        }
                        for n in self.b.vpns.keys() {
                            if ui.selectable_label(i.route.vpn.as_ref() == Some(n), n).clicked() {
                                acts.push(Action::SetRoute(i.domain.clone(), Some(n.clone()), String::new()));
                            }
                        }
                    });
                }
                // The text being typed; follows the saved value when that changes.
                let id = egui::Id::new(("route-at", i.domain.as_str()));
                let (from, mut text) = ui.data_mut(|d| d.get_temp::<(String, String)>(id)).filter(|(from, _)| *from == pinned).unwrap_or((pinned.clone(), pinned.clone()));
                let r = ui.add(egui::TextEdit::singleline(&mut text).hint_text("any server").desired_width(170.0));
                r.clone().on_hover_text("A place like \"us lax\" or one server like \"us-lax-wg-101\"");
                ui.data_mut(|d| d.insert_temp(id, (from, text.clone())));
                if r.lost_focus() && text.trim() != pinned {
                    acts.push(Action::SetRoute(i.domain.clone(), i.route.vpn.clone(), text.trim().to_string()));
                }
                let used = i.route.used_server.as_deref().and_then(silence_core::vpn::pin_for).filter(|s| *s != pinned);
                if let Some(s) = used {
                    if ui.small_button(format!("Keep {s}")).on_hover_text("The server used last time").clicked() {
                        acts.push(Action::SetRoute(i.domain.clone(), i.route.used_vpn.clone(), s));
                    }
                }
                if !pinned.is_empty() && ui.small_button("Use any").clicked() {
                    acts.push(Action::SetRoute(i.domain.clone(), i.route.vpn.clone(), String::new()));
                }
            });
            let mut text = match (&pinned[..], i.route.timezone.as_deref()) {
                ("", _) => "Not fixed: whichever server the VPN is on.".to_string(),
                (_, Some(tz)) => format!("Always this one, with the browser's time zone set to {tz}."),
                (_, None) => "Always this one.".to_string(),
            };
            if !pinned.is_empty() && i.route.proxy.is_some() {
                text.push_str(" Only this browser goes there; other open sites keep theirs.");
            }
            ui.label(muted(text));
            ui.label(muted("A change counts the next time the site's browser starts, so close its window first."));
        });
    }

    // ------------------------------------------------------------ new identity

    fn new_form_ui(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        let vpn_names: Vec<String> = self.b.vpns.keys().cloned().collect();
        let browsers: Vec<(String, String)> = self.b.profiles.browsers.iter().map(|b| (b.key.clone(), b.name.clone())).collect();
        let default_browser = self.b.profiles.default_key().map(str::to_string);
        let vpn_choice = self.vpn_choice.clone();
        let log = &self.signup_log;
        let Some(f) = self.form.as_mut() else { return };
        let locked = f.running;

        ui.horizontal(|ui| {
            heading(ui, "New identity");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !locked && ui.button("Close").clicked() {
                    acts.push(Action::CloseForm);
                }
            });
        });
        ui.label(muted("Silence prepares a fresh alias and password, then opens the site so you sign up yourself."));
        ui.add_space(6.0);

        ui.add_enabled_ui(!locked, |ui| {
            card(ui, |ui| {
                section(ui, "Site");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut f.site)
                        .hint_text("example.com or a sign-up link")
                        .font(egui::TextStyle::Heading)
                        .desired_width(f32::INFINITY),
                );
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    acts.push(Action::StartNew);
                }
                ui.add_space(6.0);
                egui::Grid::new("newopts").num_columns(2).spacing([18.0, 9.0]).show(ui, |ui| {
                    ui.label(muted("Alias service"));
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut f.alias_provider, "addy".to_string(), "addy.io");
                        ui.selectable_value(&mut f.alias_provider, "simplelogin".to_string(), "SimpleLogin");
                        ui.selectable_value(&mut f.alias_provider, "domain".to_string(), "My own domain")
                            .on_hover_text("Made on this computer for a domain whose mail server forwards every address (set [alias.domain] in the config)");
                    });
                    ui.end_row();

                    ui.label(muted("Vault"));
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut f.vault, "local".to_string(), "This computer")
                            .on_hover_text("An encrypted file on this computer; nothing is sent anywhere");
                        ui.selectable_value(&mut f.vault, "bitwarden".to_string(), "Bitwarden / Vaultwarden");
                        ui.selectable_value(&mut f.vault, "keepassxc".to_string(), "KeePassXC");
                    });
                    ui.end_row();

                    ui.label(muted("Browser"));
                    ui.horizontal(|ui| {
                        let shown = match &f.browser {
                            Some(k) => browsers.iter().find(|b| &b.0 == k).map(|b| b.1.clone()).unwrap_or(k.clone()),
                            None => format!("Default ({})", default_browser.as_ref().and_then(|k| browsers.iter().find(|b| &b.0 == k)).map(|b| b.1.clone()).unwrap_or_else(|| "none found".into())),
                        };
                        egui::ComboBox::from_id_salt("new_browser").selected_text(shown).show_ui(ui, |ui| {
                            ui.selectable_value(&mut f.browser, None, "Default");
                            for (k, n) in &browsers {
                                ui.selectable_value(&mut f.browser, Some(k.clone()), n);
                            }
                        });
                        ui.checkbox(&mut f.open_browser, "open it when ready");
                    });
                    ui.end_row();

                    ui.label(muted("VPN"));
                    ui.horizontal(|ui| {
                        ui.add_enabled(!vpn_names.is_empty(), egui::Checkbox::new(&mut f.use_vpn, format!("Use {}", vpn_choice.clone().unwrap_or_else(|| "a VPN".into()))));
                        if vpn_names.is_empty() {
                            ui.label(muted("(none set up)"));
                        } else if f.use_vpn {
                            ui.add(egui::TextEdit::singleline(&mut f.location).hint_text("any, or e.g. us lax").desired_width(130.0));
                            ui.checkbox(&mut f.pin, "keep this server for the site")
                                .on_hover_text("The account always shows up from the same place, so the site has less reason to ask for a phone number");
                        }
                    });
                    ui.end_row();

                    ui.label(muted("Password"));
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut f.passphrase, false, "Characters");
                        ui.selectable_value(&mut f.passphrase, true, "Passphrase");
                        if f.passphrase {
                            ui.add(egui::Slider::new(&mut f.words, 4..=12).suffix(" words"));
                        } else {
                            ui.add(egui::Slider::new(&mut f.length, 8..=64).suffix(" chars"));
                        }
                    });
                    ui.end_row();

                    if !f.passphrase {
                        ui.label("");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut f.symbols, "symbols");
                            ui.checkbox(&mut f.avoid_ambiguous, "avoid look-alike characters");
                        });
                        ui.end_row();
                    }
                    ui.label("");
                    let bits = entropy_bits(&f.password_mode());
                    let (word, c) = if bits >= 100.0 { ("excellent", GOOD) } else if bits >= 70.0 { ("strong", GOOD) } else { ("weak", WARN) };
                    ui.label(RichText::new(format!("≈ {bits:.0} bits — {word}")).color(c).size(12.0));
                    ui.end_row();

                    if f.use_vpn {
                        ui.label(muted("Kill switch"));
                        ui.checkbox(&mut f.override_same_ip, "Go on even if my IP doesn't change (not recommended)");
                        ui.end_row();
                    }
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add_sized([180.0, 34.0], theme::primary_button("Create identity")).clicked() {
                        acts.push(Action::StartNew);
                    }
                    if ui.add_sized([90.0, 34.0], egui::Button::new("Cancel")).clicked() {
                        acts.push(Action::CloseForm);
                    }
                });
            });
        });

        let started = f.running || f.steps.iter().any(|s| s.1.is_some()) || f.result.is_some();
        if started {
            ui.add_space(8.0);
            card(ui, |ui| {
                section(ui, "Progress");
                for (step, state) in &f.steps {
                    step_row(ui, *step, state.as_ref(), f.running);
                }
            });
        }

        if let Some(r) = &f.result {
            ui.add_space(8.0);
            match r {
                FormResult::Created { alias, vault, warnings, domain } => {
                    result_card(ui, GOOD, |ui| {
                        ui.label(RichText::new("✔ Identity ready — sign up now").color(GOOD).strong().size(16.0));
                        egui::Grid::new("res").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                            ui.label(muted("Use this email"));
                            ui.label(RichText::new(alias).strong().monospace());
                            ui.end_row();
                            ui.label(muted("Password"));
                            ui.label(format!("saved to {vault} and on the clipboard (clears in 30 s)"));
                            ui.end_row();
                        });
                        for w in warnings {
                            ui.label(RichText::new(format!("! {w}")).color(WARN));
                        }
                        ui.horizontal(|ui| {
                            if ui.button("Copy alias").clicked() {
                                acts.push(Action::CopyAlias(alias.clone()));
                            }
                            if ui.button("Show identity").clicked() {
                                acts.push(Action::Select(domain.clone()));
                            }
                        });
                    });
                    ui.add_space(8.0);
                    card(ui, |ui| outcome_ui(ui, domain, log, acts));
                }
                FormResult::Exists(i) => {
                    let i = i.clone();
                    result_card(ui, ACCENT, |ui| {
                        ui.label(RichText::new(format!("{} already has an identity", i.domain)).strong());
                        ui.label(format!("{} — created {}", i.alias_email, format_date(i.created_at)));
                        if ui.button("Show it").clicked() {
                            acts.push(Action::Select(i.domain.clone()));
                        }
                    });
                }
                FormResult::VaultHas(d) => {
                    result_card(ui, WARN, |ui| {
                        ui.label(RichText::new(format!("Your vault already has a login for {d}")).strong());
                        ui.label("It wasn't made by Silence. Nothing was created; use the command line with --force to make a new one anyway.");
                    });
                }
                FormResult::Failed { message, created, can_retry } => {
                    result_card(ui, BAD, |ui| {
                        ui.label(RichText::new(message).color(BAD).strong());
                        if created.is_empty() {
                            ui.label(muted("Nothing was created."));
                        } else {
                            ui.label(format!("Already created: {}", created.join("; ")));
                        }
                        if *can_retry && ui.add(theme::primary_button("Retry saving with the same alias")).clicked() {
                            acts.push(Action::RetryVault);
                        }
                    });
                }
            }
        }
    }

    // ------------------------------------------------------------ dashboard

    fn dashboard(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        self.breach_panel(ui, acts);
        ui.add_space(12.0);
        self.signup_results(ui, acts);
        ui.add_space(12.0);
        let now = now_unix();
        let stale = self.b.cfg.gui.stale_days;
        ui.horizontal(|ui| {
            heading(ui, "Alias activity");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.stats_busy {
                    ui.spinner();
                } else if ui.add(theme::primary_button("Refresh counts")).clicked() {
                    acts.push(Action::RefreshStats);
                }
            });
        });
        ui.label(muted(format!(
            "Aliases sorted by how much mail they get. One that gets mail for a site you haven't opened in {stale} days may have been sold or leaked."
        )));
        ui.add_space(8.0);
        let mut list = self.identities.clone();
        list.sort_by_key(|i| std::cmp::Reverse(i.mail_volume().unwrap_or(0)));
        let leaks = list.iter().filter(|i| i.looks_leaked(stale, now)).count();
        let total: u64 = list.iter().filter_map(|i| i.stats.as_ref()).map(|s| s.forwarded).sum();
        let blocked: u64 = list.iter().filter_map(|i| i.stats.as_ref()).map(|s| s.blocked).sum();
        let active = list.iter().filter(|i| i.alias_active).count();
        ui.columns(4, |cols| {
            summary(&mut cols[0], "Identities", list.len().to_string(), theme::TEXT);
            summary(&mut cols[1], "Active aliases", active.to_string(), GOOD);
            summary(&mut cols[2], "Mail forwarded / blocked", format!("{total} / {blocked}"), theme::TEXT);
            summary(&mut cols[3], "Possible leaks", leaks.to_string(), if leaks > 0 { WARN } else { GOOD });
        });
        ui.add_space(10.0);
        card(ui, |ui| {
            if list.is_empty() {
                ui.label(muted("No identities yet."));
                return;
            }
            egui::Grid::new("dash").num_columns(6).striped(true).spacing([20.0, 8.0]).min_col_width(60.0).show(ui, |ui| {
                for h in ["Site", "Alias", "Forwarded", "Blocked", "Last opened", ""] {
                    ui.label(RichText::new(h).color(MUTED).strong().size(12.0));
                }
                ui.end_row();
                for i in &list {
                    let leak = i.looks_leaked(stale, now);
                    ui.label(RichText::new(&i.domain).strong().color(if leak { WARN } else { theme::TEXT }));
                    ui.label(RichText::new(&i.alias_email).monospace().size(12.0));
                    ui.label(i.stats.as_ref().map(|s| s.forwarded.to_string()).unwrap_or_else(|| "—".into()));
                    ui.label(i.stats.as_ref().map(|s| s.blocked.to_string()).unwrap_or_else(|| "—".into()));
                    ui.label(i.last_opened.map(|t| ago(t, now)).unwrap_or_else(|| "never".into()));
                    ui.horizontal(|ui| {
                        if leak {
                            pill(ui, "possible leak", WARN);
                        }
                        if !i.alias_active {
                            pill(ui, "disabled", MUTED);
                        } else if leak && ui.small_button("Disable").clicked() {
                            acts.push(Action::Toggle(i.domain.clone(), false));
                        }
                        if ui.small_button("View").clicked() {
                            acts.push(Action::Select(i.domain.clone()));
                            self.tab = Tab::Identities;
                        }
                    });
                    ui.end_row();
                }
            });
        });
    }

    /// What worked and what didn't, by server, email domain, browser and time zone.
    fn signup_results(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        heading(ui, "Sign-up results");
        let done = self.signup_log.iter().filter(|a| a.outcome.is_some()).count();
        ui.label(muted("What you said about each sign-up, next to what was used. Kept only on this computer."));
        ui.add_space(8.0);
        card(ui, |ui| {
            let waiting: Vec<&Attempt> = self.signup_log.iter().filter(|a| a.outcome.is_none()).collect();
            if !waiting.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label("How did it go with:");
                    for a in waiting {
                        if ui.small_button(&a.site).clicked() {
                            acts.push(Action::Select(a.site.clone()));
                            self.tab = Tab::Identities;
                        }
                    }
                });
                ui.add_space(6.0);
            }
            if done == 0 {
                ui.label(muted("No results yet. After a sign-up, say how it went on the identity's page."));
                return;
            }
            egui::Grid::new("signups").num_columns(7).striped(true).spacing([20.0, 7.0]).show(ui, |ui| {
                for h in ["", "Used", "Worked", "CAPTCHA", "Number", "Blocked", ""] {
                    ui.label(RichText::new(h).color(MUTED).strong().size(12.0));
                }
                ui.end_row();
                let mut last = "";
                for t in signup::tallies(&self.signup_log) {
                    ui.label(muted(if t.factor == last { "" } else { t.factor }));
                    last = t.factor;
                    ui.label(RichText::new(&t.value).strong());
                    let count = |ui: &mut Ui, n: usize, c: Color32| {
                        ui.label(RichText::new(if n == 0 { "–".into() } else { n.to_string() }).color(if n == 0 { MUTED } else { c }));
                    };
                    count(ui, t.worked, GOOD);
                    count(ui, t.captcha, GOOD);
                    count(ui, t.number, WARN);
                    count(ui, t.blocked, BAD);
                    let sum = format!("{} of {} worked", t.ok(), t.total());
                    ui.label(muted(if t.total() < signup::ENOUGH { format!("{sum} (too few to tell)") } else { sum }));
                    ui.end_row();
                }
            });
        });
    }

    // ------------------------------------------------------------ data breaches

    fn breach_panel(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        let now = now_unix();
        ui.horizontal(|ui| {
            heading(ui, "Data breaches");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.breach_busy {
                    ui.spinner();
                    ui.label(muted(&self.breach_progress));
                } else if ui
                    .add_sized([210.0, 32.0], theme::primary_button("Check for breaches now"))
                    .on_hover_text("Matches all your sites against the public list of known breaches, on this computer")
                    .clicked()
                {
                    acts.push(Action::CheckBreaches);
                }
                let mut auto = self.breach_auto;
                if ui.checkbox(&mut auto, "Check automatically every day").changed() {
                    acts.push(Action::SetBreachAuto(auto));
                }
            });
        });
        ui.label(muted(
            "Uses Have I Been Pwned's public list of verified breaches, downloaded and matched on this computer — which sites you use never leaves it. \
             Saved passwords are checked against leaked-password lists by sending only the first 5 characters of a hash.",
        ));
        if let Some(e) = &self.breach_error {
            ui.label(RichText::new(format!("The check didn't finish: {e}")).color(BAD));
        }
        let Some(rep) = self.breach.clone() else {
            card(ui, |ui| {
                ui.label(if self.identities.is_empty() { "Make an identity first; then Silence can watch its site for breaches." } else { "Not checked yet." });
            });
            return;
        };
        let risky = rep.at_risk();
        let low = rep.sites.iter().filter(|s| s.risk == Risk::Low).count();
        let clean = rep.sites.iter().filter(|s| s.risk == Risk::None).count();
        ui.columns(4, |cols| {
            summary_tile(&mut cols[0], "Need action", risky.len().to_string(), if risky.is_empty() { GOOD } else { BAD });
            summary_tile(&mut cols[1], "Old or unconfirmed", low.to_string(), if low > 0 { WARN } else { MUTED });
            summary_tile(&mut cols[2], "No known breach", clean.to_string(), GOOD);
            summary_tile(&mut cols[3], &format!("Checked {} · {} breaches known", ago(rep.checked_at, now), rep.breaches_known), "✔".into(), MUTED);
        });
        if rep.passwords_skipped {
            ui.label(RichText::new("Passwords weren't checked because the vault was locked — unlock it (Setup) and check again.").color(WARN));
        }
        for n in &rep.notes {
            ui.label(muted(n));
        }
        ui.add_space(4.0);
        for s in risky {
            self.breach_site(ui, s, true, acts);
            ui.add_space(6.0);
        }
        let others: Vec<&SiteReport> = rep.sites.iter().filter(|s| s.risk == Risk::Low).collect();
        if !others.is_empty() {
            egui::CollapsingHeader::new(format!("{} site(s) with old or unconfirmed breaches", others.len())).show(ui, |ui| {
                for s in others {
                    self.breach_site(ui, s, false, acts);
                }
            });
        }
        ui.collapsing("Also look up the aliases themselves (optional)", |ui| {
            ui.label(muted("With your own Have I Been Pwned API key (paid, from haveibeenpwned.com/API/Key), Silence also asks whether each alias address appears in any breach — the strongest proof. This sends the alias addresses to HIBP."));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.hibp_input).password(true).hint_text("HIBP API key").desired_width(280.0));
                if ui.add_enabled(!self.hibp_input.trim().is_empty(), egui::Button::new("Save to keyring")).clicked() {
                    acts.push(Action::SaveHibpKey);
                }
            });
        });
    }

    fn breach_site(&self, ui: &mut Ui, s: &SiteReport, with_actions: bool, acts: &mut Vec<Action>) {
        let color = match s.risk {
            Risk::High => BAD,
            Risk::Medium => WARN,
            _ => MUTED,
        };
        egui::Frame::new()
            .fill(color.gamma_multiply(0.08))
            .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.55)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&s.domain).strong().size(15.0));
                    pill(ui, s.risk.label(), color);
                    ui.label(muted(&s.alias).monospace().size(12.0));
                });
                if let Some(n) = s.password_leaks.filter(|n| *n > 0) {
                    ui.label(RichText::new(format!("Your saved password appears {n} time(s) in leaked-password lists.")).color(BAD).strong());
                }
                for f in &s.findings {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&f.title).strong());
                        ui.label(muted(format!("{} · {} accounts", f.breach_date, group_digits(f.pwn_count))));
                        pill(ui, evidence_label(f.evidence), if f.evidence >= silence_core::breach::Evidence::AfterAccount { color } else { MUTED });
                    });
                    if !f.data_classes.is_empty() {
                        ui.label(muted(format!("Exposed: {}", f.data_classes.join(", "))).size(12.0));
                    }
                }
                ui.label(RichText::new(format!("What to do: {}", s.advice())).color(theme::TEXT));
                if with_actions {
                    ui.horizontal(|ui| {
                        if ui.add(theme::primary_button("New password")).on_hover_text("Makes and saves a new password, and copies it so you can change it on the site").clicked() {
                            acts.push(Action::NewPassword(s.domain.clone()));
                        }
                        if ui.button("Open site").clicked() {
                            acts.push(Action::Open(s.domain.clone()));
                        }
                        let active = self.identities.iter().find(|i| i.domain == s.domain).map(|i| i.alias_active).unwrap_or(false);
                        if active && ui.button("Disable alias").on_hover_text("Stop mail to this alias (spam after a breach)").clicked() {
                            acts.push(Action::Toggle(s.domain.clone(), false));
                        }
                        if ui.button("View identity").clicked() {
                            acts.push(Action::Select(s.domain.clone()));
                        }
                    });
                }
            });
    }

    fn site_breach_card(&self, ui: &mut Ui, i: &Identity, acts: &mut Vec<Action>) {
        let Some(rep) = &self.breach else {
            card(ui, |ui| {
                section(ui, "Data breaches");
                ui.label(muted("Not checked yet: use \"Check for breaches now\" on the Dashboard."));
            });
            return;
        };
        match rep.site(&i.domain) {
            Some(s) if s.risk != Risk::None => self.breach_site(ui, s, s.risk >= Risk::Medium, acts),
            Some(s) => card(ui, |ui| {
                ui.horizontal(|ui| {
                    section(ui, "Data breaches");
                    pill(ui, "no known breach", GOOD);
                });
                let pw = match s.password_leaks {
                    Some(0) => " Its password isn't in any leaked-password list.",
                    _ => "",
                };
                ui.label(muted(format!("Checked {}.{pw}", ago(rep.checked_at, now_unix()))));
            }),
            None => card(ui, |ui| {
                section(ui, "Data breaches");
                ui.label(muted("Added after the last check; it's included in the next one."));
            }),
        }
    }

    // ------------------------------------------------------------ mail

    fn mail_tab(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        use silence_core::mail;
        let now = now_unix();
        heading(ui, "Mail");
        ui.label(muted("Plug Silence into the mail you already use: it opens your mail app, and (optionally) reads your mailbox's headers — read-only — to see what each alias receives."));
        ui.add_space(6.0);

        // Your mail app.
        card(ui, |ui| {
            section(ui, "Your mail app");
            ui.horizontal(|ui| {
                let here: Vec<&str> = mail::available_apps().iter().map(|a| a.key).collect();
                let current = mail::app(&self.mail_cfg.app);
                egui::ComboBox::from_id_salt("mailapp").selected_text(current.name).width(240.0).show_ui(ui, |ui| {
                    for a in mail::APPS {
                        let installed = here.contains(&a.key);
                        let label = if installed { a.name.to_string() } else { format!("{} (not installed)", a.name) };
                        if ui.add_enabled(installed, egui::Button::selectable(a.key == current.key, label)).clicked() {
                            acts.push(Action::MailSetApp(a.key.to_string()));
                        }
                    }
                });
                if ui.add(theme::primary_button("Open my mail")).clicked() {
                    acts.push(Action::MailOpen(None));
                }
            });
            ui.label(muted("Desktop apps you have installed, or webmail in your browser. Gmail, Proton and Fastmail open straight at an alias's mail; the others open your inbox."));
        });
        ui.add_space(8.0);

        // Your mailbox.
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section(ui, "Your mailbox");
                if self.mail_cfg.is_set_up() {
                    pill(ui, "connected", GOOD);
                    ui.label(muted(format!("{} at {}", self.mail_cfg.username, self.mail_cfg.host)));
                } else {
                    pill(ui, "not connected", MUTED);
                }
            });
            ui.horizontal_wrapped(|ui| {
                for p in mail::PRESETS {
                    if ui.selectable_label(self.mail_cfg.provider == p.key, p.name).clicked() {
                        mail::apply_preset(&mut self.mail_cfg, p.key);
                    }
                }
            });
            if let Some(p) = mail::preset(&self.mail_cfg.provider) {
                ui.label(RichText::new(p.note).color(WARN).size(12.5));
            }
            egui::Grid::new("mailform").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                ui.label(muted("Email / username"));
                ui.add(egui::TextEdit::singleline(&mut self.mail_cfg.username).hint_text("you@example.com").desired_width(300.0));
                ui.end_row();
                ui.label(muted("Password"));
                ui.add(egui::TextEdit::singleline(&mut self.mail_password).password(true).hint_text("app password (kept in the system keyring)").desired_width(300.0));
                ui.end_row();
            });
            ui.checkbox(&mut self.mail_show_advanced, "Server settings");
            if self.mail_show_advanced || self.mail_cfg.provider == "custom" {
                ui.horizontal(|ui| {
                    ui.label(muted("Server"));
                    ui.add(egui::TextEdit::singleline(&mut self.mail_cfg.host).hint_text("imap.example.com").desired_width(220.0));
                    ui.label(muted("Port"));
                    ui.add(egui::DragValue::new(&mut self.mail_cfg.port).range(1..=65535));
                    for (k, l) in [("tls", "TLS"), ("starttls", "STARTTLS"), ("none", "None (this computer only)")] {
                        ui.selectable_value(&mut self.mail_cfg.security, k.to_string(), l);
                    }
                });
            }
            ui.horizontal(|ui| {
                if self.mail_busy {
                    ui.spinner();
                    ui.label(muted(&self.mail_progress));
                } else {
                    if ui.add(theme::primary_button("Connect & test")).clicked() {
                        acts.push(Action::MailConnect);
                    }
                    if self.mail_cfg.is_set_up() && ui.button("Check mail now").clicked() {
                        acts.push(Action::MailCheck);
                    }
                }
            });
            if let Some((t, ok)) = &self.mail_status {
                ui.label(RichText::new(t).color(if *ok { GOOD } else { BAD }));
            }
            ui.label(muted("Read-only and headers only: Silence never opens message bodies, marks anything read, moves or deletes mail. Mail not sent to an alias is skipped and nothing about it is kept."));
        });
        ui.add_space(10.0);

        let Some(rep) = self.mail_report.clone() else { return };
        ui.horizontal(|ui| {
            heading(ui, "What your aliases receive");
            ui.label(muted(format!("checked {} · last {} days · {} headers read", ago(rep.checked_at, now), rep.days, rep.scanned)));
        });
        let mut list: Vec<&mail::AliasMail> = rep.aliases.iter().filter(|a| a.total > 0).collect();
        list.sort_by_key(|a| (std::cmp::Reverse(a.from_others()), std::cmp::Reverse(a.notices.len()), std::cmp::Reverse(a.total)));
        let sold = list.iter().filter(|a| a.looks_sold()).count();
        let notices: usize = list.iter().map(|a| a.notices.len()).sum();
        ui.columns(3, |cols| {
            summary_tile(&mut cols[0], "Aliases getting mail", list.len().to_string(), theme::TEXT);
            summary_tile(&mut cols[1], "Mail from other senders (sold or leaked?)", sold.to_string(), if sold > 0 { BAD } else { GOOD });
            summary_tile(&mut cols[2], "Security emails", notices.to_string(), if notices > 0 { WARN } else { GOOD });
        });
        if list.is_empty() {
            card(ui, |ui| {
                ui.label(muted("No mail to your aliases in this period."));
            });
        }
        for a in list {
            self.alias_mail_row(ui, a, true, acts);
            ui.add_space(6.0);
        }
    }

    fn alias_mail_row(&self, ui: &mut Ui, a: &silence_core::mail::AliasMail, show_site: bool, acts: &mut Vec<Action>) {
        let color = if a.looks_sold() { BAD } else if !a.notices.is_empty() { WARN } else { BORDER };
        egui::Frame::new()
            .fill(theme::CARD)
            .stroke(Stroke::new(1.0_f32, color))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    if show_site {
                        ui.label(RichText::new(&a.domain).strong().size(15.0));
                    }
                    ui.label(muted(&a.alias).monospace().size(12.0));
                    ui.label(muted(format!("{} messages · {} from the site", a.total, a.from_site)));
                });
                if !a.other_senders.is_empty() {
                    let list: Vec<String> = a.other_senders.iter().map(|(d, n)| format!("{d} ({n})")).collect();
                    ui.label(
                        RichText::new(format!("Also mailed by: {}. Only {} should know this address — it was probably sold or leaked.", list.join(", "), a.domain))
                            .color(if a.looks_sold() { BAD } else { WARN }),
                    );
                }
                for n in &a.notices {
                    ui.horizontal_wrapped(|ui| {
                        let k = n.kind.unwrap_or(silence_core::mail::NoticeKind::Verification);
                        let c = match k {
                            silence_core::mail::NoticeKind::Breach => BAD,
                            silence_core::mail::NoticeKind::Verification => ACCENT,
                            _ => WARN,
                        };
                        pill(ui, k.label(), c);
                        ui.label(RichText::new(&n.subject).strong());
                        ui.label(muted(format!("{} · {}", n.from, n.date)).size(12.0));
                    });
                }
                if a.notices.is_empty() {
                    for n in a.recent.iter().take(2) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&n.subject));
                            ui.label(muted(format!("{} · {}", n.from, n.date)).size(12.0));
                        });
                    }
                }
                ui.horizontal(|ui| {
                    if ui.button("Open in my mail app").clicked() {
                        acts.push(Action::MailOpen(Some(a.alias.clone())));
                    }
                    let active = self.identities.iter().find(|i| i.domain == a.domain).map(|i| i.alias_active).unwrap_or(false);
                    if a.looks_sold() && active && ui.add(theme::primary_button("Disable alias")).clicked() {
                        acts.push(Action::Toggle(a.domain.clone(), false));
                    }
                    if show_site && ui.button("View identity").clicked() {
                        acts.push(Action::Select(a.domain.clone()));
                    }
                });
            });
    }

    fn alias_mail_card(&self, ui: &mut Ui, i: &Identity, acts: &mut Vec<Action>) {
        match self.mail_report.as_ref().and_then(|r| r.alias(&i.domain)) {
            Some(a) if a.total > 0 => {
                section(ui, "In your mailbox");
                self.alias_mail_row(ui, a, false, acts);
            }
            _ => card(ui, |ui| {
                ui.horizontal(|ui| {
                    section(ui, "In your mailbox");
                    if ui.small_button("Open in my mail app").clicked() {
                        acts.push(Action::MailOpen(Some(i.alias_email.clone())));
                    }
                });
                ui.label(muted(if self.mail_report.is_some() {
                    "No recent mail to this alias."
                } else {
                    "Connect your mailbox (Mail tab) to see what this alias receives."
                }));
            }),
        }
    }

    // ------------------------------------------------------------ browsers

    fn browsers(&mut self, ui: &mut Ui) {
        heading(ui, "Browsers");
        ui.label(muted(
            "Each identity remembers its browser and gets its own profile folder, so cookies and trackers can't connect your accounts. \
             Switching to another browser of the same family keeps the profile.",
        ));
        ui.add_space(8.0);
        let default = self.b.profiles.default_key().map(str::to_string);
        if self.b.profiles.browsers.is_empty() {
            card(ui, |ui| {
                ui.label(RichText::new("No supported browser was found on this computer.").strong());
                ui.label(muted("Silence looks in PATH, .desktop files, Flatpak, Snap, /Applications and Program Files. Add any other browser under [browser.<name>] in the config."));
            });
        }
        for b in &self.b.profiles.browsers {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&b.name).strong().size(15.0));
                    pill(ui, b.family.label(), if b.family.isolates() { ACCENT } else { WARN });
                    pill(ui, b.source.label(), MUTED);
                    if default.as_deref() == Some(b.key.as_str()) {
                        pill(ui, "default", GOOD);
                    }
                });
                ui.label(RichText::new(b.location()).monospace().size(12.0).color(MUTED));
                match b.family {
                    Family::Safari => {
                        ui.label(RichText::new(silence_core::browser::SAFARI_WARNING).color(WARN));
                    }
                    Family::Tor => {
                        ui.label(muted(silence_core::browser::TOR_NOTE));
                    }
                    _ => {
                        if matches!(b.launch, silence_core::browser::Launch::Flatpak(_)) {
                            ui.label(muted("Flatpak: profiles live in its own data folder (~/.var/app/<id>/silence-profiles) so the sandbox can reach them."));
                        }
                    }
                }
            });
            ui.add_space(6.0);
        }
        ui.add_space(4.0);
        ui.label(muted("Logins are filled by your vault's own browser extension (Bitwarden or KeePassXC-Browser), in any browser."));
    }

    // ------------------------------------------------------------ setup

    fn setup(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        heading(ui, "Setup");
        ui.label(muted("Silence drives open-source tools you already trust; your logins stay encrypted on this computer."));
        ui.add_space(8.0);
        self.tools_card(ui, acts);
        ui.add_space(8.0);
        self.extension_card(ui, acts);
        ui.add_space(8.0);
        self.updates_card(ui);
        ui.add_space(8.0);

        card(ui, |ui| {
            ui.horizontal(|ui| {
                section(ui, "Checks");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.doctor_busy {
                        ui.spinner();
                    } else if ui.button("Run checks").clicked() {
                        acts.push(Action::RunDoctor);
                    }
                });
            });
            match &self.doctor {
                None => {
                    ui.label(muted("Checks that the vault tools, VPN commands, browsers and tokens are there."));
                }
                Some(checks) => {
                    if self.b.demo {
                        ui.label(muted("These checks describe this computer, not the demo."));
                    }
                    egui::Grid::new("doc").num_columns(3).spacing([14.0, 6.0]).show(ui, |ui| {
                        for c in checks {
                            let (t, col) = match c.level {
                                Level::Ok => ("OK", GOOD),
                                Level::Warn => ("note", WARN),
                                Level::Fail => ("missing", BAD),
                            };
                            pill(ui, t, col);
                            ui.label(RichText::new(&c.name).strong());
                            ui.label(muted(&c.detail));
                            ui.end_row();
                        }
                    });
                }
            }
        });
        ui.add_space(8.0);

        card(ui, |ui| {
            section(ui, "Vaults");
            for name in silence_core::services::VAULTS {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(vault_label(name)).strong());
                    let st = self.vault_states.get(name).cloned();
                    let (t, c) = match &st {
                        Some(VaultState::Unlocked) => ("unlocked", GOOD),
                        Some(VaultState::Locked) => ("locked", WARN),
                        Some(VaultState::LoggedOut) => ("not logged in (run bw login)", WARN),
                        Some(VaultState::Missing) => ("not installed / not found", MUTED),
                        Some(VaultState::NeedsSetup) => ("not created yet", WARN),
                        None => ("checking…", MUTED),
                    };
                    pill(ui, t, c);
                    if self.b.cfg.defaults.vault == name {
                        pill(ui, "default", ACCENT);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| match st {
                        Some(VaultState::Locked) => {
                            if ui.button("Unlock…").clicked() {
                                acts.push(Action::Unlock(name.to_string()));
                            }
                        }
                        Some(VaultState::NeedsSetup) => {
                            if ui.add(theme::primary_button("Create…")).on_hover_text("Choose a master password").clicked() {
                                acts.push(Action::Unlock(name.to_string()));
                            }
                        }
                        Some(VaultState::Unlocked) => {
                            if ui.button("Lock").clicked() {
                                acts.push(Action::Lock(name.to_string()));
                            }
                        }
                        _ => {}
                    });
                });
            }
            ui.label(muted("Master passwords go to the vault's own tool through its input, never its command line, and are never stored."));
        });
        ui.add_space(8.0);

        card(ui, |ui| {
            section(ui, "VPN plug-ins");
            let mut always = self.always_vpn;
            if ui
                .checkbox(&mut always, "Always use the VPN: every sign-up, autofilled login and opened site")
                .on_hover_text("Silence connects the VPN when it starts and checks your IP before filling anything")
                .changed()
            {
                acts.push(Action::SetAlwaysVpn(always));
            }
            if self.b.vpns.is_empty() {
                ui.label(muted("None yet."));
            }
            for (name, v) in &self.b.vpns {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(name).strong());
                    ui.label(muted(format!("uses {}", v.required_programs().join(", "))));
                    if self.b.cfg.default_vpn() == Some(name.as_str()) {
                        pill(ui, "default", ACCENT);
                    }
                });
            }
            for e in &self.b.vpn_errors {
                ui.label(RichText::new(e).color(BAD));
            }
            ui.label(muted(
                "Any VPN with a command line plugs in through the config file: its connect, disconnect and status commands plus the text that means \"connected\". WireGuard and NetworkManager profiles are built in. After connecting, Silence checks your public IP changed and refuses to open a site if it didn't.",
            ));
        });
        ui.add_space(8.0);

        card(ui, |ui| {
            section(ui, "Settings file");
            if let Some(p) = &self.paths {
                ui.label(RichText::new(p.config_file.display().to_string()).monospace().size(12.0));
                ui.label(muted(format!("Identity list: {}", p.index_file().display())));
            }
            ui.horizontal(|ui| {
                if ui.button("Create starter config").clicked() {
                    acts.push(Action::CreateConfig);
                }
                if self.b.demo {
                    if ui.button("Leave demo").clicked() {
                        acts.push(Action::LeaveDemo);
                    }
                } else if ui.button("Explore with sample data").clicked() {
                    acts.push(Action::EnterDemo);
                }
            });
        });
    }

    fn extension_card(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section(ui, "Browser extension");
                pill(ui, "Chromium family", ACCENT);
                pill(ui, "Firefox family", ACCENT);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.ext_busy {
                        ui.spinner();
                    } else if ui.add(theme::primary_button("Connect browsers")).clicked() {
                        acts.push(Action::ConnectBrowsers);
                    }
                });
            });
            ui.label(
                "When you sign up somewhere, the extension asks if you want an anonymous identity. If yes, Silence turns on the VPN, \
                 makes the alias and password, saves them on this computer, and opens the sign-up in a private window with both filled in. \
                 Next time you log in there, it fills them again — after checking the VPN.",
            );
            ui.label(muted("Everything stays between the browser and this app on your computer; the extension talks to no server."));
            match &self.ext_report {
                None => {
                    if silence_core::extension::is_connected() {
                        ui.label(RichText::new("✔ Connected to your browsers before. Connect again after updating Silence.").color(GOOD));
                    }
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).color(BAD));
                }
                Some(Ok(r)) => {
                    if r.registered.is_empty() {
                        ui.label(RichText::new("No browser folders found yet.").color(WARN));
                    } else {
                        ui.label(RichText::new(format!("✔ Connected: {}", r.registered.join(", "))).color(GOOD));
                    }
                    ui.horizontal(|ui| {
                        ui.label(muted("Extension folder:"));
                        ui.label(RichText::new(r.folder.display().to_string()).monospace().size(12.0));
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(r.folder.display().to_string());
                        }
                    });
                    for n in &r.notes {
                        ui.label(format!("• {n}"));
                    }
                }
            }
        });
    }

    fn tools_card(&mut self, ui: &mut Ui, acts: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            heading(ui, "What Silence needs");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Check again").clicked() {
                    acts.push(Action::RefreshTools);
                }
            });
        });
        ui.label(muted("One working tool in each section. Missing ones install from their official open-source sources, only when you click."));
        if let Some((t, ok)) = &self.tool_result {
            ui.label(RichText::new(t).color(if *ok { GOOD } else { BAD }));
        }
        let Some(sections) = self.tools.clone() else { return };
        if sections.is_empty() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(muted("Looking…"));
            });
            return;
        }
        // At a glance: the three needs.
        ui.columns(sections.len(), |cols| {
            for (col, sec) in cols.iter_mut().zip(&sections) {
                card(col, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(sec.category.title()).strong().size(15.0));
                        if sec.ready {
                            pill(ui, "ready", GOOD);
                        } else {
                            pill(ui, "needed", BAD);
                        }
                    });
                    ui.label(RichText::new(&sec.summary).size(12.0).color(if sec.ready { MUTED } else { WARN }));
                });
            }
        });
        ui.add_space(6.0);
        for sec in &sections {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    section(ui, &format!("{} needed", sec.category.title()));
                    if sec.ready {
                        pill(ui, "ready", GOOD);
                    } else {
                        pill(ui, "needed", BAD);
                    }
                });
                ui.label(muted(sec.category.why()));
                for st in &sec.tools {
                    ui.separator();
                    self.tool_row(ui, st, acts);
                }
                if sec.category == silence_core::tools::Category::Anonymizer {
                    ui.separator();
                    ui.label(RichText::new("Alias service token").strong());
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt("tokprov").selected_text(self.token_provider.clone()).show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.token_provider, "addy".to_string(), "addy");
                            ui.selectable_value(&mut self.token_provider, "simplelogin".to_string(), "simplelogin");
                        });
                        ui.add(egui::TextEdit::singleline(&mut self.token_input).password(true).hint_text("paste the API token").desired_width(280.0));
                        if ui.add_enabled(!self.token_input.trim().is_empty() && self.key_busy.is_none(), egui::Button::new("Save")).clicked() {
                            acts.push(Action::SaveToken);
                        }
                    });
                    let account = self.token_provider.clone();
                    if !self.key_info.get(&account).is_some_and(|i| i.looked) {
                        acts.push(Action::LookUpKey(account.clone()));
                    }
                    if let Some(k) = self.key_panel(ui, &account) {
                        acts.push(Action::Key(account, k));
                    }
                    ui.label(muted("Kept in your system keyring, or inside your encrypted Silence vault when there's no keyring — never in a plain file."));
                }
            });
            ui.add_space(6.0);
        }
    }

    fn tool_row(&self, ui: &mut Ui, st: &silence_core::tools::ToolStatus, acts: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(360.0, 34.0), Layout::top_down(Align::Min), |ui| {
                ui.set_min_width(360.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(st.tool.name).strong());
                    if st.needed {
                        pill(ui, "your choice", ACCENT);
                    }
                });
                ui.label(muted(st.tool.purpose).size(11.5));
            });
            ui.vertical(|ui| {
                ui.add_space(7.0);
                ui.horizontal(|ui| match &st.found {
                    Some(w) => {
                        pill(ui, "installed", GOOD);
                        ui.label(muted(short(w, 40)).size(11.5));
                    }
                    None if st.needed => pill(ui, "missing", BAD),
                    None => pill(ui, "not installed", MUTED),
                });
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if st.found.is_some() {
                    return;
                }
                if self.tools_busy.as_deref() == Some(st.tool.key) {
                    ui.label(muted("Installing…"));
                    ui.spinner();
                    return;
                }
                let mut any = false;
                for (i, m) in st.tool.methods.iter().enumerate().rev() {
                    if m.available() {
                        any = true;
                        if ui.add_enabled(self.tools_busy.is_none(), egui::Button::new(m.label())).clicked() {
                            acts.push(Action::InstallTool(st.tool.key.to_string(), i));
                        }
                    }
                }
                if !any {
                    ui.hyperlink_to("Project page", st.tool.project);
                }
            });
        });
    }

    // ------------------------------------------------------------ unlock dialog

    fn unlock_window(&mut self, ctx: &egui::Context, acts: &mut Vec<Action>) {
        let Some(u) = self.unlock.as_mut() else { return };
        let title = format!("Unlock {}", vault_label(&u.vault));
        egui::Window::new(title).collapsible(false).resizable(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
            ui.set_width(360.0);
            let what = if u.vault == "keepassxc" { "database password" } else { "master password" };
            if u.setup {
                ui.label("Choose a master password for the vault on this computer. Your logins are encrypted with it; it can't be recovered, so keep it somewhere safe.");
            } else if u.vault == "local" {
                ui.label("Type your master password. Only the unlocked key stays in memory, and only while Silence runs.");
            } else {
                ui.label(format!("Type your {what}. Silence passes it to the vault's own tool and keeps only the session in memory."));
            }
            let r = ui.add(egui::TextEdit::singleline(&mut u.password).password(true).desired_width(f32::INFINITY).hint_text(what));
            if !u.busy && !u.setup {
                r.request_focus();
            }
            if u.setup {
                ui.add(egui::TextEdit::singleline(&mut u.confirm).password(true).desired_width(f32::INFINITY).hint_text("same password again"));
            }
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                acts.push(Action::SubmitUnlock);
            }
            if let Some(e) = &u.error {
                ui.label(RichText::new(e).color(BAD));
            }
            ui.horizontal(|ui| {
                if u.busy {
                    ui.spinner();
                    ui.label(muted("Unlocking…"));
                } else {
                    if ui.add(theme::primary_button("Unlock")).clicked() {
                        acts.push(Action::SubmitUnlock);
                    }
                    if ui.button("Cancel").clicked() {
                        acts.push(Action::CancelUnlock);
                    }
                }
            });
        });
    }
}

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

fn stat(ui: &mut Ui, label: &str, n: u64, color: Color32) {
    egui::Frame::new().fill(CARD_HI).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(14, 8)).show(ui, |ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(n.to_string()).size(22.0).strong().color(color));
            ui.label(muted(label));
        });
    });
}

fn outcome_color(o: Outcome) -> Color32 {
    match o {
        Outcome::Worked | Outcome::Captcha => GOOD,
        Outcome::Number => WARN,
        Outcome::Blocked => BAD,
    }
}

/// "How did it go?" for one site: the answer buttons, what was said before and what differed.
fn outcome_ui(ui: &mut Ui, domain: &str, log: &[Attempt], acts: &mut Vec<Action>) {
    let mine: Vec<&Attempt> = log.iter().filter(|a| a.site == domain && a.outcome.is_some()).collect();
    let waiting = log.iter().any(|a| a.site == domain && a.outcome.is_none());
    section(ui, if waiting || mine.is_empty() { "How did the sign-up go?" } else { "Sign-up results" });
    let start = mine.len().saturating_sub(5);
    for a in &mine[start..] {
        let Some(o) = a.outcome else { continue };
        ui.horizontal_wrapped(|ui| {
            pill(ui, o.label(), outcome_color(o));
            ui.label(muted(format!("{}{}", if a.later { "later, " } else { "" }, format_date(a.outcome_at.unwrap_or(a.at)))));
            if !a.note.is_empty() {
                ui.label(&a.note);
            }
        });
    }
    if let Some(a) = mine.last() {
        if let Some(c) = signup::compare(a, log) {
            let other = format!("{} ({})", c.with.site, c.with.outcome.map(|o| o.label().to_lowercase()).unwrap_or_default());
            if c.differences.is_empty() {
                ui.label(muted(format!("Nothing Silence keeps track of was different from {other}.")));
            } else {
                ui.label(muted(format!("Different from {other}:")));
                for (what, here, there) in &c.differences {
                    ui.label(format!("    {what}: {here}, there {there}"));
                }
            }
        }
    }
    ui.add_space(4.0);
    if !waiting && !mine.is_empty() {
        ui.label(muted("Did something change since?"));
    }
    let id = egui::Id::new(("went-note", domain));
    let mut note = ui.data_mut(|d| d.get_temp::<String>(id)).unwrap_or_default();
    ui.add(egui::TextEdit::singleline(&mut note).hint_text("note (optional), e.g. asked after the email code").desired_width(360.0));
    ui.horizontal_wrapped(|ui| {
        for o in Outcome::ALL {
            if ui.button(RichText::new(o.label()).color(outcome_color(o))).clicked() {
                acts.push(Action::Went(domain.to_string(), o, std::mem::take(&mut note)));
            }
        }
    });
    ui.data_mut(|d| d.insert_temp(id, note));
}

fn summary(ui: &mut Ui, label: &str, value: String, color: Color32) {
    card(ui, |ui| {
        ui.label(RichText::new(value).size(24.0).strong().color(color));
        ui.label(muted(label));
    });
}

fn result_card(ui: &mut Ui, color: Color32, add: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.6)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
}

fn step_row(ui: &mut Ui, step: Step, state: Option<&StepState>, running: bool) {
    ui.horizontal(|ui| {
        let (icon, color, detail) = match state {
            None => (if running { "○" } else { "·" }, MUTED, String::new()),
            Some(StepState::Running) => ("", ACCENT, String::new()),
            Some(StepState::Done(d)) => ("✔", GOOD, d.clone()),
            Some(StepState::Skipped(d)) => ("–", MUTED, d.clone()),
            Some(StepState::Failed(d)) => ("✘", BAD, d.clone()),
        };
        ui.add_sized([18.0, 18.0], |ui: &mut Ui| {
            if matches!(state, Some(StepState::Running)) {
                ui.spinner()
            } else {
                ui.label(RichText::new(icon).color(color).strong())
            }
        });
        let text_color = if state.is_some() { theme::TEXT } else { MUTED };
        ui.label(RichText::new(step.label()).color(text_color));
        if !detail.is_empty() {
            ui.label(RichText::new(detail).color(if color == BAD { BAD } else { MUTED }).size(12.0));
        }
    });
}

fn summary_tile(ui: &mut Ui, label: &str, value: String, color: Color32) {
    card(ui, |ui| {
        ui.label(RichText::new(value).size(22.0).strong().color(color));
        ui.label(muted(label));
    });
}

/// 2400000 > "2,400,000".
fn group_digits(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (k, c) in s.chars().enumerate() {
        if k > 0 && (s.len() - k) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}
