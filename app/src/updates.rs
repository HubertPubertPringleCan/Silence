//! Finding, downloading and starting new versions: a bar across the top of the window when one is
//! ready, the version in the top bar, and the Updates card in Setup.

use crate::app::{App, NoticeLevel};
use crate::theme::{self, card, muted, section, ACCENT, BAD, GOOD};
use crate::update::{self, UpdateInfo};
use eframe::egui::{self, Align, Color32, Layout, Margin, RichText, Ui};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// First automatic look this long after start, then this often.
const FIRST_CHECK: Duration = Duration::from_secs(20);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);

#[derive(Clone)]
pub enum UpdateState {
    Idle,
    Checking,
    UpToDate,
    /// Newer version out; `installable`: Silence can put it in place itself.
    Available { info: UpdateInfo, installable: bool },
    Downloading { info: UpdateInfo, got: Arc<AtomicU64> },
    /// Downloaded and in place: restarting starts it.
    Ready { info: UpdateInfo, path: PathBuf },
    Failed(String),
}

pub struct Updates {
    state: Arc<Mutex<UpdateState>>,
    checked: Option<Instant>,
    started: Instant,
    /// "Later" was pressed on the bar.
    dismissed: bool,
}

impl Default for Updates {
    fn default() -> Self {
        Self { state: Arc::new(Mutex::new(UpdateState::Idle)), checked: None, started: Instant::now(), dismissed: false }
    }
}

impl Updates {
    fn get(&self) -> UpdateState {
        self.state.lock().unwrap().clone()
    }
}

fn download(st: &Arc<Mutex<UpdateState>>, ctx: &egui::Context, info: UpdateInfo, path: PathBuf, got: Arc<AtomicU64>) {
    // Repaint while it downloads, for the progress bar.
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (c2, d2) = (ctx.clone(), done.clone());
    std::thread::spawn(move || {
        while !d2.load(Ordering::Relaxed) {
            c2.request_repaint();
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    let next = match update::install(&info, &path, got) {
        Ok(()) => UpdateState::Ready { info, path },
        Err(e) => UpdateState::Failed(e),
    };
    done.store(true, Ordering::Relaxed);
    *st.lock().unwrap() = next;
    ctx.request_repaint();
}

impl App {
    /// Look for a newer version in the background; with `install`, also download it.
    pub fn check_for_update(&mut self, ctx: &egui::Context, install: bool) {
        let st = self.upd.state.clone();
        if matches!(*st.lock().unwrap(), UpdateState::Checking | UpdateState::Downloading { .. } | UpdateState::Ready { .. }) {
            return;
        }
        *st.lock().unwrap() = UpdateState::Checking;
        self.upd.checked = Some(Instant::now());
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let next = match update::check() {
                Ok(None) => UpdateState::UpToDate,
                Ok(Some(info)) => match update::replaceable_appimage() {
                    Some(path) if install => {
                        let got = Arc::new(AtomicU64::new(0));
                        *st.lock().unwrap() = UpdateState::Downloading { info: info.clone(), got: got.clone() };
                        ctx.request_repaint();
                        download(&st, &ctx, info, path, got);
                        return;
                    }
                    p => UpdateState::Available { info, installable: p.is_some() },
                },
                Err(e) => UpdateState::Failed(e),
            };
            *st.lock().unwrap() = next;
            ctx.request_repaint();
        });
    }

    fn start_download(&mut self, ctx: &egui::Context, info: UpdateInfo) {
        let Some(path) = update::replaceable_appimage() else { return };
        let st = self.upd.state.clone();
        let got = Arc::new(AtomicU64::new(0));
        *st.lock().unwrap() = UpdateState::Downloading { info: info.clone(), got: got.clone() };
        let ctx = ctx.clone();
        std::thread::spawn(move || download(&st, &ctx, info, path, got));
    }

    /// Quit and start the new version.
    fn restart_into_update(&mut self, ctx: &egui::Context, path: &std::path::Path) {
        match update::relaunch(path) {
            Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Err(e) => self.say(e, NoticeLevel::Bad),
        }
    }

    fn set_auto_update(&mut self, on: bool) {
        if self.b.demo {
            self.say("Demo: nothing is saved in demo mode", NoticeLevel::Info);
            return;
        }
        let Some(p) = self.paths.clone() else { return };
        match silence_core::config::set_section_value(&p.config_file, "gui", "auto_update", if on { "true" } else { "false" }) {
            Ok(()) => self.reload_config(),
            Err(e) => self.say(format!("Couldn't save: {e}"), NoticeLevel::Bad),
        }
    }

    /// Automatic checks (on unless turned off in Setup; never in demo mode).
    pub fn update_upkeep(&mut self, ctx: &egui::Context) {
        // Tests point SILENCE_UPDATE_URL at a local copy and check at once.
        let test = std::env::var_os("SILENCE_UPDATE_URL").is_some();
        if (self.screenshot.is_some() && !test) || self.b.demo || !self.b.cfg.gui.auto_update {
            return;
        }
        let due = match self.upd.checked {
            None => self.upd.started.elapsed() >= if test { Duration::from_secs(1) } else { FIRST_CHECK },
            Some(t) => t.elapsed() >= CHECK_EVERY,
        };
        if due {
            self.check_for_update(ctx, true);
        }
        // Test only: press "Restart now" as soon as an update is ready.
        if test && std::env::var_os("SILENCE_TEST_RESTART").is_some() {
            if let UpdateState::Ready { path, .. } = self.upd.get() {
                std::env::remove_var("SILENCE_TEST_RESTART");
                self.restart_into_update(ctx, &path);
            }
        }
        ctx.request_repaint_after(Duration::from_secs(30));
    }

    /// The bar across the top of the window when a new version is ready (or out but not
    /// installable here).
    pub fn update_bar(&mut self, ctx: &egui::Context) {
        if self.upd.dismissed {
            return;
        }
        let state = self.upd.get();
        let (text, ready) = match &state {
            UpdateState::Ready { info, path } => (format!("Silence {} is ready.", info.version), Some(path.clone())),
            UpdateState::Available { info, installable: false } => (format!("Silence {} is out.", info.version), None),
            _ => return,
        };
        egui::TopBottomPanel::top("update-bar")
            .frame(egui::Frame::new().fill(ACCENT.gamma_multiply(0.35)).inner_margin(Margin::symmetric(14, 7)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("⬆").size(15.0).color(Color32::WHITE));
                    ui.label(RichText::new(&text).strong().color(Color32::WHITE));
                    match &ready {
                        Some(path) => {
                            ui.label(RichText::new("It starts the next time Silence opens, or now:").color(Color32::from_white_alpha(210)));
                            if ui.add(egui::Button::new(RichText::new("Restart now").strong().color(Color32::WHITE)).fill(ACCENT)).clicked() {
                                let p = path.clone();
                                self.restart_into_update(ctx, &p);
                            }
                        }
                        None => {
                            ui.label(RichText::new("This copy can't update itself.").color(Color32::from_white_alpha(210)));
                            if ui.add(egui::Button::new(RichText::new("Download page").color(Color32::WHITE)).fill(ACCENT)).clicked() {
                                ctx.open_url(egui::OpenUrl::new_tab(update::releases_page()));
                            }
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(egui::Button::new(RichText::new("Later").color(Color32::WHITE)).frame(false)).clicked() {
                            self.upd.dismissed = true;
                        }
                    });
                });
            });
    }

    /// The version in the top bar, lit up when there's an update.
    pub fn version_badge(&mut self, ui: &mut Ui) {
        let state = self.upd.get();
        let (text, color) = match &state {
            UpdateState::Ready { info, .. } | UpdateState::Available { info, .. } => (format!("v{} · ⬆ {}", update::current(), info.version), ACCENT),
            UpdateState::Downloading { info, .. } => (format!("v{} · ⬇ {}", update::current(), info.version), ACCENT),
            _ => (format!("v{}", update::current()), theme::MUTED),
        };
        let r = ui.add(egui::Button::new(RichText::new(text).size(11.5).color(color)).frame(false)).on_hover_text("Version and updates (in Setup)");
        if r.clicked() {
            self.tab = crate::app::Tab::Setup;
        }
    }

    /// Setup → Updates.
    pub fn updates_card(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        card(ui, |ui| {
            section(ui, "Updates");
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Silence {}", update::current())).size(16.0).strong());
                if update::replaceable_appimage().is_none() {
                    ui.label(muted("· not an AppImage Silence can replace, so new versions are only announced"));
                }
            });
            let mut auto = self.b.cfg.gui.auto_update;
            if ui
                .checkbox(&mut auto, "Check for updates and download them automatically")
                .on_hover_text("Every 6 hours Silence asks github.com whether there's a newer version. Nothing about you or your identities is sent.")
                .changed()
            {
                self.set_auto_update(auto);
            }
            ui.add_space(4.0);
            let state = self.upd.get();
            match &state {
                UpdateState::Idle => {}
                UpdateState::Checking => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Checking…");
                    });
                }
                UpdateState::UpToDate => {
                    ui.label(RichText::new("✔ You have the newest version.").color(GOOD));
                }
                UpdateState::Failed(e) => {
                    ui.label(RichText::new(format!("✖ {e}")).color(BAD));
                }
                UpdateState::Available { info, installable } => {
                    ui.label(RichText::new(format!("Silence {} is out.", info.version)).color(ACCENT).strong());
                    if *installable {
                        if ui.button(format!("⬇ Download and install ({:.1} MB)", info.size as f64 / 1e6)).clicked() {
                            self.start_download(&ctx, info.clone());
                        }
                    } else if ui.button("Open the download page").clicked() {
                        ctx.open_url(egui::OpenUrl::new_tab(update::releases_page()));
                    }
                }
                UpdateState::Downloading { info, got } => {
                    let done = got.load(Ordering::Relaxed);
                    let frac = if info.size > 0 { done as f32 / info.size as f32 } else { 0.0 };
                    ui.add(
                        egui::ProgressBar::new(frac.min(1.0))
                            .desired_width(380.0)
                            .text(format!("Downloading Silence {} · {:.1} of {:.1} MB", info.version, done as f64 / 1e6, info.size as f64 / 1e6)),
                    );
                }
                UpdateState::Ready { info, path } => {
                    ui.label(RichText::new(format!("✔ Silence {} is downloaded and ready.", info.version)).color(GOOD).strong());
                    if ui.button("Restart now").clicked() {
                        let p = path.clone();
                        self.restart_into_update(&ctx, &p);
                    }
                }
            }
            let busy = matches!(state, UpdateState::Checking | UpdateState::Downloading { .. });
            if !matches!(state, UpdateState::Ready { .. }) && ui.add_enabled(!busy, egui::Button::new("⟳ Check for updates")).clicked() {
                let auto = self.b.cfg.gui.auto_update;
                self.check_for_update(&ctx, auto);
            }
        });
    }
}
