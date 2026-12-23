//! silence-app: the Silence window (egui). All the work is done by `silence-core`.
//!
//! Options:
//!   --demo                 explore with sample identities and pretend services
//!   --tab <name>           start on identities, dashboard, browsers, setup or new
//!   --screenshot <file>    draw ~120 frames, save the window as a PNG and exit (used by checks;
//!                          the window opens without taking focus)

mod app;
mod brokers;
mod demo;
mod guide;
mod theme;
mod ui;
mod update;
mod updates;

fn main() -> eframe::Result<()> {
    // Started by an update: let the old copy finish quitting first.
    update::wait_for_old_copy();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("Silence {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let screenshot = args.iter().position(|a| a == "--screenshot").and_then(|i| args.get(i + 1)).map(std::path::PathBuf::from);
    let demo = args.iter().any(|a| a == "--demo");
    // `--tab <identities|dashboard|browsers|setup|new>`: the screen to start on.
    let tab = args.iter().position(|a| a == "--tab").and_then(|i| args.get(i + 1)).cloned();
    // `--brokers`: start as just the Data brokers window.
    let brokers_only = args.iter().any(|a| a == "--brokers");
    let tab = if brokers_only { Some("brokers-only".to_string()) } else { tab };

    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_title(if brokers_only { "Silence — Data brokers" } else { "Silence" })
        .with_app_id("silence")
        .with_inner_size([1240.0, 780.0])
        .with_min_inner_size([900.0, 560.0]);
    if screenshot.is_some() {
        // SILENCE_SHOT_HEIGHT: a taller picture, to see a whole page.
        if let Some(h) = std::env::var("SILENCE_SHOT_HEIGHT").ok().and_then(|v| v.parse().ok()) {
            viewport = viewport.with_inner_size([1240.0, h]);
        }
        viewport = viewport.with_active(false);
        #[cfg(target_os = "windows")]
        {
            viewport = viewport.with_window_level(eframe::egui::WindowLevel::AlwaysOnBottom);
        }
    }

    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions { viewport, ..Default::default() };
    #[cfg(target_os = "macos")]
    if screenshot.is_some() {
        use winit::platform::macos::EventLoopBuilderExtMacOS;
        options.event_loop_builder = Some(Box::new(|b| {
            b.with_activate_ignoring_other_apps(false);
        }));
    }

    eframe::run_native("silence", options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, screenshot, demo, tab)))))
}
