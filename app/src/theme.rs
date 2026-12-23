//! Colours, spacing and a few small custom widgets.

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Sense, Stroke, Ui, Vec2};

pub const BG: Color32 = Color32::from_rgb(0x12, 0x14, 0x19);
pub const PANEL: Color32 = Color32::from_rgb(0x17, 0x1a, 0x21);
pub const CARD: Color32 = Color32::from_rgb(0x1e, 0x22, 0x2b);
pub const CARD_HI: Color32 = Color32::from_rgb(0x26, 0x2b, 0x37);
pub const BORDER: Color32 = Color32::from_rgb(0x2c, 0x31, 0x3d);
pub const TEXT: Color32 = Color32::from_rgb(0xe4, 0xe7, 0xee);
pub const MUTED: Color32 = Color32::from_rgb(0x8b, 0x93, 0xa5);
pub const ACCENT: Color32 = Color32::from_rgb(0x6e, 0x8b, 0xff);
pub const GOOD: Color32 = Color32::from_rgb(0x3d, 0xd6, 0x8c);
pub const WARN: Color32 = Color32::from_rgb(0xff, 0xb0, 0x3b);
pub const BAD: Color32 = Color32::from_rgb(0xff, 0x5c, 0x6c);

pub fn apply(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = PANEL;
    v.window_fill = CARD;
    v.extreme_bg_color = BG;
    v.faint_bg_color = CARD;
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = ACCENT.gamma_multiply(0.45);
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    v.window_stroke = Stroke::new(1.0_f32, BORDER);
    v.window_corner_radius = CornerRadius::same(10);
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.corner_radius = CornerRadius::same(6);
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.inactive.weak_bg_fill = CARD_HI;
    v.widgets.inactive.bg_fill = CARD_HI;
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x30, 0x36, 0x45);
    v.widgets.hovered.bg_fill = Color32::from_rgb(0x30, 0x36, 0x45);
    v.widgets.active.weak_bg_fill = ACCENT.gamma_multiply(0.6);
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 7.0);
        s.spacing.button_padding = Vec2::new(10.0, 5.0);
        s.spacing.interact_size.y = 26.0;
    });
}

pub fn card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
}

pub fn heading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(19.0).strong());
}

pub fn section(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text.to_uppercase()).size(11.0).color(MUTED).strong());
}

pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(MUTED)
}

/// A small rounded label ("VPN", "leak?").
pub fn pill(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.18))
        .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.7)))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).color(color).strong());
        });
}

pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.5, color);
    ui.painter().circle_stroke(rect.center(), 6.0, Stroke::new(1.0_f32, color.gamma_multiply(0.35)));
}

/// An on/off switch. Returns true when clicked.
pub fn toggle(ui: &mut Ui, on: bool) -> egui::Response {
    let size = Vec2::new(32.0, 18.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_responsive(response.id, on);
        let bg = if on { GOOD.gamma_multiply(0.85) } else { Color32::from_rgb(0x3a, 0x40, 0x4e) };
        ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
        let x = egui::lerp((rect.left() + 9.0)..=(rect.right() - 9.0), t);
        ui.painter().circle_filled(egui::pos2(x, rect.center().y), 7.0, Color32::WHITE);
    }
    response
}

/// The app's mark: a shield-like rounded square with a key slot.
pub fn logo(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect.shrink(1.0), CornerRadius::same(7), ACCENT);
    p.circle_filled(rect.center() - Vec2::new(0.0, 3.0), 4.0, PANEL);
    p.rect_filled(
        egui::Rect::from_center_size(rect.center() + Vec2::new(0.0, 4.0), Vec2::new(3.0, 8.0)),
        CornerRadius::same(1),
        PANEL,
    );
}

pub fn primary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(Color32::WHITE).strong()).fill(ACCENT)
}
