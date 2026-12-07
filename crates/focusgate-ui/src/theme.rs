use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke};
use std::sync::Arc;

pub const BG_CANVAS: Color32 = Color32::from_rgb(10, 13, 18);
pub const BG_SURFACE: Color32 = Color32::from_rgb(17, 22, 31);
pub const BG_SURFACE_ELEVATED: Color32 = Color32::from_rgb(23, 30, 43);
pub const BG_INPUT: Color32 = Color32::from_rgb(13, 17, 25);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(31, 41, 58);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(47, 62, 86);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(148, 163, 184);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);

pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(16, 185, 129);
pub const ACCENT_EMERALD_BG: Color32 = Color32::from_rgb(10, 48, 38);

pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
pub const ACCENT_CYAN_BG: Color32 = Color32::from_rgb(12, 47, 68);

pub const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const ACCENT_AMBER_BG: Color32 = Color32::from_rgb(58, 38, 10);

pub const ACCENT_VIOLET: Color32 = Color32::from_rgb(167, 139, 250);
pub const ACCENT_VIOLET_BG: Color32 = Color32::from_rgb(43, 27, 78);

pub const ACCENT_ROSE: Color32 = Color32::from_rgb(244, 63, 94);
pub const ACCENT_ROSE_BG: Color32 = Color32::from_rgb(63, 18, 29);

pub fn apply_theme(ctx: &egui::Context) {
    install_windows_fonts(ctx);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(16);
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.floating = true;

    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT_PRIMARY);
    v.panel_fill = BG_CANVAS;
    v.window_fill = BG_SURFACE;
    v.faint_bg_color = BG_INPUT;
    v.extreme_bg_color = BG_INPUT;
    v.code_bg_color = BG_INPUT;
    v.window_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    v.window_corner_radius = CornerRadius::same(12);

    v.widgets.noninteractive.bg_fill = BG_SURFACE;
    v.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    v.widgets.inactive.bg_fill = BG_SURFACE_ELEVATED;
    v.widgets.inactive.weak_bg_fill = BG_SURFACE_ELEVATED;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_SECONDARY);
    v.widgets.inactive.corner_radius = CornerRadius::same(8);

    v.widgets.hovered.bg_fill = Color32::from_rgb(31, 41, 59);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(31, 41, 59);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.hovered.corner_radius = CornerRadius::same(8);

    v.widgets.active.bg_fill = Color32::from_rgb(38, 51, 72);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(38, 51, 72);
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_EMERALD);
    v.widgets.active.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.active.corner_radius = CornerRadius::same(8);

    v.selection.bg_fill = ACCENT_EMERALD_BG;
    v.selection.stroke = Stroke::new(1.0, ACCENT_EMERALD);

    style.visuals = v;
    ctx.set_style(style);
}

fn install_windows_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe_ui".into(), Arc::new(FontData::from_owned(bytes)));
        if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
            list.insert(0, "segoe_ui".into());
        }
    }

    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\consola.ttf") {
        fonts
            .font_data
            .insert("consolas".into(), Arc::new(FontData::from_owned(bytes)));
        if let Some(list) = fonts.families.get_mut(&FontFamily::Monospace) {
            list.insert(0, "consolas".into());
        }
    }

    ctx.set_fonts(fonts);
}

pub fn build_app_icon() -> egui::IconData {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let cx = 15.5f32;
    let cy = 15.5f32;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * size + x) * 4;

            if dist <= 14.5 {
                // Dark obsidian rounded badge with emerald/violet aperture ring.
                let (r, g, b, a) = if dist >= 11.2 && dist <= 13.6 {
                    if dx + dy > 0.0 {
                        (16, 185, 129, 255) // Emerald
                    } else {
                        (167, 139, 250, 255) // Violet
                    }
                } else if dist <= 5.2 {
                    (56, 189, 248, 255) // Cyan core
                } else {
                    (17, 22, 31, 255)
                };
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = a;
            }
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

pub fn apply_windows_dark_titlebar() {
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    let title: Vec<u16> = "FocusGate\0".encode_utf16().collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if !hwnd.is_null() {
            let enabled: i32 = 1;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &enabled as *const i32 as *const _,
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
}
