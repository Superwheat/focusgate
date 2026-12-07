use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, FontTweak, Stroke,
    TextStyle,
};
use std::path::PathBuf;
use std::sync::Arc;

// ── Obsidian palette ───────────────────────────────────────────────────────
pub const BG_CANVAS: Color32 = Color32::from_rgb(11, 14, 20); // #0B0E14
pub const BG_SURFACE: Color32 = Color32::from_rgb(19, 24, 34); // #131822
pub const BG_SURFACE_ELEVATED: Color32 = Color32::from_rgb(26, 33, 47);
pub const BG_INPUT: Color32 = Color32::from_rgb(14, 18, 26);
pub const BG_HOVER: Color32 = Color32::from_rgb(33, 42, 59);
pub const BG_PRESSED: Color32 = Color32::from_rgb(42, 54, 76);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(36, 46, 64);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(58, 73, 99);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(160, 174, 194);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(116, 131, 153);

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

// ── Type scale (logical points) ────────────────────────────────────────────
/// Pills and uppercase section labels (always semibold).
pub const FS_CAPTION: f32 = 11.0;
/// Secondary metadata, chips and table cells.
pub const FS_SMALL: f32 = 12.0;
/// Body copy and control labels.
pub const FS_BODY: f32 = 13.0;
/// App names and emphasized row text.
pub const FS_EMPH: f32 = 14.0;
/// Small stat counters.
pub const FS_STAT: f32 = 16.0;
/// Brand title.
pub const FS_TITLE: f32 = 16.0;
/// Page titles.
pub const FS_PAGE_TITLE: f32 = 17.0;
/// Hero metric values.
pub const FS_HERO: f32 = 24.0;

// ── Control rhythm (logical points) ───────────────────────────────────────
pub const HEADER_ROW_H: f32 = 38.0;
pub const HEADER_CTRL_H: f32 = 32.0;
pub const CONTROL_H: f32 = 30.0;
pub const CHIP_H: f32 = 24.0;
pub const PILL_H: f32 = 20.0;

const SEMIBOLD_FAMILY: &str = "semibold";

// Font metrics (font units, 2048 upm), read from the Windows font files.
// egui sizes a font so that `size` points == 1 em and rasterises it at a pixel
// scale of `round(size * ppp * (ascent + descent) / upm)`; `FontTweak::y_offset_factor`
// is a fraction of that *scale*, not of the em.
//
// Segoe UI / Semibold: hhea ascent 2210, descent 514, cap height 1434.
// Consolas:            hhea ascent 1521, descent 527, line gap 350, cap height 1307.
const SEGOE_SCALE_PER_EM: f32 = (2210.0 + 514.0) / 2048.0;
const SEGOE_CAP_PER_SCALE: f32 = 1434.0 / (2210.0 + 514.0);
// Consolas' ascent + descent (1521 + 527) is exactly its 2048 upm.
const CONSOLAS_SCALE_PER_EM: f32 = 1.0;
const CONSOLAS_CAP_PER_SCALE: f32 = 1307.0 / (1521.0 + 527.0);

// Glyph-only shifts that put each font's cap-height band on the centre of its
// own line box, so plain labels and text fields (which egui centres by line
// box) line up with the cap-centred pills/buttons in `widgets.rs`:
// egui puts the baseline `ascent` below the box top (line gap goes below), so
// Segoe's cap band centre is (2210 - 1434/2) - 2724/2 = 131 units below the box
// centre → -131/2724, and Consolas' is (1521 - 1307/2) - 2398/2 = -331.5 units
// (above) → +331.5/2048.
const SEGOE_Y_OFFSET_FACTOR: f32 = -131.0 / 2724.0;
const CONSOLAS_Y_OFFSET_FACTOR: f32 = 331.5 / 2048.0;

pub fn regular(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD_FAMILY.into()))
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

/// Exact cap height of `font` in points as egui rasterises it at this DPI
/// (fractional, unlike the `H` glyph bitmap whose top row is only partly inked).
pub fn cap_height(font: &FontId, pixels_per_point: f32) -> f32 {
    let (scale_per_em, cap_per_scale) = match font.family {
        FontFamily::Monospace => (CONSOLAS_SCALE_PER_EM, CONSOLAS_CAP_PER_SCALE),
        _ => (SEGOE_SCALE_PER_EM, SEGOE_CAP_PER_SCALE),
    };
    let scale_px = (font.size * pixels_per_point * scale_per_em).round();
    scale_px * cap_per_scale / pixels_per_point
}

/// Blend two opaque colours in sRGB space.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    a.lerp_to_gamma(b, t)
}

pub fn apply_theme(ctx: &egui::Context) {
    install_windows_fonts(ctx);

    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (TextStyle::Small, regular(FS_CAPTION)),
        (TextStyle::Body, regular(FS_BODY)),
        (TextStyle::Button, regular(FS_BODY)),
        (TextStyle::Monospace, mono(FS_SMALL)),
        (TextStyle::Heading, semibold(FS_PAGE_TITLE)),
    ]
    .into();

    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 5.0);
    style.spacing.interact_size = egui::vec2(40.0, CHIP_H);
    style.spacing.icon_width = 16.0;
    style.spacing.icon_width_inner = 9.0;
    style.spacing.icon_spacing = 8.0;
    style.spacing.slider_width = 160.0;
    style.spacing.window_margin = egui::Margin::same(16);
    style.spacing.menu_margin = egui::Margin::same(6);
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.floating = true;

    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT_PRIMARY);
    v.panel_fill = BG_CANVAS;
    v.window_fill = BG_SURFACE;
    v.faint_bg_color = Color32::from_rgb(23, 29, 41);
    v.extreme_bg_color = BG_INPUT;
    v.code_bg_color = BG_INPUT;
    v.window_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(8);
    v.text_cursor.stroke = Stroke::new(1.5, ACCENT_EMERALD);

    v.widgets.noninteractive.bg_fill = BG_SURFACE;
    v.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    v.widgets.inactive.bg_fill = BG_SURFACE_ELEVATED;
    v.widgets.inactive.weak_bg_fill = BG_SURFACE_ELEVATED;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    v.widgets.inactive.fg_stroke = Stroke::new(1.5, TEXT_SECONDARY);
    v.widgets.inactive.corner_radius = CornerRadius::same(6);

    v.widgets.hovered.bg_fill = BG_HOVER;
    v.widgets.hovered.weak_bg_fill = BG_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    v.widgets.hovered.fg_stroke = Stroke::new(1.5, TEXT_PRIMARY);
    v.widgets.hovered.corner_radius = CornerRadius::same(6);
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.bg_fill = BG_PRESSED;
    v.widgets.active.weak_bg_fill = BG_PRESSED;
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_EMERALD);
    v.widgets.active.fg_stroke = Stroke::new(1.5, TEXT_PRIMARY);
    v.widgets.active.corner_radius = CornerRadius::same(6);
    v.widgets.active.expansion = 0.0;

    v.widgets.open = v.widgets.hovered;

    v.selection.bg_fill = Color32::from_rgb(14, 92, 70);
    v.selection.stroke = Stroke::new(1.5, ACCENT_EMERALD);

    style.visuals = v;
    ctx.set_style(style);
}

fn install_windows_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let fonts_dir = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("Fonts");

    let segoe = FontTweak {
        y_offset_factor: SEGOE_Y_OFFSET_FACTOR,
        ..FontTweak::default()
    };
    let consolas = FontTweak {
        y_offset_factor: CONSOLAS_Y_OFFSET_FACTOR,
        ..FontTweak::default()
    };

    let mut proportional = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let mut monospace = fonts
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();
    let mut semibold_chain = proportional.clone();

    if load_font(&mut fonts, &fonts_dir, "segoe_ui", "segoeui.ttf", segoe) {
        proportional.insert(0, "segoe_ui".into());
        semibold_chain.insert(0, "segoe_ui".into());
    }
    if load_font(
        &mut fonts,
        &fonts_dir,
        "segoe_ui_semibold",
        "seguisb.ttf",
        segoe,
    ) {
        semibold_chain.insert(0, "segoe_ui_semibold".into());
    }
    if load_font(&mut fonts, &fonts_dir, "consolas", "consola.ttf", consolas) {
        monospace.insert(0, "consolas".into());
    }

    fonts
        .families
        .insert(FontFamily::Proportional, proportional);
    fonts.families.insert(FontFamily::Monospace, monospace);
    fonts
        .families
        .insert(FontFamily::Name(SEMIBOLD_FAMILY.into()), semibold_chain);

    ctx.set_fonts(fonts);
}

fn load_font(
    fonts: &mut FontDefinitions,
    dir: &std::path::Path,
    key: &str,
    file: &str,
    tweak: FontTweak,
) -> bool {
    match std::fs::read(dir.join(file)) {
        Ok(bytes) => {
            fonts.font_data.insert(
                key.into(),
                Arc::new(FontData::from_owned(bytes).tweak(tweak)),
            );
            true
        }
        Err(_) => false,
    }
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
                let (r, g, b, a) = if (11.2..=13.6).contains(&dist) {
                    if dx + dy > 0.0 {
                        (16, 185, 129, 255) // Emerald
                    } else {
                        (167, 139, 250, 255) // Violet
                    }
                } else if dist <= 5.2 {
                    (56, 189, 248, 255) // Cyan core
                } else {
                    (19, 24, 34, 255)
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
