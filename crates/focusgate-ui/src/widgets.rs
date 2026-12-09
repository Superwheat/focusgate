//! Pixel-exact building blocks for the FocusGate UI.
//!
//! Every inline element allocates a fixed height and paints its text centred in
//! that box, so rows never drift off-centre when items of different sizes share a
//! line. Every element also has a matching `*_width` function, which lets a row
//! decide *before* layout whether its left and right clusters fit side by side or
//! must stack, so nothing is ever clipped at the window edge.

use crate::theme::*;
use eframe::egui::{
    epaint::RectShape, text::LayoutJob, Align, Color32, CornerRadius, CursorIcon, Direction,
    FontId, Galley, Layout, Margin, Pos2, Rect, Response, RichText, Sense, Shape, Stroke,
    StrokeKind, TextEdit, TextFormat, Ui, UiBuilder, Vec2, WidgetInfo, WidgetType,
};
use std::sync::Arc;

const EYEBROW_TRACKING: f32 = 0.6;
const SEGMENT_INSET: f32 = 3.0;
const SEGMENT_GAP: f32 = 2.0;
const CARET_W: f32 = 9.0;
const CARET_GAP: f32 = 8.0;
pub const DISCLOSURE_W: f32 = 20.0;

/// Colour recipe for a painted button or chip.
#[derive(Clone, Copy)]
pub struct Tone {
    pub fg: Color32,
    pub fill: Color32,
    pub stroke: Color32,
}

impl Tone {
    /// Borderless text button (inactive tabs, unselected segments).
    pub const QUIET: Tone = Tone {
        fg: TEXT_SECONDARY,
        fill: Color32::TRANSPARENT,
        stroke: Color32::TRANSPARENT,
    };
    /// Hairline-outlined button (unselected filters).
    pub const OUTLINE: Tone = Tone {
        fg: TEXT_SECONDARY,
        fill: Color32::TRANSPARENT,
        stroke: BORDER_SUBTLE,
    };
    /// Raised surface (selected tab/filter, neutral actions).
    pub const RAISED: Tone = Tone {
        fg: TEXT_PRIMARY,
        fill: BG_SURFACE_ELEVATED,
        stroke: BORDER_STRONG,
    };
    /// Recessed, switched-off chip.
    pub const MUTED: Tone = Tone {
        fg: TEXT_MUTED,
        fill: BG_INPUT,
        stroke: BORDER_SUBTLE,
    };

    /// The one accent: something that is switched on.
    pub const ON: Tone = Tone {
        fg: ACCENT,
        fill: ACCENT_BG,
        stroke: Color32::from_rgb(34, 92, 69),
    };
}

/// A single option in a [`segmented`] control.
pub struct Segment<'a> {
    pub label: &'a str,
    pub tip: &'a str,
}

pub fn galley(ui: &Ui, text: &str, font: FontId, color: Color32) -> Arc<Galley> {
    ui.fonts(|f| f.layout_no_wrap(text.to_owned(), font, color))
}

pub fn text_width(ui: &Ui, text: &str, font: FontId) -> f32 {
    galley(ui, text, font, TEXT_PRIMARY).size().x
}

/// Total width of `widths` laid out in a row with the ui's item spacing.
pub fn row_width(ui: &Ui, widths: &[f32]) -> f32 {
    let gaps = widths.len().saturating_sub(1) as f32 * ui.spacing().item_spacing.x;
    widths.iter().sum::<f32>() + gaps
}

/// Snaps a frame to whole physical pixels, keeping its height a fixed pixel
/// count wherever it lands, so identical controls render identically.
pub fn snap_rect(ui: &Ui, rect: Rect) -> Rect {
    let ppp = ui.ctx().pixels_per_point();
    let px = |v: f32| (v * ppp).round() / ppp;
    Rect::from_min_size(
        Pos2::new(px(rect.left()), px(rect.top())),
        Vec2::new(px(rect.width()), px(rect.height())),
    )
}

/// Galley-relative `(cap_top, baseline)` of `font`. The baseline is the foot of
/// the rasterised `H`, so it already includes the theme's `FontTweak` and egui's
/// pixel snapping; the cap height is the font's exact (fractional) one, because
/// the `H` bitmap's top row is only partly inked.
pub fn cap_band(ui: &Ui, font: &FontId) -> (f32, f32) {
    let g = galley(ui, "H", font.clone(), TEXT_PRIMARY);
    match g.rows.first().and_then(|r| r.glyphs.first()) {
        Some(h) if !h.uv_rect.is_nothing() => {
            let baseline = h.pos.y + h.uv_rect.offset.y + h.uv_rect.size.y;
            (
                baseline - cap_height(font, ui.ctx().pixels_per_point()),
                baseline,
            )
        }
        _ => (0.0, g.size().y),
    }
}

fn galley_font(galley: &Galley) -> FontId {
    galley
        .job
        .sections
        .first()
        .map(|s| s.format.font_id.clone())
        .unwrap_or_default()
}

/// Top of a galley whose cap-height band (cap top to baseline) is centred on
/// `center_y`. Centring the line box instead leaves Segoe's descender slack
/// below the text, which reads as text riding high. Snapped to the pixel grid;
/// an odd leftover pixel goes above the text.
pub fn cap_centered_top(ui: &Ui, galley: &Galley, center_y: f32) -> f32 {
    let ppp = ui.ctx().pixels_per_point();
    let (cap_top, baseline) = cap_band(ui, &galley_font(galley));
    let top_px = (center_y - (cap_top + baseline) * 0.5) * ppp;
    (top_px + 0.51).floor() / ppp
}

fn paint_centered(ui: &Ui, rect: Rect, galley: Arc<Galley>) {
    let ppp = ui.ctx().pixels_per_point();
    let x = ((rect.center().x - galley.size().x * 0.5) * ppp).round() / ppp;
    let y = cap_centered_top(ui, &galley, rect.center().y);
    ui.painter().galley(Pos2::new(x, y), galley, TEXT_PRIMARY);
}

/// Single-line, non-wrapping text whose width matches [`text_width`] exactly.
pub fn text(ui: &mut Ui, text: &str, font: FontId, color: Color32) -> Response {
    let g = galley(ui, text, font, color);
    let (rect, resp) = ui.allocate_exact_size(g.size(), Sense::hover());
    ui.painter().galley(rect.min, g, color);
    resp
}

/// Fixed-width table cell, text right-aligned and cap-centred, so a column lines up down the
/// list whatever the values are.
pub fn cell(
    ui: &mut Ui,
    text: &str,
    width: f32,
    height: f32,
    font: FontId,
    color: Color32,
) -> Response {
    let g = galley(ui, text, font, color);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    if ui.is_rect_visible(rect) {
        let ppp = ui.ctx().pixels_per_point();
        let x = ((rect.right() - g.size().x) * ppp).round() / ppp;
        let y = cap_centered_top(ui, &g, rect.center().y);
        ui.painter().galley(Pos2::new(x, y), g, color);
    }
    resp
}

pub fn eyebrow_galley(ui: &Ui, text: &str) -> Arc<Galley> {
    let job = LayoutJob::single_section(
        text.to_owned(),
        TextFormat {
            font_id: semibold(FS_CAPTION),
            color: TEXT_MUTED,
            extra_letter_spacing: EYEBROW_TRACKING,
            ..TextFormat::default()
        },
    );
    ui.fonts(|f| f.layout_job(job))
}

pub fn eyebrow_width(ui: &Ui, text: &str) -> f32 {
    eyebrow_galley(ui, text).size().x
}

/// Tracked, uppercase section label occupying a pill-height slot.
pub fn eyebrow(ui: &mut Ui, text: &str) -> Response {
    let g = eyebrow_galley(ui, text);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(g.size().x, PILL_H), Sense::hover());
    let rect = snap_rect(ui, rect);
    let pos = Pos2::new(rect.left(), cap_centered_top(ui, &g, rect.center().y));
    ui.painter().galley(pos, g, TEXT_MUTED);
    resp
}

fn pad_x(height: f32) -> f32 {
    (height * 0.42).round()
}

fn radius(height: f32) -> CornerRadius {
    CornerRadius::same(if height >= 30.0 { 8 } else { 6 })
}

fn interact_colors(resp: &Response, tone: Tone) -> (Color32, Color32) {
    let fill = if resp.is_pointer_button_down_on() {
        mix(tone.fill, tone.fg, 0.18)
    } else if resp.hovered() {
        mix(tone.fill, tone.fg, 0.10)
    } else {
        tone.fill
    };
    let stroke = if resp.has_focus() {
        TEXT_SECONDARY
    } else if resp.hovered() {
        mix(tone.stroke, tone.fg, 0.35)
    } else {
        tone.stroke
    };
    (fill, stroke)
}

fn paint_button(ui: &Ui, rect: Rect, resp: &Response, g: Arc<Galley>, tone: Tone) {
    if ui.is_rect_visible(rect) {
        let rect = snap_rect(ui, rect);
        let (fill, stroke) = interact_colors(resp, tone);
        ui.painter().rect(
            rect,
            radius(rect.height()),
            fill,
            Stroke::new(1.0, stroke),
            StrokeKind::Inside,
        );
        paint_centered(ui, rect, g);
    }
}

fn finish(ui: &Ui, resp: Response, label: &str) -> Response {
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, ui.is_enabled(), label));
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

pub fn button_width(ui: &Ui, text: &str, font: FontId, height: f32) -> f32 {
    text_width(ui, text, font) + 2.0 * pad_x(height)
}

/// Fixed-height button with dead-centre text.
pub fn button(ui: &mut Ui, text: &str, font: FontId, tone: Tone, height: f32) -> Response {
    let g = galley(ui, text, font, tone.fg);
    let size = Vec2::new(g.size().x + 2.0 * pad_x(height), height);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    paint_button(ui, rect, &resp, g, tone);
    finish(ui, resp, text)
}

/// A button for an action that undoes FocusGate's work: quiet until the pointer is on it, then
/// red, so it is not pressed by accident.
pub fn danger_button(ui: &mut Ui, text: &str, font: FontId, height: f32) -> Response {
    let width = text_width(ui, text, font.clone()) + 2.0 * pad_x(height);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let tone = if resp.hovered() || resp.is_pointer_button_down_on() {
        Tone {
            fg: DANGER,
            fill: DANGER_BG,
            stroke: DANGER,
        }
    } else {
        Tone::OUTLINE
    };
    let g = galley(ui, text, font, tone.fg);
    paint_button(ui, rect, &resp, g, tone);
    finish(ui, resp, text)
}

const TAB_PAD_X: f32 = 12.0;

pub fn tab_width(ui: &Ui, text: &str) -> f32 {
    text_width(ui, text, semibold(FS_BODY)) + 2.0 * TAB_PAD_X
}

/// A page tab in the top bar: plain text as tall as the bar, underlined on the bar's bottom
/// edge when it is the open page.
pub fn tab(ui: &mut Ui, text: &str, selected: bool, height: f32) -> Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(tab_width(ui, text), height), Sense::click());
    if ui.is_rect_visible(rect) {
        let color = if selected || resp.hovered() {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        };
        let g = galley(ui, text, semibold(FS_BODY), color);
        paint_centered(ui, rect, g);
        if selected {
            let line = snap_rect(
                ui,
                Rect::from_min_max(
                    Pos2::new(rect.left() + TAB_PAD_X, rect.bottom() - 2.0),
                    Pos2::new(rect.right() - TAB_PAD_X, rect.bottom()),
                ),
            );
            ui.painter().rect_filled(line, CornerRadius::ZERO, TEXT_PRIMARY);
        }
    }
    finish(ui, resp, text)
}

/// Square button with a drawn gear, raised while the settings page is open.
pub fn gear_button(ui: &mut Ui, selected: bool, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    if ui.is_rect_visible(rect) {
        let rect = snap_rect(ui, rect);
        let tone = if selected { Tone::RAISED } else { Tone::QUIET };
        let (fill, stroke) = interact_colors(&resp, tone);
        ui.painter().rect(
            rect,
            radius(rect.height()),
            fill,
            Stroke::new(1.0, stroke),
            StrokeKind::Inside,
        );
        let color = if selected || resp.hovered() {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        };
        let c = rect.center();
        if let Some(font) = icon_font(16.0) {
            let g = galley(ui, &ICON_SETTINGS.to_string(), font, color);
            let ppp = ui.ctx().pixels_per_point();
            let px = |v: f32| (v * ppp).round() / ppp;
            let pos = Pos2::new(px(c.x - g.size().x * 0.5), px(c.y - g.size().y * 0.5));
            ui.painter().galley(pos, g, color);
        } else {
            for k in 0..8 {
                let d = Vec2::angled(k as f32 * std::f32::consts::TAU / 8.0);
                ui.painter()
                    .line_segment([c + d * 4.8, c + d * 7.2], Stroke::new(2.6, color));
            }
            ui.painter().circle_stroke(c, 4.3, Stroke::new(2.0, color));
        }
    }
    finish(ui, resp, "Settings")
}

/// The three window buttons of the top bar.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Caption {
    Minimize,
    Maximize,
    Restore,
    Close,
}

/// A window button as Windows draws them: flat, as tall as the bar, red only for a hovered
/// close.
pub fn caption_button(ui: &mut Ui, kind: Caption, size: Vec2) -> Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if ui.is_rect_visible(rect) {
        let hot = resp.hovered() || resp.is_pointer_button_down_on();
        let (fill, fg) = match (kind, hot) {
            (Caption::Close, true) => (Color32::from_rgb(196, 43, 28), Color32::WHITE),
            (_, true) => (BG_HOVER, TEXT_PRIMARY),
            _ => (Color32::TRANSPARENT, TEXT_SECONDARY),
        };
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::ZERO, fill);
        // Glyphs sit on whole pixels so their one-pixel lines stay sharp.
        let ppp = ui.ctx().pixels_per_point();
        let px = |v: f32| (v * ppp).round() / ppp;
        let half = 0.5 / ppp;
        let c = Pos2::new(px(rect.center().x), px(rect.center().y));
        let line = Stroke::new(1.0, fg);
        match kind {
            Caption::Minimize => {
                painter.hline(c.x - 5.0..=c.x + 5.0, c.y + half, line);
            }
            Caption::Maximize => {
                painter.rect_stroke(
                    Rect::from_center_size(c, Vec2::splat(10.0)),
                    CornerRadius::same(1),
                    line,
                    StrokeKind::Inside,
                );
            }
            Caption::Restore => {
                painter.rect_stroke(
                    Rect::from_min_size(Pos2::new(c.x - 5.0, c.y - 3.0), Vec2::splat(8.0)),
                    CornerRadius::same(1),
                    line,
                    StrokeKind::Inside,
                );
                let back = [
                    Pos2::new(c.x - 3.0 + half, c.y - 3.0),
                    Pos2::new(c.x - 3.0 + half, c.y - 5.0 + half),
                    Pos2::new(c.x + 5.0 - half, c.y - 5.0 + half),
                    Pos2::new(c.x + 5.0 - half, c.y + 3.0 - half),
                    Pos2::new(c.x + 3.0, c.y + 3.0 - half),
                ];
                painter.add(Shape::line(back.to_vec(), line));
            }
            Caption::Close => {
                let d = 5.0;
                let cross = Stroke::new(1.1, fg);
                painter.line_segment([c + Vec2::new(-d, -d), c + Vec2::new(d, d)], cross);
                painter.line_segment([c + Vec2::new(-d, d), c + Vec2::new(d, -d)], cross);
            }
        }
    }
    let label = match kind {
        Caption::Minimize => "Minimize",
        Caption::Maximize => "Maximize",
        Caption::Restore => "Restore",
        Caption::Close => "Close",
    };
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, ui.is_enabled(), label));
    resp
}

/// Per-app on/off chip; same width in both states so rows never shift.
pub fn toggle_chip(
    ui: &mut Ui,
    label: &str,
    active: bool,
    tooltip: &str,
) -> bool {
    let tone = if active {
        Tone::ON
    } else {
        Tone::MUTED
    };
    button(ui, label, semibold(FS_SMALL), tone, CHIP_H)
        .on_hover_text(tooltip)
        .clicked()
}

fn segment_width(ui: &Ui, segments: &[Segment<'_>], inner_h: f32) -> f32 {
    segments
        .iter()
        .map(|s| button_width(ui, s.label, semibold(FS_BODY), inner_h))
        .fold(0.0, f32::max)
}

pub fn segmented_width(ui: &Ui, segments: &[Segment<'_>], height: f32) -> f32 {
    let n = segments.len() as f32;
    let seg_w = segment_width(ui, segments, height - 2.0 * SEGMENT_INSET);
    seg_w * n + SEGMENT_GAP * (n - 1.0).max(0.0) + 2.0 * SEGMENT_INSET
}

/// Equal-width segmented control; returns the index of a newly chosen segment.
pub fn segmented(
    ui: &mut Ui,
    id_salt: &str,
    segments: &[Segment<'_>],
    selected: usize,
    height: f32,
) -> Option<usize> {
    let seg_w = segment_width(ui, segments, height - 2.0 * SEGMENT_INSET);
    let total = segmented_width(ui, segments, height);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total, height), Sense::hover());
    let rect = snap_rect(ui, rect);
    // Inset and segment pitch in whole physical pixels, so the selected pill's
    // gap to the track is identical on all four sides at every DPI.
    let ppp = ui.ctx().pixels_per_point();
    let inset = (SEGMENT_INSET * ppp).round() / ppp;
    let pitch = ((seg_w + SEGMENT_GAP) * ppp).round() / ppp;
    let gap = (SEGMENT_GAP * ppp).round() / ppp;
    let inner_h = rect.height() - 2.0 * inset;
    let last = segments.len().saturating_sub(1);
    ui.painter().rect(
        rect,
        CornerRadius::same(9),
        BG_INPUT,
        Stroke::new(1.0, BORDER_SUBTLE),
        StrokeKind::Inside,
    );

    let mut chosen = None;
    for (i, seg) in segments.iter().enumerate() {
        let left = rect.left() + inset + i as f32 * pitch;
        // The last segment absorbs rounding so the right inset matches the left.
        let right = if i == last {
            rect.right() - inset
        } else {
            left + pitch - gap
        };
        let seg_rect = Rect::from_min_max(
            Pos2::new(left, rect.top() + inset),
            Pos2::new(right, rect.top() + inset + inner_h),
        );
        let resp = ui.interact(seg_rect, ui.id().with((id_salt, i)), Sense::click());
        let is_selected = i == selected;
        let tone = if is_selected {
            Tone::RAISED
        } else {
            Tone::QUIET
        };
        let g = galley(ui, seg.label, semibold(FS_BODY), tone.fg);
        paint_button(ui, seg_rect, &resp, g, tone);
        if finish(ui, resp, seg.label).on_hover_text(seg.tip).clicked() && !is_selected {
            chosen = Some(i);
        }
    }
    chosen
}

pub fn dropdown_width(ui: &Ui, text: &str, height: f32) -> f32 {
    button_width(ui, text, regular(FS_BODY), height) + CARET_GAP + CARET_W
}

/// Button with a trailing caret, used to open a popup menu.
pub fn dropdown(ui: &mut Ui, text: &str, height: f32) -> Response {
    let tone = Tone {
        fg: TEXT_PRIMARY,
        fill: BG_SURFACE_ELEVATED,
        stroke: BORDER_SUBTLE,
    };
    let g = galley(ui, text, regular(FS_BODY), tone.fg);
    let pad = pad_x(height);
    let size = Vec2::new(dropdown_width(ui, text, height), height);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if ui.is_rect_visible(rect) {
        let rect = snap_rect(ui, rect);
        let (fill, stroke) = interact_colors(&resp, tone);
        let painter = ui.painter();
        painter.rect(
            rect,
            radius(height),
            fill,
            Stroke::new(1.0, stroke),
            StrokeKind::Inside,
        );
        let text_pos = Pos2::new(rect.left() + pad, cap_centered_top(ui, &g, rect.center().y));
        painter.galley(text_pos, g, tone.fg);
        let c = Pos2::new(rect.right() - pad - CARET_W * 0.5, rect.center().y);
        let half = CARET_W * 0.5;
        painter.add(Shape::convex_polygon(
            vec![
                Pos2::new(c.x - half, c.y - 2.0),
                Pos2::new(c.x + half, c.y - 2.0),
                Pos2::new(c.x, c.y + 3.0),
            ],
            TEXT_SECONDARY,
            Stroke::NONE,
        ));
    }
    finish(ui, resp, text)
}

/// Expand/collapse triangle with a hover plate.
pub fn disclosure(ui: &mut Ui, expanded: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(DISCLOSURE_W), Sense::click());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        if resp.hovered() {
            painter.rect_filled(rect, CornerRadius::same(5), BG_HOVER);
        }
        let col = if resp.hovered() {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        };
        let c = rect.center();
        // Vertices chosen so each triangle's centroid sits on the box centre.
        let pts = if expanded {
            vec![
                Pos2::new(c.x - 4.5, c.y - 2.0),
                Pos2::new(c.x + 4.5, c.y - 2.0),
                Pos2::new(c.x, c.y + 4.0),
            ]
        } else {
            vec![
                Pos2::new(c.x - 2.0, c.y - 4.5),
                Pos2::new(c.x + 4.0, c.y),
                Pos2::new(c.x - 2.0, c.y + 4.5),
            ]
        };
        painter.add(Shape::convex_polygon(pts, col, Stroke::NONE));
    }
    finish(ui, resp, if expanded { "Collapse" } else { "Expand" })
}

/// Framed single-line text field with vertically centred text and an optional
/// search glyph. The whole frame focuses the field when clicked.
pub fn input_field(
    ui: &mut Ui,
    value: &mut String,
    hint: &str,
    width: f32,
    height: f32,
    search_icon: bool,
) -> Response {
    let (rect, frame_resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let rect = snap_rect(ui, rect);
    let bg = ui.painter().add(Shape::Noop);
    let left_pad = if search_icon { 30.0 } else { 10.0 };
    // TextEdit centres its line box; give it a rect exactly one line tall whose
    // top already puts the cap-height band on the frame's centre instead.
    let line = galley(ui, "H", regular(FS_BODY), TEXT_PRIMARY);
    let text_top = cap_centered_top(ui, &line, rect.center().y);
    let text_rect = Rect::from_min_max(
        Pos2::new(rect.left() + left_pad, text_top),
        Pos2::new(rect.right() - 10.0, text_top + line.size().y),
    );
    // A non-allocating child: `ui.put` would re-advance the row cursor to the
    // text rect's right edge, pulling the next item into the field's padding.
    let mut field_ui = ui.new_child(
        UiBuilder::new()
            .max_rect(text_rect)
            .layout(Layout::centered_and_justified(Direction::TopDown)),
    );
    let resp = field_ui.add(
        TextEdit::singleline(value)
            .frame(false)
            .margin(Margin::ZERO)
            .font(regular(FS_BODY))
            .text_color(TEXT_PRIMARY)
            .hint_text(RichText::new(hint).color(TEXT_MUTED))
            .hint_text_font(regular(FS_BODY))
            .vertical_align(Align::Center)
            .desired_width(text_rect.width()),
    );
    if frame_resp.clicked() {
        resp.request_focus();
    }

    let stroke = if resp.has_focus() {
        TEXT_SECONDARY
    } else if frame_resp.hovered() || resp.hovered() {
        BORDER_STRONG
    } else {
        BORDER_SUBTLE
    };
    ui.painter().set(
        bg,
        RectShape::new(
            rect,
            radius(height),
            BG_INPUT,
            Stroke::new(1.0, stroke),
            StrokeKind::Inside,
        ),
    );
    if search_icon {
        let c = Pos2::new(rect.left() + 15.0, rect.center().y - 1.0);
        let glyph = Stroke::new(1.5, TEXT_MUTED);
        ui.painter().circle_stroke(c, 4.5, glyph);
        ui.painter()
            .line_segment([c + Vec2::splat(3.3), c + Vec2::splat(6.5)], glyph);
    }
    resp
}

/// Lays out a left and a right cluster on one fixed-height row when they fit;
/// otherwise wraps the left cluster and gives the right cluster its own
/// right-aligned row. `state` is threaded through both closures so each can
/// mutate it without overlapping borrows.
pub fn split_row<S>(
    ui: &mut Ui,
    state: &mut S,
    row_h: f32,
    left_w: f32,
    right_w: f32,
    left: impl FnOnce(&mut Ui, &mut S),
    right: impl FnOnce(&mut Ui, &mut S),
) {
    let avail = ui.available_width();
    let gap = ui.spacing().item_spacing.x * 2.0;
    if left_w + gap + right_w <= avail {
        ui.allocate_ui_with_layout(
            Vec2::new(avail, row_h),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.set_min_size(Vec2::new(avail, row_h));
                left(ui, &mut *state);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    right(ui, state);
                });
            },
        );
    } else {
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = row_h;
            ui.horizontal_wrapped(|ui| left(ui, &mut *state));
        });
        ui.allocate_ui_with_layout(
            Vec2::new(avail, row_h),
            Layout::right_to_left(Align::Center),
            |ui| {
                ui.set_min_size(Vec2::new(avail, row_h));
                right(ui, state);
            },
        );
    }
}

#[cfg(test)]
mod centering_tests {
    //! Renders the real widgets at several DPI scales and measures, in physical
    //! pixels taken from the font atlas, how far the inked cap-height band sits
    //! from the top and bottom edges of its pill/button/segment frame.

    use super::*;
    use eframe::egui::{
        epaint::ClippedShape, epaint::TextShape, CentralPanel, Context, RawInput, ViewportId,
    };

    const FLAT_TOP: &str = "BDEFHIKLMNPRTUVWXYZ";
    const FLAT_FOOT: &str = "BDEFHIKLMNPRTXZhiklmnrxz1";

    struct Probe {
        label: String,
        frame_h: i32,
        top_gap: i32,
        bottom_gap: i32,
        inner_top: i32,
        inner_bottom: i32,
    }

    fn flatten(shape: &Shape, out: &mut Vec<Shape>) {
        match shape {
            Shape::Vec(v) => v.iter().for_each(|s| flatten(s, out)),
            s => out.push(s.clone()),
        }
    }

    fn ui_under_test(ui: &mut Ui) {
        let mut y = 10.0;
        // Fractional origins mimic rows centred inside taller containers.
        for (row, frac) in [0.0, 0.3, 0.5, 0.7].into_iter().enumerate() {
            let origin = Pos2::new(10.0, y + frac);
            let mut child = ui.new_child(
                UiBuilder::new()
                    .max_rect(Rect::from_min_size(origin, Vec2::new(1400.0, 60.0)))
                    .layout(Layout::left_to_right(Align::Center)),
            );
            let segs = ["Monitor", "Light", "Full"].map(|l| Segment { label: l, tip: "" });
            segmented(&mut child, &format!("seg{row}"), &segs, 2, 32.0);
            for l in ["Apps", "Settings", "Wake All"] {
                button(&mut child, l, regular(FS_BODY), Tone::RAISED, 32.0);
            }
            for l in ["All", "Saved", "Ignored"] {
                button(&mut child, l, regular(FS_SMALL), Tone::OUTLINE, CHIP_H);
            }
            for l in ["Pause", "GPU Saver", "Ignore"] {
                toggle_chip(&mut child, l, true, "");
            }
            // Text fields centre by line box, so this checks the theme's FontTweak.
            let mut value = String::from("Filter Ignored");
            input_field(&mut child, &mut value, "", 160.0, CONTROL_H, true);
            y += 61.0;
        }
    }

    fn measure(ppp: f32) -> Option<Vec<Probe>> {
        let fonts_dir = std::env::var_os("WINDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
            .join("Fonts");
        if !fonts_dir.join("seguisb.ttf").exists() {
            return None;
        }

        let ctx = Context::default();
        apply_theme(&ctx);
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1600.0, 400.0))),
            ..RawInput::default()
        };
        input
            .viewports
            .entry(ViewportId::ROOT)
            .or_default()
            .native_pixels_per_point = Some(ppp);
        let mut output = None;
        for _ in 0..3 {
            output = Some(ctx.run(input.clone(), |ctx| {
                CentralPanel::default().show(ctx, ui_under_test);
            }));
        }
        let output = output.unwrap();
        assert_eq!(ctx.pixels_per_point(), ppp);
        let atlas = ctx.fonts(|f| f.image());

        let mut shapes = Vec::new();
        for ClippedShape { shape, .. } in &output.shapes {
            flatten(shape, &mut shapes);
        }

        let px = |v: f32| (v * ppp).round() as i32;
        let mut frames: Vec<Rect> = Vec::new();
        let mut probes = Vec::new();
        for shape in &shapes {
            match shape {
                Shape::Rect(r) => frames.push(r.rect),
                Shape::Text(TextShape { pos, galley, .. }) => {
                    let text = galley.text();
                    let Some(frame) = frames.iter().rev().find(|f| {
                        f.contains(Pos2::new(pos.x + 1.0, pos.y + galley.size().y * 0.5))
                    }) else {
                        continue;
                    };
                    let (ft, fb) = (px(frame.top()), px(frame.bottom()));
                    let gy = px(pos.y);
                    let (mut cap_top, mut any_cap_top, mut base) = (i32::MAX, i32::MAX, i32::MIN);
                    let mut any_base = i32::MIN;
                    for g in galley.rows.iter().flat_map(|r| &r.glyphs) {
                        let uv = g.uv_rect;
                        if uv.is_nothing() {
                            continue;
                        }
                        let top = gy + px(g.pos.y + uv.offset.y);
                        let (mut first, mut last) = (None, None);
                        for ty in uv.min[1]..uv.max[1] {
                            let row_max = (uv.min[0]..uv.max[0])
                                .map(|tx| atlas.pixels[ty as usize * atlas.size[0] + tx as usize])
                                .fold(0.0f32, f32::max);
                            if row_max >= 0.5 {
                                first.get_or_insert(ty);
                                last = Some(ty);
                            }
                        }
                        let (Some(first), Some(last)) = (first, last) else {
                            continue;
                        };
                        let ink_top = top + (first - uv.min[1]) as i32;
                        let ink_bottom = top + (last - uv.min[1]) as i32 + 1;
                        // Flat-topped capitals and flat-footed glyphs only, so
                        // round overshoots (O, S, G, e, o) do not skew the band.
                        if FLAT_TOP.contains(g.chr) {
                            cap_top = cap_top.min(ink_top);
                        }
                        if g.chr.is_ascii_uppercase() {
                            any_cap_top = any_cap_top.min(ink_top);
                        }
                        if FLAT_FOOT.contains(g.chr) {
                            base = base.max(ink_bottom);
                        }
                        if !"gjpqyQ,".contains(g.chr) {
                            any_base = any_base.max(ink_bottom);
                        }
                    }
                    if cap_top == i32::MAX {
                        cap_top = any_cap_top;
                    }
                    if base == i32::MIN {
                        base = any_base;
                    }
                    assert!(
                        cap_top != i32::MAX && base != i32::MIN,
                        "unmeasurable {text:?}"
                    );
                    probes.push(Probe {
                        label: text.to_owned(),
                        frame_h: fb - ft,
                        top_gap: cap_top - ft,
                        bottom_gap: fb - base,
                        inner_top: 0,
                        inner_bottom: 0,
                    });
                }
                _ => {}
            }
        }

        // Segment inset symmetry: selected segment vs its container.
        let mut i = 0;
        while i + 1 < frames.len() {
            let (outer, inner) = (frames[i], frames[i + 1]);
            if outer.contains_rect(inner)
                && outer.height() < 100.0
                && outer.height() > inner.height() + 1.0
            {
                probes.push(Probe {
                    label: "<segment inset>".into(),
                    frame_h: px(outer.bottom()) - px(outer.top()),
                    top_gap: 0,
                    bottom_gap: 0,
                    inner_top: px(inner.top()) - px(outer.top()),
                    inner_bottom: px(outer.bottom()) - px(inner.bottom()),
                });
            }
            i += 1;
        }
        Some(probes)
    }

    #[test]
    fn text_is_optically_centred_in_frames() {
        let mut bad = Vec::new();
        for ppp in [1.0, 1.25, 1.5, 1.75, 2.0] {
            let Some(probes) = measure(ppp) else {
                eprintln!("Segoe UI not installed; skipping");
                return;
            };
            assert!(
                probes.len() > 40,
                "too few probes at {ppp}: {}",
                probes.len()
            );
            for p in &probes {
                let line = if p.label.starts_with('<') {
                    format!(
                        "{ppp:>4.2} {:<16} h={:>3} inset top={} bottom={}",
                        p.label, p.frame_h, p.inner_top, p.inner_bottom
                    )
                } else {
                    format!(
                        "{ppp:>4.2} {:<16} h={:>3} top={:>2} bottom={:>2}",
                        p.label, p.frame_h, p.top_gap, p.bottom_gap
                    )
                };
                if std::env::var_os("FG_PRINT").is_some() {
                    eprintln!("{line}");
                }
                let skew = if p.label.starts_with('<') {
                    p.inner_top - p.inner_bottom
                } else {
                    p.top_gap - p.bottom_gap
                };
                if skew.abs() > 1 {
                    bad.push(line);
                }
            }
        }
        assert!(bad.is_empty(), "off-centre:\n{}", bad.join("\n"));
    }
}
