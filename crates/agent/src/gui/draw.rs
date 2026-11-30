//! GDI drawing helpers, colours and DPI-scaled fonts for the agent window.

use windows_sys::Win32::Foundation::{COLORREF, RECT};
use windows_sys::Win32::Graphics::Gdi as gdi;

use crate::win::wide;

pub const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

// Same tokens as the web panel (server/quirk_server/web/static/style.css):
// flat dark green with one green accent, no gradients.
pub const BG: COLORREF = rgb(0x0a, 0x12, 0x0d);
pub const CARD: COLORREF = rgb(0x11, 0x1c, 0x15);
pub const CARD2: COLORREF = rgb(0x16, 0x24, 0x1b);
pub const FIELD: COLORREF = rgb(0x0c, 0x15, 0x0f);
pub const BORDER: COLORREF = rgb(0x1f, 0x33, 0x26);
pub const BORDER2: COLORREF = rgb(0x2c, 0x48, 0x35);
pub const TEXT: COLORREF = rgb(0xed, 0xf5, 0xef);
pub const TEXT2: COLORREF = rgb(0xc8, 0xda, 0xcd);
pub const ACCENT: COLORREF = rgb(0x4c, 0xc2, 0x7a);
pub const ACCENT2: COLORREF = rgb(0x3a, 0xa8, 0x65);
pub const ON_ACCENT: COLORREF = rgb(0x04, 0x14, 0x0a);
pub const RED: COLORREF = rgb(0xe8, 0x43, 0x4f);
pub const RED_TEXT: COLORREF = rgb(0xff, 0x6b, 0x74);
pub const AMBER: COLORREF = rgb(0xd6, 0x8a, 0x0e);
pub const AMBER_TEXT: COLORREF = rgb(0xff, 0xcb, 0x5c);
pub const GREEN: COLORREF = rgb(0x6f, 0xd7, 0x96);
pub const WHITE: COLORREF = rgb(0xff, 0xff, 0xff);

/// Scales a 96-DPI design value to the window's DPI.
pub fn sc(v: i32, dpi: u32) -> i32 {
    (v as i64 * dpi as i64 / 96) as i32
}

pub fn rect(l: i32, t: i32, r: i32, b: i32, dpi: u32) -> RECT {
    RECT { left: sc(l, dpi), top: sc(t, dpi), right: sc(r, dpi), bottom: sc(b, dpi) }
}

// ---------------------------------------------------------------------------
// fonts: Montserrat for text, Benzin for headings (embedded, private)
// ---------------------------------------------------------------------------

static FONT_FILES: [&[u8]; 5] = [
    include_bytes!("../../assets/fonts/Montserrat-Medium.ttf"),
    include_bytes!("../../assets/fonts/Montserrat-SemiBold.ttf"),
    include_bytes!("../../assets/fonts/Montserrat-Bold.ttf"),
    include_bytes!("../../assets/fonts/Benzin-Semibold.ttf"),
    include_bytes!("../../assets/fonts/Benzin-Bold.ttf"),
];

/// Registers the embedded fonts for this process only (once). Returns false
/// when Windows refused them; the window then falls back to Segoe UI.
fn fonts_registered() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        let mut all = true;
        for data in FONT_FILES {
            let mut n: u32 = 0;
            let h = unsafe { gdi::AddFontMemResourceEx(data.as_ptr() as *const _, data.len() as u32, std::ptr::null(), (&raw mut n).cast_const()) };
            all &= !h.is_null() && n > 0;
        }
        all
    })
}

#[derive(Clone, Copy)]
pub struct Fonts {
    /// Wordmark in the header.
    pub brand: gdi::HFONT,
    /// Screen titles.
    pub title: gdi::HFONT,
    /// Current stage while scanning.
    pub stage: gdi::HFONT,
    /// Big percent.
    pub big: gdi::HFONT,
    /// ETA digits.
    pub eta: gdi::HFONT,
    /// PIN (header value and the entry field).
    pub pin: gdi::HFONT,
    pub body: gdi::HFONT,
    pub body_bold: gdi::HFONT,
    pub button: gdi::HFONT,
}

fn font(points: f32, weight: u32, face: &str, dpi: u32) -> gdi::HFONT {
    let height = -((points * dpi as f32 / 72.0).round() as i32);
    let face = wide(face);
    unsafe {
        gdi::CreateFontW(
            height,
            0,
            0,
            0,
            weight as i32,
            0,
            0,
            0,
            gdi::DEFAULT_CHARSET as u32,
            gdi::OUT_TT_PRECIS as u32,
            gdi::CLIP_DEFAULT_PRECIS as u32,
            gdi::CLEARTYPE_QUALITY as u32,
            (gdi::DEFAULT_PITCH as u32) | (gdi::FF_DONTCARE as u32),
            face.as_ptr(),
        )
    }
}

impl Fonts {
    pub fn new(dpi: u32) -> Self {
        if fonts_registered() {
            // GDI family names of the embedded files (name table ID 1).
            let head = |pt: f32| font(pt, gdi::FW_NORMAL, "Benzin-Semibold", dpi);
            let head_bold = |pt: f32| font(pt, gdi::FW_NORMAL, "Benzin-Bold", dpi);
            Self {
                brand: head_bold(15.0),
                title: head(13.0),
                stage: head(13.0),
                big: head_bold(22.0),
                eta: head_bold(19.0),
                pin: head_bold(15.0),
                body: font(11.0, gdi::FW_MEDIUM, "Montserrat Medium", dpi),
                body_bold: font(11.0, gdi::FW_SEMIBOLD, "Montserrat SemiBold", dpi),
                button: font(11.0, gdi::FW_BOLD, "Montserrat", dpi),
            }
        } else {
            let ui = |pt: f32, w: u32| font(pt, w, "Segoe UI", dpi);
            Self {
                brand: ui(17.0, gdi::FW_BOLD),
                title: ui(14.0, gdi::FW_BOLD),
                stage: ui(15.0, gdi::FW_SEMIBOLD),
                big: ui(24.0, gdi::FW_BOLD),
                eta: ui(21.0, gdi::FW_BOLD),
                pin: ui(16.0, gdi::FW_BOLD),
                body: ui(11.0, gdi::FW_NORMAL),
                body_bold: ui(11.0, gdi::FW_SEMIBOLD),
                button: ui(11.0, gdi::FW_BOLD),
            }
        }
    }

    pub fn delete(&self) {
        for f in [self.brand, self.title, self.stage, self.big, self.eta, self.pin, self.body, self.body_bold, self.button] {
            if !f.is_null() {
                unsafe { gdi::DeleteObject(f as gdi::HGDIOBJ) };
            }
        }
    }
}

/// Filled rounded rectangle with an optional 1 px border.
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn round_rect(hdc: gdi::HDC, r: &RECT, radius: i32, fill: COLORREF, border: Option<COLORREF>) {
    let brush = gdi::CreateSolidBrush(fill);
    let pen = match border {
        Some(c) => gdi::CreatePen(gdi::PS_SOLID, 1, c) as gdi::HGDIOBJ,
        None => gdi::GetStockObject(gdi::NULL_PEN),
    };
    let old_brush = gdi::SelectObject(hdc, brush as gdi::HGDIOBJ);
    let old_pen = gdi::SelectObject(hdc, pen);
    let extra = if border.is_some() { 0 } else { 1 };
    gdi::RoundRect(hdc, r.left, r.top, r.right + extra, r.bottom + extra, radius * 2, radius * 2);
    gdi::SelectObject(hdc, old_pen);
    gdi::SelectObject(hdc, old_brush);
    gdi::DeleteObject(brush as gdi::HGDIOBJ);
    if border.is_some() {
        gdi::DeleteObject(pen);
    }
}

/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn fill(hdc: gdi::HDC, r: &RECT, color: COLORREF) {
    let brush = gdi::CreateSolidBrush(color);
    gdi::FillRect(hdc, r, brush);
    gdi::DeleteObject(brush as gdi::HGDIOBJ);
}

/// Draws `s` inside `r`. `flags` are `DT_*` flags.
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn text(hdc: gdi::HDC, s: &str, r: &RECT, font: gdi::HFONT, color: COLORREF, flags: u32) {
    let w: Vec<u16> = s.encode_utf16().collect();
    let mut rc = *r;
    let old = gdi::SelectObject(hdc, font as gdi::HGDIOBJ);
    gdi::SetTextColor(hdc, color);
    gdi::SetBkMode(hdc, gdi::TRANSPARENT as i32);
    gdi::DrawTextW(hdc, w.as_ptr(), w.len() as i32, &mut rc, flags | gdi::DT_NOPREFIX);
    gdi::SelectObject(hdc, old);
}

pub const LINE: u32 = gdi::DT_SINGLELINE | gdi::DT_VCENTER | gdi::DT_END_ELLIPSIS;
pub const LINE_RIGHT: u32 = LINE | gdi::DT_RIGHT;
pub const LINE_CENTER: u32 = LINE | gdi::DT_CENTER;
pub const WRAP: u32 = gdi::DT_WORDBREAK;

/// Thick rounded progress bar: field-coloured track with a border, solid
/// accent fill (or a muted fill while stopping).
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn progress_bar(hdc: gdi::HDC, r: &RECT, pct: u8, muted: bool) {
    let h = r.bottom - r.top;
    round_rect(hdc, r, h / 2, FIELD, Some(BORDER));
    let width = r.right - r.left;
    let filled = (width as i64 * pct.min(100) as i64 / 100) as i32;
    if filled > 0 {
        let f = RECT { left: r.left, top: r.top, right: r.left + filled.max(h), bottom: r.bottom };
        if muted {
            round_rect(hdc, &f, h / 2, BORDER2, None);
        } else {
            round_rect(hdc, &f, h / 2, ACCENT, None);
        }
    }
}

/// Width in pixels of `s` drawn with `font` on one line.
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn text_width(hdc: gdi::HDC, s: &str, font: gdi::HFONT) -> i32 {
    let w: Vec<u16> = s.encode_utf16().collect();
    let old = gdi::SelectObject(hdc, font as gdi::HGDIOBJ);
    let mut size = windows_sys::Win32::Foundation::SIZE { cx: 0, cy: 0 };
    gdi::GetTextExtentPoint32W(hdc, w.as_ptr(), w.len() as i32, &mut size);
    gdi::SelectObject(hdc, old);
    size.cx
}

/// Height in pixels of `s` word-wrapped to `width` with `font`.
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn text_height(hdc: gdi::HDC, s: &str, width: i32, font: gdi::HFONT) -> i32 {
    let w: Vec<u16> = s.encode_utf16().collect();
    let mut rc = RECT { left: 0, top: 0, right: width, bottom: 0 };
    let old = gdi::SelectObject(hdc, font as gdi::HGDIOBJ);
    gdi::DrawTextW(hdc, w.as_ptr(), w.len() as i32, &mut rc, WRAP | gdi::DT_CALCRECT | gdi::DT_NOPREFIX);
    gdi::SelectObject(hdc, old);
    rc.bottom - rc.top
}

/// Pixel height of a font's line (used to centre the edit control).
pub fn line_height(font: gdi::HFONT) -> i32 {
    unsafe {
        let dc = gdi::GetDC(std::ptr::null_mut());
        let old = gdi::SelectObject(dc, font as gdi::HGDIOBJ);
        let mut tm: gdi::TEXTMETRICW = std::mem::zeroed();
        gdi::GetTextMetricsW(dc, &mut tm);
        gdi::SelectObject(dc, old);
        gdi::ReleaseDC(std::ptr::null_mut(), dc);
        tm.tmHeight
    }
}

/// What a status icon means; picks its colour (and the default glyph).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IconKind {
    /// Red circle.
    Error,
    /// Amber circle.
    Warning,
    /// Accent circle.
    Info,
    /// Green circle.
    Success,
}

/// Symbol drawn inside a status circle.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Glyph {
    Exclaim,
    Info,
    Check,
    Cross,
    /// Administrator rights.
    Shield,
    /// Download the scanner again.
    Download,
    /// No connection to the server.
    Offline,
}

impl IconKind {
    pub fn default_glyph(self) -> Glyph {
        match self {
            IconKind::Error | IconKind::Warning => Glyph::Exclaim,
            IconKind::Info => Glyph::Info,
            IconKind::Success => Glyph::Check,
        }
    }
}

/// Large round status icon centred on (`cx`, `cy`) with diameter `d`:
/// a flat coloured circle with `glyph` drawn in round-capped strokes.
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn status_icon(hdc: gdi::HDC, cx: i32, cy: i32, d: i32, kind: IconKind, glyph: Glyph) {
    use windows_sys::Win32::Foundation::POINT;
    let (bg, fg) = match kind {
        IconKind::Error => (RED, WHITE),
        IconKind::Warning => (AMBER, WHITE),
        IconKind::Info => (ACCENT, ON_ACCENT),
        IconKind::Success => (GREEN, ON_ACCENT),
    };
    let r = d / 2;
    let brush = gdi::CreateSolidBrush(bg);
    let old_brush = gdi::SelectObject(hdc, brush as gdi::HGDIOBJ);
    let old_pen = gdi::SelectObject(hdc, gdi::GetStockObject(gdi::NULL_PEN));
    gdi::Ellipse(hdc, cx - r, cy - r, cx + r + 1, cy + r + 1);
    gdi::SelectObject(hdc, old_pen);
    gdi::SelectObject(hdc, old_brush);
    gdi::DeleteObject(brush as gdi::HGDIOBJ);

    let u = |f: f32| (d as f32 * f).round() as i32;
    let p = |x: f32, y: f32| POINT { x: cx + u(x), y: cy + u(y) };
    let bar = u(0.13).max(3);
    let dot = |y: i32| {
        let rr = RECT { left: cx - bar / 2 - 1, top: y - bar / 2 - 1, right: cx + bar / 2 + 1, bottom: y + bar / 2 + 1 };
        round_rect(hdc, &rr, bar, fg, None);
    };
    // Wide pens are round-capped and round-joined in GDI.
    let with_pen = |width: i32, draw: &dyn Fn()| {
        let pen = gdi::CreatePen(gdi::PS_SOLID, width, fg);
        let old = gdi::SelectObject(hdc, pen as gdi::HGDIOBJ);
        let old_b = gdi::SelectObject(hdc, gdi::GetStockObject(gdi::NULL_BRUSH));
        draw();
        gdi::SelectObject(hdc, old_b);
        gdi::SelectObject(hdc, old);
        gdi::DeleteObject(pen as gdi::HGDIOBJ);
    };
    let line = |pts: &[POINT]| {
        gdi::Polyline(hdc, pts.as_ptr(), pts.len() as i32);
    };
    match glyph {
        Glyph::Exclaim => {
            let l = RECT { left: cx - bar / 2, top: cy - u(0.27), right: cx + bar / 2, bottom: cy + u(0.07) };
            round_rect(hdc, &l, bar / 2, fg, None);
            dot(cy + u(0.22));
        }
        Glyph::Info => {
            dot(cy - u(0.22));
            let l = RECT { left: cx - bar / 2, top: cy - u(0.07), right: cx + bar / 2, bottom: cy + u(0.27) };
            round_rect(hdc, &l, bar / 2, fg, None);
        }
        Glyph::Check => with_pen(bar, &|| line(&[p(-0.22, 0.01), p(-0.06, 0.17), p(0.23, -0.15)])),
        Glyph::Cross => with_pen(bar, &|| {
            line(&[p(-0.17, -0.17), p(0.17, 0.17)]);
            line(&[p(0.17, -0.17), p(-0.17, 0.17)]);
        }),
        Glyph::Shield => with_pen(u(0.09).max(2), &|| {
            let pts = [p(0.0, -0.27), p(0.21, -0.18), p(0.21, 0.0), p(0.13, 0.16), p(0.0, 0.26), p(-0.13, 0.16), p(-0.21, 0.0), p(-0.21, -0.18)];
            gdi::Polygon(hdc, pts.as_ptr(), pts.len() as i32);
            line(&[p(-0.08, 0.0), p(-0.01, 0.07), p(0.10, -0.06)]);
        }),
        Glyph::Download => with_pen(u(0.1).max(2), &|| {
            line(&[p(0.0, -0.25), p(0.0, 0.08)]);
            line(&[p(-0.13, -0.05), p(0.0, 0.08), p(0.13, -0.05)]);
            line(&[p(-0.2, 0.23), p(0.2, 0.23)]);
        }),
        Glyph::Offline => with_pen(u(0.08).max(2), &|| {
            // signal arcs above a dot, struck through
            for k in [0.30_f32, 0.19] {
                let (l, t, rr, b) = (cx - u(k), cy + u(0.14) - u(k), cx + u(k), cy + u(0.14) + u(k));
                gdi::Arc(hdc, l, t, rr, b, cx + u(k), cy + u(0.14) - u(k * 0.55), cx - u(k), cy + u(0.14) - u(k * 0.55));
            }
            line(&[p(-0.24, -0.24), p(0.24, 0.24)]);
        }),
    }
    if glyph == Glyph::Offline {
        dot(cy + u(0.14));
    }
}
