//! GDI drawing helpers, colours and DPI-scaled fonts for the agent window.

use windows_sys::Win32::Foundation::{COLORREF, RECT};
use windows_sys::Win32::Graphics::Gdi as gdi;

use crate::win::wide;

pub const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

// Same tokens as the web panel (server/quirk_server/web/static/style.css).
pub const BG: COLORREF = rgb(0x08, 0x10, 0x13);
pub const CARD: COLORREF = rgb(0x0f, 0x1c, 0x21);
pub const CARD2: COLORREF = rgb(0x14, 0x2a, 0x31);
pub const FIELD: COLORREF = rgb(0x0a, 0x15, 0x19);
pub const BORDER: COLORREF = rgb(0x1c, 0x34, 0x3c);
pub const BORDER2: COLORREF = rgb(0x28, 0x50, 0x59);
pub const TEXT: COLORREF = rgb(0xef, 0xfb, 0xfb);
pub const TEXT2: COLORREF = rgb(0xc9, 0xe3, 0xe5);
pub const AQUA: COLORREF = rgb(0x34, 0xe6, 0xd4);
pub const AQUA2: COLORREF = rgb(0x12, 0xb9, 0xcc);
pub const ON_AQUA: COLORREF = rgb(0x04, 0x20, 0x1f);
pub const RED: COLORREF = rgb(0xe8, 0x43, 0x4f);
pub const RED_TEXT: COLORREF = rgb(0xff, 0x6b, 0x74);
pub const AMBER: COLORREF = rgb(0xd6, 0x8a, 0x0e);
pub const AMBER_TEXT: COLORREF = rgb(0xff, 0xcb, 0x5c);
pub const GREEN: COLORREF = rgb(0x45, 0xe3, 0xa0);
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

fn channel(c: COLORREF, shift: u32) -> u16 {
    (((c >> shift) & 0xff) as u16) << 8
}

/// Rounded rectangle filled with a left-to-right gradient (the web's aqua
/// buttons and bar fill).
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn gradient_round_rect(hdc: gdi::HDC, r: &RECT, radius: i32, from: COLORREF, to: COLORREF) {
    let rgn = gdi::CreateRoundRectRgn(r.left, r.top, r.right + 1, r.bottom + 1, radius * 2, radius * 2);
    gdi::SelectClipRgn(hdc, rgn);
    let v = [
        gdi::TRIVERTEX { x: r.left, y: r.top, Red: channel(from, 0), Green: channel(from, 8), Blue: channel(from, 16), Alpha: 0 },
        gdi::TRIVERTEX { x: r.right, y: r.bottom, Red: channel(to, 0), Green: channel(to, 8), Blue: channel(to, 16), Alpha: 0 },
    ];
    let mesh = gdi::GRADIENT_RECT { UpperLeft: 0, LowerRight: 1 };
    gdi::GradientFill(hdc, v.as_ptr(), 2, &mesh as *const _ as *const _, 1, gdi::GRADIENT_FILL_RECT_H);
    gdi::SelectClipRgn(hdc, std::ptr::null_mut());
    gdi::DeleteObject(rgn as gdi::HGDIOBJ);
}

/// Thick rounded progress bar: field-coloured track with a border, aqua
/// gradient fill (or `muted` grey fill while stopping).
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
            gradient_round_rect(hdc, &f, h / 2, AQUA2, AQUA);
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

/// What a status icon means; picks its colour and glyph.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IconKind {
    /// Red circle, "!".
    Error,
    /// Amber circle, "!".
    Warning,
    /// Aqua circle, "i".
    Info,
    /// Green circle, check mark.
    Success,
}

/// Large round status icon centred on (`cx`, `cy`) with diameter `d`.
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn status_icon(hdc: gdi::HDC, cx: i32, cy: i32, d: i32, kind: IconKind) {
    let (bg, fg) = match kind {
        IconKind::Error => (RED, WHITE),
        IconKind::Warning => (AMBER, WHITE),
        IconKind::Info => (AQUA, ON_AQUA),
        IconKind::Success => (GREEN, ON_AQUA),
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
    let bar = u(0.13).max(3);
    let dot = |y: i32| {
        let rr = RECT { left: cx - bar / 2 - 1, top: y - bar / 2 - 1, right: cx + bar / 2 + 1, bottom: y + bar / 2 + 1 };
        round_rect(hdc, &rr, bar, fg, None);
    };
    match kind {
        IconKind::Error | IconKind::Warning => {
            let line = RECT { left: cx - bar / 2, top: cy - u(0.27), right: cx + bar / 2, bottom: cy + u(0.07) };
            round_rect(hdc, &line, bar / 2, fg, None);
            dot(cy + u(0.22));
        }
        IconKind::Info => {
            dot(cy - u(0.22));
            let line = RECT { left: cx - bar / 2, top: cy - u(0.07), right: cx + bar / 2, bottom: cy + u(0.27) };
            round_rect(hdc, &line, bar / 2, fg, None);
        }
        IconKind::Success => {
            // Wide pens are round-capped and round-joined in GDI.
            let pen = gdi::CreatePen(gdi::PS_SOLID, bar, fg);
            let old = gdi::SelectObject(hdc, pen as gdi::HGDIOBJ);
            let pts = [
                windows_sys::Win32::Foundation::POINT { x: cx - u(0.22), y: cy + u(0.01) },
                windows_sys::Win32::Foundation::POINT { x: cx - u(0.06), y: cy + u(0.17) },
                windows_sys::Win32::Foundation::POINT { x: cx + u(0.23), y: cy - u(0.15) },
            ];
            gdi::Polyline(hdc, pts.as_ptr(), pts.len() as i32);
            gdi::SelectObject(hdc, old);
            gdi::DeleteObject(pen as gdi::HGDIOBJ);
        }
    }
}
