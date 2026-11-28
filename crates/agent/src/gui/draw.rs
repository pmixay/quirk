//! GDI drawing helpers, colours and DPI-scaled fonts for the agent window.

use windows_sys::Win32::Foundation::{COLORREF, RECT};
use windows_sys::Win32::Graphics::Gdi as gdi;

use crate::win::wide;

pub const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

// Same palette as the web panel.
pub const BG: COLORREF = rgb(0x11, 0x12, 0x14);
pub const CARD: COLORREF = rgb(0x1d, 0x1f, 0x23);
pub const INPUT_BG: COLORREF = rgb(0x23, 0x26, 0x2b);
pub const BORDER: COLORREF = rgb(0x2c, 0x30, 0x36);
pub const BORDER_STRONG: COLORREF = rgb(0x3a, 0x3f, 0x47);
pub const TEXT: COLORREF = rgb(0xec, 0xee, 0xf1);
pub const TEXT2: COLORREF = rgb(0xa9, 0xaf, 0xb8);
pub const TEXT3: COLORREF = rgb(0x75, 0x7c, 0x87);
pub const ACCENT: COLORREF = rgb(0x60, 0xa5, 0xfa);
pub const ACCENT_PRESSED: COLORREF = rgb(0x3b, 0x82, 0xf6);
pub const ON_ACCENT: COLORREF = rgb(0x0b, 0x12, 0x20);
pub const RED: COLORREF = rgb(0xf8, 0x71, 0x71);
pub const GREEN: COLORREF = rgb(0x34, 0xd3, 0x99);
pub const SECONDARY_PRESSED: COLORREF = rgb(0x2b, 0x2f, 0x35);

/// Scales a 96-DPI design value to the window's DPI.
pub fn sc(v: i32, dpi: u32) -> i32 {
    (v as i64 * dpi as i64 / 96) as i32
}

pub fn rect(l: i32, t: i32, r: i32, b: i32, dpi: u32) -> RECT {
    RECT { left: sc(l, dpi), top: sc(t, dpi), right: sc(r, dpi), bottom: sc(b, dpi) }
}

#[derive(Clone, Copy)]
pub struct Fonts {
    pub brand: gdi::HFONT,
    pub title: gdi::HFONT,
    pub body: gdi::HFONT,
    pub body_bold: gdi::HFONT,
    pub small: gdi::HFONT,
    pub mono: gdi::HFONT,
    pub button: gdi::HFONT,
}

fn font(points: i32, weight: u32, face: &str, dpi: u32) -> gdi::HFONT {
    let height = -(points as i64 * dpi as i64 / 72) as i32;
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
            gdi::OUT_DEFAULT_PRECIS as u32,
            gdi::CLIP_DEFAULT_PRECIS as u32,
            gdi::CLEARTYPE_QUALITY as u32,
            (gdi::DEFAULT_PITCH as u32) | (gdi::FF_DONTCARE as u32),
            face.as_ptr(),
        )
    }
}

impl Fonts {
    pub fn new(dpi: u32) -> Self {
        Self {
            brand: font(20, gdi::FW_SEMIBOLD, "Segoe UI Semibold", dpi),
            title: font(13, gdi::FW_SEMIBOLD, "Segoe UI Semibold", dpi),
            body: font(10, gdi::FW_NORMAL, "Segoe UI", dpi),
            body_bold: font(10, gdi::FW_SEMIBOLD, "Segoe UI Semibold", dpi),
            small: font(8, gdi::FW_NORMAL, "Segoe UI", dpi),
            mono: font(17, gdi::FW_BOLD, "Consolas", dpi),
            button: font(10, gdi::FW_SEMIBOLD, "Segoe UI Semibold", dpi),
        }
    }

    pub fn delete(&self) {
        for f in [self.brand, self.title, self.body, self.body_bold, self.small, self.mono, self.button] {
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

/// Progress bar: dark track, `color` fill for `pct` percent.
///
/// # Safety
/// `hdc` must be a valid device context.
pub unsafe fn progress_bar(hdc: gdi::HDC, r: &RECT, pct: u8, color: COLORREF) {
    let h = r.bottom - r.top;
    round_rect(hdc, r, h / 2, BORDER, None);
    let width = r.right - r.left;
    let filled = (width as i64 * pct.min(100) as i64 / 100) as i32;
    if filled > 0 {
        let f = RECT { left: r.left, top: r.top, right: r.left + filled.max(h), bottom: r.bottom };
        round_rect(hdc, &f, h / 2, color, None);
    }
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
