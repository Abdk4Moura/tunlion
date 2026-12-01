//! Headless renders: the popover drawn by Slint's software renderer into a
//! buffer and written as a PNG, with no window and no display. Used for
//! review in light and dark, and for the checks in desktop-weight.yml.

use slint::platform::software_renderer::{MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::ComponentHandle;
use std::rc::Rc;

struct Headless {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
}

/// Install the headless platform. Call before any component is made, and
/// instead of `init_backend`.
pub fn install() -> Rc<MinimalSoftwareWindow> {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Headless { window: window.clone() })).expect("platform");
    window
}

/// Render `ui` at `scale` into `out` (PNG, RGBA, the rounded corners clear).
pub fn render_png(window: &MinimalSoftwareWindow, ui: &crate::Popover, scale: f32, out: &std::path::Path) -> Result<(u32, u32), String> {
    window.dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: scale });
    ui.show().map_err(|e| e.to_string())?;
    let h_logical = ui.get_content_height().clamp(crate::MIN_H, crate::MAX_H);
    let (w, h) = ((crate::WIDTH * scale).round() as u32, (h_logical * scale).round() as u32);
    window.set_size(slint::PhysicalSize::new(w, h));
    window.dispatch_event(slint::platform::WindowEvent::Resized { size: slint::LogicalSize::new(crate::WIDTH, h_logical) });
    slint::platform::update_timers_and_animations();
    let mut buf = vec![PremultipliedRgbaColor::default(); (w * h) as usize];
    window.request_redraw();
    window.draw_if_needed(|r| {
        r.render(&mut buf, w as usize);
    });
    let mut rgba = Vec::with_capacity(buf.len() * 4);
    for p in &buf {
        let a = p.alpha as u32;
        let un = |c: u8| (c as u32 * 255 + a / 2).checked_div(a).map_or(0, |v| v.min(255) as u8);
        rgba.extend_from_slice(&[un(p.red), un(p.green), un(p.blue), p.alpha]);
    }
    let f = std::fs::File::create(out).map_err(|e| e.to_string())?;
    let mut enc = png::Encoder::new(std::io::BufWriter::new(f), w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header().and_then(|mut wr| wr.write_image_data(&rgba)).map_err(|e| e.to_string())?;
    Ok((w, h))
}
