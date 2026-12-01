//! The tray icon, drawn in code from the 16 px mark (logo/tunlion-mark-16.svg):
//! an arch, stroke 16 on an 80 unit box, with an orange door. There are no
//! image files and no image crate.
//!
//! States:
//! - plain;
//! - pulse: waiting on someone else. The door dims and returns.
//! - knock: something waits on you. A dot sits at the top right, and the mark
//!   taps sideways when a new ask arrives.
//!
//! Under reduced motion neither animates; the dot stays.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    /// 0..=255, the door's opacity (pulse frames lower it).
    pub door: u8,
    /// Sideways offset in 1/80 units (knock frames).
    pub shift: i32,
    /// The waiting-on-you dot.
    pub dot: bool,
    /// macOS template image: black ink only, the system tints it.
    pub template: bool,
}

impl Look {
    pub fn plain(template: bool) -> Self {
        Look { door: 255, shift: 0, dot: false, template }
    }
}

const INK_LIGHT: [u8; 3] = [0xff, 0xff, 0xff];
const ORANGE: [u8; 3] = [0xe5, 0x71, 0x1f];
const EDGE: [u8; 3] = [0x1d, 0x1c, 0x1a];

/// Distance from a point to the arch's centerline, in viewBox units
/// (infinite below the legs).
fn arch_dist(x: f32, y: f32) -> f32 {
    if y > 80.0 {
        return f32::INFINITY;
    }
    // Path: M10 80 V26 Q10 8 28 8 H52 Q70 8 70 26 V80. The two quadratic
    // corners are drawn as arcs of radius 18 about (28,26) and (52,26).
    if y >= 26.0 {
        (x - 10.0).abs().min((x - 70.0).abs())
    } else if (28.0..=52.0).contains(&x) {
        (y - 8.0).abs()
    } else {
        let cx = if x < 40.0 { 28.0 } else { 52.0 };
        let (dx, dy) = (x - cx, y - 26.0);
        ((dx * dx + dy * dy).sqrt() - 18.0).abs()
    }
}

fn in_arch(x: f32, y: f32) -> bool {
    arch_dist(x, y) <= 8.0
}

fn in_door(x: f32, y: f32) -> bool {
    (31.0..=49.0).contains(&x) && (42.0..=80.0).contains(&y)
}

fn near_door(x: f32, y: f32, d: f32) -> bool {
    (31.0 - d..=49.0 + d).contains(&x) && (42.0 - d..=80.0).contains(&y)
}

fn in_dot(x: f32, y: f32) -> bool {
    let (dx, dy) = (x - 68.0, y - 12.0);
    dx * dx + dy * dy <= 12.0 * 12.0
}

/// RGBA pixels, `size` x `size`, 4x4 supersampled.
pub fn rgba(size: u32, look: Look) -> Vec<u8> {
    let mut out = vec![0u8; (size * size * 4) as usize];
    let scale = 80.0 / size as f32;
    let ink = if look.template { [0, 0, 0] } else { INK_LIGHT };
    let door = if look.template { [0, 0, 0] } else { ORANGE };
    // A thin dark edge around the light mark, so it reads on a light panel
    // (Xfce, KDE Breeze) as well as on a dark one (GNOME, Windows).
    let halo = scale * 1.1;
    for py in 0..size {
        for px in 0..size {
            let (mut a_ink, mut a_door, mut a_dot, mut a_halo) = (0u32, 0u32, 0u32, 0u32);
            for sy in 0..4 {
                for sx in 0..4 {
                    let x = (px as f32 + (sx as f32 + 0.5) / 4.0) * scale - look.shift as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / 4.0) * scale;
                    if look.dot && in_dot(x + look.shift as f32, y) {
                        a_dot += 1;
                    } else if in_door(x, y) {
                        a_door += 1;
                    } else if in_arch(x, y) {
                        a_ink += 1;
                    } else if !look.template && (arch_dist(x, y) <= 8.0 + halo || near_door(x, y, halo)) {
                        a_halo += 1;
                    }
                }
            }
            // The dot and the door are orange, the arch is ink. In a template
            // the door is cut out of the ink so the shape still reads.
            let door_a = a_door * look.door as u32 / 255;
            let (rgb, a) = if a_dot > 0 {
                (door, a_dot * 255 / 16)
            } else if look.template {
                (ink, (a_ink * 255 + door_a * 255 * 3 / 4) / 16)
            } else if a_door > 0 {
                (door, door_a * 255 / 16)
            } else if a_ink > 0 {
                (ink, a_ink * 255 / 16)
            } else {
                (EDGE, a_halo * 200 / 16)
            };
            let i = ((py * size + px) * 4) as usize;
            out[i..i + 3].copy_from_slice(&rgb);
            out[i + 3] = a.min(255) as u8;
        }
    }
    out
}

/// ARGB32 in network byte order, which StatusNotifierItem's IconPixmap takes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn argb(size: u32, look: Look) -> Vec<u8> {
    let mut v = rgba(size, look);
    for px in v.chunks_exact_mut(4) {
        let (r, g, b, a) = (px[0], px[1], px[2], px[3]);
        px.copy_from_slice(&[a, r, g, b]);
    }
    v
}

/// What the icon shows now. `frame` advances every 250 ms.
pub fn look_for(asks: usize, busy: bool, knock_left: u32, frame: u64, reduced_motion: bool, template: bool) -> Look {
    let mut l = Look::plain(template);
    l.dot = asks > 0;
    if reduced_motion {
        return l;
    }
    if busy {
        // A slow breath: two frames bright, two dim.
        l.door = if (frame / 2) % 2 == 0 { 255 } else { 110 };
    }
    if knock_left > 0 {
        l.shift = if knock_left % 2 == 0 { 3 } else { -3 };
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mark_has_ink_a_door_and_empty_corners() {
        let px = rgba(32, Look::plain(false));
        let at = |x: u32, y: u32| &px[((y * 32 + x) * 4) as usize..((y * 32 + x) * 4 + 4) as usize];
        // Left leg (x=10 of 80 is pixel 4), low down.
        assert!(at(4, 28)[3] > 200);
        // The door, centre bottom, is orange.
        assert_eq!(&at(16, 28)[..3], &ORANGE);
        // The top corners outside the arch are empty.
        assert_eq!(at(0, 0)[3], 0);
        // Under the arch, above the door, is empty.
        assert_eq!(at(16, 12)[3], 0);
    }

    #[test]
    fn states_differ_and_reduced_motion_stays_still() {
        let still = look_for(1, true, 3, 2, true, false);
        assert_eq!(still, Look { door: 255, shift: 0, dot: true, template: false });
        assert_ne!(look_for(0, true, 0, 0, false, false), look_for(0, true, 0, 2, false, false));
        assert_ne!(rgba(22, look_for(1, false, 0, 0, false, false)), rgba(22, Look::plain(false)));
        assert_eq!(argb(2, Look::plain(false)).len(), 16);
    }
}
