//! The channel view and the signal chart, drawn in the pixels of their own boxes (the window
//! reports their sizes): Rust makes the path commands, the window strokes and fills them. Every
//! axis-aligned edge lies on a half pixel, so a 1 px outline is one crisp pixel wide (the paths
//! use a viewbox inset by half the stroke, as the design system's `Chamfer` does).

use crate::channel::{self, Band, DFS};
use crate::scan::Bss;
use crate::text::{self, Mac};
use crate::view;

/// The dBm scale of both charts: -100 at the bottom, -20 at the top.
pub const DBM_LO: i32 = -100;
pub const DBM_HI: i32 = -20;
/// Room above the -20 dBm line for a network's name.
pub const TOP: f32 = 18.0;
/// The chart's time span.
pub const SPAN_MS: u64 = 600_000;
/// A line breaks where two samples are further apart than this (a BSS not seen).
pub const GAP_MS: u64 = 25_000;

fn y_of(dbm: i32, top: f32, base: f32) -> f32 {
    let f = (DBM_HI - dbm.clamp(DBM_LO, DBM_HI)) as f32 / (DBM_HI - DBM_LO) as f32;
    (top + f * (base - top)).round()
}

/// x on a half pixel.
fn half(x: f32) -> f32 {
    x.floor() + 0.5
}

fn fmt(v: f32) -> String {
    let r = (v * 10.0).round() / 10.0;
    if r == r.trunc() { format!("{}", r as i64) } else { format!("{r:.1}") }
}

fn rect(x0: f32, y0: f32, x1: f32, y1: f32) -> String {
    format!("M{} {}H{}V{}H{}Z", fmt(x0), fmt(y0), fmt(x1), fmt(y1), fmt(x0))
}

/// A label on the chart: where, what, and whether it is the connected network's.
#[derive(Clone, Debug, PartialEq)]
pub struct Label {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub text: String,
    pub accent: bool,
}

/// A BSS's place in the channel view, for hovering.
#[derive(Clone, Debug, PartialEq)]
pub struct Shape {
    pub bssid: Mac,
    pub x0: f32,
    pub x1: f32,
    pub top: f32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChanView {
    /// Hairlines at every 20 dBm and the baseline (fill).
    pub grid: String,
    /// The DFS ranges (fill), and where their labels go.
    pub dfs: String,
    pub dfs_labels: Vec<Label>,
    /// BSSs heard lately (stroke), not heard lately (stroke, dimmer), the selected one (stroke,
    /// ink) and the connected one (accent, filled).
    pub others: String,
    pub stale: String,
    pub selected: String,
    pub connected: String,
    /// Channel numbers under the plot, the dBm scale beside it, names above the shapes.
    pub x_labels: Vec<Label>,
    pub y_labels: Vec<Label>,
    pub names: Vec<Label>,
    pub shapes: Vec<Shape>,
}

/// About how wide a name is in the window's 12 px face.
fn text_w(t: &str) -> f32 {
    t.chars().count() as f32 * 6.6 + 2.0
}

/// A name cut to `n` characters with an ellipsis.
fn short(t: &str, n: usize) -> String {
    if t.chars().count() <= n { t.to_string() } else { format!("{}…", t.chars().take(n - 1).collect::<String>()) }
}

/// One BSS's outline: its span on the baseline, straight up, then 45-degree shoulders of `c`
/// pixels into a flat top at its signal (the family's cut corner on both sides).
fn outline(x0: f32, x1: f32, top: f32, base: f32) -> String {
    let (x0, x1) = (half(x0), half(x1.max(x0 + 2.0)));
    let top = half(top);
    let base = half(base);
    let c = (8.0f32).min(((x1 - x0) / 3.0).floor()).min((base - top).max(0.0)).max(0.0);
    format!("M{} {}V{}L{} {}H{}L{} {}V{}Z", fmt(x0), fmt(base), fmt(top + c), fmt(x0 + c), fmt(top), fmt(x1 - c), fmt(x1), fmt(top + c), fmt(base))
}

/// The channel view of `band` in a `w` x `h` box: `bss` are the shown BSSs of that band.
pub fn channels(band: Band, w: f32, h: f32, bss: &[&Bss], connected: Option<Mac>, selected: Option<Mac>, now_ms: u64) -> ChanView {
    let mut v = ChanView::default();
    if w < 40.0 || h < 40.0 || band == Band::Other {
        return v;
    }
    let (lo, hi) = channel::band_range(band);
    let x = |mhz: u32| -> f32 { (mhz as f32 - lo as f32) / (hi - lo) as f32 * (w - 1.0) };
    let base = h - 1.0;
    for d in (DBM_LO..=DBM_HI).step_by(20) {
        let y = y_of(d, TOP, base);
        v.grid.push_str(&rect(0.0, y.min(base), w, y.min(base) + 1.0));
        v.y_labels.push(Label { x: 0.0, y, w: 0.0, text: d.to_string(), accent: false });
    }
    if band == Band::G5 {
        for (a, b) in DFS {
            let (xa, xb) = (x(a).round(), x(b).round());
            v.dfs.push_str(&rect(xa, TOP, xb, base));
            v.dfs_labels.push(Label { x: xa, y: 0.0, w: xb - xa, text: "DFS".into(), accent: false });
        }
    }
    // Channel numbers: every channel of the grid that leaves 26 px to the one before.
    let mut last = f32::MIN;
    for (ch, mhz) in channel::grid(band) {
        let cx = x(mhz);
        if cx - last >= 26.0 {
            v.x_labels.push(Label { x: cx.round(), y: 0.0, w: 0.0, text: ch.to_string(), accent: false });
            last = cx;
        }
    }
    // Shapes: the weakest drawn first, so a strong network's outline lies on top.
    let mut order: Vec<&&Bss> = bss.iter().filter(|b| b.band == band).collect();
    order.sort_by_key(|b| (b.raw.rssi, b.raw.bssid));
    for b in &order {
        let top = y_of(b.raw.rssi, TOP, base);
        let mut path = String::new();
        for (a, z) in view::drawn_range(b) {
            let (x0, x1) = (x(a.max(lo)), x(z.min(hi)));
            path.push_str(&outline(x0, x1, top, base));
            v.shapes.push(Shape { bssid: b.raw.bssid, x0, x1, top });
        }
        let into = if Some(b.raw.bssid) == connected {
            &mut v.connected
        } else if Some(b.raw.bssid) == selected {
            &mut v.selected
        } else if b.fresh(now_ms) {
            &mut v.others
        } else {
            &mut v.stale
        };
        into.push_str(&path);
    }
    // Names above the shapes, the connected one first, then the strongest, where they fit. A hidden
    // network's name says nothing (hovering still names it).
    let mut by_strength: Vec<&&&Bss> = order.iter().filter(|b| (b.fresh(now_ms) || Some(b.raw.bssid) == connected) && !text::ssid(&b.raw.ssid).hidden).collect();
    by_strength.sort_by_key(|b| (Some(b.raw.bssid) != connected, -b.raw.rssi, b.raw.bssid));
    let mut placed: Vec<(f32, f32, f32)> = Vec::new();
    for b in by_strength.into_iter().take(40) {
        if v.names.len() >= 16 {
            break;
        }
        let s = text::ssid(&b.raw.ssid);
        let t = short(&s.text, 18);
        let tw = text_w(&t);
        let r = view::drawn_range(b);
        let (a, z) = (r.iter().map(|p| p.0).min().unwrap_or(lo), r.iter().map(|p| p.1).max().unwrap_or(hi));
        let cx = (x(a.max(lo)) + x(z.min(hi))) / 2.0;
        let lx = (cx - tw / 2.0).clamp(0.0, (w - tw).max(0.0)).round();
        let ly = (y_of(b.raw.rssi, TOP, base) - 16.0).max(0.0);
        let clash = placed.iter().any(|&(px, py, pw)| lx < px + pw + 6.0 && px < lx + tw + 6.0 && (ly - py).abs() < 15.0);
        if clash {
            continue;
        }
        placed.push((lx, ly, tw));
        v.names.push(Label { x: lx, y: ly, w: tw, text: t, accent: Some(b.raw.bssid) == connected });
    }
    v
}

/// Which BSS the pointer is on in the channel view: of the shapes it is inside, the one whose
/// top is nearest above it (the outline it is looking at in a stack).
pub fn hit(shapes: &[Shape], x: f32, y: f32) -> Option<Mac> {
    shapes.iter().filter(|s| x >= s.x0 - 1.0 && x <= s.x1 + 1.0 && y >= s.top - 3.0).max_by(|a, b| a.top.total_cmp(&b.top)).map(|s| s.bssid)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SigView {
    pub grid: String,
    /// One path per series slot (empty for an empty slot).
    pub lines: Vec<String>,
    pub y_labels: Vec<Label>,
    /// "now" at the right edge, "-5 min" and "-10 min".
    pub x_labels: Vec<Label>,
}

/// The signal chart in a `w` x `h` box: one line per plotted BSS (its slot's history), over the
/// last ten minutes ending now at the right edge, broken where two samples are more than
/// GAP_MS apart. A lone sample is a 3 px dash so it shows.
pub fn signal(w: f32, h: f32, series: &[Option<Vec<(u64, i32)>>], now_ms: u64) -> SigView {
    let mut v = SigView { lines: vec![String::new(); series.len()], ..SigView::default() };
    if w < 40.0 || h < 30.0 {
        return v;
    }
    let (top, base) = (6.0f32, h - 1.0);
    for d in (DBM_LO..=DBM_HI).step_by(20) {
        let y = y_of(d, top, base);
        v.grid.push_str(&rect(0.0, y.min(base), w, y.min(base) + 1.0));
        v.y_labels.push(Label { x: 0.0, y, w: 0.0, text: d.to_string(), accent: false });
    }
    for (t, text) in [(SPAN_MS, "-10 min"), (SPAN_MS / 2, "-5 min"), (0, "now")] {
        v.x_labels.push(Label { x: ((w - 1.0) * (1.0 - t as f32 / SPAN_MS as f32)).round(), y: 0.0, w: 0.0, text: text.into(), accent: false });
    }
    let x = |t: u64| -> f32 { (w - 1.0) - (now_ms.saturating_sub(t) as f32 / SPAN_MS as f32) * (w - 1.0) };
    for (i, s) in series.iter().enumerate() {
        let Some(samples) = s else { continue };
        let inside: Vec<&(u64, i32)> = samples.iter().filter(|(t, _)| *t + SPAN_MS >= now_ms && *t <= now_ms).collect();
        let mut path = String::new();
        let mut run: Vec<(f32, f32)> = Vec::new();
        let flush = |run: &mut Vec<(f32, f32)>, path: &mut String| {
            match run.len() {
                0 => {}
                1 => path.push_str(&format!("M{} {}H{}", fmt(run[0].0 - 1.5), fmt(run[0].1), fmt(run[0].0 + 1.5))),
                _ => {
                    path.push_str(&format!("M{} {}", fmt(run[0].0), fmt(run[0].1)));
                    for p in &run[1..] {
                        path.push_str(&format!("L{} {}", fmt(p.0), fmt(p.1)));
                    }
                }
            }
            run.clear();
        };
        let mut prev: Option<u64> = None;
        for &&(t, d) in &inside {
            if prev.is_some_and(|p| t.saturating_sub(p) > GAP_MS) {
                flush(&mut run, &mut path);
            }
            run.push((x(t), y_of(d, top, base) + 0.5));
            prev = Some(t);
        }
        flush(&mut run, &mut path);
        v.lines[i] = path;
    }
    v
}
