//! What the window shows of the air: which BSSs (band and text filter), in which order (any
//! column, a total order), the busiest channel, and the words in the cells. Pure functions; the
//! controller hands their results to the window.

use crate::channel::{self, Band, Width};
use crate::oui::{self, Maker};
use crate::scan::Bss;
use crate::text::{self, Mac};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Ssid,
    Bssid,
    Vendor,
    Signal,
    Band,
    Channel,
    Width,
    Phy,
    Security,
    Seen,
}

impl SortKey {
    pub const ALL: [SortKey; 10] = [SortKey::Ssid, SortKey::Bssid, SortKey::Vendor, SortKey::Signal, SortKey::Band, SortKey::Channel, SortKey::Width, SortKey::Phy, SortKey::Security, SortKey::Seen];

    pub fn index(self) -> i32 {
        SortKey::ALL.iter().position(|k| *k == self).unwrap_or(3) as i32
    }

    pub fn from_index(i: i32) -> SortKey {
        SortKey::ALL.get(i.max(0) as usize).copied().unwrap_or(SortKey::Signal)
    }

    pub fn name(self) -> &'static str {
        match self {
            SortKey::Ssid => "ssid",
            SortKey::Bssid => "bssid",
            SortKey::Vendor => "vendor",
            SortKey::Signal => "signal",
            SortKey::Band => "band",
            SortKey::Channel => "channel",
            SortKey::Width => "width",
            SortKey::Phy => "phy",
            SortKey::Security => "security",
            SortKey::Seen => "seen",
        }
    }

    pub fn from_name(s: &str) -> Option<SortKey> {
        SortKey::ALL.iter().copied().find(|k| k.name() == s)
    }

    /// The first click on a column: strongest signal, widest channel, newest PHY first; the
    /// rest A to Z.
    pub fn starts_descending(self) -> bool {
        matches!(self, SortKey::Signal | SortKey::Width | SortKey::Phy)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandFilter {
    All,
    G24,
    G5,
    G6,
}

impl BandFilter {
    pub const ALL: [BandFilter; 4] = [BandFilter::All, BandFilter::G24, BandFilter::G5, BandFilter::G6];

    pub fn index(self) -> i32 {
        BandFilter::ALL.iter().position(|b| *b == self).unwrap_or(0) as i32
    }

    pub fn from_index(i: i32) -> BandFilter {
        BandFilter::ALL.get(i.max(0) as usize).copied().unwrap_or(BandFilter::All)
    }

    pub fn name(self) -> &'static str {
        match self {
            BandFilter::All => "all",
            BandFilter::G24 => "2.4",
            BandFilter::G5 => "5",
            BandFilter::G6 => "6",
        }
    }

    pub fn from_name(s: &str) -> Option<BandFilter> {
        BandFilter::ALL.iter().copied().find(|b| b.name() == s)
    }

    pub fn band(self) -> Option<Band> {
        match self {
            BandFilter::All => None,
            BandFilter::G24 => Some(Band::G24),
            BandFilter::G5 => Some(Band::G5),
            BandFilter::G6 => Some(Band::G6),
        }
    }
}

/// The vendor column: the maker's short name, "virtual BSSID" for a locally administered one
/// (an AP's second SSID, a phone's hotspot: no vendor to guess), "unlisted" for a block the
/// IEEE lists as private.
pub fn vendor(m: &Mac) -> String {
    match oui::lookup(m) {
        Maker::Private => "virtual BSSID".into(),
        other => text::clean(&other.short(), 120),
    }
}

/// The detail panel's vendor: the registry's full name or the words for the other cases.
pub fn vendor_full(m: &Mac) -> String {
    match oui::lookup(m) {
        Maker::Private => "A virtual BSSID (locally administered): no vendor to look up".into(),
        other => text::clean(&other.full(), 200),
    }
}

/// Whether a BSS is shown: its band, and the filter text (case-blind) in its SSID as shown, its
/// BSSID or its vendor.
pub fn shown(b: &Bss, band: BandFilter, needle: &str, vendor: &str) -> bool {
    if band.band().is_some_and(|x| x != b.band) {
        return false;
    }
    let n = needle.trim().to_lowercase();
    if n.is_empty() {
        return true;
    }
    let s = text::ssid(&b.raw.ssid);
    s.text.to_lowercase().contains(&n) || text::mac_text(&b.raw.bssid).to_lowercase().contains(&n) || vendor.to_lowercase().contains(&n)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum K {
    I(i64),
    S(String, Vec<u8>),
}

/// The order of the rows: `key` (descending when `desc`), missing values (a hidden SSID, no
/// vendor) last both ways, ties by BSSID (unique): a total order. Each key is made once.
pub fn sort(rows: &mut Vec<&Bss>, key: SortKey, desc: bool, vendors: &dyn Fn(&Mac) -> String, now_ms: u64) {
    let mut keyed: Vec<((bool, K), Mac, usize)> = rows
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let k = match key {
                SortKey::Ssid => {
                    let s = text::ssid(&b.raw.ssid);
                    (s.hidden, K::S(s.text.to_lowercase(), b.raw.ssid.clone()))
                }
                SortKey::Bssid => (false, K::I(0)),
                SortKey::Vendor => {
                    let v = vendors(&b.raw.bssid);
                    (v.is_empty(), K::S(v.to_lowercase(), v.into_bytes()))
                }
                SortKey::Signal => (false, K::I(b.raw.rssi as i64)),
                SortKey::Band => (false, K::I(b.raw.freq_khz as i64)),
                SortKey::Channel => (b.ch == 0, K::I(((b.band as i64) << 32) | b.ch as i64)),
                SortKey::Width => (false, K::I(b.span.width.mhz() as i64 * 2 + (b.span.width == Width::W80p80) as i64)),
                SortKey::Phy => (false, K::I(b.phy as i64)),
                SortKey::Security => (false, K::S(b.sec.label.to_lowercase(), b.sec.label.clone().into_bytes())),
                SortKey::Seen => (false, K::I(if b.fresh(now_ms) { 0 } else { b.age(now_ms) as i64 })),
            };
            (k, b.raw.bssid, i)
        })
        .collect();
    keyed.sort_by(|a, b| {
        a.0.0
            .cmp(&b.0.0)
            .then_with(|| {
                let o = a.0.1.cmp(&b.0.1);
                if desc { o.reverse() } else { o }
            })
            .then_with(|| if key == SortKey::Bssid && desc { b.1.cmp(&a.1) } else { a.1.cmp(&b.1) })
    });
    let old = std::mem::take(rows);
    *rows = keyed.into_iter().map(|(_, _, i)| old[i]).collect();
}

/// How a BSS is drawn and counted in its band: its span, a 20 MHz 2.4 GHz channel as the 22 MHz
/// its DSSS/OFDM mask spreads over.
pub fn drawn_range(b: &Bss) -> Vec<(u32, u32)> {
    b.span
        .segs
        .iter()
        .map(|&(c, w)| {
            let w = if b.band == Band::G24 && w == 20 { 22 } else { w };
            channel::edges(c, w)
        })
        .collect()
}

/// The busiest channel of a band: of the channels BSSs use as their primary, the one whose 20 MHz
/// the most BSSs reach into (each counted over its whole drawn span, so a 160 MHz BSS crowds eight channels,
/// and 2.4 GHz channels 1 and 3 overlap), ties to the lower channel. None without BSSs there.
pub fn busiest(bss: &[&Bss], band: Band) -> Option<(u32, usize)> {
    let inband: Vec<&&Bss> = bss.iter().filter(|b| b.band == band).collect();
    let ranges: Vec<Vec<(u32, u32)>> = inband.iter().map(|b| drawn_range(b)).collect();
    let mut chans: Vec<u32> = inband.iter().map(|b| b.ch).filter(|&c| c > 0).collect();
    chans.sort_unstable();
    chans.dedup();
    let mut best: Option<(u32, usize)> = None;
    for ch in chans {
        let Some(mhz) = band.mhz(ch) else { continue };
        let (lo, hi) = channel::edges(mhz, 20);
        let n = ranges.iter().filter(|r| r.iter().any(|&(a, b)| a < hi && lo < b)).count();
        if n > 0 && best.is_none_or(|(_, m)| n > m) {
            best = Some((ch, n));
        }
    }
    best
}

/// "-51 dBm".
pub fn dbm(v: i32) -> String {
    format!("{v} dBm")
}

/// The signal bar's share: -100 dBm empty, -30 dBm and stronger full.
pub fn bar(v: i32) -> f32 {
    ((v as f32 + 100.0) / 70.0).clamp(0.0, 1.0)
}

/// "now" for a BSS in the latest list and heard lately, else "40 s ago".
pub fn seen(b: &Bss, now_ms: u64) -> String {
    if b.fresh(now_ms) { "now".into() } else { format!("{} s ago", b.age(now_ms) / 1000) }
}

/// The width column: "80 MHz", "80+80 MHz".
pub fn width(b: &Bss) -> String {
    format!("{} MHz", b.span.width.text())
}

/// "36", the frequency for one between channels, "?" for a frequency outside the bands (the
/// column is 40 px; the band column says "?" beside it).
pub fn channel_cell(b: &Bss) -> String {
    if b.band == Band::Other {
        "?".into()
    } else if b.ch > 0 {
        b.ch.to_string()
    } else {
        format!("{} MHz", b.raw.freq_khz / 1000)
    }
}

/// "5 GHz channel 36", "2.4 GHz channel 2413 MHz", "unknown channel": for screen readers and the
/// detail.
pub fn channel_words(b: &Bss) -> String {
    if b.band == Band::Other { "unknown channel".into() } else { format!("{} channel {}", b.band.text(), channel_cell(b)) }
}

/// The occupied span in words: "80 MHz · 5170-5250 MHz · ch 36-48".
pub fn span_text(b: &Bss) -> String {
    let chans = |(lo, hi): (u32, u32)| -> Option<(u32, u32)> {
        let inside: Vec<u32> = channel::grid(b.band).into_iter().filter(|&(_, m)| m >= lo.saturating_add(10) && m + 10 <= hi).map(|(c, _)| c).collect();
        Some((*inside.first()?, *inside.last()?))
    };
    let chs: Vec<String> = b.span.segs.iter().filter_map(|&(c, w)| chans(channel::edges(c, w))).map(|(a, z)| if a == z { a.to_string() } else { format!("{a}-{z}") }).collect();
    let mut t = format!("{} MHz · {}", b.span.width.text(), b.span.text());
    if !chs.is_empty() && b.band != Band::G24 {
        t.push_str(&format!(" · ch {}", chs.join(" + ")));
    }
    t
}

/// A time of day, "14:02:11", from a local time.
pub fn hms(t: &LocalTime) -> String {
    format!("{:02}:{:02}:{:02}", t.hour, t.minute, t.second)
}

/// "2026-10-22 14:02:11".
pub fn full(t: &LocalTime) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.year, t.month, t.day, t.hour, t.minute, t.second)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}
