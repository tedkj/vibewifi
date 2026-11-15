//! Frequencies, channels and what a BSS occupies. Windows gives the primary 20 MHz channel's
//! centre (`ulChCenterFrequency`, kHz); the width and the occupied span come from the operation
//! elements (`ie`). The span is what the BSS's transmissions cover, not its primary channel.

use crate::ie::{EhtInfo, HtOp, Ies, SixGhzOp, VhtOp};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Band {
    G24,
    G5,
    G6,
    /// A frequency outside the three bands (60 GHz, or a value Windows got wrong).
    Other,
}

impl Band {
    /// "2.4 GHz", "5 GHz", "6 GHz".
    pub fn text(self) -> &'static str {
        match self {
            Band::G24 => "2.4 GHz",
            Band::G5 => "5 GHz",
            Band::G6 => "6 GHz",
            Band::Other => "other",
        }
    }

    /// "2.4", "5", "6": the table's column.
    pub fn short(self) -> &'static str {
        match self {
            Band::G24 => "2.4",
            Band::G5 => "5",
            Band::G6 => "6",
            Band::Other => "?",
        }
    }

    /// The centre of channel `ch` in this band, MHz (also for operation elements' segment
    /// indexes, which are channel numbers).
    pub fn mhz(self, ch: u32) -> Option<u32> {
        match self {
            Band::G24 if ch == 14 => Some(2484),
            Band::G24 if (1..=13).contains(&ch) => Some(2407 + 5 * ch),
            Band::G5 if (1..=200).contains(&ch) => Some(5000 + 5 * ch),
            Band::G6 if ch == 2 => Some(5935),
            Band::G6 if (1..=233).contains(&ch) => Some(5950 + 5 * ch),
            _ => None,
        }
    }
}

/// Band and channel of a centre frequency in kHz: 2.4 GHz ch = (f - 2407) / 5 up to 13 (2472
/// MHz), 2484 MHz = 14 (2477 and 2482 MHz are no channel, R-WIFI-1); 5 GHz ch = (f - 5000) / 5
/// (and the 4.9 GHz channels of Japan, (f - 4000) / 5); 6 GHz (5925-7125 MHz) ch = (f - 5950)
/// / 5, 5935 MHz = 2. A frequency between channels has no channel (0).
pub fn channel(khz: u32) -> (Band, u32) {
    let mhz = khz / 1000;
    let whole = khz.is_multiple_of(1000);
    let on = |base: u32| -> u32 { if whole && mhz >= base && (mhz - base).is_multiple_of(5) { (mhz - base) / 5 } else { 0 } };
    match mhz {
        2484 => (Band::G24, if whole { 14 } else { 0 }),
        2400..=2472 => (Band::G24, on(2407)),
        2473..=2483 => (Band::G24, 0),
        4900..=4999 => (Band::G5, on(4000)),
        5000..=5924 => (Band::G5, on(5000)),
        5935 => (Band::G6, if whole { 2 } else { 0 }),
        5925..=7125 => (Band::G6, on(5950)),
        _ => (Band::Other, 0),
    }
}

/// The channel width.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Width {
    W20,
    W40,
    W80,
    W160,
    W80p80,
    W320,
}

impl Width {
    pub fn text(self) -> &'static str {
        match self {
            Width::W20 => "20",
            Width::W40 => "40",
            Width::W80 => "80",
            Width::W160 => "160",
            Width::W80p80 => "80+80",
            Width::W320 => "320",
        }
    }

    pub fn mhz(self) -> u32 {
        match self {
            Width::W20 => 20,
            Width::W40 => 40,
            Width::W80 => 80,
            Width::W160 | Width::W80p80 => 160,
            Width::W320 => 320,
        }
    }
}

/// What a BSS occupies: one segment, or two for 80+80. Each is (centre MHz, width MHz).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub width: Width,
    pub segs: Vec<(u32, u32)>,
}

impl Span {
    pub fn twenty(primary: u32) -> Span {
        Span { width: Width::W20, segs: vec![(primary, 20)] }
    }

    /// The lowest and highest frequency covered, MHz.
    pub fn range(&self) -> (u32, u32) {
        let lo = self.segs.iter().map(|&(c, w)| edges(c, w).0).min().unwrap_or(0);
        let hi = self.segs.iter().map(|&(c, w)| edges(c, w).1).max().unwrap_or(0);
        (lo, hi)
    }

    /// Whether the 20 MHz channel centred on `mhz` lies inside one of the segments.
    pub fn holds(&self, mhz: u32) -> bool {
        self.segs.iter().any(|&(c, w)| {
            let (lo, hi) = edges(c, w);
            mhz >= lo.saturating_add(10) && mhz.saturating_add(10) <= hi
        })
    }

    /// "5490-5570 MHz", "5170-5250 + 5490-5570 MHz".
    pub fn text(&self) -> String {
        let parts: Vec<String> = self
            .segs
            .iter()
            .map(|&(c, w)| {
                let (lo, hi) = edges(c, w);
                format!("{lo}-{hi}")
            })
            .collect();
        format!("{} MHz", parts.join(" + "))
    }
}

/// The edges of a segment centred on `c` MHz, `w` MHz wide; never wraps (a centre Windows got
/// wrong can be 0 or near u32::MAX / 1000).
pub fn edges(c: u32, w: u32) -> (u32, u32) {
    (c.saturating_sub(w / 2), c.saturating_add(w / 2))
}

/// A segment (centre channel number, width) in MHz, if the channel number exists in the band.
fn seg(band: Band, ch: u8, w: u32) -> Option<(u32, u32)> {
    band.mhz(ch as u32).map(|c| (c, w))
}

/// The HT rule: 40 MHz when the STA Channel Width allows it and the secondary channel is
/// above (+20) or below (-20) the primary, centred 10 MHz that way. Err when the band has no
/// channel where the secondary would be (below channel 1 or above 13 on 2.4 GHz).
fn ht_span(op: &HtOp, band: Band, primary: u32) -> Result<Option<Span>, String> {
    let (side, secondary, centre) = match (op.any_width, op.offset) {
        (true, 1) => ("above", primary.saturating_add(20), primary.saturating_add(10)),
        (true, 3) => ("below", primary.saturating_sub(20), primary.saturating_sub(10)),
        _ => return Ok(None),
    };
    match channel(secondary.saturating_mul(1000)) {
        (b, ch) if b == band && ch > 0 => Ok(Some(Span { width: Width::W40, segs: vec![(centre, 40)] })),
        _ => Err(format!("HT Operation puts the secondary channel {side} the primary, at {secondary} MHz, where the band has no channel: not used")),
    }
}

/// The VHT rule (802.11-2020 Table 9-274, with the 2016 interop form): width 1 with CCFS1 0 is
/// 80 MHz at CCFS0; CCFS1 8 channels from CCFS0 is 160 MHz at CCFS1; more than 16 apart is
/// 80+80. The deprecated width 2 is 160 at CCFS0, width 3 is 80+80 at CCFS0 and CCFS1.
/// `ccfs2` is HT Operation's CCFS2, which stands in for CCFS1 (Extended NSS BW support).
/// Err when the segments say nothing that holds together.
fn vht_span(op: &VhtOp, band: Band, ccfs2: u8) -> Result<Option<Span>, String> {
    let bad = || format!("VHT channel width {} with segments {} and {} does not describe a channel", op.width, op.ccfs0, op.ccfs1);
    match op.width {
        0 => Ok(None),
        1 => {
            let c1 = if op.ccfs1 == 0 { ccfs2 } else { op.ccfs1 };
            let s0 = seg(band, op.ccfs0, 80).ok_or_else(bad)?;
            if c1 == 0 {
                return Ok(Some(Span { width: Width::W80, segs: vec![s0] }));
            }
            let d = (c1 as i32 - op.ccfs0 as i32).abs();
            if d == 8 {
                Ok(Some(Span { width: Width::W160, segs: vec![seg(band, c1, 160).ok_or_else(bad)?] }))
            } else if d > 16 {
                Ok(Some(Span { width: Width::W80p80, segs: vec![s0, seg(band, c1, 80).ok_or_else(bad)?] }))
            } else {
                Err(bad())
            }
        }
        2 => Ok(Some(Span { width: Width::W160, segs: vec![seg(band, op.ccfs0, 160).ok_or_else(bad)?] })),
        3 => Ok(Some(Span { width: Width::W80p80, segs: vec![seg(band, op.ccfs0, 80).ok_or_else(bad)?, seg(band, op.ccfs1, 80).ok_or_else(bad)?] })),
        w => Err(format!("VHT channel width {w} is reserved")),
    }
}

/// The 6 GHz Operation Information of HE Operation: 20, 40 and 80 MHz at CCFS0; width 3 is 160
/// at CCFS1 when the segments are 8 apart, 80+80 when more than 16 apart.
fn six_span(op: &SixGhzOp) -> Result<Span, String> {
    let b = Band::G6;
    let bad = || format!("6 GHz Operation width {} with segments {} and {} does not describe a channel", op.width, op.ccfs0, op.ccfs1);
    match op.width {
        0 => Ok(Span { width: Width::W20, segs: vec![seg(b, op.ccfs0, 20).ok_or_else(bad)?] }),
        1 => Ok(Span { width: Width::W40, segs: vec![seg(b, op.ccfs0, 40).ok_or_else(bad)?] }),
        2 => Ok(Span { width: Width::W80, segs: vec![seg(b, op.ccfs0, 80).ok_or_else(bad)?] }),
        _ => {
            let d = (op.ccfs1 as i32 - op.ccfs0 as i32).abs();
            if op.ccfs1 == 0 {
                // Not a valid 160 form: the primary 80 is the most that can be said.
                Err(bad())
            } else if d == 8 {
                Ok(Span { width: Width::W160, segs: vec![seg(b, op.ccfs1, 160).ok_or_else(bad)?] })
            } else if d > 16 {
                Ok(Span { width: Width::W80p80, segs: vec![seg(b, op.ccfs0, 80).ok_or_else(bad)?, seg(b, op.ccfs1, 80).ok_or_else(bad)?] })
            } else {
                Err(bad())
            }
        }
    }
}

/// The EHT Operation Information (802.11be-2024 9.4.2.311): 20, 40 and 80 MHz at CCFS0; 160 and
/// 320 MHz at CCFS1 (CCFS0 is then the primary 80 or 160).
fn eht_span(op: &EhtInfo, band: Band) -> Result<Span, String> {
    let bad = || format!("EHT Operation width {} with segments {} and {} does not describe a channel", op.width, op.ccfs0, op.ccfs1);
    match op.width {
        0 => Ok(Span { width: Width::W20, segs: vec![seg(band, op.ccfs0, 20).ok_or_else(bad)?] }),
        1 => Ok(Span { width: Width::W40, segs: vec![seg(band, op.ccfs0, 40).ok_or_else(bad)?] }),
        2 => Ok(Span { width: Width::W80, segs: vec![seg(band, op.ccfs0, 80).ok_or_else(bad)?] }),
        3 => Ok(Span { width: Width::W160, segs: vec![seg(band, op.ccfs1, 160).ok_or_else(bad)?] }),
        4 => Ok(Span { width: Width::W320, segs: vec![seg(band, op.ccfs1, 320).ok_or_else(bad)?] }),
        w => Err(format!("EHT channel width {w} is reserved")),
    }
}

/// The width and span of a BSS whose primary channel is centred on `primary` MHz in `band`.
/// Missing elements mean 20 MHz. Each element can only widen what the one before said (one that
/// says narrower is noted and left out), and is taken only when its span holds the primary
/// channel; one that does not hold together is noted and left out (the narrower answer stays).
/// In order: HT (40), VHT or the VHT
/// information inside HE Operation (5 GHz), HE's 6 GHz Operation Information (6 GHz), then EHT
/// Operation Information (any band; a puncturing bitmap is read past and the width kept).
pub fn span(band: Band, primary: u32, ies: &Ies) -> (Span, Vec<String>) {
    let mut notes = Vec::new();
    let mut out = Span::twenty(primary);
    if band == Band::Other {
        // A frequency outside the bands: no channel grid to read the elements against.
        return (out, notes);
    }
    // Who said the width `out` holds, for the note on a narrower one.
    let mut by = "";
    let take = |s: Span, what: &'static str, notes: &mut Vec<String>, out: &mut Span, by: &mut &'static str| {
        if !s.holds(primary) {
            notes.push(format!("{what} names a {} MHz channel ({}) that does not hold the primary channel: not used", s.width.text(), s.text()));
        } else if s.width.mhz() < out.width.mhz() {
            notes.push(format!("{what} says {} MHz, narrower than {by}'s {}: not used", s.width.text(), out.width.text()));
        } else {
            *out = s;
            *by = what;
        }
    };
    if let Some(op) = &ies.ht_op {
        match ht_span(op, band, primary) {
            Ok(Some(s)) => take(s, "HT Operation", &mut notes, &mut out, &mut by),
            Ok(None) => {}
            Err(e) => notes.push(e),
        }
    }
    if band == Band::G5 {
        let ccfs2 = ies.ht_op.map_or(0, |h| h.ccfs2);
        let vht = ies.vht_op.or_else(|| ies.he_op.and_then(|h| h.vht));
        if let Some(op) = vht {
            match vht_span(&op, band, ccfs2) {
                Ok(Some(s)) => take(s, "VHT Operation", &mut notes, &mut out, &mut by),
                Ok(None) => {}
                Err(e) => notes.push(format!("{e}: not used")),
            }
        }
    }
    if band == Band::G6
        && let Some(six) = ies.he_op.and_then(|h| h.six)
    {
        match six_span(&six) {
            Ok(s) => take(s, "HE 6 GHz Operation", &mut notes, &mut out, &mut by),
            Err(e) => notes.push(format!("{e}: not used")),
        }
    }
    if let Some(info) = ies.eht_op.and_then(|e| e.info) {
        match eht_span(&info, band) {
            Ok(s) => take(s, "EHT Operation", &mut notes, &mut out, &mut by),
            Err(e) => notes.push(format!("{e}: not used")),
        }
    }
    (out, notes)
}

/// The best PHY the AP advertises: EHT capabilities 802.11be, HE ax, VHT ac, HT n; else a/g
/// when it offers OFDM rates (or is not in 2.4 GHz), b when it offers only DSSS/CCK rates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phy {
    B,
    AG,
    N,
    Ac,
    Ax,
    Be,
}

impl Phy {
    pub fn text(self) -> &'static str {
        match self {
            Phy::Be => "be",
            Phy::Ax => "ax",
            Phy::Ac => "ac",
            Phy::N => "n",
            Phy::AG => "a/g",
            Phy::B => "b",
        }
    }

    /// VHT on 2.4 GHz: a vendor extension (256-QAM on an HT channel), not 802.11ac, which is a
    /// 5 GHz amendment.
    pub fn vendor_ext(self, band: Band) -> bool {
        self == Phy::Ac && band == Band::G24
    }

    /// "ax", "ac (vendor extension on 2.4 GHz)": the CSV and screen readers. (The table's 30 px
    /// column has room for `text` only.)
    pub fn label(self, band: Band) -> String {
        if self.vendor_ext(band) { "ac (vendor extension on 2.4 GHz)".into() } else { self.text().into() }
    }

    /// "802.11ax (HE, Wi-Fi 6)", "802.11ac (vendor extension on 2.4 GHz)": the detail.
    pub fn full_in(self, band: Band) -> String {
        if self.vendor_ext(band) { "802.11ac (vendor extension on 2.4 GHz)".into() } else { self.full().into() }
    }

    /// "802.11ax (HE, Wi-Fi 6)".
    pub fn full(self) -> &'static str {
        match self {
            Phy::Be => "802.11be (EHT, Wi-Fi 7)",
            Phy::Ax => "802.11ax (HE, Wi-Fi 6)",
            Phy::Ac => "802.11ac (VHT, Wi-Fi 5)",
            Phy::N => "802.11n (HT, Wi-Fi 4)",
            Phy::AG => "802.11a/g (OFDM)",
            Phy::B => "802.11b (DSSS/CCK)",
        }
    }
}

/// `rates`: the rates the AP lists (500 kb/s units, B7 the basic flag), from the elements or,
/// without them, Windows' rate set.
pub fn phy(ies: &Ies, band: Band, rates: &[u8]) -> Phy {
    if ies.eht_cap {
        Phy::Be
    } else if ies.he_cap {
        Phy::Ax
    } else if ies.vht_cap {
        Phy::Ac
    } else if ies.ht_cap {
        Phy::N
    } else if band != Band::G24 || rates.is_empty() || rates.iter().any(|r| !matches!(r & 0x7F, 2 | 4 | 11 | 22)) {
        Phy::AG
    } else {
        Phy::B
    }
}

/// The 20 MHz channels a band is drawn and counted over (centres, MHz): 2.4 GHz 1-14, 5 GHz
/// 36-64, 100-144 and 149-177 (every 4), 6 GHz 1-233 (every 4).
pub fn grid(band: Band) -> Vec<(u32, u32)> {
    let chs: Vec<u32> = match band {
        Band::G24 => (1..=14).collect(),
        Band::G5 => (36..=64).step_by(4).chain((100..=144).step_by(4)).chain((149..=177).step_by(4)).collect(),
        Band::G6 => (1..=233).step_by(4).collect(),
        Band::Other => Vec::new(),
    };
    chs.into_iter().filter_map(|c| band.mhz(c).map(|m| (c, m))).collect()
}

/// The MHz range a band's channel view covers: the edges of its first and last channel (2.4
/// GHz with 22 MHz channels).
pub fn band_range(band: Band) -> (u32, u32) {
    match band {
        Band::G24 => (2401, 2495),
        Band::G5 => (5170, 5895),
        Band::G6 => (5945, 7125),
        Band::Other => (0, 1),
    }
}

/// The 5 GHz channels behind DFS (radar detection): UNII-2A 52-64 (5250-5330 MHz) and UNII-2C
/// 100-144 (5490-5730 MHz), as MHz ranges.
pub const DFS: [(u32, u32); 2] = [(5250, 5330), (5490, 5730)];
