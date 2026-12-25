//! The information elements of a beacon or probe response (IEEE 802.11-2020 9.4.2, 802.11ax-2021,
//! 802.11be-2024), parsed from the bytes Windows hands over. Pure code: no Windows, no clock.
//!
//! Every length is checked against what is there. An element whose length runs past the end
//! of the blob ends the walk (it and anything after it are not taken; the elements before it
//! are). An element too short for its fixed part is not taken, and said. Of an element read
//! here that the standard allows once, the first counts and a second is said; elements that may
//! repeat (vendor-specific, AP Channel Report, Neighbor Report, ...) and those not read are not
//! checked. Elements longer than their fixed part are taken by their fixed part (the standard
//! lets elements grow at the end).

use crate::text::Mac;

/// A cipher or AKM suite selector: OUI and type ("00-0F-AC:4").
pub type Suite = ([u8; 3], u8);

/// The IEEE 802.11 OUI of RSN suites.
pub const IEEE: [u8; 3] = [0x00, 0x0F, 0xAC];
/// Microsoft's OUI: the WPA (version 1) element and its suites.
pub const MSFT: [u8; 3] = [0x00, 0x50, 0xF2];
/// The Wi-Fi Alliance's OUI: OWE Transition Mode, among others.
pub const WFA: [u8; 3] = [0x50, 0x6F, 0x9A];

pub const EID_SSID: u8 = 0;
pub const EID_RATES: u8 = 1;
pub const EID_COUNTRY: u8 = 7;
pub const EID_BSS_LOAD: u8 = 11;
pub const EID_HT_CAP: u8 = 45;
pub const EID_RSN: u8 = 48;
pub const EID_EXT_RATES: u8 = 50;
pub const EID_HT_OP: u8 = 61;
pub const EID_VHT_CAP: u8 = 191;
pub const EID_VHT_OP: u8 = 192;
pub const EID_VENDOR: u8 = 221;
pub const EID_EXT: u8 = 255;
pub const EXT_HE_CAP: u8 = 35;
pub const EXT_HE_OP: u8 = 36;
pub const EXT_EHT_OP: u8 = 106;
pub const EXT_EHT_CAP: u8 = 108;

/// "00-0F-AC:4".
pub fn suite_text(s: &Suite) -> String {
    format!("{:02X}-{:02X}-{:02X}:{}", s.0[0], s.0[1], s.0[2], s.1)
}

/// One element: its ID, the extension ID for element 255, and its body (after the extension ID).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element<'a> {
    pub id: u8,
    pub ext: Option<u8>,
    pub body: &'a [u8],
}

/// The elements of a blob, in order, and what was wrong with it.
pub fn elements(blob: &[u8]) -> (Vec<Element<'_>>, Vec<String>) {
    let (mut out, mut notes) = (Vec::new(), Vec::new());
    let mut at = 0usize;
    while at < blob.len() {
        if blob.len() - at < 2 {
            notes.push(format!("1 stray byte after the last element (at {at})"));
            break;
        }
        let (id, len) = (blob[at], blob[at + 1] as usize);
        let start = at + 2;
        if start + len > blob.len() {
            notes.push(format!("{} runs past the end ({} bytes said, {} there): it and anything after it not read", name(id, blob.get(start).copied()), len, blob.len() - start));
            break;
        }
        let body = &blob[start..start + len];
        at = start + len;
        if id == EID_EXT {
            match body.split_first() {
                Some((&ext, rest)) => out.push(Element { id, ext: Some(ext), body: rest }),
                None => notes.push("an extension element of length 0 (no extension ID): skipped".into()),
            }
        } else {
            out.push(Element { id, ext: None, body });
        }
    }
    (out, notes)
}

/// What an element is called in a note.
pub fn name(id: u8, ext: Option<u8>) -> String {
    match (id, ext) {
        (EID_SSID, _) => "SSID".into(),
        (EID_RATES, _) => "Supported Rates".into(),
        (EID_COUNTRY, _) => "Country".into(),
        (EID_BSS_LOAD, _) => "BSS Load".into(),
        (EID_HT_CAP, _) => "HT Capabilities".into(),
        (EID_RSN, _) => "RSN".into(),
        (EID_EXT_RATES, _) => "Extended Supported Rates".into(),
        (EID_HT_OP, _) => "HT Operation".into(),
        (EID_VHT_CAP, _) => "VHT Capabilities".into(),
        (EID_VHT_OP, _) => "VHT Operation".into(),
        (EID_VENDOR, _) => "a vendor element".into(),
        (EID_EXT, Some(EXT_HE_CAP)) => "HE Capabilities".into(),
        (EID_EXT, Some(EXT_HE_OP)) => "HE Operation".into(),
        (EID_EXT, Some(EXT_EHT_OP)) => "EHT Operation".into(),
        (EID_EXT, Some(EXT_EHT_CAP)) => "EHT Capabilities".into(),
        (EID_EXT, Some(e)) => format!("extension element {e}"),
        (EID_EXT, None) => "an extension element".into(),
        (id, _) => format!("element {id}"),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HtOp {
    pub primary: u8,
    /// Secondary channel offset: 0 none, 1 above (SCA), 3 below (SCB), 2 reserved.
    pub offset: u8,
    /// STA Channel Width: 1 = any width the offset allows, 0 = 20 MHz only.
    pub any_width: bool,
    /// Channel Center Frequency Segment 2 (B13..B20 of the HT Operation Information): the
    /// 160 MHz centre an AP with Extended NSS BW support may put here instead of in VHT's CCFS1.
    pub ccfs2: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VhtOp {
    /// 0: 20/40 (HT decides), 1: 80, 160 or 80+80 (by the segments), 2: 160 (deprecated),
    /// 3: 80+80 (deprecated).
    pub width: u8,
    pub ccfs0: u8,
    pub ccfs1: u8,
}

/// The 6 GHz Operation Information of an HE Operation element.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SixGhzOp {
    pub primary: u8,
    /// 0: 20, 1: 40, 2: 80, 3: 160 or 80+80 (by the segments).
    pub width: u8,
    pub ccfs0: u8,
    pub ccfs1: u8,
    pub duplicate_beacon: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeOp {
    pub bss_color: u8,
    /// The VHT Operation Information an HE AP may carry inside (VHT Operation Information
    /// Present, B14 of the HE Operation Parameters).
    pub vht: Option<VhtOp>,
    /// 6 GHz Operation Information Present (B17).
    pub six: Option<SixGhzOp>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EhtInfo {
    /// 0: 20, 1: 40, 2: 80, 3: 160, 4: 320.
    pub width: u8,
    pub ccfs0: u8,
    pub ccfs1: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EhtOp {
    pub info: Option<EhtInfo>,
    /// The Disabled Subchannel Bitmap (puncturing): read past, not used (the width stays).
    pub punctured: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rsn {
    pub version: u16,
    pub group: Suite,
    pub pairwise: Vec<Suite>,
    pub akms: Vec<Suite>,
    /// The RSN Capabilities field when present (B6 MFPR, B7 MFPC).
    pub caps: Option<u16>,
    pub group_mgmt: Option<Suite>,
    /// Fields the element left out (at a field boundary) and that took the standard's defaults:
    /// group and pairwise CCMP-128, AKM 00-0F-AC:1 (802.11-2020 9.4.2.24.1).
    pub defaulted: Vec<&'static str>,
    /// Cut inside a field, or a count past the end: what was read up to there is kept.
    pub malformed: Option<String>,
}

impl Rsn {
    pub fn pmf_required(&self) -> bool {
        self.caps.is_some_and(|c| c & 0x0040 != 0)
    }
    pub fn pmf_capable(&self) -> bool {
        self.caps.is_some_and(|c| c & 0x0080 != 0)
    }
}

/// The WPA (version 1) vendor element: 00-50-F2 type 1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wpa {
    pub group: Option<Suite>,
    pub pairwise: Vec<Suite>,
    pub akms: Vec<Suite>,
    pub malformed: Option<String>,
}

/// The OWE Transition Mode element (50-6F-9A type 0x1C): the other BSS of the pair.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OweTransition {
    pub bssid: Mac,
    pub ssid: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Country {
    pub code: [u8; 2],
    /// 'I' indoor, 'O' outdoor, ' ' any, 'X' non-country (or the Operating Class table number).
    pub env: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BssLoad {
    pub stations: u16,
    /// Channel utilisation: the share of time the AP sensed the medium busy, of 255.
    pub utilization: u8,
    pub capacity: u16,
}

/// What a BSS says about itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ies {
    pub ssid: Option<Vec<u8>>,
    /// Supported and extended rates, as sent (500 kb/s units, B7 = basic rate).
    pub rates: Vec<u8>,
    pub country: Option<Country>,
    pub bss_load: Option<BssLoad>,
    pub ht_cap: bool,
    pub ht_op: Option<HtOp>,
    pub vht_cap: bool,
    pub vht_op: Option<VhtOp>,
    pub he_cap: bool,
    pub he_op: Option<HeOp>,
    pub eht_cap: bool,
    pub eht_op: Option<EhtOp>,
    pub rsn: Option<Rsn>,
    pub wpa: Option<Wpa>,
    pub owe_transition: Option<OweTransition>,
    /// Vendor elements by OUI and type, in order ("00-50-F2:2" is WMM).
    pub vendors: Vec<([u8; 3], Option<u8>)>,
    pub notes: Vec<String>,
}

fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

/// A suite list: a 2-byte count, then that many 4-byte suites. None when the count itself is
/// cut; the suites that fit when the list is cut (with why).
fn suite_list(b: &[u8], at: &mut usize, what: &str, malformed: &mut Option<String>) -> Option<Vec<Suite>> {
    if *at + 2 > b.len() {
        if *at < b.len() {
            *malformed = Some(format!("{what} count cut short"));
        }
        return None;
    }
    let n = u16le(b, *at) as usize;
    *at += 2;
    let mut out = Vec::new();
    for i in 0..n {
        if *at + 4 > b.len() {
            *malformed = Some(format!("{what} list cut short: {n} said, {i} there"));
            *at = b.len();
            return Some(out);
        }
        out.push(([b[*at], b[*at + 1], b[*at + 2]], b[*at + 3]));
        *at += 4;
    }
    Some(out)
}

fn suite_at(b: &[u8], at: &mut usize, what: &str, malformed: &mut Option<String>) -> Option<Suite> {
    if *at + 4 > b.len() {
        if *at < b.len() {
            *malformed = Some(format!("{what} cut short"));
            *at = b.len();
        }
        return None;
    }
    let s = ([b[*at], b[*at + 1], b[*at + 2]], b[*at + 3]);
    *at += 4;
    Some(s)
}

/// The RSN element (48). Fields may end early at a field boundary: the rest take the
/// standard's defaults. A field cut in its middle is malformed: what came before stays.
pub fn rsn(b: &[u8]) -> Option<Rsn> {
    if b.len() < 2 {
        return None;
    }
    let mut r = Rsn { version: u16le(b, 0), group: (IEEE, 4), ..Rsn::default() };
    let mut at = 2;
    let mut bad = None;
    match suite_at(b, &mut at, "group cipher", &mut bad) {
        Some(s) => r.group = s,
        None if bad.is_none() => r.defaulted.push("group cipher"),
        None => {}
    }
    if bad.is_none() {
        match suite_list(b, &mut at, "pairwise cipher", &mut bad) {
            Some(v) => r.pairwise = v,
            None if bad.is_none() => {
                r.pairwise = vec![(IEEE, 4)];
                r.defaulted.push("pairwise cipher");
            }
            None => {}
        }
    }
    if bad.is_none() {
        match suite_list(b, &mut at, "AKM", &mut bad) {
            Some(v) => r.akms = v,
            None if bad.is_none() => {
                r.akms = vec![(IEEE, 1)];
                r.defaulted.push("AKM");
            }
            None => {}
        }
    }
    if bad.is_none() {
        if at + 2 <= b.len() {
            r.caps = Some(u16le(b, at));
            at += 2;
        } else if at < b.len() {
            bad = Some("RSN Capabilities cut short".into());
        }
    }
    if bad.is_none() && r.caps.is_some() && at < b.len() {
        // PMKID count and list (only in reassociation and some probe responses), then the group
        // management cipher.
        if at + 2 > b.len() {
            bad = Some("PMKID count cut short".into());
        } else {
            let n = u16le(b, at) as usize;
            at += 2;
            if at + n * 16 > b.len() {
                bad = Some(format!("PMKID list cut short: {n} said"));
            } else {
                at += n * 16;
                r.group_mgmt = suite_at(b, &mut at, "group management cipher", &mut bad);
            }
        }
    }
    r.malformed = bad;
    Some(r)
}

/// The WPA vendor element's body after its OUI and type: version 1, then as RSN without
/// capabilities (Microsoft's suites).
pub fn wpa(b: &[u8]) -> Wpa {
    let mut w = Wpa::default();
    if b.len() < 2 {
        w.malformed = Some("no version".into());
        return w;
    }
    let mut at = 2;
    let mut bad = None;
    w.group = suite_at(b, &mut at, "group cipher", &mut bad);
    if bad.is_none() && w.group.is_some() {
        w.pairwise = suite_list(b, &mut at, "pairwise cipher", &mut bad).unwrap_or_default();
    }
    if bad.is_none() && !w.pairwise.is_empty() {
        w.akms = suite_list(b, &mut at, "AKM", &mut bad).unwrap_or_default();
    }
    w.malformed = bad;
    w
}

fn ht_op(b: &[u8]) -> Option<HtOp> {
    if b.len() < 22 {
        return None;
    }
    Some(HtOp { primary: b[0], offset: b[1] & 0x03, any_width: b[1] & 0x04 != 0, ccfs2: ((u16le(b, 2) >> 5) & 0xFF) as u8 })
}

fn vht_op(b: &[u8]) -> Option<VhtOp> {
    if b.len() < 5 {
        return None;
    }
    Some(VhtOp { width: b[0], ccfs0: b[1], ccfs1: b[2] })
}

/// The HE Operation element's body (after the extension ID): HE Operation Parameters (3
/// bytes), BSS Color Information (1), Basic HE-MCS and NSS Set (2), then the optional parts in
/// order: VHT Operation Information (3, when B14), Max Co-Hosted BSSID Indicator (1, B15), 6
/// GHz Operation Information (5, B17).
fn he_op(b: &[u8]) -> Result<HeOp, String> {
    if b.len() < 6 {
        return Err(format!("HE Operation too short ({} bytes, at least 6)", b.len()));
    }
    let params = b[0] as u32 | (b[1] as u32) << 8 | (b[2] as u32) << 16;
    let mut op = HeOp { bss_color: b[3] & 0x3F, ..HeOp::default() };
    let mut at = 6;
    if params & (1 << 14) != 0 {
        if at + 3 > b.len() {
            return Err("HE Operation says it carries VHT Operation Information, which is cut short".into());
        }
        op.vht = Some(VhtOp { width: b[at], ccfs0: b[at + 1], ccfs1: b[at + 2] });
        at += 3;
    }
    if params & (1 << 15) != 0 {
        if at + 1 > b.len() {
            return Err("HE Operation's Max Co-Hosted BSSID Indicator is cut short".into());
        }
        at += 1;
    }
    if params & (1 << 17) != 0 {
        if at + 5 > b.len() {
            return Err("HE Operation says it carries 6 GHz Operation Information, which is cut short".into());
        }
        op.six = Some(SixGhzOp { primary: b[at], width: b[at + 1] & 0x03, duplicate_beacon: b[at + 1] & 0x04 != 0, ccfs0: b[at + 2], ccfs1: b[at + 3] });
    }
    Ok(op)
}

/// The EHT Operation element's body: EHT Operation Parameters (1; B0 EHT Operation
/// Information Present, B1 Disabled Subchannel Bitmap Present), Basic EHT-MCS And NSS Set (4),
/// then the EHT Operation Information (Control with the width in B0..B2, CCFS0, CCFS1) and, when
/// B1, the 2-byte Disabled Subchannel Bitmap.
fn eht_op(b: &[u8]) -> Result<EhtOp, String> {
    if b.len() < 5 {
        return Err(format!("EHT Operation too short ({} bytes, at least 5)", b.len()));
    }
    let mut op = EhtOp::default();
    if b[0] & 0x01 != 0 {
        if b.len() < 8 {
            return Err("EHT Operation says it carries EHT Operation Information, which is cut short".into());
        }
        op.info = Some(EhtInfo { width: b[5] & 0x07, ccfs0: b[6], ccfs1: b[7] });
        if b[0] & 0x02 != 0 {
            if b.len() < 10 {
                return Err("EHT Operation's Disabled Subchannel Bitmap is cut short".into());
            }
            op.punctured = Some(u16le(b, 8));
        }
    }
    Ok(op)
}

/// The elements read here, each of which a beacon or probe response carries at most once
/// (802.11-2020 9.3.3.3 and the amendments' rows). Elements that may repeat (vendor-specific, AP
/// Channel Report, Neighbor Report, Multiple BSSID, Transmit Power Envelope, ...) or are not read
/// are not checked for a second copy: nothing of theirs is taken that a copy could contradict.
/// Each checked element has its own bit. Zero leaves repeatable elements untracked.
fn singleton_bit(id: u8, ext: Option<u8>) -> u16 {
    match (id, ext) {
        (EID_SSID, _) => 1,
        (EID_RATES, _) => 1 << 1,
        (EID_COUNTRY, _) => 1 << 2,
        (EID_BSS_LOAD, _) => 1 << 3,
        (EID_HT_CAP, _) => 1 << 4,
        (EID_RSN, _) => 1 << 5,
        (EID_EXT_RATES, _) => 1 << 6,
        (EID_HT_OP, _) => 1 << 7,
        (EID_VHT_CAP, _) => 1 << 8,
        (EID_VHT_OP, _) => 1 << 9,
        (EID_EXT, Some(EXT_HE_CAP)) => 1 << 10,
        (EID_EXT, Some(EXT_HE_OP)) => 1 << 11,
        (EID_EXT, Some(EXT_EHT_OP)) => 1 << 12,
        (EID_EXT, Some(EXT_EHT_CAP)) => 1 << 13,
        _ => 0,
    }
}

/// Every element of the blob that VibeWiFi reads.
pub fn parse(blob: &[u8]) -> Ies {
    let (els, mut notes) = elements(blob);
    let mut ies = Ies::default();
    let mut seen = 0u16;
    fn short(notes: &mut Vec<String>, id: u8, ext: Option<u8>, len: usize, want: usize) {
        notes.push(format!("{} too short ({len} bytes, at least {want}): not used", name(id, ext)));
    }
    for e in els {
        let bit = singleton_bit(e.id, e.ext);
        if seen & bit != 0 {
            notes.push(format!("{} sent twice: the first one counts", name(e.id, e.ext)));
            continue;
        }
        seen |= bit;
        let b = e.body;
        match (e.id, e.ext) {
            (EID_SSID, _) => {
                if b.len() > 32 {
                    notes.push(format!("SSID element of {} bytes (at most 32)", b.len()));
                }
                ies.ssid = Some(b[..b.len().min(32)].to_vec());
            }
            (EID_RATES, _) | (EID_EXT_RATES, _) => ies.rates.extend_from_slice(b),
            (EID_COUNTRY, _) => {
                if b.len() >= 3 {
                    ies.country = Some(Country { code: [b[0], b[1]], env: b[2] });
                } else {
                    short(&mut notes, e.id, e.ext, b.len(), 3);
                }
            }
            (EID_BSS_LOAD, _) => {
                if b.len() >= 5 {
                    ies.bss_load = Some(BssLoad { stations: u16le(b, 0), utilization: b[2], capacity: u16le(b, 3) });
                } else {
                    short(&mut notes, e.id, e.ext, b.len(), 5);
                }
            }
            (EID_HT_CAP, _) => ies.ht_cap = true,
            (EID_HT_OP, _) => match ht_op(b) {
                Some(op) => ies.ht_op = Some(op),
                None => short(&mut notes, e.id, e.ext, b.len(), 22),
            },
            (EID_VHT_CAP, _) => ies.vht_cap = true,
            (EID_VHT_OP, _) => match vht_op(b) {
                Some(op) => ies.vht_op = Some(op),
                None => short(&mut notes, e.id, e.ext, b.len(), 5),
            },
            (EID_RSN, _) => match rsn(b) {
                Some(r) => {
                    if let Some(m) = &r.malformed {
                        notes.push(format!("RSN element malformed: {m}"));
                    }
                    ies.rsn = Some(r);
                }
                None => short(&mut notes, e.id, e.ext, b.len(), 2),
            },
            (EID_VENDOR, _) => {
                if b.len() < 3 {
                    notes.push(format!("a vendor element of {} bytes (no OUI): skipped", b.len()));
                    continue;
                }
                let oui = [b[0], b[1], b[2]];
                let kind = b.get(3).copied();
                ies.vendors.push((oui, kind));
                match (oui, kind) {
                    (MSFT, Some(1)) if ies.wpa.is_none() => {
                        let w = wpa(&b[4..]);
                        if let Some(m) = &w.malformed {
                            notes.push(format!("WPA element malformed: {m}"));
                        }
                        ies.wpa = Some(w);
                    }
                    (WFA, Some(0x1C)) if ies.owe_transition.is_none() => {
                        let r = &b[4..];
                        if r.len() >= 7 && r.len() >= 7 + r[6] as usize && r[6] <= 32 {
                            let mut bssid = [0u8; 6];
                            bssid.copy_from_slice(&r[..6]);
                            ies.owe_transition = Some(OweTransition { bssid, ssid: r[7..7 + r[6] as usize].to_vec() });
                        } else {
                            notes.push("OWE Transition Mode element malformed: not used".into());
                        }
                    }
                    _ => {}
                }
            }
            (EID_EXT, Some(EXT_HE_CAP)) => ies.he_cap = true,
            (EID_EXT, Some(EXT_EHT_CAP)) => ies.eht_cap = true,
            (EID_EXT, Some(EXT_HE_OP)) => match he_op(b) {
                Ok(op) => ies.he_op = Some(op),
                Err(m) => notes.push(format!("{m}: not used")),
            },
            (EID_EXT, Some(EXT_EHT_OP)) => match eht_op(b) {
                Ok(op) => ies.eht_op = Some(op),
                Err(m) => notes.push(format!("{m}: not used")),
            },
            _ => {}
        }
    }
    ies.notes = notes;
    ies
}
