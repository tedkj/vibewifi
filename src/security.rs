//! What a BSS's security is called, from its RSN element's AKM suites (IEEE 802.11-2020 Table
//! 9-151 and 802.11-2024's SAE-EXT-KEY), the WPA vendor element, the Privacy capability bit and
//! the OWE Transition Mode element.

use crate::ie::{IEEE, Ies, MSFT, Suite, suite_text};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pmf {
    /// No RSN: management frame protection does not apply.
    NotApplicable,
    Off,
    Capable,
    Required,
}

impl Pmf {
    pub fn text(self) -> &'static str {
        match self {
            Pmf::NotApplicable => "",
            Pmf::Off => "off",
            Pmf::Capable => "capable",
            Pmf::Required => "required",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Security {
    /// The table's column: "WPA2-Personal", "WPA2/WPA3", "WPA3-Enterprise 192+FT", "Open".
    pub label: String,
    /// TKIP or WEP is used, or WPA (version 1) is offered: shown in the warning colour.
    pub weak: bool,
    /// Each AKM by name and selector: "SAE (00-0F-AC:8)".
    pub akms: Vec<String>,
    /// The AKM suites themselves, in the element's order.
    pub akm_suites: Vec<Suite>,
    pub pairwise: Vec<String>,
    pub group: String,
    pub group_mgmt: String,
    pub pmf: Pmf,
    /// What else there is to say: WPA offered beside RSN, defaults taken, an OWE pair.
    pub notes: Vec<String>,
}

/// The standard's short name for an AKM suite.
pub fn akm_name(s: &Suite) -> Option<&'static str> {
    if s.0 == MSFT {
        return match s.1 {
            1 => Some("802.1X (WPA)"),
            2 => Some("PSK (WPA)"),
            _ => None,
        };
    }
    if s.0 != IEEE {
        return None;
    }
    Some(match s.1 {
        1 => "802.1X",
        2 => "PSK",
        3 => "FT-802.1X",
        4 => "FT-PSK",
        5 => "802.1X-SHA256",
        6 => "PSK-SHA256",
        7 => "TDLS",
        8 => "SAE",
        9 => "FT-SAE",
        10 => "APPeerKey",
        11 => "802.1X Suite B",
        12 => "802.1X Suite B 192",
        13 => "FT-802.1X-SHA384",
        14 => "FILS-SHA256",
        15 => "FILS-SHA384",
        16 => "FT-FILS-SHA256",
        17 => "FT-FILS-SHA384",
        18 => "OWE",
        19 => "FT-PSK-SHA384",
        20 => "PSK-SHA384",
        21 => "PASN",
        24 => "SAE-EXT-KEY",
        25 => "FT-SAE-EXT-KEY",
        _ => return None,
    })
}

/// The standard's short name for a cipher suite.
pub fn cipher_name(s: &Suite) -> String {
    let n = if s.0 == IEEE {
        match s.1 {
            0 => Some("use group"),
            1 => Some("WEP-40"),
            2 => Some("TKIP"),
            4 => Some("CCMP"),
            5 => Some("WEP-104"),
            6 => Some("BIP-CMAC-128"),
            7 => Some("no group traffic"),
            8 => Some("GCMP-128"),
            9 => Some("GCMP-256"),
            10 => Some("CCMP-256"),
            11 => Some("BIP-GMAC-128"),
            12 => Some("BIP-GMAC-256"),
            13 => Some("BIP-CMAC-256"),
            _ => None,
        }
    } else if s.0 == MSFT {
        match s.1 {
            0 => Some("use group"),
            1 => Some("WEP-40"),
            2 => Some("TKIP"),
            4 => Some("CCMP"),
            5 => Some("WEP-104"),
            _ => None,
        }
    } else {
        None
    };
    n.map(String::from).unwrap_or_else(|| format!("cipher {}", suite_text(s)))
}

fn weak_cipher(s: &Suite) -> bool {
    (s.0 == IEEE || s.0 == MSFT) && matches!(s.1, 1 | 2 | 5)
}

/// An AKM's family name for the column and whether it is the FT variant. AKM 5 (802.1X with
/// SHA-256) is WPA3-Enterprise only with PMF required.
fn family(s: &Suite, pmf_required: bool) -> (String, bool) {
    if s.0 != IEEE {
        return (format!("AKM {}", suite_text(s)), false);
    }
    let (n, ft) = match s.1 {
        1 => ("WPA2-Enterprise", false),
        3 => ("WPA2-Enterprise", true),
        2 | 6 => ("WPA2-Personal", false),
        4 => ("WPA2-Personal", true),
        5 if pmf_required => ("WPA3-Enterprise", false),
        5 => ("WPA2-Enterprise", false),
        8 | 24 => ("WPA3-Personal", false),
        9 | 25 => ("WPA3-Personal", true),
        11 => ("Enterprise Suite B", false),
        12 => ("WPA3-Enterprise 192", false),
        13 => ("WPA3-Enterprise 192", true),
        14 | 15 => ("FILS", false),
        16 | 17 => ("FILS", true),
        18 => ("Enhanced Open", false),
        19 => ("PSK-SHA384", true),
        20 => ("PSK-SHA384", false),
        7 => ("TDLS", false),
        10 => ("APPeerKey", false),
        21 => ("PASN", false),
        n => return (format!("AKM {n}"), false),
    };
    (n.to_string(), ft)
}

/// The column's name for a list of AKMs: each family once, "+FT" on a family offered with Fast
/// Transition; WPA2 and WPA3 Personal together are "WPA2/WPA3" (transition mode), Enterprise
/// alike "WPA2/WPA3-Enterprise"; anything else joined with ", ".
pub fn akm_label(akms: &[Suite], pmf_required: bool) -> String {
    fn label((mut name, ft): (String, bool)) -> String {
        if ft {
            name.reserve_exact(3);
            name.push_str("+FT");
        }
        name
    }
    // With a single suite there are no families to sort, merge or join.
    if let [suite] = akms {
        let mut name = label(family(suite, pmf_required));
        name.shrink_to_fit();
        return name;
    }
    let mut fams: Vec<(String, bool)> = Vec::new();
    for a in akms {
        let (n, ft) = family(a, pmf_required);
        match fams.iter_mut().find(|f| f.0 == n) {
            Some(f) => f.1 |= ft,
            None => fams.push((n, ft)),
        }
    }
    let order = ["WPA2-Personal", "WPA3-Personal", "WPA2-Enterprise", "WPA3-Enterprise", "WPA3-Enterprise 192", "Enhanced Open"];
    let rank = |n: &str| order.iter().position(|o| *o == n).unwrap_or(order.len());
    fams.sort_by_key(|f| rank(&f.0)); // stable: the rest keep the element's order
    let mut merge = |a: &str, b: &str, into: &str| {
        if let (Some(i), Some(j)) = (fams.iter().position(|f| f.0 == a), fams.iter().position(|f| f.0 == b)) {
            let ft = fams[i].1 || fams[j].1;
            fams[i] = (into.to_string(), ft);
            fams.remove(j);
        }
    };
    merge("WPA2-Personal", "WPA3-Personal", "WPA2/WPA3");
    merge("WPA2-Enterprise", "WPA3-Enterprise", "WPA2/WPA3-Enterprise");
    fams.into_iter().map(label).collect::<Vec<_>>().join(", ")
}

fn akm_text(s: &Suite) -> String {
    match akm_name(s) {
        Some(n) => format!("{n} ({})", suite_text(s)),
        None => format!("AKM {}", suite_text(s)),
    }
}

/// A BSS's security. `privacy`: the Privacy bit of its capability information.
pub fn security(ies: &Ies, privacy: bool) -> Security {
    let mut out = Security { label: String::new(), weak: false, akms: Vec::new(), akm_suites: Vec::new(), pairwise: Vec::new(), group: String::new(), group_mgmt: String::new(), pmf: Pmf::NotApplicable, notes: Vec::new() };
    if let Some(r) = &ies.rsn {
        let req = r.pmf_required();
        // An element cut before its AKMs says nothing about them: "malformed", in the warning
        // colour, not "without AKM".
        let cut_before_akm = r.akms.is_empty() && r.malformed.is_some();
        out.label = if cut_before_akm {
            "RSN (malformed)".into()
        } else if r.akms.is_empty() {
            "RSN without AKM".into()
        } else {
            akm_label(&r.akms, req)
        };
        out.akms = r.akms.iter().map(akm_text).collect();
        out.akm_suites = r.akms.clone();
        out.pairwise = r.pairwise.iter().map(cipher_name).collect();
        out.group = cipher_name(&r.group);
        out.group_mgmt = r.group_mgmt.map(|g| cipher_name(&g)).unwrap_or_default();
        out.pmf = if req {
            Pmf::Required
        } else if r.pmf_capable() {
            Pmf::Capable
        } else {
            Pmf::Off
        };
        out.weak = r.pairwise.iter().any(weak_cipher) || cut_before_akm;
        if r.version != 1 {
            out.notes.push(format!("RSN version {} (1 expected)", r.version));
        }
        if !r.defaulted.is_empty() {
            out.notes.push(format!("RSN leaves out {}: the standard's defaults taken", r.defaulted.join(", ")));
        }
        if weak_cipher(&r.group) {
            out.notes.push(format!("group cipher {} (weak)", cipher_name(&r.group)));
        }
        if let Some(w) = &ies.wpa {
            out.weak = true;
            let ciphers: Vec<String> = w.pairwise.iter().map(cipher_name).collect();
            out.notes.push(if ciphers.is_empty() { "also offers WPA (legacy)".into() } else { format!("also offers WPA (legacy) with {}", ciphers.join(", ")) });
        }
    } else if let Some(w) = &ies.wpa {
        out.label = "WPA (legacy)".into();
        out.weak = true;
        out.akms = w.akms.iter().map(akm_text).collect();
        out.akm_suites = w.akms.clone();
        out.pairwise = w.pairwise.iter().map(cipher_name).collect();
        out.group = w.group.map(|g| cipher_name(&g)).unwrap_or_default();
    } else if privacy {
        out.label = "WEP".into();
        out.weak = true;
    } else if ies.owe_transition.is_some() {
        out.label = "Open (OWE transition)".into();
    } else {
        out.label = "Open".into();
    }
    if let Some(o) = &ies.owe_transition {
        let s = crate::text::ssid(&o.ssid);
        out.notes.push(format!("OWE transition pair: {} {}", crate::text::mac_text(&o.bssid), s.text));
    }
    out
}
