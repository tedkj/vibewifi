//! Text from the air, made safe to show. An SSID is up to 32 bytes the AP chose: not
//! necessarily UTF-8, and free to carry control characters or bidirectional overrides that
//! would make "Free\u{202E}WiFi" read like another network. Nothing from a beacon is shown as
//! it came: invisible characters and bytes that are not text are written out as escapes, so
//! two networks that differ only in them still look different (a spoofing tell). The raw
//! bytes stay as they are for the CSV's hex column.

/// Characters that change how the text around them reads without showing themselves: controls,
/// bidirectional embeddings, overrides, isolates and marks, zero-width spaces and line
/// separators, the soft hyphen and the Unicode tag characters (U+E0000..U+E007F): VibeTemplate's
/// set. The joiners U+200C (ZWNJ) and U+200D (ZWJ) are not among them: emoji sequences and
/// Persian, Arabic and Indic names need them (family rule, 2026-10-20).
pub fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}')
}

/// Outside text as it may be shown, the template's way (About's install check: the reasons
/// Windows and the site give, a signer's name): invisible characters gone (not escaped, as
/// `clean` does for an SSID), runs of whitespace one space, trimmed, at most `max` characters
/// (an ellipsis marks a cut).
pub fn clean_max(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max * 4));
    let mut space = false;
    let mut n = 0usize;
    let mut cut = false;
    for c in s.chars() {
        if c.is_whitespace() || c == '\u{2028}' || c == '\u{2029}' {
            space = !out.is_empty();
            continue;
        }
        if invisible(c) {
            continue;
        }
        if space {
            if n + 1 >= max {
                cut = true;
                break;
            }
            out.push(' ');
            n += 1;
            space = false;
        }
        if n >= max {
            cut = true;
            break;
        }
        out.push(c);
        n += 1;
    }
    if cut {
        // Room for the ellipsis: drop the last character (never a byte: chars only).
        out.pop();
        out.push('…');
    }
    out
}

/// UTF-16 from Windows as shown text: a lone surrogate becomes U+FFFD, then cleaned.
pub fn clean_wide(w: &[u16], max: usize) -> String {
    clean_max(&String::from_utf16_lossy(w), max)
}

/// Text from Windows or the network (an adapter's name, a reason text) for display: invisible
/// characters gone, spaces trimmed, at most `max` characters.
pub fn clean(s: &str, max: usize) -> String {
    let s: String = s.chars().filter(|c| !invisible(*c)).take(max).collect();
    s.trim().to_string()
}

/// An SSID as the window shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ssid {
    pub text: String,
    /// Length 0, or nothing but NUL bytes: a hidden network.
    pub hidden: bool,
    /// Something in it was written as an escape (bytes that are not UTF-8, invisible
    /// characters, a backslash).
    pub escaped: bool,
}

/// The SSID's bytes as text: "(hidden)" for none or all NUL; UTF-8 as it reads, with
/// invisible characters as `\u{202E}`, bytes that are not UTF-8 (and NUL and the other C0
/// controls) as `\xHH`, and a backslash doubled so an escape cannot be faked.
pub fn ssid(bytes: &[u8]) -> Ssid {
    if bytes.iter().all(|&b| b == 0) {
        return Ssid { text: "(hidden)".into(), hidden: true, escaped: false };
    }
    let mut text = String::new();
    let mut escaped = false;
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                text.push_str("\\\\");
                escaped = true;
            } else if (c as u32) < 0x80 && c.is_control() {
                text.push_str(&format!("\\x{:02X}", c as u32));
                escaped = true;
            } else if invisible(c) {
                text.push_str(&format!("\\u{{{:04X}}}", c as u32));
                escaped = true;
            } else {
                text.push(c);
            }
        }
        for b in chunk.invalid() {
            text.push_str(&format!("\\x{b:02X}"));
            escaped = true;
        }
    }
    Ssid { text, hidden: false, escaped }
}

/// "4D 79 20 4E 65 74" for the detail panel; "4d79204e6574" for the CSV.
pub fn hex(bytes: &[u8], spaced: bool) -> String {
    if spaced {
        bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
    } else {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub type Mac = [u8; 6];

/// "24:4B:FE:00:53:58".
pub fn mac_text(m: &Mac) -> String {
    m.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// A MAC written with ':' or '-' between six two-digit hex groups.
pub fn parse_mac(s: &str) -> Option<Mac> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        m[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(m)
}

/// "1 network", "37 networks".
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
