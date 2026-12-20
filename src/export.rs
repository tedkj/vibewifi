//! Export CSV: every BSS with every column, as UTF-8 with a BOM and CRLF rows, in the user's
//! own list separator and decimal symbol (Windows' regional settings, the ones Excel reads a
//! .csv with): a Norwegian Excel opens "a;b;1,5" as three columns, "a,b,1.5" as one.

use crate::scan::Bss;
use crate::text;

/// The separators a CSV is written with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvFormat {
    pub sep: String,
    pub dec: String,
}

impl Default for CsvFormat {
    fn default() -> Self {
        CsvFormat { sep: ",".into(), dec: ".".into() }
    }
}

impl CsvFormat {
    /// The locale's list separator (LOCALE_SLIST) and decimal symbol (LOCALE_SDECIMAL), checked:
    /// a separator that is empty, more than one character, a quote, a line break, a space or a
    /// digit cannot separate fields, and one equal to the decimal symbol would split numbers.
    /// Then: the decimal symbol decides (',' gets ';', anything else ',' and '.').
    pub fn from_locale(list: &str, dec: &str) -> CsvFormat {
        let one = |s: &str| {
            let mut c = s.chars();
            match (c.next(), c.next()) {
                (Some(x), None) => Some(x),
                _ => None,
            }
        };
        let dec_ok = one(dec).filter(|c| matches!(c, '.' | ',' | '\u{066B}' | '\u{00B7}'));
        let sep_ok = one(list).filter(|c| !matches!(c, '"' | '\r' | '\n' | ' ' | '\'' | '=') && !c.is_ascii_digit() && !c.is_alphabetic() && Some(*c) != dec_ok);
        match (sep_ok, dec_ok) {
            (Some(s), Some(d)) => CsvFormat { sep: s.to_string(), dec: d.to_string() },
            (None, Some(',')) => CsvFormat { sep: ";".into(), dec: ",".into() },
            (Some(s), None) if s != '.' => CsvFormat { sep: s.to_string(), dec: ".".into() },
            _ => CsvFormat::default(),
        }
    }

    /// A field: quoted when it holds the separator, a quote, a line break or edge spaces. Text
    /// from outside (`text`) that a spreadsheet would run as a formula gets an apostrophe.
    pub fn field(&self, v: &str, text: bool) -> String {
        let mut v = v.to_string();
        if text && v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
            v.insert(0, '\'');
        }
        if v.contains(self.sep.as_str()) || v.contains(['"', '\r', '\n']) || v.starts_with(' ') || v.ends_with(' ') {
            format!("\"{}\"", v.replace('"', "\"\""))
        } else {
            v
        }
    }

    /// A number with `places` decimals in the locale's decimal symbol.
    pub fn num(&self, v: f64, places: usize) -> String {
        format!("{v:.places$}").replace('.', &self.dec)
    }
}

/// Everything a row needs besides the BSS.
pub struct Ctx<'a> {
    pub connected: Option<text::Mac>,
    /// Unix ms as "2026-10-22 14:02:11" local time.
    pub time: &'a dyn Fn(u64) -> String,
    /// The vendor column's text for a BSSID.
    pub vendor: &'a dyn Fn(&text::Mac) -> String,
    /// Now, Unix ms: seen_now says "yes" by the table's SEEN rule (`Bss::fresh`), heard within
    /// 25 s and in the latest list.
    pub now: u64,
}

pub const HEAD: [&str; 29] = [
    "ssid",
    "ssid_hex",
    "hidden",
    "bssid",
    "vendor",
    "signal_dbm",
    "quality_pct",
    "band_ghz",
    "channel",
    "center_mhz",
    "width_mhz",
    "span_mhz",
    "span_low_mhz",
    "span_high_mhz",
    "phy",
    "security",
    "akms",
    "pairwise",
    "group",
    "pmf",
    "connected",
    "beacon_ms",
    "country",
    "stations",
    "utilization_pct",
    "first_seen",
    "last_seen",
    "seen_now",
    "notes",
];

/// The whole CSV: BOM, the head, one CRLF row per BSS.
pub fn csv(rows: &[&Bss], f: &CsvFormat, ctx: &Ctx) -> String {
    let mut out = String::from("\u{FEFF}");
    out.push_str(&HEAD.join(&f.sep));
    out.push_str("\r\n");
    for b in rows {
        let s = text::ssid(&b.raw.ssid);
        let (lo, hi) = b.span.range();
        let load = b.ies.bss_load;
        let mut notes = b.sec.notes.clone();
        notes.extend(b.notes.iter().cloned());
        let fields: Vec<(String, bool)> = vec![
            (if s.hidden { String::new() } else { s.text }, true),
            (text::hex(&b.raw.ssid, false), false),
            (if s.hidden { "yes" } else { "" }.into(), false),
            (text::mac_text(&b.raw.bssid), false),
            ((ctx.vendor)(&b.raw.bssid), true),
            (b.raw.rssi.to_string(), false),
            (b.raw.quality.to_string(), false),
            (b.band.short().into(), false),
            (if b.ch > 0 { b.ch.to_string() } else { String::new() }, false),
            (f.num(b.raw.freq_khz as f64 / 1000.0, if b.raw.freq_khz % 1000 == 0 { 0 } else { 3 }), false),
            (b.span.width.mhz().to_string(), false),
            (b.span.text().trim_end_matches(" MHz").to_string(), false),
            (lo.to_string(), false),
            (hi.to_string(), false),
            (b.phy.label(b.band), false),
            (b.sec.label.clone(), false),
            (b.sec.akms.join(" "), false),
            (b.sec.pairwise.join(" "), false),
            (b.sec.group.clone(), false),
            (b.sec.pmf.text().into(), false),
            (if ctx.connected == Some(b.raw.bssid) { "yes" } else { "" }.into(), false),
            (f.num(b.raw.beacon_period as f64 * 1.024, 1), false),
            (b.ies.country.map(|c| text::clean(&String::from_utf8_lossy(&c.code), 2)).unwrap_or_default(), true),
            (load.map(|l| l.stations.to_string()).unwrap_or_default(), false),
            (load.map(|l| f.num(l.utilization as f64 * 100.0 / 255.0, 1)).unwrap_or_default(), false),
            ((ctx.time)(b.first_ms), false),
            ((ctx.time)(b.heard_ms), false),
            (if b.fresh(ctx.now) { "yes" } else { "" }.into(), false),
            (notes.join("; "), true),
        ];
        debug_assert_eq!(fields.len(), HEAD.len());
        out.push_str(&fields.iter().map(|(v, t)| f.field(v, *t)).collect::<Vec<_>>().join(&f.sep));
        out.push_str("\r\n");
    }
    out
}
