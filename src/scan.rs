//! What the air holds: every BSS heard on the interface, with what its elements say, when it
//! was first and last heard, and its signal over the last ten minutes. Pure code: the lists
//! come in from `wlan` with the time they were read, and nothing here looks at a clock.
//!
//! "Heard" is Windows' own time of the last beacon or probe response from the BSS
//! (`ullHostTimestamp`): a list read after a scan Windows refused (throttled) still holds the
//! entries of the scan before, and those were not heard again. When the timestamp is missing
//! or ahead of the clock, the time of the list read stands in; an old one is never "now".

use crate::channel::{self, Band, Phy, Span};
use crate::ie::{self, Ies};
use crate::security::{self, Security};
use crate::text::Mac;
use crate::wlan::RawBss;
use std::collections::{HashMap, VecDeque};

/// Not heard for this long, or missing from the latest list: dimmed, "not seen for N s".
pub const STALE_MS: u64 = 25_000;
/// Not heard for this long: removed (and an entry Windows still lists that old is not taken).
pub const GONE_MS: u64 = 60_000;
/// The signal history kept per BSS.
pub const HISTORY_MS: u64 = 600_000;
/// Samples kept per BSS at most (ten minutes of 2 s samples is 300).
pub const HISTORY_MAX: usize = 400;

/// A FILETIME (100 ns since 1601) as Unix milliseconds.
pub fn filetime_ms(ft: u64) -> Option<u64> {
    (ft / 10_000).checked_sub(11_644_473_600_000)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bss {
    pub raw: RawBss,
    pub ies: Ies,
    pub band: Band,
    pub ch: u32,
    /// The primary channel's centre, MHz.
    pub primary: u32,
    pub span: Span,
    pub phy: Phy,
    pub sec: Security,
    /// What the elements got wrong, and which width rules did not hold.
    pub notes: Vec<String>,
    pub first_ms: u64,
    pub heard_ms: u64,
    /// In the latest list read.
    pub listed: bool,
    /// (Unix ms, dBm): one per new observation (a scan that heard it, or the connection's own
    /// signal every 2 s for the connected BSS), oldest first.
    pub history: VecDeque<(u64, i32)>,
}

impl Bss {
    fn derive(raw: RawBss) -> Bss {
        let ies = ie::parse(&raw.ies);
        let (band, ch) = channel::channel(raw.freq_khz);
        // A driver's value, taken as is: no arithmetic on it may wrap.
        let primary = raw.freq_khz.saturating_add(500) / 1000;
        let (span, mut notes) = channel::span(band, primary, &ies);
        let phy = if ies.rates.is_empty() {
            let rates: Vec<u8> = raw.rates.iter().map(|r| (r & 0x7F) as u8).collect();
            channel::phy(&ies, band, &rates)
        } else {
            channel::phy(&ies, band, &ies.rates)
        };
        let sec = security::security(&ies, raw.capability & 0x0010 != 0);
        let mut all = ies.notes.clone();
        all.append(&mut notes);
        Bss { raw, ies, band, ch, primary, span, phy, sec, notes: all, first_ms: 0, heard_ms: 0, listed: false, history: VecDeque::new() }
    }

    /// Heard lately and in the latest list.
    pub fn fresh(&self, now_ms: u64) -> bool {
        self.listed && now_ms.saturating_sub(self.heard_ms) < STALE_MS
    }

    /// Milliseconds since it was last heard.
    pub fn age(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.heard_ms)
    }

    fn push(&mut self, t: u64, dbm: i32) {
        if self.history.back().is_some_and(|&(last, _)| t <= last) {
            return; // never out of order (a 2 s sample and a scan's can cross)
        }
        self.history.push_back((t, dbm));
        while self.history.len() > HISTORY_MAX || self.history.front().is_some_and(|&(t0, _)| t.saturating_sub(t0) > HISTORY_MS) {
            self.history.pop_front();
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Air {
    bss: Vec<Bss>,
    at: HashMap<Mac, usize>,
    /// The signal history of a BSS that went (not heard for GONE_MS), kept while it holds a
    /// sample under ten minutes old: the chart still draws a plotted network's line up to its
    /// gap, and the line goes on when it comes back.
    gone: HashMap<Mac, VecDeque<(u64, i32)>>,
    /// When the latest list was read.
    pub read_ms: Option<u64>,
}

impl Air {
    pub fn all(&self) -> &[Bss] {
        &self.bss
    }

    pub fn get(&self, m: &Mac) -> Option<&Bss> {
        self.at.get(m).map(|&i| &self.bss[i])
    }

    pub fn len(&self) -> usize {
        self.bss.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bss.is_empty()
    }

    /// Another interface: nothing heard yet.
    pub fn clear(&mut self) {
        *self = Air::default();
    }

    fn reindex(&mut self) {
        self.at = self.bss.iter().enumerate().map(|(i, b)| (b.raw.bssid, i)).collect();
    }

    /// What one list holds, however long ago each BSS was heard: for a BSS known to be there (the
    /// connected one), which an old entry still describes.
    pub fn of(list: Vec<RawBss>, now_ms: u64) -> Air {
        let mut air = Air::default();
        air.take(list, now_ms);
        air.reindex();
        air
    }

    /// The list Windows gave at `now_ms`. A BSS heard since the last list gets a signal sample;
    /// one only Windows' cache still holds keeps its last heard time; one missing from the list
    /// is no longer listed (dimmed); one not heard for GONE_MS goes (also one Windows still lists).
    pub fn apply(&mut self, list: Vec<RawBss>, now_ms: u64) {
        self.take(list, now_ms);
        // Ageing indexes again whenever the index and the list differ (new ones, gone ones).
        self.age(now_ms);
    }

    /// `apply` before its ageing; the index is behind the list after it.
    fn take(&mut self, mut list: Vec<RawBss>, now_ms: u64) {
        // An old timestamp stays old. Use the read time for a missing or future timestamp.
        let heard_at = |r: &RawBss| filetime_ms(r.heard).filter(|&t| t <= now_ms + 2_000).map_or(now_ms, |t| t.min(now_ms));

        // Windows can list a BSSID once per PHY. Keep the newest row for each BSSID at the
        // front of the list, so the temporary index holds only positions, not entire rows.
        let mut slots = HashMap::with_capacity(list.len());
        for i in 0..list.len() {
            let next = slots.len();
            let slot = *slots.entry(list[i].bssid).or_insert(next);
            // A new BSSID takes the next free slot. On a tie the first row still wins.
            if slot != i && (slot == next || heard_at(&list[i]) > heard_at(&list[slot])) {
                list.swap(slot, i);
            }
        }
        list.truncate(slots.len());
        drop(slots);
        for b in &mut self.bss {
            b.listed = false;
        }
        for raw in list {
            let mac = raw.bssid;
            let heard = heard_at(&raw);
            match self.at.get(&mac) {
                Some(&i) => {
                    let b = &mut self.bss[i];
                    let rederive = b.raw.ies != raw.ies || b.raw.freq_khz != raw.freq_khz || b.raw.capability != raw.capability || b.raw.rates != raw.rates;
                    let rssi = raw.rssi;
                    if rederive {
                        let (first, history, heard_was) = (b.first_ms, std::mem::take(&mut b.history), b.heard_ms);
                        *b = Bss::derive(raw);
                        b.first_ms = first;
                        b.history = history;
                        b.heard_ms = heard_was;
                    } else {
                        b.raw = raw;
                    }
                    b.listed = true;
                    if heard > b.heard_ms {
                        b.heard_ms = heard;
                        b.push(heard, rssi);
                    }
                }
                None => {
                    let rssi = raw.rssi;
                    let mut b = Bss::derive(raw);
                    b.first_ms = heard;
                    b.heard_ms = heard;
                    b.listed = true;
                    b.history = self.gone.remove(&mac).unwrap_or_default();
                    b.push(heard, rssi);
                    self.bss.push(b);
                }
            }
        }
        self.read_ms = Some(now_ms);
    }

    /// Remove what was not heard for GONE_MS; its history is kept aside (`gone`) for ten minutes.
    pub fn age(&mut self, now_ms: u64) {
        let n = self.bss.len();
        let gone = &mut self.gone;
        self.bss.retain_mut(|b| {
            let keep = now_ms.saturating_sub(b.heard_ms) < GONE_MS;
            if !keep && !b.history.is_empty() {
                gone.insert(b.raw.bssid, std::mem::take(&mut b.history));
            }
            keep
        });
        gone.retain(|_, h| h.back().is_some_and(|&(t, _)| now_ms.saturating_sub(t) <= HISTORY_MS));
        if self.bss.len() != n || self.at.len() != n {
            self.reindex();
        }
    }

    /// The signal history of a BSS, also of one that went within the last ten minutes.
    pub fn history(&self, m: &Mac) -> Option<&VecDeque<(u64, i32)>> {
        self.get(m).map(|b| &b.history).or_else(|| self.gone.get(m))
    }

    /// The connection's own signal (every 2 s): a sample for the connected BSS. Not a sighting:
    /// its heard time stays the scan's.
    pub fn sample(&mut self, bssid: &Mac, dbm: i32, now_ms: u64) {
        if let Some(&i) = self.at.get(bssid) {
            self.bss[i].push(now_ms, dbm);
        }
    }
}
