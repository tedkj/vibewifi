//! A scripted `Wlan` for the window tests (and element builders for the unit tests): interfaces,
//! BSS lists, the connection and the answers to every call are set by the test; nothing touches
//! Windows. Times come from the clock the test hands in.

use crate::text::Mac;
use crate::wlan::{Conn, Error, Guid, Iface, RawBss, ScanEnd, Wlan};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Element bytes as an AP sends them, built from their fields.
pub mod ies {
    use crate::ie::EID_EXT;
    use crate::text::Mac;

    /// One element: id, length, body.
    pub fn el(id: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![id, body.len() as u8];
        v.extend_from_slice(body);
        v
    }

    /// An extension element: 255, length, extension id, body.
    pub fn ext(id: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![EID_EXT, body.len() as u8 + 1, id];
        v.extend_from_slice(body);
        v
    }

    /// HT Operation: primary channel, offset (0/1/3), STA Channel Width, CCFS2.
    pub fn ht(primary: u8, offset: u8, any: bool, ccfs2: u8) -> Vec<u8> {
        let mut b = vec![0u8; 22];
        b[0] = primary;
        b[1] = offset | if any { 0x04 } else { 0 };
        let mode = (ccfs2 as u16) << 5;
        b[2..4].copy_from_slice(&mode.to_le_bytes());
        el(crate::ie::EID_HT_OP, &b)
    }

    pub fn vht(width: u8, c0: u8, c1: u8) -> Vec<u8> {
        el(crate::ie::EID_VHT_OP, &[width, c0, c1, 0xFC, 0xFF])
    }

    /// HE Operation with the given optional parts (VHT information, a co-hosted indicator, 6
    /// GHz information).
    pub fn he(vht: Option<[u8; 3]>, cohosted: bool, six: Option<[u8; 5]>) -> Vec<u8> {
        let mut params: u32 = 0x0000_0004; // a default PE duration, to see it ignored
        if vht.is_some() {
            params |= 1 << 14;
        }
        if cohosted {
            params |= 1 << 15;
        }
        if six.is_some() {
            params |= 1 << 17;
        }
        let mut b = vec![params as u8, (params >> 8) as u8, (params >> 16) as u8, 0x2A, 0xFC, 0xFF];
        if let Some(v) = vht {
            b.extend_from_slice(&v);
        }
        if cohosted {
            b.push(3);
        }
        if let Some(s) = six {
            b.extend_from_slice(&s);
        }
        ext(crate::ie::EXT_HE_OP, &b)
    }

    /// EHT Operation with its information (width, CCFS0, CCFS1) and a puncturing bitmap.
    pub fn eht(info: Option<[u8; 3]>, bitmap: Option<u16>) -> Vec<u8> {
        let mut p = 0u8;
        if info.is_some() {
            p |= 1;
        }
        if bitmap.is_some() {
            p |= 2;
        }
        let mut b = vec![p, 0x44, 0x44, 0x44, 0x44];
        if let Some(i) = info {
            b.extend_from_slice(&i);
        }
        if let Some(m) = bitmap {
            b.extend_from_slice(&m.to_le_bytes());
        }
        ext(crate::ie::EXT_EHT_OP, &b)
    }

    /// An RSN element: version 1, group, pairwise, AKMs (all 00-0F-AC), capabilities.
    pub fn rsn_el(group: u8, pairwise: &[u8], akms: &[u8], caps: Option<u16>) -> Vec<u8> {
        let mut b = vec![1, 0, 0x00, 0x0F, 0xAC, group];
        b.extend_from_slice(&(pairwise.len() as u16).to_le_bytes());
        for &p in pairwise {
            b.extend_from_slice(&[0x00, 0x0F, 0xAC, p]);
        }
        b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for &a in akms {
            b.extend_from_slice(&[0x00, 0x0F, 0xAC, a]);
        }
        if let Some(c) = caps {
            b.extend_from_slice(&c.to_le_bytes());
        }
        el(crate::ie::EID_RSN, &b)
    }

    /// The WPA vendor element (00-50-F2 type 1), TKIP group.
    pub fn wpa_el(pairwise: &[u8], akms: &[u8]) -> Vec<u8> {
        let mut b = vec![0x00, 0x50, 0xF2, 0x01, 1, 0, 0x00, 0x50, 0xF2, 2];
        b.extend_from_slice(&(pairwise.len() as u16).to_le_bytes());
        for &p in pairwise {
            b.extend_from_slice(&[0x00, 0x50, 0xF2, p]);
        }
        b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for &a in akms {
            b.extend_from_slice(&[0x00, 0x50, 0xF2, a]);
        }
        el(crate::ie::EID_VENDOR, &b)
    }

    /// The OWE Transition Mode element (50-6F-9A type 0x1C).
    pub fn owe_el(bssid: Mac, ssid: &[u8]) -> Vec<u8> {
        let mut b = vec![0x50, 0x6F, 0x9A, 0x1C];
        b.extend_from_slice(&bssid);
        b.push(ssid.len() as u8);
        b.extend_from_slice(ssid);
        el(crate::ie::EID_VENDOR, &b)
    }

    pub fn caps(ht: bool, vht: bool, he: bool, eht: bool) -> Vec<u8> {
        let mut v = Vec::new();
        if ht {
            v.extend(el(crate::ie::EID_HT_CAP, &[0; 26]));
        }
        if vht {
            v.extend(el(crate::ie::EID_VHT_CAP, &[0; 12]));
        }
        if he {
            v.extend(ext(crate::ie::EXT_HE_CAP, &[0; 22]));
        }
        if eht {
            v.extend(ext(crate::ie::EXT_EHT_CAP, &[0; 10]));
        }
        v
    }
}

/// A FILETIME for Unix milliseconds.
pub fn filetime(ms: u64) -> u64 {
    (ms + 11_644_473_600_000) * 10_000
}

/// One scripted BSS: what Windows would list, and when it was last heard (None: at every list).
#[derive(Clone, Debug)]
pub struct Entry {
    pub raw: RawBss,
    pub heard_ms: Option<u64>,
}

#[derive(Debug)]
pub struct State {
    pub ifaces: Result<Vec<Iface>, Error>,
    pub lists: HashMap<Guid, Vec<Entry>>,
    pub conns: HashMap<Guid, Conn>,
    pub rssi: HashMap<Guid, i32>,
    /// How the next scans end.
    pub scan_end: ScanEnd,
    /// An error every call but `interfaces` answers with (Consent: location access off).
    pub fail: Option<Error>,
    /// The calls made, in order ("scan <guid>", "list <guid>", ...).
    pub calls: Vec<String>,
}

pub struct FakeWlan {
    pub st: Mutex<State>,
    /// Unix ms: the test's clock.
    pub now: Arc<AtomicU64>,
}

pub const HOME_IF: Guid = 0x5e7a1c00_4b2d_4525_9c3e_0f1e2d3c4b5a;
pub const USB_IF: Guid = 0x11111111_2222_3333_4444_555555555555;
pub const HOME_AP: Mac = [0x24, 0x4B, 0xFE, 0x00, 0x53, 0x58];

impl FakeWlan {
    pub fn new(now: Arc<AtomicU64>) -> FakeWlan {
        FakeWlan {
            st: Mutex::new(State { ifaces: Ok(Vec::new()), lists: HashMap::new(), conns: HashMap::new(), rssi: HashMap::new(), scan_end: ScanEnd::Complete, fail: None, calls: Vec::new() }),
            now,
        }
    }

    /// A home: one Intel adapter connected to "HomeNet" on 5 GHz channel 100 (80 MHz,
    /// ax), with neighbours on 2.4, 5 and 6 GHz.
    pub fn home(now: Arc<AtomicU64>) -> FakeWlan {
        let f = FakeWlan::new(now);
        {
            let mut s = f.st.lock().unwrap();
            s.ifaces = Ok(vec![Iface { guid: HOME_IF, name: "Intel(R) Wi-Fi 6E AX210 160MHz".into(), alias: "Wi-Fi".into(), connected: true }]);
            s.lists.insert(HOME_IF, home_list());
            s.conns.insert(HOME_IF, Conn { ssid: b"HomeNet".to_vec(), bssid: HOME_AP, quality: 76, rx_kbps: 1_201_000, tx_kbps: 720_600, profile: "HomeNet".into() });
            s.rssi.insert(HOME_IF, -51);
        }
        f
    }

    pub fn set<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.st.lock().unwrap())
    }

    pub fn calls(&self) -> Vec<String> {
        self.st.lock().unwrap().calls.clone()
    }

    fn check(&self, what: &str, g: Guid) -> Result<(), Error> {
        let mut s = self.st.lock().unwrap();
        s.calls.push(format!("{what} {g:x}"));
        if let Some(e) = &s.fail {
            return Err(e.clone());
        }
        match &s.ifaces {
            Ok(l) if l.iter().any(|i| i.guid == g) => Ok(()),
            Ok(_) => Err(Error::Gone),
            Err(e) => Err(e.clone()),
        }
    }
}

/// A BSS for the scripts: `ies` after an SSID element.
pub fn bss(bssid: Mac, ssid: &[u8], mhz: u32, rssi: i32, ies: Vec<u8>) -> Entry {
    let mut all = ies::el(0, ssid);
    all.extend(ies);
    Entry {
        raw: RawBss {
            ssid: ssid.to_vec(),
            bssid,
            infra: true,
            rssi,
            quality: (2 * (rssi + 100)).clamp(0, 100) as u32,
            beacon_period: 100,
            capability: 0x0411,
            freq_khz: mhz * 1000,
            rates: vec![],
            ies: all,
            heard: 0,
        },
        heard_ms: None,
    }
}

/// The same BSS without the Privacy capability bit (an open network).
pub fn open(mut e: Entry) -> Entry {
    e.raw.capability &= !0x0010;
    e
}

/// The home network's air.
pub fn home_list() -> Vec<Entry> {
    use ies::*;
    let wpa2 = || rsn_el(4, &[4], &[2], Some(0x000C));
    let mixed = || rsn_el(4, &[4], &[2, 8], Some(0x0080));
    let wpa3 = || rsn_el(4, &[4], &[8], Some(0x00C0));
    vec![
        bss(HOME_AP, b"HomeNet", 5500, -51, [mixed(), caps(true, true, true, false), ht(100, 1, true, 0), vht(1, 106, 0), he(None, false, None), el(11, &[7, 0, 52, 0, 0]), el(7, b"NO \x24\x04\x17")].concat()),
        bss([0x24, 0x4B, 0xFE, 0x00, 0x53, 0x50], b"HomeNet", 2437, -58, [mixed(), caps(true, false, true, false), ht(6, 0, true, 0)].concat()),
        bss([0x26, 0x4B, 0xFE, 0x00, 0x53, 0x59], b"HomeNet-Guest", 5500, -52, [wpa2(), caps(true, true, true, false), ht(100, 1, true, 0), vht(1, 106, 0)].concat()),
        bss([0x3C, 0x84, 0x6A, 0x11, 0x22, 0x33], b"Telenor4512kv", 2412, -71, [wpa2(), caps(true, false, false, false), ht(1, 1, true, 0)].concat()),
        bss([0x3C, 0x84, 0x6A, 0x11, 0x22, 0x34], b"Telenor4512kv", 5180, -77, [wpa2(), caps(true, true, false, false), ht(36, 1, true, 0), vht(1, 42, 50)].concat()),
        bss([0xE4, 0x5F, 0x01, 0xAA, 0xBB, 0xCC], b"Get-2G-7F3A21", 2462, -83, [wpa2(), wpa_el(&[2], &[2]), caps(true, false, false, false), ht(11, 3, true, 0)].concat()),
        bss([0x9C, 0x53, 0x22, 0x01, 0x02, 0x03], b"Altibox212121", 6135, -66, [wpa3(), caps(false, false, true, true), he(None, false, Some([37, 3, 39, 47, 6])), eht(Some([4, 47, 31]), None)].concat()),
        open(bss([0x00, 0x1D, 0x7E, 0x00, 0x00, 0x01], &[0; 8], 2437, -88, vec![])),
        open(bss([0x02, 0x1D, 0x7E, 0x00, 0x00, 0x02], b"CafeFree", 2452, -79, [caps(true, false, false, false), owe_el([0x02, 0x1D, 0x7E, 0x00, 0x00, 0x03], b"")].concat())),
        bss([0x58, 0x6D, 0x8F, 0x10, 0x20, 0x30], b"Linksys-Old", 2422, -90, vec![]),
    ]
}

impl Wlan for FakeWlan {
    fn interfaces(&self) -> Result<Vec<Iface>, Error> {
        let mut s = self.st.lock().unwrap();
        s.calls.push("interfaces".into());
        s.ifaces.clone()
    }

    fn scan(&self, iface: Guid, _wait: Duration) -> ScanEnd {
        if let Err(e) = self.check("scan", iface) {
            return ScanEnd::Refused(e);
        }
        self.st.lock().unwrap().scan_end.clone()
    }

    fn bss_list(&self, iface: Guid) -> Result<Vec<RawBss>, Error> {
        self.check("list", iface)?;
        let now = self.now.load(Ordering::SeqCst);
        let s = self.st.lock().unwrap();
        Ok(s.lists
            .get(&iface)
            .map(|l| {
                l.iter()
                    .map(|e| {
                        let mut r = e.raw.clone();
                        r.heard = filetime(e.heard_ms.unwrap_or(now));
                        r
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    fn connection(&self, iface: Guid) -> Result<Option<Conn>, Error> {
        self.check("connection", iface)?;
        Ok(self.st.lock().unwrap().conns.get(&iface).cloned())
    }

    fn rssi(&self, iface: Guid) -> Result<Option<i32>, Error> {
        self.check("rssi", iface)?;
        let s = self.st.lock().unwrap();
        Ok(s.conns.contains_key(&iface).then(|| s.rssi.get(&iface).copied()).flatten())
    }
}
