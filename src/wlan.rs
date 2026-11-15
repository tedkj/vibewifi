//! Windows' WLAN API (wlanapi.dll, Native Wifi), behind the `Wlan` trait so the window tests
//! run on scripted scans (`fake`). The unsafe code is kept to this file and small: every
//! structure Windows hands over is read field by field with its bounds checked against the
//! size Windows says it allocated, and freed with `WlanFreeMemory`.
//!
//! Since Windows 11 24H2, `WlanScan`, `WlanGetNetworkBssList` and `WlanQueryInterface` answer
//! ERROR_ACCESS_DENIED unless location access is on for desktop apps: that is `Error::Consent`.

use crate::text::Mac;
use std::time::Duration;

/// An interface's GUID as one number (compared, stored in prefs as text).
pub type Guid = u128;

/// "5e7a1c00-4b2d-4525-9c3e-0f1e2d3c4b5a".
pub fn guid_text(g: Guid) -> String {
    let h = format!("{g:032x}");
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn parse_guid(s: &str) -> Option<Guid> {
    let s = s.trim();
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 || parts.iter().map(|p| p.len()).ne([8, 4, 4, 4, 12]) || !s.chars().all(|c| c == '-' || c.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(&parts.concat(), 16).ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iface {
    pub guid: Guid,
    /// The adapter's description ("Intel(R) Wi-Fi 6E AX210 160MHz"), cleaned.
    pub name: String,
    /// Its name in Windows ("Wi-Fi", "Wi-Fi 2"), "" when it cannot be read.
    pub alias: String,
    pub connected: bool,
}

impl Iface {
    /// The adapter's description without the trademark signs: "Intel Wi-Fi 6E AX210 160MHz".
    pub fn short(&self) -> String {
        let s = self.name.replace("(R)", "").replace("(TM)", "").replace("(r)", "").replace("(tm)", "");
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// "Wi-Fi · Intel Wi-Fi 6E AX210 160MHz".
    pub fn label(&self) -> String {
        if self.alias.is_empty() { self.short() } else { format!("{} · {}", self.alias, self.short()) }
    }
}

/// One entry of the BSS list, as Windows has it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawBss {
    pub ssid: Vec<u8>,
    pub bssid: Mac,
    /// Infrastructure (an AP), not an ad hoc network.
    pub infra: bool,
    pub rssi: i32,
    /// `uLinkQuality`, 0..100, as Windows gives it.
    pub quality: u32,
    /// Time units (1.024 ms).
    pub beacon_period: u16,
    pub capability: u16,
    pub freq_khz: u32,
    /// Windows' rate set, in 500 kb/s units with B15 the basic flag (`usRateSet`).
    pub rates: Vec<u16>,
    pub ies: Vec<u8>,
    /// When Windows last received a beacon or probe response from it (`ullHostTimestamp`, a
    /// FILETIME), 0 when unknown.
    pub heard: u64,
}

/// The connection of an interface (`wlan_intf_opcode_current_connection`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Conn {
    pub ssid: Vec<u8>,
    pub bssid: Mac,
    /// `wlanSignalQuality`, 0..100.
    pub quality: u32,
    pub rx_kbps: u32,
    pub tx_kbps: u32,
    /// The profile's name (cleaned).
    pub profile: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// ERROR_ACCESS_DENIED: location access is off (or this app may not use it).
    Consent,
    /// ERROR_SERVICE_NOT_ACTIVE: the WLAN AutoConfig service (WlanSvc) is not running.
    NoService,
    /// The interface is not there any more.
    Gone,
    /// The radio is off (ERROR_NDIS_DOT11_POWER_STATE_INVALID).
    RadioOff,
    /// Anything else: the call and the error.
    Other(String),
}

impl Error {
    pub fn text(&self) -> String {
        match self {
            Error::Consent => "location access is off".into(),
            Error::NoService => "the WLAN AutoConfig service is not running".into(),
            Error::Gone => "the Wi-Fi adapter is gone".into(),
            Error::RadioOff => "the Wi-Fi radio is off".into(),
            Error::Other(e) => e.clone(),
        }
    }
}

/// How a scan request ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanEnd {
    /// `wlan_notification_acm_scan_complete`.
    Complete,
    /// `wlan_notification_acm_scan_fail` with its reason code and Windows' words for it.
    Failed(u32, String),
    /// Neither came within the wait.
    TimedOut,
    /// `WlanScan` itself said no.
    Refused(Error),
}

pub trait Wlan: Send + Sync {
    fn interfaces(&self) -> Result<Vec<Iface>, Error>;
    /// Ask for a scan and wait up to `wait` for it to end.
    fn scan(&self, iface: Guid, wait: Duration) -> ScanEnd;
    /// Every BSS Windows knows of on the interface (no SSID filter, any BSS type).
    fn bss_list(&self, iface: Guid) -> Result<Vec<RawBss>, Error>;
    /// The interface's connection, None when it is not connected.
    fn connection(&self, iface: Guid) -> Result<Option<Conn>, Error>;
    /// The connected BSS's signal in dBm (`wlan_intf_opcode_rssi`), None when not connected.
    fn rssi(&self, iface: Guid) -> Result<Option<i32>, Error>;
}

/// The interface to look at: the one asked for if it is there, else the first connected one,
/// else the first.
pub fn pick(ifaces: &[Iface], want: Option<Guid>) -> Option<Guid> {
    want.filter(|w| ifaces.iter().any(|i| i.guid == *w)).or_else(|| ifaces.iter().find(|i| i.connected).or(ifaces.first()).map(|i| i.guid))
}

/// A Windows error code as `Error`.
pub fn error(code: u32, what: &str) -> Error {
    match code {
        5 => Error::Consent,
        1062 => Error::NoService,
        // ERROR_NOT_FOUND, ERROR_DEVICE_NOT_AVAILABLE, ERROR_NDIS_INTERFACE_NOT_FOUND
        1168 | 4319 | 0x8034_002B => Error::Gone,
        0x8034_2002 => Error::RadioOff,
        c => Error::Other(format!("{what} failed: {}", os_text(c))),
    }
}

/// Codes after which the client handle may be dead (WLAN AutoConfig restarted under it):
/// ERROR_INVALID_HANDLE, ERROR_SERVICE_NOT_ACTIVE, and the RPC errors a call through a handle
/// to a service that went away answers (RPC_S_INVALID_BINDING, RPC_S_SERVER_UNAVAILABLE,
/// RPC_S_CALL_FAILED, RPC_S_CALL_FAILED_DNE, EPT_S_NOT_REGISTERED).
pub fn dead_handle(code: u32) -> bool {
    matches!(code, 6 | 1062 | 1702 | 1722 | 1726 | 1727 | 1753)
}

/// `call` with the handle `open` gives; when the answer says the handle may be dead, `close` it
/// and once more with a fresh one (whose answer stands; a dead one is closed too, so the next
/// call opens again).
pub fn reopen_once<H: Copy, T>(open: impl Fn() -> Result<H, Error>, close: impl Fn(H), call: impl Fn(H) -> Result<T, u32>, what: &str) -> Result<T, Error> {
    let mut last = 0;
    for _ in 0..2 {
        let h = open()?;
        match call(h) {
            Ok(v) => return Ok(v),
            Err(e) if dead_handle(e) => {
                close(h);
                last = e;
            }
            Err(e) => return Err(error(e, what)),
        }
    }
    Err(error(last, what))
}

/// "error 0x80342002: …" with Windows' own words where it has some.
fn os_text(code: u32) -> String {
    let e = std::io::Error::from_raw_os_error(code as i32).to_string();
    let e = crate::text::clean(&e, 200);
    if code > 0xFFFF { format!("0x{code:08X} ({e})") } else { format!("{e} ({code})") }
}

// ---------- the system ----------

#[cfg(windows)]
pub use system::SystemWlan;

#[cfg(windows)]
mod system {
    use super::*;
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WiFi::*;

    const ERROR_INVALID_STATE: u32 = 5023;

    /// One notification: its number, then (interface, code, reason).
    type Note = (u64, Guid, u32, u32);

    /// What the notification callback saw: (interface, code, reason), numbered.
    struct Notes {
        list: Mutex<(u64, Vec<Note>)>,
        cv: Condvar,
    }

    /// One client handle for the process, opened on first use (on a worker), opened again when
    /// Windows says it went stale (the service restarted).
    pub struct SystemWlan {
        handle: Mutex<Option<usize>>,
        notes: &'static Notes,
    }

    fn guid_of(g: &windows_sys::core::GUID) -> Guid {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&g.data1.to_be_bytes());
        b[4..6].copy_from_slice(&g.data2.to_be_bytes());
        b[6..8].copy_from_slice(&g.data3.to_be_bytes());
        b[8..].copy_from_slice(&g.data4);
        u128::from_be_bytes(b)
    }

    fn win_guid(g: Guid) -> windows_sys::core::GUID {
        let b = g.to_be_bytes();
        windows_sys::core::GUID {
            data1: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            data2: u16::from_be_bytes([b[4], b[5]]),
            data3: u16::from_be_bytes([b[6], b[7]]),
            data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
        }
    }

    /// Called by WLAN on its own thread for every ACM notification: scan ends are kept (at most
    /// 64) for the scan waiting on them.
    unsafe extern "system" fn on_note(data: *mut L2_NOTIFICATION_DATA, ctx: *mut core::ffi::c_void) {
        if data.is_null() || ctx.is_null() {
            return;
        }
        // SAFETY: WLAN hands a valid notification for the duration of the call; the context is
        // the `Notes` leaked for the process's lifetime in `SystemWlan::new`.
        let (d, notes) = unsafe { (&*data, &*(ctx as *const Notes)) };
        if d.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM {
            return;
        }
        let code = d.NotificationCode;
        if code != wlan_notification_acm_scan_complete as u32 && code != wlan_notification_acm_scan_fail as u32 {
            return;
        }
        let reason = if code == wlan_notification_acm_scan_fail as u32 && d.dwDataSize >= 4 && !d.pData.is_null() {
            // SAFETY: a scan failure's data is its WLAN_REASON_CODE (a DWORD), size checked.
            unsafe { (d.pData as *const u32).read_unaligned() }
        } else {
            0
        };
        let mut l = notes.list.lock().unwrap_or_else(|e| e.into_inner());
        l.0 += 1;
        let n = l.0;
        l.1.push((n, guid_of(&d.InterfaceGuid), code, reason));
        if l.1.len() > 64 {
            l.1.remove(0);
        }
        drop(l);
        notes.cv.notify_all();
    }

    impl Default for SystemWlan {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SystemWlan {
        pub fn new() -> SystemWlan {
            let notes: &'static Notes = Box::leak(Box::new(Notes { list: Mutex::new((0, Vec::new())), cv: Condvar::new() }));
            SystemWlan { handle: Mutex::new(None), notes }
        }

        fn open(&self) -> Result<HANDLE, Error> {
            let mut h = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(v) = *h {
                return Ok(v as HANDLE);
            }
            let mut version = 0u32;
            let mut handle: HANDLE = std::ptr::null_mut();
            // SAFETY: out-pointers to locals.
            let r = unsafe { WlanOpenHandle(WLAN_API_VERSION_2_0, std::ptr::null(), &mut version, &mut handle) };
            if r != 0 {
                return Err(error(r, "WlanOpenHandle"));
            }
            // SAFETY: a handle just opened; the callback and its context live for the process.
            let r = unsafe {
                WlanRegisterNotification(handle, WLAN_NOTIFICATION_SOURCE_ACM, 1, Some(on_note), self.notes as *const Notes as *const core::ffi::c_void, std::ptr::null(), std::ptr::null_mut())
            };
            if r != 0 {
                // SAFETY: the handle opened above.
                unsafe { WlanCloseHandle(handle, std::ptr::null()) };
                return Err(error(r, "WlanRegisterNotification"));
            }
            *h = Some(handle as usize);
            Ok(handle)
        }

        /// The handle went stale (the service restarted): the next call opens a new one.
        fn drop_handle(&self, stale: HANDLE) {
            let mut h = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if *h == Some(stale as usize) {
                // SAFETY: the handle this object opened; nobody else closes it.
                unsafe { WlanCloseHandle(stale, std::ptr::null()) };
                *h = None;
            }
        }

        /// `f` with the handle; once more with a fresh handle when Windows' answer can mean the
        /// handle is dead (`dead_handle`).
        fn with<T>(&self, f: impl Fn(HANDLE) -> Result<T, u32>, what: &str) -> Result<T, Error> {
            reopen_once(|| self.open(), |h| self.drop_handle(h), f, what)
        }

        fn reason_text(code: u32) -> String {
            let mut buf = [0u16; 256];
            // SAFETY: a buffer of the size given.
            let r = unsafe { WlanReasonCodeToString(code, buf.len() as u32, buf.as_mut_ptr(), std::ptr::null()) };
            if r != 0 {
                return String::new();
            }
            let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            crate::text::clean(&String::from_utf16_lossy(&buf[..n]), 200)
        }
    }

    impl Drop for SystemWlan {
        fn drop(&mut self) {
            if let Some(h) = *self.handle.lock().unwrap_or_else(|e| e.into_inner()) {
                // SAFETY: the handle this object opened.
                unsafe { WlanCloseHandle(h as HANDLE, std::ptr::null()) };
            }
        }
    }

    /// The interface's name in Windows ("Wi-Fi"), "" when it cannot be read.
    fn alias(g: &windows_sys::core::GUID) -> String {
        use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToAlias};
        use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
        let mut luid = NET_LUID_LH { Value: 0 };
        let mut buf = [0u16; 257];
        // SAFETY: a GUID and out-buffers of the sizes given.
        let ok = unsafe { ConvertInterfaceGuidToLuid(g, &mut luid) == 0 && ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) == 0 };
        if !ok {
            return String::new();
        }
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        crate::text::clean(&String::from_utf16_lossy(&buf[..n]), 60)
    }

    fn ssid_of(s: &DOT11_SSID) -> Vec<u8> {
        s.ucSSID[..(s.uSSIDLength as usize).min(32)].to_vec()
    }

    impl Wlan for SystemWlan {
        fn interfaces(&self) -> Result<Vec<Iface>, Error> {
            self.with(
                |h| {
                    let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
                    // SAFETY: an out-pointer; the list is freed below.
                    let r = unsafe { WlanEnumInterfaces(h, std::ptr::null(), &mut list) };
                    if r != 0 {
                        return Err(r);
                    }
                    let mut out = Vec::new();
                    // SAFETY: WLAN allocated a list of `dwNumberOfItems` entries.
                    unsafe {
                        let n = (*list).dwNumberOfItems as usize;
                        let first = std::ptr::addr_of!((*list).InterfaceInfo) as *const WLAN_INTERFACE_INFO;
                        for i in 0..n.min(64) {
                            let info = &*first.add(i);
                            let len = info.strInterfaceDescription.iter().position(|&c| c == 0).unwrap_or(256);
                            out.push(Iface {
                                guid: guid_of(&info.InterfaceGuid),
                                name: crate::text::clean(&String::from_utf16_lossy(&info.strInterfaceDescription[..len]), 120),
                                alias: alias(&info.InterfaceGuid),
                                connected: info.isState == wlan_interface_state_connected,
                            });
                        }
                        WlanFreeMemory(list as *const _);
                    }
                    Ok(out)
                },
                "WlanEnumInterfaces",
            )
        }

        fn scan(&self, iface: Guid, wait: Duration) -> ScanEnd {
            let g = win_guid(iface);
            let since = self.notes.list.lock().unwrap_or_else(|e| e.into_inner()).0;
            // SAFETY: a GUID on the stack; no SSID or IE data.
            let r = self.with(|h| match unsafe { WlanScan(h, &g, std::ptr::null(), std::ptr::null(), std::ptr::null()) } {
                0 => Ok(()),
                e => Err(e),
            }, "WlanScan");
            if let Err(e) = r {
                return ScanEnd::Refused(e);
            }
            let start = Instant::now();
            let mut l = self.notes.list.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(&(_, _, code, reason)) = l.1.iter().find(|n| n.0 > since && n.1 == iface) {
                    drop(l);
                    return if code == wlan_notification_acm_scan_complete as u32 { ScanEnd::Complete } else { ScanEnd::Failed(reason, Self::reason_text(reason)) };
                }
                let left = wait.saturating_sub(start.elapsed());
                if left.is_zero() {
                    return ScanEnd::TimedOut;
                }
                l = self.notes.cv.wait_timeout(l, left).unwrap_or_else(|e| e.into_inner()).0;
            }
        }

        fn bss_list(&self, iface: Guid) -> Result<Vec<RawBss>, Error> {
            let g = win_guid(iface);
            self.with(
                |h| {
                    let mut list: *mut WLAN_BSS_LIST = std::ptr::null_mut();
                    // SAFETY: no SSID filter, any BSS type; the list is freed below.
                    let r = unsafe { WlanGetNetworkBssList(h, &g, std::ptr::null(), dot11_BSS_type_any, 0, std::ptr::null(), &mut list) };
                    if r != 0 {
                        return Err(r);
                    }
                    // SAFETY: WLAN allocated `dwTotalSize` bytes at `list`.
                    let out = unsafe { read_bss_list(list as *const u8) };
                    // SAFETY: the list WLAN allocated.
                    unsafe { WlanFreeMemory(list as *const _) };
                    Ok(out)
                },
                "WlanGetNetworkBssList",
            )
        }

        fn connection(&self, iface: Guid) -> Result<Option<Conn>, Error> {
            let g = win_guid(iface);
            self.with(
                |h| {
                    let mut size = 0u32;
                    let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
                    // SAFETY: out-pointers; the data is freed below.
                    let r = unsafe { WlanQueryInterface(h, &g, wlan_intf_opcode_current_connection, std::ptr::null(), &mut size, &mut data, std::ptr::null_mut()) };
                    if r == ERROR_INVALID_STATE {
                        return Ok(None); // not connected
                    }
                    if r != 0 {
                        return Err(r);
                    }
                    let out = if (size as usize) < std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                        None
                    } else {
                        // SAFETY: at least a whole WLAN_CONNECTION_ATTRIBUTES (size checked); its
                        // fields are integers and arrays (any bit pattern is valid).
                        let a = unsafe { (data as *const WLAN_CONNECTION_ATTRIBUTES).read_unaligned() };
                        let assoc = &a.wlanAssociationAttributes;
                        let plen = a.strProfileName.iter().position(|&c| c == 0).unwrap_or(256);
                        (a.isState == wlan_interface_state_connected).then(|| Conn {
                            ssid: ssid_of(&assoc.dot11Ssid),
                            bssid: assoc.dot11Bssid,
                            quality: assoc.wlanSignalQuality,
                            rx_kbps: assoc.ulRxRate,
                            tx_kbps: assoc.ulTxRate,
                            profile: crate::text::clean(&String::from_utf16_lossy(&a.strProfileName[..plen]), 120),
                        })
                    };
                    // SAFETY: the data WLAN allocated.
                    unsafe { WlanFreeMemory(data as *const _) };
                    Ok(out)
                },
                "WlanQueryInterface",
            )
        }

        fn rssi(&self, iface: Guid) -> Result<Option<i32>, Error> {
            let g = win_guid(iface);
            self.with(
                |h| {
                    let mut size = 0u32;
                    let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
                    // SAFETY: out-pointers; the data is freed below.
                    let r = unsafe { WlanQueryInterface(h, &g, wlan_intf_opcode_rssi, std::ptr::null(), &mut size, &mut data, std::ptr::null_mut()) };
                    if r == ERROR_INVALID_STATE {
                        return Ok(None);
                    }
                    if r != 0 {
                        return Err(r);
                    }
                    // SAFETY: a LONG when the size says so.
                    let v = (size >= 4).then(|| unsafe { (data as *const i32).read_unaligned() });
                    // SAFETY: the data WLAN allocated.
                    unsafe { WlanFreeMemory(data as *const _) };
                    Ok(v)
                },
                "WlanQueryInterface",
            )
        }
    }

    /// The entries of a WLAN_BSS_LIST, read field by field. An entry that does not lie whole
    /// inside `dwTotalSize`, or whose elements (`ulIeOffset`, `ulIeSize`, from the entry's
    /// start) do not, is skipped; its elements alone when only they are out of bounds.
    ///
    /// # Safety
    /// `list` points at a WLAN_BSS_LIST of `dwTotalSize` readable bytes.
    pub(super) unsafe fn read_bss_list(list: *const u8) -> Vec<RawBss> {
        unsafe {
            let total = (list as *const u32).read_unaligned() as usize;
            let n = (list.add(4) as *const u32).read_unaligned() as usize;
            let first = std::mem::offset_of!(WLAN_BSS_LIST, wlanBssEntries);
            let size = std::mem::size_of::<WLAN_BSS_ENTRY>();
            let mut out = Vec::new();
            for i in 0..n.min(4096) {
                let at = first + i * size;
                if at + size > total {
                    break;
                }
                let e = list.add(at);
                macro_rules! field {
                    ($f:ident, $t:ty) => {
                        (e.add(std::mem::offset_of!(WLAN_BSS_ENTRY, $f)) as *const $t).read_unaligned()
                    };
                }
                let ssid: DOT11_SSID = field!(dot11Ssid, DOT11_SSID);
                let rates: WLAN_RATE_SET = field!(wlanRateSet, WLAN_RATE_SET);
                let ie_off = field!(ulIeOffset, u32) as usize;
                let ie_len = field!(ulIeSize, u32) as usize;
                let ies = if ie_off >= size && at.checked_add(ie_off).and_then(|s| s.checked_add(ie_len)).is_some_and(|end| end <= total) {
                    std::slice::from_raw_parts(e.add(ie_off), ie_len).to_vec()
                } else {
                    Vec::new()
                };
                out.push(RawBss {
                    ssid: ssid_of(&ssid),
                    bssid: field!(dot11Bssid, [u8; 6]),
                    infra: field!(dot11BssType, i32) == dot11_BSS_type_infrastructure,
                    rssi: field!(lRssi, i32),
                    quality: field!(uLinkQuality, u32),
                    beacon_period: field!(usBeaconPeriod, u16),
                    capability: field!(usCapabilityInformation, u16),
                    freq_khz: field!(ulChCenterFrequency, u32),
                    rates: rates.usRateSet[..(rates.uRateSetLength as usize / 2).min(126)].to_vec(),
                    ies,
                    heard: field!(ullHostTimestamp, u64),
                });
            }
            out
        }
    }

}
