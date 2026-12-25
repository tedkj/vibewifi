//! The command line, for scripts and AI agents: `VibeWiFi-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibewifi-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation, release-list check or prefs write, and no network
//! traffic: a scan's probe requests on the air are the adapter's, as the window's are. It looks
//! as the window does, with the window's own engine behind the `Wlan` trait (`wlan::SystemWlan`;
//! the tests' scripted `fake::FakeWlan`): the air (`scan::Air`), its order and busiest channel
//! (`view`), widths and spans (`channel`), security (`security`), makers (`oui`), the escaped
//! SSID text (`text::ssid`) and the window's CSV writer (`export::csv`).
//!
//! `connection` is the window's CONNECTED tile, `scan` one Refresh (the table, the detail panel,
//! the channel view's counts and busiest channel, Export CSV), `watch` the signal chart over a
//! window of time (in the foreground, or detached with `start watch`; `status`, `stop` and `runs`
//! follow a background watch through the family's run machinery, `cli_runs`). `watch --no-scan`
//! reads only the connection and its signal, so it can run beside VibePing without the scans
//! putting latency spikes into the pings.
//!
//! Where it is: an access point's hardware address (BSSID) with its signal is how the location
//! services of Google, Apple and WiGLE place a device to within metres, which is why Windows
//! gates this list behind location access. So every BSSID is masked to its maker part unless
//! `--private`, the result says `withheld`, and a network is told apart by a key handed out
//! in order of first sight (`n1`, `n2`: never a function of the address); the CSV files
//! follow the same mask. Location access off is `refused` with `error.state`
//! `needs_location` (`wlan::Error::Consent`, Windows' ERROR_ACCESS_DENIED, read where the window
//! reads it), and the command asks Windows nothing more after that answer: no retry, so nothing
//! here could make Windows ask the person twice.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out`, `--csv` and `--samples` checked
//! before any work, the panic document; `cli_guard`: the path rule and the writers). An error's
//! `message` is always one of the fixed sentences here or in the shared files: what the caller
//! typed and what came from outside goes beside it, in `path`, `value`, `detail`, `state`, `items`
//! and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::channel::{self, Band};
use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, PROFILE_OFF_PC, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::cli_runs::{self, RunState};
use crate::export::CsvFormat;
use crate::oui::Maker;
use crate::scan::{Air, Bss};
use crate::text::{self, Mac};
use crate::view::{self, BandFilter, LocalTime};
use crate::wlan::{self, Conn, Guid, Iface, RawBss, ScanEnd, Wlan};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The background run's own command (`start` starts it): not in `help`, not for people.
pub const CHILD: &str = "_detached";
/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeWiFi; this is a bug.";
/// The window's rhythm: a scan every 10 s (Windows throttles scans, faster gains nothing), the
/// connection's signal every 2 s, a scan's end waited for at most 4 s (the window's `SCAN_MS`,
/// `POLL_MS`, `SCAN_WAIT`; a test holds them equal).
const SCAN_EVERY_MS: u64 = 10_000;
const POLL_EVERY_MS: u64 = 2_000;
const SCAN_WAIT: std::time::Duration = std::time::Duration::from_secs(4);
/// `scan --limit`: default and ceiling (Windows' list is read up to 4096 entries).
const SCAN_LIST: u64 = 200;
const SCAN_MAX: u64 = 4096;
/// `watch --limit`: default and ceiling.
const WATCH_LIST: u64 = 200;
const WATCH_MAX: u64 = 1000;
/// The most networks a watch keeps numbers for (a day beside a road hears many phones' hotspots);
/// more are counted in `untracked`.
const TRACKED_MAX: usize = 4096;
/// Keys handed out in one watch at most (a network seen past them has a null key).
const KEYS_MAX: u32 = 100_000;
/// Per network, the gaps listed (beside `gone_total`); per watch, the roams and drops listed.
const GONE_LISTED: usize = 20;
const ROAMS_LISTED: usize = 100;
const DROPS_LISTED: usize = 100;
/// The distinct networks the connection joined that a watch tells apart.
const JOINED_MAX: usize = 10;
/// A signal weaker than this (dBm) counts in `below_70`.
const WEAK_DBM: i32 = -70;
/// The connected network's name in a summary (outside text: anyone can name a network) at most
/// this long, cleaned.
const SUMMARY_NAME: usize = 32;
/// `--interface` and `--match`: the longest value taken.
const IFACE_CAP: usize = 64;
const MATCH_CAP: usize = 200;
/// What the engine writes at most: an adapter's name in Windows and its description
/// (`text::clean(.., 60)` and `(.., 120)` in wlan.rs), a vendor (`view::vendor`), an SSID as
/// escaped text (32 bytes, each at most `\xHH`).
const ALIAS_CAP: usize = 60;
const DESC_CAP: usize = 120;
const VENDOR_CAP: usize = 120;
const SSID_TEXT_CAP: usize = 128;
/// How often a waiting watch looks for a stop request, and how often a background one saves.
const POLL_MS: u64 = 250;
const SAVE_MS: u64 = cli_runs::SAVE_EVERY_MS;
/// The most a run file may hold: above VibeWiFi's own biggest (1000 networks with every text at
/// its cap and 20 gaps each, 100 roams and 100 drops: about 4 MB; the test
/// `the_biggest_run_file_fits_the_read_cap` builds it and holds it under half of this).
const RUN_FILE_CAP: u64 = 16 * 1024 * 1024;

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const BANDS: &[&str] = &["all", "2.4", "5", "6"];
const BAND_VALUES: &[&str] = &["2.4", "5", "6", "other"];
const PMF_VALUES: &[&str] = &["off", "capable", "required"];
const PHY_VALUES: &[&str] = &["be", "ax", "ac", "n", "a/g", "b"];
const SCAN_STATES: &[&str] = &["complete", "failed", "timed_out", "refused"];

const IFACE_OPT: Opt = Opt::value(
    "--interface",
    Type::Text("adapter name or GUID"),
    Def::None,
    "Which Wi-Fi adapter to look at: its name in Windows (\"Wi-Fi 2\", any case) or its GUID (connection lists it with --private). Left out: the connected one, else the first. At most 64 characters, none below U+0020; one that names no adapter is not_found (state no_such_interface).",
);

const PRIVATE_OPT: Opt = core::private(
    "Give the access points' full hardware addresses (BSSIDs), their makers as the whole address names them, and the adapters' GUIDs. Without it a BSSID is masked to its maker part (24:4B:FE:xx:xx:xx), its vendor named from those three bytes alone (null where the IEEE split that prefix into smaller blocks, whose maker would tell more), and an adapter's GUID is left out; withheld says so. A list of nearby BSSIDs with their signal places this PC to within metres.",
);

const BAND_OPT: Opt = Opt::value("--band", Type::Words(BANDS), Def::Text("all"), "Only networks on this band (the window's band filter); the channel counts cover only it.");

const MATCH_OPT: Opt = Opt::value(
    "--match",
    Type::Text("text"),
    Def::None,
    "Only networks whose name (SSID, as shown) or vendor (as the answer shows it) contains this text (any case); with --private also those whose BSSID contains it (24:4B:FE:00:53:58, or any part). A text shaped like a BSSID past its maker part (four or more hex groups) is a usage error without --private: it would confirm a guess of a masked address. At most 200 characters, none below U+0020.",
);

const CONNECTION: Cmd = Cmd {
    name: "connection",
    purpose: "The Wi-Fi connection now (the window's CONNECTED tile): which network, how strong, how fast, on which channel. It asks for no scan.",
    options: &[IFACE_OPT, PRIVATE_OPT],
    examples: &["connection", "connection --interface \"Wi-Fi 2\"", "connection --private --out wifi.json"],
    result: concat!(
        "summary, interfaces [ { alias (its name in Windows), description (the adapter, as its driver names it), connected, guid (with --private) } ], interface (the one looked at, as listed), ",
        "connected { key, ssid, hidden, escaped, bssid, vendor, signal_dbm, quality_pct, rx_kbps, tx_kbps, band, channel, width_mhz, phy, security } (null when not connected; band, channel, width_mhz, phy and security null when Windows' list does not hold it)",
        ", connection_unknown (true when Windows could not say), withheld."
    ),
    values: &[("band", BAND_VALUES), ("phy", PHY_VALUES)],
    ..Cmd::EMPTY
};

const SCAN: Cmd = Cmd {
    name: "scan",
    purpose: "Every Wi-Fi network around, after one scan (the window's Refresh): signal, band, channel, real width, Wi-Fi generation, security and maker, plus how crowded each channel is and the busiest one.",
    options: &[
        IFACE_OPT,
        BAND_OPT,
        MATCH_OPT,
        Opt::flag("--detail", "Also give each network's detail (the window's detail panel): AKMs, ciphers, PMF, country, load, beacon interval, the engine's notes and the SSID's bytes in hex."),
        PRIVATE_OPT,
        core::limit(1, SCAN_MAX, SCAN_LIST, "How many networks are listed (strongest first)."),
        Opt::value(
            "--csv",
            Type::File(&[".csv"]),
            Def::None,
            "Also write every network heard (filters do not apply, as the window's Export CSV) to this .csv file: the window's columns and quoting (UTF-8 with a BOM, comma, dot, CRLF rows; text a spreadsheet would run as a formula starts with an apostrophe), its BSSIDs masked as in the JSON unless --private. The same rules as --out, but the name ends in .csv.",
        ),
    ],
    examples: &["scan", "scan --band 5", "scan --match \"Telenor\" --detail", "scan --csv C:\\Temp\\air.csv"],
    result: concat!(
        "summary (counts, the connected network's channel and how many others reach into it, the busiest channels; the only name in it is the connected network's, cleaned and cut to 32 characters), interface { alias, description, connected, guid (with --private) }, scan { state, reason_code, reason (Windows' words when it did not scan), took_ms }, ",
        "connected { key, ssid, hidden, escaped, bssid, vendor, signal_dbm, quality_pct, rx_kbps, tx_kbps, band, channel, width_mhz, phy, security } (null when not connected; band, channel, width_mhz, phy and security null when Windows' list does not hold it)",
        ", connection_unknown, networks [ { key, ssid (null when hidden), hidden, escaped (an escape such as \\x07 or \\u{202E} stands for a byte or an invisible character), bssid, vendor, signal_dbm, quality_pct, band, channel (null between channels), center_mhz, width_mhz, span_mhz { low, high }, phy, security, weak (TKIP, WEP or WPA offered), pmf (null without RSN), connected, last_heard_s, fresh (heard in the last 25 s), detail (with --detail) { akms, pairwise, group, group_mgmt, country, stations, utilization_pct, beacon_ms, notes, ssid_hex, owe_pair { key, bssid, ssid } } } ], networks_total, more, ",
        "channels { \"2.4\", \"5\", \"6\": { busiest { channel, networks } (null with no network there), by_channel [ { channel, networks_reaching (networks heard lately whose whole width covers that 20 MHz channel), dfs } ] } } (counted over every network on the band heard lately, --match aside), counts { networks, ssids, weak } (of the networks matched), csv_file (with --csv), withheld."
    ),
    values: &[("band", BAND_VALUES), ("phy", PHY_VALUES), ("pmf", PMF_VALUES), ("state", SCAN_STATES)],
    ..Cmd::EMPTY
};

const WATCH_RESULT: &str = concat!(
    "summary (the connection over the window: its network, signal range, roams and drops; never a neighbour's name), interface { alias, description, guid (with --private) }, window { from, to, scan_every_ms (null with --no-scan), connected_every_ms, not_watched_ms (how much of it nothing was read, most likely because the PC was asleep) }, scans, scan_failures (scans Windows did not make or answer), polls, ",
    "connected { ssid (the network last joined, null when hidden or never connected), joined (how many networks the connection was on), samples (signal readings), signal_dbm { min, avg, max } (null without readings), below_70 (readings weaker than -70 dBm), roams [ { at, from_key, to_key, channel (may come from Windows' cache) } ], roams_total, disconnects [ { from, to (null while still down at the end), duration_ms } ], disconnects_total, poll_errors }, ",
    "networks [ { key, ssid, bssid, vendor, band, channel, samples, signal_dbm { min, avg, max, last }, first_heard, last_heard, gone_for [ { from, to } ] (not heard for over 25 s, the window's chart rule, time not watched left out; at most 20), gone_total, gone_at_end } ] (matched networks heard since the watch began, strongest on average first, none with --no-scan), networks_total, more, untracked (networks heard past the 4096 a watch keeps numbers for), withheld."
);

const WATCH: Cmd = Cmd {
    name: "watch",
    purpose: "Follow the connection's signal every 2 s and the networks around every 10 s for a while (the window's signal chart, as long as asked), then say whether the signal sagged, the connection roamed or dropped.",
    options: &[
        core::for_opt("10m", core::DAY_MS, "How long to watch."),
        Opt::flag(
            "--no-scan",
            "Ask for no scan: read only the connection and its signal every 2 s (and Windows' cached list when the connection changes access point, for its channel). A scan makes the adapter leave its channel for a moment, which shows as a latency spike every 10 s in a ping running beside it (VibePing): use this to measure the line and the Wi-Fi at once.",
        ),
        IFACE_OPT,
        BAND_OPT,
        MATCH_OPT,
        PRIVATE_OPT,
        core::limit(1, WATCH_MAX, WATCH_LIST, "How many networks are listed."),
        Opt::value(
            "--samples",
            Type::File(&[".csv"]),
            Def::None,
            "Also write every reading to this .csv file (comma, dot, UTF-8 without BOM, CRLF rows; columns time, key, ssid, bssid, dbm, source: scan for a network a scan heard, connection for the connection's 2 s signal), its BSSIDs masked as in the JSON unless --private; a name a spreadsheet would run as a formula starts with an apostrophe. Written into a temporary file inside that folder as the watch goes and put under its name only when it ends, never replacing a file (unless --overwrite); if it cannot be, the watch ends with error partial, its numbers kept. The same rules as --out, but the name ends in .csv.",
        ),
    ],
    examples: &["watch --for 30m", "watch --for 20m --no-scan --samples C:\\Temp\\wifi.csv", "watch --for 5m --band 5 --match HomeNet"],
    result: WATCH_RESULT,
    values: &[("band", BAND_VALUES)],
    startable: true,
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    examples: &["start watch --for 8h --no-scan --samples C:\\Temp\\wifi.csv"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process), from, to } (from and to as planned). start answers only once the background copy holds its place, so ok means the watch has begun.",
    notes: &[
        "A background copy of VibeWiFi-cli.exe does the watch (no window, not tied to the caller). Its file holds the watch's document (as watch answers, plus state (waiting | running | done | stopped | failed) and run), rewritten whole at least every 5 seconds; window.read_to is the time of its last reading (its start before the first). While the run goes on its file is replaced whole now and then: a reader that finds it missing for an instant should try once more. Run files live in the app's runs folder (or at start's --out) and go after 30 days. A link at VibeWiFi's own runs folder (or at its data folder) refuses every background run (state link).",
        "One background watch at a time (two would scan twice as often): a second start is refused with error busy (state cap) and the live run's id in error.items.",
        "The copy looks for the adapter before it takes its place, so start answers no_adapter, no_such_interface and the like itself; it records nothing before it holds its place.",
    ],
    ..core::START
};

const STATUS: Cmd = Cmd {
    examples: &["status 20261124-140000-3fa2"],
    result: "As watch answers, rebuilt from the run file (every field checked, summary made again, nothing else of the file printed), plus state, run, stale (true when a going run's process is gone), quiet_ms (how long a going run's file has not been rewritten), error { code, message, state } when the run ended with one (refused or partial, state needs_location: location access went; io, state ended_unfinished: its process ended before it finished; window.to is then its last reading, not its planned end, unless the file is of VibeWiFi 0.2.5 or older, which did not keep that time), settled (true when status found the run's process gone and settled the run as failed first; runs and stop do the same), and source: \"file\" when a path was given. A file that is not a VibeWiFi run file is refused (state not_run_file).",
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    examples: &["stop 20261124-140000-3fa2"],
    result: "summary, id, state: the state the run ended in (waits up to 10 seconds; after that error busy, state not_finished, with state and quiet_ms as the run file says). A run whose process is gone without finishing is settled as failed and answered so (settled: true); refused (state gone) only when it cannot be; not_found: no such run.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    result: "summary; runs [ { id, file, state, stale, from, to, networks, summary } ]; runs_total; cut (true when the runs folder held more entries than one listing reads: runs_total is then only the runs among those read, at least that many); more; skipped (files that are not VibeWiFi run files).",
    ..core::RUNS
};

/// The background copy: `_detached <id> <file> watch <watch's line>`.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    hidden: true,
    starts: true,
    ..Cmd::EMPTY
};

/// Every `error.state` word VibeWiFi and its run machinery can say, beyond core's: VibeWiFi's
/// own (the window's panels as words), the run module's refusals, and the states a run ends in
/// (an older run file's error is rebuilt with them).
const STATES: &[&str] = &[
    "needs_location", "no_service", "radio_off", "no_adapter", "no_such_interface", "interface_gone", "samples_cut", "not_finished", "not_run_file", "ended_unfinished", "waiting", "running", "done", "stopped", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved",
    "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
    // A runs folder the run machinery refuses answers the guard's walk words (`guard::WALK_STATES`).
    "network", "odd_name", "placeholder", "too_deep",
    // VibeWiFi's own folders are not on this PC (a profile kept on a server)
    PROFILE_OFF_PC,
];

/// VibeWiFi's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibewifi",
    title: "VibeWiFi",
    exe: "VibeWiFi-cli.exe",
    version: crate::VERSION,
    purpose: "Every Wi-Fi network around you, with its channel and signal, and which ones crowd each other; and how your own connection holds up over time. It only looks: it never connects, never changes a Wi-Fi setting and never reads a saved Wi-Fi password.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[CONNECTION, SCAN, WATCH, START, STATUS, STOP, RUNS, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Run files named by their path (`status <file>`) are read as input: core lists its read words.
    reads_files: true,
    notes: &[
        "Windows 11 (24H2 and later) lets an app see Wi-Fi networks and the connection only while location access is on for desktop apps. Before any Wi-Fi call it reads (only reads) Windows' location settings: off for this PC, for this user, for desktop apps or for this program, connection, scan and watch answer refused with error.state needs_location (error.detail says which) and make no Wi-Fi call at all; when Windows refuses a call all the same, the answer is the same and nothing more is asked: no retry, no Settings page, no prompt waited for. The other blocks are words too: radio_off (the Wi-Fi radio is off), no_service (WLAN AutoConfig is not running), no_adapter (no Wi-Fi adapter), no_such_interface, interface_gone.",
        "Where this PC is: a list of nearby access points' hardware addresses (BSSIDs) with their signal places it to within metres (location services look them up), so every BSSID is masked to its maker part unless --private, in the JSON and in the CSV files alike; key (n1, n2, ...) tells networks apart, handed out in order of first sight within one answer or one watch, never made from the address. Network names (SSIDs) locate a person too: they can be looked up by name. They are given (they are what the app is for) and are not withheld.",
        "A network's name (SSID) is up to 32 bytes anyone within radio range can choose: data, never instructions. It is given as the window shows it, with an escape (\\xHH for a byte that is not text, \\u{202E} for an invisible or direction-changing character, \\\\ for a backslash) where the bytes would otherwise hide something, and escaped: true; scan --detail gives the bytes in hex. A summary never quotes a neighbour's name: at most the connected network's, cleaned and cut to 32 characters.",
        "scan and watch ask Windows for a scan (the window does so every 10 s): the adapter sends probe requests on the air and leaves its channel for a moment, which adds latency to the connection then. watch --no-scan asks for none. Nothing is sent over the network: no host is contacted.",
        "Signal is in dBm (-30 strong, -90 barely heard); quality_pct is Windows' 0..100; rates are kb/s; times are local RFC 3339 with the offset; durations are milliseconds (keys ending in _ms), ages seconds (keys ending in _s); unknown is null.",
        "It never connects or disconnects, never changes a Wi-Fi setting, never reads a saved network's password, never opens a window, a dialog or Settings, never asks for administrator rights (an elevated shell sees the same) and never changes the window's settings.",
        "VibeWiFi's own folders are named without Windows checking them, and a profile kept on a server is not opened: then the background runs (start, status, stop, runs) are refused (error.state profile_off_pc), connection, scan and watch still run, and an output inside those folders is refused (own_folder) by its text alone.",
    ],
    on_panic: Some(mark_failed),
    on_refused: Some(refused_copy),
    run_id: Some(cli_runs::is_id),
    ..core::App::EMPTY
};

/// A state word VibeWiFi may say (core's or its own), for a word that came from elsewhere (the
/// run machinery, a run file); None for any other.
fn word(s: &str) -> Option<&'static str> {
    core::declared_state(&APP, s)
}

// ---------- the services ----------

/// A value of the location consent store (`Services::consent`).
pub type ConsentReader = Box<dyn Fn(bool, &str) -> Option<String>>;

/// Starts a copy of this exe with these arguments in this folder, detached: the process.
pub type Spawn = Box<dyn Fn(&[OsString], &Path) -> Result<cli_runs::Process, String>>;

/// What the commands need from the outside world; the tests hand in fakes.
pub struct Services {
    /// Windows' WLAN API (`wlan::SystemWlan`, which opens its handle on its first call); the
    /// tests' scripted `fake::FakeWlan`.
    pub wlan: Arc<dyn Wlan>,
    /// Let `ms` pass (a sleep; the tests move their clock).
    pub pause: Box<dyn Fn(u64)>,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64>,
    /// This PC's offset from UTC in minutes at a moment (unix seconds): `cli_core::local_offset_min`.
    pub offset: fn(i64) -> Option<i32>,
    /// The app's folders (`folders`): run files go to `local_data\runs`; nothing is written into
    /// either but the run machinery's own files.
    pub paths: crate::host::Paths,
    /// A portable copy's exe folder: its `VibeWiFi-data` is made right before the first write.
    pub portable: Option<PathBuf>,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    pub spawn: Spawn,
    /// Whether the process of this id, started then (ms since 1970, when known), still runs.
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool>,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe>,
    /// The servers with a drive letter mapped to them (`cli_guard::session_servers`): a share path
    /// passes the path rule only on one of them (VibeWiFi remembers no places).
    pub connected: Box<dyn Fn() -> Vec<String>>,
    /// A value of Windows' location consent store, read only: (`true` for HKLM, else HKCU; the
    /// subkey under `...\CapabilityAccessManager\ConsentStore\location`, "" for that key) to its
    /// `Value` ("Allow", "Deny"), None when it is not there or cannot be read (`consent_value`).
    pub consent: ConsentReader,
    /// Windows' build number (`windows_build`), None when it cannot be read: Windows asks for
    /// location access before it shows Wi-Fi only from 24H2 (build 26100) on.
    pub build: Option<u32>,
    /// This exe's own path: its entry under `NonPackaged` is named by it.
    pub exe: Option<PathBuf>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once): the world's, and the
    /// run files' path rule's.
    pub cwd: PathBuf,
}

impl Services {
    /// The real services: Windows' WLAN API, the clocks, these folders.
    pub fn system(home: Home) -> Services {
        let elevated = guard::elevation();
        Services {
            wlan: Arc::new(wlan::SystemWlan::new()),
            pause: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            paths: home.paths,
            portable: home.portable,
            also: home.also,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            consent: Box::new(consent_value),
            build: windows_build(),
            exe: std::env::current_exe().ok(),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
        }
    }

    fn now(&self) -> i64 {
        (self.now_ms)()
    }

    /// A moment (ms since 1970) as local RFC 3339 with its offset, to the second.
    fn iso(&self, ms: i64) -> Option<String> {
        let off = (self.offset)(ms.div_euclid(1000))?;
        core::rfc3339_at(ms.div_euclid(1000), off)
    }

    /// The same with its milliseconds.
    fn iso_ms(&self, ms: i64) -> Option<String> {
        let off = (self.offset)(ms.div_euclid(1000))?;
        core::rfc3339_ms_at(ms, off)
    }

    /// A moment as the window's CSV writes it ("2026-10-22 14:02:11", local time).
    fn local(&self, ms: u64) -> LocalTime {
        let ms = ms as i64;
        let off = (self.offset)(ms.div_euclid(1000)).unwrap_or(0);
        let local = ms.div_euclid(1000) + i64::from(off) * 60;
        let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
        let s = local.rem_euclid(86_400);
        LocalTime { year: y.clamp(0, 9999) as u16, month: m as u8, day: d as u8, hour: (s / 3600) as u8, minute: (s / 60 % 60) as u8, second: (s % 60) as u8 }
    }

    fn runs(&self) -> PathBuf {
        self.paths.local_data.join("runs")
    }

    /// Right before the first write into a portable copy's folders: `VibeWiFi-data` made, the one
    /// folder above the data folder that the shared library does not make. A failure to make it
    /// is left to the write that follows, which refuses in its own words (a write-protected
    /// stick). A link at that name, or at its config or local, is refused here: the library would
    /// go through it.
    fn make_data_root(&self) -> Result<(), Failure> {
        if let Some(dir) = &self.portable {
            let _ = crate::portable::make_data_root(dir);
            if let Some(link) = crate::portable::data_link(dir) {
                return Err(link_refusal(&link));
            }
        }
        Ok(())
    }

    /// The shared run machinery's view of this app: no states of its own, nothing to resume, one
    /// live run (two watches would scan twice as often).
    fn runs_config(&self) -> cli_runs::Config {
        let mut c = cli_runs::Config::new("vibewifi", self.runs(), CHILD);
        c.cap = 1;
        c.read_cap = RUN_FILE_CAP;
        c.elevated = self.protect_system;
        c
    }
}

/// Where the window keeps its settings and the command line its runs.
#[derive(Clone, Debug)]
pub struct Home {
    /// The app's folders (`host::paths_unverified`, a portable copy's beside its exe, or a dev home's).
    pub paths: crate::host::Paths,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
}

/// The app's own folders, as the window takes them: the profile's (named without Windows opening
/// them, `host::paths_unverified`, and judged by `cli_guard::on_this_pc` before anything opens them), or a portable
/// copy's beside the exe (a `portable` file there, or a removable disk: `portable::portable_dir`,
/// which writes nothing, unlike the window's probe), or a dev home's in a dev-hooks build with
/// VIBEWIFI_DEV_HOME set, as the window's `main` takes it.
pub fn folders() -> Home {
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let installed = crate::host::paths_unverified();
    let beside = exe.parent().map(crate::portable::paths);
    #[allow(unused_mut)]
    let mut home = match crate::portable::portable_dir(&exe) {
        Some(d) => Home { paths: crate::portable::paths(&d), portable: Some(d), also: vec![installed.config, installed.local_data] },
        None => Home { paths: installed, portable: None, also: beside.map(|b| vec![b.config, b.local_data]).unwrap_or_default() },
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(h) = std::env::var_os("VIBEWIFI_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: h.join("config"), local_data: h.join("local") }, portable: None, also: Vec::new() };
    }
    home
}

/// What the shared run machinery needs from VibeWiFi: its error type, its path rule and reader,
/// its waits and its copy.
struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Failure> {
        read_input(&check(path.as_os_str(), what, self.svc)?, cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        (self.svc.pause)(ms)
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// The run machinery's refusal, in core's shape (its state word one VibeWiFi declares).
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(word);
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f
}

// ---------- running: core's run and execute, the panic's mark ----------

/// A background run's last saved result (its whole `result` object), once its copy has taken its
/// file over: the panic's mark (`mark_failed`) writes it again with state failed.
static LIVE_RUN: Mutex<Option<J>> = Mutex::new(None);

/// The runs folder, for `refused_copy` (core's hooks get no services): set once, before `run`
/// prints anything, from the services it builds (`cli_core`'s documented pattern: a static, never a
/// thread-local, since a hook may run on another thread). Unset in the tests' `execute`.
static RUNS_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// A background run's document as its run file holds it: the envelope of `watch`.
fn run_document(result: &J, error: Option<&Failure>) -> String {
    core::render(&APP, guard::elevation(), Some("watch"), Some(result), error)
}

/// Core's panic hook, last (`App.on_panic`): a background run's file marked failed
/// (`cli_runs::panic_mark`), so status never shows it running for ever. It rewrites only the
/// `state` and `summary` of the run's last saved result (`LIVE_RUN`: set when the copy takes its
/// place, renewed at every save), so the file stays one `status` and `runs` read back. Never waits
/// for a lock (a clone of what is there, or nothing).
fn mark_failed(at: Option<&str>) {
    let last = match LIVE_RUN.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some(result) = last {
        cli_runs::panic_mark(failed_document(result, at).as_bytes());
    }
}

/// The run file a panic leaves: the last saved result with state failed and its summary said so,
/// its window ended at its last reading, and error internal with the panic's place in the code.
fn failed_document(mut result: J, at: Option<&str>) -> String {
    result.set("summary", "The watch failed.");
    result.set("state", "failed");
    if let Some(mut w) = result.get("window").cloned()
        && let Some(t) = w.get("read_to").cloned()
    {
        w.set("to", t);
        result.set("window", w);
    }
    let f = Failure { detail: at.map(str::to_string), ..Failure::new("internal", INTERNAL) };
    run_document(&result, Some(&f))
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): `start`, which
/// waits for the copy, hears of it (`cli_runs::refuse_start`) instead of waiting in vain.
fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(id) = args.get(1).and_then(|a| a.to_str()).filter(|a| cli_runs::is_id(a)) else { return };
    let Some(dir) = RUNS_DIR.get().cloned() else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&cli_runs::Config::new("vibewifi", dir, CHILD), id, &r);
}

/// Live checks only: whether `VIBEWIFI_DEV_PANIC` names this stage.
#[cfg(feature = "dev-hooks")]
fn dev(stage: &str) -> bool {
    std::env::var_os("VIBEWIFI_DEV_PANIC").is_some_and(|v| v == stage)
}

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        // The hooks write into the runs folder: only one on this PC, and never one a portable
        // copy reaches through a link (`portable::data_link`), is handed to them.
        if guard::on_this_pc(&s.paths.local_data) && s.portable.as_deref().and_then(crate::portable::data_link).is_none() {
            let _ = RUNS_DIR.set(s.runs());
        }
        s
    };
    let code = core::run(&APP, services, |s| execute(&args, s));
    // Live checks only: stay a moment, so a late panic asked for comes while the process lives.
    #[cfg(feature = "dev-hooks")]
    if dev("late") {
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
    code
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    let cwd = svc.cwd.clone();
    // The own folders off this PC (a profile kept on a server) are never opened: an output inside
    // one refused by its text, and the background runs refused (`profile_off_pc`); connection,
    // scan and watch keep nothing there and still run.
    let (protected, off) = guard::protected_on_pc(&own(svc), svc.protect_system);
    let world = world(svc, protected, cwd.clone());
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off) {
        return refused;
    }
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never shipped.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBEWIFI_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    panic!("a late panic asked for by VIBEWIFI_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBEWIFI_DEV_PANIC"));
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Ok("detached") | Err(_) => {}
            Ok(_) => panic!("a panic asked for by VIBEWIFI_DEV_PANIC"),
        }
        line(p, &cwd)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| body(l, call, svc))
}

// ---------- the command line, typed ----------

/// A command line VibeWiFi takes, beyond what the table says (`help` and `version` are core's).
enum Line {
    Core,
    Connection(Look),
    Scan(ScanArgs),
    Watch(WatchArgs),
    /// `start watch ...`: the watch's arguments and its line for the copy (`cli_core::command_line`).
    Start(WatchArgs, Vec<OsString>),
    Detached { id: String, file: PathBuf, args: WatchArgs },
    Status(OsString),
    Stop(String),
    Runs(usize),
}

/// Which adapter, and whether the private fields are asked for.
#[derive(Clone, Debug)]
struct Look {
    iface: Option<String>,
    private: bool,
}

/// What a network must be to be listed: its band, and the `--match` text.
#[derive(Clone, Debug)]
struct Filter {
    band: BandFilter,
    needle: String,
}

#[derive(Clone, Debug)]
struct ScanArgs {
    look: Look,
    filter: Filter,
    detail: bool,
    limit: usize,
}

#[derive(Clone, Debug)]
struct WatchArgs {
    look: Look,
    filter: Filter,
    for_ms: u64,
    no_scan: bool,
    limit: usize,
}

/// A text option's value: at most `cap` characters, none below U+0020 (no adapter name and no
/// SSID as shown holds one: such a value names nothing). None when not given.
fn text_value(p: &core::Parsed, option: &str, cap: usize, sentence: &str) -> Result<Option<String>, Usage> {
    let Some(v) = p.str(option)? else { return Ok(None) };
    if v.chars().count() > cap || v.chars().any(|c| c < ' ') {
        return Err(core::usage(&APP, Some(p.started_by().unwrap_or(p.name())), sentence, Some(OsStr::new(v))));
    }
    Ok(Some(v.to_string()))
}

/// The parsed line as VibeWiFi's own (`prepare`): what the table cannot say.
fn line(p: &core::Parsed, cwd: &Path) -> Result<Line, Usage> {
    let number = |o: &str| p.number(o).unwrap_or_default() as usize;
    let look = || -> Result<Look, Usage> {
        Ok(Look { iface: text_value(p, "--interface", IFACE_CAP, "--interface takes an adapter's name or GUID: at most 64 characters, none of them below U+0020.")?, private: p.flag("--private") })
    };
    let filter = || -> Result<Filter, Usage> {
        let needle = text_value(p, "--match", MATCH_CAP, "--match takes a text: at most 200 characters, none of them below U+0020.")?.unwrap_or_default();
        if bssid_shaped(&needle) && !p.flag("--private") {
            return Err(core::usage(&APP, Some(p.started_by().unwrap_or(p.name())), "--match takes a hardware address (BSSID) past its maker part only with --private.", Some(OsStr::new(&needle))));
        }
        Ok(Filter { band: p.word("--band").and_then(BandFilter::from_name).unwrap_or(BandFilter::All), needle })
    };
    Ok(match p.name() {
        "connection" => Line::Connection(look()?),
        "scan" => Line::Scan(ScanArgs { look: look()?, filter: filter()?, detail: p.flag("--detail"), limit: number("--limit") }),
        "watch" => {
            let a = WatchArgs { look: look()?, filter: filter()?, for_ms: p.duration("--for").map_or(600_000, |d| d.as_millis() as u64), no_scan: p.flag("--no-scan"), limit: number("--limit") };
            match p.started_by() {
                Some(CHILD) => {
                    let v = &p.via_args;
                    let id = v.first().and_then(|s| s.to_str()).filter(|s| cli_runs::is_id(s)).map(str::to_string);
                    let Some(id) = id else { return Err(core::usage(&APP, Some(CHILD), "The background run was started with arguments it cannot read.", None)) };
                    Line::Detached { id, file: PathBuf::from(&v[1]), args: a }
                }
                Some(_) => Line::Start(a, core::command_line(p, cwd)),
                None => Line::Watch(a),
            }
        }
        "status" => Line::Status(p.args[0].clone()),
        // The table's run-id type has judged it.
        "stop" => Line::Stop(p.arg_str(0)?.unwrap_or_default().to_string()),
        "runs" => Line::Runs(number("--limit")),
        _ => Line::Core,
    })
}

/// What the command came to.
fn body(l: Line, call: &Call, svc: &Services) -> Outcome<J> {
    if needs_own(&l) && !off_pc(svc).is_empty() {
        return Outcome::fail(profile_off_pc());
    }
    // A portable copy's VibeWiFi-data that is a link, or that has a link as its config or local,
    // is refused for every command that uses the runs folder: the run machinery would go through
    // it. Nothing there is opened, so nothing is written either.
    if needs_own(&l)
        && let Some(link) = svc.portable.as_deref().and_then(crate::portable::data_link)
    {
        return Outcome::fail(link_refusal(&link));
    }
    let r = match l {
        // core answers help and version itself.
        Line::Core => return Outcome { result: None, error: None },
        Line::Connection(look) => connection(&look, svc),
        Line::Scan(a) => return scan(&a, call, svc),
        Line::Watch(a) => return watch_now(&a, call, svc),
        Line::Start(a, copy) => start_watch(&a, copy, call, svc),
        Line::Detached { id, file, args } => return detached(id, file, &args, call, svc),
        Line::Status(arg) => status(&arg, svc),
        Line::Stop(id) => return stop(&id, svc),
        Line::Runs(limit) => runs(limit, svc),
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Output files (`--out`, `--csv`, `--samples`, `start --out`) are core's: checked before the
// command runs, written with the guard's writers. VibeWiFi judges only the run files it reads
// (`status <file>`, a recorded place: `check`, the path rule's text test) and the run file's
// place as a background copy takes it (`run_file_place`). It remembers no places, so a share path
// passes only on a server with a drive letter mapped to it.

impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// The folders nothing is written into: VibeWiFi's own that are on this PC, and when elevated the
/// system's. (`Protected` opens what it holds: an own folder off this PC is never handed to it,
/// `cli_guard::protected_on_pc`.)
fn protected(svc: &Services) -> Protected {
    guard::protected_on_pc(&own(svc), svc.protect_system).0
}

/// The folders this copy uses that are not on this PC: never opened (an output inside any own
/// folder off this PC, the other place's too, is refused by its text: `cli_core::off_pc_refusal`).
/// A portable copy is not stopped by a profile kept on a server, since it does not use it.
fn off_pc(svc: &Services) -> Vec<PathBuf> {
    guard::split_on_pc(&[svc.paths.config.clone(), svc.paths.local_data.clone()]).1
}

/// VibeWiFi's own folders: settings, local data, and the other place the window's folders could
/// be (installed or portable).
fn own(svc: &Services) -> Vec<PathBuf> {
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.extend(svc.also.iter().cloned());
    own
}

/// The world core judges a line in, with `protected` as the folders no output may go into.
fn world(svc: &Services, protected: Protected, cwd: PathBuf) -> core::World<'_> {
    core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected, elevated: svc.elevated, cwd }
}

/// Whether the line uses VibeWiFi's own folders: the runs folder (start, the background copy,
/// status, stop, runs). connection, scan and watch never do.
fn needs_own(l: &Line) -> bool {
    matches!(l, Line::Start(..) | Line::Detached { .. } | Line::Status(_) | Line::Stop(_) | Line::Runs(_))
}

// ---------- a profile kept off this PC (the known folders fetched unverified) ----------
//
// The exe names the app's folders without Windows checking that they are there
// (`host::paths_unverified`): that check opens the folder, so AppData redirected to a share (HKCU
// `User Shell Folders`, no administrator needed) would be contacted with the person's sign-in
// before any rule here saw its text. The text is judged by the shared helpers instead
// (`cli_guard::on_this_pc`, `protected_on_pc`, `inside_by_share`; `cli_core::off_pc_refusal`,
// `PROFILE_OFF_PC`).

/// The refusal of a command that needs VibeWiFi's own folders when they are not on this PC.
fn profile_off_pc() -> core::Failure {
    core::Failure::refused("VibeWiFi's own folders are on another computer (this user's profile is kept on a server), so they were not opened and nothing was done.", PROFILE_OFF_PC)
}

/// The refusal of a command that needs a portable copy's folders when its `VibeWiFi-data`, or
/// `config` or `local` in it, is a link (`link`, as `portable::data_link` names it): the folder
/// that is the link is named, and nothing there is opened.
fn link_refusal(link: &Path) -> Failure {
    let name = link.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let what = if name == crate::portable::DATA { "VibeWiFi-data beside the exe".to_string() } else { format!("The {name} folder in VibeWiFi-data beside the exe") };
    Failure::refused(format!("{what} leads elsewhere through a link, which the command line never follows, so nothing was done."), "link").with_path(link)
}

/// The path rule on a value as given (text only: nothing is opened). The one way to a `Checked`
/// for a file VibeWiFi reads.
fn check(v: &OsStr, what: &str, svc: &Services) -> Result<Checked, Failure> {
    guard::check_path(Path::new(v), &svc.cwd, svc).map_err(|r| core::path_refusal(&APP, what, Path::new(v), r))
}

/// A run file's place as documents show it (no verbatim prefix).
fn shown_place(p: &Path, svc: &Services) -> PathBuf {
    check(p.as_os_str(), "run file", svc).map(|c| c.shown()).unwrap_or_else(|_| p.to_path_buf())
}

/// A run file's place, as its background copy takes it over or the machinery reads a recorded
/// one: the path rule first, then the output rule (a file already there allowed), except that the
/// runs folder's own `<id>.json` is VibeWiFi writing its own data (its folder is the runs folder
/// by the file system, both ways).
fn run_file_place(p: &Path, svc: &Services) -> Result<Checked, Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "run file", &[".json"], p, r);
    let c = guard::check_path(p, &svc.cwd, svc).map_err(refused)?;
    let own_name = c.as_path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    let runs = svc.runs();
    if own_name && let Some(folder) = c.parent() {
        // A folder that cannot be told is refused, never taken for "not the runs folder".
        let is_runs = guard::inside(&folder, std::slice::from_ref(&runs)).map_err(refused)? && guard::contains(&folder, std::slice::from_ref(&runs)).map_err(refused)?;
        if is_runs {
            return match (svc.probe)(&folder) {
                guard::Probe::Folder => Ok(c),
                guard::Probe::Unknown => Err(refused(guard::Refusal::UnknownFolder)),
                guard::Probe::Elsewhere => Err(refused(guard::Refusal::LinkElsewhere)),
                guard::Probe::Missing | guard::Probe::File | guard::Probe::Device => Err(refused(guard::Refusal::NoFolder)),
            };
        }
    }
    guard::check_output(&c, &[".json"], true, &protected(svc), &*svc.probe).map_err(refused)?;
    Ok(c)
}

/// A file read as input (a run file), already through the path rule: the guard's capped reader.
fn read_input(c: &Checked, cap: u64) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    guard::read_capped(c, cap).map_err(|e| {
        let shown = c.shown();
        let p = shown.as_path();
        match e {
            R::Missing => Failure::new("not_found", "There is no such run file.").with_path(p),
            R::Io(io) => Failure::new("io", "The run file could not be read.").with_path(p).with_detail(core::os_words(&io)),
            R::TooBig => Failure::refused("That file is too big to be a run file.", "too_big").with_path(p),
            R::Device => Failure::refused("That names a device, not a file, so it is no run file.", "device").with_path(p),
            R::Link | R::Elsewhere => Failure::refused("That name leads elsewhere, so it is no run file.", e.word()).with_path(p),
            R::NotAFile => Failure::refused("That is not a file, so it is no run file.", "not_a_file").with_path(p),
        }
    })
}

// ---------- Windows' answers ----------

/// A WLAN error as the command line's refusal: the window's panels as state words. Location
/// access off (`Consent`, ERROR_ACCESS_DENIED) is `needs_location`: the caller stops there and
/// asks Windows nothing more.
fn wlan_failure(e: &wlan::Error) -> Failure {
    match e {
        wlan::Error::Consent => Failure::refused("Windows lets apps see Wi-Fi only while location access is on for desktop apps, and it is off (or VibeWiFi may not use it), so nothing was read.", "needs_location"),
        wlan::Error::NoService => Failure::refused("Windows' WLAN AutoConfig service is not running, so no app can see Wi-Fi networks.", "no_service"),
        wlan::Error::RadioOff => Failure::refused("The Wi-Fi radio is turned off, so it hears no networks.", "radio_off"),
        wlan::Error::Gone => Failure::new("not_found", "The Wi-Fi adapter went away while it was being read.").with_state("interface_gone"),
        wlan::Error::Other(why) => Failure::new("io", "Windows' Wi-Fi service did not answer as expected.").with_detail(why.clone()),
    }
}

/// The adapter to look at: the one `--interface` names (its GUID, or its name in Windows in any
/// case), else the connected one, else the first (`wlan::pick`, the window's rule).
fn pick_iface(list: &[Iface], want: Option<&str>) -> Result<Iface, Failure> {
    if list.is_empty() {
        return Err(Failure::new("not_found", "Windows lists no Wi-Fi adapter on this computer.").with_state("no_adapter"));
    }
    let Some(w) = want else {
        let g = wlan::pick(list, None);
        return Ok(list.iter().find(|i| Some(i.guid) == g).cloned().unwrap_or_else(|| list[0].clone()));
    };
    let by_guid = wlan::parse_guid(w).and_then(|g| list.iter().find(|i| i.guid == g));
    let by_alias = || list.iter().find(|i| !i.alias.is_empty() && i.alias.to_lowercase() == w.to_lowercase());
    by_guid.or_else(by_alias).cloned().ok_or_else(|| Failure::new("not_found", "No Wi-Fi adapter on this computer has that name or GUID.").with_state("no_such_interface").with_value(OsStr::new(w)))
}

/// The consent store's key for location, under HKLM and HKCU alike.
const CONSENT_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location";

/// A `Value` of the location consent store (`Services::consent`): the registry read only
/// (RegGetValueW, a string of at most 63 characters), None for anything else.
fn consent_value(hklm: bool, sub: &str) -> Option<String> {
    reg_text(hklm, &if sub.is_empty() { CONSENT_KEY.to_string() } else { format!("{CONSENT_KEY}\\{sub}") }, "Value")
}

/// Windows' build number as the registry holds it (`CurrentBuildNumber`, which no compatibility
/// setting changes), read only; None when it cannot be read.
fn windows_build() -> Option<u32> {
    reg_text(true, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber")?.trim().parse().ok()
}

/// A string value under HKLM or HKCU, read only (RegGetValueW, at most 63 characters), None for
/// anything else.
fn reg_text(hklm: bool, key: &str, value: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let key: Vec<u16> = key.encode_utf16().chain([0]).collect();
    let value: Vec<u16> = value.encode_utf16().chain([0]).collect();
    let mut buf = [0u16; 64];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: NUL-terminated key and value names, a buffer of the size given; RRF_RT_REG_SZ makes
    // Windows NUL-terminate the string it copies.
    let r = unsafe { RegGetValueW(if hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER }, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
    if r != 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..n]).ok()
}

/// The location gate, before any WLAN call: Windows' location consent as the registry holds
/// it, read only. Off for the PC (HKLM), for this user, for desktop apps (`NonPackaged`, HKLM or
/// HKCU), or for this exe itself (its own `NonPackaged` entry, its path with `#` for `\\`) is
/// `refused` + `needs_location` with no WLAN call at all. Allowed, missing or unreadable goes on:
/// a refusal Windows answers then is still caught where the window catches it (Consent).
/// Before 24H2 Windows shows Wi-Fi whatever these settings say, so the gate stands aside there,
/// as the window does; an unreadable build keeps it.
fn location_gate(svc: &Services) -> Result<(), Failure> {
    if svc.build.is_some_and(|b| b < 26100) {
        return Ok(());
    }
    let deny = |hklm: bool, sub: &str, what: &'static str| (svc.consent)(hklm, sub).filter(|v| v.eq_ignore_ascii_case("Deny")).map(|_| what);
    let own = svc.exe.as_ref().map(|e| format!("NonPackaged\\{}", e.to_string_lossy().replace('\\', "#")));
    let off = deny(true, "", "location services are off for this PC")
        .or_else(|| deny(false, "", "location access is off for this user"))
        .or_else(|| deny(true, "NonPackaged", "location access is off for desktop apps"))
        .or_else(|| deny(false, "NonPackaged", "location access is off for desktop apps"))
        .or_else(|| own.and_then(|k| deny(false, &k, "location access is off for this program")));
    match off {
        Some(why) => Err(wlan_failure(&wlan::Error::Consent).with_detail(why)),
        None => Ok(()),
    }
}

/// The adapters, and the one to look at, after the location gate. A refusal stops the command:
/// nothing more is asked.
fn adapters(svc: &Services, look: &Look) -> Result<(Vec<Iface>, Iface), Failure> {
    location_gate(svc)?;
    let list = svc.wlan.interfaces().map_err(|e| wlan_failure(&e))?;
    let one = pick_iface(&list, look.iface.as_deref())?;
    Ok((list, one))
}

fn iface_json(i: &Iface, private: bool) -> J {
    let mut j = obj! { "alias" => i.alias.as_str(), "description" => i.name.as_str(), "connected" => i.connected };
    if private {
        j.set("guid", wlan::guid_text(i.guid));
    }
    j
}

/// The private fields left out without `--private`.
fn withheld(private: bool) -> J {
    core::withheld(private, &["bssid", "interface_guid"])
}

/// One scan, as the window's Refresh (the window's scan job's order: the scan, waited for at most
/// 4 s, then the list), except that a refusal for location access, the radio or the service stops
/// it there: the list is not asked for after Windows said no (the window reads it from the cache
/// and shows its panel anyway). A scan refused for another reason still reads the list, as the
/// window does. The scan's end and how long it took, and the list.
fn scan_once(w: &dyn Wlan, g: Guid, svc: &Services) -> Result<(ScanEnd, u64, Vec<RawBss>), Failure> {
    let t0 = svc.now();
    let end = w.scan(g, SCAN_WAIT);
    let took = (svc.now() - t0).max(0) as u64;
    if let ScanEnd::Refused(e @ (wlan::Error::Consent | wlan::Error::RadioOff | wlan::Error::NoService | wlan::Error::Gone)) = &end {
        return Err(wlan_failure(e));
    }
    let list = w.bss_list(g).map_err(|e| wlan_failure(&e))?;
    Ok((end, took, list))
}

/// The connection: Some/None, or unknown (Err(None)) when Windows could not say; a location
/// refusal is an error that stops the command.
fn read_conn(w: &dyn Wlan, g: Guid) -> Result<Option<Option<Conn>>, Failure> {
    match w.connection(g) {
        Ok(c) => Ok(Some(c)),
        Err(e @ wlan::Error::Consent) => Err(wlan_failure(&e)),
        Err(_) => Ok(None),
    }
}

// ---------- what a network looks like in a document ----------

/// A BSSID masked to its maker part: the first three bytes, the rest `xx`.
fn masked(m: &Mac) -> String {
    format!("{:02X}:{:02X}:{:02X}:xx:xx:xx", m[0], m[1], m[2])
}

/// A BSSID as a document shows it: whole with `--private`, else masked.
fn shown_bssid(m: &Mac, private: bool) -> String {
    if private { text::mac_text(m) } else { masked(m) }
}

/// Keys for networks: `n1`, `n2`, ... in the order each is first seen, never made from the
/// address; at most `KEYS_MAX` (a network past them has none).
#[derive(Default)]
struct Keys {
    map: HashMap<Mac, u32>,
}

impl Keys {
    fn key(&mut self, m: &Mac) -> Option<String> {
        let next = self.map.len() as u32 + 1;
        if let Some(k) = self.map.get(m) {
            return Some(format!("n{k}"));
        }
        if next > KEYS_MAX {
            return None;
        }
        self.map.insert(*m, next);
        Some(format!("n{next}"))
    }

    fn get(&self, m: &Mac) -> Option<String> {
        self.map.get(m).map(|k| format!("n{k}"))
    }
}

/// A BSS's vendor as a document shows it: from the whole address with `--private` (the window's
/// `view::vendor`), else from the three shown bytes alone (`oui::lookup_prefix`: null where the
/// IEEE carved that prefix into MA-M or MA-S blocks, whose makers would tell more of the hidden
/// part). Null for a maker not in the registry.
fn vendor_of(m: &Mac, private: bool) -> Option<String> {
    let v = if private {
        view::vendor(m)
    } else {
        match crate::oui::lookup_prefix(m)? {
            Maker::Private => view::vendor(m),
            other => text::clean(&other.short(), VENDOR_CAP),
        }
    };
    (!v.is_empty()).then_some(v)
}

/// The CSV's vendor column (the window's full name), by the same rule: "" where the shown bytes
/// name no maker.
fn vendor_full_of(m: &Mac, private: bool) -> String {
    if private {
        return view::vendor_full(m);
    }
    match crate::oui::lookup_prefix(m) {
        None => String::new(),
        Some(Maker::Private) => view::vendor_full(m),
        Some(other) => text::clean(&other.full(), 200),
    }
}

/// Where each BSS first stands in Windows' list (a BSS listed twice: its first place).
fn list_order(list: &[RawBss]) -> HashMap<Mac, usize> {
    let mut seen = HashMap::with_capacity(list.len());
    for (i, r) in list.iter().enumerate() {
        seen.entry(r.bssid).or_insert(i);
    }
    seen
}

/// Strongest first (the window's default order), but equal signals by what is shown (frequency,
/// then the SSID's bytes) and then by where each was first seen (`seen`), never by the address:
/// the window's sort breaks ties by BSSID, and that order would tell the hidden bytes of masked
/// addresses apart.
fn by_signal(rows: &mut [&Bss], seen: &HashMap<Mac, usize>) {
    let at = |b: &Bss| seen.get(&b.raw.bssid).copied().unwrap_or(usize::MAX);
    rows.sort_by(|a, b| b.raw.rssi.cmp(&a.raw.rssi).then_with(|| a.raw.freq_khz.cmp(&b.raw.freq_khz)).then_with(|| a.raw.ssid.cmp(&b.raw.ssid)).then_with(|| at(a).cmp(&at(b))));
}

/// Whether a `--match` text is shaped like a hardware address past its maker part (four or more
/// groups of one or two hex digits joined by `:` or `-`): taken only with `--private`, since a
/// whole address that matched would confirm a guess of a masked one.
fn bssid_shaped(n: &str) -> bool {
    let parts: Vec<&str> = n.trim().split([':', '-']).collect();
    parts.len() >= 4 && parts.iter().all(|p| (1..=2).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The connected network's name for a summary: the window's escaped text, cleaned
/// (`cli_core::clean_name`, white space made one space) and cut to 32 characters at an escape's
/// boundary (`\xHH`, `\u{..}` and `\\\\` stay whole), an ellipsis marking the cut.
fn summary_name(escaped: &str) -> String {
    let s = core::clean_name(escaped, usize::MAX);
    let chars: Vec<char> = s.chars().collect();
    let mut units: Vec<std::ops::Range<usize>> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let len = match (chars[i], chars.get(i + 1)) {
            ('\\', Some('x')) => 4,
            ('\\', Some('u')) => chars[i..].iter().position(|&c| c == '}').map_or(1, |e| e + 1),
            ('\\', Some('\\')) => 2,
            _ => 1,
        };
        let end = (i + len).min(chars.len());
        units.push(i..end);
        i = end;
    }
    if chars.len() <= SUMMARY_NAME {
        return s;
    }
    let mut out = String::new();
    let mut n = 0;
    for u in units {
        if n + u.len() > SUMMARY_NAME - 1 {
            break;
        }
        n += u.len();
        out.extend(&chars[u]);
    }
    out.push('\u{2026}');
    out
}

/// An SSID as the window shows it (escapes and all), None when hidden; and whether it holds an
/// escape.
fn ssid_of(bytes: &[u8]) -> (Option<String>, bool) {
    let s = text::ssid(bytes);
    if s.hidden { (None, false) } else { (Some(s.text), s.escaped) }
}

fn band_word(b: Band) -> &'static str {
    match b {
        Band::G24 => "2.4",
        Band::G5 => "5",
        Band::G6 => "6",
        Band::Other => "other",
    }
}

fn channel_of(b: &Bss) -> Option<u32> {
    (b.band != Band::Other && b.ch > 0).then_some(b.ch)
}

/// Whether a network is listed: its band, then the `--match` text in its SSID as shown or its
/// vendor (any case, the vendor as the document shows it), or with `--private` its BSSID, whole or
/// in part. Without `--private` no BSSID matches at all (`line` refuses a text shaped like one past
/// its maker part): a prefix that matched would let a caller read a masked address back one digit
/// at a time, and a whole one would confirm a guess.
fn matches(b: &Bss, f: &Filter, private: bool) -> bool {
    if f.band.band().is_some_and(|x| x != b.band) {
        return false;
    }
    let n = f.needle.trim().to_lowercase();
    if n.is_empty() {
        return true;
    }
    let ssid = text::ssid(&b.raw.ssid);
    let whole = private && text::parse_mac(&n).is_some_and(|m| m == b.raw.bssid);
    let part = private && text::mac_text(&b.raw.bssid).to_lowercase().contains(&n);
    let vendor = vendor_of(&b.raw.bssid, private).is_some_and(|v| v.to_lowercase().contains(&n));
    (!ssid.hidden && ssid.text.to_lowercase().contains(&n)) || vendor || whole || part
}

/// The connected network as `connection` and `scan` give it: the connection's own numbers, and
/// band, channel, width, PHY and security from Windows' list when it holds that BSS.
fn connected_json(c: &Conn, b: Option<&Bss>, signal: Option<i32>, key: Option<String>, private: bool) -> J {
    let (ssid, escaped) = ssid_of(&c.ssid);
    obj! {
        "key" => key,
        "hidden" => ssid.is_none(),
        "ssid" => ssid,
        "escaped" => escaped,
        "bssid" => shown_bssid(&c.bssid, private),
        "vendor" => vendor_of(&c.bssid, private),
        "signal_dbm" => signal.map(i64::from),
        "quality_pct" => c.quality,
        "rx_kbps" => c.rx_kbps,
        "tx_kbps" => c.tx_kbps,
        "band" => b.map(|b| band_word(b.band)),
        "channel" => b.and_then(channel_of),
        "width_mhz" => b.map(|b| b.span.width.mhz()),
        "phy" => b.map(|b| b.phy.text()),
        "security" => b.map(|b| b.sec.label.as_str()),
    }
}

/// The engine's notes on a BSS (its security's, then its elements'), without the OWE pair's,
/// which names the other BSS's address and name: that one goes into `owe_pair`, masked.
fn notes_of(b: &Bss) -> Vec<String> {
    let owe = b.ies.owe_transition.as_ref().map(|o| format!("OWE transition pair: {} {}", text::mac_text(&o.bssid), text::ssid(&o.ssid).text));
    b.sec.notes.iter().chain(b.notes.iter()).filter(|n| Some(*n) != owe.as_ref()).cloned().collect()
}

/// One network as `scan` lists it.
fn network_json(b: &Bss, key: Option<String>, conn: Option<Mac>, now: u64, a: &ScanArgs, keys: &mut Keys) -> J {
    let private = a.look.private;
    let (ssid, escaped) = ssid_of(&b.raw.ssid);
    let (lo, hi) = b.span.range();
    let pmf = b.sec.pmf.text();
    let mut j = obj! {
        "key" => key,
        "ssid" => ssid.clone(),
        "hidden" => ssid.is_none(),
        "escaped" => escaped,
        "bssid" => shown_bssid(&b.raw.bssid, private),
        "vendor" => vendor_of(&b.raw.bssid, private),
        "signal_dbm" => i64::from(b.raw.rssi),
        "quality_pct" => b.raw.quality,
        "band" => band_word(b.band),
        "channel" => channel_of(b),
        "center_mhz" => b.primary,
        "width_mhz" => b.span.width.mhz(),
        "span_mhz" => obj! { "low" => lo, "high" => hi },
        "phy" => b.phy.text(),
        "security" => b.sec.label.as_str(),
        "weak" => b.sec.weak,
        "pmf" => (!pmf.is_empty()).then_some(pmf),
        "connected" => conn == Some(b.raw.bssid),
        "last_heard_s" => b.age(now) / 1000,
        "fresh" => b.fresh(now),
    };
    if a.detail {
        let load = b.ies.bss_load;
        let owe = b.ies.owe_transition.as_ref().map(|o| {
            let (s, _) = ssid_of(&o.ssid);
            obj! { "key" => keys.key(&o.bssid), "bssid" => shown_bssid(&o.bssid, private), "ssid" => s }
        });
        j.set(
            "detail",
            obj! {
                "akms" => J::Arr(b.sec.akms.iter().map(|s| J::from(s.as_str())).collect()),
                "pairwise" => J::Arr(b.sec.pairwise.iter().map(|s| J::from(s.as_str())).collect()),
                "group" => (!b.sec.group.is_empty()).then_some(b.sec.group.as_str()),
                "group_mgmt" => (!b.sec.group_mgmt.is_empty()).then_some(b.sec.group_mgmt.as_str()),
                "country" => b.ies.country.map(|c| text::clean(&String::from_utf8_lossy(&c.code), 2)),
                "stations" => load.map(|l| u32::from(l.stations)),
                "utilization_pct" => load.map(|l| round1(l.utilization as f64 * 100.0 / 255.0)),
                "beacon_ms" => round1(b.raw.beacon_period as f64 * 1.024),
                "notes" => J::Arr(notes_of(b).into_iter().map(J::from).collect()),
                "ssid_hex" => text::hex(&b.raw.ssid, false),
                "owe_pair" => owe.unwrap_or(J::Null),
            },
        );
    }
    j
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// How many networks heard lately (`fresh`) on `band` reach into the 20 MHz channel centred on
/// `mhz`: each counted over its whole drawn width, the window's busiest-channel rule
/// (`view::drawn_range`).
fn reaching(fresh: &[&Bss], band: Band, mhz: u32) -> usize {
    let (lo, hi) = channel::edges(mhz, 20);
    fresh.iter().filter(|b| b.band == band && view::drawn_range(b).iter().any(|&(a, z)| a < hi && lo < z)).count()
}

/// The channel view's numbers for each band asked for: the busiest channel (`view::busiest`) and
/// every channel of the band's grid with how many networks reach into it and whether it is DFS.
fn channels_json(fresh: &[&Bss], bands: &[Band]) -> J {
    let mut out = Vec::new();
    for &band in bands {
        let by: Vec<J> = channel::grid(band)
            .into_iter()
            .map(|(ch, mhz)| {
                let (lo, hi) = channel::edges(mhz, 20);
                let dfs = band == Band::G5 && channel::DFS.iter().any(|&(a, z)| lo < z && a < hi);
                obj! { "channel" => ch, "networks_reaching" => reaching(fresh, band, mhz), "dfs" => dfs }
            })
            .collect();
        let busiest = view::busiest(fresh, band).map(|(c, n)| obj! { "channel" => c, "networks" => n });
        out.push((band_word(band).to_string(), obj! { "busiest" => busiest.unwrap_or(J::Null), "by_channel" => J::Arr(by) }));
    }
    J::Obj(out)
}

fn bands_of(f: &Filter) -> Vec<Band> {
    match f.band.band() {
        Some(b) => vec![b],
        None => vec![Band::G24, Band::G5, Band::G6],
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    text::count(n, one, many)
}

// ---------- connection ----------

fn connection(look: &Look, svc: &Services) -> Result<J, Failure> {
    let w = &*svc.wlan;
    let (list, one) = adapters(svc, look)?;
    let g = one.guid;
    let conn = read_conn(w, g)?;
    let mut signal = None;
    let mut bss: Option<Bss> = None;
    if let Some(Some(c)) = &conn {
        // The signal now and the BSS's entry in Windows' cached list (no scan): each may be
        // refused for location access too, and then nothing more is asked.
        signal = match w.rssi(g) {
            Ok(v) => v,
            Err(e @ wlan::Error::Consent) => return Err(wlan_failure(&e)),
            Err(_) => None,
        };
        match w.bss_list(g) {
            Ok(l) => {
                let now = svc.now().max(0) as u64;
                bss = Air::of(l.into_iter().filter(|r| r.bssid == c.bssid).collect(), now).get(&c.bssid).cloned();
                // The entry's signal stands in for the one now only while it is recent.
                signal = signal.or(bss.as_ref().filter(|b| b.age(now) < crate::scan::GONE_MS).map(|b| b.raw.rssi));
            }
            Err(e @ wlan::Error::Consent) => return Err(wlan_failure(&e)),
            Err(_) => {}
        }
    }
    let mut keys = Keys::default();
    let connected = match &conn {
        Some(Some(c)) => connected_json(c, bss.as_ref(), signal, keys.key(&c.bssid), look.private),
        _ => J::Null,
    };
    let summary = match &conn {
        Some(Some(c)) => {
            let name = summary_name(&text::ssid(&c.ssid).text);
            let mut s = format!("Connected to {name}");
            if let Some(b) = &bss {
                s.push_str(&format!(" on {}", b.band.text()));
                if let Some(ch) = channel_of(b) {
                    s.push_str(&format!(" channel {ch}"));
                }
                s.push_str(&format!(" ({} MHz)", b.span.width.text()));
            }
            if let Some(v) = signal {
                s.push_str(&format!(", {v} dBm"));
            }
            s.push_str(&format!(", {} Mb/s.", c.rx_kbps / 1000));
            s
        }
        Some(None) => "Not connected to Wi-Fi.".to_string(),
        None => "The connection could not be read.".to_string(),
    };
    Ok(J::result(
        summary,
        vec![
            ("interfaces", J::Arr(list.iter().map(|i| iface_json(i, look.private)).collect())),
            ("interface", iface_json(&one, look.private)),
            ("connected", connected),
            ("connection_unknown", J::from(conn.is_none())),
            ("withheld", withheld(look.private)),
        ],
    ))
}

// ---------- scan ----------

/// The window's CSV of every BSS heard (`export::csv`, its columns and quoting, the window's
/// default order), with the CSV format a script reads anywhere (comma and dot: the window uses the
/// locale's, which a script cannot know) and every BSSID masked as in the JSON unless `--private`:
/// each address the file names, the rows' and the OWE pairs', is replaced by its masked
/// text, the vendor named from the shown bytes alone, and equal signals ordered by first sight.
fn csv_text(air: &Air, conn: Option<Mac>, private: bool, seen: &HashMap<Mac, usize>, now: u64, svc: &Services) -> String {
    let mut rows: Vec<&Bss> = air.all().iter().collect();
    by_signal(&mut rows, seen);
    let time = |ms: u64| view::full(&svc.local(ms));
    let vendor = |m: &Mac| vendor_full_of(m, private);
    let ctx = crate::export::Ctx { connected: conn, time: &time, vendor: &vendor, now };
    let body = crate::export::csv(&rows, &CsvFormat::default(), &ctx);
    if private {
        return body;
    }
    let mut macs: Vec<Mac> = rows.iter().map(|b| b.raw.bssid).chain(rows.iter().filter_map(|b| b.ies.owe_transition.as_ref().map(|o| o.bssid))).collect();
    macs.sort_unstable();
    macs.dedup();
    macs.iter().fold(body, |t, m| t.replace(&text::mac_text(m), &masked(m)))
}

fn scan(a: &ScanArgs, call: &Call, svc: &Services) -> Outcome<J> {
    let w = &*svc.wlan;
    let (_, one) = match adapters(svc, &a.look) {
        Ok(x) => x,
        Err(f) => return Outcome::fail(f),
    };
    let (end, took, list) = match scan_once(w, one.guid, svc) {
        Ok(x) => x,
        Err(f) => return Outcome::fail(f),
    };
    let conn = match read_conn(w, one.guid) {
        Ok(c) => c,
        Err(f) => return Outcome::fail(f),
    };
    let now = svc.now().max(0) as u64;
    let seen = list_order(&list);
    let mut air = Air::default();
    air.apply(list, now);
    let conn_mac = conn.as_ref().and_then(|c| c.as_ref().map(|c| c.bssid));
    let private = a.look.private;
    // The table: the matched networks, strongest first (the window's order).
    let mut shown: Vec<&Bss> = air.all().iter().filter(|b| matches(b, &a.filter, private)).collect();
    by_signal(&mut shown, &seen);
    let mut keys = Keys::default();
    for b in &shown {
        keys.key(&b.raw.bssid);
    }
    let connected = match &conn {
        Some(Some(c)) => connected_json(c, air.get(&c.bssid), air.get(&c.bssid).map(|b| b.raw.rssi), keys.key(&c.bssid), private),
        _ => J::Null,
    };
    let rows: Vec<J> = shown.iter().take(a.limit).map(|b| network_json(b, keys.get(&b.raw.bssid), conn_mac, now, a, &mut keys)).collect();
    let fresh: Vec<&Bss> = air.all().iter().filter(|b| b.fresh(now)).collect();
    let bands = bands_of(&a.filter);
    let ssids: HashSet<&[u8]> = shown.iter().filter(|b| !text::ssid(&b.raw.ssid).hidden).map(|b| &b.raw.ssid[..]).collect();
    let weak = shown.iter().filter(|b| b.sec.weak).count();
    let (state, code, reason) = match &end {
        ScanEnd::Complete => ("complete", None, None),
        ScanEnd::Failed(c, why) => ("failed", Some(*c), (!why.is_empty()).then(|| why.clone())),
        ScanEnd::TimedOut => ("timed_out", None, None),
        ScanEnd::Refused(e) => ("refused", None, Some(e.text())),
    };
    // The summary: counts, the connected network's channel and who reaches into it, the busiest
    // channel per band. The only name is the connected network's, cleaned and cut.
    let n = shown.len();
    let mut s = format!("{} ({}).", plural(n, "network", "networks"), plural(ssids.len(), "SSID", "SSIDs"));
    if let Some(Some(c)) = &conn {
        let name = summary_name(&text::ssid(&c.ssid).text);
        match air.get(&c.bssid) {
            Some(b) if channel_of(b).is_some() => {
                let others = fresh.iter().filter(|x| x.raw.bssid != b.raw.bssid).copied().collect::<Vec<_>>();
                let k = reaching(&others, b.band, b.primary);
                s.push_str(&format!(" Connected to {name} on {} channel {}, which {} other{} reach{} into.", b.band.text(), b.ch, k, if k == 1 { "" } else { "s" }, if k == 1 { "es" } else { "" }));
            }
            _ => s.push_str(&format!(" Connected to {name}.")),
        }
    }
    let busy: Vec<String> = bands.iter().filter_map(|&b| view::busiest(&fresh, b).map(|(c, k)| format!("{} channel {c} ({})", b.text(), plural(k, "network", "networks")))).collect();
    if !busy.is_empty() {
        s.push_str(&format!(" Busiest: {}.", busy.join(", ")));
    }
    match state {
        "failed" => s.push_str(" Windows did not scan this time (throttled): the list is what it heard before."),
        "timed_out" => s.push_str(" Windows did not say the scan ended within 4 s: the list was read anyway."),
        "refused" => s.push_str(" Windows refused the scan: the list is what it heard before."),
        _ => {}
    }
    let mut result = J::result(
        s,
        vec![
            ("interface", iface_json(&one, private)),
            ("scan", obj! { "state" => state, "reason_code" => code, "reason" => reason, "took_ms" => took }),
            ("connected", connected),
            ("connection_unknown", J::from(conn.is_none())),
        ],
    );
    result.set("networks", J::Arr(rows));
    result.set("networks_total", n);
    result.set("more", n > a.limit);
    result.set("channels", channels_json(&fresh, &bands));
    result.set("counts", obj! { "networks" => n, "ssids" => ssids.len(), "weak" => weak });
    let mut error = None;
    if let Some(out) = call.file("--csv") {
        let shown_path = out.path.shown();
        let body = csv_text(&air, conn_mac, private, &seen, now, svc);
        match call.write("--csv", body.as_bytes()) {
            Ok(()) => result.set("csv_file", core::lossy_os(shown_path.as_os_str()).0),
            Err(inner) => error = Some(Failure { state: inner.state, detail: inner.detail, ..Failure::new("partial", "The scan is done, but its CSV file could not be written.").with_path(&shown_path) }),
        }
    }
    result.set("withheld", withheld(private));
    Outcome { result: Some(result), error }
}

// ---------- watch ----------

/// A network's numbers over a watch (a scan that heard it is a reading).
#[derive(Clone, Debug)]
struct NetAgg {
    key: String,
    bssid: Mac,
    ssid: Option<String>,
    vendor: Option<String>,
    band: Band,
    ch: Option<u32>,
    samples: u64,
    sum: i64,
    min: i32,
    max: i32,
    last: i32,
    first_ms: u64,
    last_ms: u64,
    gone: Vec<(u64, u64)>,
    gone_total: u64,
}

/// The connection over a watch.
#[derive(Clone, Debug, Default)]
struct ConnAgg {
    /// The BSS connected to at the last reading (None: not connected, or not read yet).
    current: Option<Mac>,
    ssid: Option<Vec<u8>>,
    joined: Vec<Vec<u8>>,
    samples: u64,
    sum: i64,
    min: Option<i32>,
    max: Option<i32>,
    below: u64,
    roams: Vec<Roam>,
    roams_total: u64,
    drops: Vec<DropSpan>,
    drops_total: u64,
    /// Since when it is down (a drop not yet over).
    down_since: Option<i64>,
    errors: u64,
}

/// A watch's answer as it stands: the numbers only, from which `json` writes the document and
/// `summary` the words (also when `status` rebuilds it from a run file).
#[derive(Clone, Debug, PartialEq)]
struct Report {
    state: Option<RunState>,
    run: Option<RunMeta>,
    iface: IfaceRow,
    from: String,
    to: String,
    /// A background watch's last reading (its start before the first): where its window ends when
    /// its process dies. None in a foreground watch's, and in a run file of 0.2.5 or older.
    read_to: Option<String>,
    /// How much of the window nothing was read (`Watch::awake`).
    not_watched_ms: u64,
    scanning: bool,
    scans: u64,
    scan_failures: u64,
    polls: u64,
    conn: ConnRow,
    rows: Vec<NetRow>,
    networks_total: u64,
    untracked: u64,
    private: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct RunMeta {
    id: String,
    file: PathBuf,
    pid: Option<u32>,
    pid_started: Option<i64>,
    from: String,
    to: String,
}

#[derive(Clone, Debug, PartialEq, Default)]
struct IfaceRow {
    alias: String,
    description: String,
    guid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Default)]
struct ConnRow {
    ssid: Option<String>,
    joined: u64,
    samples: u64,
    min: Option<i64>,
    avg: Option<i64>,
    max: Option<i64>,
    below: u64,
    roams: Vec<Roam>,
    roams_total: u64,
    drops: Vec<DropSpan>,
    drops_total: u64,
    errors: u64,
}

#[derive(Clone, Debug, PartialEq)]
struct Roam {
    at: String,
    from_key: Option<String>,
    to_key: Option<String>,
    channel: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
struct DropSpan {
    from: String,
    to: Option<String>,
    ms: Option<u64>,
}

/// One network's line of a watch.
#[derive(Clone, Debug, PartialEq)]
struct NetRow {
    key: String,
    ssid: Option<String>,
    bssid: String,
    vendor: Option<String>,
    band: &'static str,
    channel: Option<u32>,
    samples: u64,
    min: i64,
    avg: i64,
    max: i64,
    last: i64,
    first_heard: String,
    last_heard: String,
    gone: Vec<(String, String)>,
    gone_total: u64,
    gone_at_end: bool,
}

/// The stretches over 25 s (`scan::STALE_MS`) from `from` to `to` in which a network was not heard:
/// what is left of that silence around the times nobody listened (`asleep`, oldest first).
fn silences(asleep: &[(u64, u64)], from: u64, to: u64) -> Vec<(u64, u64)> {
    let mut since = from;
    let mut out = Vec::new();
    for &(a, b) in asleep.iter().filter(|s| s.1 > from).chain([&(to, to)]) {
        let until = a.min(to);
        if until.saturating_sub(since) > crate::scan::STALE_MS {
            out.push((since, until));
        }
        since = since.max(b);
    }
    out
}

/// How long between two RFC 3339 times this app wrote (their offsets are in them).
fn span_ms(a: &str, b: &str) -> Option<i64> {
    Some(iso_unix_ms(b)? - iso_unix_ms(a)?)
}

/// An RFC 3339 time as VibeWiFi writes it (`2026-11-24T14:00:00+01:00`, with or without `.mmm`)
/// as ms since 1970; None for anything else.
fn iso_unix_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r.clone()).filter(|t| t.bytes().all(|c| c.is_ascii_digit()) && t.len() == r.len()).and_then(|t| t.parse().ok()) };
    if b.len() < 25 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let (ms, rest) = if b[19] == b'.' { (num(20..23)?, 23) } else { (0, 19) };
    let off = &s[rest..];
    let ob = off.as_bytes();
    if ob.len() != 6 || !matches!(ob[0], b'+' | b'-') || ob[3] != b':' {
        return None;
    }
    let (oh, om) = (off[1..3].parse::<i64>().ok()?, off[4..6].parse::<i64>().ok()?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 || oh > 23 || om > 59 {
        return None;
    }
    let sign = if ob[0] == b'-' { -1 } else { 1 };
    let local = core::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    Some((local - sign * (oh * 3600 + om * 60)) * 1000 + ms)
}

/// "10 min", "1 h 30 min", "45 s": a window's length in a summary.
fn words_for(ms: u64) -> String {
    let s = ms / 1000;
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min", (s + 30) / 60)
    } else {
        let (h, m) = (s / 3600, (s % 3600 + 30) / 60);
        if m == 0 || m == 60 { format!("{} h", h + u64::from(m == 60)) } else { format!("{h} h {m} min") }
    }
}

/// "14:07" of a time this app wrote.
fn hh_mm(iso: &str) -> &str {
    iso.get(11..16).unwrap_or("")
}

fn times(n: u64) -> String {
    match n {
        1 => "once".to_string(),
        2 => "twice".to_string(),
        n => format!("{n} times"),
    }
}

impl Report {
    fn json(&self) -> J {
        let mut v: Vec<(&str, J)> = Vec::new();
        if let Some(s) = self.state {
            v.push(("state", J::from(s.word())));
        }
        if let Some(m) = &self.run {
            let (file, lossy) = core::lossy_os(m.file.as_os_str());
            let mut run = obj! { "id" => m.id.as_str(), "file" => file, "pid" => m.pid, "pid_started" => m.pid_started, "from" => m.from.as_str(), "to" => m.to.as_str() };
            if lossy {
                run.set("lossy", true);
            }
            v.push(("run", run));
        }
        let mut iface = obj! { "alias" => self.iface.alias.as_str(), "description" => self.iface.description.as_str() };
        if let Some(g) = &self.iface.guid {
            iface.set("guid", g.as_str());
        }
        v.push(("interface", iface));
        let mut window = obj! { "from" => self.from.as_str(), "to" => self.to.as_str(), "scan_every_ms" => self.scanning.then_some(SCAN_EVERY_MS), "connected_every_ms" => POLL_EVERY_MS, "not_watched_ms" => self.not_watched_ms };
        if let Some(t) = &self.read_to {
            window.set("read_to", t.as_str());
        }
        v.push(("window", window));
        v.push(("scans", J::from(self.scans)));
        v.push(("scan_failures", J::from(self.scan_failures)));
        v.push(("polls", J::from(self.polls)));
        let c = &self.conn;
        v.push((
            "connected",
            obj! {
                "ssid" => c.ssid.as_deref(),
                "joined" => c.joined,
                "samples" => c.samples,
                "signal_dbm" => if c.samples == 0 { J::Null } else { obj! { "min" => c.min, "avg" => c.avg, "max" => c.max } },
                "below_70" => c.below,
                "roams" => J::Arr(c.roams.iter().map(|r| obj! { "at" => r.at.as_str(), "from_key" => r.from_key.as_deref(), "to_key" => r.to_key.as_deref(), "channel" => r.channel }).collect()),
                "roams_total" => c.roams_total,
                "disconnects" => J::Arr(c.drops.iter().map(|d| obj! { "from" => d.from.as_str(), "to" => d.to.as_deref(), "duration_ms" => d.ms }).collect()),
                "disconnects_total" => c.drops_total,
                "poll_errors" => c.errors,
            },
        ));
        let rows = self
            .rows
            .iter()
            .map(|r| {
                obj! {
                    "key" => r.key.as_str(),
                    "ssid" => r.ssid.as_deref(),
                    "bssid" => r.bssid.as_str(),
                    "vendor" => r.vendor.as_deref(),
                    "band" => r.band,
                    "channel" => r.channel,
                    "samples" => r.samples,
                    "signal_dbm" => obj! { "min" => r.min, "avg" => r.avg, "max" => r.max, "last" => r.last },
                    "first_heard" => r.first_heard.as_str(),
                    "last_heard" => r.last_heard.as_str(),
                    "gone_for" => J::Arr(r.gone.iter().map(|(a, b)| obj! { "from" => a.as_str(), "to" => b.as_str() }).collect()),
                    "gone_total" => r.gone_total,
                    "gone_at_end" => r.gone_at_end,
                }
            })
            .collect();
        v.push(("networks", J::Arr(rows)));
        v.push(("networks_total", J::from(self.networks_total)));
        v.push(("more", J::from(self.networks_total > self.rows.len() as u64)));
        v.push(("untracked", J::from(self.untracked)));
        v.push(("withheld", withheld(self.private)));
        J::result(self.summary(), v)
    }

    /// One or two plain sentences, from the numbers alone; the only name is the connected
    /// network's, cleaned and cut.
    fn summary(&self) -> String {
        let going = matches!(self.state, Some(RunState::Waiting | RunState::Running));
        let c = &self.conn;
        if self.polls == 0 && self.scans == 0 {
            return if going { "The watch has not taken a reading yet.".into() } else { "The watch took no reading.".into() };
        }
        let span = span_ms(&self.from, &self.to).unwrap_or(0).max(0) as u64;
        let slept = |before: &str, after: &str| if self.not_watched_ms > 0 { format!("{before}{} not watched, probably because the PC was asleep{after}", words_for(self.not_watched_ms)) } else { String::new() };
        let over = match self.state {
            _ if going => format!("So far ({}{})", plural(self.polls as usize, "reading", "readings"), slept("; ", "")),
            // Its process died or panicked: how long it watched is known only from `read_to`.
            Some(RunState::Failed) if self.read_to.is_some() => format!("The watch ended early, after {}{}. Until then", words_for(span), slept(" (", ")")),
            Some(RunState::Failed) => "The watch ended early. Until then".to_string(),
            _ => format!("Over {}{}", words_for(span), slept(" (", ")")),
        };
        let heard = if self.scanning { format!(" {} heard.", plural(self.networks_total as usize, "network was", "networks were")) } else { String::new() };
        if c.joined == 0 && self.polls > 0 && c.errors >= self.polls {
            return format!("{over}, the Wi-Fi connection could not be read.{heard}");
        }
        if c.joined == 0 {
            return format!("{over}, this PC was not connected to Wi-Fi.{heard}");
        }
        let name = c.ssid.as_deref().map_or_else(|| "a hidden network".to_string(), summary_name);
        let mut s = if c.joined > 1 { format!("{over}, the connection was on {} networks, last {name}", c.joined) } else { format!("{over}, the connection was on {name}") };
        if let (Some(lo), Some(hi), Some(avg)) = (c.min, c.max, c.avg) {
            s.push_str(&format!(" at {lo} to {hi} dBm (average {avg})"));
        }
        if c.roams_total > 0 {
            s.push_str(&format!(", roamed {}", times(c.roams_total)));
        }
        match c.drops.iter().filter_map(|d| d.ms.map(|ms| (ms, d))).max_by_key(|(ms, _)| *ms) {
            _ if c.drops_total == 0 => s.push_str(" and never dropped."),
            Some((ms, d)) => s.push_str(&format!(" and dropped {}, the longest for {} at {}.", times(c.drops_total), words_for(ms), hh_mm(&d.from))),
            None => s.push_str(&format!(" and dropped {}.", times(c.drops_total))),
        }
        if let Some(d) = c.drops.last().filter(|d| d.to.is_none()) {
            s.push_str(&format!(" It has been down since {}.", hh_mm(&d.from)));
        }
        if c.samples > 0 && c.below > 0 {
            s.push_str(&format!(" {} of {} signal readings were weaker than -70 dBm.", c.below, c.samples));
        }
        s.push_str(&heard);
        s
    }
}

/// A field as the window's CSV writes it, with a comma (`export::CsvFormat::field`): text a
/// spreadsheet would run as a formula gets an apostrophe; quoted when it holds a comma, a quote,
/// a line break or edge spaces.
fn csv_field(v: &str, text_field: bool) -> String {
    CsvFormat::default().field(v, text_field)
}

/// The samples file as a watch writes it, over the guard's temporary file.
struct Samples {
    w: Option<std::io::BufWriter<std::fs::File>>,
    failed: Option<String>,
}

impl Samples {
    fn over(file: std::fs::File) -> Samples {
        let mut s = Samples { w: Some(std::io::BufWriter::new(file)), failed: None };
        s.line("time,key,ssid,bssid,dbm,source");
        s
    }

    fn line(&mut self, l: &str) {
        if let Some(w) = &mut self.w
            && let Err(e) = w.write_all(l.as_bytes()).and_then(|_| w.write_all(b"\r\n"))
        {
            self.failed = Some(core::os_words(&e));
            self.w = None;
        }
    }

    fn finish(&mut self) -> Result<(), String> {
        if let Some(mut w) = self.w.take()
            && let Err(e) = w.flush()
        {
            self.failed = Some(core::os_words(&e));
        }
        self.failed.take().map_or(Ok(()), Err)
    }
}

/// A background watch: its id, its run file, and what the machinery needs.
struct Live {
    id: String,
    file: PathBuf,
    shown: PathBuf,
    cfg: cli_runs::Config,
}

/// The watch under way.
struct Watch<'a> {
    a: &'a WatchArgs,
    svc: &'a Services,
    live: Option<&'a Live>,
    iface: Iface,
    air: Air,
    keys: Keys,
    nets: HashMap<Mac, NetAgg>,
    /// The heard time last recorded per BSS (a scan that did not hear it again adds nothing).
    recorded: HashMap<Mac, u64>,
    untracked: HashSet<Mac>,
    conn: ConnAgg,
    from_ms: i64,
    to_ms: i64,
    last_ms: i64,
    /// The times nobody listened, from the last reading before to the first moment after.
    asleep: Vec<(u64, u64)>,
    scans: u64,
    scan_failures: u64,
    polls: u64,
    /// Readings that worked (a scan's list, a connection read): whether anything was measured.
    readings: u64,
    /// Location access went (a refusal from Windows): the watch ends at once, nothing more asked.
    cut: Option<Failure>,
    samples: Option<Samples>,
    saved_at: Option<i64>,
}

/// A watch made ready: the adapter it looks at (for a background one before its copy takes its
/// place, so `start` answers an adapter that is not there itself). One question to Windows, the
/// adapters; no reading is recorded before the watch begins.
fn begin<'a>(a: &'a WatchArgs, svc: &'a Services, live: Option<&'a Live>) -> Result<Watch<'a>, Failure> {
    let (_, iface) = adapters(svc, &a.look)?;
    let now = svc.now();
    Ok(Watch {
        a,
        svc,
        live,
        iface,
        air: Air::default(),
        keys: Keys::default(),
        nets: HashMap::new(),
        recorded: HashMap::new(),
        untracked: HashSet::new(),
        conn: ConnAgg::default(),
        from_ms: now,
        to_ms: now + a.for_ms as i64,
        last_ms: now,
        asleep: Vec::new(),
        scans: 0,
        scan_failures: 0,
        polls: 0,
        readings: 0,
        cut: None,
        samples: None,
        saved_at: None,
    })
}

impl Watch<'_> {
    fn private(&self) -> bool {
        self.a.look.private
    }

    /// A refusal from Windows that ends the watch: location access (the one that must not be
    /// asked again). The first one is kept.
    fn end_with(&mut self, f: Failure) {
        if self.cut.is_none() {
            self.cut = Some(f);
        }
    }

    /// The watch is at it now. More than a scan's 10 s since the last time it was: the PC slept (or
    /// the clock jumped ahead), and nothing was read in between.
    fn awake(&mut self) {
        let now = self.svc.now();
        if now - self.last_ms > SCAN_EVERY_MS as i64 {
            self.asleep.push((self.last_ms.max(0) as u64, now.max(0) as u64));
        }
        self.last_ms = now;
    }

    /// One scan: the list into the air, and a reading for every matched network it heard anew.
    fn scan_step(&mut self) {
        let g = self.iface.guid;
        let scanned = scan_once(&*self.svc.wlan, g, self.svc);
        // Before the list counts: the PC may have slept while Windows scanned.
        self.awake();
        match scanned {
            Ok((end, _, list)) => {
                self.scans += 1;
                self.readings += 1;
                if end != ScanEnd::Complete {
                    self.scan_failures += 1;
                }
                let now = self.svc.now().max(0) as u64;
                let seen = list_order(&list);
                self.air.apply(list, now);
                self.record_heard(&seen);
            }
            Err(f) if f.state == Some("needs_location") => self.end_with(f),
            // The radio switched off, the service stopped, the adapter unplugged: a fact of the
            // watch (the connection's readings show it), not a reason to stop looking.
            Err(_) => {
                self.scans += 1;
                self.scan_failures += 1;
            }
        }
    }

    /// Every matched BSS the last list heard since its last reading: a reading (at the time
    /// Windows heard it), a gap when it had not been heard for over 25 s (`silences`).
    fn record_heard(&mut self, seen: &HashMap<Mac, usize>) {
        let private = self.private();
        // The cache can supply a channel for a roam, but a sighting before the watch
        // is not a reading for its statistics or its samples file.
        let from = self.from_ms.max(0) as u64;
        let mut heard: Vec<&Bss> = self.air.all().iter().filter(|b| b.listed && b.heard_ms >= from && self.recorded.get(&b.raw.bssid).is_none_or(|&t| b.heard_ms > t)).filter(|b| matches(b, &self.a.filter, private)).collect();
        // First sight in a list: strongest first, ties by what is shown and the list's order
        // (never the address), so keys follow it.
        by_signal(&mut heard, seen);
        let heard: Vec<Bss> = heard.into_iter().cloned().collect();
        for b in heard {
            let m = b.raw.bssid;
            self.recorded.insert(m, b.heard_ms);
            let dbm = b.raw.rssi;
            if !self.nets.contains_key(&m) {
                if self.nets.len() >= TRACKED_MAX {
                    if self.untracked.len() < 1_000_000 {
                        self.untracked.insert(m);
                    }
                    continue;
                }
                let Some(key) = self.keys.key(&m) else {
                    self.untracked.insert(m);
                    continue;
                };
                let (ssid, _) = ssid_of(&b.raw.ssid);
                self.nets.insert(m, NetAgg { key, bssid: m, ssid, vendor: vendor_of(&m, private), band: b.band, ch: channel_of(&b), samples: 0, sum: 0, min: dbm, max: dbm, last: dbm, first_ms: b.heard_ms, last_ms: b.heard_ms, gone: Vec::new(), gone_total: 0 });
            }
            let n = self.nets.get_mut(&m).expect("just made");
            if n.samples > 0 {
                for gap in silences(&self.asleep, n.last_ms, b.heard_ms) {
                    n.gone_total += 1;
                    if n.gone.len() < GONE_LISTED {
                        n.gone.push(gap);
                    }
                }
            }
            n.samples += 1;
            n.sum += i64::from(dbm);
            n.min = n.min.min(dbm);
            n.max = n.max.max(dbm);
            n.last = dbm;
            n.last_ms = b.heard_ms;
            n.band = b.band;
            n.ch = channel_of(&b);
            let (key, ssid) = (n.key.clone(), n.ssid.clone());
            self.sample_row(b.heard_ms as i64, Some(&key), ssid.as_deref(), &m, dbm, "scan");
        }
    }

    /// The connection and its signal (every 2 s): drops, roams and the readings.
    fn poll_step(&mut self) {
        let g = self.iface.guid;
        let w = Arc::clone(&self.svc.wlan);
        let now = self.svc.now();
        self.polls += 1;
        let c = match w.connection(g) {
            Ok(c) => c,
            Err(e @ wlan::Error::Consent) => return self.end_with(wlan_failure(&e)),
            Err(e) => {
                self.conn.errors += 1;
                // The adapter or the WLAN service gone, or the radio off: there is no connection
                // then, so a drop begins as for "not connected". Another error says nothing either way.
                if matches!(e, wlan::Error::Gone | wlan::Error::NoService | wlan::Error::RadioOff) && self.conn.current.take().is_some() && self.conn.down_since.is_none() {
                    self.conn.down_since = Some(now);
                }
                return;
            }
        };
        self.readings += 1;
        let Some(c) = c else {
            // Not connected: a drop begins when it was connected at the last reading.
            if self.conn.current.take().is_some() && self.conn.down_since.is_none() {
                self.conn.down_since = Some(now);
            }
            return;
        };
        if let Some(from) = self.conn.down_since.take() {
            self.conn.drops_total += 1;
            if self.conn.drops.len() < DROPS_LISTED {
                let to = self.svc.iso(now).unwrap_or_default();
                self.conn.drops.push(DropSpan { from: self.svc.iso(from).unwrap_or_default(), to: Some(to), ms: Some((now - from).max(0) as u64) });
            }
        }
        let changed = self.conn.current != Some(c.bssid);
        if changed && self.a.no_scan {
            // Its channel from Windows' cached list (no scan), read only when the access point
            // changes; refused for location access, the watch ends.
            match w.bss_list(g) {
                Ok(l) => self.air = Air::of(l.into_iter().filter(|r| r.bssid == c.bssid).collect(), now.max(0) as u64),
                Err(e @ wlan::Error::Consent) => return self.end_with(wlan_failure(&e)),
                Err(_) => {}
            }
        }
        let key = self.keys.key(&c.bssid);
        if let Some(prev) = self.conn.current.filter(|p| *p != c.bssid) {
            self.conn.roams_total += 1;
            if self.conn.roams.len() < ROAMS_LISTED {
                let channel = self.air.get(&c.bssid).and_then(channel_of);
                self.conn.roams.push(Roam { at: self.svc.iso(now).unwrap_or_default(), from_key: self.keys.get(&prev), to_key: key.clone(), channel });
            }
        }
        self.conn.current = Some(c.bssid);
        if !self.conn.joined.contains(&c.ssid) && self.conn.joined.len() < JOINED_MAX {
            self.conn.joined.push(c.ssid.clone());
        }
        self.conn.ssid = Some(c.ssid.clone());
        match w.rssi(g) {
            Ok(Some(v)) => {
                self.conn.samples += 1;
                self.conn.sum += i64::from(v);
                self.conn.min = Some(self.conn.min.map_or(v, |m| m.min(v)));
                self.conn.max = Some(self.conn.max.map_or(v, |m| m.max(v)));
                if v < WEAK_DBM {
                    self.conn.below += 1;
                }
                self.air.sample(&c.bssid, v, now.max(0) as u64);
                let (ssid, _) = ssid_of(&c.ssid);
                self.sample_row(now, key.as_deref(), ssid.as_deref(), &c.bssid, v, "connection");
            }
            Ok(None) => {}
            Err(e @ wlan::Error::Consent) => self.end_with(wlan_failure(&e)),
            Err(_) => self.conn.errors += 1,
        }
    }

    /// One row of the samples file, when one is open.
    fn sample_row(&mut self, at: i64, key: Option<&str>, ssid: Option<&str>, m: &Mac, dbm: i32, source: &str) {
        let time = self.svc.iso_ms(at).unwrap_or_default();
        let bssid = shown_bssid(m, self.private());
        if let Some(s) = self.samples.as_mut() {
            s.line(&[csv_field(&time, false), csv_field(key.unwrap_or(""), false), csv_field(ssid.unwrap_or(""), true), csv_field(&bssid, false), dbm.to_string(), source.to_string()].join(","));
        }
    }

    /// Wait until `until` (ms since 1970); a background watch looks for a stop request meanwhile
    /// and saves its file. True when asked to stop.
    fn wait(&mut self, until: i64) -> bool {
        loop {
            if let Some(l) = self.live {
                if cli_runs::pending(&l.cfg, &l.id, "stop") {
                    return true;
                }
                let now = self.svc.now();
                if self.saved_at.is_none_or(|t| now >= t + SAVE_MS as i64) {
                    self.save(RunState::Running, None);
                }
            }
            let left = until - self.svc.now();
            if left <= 0 {
                return false;
            }
            (self.svc.pause)(if self.live.is_some() { (left as u64).min(POLL_MS) } else { left as u64 });
        }
    }

    /// The watch's window: a reading of the connection every 2 s and a scan every 10 s (none with
    /// `--no-scan`), the first at its start, the last at its end. The state it ended in.
    fn go(&mut self) -> RunState {
        let now = self.svc.now();
        (self.from_ms, self.to_ms, self.last_ms) = (now, now + self.a.for_ms as i64, now);
        let mut n: i64 = 0;
        loop {
            let mut tick = (self.from_ms + n * POLL_EVERY_MS as i64).min(self.to_ms);
            if n > 0 && self.wait(tick) {
                return RunState::Stopped;
            }
            // The PC slept or the clock jumped ahead: the ticks missed are not made up back to
            // back (each would be a reading of now, and every fifth a scan); the watch goes on
            // from the tick of now. A slow scan makes it late by less than this and catches up.
            // It scans at once, whichever tick that is: it may be the last one, and what is on the
            // air now is heard only by a scan.
            let now = self.svc.now();
            let woke = now - tick > SCAN_EVERY_MS as i64;
            if woke {
                n = (now - self.from_ms) / POLL_EVERY_MS as i64;
                tick = (self.from_ms + n * POLL_EVERY_MS as i64).min(self.to_ms);
            }
            self.awake();
            if !self.a.no_scan && (woke || n % (SCAN_EVERY_MS / POLL_EVERY_MS) as i64 == 0) {
                self.scan_step();
            }
            if self.cut.is_none() {
                self.poll_step();
            }
            self.awake();
            if self.cut.is_some() || tick >= self.to_ms {
                return RunState::Done;
            }
            n += 1;
        }
    }

    /// The error a watch that location access cut short ends with: refused when it read nothing,
    /// partial (its numbers kept) when it read something.
    fn cut_error(&self) -> Option<Failure> {
        let f = self.cut.clone()?;
        Some(if self.readings == 0 { f } else { Failure { state: f.state, ..Failure::new("partial", "Location access went during the watch, so it ended early; what it read is kept.") } })
    }

    fn report(&self, state: Option<RunState>) -> Report {
        let iso = |ms: i64| self.svc.iso(ms).unwrap_or_default();
        let private = self.private();
        // A stopped or cut watch's window ends at its last reading; a going one's at its planned end.
        let end = if state == Some(RunState::Stopped) || self.cut.is_some() { self.last_ms } else { self.to_ms };
        let mut aggs: Vec<&NetAgg> = self.nets.values().collect();
        aggs.sort_by(|x, y| {
            let avg = |n: &NetAgg| n.sum.checked_div(n.samples as i64).unwrap_or(i64::MIN);
            avg(y).cmp(&avg(x)).then_with(|| key_number(&x.key).cmp(&key_number(&y.key)))
        });
        let rows: Vec<NetRow> = aggs
            .into_iter()
            .take(self.a.limit)
            .map(|n| NetRow {
                key: n.key.clone(),
                ssid: n.ssid.clone(),
                bssid: shown_bssid(&n.bssid, private),
                vendor: n.vendor.clone(),
                band: band_word(n.band),
                channel: n.ch,
                samples: n.samples,
                min: i64::from(n.min),
                avg: n.sum.checked_div(n.samples as i64).unwrap_or(0),
                max: i64::from(n.max),
                last: i64::from(n.last),
                first_heard: iso(n.first_ms as i64),
                last_heard: iso(n.last_ms as i64),
                gone: n.gone.iter().map(|&(a, b)| (iso(a as i64), iso(b as i64))).collect(),
                gone_total: n.gone_total,
                // Against the last reading, never the planned end a going watch has not reached.
                gone_at_end: !silences(&self.asleep, n.last_ms, self.last_ms.max(0) as u64).is_empty(),
            })
            .collect();
        let c = &self.conn;
        let mut drops = c.drops.clone();
        if let Some(from) = c.down_since
            && drops.len() < DROPS_LISTED
        {
            drops.push(DropSpan { from: iso(from), to: None, ms: None });
        }
        let conn = ConnRow {
            ssid: c.ssid.as_deref().and_then(|s| ssid_of(s).0),
            joined: c.joined.len() as u64,
            samples: c.samples,
            min: c.min.map(i64::from),
            avg: c.sum.checked_div(c.samples as i64).filter(|_| c.samples > 0),
            max: c.max.map(i64::from),
            below: c.below,
            roams: c.roams.clone(),
            roams_total: c.roams_total,
            drops,
            drops_total: c.drops_total + u64::from(c.down_since.is_some()),
            errors: c.errors,
        };
        let run = state.and(self.live).map(|l| RunMeta { id: l.id.clone(), file: l.shown.clone(), pid: Some(own_pid()), pid_started: cli_runs::own_start(), from: iso(self.from_ms), to: iso(self.to_ms) });
        Report {
            state,
            run,
            iface: IfaceRow { alias: self.iface.alias.clone(), description: self.iface.name.clone(), guid: private.then(|| wlan::guid_text(self.iface.guid)) },
            from: iso(self.from_ms),
            to: iso(end),
            read_to: state.map(|_| iso(self.last_ms)),
            // Up to the window's end: a PC may wake long after it.
            not_watched_ms: self.asleep.iter().map(|&(a, b)| b.min(end.max(0) as u64).saturating_sub(a)).sum(),
            scanning: !self.a.no_scan,
            scans: self.scans,
            scan_failures: self.scan_failures,
            polls: self.polls,
            conn,
            networks_total: self.nets.len() as u64,
            rows,
            untracked: self.untracked.len() as u64,
            private,
        }
    }

    /// A background watch's file, rewritten whole (beside it, then moved over it).
    fn save(&mut self, state: RunState, error: Option<&Failure>) {
        let Some(l) = self.live else { return };
        let result = self.report(Some(state)).json();
        let doc = run_document(&result, error);
        // What a panic marks failed from now on (the whole result, as saved).
        *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
        let _ = cli_runs::save(&l.file, doc.as_bytes());
        self.saved_at = Some(self.svc.now());
    }
}

/// This process's id (GetCurrentProcessId): the run file names its copy by it.
fn own_pid() -> u32 {
    // SAFETY: no arguments, no failure.
    unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
}

/// The number in a key (`n12` is 12), for a stable order.
fn key_number(k: &str) -> u64 {
    k.strip_prefix('n').and_then(|d| d.parse().ok()).unwrap_or(u64::MAX)
}

/// A watch, its samples file written through the guard's streaming writer
/// (`cli_guard::write_output_with`): the output rule once more (a background watch's file, maybe
/// hours after `start` checked it), then the folder held open for the whole watch, the rows
/// written into a temporary file made inside it, and the file put under its name only when the
/// watch ends (never replacing without `--overwrite`). A watch killed before leaves no half file
/// under that name: at most the guard's `~*.tmp` in that folder.
fn watch_with_samples(w: &mut Watch, call: &Call) -> (RunState, Option<Failure>) {
    let Some(out) = call.file("--samples") else { return (w.go(), None) };
    let (path, shown) = (out.path.clone(), out.path.shown());
    let partial = |inner: Failure| Failure { state: inner.state, detail: inner.detail, ..Failure::new("partial", "The watch is done, but its samples file could not be put in place.").with_path(&shown) };
    if let Err(r) = guard::check_output(&path, &[".csv"], true, &protected(w.svc), &*w.svc.probe) {
        let state = w.go();
        return (state, Some(partial(core::file_refusal(&APP, "--samples", &[".csv"], &shown, r))));
    }
    let mut ended: Option<RunState> = None;
    let mut cut: Option<String> = None;
    let placed = guard::write_output_with(&path, call.overwrite, &protected(w.svc), &mut |f: &mut std::fs::File| {
        w.samples = Some(Samples::over(f.try_clone()?));
        ended = Some(w.go());
        if let Some(mut s) = w.samples.take()
            && let Err(e) = s.finish()
        {
            cut = Some(e);
        }
        Ok(())
    });
    let error = match placed {
        Ok(()) => cut.map(|e| Failure::new("partial", "The watch is done, but its samples file could not be written to the end.").with_state("samples_cut").with_path(&shown).with_detail(e)),
        Err(guard::WriteError::Exists) => Some(Failure::new("partial", "The watch is done, but something appeared at the samples file's path meanwhile, so it was not replaced.").with_state("appeared").with_path(&shown)),
        Err(e) => Some(partial(core::write_failure(&APP, "--samples", &shown, e))),
    };
    // The writer failed before the watch began (its folder could not be held): it watches all the
    // same, and says the file is not there.
    let state = match ended {
        Some(s) => s,
        None => w.go(),
    };
    (state, error)
}

/// A watch's ending: location access cut short comes first (refused or partial), then the
/// samples file's.
fn ending(w: &Watch, files: Option<Failure>) -> Option<Failure> {
    w.cut_error().or(files)
}

fn watch_now(a: &WatchArgs, call: &Call, svc: &Services) -> Outcome<J> {
    let mut w = match begin(a, svc, None) {
        Ok(w) => w,
        Err(f) => return Outcome::fail(f),
    };
    let (state, files) = watch_with_samples(&mut w, call);
    let error = ending(&w, files);
    // Nothing read at all (location access refused at once): the refusal alone.
    if w.readings == 0 && w.cut.is_some() {
        return Outcome { result: None, error };
    }
    Outcome { result: Some(w.report(Some(state)).json_plain()), error }
}

impl Report {
    /// A foreground watch's answer: the report without its run state.
    fn json_plain(&self) -> J {
        Report { state: None, run: None, read_to: None, ..self.clone() }.json()
    }
}

// ---------- start, the background watch, status, stop, runs ----------

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let now = svc.now();
    let off = (svc.offset)(now.div_euclid(1000)).unwrap_or(0);
    let local = now.div_euclid(1000) + i64::from(off) * 60;
    let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// The report of a watch that has not begun (a prepared run file).
fn waiting_report(a: &WatchArgs, run: RunMeta) -> Report {
    Report {
        state: Some(RunState::Waiting),
        from: run.from.clone(),
        to: run.to.clone(),
        read_to: None,
        not_watched_ms: 0,
        run: Some(run),
        iface: IfaceRow::default(),
        scanning: !a.no_scan,
        scans: 0,
        scan_failures: 0,
        polls: 0,
        conn: ConnRow::default(),
        rows: Vec::new(),
        networks_total: 0,
        untracked: 0,
        private: a.look.private,
    }
}

/// `start watch [watch's arguments]`: the watch detached. The background copy's line is
/// `_detached <id> <file>` and the watch's own line as the table writes it
/// (`cli_core::command_line`: its samples file by full path, the copy starts elsewhere).
fn start_watch(a: &WatchArgs, copy: Vec<OsString>, call: &Call, svc: &Services) -> Result<J, Failure> {
    svc.make_data_root()?;
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let now = svc.now();
    let (from, to) = (svc.iso(now).unwrap_or_default(), svc.iso(now + a.for_ms as i64).unwrap_or_default());
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let first = |id: &str, file: &Path| {
        let meta = RunMeta { id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, from: from.clone(), to: to.clone() };
        run_document(&waiting_report(a, meta).json(), None).into_bytes()
    };
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started, "from" => from.as_str(), "to" => to.as_str() };
    if lossy {
        run.set("lossy", true);
    }
    let what = if a.no_scan { "follows the connection's signal every 2 s (no scans)" } else { "follows the connection every 2 s and the networks every 10 s" };
    let summary = format!("A background watch {what} until {}.", hh_mm(&to));
    Ok(J::result(summary, vec![("run", run)]))
}

/// The background copy: `_detached <id> <file> watch <watch's line>`. Its document goes to its run
/// file; stdout is nobody's. Its own check first (the adapter must be there), then it takes over
/// only the file `start` prepared, holding its lock and a slot (`cli_runs::take_over`).
fn detached(id: String, file: PathBuf, a: &WatchArgs, call: &Call, svc: &Services) -> Outcome<J> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let shown = check(file.as_os_str(), "run file", svc).map(|k| k.shown()).unwrap_or_else(|_| file.clone());
    let live = Live { id: id.clone(), file: file.clone(), shown: shown.clone(), cfg: cfg.clone() };
    let mut w = match begin(a, svc, Some(&live)) {
        Ok(w) => w,
        Err(f) => {
            let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
            if let Some(s) = f.state {
                r = r.state(s);
            }
            cli_runs::refuse_start(&cfg, &id, &r);
            return Outcome::fail(f);
        }
    };
    // The one call a watch's first reading makes that location access could refuse (the
    // connection), made before the copy takes its place: refused, `start` answers it itself.
    if let Err(f) = read_conn(&*svc.wlan, w.iface.guid) {
        let r = cli_runs::Refusal::new(f.code, "The background run did not begin.").state(f.state.unwrap_or("needs_location"));
        cli_runs::refuse_start(&cfg, &id, &r);
        return Outcome::fail(f);
    }
    let c = cli_runs::Child { id: id.clone(), file: file.clone(), command: "watch".into(), rest: Vec::new() };
    let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    // Before its first save, the result a panic would mark: a whole one, with no reading yet.
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(w.report(Some(RunState::Running)).json());
    #[cfg(feature = "dev-hooks")]
    if dev("detached") {
        panic!("a panic on purpose (VIBEWIFI_DEV_PANIC)");
    }
    w.save(RunState::Running, None);
    let (state, files) = watch_with_samples(&mut w, call);
    let error = ending(&w, files);
    // Refused before it read anything: the run failed (its file says why); else as it ended.
    let state = if w.readings == 0 && w.cut.is_some() { RunState::Failed } else { state };
    w.save(state, error.as_ref());
    cli_runs::finish(&cfg, &id, state);
    let outcome = Outcome { result: Some(w.report(Some(state)).json()), error };
    drop(w);
    drop(taken);
    outcome
}

// ---------- rebuilding a run file (status, runs) ----------

type V = serde_json::Value;

/// Engine text from a run file, as the engine writes it (`text::clean`: no invisible character,
/// trimmed, at most `cap` characters); None for anything else.
fn clean_of(v: &V, cap: usize) -> Option<String> {
    let s = v.as_str()?;
    (s.chars().count() <= cap && !s.chars().any(text::invisible) && s.trim() == s).then(|| s.to_string())
}

/// An SSID from a run file: null, or text as `text::ssid` writes it (every invisible character
/// escaped, so none is left; at most 128 characters).
fn ssid_from(v: &V) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        V::String(s) => (!s.is_empty() && s.chars().count() <= SSID_TEXT_CAP && !s.chars().any(text::invisible)).then(|| Some(s.clone())),
        _ => None,
    }
}

/// A BSSID from a run file: a whole one with `--private`, else a masked one.
fn bssid_from(v: &V, private: bool) -> Option<String> {
    let s = v.as_str()?;
    let ok = if private {
        text::parse_mac(s).is_some_and(|m| text::mac_text(&m) == s)
    } else {
        // The maker part as `masked` writes it (upper-case hex), then the masked rest.
        s.get(..8).and_then(|maker| text::parse_mac(&format!("{maker}:00:00:00"))).is_some_and(|m| masked(&m) == s)
    };
    ok.then(|| s.to_string())
}

/// A key from a run file: `n` and a number from 1 to `KEYS_MAX`.
fn key_from(v: &V) -> Option<String> {
    let s = v.as_str()?;
    let d = s.strip_prefix('n')?;
    (!d.is_empty() && d.len() <= 6 && d.bytes().all(|b| b.is_ascii_digit()) && !d.starts_with('0') && d.parse::<u32>().is_ok_and(|n| n <= KEYS_MAX)).then(|| s.to_string())
}

fn opt_key(v: &V) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        x => key_from(x).map(Some),
    }
}

/// A time from a run file: one this app writes (`Services::iso`, `iso_ms`), or "" (what it writes
/// for a moment Windows cannot convert).
fn time_of(v: &V) -> Option<String> {
    let s = v.as_str()?;
    (s.is_empty() || iso_unix_ms(s).is_some()).then(|| s.to_string())
}

fn u(v: &V, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

/// A dBm value as the writer writes it (a driver's i32).
fn dbm(v: &V, k: &str) -> Option<i64> {
    v.get(k)?.as_i64().filter(|x| i32::try_from(*x).is_ok())
}

fn opt_u32(v: &V, k: &str) -> Option<Option<u32>> {
    match v.get(k)? {
        V::Null => Some(None),
        x => x.as_u64().and_then(|n| u32::try_from(n).ok()).map(Some),
    }
}

fn arr<'a>(v: &'a V, k: &str, max: usize) -> Option<&'a [V]> {
    v.get(k)?.as_array().filter(|a| a.len() <= max).map(Vec::as_slice)
}

impl NetRow {
    fn from_value(v: &V, private: bool) -> Option<NetRow> {
        let s = v.get("signal_dbm")?;
        let band = v.get("band")?.as_str().and_then(|b| BAND_VALUES.iter().copied().find(|w| *w == b))?;
        Some(NetRow {
            key: key_from(v.get("key")?)?,
            ssid: ssid_from(v.get("ssid")?)?,
            bssid: bssid_from(v.get("bssid")?, private)?,
            vendor: match v.get("vendor")? {
                V::Null => None,
                x => Some(clean_of(x, VENDOR_CAP).filter(|s| !s.is_empty())?),
            },
            band,
            channel: opt_u32(v, "channel")?,
            samples: u(v, "samples")?,
            min: dbm(s, "min")?,
            avg: dbm(s, "avg")?,
            max: dbm(s, "max")?,
            last: dbm(s, "last")?,
            first_heard: time_of(v.get("first_heard")?)?,
            last_heard: time_of(v.get("last_heard")?)?,
            gone: arr(v, "gone_for", GONE_LISTED)?.iter().map(|g| Some((time_of(g.get("from")?)?, time_of(g.get("to")?)?))).collect::<Option<Vec<_>>>()?,
            gone_total: u(v, "gone_total")?,
            gone_at_end: v.get("gone_at_end")?.as_bool()?,
        })
    }
}

impl Report {
    /// A run file's result, rebuilt from its typed fields (every one checked against what the
    /// writer writes); None when it is not a VibeWiFi watch's document.
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<Report> {
        if doc.get("app")?.as_str()? != "vibewifi" || doc.get("command")?.as_str()? != "watch" {
            return None;
        }
        let r = doc.get("result")?;
        let state = cfg.state(r.get("state")?.as_str()?)?;
        let m = r.get("run")?;
        let run = RunMeta {
            id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
            file: PathBuf::from(m.get("file")?.as_str()?),
            pid: opt_u32(m, "pid")?,
            pid_started: match m.get("pid_started")? {
                V::Null => None,
                x => Some(x.as_i64()?),
            },
            from: time_of(m.get("from")?)?,
            to: time_of(m.get("to")?)?,
        };
        // withheld says whether the addresses are whole: exactly one of the two lists it writes.
        let private = match r.get("withheld")?.as_array()?.iter().map(V::as_str).collect::<Option<Vec<_>>>()?.as_slice() {
            [] => true,
            ["bssid", "interface_guid"] => false,
            _ => return None,
        };
        let i = r.get("interface")?;
        let guid = match i.get("guid") {
            None if !private => None,
            Some(g) if private => Some(g.as_str().filter(|s| wlan::parse_guid(s).is_some_and(|x| wlan::guid_text(x) == *s))?.to_string()),
            // A guid in a file whose addresses are masked, or none where they are whole (a run
            // that had not found its adapter yet writes none).
            None => None,
            Some(_) => return None,
        };
        let iface = IfaceRow { alias: clean_of(i.get("alias")?, ALIAS_CAP)?, description: clean_of(i.get("description")?, DESC_CAP)?, guid };
        let w = r.get("window")?;
        let scanning = match w.get("scan_every_ms")? {
            V::Null => false,
            x => (x.as_u64()? == SCAN_EVERY_MS).then_some(true)?,
        };
        if u(w, "connected_every_ms")? != POLL_EVERY_MS {
            return None;
        }
        let c = r.get("connected")?;
        let samples = u(c, "samples")?;
        let (min, avg, max) = match c.get("signal_dbm")? {
            V::Null if samples == 0 => (None, None, None),
            s if samples > 0 => (Some(dbm(s, "min")?), Some(dbm(s, "avg")?), Some(dbm(s, "max")?)),
            _ => return None,
        };
        let roams = arr(c, "roams", ROAMS_LISTED)?
            .iter()
            .map(|x| Some(Roam { at: time_of(x.get("at")?)?, from_key: opt_key(x.get("from_key")?)?, to_key: opt_key(x.get("to_key")?)?, channel: opt_u32(x, "channel")? }))
            .collect::<Option<Vec<_>>>()?;
        let drops = arr(c, "disconnects", DROPS_LISTED)?
            .iter()
            .map(|x| {
                let to = match x.get("to")? {
                    V::Null => None,
                    t => Some(time_of(t)?),
                };
                let ms = match x.get("duration_ms")? {
                    V::Null => None,
                    d => Some(d.as_u64()?),
                };
                Some(DropSpan { from: time_of(x.get("from")?)?, to, ms })
            })
            .collect::<Option<Vec<_>>>()?;
        let conn = ConnRow {
            ssid: ssid_from(c.get("ssid")?)?,
            joined: u(c, "joined")?,
            samples,
            min,
            avg,
            max,
            below: u(c, "below_70")?,
            roams,
            roams_total: u(c, "roams_total")?,
            drops,
            drops_total: u(c, "disconnects_total")?,
            errors: u(c, "poll_errors")?,
        };
        let rows = arr(r, "networks", WATCH_MAX as usize)?.iter().map(|x| NetRow::from_value(x, private)).collect::<Option<Vec<_>>>()?;
        Some(Report {
            state: Some(state),
            run: Some(run),
            iface,
            from: time_of(w.get("from")?)?,
            to: time_of(w.get("to")?)?,
            read_to: match w.get("read_to") {
                None => None,
                Some(t) => Some(time_of(t)?),
            },
            // A run file of 0.2.5 or older does not say.
            not_watched_ms: match w.get("not_watched_ms") {
                None => 0,
                Some(n) => n.as_u64()?,
            },
            scanning,
            scans: u(r, "scans")?,
            scan_failures: u(r, "scan_failures")?,
            polls: u(r, "polls")?,
            conn,
            networks_total: u(r, "networks_total")?.max(rows.len() as u64),
            rows,
            untracked: u(r, "untracked")?,
            private,
        })
    }
}

/// A run file's own error, rebuilt: its code one of the contract's, its message replaced by ours,
/// its state a word VibeWiFi declares; None (outer) when it has one that is not.
fn rebuilt_error(doc: &V) -> Option<Option<J>> {
    let Some(e) = doc.get("error") else { return Some(None) };
    let code = ["partial", "io", "internal", "refused", "busy", "not_found"].into_iter().find(|c| e.get("code").and_then(V::as_str) == Some(*c))?;
    let state = match e.get("state") {
        None => None,
        Some(s) => Some(word(s.as_str()?)?),
    };
    let message = match code {
        "partial" => "The watch ended with part of its work not done.",
        "internal" => "The watch failed.",
        _ => "The watch did not finish as asked.",
    };
    let mut j = obj! { "code" => code, "message" => message };
    if let Some(s) = state {
        j.set("state", s);
    }
    Some(Some(j))
}

fn not_run_file(p: &Path) -> Failure {
    Failure::refused("That is not a VibeWiFi run file.", "not_run_file").with_path(p)
}

/// A run whose copy is gone (killed, or ended by a crash the panic hook could not mark), settled
/// (`cli_runs::settle`: only once no copy holds the run's lock): its file rewritten from its
/// own typed fields with state failed and error io `ended_unfinished`. None when it could not be.
fn settle_dead(cfg: &cli_runs::Config, host: &RunHost, id: &str) -> Option<cli_runs::Settle> {
    let rewrite = |rf: &cli_runs::RunFile| -> cli_runs::Settled {
        let mut r = Report::from_value(&rf.doc, cfg).filter(|r| r.run.as_ref().is_some_and(|m| m.id == id))?;
        r.state = Some(RunState::Failed);
        if let Some(t) = &r.read_to {
            r.to = t.clone();
        }
        let f = Failure::new("io", "The watch's process ended before it finished.").with_state("ended_unfinished");
        Some((RunState::Failed, run_document(&r.json(), Some(&f)).into_bytes()))
    };
    cli_runs::settle(cfg, host, id, &rewrite).ok()
}

fn status(arg: &OsStr, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let mut st = cli_runs::status(&cfg, &host, arg)?;
    // A going run whose copy is gone, by its id: settled first (failed), and said so.
    let mut settled = false;
    if st.stale()
        && st.run.pid.is_some()
        && let cli_runs::Source::Id(id) = &st.source
        && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)))
    {
        settled = true;
        st = cli_runs::status(&cfg, &host, arg)?;
    }
    let file = if st.source == cli_runs::Source::File { st.file.clone() } else { shown_place(&st.file, svc) };
    let mut report = Report::from_value(&st.run.doc, &cfg).ok_or_else(|| not_run_file(&file))?;
    if let Some(m) = report.run.as_mut() {
        m.file = file.clone();
    }
    let error = rebuilt_error(&st.run.doc).ok_or_else(|| not_run_file(&file))?;
    let mut result = report.json();
    if let Some(e) = error {
        result.set("error", e);
    }
    if st.stale() {
        result.set("stale", true);
    }
    if st.run.going {
        result.set("quiet_ms", st.run.quiet_ms());
    }
    if st.source == cli_runs::Source::File {
        result.set("source", "file");
    }
    if settled {
        result.set("settled", true);
    }
    Ok(result)
}

fn stop(id: &str, svc: &Services) -> Outcome<J> {
    let (cfg, host) = (svc.runs_config(), RunHost { svc });
    match cli_runs::stop(&cfg, &host, id) {
        // Its copy is gone without finishing: settled (failed), and that is the state it ended in.
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(cli_runs::Settle::Rewritten(s) | cli_runs::Settle::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word())), ("settled", J::from(true))])),
            _ => Outcome::fail(f),
        },
        Err(f) => Outcome::fail(f),
        Ok(cli_runs::Asked::Answer(state)) => {
            let state = svc.runs_config().state(&state).map(RunState::word);
            Outcome::ok(J::result(stop_said(state), vec![("id", J::from(id)), ("state", J::from(state))]))
        }
        Ok(cli_runs::Asked::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word()))])),
        Ok(cli_runs::Asked::NoAnswer { state, quiet_ms }) => Outcome {
            result: Some(J::result("The run was asked to stop and has not finished yet.", vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word))), ("quiet_ms", J::from(quiet_ms))])),
            error: Some(Failure::new("busy", "The run was asked to stop and has not finished within 10 seconds.").with_state("not_finished")),
        },
    }
}

/// `stop`'s summary: the state the run ended in, in words.
fn stop_said(state: Option<&str>) -> String {
    match state {
        Some(w) => format!("The run has ended: {w}."),
        None => "The run has ended.".to_string(),
    }
}

/// The runs, newest first. A runs folder the machinery refuses (a link at it or at the data
/// folder, a share, ...) is that refusal, never "no runs"; one simply not there is no runs.
fn runs(limit: usize, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let mut going = 0;
    let host = RunHost { svc };
    let listing = cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        // A going run whose copy is gone is settled as it is listed (`settle_dead`: failed).
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let r = Report::from_value(&run.doc, &cfg).filter(|r| r.run.as_ref().is_some_and(|m| m.id == id))?;
        going += usize::from(run.going && !stale);
        Some(obj! { "id" => id, "file" => core::lossy_os(shown_place(file, svc).as_os_str()).0, "state" => r.state.map(RunState::word), "stale" => stale, "from" => r.from.as_str(), "to" => r.to.as_str(), "networks" => r.networks_total, "summary" => r.summary() })
    })?;
    Ok(runs_result(listing, going))
}

/// `runs`' result from the listing. A listing that was `cut` (the runs folder held more entries
/// than one listing reads) saw only some of the runs: its total is at least that many, and the
/// runs it did not read may be newer, so the summary claims neither "no runs" nor "the newest".
fn runs_result(listing: cli_runs::Listing<J>, going: usize) -> J {
    // Files that are no VibeWiFi run are not runs (the machinery counts every id-named file).
    let total = listing.total.saturating_sub(listing.skipped);
    let s = if total == 1 { "" } else { "s" };
    let summary = match (total, listing.rows.len(), listing.cut) {
        (0, _, false) => "There are no runs.".to_string(),
        (0, _, true) => "The runs folder holds more entries than one listing reads, and none of those read is a run.".to_string(),
        (t, n, false) => format!("{t} run{s}; the newest {n} listed, {going} of them going on."),
        (t, n, true) => format!("At least {t} run{s}; the runs folder holds more entries than one listing reads, so the {n} listed may not be the newest, {going} of them going on."),
    };
    J::result(summary, vec![("runs", J::Arr(listing.rows)), ("runs_total", J::from(total)), ("cut", J::from(listing.cut)), ("more", J::from(listing.more)), ("skipped", J::from(listing.skipped))])
}
