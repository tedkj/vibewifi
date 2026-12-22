//! The window's brain. It lives on the UI thread: it starts a scan every 10 s (and on Refresh),
//! reads the connection's signal every 2 s, keeps the air (`scan::Air`), the prefs (in memory,
//! saved on the prefs thread), the plotted networks, the selection and the toasts, and hands the
//! window every word, row and path it shows. Everything that touches Windows' WLAN service,
//! the disk or the shell runs on a worker; its answer comes back as a `Msg` carrying the epoch
//! it belongs to (the interface looked at), and an answer for another epoch does nothing.

use crate::chart::{self, Shape};
use crate::check::{Dot, Fetched, Local, Release, Rows};
use crate::channel::Band;
use crate::export::{self, CsvFormat};
use crate::host::SettingsPage;
use crate::portable::Mode;
use crate::prefs::{Change, Store, write_atomic};
use crate::scan::{Air, Bss};
use crate::text::{self, Mac};
use crate::view::{self, BandFilter, LocalTime, SortKey};
use crate::wlan::{self, Conn, Error, Guid, Iface, RawBss, ScanEnd, Wlan};
use crate::{AppWindow, BssRow, ChanInfo, CheckDot, CheckRow, ChartLabel, DetailInfo, LegendItem, PLOT_MAX, Pair, PanelInfo, Prefs, SummaryInfo, Theme, ToastItem, ToastKind};
use slint::platform::Key;
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A scan every 10 s: Windows throttles scans, faster gains nothing.
pub const SCAN_MS: u64 = 10_000;
/// The connection's signal every 2 s.
pub const POLL_MS: u64 = 2_000;
/// After asking for a scan, the list is read on its end or after this long.
pub const SCAN_WAIT: Duration = Duration::from_secs(4);
/// From this window height the channel view sits above the table.
pub const SPLIT_HEIGHT: f32 = 900.0;

/// What the controller needs from the outside world; the tests hand it fakes.
pub struct Services {
    pub wlan: Arc<dyn Wlan>,
    /// Installed, or portable (settings beside the exe, or in memory on a stick that cannot be
    /// written).
    pub mode: Mode,
    /// Tests: no threads (workers run inline).
    pub manual: bool,
    /// Tests (manual only): while set, workers' jobs wait for `App::release`.
    pub hold: Rc<Cell<bool>>,
    pub copy: Box<dyn Fn(&str) -> bool>,
    /// A file shown selected in Explorer (a toast's "Show").
    pub reveal: Box<dyn Fn(&Path)>,
    /// A path to save the CSV to (the system's dialog), from a suggested file name.
    pub save_as: SaveAs,
    /// A Settings page (a shell call: run on a worker).
    pub open_settings: Arc<dyn Fn(SettingsPage) -> Result<(), String> + Send + Sync>,
    /// Unix milliseconds now.
    pub now_ms: Box<dyn Fn() -> u64>,
    pub tz: Box<dyn Fn(u64) -> LocalTime>,
    /// The user's list separator and decimal symbol.
    pub csv: Box<dyn Fn() -> CsvFormat>,
    /// A web page in the browser (About's link).
    pub open_url: Box<dyn Fn(&str)>,
    /// The install check's offline half, on its worker: this copy's files, their signatures and
    /// hashes (`trust::inspect_from`; true: installed, so the uninstaller too).
    pub inspect: Fetcher<bool, Local>,
    /// The install check's online half, on its worker: the release list at a path on the site,
    /// waited for at most `release.wait`. Only `main` hands in the real one (the exe's
    /// `net::fetch_release_list`, in no test build); the tests hand in fakes.
    pub fetch: Fetcher<str, Fetched>,
    /// What the check holds the list to: the app, its version, the list's key, the code signer.
    pub release: Release,
}

/// A blocking call the check's worker makes.
pub type Fetcher<A, R> = Arc<dyn Fn(&A) -> R + Send + Sync>;
/// A path to save to (the system's dialog), from a suggested file name (`Services::save_as`).
pub type SaveAs = Box<dyn Fn(&str) -> Option<PathBuf>>;
/// A worker's job: what it reports back.
type Work = Box<dyn FnOnce() -> Msg + Send>;

impl Services {
    /// The real services, in this mode (`portable::detect`, decided in `main`). `fetch` is the
    /// release-list fetcher: `main` hands in the exe's `net::fetch_release_list`, and is the only
    /// place that names it.
    pub fn system(mode: Mode, fetch: Fetcher<str, Fetched>) -> Services {
        // The exe's identity as this process started from it, taken now, before an install
        // could replace it, and handed to every check.
        let started = crate::trust::exe_identity();
        Services {
            wlan: Arc::new(wlan::SystemWlan::new()),
            mode,
            manual: false,
            hold: Rc::default(),
            copy: Box::new(|t| crate::host::copy_text(t).is_ok()),
            reveal: Box::new(|p| {
                let _ = crate::host::reveal(p, true);
            }),
            save_as: Box::new(crate::host::save_dialog),
            open_settings: Arc::new(crate::host::open_settings),
            now_ms: Box::new(crate::host::now_ms),
            tz: Box::new(crate::host::local_time),
            csv: Box::new(crate::host::csv_format),
            // The shell can take a moment: never on the window's thread.
            open_url: Box::new(|u| {
                let u = u.to_string();
                std::thread::spawn(move || {
                    let _ = crate::host::open_url(&u);
                });
            }),
            inspect: Arc::new(move |installed: &bool| crate::trust::inspect_from(started, &crate::trust::own_exe(), *installed)),
            fetch,
            release: Release::this(),
        }
    }
}

/// How often the window looks whether a running check has its answer.
const CHECK_POLL_MS: u64 = 50;

/// What Windows records of any program it runs, of one that uses location, and of its Save
/// dialog: said where portable mode is (the chip's tip).
const PORTABLE_TRACE: &str = "Nothing goes to this PC's profile or registry, but Windows still records that a program ran (Prefetch, recent-programs lists) and that it used location access (Privacy settings), and the Save dialog remembers the folder and file a CSV was saved to (its recent lists).";

/// `fetch` on a thread of its own, waited for at most `deadline` (FETCH_DEADLINE):
/// past it the answer is `TimedOut`, whatever the site or a proxy is doing, and the thread is
/// left to end by itself (the real fetcher's read loop stops at the same deadline, and WinHTTP's
/// own timeouts bound each step); its late answer goes nowhere.
fn fetch_within(fetch: Fetcher<str, Fetched>, path: String, deadline: Duration) -> Fetched {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&path));
    });
    match rx.recv_timeout(deadline) {
        Ok(f) => f,
        Err(RecvTimeoutError::Timeout) => Fetched::TimedOut,
        Err(RecvTimeoutError::Disconnected) => Fetched::Failed("the fetch stopped before it answered".into()),
    }
}

/// One change to the prefs, applied by the prefs thread onto the newest saved ones.
type PrefsChange = Change<Prefs>;

/// After a change, when the window looks whether the prefs thread met a garbled file.
const PREFS_TELL_MS: u64 = 500;

/// How long the window waits at exit for its prefs writer, and then for the last write.
const PREFS_FINISH: Duration = Duration::from_secs(2);

/// The thread that saves prefs changes, in order: `save_prefs` queues each change on the store
/// (`Store::queue`: no disk) and wakes this thread once per change. It takes every wake already
/// waiting and writes ONCE for the burst (`Store::flush`: every queued change put onto the file
/// as read right before the write, another instance's changes included, in order, so the last
/// value of each setting wins; onto this window's own when the file is garbled or missing;
/// nothing while the file cannot be read). Reading prefs.json is the disk too: never on the
/// window's thread (a profile on a dead share froze it). Once the store is stopped
/// (`finish_prefs_of` gave up) it writes nothing more and ends.
fn prefs_writer(store: Store<Prefs>, pending: Arc<AtomicUsize>) -> Sender<()> {
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            let mut woken = 1;
            while rx.try_recv().is_ok() {
                woken += 1;
            }
            store.flush();
            pending.fetch_sub(woken, Ordering::SeqCst);
            if store.stopped() {
                break;
            }
        }
    });
    tx
}

/// At exit (and in tests): let the prefs writer take every change waiting (at most `limit`), then
/// write what is unwritten onto the file as it is now, on a thread of its own, waited for at most
/// `limit` too: a prefs file on a share that stopped answering never holds the window's thread
/// for good. A file that still cannot be read gets nothing
/// (the change is lost, the other instance's prefs are not). When either wait gives up, the
/// store is stopped (`Store::stop`): after this returns, the only write that can still land is
/// one already inside `write_atomic` at that moment (whole or not at all; the folder made if
/// missing, so a caller that removes the folder waits for it first with `Store::settle`). Every
/// later flush writes nothing; the changes not written are lost, unsaid, as they would be when
/// the process ends.
fn finish_prefs_of(store: &Store<Prefs>, pending: &AtomicUsize, limit: Duration) {
    let start = Instant::now();
    while pending.load(Ordering::SeqCst) > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(2));
    }
    if pending.load(Ordering::SeqCst) > 0 {
        store.stop();
        return;
    }
    let s = store.clone();
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        s.flush();
        let _ = tx.send(());
    });
    if rx.recv_timeout(limit).is_err() {
        store.stop();
    }
}

/// What a scan job found out.
#[derive(Debug)]
pub struct Report {
    pub ifaces: Result<Vec<Iface>, Error>,
    /// The interface it looked at (the one asked for, else the connected one, else the first).
    pub iface: Option<Guid>,
    pub end: Option<ScanEnd>,
    pub list: Option<Result<Vec<RawBss>, Error>>,
    pub conn: Option<Result<Option<Conn>, Error>>,
    pub took_ms: u64,
}

/// The scan job: the interfaces, a scan on the one to look at (waiting for its end at most
/// SCAN_WAIT), its BSS list and its connection.
pub fn scan_job(w: &dyn Wlan, want: Option<Guid>) -> Report {
    let t0 = Instant::now();
    let ifaces = w.interfaces();
    let iface = ifaces.as_ref().ok().and_then(|l| wlan::pick(l, want));
    let mut r = Report { ifaces, iface, end: None, list: None, conn: None, took_ms: 0 };
    if let Some(g) = iface {
        r.end = Some(w.scan(g, SCAN_WAIT));
        r.took_ms = t0.elapsed().as_millis() as u64;
        r.list = Some(w.bss_list(g));
        r.conn = Some(w.connection(g));
    }
    r
}

/// What a worker reports back.
enum Msg {
    Scanned { epoch: u64, rep: Report },
    Polled { epoch: u64, iface: Guid, conn: Result<Option<Conn>, Error>, rssi: Result<Option<i32>, Error> },
    Saved(Result<(PathBuf, usize), String>),
    Opened(Result<(), String>),
}

/// Why the air cannot be shown: the work area says so instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocked {
    Consent,
    NoService,
    NoAdapter,
    RadioOff,
}

#[derive(Default)]
struct St {
    prefs: Prefs,
    ifaces: Vec<Iface>,
    /// The interface looked at.
    iface: Option<Guid>,
    /// Bumped whenever the interface looked at changes: answers for an older one do nothing.
    epoch: u64,
    /// The last epoch with a connection: the same as `epoch` once the interface looked at has
    /// been seen connected.
    joined: Option<u64>,
    scanning: bool,
    /// Refresh (or another interface) asked for while a scan was out: one more when it is back.
    again: bool,
    polling: bool,
    blocked: Option<Blocked>,
    /// The last scan's error that is not a block (the status line says it).
    error: Option<String>,
    air: Air,
    conn: Option<Conn>,
    /// The connection could not be read (unknown, not "not connected").
    conn_unknown: bool,
    rssi: Option<i32>,
    end: Option<ScanEnd>,
    took_ms: u64,
    /// Whether any scan has answered yet.
    answered: bool,
    band: Option<BandFilter>,
    filter: String,
    sort: Option<SortKey>,
    desc: bool,
    channels: bool,
    split: bool,
    slots: [Option<Mac>; PLOT_MAX],
    selected: Option<Mac>,
    /// The table's rows in order (what the keys move through).
    order: Vec<Mac>,
    scroll_seq: i32,
    chan_size: (f32, f32),
    sig_size: (f32, f32),
    shapes: Vec<Shape>,
    toast_seq: i32,
    toast_paths: HashMap<i32, PathBuf>,
    /// Each toast's timer generation (only the newest timer counts) and its full time in ms.
    toast_time: HashMap<i32, (u64, u64)>,
    /// The install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
}

pub struct App {
    ui: Weak<AppWindow>,
    svc: Services,
    store: Store<Prefs>,
    st: RefCell<St>,
    prefs_tx: Sender<()>,
    /// Changes queued on the store whose wake the prefs thread has not handled yet (written, or
    /// found unwritable, by its flush).
    prefs_pending: Arc<AtomicUsize>,
    inbox: Arc<Mutex<Vec<Msg>>>,
    rows: Rc<VecModel<BssRow>>,
    interfaces: Rc<VecModel<SharedString>>,
    toasts: Rc<VecModel<ToastItem>>,
    check_rows: Rc<VecModel<CheckRow>>,
    check_timer: Timer,
    chan_x: Rc<VecModel<ChartLabel>>,
    chan_y: Rc<VecModel<ChartLabel>>,
    chan_names: Rc<VecModel<ChartLabel>>,
    chan_dfs: Rc<VecModel<ChartLabel>>,
    sig_lines: Rc<VecModel<SharedString>>,
    sig_x: Rc<VecModel<ChartLabel>>,
    sig_y: Rc<VecModel<ChartLabel>>,
    legend: Rc<VecModel<LegendItem>>,
    detail_left: Rc<VecModel<Pair>>,
    detail_right: Rc<VecModel<Pair>>,
    scan_timer: Timer,
    poll_timer: Timer,
    me: RefCell<std::rc::Weak<App>>,
    held: RefCell<Vec<Box<dyn FnOnce() -> Msg + Send>>>,
}

thread_local! {
    static APP: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

fn s(t: impl AsRef<str>) -> SharedString {
    t.as_ref().into()
}

fn key_is(text: &str, k: Key) -> bool {
    let c: char = k.into();
    text.chars().eq(std::iter::once(c))
}

fn model<T: Clone + 'static>() -> Rc<VecModel<T>> {
    Rc::new(VecModel::default())
}

impl App {
    /// Wire the controller to a window made by `crate::window`, and start looking.
    pub fn attach(ui: &AppWindow, store: Store<Prefs>, svc: Services) -> Rc<App> {
        let prefs = store.load().sanitized();
        let mut slots = [None; PLOT_MAX];
        for (i, m) in prefs.plotted.iter().filter_map(|m| text::parse_mac(m)).take(PLOT_MAX).enumerate() {
            slots[i] = Some(m);
        }
        let st = St {
            band: BandFilter::from_name(&prefs.band),
            sort: SortKey::from_name(&prefs.sort),
            desc: prefs.sort_desc,
            channels: prefs.view == "channels",
            slots,
            prefs,
            ..St::default()
        };
        let prefs_pending = Arc::new(AtomicUsize::new(0));
        let prefs_tx = prefs_writer(store.clone(), prefs_pending.clone());
        let app = Rc::new(App {
            ui: ui.as_weak(),
            svc,
            store,
            st: RefCell::new(st),
            prefs_tx,
            prefs_pending,
            inbox: Arc::new(Mutex::new(Vec::new())),
            rows: model(),
            interfaces: model(),
            toasts: model(),
            check_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
            chan_x: model(),
            chan_y: model(),
            chan_names: model(),
            chan_dfs: model(),
            sig_lines: model(),
            sig_x: model(),
            sig_y: model(),
            legend: model(),
            detail_left: model(),
            detail_right: model(),
            scan_timer: Timer::default(),
            poll_timer: Timer::default(),
            me: RefCell::new(std::rc::Weak::new()),
            held: RefCell::new(Vec::new()),
        });
        *app.me.borrow_mut() = Rc::downgrade(&app);
        APP.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        ui.set_rows(ModelRc::from(app.rows.clone()));
        ui.set_interfaces(ModelRc::from(app.interfaces.clone()));
        ui.set_toasts(ModelRc::from(app.toasts.clone()));
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        app.show_rows(&Rows::idle());
        // About's version line.
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if app.svc.mode.portable() { "portable" } else { "installed for you" };
        ui.set_about_line(s(format!("version {} · {bits} · {how}", crate::VERSION)));
        // The Portable chip and its tip: where the settings are, and what Windows still records.
        ui.set_portable(app.svc.mode.portable());
        let data = app.svc.mode.dir().map(|d| d.join(crate::portable::DATA).to_string_lossy().into_owned()).unwrap_or_default();
        ui.set_portable_tip(s(match &app.svc.mode {
            Mode::Portable { .. } => format!("Settings are kept in {data}. {PORTABLE_TRACE}"),
            // A link is not written through, though the folder may well be writable: said so.
            Mode::ReadOnly { link: Some(link), .. } => format!("{} is a link, so VibeWiFi writes nothing there: changes are kept until VibeWiFi closes. {PORTABLE_TRACE}", link.to_string_lossy()),
            Mode::ReadOnly { link: None, .. } => format!("{data} cannot be written: settings are kept until VibeWiFi closes. {PORTABLE_TRACE}"),
            Mode::Installed => String::new(),
        }));
        ui.set_chan_x(ModelRc::from(app.chan_x.clone()));
        ui.set_chan_y(ModelRc::from(app.chan_y.clone()));
        ui.set_chan_names(ModelRc::from(app.chan_names.clone()));
        ui.set_chan_dfs(ModelRc::from(app.chan_dfs.clone()));
        ui.set_sig_lines(ModelRc::from(app.sig_lines.clone()));
        ui.set_sig_x(ModelRc::from(app.sig_x.clone()));
        ui.set_sig_y(ModelRc::from(app.sig_y.clone()));
        ui.set_legend(ModelRc::from(app.legend.clone()));
        ui.set_detail_left(ModelRc::from(app.detail_left.clone()));
        ui.set_detail_right(ModelRc::from(app.detail_right.clone()));
        app.wire(ui);
        // A read-only copy writes nothing, so it never promises to keep the file aside.
        if app.store.broken() && app.store.is_memory_only() {
            app.toast("prefs.json could not be read: the settings are back to their defaults until VibeWiFi closes, and the file is left as it is.", ToastKind::Error, None);
        } else if app.store.broken() {
            app.toast("prefs.json could not be read: the settings are back to their defaults, and the old file will be kept as prefs.json.broken.", ToastKind::Error, None);
        }
        if matches!(app.svc.mode, Mode::ReadOnly { .. }) {
            app.toast("Portable, read-only: settings will not be kept.", ToastKind::Info, None);
        }
        let w = Rc::downgrade(&app);
        app.scan_timer.start(TimerMode::Repeated, Duration::from_millis(SCAN_MS), move || {
            if let Some(a) = w.upgrade() {
                a.scan_now();
            }
        });
        let w = Rc::downgrade(&app);
        app.poll_timer.start(TimerMode::Repeated, Duration::from_millis(POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll();
            }
        });
        app.rebuild();
        app.scan_now();
        // Keys work from the start (the F5 key, the arrows): the table has the focus.
        ui.invoke_focus_table();
        app
    }

    fn wire(self: &Rc<Self>, ui: &AppWindow) {
        macro_rules! on {
            ($setter:ident, |$a:ident $(, $arg:ident)*| $body:expr) => {{
                let w = Rc::downgrade(self);
                ui.$setter(move |$($arg),*| {
                    let Some($a) = w.upgrade() else { return Default::default() };
                    $body
                });
            }};
        }
        on!(on_toggle_theme, |a| a.toggle_theme());
        on!(on_copy_text, |a, t| (a.svc.copy)(&t));
        on!(on_toast_dismissed, |a, id| a.drop_toast(id));
        on!(on_toast_action, |a, id| a.toast_action(id));
        on!(on_dialogs_closed, |a| a.dialogs_closed());
        on!(on_check_install, |a| a.check_install());
        on!(on_open_site, |a| (a.svc.open_url)(crate::check::SITE));
        on!(on_interface_picked, |a, i| a.interface_picked(i));
        on!(on_band_picked, |a, i| a.band_picked(i));
        on!(on_filter_edited, |a, t| a.filter_edited(&t));
        on!(on_filter_escaped, |a| a.filter_escaped());
        on!(on_view_picked, |a, i| a.view_picked(i));
        on!(on_refresh, |a| a.refresh());
        on!(on_export_csv, |a| a.export_csv());
        on!(on_row_clicked, |a, id| a.row_clicked(&id));
        on!(on_row_opened, |a, id| a.row_opened(&id));
        on!(on_plot_toggled, |a, id| a.plot_toggled(&id));
        on!(on_legend_remove, |a, id| a.plot_toggled(&id));
        on!(on_sort, |a, k| a.sort_clicked(k));
        on!(on_key, |a, t, c, sh| a.key(&t, c, sh));
        on!(on_chan_resized, |a, w, h| a.chan_resized(w, h));
        on!(on_chan_hover, |a, x, y| a.chan_hover(x, y));
        on!(on_chan_clicked, |a, x, y| a.chan_clicked(x, y));
        on!(on_sig_resized, |a, w, h| a.sig_resized(w, h));
        on!(on_panel_clicked, |a| a.panel_clicked());
        on!(on_window_resized, |a, w, h| a.window_resized(w, h));
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    fn now(&self) -> u64 {
        (self.svc.now_ms)()
    }

    // ---------- prefs ----------

    /// The prefs as this window has them (its own choices, in memory).
    pub fn prefs(&self) -> Prefs {
        self.st.borrow().prefs.clone()
    }

    /// One change to the prefs: at once in memory (this window's own choices), and by the prefs
    /// thread onto the newest saved ones, which may hold another instance's changes. A file
    /// found garbled on the way is told shortly after.
    pub fn save_prefs(&self, change: impl Fn(&mut Prefs) + Send + Sync + 'static) {
        let f: PrefsChange = Arc::new(change);
        f(&mut self.st.borrow_mut().prefs);
        // Queued on the store (no disk here); the prefs thread writes a burst once.
        self.store.queue(Arc::new(move |p: &mut Prefs| {
            *p = std::mem::take(p).sanitized();
            f(p);
        }));
        self.prefs_pending.fetch_add(1, Ordering::SeqCst);
        if self.prefs_tx.send(()).is_err() {
            self.prefs_pending.fetch_sub(1, Ordering::SeqCst);
        }
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(PREFS_TELL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.tell_garbled();
            }
        });
    }

    /// prefs.json turned garbled while the window was open: said once, after it was kept aside
    /// and this window's prefs written in its place.
    fn tell_garbled(&self) {
        if self.store.take_garbled() {
            self.toast("prefs.json was damaged: it is kept as prefs.json.broken, and this window's settings are saved in its place.", ToastKind::Error, None);
        }
    }

    /// At exit (and in tests): the prefs writer's last changes onto the file, two seconds at most
    /// for each wait; when one gives up nothing more is written (`finish_prefs_of`).
    pub fn finish_prefs(&self) {
        finish_prefs_of(&self.store, &self.prefs_pending, PREFS_FINISH);
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.save_prefs(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    // ---------- workers ----------

    /// Run `work` off the UI thread; its message comes back to `handle` (tests: at once).
    fn bg(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        if self.svc.manual && self.svc.hold.get() {
            self.held.borrow_mut().push(Box::new(work));
            return;
        }
        if self.svc.manual {
            let m = work();
            self.handle(m);
            return;
        }
        let inbox = self.inbox.clone();
        // The job goes to the thread only once it has started: a thread that cannot be made
        // (out of memory) leaves it here to run at once, rather than a scan that never answers
        // and so stops every later one.
        let job: Arc<Mutex<Option<Work>>> = Arc::new(Mutex::new(Some(Box::new(work))));
        let theirs = job.clone();
        let spawned = std::thread::Builder::new().name("worker".into()).stack_size(256 * 1024).spawn(move || {
            let Some(work) = theirs.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
            let m = work();
            inbox.lock().unwrap_or_else(|e| e.into_inner()).push(m);
            let _ = slint::invoke_from_event_loop(|| {
                APP.with(|a| {
                    if let Some(app) = a.borrow().upgrade() {
                        app.drain();
                    }
                })
            });
        });
        if spawned.is_err()
            && let Some(work) = job.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            let m = work();
            self.handle(m);
        }
    }

    /// Tests: the jobs held back so far.
    pub fn held(&self) -> usize {
        self.held.borrow().len()
    }

    /// Tests: let the held jobs answer, in the order they were started.
    pub fn release(&self) {
        let jobs = std::mem::take(&mut *self.held.borrow_mut());
        for j in jobs {
            let m = j();
            self.handle(m);
        }
    }

    fn drain(&self) {
        let msgs = std::mem::take(&mut *self.inbox.lock().unwrap_or_else(|e| e.into_inner()));
        for m in msgs {
            self.handle(m);
        }
    }

    fn handle(&self, m: Msg) {
        match m {
            Msg::Scanned { epoch, rep } => self.scanned(epoch, rep),
            Msg::Polled { epoch, iface, conn, rssi } => self.polled(epoch, iface, conn, rssi),
            Msg::Saved(r) => match r {
                Ok((p, n)) => {
                    let file = p.file_name().map(|f| text::clean(&f.to_string_lossy(), 200)).unwrap_or_default();
                    self.toast(&format!("Saved {} to {file}", text::count(n, "network", "networks")), ToastKind::Ok, Some(p));
                }
                Err(e) => self.toast(&e, ToastKind::Error, None),
            },
            Msg::Opened(r) => {
                if let Err(e) = r {
                    self.toast(&text::clean(&e, 300), ToastKind::Error, None);
                }
            }
        }
        self.rebuild();
    }

    // ---------- scanning ----------

    /// A scan now (the timer's, Refresh's, a retry's). One at a time: asked for while one is
    /// out, it follows when that one is back.
    pub fn scan_now(&self) {
        let (epoch, want) = {
            let mut st = self.st.borrow_mut();
            if st.scanning {
                st.again = true;
                return;
            }
            st.scanning = true;
            st.again = false;
            // None ever picked: the one looked at now stays when its connection drops, but one
            // never seen connected gives way to the one that connects.
            let seen = st.iface.filter(|_| st.joined == Some(st.epoch));
            (st.epoch, wlan::parse_guid(&st.prefs.interface).or(seen))
        };
        let w = self.svc.wlan.clone();
        self.bg(move || Msg::Scanned { epoch, rep: scan_job(&*w, want) });
        self.rebuild();
    }

    /// Refresh (the F5 key): a scan now, and the next one 10 s after it.
    fn refresh(&self) {
        let w = self.me.borrow().clone();
        self.scan_timer.start(TimerMode::Repeated, Duration::from_millis(SCAN_MS), move || {
            if let Some(a) = w.upgrade() {
                a.scan_now();
            }
        });
        self.scan_now();
    }

    /// The window came to the front: if location access (or anything else) blocked the view, the
    /// user may have just turned it on; look again at once.
    pub fn window_focused(&self) {
        if self.st.borrow().blocked.is_some() {
            self.scan_now();
        }
    }

    fn scanned(&self, epoch: u64, rep: Report) {
        let mut toast = None;
        {
            let now = self.now();
            let mut st = self.st.borrow_mut();
            st.scanning = false;
            if epoch != st.epoch {
                // Begun for another interface: the scan that follows is this one's.
                st.again = true;
            } else {
                st.answered = true;
                match rep.ifaces {
                    Err(e) => {
                        st.blocked = match e {
                            Error::NoService => Some(Blocked::NoService),
                            Error::Consent => Some(Blocked::Consent),
                            _ => None,
                        };
                        st.error = st.blocked.is_none().then(|| e.text());
                    }
                    Ok(list) => {
                        st.ifaces = list;
                        match rep.iface {
                            None => {
                                st.blocked = Some(Blocked::NoAdapter);
                                st.error = None;
                                if st.iface.take().is_some() {
                                    st.epoch += 1;
                                }
                                st.air.clear();
                                st.conn = None;
                                st.rssi = None;
                            }
                            Some(g) => {
                                if st.iface != Some(g) {
                                    if let Some(old) = st.iface
                                        && !st.ifaces.iter().any(|i| i.guid == old)
                                    {
                                        let new = st.ifaces.iter().find(|i| i.guid == g).map(|i| i.label()).unwrap_or_default();
                                        toast = Some(format!("The Wi-Fi adapter looked at is gone; showing {new}."));
                                    }
                                    st.iface = Some(g);
                                    st.epoch += 1;
                                    st.air.clear();
                                    st.conn = None;
                                    st.rssi = None;
                                    st.selected = None;
                                }
                                st.end = rep.end.clone();
                                st.took_ms = rep.took_ms;
                                // A scan refused for the radio or for location access blocks even
                                // when the list still answers (from Windows' cache).
                                let refused = match rep.end {
                                    Some(ScanEnd::Refused(Error::RadioOff)) => Some(Blocked::RadioOff),
                                    Some(ScanEnd::Refused(Error::Consent)) => Some(Blocked::Consent),
                                    _ => None,
                                };
                                match rep.list {
                                    Some(Ok(list)) => {
                                        st.blocked = refused;
                                        st.error = None;
                                        st.air.apply(list, now);
                                    }
                                    Some(Err(e)) => {
                                        st.blocked = match e {
                                            Error::Consent => Some(Blocked::Consent),
                                            Error::NoService => Some(Blocked::NoService),
                                            Error::RadioOff => Some(Blocked::RadioOff),
                                            _ => refused,
                                        };
                                        st.error = st.blocked.is_none().then(|| e.text());
                                    }
                                    None => {}
                                }
                                match rep.conn {
                                    Some(Ok(c)) => {
                                        st.conn = c;
                                        st.conn_unknown = false;
                                        if st.conn.is_some() {
                                            st.joined = Some(st.epoch);
                                        }
                                    }
                                    Some(Err(_)) => st.conn_unknown = true,
                                    None => {}
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(t) = toast {
            self.toast(&t, ToastKind::Info, None);
        }
        if std::mem::take(&mut self.st.borrow_mut().again) {
            self.scan_now();
        }
    }

    /// Every 2 s: the connection and its signal (no scan needed), and the window's ages.
    pub fn poll(&self) {
        let job = {
            let mut st = self.st.borrow_mut();
            match st.iface {
                Some(g) if !st.polling && st.blocked.is_none() => {
                    st.polling = true;
                    Some((st.epoch, g))
                }
                _ => None,
            }
        };
        if let Some((epoch, g)) = job {
            let w = self.svc.wlan.clone();
            self.bg(move || Msg::Polled { epoch, iface: g, conn: w.connection(g), rssi: w.rssi(g) });
        } else {
            self.rebuild();
        }
    }

    fn polled(&self, epoch: u64, iface: Guid, conn: Result<Option<Conn>, Error>, rssi: Result<Option<i32>, Error>) {
        let now = self.now();
        let mut st = self.st.borrow_mut();
        st.polling = false;
        if epoch != st.epoch || st.iface != Some(iface) {
            return;
        }
        match conn {
            Ok(c) => {
                st.conn = c;
                st.conn_unknown = false;
                if st.conn.is_some() {
                    st.joined = Some(st.epoch);
                }
            }
            Err(Error::Consent) => {
                // Location access went while the window was open: the next scan says so.
                st.conn_unknown = true;
            }
            Err(_) => st.conn_unknown = true,
        }
        match (rssi, st.conn.as_ref().map(|c| c.bssid)) {
            (Ok(Some(v)), Some(b)) => {
                st.rssi = Some(v);
                st.air.sample(&b, v, now);
            }
            _ => st.rssi = None,
        }
    }

    // ---------- the bar ----------

    fn interface_picked(&self, i: i32) {
        let g = {
            let st = self.st.borrow();
            let Some(iface) = st.ifaces.get(i.max(0) as usize) else { return };
            if st.iface == Some(iface.guid) {
                return; // the Select reports a click on the chosen row too
            }
            iface.guid
        };
        {
            let mut st = self.st.borrow_mut();
            st.iface = Some(g);
            st.epoch += 1;
            st.air.clear();
            st.conn = None;
            st.rssi = None;
            st.selected = None;
            st.end = None;
            st.answered = false;
        }
        let text = wlan::guid_text(g);
        self.save_prefs(move |p| p.interface = text.clone());
        self.scan_now();
        self.rebuild();
    }

    fn band_picked(&self, i: i32) {
        let b = BandFilter::from_index(i);
        if self.st.borrow().band == Some(b) {
            return;
        }
        self.st.borrow_mut().band = Some(b);
        self.save_prefs(move |p| p.band = b.name().into());
        self.rebuild();
    }

    fn filter_edited(&self, t: &str) {
        self.st.borrow_mut().filter = t.to_string();
        self.rebuild();
    }

    /// Escape in the filter: the filter goes (the field is live, there is nothing else to put
    /// back) and the key goes no further; with no filter it goes on (it lets the selection go).
    fn filter_escaped(&self) -> bool {
        if self.st.borrow().filter.is_empty() {
            return false;
        }
        self.st.borrow_mut().filter.clear();
        if let Some(ui) = self.ui() {
            ui.set_filter(s(""));
        }
        self.rebuild();
        true
    }

    fn view_picked(&self, i: i32) {
        let channels = i == 1;
        if self.st.borrow().channels == channels {
            return;
        }
        self.st.borrow_mut().channels = channels;
        self.save_prefs(move |p| p.view = if channels { "channels" } else { "table" }.into());
        self.rebuild();
    }

    fn window_resized(&self, _w: f32, h: f32) {
        let split = h >= SPLIT_HEIGHT;
        if self.st.borrow().split != split {
            self.st.borrow_mut().split = split;
            self.rebuild();
        }
    }

    fn panel_clicked(&self) {
        let page = match self.st.borrow().blocked {
            Some(Blocked::Consent) => SettingsPage::Location,
            Some(Blocked::RadioOff) => SettingsPage::WiFi,
            _ => return,
        };
        let open = self.svc.open_settings.clone();
        self.bg(move || Msg::Opened(open(page)));
    }

    // ---------- the table ----------

    fn row_clicked(&self, id: &str) {
        let Some(m) = text::parse_mac(id) else { return };
        {
            let mut st = self.st.borrow_mut();
            st.selected = if st.selected == Some(m) { None } else { Some(m) };
        }
        self.rebuild();
    }

    /// A double-click: the row ends selected (its second click toggled it off again).
    fn row_opened(&self, id: &str) {
        let Some(m) = text::parse_mac(id) else { return };
        self.st.borrow_mut().selected = Some(m);
        self.rebuild();
    }

    /// Tick or untick a BSS to plot: the first free colour slot, at most six.
    pub fn plot_toggled(&self, id: &str) {
        let Some(m) = text::parse_mac(id) else { return };
        let full = {
            let mut st = self.st.borrow_mut();
            if let Some(i) = st.slots.iter().position(|x| *x == Some(m)) {
                st.slots[i] = None;
                false
            } else if let Some(i) = st.slots.iter().position(|x| x.is_none()) {
                st.slots[i] = Some(m);
                false
            } else {
                true
            }
        };
        if full {
            self.toast(&format!("Up to {PLOT_MAX} networks can be plotted at once: untick one first."), ToastKind::Info, None);
            return;
        }
        let list: Vec<String> = self.st.borrow().slots.iter().flatten().map(text::mac_text).collect();
        self.save_prefs(move |p| p.plotted = list.clone());
        self.rebuild();
    }

    fn sort_clicked(&self, k: i32) {
        let key = SortKey::from_index(k);
        let (sort, desc) = {
            let mut st = self.st.borrow_mut();
            let current = st.sort.unwrap_or(SortKey::Signal);
            if current == key {
                st.desc = !st.desc;
            } else {
                st.desc = key.starts_descending();
            }
            st.sort = Some(key);
            (key, st.desc)
        };
        self.save_prefs(move |p| {
            p.sort = sort.name().into();
            p.sort_desc = desc;
        });
        self.rebuild();
    }

    fn key(&self, text: &str, _ctrl: bool, _shift: bool) -> bool {
        let moves: [(Key, i64); 6] = [(Key::UpArrow, -1), (Key::DownArrow, 1), (Key::PageUp, -10), (Key::PageDown, 10), (Key::Home, i64::MIN), (Key::End, i64::MAX)];
        if let Some(&(_, d)) = moves.iter().find(|(k, _)| key_is(text, *k)) {
            {
                let mut st = self.st.borrow_mut();
                let n = st.order.len();
                if n == 0 {
                    return false;
                }
                let at = st.selected.and_then(|m| st.order.iter().position(|x| *x == m));
                let i = match (at, d) {
                    (_, i64::MIN) => 0,
                    (_, i64::MAX) => n - 1,
                    (None, d) if d > 0 => 0,
                    (None, _) => n - 1,
                    (Some(i), d) => (i as i64 + d).clamp(0, n as i64 - 1) as usize,
                };
                st.selected = Some(st.order[i]);
                st.scroll_seq += 1;
            }
            self.rebuild();
            return true;
        }
        if text == " " {
            let sel = self.st.borrow().selected;
            if let Some(m) = sel {
                self.plot_toggled(&text::mac_text(&m));
                return true;
            }
            return false;
        }
        if key_is(text, Key::Escape) {
            if self.st.borrow().selected.is_some() {
                self.st.borrow_mut().selected = None;
                self.rebuild();
                return true;
            }
            return false;
        }
        if key_is(text, Key::F5) {
            self.refresh();
            return true;
        }
        false
    }

    // ---------- the charts ----------

    fn chan_resized(&self, w: f32, h: f32) {
        if self.st.borrow().chan_size != (w, h) {
            self.st.borrow_mut().chan_size = (w, h);
            self.rebuild();
        }
    }

    fn sig_resized(&self, w: f32, h: f32) {
        if self.st.borrow().sig_size != (w, h) {
            self.st.borrow_mut().sig_size = (w, h);
            self.rebuild();
        }
    }

    /// What the pointer is on in the channel view: "HomeNet · 24:4B:FE:00:53:58 · ch 100
    /// · 80 MHz · -51 dBm".
    pub fn chan_hover(&self, x: f32, y: f32) -> SharedString {
        let st = self.st.borrow();
        let Some(m) = chart::hit(&st.shapes, x, y) else { return s("") };
        let Some(b) = st.air.get(&m) else { return s("") };
        let mut t = format!("{} · {} · ch {} · {} · {}", text::ssid(&b.raw.ssid).text, text::mac_text(&m), view::channel_cell(b), view::width(b), view::dbm(b.raw.rssi));
        if !b.fresh(self.now()) {
            t.push_str(&format!(" · not seen for {} s", b.age(self.now()) / 1000));
        }
        s(t)
    }

    /// A click in the channel view selects the BSS under the pointer.
    pub fn chan_clicked(&self, x: f32, y: f32) {
        let hit = chart::hit(&self.st.borrow().shapes, x, y);
        if let Some(m) = hit {
            let mut st = self.st.borrow_mut();
            st.selected = Some(m);
            st.scroll_seq += 1;
        }
        self.rebuild();
    }

    // ---------- export ----------

    /// Every BSS (whatever the filters), in the table's order, as CSV.
    pub fn csv(&self) -> (String, usize) {
        let st = self.st.borrow();
        let mut rows: Vec<&Bss> = st.air.all().iter().collect();
        view::sort(&mut rows, st.sort.unwrap_or(SortKey::Signal), st.desc, &|m| view::vendor(m), self.now());
        let tz = &self.svc.tz;
        let time = |ms: u64| view::full(&tz(ms));
        let vendor = |m: &Mac| view::vendor_full(m);
        let ctx = export::Ctx { connected: st.conn.as_ref().map(|c| c.bssid), time: &time, vendor: &vendor, now: self.now() };
        (export::csv(&rows, &(self.svc.csv)(), &ctx), rows.len())
    }

    fn export_csv(&self) {
        if self.st.borrow().air.is_empty() {
            return;
        }
        let name = {
            let t = (self.svc.tz)(self.now());
            format!("VibeWiFi {:04}-{:02}-{:02} {:02}{:02}.csv", t.year, t.month, t.day, t.hour, t.minute)
        };
        let Some(path) = (self.svc.save_as)(&name) else { return };
        let (body, n) = self.csv();
        self.bg(move || Msg::Saved(write_atomic(&path, body.as_bytes()).map(|_| (path, n)).map_err(|e| format!("Could not save the CSV: {e}"))));
    }

    // ---------- About's install check ----------

    /// "Check this install": one at a time, on a worker (it reads the files and may go online);
    /// the window looks for the answer every CHECK_POLL_MS meanwhile and goes on. Closing About
    /// leaves it running: the answer lands in the rows, which About shows when it opens again.
    fn check_install(&self) {
        let Some(ui) = self.ui() else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.check_rx.is_some() {
                return;
            }
            st.check_seq += 1;
            st.check_seq
        };
        let (tx, rx) = channel();
        self.st.borrow_mut().check_rx = Some(rx);
        ui.set_checking(true);
        let (inspect, fetch, release) = (self.svc.inspect.clone(), self.svc.fetch.clone(), self.svc.release.clone());
        // Installed: the uninstaller and the command line are checked too. A portable copy has
        // no uninstaller: its exe alone.
        let installed = !self.svc.mode.portable();
        std::thread::spawn(move || {
            let local = inspect(&installed);
            // The exe updated or replaced under this one while it ran: nothing to compare.
            let rows = if local.replaced {
                crate::check::replaced_rows(&release, &local)
            } else {
                let fetched = fetch_within(fetch, crate::check::list_path(release.app), release.wait);
                crate::check::rows(&release, &local, fetched)
            };
            let _ = tx.send((seq, rows));
        });
        let w = self.me.borrow().clone();
        self.check_timer.start(TimerMode::Repeated, Duration::from_millis(CHECK_POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll_check();
            }
        });
    }

    /// The check's answer, once it is there: the rows, and the button back.
    fn poll_check(&self) {
        let got = {
            let st = self.st.borrow();
            let Some(rx) = st.check_rx.as_ref() else { return };
            match rx.try_recv() {
                Ok((seq, rows)) => Some((seq == st.check_seq).then_some(rows)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Some(Rows::stopped())),
            }
        };
        let Some(rows) = got else { return };
        self.check_timer.stop();
        self.st.borrow_mut().check_rx = None;
        if let Some(rows) = rows {
            self.show_rows(&rows);
        }
        if let Some(ui) = self.ui() {
            ui.set_checking(false);
            ui.set_checked(true);
        }
    }

    fn show_rows(&self, rows: &Rows) {
        let dot = |d: Dot| match d {
            Dot::Idle => CheckDot::Idle,
            Dot::Ok => CheckDot::Ok,
            Dot::Warn => CheckDot::Warn,
            Dot::Danger => CheckDot::Danger,
        };
        let all: Vec<CheckRow> = rows.all().iter().map(|(name, r)| CheckRow { name: s(name), text: s(&r.text), dot: dot(r.dot) }).collect();
        self.check_rows.set_vec(all);
    }

    // ---------- toasts ----------

    /// A toast, bottom right: errors stay 10 s, the rest 5 s. With `reveal` it offers "Show"
    /// (that file selected in Explorer).
    pub fn toast(&self, text: &str, kind: ToastKind, reveal: Option<PathBuf>) {
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            if let Some(p) = reveal.clone() {
                st.toast_paths.insert(id, p);
            }
            id
        };
        // At most three on screen: the oldest goes.
        while self.toasts.row_count() >= 3 {
            let old = self.toasts.row_data(0).map(|t| t.id).unwrap_or(0);
            self.drop_toast(old);
        }
        self.toasts.push(ToastItem { id, text: s(text), kind, action: if reveal.is_some() { s("Show") } else { s("") } });
        self.arm_toast(id, if kind == ToastKind::Error { 10_000 } else { 5_000 });
    }

    /// A toast's timer, `ms` from now. Only its newest timer counts, and while About is open it
    /// waits: the toast is in sight but out of reach there (`dialogs_closed` gives it its full
    /// time again).
    fn arm_toast(&self, id: i32, ms: u64) {
        let generation = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(ms), move || {
            let Some(a) = w.upgrade() else { return };
            let current = a.st.borrow().toast_time.get(&id).is_some_and(|t| t.0 == generation);
            if current && !a.ui().is_some_and(|ui| ui.get_about_open()) {
                a.drop_toast(id);
            }
        });
    }

    /// About closed: every toast gets its full time again.
    fn dialogs_closed(&self) {
        let all: Vec<(i32, u64)> = self.st.borrow().toast_time.iter().map(|(id, t)| (*id, t.1)).collect();
        for (id, ms) in all {
            self.arm_toast(id, ms);
        }
    }

    fn drop_toast(&self, id: i32) {
        if let Some(i) = self.toasts.iter().position(|t| t.id == id) {
            self.toasts.remove(i);
        }
        self.st.borrow_mut().toast_time.remove(&id);
        self.st.borrow_mut().toast_paths.remove(&id);
    }

    fn toast_action(&self, id: i32) {
        let p = self.st.borrow().toast_paths.get(&id).cloned();
        if let Some(p) = p {
            (self.svc.reveal)(&p);
        }
        self.drop_toast(id);
    }

    // ---------- drawing ----------

    /// The band the channel view shows: the band filter's; with "All", the connected BSS's, else
    /// the band with the most shown BSSs, else 5 GHz.
    fn chan_band(st: &St, shown: &[&Bss]) -> (Band, bool) {
        if let Some(b) = st.band.and_then(|b| b.band()) {
            return (b, false);
        }
        if let Some(b) = st.conn.as_ref().and_then(|c| st.air.get(&c.bssid)) {
            return (b.band, true);
        }
        let mut n: HashMap<Band, usize> = HashMap::new();
        for b in shown {
            *n.entry(b.band).or_default() += 1;
        }
        let best = [Band::G24, Band::G5, Band::G6].into_iter().max_by_key(|b| (n.get(b).copied().unwrap_or(0), *b == Band::G5)).unwrap_or(Band::G5);
        (best, false)
    }

    /// Everything on screen from the current state.
    pub fn rebuild(&self) {
        let Some(ui) = self.ui() else { return };
        let now = self.now();
        self.st.borrow_mut().air.age(now);
        // ---- which rows, in which order ----
        let order: Vec<Mac> = {
            let st = self.st.borrow();
            let band = st.band.unwrap_or(BandFilter::All);
            let mut rows: Vec<&Bss> = st.air.all().iter().filter(|b| view::shown(b, band, &st.filter, &view::vendor(&b.raw.bssid))).collect();
            view::sort(&mut rows, st.sort.unwrap_or(SortKey::Signal), st.desc, &|m| view::vendor(m), now);
            rows.iter().map(|b| b.raw.bssid).collect()
        };
        {
            let mut st = self.st.borrow_mut();
            if let Some(sel) = st.selected
                && !order.contains(&sel)
            {
                st.selected = None;
            }
            st.order = order;
        }
        let st = self.st.borrow();
        let conn_bssid = st.conn.as_ref().map(|c| c.bssid);
        let conn_ssid = st.conn.as_ref().map(|c| c.ssid.clone());
        let shown: Vec<&Bss> = st.order.iter().filter_map(|m| st.air.get(m)).collect();
        let slot_of = |m: &Mac| st.slots.iter().position(|x| x.as_ref() == Some(m)).map_or(-1, |i| i as i32);

        // ---- rows ----
        let mut rows = Vec::with_capacity(shown.len());
        let mut scroll_to = -1;
        for (i, b) in shown.iter().enumerate() {
            let m = b.raw.bssid;
            let selected = st.selected == Some(m);
            if selected {
                scroll_to = i as i32;
            }
            let ss = text::ssid(&b.raw.ssid);
            let connected = conn_bssid == Some(m);
            let own = !connected && conn_ssid.as_deref() == Some(&b.raw.ssid[..]);
            let vendor = view::vendor(&m);
            let fresh = b.fresh(now);
            let series = slot_of(&m);
            let mut a11y = vec![format!("BSSID {}", text::mac_text(&m))];
            if !vendor.is_empty() {
                a11y.push(vendor.clone());
            }
            a11y.push(view::dbm(b.raw.rssi));
            a11y.push(view::channel_words(b));
            a11y.push(view::width(b));
            a11y.push(format!("802.11{}", b.phy.label(b.band)));
            a11y.push(b.sec.label.clone());
            if connected {
                a11y.push("connected".into());
            }
            if own {
                a11y.push("your SSID".into());
            }
            if !fresh {
                a11y.push(format!("not seen for {} s", b.age(now) / 1000));
            }
            if series >= 0 {
                a11y.push("plotted".into());
            }
            rows.push(BssRow {
                id: s(text::mac_text(&m)),
                ssid: s(&ss.text),
                hidden: ss.hidden,
                escaped: ss.escaped,
                bssid: s(text::mac_text(&m)),
                vendor: s(&vendor),
                signal: s(view::dbm(b.raw.rssi)),
                bar: view::bar(b.raw.rssi),
                band: s(b.band.short()),
                channel: s(view::channel_cell(b)),
                width: s(view::width(b)),
                phy: s(b.phy.text()),
                security: s(&b.sec.label),
                weak: b.sec.weak,
                seen: s(view::seen(b, now)),
                fresh,
                connected,
                own,
                series,
                selected,
                a11y: s(a11y.join(", ")),
            });
        }
        sync(&self.rows, rows);
        if scroll_to >= 0 && ui.get_scroll_seq() != st.scroll_seq {
            ui.set_scroll_to(scroll_to);
            ui.set_scroll_seq(st.scroll_seq);
        }

        // ---- the bar ----
        let labels: Vec<SharedString> = st.ifaces.iter().map(|i| s(i.label())).collect();
        if self.interfaces.iter().ne(labels.iter().cloned()) {
            self.interfaces.set_vec(labels);
        }
        ui.set_interface(st.iface.and_then(|g| st.ifaces.iter().position(|i| i.guid == g)).map_or(-1, |i| i as i32));
        ui.set_band(st.band.unwrap_or(BandFilter::All).index());
        ui.set_show_view(!st.split);
        ui.set_view(st.channels as i32);
        ui.set_can_export(!st.air.is_empty());
        ui.set_sort_key(st.sort.unwrap_or(SortKey::Signal).index());
        ui.set_sort_desc(st.desc);
        let show_chan = st.split || st.channels;
        ui.set_show_chan(show_chan);
        ui.set_show_table(st.split || !st.channels);

        // ---- the strip, the panel, the status line ----
        ui.set_summary(self.summary(&st, &shown, now));
        ui.set_blocked(panel(st.blocked));
        let (status, warn) = self.status(&st, shown.len());
        let status = if self.svc.mode.portable() && !status.is_empty() { format!("Portable · {status}") } else { status };
        ui.set_status_left(s(status));
        ui.set_status_warn(warn);
        ui.set_status_right(s(""));
        ui.set_table_note(s(self.table_note(&st)));

        // ---- the charts and the detail ----
        drop(st);
        self.draw_channels(&ui, show_chan, now);
        let st = self.st.borrow();
        self.draw_signal(&ui, &st, now);
        self.draw_detail(&ui, &st, now);
    }

    fn draw_channels(&self, ui: &AppWindow, shown_view: bool, now: u64) {
        let mut st = self.st.borrow_mut();
        if !shown_view {
            st.shapes.clear();
            return;
        }
        let shown: Vec<&Bss> = st.order.iter().filter_map(|m| st.air.get(m)).collect();
        let (band, auto) = Self::chan_band(&st, &shown);
        let (w, h) = st.chan_size;
        let conn = st.conn.as_ref().map(|c| c.bssid);
        let v = chart::channels(band, w, h, &shown, conn, st.selected, now);
        let n = shown.iter().filter(|b| b.band == band).count();
        let fresh: Vec<&Bss> = shown.iter().filter(|b| b.fresh(now)).copied().collect();
        let busy = view::busiest(&fresh, band);
        let mut sub = text::count(n, "network", "networks");
        if band == Band::G5 {
            sub.push_str(" · DFS channels shaded");
        }
        if auto {
            sub.push_str(" · the band you're on: pick another above");
        }
        let a11y = match busy {
            Some((ch, k)) => format!("{n} networks drawn; busiest channel {ch} with {k}"),
            None => format!("{n} networks drawn"),
        };
        let info = ChanInfo {
            title: s(band.text()),
            sub: s(sub),
            empty: s(if n == 0 && w > 0.0 { format!("No networks on {} here.", band.text()) } else { String::new() }),
            a11y: s(a11y),
            grid: s(&v.grid),
            dfs: s(&v.dfs),
            others: s(&v.others),
            stale: s(&v.stale),
            selected: s(&v.selected),
            connected: s(&v.connected),
        };
        let lab = |l: &chart::Label| ChartLabel { x: l.x, y: l.y, w: l.w, text: s(&l.text), accent: l.accent };
        sync(&self.chan_x, v.x_labels.iter().map(lab).collect());
        sync(&self.chan_y, v.y_labels.iter().map(lab).collect());
        sync(&self.chan_names, v.names.iter().map(lab).collect());
        sync(&self.chan_dfs, v.dfs_labels.iter().map(lab).collect());
        ui.set_chan(info);
        st.shapes = v.shapes;
    }

    fn draw_signal(&self, ui: &AppWindow, st: &St, now: u64) {
        let any = st.slots.iter().any(|x| x.is_some());
        ui.set_sig_shown(any && st.blocked.is_none());
        let (w, h) = st.sig_size;
        let series: Vec<Option<Vec<(u64, i32)>>> = st.slots.iter().map(|m| m.map(|m| st.air.history(&m).map(|h| h.iter().copied().collect()).unwrap_or_default())).collect();
        let v = chart::signal(w, h, &series, now);
        let lab = |l: &chart::Label| ChartLabel { x: l.x, y: l.y, w: l.w, text: s(&l.text), accent: l.accent };
        ui.set_sig_grid(s(&v.grid));
        sync(&self.sig_lines, v.lines.iter().map(s).collect());
        sync(&self.sig_x, v.x_labels.iter().map(lab).collect());
        sync(&self.sig_y, v.y_labels.iter().map(lab).collect());
        let mut items = Vec::new();
        let mut a11y = Vec::new();
        for (i, m) in st.slots.iter().enumerate() {
            let Some(m) = m else { continue };
            let b = st.air.get(m);
            let ssid = b.map(|b| text::ssid(&b.raw.ssid).text).unwrap_or_else(|| "not seen".into());
            let seen = b.is_some_and(|b| b.fresh(now));
            let value = match b {
                Some(b) if seen => view::dbm(if st.conn.as_ref().is_some_and(|c| c.bssid == *m) { st.rssi.unwrap_or(b.raw.rssi) } else { b.raw.rssi }),
                Some(b) => format!("{} s ago", b.age(now) / 1000),
                None => "gone".into(),
            };
            a11y.push(format!("{ssid} {value}"));
            items.push(LegendItem { id: s(text::mac_text(m)), series: i as i32, ssid: s(ssid), bssid: s(text::mac_text(m)), value: s(value), seen });
        }
        sync(&self.legend, items);
        ui.set_sig_a11y(s(a11y.join("; ")));
    }

    fn draw_detail(&self, ui: &AppWindow, st: &St, now: u64) {
        let Some(b) = st.selected.and_then(|m| st.air.get(&m)).filter(|_| st.blocked.is_none()) else {
            ui.set_detail(DetailInfo::default());
            self.detail_left.set_vec(Vec::new());
            self.detail_right.set_vec(Vec::new());
            return;
        };
        let m = b.raw.bssid;
        let ss = text::ssid(&b.raw.ssid);
        let conn = st.conn.as_ref().filter(|c| c.bssid == m);
        let tz = &self.svc.tz;
        ui.set_detail(DetailInfo {
            shown: true,
            id: s(text::mac_text(&m)),
            title: s(&ss.text),
            escaped: ss.escaped,
            connected: conn.is_some(),
            own: conn.is_none() && st.conn.as_ref().is_some_and(|c| c.ssid == b.raw.ssid),
            bssid: s(text::mac_text(&m)),
            vendor: s(view::vendor_full(&m)),
            series: st.slots.iter().position(|x| *x == Some(m)).map_or(-1, |i| i as i32),
        });
        let pair = |k: &str, v: String, warn: bool| Pair { key: s(k), value: s(v), warn };
        let mut left = vec![
            pair("CHANNEL", if b.band == Band::Other { format!("unknown channel · {} MHz", b.primary) } else { format!("{} · ch {} · {} MHz", b.band.text(), view::channel_cell(b), b.primary) }, false),
            pair("SPAN", view::span_text(b), false),
            pair("PHY", b.phy.full_in(b.band), false),
        ];
        let mut signal = format!("{} · quality {} %", view::dbm(b.raw.rssi), b.raw.quality);
        if let Some(c) = conn {
            if let Some(r) = st.rssi {
                signal = format!("{} now · quality {} %", view::dbm(r), c.quality);
            }
            signal.push_str(&format!(" · {}/{} Mb/s", c.rx_kbps / 1000, c.tx_kbps / 1000));
        }
        left.push(pair("SIGNAL", signal, false));
        left.push(pair("BEACON", format!("{:.1} ms ({} TU)", b.raw.beacon_period as f64 * 1.024, b.raw.beacon_period), false));
        if let Some(c) = b.ies.country {
            let code = text::clean(&String::from_utf8_lossy(&c.code), 2);
            let env = match c.env {
                b'I' => " · indoor",
                b'O' => " · outdoor",
                b' ' => " · indoor and outdoor",
                _ => "",
            };
            left.push(pair("COUNTRY", format!("{code}{env}"), false));
        }
        if let Some(l) = b.ies.bss_load {
            left.push(pair("LOAD", format!("{} · busy {:.0} %", text::count(l.stations as usize, "station", "stations"), l.utilization as f64 * 100.0 / 255.0), false));
        }
        let mut right = vec![pair("SECURITY", b.sec.label.clone(), b.sec.weak)];
        if !b.sec.akms.is_empty() {
            right.push(pair("AKM", b.sec.akm_suites.iter().map(akm_short).collect::<Vec<_>>().join(", "), false));
        }
        if !b.sec.pairwise.is_empty() || !b.sec.group.is_empty() {
            let mut c = if b.sec.pairwise.is_empty() { "no pairwise".to_string() } else { b.sec.pairwise.join(", ") };
            if !b.sec.group.is_empty() {
                c.push_str(&format!(" · group {}", b.sec.group));
            }
            if !b.sec.group_mgmt.is_empty() {
                c.push_str(&format!(" · mgmt {}", b.sec.group_mgmt));
            }
            right.push(pair("CIPHERS", c, b.sec.weak));
        }
        if !b.sec.pmf.text().is_empty() {
            right.push(pair("PMF", b.sec.pmf.text().into(), false));
        }
        let mut seen = format!("first {} · last {}", view::hms(&tz(b.first_ms)), view::hms(&tz(b.heard_ms)));
        if !b.fresh(now) {
            seen.push_str(&format!(" ({} s ago)", b.age(now) / 1000));
        }
        right.push(pair("SEEN", seen, !b.fresh(now)));
        if ss.hidden {
            right.push(pair("SSID", if b.raw.ssid.is_empty() { "hidden: length 0".into() } else { format!("hidden: {} NUL bytes", b.raw.ssid.len()) }, false));
        } else if ss.escaped {
            right.push(pair("SSID BYTES", text::hex(&b.raw.ssid, true), false));
        }
        let mut notes = b.sec.notes.clone();
        notes.extend(b.notes.iter().cloned());
        if !notes.is_empty() {
            right.push(pair("NOTES", notes.join("; "), true));
        }
        sync(&self.detail_left, left);
        sync(&self.detail_right, right);
    }

    fn summary(&self, st: &St, shown: &[&Bss], now: u64) -> SummaryInfo {
        let tz = &self.svc.tz;
        let mut x = SummaryInfo { conn: s("—"), nets: s("—"), busy: s("—"), scan: s("—"), ..SummaryInfo::default() };
        if st.blocked.is_some() {
            return x;
        }
        // CONNECTED
        match &st.conn {
            Some(c) => {
                x.conn = s(text::ssid(&c.ssid).text);
                x.conn_on = true;
                let b = st.air.get(&c.bssid);
                let mut sub = Vec::new();
                if let Some(b) = b {
                    sub.push(b.band.text().to_string());
                    sub.push(format!("ch {}", view::channel_cell(b)));
                }
                if let Some(r) = st.rssi.or(b.map(|b| b.raw.rssi)) {
                    sub.push(view::dbm(r));
                }
                x.conn_sub = s(sub.join(" · "));
                x.conn_tip = s(format!("BSSID {} · link quality {} % · receive {} / send {} Mb/s", text::mac_text(&c.bssid), c.quality, c.rx_kbps / 1000, c.tx_kbps / 1000));
            }
            None if st.conn_unknown => {
                x.conn = s("unknown");
                x.conn_sub = s("could not be read");
            }
            None if st.iface.is_some() && st.answered => {
                x.conn = s("not connected");
            }
            None => {}
        }
        // NETWORKS
        if st.answered {
            let filtered = st.band.is_some_and(|b| b != BandFilter::All) || !st.filter.trim().is_empty();
            x.nets = s(if filtered { format!("{} of {}", shown.len(), st.air.len()) } else { shown.len().to_string() });
            let ssids: HashSet<&[u8]> = shown.iter().filter(|b| !text::ssid(&b.raw.ssid).hidden).map(|b| &b.raw.ssid[..]).collect();
            x.nets_sub = s(text::count(ssids.len(), "SSID", "SSIDs"));
        }
        // BUSIEST CHANNEL
        let fresh: Vec<&Bss> = shown.iter().filter(|b| b.fresh(now)).copied().collect();
        let bands: Vec<Band> = match st.band.and_then(|b| b.band()) {
            Some(b) => vec![b],
            None => vec![Band::G24, Band::G5, Band::G6],
        };
        let found: Vec<(Band, u32, usize)> = bands.iter().filter_map(|&b| view::busiest(&fresh, b).map(|(c, n)| (b, c, n))).collect();
        match found.len() {
            0 => {}
            1 => {
                let (b, c, n) = found[0];
                x.busy = s(c.to_string());
                x.busy_sub = s(format!("{} · {}", b.text(), text::count(n, "network", "networks")));
            }
            _ => {
                x.busy = s(found.iter().map(|f| f.1.to_string()).collect::<Vec<_>>().join(" · "));
                x.busy_sub = s(format!("{} GHz", found.iter().map(|f| f.0.short()).collect::<Vec<_>>().join(" · ")));
            }
        }
        if !found.is_empty() {
            let per: Vec<String> = found.iter().map(|(b, c, n)| format!("{}: channel {c}, {}", b.text(), text::count(*n, "network", "networks"))).collect();
            x.busy_tip = s(format!("{}. The channel the most networks heard lately reach into, each counted over its whole width (on 2.4 GHz, channels overlap their neighbours).", per.join("; ")));
        }
        // LAST SCAN
        if let Some(t) = st.air.read_ms {
            x.scan = s(view::hms(&tz(t)));
        } else if st.scanning {
            x.scan = s("scanning…");
        }
        match &st.end {
            Some(ScanEnd::Complete) => x.scan_sub = s(format!("took {:.1} s", st.took_ms as f64 / 1000.0)),
            Some(ScanEnd::Failed(code, why)) => {
                x.scan_sub = s("throttled by Windows");
                x.scan_warn = true;
                let why = if why.is_empty() { String::new() } else { format!(": {why}") };
                x.scan_tip = s(format!("Windows did not scan (reason 0x{code:X}{why}); the list is what it heard before."));
            }
            Some(ScanEnd::TimedOut) => {
                x.scan_sub = s("no answer in 4 s");
                x.scan_warn = true;
                x.scan_tip = s("Windows did not say the scan ended within 4 s; the list was read anyway.");
            }
            Some(ScanEnd::Refused(e)) => {
                x.scan_sub = s(e.text());
                x.scan_warn = true;
            }
            None => {}
        }
        if let Some(e) = &st.error {
            x.scan_sub = s("failed");
            x.scan_warn = true;
            x.scan_tip = s(e);
        }
        x
    }

    fn status(&self, st: &St, n: usize) -> (String, bool) {
        if let Some(b) = st.blocked {
            return (panel(Some(b)).title.to_string(), true);
        }
        let mut parts = Vec::new();
        if let Some(i) = st.iface.and_then(|g| st.ifaces.iter().find(|i| i.guid == g)) {
            if !i.alias.is_empty() {
                parts.push(i.alias.clone());
            }
            parts.push(i.short());
        }
        if !st.answered {
            parts.push("scanning…".into());
            return (parts.join(" · "), false);
        }
        parts.push(format!("{n} BSS"));
        if let Some(t) = st.air.read_ms {
            parts.push(format!("scanned {}", view::hms(&(self.svc.tz)(t))));
        }
        parts.push(format!("every {} s", SCAN_MS / 1000));
        let mut warn = false;
        if let Some(e) = &st.error {
            parts.push(e.clone());
            warn = true;
        }
        (parts.join(" · "), warn)
    }

    fn table_note(&self, st: &St) -> String {
        if !st.answered {
            return "Looking for Wi-Fi networks…".into();
        }
        if st.air.is_empty() {
            return match &st.error {
                Some(e) => format!("No networks: {e}."),
                None => "No Wi-Fi networks heard.".into(),
            };
        }
        let band = st.band.unwrap_or(BandFilter::All);
        match (band.band(), st.filter.trim().is_empty()) {
            (Some(b), true) => format!("No networks on {} here.", b.text()),
            (_, false) => format!("No network matches \"{}\".", text::clean(st.filter.trim(), 60)),
            (None, true) => String::new(),
        }
    }

    // ---------- for tests ----------

    pub fn blocked(&self) -> Option<Blocked> {
        self.st.borrow().blocked
    }

    pub fn plotted(&self) -> Vec<Option<Mac>> {
        self.st.borrow().slots.to_vec()
    }

    pub fn scanning(&self) -> bool {
        self.st.borrow().scanning
    }

    /// Where a BSS is drawn in the channel view (its first segment).
    pub fn chan_shape(&self, m: &Mac) -> Option<Shape> {
        self.st.borrow().shapes.iter().find(|s| s.bssid == *m).cloned()
    }
}

/// An AKM in the detail: "SAE (8)" for the IEEE's own, the whole selector for another OUI.
fn akm_short(a: &crate::ie::Suite) -> String {
    match crate::security::akm_name(a) {
        Some(n) if a.0 == crate::ie::IEEE => format!("{n} ({})", a.1),
        Some(n) => format!("{n} ({})", crate::ie::suite_text(a)),
        None => format!("AKM {}", crate::ie::suite_text(a)),
    }
}

/// The panel instead of the work area.
pub fn panel(b: Option<Blocked>) -> PanelInfo {
    let note = s("VibeWiFi looks again when you come back to this window, and every 10 s.");
    match b {
        None => PanelInfo::default(),
        Some(Blocked::Consent) => PanelInfo {
            shown: true,
            title: s("Location access is off"),
            text: s("Windows lets apps see Wi-Fi networks only with location access on. Turn on Location services and Let desktop apps access your location."),
            button: s("Open location settings"),
            note,
        },
        Some(Blocked::NoService) => PanelInfo {
            shown: true,
            title: s("WLAN AutoConfig is not running"),
            text: s("Windows' WLAN AutoConfig service (WlanSvc) is stopped, so no app can see Wi-Fi networks. Start it in Services, or restart Windows."),
            button: s(""),
            note,
        },
        Some(Blocked::NoAdapter) => PanelInfo {
            shown: true,
            title: s("No Wi-Fi adapter"),
            text: s("Windows lists no Wi-Fi adapter on this computer. Plug one in, or turn it on in Device Manager."),
            button: s(""),
            note,
        },
        Some(Blocked::RadioOff) => PanelInfo {
            shown: true,
            title: s("Wi-Fi is off"),
            text: s("The Wi-Fi radio is turned off, so it hears no networks. Turn Wi-Fi on in Quick Settings or in Settings."),
            button: s("Open Wi-Fi settings"),
            note,
        },
    }
}

/// Bring a model in line with `rows`, touching only the rows that changed.
fn sync<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        if i < model.row_count() {
            if model.row_data(i).as_ref() != Some(&r) {
                model.set_row_data(i, r);
            }
        } else {
            model.push(r);
        }
    }
    while model.row_count() > n {
        model.remove(model.row_count() - 1);
    }
}
