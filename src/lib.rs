//! VibeWiFi: what the air is like here: networks, channels, signal. A VibeWare app: Rust and
//! Slint on the software renderer, one small exe, no runtime beside it.
//!
//! The engine is pure code: `ie` (the elements of a beacon), `channel` (frequencies, widths,
//! spans), `security` (what the AKMs are called), `scan` (the air: aging, history), `view`
//! (filter, order, cells), `chart` (the channel view and the signal chart in pixels), `export`
//! (CSV). `wlan` is Windows' WLAN API behind a trait (`fake` scripts it for the tests);
//! `controller` ties it all to the window, which only lays out and draws.

pub mod channel;
pub mod chart;
pub mod check;
pub mod cli;
// The command line's shared plumbing is the vibeware-cli library, the same for every
// VibeWare app; the module names are the ones these files had here.
pub use vibeware_cli::{cli_core, cli_guard, cli_runs};
pub mod controller;
pub mod export;
pub mod fake;
pub mod host;
pub mod ie;
pub mod launch;
pub mod oui;
pub mod portable;
pub mod prefs;
pub mod scan;
pub mod security;
pub mod text;
pub mod trust;
pub mod view;
pub mod wlan;

use serde::{Deserialize, Serialize};
use slint::ComponentHandle;

slint::include_modules!();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// At most this many networks are plotted at once (the chart's colour series).
pub const PLOT_MAX: usize = 6;

/// What the window remembers between runs (prefs.json in %APPDATA%\com.tedkj.vibewifi).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// "dark" or "light" once the user has picked one; until then the system's choice.
    pub theme: Option<String>,
    /// The interface picked, as its GUID ("" until one is picked: the connected one).
    pub interface: String,
    /// "all", "2.4", "5" or "6".
    pub band: String,
    /// The BSSIDs plotted, in their colour order ("24:4B:FE:00:53:58").
    pub plotted: Vec<String>,
    /// The table's order.
    pub sort: String,
    pub sort_desc: bool,
    /// "table" or "channels" (below the size where both fit).
    pub view: String,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs { theme: None, interface: String::new(), band: "all".into(), plotted: Vec::new(), sort: "signal".into(), sort_desc: true, view: "table".into() }
    }
}

impl Prefs {
    pub fn dark(&self) -> bool {
        match self.theme.as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => host::system_dark(),
        }
    }

    /// Only the values the window offers survive a hand-edited file; the rest fall back.
    pub fn sanitized(mut self) -> Prefs {
        let d = Prefs::default();
        if !matches!(self.theme.as_deref(), None | Some("dark") | Some("light")) {
            self.theme = None;
        }
        if !self.interface.is_empty() && wlan::parse_guid(&self.interface).is_none() {
            self.interface = String::new();
        }
        if view::BandFilter::from_name(&self.band).is_none() {
            self.band = d.band;
        }
        let mut seen = Vec::new();
        self.plotted.retain(|m| match text::parse_mac(m) {
            Some(mac) if !seen.contains(&mac) => {
                seen.push(mac);
                true
            }
            _ => false,
        });
        self.plotted.truncate(PLOT_MAX);
        if view::SortKey::from_name(&self.sort).is_none() {
            self.sort = d.sort;
            self.sort_desc = d.sort_desc;
        }
        if !matches!(self.view.as_str(), "table" | "channels") {
            self.view = d.view;
        }
        self
    }
}

/// The window with its basics wired: theme, version, copying. The controller adds the rest (the
/// theme switch too: it saves on the prefs thread).
pub fn window(prefs: prefs::Store<Prefs>) -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let p = prefs.load().sanitized();
    ui.global::<Theme>().set_dark(p.dark());
    ui.set_version(VERSION.into());
    ui.on_copy_text(|t| host::copy_text(&t).is_ok());
    Ok(ui)
}
