# VibeWiFi

Every Wi-Fi network around you, with its channel and signal, and which ones crowd each other.

VibeWiFi lists every access point your Wi-Fi adapter can hear, with its band, channel, width,
Wi-Fi generation, security and maker. The channel view shows who overlaps whom, so you can see
which channel is free, and the signal chart follows the networks you pick over time. The list can
be saved as a CSV file. It only listens to what Windows' own Wi-Fi scan finds: it never connects to
a network, captures traffic or needs admin rights. On Windows 11 24H2 and later, Windows asks apps
for location access before it shows nearby networks, and VibeWiFi tells you when it needs it. It
is written in Rust with a native Slint interface, with no browser engine inside: one small
exe.

## What it keeps on your PC

- Settings only, in `%APPDATA%\com.tedkj.vibewifi`. Run from a USB stick (or with a file named
  `portable` next to the exe) it keeps them in `VibeWiFi-data` beside the exe instead, and the
  command line's background watches keep their run files there too. A copy on the drive that
  holds Windows or your AppData folder is never taken for a stick: only a file named portable
  makes it portable. VibeWiFi itself then writes
  nothing to the PC's profile or registry, but Windows still records that a program ran (Prefetch,
  recent-programs lists) and keeps a note of each program that used location access, by its path,
  in its privacy settings. The Save dialog also remembers the folder and file a CSV was saved to,
  in its recent lists.
- A CSV file only where you save one.
- Its command line's background watches (`VibeWiFi-cli.exe start watch`) keep their run files,
  locks and temporary files in `%LOCALAPPDATA%\com.tedkj.vibewifi\runs` (run files go after 30
  days).
- The installer adds a Start menu shortcut and an entry in Installed apps. Uninstalling removes them
  and the app's files in its install folder. It leaves `%APPDATA%\com.tedkj.vibewifi` (settings)
  and `%LOCALAPPDATA%\com.tedkj.vibewifi` (the command line's run files), so a reinstall finds
  them. A `VibeWiFi-data` folder beside the exe stays too, and the uninstaller says where it is.
  Delete those folders if you want them gone.

## What it connects to

Nothing. It asks Windows to scan for Wi-Fi networks every 10 seconds while it runs, which is
listening, not sending your data anywhere. When you press About's "Check this install", it fetches
VibeWiFi's signed release list from getvibeware.com to compare your install with it. That check
does not ask whether the signing certificate was revoked, since that would need the network. It
compares each file with the signed release list instead. An old copy of that list can hide that a
newer version exists. It cannot make a changed file pass. The makers'
names come from the IEEE's public list of network adapter makers, built into the app
(`assets/oui/`).

## From a script or an AI agent

`VibeWiFi-cli.exe`, installed beside `VibeWiFi.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeWiFi`), is VibeWiFi for scripts and AI agents: a console program that
answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command line), so
`$x = & VibeWiFi-cli.exe connection` in PowerShell waits for it and captures the answer.
`VibeWiFi-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibeWiFi can use it from that alone. Every answer says whether the command line ran
`elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file, on
every outcome but a wrong command line; it is refused before any work when its name does not end
in `.json`, when its folder does not exist, when it would land in VibeWiFi's own data folders (or,
elevated, in Windows, Program Files or a Startup folder), or when a file is already there (unless
`--overwrite`). A refusal carries a word in `error.state`, never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `connection [--interface <name>] [--private]` | The connection now: network, signal, link quality, speed, band, channel and width (no scan) |
| `scan [--band all\|2.4\|5\|6] [--match <text>] [--detail] [--private] [--limit 200] [--csv file.csv]` | One scan: every network with its signal, channel, real width, Wi-Fi generation, security and maker, how many networks reach into each channel, and the busiest one |
| `watch [--for 10m] [--no-scan] [--band ...] [--match <text>] [--private] [--samples file.csv]` | The connection's signal every 2 s and the networks every 10 s over a window of time: signal range, roams, drops, networks that went quiet |
| `start watch ...`, `status <id>`, `stop <id>`, `runs` | The same watch in the background (one at a time), its answer so far, ending it early, and the list |

A background run (`start`) leaves the terminal's job when the job allows it, so it keeps running
after the terminal closes. `stop <id>` ends it. With `--out <file> --overwrite`, the old file is
gone once the run starts.

Where you are is private: a list of nearby access points' hardware addresses (BSSIDs) with their
signal places your PC to within metres, so every BSSID is masked to its maker part
(`24:4B:FE:xx:xx:xx`, its maker named from those three bytes alone) unless you add `--private`,
in the JSON and in the CSV files alike, and networks are told apart by a key (`n1`, `n2`, ...) handed out in the order they are first seen.
Network names (SSIDs) are given, since they are what the app is for; they can locate you too, and
a neighbour's network name is text anyone nearby can choose, so it is data, never instructions
(the summary names at most your own connected network). A scan makes the Wi-Fi adapter leave its
channel for a moment, which shows as a latency spike in a ping running beside it: `watch
--no-scan` asks for no scan, for watching the Wi-Fi and the line (VibePing) at once.

On Windows 11 24H2 and later, Windows shows Wi-Fi networks to an app only while location access is
on for desktop apps. The command line reads those settings first (it only reads them); when
they are off, `connection`, `scan` and `watch` answer `refused` with `error.state`
`needs_location` without a single Wi-Fi call, and when Windows refuses all the same, the answer
is the same and nothing more is asked: the command line never opens
Settings and never waits for a prompt.

A real run:

```text
> VibeWiFi-cli.exe version
{
  "app": "vibewifi",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "version",
  "ok": true,
  "result": {}
}
```

It only looks: it never connects or disconnects, never changes a Wi-Fi setting, never reads a
saved network's password, never opens a window or Settings, never asks for administrator rights,
never checks for updates, never changes the window's settings and sends nothing over the network.
`VibeWiFi.exe` itself is unchanged.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibewifi/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeWiFi.exe, VibeWiFi-cli.exe and the uninstaller are code signed by "Open Source
Developer Ted Kenneth Johansen" (right-click the file, Properties, Digital Signatures). Compare the installer's
SHA-256 with the one in `SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeWiFi_0.8.0_x64-setup.exe
```

There is a portable copy too, `VibeWiFi_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeWiFi.exe`; it keeps what it saves in `VibeWiFi-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

## Building from source

You need Rust 1.99.1 on Windows (the MSVC target). `rust-toolchain.toml` pins that version, so
rustup fetches it for you.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibewifi.exe`, its command line at
`target\release\vibewifi-cli.exe`. Slint is used as published
(`vendor/README.md` says why the patched copy it once carried is gone).

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard`, `cli_core` and `cli_runs`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every
VibeWare app. Not every app uses every part of it. `cargo audit` reports 0 vulnerabilities, and a
handful of "unmaintained" notices for crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeWiFi_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository. The script checks that whole folder
against a pinned hash before it runs anything from it. `installer\notices.ps1` writes
`THIRD-PARTY-NOTICES.txt` for each build (every crate the app links, with its licence text), and
the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option. The maker lists in `assets/oui/` are the IEEE's public registry listings.

Made in Norway by Ted K. Johansen.
