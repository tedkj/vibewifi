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

- Settings only, in `%APPDATA%\com.tedkj.vibewifi`.
- A CSV file only where you save one.
- The installer adds a Start menu shortcut and an entry in Installed apps. Uninstalling removes the
  app and leaves your settings where they are.

## What it connects to

Nothing. It asks Windows to scan for Wi-Fi networks every 10 seconds while it runs, which is
listening, not sending your data anywhere. When you press About's "Check this install", it fetches
VibeWiFi's signed release list from getvibeware.com to compare your install with it. The makers'
names come from the IEEE's public list of network adapter makers, built into the app
(`assets/oui/`).

## Download

Get the installer from [Releases](https://github.com/tedkj/vibewifi/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeWiFi.exe and its uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (right-click the file, Properties, Digital Signatures). The certificate is new, so
Windows SmartScreen may still warn before it runs. Compare the installer's SHA-256 with the one in
`SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeWiFi_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibewifi.exe`. `vendor/` holds Slint's `i-slint-core` 1.18.1
with one small repaint fix; `vendor/README.md` says what changed and why.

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
