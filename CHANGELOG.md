# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Update checks** (`eac-snapshot`): between sessions, EAC Monitor notices when Epic Games,
  Fortnite or EAC change (the Fortnite version is read from the game's `.exe`). It waits until
  the download finishes and the game closes, then compares the whole system with the previous
  snapshot: packages, services, kernel modules, eBPF programs, listening ports, setuid binaries,
  boot and kernel security settings, system files and autostart places in home folders. Every
  changed file is checked against the package manager, so a normal update is routine while
  software installed or changed outside it is critical. It also checks after every Fortnite
  session and every 12 hours.
- `eacm-updates.timer`: a cheap check every 5 minutes that starts no program (it reads the
  dpkg database and a few files directly), at idle CPU and disk priority, never while the game
  or EAC runs.
- Update reports go through the same notifier (with **Download report**) and the same
  `eac-monitor reports/show/save`, in English and Romanian.
- `sudo eac-snapshot guard`: a manual before/after check around anything you want to test.
- New settings: `UPDATE_CHECK`, `UPDATE_NOTIFY`, `FORTNITE_DIRS`, `LAUNCHER_PATHS`,
  `UPDATE_STABLE_MINUTES`, `UPDATE_REFRESH_HOURS`, `SNAPSHOT_KEEP`.
- Sample update reports in `docs/` and unit tests for the update checks.

### Changed
- `eac-monitor status` shows the update checks and their last result.
- The audit rules also watch `/usr/local/sbin/eac-snapshot` (self-protection).
- The installer installs and enables the update checks, and removes the stand-alone
  `eac-snapshot` preview if it finds one; the uninstaller removes them.

## [1.1.0] - 2026-12-05

First public release.

### Added
- Three severity tiers in the report: **critical**, **worth knowing** (normal for an
  anti-cheat, but good to know) and **information**. A normal Fortnite session is now ✅
  with a short "worth knowing" list instead of a wall of alerts.
- `ptrace` and `pidfd` targets are named (game, Wine process, other program) with a summary
  of the operations, including an explanation of syscall injection.
- The `/proc` inventory of other programs is grouped into one line; routine reads are grouped
  per directory; repeated events are collapsed (`t1–t2 … ×N`).
- English and Romanian, auto-detected or set with `LANGUAGE`.
- Lock mode: `eac-monitor lock on|off` makes the audit rules immutable during EAC sessions.
- `status`, `reports`, `show` and `save` work without root.
- Multi-distro installer (apt, dnf, pacman, zypper; instructions for rpm-ostree) and a
  single-file installer with a SHA-256 checksum for GitHub Releases.
- Coverage of `pidfd_open`, `fchmodat2`, `setxattrat`/`removexattrat`, and the package
  repository folders of dnf, pacman and zypper.
- Documented limitation: brief reads of other processes' private `/proc` data.
- Unit tests (no root needed), an end-to-end test with a fake EAC and real audit rules
  (including a tampering scenario), CI and release workflows.

### Changed
- Kernel modules loaded by the monitor's own firewall counters are no longer reported.
- The rules file is named `eac-monitor.rules`, so `augenrules` applies its backlog settings.
- Integrity changes made by package managers are reported as information, not as alerts.
- The legacy cleanup in the installer only runs if files from the pre-1.0 prototype exist.

### Fixed
- Events from before EAC started could be attributed to it.
- A session with no captured EAC activity could get an "OK" verdict. It is now "incomplete".
- Folder rules did not cover disks mounted after the rules were loaded. Rules are now
  reloaded at the start of a session when the mounts change.

## [1.0.0] - 2026-12-05

Private first version (not published): audit rules scoped to EAC, nftables counters on
the EAC cgroup, periodic sampling, before/after integrity snapshot, desktop notifications
and a report that deletes itself if it is not downloaded.

[Unreleased]: https://github.com/Cazacu02/eac-monitor/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/Cazacu02/eac-monitor/releases/tag/v1.1.0
