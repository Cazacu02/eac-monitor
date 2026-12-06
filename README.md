# EAC Monitor

**See what Easy Anti-Cheat actually does on your Linux machine.**

[![CI](https://github.com/Cazacu02/eac-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Cazacu02/eac-monitor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platform: Linux x86_64](https://img.shields.io/badge/platform-Linux%20x86__64-informational)

🇷🇴 [Citește în română](README.ro.md)

When Fortnite runs on Linux, Epic installs **Easy Anti-Cheat Linux v2**: a systemd service
(`easyanticheat_eos`) that runs as **root**, loads eBPF programs into the kernel and attaches
to the game with `ptrace`. To make it work you also turn on Secure Boot and kernel lockdown.
That is a lot of trust to give to a closed-source program.

EAC Monitor does not try to look inside EAC. It watches **what EAC does to your system**,
using the kernel's own audit subsystem, the firewall and periodic sampling. Every time EAC
starts you get a notification. When it stops you get a verdict and a plain-language report
with a **Download report** button. If you don't download it, it deletes itself.

Between sessions it also watches for **Epic Games, Fortnite and EAC updates**. When something
Epic changes, it waits for the download to finish and the game to close, compares the whole
system with the previous snapshot and tells you if the update changed anything outside normal
package updates ([update checks](#update-checks)).

```
VERDICT: ✅ NOTHING SUSPICIOUS — EAC stayed within expected behaviour.
         5 things worth knowing are listed in section 3.

── 1. Monitoring integrity ─────────────────────────────────────────────
 [OK] auditd running (PID 38198), 80/80 eacm rules loaded at start
 [OK] no audit events lost
 [OK] the audit rules stayed unchanged
 ...
── 3. WORTH KNOWING (normal for an anti-cheat, but good to know) ───────
   1. Inspected other running programs (/proc): 3 processes — syncthing, redis-server, postgres
   2. Attached to the game process FortniteClient- (FortniteClient-Win64-Shipping.exe) with
      ptrace: attached, read memory ×60, wrote memory ×12, ran system calls ×6, ... detached
   3. Loaded 7 eBPF program(s) into the kernel: PtraceAccessCheck (lsm), FileOpen (lsm), ...
```

Full samples: [a normal session](docs/sample-report.txt) ·
[the same in Romanian](docs/sample-report.ro.txt) ·
[what an alert looks like](docs/sample-report-alert.txt) (made-up data).
Update checks: [a normal update](docs/sample-update-report.txt) ·
[the same in Romanian](docs/sample-update-report.ro.txt) ·
[an alert](docs/sample-update-report-alert.txt) (made-up data).

> **Not affiliated with Epic Games.** This is an independent, community tool. It is passive:
> it never touches the game or EAC and it cannot block anything. It only observes and reports.

---

## Contents

- [What it watches](#what-it-watches)
- [Requirements](#requirements)
- [Install](#install)
- [Using it](#using-it)
- [Update checks](#update-checks)
- [Reading the report](#reading-the-report)
- [What it cannot see](#what-it-cannot-see)
- [FAQ](#faq)
- [Uninstall](#uninstall)
- [Development](#development)
- [License and trademarks](#license-and-trademarks)

## What it watches

| Layer | How | What it catches |
|---|---|---|
| **Kernel audit** (`auditd`) | about 80 syscall rules, mostly scoped to the EAC binary and the processes it starts | opening files in sensitive places (your home folder, SSH/TLS/WireGuard keys, Wi-Fi and VPN passwords, `/etc/shadow`, sudoers, Docker, Bluetooth keys, your D-Bus session…); writes outside its own folder; starting programs; network sockets and connections; `ptrace`, `process_vm_readv/writev`, `pidfd_open/getfd` on other processes; kernel modules, `kexec`, mounts, eBPF, `io_uring`, `perf`, `fanotify/inotify`, `memfd_secret`; 32-bit syscalls (a known trick to dodge auditing) |
| **System-wide watches** | audit rules on persistence locations | changes by *anyone* to cron, systemd units, sudoers, PAM, shell startup files, `ld.so.preload`, udev rules, package repositories (apt/dnf/pacman/zypper), `/usr/local/bin`, SSH `authorized_keys`, the audit config itself |
| **Firewall counters** (`nftables`) | a counter on the EAC service's cgroup | every network packet sent or received by EAC itself, even if a socket slipped past audit |
| **Sampling** (`/proc`, every 1–5 s) | processes in the EAC cgroup, open files, sockets | foreign processes in EAC's group, sensitive files or network sockets held open |
| **Integrity snapshot** | before EAC starts vs after it stops | kernel modules, eBPF pins, security sysctls (`kexec`, `ptrace_scope`, `kptr_restrict`…), lockdown mode, root listening ports, firewall rules, mounts, the files above |
| **eBPF listing** (optional, `bpftool`) | 15 s and 2 min after EAC starts | which eBPF programs EAC loaded and where they hook; whether they were unloaded at the end |
| **Self-protection** | health checks every 30 s | lost audit events, auditd restarts, audit rules removed or changed, changes to the monitor itself. Optional **lock mode** makes the rules immutable until reboot |
| **Update checks** (`eac-snapshot`, between sessions) | a cheap check every 5 min; a full snapshot when Epic, Fortnite or EAC change, after every session and every 12 h | software installed or changed outside the package manager, new services and autostart entries, setuid binaries, sudoers/polkit/PAM/repository changes, kernel modules, eBPF programs, open ports, boot and kernel security settings |

Every finding is sorted into one of three tiers:

- **CRITICAL**: should never happen. Examples: reading your SSH keys, writing a cron job,
  connecting to the internet from the service, touching another program's memory, loading a
  kernel module.
- **WORTH KNOWING**: normal for an anti-cheat, but you deserve to know about it. Examples:
  inspecting which programs are running, `ptrace` on the game, loading eBPF hooks.
- **Information**: routine activity (reading libraries, its own `/proc` entries…).

The verdict is ✅ **nothing suspicious**, ⚠️ **N critical findings**, or ❓ **monitoring
incomplete**. ❓ means the monitor could not guarantee it saw everything: events were lost,
rules changed, auditd restarted or EAC left no trace. An incomplete session is never shown as ✅.

How it works in detail: [docs/how-it-works.md](docs/how-it-works.md).

## Requirements

- Linux **x86_64** with **systemd**, and **EAC Linux v2** (`easyanticheat_eos.service`),
  which the Epic Games launcher installs together with Fortnite
- Python **3.10+**, `auditd`, `nftables` (the installer installs them)
- A desktop with notifications (`notify-send` / libnotify). The **Download report** button
  needs libnotify 0.7.9 or newer. Without buttons the report is kept for 3 days and you read
  it with `eac-monitor show`.
- Optional: `bpftool`, to list EAC's eBPF programs

**Tested** on Linux Mint 22.3 (Ubuntu 24.04 base, kernel 7.0) with a real EAC Linux v2 +
Fortnite session. The automated tests and the end-to-end test run on Ubuntu 24.04.

**Should work, not tested yet:** Ubuntu, Debian, Fedora, CachyOS/Arch, openSUSE, Bazzite
(the installer knows apt, dnf, pacman, zypper and rpm-ostree). If you try one of these, please
[report how it went](https://github.com/Cazacu02/eac-monitor/issues/new?template=distro_report.md).
That is the most useful contribution right now.

## Install

**Option 1: single-file installer** (from [Releases](https://github.com/Cazacu02/eac-monitor/releases/latest))

```bash
wget https://github.com/Cazacu02/eac-monitor/releases/latest/download/eac-monitor-install.sh
wget https://github.com/Cazacu02/eac-monitor/releases/latest/download/eac-monitor-install.sh.sha256
sha256sum -c eac-monitor-install.sh.sha256
less eac-monitor-install.sh        # it runs as root: read it first
sudo bash eac-monitor-install.sh
```

**Option 2: from source**

```bash
git clone https://github.com/Cazacu02/eac-monitor.git
cd eac-monitor
sudo ./install.sh
```

Installer options: `--lang en|ro` (default: from your system language), `--uninstall`,
`--extract DIR` (only unpack the files, install nothing).

What the installer does, in 7 steps it prints as it goes:

1. installs `auditd`, `nftables` and `python3` if missing (and checks Python ≥ 3.10)
2. cleans up older versions, if any
3. installs the monitor and `eac-snapshot` in `/usr/local/sbin` and writes `/etc/eac-monitor.conf`
   (an existing config is kept; new settings are added)
4. raises auditd's log size (8 × 50 MB, rotated) and loads the audit rules from
   `/etc/audit/rules.d/eac-monitor.rules`. The original `auditd.conf` is backed up.
5. installs two systemd services that start and stop **together with EAC**, and the
   [update check](#update-checks) timer
6. installs the notifier in your desktop session (XDG autostart) and starts it
7. checks that everything is in place and prints `eac-monitor status`

Running it again upgrades in place and keeps your settings.

## Using it

There is nothing to do: start Fortnite as usual.

- 🛡️ **Monitoring started**: shown when EAC starts.
- ⚠️ **EAC is running UNMONITORED**: shown if EAC runs for 20 s without the monitor.
- When the game closes and EAC stops: ✅ / ⚠️ / ❓ with **Download report**. The report is
  saved to your Downloads folder as `eac-report-<date>.txt`. If you dismiss the notification
  instead, the report is deleted. Reports that were never shown (for example, you were logged
  out) are deleted after 3 days.

Try it without EAC: `sudo eac-monitor simulate 20` runs a 20-second test session and sends
the same notifications.

| Command | What it does |
|---|---|
| `eac-monitor status` | health check: auditd, audit rules, lock, services, nftables, bpftool, EAC, active session, pending reports |
| `eac-monitor reports` | reports that were not downloaded yet |
| `eac-monitor show [ID\|latest]` | print a report in the terminal |
| `eac-monitor save [ID\|latest] [DIR]` | copy a report (default: Downloads) |
| `sudo eac-monitor simulate [seconds]` | test session without EAC |
| `sudo eac-monitor gen-rules [--install]` | print or reinstall the audit rules |
| `sudo eac-monitor lock on\|off` | lock the audit rules during EAC sessions (see below) |
| `eac-monitor --version` | version |

### Configuration: `/etc/eac-monitor.conf`

| Key | Default | Meaning |
|---|---|---|
| `USER` | the user who ran `sudo` | who gets the notifications and can read the reports |
| `LANGUAGE` | `auto` | report and notification language: `en`, `ro` or `auto` |
| `EAC_BIN` | `/usr/local/bin/easyanticheat_eos` | EAC binary; updated automatically from the systemd unit if Epic moves it |
| `EAC_UNIT` | `easyanticheat_eos.service` | EAC's systemd unit |
| `SAMPLE_INTERVAL` | `5` | seconds between samples of EAC's processes, files and sockets |
| `BPF_SNAPSHOT` | `yes` | list EAC's eBPF programs with `bpftool` (read-only). `no` = the monitor never touches eBPF while the game runs |
| `RETENTION_DAYS` | `3` | days to keep reports that were never shown |
| `EXTRA_GAME_PATHS` | empty | extra folders to treat as game files, separated by `:` |
| `LOCK_AUDIT` | `no` | lock mode, set it with `eac-monitor lock on\|off` |
| `UPDATE_CHECK` | `yes` | [update checks](#update-checks) between sessions (`eac-snapshot updates on\|off`) |
| `UPDATE_NOTIFY` | `updates` | `updates`: every Epic/Fortnite update and Epic-related critical changes · `attention`: only critical changes · `all`: also critical changes not related to Epic · `off` |
| `FORTNITE_DIRS`, `LAUNCHER_PATHS` | empty | Fortnite folders and launcher files, if they are not found automatically, separated by `:` |
| `UPDATE_STABLE_MINUTES` | `10` | after a change, wait until nothing changed for this long |
| `UPDATE_REFRESH_HOURS` | `12` | compare at least this often, even if nothing Epic changed |
| `SNAPSHOT_KEEP` | `12` | automatic snapshots to keep |

### Lock mode

Root can delete audit rules, and EAC runs as root. Without lock mode the monitor **detects**
that and marks the session ❓ incomplete, but it cannot prevent it. With
`sudo eac-monitor lock on`, the rules are made immutable (`auditctl -e 2`) at every EAC start.
After that nobody, not even root, can change or remove them until the next reboot.

The cost: until you reboot, no program can change audit rules, and that includes upgrades of
EAC Monitor itself. `lock off` stops locking at future sessions. A lock that is already active
stays until reboot.

## Update checks

EAC Monitor watches EAC while it runs. **Update checks** cover the time in between: what the
Epic Games launcher, a Fortnite patch or an EAC update changed on your system.

- Every 5 minutes, `eacm-updates.timer` runs a cheap check of the Fortnite build (read from
  the game's `.exe`), the launcher's files, the EAC binary and unit, Epic packages (deb, rpm,
  pacman, flatpak, snap) and Proton runtimes. It starts no programs.
- When one of them changes, it waits until nothing has changed for 10 minutes and the game and
  EAC have stopped. Then it takes a snapshot of the system and compares it with the previous
  one. The same comparison also runs after every Fortnite session and every 12 hours.
- Every changed file is checked against the package manager. Changes from a normal system
  update are **routine**. These are **critical**: a binary no package owns, a package file
  changed without an update, a new sudoers rule, service, autostart entry or SSH key, a setuid
  binary, a kernel module, an eBPF program, an open port, a changed boot or kernel security
  setting. An update of Easy Anti-Cheat's own files is *worth knowing*, not critical.
- You get a notification for every Epic/Fortnite update (🔄 *Fortnite updated:
  Release-33.11… · 0 critical*), and for Epic-related critical changes found after a session.
  It comes with the same **Download report** button.

| Command | What it does |
|---|---|
| `sudo eac-snapshot status` | on/off, what it found (Fortnite version, launcher, EAC…), recent checks |
| `sudo eac-snapshot report [N]` | show a check report (`--list` lists them) |
| `sudo eac-snapshot check --now` | compare right now, without waiting |
| `sudo eac-snapshot updates on\|off` | turn update checks on or off |
| `sudo eac-snapshot guard [label]` | manual before/after: snapshot, you update or play, snapshot, report |
| `sudo eac-snapshot take` · `diff [A [B]]` · `list` | manual snapshots and comparisons |

Snapshots stay in `/var/lib/eac-monitor/snapshots` (root only, a few MB each, the last 12 are
kept). The contents of sensitive files (`/etc/shadow`, SSH host keys, Wi-Fi and VPN
configurations…) are never stored, only their hash. Home folders are read with your own
permissions. With `bpftool` installed, eBPF programs are listed by name and attach point.
Samples: [a normal update](docs/sample-update-report.txt) ·
[an alert](docs/sample-update-report-alert.txt) (made-up data).

## Reading the report

The report has 7 sections: monitoring integrity, critical findings, worth knowing, a summary
table, details (files, processes, eBPF, network), what the monitor cannot see, and the full
list of EAC's audit events.

What a **normal** Fortnite session looked like in testing:

| You will see | Why it is normal |
|---|---|
| *Inspected other running programs (/proc)* | EAC looks at which programs are running (`/proc/<pid>/exe`) to spot cheat tools |
| *Attached to the game with ptrace… syscall injection* | EAC Linux v2 inspects and protects the game from outside Wine: it reads and writes the game's memory and makes the game run system calls on its behalf |
| *Took a file descriptor from the game (pidfd_getfd)* | it copies one of the game's open file handles into its own process (which one is not visible) |
| *Loaded 7 eBPF programs* | judging by their names: hooks that stop other programs from attaching to the game (`PtraceAccessCheck`, `PtraceTraceme`), protect EAC's own eBPF maps (`BpfMap`) and see program starts, file opens and memory mappings (`SchedProcessExec`, `FileOpen`, `MmapFile`, `FileMprotect`). While loaded they can observe the **whole system**. They are unloaded when EAC stops. |
| *Game files accessed* (`openat2`) | module verification: it checks every library the game loads |
| Writes only in `/var/lib/easyanticheat_eos` | its own folder |
| **No network** from the service | EAC talks to Epic through the game, not directly |

Anything in **CRITICAL** deserves a look. Start with the *Details* section and the event list
(section 7) to see exactly what happened and when. More:
[docs/reading-the-report.md](docs/reading-the-report.md).

## What it cannot see

The report includes this list too, because a monitor that hides its limits is worse than none:

- **Data sent through the game.** EAC talks to the game over a local socket, and the game
  talks to Epic over encrypted traffic. Anything could leave on that channel.
- **What the eBPF programs read inside the kernel.** You see that they exist and where they
  hook, not what they collect.
- **Ordinary reads** outside sensitive areas (for example `/etc`, `/usr`) are not recorded.
- **Brief reads of other processes' private `/proc` data** (for example `/proc/<pid>/environ`)
  are only seen if the file is still open when EAC is sampled. Memory access through
  `ptrace` / `process_vm_*` is always recorded.
- **`io_uring`** operations bypass syscall auditing. If EAC uses io_uring, that alone is
  reported as critical.
- **A kernel-level adversary.** Code running inside the kernel (a module or eBPF program) can
  in principle hide from audit. The monitor would see the module being loaded, and the eBPF
  programs being loaded, but not what they do afterwards.
- **Between sessions**, update checks see changes, not intent, and compare `/usr`, `/opt` and
  `/boot` by size, times and owner (fast), not by content hash. Each update report lists its
  own limits.

## FAQ

**Will this get me banned?**
Nobody outside Epic can promise that. What is true: the monitor never touches the game or
EAC. No injection, no `ptrace`, no hooks. It reads the kernel audit log and `/proc`, as any
administration tool does. The only time it touches eBPF is the read-only `bpftool` listing,
and `BPF_SNAPSHOT=no` turns that off. EAC can see that auditd is running, like on any
company laptop. It has been used on the author's machine with Fortnite without problems so
far. That is not a guarantee.

**Does it send data anywhere?**
No. There is no network code in it. Reports stay in `/var/lib/eac-monitor/reports`
(readable by root and your user's group) until you download or dismiss them.

**Does it slow down the game?**
It is designed to be light: most audit rules only match the EAC binary, the sampler wakes once
per second, and the heavy analysis runs after EAC stops. No slowdown was noticed in testing,
but it has not been benchmarked. Update checks never run while the game or EAC runs, use idle
CPU and disk priority, and the 5-minute check only reads a few files.

**Can it block EAC from doing something bad?**
No. It is a monitor, not a sandbox. If a report worries you, stop the game, keep the report,
and decide for yourself (for example: uninstall the game, which removes the EAC service).

**Why does it need root?**
Kernel audit and nftables need root. The two services run as root, but the notifier runs as
your user, and you can read reports without `sudo`.

**What about Steam games with Easy Anti-Cheat?**
Most Proton games use the EAC runtime *inside* Wine, as your user, without a root service, so
there is nothing for this tool to watch. EAC Monitor is for the root `easyanticheat_eos`
service (EAC Linux v2). Any game that installs that service should work.

**Another language?**
English and Romanian are built in. Adding a language means translating the message catalog
in `src/eac-monitor` and a few strings in the notifier and installer. The tests check that
no key or placeholder is missing. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Uninstall

```bash
sudo eac-monitor-uninstall
```

This removes the services, audit rules, firewall table, notifier, config and reports, and
restores the original `auditd.conf`. `auditd` and `nftables` stay installed. If lock mode
was active, the audit rules stay loaded until the next reboot.

## Development

```bash
make lint      # pyflakes + bash -n + shellcheck
make test      # unit tests (no root, no auditd needed: audit logs are synthesised)
make dist      # build dist/eac-monitor-install.sh + .sha256
make samples   # regenerate docs/sample-*.txt
sudo make e2e  # end-to-end test with real audit rules and a fake EAC. Use a throwaway VM.
```

```
src/eac-monitor             the monitor (Python 3.10+, standard library only)
src/eac-monitor-notify      desktop notifier (bash, runs as your user)
src/eac-monitor-uninstall   uninstaller
src/eac-snapshot            update checks: snapshots and comparison (Python 3.10+, stdlib only)
src/eacm-pre|session.service  systemd units bound to easyanticheat_eos.service
src/eacm-updates.*          the timer and service that run `eac-snapshot check`
install.sh                  installer (reads src/; the release version embeds it)
tools/                      build-installer.sh, make-samples.py
tests/                      unit tests; tests/e2e: end-to-end test with a fake EAC
docs/                       how it works, reading the report, sample reports
```

Contributions are welcome, especially test reports from other distros. See
[CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md).

## License and trademarks

[MIT](LICENSE). Easy Anti-Cheat, Epic Games and Fortnite are trademarks or registered
trademarks of Epic Games, Inc. This project is not affiliated with, endorsed by or sponsored by
Epic Games. It does not modify, reverse-engineer or redistribute any Epic software: it only
observes, from the outside, what happens on the user's own computer.
