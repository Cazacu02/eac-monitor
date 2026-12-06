# Security policy

EAC Monitor runs as **root** and parses data that other programs can influence (file names,
command lines, audit records). A bug here can be a real security problem, so reports are very
welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security** tab → **Report a vulnerability**
([direct link](https://github.com/Cazacu02/eac-monitor/security/advisories/new)).

Include the version (`eac-monitor --version`), your distribution, and steps to reproduce.
You should get an answer within a week. Fixes are released as soon as they are ready, and
you are credited unless you prefer otherwise.

## Supported versions

Only the latest release gets fixes.

## What counts

Examples of what is in scope:

- privilege escalation through the services, the notifier or the report files
- a way to make the report lie: forged lines, hidden events, or a ✅ verdict for a session
  that should be ⚠️ or ❓
- a way for a process to disable or blind the monitor **without** the session being marked
  ❓ incomplete
- installer problems: unsafe temporary files, wrong permissions, damage to existing system
  configuration

Out of scope: vulnerabilities in Easy Anti-Cheat or the game (report those to Epic Games), and
the limits already listed in the README under "What it cannot see".

## Design notes for reviewers

- Every string taken from audit records or `/proc` passes through `clean()`, which escapes
  control characters, so a crafted file name cannot inject lines into the report.
- Notification text is escaped (`notify_safe`), because notification servers interpret markup.
- Reports are written to `/var/lib/eac-monitor/reports` (mode `2770`, group of the configured
  user, files `0660`). The summary file is written last, so the notifier never reads a partial
  report.
- The monitor does not use the network and does not execute anything taken from the data it
  parses.
- `eac-snapshot` (update checks) runs as root from `eacm-updates.timer`. It reads home folders
  in a child process that runs as that user, so links planted there cannot make root read files
  the user could not. It never stores the contents of sensitive files (only their hash), keeps
  snapshots in a root-only folder (`0700`) and refuses a snapshot folder that other users can
  write. Strings from the system go through `clean()` before they reach a report or a
  terminal, and its reports reach the notifier through the same folder and permissions as the
  session reports. The 5-minute check starts no program.
