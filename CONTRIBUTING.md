# Contributing

Thanks for helping. The most useful things right now, in order:

1. **Test reports from other distributions.** Install it, play one session, then open a
   [distro report](https://github.com/Cazacu02/eac-monitor/issues/new?template=distro_report.md).
   It helps even if everything worked.
2. **Bug reports**, especially false alarms (something normal reported as critical) and
   anything missed.
3. **Translations.**
4. Code.

## Before you paste a report

A report describes your machine: user name, folders, other programs that were running. Read
it first and replace anything you don't want public (for example `/home/yourname` →
`/home/user`). The sections that matter most for a bug are usually 1 (integrity), 2–3
(findings) and the matching lines in section 7 (events).

## Development setup

You need Python 3.10+, `pyflakes` and `shellcheck`. The unit tests don't need root or auditd:
they generate audit logs in the format the kernel writes.

```bash
make lint
make test
make dist        # builds the single-file installer in dist/
```

The end-to-end test uses the real kernel audit and nftables, with a copy of the Python
interpreter acting as a fake EAC at `/usr/local/bin/easyanticheat_eos`. It refuses to run if
a real EAC is installed there. Run it **in a throwaway VM**, never on your gaming machine:

```bash
sudo apt install auditd nftables     # or your distro's equivalent
sudo make e2e
```

## Project rules

- **Python: standard library only**, compatible with 3.10. The monitor must run on a fresh
  install without pip.
- **Shell: bash**, and `shellcheck` must pass.
- **Every user-visible string goes through the message catalog** (`MSG` in `src/eac-monitor`,
  and `MSG` in `src/eac-snapshot` for the update checks) in **every language**. The tests fail if a key or a `{placeholder}` is missing in one of
  them. The notifier and the installer have their own small string tables.
- **The report must stay honest.** If a change makes something invisible, it goes into the
  "What it cannot see" list. A session where monitoring was degraded must never get ✅.
- **Severity changes need a reason.** If you move something between critical, worth knowing
  and information, explain why in the pull request.
- Changes to the report format: run `make samples` and commit the updated `docs/sample-*.txt`.
- New behaviour gets a unit test (see `tests/test_monitor.py`: the `AuditLog` helper builds
  audit lines in a few calls; `tests/test_snapshot.py` builds update-check snapshots by hand).

## Adding a language

1. Copy the `"en"` block of `MSG` in `src/eac-monitor` and in `src/eac-snapshot` to a new code
   (for example `"de"`) and translate the values. Keep the keys and the `{placeholders}`.
2. Nothing to do for detection: `LANG=de_DE.UTF-8` picks `"de"` automatically.
3. Add the strings in `src/eac-monitor-notify` (the `S_*` variables) and in `install.sh`
   (the message table and the language detection).
4. Run `make test`: the catalog tests check that nothing is missing.

## Releases (maintainer)

1. Update `VERSION` in `src/eac-monitor`, `src/eac-snapshot` and `install.sh`, and add a section
   to `CHANGELOG.md`. Tests check that they all match.
2. Commit, then tag: `git tag v1.2.0 && git push origin main --tags`.
3. The release workflow runs the tests, builds `eac-monitor-install.sh` and its `.sha256`,
   and publishes them with the changelog section as release notes.
