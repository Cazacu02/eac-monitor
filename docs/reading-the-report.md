# Reading the report

Open a sample next to this page: [normal session](sample-report.txt) ·
[alert](sample-report-alert.txt) (made-up data).

## The verdict

| Verdict | Meaning |
|---|---|
| ✅ **NOTHING SUSPICIOUS** | monitoring was complete and nothing critical happened. There may still be a few "worth knowing" items: that is normal. |
| ⚠️ **N CRITICAL FINDINGS** | monitoring was complete and EAC did something it should not need to do. Read section 2. |
| ❓ **MONITORING INCOMPLETE** | the monitor cannot vouch for the session (see section 1). Findings that *were* recorded are still listed. |

## 1. Monitoring integrity

`[OK]` lines confirm that auditd ran with all rules, no events were lost, the rules did not
change, the firewall counters were attached to EAC's cgroup and audit actually caught EAC.

`[PROBLEM]` lines are why a session is ❓. The usual ones:

| Problem | Likely cause | What to do |
|---|---|---|
| only X of Y audit rules were loaded | a rule was rejected by your kernel or auditd version | run `sudo eac-monitor gen-rules --install` and look at the errors; please open an issue |
| N audit events lost | a burst bigger than the kernel queue | rare; if it repeats, open an issue with your hardware and the number |
| the auditd daemon was restarted | an update of the audit package, or someone restarted it | if you didn't, that is worth looking into |
| the audit rules changed during the session | you (or a program) loaded audit rules, or **someone removed ours** | if you didn't touch audit, consider `sudo eac-monitor lock on` |
| no audit events from the EAC binary | the EAC binary moved and the rules didn't follow, or EAC never really ran | `sudo eac-monitor gen-rules --install`, then `eac-monitor status` |
| the EAC process was not found in its control group | Epic changed the service layout | open an issue with `systemctl status easyanticheat_eos` |
| the analysis failed | a bug in the monitor | open an issue with the error text |

`[PARTIAL]` lines (firewall counters not attached, baseline taken late) don't make the
session incomplete, but one layer worked less well.

## 2. Critical findings

Each line says **what** happened, **to what**, and often **how many times**. The exact
events, with timestamps, are in section 7. Common ones:

| Finding | What it means | Before you panic |
|---|---|---|
| *Access to your personal files / mounted disks (/mnt)…* | EAC opened a file in a sensitive area | Is the game installed there? Paths containing `EpicGames`, `Fortnite`, Proton, Steam or Wine folders count as game files. For any other install folder, add it to `EXTRA_GAME_PATHS` in `/etc/eac-monitor.conf`. |
| *Access to the password hashes / Wi-Fi passwords / SSH keys…* | EAC opened one of those files. "FAILED — blocked" means the kernel refused | No innocent explanation is known. Keep the report. |
| *Write outside its own folders* | EAC created or modified a file outside `/var/lib/easyanticheat_eos` | Look at the path. A new EAC version could use a new folder; tell us in an issue. |
| *Launched a process* | EAC started another program (the command line is shown) | Not seen in normal sessions. Read the command line. |
| *Created a network socket / Connected to…* | the service itself used the network | Not seen in normal sessions: EAC talks to Epic through the game. |
| *Read / WROTE to the memory of …, ptrace on a process that is not the game* | access to the memory of a program other than the game | Check which program. A PID that "could not be identified" means it exited before it could be named. |
| *Used io_uring* | an interface that bypasses syscall auditing | Not seen in normal sessions. From that point the report may be blind to some file and network activity. |
| *Kernel/system operation* | module loading, mounts, namespaces, clock… | Not seen in normal sessions. |
| *eBPF programs … were NOT unloaded / Pinned eBPF objects* | kernel hooks that outlived EAC | Check `sudo bpftool prog` after the game is closed. |
| *The audit configuration changed* | audit rules were added or removed during the session | Was it you? If not, this is serious. Lock mode prevents it. |
| *System changes made by other programs… / New kernel module…* | the before/after snapshot differs | The process that made the change is shown when audit saw it. Package updates are listed separately as information. |
| *The firewall saw EAC network traffic* | packets from EAC's cgroup, counted by nftables | Not seen in normal sessions. The first packets are also logged, as separate *EAC packet: …* findings. |

## 3. Worth knowing

Behaviour that is normal for an anti-cheat and was seen in real Fortnite sessions, but that
you should know about:

- **Inspected other running programs (/proc)**: EAC reads `/proc/<pid>/exe` of other
  processes, which tells it which programs are running. This is how anti-cheats look for cheat
  tools. It means EAC knows what else you run while playing.
- **Attached to the game process with ptrace**: EAC Linux v2 works on the game from outside
  Wine. It reads and writes the game's memory and registers, and makes the game execute system
  calls for it (*syscall injection*). Only the game process is targeted. Any other target is
  critical.
- **Took a file descriptor from the game (pidfd_getfd)**: EAC copies one of the game's open
  files or sockets into its own process.
- **Loaded N eBPF programs**: kernel hooks. Judging by the names seen so far
  (`PtraceAccessCheck`, `PtraceTraceme`, `BpfMap`, `SchedProcessExec`, `MmapFile`,
  `FileMprotect`, `FileOpen`), they stop other programs from attaching to the game, protect
  EAC's eBPF maps, and watch program starts, file opens and memory mappings. While loaded they
  can observe the **whole system**, not just the game. They should be unloaded when EAC stops.
  The report checks that.

## 4. Summary

Counters for the session. In a normal session: writes only in its own folder, game file
accesses, a few other processes inspected, many `ptrace` operations and `bpf` calls, zero
network packets, zero memory access to other programs.

## 5. Details

The raw material behind the findings: files written, game files verified, informational
activity (grouped), EAC's processes, file descriptors held open (sampled), eBPF commands and
programs, EAC's own service log (`journalctl`), where the game connected (informational: that
traffic is encrypted), and system changes made by other programs during the session.

## 6. What this monitor cannot see

Read it once. It is the honest boundary of what any outside observer can know about EAC.

## 7. Events

One line per audit event attributed to EAC (`bpf` calls are counted, not listed):

```
14:13:20.004 pid=53517 ptrace SEIZE → FortniteClient- (…Shipping.exe) [PID 53563] … ok [eacm_mem]
14:13:20.004–14:13:20.010 pid=53517 ptrace PEEKDATA → FortniteClient- … ok [eacm_mem]  ×60
```

Time, PID of the EAC process, system call (and `ptrace` request), target or file, result
(`ok` / `FAILED(exit=…)`) and the audit rule that matched (`[eacm_…]`). Identical consecutive
events are merged into one line with a time range and `×N`. Very long sessions are cut at 4000
lines. The full data is in `/var/log/audit` (`sudo ausearch -k eacm_mem -i`, etc.) until
auditd rotates it.

## Update check reports

Update checks (`eac-snapshot`) write a shorter report with the same verdict style. Samples:
[normal update](sample-update-report.txt) · [alert](sample-update-report-alert.txt).

| Section | What is in it |
|---|---|
| header | why the check ran (an Epic/Fortnite update and what changed, a session, a periodic check) and the two snapshots it compares |
| 1. Critical changes | privileges, autostart, trust and boot changes that **no package update** explains, with the reason and, for text files, the lines that were added or removed |
| 2. Worth knowing | new packages, modules and services, config changes from updates, Easy Anti-Cheat's own files |
| 3. Routine | package upgrades and the files they changed, counted per package; regenerated caches |
| 4. Coverage notes | what could not be checked (no `bpftool`, no systemd, a home folder that could not be read…) |
| 5. What it cannot see | the limits of this kind of check |

Before you panic about a critical change: **changes you made yourself show up too** (a program
you installed by hand, a config file you edited, an SSH key you added). Check the time window
in the header. If you did not do it and the change is tagged `[Epic/EAC]`, keep the report
(`sudo eac-snapshot report`), roll back if you can (Timeshift) and share what you found.
To see everything, including routine changes: `sudo eac-snapshot diff BEFORE AFTER --all`
with the two snapshot names from the header.

## If you find something critical

1. **Download the report** (or `eac-monitor save latest`). It is deleted when the
   notification is dismissed.
2. Read the finding, then the matching events in section 7 (same time).
3. Rule out yourself: did you change audit rules, install something, or move the game at
   that moment?
4. If it looks like a **false alarm**, open a
   [bug report](https://github.com/Cazacu02/eac-monitor/issues/new?template=bug_report.md)
   with the relevant lines, and replace your user name and any private paths first.
5. If it looks **real**, stop playing until you understand it. Keep the report and, if you
   can, the audit logs (`sudo cp -a /var/log/audit ~/audit-backup`). Share what you found:
   others will want to know.
