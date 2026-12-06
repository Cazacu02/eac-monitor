#!/bin/bash
# SPDX-License-Identifier: MIT
# ============================================================================
#  EAC Monitor — installer
#  See what Easy Anti-Cheat (Linux v2) does on your system, with a report after
#  every session.
#
#  From a git checkout:          sudo ./install.sh
#  Single-file release:          sudo bash eac-monitor-install.sh
#  Options:  --lang en|ro   --uninstall   --extract DIR (developers)
# ============================================================================
set -uo pipefail
VERSION="1.1.0"
# shellcheck disable=SC2034  # used by extract_files in a git checkout
FILES=(eac-monitor eac-monitor-notify eac-monitor-uninstall eacm-pre.service eacm-session.service
       eac-snapshot eacm-updates.service eacm-updates.timer)

# >>> FILES — tools/build-installer.sh replaces this block in the single-file release
extract_files() {
    local here f
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    for f in "${FILES[@]}"; do
        cp "$here/src/$f" "$1/$f" || return 1
    done
}
# <<< FILES

# ---------------------------------------------------------------- language
L=""
ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --lang) L="${2:-}"; shift 2 ;;
        --lang=*) L="${1#--lang=}"; shift ;;
        *) ARGS+=("$1"); shift ;;
    esac
done
set -- "${ARGS[@]+"${ARGS[@]}"}"
if [ -z "$L" ]; then
    case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ro*) L=ro ;; *) L=en ;; esac
fi
[ "$L" = "ro" ] || L=en

declare -A EN=(
    [need_root]="Run with sudo:  sudo bash %s"
    [need_user]="Run it with sudo from your normal account (not directly as root)."
    [need_systemd]="EAC Monitor needs systemd (the EAC service is a systemd unit)."
    [extracted]="Files extracted to %s"
    [s1]="1/7 Required packages"
    [installing]="Installing: %s"
    [pkg_fail]="package installation failed"
    [ostree]="Immutable system (rpm-ostree). Install the packages yourself, reboot, then run the installer again:\n     rpm-ostree install %s"
    [unknown_pm]="Unknown package manager. Install these packages yourself and run the installer again: %s"
    [py_old]="Python 3.10 or newer is required"
    [pkgs_ok]="auditd, nftables and python3 are present"
    [bpf_ok]="bpftool available (snapshots of eBPF programs)"
    [bpf_missing]="bpftool missing — optional: %s"
    [s2]="2/7 Older versions"
    [old_ok]="removed the files of an older prototype (eac-watch / eac-report)"
    [old_none]="nothing to clean up"
    [preview_ok]="removed the stand-alone eac-snapshot preview (its automatic mode is now part of EAC Monitor)"
    [s3]="3/7 The monitor"
    [conf_kept]="existing configuration kept and completed (/etc/eac-monitor.conf)"
    [conf_new]="new configuration: /etc/eac-monitor.conf"
    [s4]="4/7 auditd: bigger logs and the monitoring rules"
    [audit_logs]="audit log: up to 8 × 50 MB, rotated automatically (original: %s)"
    [audit_off]="kernel auditing is disabled — on some distributions you must add audit=1 to the kernel command line"
    [rules]="audit rules: %s"
    [s5]="5/7 systemd services (start automatically together with EAC) and update checks"
    [units_ok]="bound to easyanticheat_eos.service"
    [units_fail]="binding to easyanticheat_eos.service failed — check: systemctl status eacm-session"
    [no_eac]="EAC is not installed yet (%s not found). The monitor will start working automatically once you install the game and EAC."
    [updates_ok]="update checks: every 5 minutes it looks for Epic / Fortnite / EAC changes and compares the system when they change (eacm-updates.timer)"
    [updates_off]="update checks are off (UPDATE_CHECK=\"no\" in /etc/eac-monitor.conf)"
    [updates_fail]="the update check timer could not be enabled — check: systemctl status eacm-updates.timer"
    [s6]="6/7 Notifications in your desktop session"
    [notify_ok]="notifications are running now and start automatically at every login"
    [notify_later]="notifications will start at your next login"
    [s7]="7/7 Check"
    [finished]="Done. The monitor starts by itself every time EAC starts.\n\n Test it (no game needed), takes ~25 s:\n     sudo eac-monitor simulate 20\n You should get \"🧪 Test: monitoring started\", then the report.\n\n Other commands:\n     eac-monitor status               monitoring status\n     eac-monitor reports | show       list / print reports\n     sudo eac-snapshot status         update checks: what Epic / Fortnite updates changed\n     sudo eac-monitor lock on         lock the audit rules during every EAC session:\n                                      not even root (so not EAC) can remove them\n                                      until reboot — recommended once everything\n                                      has worked for a few days\n     sudo eac-monitor-uninstall       complete removal"
    [uninstall_missing]="EAC Monitor is not installed."
)
declare -A RO=(
    [need_root]="Rulează cu sudo:  sudo bash %s"
    [need_user]="Rulează-l cu sudo din contul tău obișnuit (nu direct ca root)."
    [need_systemd]="EAC Monitor are nevoie de systemd (serviciul EAC e o unitate systemd)."
    [extracted]="Fișierele au fost extrase în %s"
    [s1]="1/7 Pachete necesare"
    [installing]="Instalez: %s"
    [pkg_fail]="instalarea pachetelor a eșuat"
    [ostree]="Sistem imuabil (rpm-ostree). Instalează pachetele, repornește, apoi rulează din nou instalatorul:\n     rpm-ostree install %s"
    [unknown_pm]="Manager de pachete necunoscut. Instalează aceste pachete și rulează din nou instalatorul: %s"
    [py_old]="E nevoie de Python 3.10 sau mai nou"
    [pkgs_ok]="auditd, nftables și python3 sunt prezente"
    [bpf_ok]="bpftool disponibil (instantanee ale programelor eBPF)"
    [bpf_missing]="bpftool lipsește — opțional: %s"
    [s2]="2/7 Versiuni mai vechi"
    [old_ok]="am scos fișierele unui prototip mai vechi (eac-watch / eac-report)"
    [old_none]="nimic de curățat"
    [preview_ok]="am scos versiunea de probă eac-snapshot (modul ei automat face acum parte din EAC Monitor)"
    [s3]="3/7 Monitorul"
    [conf_kept]="configurarea existentă a fost păstrată și completată (/etc/eac-monitor.conf)"
    [conf_new]="configurare nouă: /etc/eac-monitor.conf"
    [s4]="4/7 auditd: jurnale mai mari și regulile de monitorizare"
    [audit_logs]="jurnal audit: până la 8 × 50 MB, rotit automat (originalul: %s)"
    [audit_off]="auditul kernelului e dezactivat — pe unele distribuții trebuie adăugat audit=1 în linia de comandă a kernelului"
    [rules]="reguli audit: %s"
    [s5]="5/7 Servicii systemd (pornesc automat odată cu EAC) și verificările la actualizări"
    [units_ok]="legate de easyanticheat_eos.service"
    [units_fail]="legarea de easyanticheat_eos.service nu a reușit — verifică: systemctl status eacm-session"
    [no_eac]="EAC nu e încă instalat (%s lipsește). Monitorul va funcționa automat după ce instalezi jocul și EAC."
    [updates_ok]="verificări la actualizări: la fiecare 5 minute caută schimbări la Epic / Fortnite / EAC și compară sistemul când apar (eacm-updates.timer)"
    [updates_off]="verificările la actualizări sunt oprite (UPDATE_CHECK=\"no\" în /etc/eac-monitor.conf)"
    [updates_fail]="timer-ul verificărilor la actualizări nu a putut fi pornit — verifică: systemctl status eacm-updates.timer"
    [s6]="6/7 Notificări în sesiunea ta"
    [notify_ok]="notificările rulează acum și pornesc automat la fiecare logare"
    [notify_later]="notificările vor porni la următoarea logare"
    [s7]="7/7 Verificare"
    [finished]="Gata. Monitorul pornește singur de fiecare dată când pornește EAC.\n\n Test (fără joc), durează ~25 s:\n     sudo eac-monitor simulate 20\n Ar trebui să primești \"🧪 Test: a pornit monitorizarea\", apoi raportul.\n\n Alte comenzi:\n     eac-monitor status               starea monitorizării\n     eac-monitor reports | show       listează / afișează rapoartele\n     sudo eac-snapshot status         verificări la actualizări: ce au schimbat update-urile Epic / Fortnite\n     sudo eac-monitor lock on         blochează regulile audit în fiecare sesiune EAC:\n                                      nici root (deci nici EAC) nu le mai poate scoate\n                                      până la reboot — recomandat după câteva zile\n                                      în care totul merge bine\n     sudo eac-monitor-uninstall       dezinstalare completă"
    [uninstall_missing]="EAC Monitor nu este instalat."
)
msg() {
    local k="$1" s
    shift
    if [ "$L" = "ro" ]; then s="${RO[$k]}"; else s="${EN[$k]}"; fi
    # shellcheck disable=SC2059
    printf "$s" "$@"
}
step() { printf '\n\033[1;36m==> %s\033[0m\n' "$(msg "$@")"; }
ok()   { printf '   \033[32m✓\033[0m %s\n' "$(msg "$@")"; }
warn() { printf '   \033[33m!\033[0m %s\n' "$(msg "$@")"; }
die()  { printf '   \033[31m✗ %s\033[0m\n' "$(msg "$@")"; exit 1; }

# ---------------------------------------------------------------- modes
if [ "${1:-}" = "--extract" ]; then
    mkdir -p "${2:?folder}"
    extract_files "$2" || exit 1
    msg extracted "$2"; echo
    exit 0
fi
[ "$(id -u)" -eq 0 ] || { msg need_root "$0"; echo; exit 1; }
if [ "${1:-}" = "--uninstall" ]; then
    if [ -x /usr/local/sbin/eac-monitor-uninstall ]; then
        exec /usr/local/sbin/eac-monitor-uninstall
    fi
    msg uninstall_missing; echo
    exit 1
fi
TARGET_USER="${SUDO_USER:-}"
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
    msg need_user; echo
    exit 1
fi
if [ ! -d /run/systemd/system ] && [ -z "${EACM_ALLOW_NO_SYSTEMD:-}" ]; then
    msg need_systemd; echo
    exit 1
fi
USER_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
USER_UID=$(id -u "$TARGET_USER")
USER_GID=$(id -g "$TARGET_USER")
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
extract_files "$TMP" || exit 1
printf '\033[1mEAC Monitor %s\033[0m\n' "$VERSION"

# ---------------------------------------------------------------- 1. packages
step s1
PM=unknown
if [ -e /run/ostree-booted ]; then PM=ostree
elif command -v apt-get >/dev/null 2>&1; then PM=apt
elif command -v dnf >/dev/null 2>&1; then PM=dnf
elif command -v zypper >/dev/null 2>&1; then PM=zypper
elif command -v pacman >/dev/null 2>&1; then PM=pacman
fi
case "$PM" in
    apt)    P_AUDIT=auditd; P_PY=python3; BPF_HINT="sudo apt install linux-tools-\$(uname -r)" ;;
    pacman) P_AUDIT=audit;  P_PY=python;  BPF_HINT="sudo pacman -S bpf" ;;
    *)      P_AUDIT=audit;  P_PY=python3; BPF_HINT="bpftool" ;;
esac
need=()
command -v auditctl >/dev/null 2>&1 && command -v augenrules >/dev/null 2>&1 || need+=("$P_AUDIT")
nft_new=0
command -v nft >/dev/null 2>&1 || { need+=(nftables); nft_new=1; }
command -v python3 >/dev/null 2>&1 || need+=("$P_PY")
if [ ${#need[@]} -gt 0 ]; then
    echo "   $(msg installing "${need[*]}")"
    case "$PM" in
        apt)    apt-get install -y "${need[@]}" ;;
        dnf)    dnf install -y "${need[@]}" ;;
        zypper) zypper --non-interactive install "${need[@]}" ;;
        pacman) pacman -S --needed --noconfirm "${need[@]}" ;;
        ostree) printf '   %b\n' "$(msg ostree "${need[*]}")"; exit 1 ;;
        *)      msg unknown_pm "${need[*]}"; echo; exit 1 ;;
    esac || die pkg_fail
fi
# the nftables service can flush the whole firewall at boot if enabled: keep it off
if [ "$nft_new" -eq 1 ]; then
    systemctl disable --now nftables.service >/dev/null 2>&1 || true
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || die py_old
ok pkgs_ok
if bpftool version >/dev/null 2>&1; then ok bpf_ok; else warn bpf_missing "$BPF_HINT"; fi

# ---------------------------------------------------------------- 2. old versions
step s2
cleaned=0
# only the author's pre-1.0 prototype used these names; nothing is touched otherwise
if [ -e /usr/local/sbin/eac-report.sh ] || [ -e /etc/sudoers.d/eac-report ] \
   || [ -e "$USER_HOME/.local/bin/eac-watch.sh" ]; then
    pkill -u "$TARGET_USER" -f 'eac-watch.sh' 2>/dev/null || true
    rm -f "$USER_HOME/.local/bin/eac-watch.sh" "$USER_HOME/.config/autostart/eac-watch.desktop"
    rm -f /etc/audit/rules.d/eac.rules /etc/sudoers.d/eac-report /usr/local/sbin/eac-report.sh
    ok old_ok
    cleaned=1
fi
# the stand-alone eac-snapshot preview, before its automatic mode became part of EAC Monitor
if [ -e /etc/systemd/system/eac-snapshot-auto.timer ] || [ -d /etc/eac-monitor ] \
   || [ -e /var/lib/eac-monitor/auto-state.json ]; then
    systemctl disable --now eac-snapshot-auto.timer eac-snapshot-auto.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/eac-snapshot-auto.timer /etc/systemd/system/eac-snapshot-auto.service
    if [ -d /etc/eac-monitor ]; then rm -rf /etc/eac-monitor; fi
    # its reports were loose .txt files; EAC Monitor's reports are folders and are not touched
    rm -f /var/lib/eac-monitor/auto-state.json /var/lib/eac-monitor/auto.lock \
          /var/lib/eac-monitor/reports/index.json /var/lib/eac-monitor/reports/*.txt
    systemctl daemon-reload 2>/dev/null || true
    ok preview_ok
    cleaned=1
fi
[ "$cleaned" -eq 1 ] || ok old_none

# ---------------------------------------------------------------- 3. monitor
step s3
install -m 755 -o root -g root "$TMP/eac-monitor" /usr/local/sbin/eac-monitor
install -m 755 -o root -g root "$TMP/eac-monitor-uninstall" /usr/local/sbin/eac-monitor-uninstall
install -m 755 -o root -g root "$TMP/eac-snapshot" /usr/local/sbin/eac-snapshot
CONF=/etc/eac-monitor.conf
if [ -f "$CONF" ]; then
    sed -i -E "s|^USER=.*|USER=\"$TARGET_USER\"|" "$CONF"
    add_key() { grep -q "^$1=" "$CONF" || printf '%s\n%s="%s"\n' "$2" "$1" "$3" >> "$CONF"; }
    add_key USER "# user who receives notifications and reports" "$TARGET_USER"
    add_key LANGUAGE "# report language: en, ro or auto" "$L"
    add_key BPF_SNAPSHOT "# list EAC's eBPF programs with bpftool 15 s and 2 min after start" yes
    add_key RETENTION_DAYS "# days to keep reports that were not downloaded" 3
    add_key EXTRA_GAME_PATHS "# extra paths treated as game files (separated by :)" ""
    add_key LOCK_AUDIT "# lock the audit rules at every EAC start (sudo eac-monitor lock on)" no
    add_key UPDATE_CHECK "# compare the system when Epic / Fortnite / EAC change (eac-snapshot)" yes
    add_key UPDATE_NOTIFY "# notifications for update checks: updates, attention, all or off" updates
    add_key FORTNITE_DIRS "# Fortnite folders, if not found automatically (separated by :)" ""
    add_key LAUNCHER_PATHS "# Epic Games Launcher files, if not found automatically (separated by :)" ""
    add_key UPDATE_STABLE_MINUTES "# wait until nothing changed for this long before comparing" 10
    add_key UPDATE_REFRESH_HOURS "# compare at least this often even if nothing Epic changed" 12
    add_key SNAPSHOT_KEEP "# automatic snapshots to keep" 12
    ok conf_kept
else
    cat > "$CONF" <<EOF
# EAC Monitor — configuration
# User who receives the notifications and the reports
USER="$TARGET_USER"
# Report and notification language: en, ro or auto
LANGUAGE="$L"
# Path of the EAC binary (updated automatically if Epic moves it)
EAC_BIN="/usr/local/bin/easyanticheat_eos"
EAC_UNIT="easyanticheat_eos.service"
# How often (seconds) EAC's processes and file descriptors are sampled
SAMPLE_INTERVAL="5"
# List EAC's eBPF programs (bpftool) 15 s and 2 min after it starts. Read-only, but it is
# the only moment the monitor touches eBPF while the game runs: set "no" to avoid it.
BPF_SNAPSHOT="yes"
# Days to keep reports that were not downloaded
RETENTION_DAYS="3"
# Extra paths treated as "game files" (separated by :)
EXTRA_GAME_PATHS=""
# Lock the audit rules at every EAC start (not even root can change them until reboot).
# Enable with: sudo eac-monitor lock on
LOCK_AUDIT="no"
# Update checks (eac-snapshot): when Epic Games, Fortnite or EAC change, after every Fortnite
# session and every UPDATE_REFRESH_HOURS, compare the whole system with the previous snapshot.
UPDATE_CHECK="yes"
# Notifications: updates (every Epic/Fortnite update + Epic/EAC critical changes), attention
# (only critical changes), all (also critical changes not related to Epic) or off
UPDATE_NOTIFY="updates"
# Fortnite folders and Epic Games Launcher files, if not found automatically (separated by :)
FORTNITE_DIRS=""
LAUNCHER_PATHS=""
# After a change, wait until nothing changed for this many minutes (lets downloads finish)
UPDATE_STABLE_MINUTES="10"
# Compare at least this often (hours), even if nothing Epic changed
UPDATE_REFRESH_HOURS="12"
# Automatic snapshots to keep (each is a few MB)
SNAPSHOT_KEEP="12"
EOF
    chmod 644 "$CONF"
    ok conf_new
fi
install -d -m 755 /var/lib/eac-monitor
install -d -m 700 /var/lib/eac-monitor/sessions
install -d -m 2770 -o root -g "$USER_GID" /var/lib/eac-monitor/reports
install -d -m 700 /var/lib/eac-monitor/snapshots /var/lib/eac-monitor/updates
rm -f /var/lib/eac-monitor/rules-state.json    # force a rule reload at the next session

# ---------------------------------------------------------------- 4. auditd
step s4
AUDCONF=/etc/audit/auditd.conf
[ -f "$AUDCONF.eacm-backup" ] || cp -p "$AUDCONF" "$AUDCONF.eacm-backup"
set_kv() {
    if grep -qE "^[[:space:]]*$1[[:space:]]*=" "$AUDCONF"; then
        sed -i -E "s|^[[:space:]]*$1[[:space:]]*=.*|$1 = $2|" "$AUDCONF"
    else
        echo "$1 = $2" >> "$AUDCONF"
    fi
}
set_kv max_log_file 50
set_kv num_logs 8
set_kv max_log_file_action ROTATE
systemctl enable auditd >/dev/null 2>&1 || true
systemctl start auditd >/dev/null 2>&1 || service auditd start >/dev/null 2>&1 || true
pkill -HUP -x auditd 2>/dev/null || true
ok audit_logs "$AUDCONF.eacm-backup"
if auditctl -s 2>/dev/null | grep -q '^enabled 0'; then
    auditctl -e 1 >/dev/null 2>&1 || true
    auditctl -s 2>/dev/null | grep -q '^enabled 0' && warn audit_off
fi
if rmsg=$(/usr/local/sbin/eac-monitor gen-rules --install 2>&1); then
    ok rules "$rmsg"
else
    warn rules "$rmsg"
fi

# ---------------------------------------------------------------- 5. systemd
step s5
install -m 644 "$TMP/eacm-pre.service" /etc/systemd/system/eacm-pre.service
install -m 644 "$TMP/eacm-session.service" /etc/systemd/system/eacm-session.service
install -m 644 "$TMP/eacm-updates.service" /etc/systemd/system/eacm-updates.service
install -m 644 "$TMP/eacm-updates.timer" /etc/systemd/system/eacm-updates.timer
systemctl daemon-reload 2>/dev/null
systemctl enable eacm-pre.service eacm-session.service >/dev/null 2>&1
WANTS=/etc/systemd/system/easyanticheat_eos.service.wants
if [ -L "$WANTS/eacm-pre.service" ] && [ -L "$WANTS/eacm-session.service" ]; then
    ok units_ok
else
    warn units_fail
fi
EAC_BIN=$(sed -n 's/^EAC_BIN=//p' "$CONF" | tr -d "\"'")
[ -e "${EAC_BIN:-/usr/local/bin/easyanticheat_eos}" ] || warn no_eac "${EAC_BIN:-/usr/local/bin/easyanticheat_eos}"
UPDATE_CHECK=$(sed -n 's/^UPDATE_CHECK=//p' "$CONF" | tr -d "\"'" | tr '[:upper:]' '[:lower:]')
case "${UPDATE_CHECK:-yes}" in
    no|nu|0|false|off)
        systemctl disable --now eacm-updates.timer >/dev/null 2>&1 || true
        ok updates_off ;;
    *)
        # the first check runs right away and takes the baseline snapshot (idle priority)
        if systemctl enable --now eacm-updates.timer >/dev/null 2>&1; then ok updates_ok
        else warn updates_fail; fi ;;
esac

# ---------------------------------------------------------------- 6. notifications
step s6
runuser -u "$TARGET_USER" -- mkdir -p "$USER_HOME/.local/bin" "$USER_HOME/.config/autostart"
install -m 755 -o "$TARGET_USER" -g "$USER_GID" "$TMP/eac-monitor-notify" \
    "$USER_HOME/.local/bin/eac-monitor-notify"
cat > "$USER_HOME/.config/autostart/eac-monitor-notify.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=EAC Monitor
Comment=Easy Anti-Cheat monitoring notifications
Exec=$USER_HOME/.local/bin/eac-monitor-notify
X-GNOME-Autostart-enabled=true
NoDisplay=true
EOF
chown "$TARGET_USER:$USER_GID" "$USER_HOME/.config/autostart/eac-monitor-notify.desktop"
pkill -u "$TARGET_USER" -f 'eac-monitor-notify' 2>/dev/null || true
sleep 0.5
if [ -S "/run/user/$USER_UID/bus" ]; then
    runuser -u "$TARGET_USER" -- env HOME="$USER_HOME" XDG_RUNTIME_DIR="/run/user/$USER_UID" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$USER_UID/bus" LANG="${LANG:-}" \
        setsid -f "$USER_HOME/.local/bin/eac-monitor-notify" >/dev/null 2>&1 < /dev/null
    sleep 1
    if pgrep -u "$TARGET_USER" -f eac-monitor-notify >/dev/null; then ok notify_ok
    else warn notify_later; fi
else
    warn notify_later
fi

# ---------------------------------------------------------------- 7. check
step s7
/usr/local/sbin/eac-monitor status
printf '\n────────────────────────────────────────────────────────────────────────\n'
printf ' %b\n' "$(msg finished)"
printf '────────────────────────────────────────────────────────────────────────\n'
