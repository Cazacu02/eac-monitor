#!/usr/bin/env python3
"""End-to-end test: real audit rules + a fake EAC + the real monitor (pre/run/finalize).

Needs root, a running auditd and nftables. It installs a COPY of the Python interpreter
at /usr/local/bin/easyanticheat_eos (so the kernel sees that exe) unless EAC is really
installed there — in that case it refuses to run.

    sudo python3 tests/e2e/run_e2e.py            # normal scenario
    sudo TAMPER=1 python3 tests/e2e/run_e2e.py   # someone deletes an audit rule mid-session
"""
import importlib.machinery
import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
T = "/tmp/eacm-e2e"
FAKE_BIN = "/usr/local/bin/easyanticheat_eos"
MARKER = "/usr/local/bin/.easyanticheat_eos.eacm-test"
USER = os.environ.get("EACM_TEST_USER", "eacmtest")
TAMPER = bool(os.environ.get("TAMPER"))

if os.geteuid() != 0:
    sys.exit("run as root")
if os.path.exists(FAKE_BIN) and not os.path.exists(MARKER):
    sys.exit(f"{FAKE_BIN} exists and is not our fake — refusing to overwrite a real EAC")

# ------------------------------------------------------------ environment
shutil.rmtree(T, ignore_errors=True)
os.makedirs(T)
if subprocess.run(["id", USER], capture_output=True).returncode != 0:
    subprocess.run(["useradd", "-m", "-s", "/bin/bash", USER], check=True)
HOME = f"/home/{USER}"
os.makedirs(f"{HOME}/.ssh", exist_ok=True)
os.makedirs(f"{HOME}/EpicGames/Fortnite", exist_ok=True)
with open(f"{HOME}/.ssh/id_ed25519", "w") as f:
    f.write("PRIVATE KEY\n")
with open(f"{HOME}/EpicGames/Fortnite/FortniteGame.pak", "wb") as f:
    f.write(os.urandom(4096))
os.makedirs("/run/user/9999", exist_ok=True)
os.makedirs("/etc/cron.d", exist_ok=True)
os.makedirs("/etc/profile.d", exist_ok=True)
for p in ("/etc/cron.d/eacm-test", "/etc/profile.d/eacm-test.sh"):
    if os.path.exists(p):
        os.remove(p)

# cgroup v2: unified at /sys/fs/cgroup, or hybrid at /sys/fs/cgroup/unified
if os.path.exists("/sys/fs/cgroup/cgroup.controllers"):
    CG_ROOT, HYBRID = "/sys/fs/cgroup", False
elif os.path.exists("/sys/fs/cgroup/unified/cgroup.controllers"):
    CG_ROOT, HYBRID = "/sys/fs/cgroup/unified", True
else:
    sys.exit("no cgroup v2 hierarchy found")
CG_REL = "/eacm-test.slice/fake-eac.service"
CG_ABS = CG_ROOT + CG_REL
os.makedirs(CG_ABS, exist_ok=True)

os.environ.update({"EACM_CONF": f"{T}/conf", "EACM_STATE_DIR": f"{T}/state",
                   "EACM_RUN_DIR": f"{T}/run", "EACM_RULES_FILE": f"{T}/rules",
                   "EACM_CGROUP_ROOT": CG_ROOT})
with open(f"{T}/conf", "w") as f:
    f.write(f'USER="{USER}"\nLANGUAGE="en"\nSAMPLE_INTERVAL="2"\nBPF_SNAPSHOT="no"\n')

loader = importlib.machinery.SourceFileLoader("eacm", os.path.join(ROOT, "src", "eac-monitor"))
spec = importlib.util.spec_from_loader("eacm", loader)
m = importlib.util.module_from_spec(spec)
loader.exec_module(m)

# fake EAC binary: a copy of the interpreter, so that audit sees exe=/usr/local/bin/...
real_python = os.path.realpath(sys.executable)
shutil.copy2(real_python, FAKE_BIN)
open(MARKER, "w").close()
env = None
for home in (None, sys.base_prefix, "/usr", "/usr/local"):
    e = dict(os.environ)
    if home:
        e["PYTHONHOME"] = home
    if subprocess.run([FAKE_BIN, "-c", "import ctypes, socket"], env=e,
                      capture_output=True).returncode == 0:
        env = e
        break
if env is None:
    sys.exit("the copied interpreter cannot import ctypes")

subprocess.run(["dmesg", "-C"], capture_output=True)
conf = m.load_conf()
m.eac_unit_files = lambda conf: []
with open(f"{T}/rules", "w") as f:
    f.write(m.gen_rules(conf))
subprocess.run(["auditctl", "-D"], capture_output=True)
subprocess.run(["auditctl", "-R", f"{T}/rules"], capture_output=True)
loaded = subprocess.run(["auditctl", "-l"], capture_output=True, text=True).stdout.count("eacm_")
print(f"rules loaded: {loaded}/{m.expected_rule_count()}")

# a unix socket "of the desktop session"
sock_path = "/run/user/9999/test.sock"
if os.path.exists(sock_path):
    os.remove(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(1)
threading.Thread(target=srv.accept, daemon=True).start()

victim = subprocess.Popen(["sleep", "120"])
game = subprocess.Popen(["bash", "-c", "exec -a FortniteClient-Win64-Shipping sleep 120"])
time.sleep(0.5)

eac = {"p": None}
m.eac_cgroup = lambda conf: CG_REL
m.eac_active = lambda conf: eac["p"] is not None and eac["p"].poll() is None
if HYBRID:   # nft resolves cgroup paths under /sys/fs/cgroup: use a mount namespace
    def nft_setup_ns(cgroup_rel):
        rel = cgroup_rel.strip("/")
        subprocess.run(["nft", "delete", "table", "inet", m.NFT_TABLE], capture_output=True)
        p = subprocess.run(["unshare", "-m", "sh", "-c",
                            f"mount --bind {CG_ROOT} /sys/fs/cgroup && nft -f -"],
                           input=m.nft_ruleset(rel), capture_output=True, text=True)
        return (p.returncode == 0, rel if p.returncode == 0 else p.stderr.strip())
    m.nft_setup = nft_setup_ns
m.net_log_lines = lambda s, e: m.parse_net_log(
    subprocess.run(["dmesg"], capture_output=True, text=True).stdout)

sid = m.cmd_pre()
print("session:", sid)
eac["p"] = subprocess.Popen(
    ["sh", "-c", f"echo $$ > {CG_ABS}/cgroup.procs; exec {FAKE_BIN} {HERE}/fake_eac.py "
                 f"{victim.pid} {game.pid} {HOME}"], env=env)


def other_writer():
    time.sleep(3)
    subprocess.run(["sh", "-c", "echo '# test' > /etc/profile.d/eacm-test.sh"])


def tamper():
    time.sleep(5)
    subprocess.run(["auditctl", "-d", "always,exit", "-F", "arch=b64", "-S", "bpf", "-F",
                    f"exe={FAKE_BIN}", "-k", "eacm_bpf"])


threading.Thread(target=other_writer, daemon=True).start()
if TAMPER:
    threading.Thread(target=tamper, daemon=True).start()

t0 = time.time()
m.cmd_run()
print(f"monitor finished after {time.time() - t0:.1f}s; EAC exit={eac['p'].poll()}")

rep_dir = os.path.join(T, "state", "reports", sid)
report = open(os.path.join(rep_dir, "report.txt"), encoding="utf-8").read()
summary = open(os.path.join(rep_dir, "summary"), encoding="utf-8").read()
with open(os.path.join(T, "report.txt"), "w", encoding="utf-8") as f:
    f.write(report)
print(summary)
critical = report.split("── 2. CRITICAL FINDINGS")[1].split("── 3.")[0]
notable = report.split("── 3. WORTH KNOWING")[1].split("── 4.")[0]

if TAMPER:
    expect = [(critical, "op=remove_rule key=eacm_bpf"),
              (report, "VERDICT: ❓ MONITORING INCOMPLETE"),
              (report, "[PROBLEM] the audit rules changed during the session"),
              (critical, f"{HOME}/.ssh/id_ed25519 (read")]
    reject = []
else:
    expect = [
        (critical, f"Access to your personal files: {HOME}/.ssh/id_ed25519 (read"),
        (critical, "Access to the password hashes: /etc/shadow (read"),
        (critical, "Write outside its own folders: /etc/cron.d/eacm-test"),
        (critical, "System file created: /etc/cron.d/eacm-test — modified by EAC"),
        (critical, "System file created: /etc/profile.d/eacm-test.sh — modified by sh"),
        (critical, "Changed file timestamp: /etc/hostname"),
        (critical, "Launched a process"),
        (critical, "Created a network socket: IPv4 TCP"),
        (critical, "Connected to 127.0.0.1:9"),
        (critical, "Connected to a socket of your desktop session: /run/user/9999/test.sock"),
        (critical, f"Read the memory of sleep [PID {victim.pid}]"),
        (critical, "Used io_uring"),
        (critical, f"Watches changes to {HOME} (inotify)"),
        (critical, "The firewall saw EAC network traffic"),
        (critical, f"EAC held a file from your personal files open: {HOME}/.ssh/id_ed25519"),
        (critical, "EAC held a udp network socket"),
        (notable, f"Attached to the game process sleep [PID {game.pid}]"),
        (notable, "read memory ×5"),
        (notable, f"Took a file descriptor from the game (sleep [PID {game.pid}]"),
        (notable, f"Read the memory of the game (sleep [PID {game.pid}]"),
        (report, "FortniteGame.pak"),
        (report, "/var/lib/easyanticheat_eos/lock"),
        (report, "[OK] no audit events lost"),
        (report, "[OK] audit caught the EAC process"),
        (report, "PROG_LOAD: 1"),
    ]
    reject = [(critical, "The audit configuration changed"),
              (critical, "run_e2e.py"),
              (critical, f"memory of sleep [PID {game.pid}]")]
bad = 0
for hay, needle in expect:
    ok = needle in hay
    bad += not ok
    print(f"  {'✓' if ok else '✗'} {needle}")
for hay, needle in reject:
    ok = needle not in hay
    bad += not ok
    print(f"  {'✓' if ok else '✗'} NOT: {needle}")

# cleanup
for p in (victim, game):
    p.kill()
for p in ("/etc/cron.d/eacm-test", "/etc/profile.d/eacm-test.sh", FAKE_BIN, MARKER):
    if os.path.exists(p):
        os.remove(p)
subprocess.run(["auditctl", "-D"], capture_output=True)
time.sleep(0.5)
try:
    os.rmdir(CG_ABS)
    os.rmdir(os.path.dirname(CG_ABS))
except OSError:
    pass
print(f"report: {T}/report.txt")
print("FAILURES:", bad)
sys.exit(1 if bad else 0)
