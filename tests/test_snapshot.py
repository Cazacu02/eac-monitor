"""Unit tests for eac-snapshot (update checks). No root needed and the real system is never
scanned: snapshots are built by hand and the package manager is replaced by a fake.

Run:  python3 -m unittest discover -s tests -v
"""
import gzip
import importlib.machinery
import importlib.util
import json
import os
import re
import string
import struct
import tempfile
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "src", "eac-snapshot")
MONITOR = os.path.join(HERE, "..", "src", "eac-monitor")
_TMP = tempfile.mkdtemp(prefix="eacm-snap-unit-")
os.environ.update({"EACM_CONF": os.path.join(_TMP, "conf"),
                   "EACM_STATE_DIR": os.path.join(_TMP, "state"),
                   "EACM_RUN_DIR": os.path.join(_TMP, "run"),
                   "EACM_CGROUP_ROOT": os.path.join(_TMP, "cgroup")})


def load_module(path, name):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


m = load_module(SRC, "eacsnap_under_test")
ALICE = types.SimpleNamespace(pw_name="alice", pw_dir="/home/alice", pw_uid=1000, pw_gid=1000)
m.human_users = lambda: [ALICE]
m.FORTNITE_GLOBS = ()          # never look at the real /mnt, /media, /opt


class FakeOwners:
    """Stands in for dpkg: path -> owning packages."""
    table = {}

    def __init__(self):
        self.backend = "dpkg"

    def lookup(self, paths):
        pass

    def get(self, p):
        return set(self.table.get(p, ()))


def snap(name="s", **kw):
    s = {"format": m.FORMAT, "packages": {}, "units": {}, "services": {}, "modules": {},
         "bpf_source": "bpftool", "bpf_progs": {}, "bpf_links": {}, "listening": {},
         "root_procs": {}, "watched_procs": {}, "posture": {}, "files": {}, "stat": {},
         "privileged": {}, "home": {}, "errors": [], "_contents": {},
         "meta": {"name": name, "created": "2026-12-06T20:00:00", "kernel": "6.8.0-90-generic",
                  "deep": False}}
    s.update(kw)
    return s


def stat_val(size=100, mtime=1, ctime=1, mode="755"):
    return f"f:{mode}:0:0:{size}:{mtime}:{ctime}"


def compare(a, b, owners=None):
    FakeOwners.table = owners or {}
    return m.compare(a, b, FakeOwners())


def entries(R, sev=None):
    return [e for e in R.entries if sev is None or e["sev"] == sev]


def find(R, text):
    hits = [e for e in R.entries if text in e["text"]]
    assert hits, f"no entry containing {text!r}: {[e['text'] for e in R.entries]}"
    return hits[0]


def make_pe(path, version):
    rsrc = os.urandom(512) + ("\0\0VS_VERSION_INFO\0ProductVersion\0\0" + version + "\0").encode("utf-16-le")
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0x22)
    sec = b".rsrc\0\0\0" + struct.pack("<IIIIIIHHI", len(rsrc), 0x1000, len(rsrc), 0x200, 0, 0, 0, 0, 0)
    head = bytes(dos) + coff + sec
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(head + b"\0" * (0x200 - len(head)) + rsrc)


# ------------------------------------------------------------------ fixtures for the samples
def _meta(name, created):
    return {"name": name, "created": created, "kernel": "6.8.0-90-generic", "deep": False}


def update_states():
    """Epic state before and after (Fortnite and EAC updated)."""
    fn = "/home/alice/EpicGames/Fortnite"
    old = {"fortnite": {fn: {"version": "Release-33.10 (CL 48123456)", "fp": "1"}},
           "eac": {"/usr/local/bin/easyanticheat_eos": "1"}}
    new = {"fortnite": {fn: {"version": "Release-44.00 (CL 61084164)", "fp": "2"}},
           "eac": {"/usr/local/bin/easyanticheat_eos": "2"}}
    return old, new


def update_fixture():
    """Made-up: a normal Fortnite + Easy Anti-Cheat update during a routine system update."""
    desk = "/home/alice/.local/share/applications/Fortnite.desktop"
    libs = [f"/usr/lib/x86_64-linux-gnu/libvulkan_{n}.so" for n in ("radeon", "intel", "lvp")]
    fw = [f"/usr/lib/firmware/amdgpu/gc_11_0_{n}_mes.bin.zst" for n in range(4)]
    pk_a = {"deb/mesa-vulkan-drivers:amd64": "25.0.7-0ubuntu0.24.04.1",
            "deb/linux-firmware": "20240318.git3b128b60-0ubuntu2.9", "deb/bash": "5.2.21-2ubuntu4"}
    pk_b = dict(pk_a, **{"deb/mesa-vulkan-drivers:amd64": "25.0.7-0ubuntu0.24.04.2",
                         "deb/linux-firmware": "20240318.git3b128b60-0ubuntu2.10"})
    exec_a = "Exec=epic-games-launcher com.epicgames.launcher://apps/Fortnite?action=launch\n"
    a = snap(meta=_meta("20261208-180412-auto-baseline", "2026-12-08T18:04:12"), packages=pk_a,
             stat={p: stat_val(1000 + i) for i, p in enumerate(libs + fw)},
             files={"/usr/local/bin/easyanticheat_eos": "f:755:0:0:" + "a" * 64},
             home={desk: "f:644:1000:1000:" + "c" * 64},
             _contents={desk: "[Desktop Entry]\nName=Fortnite\n" + exec_a})
    b = snap(meta=_meta("20261208-193055-auto-update", "2026-12-08T19:30:55"), packages=pk_b,
             stat={p: stat_val(1100 + i, 2, 2) for i, p in enumerate(libs + fw)},
             files={"/usr/local/bin/easyanticheat_eos": "f:755:0:0:" + "b" * 64},
             home={desk: "f:644:1000:1000:" + "d" * 64},
             _contents={desk: "[Desktop Entry]\nName=Fortnite\n" +
                        exec_a.replace("action=launch", "action=launch&silent=true")})
    owners = {p: {"mesa-vulkan-drivers:amd64"} for p in libs}
    owners.update({p: {"linux-firmware"} for p in fw})
    return a, b, owners


def alert_fixture():
    """Made-up: an "update" that does everything this check must flag."""
    unit = "/usr/lib/systemd/system/eac-guardian.service"
    rule = "alice ALL=(root) NOPASSWD: /usr/libexec/eac-guardian/guardian *\n"
    auto = "/home/alice/.config/autostart/epic-helper.desktop"
    a = snap(meta=_meta("20261208-180412-auto-baseline", "2026-12-08T18:04:12"),
             packages={"deb/bash": "5.2.21-2ubuntu4"})
    b = snap(meta=_meta("20261208-193055-auto-update", "2026-12-08T19:30:55"),
             packages={"deb/bash": "5.2.21-2ubuntu4"},
             files={"/etc/sudoers.d/epic-helper": "f:440:0:0:" + "e" * 64, unit: "f:644:0:0:" + "f" * 64,
                    "/etc/systemd/system/multi-user.target.wants/eac-guardian.service": "l:" + unit},
             stat={"/usr/libexec/eac-guardian/guardian": stat_val(48000)},
             home={auto: "f:644:1000:1000:" + "9" * 64},
             listening={"tcp|0.0.0.0|7777|guardian": ""},
             bpf_progs={"kprobe|guardian_hook|5f1d3a2b9c7e4d10": {"count": 1, "owners": ["guardian"]}},
             privileged={"/usr/local/bin/epic-helper": "mode=4755 owner=0:0"},
             units={"system/eac-guardian.service": "enabled"},
             _contents={"/etc/sudoers.d/epic-helper": rule,
                        unit: "[Service]\nExecStart=/usr/libexec/eac-guardian/guardian --resident\n"
                              "[Install]\nWantedBy=multi-user.target\n",
                        auto: "[Desktop Entry]\nType=Application\nExec=/usr/local/bin/epic-helper\n"})
    return a, b, {}


def render_sample(fixture, lang):
    m.set_language(lang)
    a, b, owners = fixture()
    old, new = update_states()
    return m.render(compare(a, b, owners), False, "20261208-193055-update", "trig_update",
                    m.describe_changes(old, new))


class ClassificationTest(unittest.TestCase):
    def setUp(self):
        m.set_language("en")

    def test_package_update_is_routine(self):
        a = snap(packages={"deb/foo:amd64": "1.0"}, stat={"/usr/bin/foo": stat_val(100)})
        b = snap(packages={"deb/foo:amd64": "1.1"}, stat={"/usr/bin/foo": stat_val(120, 2, 2)})
        R = compare(a, b, {"/usr/bin/foo": {"foo:amd64"}})
        self.assertEqual(R.count(m.CRIT), 0)
        e = find(R, "/usr/bin/foo")
        self.assertEqual((e["sev"], e["reason"]), (m.INFO, "pkg:foo:amd64"))

    def test_unowned_binary_is_critical(self):
        R = compare(snap(), snap(stat={"/usr/libexec/helper/run": stat_val()}))
        e = find(R, "/usr/libexec/helper/run")
        self.assertEqual(e["sev"], m.CRIT)
        self.assertIn("not owned by any package", e["detail"])

    def test_package_file_changed_without_update(self):
        a = snap(packages={"deb/findutils": "4.9"}, stat={"/usr/bin/xargs": stat_val(100)})
        b = snap(packages={"deb/findutils": "4.9"}, stat={"/usr/bin/xargs": stat_val(101, 2, 2)})
        e = find(compare(a, b, {"/usr/bin/xargs": {"findutils"}}), "/usr/bin/xargs")
        self.assertEqual(e["sev"], m.CRIT)
        self.assertTrue(any("findutils was not updated" in d for d in e["detail"]))

    def test_deleted_package_file(self):
        a = snap(packages={"deb/util-linux": "2.39"}, stat={"/usr/bin/rev": stat_val()})
        b = snap(packages={"deb/util-linux": "2.39"})
        e = find(compare(a, b, {"/usr/bin/rev": {"util-linux"}}), "- /usr/bin/rev")
        self.assertEqual(e["sev"], m.CRIT)

    def test_sudoers_rule_shows_its_content(self):
        rule = "alice ALL=(root) NOPASSWD: /opt/x/helper *\n"
        b = snap(files={"/etc/sudoers.d/helper": "f:440:0:0:abc"},
                 _contents={"/etc/sudoers.d/helper": rule})
        e = find(compare(snap(), b), "/etc/sudoers.d/helper")
        self.assertEqual(e["sev"], m.CRIT)
        self.assertIn("+ " + rule.strip(), e["detail"])

    def test_config_from_package_update_is_worth_knowing(self):
        a = snap(packages={"deb/systemd": "255.4"},
                 files={"/usr/lib/systemd/system/x.service": "f:644:0:0:a"},
                 _contents={"/usr/lib/systemd/system/x.service": "[Service]\nExecStart=/a\n"})
        b = snap(packages={"deb/systemd": "255.5"},
                 files={"/usr/lib/systemd/system/x.service": "f:644:0:0:b"},
                 _contents={"/usr/lib/systemd/system/x.service": "[Service]\nExecStart=/b\n"})
        e = find(compare(a, b, {"/usr/lib/systemd/system/x.service": {"systemd"}}), "x.service")
        self.assertEqual(e["sev"], m.NOTABLE)
        self.assertIn("+ExecStart=/b", e["detail"])

    def test_home_persistence(self):
        b = snap(home={"/home/alice/.ssh/authorized_keys": "f:600:1000:1000:k",
                       "/home/alice/.config/autostart/x.desktop": "f:644:1000:1000:d"})
        R = compare(snap(), b)
        self.assertEqual(find(R, "authorized_keys")["sev"], m.CRIT)
        self.assertEqual(find(R, "autostart")["sev"], m.CRIT)

    def test_red_flag_in_shell_startup_file(self):
        a = snap(home={"/home/alice/.bashrc": "f:644:1000:1000:a"},
                 _contents={"/home/alice/.bashrc": "alias ll='ls -l'\n"})
        b = snap(home={"/home/alice/.bashrc": "f:644:1000:1000:b"},
                 _contents={"/home/alice/.bashrc": "alias ll='ls -l'\nexport LD_PRELOAD=/tmp/x.so\n"})
        e = find(compare(a, b), ".bashrc")
        self.assertEqual(e["sev"], m.CRIT)
        self.assertTrue(e["detail"][0].startswith("red flag"))

    def test_noise_and_backups_are_routine(self):
        b = snap(files={"/etc/foo.conf.dpkg-old": "f:644:0:0:x", "/etc/ld.so.cache": "f:644:0:0:y"})
        R = compare(snap(), b)
        self.assertEqual(R.count(m.CRIT) + R.count(m.NOTABLE), 0)

    def test_ebpf(self):
        b = snap(bpf_progs={"lsm|FileOpen|ab": {"count": 1, "owners": ["easyanticheat_e"]},
                            "cgroup_device|sd_devices|cd": {"count": 3, "owners": []},
                            "socket_filter|filter|ef": {"count": 1, "owners": []}})
        R = compare(snap(), b)
        lsm = find(R, "FileOpen")
        self.assertEqual(lsm["sev"], m.CRIT)
        self.assertTrue(lsm["watched"])
        self.assertEqual(find(R, "sd_devices")["sev"], m.INFO)
        self.assertEqual(find(R, "'filter'")["sev"], m.NOTABLE)

    def test_listening_ports(self):
        b = snap(listening={"tcp|0.0.0.0|8099|python3": "", "tcp|127.0.0.1|631|cupsd": ""})
        R = compare(snap(), b)
        self.assertEqual(find(R, "0.0.0.0:8099")["sev"], m.CRIT)
        self.assertEqual(find(R, "127.0.0.1:631")["sev"], m.NOTABLE)

    def test_epic_items_are_never_hidden_as_routine(self):
        a = snap(packages={"deb/epic-games-launcher": "1.0"})
        b = snap(packages={"deb/epic-games-launcher": "1.1"})
        e = find(compare(a, b), "epic-games-launcher")
        self.assertEqual(e["sev"], m.NOTABLE)
        self.assertTrue(e["watched"])

    def test_eac_service_still_running(self):
        b = snap(services={"system/easyanticheat_eos.service": "/etc/systemd/system/easyanticheat_eos.service"})
        e = find(compare(snap(), b), "easyanticheat_eos.service")
        self.assertEqual(e["sev"], m.CRIT)

    def test_kernel_security_setting(self):
        a = snap(posture={"sysctl kernel.kptr_restrict": "1", "lockdown": "integrity"})
        b = snap(posture={"sysctl kernel.kptr_restrict": "0", "lockdown": "none"})
        R = compare(a, b)
        self.assertEqual(R.count(m.CRIT), 2)

    def test_eac_update_is_worth_knowing_not_critical(self):
        unit = "/etc/systemd/system/easyanticheat_eos.service"
        a = snap(stat={"/usr/local/bin/easyanticheat_eos": stat_val(100)},
                 files={unit: "f:644:0:0:a"}, _contents={unit: "[Service]\nExecStart=/usr/local/bin/easyanticheat_eos\n"})
        b = snap(stat={"/usr/local/bin/easyanticheat_eos": stat_val(200, 2, 2)},
                 files={unit: "f:644:0:0:b"},
                 _contents={unit: "[Service]\nExecStart=/usr/local/bin/easyanticheat_eos --v2\n"})
        R = compare(a, b)
        self.assertEqual(R.count(m.CRIT), 0)
        e = find(R, "easyanticheat_eos.service")
        self.assertEqual(e["sev"], m.NOTABLE)
        self.assertTrue(e["watched"])
        self.assertIn("+ExecStart=/usr/local/bin/easyanticheat_eos --v2", e["detail"])
        # ...but a red flag in EAC's own unit is still critical
        b["_contents"][unit] += "Environment=LD_PRELOAD=/tmp/x.so\n"
        self.assertEqual(find(compare(a, b), "easyanticheat_eos.service")["sev"], m.CRIT)

    def test_monitor_upgrade_and_its_modules_are_not_alarms(self):
        a = snap(files={"/etc/audit/rules.d/eac-monitor.rules": "f:640:0:0:a"})
        b = snap(files={"/etc/audit/rules.d/eac-monitor.rules": "f:640:0:0:b"},
                 modules={"nf_tables": "", "nft_counter": ""})
        R = compare(a, b)
        self.assertEqual(R.count(m.CRIT), 0)
        self.assertEqual(find(R, "eac-monitor.rules")["sev"], m.NOTABLE)
        self.assertEqual(find(R, "nf_tables")["sev"], m.INFO)

    def test_old_snapshot_errors_are_tolerated(self):
        R = compare(snap(), snap(errors=["bpftool not available", ["n_no_systemd", {}]]))
        self.assertIn(["n_raw", {"msg": "bpftool not available"}], R.notes)
        self.assertIn(["n_no_systemd", {}], R.notes)

    def test_monitor_files_are_not_epic(self):
        self.assertFalse(m.is_watched("/usr/local/sbin/eac-snapshot"))
        self.assertFalse(m.is_watched("/etc/systemd/system/eacm-updates.timer"))
        self.assertTrue(m.is_watched("easyanticheat_eos.service"))
        self.assertTrue(m.is_watched("/home/alice/EpicGames/Fortnite"))


class ReportTest(unittest.TestCase):
    def setUp(self):
        m.set_language("en")

    def test_control_characters_cannot_forge_lines(self):
        path = "/etc/evil\x1b[2J\nVERDICT: ok"
        b = snap(files={path: "f:644:0:0:x"}, _contents={path: "a\x1b[31mred\rline\n"})
        text = m.render(compare(snap(), b))
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\r", text)
        self.assertIn("\\x1b[2J", text)
        self.assertEqual(sum(1 for line in text.splitlines() if line.startswith("VERDICT")), 1)

    def test_verdicts_and_sections(self):
        ok = m.render(compare(snap(), snap(packages={"deb/sl": "5"})))
        self.assertIn("VERDICT: ✅", ok)
        self.assertIn("1 things worth knowing", ok)
        bad = m.render(compare(snap(), snap(stat={"/usr/sbin/backdoor": stat_val()})))
        self.assertIn("VERDICT: ⚠️  1 CRITICAL", bad)
        for n in range(1, 6):
            self.assertIn(f"── {n}. ", bad)

    def test_romanian_report(self):
        m.set_language("ro")
        try:
            text = m.render(compare(snap(), snap(stat={"/usr/sbin/backdoor": stat_val()})))
            self.assertIn("SCHIMBĂRI CRITICE", text)
            self.assertIn("[fișiere]", text)
            self.assertIn("nu aparține niciunui pachet", text)
        finally:
            m.set_language("en")

    def test_samples(self):
        try:
            normal = render_sample(update_fixture, "en")
            self.assertIn("VERDICT: ✅", normal)
            self.assertIn("Fortnite Release-33.10 (CL 48123456) → Release-44.00 (CL 61084164)", normal)
            self.assertIn("Files changed by package updates: 7 in 2 package(s)", normal)
            alert = render_sample(alert_fixture, "en")
            self.assertIn("CRITICAL CHANGES", alert)
            self.assertIn("NOPASSWD", alert)
            self.assertIn("VERDICT: ✅ NIMIC SUSPECT", render_sample(update_fixture, "ro"))
        finally:
            m.set_language("en")

    def test_summary_for_the_notifier(self):
        R = compare(snap(), snap(stat={"/usr/libexec/eac/x": stat_val()}))
        s = m.make_summary(R, "20261206-120000-update", "update", ["Fortnite A → B"])
        kv = dict(line.split("=", 1) for line in s.strip().splitlines())
        self.assertEqual((kv["VERDICT"], kv["CRITICAL"], kv["ID"]), ("alert", "1", "20261206-120000-update"))
        R = compare(snap(), snap())
        s = m.make_summary(R, "x-update", "update", ["Fortnite Release-1 → Release-2"])
        kv = dict(line.split("=", 1) for line in s.strip().splitlines())
        self.assertEqual(kv["VERDICT"], "ok")
        self.assertIn("Release-2", kv["TITLE"])
        for v in kv.values():
            self.assertFalse(set(v) & set("<>&\n"))


class EpicStateTest(unittest.TestCase):
    def test_pe_version(self):
        p = os.path.join(_TMP, "pe", "FortniteClient-Win64-Shipping.exe")
        make_pe(p, "++Fortnite+Release-33.10-CL-48123456")
        self.assertEqual(m.pe_version(p), "++Fortnite+Release-33.10-CL-48123456")
        make_pe(p, "6.0.0-61084164+++Fortnite+Release-44.00")
        self.assertEqual(m.pe_version(p), "6.0.0-61084164+++Fortnite+Release-44.00")
        self.assertEqual(m.fortnite_label("6.0.0-61084164+++Fortnite+Release-44.00"),
                         "Release-44.00 (CL 61084164)")
        self.assertEqual(m.fortnite_label("++Fortnite+Release-33.10-CL-48123456"),
                         "Release-33.10 (CL 48123456)")
        with open(os.path.join(_TMP, "notpe"), "wb") as f:
            f.write(b"hello" * 100)
        self.assertIsNone(m.pe_version(os.path.join(_TMP, "notpe")))

    def test_fortnite_found_once_through_two_paths(self):
        real = os.path.join(_TMP, "data", "Games", "Epic")
        make_pe(os.path.join(real, "Fortnite", *m.FORTNITE_EXE), "++Fortnite+Release-1.0-CL-1")
        alias = os.path.join(_TMP, "home-EpicGames")
        if not os.path.exists(alias):
            os.symlink(real, alias)
        conf = dict(m.DEFAULT_CONF, FORTNITE_DIRS=f"{alias}:{real}")
        found = m.discover_fortnite(conf)
        self.assertEqual(len(found), 1)
        info = m.fortnite_info(found[0], {})
        self.assertEqual(info["version"], "Release-1.0 (CL 1)")

    def test_epic_packages_from_dpkg_status(self):
        status = os.path.join(_TMP, "dpkg-status")
        with open(status, "w") as f:
            f.write("Package: epic-games-launcher\nStatus: install ok installed\nArchitecture: amd64\n"
                    "Version: 0.112.0\n\nPackage: bash\nStatus: install ok installed\n"
                    "Architecture: amd64\nVersion: 5.2\n\nPackage: epic-old\n"
                    "Status: deinstall ok config-files\nArchitecture: amd64\nVersion: 1\n")
        old = m.DPKG_STATUS
        m.DPKG_STATUS = status
        try:
            self.assertEqual(m.epic_packages({}), {"deb/epic-games-launcher:amd64": "0.112.0"})
        finally:
            m.DPKG_STATUS = old

    def test_describe_changes(self):
        a = {"fortnite": {"/g": {"version": "Release-33.10-CL-1", "fp": "1"}}, "launchers": {"/l": "1"}}
        b = {"fortnite": {"/g": {"version": "Release-33.11-CL-2", "fp": "2"}}, "launchers": {"/l": "2"},
             "units": {"/etc/systemd/system/easyanticheat_eos.service": "x"}}
        out = m.describe_changes(a, b)
        self.assertIn("Fortnite Release-33.10-CL-1 → Release-33.11-CL-2", out)
        self.assertTrue(any(c.startswith("launcher updated") for c in out))
        self.assertTrue(any("new Epic/EAC unit file" in c for c in out))


class AutoCheckTest(unittest.TestCase):
    """The state machine behind `eac-snapshot check`, with fake snapshots and Epic state."""

    def setUp(self):
        m.set_language("en")
        self.dir = tempfile.mkdtemp(prefix="snaps-", dir=_TMP)
        self.sys = snap()
        self.cur = {"fortnite": {"/g": {"version": "Release-1", "fp": "1"}}}
        self.game = (None, False)
        self.saved = (m.take, m.epic_state, m.game_running, m.Owners)
        test = self

        def fake_take(snapdir, label=None, deep=False, quiet=False, suffix=None):
            name = time.strftime("%Y%m%d-%H%M%S") + f"-{suffix}-{len(os.listdir(snapdir))}"
            os.mkdir(os.path.join(snapdir, name))
            s = json.loads(json.dumps(test.sys))
            contents = s.pop("_contents")
            s["meta"]["name"] = name
            for f, obj in (("snapshot.json.gz", s), ("contents.json.gz", contents)):
                with gzip.open(os.path.join(snapdir, name, f), "wb") as g:
                    g.write(json.dumps(obj).encode())
            return name

        m.take = fake_take
        m.epic_state = lambda conf, st: json.loads(json.dumps(test.cur))
        m.game_running = lambda conf: test.game
        FakeOwners.table = {}
        m.Owners = FakeOwners
        self.opts = {"dir": self.dir, "now": False}
        self.conf = dict(m.DEFAULT_CONF)
        self.st = {}

    def tearDown(self):
        m.take, m.epic_state, m.game_running, m.Owners = self.saved

    def step(self):
        return m.check_step(self.opts, self.conf, self.st)

    def reports(self, suffix):
        return sorted(d for d in os.listdir(m.REPORT_DIR) if d.endswith(suffix)) \
            if os.path.isdir(m.REPORT_DIR) else []

    def summary(self, rid):
        with open(os.path.join(m.REPORT_DIR, rid, "summary"), encoding="utf-8") as f:
            return dict(line.split("=", 1) for line in f.read().strip().splitlines())

    def test_flow(self):
        msg, code = self.step()
        self.assertIn("baseline", msg)
        first = self.st["baseline"]
        self.assertEqual(self.step()[0], "no change")

        # Fortnite updates: wait until it settles, then compare and notify
        self.cur = {"fortnite": {"/g": {"version": "Release-2", "fp": "2"}}}
        self.assertIn("waiting until it settles", self.step()[0])
        self.assertIn("waiting until it settles", self.step()[0])
        self.st["pending_since"] -= 11 * 60
        before = set(self.reports("-update"))
        msg, code = self.step()
        self.assertEqual(code, 0)
        new = sorted(set(self.reports("-update")) - before)
        self.assertEqual(len(new), 1)
        kv = self.summary(new[0])
        self.assertEqual(kv["VERDICT"], "ok")
        self.assertIn("Fortnite updated: Release-2", kv["TITLE"])
        self.assertNotEqual(self.st["baseline"], first)

        # a game session that leaves something behind
        self.game = ("FortniteClient-", True)
        self.assertIn("is running", self.step()[0])
        self.assertTrue(self.st["seen_game"])
        self.game = (None, False)
        self.sys = snap(stat={"/usr/lib/eac/helper": stat_val()})
        before = set(self.reports("-check"))
        msg, code = self.step()
        self.assertEqual(code, 3)
        new = sorted(set(self.reports("-check")) - before)
        self.assertEqual(self.summary(new[0])["VERDICT"], "alert")

        # nothing happened for a long time: a quiet periodic check, the old baseline is dropped
        self.st["baseline_time"] -= 13 * 3600
        hist = len(m.load_history())
        msg, code = self.step()
        self.assertIn("periodic check: 0 critical", msg)
        self.assertEqual(len(m.load_history()), hist)

    def test_eac_without_game_blocks_only_for_a_while(self):
        self.step()
        self.game = ("Easy Anti-Cheat", False)
        self.assertIn("is running", self.step()[0])
        self.st["eac_only_since"] -= m.EAC_GRACE + 1
        self.st["baseline_time"] -= 13 * 3600
        self.assertIn("check", self.step()[0])


class FormatTest(unittest.TestCase):
    def test_catalogs_match(self):
        en, ro = m.MSG["en"], m.MSG["ro"]
        self.assertEqual(sorted(set(en) ^ set(ro)), [])
        fmt = string.Formatter()
        for k in en:
            a = {f for _, f, _, _ in fmt.parse(en[k]) if f}
            b = {f for _, f, _, _ in fmt.parse(ro[k]) if f}
            self.assertEqual(a, b, k)

    def test_every_used_key_exists(self):
        with open(SRC, encoding="utf-8") as f:
            src = f.read()
        used = set(re.findall(r'\bt\("([a-z0-9_]+)"', src))
        used |= set(re.findall(r'"(rg_[a-z_]+)"', src)) | set(m.CAT_ORDER)
        used |= {why for _, why in m.HOME_CRITICAL}
        used |= {f"{p}_{k}" for p in ("kind", "trig") for k in ("update", "session", "refresh", "manual")
                 if f"{p}_{k}" in m.MSG["en"] or p == "kind"}
        missing = sorted(k for k in used if k not in m.MSG["en"])
        self.assertEqual(missing, [])

    def test_version_matches_the_monitor(self):
        mon = load_module(MONITOR, "eacm_for_version")
        self.assertEqual(m.VERSION, mon.VERSION)

    def test_units_point_to_the_tool(self):
        with open(os.path.join(HERE, "..", "src", "eacm-updates.service"), encoding="utf-8") as f:
            self.assertIn("ExecStart=/usr/local/sbin/eac-snapshot check", f.read())


if __name__ == "__main__":
    unittest.main()
