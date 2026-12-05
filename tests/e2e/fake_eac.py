# Rulat de /usr/local/bin/easyanticheat_eos (o copie a interpretorului python3),
# ca auditul să vadă exe = binarul "EAC". Face intenționat lucruri suspecte.
import ctypes
import os
import socket
import struct
import subprocess
import sys
import time

victim_pid = int(sys.argv[1])
game_pid = int(sys.argv[2])
home = sys.argv[3]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

# 1. normal: își scrie fișierele în folderul propriu
os.makedirs("/var/lib/easyanticheat_eos", exist_ok=True)
with open("/var/lib/easyanticheat_eos/lock", "w") as f:
    f.write("1")
os.chmod("/var/lib/easyanticheat_eos/lock", 0o600)
with open("/var/lib/easyanticheat_eos/tmp", "w") as f:
    f.write("x")
os.unlink("/var/lib/easyanticheat_eos/tmp")

# 2. legitim: citește fișierele jocului
with open(f"{home}/EpicGames/Fortnite/FortniteGame.pak", "rb") as f:
    f.read()

# 3. SUSPECT: citește cheia SSH și /etc/shadow; ține cheia deschisă (pentru eșantionare)
held_key = open(f"{home}/.ssh/id_ed25519", "rb")
held_key.read()
with open("/etc/shadow", "rb") as f:
    f.read()

# 4. SUSPECT: persistență în cron și schimbarea datei unui fișier de sistem
with open("/etc/cron.d/eacm-test", "w") as f:
    f.write("* * * * * root /bin/true\n")
os.utime("/etc/hostname")

# 5. SUSPECT: rețea — TCP refuzat + UDP conectat ținut deschis
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1)
try:
    s.connect(("127.0.0.1", 9))
except OSError:
    pass
held_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
held_udp.connect(("127.0.0.1", 9999))
held_udp.send(b"ping")

# 6. SUSPECT: conectare la un socket din /run/user (sesiunea grafică)
u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    u.connect("/run/user/9999/test.sock")
except OSError:
    pass

# 7. SUSPECT: lansează un proces
subprocess.run(["/bin/true"])

# 8. memoria altor procese: victimă (suspect) și "joc" (legitim)
buf = ctypes.create_string_buffer(16)
local = struct.pack("PN", ctypes.addressof(buf), 16)
remote = struct.pack("PN", 0x1000, 16)
lbuf = ctypes.create_string_buffer(local)
rbuf = ctypes.create_string_buffer(remote)
for pid in (victim_pid, game_pid):
    libc.syscall(310, pid, lbuf, 1, rbuf, 1, 0)

# 8b. what the real EAC does to the game: ptrace attach, read memory, detach;
#     then take one of its file descriptors through a pidfd
libc.syscall(101, 0x4206, game_pid, 0, 0)               # PTRACE_SEIZE
word = ctypes.c_long()
for _ in range(5):
    libc.syscall(101, 2, game_pid, 0x400000, ctypes.byref(word))   # PTRACE_PEEKDATA
libc.syscall(101, 17, game_pid, 0, 0)                   # PTRACE_DETACH
pidfd = libc.syscall(434, game_pid, 0)                  # pidfd_open
if pidfd >= 0:
    libc.syscall(438, pidfd, 0, 0)                      # pidfd_getfd

# 9. io_uring (punct orb al auditului)
params = ctypes.create_string_buffer(120)
libc.syscall(425, 1, params)

# 10. inotify pe home (monitorizează fișierele tale)
ifd = libc.inotify_init1(0)
libc.inotify_add_watch(ifd, home.encode(), 0xfff)

# 11. memfd (informativ)
os.memfd_create("eac")

# 12. eBPF: încarcă un program minuscul (mov r0,0; exit) și îl ține până la ieșire
insns = (ctypes.c_uint64 * 2)(0xb7, 0x95)
lic = ctypes.create_string_buffer(b"GPL")
attr = struct.pack("IIQQIIQI", 1, 2, ctypes.addressof(insns), ctypes.addressof(lic), 0, 0, 0, 0)
attr_buf = ctypes.create_string_buffer(attr + b"\0" * (144 - len(attr)))
prog_fd = libc.syscall(321, 5, attr_buf, 144)
print("bpf prog fd:", prog_fd, "errno:", ctypes.get_errno(), flush=True)

# ține descriptorii deschiși ca eșantionarea să-i vadă
time.sleep(12)
print("fake EAC done", flush=True)
