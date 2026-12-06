# EAC Monitor

**Vezi ce face de fapt Easy Anti-Cheat pe calculatorul tău cu Linux.**

[![CI](https://github.com/Cazacu02/eac-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Cazacu02/eac-monitor/actions/workflows/ci.yml)
[![Licență: MIT](https://img.shields.io/badge/licen%C8%9B%C4%83-MIT-blue.svg)](LICENSE)
![Platformă: Linux x86_64](https://img.shields.io/badge/platform%C4%83-Linux%20x86__64-informational)

🇬🇧 [Read in English](README.md)

Când rulezi Fortnite pe Linux, Epic instalează **Easy Anti-Cheat Linux v2**: un serviciu
systemd (`easyanticheat_eos`) care rulează ca **root**, încarcă programe eBPF în kernel și se
atașează la joc cu `ptrace`. Ca să meargă, pornești și Secure Boot și kernel lockdown. E multă
încredere acordată unui program cu cod închis.

EAC Monitor nu încearcă să se uite în interiorul EAC. Urmărește **ce face EAC în sistemul
tău**, folosind subsistemul audit al kernelului, firewall-ul și eșantionări periodice. De
fiecare dată când pornește EAC primești o notificare. Când se oprește, primești un verdict și
un raport în limbaj clar, cu butonul **Descarcă raportul**. Dacă nu îl descarci, se șterge
singur.

Între sesiuni urmărește și **actualizările Epic Games, Fortnite și EAC**. Când se schimbă ceva
de la Epic, așteaptă să se termine descărcarea și să se închidă jocul, compară tot sistemul
cu instantaneul anterior și îți spune dacă actualizarea a schimbat ceva în afara
actualizărilor obișnuite de pachete ([verificări la actualizări](#verificări-la-actualizări)).

```
VERDICT: ✅ NIMIC SUSPECT — EAC a rămas în limitele așteptate.
         5 lucruri de știut sunt în secțiunea 3.

── 1. Integritatea monitorizării ───────────────────────────────────────
 [OK] auditd activ (PID 38198), 80/80 reguli eacm încărcate la început
 [OK] niciun eveniment audit pierdut
 [OK] regulile audit au rămas neschimbate
 ...
── 3. DE ȘTIUT (normal pentru un anti-cheat, dar bine de știut) ────────
   1. A inspectat alte programe care rulau (/proc): 3 procese — syncthing, redis-server, postgres
   2. S-a atașat la procesul jocului FortniteClient- (FortniteClient-Win64-Shipping.exe) cu
      ptrace: s-a atașat, a citit memorie ×60, a scris în memorie ×12, ... s-a desprins
   3. A încărcat 7 program(e) eBPF în kernel: PtraceAccessCheck (lsm), FileOpen (lsm), ...
```

Exemple complete: [o sesiune normală](docs/sample-report.ro.txt) ·
[aceeași în engleză](docs/sample-report.txt) ·
[cum arată o alertă](docs/sample-report-alert.txt) (date inventate, în engleză).
Verificări la actualizări: [o actualizare normală](docs/sample-update-report.ro.txt) ·
[aceeași în engleză](docs/sample-update-report.txt) ·
[o alertă](docs/sample-update-report-alert.txt) (date inventate, în engleză).

> **Nu are legătură cu Epic Games.** E un instrument independent, făcut de comunitate. E
> pasiv: nu atinge niciodată jocul sau EAC și nu poate bloca nimic. Doar observă și raportează.

---

## Cuprins

- [Ce urmărește](#ce-urmărește)
- [Cerințe](#cerințe)
- [Instalare](#instalare)
- [Utilizare](#utilizare)
- [Verificări la actualizări](#verificări-la-actualizări)
- [Cum citești raportul](#cum-citești-raportul)
- [Ce nu poate vedea](#ce-nu-poate-vedea)
- [Întrebări frecvente](#întrebări-frecvente)
- [Dezinstalare](#dezinstalare)
- [Dezvoltare](#dezvoltare)
- [Licență și mărci](#licență-și-mărci)

## Ce urmărește

| Strat | Cum | Ce prinde |
|---|---|---|
| **Audit în kernel** (`auditd`) | circa 80 de reguli pe apeluri de sistem, majoritatea limitate la binarul EAC și la procesele pornite de el | deschideri de fișiere în zone sensibile (home-ul tău, chei SSH/TLS/WireGuard, parole Wi-Fi și VPN, `/etc/shadow`, sudoers, Docker, chei Bluetooth, sesiunea ta D-Bus…); scrieri în afara folderului propriu; pornirea de programe; socket-uri și conexiuni de rețea; `ptrace`, `process_vm_readv/writev`, `pidfd_open/getfd` pe alte procese; module de kernel, `kexec`, montări, eBPF, `io_uring`, `perf`, `fanotify/inotify`, `memfd_secret`; apeluri de sistem pe 32 de biți (un truc cunoscut de ocolire a auditului) |
| **Supraveghere la nivel de sistem** | reguli audit pe locurile de persistență | modificări făcute de *oricine* în cron, servicii systemd, sudoers, PAM, fișierele de pornire ale shell-ului, `ld.so.preload`, reguli udev, depozite de pachete (apt/dnf/pacman/zypper), `/usr/local/bin`, `authorized_keys` SSH, configurarea audit |
| **Contoare în firewall** (`nftables`) | un contor pe cgroup-ul serviciului EAC | fiecare pachet de rețea trimis sau primit chiar de EAC, chiar dacă un socket a scăpat de audit |
| **Eșantionare** (`/proc`, la 1–5 s) | procesele din cgroup-ul EAC, fișiere deschise, socket-uri | procese străine în grupul EAC, fișiere sensibile sau socket-uri de rețea ținute deschise |
| **Instantaneu de integritate** | înainte să pornească EAC vs după ce se oprește | module de kernel, obiecte eBPF fixate, sysctl-uri de securitate (`kexec`, `ptrace_scope`, `kptr_restrict`…), modul lockdown, porturi ascultate de root, regulile firewall, montări, fișierele de mai sus |
| **Lista eBPF** (opțional, `bpftool`) | la 15 s și la 2 min după pornirea EAC | ce programe eBPF a încărcat EAC și unde se agață; dacă au fost descărcate la final |
| **Autoprotecție** | verificări la fiecare 30 s | evenimente audit pierdute, reporniri auditd, reguli audit șterse sau schimbate, modificări ale monitorului însuși. **Modul blocat** opțional face regulile imposibil de modificat până la repornire |
| **Verificări la actualizări** (`eac-snapshot`, între sesiuni) | o verificare ușoară la 5 min; un instantaneu complet când se schimbă Epic, Fortnite sau EAC, după fiecare sesiune și la 12 ore | programe instalate sau schimbate pe lângă managerul de pachete, servicii și intrări de pornire automată noi, binare setuid, schimbări în sudoers/polkit/PAM/depozite, module de kernel, programe eBPF, porturi deschise, setări de securitate ale boot-ului și kernelului |

Fiecare constatare intră într-una din trei categorii:

- **CRITIC**: n-ar trebui să se întâmple niciodată. Exemple: citirea cheilor SSH, scrierea
  unui job cron, conectarea la internet din serviciu, umblatul în memoria altui program,
  încărcarea unui modul de kernel.
- **DE ȘTIUT**: normal pentru un anti-cheat, dar e bine să știi. Exemple: verificarea
  programelor care rulează, `ptrace` pe joc, încărcarea de hook-uri eBPF.
- **Informativ**: activitate de rutină (citirea bibliotecilor, a propriilor intrări din `/proc`…).

Verdictul e ✅ **nimic suspect**, ⚠️ **N probleme critice** sau ❓ **monitorizare incompletă**.
❓ înseamnă că monitorul nu poate garanta că a văzut tot: s-au pierdut evenimente, s-au
schimbat regulile, auditd a repornit sau EAC n-a lăsat nicio urmă. O sesiune incompletă nu e
afișată niciodată ca ✅.

Cum funcționează în detaliu: [docs/how-it-works.md](docs/how-it-works.md) (în engleză).

## Cerințe

- Linux **x86_64** cu **systemd** și **EAC Linux v2** (`easyanticheat_eos.service`), pe care
  launcher-ul Epic Games îl instalează odată cu Fortnite
- Python **3.10+**, `auditd`, `nftables` (le instalează instalatorul)
- Un desktop cu notificări (`notify-send` / libnotify). Butonul **Descarcă raportul** cere
  libnotify 0.7.9 sau mai nou. Fără butoane, raportul e păstrat 3 zile și îl citești cu
  `eac-monitor show`.
- Opțional: `bpftool`, ca să vezi programele eBPF ale EAC

**Testat** pe Linux Mint 22.3 (bază Ubuntu 24.04, kernel 7.0) cu o sesiune reală EAC Linux v2
+ Fortnite. Testele automate și testul end-to-end rulează pe Ubuntu 24.04.

**Ar trebui să meargă, dar netestat încă:** Ubuntu, Debian, Fedora, CachyOS/Arch, openSUSE,
Bazzite (instalatorul știe apt, dnf, pacman, zypper și rpm-ostree). Dacă îl încerci pe una
dintre ele, te rog [spune cum a mers](https://github.com/Cazacu02/eac-monitor/issues/new?template=distro_report.md).
Asta e cea mai utilă contribuție acum.

## Instalare

**Varianta 1: instalator într-un singur fișier** (din [Releases](https://github.com/Cazacu02/eac-monitor/releases/latest))

```bash
wget https://github.com/Cazacu02/eac-monitor/releases/latest/download/eac-monitor-install.sh
wget https://github.com/Cazacu02/eac-monitor/releases/latest/download/eac-monitor-install.sh.sha256
sha256sum -c eac-monitor-install.sh.sha256
less eac-monitor-install.sh        # rulează ca root: citește-l întâi
sudo bash eac-monitor-install.sh
```

**Varianta 2: din sursă**

```bash
git clone https://github.com/Cazacu02/eac-monitor.git
cd eac-monitor
sudo ./install.sh
```

Opțiuni: `--lang en|ro` (implicit: după limba sistemului), `--uninstall`, `--extract DIR`
(doar despachetează fișierele, nu instalează nimic).

Ce face instalatorul, în 7 pași pe care îi afișează pe rând:

1. instalează `auditd`, `nftables` și `python3` dacă lipsesc (și verifică Python ≥ 3.10)
2. curăță versiunile mai vechi, dacă există
3. instalează monitorul și `eac-snapshot` în `/usr/local/sbin` și scrie `/etc/eac-monitor.conf`
   (o configurare existentă e păstrată; setările noi sunt adăugate)
4. mărește jurnalele auditd (8 × 50 MB, rotite) și încarcă regulile audit din
   `/etc/audit/rules.d/eac-monitor.rules`. `auditd.conf` original e salvat ca backup.
5. instalează două servicii systemd care pornesc și se opresc **odată cu EAC**, plus timer-ul
   [verificărilor la actualizări](#verificări-la-actualizări)
6. instalează notificatorul în sesiunea ta grafică (autostart XDG) și îl pornește
7. verifică dacă totul e la locul lui și afișează `eac-monitor status`

Rulat din nou, face upgrade pe loc și îți păstrează setările.

## Utilizare

N-ai nimic de făcut: pornești Fortnite ca de obicei.

- 🛡️ **A pornit monitorizarea**: apare când pornește EAC.
- ⚠️ **EAC rulează NEMONITORIZAT**: apare dacă EAC rulează 20 s fără monitor.
- Când închizi jocul și EAC se oprește: ✅ / ⚠️ / ❓ cu **Descarcă raportul**. Raportul e
  salvat în Downloads ca `eac-raport-<data>.txt`. Dacă închizi notificarea, raportul se
  șterge. Rapoartele care n-au apucat să fie afișate (de exemplu, nu erai logat) se șterg
  după 3 zile.

Probă fără EAC: `sudo eac-monitor simulate 20` rulează o sesiune de test de 20 de secunde și
trimite aceleași notificări.

| Comandă | Ce face |
|---|---|
| `eac-monitor status` | verificare: auditd, reguli audit, blocare, servicii, nftables, bpftool, EAC, sesiune activă, rapoarte nedescărcate |
| `eac-monitor reports` | rapoartele care n-au fost descărcate încă |
| `eac-monitor show [ID\|latest]` | afișează un raport în terminal |
| `eac-monitor save [ID\|latest] [DIR]` | copiază un raport (implicit: Downloads) |
| `sudo eac-monitor simulate [secunde]` | sesiune de test fără EAC |
| `sudo eac-monitor gen-rules [--install]` | afișează sau reinstalează regulile audit |
| `sudo eac-monitor lock on\|off` | blochează regulile audit în timpul sesiunilor EAC (vezi mai jos) |
| `eac-monitor --version` | versiunea |

### Configurare: `/etc/eac-monitor.conf`

| Cheie | Implicit | Ce înseamnă |
|---|---|---|
| `USER` | utilizatorul care a rulat `sudo` | cine primește notificările și poate citi rapoartele |
| `LANGUAGE` | `auto` | limba rapoartelor și a notificărilor: `en`, `ro` sau `auto` |
| `EAC_BIN` | `/usr/local/bin/easyanticheat_eos` | binarul EAC; actualizat automat din unitatea systemd dacă Epic îl mută |
| `EAC_UNIT` | `easyanticheat_eos.service` | unitatea systemd a EAC |
| `SAMPLE_INTERVAL` | `5` | secunde între eșantionările proceselor, fișierelor și socket-urilor EAC |
| `BPF_SNAPSHOT` | `yes` | listează programele eBPF ale EAC cu `bpftool` (doar citire). `no` = monitorul nu atinge deloc eBPF cât rulează jocul |
| `RETENTION_DAYS` | `3` | câte zile se păstrează rapoartele neafișate |
| `EXTRA_GAME_PATHS` | gol | foldere suplimentare tratate ca fișiere ale jocului, separate prin `:` |
| `LOCK_AUDIT` | `no` | modul blocat, se setează cu `eac-monitor lock on\|off` |
| `UPDATE_CHECK` | `yes` | [verificările la actualizări](#verificări-la-actualizări) dintre sesiuni (`eac-snapshot updates on\|off`) |
| `UPDATE_NOTIFY` | `updates` | `updates`: fiecare actualizare Epic/Fortnite și schimbările critice legate de Epic · `attention`: doar schimbările critice · `all`: și schimbările critice fără legătură cu Epic · `off` |
| `FORTNITE_DIRS`, `LAUNCHER_PATHS` | gol | folderele Fortnite și fișierele launcher-ului, dacă nu sunt găsite automat, separate prin `:` |
| `UPDATE_STABLE_MINUTES` | `10` | după o schimbare, așteaptă atâtea minute fără nicio altă schimbare |
| `UPDATE_REFRESH_HOURS` | `12` | compară cel puțin atât de des, chiar dacă nu s-a schimbat nimic de la Epic |
| `SNAPSHOT_KEEP` | `12` | câte instantanee automate se păstrează |

### Modul blocat

Root poate șterge regulile audit, iar EAC rulează ca root. Fără modul blocat, monitorul
**detectează** asta și marchează sesiunea ❓ incompletă, dar nu o poate împiedica. Cu
`sudo eac-monitor lock on`, regulile devin imposibil de modificat (`auditctl -e 2`) la fiecare
pornire a EAC. De acolo, nimeni, nici măcar root, nu le mai poate schimba sau șterge până la
următoarea repornire.

Prețul: până repornești, niciun program nu poate schimba regulile audit, inclusiv un upgrade
al EAC Monitor. `lock off` oprește blocarea la sesiunile viitoare. O blocare deja activă
rămâne până la repornire.

## Verificări la actualizări

EAC Monitor urmărește EAC cât timp rulează. **Verificările la actualizări** acoperă timpul
dintre sesiuni: ce au schimbat în sistemul tău launcher-ul Epic Games, un patch Fortnite sau o
actualizare EAC.

- La fiecare 5 minute, `eacm-updates.timer` face o verificare ușoară: build-ul Fortnite (citit
  din `.exe`-ul jocului), fișierele launcher-ului, binarul și unitatea EAC, pachetele Epic
  (deb, rpm, pacman, flatpak, snap) și runtime-urile Proton. Nu pornește niciun program.
- Când se schimbă ceva, așteaptă să nu se mai schimbe nimic timp de 10 minute și să se
  oprească jocul și EAC. Apoi ia un instantaneu al sistemului și îl compară cu cel anterior.
  Aceeași comparație rulează și după fiecare sesiune Fortnite și la fiecare 12 ore.
- Fiecare fișier schimbat e verificat în managerul de pachete. Schimbările dintr-o
  actualizare obișnuită a sistemului sunt de **rutină**. Sunt **critice**: un binar care nu
  aparține niciunui pachet, un fișier de pachet schimbat fără actualizare, o regulă sudoers,
  un serviciu, o intrare de pornire automată sau o cheie SSH nouă, un binar setuid, un modul
  de kernel, un program eBPF, un port deschis, o setare de securitate a boot-ului sau a
  kernelului schimbată. Actualizarea fișierelor proprii Easy Anti-Cheat e *de știut*, nu
  critică.
- Primești o notificare la fiecare actualizare Epic/Fortnite (🔄 *Fortnite actualizat:
  Release-33.11… · 0 critice*) și pentru schimbările critice legate de Epic găsite după o
  sesiune, cu același buton **Descarcă raportul**.

| Comandă | Ce face |
|---|---|
| `sudo eac-snapshot status` | pornit/oprit, ce a găsit (versiunea Fortnite, launcher, EAC…), ultimele verificări |
| `sudo eac-snapshot report [N]` | afișează un raport (`--list` le listează) |
| `sudo eac-snapshot check --now` | compară imediat, fără să aștepte |
| `sudo eac-snapshot updates on\|off` | pornește sau oprește verificările la actualizări |
| `sudo eac-snapshot guard [etichetă]` | înainte/după manual: instantaneu, tu actualizezi sau joci, instantaneu, raport |
| `sudo eac-snapshot take` · `diff [A [B]]` · `list` | instantanee și comparații manuale |

Instantaneele stau în `/var/lib/eac-monitor/snapshots` (doar root, câțiva MB fiecare, se
păstrează ultimele 12). Conținutul fișierelor sensibile (`/etc/shadow`, cheile SSH ale
sistemului, configurările Wi-Fi și VPN…) nu e salvat niciodată, doar hash-ul lor. Folderele
home sunt citite cu permisiunile tale. Cu `bpftool` instalat, programele eBPF apar cu nume și
punct de atașare. Exemple: [o actualizare normală](docs/sample-update-report.ro.txt) ·
[o alertă](docs/sample-update-report-alert.txt) (date inventate, în engleză).

## Cum citești raportul

Raportul are 7 secțiuni: integritatea monitorizării, probleme critice, de știut, un tabel
rezumat, detalii (fișiere, procese, eBPF, rețea), ce nu poate vedea monitorul și lista
completă a evenimentelor audit ale EAC.

Cum a arătat o sesiune Fortnite **normală** la testare:

| Ce vei vedea | De ce e normal |
|---|---|
| *A inspectat alte programe care rulau (/proc)* | EAC se uită ce programe rulează (`/proc/<pid>/exe`) ca să depisteze unelte de cheat |
| *S-a atașat la joc cu ptrace… injectare de apeluri de sistem* | EAC Linux v2 inspectează și protejează jocul din afara Wine: citește și scrie memoria jocului și îl pune să execute apeluri de sistem în numele lui |
| *A preluat un descriptor de la joc (pidfd_getfd)* | copiază în propriul proces unul dintre fișierele deschise ale jocului (care anume nu se vede) |
| *A încărcat 7 programe eBPF* | după nume: hook-uri care împiedică alte programe să se atașeze la joc (`PtraceAccessCheck`, `PtraceTraceme`), protejează hărțile eBPF ale EAC (`BpfMap`) și văd pornirile de programe, deschiderile de fișiere și mapările de memorie (`SchedProcessExec`, `FileOpen`, `MmapFile`, `FileMprotect`). Cât sunt încărcate pot observa **tot sistemul**. Sunt descărcate când se oprește EAC. |
| *Fișiere ale jocului accesate* (`openat2`) | verificarea modulelor: verifică fiecare bibliotecă pe care o încarcă jocul |
| Scrieri doar în `/var/lib/easyanticheat_eos` | folderul lui |
| **Nicio activitate de rețea** din serviciu | EAC comunică cu Epic prin joc, nu direct |

Orice apare la **CRITIC** merită verificat. Începe cu secțiunea *Detalii* și cu lista de
evenimente (secțiunea 7), ca să vezi exact ce s-a întâmplat și când. Mai multe:
[docs/reading-the-report.md](docs/reading-the-report.md) (în engleză).

## Ce nu poate vedea

Lista asta apare și în raport, pentru că un monitor care își ascunde limitele e mai rău decât
niciunul:

- **Datele trimise prin joc.** EAC vorbește cu jocul printr-un socket local, iar jocul cu
  Epic prin trafic criptat. Orice ar putea pleca pe canalul ăsta.
- **Ce citesc programele eBPF în kernel.** Vezi că există și unde se agață, nu ce colectează.
- **Citirile obișnuite** din afara zonelor sensibile (de exemplu `/etc`, `/usr`) nu sunt
  înregistrate.
- **Citirile scurte din datele private `/proc` ale altor procese** (de exemplu
  `/proc/<pid>/environ`) se văd doar dacă fișierul e încă deschis la eșantionare. Accesul la
  memorie prin `ptrace` / `process_vm_*` e înregistrat mereu.
- **`io_uring`**: operațiile prin io_uring ocolesc auditul apelurilor de sistem. Dacă EAC
  folosește io_uring, asta singur e raportat ca problemă critică.
- **Un adversar la nivel de kernel.** Codul care rulează în kernel (un modul sau un program
  eBPF) se poate ascunde, în principiu, de audit. Monitorul ar vedea încărcarea modulului și
  a programelor eBPF, dar nu ce fac ele după aceea.
- **Între sesiuni**, verificările la actualizări văd schimbări, nu intenții, și compară `/usr`,
  `/opt` și `/boot` după mărime, timpi și proprietar (rapid), nu după hash-ul conținutului.
  Fiecare raport de actualizare își listează propriile limite.

## Întrebări frecvente

**Pot lua ban din cauza lui?**
Nimeni din afara Epic nu poate promite asta. Ce e adevărat: monitorul nu atinge niciodată
jocul sau EAC. Fără injectare, fără `ptrace`, fără hook-uri. Citește jurnalul audit al
kernelului și `/proc`, ca orice unealtă de administrare. Singurul moment în care atinge eBPF e
listarea `bpftool` (doar citire), pe care o oprești cu `BPF_SNAPSHOT=no`. EAC poate vedea că
rulează auditd, ca pe orice laptop de firmă. A fost folosit până acum pe calculatorul
autorului, cu Fortnite, fără probleme. Asta nu e o garanție.

**Trimite date undeva?**
Nu. Nu conține deloc cod de rețea. Rapoartele stau în `/var/lib/eac-monitor/reports`
(citibile de root și de grupul utilizatorului tău) până le descarci sau le închizi.

**Încetinește jocul?**
E gândit să fie ușor: majoritatea regulilor audit se potrivesc doar pe binarul EAC,
eșantionarea se trezește o dată pe secundă, iar analiza grea rulează după ce se oprește EAC.
La testare nu s-a observat nicio încetinire, dar n-a fost măsurat cu benchmark-uri.
Verificările la actualizări nu rulează niciodată cât merge jocul sau EAC, folosesc prioritate
minimă la procesor și disc, iar verificarea de la 5 minute doar citește câteva fișiere.

**Poate împiedica EAC să facă ceva rău?**
Nu. E un monitor, nu un sandbox. Dacă un raport te îngrijorează, oprește jocul, păstrează
raportul și decide singur (de exemplu: dezinstalezi jocul, iar asta scoate și serviciul EAC).

**De ce are nevoie de root?**
Auditul din kernel și nftables cer root. Cele două servicii rulează ca root, dar notificatorul
rulează ca utilizatorul tău, iar rapoartele le citești fără `sudo`.

**Ce-i cu jocurile de pe Steam cu Easy Anti-Cheat?**
Majoritatea jocurilor prin Proton folosesc runtime-ul EAC *în* Wine, ca utilizatorul tău,
fără un serviciu root, deci n-are ce urmări unealta asta. EAC Monitor e pentru serviciul root
`easyanticheat_eos` (EAC Linux v2). Orice joc care instalează serviciul ăsta ar trebui să
meargă.

**Altă limbă?**
Engleza și româna sunt incluse. O limbă nouă înseamnă traducerea catalogului de mesaje din
`src/eac-monitor` și a câtorva texte din notificator și instalator. Testele verifică să nu
lipsească nicio cheie sau niciun parametru. Vezi [CONTRIBUTING.md](CONTRIBUTING.md).

## Dezinstalare

```bash
sudo eac-monitor-uninstall
```

Scoate serviciile, regulile audit, tabela din firewall, notificatorul, configurarea și
rapoartele, și pune la loc `auditd.conf` original. `auditd` și `nftables` rămân instalate.
Dacă modul blocat era activ, regulile audit rămân încărcate până la următoarea repornire.

## Dezvoltare

```bash
make lint      # pyflakes + bash -n + shellcheck
make test      # teste unitare (fără root, fără auditd: jurnalele audit sunt sintetizate)
make dist      # construiește dist/eac-monitor-install.sh + .sha256
make samples   # regenerează docs/sample-*.txt
sudo make e2e  # test end-to-end cu reguli audit reale și un EAC fals. Folosește o mașină virtuală de unică folosință.
```

Structura proiectului și regulile de contribuție: [CONTRIBUTING.md](CONTRIBUTING.md).
Probleme de securitate: [SECURITY.md](SECURITY.md).

## Licență și mărci

[MIT](LICENSE). Easy Anti-Cheat, Epic Games și Fortnite sunt mărci sau mărci înregistrate ale
Epic Games, Inc. Proiectul nu e afiliat, susținut sau sponsorizat de Epic Games. Nu modifică,
nu face inginerie inversă și nu redistribuie niciun software Epic: doar observă, din afară, ce
se întâmplă pe calculatorul utilizatorului.
