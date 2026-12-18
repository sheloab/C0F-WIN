# Corpus-0mnia Forensics (C0F) for Windows

**Start here: [docs/STEP-BY-STEP.md](docs/STEP-BY-STEP.md)** - download, verify, run with one command, read the result.

The Windows side of **C0F**, the portable live-response evidence collector (Linux version:
[Corpus-0mnia-Forensics](https://github.com/sheloab/Corpus-0mnia-Forensics)).

**Status: the signed release so far contains only `c0f-ntfs`** (a raw, read-only NTFS reader). The full collector,
`c0f.exe`, is built and tested on lab systems (Windows Server 2022, Windows 11) and is documented in
[docs/GUIDE.md](docs/GUIDE.md) and [docs/REFERENCE.md](docs/REFERENCE.md); it ships in the next signed release.

> **IMPORTANT - STORAGE: a collection needs extra disk space.** `c0f.exe` writes the evidence to a working folder
> *before* packing it, so the folder and the finished archive exist at the same time: plan for about **twice the
> collected size**, plus the **RAM image (as large as the installed memory)**. A small server needs a few GB; a busy
> system (large event logs, `$MFT`, browser profiles, databases, containers) can need tens of GB or more. Use `--out`
> on a **separate disk** (USB disk, network share), not the disk you are examining. The start screen shows the space
> needed and the free space; if space runs low the run stops cleanly and archives what it has.

> **ANTIVIRUS / EDR.** `c0f-ntfs` reads the volume directly and WinPmem loads a kernel driver, so security products can treat
> them as suspicious: Microsoft Defender has flagged a build of `c0f-ntfs` with a generic machine-learning detection
> (`Trojan:Win32/Bearfoos.A!ml`, a known false-positive class) and quarantined it. If a kit file is quarantined, `c0f.exe`
> is reported as a failed kit check: the collection still runs and the report says so, but the result is less trustworthy. Before an acquisition: run from external media, ask the
> security team to allow the kit folder (or its SHA-256 values from `SHA256SUMS`), and confirm with `c0f.exe --dry-run`.
> Do not turn protection off system-wide on the machine you are examining. A detection of the RAM driver or of a file with a
> spoofed name inside the evidence is expected: the copy is reported as failed with the reason, not hidden.

## Quick start: one command collects everything

You do **not** name any file, folder or system: the collection list is built in.

1. Copy the whole `C0F-KIT` folder to external media (a USB disk with free space; see the storage notice above).
2. On the target Windows system, open the `C0F-KIT` folder and **double-click `C0F.cmd`** (it asks for Administrator rights by itself),
   or run `c0f.exe` from an elevated prompt.
3. Answer three questions, or press **Enter** at each one to accept the default:

| Question | Allowed | Default if you press Enter |
|---|---|---|
| Case ID | letters, digits, `.` `_` `-` (max 64), e.g. `2026Dec17` | date-time stamp, e.g. `20261217-101530` |
| Incident name | free text (max 120), e.g. `Case on XYZ123. Ltd` | `C0F for Windows on 2026-12-17 10:15:30` |
| Collector name | free text (max 64), e.g. `Anynymous007` | `anonymous` |

4. Type `YES` at the warning screen and wait. The result is **one encrypted archive** next to the kit (default password = the short host
   name), with a report, a chain-of-custody file and a SHA-256 file beside it.

Unattended (no questions at all; anything not given gets its default):

    c0f.exe --yes --out E:\case
    c0f.exe --yes --case 2026Dec17 --incident "Case on XYZ123. Ltd" --collector Anynymous007 --out E:\case

`c0f-ntfs` (below) is a separate **advanced** tool for an analyst who wants one specific file or the `$MFT`; it is not needed for a normal collection.

## c0f-ntfs (advanced: copy one specific file)

Opens the volume (`\\.\X:`) read-only and copies files straight from the NTFS structures, so files that Windows
keeps locked (registry hives, event logs, `$MFT`, `$UsnJrnl`, `pagefile.sys`) can be collected without any Windows tool.

| Command | What it does |
|---|---|
| `c0f-ntfs info X:` | volume details |
| `c0f-ntfs copy X: <path-in-volume> <out-file> [stream]` | copy one file (or one alternate data stream) |
| `c0f-ntfs list X: <list-file> <out-dir> <log.csv>` | copy every path in a list (one `path[\|stream]` per line, UTF-8), with a log |
| `c0f-ntfs mft X: <out-dir>` | copy `$MFT`, then write `mft.csv` and a bodyfile **from that copy** (every hard-link name gets a row) |
| `c0f-ntfs usn X: <out-file>` | copy `$Extend\$UsnJrnl:$J` (sparse head skipped) |

- Every file is hashed (SHA-256 + MD5) while reading and verified after writing; nothing is ever written to the examined volume.
- Every run starts with a `tool=` line naming the program and its own hash, to compare with the signed `SHA256SUMS`.
- Exit codes: `0` ok, `1` partial (see the log), `2` usage, `3` volume error.
- Static programs for x86_64 and i686; only `KERNEL32.DLL` and `MSVCRT.DLL` are imported (checked at build time).
- Hostile or damaged records are bounds-checked and must not crash the program (fuzz tests in `tests/`).

![c0f-ntfs demo run](docs/demo.svg)

*A real run on a Windows Server 2022 volume: [docs/DEMO.md](docs/DEMO.md) has the full transcript.*

**Tested on:** Windows Server 2022 (real volume, both programs) and Wine. On Server 2022 copies equal Windows' own SHA-256
for normal files, hard links, sparse files, alternate data streams, Unicode names and a 334-character path;
locked registry hives, event logs and `pagefile.sys` copy.

## c0f.exe

One folder, one command, own trusted static programs, no dependency on the programs of the machine under examination:

* catalog-driven collection in order of volatility, per-item time limit, failures and not-collected lists, chain of custody, tools-used list, disk-space estimate before the run
* RAM image first (WinPmem, `--no-ram` to skip), then live data: processes, modules, network, services, users, registry values, installed programs
* raw copy (through the raw NTFS reader, so locked files work) of registry hives with transaction logs, event logs, Prefetch, LNK and Jump Lists, SRUM, browser data, WebCache, Windows Search, scheduled tasks, WMI, PowerShell history, and of IIS, SQL Server, MySQL, MariaDB, PostgreSQL, MongoDB, web-application, Docker and Kubernetes files where present
* parsers, with the raw copy kept beside them: event logs, Prefetch, offline registry (UserAssist, BAM, ShimCache, Amcache), `$MFT` listing, USN journal, browser password keys
* analysis: anti-forensics indicators and installed-versus-portable program analysis (leads for the analyst, not proof)
* a per-run HTML report (`C0F Windows <HOST>-yyyymmdd hh-mm-ss.html`) inside the archive for browsing the collected files like a file explorer, including browser history, downloads and saved passwords (decryption is best-effort)
* result: one AES-256 encrypted 7-Zip archive with encrypted file names, named and protected exactly like the Linux kit:
  `<HOST>_<IP>_<DD-Mon-YYYY>_<HH-MM-SS>-<5 digits>_UTC<offset>.7z`, default password = the short host name
  (`--password` or `--password-prompt` to choose one), with `.report.txt`, `.custody.txt` and `.sha256` beside it
* the kit verifies its own signed file list at start (same official key as the Linux kit)

Not done yet: parsing of LNK and Jump Lists, SRUM and WebCache (they are copied raw), a per-process memory dump.

## Download and verify

1. Download from **Releases**: the zip (everything in one folder), or the loose files.
2. **Verify on your own workstation** before use: see [docs/VERIFY.md](docs/VERIFY.md).

       minisign -Vm SHA256SUMS -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       sha256sum -c SHA256SUMS

3. Run `c0f.exe` (the full collector, kit zip) or `c0f-ntfs-x86_64.exe` / `-i686` (the raw reader alone) from an elevated prompt on the target; write the output to external media.

## Official release key

    RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p   (minisign, key id 3DB6F4F714FD95C5)

Same key as the Linux kit. Anyone may build and sign their own copy (open license); only this key identifies an official C0F release.

**Authorized use only.** Copies of registry hives and `$MFT` contain password hashes and personal data.

## Repository layout

| Path | Content |
|---|---|
| `src/` | `c0f_ntfs.c` (commands), `ntfs.c` (on-disk structures), `mft.c` ($MFT parse, CSV, bodyfile), `copy.c`, `hash.c` |
| `tests/` | `regress.sh` (31 checks), `validate_images.py`, `guard_fuzz.c`, `guard_runs.c`, `ntfs_dump.c` |
| `build.sh` | builds both programs (reproducible: same source, same bytes) |
| `release-win.sh` | assembles and signs a release (needs the official secret key, held by the maintainer) |
| `vendor/minisign/` | official minisign 0.12 programs (author-signed, unchanged, under their own ISC license) |
| `docs/GUIDE.md` | c0f.exe step by step with real output, the browsing report, limits |
| `docs/REFERENCE.md` | every c0f.exe option, item and output file; `GUIDE-NTFS.md` / `REFERENCE-NTFS.md` cover `c0f-ntfs` |
| `docs/VERIFY.md` | how to check that a release is genuine |
| `docs/DEMO.md`, `docs/demo.svg`, `demo/` | recorded demo run (real output) and the script that builds the transcript and animation |

## Build from source

Needs Debian/Ubuntu with `gcc-mingw-w64-x86-64-win32` and `gcc-mingw-w64-i686-win32`.

    sh build.sh                 # -> build/win/c0f-ntfs-{x86_64,i686}.exe + SHA256SUMS
    sh tests/regress.sh WORKDIR # 31 regression checks on generated NTFS images; needs mkntfs, ntfs-3g, ntfscat, python3, zig or another C compiler

## License

MIT OR GPL-2.0-or-later, your choice: see [LICENSE](LICENSE). Bundled minisign: ISC (`vendor/minisign/LICENSE`).
