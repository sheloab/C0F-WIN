# c0f.exe user guide

Step by step with real output. Every option and output file is in [REFERENCE.md](REFERENCE.md); the raw NTFS reader inside the kit is described in [GUIDE-NTFS.md](GUIDE-NTFS.md).

## 1. Before you start

> **ANTIVIRUS / EDR.** `c0f-ntfs` reads the volume directly and WinPmem loads a kernel driver, so security products can treat
> them as suspicious: Microsoft Defender has flagged a build of `c0f-ntfs` with a generic machine-learning detection
> (`Trojan:Win32/Bearfoos.A!ml`, a known false-positive class) and quarantined it. If a kit file is quarantined, `c0f.exe`
> is reported as a failed kit check: the collection still runs and the report says so, but the result is less trustworthy. Before an acquisition: run from external media, ask the
> security team to allow the kit folder (or its SHA-256 values from `SHA256SUMS`), and confirm with `c0f.exe --dry-run`.
> Do not turn protection off system-wide on the machine you are examining. A detection of the RAM driver or of a file with a
> spoofed name inside the evidence is expected: the copy is reported as failed with the reason, not hidden.


> **IMPORTANT - STORAGE: a collection needs extra disk space.** `c0f.exe` writes the evidence to a working folder
> *before* packing it, so the folder and the finished archive exist at the same time: plan for about **twice the
> collected size**, plus the **RAM image (as large as the installed memory)**. A small server needs a few GB; a busy
> system (large event logs, `$MFT`, browser profiles, databases, containers) can need tens of GB or more. Use `--out`
> on a **separate disk** (USB disk, network share), not the disk you are examining. The start screen shows the space
> needed and the free space; if space runs low the run stops cleanly and archives what it has.


1. On your own workstation, verify the release ([VERIFY.md](VERIFY.md)). The kit also checks itself when it starts: it verifies the signature of `SHA256SUMS` and the hash of every kit file, and refuses to collect from a kit that fails (exit 4).
2. Copy the whole `C0F-KIT` folder to external media. Do not copy only `c0f.exe`: it uses `bin\` (raw reader, 7-Zip, RAM tool), `minisign\` and `report-viewer.html` from the same folder.
3. On the target, open an elevated (Administrator) PowerShell or command prompt and run `c0f.exe` from the kit folder.
4. Choose the output folder with `--out` on external media with enough free space (see the storage notice above): the RAM image is as large as the installed memory, and the archive needs about the same space again.
5. The result contains password hashes, browser data and personal data: authorized use only.

## 2. Run it

    PS E:\C0F-KIT> .\c0f.exe --dry-run --out E:\case

A dry run verifies the kit, shows the warning screen and the space estimate, and collects nothing:

      Corpus-0mnia Forensics
      Windows live-response evidence collector
      C0F 0.3.1  |  kit: C:\kit4\C0F-KIT  |  arch: x86_64

    [C0F] Verifying kit integrity (signature + SHA-256 of every file) ...
    [C0F] KIT INTEGRITY: VERIFIED but NOT the official C0F release key (own build); 16 files match
    [C0F] Host WIN2022-LAB (10.0.2.15), Windows Server 2022 Standard Evaluation, version 10.0.20348, x86_64
    ==============================================================================
      READ THIS BEFORE YOU CONTINUE
    ==============================================================================
      Output folder : C:\dry
      Space needed  : about 10.53 GB of collected data + the same again for the archive = 21.07 GB
      Free space    : 35.58 GB   (hard floor kept free: 2.98 GB)  -> OK
      Archive       : WIN2022-LAB_10.0.2.15_15-Dec-2026_09-53-22-83027_UTC-0800.7z (7-Zip AES-256, file names encrypted)
      Password      : the short host name

(The line "NOT the official C0F release key" appears only for a kit signed with a test key; a release shows `VERIFIED`.)

Run for real: the collector asks for a case ID, an incident name and a collector name (press Enter at each one for the default: a date-time stamp, `C0F for Windows on <date time>`, `anonymous`), then you type `YES`. Add `--yes` for unattended use (no questions; defaults for anything not given). Easiest way for a non-expert: double-click `C0F.cmd` in the kit folder.

    PS E:\C0F-KIT> .\c0f.exe --out E:\case

The order is fixed, by how fast evidence changes: RAM image first, then live state, then files, then parsers, then analysis, then the report and the archive. Without enough free space for the RAM image use `--no-ram`; the run then needs about 2.5 GB (twice that with the archive) on a typical server.

## 3. The result

A finished run prints one line per step and a summary:

    [C0F] PARSE-EVTX   OK         event logs parsed to CSV (every event, plus highlights)
    [C0F] PARSE-REG    OK         registry hives parsed to CSV (key subtrees, UserAssist, BAM, ShimCache, Amcache)
    [C0F] PARSE-BKEYS  OK         browser password keys (Chromium, Windows DPAPI)
    [C0F] PARSE-PROGS  OK         executed-program analysis: installed versus portable, where they run from
    [C0F] PARSE-ANTIFOR OK        anti-forensics indicators (log clearing, timestamp tampering, wipers, Defender, shadow copies)
    [C0F] REPORT-HTML  OK         HTML report (browse the collection)
     [C0F] COLLECTION FINISHED - status: COMPLETE

Next to the output folder you get `<HOST>_<IP>_<date>_<time>-<5 digits>_UTC<offset>.7z` (AES-256, file names encrypted, password = the short host name unless you set `--password`), its `.sha256`, a readable `.report.txt` and the `.custody.txt`. Check the archive hash against the `.sha256` file and the custody file before you leave the system.

**Integrity check in the HTML report.** When you open the report and load the extracted collection folder, the page re-computes the SHA-256 of every file and compares it with `hashes.csv`. A clean run shows a green "Integrity check passed". If any file was changed, is missing, or is not listed, a red warning names it ("CHANGED since collected"), and the file can still be opened and read. The check also compares `hashes.csv` itself with the value recorded in `custody.txt`. It runs in your browser only; nothing is sent anywhere.

Statuses: `OK` collected; `EMPTY` present but empty; `NOT_FOUND` not on this system (normal for IIS, SQL Server, Docker and the like on a system without them); `SKIPPED` left out on purpose (size limit, `--no-ram`); `PARTIAL`, `FAILED`, `TIMEOUT` need a look at `failures.csv`. Exit code 0 = no failed item, 1 = at least one failed item.

## 4. The browsing report

Every run writes one report into the archive: `C0F Windows <HOST>-yyyymmdd hh-mm-ss.html` (a Linux run writes `C0F Linux ...`). To use it:

1. Extract the archive (7-Zip, the password above) to a folder on your analysis workstation.
2. Open the `.html` file in a browser (Chrome, Edge or Firefox) and choose the extracted folder when asked. Files are read from your disk on demand; nothing is uploaded and nothing is embedded in the page.
3. The header names the operating system and the host (blue WINDOWS, amber LINUX). If you open a folder of another host, the page warns you.

Views:

- **Collection**: the folders as stored.  **File system**: only the files that were collected, at their original paths (`C:\Windows\System32\config\SAM`), as a directory listing with size, time, status and SHA-256. A file that the run recorded but that is no longer in the folder shows as **MISSING** with its recorded path, size, times and hashes.
- **Artifacts**: missing files, web history, downloads, saved logins, the MFT listing, the parsed tables (events, UserAssist, BAM, ShimCache, Amcache, Prefetch, registry, programs, accounts, services, processes, network), the anti-forensics indicators, and a credential search.
- File views: text, table (sortable, filterable), hex, image and a read-only SQLite browser. The bottom bar shows the full path, size, times, SHA-256 (with a "verify against file" button) and the original location.

Saved browser passwords are shown in full, not masked. Firefox passwords are decrypted from the collected `key4.db` when the profile has no primary password. Chromium passwords are decrypted with the key that `c0f.exe` exported with Windows DPAPI at collection time; this works only for the account that ran `c0f.exe`, so the passwords of other users show as not decrypted together with the reason. Chrome app-bound (v20) passwords cannot be decrypted. Automatic decryption and the credential search are best-effort and can be inaccurate or incomplete: confirm every result against the original system.

## 5. Things to know

- The system changes while the collection runs. Log files that Windows is writing can lack the last few seconds; the event parser counts such a damaged last record as "log was being written", not as damage. An event written moments before the run may not be in the copy yet (a log cleared just before the run showed up only after a pause).
- ShimCache and parts of BAM are written to the registry late (ShimCache at shutdown), so very recent runs of a program may not appear.
- Prefetch is off by default on Windows Server: `PARSE-PF` then reports `NOT_FOUND`.
- Anti-forensics indicators and the executed-program analysis are leads, not proof: normal software triggers some of them.
- The RAM image loads a signed kernel driver for the dump and removes it. Some endpoint-protection products block that; the step then reports `FAILED` and the run continues.
- `parsed\browser-keys.json` holds browser master keys. It is protected by the archive password like everything else; handle it as a secret.

## 6. Self test

`tests\win-selftest.ps1` runs the kit on the machine you are on and prints PASS or FAIL per check (help text, dry run, a real run, archive, password, hash file, every parser, the report, a tampered kit, a FAT32 target, the size limit). Run it from an elevated PowerShell: `powershell -ExecutionPolicy Bypass -File win-selftest.ps1 -Kit C:\kit\C0F-KIT`.
