# c0f-ntfs user guide

Step by step with real output. The full transcript is in [DEMO.md](DEMO.md); the commands are explained in [REFERENCE-NTFS.md](REFERENCE-NTFS.md).

## 1. Before you start

1. On your own workstation, verify the release ([VERIFY.md](VERIFY.md)): `minisign -Vm SHA256SUMS -P <official key>` and the hash check must both pass.
2. Copy the files to external media. Use `c0f-ntfs-x86_64.exe` on 64-bit Windows and `c0f-ntfs-i686.exe` on 32-bit Windows.
3. On the target, open an elevated (Administrator) PowerShell or command prompt.
4. Choose an output folder with enough free space, preferably on external media. `pagefile.sys` can be as large as the RAM, `$MFT` is often 100 MB or more.
5. The result contains password hashes and personal data: authorized use only.

## 2. Step by step

Look at the volume first:

    PS C:\c0f> .\c0f-ntfs-x86_64.exe info C:
    tool=c0f-ntfs version=0.2.3 sha256=fe329bef... md5=0c31a641... exe=C:\c0f\c0f-ntfs-x86_64.exe
    bytes_per_sector=512
    cluster_size=4096
    mft_record_size=1024
    mft_size=101187584
    mft_records=98816
    ...
    exit 0

Copy a locked file. Windows cannot copy the SYSTEM hive while it runs; `c0f-ntfs` can:

    PS C:\c0f> .\c0f-ntfs-x86_64.exe copy C: \Windows\System32\config\SYSTEM D:\case\SYSTEM
    C:\Windows\System32\config\SYSTEM -> D:\case\SYSTEM
    size=13893632 skipped_sparse=0
    sha256=3d68ab6b5e4f0e7c950fc39146d4c4475cd2b0b174293cafe96061f280b26f6a
    md5=b2e77cb3dbdfe5b09073ff76c26cc3f8

Registry hives of a running system are only complete together with their transaction logs: also copy `SYSTEM.LOG1` and `SYSTEM.LOG2`
from the same folder, otherwise Windows may report the copied hive as corrupt when you load it.

Copy many files with one log. Write the paths into a text file (one per line, UTF-8), then:

    PS C:\c0f> .\c0f-ntfs-x86_64.exe list C: D:\case\list.txt D:\case\files D:\case\log.csv
    copied=3 failed=0 not_found=1

`log.csv` has one row per path: `OK` with the hashes, or `NOT_FOUND` for a path that does not exist.

Copy and parse the master file table:

    PS C:\c0f> .\c0f-ntfs-x86_64.exe mft C: D:\case\mft
    $MFT -> D:\case\mft\C_$MFT
    mft_rows=125566 si_created_before_fn_created=91662 extension_linked_bases=2870 unreadable=0 corrupt=0

Copy the change journal:

    PS C:\c0f> .\c0f-ntfs-x86_64.exe usn C: D:\case\usn.bin

## 3. Reading the result

- Every copy is hashed while it is read and again after it is written. Keep the printed hashes in your case notes.
- `mft.csv` has one row per file name; a file with several hard links appears once per name (`extra_link_name`).
- `si_created_before_fn_created=1` marks files whose `$STANDARD_INFORMATION` creation time is earlier than the `$FILE_NAME` creation time,
  a pattern that can indicate timestamp changes; it is a hint, not proof.

## 4. Errors and exit codes

| Message or code | Meaning and what to do |
|---|---|
| exit 3 | volume not opened: run from an elevated prompt, check the drive letter, check that the volume is NTFS |
| exit 2 | wrong arguments: run the program without arguments for the usage line |
| exit 1 | partial result: open the log, look at `FAIL` rows and the `error` column |
| `NOT_FOUND` | the path is not on the volume (not a failure) |
| `VERIFY_FAIL` | the copy read back differs from the source: repeat the copy, use other media |
| `PARSER_INTEGRITY_FAIL` | the `$MFT` copy changed while it was parsed: repeat on other media |

## 5. Limits

- NTFS volumes only. The volume is read while Windows runs, so files that change during the copy can differ between two runs.
- Like any tool on a running system, it cannot reveal what a compromise at kernel level hides. Say so in your report.
