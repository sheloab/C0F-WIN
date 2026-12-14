# c0f-ntfs reference

`c0f-ntfs` is a raw, read-only NTFS reader for Windows. It opens the volume (`\\.\X:`) with read access only and copies files
straight from the NTFS structures, so files that Windows keeps locked can be collected without any Windows tool.
Programs: `c0f-ntfs-x86_64.exe` and `c0f-ntfs-i686.exe` (same source, static, imports only `KERNEL32.DLL` and `MSVCRT.DLL`).

Every command first prints one line naming the program and its own hash:

    tool=c0f-ntfs version=0.2.3 sha256=<hex> md5=<hex> exe=<path>

Compare that `sha256` with the signed `SHA256SUMS` of the release ([VERIFY.md](VERIFY.md)).

## Commands

| Command | Arguments | Output |
|---|---|---|
| `info` | `X:` | `key=value` lines about the volume |
| `copy` | `X: <path-in-volume> <out-file> [stream]` | one file (or one alternate data stream) |
| `list` | `X: <list-file> <out-dir> <log.csv>` | every path in the list, plus a log |
| `mft` | `X: <out-dir>` | `C_$MFT`, `C_mft.csv`, `C_mft.bodyfile` |
| `usn` | `X: <out-file>` | `$Extend\$UsnJrnl:$J` (sparse head skipped) |

Paths inside the volume start with a backslash, for example `\Windows\System32\config\SYSTEM`.
An alternate data stream is addressed as `path|stream` in a list file, or as the last argument of `copy`.

## info

Printed values: `bytes_per_sector`, `cluster_size`, `mft_record_size`, `mft_lcn`, `mft_size`, `mft_records`, `mft_runs`,
`mft_incomplete`, `upcase_loaded`, `volume_serial`.

## copy

Prints source and target, then `size`, `skipped_sparse` (bytes of sparse holes that were not written), `sha256` and `md5`.
The file is hashed while it is read. After writing, the output is read back and hashed again; a difference is reported as
`VERIFY_FAIL` and the exit code is 1. Nothing is ever written to the examined volume.

## list

The list file holds one `path` or `path|stream` per line, UTF-8. A path that does not exist is logged `NOT_FOUND`
and is not a failure. The summary line shows `copied=`, `failed=` and `not_found=`.

Log columns (`log.csv`, one row per list line, plus one `TOOL` row per run):

| Column | Meaning |
|---|---|
| `time_utc` | time of the row |
| `volume` | drive, for example `C:` |
| `path`, `stream` | the requested path and stream |
| `output` | where the copy was written |
| `status` | `OK`, `NOT_FOUND`, `FAIL`, or `TOOL` (the program's own row) |
| `bytes`, `skipped_sparse_bytes` | bytes written, sparse bytes skipped |
| `sha256`, `md5` | hashes of the copy |
| `error` | reason when `status` is `FAIL` |

## mft

Copies `$MFT` and parses it from that copy: the parser reads only the copy, and the hash of the copy is checked again after parsing
(`PARSER_INTEGRITY_FAIL` if it changed). The summary shows `mft_rows`, `si_created_before_fn_created`, `extension_linked_bases`,
`unreadable` and `corrupt`.

`C_mft.csv` columns: `record, sequence, in_use, is_directory, parent_record, parent_sequence, path, name, size, ads_count,
si_created, si_modified, si_mft_modified, si_accessed, fn_created, fn_modified, fn_mft_modified, fn_accessed, si_attributes,
si_created_before_fn_created, si_created_no_subsecond, hardlink_count, text_formula_escaped, extra_link_name`.

A file with several hard links gets one row per name: `extra_link_name` is `0` for the primary name and `1` for every additional name.
Most of `System32` is hard-linked to `WinSxS`, so these rows matter. Text that a spreadsheet would run as a formula is escaped
(`text_formula_escaped`). `C_mft.bodyfile` has the same names in bodyfile format.

## usn

Copies the `$J` stream of `$Extend\$UsnJrnl`; the sparse head of the journal is skipped, so the file holds only the written part.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | everything done |
| 1 | partial: see the log (`FAIL` rows, `VERIFY_FAIL`, `PARSER_INTEGRITY_FAIL`) |
| 2 | usage error |
| 3 | the volume could not be opened or read as NTFS |

Run from an elevated (Administrator) prompt. The output folder must not be on the volume you examine if you can avoid it.
