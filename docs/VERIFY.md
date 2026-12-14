# Verify C0F for Windows before use

Do this on your own trusted examiner machine, never on the machine you collect from.
A tool that checks itself on a target machine proves little: whoever can change the program
can also change the check. A compromised target (kernel level) can lie to any tool, signed or not;
write that limit in the report.

## 1. Signature (minisign)

You need: `SHA256SUMS`, `SHA256SUMS.minisig`, the release files, and the C0F public key
taken from the published release page (not only the copy that came with the files):

    RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p

Which minisign to use: one you already trust (Linux/macOS packages, or your own copy from
https://github.com/jedisct1/minisign). The bundle carries the official minisign 0.12 for Windows in
`minisign\` for convenience; if you use that copy, first check it once against the author's own
signed zip (`minisign-0.12-win64.zip`, author key `RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3`),
because a changed bundle could also carry a changed minisign. It needs Windows 10/11
(older Windows: Universal C Runtime).

Linux / macOS:

    minisign -Vm SHA256SUMS -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
    sha256sum -c SHA256SUMS

Windows (PowerShell, in the release folder):

    .\minisign\x86_64\minisign.exe -Vm SHA256SUMS -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
    Get-Content SHA256SUMS | ForEach-Object { $h,$f = $_ -split '  ',2
      if ((Get-FileHash -Algorithm SHA256 $f).Hash -ne $h.ToUpper()) { "FAILED $f" } else { "OK $f" } }

Both must pass. Expected output: `Signature and comment signature verified`, then `OK` for every file.
The trusted comment names the version and the source commit.
Any failure: do not use the files.

## 2. The tool line in the collection output

Every c0f-ntfs run starts with one line naming the program that ran and its own hash:

    tool=c0f-ntfs version=0.2.3 sha256=<hex> md5=<hex> exe=<path>

`list` also writes it as the first row with status `TOOL` in its log CSV.
After the collection, on your examiner machine, compare that `sha256` with the signed `SHA256SUMS`.
A different value means a different program ran. The line is a record, not a proof: on a compromised
host it can be faked like any output, so also do step 3.

## 3. Before and after the collection

- Record the SHA-256 of every program you copy to the target in the case notes.
- After the collection, hash the same files again from the collection media on your examiner machine.
  They must still match the signed `SHA256SUMS`.

## 4. Optional: rebuild from source

The build is reproducible: the same source commit gives byte-identical programs.

    git checkout <commit from the trusted comment>
    sh build.sh

The hashes printed by `build.sh` must equal the ones in the signed `SHA256SUMS`.
Build host used for releases: Debian 13, gcc-mingw-w64 (win32 thread model).
