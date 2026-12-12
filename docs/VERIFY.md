# Verify C0F for Windows before use

Do this on your own trusted examiner machine, never on the machine you collect from.
A tool that checks itself on a target machine proves little: whoever can change the program
can also change the check. A compromised target (kernel level) can lie to any tool, signed or not;
write that limit in the report.

## 1. Signature (minisign)

You need: `SHA256SUMS`, `SHA256SUMS.minisig`, the `.exe` files, and the C0F public key
taken from the published release page (not only the copy that came with the files):

    RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p

    minisign -Vm SHA256SUMS -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
    sha256sum -c SHA256SUMS

Both must pass. Expected output: `Signature and comment signature verified`, then `OK` for every file.
The trusted comment names the version and the source commit.
Any failure: do not use the files.

## 2. Before and after the collection

- Record the SHA-256 of every program you copy to the target (`sha256sum *.exe`) in the case notes.
- After the collection, hash the same files again from the collection media on your examiner machine.
  They must still match the signed `SHA256SUMS`.

## 3. Optional: rebuild from source

The build is reproducible: the same source commit gives byte-identical programs.

    git checkout <commit from the trusted comment>
    sh build.sh

The hashes printed by `build.sh` must equal the ones in the signed `SHA256SUMS`.
Build host used for releases: Debian 13, gcc-mingw-w64 (win32 thread model).
