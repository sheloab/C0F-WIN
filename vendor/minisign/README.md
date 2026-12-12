# minisign 0.12 (vendored, unchanged)

Official releases by the minisign author, https://github.com/jedisct1/minisign (ISC license, `LICENSE`).
No keys are stored here: this folder holds only the program.

| File | What | SHA-256 |
|---|---|---|
| `minisign-0.12-linux.tar.gz` (+ `.minisig`) | official Linux build | 9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73 |
| `minisign-0.12-win64.zip` (+ `.minisig`) | official Windows build (x86_64, aarch64); shipped in the release bundle | 37b600344e20c19314b2e82813db2bfdcc408b77b876f7727889dbd46d539479 |
| `minisign-0.12.tar.gz` (+ `.minisig`) | source (LICENSE taken from here) | 677e3dd52f559992c72be932d958587b5f731a1a295bcee37be878ed3f585926 |
| `linux-x86_64/minisign` | `minisign-linux/x86_64/minisign` extracted from the Linux tarball; release-win.sh runs it | 2c74dffcc1c9a5ee55957c60971998ace2b89f22585631594ec2152c588af8db |

Author public key (from the minisign README): `RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3`

Check with a minisign you already trust:

    minisign -Vm minisign-0.12-linux.tar.gz -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
    minisign -Vm minisign-0.12-win64.zip    -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
    minisign -Vm minisign-0.12.tar.gz       -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3

release-win.sh refuses to run if `linux-x86_64/minisign` is not the file inside the signed Linux tarball,
or if a tarball/zip signature does not verify.
