#!/bin/sh
# C0F for Windows - build and sign a release with the official C0F minisign key.
# Run in a real terminal (minisign asks the key password):
#   sh release-win.sh /path/to/c0f-minisign.key
# Output: release/<version>/
#   c0f-ntfs-x86_64.exe, c0f-ntfs-i686.exe
#   minisign/{x86_64,aarch64}/minisign.exe + LICENSE   official minisign 0.12 (author-signed zip, checked here)
#   VERIFY.md                            how to check the release on a trusted machine
#   SHA256SUMS (+ SHA256SUMS.minisig)   signed hash list of the files
#   minisign.pub                         release public key (check it against the published key, not this copy)
# The build is reproducible: the same source gives the same hashes (see docs/VERIFY.md).
set -eu
cd "$(dirname "$0")"
R=$(pwd); KEY=${1:?usage: release-win.sh SECRET_KEY}
VM=$R/vendor/minisign; MS=$VM/linux-x86_64/minisign
MSAUTHOR=RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
OFFICIAL=RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
V=$(sed -n 's/^#define C0F_NTFS_VERSION "\(.*\)"$/\1/p' src/c0f_ntfs.c)
[ -n "$V" ] || { echo "version not found in src/c0f_ntfs.c"; exit 1; }
[ -x "$MS" ] || { echo "minisign not found: $MS"; exit 1; }
[ -z "$(git status --porcelain -- src build.sh vendor)" ] || { echo "src/, build.sh or vendor/ has uncommitted changes: commit first"; exit 1; }
# vendored minisign: the program must be the one inside the author-signed tarball, and every archive must verify
[ "$(sha256sum < "$MS" | cut -c1-64)" = "$(tar --warning=no-unknown-keyword -xzOf "$VM/minisign-0.12-linux.tar.gz" minisign-linux/x86_64/minisign | sha256sum | cut -c1-64)" ] \
  || { echo "vendor minisign differs from the signed tarball"; exit 1; }
for f in minisign-0.12-linux.tar.gz minisign-0.12-win64.zip minisign-0.12.tar.gz; do
  "$MS" -Vm "$VM/$f" -P "$MSAUTHOR" -q || { echo "$f: author signature FAILED"; exit 1; }
done
OUT=$R/release/$V
[ -e "$OUT" ] && { echo "$OUT exists: remove it first"; exit 1; }

echo "== 1/3 build"
sh ./build.sh
mkdir -p "$OUT"
cp build/win/c0f-ntfs-x86_64.exe build/win/c0f-ntfs-i686.exe "$OUT/"
# minisign for Windows (official 0.12 release, unchanged), for checking on the examiner's own machine.
# (vendor/minisign, author signature checked above)
MZ=$VM/minisign-0.12-win64.zip
T=$OUT/.mz; mkdir -p "$T"; unzip -q "$MZ" -d "$T"
mkdir -p "$OUT/minisign/x86_64" "$OUT/minisign/aarch64"
cp "$T/minisign-win64/x86_64/minisign.exe" "$OUT/minisign/x86_64/"; cp "$T/minisign-win64/aarch64/minisign.exe" "$OUT/minisign/aarch64/"
cp "$VM/LICENSE" "$OUT/minisign/LICENSE"
cat > "$OUT/minisign/README.txt" <<EOF
minisign 0.12 for Windows, official release by its author (https://github.com/jedisct1/minisign), unchanged.
Use it on your own trusted examiner machine (Windows 10/11; older Windows needs the Universal C Runtime).
It is not needed on the machine you collect from. See VERIFY.md.
EOF
rm -rf "$T"
cp docs/VERIFY.md "$OUT/VERIFY.md"
( cd "$OUT" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS )
printf 'untrusted comment: C0F release public key\n%s\n' "$OFFICIAL" > "$OUT/minisign.pub"

echo "== 2/3 sign (key password)"
C=$(git rev-parse --short HEAD)
"$MS" -Sm "$OUT/SHA256SUMS" -s "$KEY" -t "C0F for Windows c0f-ntfs $V (source $C) - official release"

echo "== 3/3 verify with the official public key"
"$MS" -Vm "$OUT/SHA256SUMS" -P "$OFFICIAL"
( cd "$OUT" && sha256sum -c SHA256SUMS )
ls -la "$OUT"
echo "DONE."
