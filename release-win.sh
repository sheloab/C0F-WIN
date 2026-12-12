#!/bin/sh
# C0F for Windows - build and sign a release with the official C0F minisign key.
# Run in a real terminal (minisign asks the key password):
#   sh release-win.sh /path/to/c0f-minisign.key
# Output: release/<version>/
#   c0f-ntfs-x86_64.exe, c0f-ntfs-i686.exe
#   SHA256SUMS (+ SHA256SUMS.minisig)   signed hash list of the files
#   minisign.pub                         release public key (check it against the published key, not this copy)
# The build is reproducible: the same source gives the same hashes (see docs/VERIFY.md).
set -eu
cd "$(dirname "$0")"
R=$(pwd); KEY=${1:?usage: release-win.sh SECRET_KEY}
MS=$R/../../tools/minisign-linux/x86_64/minisign
OFFICIAL=RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
V=$(sed -n 's/^#define C0F_NTFS_VERSION "\(.*\)"$/\1/p' src/c0f_ntfs.c)
[ -n "$V" ] || { echo "version not found in src/c0f_ntfs.c"; exit 1; }
[ -x "$MS" ] || { echo "minisign not found: $MS"; exit 1; }
[ -z "$(git status --porcelain -- src build.sh)" ] || { echo "src/ or build.sh has uncommitted changes: commit first"; exit 1; }
OUT=$R/release/$V
[ -e "$OUT" ] && { echo "$OUT exists: remove it first"; exit 1; }

echo "== 1/3 build"
sh ./build.sh
mkdir -p "$OUT"
cp build/win/c0f-ntfs-x86_64.exe build/win/c0f-ntfs-i686.exe "$OUT/"
( cd "$OUT" && sha256sum c0f-ntfs-x86_64.exe c0f-ntfs-i686.exe > SHA256SUMS )
printf 'untrusted comment: C0F release public key\n%s\n' "$OFFICIAL" > "$OUT/minisign.pub"

echo "== 2/3 sign (key password)"
C=$(git rev-parse --short HEAD)
"$MS" -Sm "$OUT/SHA256SUMS" -s "$KEY" -t "C0F for Windows c0f-ntfs $V (source $C) - official release"

echo "== 3/3 verify with the official public key"
"$MS" -Vm "$OUT/SHA256SUMS" -P "$OFFICIAL"
( cd "$OUT" && sha256sum -c SHA256SUMS )
ls -la "$OUT"
echo "DONE."
