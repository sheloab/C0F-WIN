#!/bin/sh
# C0F for Windows - assemble the kit folder C0F-KIT and sign its file list.
#   sh kit/assemble.sh OUTDIR SECRET_KEY [PUBLIC_KEY_FILE]
# OUTDIR/C0F-KIT is created. SECRET_KEY signs SHA256SUMS (minisign asks the password when the key has one).
# Without PUBLIC_KEY_FILE the official public key is written to c0f-minisign.pub. A test build signed with another key
# passes its own public key file: the kit then reports "VERIFIED but NOT the official C0F release key".
set -eu
cd "$(dirname "$0")/.."
R=$(pwd); OUTDIR=${1:?usage: assemble.sh OUTDIR SECRET_KEY [PUBLIC_KEY_FILE]}; KEY=${2:?secret key}; PUB=${3:-}
OFFICIAL=RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
MS=$R/vendor/minisign/linux-x86_64/minisign; VM=$R/vendor/minisign
K=$OUTDIR/C0F-KIT; [ -e "$K" ] && { echo "$K exists: remove it first"; exit 1; }
( cd vendor/winpmem && sha256sum -c --quiet SHA256SUMS ) || { echo "vendor WinPmem does not match its recorded hash"; exit 1; }
( cd vendor/7zip && sha256sum -c --quiet SHA256SUMS ) || { echo "vendor 7-Zip package does not match its recorded hash"; exit 1; }
sh ./build.sh >/dev/null
mkdir -p "$K/bin/x64" "$K/bin/x86" "$K/minisign/x86_64" "$K/minisign/aarch64" "$K/docs"
cp build/win/c0f.exe "$K/c0f.exe"; cp kit/C0F.cmd "$K/C0F.cmd"; cp build/win/c0f-ntfs-x86_64.exe build/win/c0f-ntfs-i686.exe "$K/bin/"
T=$(mktemp -d); 7z x -y -o"$T" vendor/7zip/7z2606-extra.7z >/dev/null
cp "$T/x64/7za.exe" "$K/bin/x64/7za.exe"; cp "$T/7za.exe" "$K/bin/x86/7za.exe"; cp vendor/7zip/License.txt "$K/bin/7zip-License.txt"
unzip -q "$VM/minisign-0.12-win64.zip" -d "$T/ms"
cp "$T/ms/minisign-win64/x86_64/minisign.exe" "$K/minisign/x86_64/"; cp "$T/ms/minisign-win64/aarch64/minisign.exe" "$K/minisign/aarch64/"; cp "$VM/LICENSE" "$K/minisign/LICENSE"
rm -rf "$T"
cp vendor/winpmem/winpmem-x86_64.exe vendor/winpmem/winpmem-i686.exe "$K/bin/"; cp vendor/winpmem/LICENSE-WinPmem.txt "$K/bin/WinPmem-License.txt"; cp report/report-viewer.html "$K/report-viewer.html"; cp docs/VERIFY.md "$K/docs/VERIFY.md"; cp docs/STEP-BY-STEP.md docs/GUIDE.md docs/REFERENCE.md "$K/docs/"; cp LICENSE "$K/LICENSE"
if [ -n "$PUB" ]; then cp "$PUB" "$K/c0f-minisign.pub"; else printf 'untrusted comment: C0F release public key\n%s\n' "$OFFICIAL" > "$K/c0f-minisign.pub"; fi
( cd "$K" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.minisig | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS )
V=$(sed -n 's/^#define C0F_VERSION "\(.*\)"$/\1/p' src/c0f.c); C=$(git rev-parse --short HEAD)
"$MS" -Sm "$K/SHA256SUMS" -s "$KEY" -t "C0F for Windows $V (source $C) - kit file list"
echo "kit: $K  ($(find "$K" -type f | wc -l) files)"
