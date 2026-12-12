#!/bin/sh
# C0F for Windows - build all native helpers (static, no runtime dependency beyond KERNEL32 + msvcrt).
# Needs: gcc-mingw-w64-x86-64-win32, gcc-mingw-w64-i686-win32 (Debian). Optional: zig for host-side tests.
set -eu
cd "$(dirname "$0")"
CFLAGS="-municode -O2 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0502 -DWINVER=0x0502 -DUNICODE -D_UNICODE"
# --no-insert-timestamp: no build time in the PE header, so the same source gives the same binary (reproducible)
LDFLAGS="-static -static-libgcc -s -Wl,--no-insert-timestamp"
mkdir -p build/win
for a in x86_64 i686; do
  "$a-w64-mingw32-gcc" $CFLAGS $LDFLAGS -o "build/win/c0f-ntfs-$a.exe" src/c0f_ntfs.c src/ntfs.c src/mft.c src/hash.c src/copy.c
  # dependency gate: only KERNEL32 and msvcrt may be imported
  bad=$(x86_64-w64-mingw32-objdump -p "build/win/c0f-ntfs-$a.exe" | awk '/DLL Name:/{print toupper($3)}' | grep -v -E '^(KERNEL32|MSVCRT)\.DLL$' || true)
  if [ -n "$bad" ]; then echo "FAIL: unexpected DLL import(s) in c0f-ntfs-$a.exe: $bad" >&2; exit 1; fi
done
( cd build/win && sha256sum *.exe > SHA256SUMS )
cat build/win/SHA256SUMS
