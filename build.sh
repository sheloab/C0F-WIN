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
  ( cd src && "$a-w64-mingw32-windres" -O coff -o "../build/win/c0f-ntfs-$a.res.o" c0f_ntfs.rc )   # version info + manifest (asInvoker)
  "$a-w64-mingw32-gcc" $CFLAGS $LDFLAGS -o "build/win/c0f-ntfs-$a.exe" src/c0f_ntfs.c src/ntfs.c src/mft.c src/hash.c src/copy.c "build/win/c0f-ntfs-$a.res.o"
  rm -f "build/win/c0f-ntfs-$a.res.o"
  # dependency gate: only KERNEL32 and msvcrt may be imported
  bad=$(x86_64-w64-mingw32-objdump -p "build/win/c0f-ntfs-$a.exe" | awk '/DLL Name:/{print toupper($3)}' | grep -v -E '^(KERNEL32|MSVCRT)\.DLL$' || true)
  if [ -n "$bad" ]; then echo "FAIL: unexpected DLL import(s) in c0f-ntfs-$a.exe: $bad" >&2; exit 1; fi
done
# c0f.exe: the launcher and core is 32-bit (runs on 32- and 64-bit Windows), asks for Administrator through its manifest.
# It may import KERNEL32, MSVCRT and ADVAPI32 only; iphlpapi and ntdll are loaded at run time.
( cd src && i686-w64-mingw32-windres -O coff -o ../build/win/c0f.res.o c0f.rc )
i686-w64-mingw32-gcc $CFLAGS $LDFLAGS -o build/win/c0f.exe src/c0f.c src/hash.c build/win/c0f.res.o
bad=$(x86_64-w64-mingw32-objdump -p build/win/c0f.exe | awk '/DLL Name:/{print toupper($3)}' | grep -v -E '^(KERNEL32|MSVCRT|ADVAPI32)\.DLL$' || true)
if [ -n "$bad" ]; then echo "FAIL: unexpected DLL import(s) in c0f.exe: $bad" >&2; exit 1; fi
rm -f build/win/c0f.res.o
( cd build/win && sha256sum *.exe > SHA256SUMS )
cat build/win/SHA256SUMS
