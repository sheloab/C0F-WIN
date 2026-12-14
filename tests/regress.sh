#!/bin/bash
# C0F for Windows - regression tests for the NTFS reader on Linux image files.
# Needs: mkntfs, ntfs-3g (mount via sudo), ntfscat, python3, zig (or another C compiler as $CC).
# usage: tests/regress.sh WORKDIR        exit 0 = all pass
set -u
cd "$(dirname "$0")/.."
W=${1:?workdir}; mkdir -p "$W/mnt"
CC=${CC:-"$HOME/forensic-kit-build/tools/zig/zig cc"}
$CC -O1 -Wall -Wextra -Werror -D_FILE_OFFSET_BITS=64 -o "$W/dump" tests/ntfs_dump.c src/ntfs.c src/mft.c src/hash.c src/copy.c || exit 1
$CC -O1 -Isrc -o "$W/guard_fuzz" tests/guard_fuzz.c src/ntfs.c || exit 1
$CC -O1 -Wall -Wextra -Werror -Isrc -o "$W/guard_runs" tests/guard_runs.c src/ntfs.c || exit 1
D="$W/dump"; pass=0; fail=0
ok() { if [ "$1" = "$2" ]; then pass=$((pass+1)); echo "PASS $3"; else fail=$((fail+1)); echo "FAIL $3 (got '$1' want '$2')"; fi; }
img() { rm -f "$W/$1"; truncate -s "$2" "$W/$1"; /usr/sbin/mkntfs -F -q -Q ${3:-} "$W/$1" >/dev/null 2>&1; }
# a failed mount must stop the run: otherwise later steps write into the empty mount folder and pass by accident
mnt() { sudo -n ntfs-3g -o streams_interface=windows "$W/$1" "$W/mnt" || { echo "FATAL mount $1 failed"; exit 1; }; }
# ntfs-3g can still be busy right after a write: retry the unmount
umnt() { sync; for _i in 1 2 3 4 5 6 7 8 9 10; do sudo -n umount "$W/mnt" 2>/dev/null && return 0; sleep 1; done; echo "FATAL umount failed"; exit 1; }
ref() { ntfscat -q "$W/$1" "$2" | sha256sum | cut -c1-64; }

# cluster sizes up to 2 MiB (boot sector value > 0x80)
for cs in 4096 65536 131072 2097152; do img c$cs.img 600M "-c $cs"; ok "$($D "$W/c$cs.img" info | sed -n 's/.*cluster=\([0-9]*\).*/\1/p')" "$cs" "cluster size $cs"; done

# features image
img f.img 400M; mnt f.img; sudo -n python3 -I - "$W/mnt" <<'PY'
import os, sys, random
m = sys.argv[1]; random.seed(5)
open(m+'/big.bin','wb').write(os.urandom(30000000)); open(m+'/empty.txt','wb').close()
open(m+'/ads.txt','wb').write(b'main\n'); open(m+'/ads.txt:Zone.Identifier','wb').write(b'ZoneId=3\n')
with open(m+'/sparse.bin','wb') as f: f.truncate(50*2**20); f.seek(40000000); f.write(b'tail')
open(m+'/\u00dcn\u00efc\u00f6d\u00e9_\u0444\u0430\u0439\u043b.txt','wb').write(b'u\n')
os.makedirs(m+'/WinSxS/x'); os.makedirs(m+'/Windows/System32')
open(m+'/WinSxS/x/cmd.exe','wb').write(b'hardlink\n'); os.link(m+'/WinSxS/x/cmd.exe', m+'/Windows/System32/cmd.exe')
open(m+'/=HYPERLINK(1).txt','wb').write(b'x')
d = m+'/deep'
for i in range(30): d += '/dir_level_%d' % i
os.makedirs(d); open(d+'/leaf.txt','wb').write(b'deep')
os.makedirs(m+'/c'); os.setxattr(m+'/c','system.ntfs_attrib_be',(0x800).to_bytes(4,'big'))
w = [b'alpha', b'HKLM\\Software', b'\x00\x00\x01', b'EventLog']
mix = lambda n: b''.join(random.choice(w)+bytes([random.randrange(256)]) for _ in range(n))
for n, data in {'rand.bin': os.urandom(1000003), 'text.txt': mix(200000)[:777777], 'tiny.txt': b'hi',
                'zeros_mid.bin': mix(5000)+b'\0'*300000+mix(5000), 'half.bin': b''.join((os.urandom(4096) if i % 2 else b'Q'*4096) for i in range(300))}.items():
    open(m+'/c/'+n,'wb').write(data)
PY
umnt
for p in /big.bin /empty.txt /ads.txt /sparse.bin /Windows/System32/cmd.exe /WinSxS/x/cmd.exe /c/rand.bin /c/text.txt /c/tiny.txt /c/zeros_mid.bin /c/half.bin; do
  ok "$($D "$W/f.img" sha "$(echo "$p" | tr / '\\')" 2>&1 | head -1)" "$(ref f.img "$p")" "content $p"; done
ok "$($D "$W/f.img" sha '\ads.txt' zone.identifier)" "$(printf 'ZoneId=3\n' | sha256sum | cut -c1-64)" "ADS, name case-insensitive"
ok "$($D "$W/f.img" sha '\ÜNÏCÖDÉ_ФАЙЛ.txt' | head -1)" "$(printf 'u\n' | sha256sum | cut -c1-64)" "Unicode upper-case lookup via \$UpCase"
ok "$($D "$W/f.img" sha '\WINDOWS\system32\CMD.exe' | head -1)" "$(printf 'hardlink\n' | sha256sum | cut -c1-64)" "second hard link name"
$D "$W/f.img" csv "$W/f.csv" >/dev/null
ok "$(grep -c "\"'=HYPERLINK" "$W/f.csv")" "1" "CSV formula name escaped"
ok "$(grep 'cmd.exe"' "$W/f.csv" | head -1 | awk -F, '{print $(NF-2)}')" "2" "hardlink_count"
ok "$(grep -c 'cmd.exe"' "$W/f.csv")" "2" "hard link: every name has its own CSV row"
ok "$(grep -c '\\Windows\\System32\\cmd.exe"' "$W/f.csv")" "1" "hard link: second name path listed"
ok "$(grep 'cmd.exe"' "$W/f.csv" | awk -F, '{print $NF}' | sort | tr '\n' ' ')" "0 1 " "hard link: extra_link_name flag 0 and 1"
$D "$W/f.img" mftcopy "$W/m.copy" >/dev/null; $D "$W/f.img" mftcsv "$W/m.copy" "$W/c.csv" >/dev/null
ok "$(cmp -s "$W/f.csv" "$W/c.csv" && echo same)" "same" "mft.csv from the \$MFT copy = from the volume"
ok "$($D "$W/f.img" copytest '\big.bin' "$W/o" - 5000000 0 | grep -o 'status=[A-Z]*')" "status=FAIL" "write error is a FAIL"
ok "$($D "$W/f.img" copytest '\big.bin' "$W/o" - 0 9000000 | grep -o 'status=[A-Z]*')" "status=FAIL" "read error is a FAIL"
ok "$($D "$W/f.img" copytest '\big.bin' "$W/o" - 0 9000000 | grep -o 'sha256=[^ ]*')" "sha256=" "no hash for a partial copy"
ok "$($D "$W/f.img" copytest '\big.bin' "$W/o" - 0 0 | grep -o 'sha256=[0-9a-f]*' | cut -d= -f2)" "$(ref f.img /big.bin)" "full copy hash"

# deleted file whose parent directory record was reused
img ps.img 64M; mnt ps.img; sudo -n sh -c "mkdir '$W/mnt/olddir' && echo s > '$W/mnt/olddir/victim.txt'"; umnt
mnt ps.img; sudo -n rm -rf "$W/mnt/olddir"; umnt; mnt ps.img; sudo -n mkdir "$W/mnt/newdir"; umnt
$D "$W/ps.img" csv "$W/ps.csv" >/dev/null
ok "$(grep -o 'C:\\[^"]*victim.txt' "$W/ps.csv")" 'C:\$OrphanFiles\victim.txt' "deleted file not placed under a reused directory"

# hostile records: every record parsed against a guard page
ok "$("$W/guard_fuzz" "$W/f.img" 16384 64 100000 >/dev/null 2>&1; echo $?)" "0" "guard-page fuzz 100000 records"
ok "$(timeout 20 "$W/guard_runs" >/dev/null 2>&1; echo $?)" "0" "hostile run lists (length wrap, LCN past volume, offset wrap)"

echo "pass=$pass fail=$fail"; [ "$fail" = 0 ]
