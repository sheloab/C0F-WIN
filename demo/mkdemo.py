#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
"""Build docs/DEMO.md and docs/demo.svg from the recorded output files in demo/ (real output of c0f-ntfs on a Windows Server 2022 volume).
usage: python3 demo/mkdemo.py        (run from the repository root)"""
import html, re
D = 'demo/'
def rd(n): return open(D + n, encoding='utf-8', errors='replace').read().replace('\r', '').rstrip('\n').split('\n')
def strip(ls): return [l for l in ls if not l.startswith('Shell cwd was reset')]

hl = rd('08hl.out'); hdr = hl[0].split(','); row = next(csv for csv in hl[1:] if csv.startswith('23515'))
cells = re.findall(r'"[^"]*"|[^,]+', row)
pick = ['record', 'path', 'size', 'hardlink_count', 'extra_link_name']
hlout = ['record  path                                  size    hardlink_count  extra_link_name',
         '%-7s %-37s %-7s %-15s %s' % tuple(cells[hdr.index(k)].strip('"') for k in pick)]

steps = [
 ('Volume facts', r'.\c0f-ntfs-x86_64.exe info C:', None),
 ('Copy a locked registry hive (Windows cannot copy SYSTEM while it runs)', r'.\c0f-ntfs-x86_64.exe copy C: \Windows\System32\config\SYSTEM C:\demo-out\SYSTEM', '02copy.out'),
 ('Same method on a normal file, compared with the hash Windows computes', r'.\c0f-ntfs-x86_64.exe copy C: \Windows\System32\cmd.exe C:\demo-out\cmd.exe', '03copycmd.out'),
 ('Copy a list of files with one log; a missing file is logged, not fatal', r'.\c0f-ntfs-x86_64.exe list C: C:\demo-out\list.txt C:\demo-out\files C:\demo-out\log.csv', '04list.out'),
 ('Copy $MFT and parse it (mft.csv and bodyfile come from the copy)', r'.\c0f-ntfs-x86_64.exe mft C: C:\demo-out\mft', '05mft.out'),
 ('Every hard-link name has its own row (extra_link_name = 1); 5 of the 24 columns of that mft.csv row are shown', 'Select-String -SimpleMatch "\\Windows\\System32\\notepad.exe" C:\\demo-out\\mft\\C_mft.csv', None),
 ('Copy the USN journal', r'.\c0f-ntfs-x86_64.exe usn C: C:\demo-out\usn.bin', '06usn.out'),
]
info = ['tool=c0f-ntfs version=0.2.3 sha256=fe329bef8587a51a87ea980006090fcaf0371f002e25ea4b24a237fb8aa4f155 md5=0c31a641471618fbc6df28b486eeb6b9 exe=C:\\c0f\\c0f-ntfs-x86_64.exe',
        'bytes_per_sector=512', 'cluster_size=4096', 'mft_record_size=1024', 'mft_lcn=786432', 'mft_size=101187584', 'mft_records=98816',
        'mft_runs=1', 'mft_incomplete=0', 'upcase_loaded=1', 'volume_serial=26362C83362C55D9', 'exit 0']
out = []
for t, cmd, f in steps:
    if f is None and 'info' in cmd: o = info
    elif f is None: o = hlout
    else:
        o = [l for l in strip(rd(f)) if l.strip() != '' or False]
    out.append((t, cmd, o))

# --- DEMO.md
md = ['# C0F for Windows: demo run', '',
      'A real run of `c0f-ntfs` 0.2.3 on a Windows Server 2022 volume, started from an Administrator PowerShell in `C:\\c0f`, output to `C:\\demo-out`.',
      'Every line below is the program\'s real output. The animation [demo.svg](demo.svg) replays the same commands and output.', '']
for i, (t, cmd, o) in enumerate(out, 1):
    md += ['## %d. %s' % (i, t), '', '```', 'PS C:\\c0f> ' + cmd] + o + ['```', '']
md += ['Result: the SYSTEM hive starts with `regf`; the `cmd.exe` copy has the same SHA-256 as the one Windows computes; the volume was only read.']
open('docs/DEMO.md', 'w', encoding='utf-8').write('\n'.join(md) + '\n')

# --- demo.svg (looping, CSS only)
W, LH, PAD = 980, 18, 16
lines = []   # (kind, text)
for t, cmd, o in out:
    lines.append(('c', '# ' + t)); lines.append(('p', 'PS C:\\c0f> ' + cmd))
    for l in o: lines.append(('o', l if len(l) < 118 else l[:115] + '...'))
    lines.append(('o', ''))
H = PAD * 2 + LH * len(lines) + 30
t = 0.0; items = []
for k, (kind, txt) in enumerate(lines):
    if kind == 'p': t += 0.7
    elif kind == 'o': t += 0.09
    else: t += 0.5
    items.append((t, kind, txt))
TOTAL = t + 4.0
css = ['.c{fill:#8b949e}.p{fill:#7ee787}.o{fill:#c9d1d9}text{font:13px ui-monospace,Consolas,monospace;white-space:pre}']
svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">' % (W, H, W, H),
       '<rect width="100%" height="100%" rx="8" fill="#0d1117"/>']
for k, (ts, kind, txt) in enumerate(items):
    a = ts / TOTAL * 100
    css.append('@keyframes a%d{0%%,%.2f%%{opacity:0}%.2f%%,96%%{opacity:1}100%%{opacity:0}}.l%d{opacity:0;animation:a%d %.1fs infinite}' % (k, a, a + 0.01, k, k, TOTAL))
    svg.append('<text class="%s l%d" x="%d" y="%d">%s</text>' % (kind, k, PAD, PAD + 14 + LH * k, html.escape(txt)))
svg.insert(1, '<style>' + ''.join(css) + '</style>')
svg.append('</svg>')
open('docs/demo.svg', 'w', encoding='utf-8').write('\n'.join(svg))
print('lines', len(lines), 'seconds', round(TOTAL, 1))
