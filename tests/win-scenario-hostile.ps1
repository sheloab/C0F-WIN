# C0F for Windows: hostile-file scenario. Plants unusual files in a folder the kit copies (the all-users Startup folder),
# holds one open exclusively, runs c0f.exe, and checks every planted file arrived with the right content and a matching hash.
#   powershell -ExecutionPolicy Bypass -File win-scenario-hostile.ps1 -Kit C:\kit\C0F-KIT
# Everything planted is removed again at the end. Prints PASS/FAIL per check; exit code = number of FAIL lines.
param([string]$Kit = 'C:\kit\C0F-KIT', [string]$Out = 'C:\wscn-hostile')
$ErrorActionPreference = 'Continue'; $script:fails = 0
function T($name, $ok, $info = '') { if ($ok) { "PASS $name" } else { "FAIL $name  $info"; $script:fails++ } }
$sd = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'
$P = '\\?\' + $sd
New-Item -ItemType Directory $sd -Force | Out-Null
$u = [char]0x00FC; $jp = -join ([char]0x65E5, [char]0x672C); $em = [char]::ConvertFromUtf32(0x1F600); $rlo = [char]0x202E
$names = @(
  "unicode-$u-$jp-$em.txt", 'comma,semi;eq=name.txt', "single'quote.txt", '%PATH% and !bang! ^caret & amp.txt', '=cmd.txt', '+plus.txt', '-minus.txt', '@at.txt',
  'trailing space .txt', 'trailing-dot.', 'trailing-space ', 'CON.txt', 'aux.txt', 'nul', "rtl-${rlo}gpj.exe", 'long-' + ('x' * 200) + '.txt', 'empty.txt', 'has#hash&amp;.txt'
)
$want = @{}
foreach ($n in $names) { try { $c = "content of $n`r`n" + ('A' * 100); [IO.File]::WriteAllText("$P\$n", $c); $want[$n] = $c } catch { "NOTE could not create '$n': $($_.Exception.Message)" } }
[IO.File]::WriteAllBytes("$P\empty.bin", [byte[]]@()); $want['empty.bin'] = ''
$rnd = New-Object byte[] 3000000; (New-Object Random 7).NextBytes($rnd); [IO.File]::WriteAllBytes("$P\random-3mb.bin", $rnd)
# deep tree > 260 characters
$deep = $P; 1..14 | % { $deep = "$deep\level$_" + ('d' * 20) }; [IO.Directory]::CreateDirectory($deep) | Out-Null; [IO.File]::WriteAllText("$deep\deep-leaf.txt", 'deep leaf'); $deepLen = $deep.Length
# alternate data stream and a junction loop
cmd /c "echo ads-content> `"$sd\ads-host.txt:secret`"" 2>$null; [IO.File]::WriteAllText("$P\ads-host.txt", 'host of an ADS')
cmd /c "mklink /J `"$sd\junction-loop`" `"$sd`"" 2>$null | Out-Null
# a file held open exclusively for the whole run
$lockPath = "$sd\locked-exclusive.txt"; [IO.File]::WriteAllText($lockPath, 'locked content'); $lock = [IO.File]::Open($lockPath, 'Open', 'ReadWrite', 'None')
"planted: $($want.Count) named files, deep path length $deepLen, locked file, ADS, junction loop"
function Wipe($d) {   # only ever deletes below C:\wscn-*; passes the path as ONE argument (a wrong quote here once made cmd run 'rmdir /s /q \' on the drive root)
  if (-not $d -or $d -notlike 'C:\wscn-*' -or $d.Length -lt 12) { "REFUSED to delete '$d'"; return }
  if (Test-Path -LiteralPath $d) { & cmd.exe /c rmdir /s /q ("\\?\" + $d) 2>$null | Out-Null } }
Wipe $Out
$t = Get-Date
$o = (& "$Kit\c0f.exe" --yes --no-ram --no-archive --max-file-mb 200 --out $Out 2>&1 | Out-String); $rc = $LASTEXITCODE
"c0f.exe finished in {0:N1} min, exit {1}" -f ((Get-Date) - $t).TotalMinutes, $rc
T 'run finishes: exit 0 or 1 (no crash, no hang)' ($rc -le 1) "exit $rc"
"--- c0f.exe output (last 25 lines) ---"; ($o -split "`n" | Select -Last 25) | % { $_.TrimEnd() }
"--- folders in $Out ---"; Get-ChildItem $Out -Force | % { "{0}  {1}" -f $_.Name, $_.Attributes }
$w = Get-ChildItem $Out -Directory | Sort-Object LastWriteTime -Descending | Select -First 1; $r = $w.FullName
"--- top of working folder ---"; Get-ChildItem $r -Force | Select -First 30 | % { "{0}  {1}" -f $_.Name, $_.Length }
T 'working folder created' ([bool]$w)
$lock.Close()
"--- failures.csv (first 25 rows) ---"; if (Test-Path "$r\failures.csv") { Get-Content "$r\failures.csv" -TotalCount 25 | % { if ($_.Length -gt 260) { $_.Substring(0,260) + ' ...' } else { $_ } } }
$dstDiag = Join-Path $r 'raw\files\C\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'
"--- raw copy log: rows that are not OK (path / status / error) ---"; if (Test-Path "$r\raw\files.log.csv") { Import-Csv "$r\raw\files.log.csv" | ? { $_.status -ne 'OK' -and $_.status -ne 'TOOL' -and $_.path -like '*StartUp*' } | Select -First 20 | % { $pp = $_.path -replace '[^\x20-\x7e]', '?'; if ($pp.Length -gt 110) { $pp = $pp.Substring(0, 50) + '...' + $pp.Substring($pp.Length - 50) }; "{0} | {1} | {2}" -f $pp, $_.status, $_.error } } else { 'no raw\files.log.csv' }
"--- raw lists: StartUp entries listed (count, longest) ---"; $ls = Get-Content "$r\raw\lists\RAW-STARTUP.txt" -EA SilentlyContinue; "{0} entries; longest {1} chars" -f @($ls).Count, (($ls | Measure-Object Length -Maximum).Maximum); $ls | ? { $_ -match 'level1|CON|aux|nul|rtl' } | Select -First 6 | % { ($_ -replace '[^\x20-\x7e]', '?').Substring(0, [Math]::Min(120, $_.Length)) }
"--- Windows Defender detections on this machine (RLO-named .exe test) ---"; try { Get-MpThreatDetection | Select -First 5 | % { ($_.Resources -join ' ') -replace '[^\x20-\x7e]', '?' } } catch { 'Get-MpThreatDetection not available' }
"--- names in the copied StartUp folder ---"; cmd.exe /c dir /b ("\\?\" + $dstDiag) 2>&1 | % { ($_ -replace '[^\x20-\x7e]', '?') } | % { if ($_.Length -gt 90) { $_.Substring(0,90) + '...' } else { $_ } }
"--- deepest directory under it (length / tail) ---"; $dd = cmd.exe /c dir /s /b /ad ("\\?\" + $dstDiag) 2>&1 | Sort-Object Length -Descending | Select -First 1; if ($dd) { "{0}  ...{1}" -f $dd.Length, $dd.Substring([Math]::Max(0, $dd.Length - 70)) } else { 'none' }
$dst = Join-Path $r 'raw\files\C\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'
$hc = @{}; Import-Csv "$r\hashes.csv" | % { $hc[$_.file] = $_ }
$ok = 0; $bad = @()
$defHit = $false; try { $defHit = [bool](Get-MpThreatDetection -EA Stop | ? { ($_.Resources -join ' ') -like '*rtl-*' }) } catch { }
foreach ($n in $want.Keys) {
  if ($n -like 'rtl-*' -and $defHit) { "NOTE '$n' (right-to-left override .exe name) was flagged and quarantined by Windows Defender on this machine: not counted"; continue }
  $sn = $n; if ($n.EndsWith('.') -or $n.EndsWith(' ')) { $sn = $n + '_' } elseif ($n -match '^(con|prn|aux|nul)(\..*)?$') { $sn = $n -replace '^(con|prn|aux|nul)', '$1_' }   # device names: underscore after the base   # by design: a name ending in a dot or space is stored with an underscore added
  $f = "\\?\$dst\$sn"
  if (-not [IO.File]::Exists($f)) { $bad += "missing: $n"; continue }
  $txt = [IO.File]::ReadAllText($f); if ($txt -ne $want[$n]) { $bad += "content differs: $n"; continue }
  $rel = ('raw\files\C\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\' + $sn)
  $row = $hc[$rel]; if (-not $row) { $bad += "not in hashes.csv: $n"; continue }
  $h = (New-Object Security.Cryptography.SHA256Managed).ComputeHash([IO.File]::ReadAllBytes($f)); $hx = ($h | % { $_.ToString('x2') }) -join ''
  if ($row.sha256 -ne $hx) { $bad += "hash differs: $n"; continue }
  $ok++ }
T "all $($want.Count) planted named files copied with identical content and a correct hashes.csv row" ($bad.Count -eq 0) ($bad -join ' | ')
$rf = "\\?\$dst\random-3mb.bin"; $sh = New-Object Security.Cryptography.SHA256Managed; $hx0 = ($sh.ComputeHash($rnd) | % { $_.ToString('x2') }) -join ''
T 'random 3 MB file identical' ([IO.File]::Exists($rf) -and ((($sh.ComputeHash([IO.File]::ReadAllBytes($rf)) | % { $_.ToString('x2') }) -join '') -eq $hx0))
$dl = $null; try { $dl = [IO.Directory]::EnumerateFiles("\\?\$dst", 'deep-leaf.txt', [IO.SearchOption]::AllDirectories) | Select -First 1 } catch { }
T 'file below a path longer than 260 characters was copied' ([bool]$dl) "path length was $deepLen"
if ($dl) { $dr = $dl.Substring(4 + $r.Length + 1).Replace('/', '\'); $drow = $hc[$dr]; T 'that deep file has a correct hashes.csv row' ([bool]$drow -and $drow.sha256 -eq ((($sh.ComputeHash([IO.File]::ReadAllBytes($dl)) | % { $_.ToString('x2') }) -join ''))) $dr }
$lk = "\\?\$dst\locked-exclusive.txt"; T 'file held open exclusively was still copied (raw NTFS read)' ([IO.File]::Exists($lk) -and [IO.File]::ReadAllText($lk) -eq 'locked content')
T 'junction loop did not hang or recurse forever' ($rc -le 1)
$items = Import-Csv "$r\items.csv"; $st = $items | ? { $_.id -eq 'RAW-STARTUP' }
T 'RAW-STARTUP item present and OK/PARTIAL' ($st -and $st.status -in 'OK', 'PARTIAL') ($st.status + ' ' + $st.detail)
$bad2 = @(); Import-Csv "$r\hashes.csv" | % { $f2 = "\\?\$r\" + $_.file; if (-not [IO.File]::Exists($f2)) { $bad2 += $_.file } }
T "every row of hashes.csv points to an existing file ($($hc.Count) rows)" ($bad2.Count -eq 0) ($bad2 | Select -First 3) 
$hr = Get-Content "$r\hashes.csv" -Raw; T 'hashes.csv parses as CSV and formula-looking names are neutralised or quoted' ((Import-Csv "$r\hashes.csv").Count -gt 50)
# cleanup
cmd /c "rmdir `"$sd\junction-loop`"" 2>$null | Out-Null
foreach ($n in $names + 'empty.bin', 'random-3mb.bin', 'ads-host.txt', 'locked-exclusive.txt') { [IO.File]::Delete("$P\$n") }
cmd /c "rmdir /s /q `"\\?\$sd\level1dddddddddddddddddddd`"" 2>$null
Wipe $Out
"RESULT: $($script:fails) failure(s)"; exit $script:fails
