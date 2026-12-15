# C0F for Windows: self test of c0f.exe on a real Windows system (run in an elevated PowerShell).
#   powershell -ExecutionPolicy Bypass -File win-selftest.ps1 -Kit C:\kit\C0F-KIT
# Needs a kit built by kit\assemble.sh (a kit signed with a test key is fine: it must report "NOT the official C0F release key").
# Prints PASS/FAIL per check; the exit code is the number of FAIL lines.
param([string]$Kit = 'C:\kit\C0F-KIT', [string]$Work = 'C:\c0f-selftest')
$ErrorActionPreference = 'Continue'; $script:fails = 0
function T($name, $ok, $info = '') { if ($ok) { "PASS $name" } else { "FAIL $name  $info"; $script:fails++ } }
function Sha($p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }
$c0f = Join-Path $Kit 'c0f.exe'; $z7 = Join-Path $Kit 'bin\x64\7za.exe'
$hostShort = ($env:COMPUTERNAME -split '\.')[0]
Remove-Item $Work -Recurse -Force -EA SilentlyContinue; New-Item -ItemType Directory $Work | Out-Null

# 1 help, bad option
$o = (& $c0f --help 2>&1 | Out-String); T 'help text' ($o -match 'usage: c0f.exe' -and $o -match '--password-prompt')
& $c0f --bogus 2>&1 | Out-Null; T 'unknown option exits 2' ($LASTEXITCODE -eq 2)
'NO' | & $c0f --password 'a\"b' --out "$Work\q" 2>&1 | Out-Null; T 'password with a double quote refused (exit 2)' ($LASTEXITCODE -eq 2)   # \" = a literal quote on the Windows command line

# 2 dry run: warning screen, space estimate, kit check, nothing collected
$o = (& $c0f --dry-run --out "$Work\dry" 2>&1 | Out-String)
T 'dry run: kit check line' ($o -match 'KIT INTEGRITY: VERIFIED')
T 'dry run: warning screen and space numbers' ($o -match 'READ THIS BEFORE' -and $o -match 'Space needed' -and $o -match 'Free space')
T 'dry run: archive name shown (.7z) and password source' ($o -match '\.7z \(7-Zip AES-256' -and $o -match 'Password\s+: the short host name')
T 'dry run exits 0 and leaves no work folder' ($LASTEXITCODE -eq 0 -and -not (Get-ChildItem "$Work\dry" -Directory -EA SilentlyContinue))

# 3 not confirmed
$o = ('NO' | & $c0f --out "$Work\no" 2>&1 | Out-String); T 'answer other than YES collects nothing' ($o -match 'Not confirmed' -and -not (Get-ChildItem "$Work\no" -Filter *.7z -EA SilentlyContinue))

# 4 real run, default password
$out = "$Work\run1"; $o = (& $c0f --yes --out $out 2>&1 | Out-String); $rc = $LASTEXITCODE
$arc = Get-ChildItem $out -Filter *.7z -EA SilentlyContinue | Select -First 1
T 'real run: archive created' ($null -ne $arc)
if ($arc) {
  $n = $arc.Name; $base = $arc.BaseName
  T 'archive name = <HOST>_<IP>_<DD-Mon-YYYY>_<HH-MM-SS>-<5 digits>_UTC<+hhmm>.7z' ($n -match '^[A-Za-z0-9.+_-]+_(\d+\.\d+\.\d+\.\d+|noip)_\d{2}-[A-Z][a-z]{2}-\d{4}_\d{2}-\d{2}-\d{2}-\d{5}_UTC[+-]\d{4}\.7z$') $n
  T 'archive name starts with the short host name' ($n.StartsWith($hostShort + '_', [StringComparison]::OrdinalIgnoreCase)) $n
  $pw = ($n -split '_')[0]
  & $z7 t "-p$pw" $arc.FullName *> $null; T 'default password = short host name (7za t)' ($LASTEXITCODE -eq 0)
  & $z7 t '-pWRONG-password' $arc.FullName *> $null; T 'wrong password refused' ($LASTEXITCODE -ne 0)
  & $z7 l '-pWRONG-password' $arc.FullName *> $null; T 'file names are encrypted (list without the password fails)' ($LASTEXITCODE -ne 0)
  $sf = Join-Path $out "$base.sha256"; T '.sha256 file present and matches the archive' ((Test-Path $sf) -and ((Get-Content $sf -First 1) -match ('^' + (Sha $arc.FullName) + '  ')))
  T 'report.txt and custody.txt next to the archive' ((Test-Path "$out\$base.report.txt") -and (Test-Path "$out\$base.custody.txt"))
  $cu = Get-Content "$out\$base.custody.txt" -Raw; T 'custody names password source and archive hash' ($cu -match 'short hostname' -and $cu -match (Sha $arc.FullName))
  T 'work folder removed after the archive test' (-not (Test-Path "$out\$base"))
  T 'console summary has archive, SHA-256 and password lines' ($o -match 'COLLECTION FINISHED' -and $o -match 'SHA-256' -and $o -match 'Archive password')
  # extract and check content
  $x = "$Work\x1"; & $z7 x -y "-p$pw" "-o$x" $arc.FullName *> $null; $r = Join-Path $x $base
  T 'archive extracts' (Test-Path $r)
  foreach ($f in 'items.csv','failures.csv','hashes.csv','tools-used.csv','report.txt','custody.txt','c0f-run.log') { T "inside: $f" (Test-Path "$r\$f") }
  $items = Import-Csv "$r\items.csv"; T 'items.csv: at least 12 items' ($items.Count -ge 12) $items.Count
  T 'items.csv: no FAILED / TIMEOUT item' (-not ($items | ? { $_.status -in 'FAILED','TIMEOUT' })) (($items | ? { $_.status -in 'FAILED','TIMEOUT' } | % { $_.id + ':' + $_.detail }) -join '; ')
  T 'live data present (processes, services, network, drives, system)' ((Test-Path "$r\live\processes.csv") -and (Test-Path "$r\live\services.csv") -and (Test-Path "$r\live\tcp.csv") -and (Test-Path "$r\live\drives.csv") -and (Test-Path "$r\live\system.csv"))
  $pr = Import-Csv "$r\live\processes.csv"; T 'processes.csv lists c0f.exe itself and System' (($pr | ? { $_.exe_name -eq 'c0f.exe' }) -and ($pr | ? { $_.exe_name -eq 'System' }))
  $sv = Import-Csv "$r\live\services.csv"; T 'services.csv has start types incl. disabled and running state' (($sv | ? { $_.start_type -eq 'disabled' }) -and ($sv | ? { $_.state -eq 'running' }))
  $hv = Get-ChildItem "$r\raw\hives" -Recurse -File -Filter SYSTEM -EA SilentlyContinue | Select -First 1
  T 'raw SYSTEM hive copied and starts with regf' ($hv -and ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($hv.FullName)[0..3]) -eq 'regf'))
  T 'hive transaction logs copied (.LOG1)' ([bool](Get-ChildItem "$r\raw\hives" -Recurse -File -Filter 'SYSTEM.LOG1' -EA SilentlyContinue))
  T 'event logs copied' ((Get-ChildItem "$r\raw\evtx" -Recurse -File -Filter *.evtx -EA SilentlyContinue | Measure).Count -ge 5)
  T 'MFT copy, mft.csv and bodyfile' ((Get-ChildItem "$r\raw\mft" -File | Measure).Count -ge 3)
  T 'USN journal copied' ((Get-ChildItem "$r\raw\usn" -File -EA SilentlyContinue | Measure).Count -ge 1)
  # hashes.csv: every listed file matches a fresh hash of the extracted copy
  $bad = 0; $n2 = 0; foreach ($row in (Import-Csv "$r\hashes.csv")) { $p = Join-Path $r $row.file; $n2++; if (-not (Test-Path -LiteralPath $p) -or (Sha $p) -ne $row.sha256) { $bad++ } }
  T "hashes.csv: all $n2 rows match the extracted files" ($bad -eq 0 -and $n2 -gt 20) "bad=$bad"
  $tu = Import-Csv "$r\tools-used.csv"; T 'tools-used.csv lists c0f.exe, c0f-ntfs, 7za.exe as KIT' (($tu | ? { $_.tool -eq 'c0f.exe' }) -and ($tu | ? { $_.tool -eq 'c0f-ntfs' }) -and ($tu | ? { $_.tool -eq '7za.exe' }))
  # raw copy equals what Windows itself reads, for a file Windows can read
  $hf = Get-ChildItem "$r\raw\hosts" -Recurse -File -EA SilentlyContinue | Select -First 1; if ($hf) { T 'hosts copy equals the live hosts file' ((Sha $hf.FullName) -eq (Sha "$env:SystemRoot\System32\drivers\etc\hosts")) }
}
T 'real run exit code 0 or 1' ($rc -eq 0 -or $rc -eq 1) $rc

# 5 kit tamper: one changed byte in a kit file must stop the run before anything is collected
$k2 = "$Work\kit2"; Copy-Item $Kit $k2 -Recurse; [IO.File]::AppendAllText("$k2\docs\VERIFY.md", 'x')
$o = (& "$k2\c0f.exe" --yes --out "$Work\tamper" 2>&1 | Out-String); T 'tampered kit: refused with exit 4, no archive' ($LASTEXITCODE -eq 4 -and $o -match 'COMPROMISED' -and -not (Get-ChildItem "$Work\tamper" -Filter *.7z -EA SilentlyContinue))

# 6 custom password with a space, relative output path, non-ASCII output folder
Push-Location $Work; $o = (& $c0f --yes --password 'Abc 123 !' --out 'rel-out' 2>&1 | Out-String); Pop-Location
$a2 = Get-ChildItem "$Work\rel-out" -Filter *.7z -EA SilentlyContinue | Select -First 1
T 'relative --out works' ($null -ne $a2)
if ($a2) { & $z7 t '-pAbc 123 !' $a2.FullName *> $null; T 'custom password works' ($LASTEXITCODE -eq 0); $c2 = Get-Content ("$Work\rel-out\" + $a2.BaseName + '.custody.txt') -Raw; T 'custody names the source (option) but not the password text' ($c2 -match 'password\s+: option' -and $c2 -notmatch 'Abc 123') }
$uo = "$Work\ünï-çødé"; $o = (& $c0f --yes --no-archive --out $uo 2>&1 | Out-String); T 'non-ASCII output folder works (--no-archive keeps work folder)' ((Get-ChildItem $uo -Directory -EA SilentlyContinue | Measure).Count -ge 1)

# 7 FAT32 target: archive is split into .7z.001 ...
$vhd = "$Work\fat.vhd"; $ds = "create vdisk file=`"$vhd`" maximum=3500 type=expandable`nselect vdisk file=`"$vhd`"`nattach vdisk`ncreate partition primary`nformat fs=fat32 quick label=C0FFAT`nassign letter=Z"
$ds | Set-Content "$Work\ds.txt" -Encoding ASCII; diskpart /s "$Work\ds.txt" *> $null
if (Test-Path Z:\) { $o = (& $c0f --yes --out 'Z:\o' 2>&1 | Out-String); $parts = Get-ChildItem 'Z:\o' -Filter '*.7z.001' -EA SilentlyContinue
  T 'FAT32 target: archive written as NAME.7z.001' ($null -ne $parts) ($o | Select-String 'ARCHIVE FAILED|not enough' | Out-String)
  if ($parts) { $pw3 = ($parts[0].Name -split '_')[0]; & $z7 t "-p$pw3" $parts[0].FullName *> $null; T 'FAT32 archive tests OK' ($LASTEXITCODE -eq 0) }
  "select vdisk file=`"$vhd`"`ndetach vdisk" | Set-Content "$Work\ds2.txt" -Encoding ASCII; diskpart /s "$Work\ds2.txt" *> $null
} else { T 'FAT32 test volume could be created' $false 'diskpart did not mount Z:' }

"RESULT: $script:fails failure(s)"; exit $script:fails
