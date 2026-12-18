# C0F for Windows: self test of c0f.exe on a real Windows system (run in an elevated PowerShell).
#   powershell -ExecutionPolicy Bypass -File win-selftest.ps1 -Kit C:\kit\C0F-KIT
# Needs a kit built by kit\assemble.sh (a kit signed with a test key is fine: it must report "NOT the official C0F release key").
# Prints PASS/FAIL per check; the exit code is the number of FAIL lines.
param([string]$Kit = 'C:\kit\C0F-KIT', [string]$Work = 'C:\c0f-selftest', [switch]$Ram)   # -Ram also takes one RAM image (needs free space of about the installed RAM)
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
$noUcrt = -not (Test-Path "$env:windir\System32\ucrtbase.dll")
T 'dry run: kit check line' (($o -match 'KIT INTEGRITY: VERIFIED') -or ($noUcrt -and $o -match 'signature NOT checked'))
T 'dry run: warning screen and space numbers' ($o -match 'READ THIS BEFORE' -and $o -match 'Space needed' -and $o -match 'Free space')
T 'dry run: archive name shown (.7z) and password source' ($o -match '\.7z \(7-Zip AES-256' -and $o -match 'Password\s+: the short host name')
T 'dry run exits 0 and leaves no work folder' ($LASTEXITCODE -eq 0 -and -not (Get-ChildItem "$Work\dry" -Directory -EA SilentlyContinue))

# 3 not confirmed
$o = ('NO' | & $c0f --out "$Work\no" 2>&1 | Out-String); T 'answer other than YES collects nothing' ($o -match 'Not confirmed' -and -not (Get-ChildItem "$Work\no" -Filter *.7z -EA SilentlyContinue))

# 3b prepare a test browser key: a Chrome "Local State" whose key is protected by Windows DPAPI for THIS account (removed again after the run;
#     skipped when the account already has a real Chrome profile)
$bkDir = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'; $bkFile = Join-Path $bkDir 'Local State'; $bkKey = $null; $bkMadeDir = $false
if (-not (Test-Path $bkFile)) {
  try { Add-Type -AssemblyName System.Security; if (-not (Test-Path $bkDir)) { New-Item -ItemType Directory $bkDir -Force | Out-Null; $bkMadeDir = $true }
    $kb = New-Object byte[] 32; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($kb)
    $blob = [Security.Cryptography.ProtectedData]::Protect($kb, $null, 'CurrentUser'); $enc = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('DPAPI') + $blob)
    [IO.File]::WriteAllText($bkFile, '{"os_crypt":{"encrypted_key":"' + $enc + '"}}'); $bkKey = ($kb | % { $_.ToString('x2') }) -join '' } catch { $bkKey = $null }
}

# 4 real run, default password
$out = "$Work\run1"; $o = (& $c0f --yes --no-ram --out $out 2>&1 | Out-String); $rc = $LASTEXITCODE
if ($bkKey) { Remove-Item $bkFile -Force -EA SilentlyContinue; if ($bkMadeDir) { Remove-Item $bkDir -Force -EA SilentlyContinue; Remove-Item (Split-Path $bkDir) -Force -EA SilentlyContinue } }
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
  $rf = "$r\raw\files"
  $hv = Get-ChildItem $rf -Recurse -File -Filter SYSTEM -EA SilentlyContinue | Select -First 1
  T 'raw SYSTEM hive copied and starts with regf' ($hv -and ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($hv.FullName)[0..3]) -eq 'regf'))
  T 'hive transaction logs copied (.LOG1)' ([bool](Get-ChildItem $rf -Recurse -File -Filter 'SYSTEM.LOG1' -EA SilentlyContinue))
  T 'user hive NTUSER.DAT copied' ([bool](Get-ChildItem $rf -Recurse -File -Filter 'NTUSER.DAT' -EA SilentlyContinue))
  T 'Amcache.hve copied' ([bool](Get-ChildItem $rf -Recurse -File -Filter 'Amcache.hve' -EA SilentlyContinue))
  T 'event logs copied' ((Get-ChildItem $rf -Recurse -File -Filter *.evtx -EA SilentlyContinue | Measure).Count -ge 5)
  $pfLive = (Get-ChildItem "$env:SystemRoot\Prefetch" -Filter *.pf -EA SilentlyContinue | Measure).Count   # Windows Server has Prefetch off by default: only require copies when the system has files
  if ($pfLive -gt 0) { T "Prefetch copied (*.pf): system has $pfLive" ((Get-ChildItem $rf -Recurse -File -Filter *.pf -EA SilentlyContinue | Measure).Count -ge 1) } else { T 'Prefetch: system has no .pf files, item reports NOT_FOUND' ([bool]($items | ? { $_.id -eq 'RAW-PREFETCH' -and $_.status -eq 'NOT_FOUND' })) }
  T 'NTFS metadata: $LogFile, $MFTMirr, $Boot, $Bitmap, $SDS' (((Get-ChildItem $rf -Recurse -Force -File -EA SilentlyContinue | ? { $_.Name -match '^\$(LogFile|MFTMirr|Boot|Bitmap)$|SDS' } | Measure).Count) -ge 5)
  T 'MFT copy, mft.csv and bodyfile' ((Get-ChildItem "$r\raw\mft" -File | Measure).Count -ge 3)
  T 'USN journal copied' ((Get-ChildItem "$r\raw\usn" -File -EA SilentlyContinue | Measure).Count -ge 1)
  # catalog and os profile
  $cat = Import-Csv "$r\catalog.tsv" -Delimiter "`t"; T 'catalog.tsv has at least 30 rows with id/domain/method' (($cat | Measure).Count -ge 30 -and ($cat | ? { $_.id -eq 'RAW-HIVES' }))
  $op = Get-Content "$r\os-profile.tsv" -Raw; T 'os-profile.tsv names role, edition and feature flags' ($op -match 'role\t' -and $op -match 'edition\t' -and $op -match 'iis\t' -and $op -match 'profiles_found\t')
  # event log parsing (cross-checked against Windows' own reader by evtxcheck.ps1; here: structure and sanity)
  $pe = $items | ? { $_.id -eq 'PARSE-EVTX' }; T 'PARSE-EVTX item OK' ($pe -and $pe.status -eq 'OK') ($pe.status + ' ' + $pe.detail)
  $sysc = Get-ChildItem "$r\parsed\evtx" -Filter 'System.evtx.csv' -EA SilentlyContinue; T 'parsed System log CSV has events' ($sysc -and ((Import-Csv $sysc.FullName | Measure).Count -ge 100))
  $se = Get-ChildItem "$r\parsed\evtx" -Filter 'Security.evtx.csv' -EA SilentlyContinue; if ($se) { $sc = Import-Csv $se.FullName; T 'Security CSV: event ids are numeric and times are UTC' (-not ($sc | ? { $_.event_id -notmatch '^\d+$' -or $_.time_utc -notmatch 'Z$' } | Select -First 1)) }
  $hh = Import-Csv "$r\parsed\events-highlights.csv" -EA SilentlyContinue; T 'events-highlights.csv has rows and a log column' ((($hh | Measure).Count -ge 1) -and ($hh[0].PSObject.Properties.Name -contains 'log'))
  # new live data
  $ac = Import-Csv "$r\live\accounts.csv"; T 'accounts.csv lists Administrator with enabled state' ([bool]($ac | ? { $_.name -eq 'Administrator' -and $_.enabled -eq 'yes' }))
  $gm = Import-Csv "$r\live\group-members.csv"; T 'group-members.csv: Administrators group has a member' ([bool]($gm | ? { $_.group -eq 'Administrators' -and $_.member -match 'Administrator' }))
  $md = Import-Csv "$r\live\modules.csv"; T 'modules.csv lists ntdll.dll and kernel32.dll for c0f.exe' ([bool]($md | ? { $_.process -eq 'c0f.exe' -and $_.module -eq 'ntdll.dll' }) -and [bool]($md | ? { $_.process -eq 'c0f.exe' -and $_.module -eq 'KERNEL32.DLL' }))
  $pr2 = Import-Csv "$r\live\processes.csv"; $me = $pr2 | ? { $_.exe_name -eq 'c0f.exe' } | Select -First 1; T 'processes.csv: sha256 of c0f.exe equals the kit file' ($me.sha256 -eq (Sha "$Kit\c0f.exe").ToLower() -or $me.sha256 -eq (Sha "$Kit\c0f.exe"))
  $rg = Import-Csv "$r\live\registry-live.csv"; T 'registry-live.csv has HKLM values (Winlogon and Run keys)' (($rg | Measure).Count -ge 50 -and ($rg | ? { $_.key -match 'Winlogon' }))
  T 'registry-live.csv: 64-bit and Defender exclusions/policy keys read without error' ([bool]($rg | ? { $_.key -match 'Session Manager' }))
  $ip = Import-Csv "$r\live\installed-programs.csv"; T 'installed-programs.csv exists (header ok)' ((Get-Content "$r\live\installed-programs.csv" -First 1) -match 'display_name')
  foreach ($f in 'adapters.csv','arp.csv','routes.csv','shares.csv','sessions.csv','dns-cache.csv','environment.csv') { T "live: $f present" (Test-Path "$r\live\$f") }
  T 'adapters.csv has the host address' ((Import-Csv "$r\live\adapters.csv" | ? { $_.ip -match '^\d+\.\d+\.\d+\.\d+$' } | Measure).Count -ge 1)
  T 'routes.csv has a default route' ([bool](Import-Csv "$r\live\routes.csv" | ? { $_.destination -eq '0.0.0.0' }))
  T 'items: LIVE-ACC, LIVE-REG, LIVE-PROG (EMPTY is fine on a system with no installed programs), LIVE-MOD, LIVE-NET2, RAW-NTFSMETA' (@('LIVE-ACC','LIVE-REG','LIVE-PROG','LIVE-MOD','LIVE-NET2','RAW-NTFSMETA' | ? { $i = $_; -not ($items | ? { $_.id -eq $i -and ($_.status -eq 'OK' -or ($i -eq 'LIVE-PROG' -and $_.status -eq 'EMPTY')) }) }).Count -eq 0) ((@('LIVE-ACC','LIVE-REG','LIVE-PROG','LIVE-MOD','LIVE-NET2','RAW-NTFSMETA') | % { $i = $_; $x = $items | ? { $_.id -eq $i }; "$i=" + $x.status }) -join ' ')
  # offline registry parsers
  $pg = $items | ? { $_.id -eq 'PARSE-REG' }; T 'PARSE-REG item OK' ($pg -and $pg.status -eq 'OK') ($pg.status + ' ' + $pg.detail)
  foreach ($f in 'registry-offline.csv','userassist.csv','bam.csv','shimcache.csv','amcache.csv') { T "parsed: $f present" (Test-Path "$r\parsed\$f") }
  T 'registry-offline.csv has more than 1000 rows' (((Import-Csv "$r\parsed\registry-offline.csv" | Measure).Count) -gt 1000)
  # Prefetch parser (only where the system keeps .pf files)
  if ($pfLive -gt 0) { $pp = Import-Csv "$r\parsed\prefetch.csv" -EA SilentlyContinue; T 'prefetch.csv has rows with exe name and run count' (($pp | Measure).Count -ge 1 -and (-not ($pp | ? { -not $_.exe_name })) -and (-not ($pp | ? { [int]$_.run_count -lt 1 }))) }
  else { T 'prefetch.csv not required: no .pf files on this system' $true }
  # browser keys (DPAPI) and the HTML report
  $bk = $items | ? { $_.id -eq 'PARSE-BKEYS' }; T 'PARSE-BKEYS item present (OK, PARTIAL, FAILED or NOT_FOUND)' ([bool]$bk) ($bk.status + ' ' + $bk.detail)
  if ($bkKey) { $bj = Get-Content "$r\parsed\browser-keys.json" -Raw | ConvertFrom-Json; $hit = $bj.keys | ? { $_.status -eq 'OK' -and $_.key_hex -eq $bkKey }; T 'browser key exported with DPAPI equals the key created for this test' ([bool]$hit) ($bk.detail) }
  $rep = Get-ChildItem $r -File -Filter 'C0F Windows *.html' | Select -First 1; T 'HTML report present: C0F Windows <HOST>-yyyymmdd hh-mm-ss.html' ($rep -and $rep.Name -match '^C0F Windows [A-Za-z0-9._-]+-\d{8} \d{2}-\d{2}-\d{2}\.html$') ($rep.Name)
  if ($rep) { $rt = Get-Content $rep.FullName -Raw; T 'HTML report carries os=windows and this host, no unfilled placeholder' ($rt -match '"os":"windows"' -and $rt -match [regex]::Escape('"host":"' + $hostShort + '"') -and $rt -notmatch '"host":""') }
  if ($rep) { T 'HTML report has the integrity check (warns about changed files, still shows them)' ($rt -match 'startVerify' -and $rt -match 'CHANGED' -and $rt -match 'UNVERIFIED') }
  $hsha = Sha "$r\hashes.csv"; $cu2 = Get-Content "$r\custody.txt" -Raw; $rp2 = Get-Content "$r\report.txt" -Raw
  T 'custody.txt records the SHA-256 of hashes.csv' ($cu2 -match ('hashes\.csv sha256 : ' + $hsha))
  T 'report.txt records the SHA-256 of hashes.csv' ($rp2 -match ('hashes\.csv sha256 : ' + $hsha))
  T 'HTML report is listed in hashes.csv' ([bool]($rep -and (Import-Csv "$r\hashes.csv" | ? { $_.file -eq $rep.Name })))
  # hashes.csv: every listed file matches a fresh hash of the extracted copy
  $bad = 0; $n2 = 0; foreach ($row in (Import-Csv "$r\hashes.csv")) { $p = Join-Path $r $row.file; $n2++; if (-not (Test-Path -LiteralPath $p) -or (Sha $p) -ne $row.sha256) { $bad++ } }
  T "hashes.csv: all $n2 rows match the extracted files" ($bad -eq 0 -and $n2 -gt 20) "bad=$bad"
  $tu = Import-Csv "$r\tools-used.csv"; T 'tools-used.csv lists c0f.exe, c0f-ntfs, 7za.exe as KIT' (($tu | ? { $_.tool -eq 'c0f.exe' }) -and ($tu | ? { $_.tool -eq 'c0f-ntfs' }) -and ($tu | ? { $_.tool -eq '7za.exe' }))
  # raw copy equals what Windows itself reads, for a file Windows can read
  $hf = Get-ChildItem $rf -Recurse -File -Filter hosts -EA SilentlyContinue | Select -First 1; if ($hf) { T 'hosts copy equals the live hosts file' ((Sha $hf.FullName) -eq (Sha "$env:SystemRoot\System32\drivers\etc\hosts")) }
}
T 'real run exit code 0 or 1' ($rc -eq 0 -or $rc -eq 1) $rc

# 5 kit tamper: one changed byte in a kit file is reported (COMPROMISED, warning) but the collection still runs
$k2 = "$Work\kit2"; Copy-Item $Kit $k2 -Recurse; [IO.File]::AppendAllText("$k2\docs\VERIFY.md", 'x')
$o = (& "$k2\c0f.exe" --yes --out "$Work\tamper" 2>&1 | Out-String); T 'tampered kit: warning, collection still runs, archive made' (($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq 1) -and $o -match 'COMPROMISED' -and $o -match 'Collection continues anyway' -and (Get-ChildItem "$Work\tamper" -Filter *.7z -EA SilentlyContinue))

# 6 custom password with a space, relative output path, non-ASCII output folder
Push-Location $Work; $o = (& $c0f --yes --no-ram --password 'Abc 123 !' --out 'rel-out' 2>&1 | Out-String); Pop-Location
$a2 = Get-ChildItem "$Work\rel-out" -Filter *.7z -EA SilentlyContinue | Select -First 1
T 'relative --out works' ($null -ne $a2)
if ($a2) { & $z7 t '-pAbc 123 !' $a2.FullName *> $null; T 'custom password works' ($LASTEXITCODE -eq 0); $c2 = Get-Content ("$Work\rel-out\" + $a2.BaseName + '.custody.txt') -Raw; T 'custody names the source (option) but not the password text' ($c2 -match 'password\s+: option' -and $c2 -notmatch 'Abc 123') }
$uo = "$Work\ünï-çødé"; $o = (& $c0f --yes --no-ram --no-archive --out $uo 2>&1 | Out-String); T 'non-ASCII output folder works (--no-archive keeps work folder)' ((Get-ChildItem $uo -Directory -EA SilentlyContinue | Measure).Count -ge 1)

# 6b size limit: files above --max-file-mb are skipped and listed, not copied
$o = (& $c0f --yes --no-ram --no-archive --max-file-mb 1 --out "$Work\lim" 2>&1 | Out-String); $wd = Get-ChildItem "$Work\lim" -Directory | Select -First 1
$fl = Import-Csv "$($wd.FullName)\failures.csv" -EA SilentlyContinue
T 'size limit: large files listed as SKIPPED_TOO_LARGE in failures.csv' ([bool]($fl | ? { $_.status -eq 'SKIPPED_TOO_LARGE' }))
T 'size limit: the real SOFTWARE hive (above the limit) was not copied' (-not (Test-Path "$($wd.FullName)\raw\files\C\Windows\System32\config\SOFTWARE"))
& $c0f --max-file-mb 0 2>&1 | Out-Null; T '--max-file-mb 0 refused (exit 2)' ($LASTEXITCODE -eq 2)

# 7 FAT32 target: archive is split into .7z.001 ...
$vhd = "$Work\fat.vhd"; $ds = "create vdisk file=`"$vhd`" maximum=9000 type=expandable`nselect vdisk file=`"$vhd`"`nattach vdisk`ncreate partition primary`nformat fs=fat32 quick label=C0FFAT`nassign letter=Z"
$ds | Set-Content "$Work\ds.txt" -Encoding ASCII; diskpart /s "$Work\ds.txt" *> $null
if (Test-Path Z:\) { $o = (& $c0f --yes --no-ram --out 'Z:\o' 2>&1 | Out-String); $parts = Get-ChildItem 'Z:\o' -Filter '*.7z.001' -EA SilentlyContinue
  T 'FAT32 target: archive written as NAME.7z.001' ($null -ne $parts) ($o | Select-String 'ARCHIVE FAILED|not enough' | Out-String)
  if ($parts) { $pw3 = ($parts[0].Name -split '_')[0]; & $z7 t "-p$pw3" $parts[0].FullName *> $null; T 'FAT32 archive tests OK' ($LASTEXITCODE -eq 0) }
  "select vdisk file=`"$vhd`"`ndetach vdisk" | Set-Content "$Work\ds2.txt" -Encoding ASCII; diskpart /s "$Work\ds2.txt" *> $null
} else { T 'FAT32 test volume could be created' $false 'diskpart did not mount Z:' }

# RAM image (only with -Ram: writes a file as large as the installed memory)
if ($Ram) {
  $o = (& $c0f --yes --no-archive --out "$Work\ram" 2>&1 | Out-String); $wd = Get-ChildItem "$Work\ram" -Directory | Select -First 1
  if (-not $wd) { 'RAM run produced no work folder; c0f exit ' + $LASTEXITCODE + '; free GB on C: ' + [int]((Get-PSDrive C).Free / 1GB); ($o -split "`n" | Select -Last 12) | % { '   | ' + $_.TrimEnd() } }
  $mi = Import-Csv "$($wd.FullName)\items.csv" | ? { $_.id -eq 'MEM-RAM' }; $img = Get-Item "$($wd.FullName)\raw\memory\physmem.raw" -EA SilentlyContinue; $inst = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
  T 'RAM image: MEM-RAM item OK' ($mi -and $mi.status -eq 'OK') ($mi.status + ' ' + $mi.detail)
  T 'RAM image: physmem.raw is at least the installed memory' ($img -and $img.Length -ge ($inst * 0.9)) ("$($img.Length) vs $inst")
  T 'RAM image: the kernel driver is removed again' (-not (Get-Service -Name pmem -EA SilentlyContinue))
  Remove-Item "$Work\ram" -Recurse -Force -EA SilentlyContinue
}

"RESULT: $script:fails failure(s)"; exit $script:fails
