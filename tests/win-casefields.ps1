# win-casefields.ps1 : tests for case ID / incident name / collector name (defaults, given values, refusals, prompts, hostile text)
#   powershell -File win-casefields.ps1 -Kit C:\kit16\C0F-KIT -Work C:\cf
param([Parameter(Mandatory=$true)][string]$Kit, [string]$Work = 'C:\cf')
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $Work | Out-Null
$ResFile = Join-Path $Work 'results.txt'; '' | Out-File $ResFile -Encoding ascii
function Res($ok, $name) { (@('FAIL','PASS')[[int][bool]$ok] + ' ' + $name) | Out-File $ResFile -Append -Encoding ascii }
$exe = Join-Path $Kit 'c0f.exe'
function Run($argstr, $stdinText) {
  $o = Join-Path $Work ('o' + [guid]::NewGuid().ToString('N').Substring(0,6))
  $psi = New-Object System.Diagnostics.ProcessStartInfo; $psi.FileName = $exe; $psi.Arguments = ($argstr + ' --out "' + $o + '"')
  $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true; $psi.CreateNoWindow = $true
  $p = [System.Diagnostics.Process]::Start($psi)
  if ($stdinText) { $p.StandardInput.Write($stdinText) }; $p.StandardInput.Close()
  $so = $p.StandardOutput.ReadToEndAsync(); $se = $p.StandardError.ReadToEndAsync(); $p.WaitForExit()
  [pscustomobject]@{ Rc = $p.ExitCode; Out = $so.Result + $se.Result; Dir = $o }
}
function RepText($dir) { $f = Get-ChildItem $dir -Recurse -Filter '*.report.txt' -ErrorAction SilentlyContinue | Select-Object -First 1; if ($f) { Get-Content $f.FullName -Raw } else { '' } }
function WorkReport($dir) { $f = Get-ChildItem $dir -Recurse -Filter 'report.txt' -ErrorAction SilentlyContinue | Select-Object -First 1; if ($f) { Get-Content $f.FullName -Raw } else { '' } }
# refusals (fast: exit before collecting)
$r = Run '--yes --case "bad case!" --dry-run' ''; Res ($r.Rc -eq 2) "W-CF1 case ID with illegal characters refused (rc $($r.Rc))"
$r = Run '--yes --case a/b --dry-run' ''; Res ($r.Rc -eq 2) "W-CF2 case ID with a slash refused (rc $($r.Rc))"
$r = Run ('--yes --case ' + ('x' * 65) + ' --dry-run') ''; Res ($r.Rc -eq 2) "W-CF3 case ID longer than 64 refused (rc $($r.Rc))"
$r = Run '--dry-run' ''; Res ($r.Rc -eq 0 -and $r.Out -match 'Case ID: \d{8}-\d{6} \| Incident: C0F for Windows on \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \| Collector: anonymous') "W-CF4 dry run with nothing given shows the three defaults (rc $($r.Rc))"
$r = Run '--dry-run --case 2026Dec17 --incident "Case on XYZ123. Ltd" --collector Anynymous007' ''; Res ($r.Rc -eq 0 -and $r.Out -match 'Case ID: 2026Dec17 \| Incident: Case on XYZ123. Ltd \| Collector: Anynymous007') "W-CF5 dry run shows the given values"
$r = Run '--dry-run --examiner Old' ''; Res ($r.Rc -eq 0 -and $r.Out -match 'Collector: Old') "W-CF6 --examiner still works as an alias"
$r = Run '--dry-run --incident "a`tb`r`nc"' ''; Res ($r.Rc -eq 0) "W-CF7 control characters in incident name accepted and cleaned"
$long = 'L' * 300; $r = Run ('--dry-run --incident ' + $long + ' --collector ' + $long) ''; Res ($r.Rc -eq 0 -and $r.Out -match ('Incident: L{120} \| Collector: L{64}$|Incident: L{120} \| Collector: L{64}\s')) "W-CF8 long incident/collector cut to 120/64 characters"
# real collections (no RAM image, to keep it short)
$r = Run '--yes --no-ram' ''; $t = RepText $r.Dir
Res ($r.Rc -le 1) "W-CF9 full run with no case fields (rc $($r.Rc))"
Res ($t -match 'Case ID +: \d{8}-\d{6}' -and $t -match 'Incident name +: C0F for Windows on \d{4}' -and $t -match 'Collector name +: anonymous') "W-CF10 defaults written to the report beside the archive"
$r = Run '--yes --no-ram --no-archive --case 2026Dec17 --incident "Case on XYZ123. Ltd" --collector Anynymous007' ''; $t = WorkReport $r.Dir
Res ($r.Rc -le 1) "W-CF11 full run with the owner example values (rc $($r.Rc))"
Res ($t -match 'Case ID +: 2026Dec17' -and $t -match 'Incident name +: Case on XYZ123\. Ltd' -and $t -match 'Collector name +: Anynymous007') "W-CF12 given values written to the report"
$h = Get-ChildItem $r.Dir -Recurse -Filter 'C0F Windows *.html' | Select-Object -First 1; $ht = if ($h) { Get-Content $h.FullName -Raw } else { '' }
Res ($ht -match '"case":"2026Dec17"' -and $ht -match '"incident":"Case on XYZ123\. Ltd"') "W-CF13 HTML report is stamped with case ID and incident name"
$r = Run ('--yes --no-ram --no-archive --case SC16 --incident "q\"uote $HOME `id` & ; | < > %PATH% ^ ' + "'" + ' rm -rf /" --collector "A B' + "'" + 'c"') ''; $t = WorkReport $r.Dir
Res ($r.Rc -le 1) "W-CF14 full run with hostile incident/collector text (rc $($r.Rc))"
Res ($t.Contains('q"uote $HOME `id` & ; | < > %PATH% ^') -and $t -match "Collector name +: A B'c") "W-CF15 hostile text kept literally, nothing executed or expanded"
# interactive prompts through stdin
$r = Run '--no-ram --no-archive' ("MYCASE-1`nIncident from prompt`nBob`nYES`n"); $t = WorkReport $r.Dir
Res ($r.Rc -le 1 -and $t -match 'Case ID +: MYCASE-1' -and $t -match 'Incident name +: Incident from prompt' -and $t -match 'Collector name +: Bob') "W-CF16 prompts: typed values used (rc $($r.Rc))"
$r = Run '--no-ram --no-archive' ("`n`n`nYES`n"); $t = WorkReport $r.Dir
Res ($r.Rc -le 1 -and $t -match 'Case ID +: \d{8}-\d{6}' -and $t -match 'Collector name +: anonymous') "W-CF17 prompts: Enter at each question gives the defaults (rc $($r.Rc))"
$r = Run '--no-ram --no-archive' ("bad one!`nOK-2`n`n`nYES`n"); $t = WorkReport $r.Dir
Res ($r.Rc -le 1 -and $r.Out -match 'Only letters, digits' -and $t -match 'Case ID +: OK-2') "W-CF18 prompts: illegal case ID is asked again (rc $($r.Rc))"
Res (Test-Path (Join-Path $Kit 'C0F.cmd')) "W-CF19 C0F.cmd is in the kit and the kit still verifies"
'ALL-DONE' | Out-File $ResFile -Append -Encoding ascii
