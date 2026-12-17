@echo off
setlocal
rem Corpus-0mnia Forensics (C0F) - one-step start.
rem Double-click this file (or run it from a prompt). It asks for Administrator rights by itself, then asks three
rem questions (case ID, incident name, collector name): press Enter at each one to accept the default.
rem The result is one encrypted archive in a folder next to this kit (use C0F.cmd --out E:\case for another disk).
net session >nul 2>&1
if errorlevel 1 (
  if "%~1"=="" (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
  ) else (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0' -ArgumentList '%*'"
  )
  exit /b
)
cd /d "%~dp0"
c0f.exe %*
set RC=%errorlevel%
echo.
echo C0F finished (exit code %RC%). Press any key to close this window.
pause >nul
exit /b %RC%
