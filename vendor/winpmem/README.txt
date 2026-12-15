WinPmem (mini build, v4.0.rc1) by Velocidex Innovations - used by c0f.exe for the RAM image.
Source: https://github.com/Velocidex/WinPmem (Apache License 2.0, text in LICENSE-WinPmem.txt).
Files are the unmodified release assets of tag v4.0.rc1:
  winpmem-x86_64.exe  = winpmem_mini_x64_rc2.exe
  winpmem-i686.exe    = winpmem_mini_x86.exe
Checked before use: Authenticode signature present (Velocidex Innovations, Sectigo code signing, timestamped), imports only ADVAPI32,
KERNEL32 and HAL (no network code), SHA-256 values in SHA256SUMS. The program loads its signed kernel driver for the
duration of the dump and removes it again.
