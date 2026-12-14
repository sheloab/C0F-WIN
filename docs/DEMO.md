# C0F for Windows: demo run

A real run of `c0f-ntfs` 0.2.3 on a Windows Server 2022 volume, started from an Administrator PowerShell in `C:\c0f`, output to `C:\demo-out`.
Every line below is the program's real output. The animation [demo.svg](demo.svg) replays the same commands and output.

## 1. Volume facts

```
PS C:\c0f> .\c0f-ntfs-x86_64.exe info C:
tool=c0f-ntfs version=0.2.3 sha256=fe329bef8587a51a87ea980006090fcaf0371f002e25ea4b24a237fb8aa4f155 md5=0c31a641471618fbc6df28b486eeb6b9 exe=C:\c0f\c0f-ntfs-x86_64.exe
bytes_per_sector=512
cluster_size=4096
mft_record_size=1024
mft_lcn=786432
mft_size=101187584
mft_records=98816
mft_runs=1
mft_incomplete=0
upcase_loaded=1
volume_serial=26362C83362C55D9
exit 0
```

## 2. Copy a locked registry hive (Windows cannot copy SYSTEM while it runs)

```
PS C:\c0f> .\c0f-ntfs-x86_64.exe copy C: \Windows\System32\config\SYSTEM C:\demo-out\SYSTEM
tool=c0f-ntfs version=0.2.3 sha256=fe329bef8587a51a87ea980006090fcaf0371f002e25ea4b24a237fb8aa4f155 md5=0c31a641471618fbc6df28b486eeb6b9 exe=C:\c0f\c0f-ntfs-x86_64.exe
C:\Windows\System32\config\SYSTEM -> C:\demo-out\SYSTEM
size=13893632 skipped_sparse=0
sha256=3d68ab6b5e4f0e7c950fc39146d4c4475cd2b0b174293cafe96061f280b26f6a
md5=b2e77cb3dbdfe5b09073ff76c26cc3f8
exit 0
```

## 3. Same method on a normal file, compared with the hash Windows computes

```
PS C:\c0f> .\c0f-ntfs-x86_64.exe copy C: \Windows\System32\cmd.exe C:\demo-out\cmd.exe
C:\Windows\System32\cmd.exe -> C:\demo-out\cmd.exe
size=331776 skipped_sparse=0
sha256=eb71ea69dd19f728ab9240565e8c7efb59821e19e3788e289301e1e74940c208
md5=e7a6b1f51efb405287a8048cfa4690f4
exit 0
Windows says: eb71ea69dd19f728ab9240565e8c7efb59821e19e3788e289301e1e74940c208
```

## 4. Copy a list of files with one log; a missing file is logged, not fatal

```
PS C:\c0f> .\c0f-ntfs-x86_64.exe list C: C:\demo-out\list.txt C:\demo-out\files C:\demo-out\log.csv
copied=3 failed=0 not_found=1
exit 0
path                                      status    bytes   
----                                      ------    -----   
(tool) c0f-ntfs 0.2.3                     TOOL      91136   
\Windows\System32\config\SOFTWARE         OK        72351744
\Windows\System32\winevt\Logs\System.evtx OK        1118208 
\Windows\System32\cmd.exe                 OK        331776  
\Users\Public\missing-file.txt            NOT_FOUND 0       
```

## 5. Copy $MFT and parse it (mft.csv and bodyfile come from the copy)

```
PS C:\c0f> .\c0f-ntfs-x86_64.exe mft C: C:\demo-out\mft
$MFT -> C:\demo-out\mft\C_$MFT
size=101187584
sha256=7f395f84f4c2329bc42b1cbc9fdae0860bb27c54466b2b41e369f4febc6eb8c5
md5=08bc0940c5428cb0349e7d73e1abf418
mft_rows=125566 si_created_before_fn_created=91662 extension_linked_bases=2870 unreadable=0 corrupt=0
exit 0
```

## 6. Every hard-link name has its own row (extra_link_name = 1); 5 of the 24 columns of that mft.csv row are shown

```
PS C:\c0f> Select-String -SimpleMatch "\Windows\System32\notepad.exe" C:\demo-out\mft\C_mft.csv
record  path                                  size    hardlink_count  extra_link_name
23515   C:\Windows\System32\notepad.exe       225280  3               1
```

## 7. Copy the USN journal

```
PS C:\c0f> .\c0f-ntfs-x86_64.exe usn C: C:\demo-out\usn.bin
C:\$Extend\$UsnJrnl:$J -> C:\demo-out\usn.bin
size=4923344 skipped_sparse=0
sha256=03b5d75b35b6ce119c098b4c6b6cbfe69c0113dd396afed910b6c636ae80e59a
md5=79abd51f20449d7f1aa5d6b4818cfc0e
exit 0
```

Result: the SYSTEM hive starts with `regf`; the `cmd.exe` copy has the same SHA-256 as the one Windows computes; the volume was only read.
