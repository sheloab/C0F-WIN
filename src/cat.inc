/* cat.inc - the collection catalog (data table) and the raw-file collection driven by it.
 * Included by c0f.c. One table says WHAT is collected; new artifacts are new rows, not new code.
 * All raw files are copied by ONE c0f-ntfs "list" call (each call has a start-up cost), then the log
 * is split back per category so every category gets its own result in items.csv. */

/* every live file-system path in this file goes through u2wp: folders deeper than the 260-character MAX_PATH limit are listed too
   (the raw reader itself has no such limit) */
#define u2w u2wp

enum { K_FILE, K_BLIND, K_DIR, K_DIRR, K_HIVE, K_UFILE, K_UDIR, K_UDIRR, K_UHIVE, K_UPROF, K_SQL };
typedef struct { const char *id, *what, *domain; int kind; const char *rel; const wchar_t *pat; const char *names; } cat_t;

#define UP "AppData\\Roaming\\Microsoft\\Windows\\"
#define UL "AppData\\Local\\"
static const char CHROMIUM_NAMES[] = "History|Cookies|Network\\Cookies|Web Data|Login Data|Login Data For Account|Bookmarks|Favicons|Shortcuts|Top Sites|Preferences|Secure Preferences|Visited Links|Network Action Predictor";
static const char FIREFOX_NAMES[]  = "places.sqlite|cookies.sqlite|formhistory.sqlite|logins.json|key4.db|extensions.json|downloads.json|favicons.sqlite|permissions.sqlite|addons.json|prefs.js";

static const cat_t CAT[] = {
  /* W07 registry */
  { "RAW-HIVES", "registry hives with transaction logs (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, COMPONENTS, DRIVERS, BBI, ELAM, Amcache, service accounts)", "W07", K_HIVE, "\\Windows\\System32\\config\\SYSTEM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SOFTWARE", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SAM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SECURITY", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\DEFAULT", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\COMPONENTS", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\DRIVERS", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\BBI", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\ELAM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\appcompat\\Programs\\Amcache.hve", 0, 0 },
  { "RAW-REGBACK", "registry backup (RegBack) and old copies", "W07", K_DIR, "\\Windows\\System32\\config\\RegBack", L"*", 0 },
  { "RAW-USERHIVES", "user and service-account registry hives (NTUSER.DAT, UsrClass.dat) with logs", "W07", K_UHIVE, "NTUSER.DAT", 0, 0 },
  { "RAW-USERHIVES", 0, "W07", K_UHIVE, UL "Microsoft\\Windows\\UsrClass.dat", 0, 0 },
  /* W08 event logs */
  { "RAW-EVTX", "event logs (*.evtx, and *.evt on Windows 2003)", "W08", K_DIR, "\\Windows\\System32\\winevt\\Logs", L"*.evtx", 0 },
  { "RAW-EVTX", 0, "W08", K_DIR, "\\Windows\\System32\\config", L"*.evt", 0 },
  { "RAW-EVTX", 0, "W08", K_FILE, "\\ProgramData\\Microsoft\\Diagnosis\\EventTranscript\\EventTranscript.db", 0, 0 },
  /* W09 NTFS metadata (the $MFT and the USN journal have their own steps) */
  { "RAW-NTFSMETA", "NTFS metadata files ($LogFile, $MFTMirr, $Boot, $Bitmap, $Secure:$SDS)", "W09", K_BLIND, "\\$LogFile", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$MFTMirr", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Boot", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Bitmap", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Secure|$SDS", 0, 0 },
  /* W10 execution evidence */
  { "RAW-PREFETCH", "Prefetch files (*.pf)", "W10", K_DIR, "\\Windows\\Prefetch", L"*.pf", 0 },
  { "RAW-SRUM", "SRUM database", "W10", K_FILE, "\\Windows\\System32\\sru\\SRUDB.dat", 0, 0 },
  { "RAW-SRUM", 0, "W10", K_FILE, "\\Windows\\System32\\sru\\SRU.log", 0, 0 },
  { "RAW-EXEC", "Amcache helpers, RecentFileCache, PCA program compatibility records, Timeline", "W10", K_DIRR, "\\Windows\\appcompat\\Programs", L"*", 0 },
  { "RAW-EXEC", 0, "W10", K_DIRR, "\\Windows\\appcompat\\pca", L"*", 0 },
  { "RAW-EXEC", 0, "W10", K_UDIRR, UL "ConnectedDevicesPlatform", L"*.db", 0 },
  { "RAW-LNK", "recent files: LNK, Jump Lists (Automatic/Custom Destinations), Office recent", "W10", K_UDIRR, UP "Recent", L"*", 0 },
  { "RAW-LNK", 0, "W10", K_UDIRR, "AppData\\Roaming\\Microsoft\\Office\\Recent", L"*", 0 },
  { "RAW-THUMB", "thumbnail caches (thumbcache_*.db)", "W10", K_UDIR, UL "Microsoft\\Windows\\Explorer", L"*.db", 0 },
  { "RAW-SEARCH", "Windows Search database", "W10", K_DIRR, "\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows", L"*", 0 },
  /* W06 persistence / W13 PowerShell */
  { "RAW-TASKS", "scheduled tasks (task XML files)", "W06", K_DIRR, "\\Windows\\System32\\Tasks", L"*", 0 },
  { "RAW-TASKS", 0, "W06", K_FILE, "\\Windows\\Tasks\\SchedLgU.txt", 0, 0 },
  { "RAW-WMI", "WMI repository (permanent event subscriptions live here)", "W06", K_DIRR, "\\Windows\\System32\\wbem\\Repository", L"*", 0 },
  { "RAW-STARTUP", "Startup folders (all users and each user)", "W06", K_DIRR, "\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", L"*", 0 },
  { "RAW-STARTUP", 0, "W06", K_UDIRR, UP "Start Menu\\Programs\\Startup", L"*", 0 },
  { "RAW-GPO", "Group Policy files", "W06", K_DIRR, "\\Windows\\System32\\GroupPolicy", L"*", 0 },
  { "RAW-PSHIST", "PowerShell history (PSReadLine) and profiles", "W13", K_UDIRR, UP "PowerShell\\PSReadLine", L"*", 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\WindowsPowerShell\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\PowerShell\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_FILE, "\\Windows\\System32\\WindowsPowerShell\\v1.0\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_FILE, "\\Windows\\System32\\WindowsPowerShell\\v1.0\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  /* W04 network, W15 USB, W16 remote */
  { "RAW-ETC", "drivers\\etc (hosts, services, networks, protocol, lmhosts)", "W04", K_DIR, "\\Windows\\System32\\drivers\\etc", L"*", 0 },
  { "RAW-WLAN", "Wi-Fi profiles", "W04", K_DIRR, "\\ProgramData\\Microsoft\\Wlansvc\\Profiles", L"*", 0 },
  { "RAW-USB", "device installation logs (setupapi)", "W15", K_FILE, "\\Windows\\INF\\setupapi.dev.log", 0, 0 },
  { "RAW-USB", 0, "W15", K_FILE, "\\Windows\\INF\\setupapi.app.log", 0, 0 },
  { "RAW-USB", 0, "W15", K_FILE, "\\Windows\\INF\\setupapi.setup.log", 0, 0 },
  { "RAW-USB", 0, "W15", K_FILE, "\\Windows\\setupapi.log", 0, 0 },
  { "RAW-RDP", "RDP client cache and saved connections", "W16", K_UDIRR, UL "Microsoft\\Terminal Server Client\\Cache", L"*", 0 },
  { "RAW-RDP", 0, "W16", K_UFILE, "Documents\\Default.rdp", 0, 0 },
  /* W11 browsers (every profile of every user) */
  { "RAW-BROWSER", "browser data: Chrome, Edge, Brave, Vivaldi, Opera, Firefox, Internet Explorer WebCache", "W11", K_UPROF, UL "Google\\Chrome\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, UL "Google\\Chrome\\User Data\\Local State", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UPROF, UL "Microsoft\\Edge\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, UL "Microsoft\\Edge\\User Data\\Local State", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UPROF, UL "BraveSoftware\\Brave-Browser\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, UL "BraveSoftware\\Brave-Browser\\User Data\\Local State", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UPROF, UL "Vivaldi\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, UL "Vivaldi\\User Data\\Local State", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Roaming\\Opera Software\\Opera Stable", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Roaming\\Mozilla\\Firefox\\Profiles", 0, FIREFOX_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, "AppData\\Roaming\\Mozilla\\Firefox\\profiles.ini", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIR, UL "Microsoft\\Windows\\WebCache", L"*", 0 },
  /* W12 credentials (DPAPI material; sensitive: authorized use only) */
  { "RAW-CRED", "DPAPI master keys, Credential Manager and Vault files", "W12", K_UDIRR, "AppData\\Roaming\\Microsoft\\Protect", L"*", 0 },
  { "RAW-CRED", 0, "W12", K_UDIRR, "AppData\\Roaming\\Microsoft\\Credentials", L"*", 0 },
  { "RAW-CRED", 0, "W12", K_UDIRR, UL "Microsoft\\Credentials", L"*", 0 },
  { "RAW-CRED", 0, "W12", K_UDIRR, UL "Microsoft\\Vault", L"*", 0 },
  { "RAW-CRED", 0, "W12", K_DIRR, "\\Windows\\System32\\Microsoft\\Protect", L"*", 0 },
  /* W14 security products */
  { "RAW-DEFENDER", "Microsoft Defender support logs", "W14", K_DIRR, "\\ProgramData\\Microsoft\\Windows Defender\\Support", L"*", 0 },
  /* W17 server logs */
  { "RAW-IIS", "IIS: configuration, configuration history, site logs, HTTP.sys error logs", "W17", K_FILE, "\\Windows\\System32\\inetsrv\\config\\applicationHost.config", 0, 0 },
  { "RAW-IIS", 0, "W17", K_DIRR, "\\inetpub\\history", L"*", 0 },
  { "RAW-IIS", 0, "W17", K_DIRR, "\\inetpub\\logs\\LogFiles", L"*", 0 },
  { "RAW-IIS", 0, "W17", K_DIRR, "\\Windows\\System32\\LogFiles\\HTTPERR", L"*", 0 },
  { "RAW-IIS", 0, "W17", K_DIRR, "\\Windows\\System32\\LogFiles\\W3SVC1", L"*", 0 },
  { "RAW-SQL", "Microsoft SQL Server error logs", "W17", K_SQL, "\\Program Files\\Microsoft SQL Server", 0, 0 },
  { "RAW-WEBAPP", "web applications: WordPress/PHP/IIS config files and Apache, nginx, XAMPP logs", "W17", K_DIRR, "\\inetpub\\wwwroot", L"wp-config.php", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\inetpub\\wwwroot", L"web.config", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\inetpub\\wwwroot", L".htaccess", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\xampp\\htdocs", L"wp-config.php", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\xampp\\htdocs", L".htaccess", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\wamp64\\www", L"wp-config.php", 0 },
  { "RAW-WEBAPP", 0, "W17", K_FILE, "\\xampp\\php\\php.ini", 0, 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\xampp\\apache\\conf", L"*.conf", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\xampp\\apache\\logs", L"*.log", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\Apache24\\conf", L"*.conf", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\Apache24\\logs", L"*.log", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\nginx\\conf", L"*.conf", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\nginx\\logs", L"*.log", 0 },
  { "RAW-DBLOG", "database logs and configuration: MySQL, MariaDB, PostgreSQL, MongoDB", "W17", K_DIRR, "\\ProgramData\\MySQL", L"*.err", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\ProgramData\\MySQL", L"my.ini", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\MariaDB", L"*.err", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\MariaDB", L"my.ini", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\PostgreSQL", L"*.log", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\PostgreSQL", L"postgresql.conf", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\PostgreSQL", L"pg_hba.conf", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\MongoDB", L"*.log", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\MongoDB", L"mongod.cfg", 0 },
  { "RAW-DOCKER", "Docker: daemon settings, container configuration and logs, Docker Desktop settings, client config", "W18", K_FILE, "\\ProgramData\\Docker\\config\\daemon.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"config.v2.json", 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"hostconfig.json", 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"*.log", 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, "AppData\\Roaming\\Docker\\settings.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, "AppData\\Roaming\\Docker\\settings-store.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, ".docker\\config.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, UL "Docker\\log", L"*.log", 0 },
  { "RAW-K8S", "Kubernetes: kubeconfig files and Windows node (kubelet, kube-proxy) configuration and logs", "W19", K_UFILE, ".kube\\config", 0, 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\k", L"*.conf", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\k", L"*.yaml", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\k", L"*.log", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\var\\lib\\kubelet", L"config.yaml", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\var\\log", L"*.log", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\etc\\kubernetes", L"*", 0 },
  { "RAW-SRVLOGS", "DHCP, DNS and User Access Logging (UAL) files", "W17", K_DIR, "\\Windows\\System32\\dhcp", L"*.log", 0 },
  { "RAW-SRVLOGS", 0, "W17", K_DIRR, "\\Windows\\System32\\dns", L"*", 0 },
  { "RAW-SRVLOGS", 0, "W17", K_DIRR, "\\Windows\\System32\\LogFiles\\Sum", L"*", 0 },
  /* W02 memory-related files, W22 boot */
  { "RAW-MEMFILES", "crash dumps, pagefile, swapfile, hibernation file (files above the size limit are listed as skipped)", "W02", K_DIR, "\\Windows\\Minidump", L"*.dmp", 0 },
  { "RAW-MEMFILES", 0, "W02", K_FILE, "\\Windows\\MEMORY.DMP", 0, 0 },
  { "RAW-MEMFILES", 0, "W02", K_FILE, "\\pagefile.sys", 0, 0 },
  { "RAW-MEMFILES", 0, "W02", K_FILE, "\\swapfile.sys", 0, 0 },
  { "RAW-MEMFILES", 0, "W02", K_FILE, "\\hiberfil.sys", 0, 0 },
  { "RAW-BOOT", "boot files and setup logs (BCD, boot.ini, bootstat, Panther, CBS)", "W22", K_FILE, "\\Boot\\BCD", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\boot.ini", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\bootstat.dat", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\Logs\\CBS\\CBS.log", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_DIR, "\\Windows\\Panther", L"*.log", 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\System32\\LogFiles\\Srt\\SrtTrail.txt", 0, 0 },
};
#define NCAT ((int)(sizeof CAT / sizeof CAT[0]))

/* ---- per-category state (one entry per distinct id, in table order) */
typedef struct { const char *id, *what, *domain; lst l; char file[PM]; } cstate;
static cstate CS[64]; static int NCS; static FILE *ALLF; static char ALLFILE[PM];
static uint64_t MAXFILE = 2048ULL << 20; static int N_SKIPPED;

/* profile roots: every folder in \Users, the service-account profiles and systemprofile */
static char PROF[128][PM]; static int NPROF;
static void profile_scan(const char *dir) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM]; u2w(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    if (NPROF < 128) { w2u(fd.cFileName, nm, sizeof nm); snprintf(PROF[NPROF++], PM, "%s\\%s", dir, nm); }
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void profiles_find(void) {
  char b[PM]; NPROF = 0;
  snprintf(b, sizeof b, "%s\\Users", DRV); profile_scan(b);
  snprintf(b, sizeof b, "%s\\Documents and Settings", DRV); profile_scan(b);            /* Windows 2003 / XP */
  snprintf(b, sizeof b, "%s\\Windows\\ServiceProfiles", DRV); profile_scan(b);
  snprintf(b, sizeof b, "%s\\Windows\\System32\\config\\systemprofile", DRV); if (exists(b) && NPROF < 128) snprintf(PROF[NPROF++], PM, "%s", b);
}

static void cat_add_file(lst *l, const char *id, const char *fullpath, uint64_t size) {
  if (size > MAXFILE) { char m[160]; snprintf(m, sizeof m, "%llu bytes is above the size limit of %llu MB (option --max-file-mb)", (unsigned long long)size, (unsigned long long)(MAXFILE >> 20));
    fprintf(FAILS, "%s,", id); csvq(FAILS, fullpath); fprintf(FAILS, ",SKIPPED_TOO_LARGE,"); csvq(FAILS, m); fprintf(FAILS, "\n"); l->skip++; N_SKIPPED++; return; }
  fprintf(l->f, "%s\n", fullpath + 2); if (ALLF) fprintf(ALLF, "%s\n", fullpath + 2); l->n++; l->sum += size;
}
static void cat_scan_dir(lst *l, const char *id, const char *dir, const wchar_t *pat, int recurse) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2w(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (recurse && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) cat_scan_dir(l, id, sub, pat, recurse); }
    else { size_t nl = wcslen(fd.cFileName), sl = wcslen(pat + 1);
      if (!wcscmp(pat, L"*") || (pat[0] != L'*' && !_wcsicmp(fd.cFileName, pat)) || (pat[0] == L'*' && pat[1] == L'.' && nl >= sl && _wcsicmp(fd.cFileName + nl - sl, pat + 1) == 0)) cat_add_file(l, id, sub, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow); }
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void cat_one_file(lst *l, const char *id, const char *fullpath) {
  wchar_t w[PM]; WIN32_FIND_DATAW fd; u2w(fullpath, w, PM); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return; FindClose(h);
  if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { return; }
  cat_add_file(l, id, fullpath, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
}
static void cat_hive(lst *l, const char *id, const char *base) { char p[PM]; cat_one_file(l, id, base); snprintf(p, sizeof p, "%s.LOG1", base); cat_one_file(l, id, p); snprintf(p, sizeof p, "%s.LOG2", base); cat_one_file(l, id, p); }
static void cat_names(lst *l, const char *id, const char *dir, const char *names) {
  char buf[1024], p[PM]; snprintf(buf, sizeof buf, "%s", names);
  for (char *t = strtok(buf, "|"); t; t = strtok(NULL, "|")) { snprintf(p, sizeof p, "%s\\%s", dir, t); cat_one_file(l, id, p); }
}
static void cat_profile_files(lst *l, const char *id, const char *base, const char *names) {   /* the base folder itself and each sub folder (Default, Profile 1, ...) */
  cat_names(l, id, base, names);
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2w(base, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", base, nm); cat_names(l, id, sub, names);
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void cat_sql(lst *l, const char *id, const char *base) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2w(base, wd, PM); _snwprintf(w, PM, L"%ls\\MSSQL*", wd);
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s\\MSSQL\\Log", base, nm); cat_scan_dir(l, id, sub, L"*", 0); } while (FindNextFileW(h, &fd));
  FindClose(h);
}

/* build every list; sizes feed the space estimate */
static void cat_build(void) {
  char dirp[PM]; snprintf(ALLFILE, sizeof ALLFILE, "%s\\raw\\list-all.txt", WORK); ALLF = fopen_u(ALLFILE, L"wb");
  profiles_find(); const char *cur = NULL; cstate *c = NULL; snprintf(dirp, sizeof dirp, "%s\\raw\\lists", WORK); dir_make(dirp);
  for (int i = 0; i < NCAT; i++) {
    const cat_t *e = &CAT[i];
    if (!cur || strcmp(cur, e->id)) {
      if (NCS >= 64) { break; }
      c = &CS[NCS++]; c->id = e->id; c->what = e->what; c->domain = e->domain; cur = e->id;
      snprintf(c->file, sizeof c->file, "%s\\raw\\lists\\%s.txt", WORK, e->id); c->l.f = fopen_u(c->file, L"wb"); c->l.n = 0; c->l.sum = 0; c->l.skip = 0;
      if (!c->l.f) { fprintf(stderr, "cannot write %s\n", c->file); return; }
    }
    lst *l = &c->l; char p[PM];
    switch (e->kind) {
      case K_FILE: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_one_file(l, e->id, p); break;
      case K_BLIND: fprintf(l->f, "%s\n", e->rel); if (ALLF) fprintf(ALLF, "%s\n", e->rel); l->n++; break;
      case K_DIR: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_scan_dir(l, e->id, p, e->pat, 0); break;
      case K_DIRR: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_scan_dir(l, e->id, p, e->pat, 1); break;
      case K_HIVE: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_hive(l, e->id, p); break;
      case K_SQL: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_sql(l, e->id, p); break;
      default:
        for (int u = 0; u < NPROF; u++) {
          snprintf(p, sizeof p, "%s\\%s", PROF[u], e->rel);
          if (e->kind == K_UFILE) cat_one_file(l, e->id, p);
          else if (e->kind == K_UDIR) cat_scan_dir(l, e->id, p, e->pat, 0);
          else if (e->kind == K_UDIRR) cat_scan_dir(l, e->id, p, e->pat, 1);
          else if (e->kind == K_UHIVE) cat_hive(l, e->id, p);
          else if (e->kind == K_UPROF) cat_profile_files(l, e->id, p, e->names);
        }
    }
  }
  for (int i = 0; i < NCS; i++) { fclose(CS[i].l.f); CS[i].l.f = NULL; EST_RAW += CS[i].l.sum; if (!strcmp(CS[i].id, "RAW-EVTX")) { EST_RAW += CS[i].l.sum; } }   /* parsed event CSVs are about as big as the logs */
  if (ALLF) { fclose(ALLF); ALLF = NULL; }
}

/* ---- split the c0f-ntfs log back into categories */
typedef struct { char *key; char st; } lrow;
static int lrow_cmp(const void *a, const void *b) { return strcmp(((const lrow *)a)->key, ((const lrow *)b)->key); }
static void lowerc(char *s) { for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s = (char)(*s + 32); }
/* field n (0-based) of a csv line into out (unquoted); returns 0 when missing */
static int csv_field(const char *line, int n, char *out, size_t on) {
  int f = 0, q = 0; size_t o = 0; for (const char *p = line; *p; p++) {
    if (*p == '"') { if (q && p[1] == '"') { if (f == n && o + 1 < on) out[o++] = '"'; p++; } else q = !q; }
    else if (*p == ',' && !q) { if (f == n) { out[o] = 0; return 1; } f++; }
    else if (*p == '\r' || *p == '\n') { if (!q) break; }
    else if (f == n && o + 1 < on) out[o++] = *p;
  }
  if (f == n) { out[o] = 0; return 1; } return 0;
}
static lrow *LR; static int NLR;
static void log_load(const char *logcsv) {
  FILE *f = fopen_u(logcsv, L"rb"); char *line = (char *)malloc(16384); int cap = 0; NLR = 0; LR = NULL; if (!f || !line) { if (f) fclose(f); free(line); return; }
  if (!fgets(line, 16384, f)) { fclose(f); free(line); return; }
  while (fgets(line, 16384, f)) {
    char path[PM], stream[PM], st[32], key[2 * PM + 2]; if (!csv_field(line, 2, path, sizeof path) || !csv_field(line, 5, st, sizeof st)) continue;
    if (!strcmp(st, "TOOL")) { continue; }
    csv_field(line, 3, stream, sizeof stream); snprintf(key, sizeof key, "%s%s%s", path, stream[0] ? "|" : "", stream); lowerc(key);
    if (NLR == cap) { cap = cap ? cap * 2 : 4096; lrow *n = (lrow *)realloc(LR, (size_t)cap * sizeof *n); if (!n) break; LR = n; }
    LR[NLR].key = _strdup(key); LR[NLR].st = !strcmp(st, "OK") ? 'o' : !strcmp(st, "NOT_FOUND") ? 'n' : 'f'; NLR++;
  }
  fclose(f); free(line); qsort(LR, (size_t)NLR, sizeof *LR, lrow_cmp);
}
static void log_free(void) { for (int i = 0; i < NLR; i++) free(LR[i].key); free(LR); LR = NULL; NLR = 0; }
static void cat_result(cstate *c, int ran, int timed_out, DWORD rc) {
  char det[300]; if (c->l.n == 0) { snprintf(det, sizeof det, "no matching file on this system%s", c->l.skip ? " (large files skipped)" : ""); item(c->id, c->what, c->l.skip ? "SKIPPED" : "NOT_FOUND", det); return; }
  int ok = 0, nf = 0, bad = 0, miss = 0; FILE *f = fopen_u(c->file, L"rb"); char line[PM + 8];
  while (f && fgets(line, sizeof line, f)) { size_t n = strlen(line); while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0; if (!n) continue; lowerc(line);
    lrow k; k.key = line; lrow *r = (lrow *)bsearch(&k, LR, (size_t)NLR, sizeof *LR, lrow_cmp); if (!r) miss++; else if (r->st == 'o') ok++; else if (r->st == 'n') nf++; else bad++; }
  if (f) fclose(f);
  snprintf(det, sizeof det, "listed %d, copied %d, not found %d, failed %d%s%s%s", c->l.n, ok, nf, bad, miss ? ", not processed" : "", "", c->l.skip ? " (some large files skipped, see failures.csv)" : "");
  if (miss) { char m[24]; snprintf(m, sizeof m, "%d", miss); size_t L = strlen(det); snprintf(det + L, sizeof det - L, " [%s]", m); }
  if (!ran) item(c->id, c->what, "FAILED", "cannot start c0f-ntfs");
  else if (timed_out && miss) item(c->id, c->what, ok ? "PARTIAL" : "TIMEOUT", det);
  else if (bad || miss) item(c->id, c->what, ok ? "PARTIAL" : "FAILED", det);
  else if (ok) item(c->id, c->what, "OK", det); else item(c->id, c->what, "NOT_FOUND", det);
  (void)rc;
}
/* one c0f-ntfs call for everything */
static void cat_collect(void) {
  int total = 0; for (int i = 0; i < NCS; i++) total += CS[i].l.n;
  if (total == 0) { for (int i = 0; i < NCS; i++) cat_result(&CS[i], 1, 0, 0); return; }
  char od[PM], lg[PM], oc[PM], cmd[4 * PM]; snprintf(od, sizeof od, "%s\\raw\\files", WORK); dir_make(od); snprintf(lg, sizeof lg, "%s\\raw\\files.log.csv", WORK); snprintf(oc, sizeof oc, "%s\\raw\\files.console.txt", WORK);
  snprintf(cmd, sizeof cmd, "\"%s\" list %s \"%s\" \"%s\" \"%s\"", HELPER, DRV, ALLFILE, od, lg); DWORD rc = 1; say("Copying %d raw files from the volume (one pass) ...", total); int r = run(cmd, oc, NULL, 4 * 3600, &rc);
  log_load(lg); for (int i = 0; i < NCS; i++) cat_result(&CS[i], r >= 0, r == 1, rc); log_free();
}

/* ---- catalog.tsv: what this build collects, as data */
static void write_catalog(void) {
  char p[PM]; snprintf(p, sizeof p, "%s\\catalog.tsv", WORK); FILE *f = fopen_u(p, L"wb"); if (!f) return;
  fprintf(f, "id\tdomain\tmethod\tsource\tdescription\n"); const char *kn[] = { "file", "ntfs-metadata", "folder", "folder-recursive", "registry-hive+logs", "per-user-file", "per-user-folder", "per-user-folder-recursive", "per-user-hive+logs", "per-user-browser-profiles", "sql-server-logs" };
  const char *cur = NULL, *what = ""; for (int i = 0; i < NCAT; i++) { const cat_t *e = &CAT[i]; if (!cur || strcmp(cur, e->id)) { cur = e->id; what = e->what ? e->what : ""; }
    fprintf(f, "%s\t%s\t%s\t%s%s\t%s\n", e->id, e->domain, kn[e->kind], e->rel, e->names ? " [files in each profile]" : "", what); }
  static const char *live[][3] = { { "LIVE-SYS", "W01", "system facts (OS, host, time, memory)" }, { "LIVE-PROC", "W03", "processes with image hash, loaded modules" }, { "LIVE-NET", "W04", "connections, adapters, ARP, routes, DNS cache, shares, sessions" },
    { "LIVE-SVC", "W23", "services and drivers with start type" }, { "LIVE-DRV", "W01", "drives and file systems" }, { "LIVE-ACC", "W05", "local users, groups, group members" }, { "LIVE-REG", "W06/W07", "autostart and security-relevant registry values (HKLM both views, loaded user hives)" },
    { "LIVE-PROG", "W27", "installed programs from the Uninstall keys" }, { "LIVE-ENV", "W01", "environment of the collector (administrator)" }, { "PARSE-EVTX", "W08", "every event of every copied .evtx as CSV, plus events-highlights.csv" }, { "MEM-RAM", "W03", "RAM image of the physical memory (WinPmem; kernel driver loaded briefly)" }, { "PARSE-ANTIFOR", "W08", "anti-forensics indicators" }, { "PARSE-PROGS", "W10", "executed-program analysis (installed versus portable)" }, { "REPORT-HTML", "W01", "HTML report to browse the collection (written into the archive)" }, { "PARSE-BKEYS", "W11", "Chromium saved-password keys exported with Windows DPAPI (report decrypts passwords with them)" }, { "PARSE-REG", "W07/W10", "registry hives as CSV: key subtrees with last-write times, UserAssist, BAM, ShimCache, Amcache" }, { "PARSE-PF", "W10", "Prefetch files as CSV (run count, last 8 run times, volumes, files loaded)" }, { "RAW-MFT", "W09/W21", "$MFT copy, mft.csv, bodyfile" }, { "RAW-USN", "W09", "USN change journal" } };
  for (size_t i = 0; i < sizeof live / sizeof live[0]; i++) fprintf(f, "%s\t%s\tlive-api\t-\t%s\n", live[i][0], live[i][1], live[i][2]);
  fclose(f);
}
