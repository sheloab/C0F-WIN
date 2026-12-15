/* c0f.exe - C0F for Windows launcher and core (version 0.1).
 * Verifies the kit, shows the warning screen, collects, writes report/custody/hashes, builds the encrypted archive.
 * Archive name and password follow C0F Linux exactly:
 *   <HOST>_<IP>_<DD-Mon-YYYY>_<HH-MM-SS>-<5 digit fraction>_UTC<+hhmm>.7z, default password = short host name.
 * Raw NTFS copies come from c0f-ntfs (separate program in the kit); live data comes from Windows APIs, never from cmd.exe.
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "hash.h"

#define C0F_VERSION "0.1"
#define OFFICIAL_KEY "RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p"
#define PM 1040
#define ITEM_LIMIT_SEC 1800

/* ---------------------------------------------------------------- state */
static char KIT[PM], OUTBASE[PM], WORK[PM], NAME[PM], HOST[64], HOSTIP[64], DRV[4] = "C:";
static char PW[256], PW_SRC[32] = "short hostname", ARC[PM];
static char HELPER[PM], Z7[PM], MINISIGN[PM];
static int OPT_YES, OPT_DRY, OPT_PWPROMPT, OPT_FORCE, OPT_KEEPWORK, OPT_NOARC, IS64;
static int N_OK, N_EMPTY, N_NOTFOUND, N_FAIL, N_PART;
static FILE *ITEMS, *FAILS, *LOGF;
static char TS_START_UTC[40], TS_END_UTC[40], TS_START_LOCAL[48], TS_END_LOCAL[48];
static char OSNAME[256] = "Windows", OSVER[64], ARCH[16], KITSTATE[160] = "not checked";
static uint64_t EST_RAW;

/* ---------------------------------------------------------------- text helpers */
static void w2u(const wchar_t *w, char *u, int n) { if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, u, n, NULL, NULL)) u[0] = 0; }
static void u2w(const char *u, wchar_t *w, int n) { if (!MultiByteToWideChar(CP_UTF8, 0, u, -1, w, n)) w[0] = 0; }
static void say(const char *fmt, ...) {
  char b[2048]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
  printf("[C0F] %s\n", b); fflush(stdout); if (LOGF) { fprintf(LOGF, "[C0F] %s\n", b); fflush(LOGF); }
}
static void utc_now(char *o, size_t n) { SYSTEMTIME st; GetSystemTime(&st); snprintf(o, n, "%04d-%02d-%02dT%02d:%02d:%02dZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond); }
static long tz_bias_min(void) { TIME_ZONE_INFORMATION tz; DWORD r = GetTimeZoneInformation(&tz); return -(tz.Bias + (r == TIME_ZONE_ID_DAYLIGHT ? tz.DaylightBias : 0)); }
static void local_now(char *o, size_t n) {
  SYSTEMTIME st; GetLocalTime(&st); long b = tz_bias_min(); char sg = b < 0 ? '-' : '+'; if (b < 0) b = -b;
  snprintf(o, n, "%04d-%02d-%02d %02d:%02d:%02d %c%02ld%02ld", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, sg, b / 60, b % 60);
}
static void human(uint64_t b, char *o, size_t n) {
  if (b >= (1ULL << 30)) snprintf(o, n, "%.2f GB", (double)b / (1ULL << 30)); else if (b >= (1ULL << 20)) snprintf(o, n, "%.1f MB", (double)b / (1ULL << 20)); else snprintf(o, n, "%llu bytes", (unsigned long long)b);
}

/* ---------------------------------------------------------------- files, hashing, csv */
static int file_hash(const char *path, char sha[65], char md5[33], uint64_t *size) {
  wchar_t w[PM]; u2w(path, w, PM);
  HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (h == INVALID_HANDLE_VALUE) return -1;
  dualhash d; dual_init(&d); static unsigned char buf[1 << 20]; DWORD got; uint64_t tot = 0;
  while (ReadFile(h, buf, sizeof buf, &got, NULL) && got) { dual_update(&d, buf, got); tot += got; }
  CloseHandle(h); dual_final(&d, sha, md5); if (size) *size = tot; return 0;
}
static FILE *fopen_u(const char *path, const wchar_t *mode) { wchar_t w[PM]; u2w(path, w, PM); return _wfopen(w, mode); }
static void csvq(FILE *f, const char *s) { fputc('"', f); for (; *s; s++) { if (*s == '"') fputc('"', f); fputc(*s, f); } fputc('"', f); }
static int dir_make(const char *p) { wchar_t w[PM]; u2w(p, w, PM); return CreateDirectoryW(w, NULL) || GetLastError() == ERROR_ALREADY_EXISTS; }
static int exists(const char *p) { wchar_t w[PM]; u2w(p, w, PM); return GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES; }
static void rmtree(const char *dir) {
  wchar_t pat[PM], wd[PM]; char sub[PM], nm[PM]; WIN32_FIND_DATAW fd; u2w(dir, wd, PM); _snwprintf(pat, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(pat, &fd);
  if (h != INVALID_HANDLE_VALUE) {
    do {
      if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
      w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm); wchar_t ws[PM]; u2w(sub, ws, PM);
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) rmtree(sub); RemoveDirectoryW(ws); }
      else { SetFileAttributesW(ws, FILE_ATTRIBUTE_NORMAL); DeleteFileW(ws); }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
  }
  RemoveDirectoryW(wd);
}
static void discard_work(void) { if (ITEMS) fclose(ITEMS); if (FAILS) fclose(FAILS); if (LOGF) fclose(LOGF); ITEMS = FAILS = LOGF = NULL; rmtree(WORK); }

/* items.csv: id,item,status,detail; failures.csv gets everything that is not OK / EMPTY / NOT_FOUND */
static void item(const char *id, const char *what, const char *status, const char *detail) {
  fprintf(ITEMS, "%s,", id); csvq(ITEMS, what); fprintf(ITEMS, ",%s,", status); csvq(ITEMS, detail); fprintf(ITEMS, "\n"); fflush(ITEMS);
  if (!strcmp(status, "OK")) N_OK++; else if (!strcmp(status, "EMPTY")) N_EMPTY++; else if (!strcmp(status, "NOT_FOUND")) N_NOTFOUND++;
  else {
    if (!strcmp(status, "PARTIAL")) N_PART++; else N_FAIL++;
    fprintf(FAILS, "%s,", id); csvq(FAILS, what); fprintf(FAILS, ",%s,", status); csvq(FAILS, detail); fprintf(FAILS, "\n"); fflush(FAILS);
  }
  say("%-12s %-10s %s", id, status, what);
}

/* ---------------------------------------------------------------- run a program with output to a file and a time limit */
static int run(const char *cmdline, const char *outfile, const char *cwd, int limit_sec, DWORD *rc) {
  wchar_t cmd[4 * PM], of[PM], cw[PM]; u2w(cmdline, cmd, 4 * PM);
  SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE ho = INVALID_HANDLE_VALUE;
  if (outfile) { u2w(outfile, of, PM); ho = CreateFileW(of, FILE_APPEND_DATA, FILE_SHARE_READ, &sa, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); }
  STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si; PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
  HANDLE hn = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
  if (ho != INVALID_HANDLE_VALUE) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = ho; si.hStdError = ho; si.hStdInput = hn; }
  if (cwd) u2w(cwd, cw, PM);
  BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, cwd ? cw : NULL, &si, &pi);
  if (ho != INVALID_HANDLE_VALUE) CloseHandle(ho);
  if (hn != INVALID_HANDLE_VALUE) CloseHandle(hn);
  if (!ok) return -1;
  int res = 0; if (WaitForSingleObject(pi.hProcess, (DWORD)limit_sec * 1000) == WAIT_TIMEOUT) { TerminateProcess(pi.hProcess, 99); WaitForSingleObject(pi.hProcess, 5000); res = 1; }
  DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code); if (rc) *rc = code; CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return res;
}

/* ---------------------------------------------------------------- system facts */
typedef LONG (WINAPI *rtlgetver_t)(OSVERSIONINFOW *);
static void os_detect(void) {
  OSVERSIONINFOW v; memset(&v, 0, sizeof v); v.dwOSVersionInfoSize = sizeof v;
  HMODULE nt = GetModuleHandleA("ntdll.dll"); rtlgetver_t f = nt ? (rtlgetver_t)(void *)GetProcAddress(nt, "RtlGetVersion") : NULL;
  if (!f || f(&v) != 0) { memset(&v, 0, sizeof v); v.dwOSVersionInfoSize = sizeof v; }
  snprintf(OSVER, sizeof OSVER, "%lu.%lu.%lu", (unsigned long)v.dwMajorVersion, (unsigned long)v.dwMinorVersion, (unsigned long)v.dwBuildNumber);
  HKEY k; if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
    DWORD sz = sizeof OSNAME, ty; if (RegQueryValueExA(k, "ProductName", NULL, &ty, (LPBYTE)OSNAME, &sz) != ERROR_SUCCESS) strcpy(OSNAME, "Windows"); RegCloseKey(k);
  }
  typedef void (WINAPI *gnsi_t)(SYSTEM_INFO *); SYSTEM_INFO si; memset(&si, 0, sizeof si);
  gnsi_t g = (gnsi_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetNativeSystemInfo"); if (g) g(&si); else GetSystemInfo(&si);
  switch (si.wProcessorArchitecture) { case 9: strcpy(ARCH, "x86_64"); IS64 = 1; break; case 0: strcpy(ARCH, "x86"); break; case 12: strcpy(ARCH, "arm64"); IS64 = 1; break; default: strcpy(ARCH, "other"); }
}
static void host_identity(void) {
  wchar_t w[256]; DWORD n = 256; char u[256], h[64]; int i, j = 0;
  if (GetComputerNameExW(ComputerNameDnsHostname, w, &n)) w2u(w, u, sizeof u); else u[0] = 0;
  for (i = 0; u[i] && u[i] != '.' && j < 40; i++) { char c = u[i]; h[j++] = ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '_' || c == '-') ? c : '-'; }
  h[j] = 0;
  if (!h[0] || !_stricmp(h, "localhost")) {
    HKEY k; char g[80] = "unknown"; DWORD sz = sizeof g, ty;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) { if (RegQueryValueExA(k, "MachineGuid", NULL, &ty, (LPBYTE)g, &sz) != ERROR_SUCCESS) strcpy(g, "unknown"); RegCloseKey(k); }
    g[8] = 0; snprintf(h, sizeof h, "host-%s", g);
  }
  snprintf(HOST, sizeof HOST, "%s", h);
  strcpy(HOSTIP, "noip");                         /* IPv4 of the adapter that has a default gateway, else the first adapter with an address */
  HMODULE m = LoadLibraryA("iphlpapi.dll");
  if (m) {
    typedef DWORD (WINAPI *gai_t)(PIP_ADAPTER_INFO, PULONG); gai_t gai = (gai_t)(void *)GetProcAddress(m, "GetAdaptersInfo"); ULONG len = 0;
    if (gai && gai(NULL, &len) == ERROR_BUFFER_OVERFLOW) {
      PIP_ADAPTER_INFO b = (PIP_ADAPTER_INFO)malloc(len), a; char first[16] = "";
      if (b && gai(b, &len) == NO_ERROR) for (a = b; a; a = a->Next) {
        const char *ip = a->IpAddressList.IpAddress.String; if (!strcmp(ip, "0.0.0.0") || !ip[0]) continue;
        if (!first[0]) snprintf(first, sizeof first, "%s", ip);
        if (a->GatewayList.IpAddress.String[0] && strcmp(a->GatewayList.IpAddress.String, "0.0.0.0")) { snprintf(HOSTIP, sizeof HOSTIP, "%s", ip); first[0] = 0; break; }
      }
      if (first[0]) snprintf(HOSTIP, sizeof HOSTIP, "%s", first);
      free(b);
    }
    FreeLibrary(m);
  }
}
static void make_name(void) {
  static const char *mon[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
  SYSTEMTIME st; GetLocalTime(&st); FILETIME ft; GetSystemTimeAsFileTime(&ft);
  uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime; unsigned frac = (unsigned)((t % 10000000ULL) / 100); /* first 5 digits of the 7-digit fraction */
  long b = tz_bias_min(); char sg = b < 0 ? '-' : '+'; if (b < 0) b = -b; char ip[64]; snprintf(ip, sizeof ip, "%s", HOSTIP);
  snprintf(NAME, sizeof NAME, "%s_%s_%02d-%s-%04d_%02d-%02d-%02d-%05u_UTC%c%02ld%02ld", HOST, ip, st.wDay, mon[(st.wMonth - 1) % 12], st.wYear, st.wHour, st.wMinute, st.wSecond, frac, sg, b / 60, b % 60);
}

/* ---------------------------------------------------------------- kit layout and verification */
static void kit_paths(void) {
  wchar_t w[PM]; GetModuleFileNameW(NULL, w, PM); char u[PM]; w2u(w, u, sizeof u); char *s = strrchr(u, '\\'); if (s) *s = 0; snprintf(KIT, sizeof KIT, "%s", u);
  snprintf(HELPER, sizeof HELPER, "%s\\bin\\c0f-ntfs-%s.exe", KIT, IS64 ? "x86_64" : "i686");
  snprintf(Z7, sizeof Z7, "%s\\bin\\%s\\7za.exe", KIT, IS64 ? "x64" : "x86");
  snprintf(MINISIGN, sizeof MINISIGN, "%s\\minisign\\x86_64\\minisign.exe", KIT);
}
static int verify_kit(void) {
  char cmd[4 * PM], out[PM], sums[PM], sig[PM], pub[PM]; DWORD rc = 1;
  snprintf(sums, sizeof sums, "%s\\SHA256SUMS", KIT); snprintf(sig, sizeof sig, "%s\\SHA256SUMS.minisig", KIT); snprintf(pub, sizeof pub, "%s\\c0f-minisign.pub", KIT);
  snprintf(out, sizeof out, "%s\\minisign-check.txt", OUTBASE);
  if (!exists(sums)) { snprintf(KITSTATE, sizeof KITSTATE, "FAILED: SHA256SUMS missing"); return 0; }
  int sigok = 0, official = 0;
  if (IS64 && exists(MINISIGN) && exists(sig)) {
    snprintf(cmd, sizeof cmd, "\"%s\" -Vm \"%s\" -x \"%s\" -P %s", MINISIGN, sums, sig, OFFICIAL_KEY);
    if (run(cmd, out, NULL, 60, &rc) == 0 && rc == 0) { sigok = 1; official = 1; }
    else if (exists(pub)) {
      snprintf(cmd, sizeof cmd, "\"%s\" -Vm \"%s\" -x \"%s\" -p \"%s\"", MINISIGN, sums, sig, pub);
      if (run(cmd, out, NULL, 60, &rc) == 0 && rc == 0) sigok = 1;
    }
  }
  /* every file in SHA256SUMS must exist and match */
  FILE *f = fopen_u(sums, L"rb"); int bad = 0, nfile = 0; char line[PM + 80];
  if (!f) { snprintf(KITSTATE, sizeof KITSTATE, "FAILED: cannot read SHA256SUMS"); return 0; }
  while (fgets(line, sizeof line, f)) {
    char *e = line + strlen(line); while (e > line && (e[-1] == '\n' || e[-1] == '\r')) *--e = 0;
    if (strlen(line) < 67 || line[64] != ' ') continue;
    char hex[65]; memcpy(hex, line, 64); hex[64] = 0; const char *rel = line + 66; if (*rel == '*') rel++;
    char path[PM], sha[65], md5[33]; snprintf(path, sizeof path, "%s\\%s", KIT, rel); for (char *p = path; *p; p++) if (*p == '/') *p = '\\';
    nfile++; if (file_hash(path, sha, md5, NULL) != 0 || _stricmp(sha, hex) != 0) { bad++; say("kit file does not match: %s", rel); }
  }
  fclose(f);
  if (bad) { snprintf(KITSTATE, sizeof KITSTATE, "COMPROMISED: %d of %d kit file(s) missing or changed", bad, nfile); return 0; }
  if (official) { snprintf(KITSTATE, sizeof KITSTATE, "VERIFIED: official C0F release key, %d files match", nfile); return 1; }
  if (sigok) { snprintf(KITSTATE, sizeof KITSTATE, "VERIFIED but NOT the official C0F release key (own build); %d files match", nfile); return 1; }
  if (!IS64) { snprintf(KITSTATE, sizeof KITSTATE, "file hashes match (%d files); signature NOT checked (no minisign for 32-bit Windows): check it on your workstation", nfile); return 1; }
  snprintf(KITSTATE, sizeof KITSTATE, "SIGNATURE NOT VALID: hashes match (%d files) but SHA256SUMS is not signed by a key I can check", nfile); return 0;
}

/* ---------------------------------------------------------------- raw copy lists (live directory walk with the redirection off) */
typedef struct { FILE *f; int n; uint64_t sum; } lst;
static void add(lst *l, const char *fullpath, uint64_t size) { fprintf(l->f, "%s\n", fullpath + 2); l->n++; l->sum += size; }   /* strip "C:" */
static void add_if(lst *l, const char *fullpath) { wchar_t w[PM]; WIN32_FIND_DATAW fd; u2w(fullpath, w, PM); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return; FindClose(h); if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return; add(l, fullpath, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow); }
static void add_dir(lst *l, const char *dir, const wchar_t *pat, int recurse) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2w(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (recurse && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) add_dir(l, sub, pat, recurse); }
    else { /* simple suffix/wildcard: pat is "*" or "*.ext" */
      size_t nl = wcslen(fd.cFileName), sl = wcslen(pat + 1);
      if (!wcscmp(pat, L"*") || (pat[0] == L'*' && pat[1] == L'.' && nl >= sl && _wcsicmp(fd.cFileName + nl - sl, pat + 1) == 0))
        add(l, sub, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
    }
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void hive_set(lst *l, const char *base) { char p[PM]; add_if(l, base); snprintf(p, sizeof p, "%s.LOG1", base); add_if(l, p); snprintf(p, sizeof p, "%s.LOG2", base); add_if(l, p); }
static void users_hives(lst *l) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], base[PM]; char ud[PM]; snprintf(ud, sizeof ud, "%s\\Users", DRV); u2w(ud, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm);
    snprintf(base, sizeof base, "%s\\%s\\NTUSER.DAT", ud, nm); hive_set(l, base);
    snprintf(base, sizeof base, "%s\\%s\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat", ud, nm); hive_set(l, base);
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}

/* count result rows of a c0f-ntfs list log: fields are  time,volume,path,stream,output,status,... (quoted when needed) */
static void tally(const char *logcsv, int *ok, int *nf, int *bad) {
  FILE *f = fopen_u(logcsv, L"rb"); char line[8192]; *ok = *nf = *bad = 0; if (!f) return; if (!fgets(line, sizeof line, f)) { fclose(f); return; }
  while (fgets(line, sizeof line, f)) {
    int fld = 0, q = 0; char *p = line, *st = NULL; char status[32] = "";
    for (; *p; p++) { if (*p == '"') q = !q; else if (*p == ',' && !q) { fld++; if (fld == 5) st = p + 1; if (fld == 6 && st) { size_t n = (size_t)(p - st); if (n > 31) n = 31; memcpy(status, st, n); status[n] = 0; break; } } }
    if (!strcmp(status, "OK")) (*ok)++; else if (!strcmp(status, "NOT_FOUND")) (*nf)++; else if (!strcmp(status, "TOOL") || !status[0]) { } else (*bad)++;
  }
  fclose(f);
}
static void raw_category(const char *id, const char *what, lst *l, const char *listfile, const char *dirname) {
  char od[PM], lg[PM], cmd[4 * PM], oc[PM], det[256]; fclose(l->f); l->f = NULL;
  if (l->n == 0) { item(id, what, "NOT_FOUND", "no matching file on this system"); return; }
  snprintf(od, sizeof od, "%s\\raw\\%s", WORK, dirname); dir_make(od); snprintf(lg, sizeof lg, "%s\\raw\\%s.log.csv", WORK, dirname); snprintf(oc, sizeof oc, "%s\\raw\\%s.console.txt", WORK, dirname);
  snprintf(cmd, sizeof cmd, "\"%s\" list %s \"%s\" \"%s\" \"%s\"", HELPER, DRV, listfile, od, lg); DWORD rc = 1; int r = run(cmd, oc, NULL, ITEM_LIMIT_SEC, &rc);
  int ok, nf, bad; tally(lg, &ok, &nf, &bad); snprintf(det, sizeof det, "listed %d, copied %d, not found %d, failed %d", l->n, ok, nf, bad);
  if (r < 0) item(id, what, "FAILED", "cannot start c0f-ntfs"); else if (r == 1) item(id, what, "TIMEOUT", det);
  else if (rc == 0 && ok > 0) item(id, what, "OK", det); else if (rc == 0) item(id, what, "NOT_FOUND", det);
  else if (rc == 1) item(id, what, "PARTIAL", det); else { char d2[300]; snprintf(d2, sizeof d2, "c0f-ntfs exit %lu; %s", (unsigned long)rc, det); item(id, what, "FAILED", d2); }
}

/* ---------------------------------------------------------------- live data, written as CSV */
static FILE *csvopen(const char *name, const char *header) { char p[PM]; snprintf(p, sizeof p, "%s\\live\\%s", WORK, name); FILE *f = fopen_u(p, L"wb"); if (f) fprintf(f, "%s\n", header); return f; }
static void live_system(void) {
  FILE *f = csvopen("system.csv", "key,value"); if (!f) { item("LIVE-SYS", "system facts", "FAILED", "cannot write"); return; }
  char b[PM], t[64]; wchar_t w[256]; DWORD n = 256; MEMORYSTATUSEX ms; ms.dwLength = sizeof ms; SYSTEM_INFO si; GetSystemInfo(&si);
  fprintf(f, "os_name,"); csvq(f, OSNAME); fprintf(f, "\nos_version,%s\narchitecture,%s\n", OSVER, ARCH); fprintf(f, "hostname,"); csvq(f, HOST); fprintf(f, "\n");
  if (GetComputerNameExW(ComputerNameDnsFullyQualified, w, &n)) { w2u(w, b, sizeof b); fprintf(f, "fqdn,"); csvq(f, b); fprintf(f, "\n"); }
  n = 256; if (GetUserNameW(w, &n)) { w2u(w, b, sizeof b); fprintf(f, "run_as_user,"); csvq(f, b); fprintf(f, "\n"); }
  utc_now(t, sizeof t); fprintf(f, "utc_now,%s\n", t); local_now(t, sizeof t); fprintf(f, "local_now,%s\n", t);
  typedef ULONGLONG (WINAPI *gt64_t)(void); gt64_t g = (gt64_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTickCount64");
  fprintf(f, "uptime_seconds,%llu\n", g ? (unsigned long long)(g() / 1000) : (unsigned long long)(GetTickCount() / 1000));
  fprintf(f, "logical_processors,%lu\n", (unsigned long)si.dwNumberOfProcessors);
  if (GlobalMemoryStatusEx(&ms)) fprintf(f, "physical_memory_bytes,%llu\n", (unsigned long long)ms.ullTotalPhys);
  fprintf(f, "system_drive,%s\n", DRV); fclose(f); item("LIVE-SYS", "system facts (OS, host, time, memory)", "OK", "system.csv");
}
static void live_processes(void) {
  FILE *f = csvopen("processes.csv", "pid,parent_pid,threads,exe_name,image_path"); if (!f) { item("LIVE-PROC", "process list", "FAILED", "cannot write"); return; }
  HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (s == INVALID_HANDLE_VALUE) { fclose(f); item("LIVE-PROC", "process list", "FAILED", "snapshot failed"); return; }
  typedef BOOL (WINAPI *qf_t)(HANDLE, DWORD, LPWSTR, PDWORD); qf_t q = (qf_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryFullProcessImageNameW");
  PROCESSENTRY32W pe; pe.dwSize = sizeof pe; int n = 0; char nm[PM], pth[PM];
  if (Process32FirstW(s, &pe)) do {
    pth[0] = 0; if (q) { HANDLE h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pe.th32ProcessID); if (h) { wchar_t wp[PM]; DWORD l = PM; if (q(h, 0, wp, &l)) w2u(wp, pth, sizeof pth); CloseHandle(h); } }
    w2u(pe.szExeFile, nm, sizeof nm); fprintf(f, "%lu,%lu,%lu,", (unsigned long)pe.th32ProcessID, (unsigned long)pe.th32ParentProcessID, (unsigned long)pe.cntThreads); csvq(f, nm); fputc(',', f); csvq(f, pth); fputc('\n', f); n++;
  } while (Process32NextW(s, &pe));
  CloseHandle(s); fclose(f); char d[64]; snprintf(d, sizeof d, "processes.csv, %d processes", n); item("LIVE-PROC", "process list", n ? "OK" : "EMPTY", d);
}
static void live_services(void) {
  FILE *f = csvopen("services.csv", "name,display_name,type,state,pid,start_type,binary_path,account"); if (!f) { item("LIVE-SVC", "services (all, with start type)", "FAILED", "cannot write"); return; }
  SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE); if (!m) { fclose(f); item("LIVE-SVC", "services (all, with start type)", "FAILED", "OpenSCManager failed"); return; }
  DWORD need = 0, cnt = 0, resume = 0; EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL, NULL, 0, &need, &cnt, &resume, NULL);
  BYTE *b = (BYTE *)malloc(need + 65536); int n = 0; resume = 0;
  if (b && EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL, b, need + 65536, &need, &cnt, &resume, NULL)) {
    ENUM_SERVICE_STATUS_PROCESSW *e = (ENUM_SERVICE_STATUS_PROCESSW *)b; static const char *stn[] = { "", "stopped", "start_pending", "stop_pending", "running", "continue_pending", "pause_pending", "paused" };
    static const char *stt[] = { "boot", "system", "auto", "demand", "disabled" }; char u[PM], u2[PM];
    for (DWORD i = 0; i < cnt; i++, n++) {
      w2u(e[i].lpServiceName, u, sizeof u); csvq(f, u); fputc(',', f); w2u(e[i].lpDisplayName, u, sizeof u); csvq(f, u);
      DWORD st = e[i].ServiceStatusProcess.dwCurrentState; fprintf(f, ",0x%lx,%s,%lu,", (unsigned long)e[i].ServiceStatusProcess.dwServiceType, st < 8 ? stn[st] : "?", (unsigned long)e[i].ServiceStatusProcess.dwProcessId);
      const char *start = "?"; u[0] = 0; u2[0] = 0; SC_HANDLE s = OpenServiceW(m, e[i].lpServiceName, SERVICE_QUERY_CONFIG);
      if (s) { DWORD sz = 0; QueryServiceConfigW(s, NULL, 0, &sz); QUERY_SERVICE_CONFIGW *c = (QUERY_SERVICE_CONFIGW *)malloc(sz + 1);
        if (c && QueryServiceConfigW(s, c, sz, &sz)) { start = c->dwStartType < 5 ? stt[c->dwStartType] : "?"; if (c->lpBinaryPathName) w2u(c->lpBinaryPathName, u, sizeof u); if (c->lpServiceStartName) w2u(c->lpServiceStartName, u2, sizeof u2); }
        free(c); CloseServiceHandle(s); }
      fprintf(f, "%s,", start); csvq(f, u); fputc(',', f); csvq(f, u2); fputc('\n', f);
    }
  }
  free(b); CloseServiceHandle(m); fclose(f); char d[64]; snprintf(d, sizeof d, "services.csv, %d entries", n); item("LIVE-SVC", "services (all, with start type)", n ? "OK" : "FAILED", n ? d : "enumeration failed");
}
static void ip4(DWORD a, char *o) { snprintf(o, 20, "%u.%u.%u.%u", (unsigned)(a & 255), (unsigned)((a >> 8) & 255), (unsigned)((a >> 16) & 255), (unsigned)(a >> 24)); }
static void live_network(void) {
  HMODULE m = LoadLibraryA("iphlpapi.dll"); if (!m) { item("LIVE-NET", "network connections", "FAILED", "iphlpapi missing"); return; }
  typedef DWORD (WINAPI *get_t)(PVOID, PDWORD, BOOL, ULONG, int, ULONG); get_t gt = (get_t)(void *)GetProcAddress(m, "GetExtendedTcpTable"), gu = (get_t)(void *)GetProcAddress(m, "GetExtendedUdpTable");
  static const char *tst[] = { "", "closed", "listen", "syn_sent", "syn_rcvd", "established", "fin_wait1", "fin_wait2", "close_wait", "closing", "last_ack", "time_wait", "delete_tcb" };
  int n = 0; char a[24], b[24];
  FILE *f = csvopen("tcp.csv", "local_address,local_port,remote_address,remote_port,state,pid");
  if (f && gt) { DWORD sz = 0; gt(NULL, &sz, TRUE, 2, 5, 0); MIB_TCPTABLE_OWNER_PID *t = (MIB_TCPTABLE_OWNER_PID *)malloc(sz + 4096);
    if (t && gt(t, &sz, TRUE, 2, 5, 0) == NO_ERROR) for (DWORD i = 0; i < t->dwNumEntries; i++, n++) { MIB_TCPROW_OWNER_PID *r = &t->table[i]; ip4(r->dwLocalAddr, a); ip4(r->dwRemoteAddr, b);
      fprintf(f, "%s,%u,%s,%u,%s,%lu\n", a, (unsigned)(((r->dwLocalPort & 255) << 8) | ((r->dwLocalPort >> 8) & 255)), b, (unsigned)(((r->dwRemotePort & 255) << 8) | ((r->dwRemotePort >> 8) & 255)), r->dwState < 13 ? tst[r->dwState] : "?", (unsigned long)r->dwOwningPid); }
    free(t); }
  if (f) fclose(f);
  FILE *g = csvopen("udp.csv", "local_address,local_port,pid"); int nu = 0;
  if (g && gu) { DWORD sz = 0; gu(NULL, &sz, TRUE, 2, 1, 0); MIB_UDPTABLE_OWNER_PID *t = (MIB_UDPTABLE_OWNER_PID *)malloc(sz + 4096);
    if (t && gu(t, &sz, TRUE, 2, 1, 0) == NO_ERROR) for (DWORD i = 0; i < t->dwNumEntries; i++, nu++) { MIB_UDPROW_OWNER_PID *r = &t->table[i]; ip4(r->dwLocalAddr, a);
      fprintf(g, "%s,%u,%lu\n", a, (unsigned)(((r->dwLocalPort & 255) << 8) | ((r->dwLocalPort >> 8) & 255)), (unsigned long)r->dwOwningPid); }
    free(t); }
  if (g) fclose(g);
  FreeLibrary(m); char d[96]; snprintf(d, sizeof d, "tcp.csv %d rows, udp.csv %d rows (IPv4)", n, nu); item("LIVE-NET", "network connections with owning process (IPv4)", (n + nu) ? "OK" : "EMPTY", d);
}
static void live_drives(void) {
  FILE *f = csvopen("drives.csv", "drive,type,filesystem,label,total_bytes,free_bytes"); if (!f) { item("LIVE-DRV", "drives", "FAILED", "cannot write"); return; }
  DWORD mask = GetLogicalDrives(); int n = 0; static const char *tn[] = { "unknown", "no_root", "removable", "fixed", "network", "cdrom", "ramdisk" };
  for (int i = 0; i < 26; i++) if (mask & (1u << i)) { wchar_t root[8]; _snwprintf(root, 8, L"%lc:\\", L'A' + i); UINT ty = GetDriveTypeW(root); wchar_t lab[128] = L"", fsn[64] = L""; char l8[256], f8[128];
    if (ty == DRIVE_FIXED || ty == DRIVE_REMOVABLE || ty == DRIVE_REMOTE) { GetVolumeInformationW(root, lab, 128, NULL, NULL, NULL, fsn, 64); }
    w2u(lab, l8, sizeof l8); w2u(fsn, f8, sizeof f8);
    ULARGE_INTEGER fr, tot, tf; tot.QuadPart = fr.QuadPart = 0; if (ty == DRIVE_FIXED || ty == DRIVE_REMOVABLE) GetDiskFreeSpaceExW(root, &fr, &tot, &tf);
    fprintf(f, "%c:,%s,%s,", 'A' + i, ty < 7 ? tn[ty] : "?", f8); csvq(f, l8); fprintf(f, ",%llu,%llu\n", (unsigned long long)tot.QuadPart, (unsigned long long)fr.QuadPart); n++; }
  fclose(f); char d[48]; snprintf(d, sizeof d, "drives.csv, %d drives", n); item("LIVE-DRV", "drives and file systems", n ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- hashes.csv and tools-used.csv over everything collected */
static FILE *HASHF; static int NHASH; static char WORKROOT[PM];
static void hash_tree(const char *dir) {
  wchar_t pat[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM], sha[65], md5[33]; u2w(dir, wd, PM); _snwprintf(pat, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(pat, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { hash_tree(sub); continue; }
    if (!_stricmp(nm, "hashes.csv")) continue;
    uint64_t sz = 0; SYSTEMTIME st; FileTimeToSystemTime(&fd.ftLastWriteTime, &st);
    if (file_hash(sub, sha, md5, &sz) == 0) { csvq(HASHF, sub + strlen(WORKROOT) + 1); fprintf(HASHF, ",%llu,%s,%s,%04d-%02d-%02dT%02d:%02d:%02dZ\n", (unsigned long long)sz, sha, md5, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond); NHASH++; }
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void tools_used(void) {
  char p[PM], sha[65], md5[33]; uint64_t sz; snprintf(p, sizeof p, "%s\\tools-used.csv", WORK); FILE *f = fopen_u(p, L"wb"); if (!f) return; fprintf(f, "tool,class,size,sha256,md5,path\n");
  wchar_t w[PM]; GetModuleFileNameW(NULL, w, PM); char self[PM]; w2u(w, self, sizeof self);
  const char *nm[] = { "c0f.exe", "c0f-ntfs", "7za.exe", "minisign.exe" }; const char *pa[] = { self, HELPER, Z7, MINISIGN };
  for (int i = 0; i < 4; i++) if (file_hash(pa[i], sha, md5, &sz) == 0) { fprintf(f, "%s,KIT,%llu,%s,%s,", nm[i], (unsigned long long)sz, sha, md5); csvq(f, pa[i]); fputc('\n', f); }
  fclose(f);
}

/* ---------------------------------------------------------------- report and custody */
static void write_texts(const char *report, const char *custody, const char *arcsha, uint64_t arcsize, int arc_ok) {
  FILE *f = fopen_u(report, L"wb"); FILE *c = fopen_u(custody, L"wb"); FILE *o[2] = { f, c };
  for (int i = 0; i < 2; i++) { FILE *x = o[i]; if (!x) continue;
    fprintf(x, "C0F for Windows %s - %s\n===================================================\n", C0F_VERSION, i == 0 ? "collection report" : "chain of custody summary");
    fprintf(x, "Host            : %s (%s)\nSystem          : %s, version %s, %s\nStarted (UTC)   : %s   local: %s\nFinished (UTC)  : %s   local: %s\n", HOST, HOSTIP, OSNAME, OSVER, ARCH, TS_START_UTC, TS_START_LOCAL, TS_END_UTC, TS_END_LOCAL);
    fprintf(x, "Kit             : %s\n", KITSTATE);
    fprintf(x, "Items           : collected %d, empty %d, not found %d, failed/timeout %d, partial %d\n", N_OK, N_EMPTY, N_NOTFOUND, N_FAIL, N_PART);
    fprintf(x, "Files hashed    : %d (hashes.csv: SHA-256 + MD5 + size + last write)\n", NHASH);
    if (arcsha) { fprintf(x, "Archive         : %s\n  size          : %llu bytes\n  SHA-256       : %s (checked after writing: %s)\n", ARC, (unsigned long long)arcsize, arcsha, arc_ok ? "archive test passed" : "ARCHIVE TEST FAILED");
      fprintf(x, "  password      : %s%s%s\n", PW_SRC, !strcmp(PW_SRC, "short hostname") ? " = " : "", !strcmp(PW_SRC, "short hostname") ? PW : ""); }
    fprintf(x, "Files           : items.csv, failures.csv, tools-used.csv, hashes.csv, raw\\ (copies from the volume), live\\ (API data)\n");
    fprintf(x, "Note            : raw copies are read from the volume while Windows runs; the system keeps changing. Authorized use only.\n");
    fclose(x); }
}

/* ---------------------------------------------------------------- main */
static void usage(void) {
  printf("C0F for Windows %s - live-response evidence collector (early version)\n\n"
         "usage: c0f.exe [options]\n"
         "  --out DIR          output folder (default: <kit folder>\\<HOSTNAME>)\n"
         "  --password TEXT    archive password (default: short host name)\n"
         "  --password-prompt  ask for the archive password\n"
         "  --yes              do not ask for confirmation (unattended)\n"
         "  --dry-run          show the warning screen and the space estimate, collect nothing\n"
         "  --keep-work        keep the (NOT encrypted) working folder after the archive is tested\n"
         "  --no-archive       collect only, no archive (working folder stays)\n"
         "  --force-untrusted-kit   continue although the kit check failed (never use on a real case)\n", C0F_VERSION);
}

int wmain(int argc, wchar_t **wa) {
  int i; char outopt[PM] = "";
  for (i = 1; i < argc; i++) { char a[PM]; w2u(wa[i], a, sizeof a);
    if (!strcmp(a, "--yes")) OPT_YES = 1; else if (!strcmp(a, "--dry-run")) OPT_DRY = 1; else if (!strcmp(a, "--password-prompt")) OPT_PWPROMPT = 1;
    else if (!strcmp(a, "--keep-work")) OPT_KEEPWORK = 1; else if (!strcmp(a, "--no-archive")) OPT_NOARC = 1; else if (!strcmp(a, "--force-untrusted-kit")) OPT_FORCE = 1;
    else if (!strcmp(a, "--out") && i + 1 < argc) w2u(wa[++i], outopt, sizeof outopt);
    else if (!strcmp(a, "--password") && i + 1 < argc) { w2u(wa[++i], PW, sizeof PW); strcpy(PW_SRC, "option"); }
    else if (!strcmp(a, "--help") || !strcmp(a, "-h")) { usage(); return 0; } else { fprintf(stderr, "unknown option: %s (try --help)\n", a); return 2; } }
  /* the 32-bit launcher must see the real System32, not the redirected one */
  typedef BOOL (WINAPI *dis_t)(PVOID *); dis_t dis = (dis_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64DisableWow64FsRedirection"); PVOID old = NULL; if (dis) dis(&old);
  os_detect(); host_identity(); kit_paths(); make_name();
  { wchar_t sd[PM]; char u[PM]; if (GetSystemDirectoryW(sd, PM)) { w2u(sd, u, sizeof u); DRV[0] = u[0]; DRV[1] = ':'; DRV[2] = 0; } }
  snprintf(OUTBASE, sizeof OUTBASE, "%s", outopt[0] ? outopt : KIT); if (!outopt[0]) { char t[PM]; snprintf(t, sizeof t, "%s\\%s", KIT, HOST); snprintf(OUTBASE, sizeof OUTBASE, "%s", t); }
  { wchar_t wr[PM], wf[PM]; u2w(OUTBASE, wr, PM); if (GetFullPathNameW(wr, PM, wf, NULL)) w2u(wf, OUTBASE, sizeof OUTBASE); }
  if (strchr(PW, '"')) { fprintf(stderr, "The archive password must not contain a double quote.\n"); return 2; }
  dir_make(OUTBASE);

  printf("\n  Corpus-0mnia Forensics\n  Windows live-response evidence collector\n  C0F %s  |  kit: %s  |  arch: %s\n\n", C0F_VERSION, KIT, ARCH); fflush(stdout);
  /* administrator: opening the raw volume read-only is the real test */
  { wchar_t v[16]; _snwprintf(v, 16, L"\\\\.\\%hs", DRV); HANDLE h = CreateFileW(v, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { fprintf(stderr, "C0F needs an elevated (Administrator) prompt: cannot open the raw volume %s (error %lu).\n", DRV, (unsigned long)GetLastError()); return 3; } CloseHandle(h); }
  if (!exists(HELPER) || !exists(Z7)) { fprintf(stderr, "kit incomplete: need %s and %s\n", HELPER, Z7); return 3; }
  say("Verifying kit integrity (signature + SHA-256 of every file) ..."); int kok = verify_kit(); say("KIT INTEGRITY: %s", KITSTATE);
  if (!kok && !OPT_FORCE) { fprintf(stderr, "Collection NOT started: the kit is not trusted. Get a fresh copy of the release and verify it on your workstation (docs\\VERIFY.md).\n"); return 4; }
  if (!kok) say("WARNING: continuing with an untrusted kit (--force-untrusted-kit). Do not use this result as evidence.");
  say("Host %s (%s), %s, version %s, %s", HOST, HOSTIP, OSNAME, OSVER, ARCH);

  /* working folders */
  snprintf(WORK, sizeof WORK, "%s\\%s", OUTBASE, NAME); snprintf(WORKROOT, sizeof WORKROOT, "%s", WORK); char p[PM];
  dir_make(WORK); snprintf(p, sizeof p, "%s\\raw", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\live", WORK); dir_make(p);
  snprintf(p, sizeof p, "%s\\c0f-run.log", WORK); LOGF = fopen_u(p, L"ab"); snprintf(p, sizeof p, "%s\\items.csv", WORK); ITEMS = fopen_u(p, L"wb"); snprintf(p, sizeof p, "%s\\failures.csv", WORK); FAILS = fopen_u(p, L"wb");
  if (!ITEMS || !FAILS) { fprintf(stderr, "cannot write to %s\n", WORK); return 3; } fprintf(ITEMS, "id,item,status,detail\n"); fprintf(FAILS, "id,item,status,detail\n");

  /* build the raw lists first: sizes feed the space estimate on the warning screen */
  lst L[8]; char lf[8][PM]; const char *lid[8] = { "RAW-HIVES", "RAW-USERHIVES", "RAW-EVTX", "RAW-PREFETCH", "RAW-SRUM", "RAW-TASKS", "RAW-HOSTS", "" };
  const char *lwhat[8] = { "registry hives with transaction logs (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, Amcache)", "user registry hives (NTUSER.DAT, UsrClass.dat) with logs", "event logs (*.evtx)", "Prefetch files (*.pf)", "SRUM database", "scheduled task definitions", "hosts file", "" };
  const char *ldir[8] = { "hives", "userhives", "evtx", "prefetch", "srum", "tasks", "hosts", "" }; char b[PM];
  for (i = 0; i < 7; i++) { snprintf(lf[i], PM, "%s\\raw\\list-%s.txt", WORK, ldir[i]); L[i].f = fopen_u(lf[i], L"wb"); if (!L[i].f) { fprintf(stderr, "cannot write %s\n", lf[i]); return 3; } L[i].n = 0; L[i].sum = 0; }
  { const char *h[] = { "SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT", "COMPONENTS", "DRIVERS" }; for (int k = 0; k < 7; k++) { snprintf(b, sizeof b, "%s\\Windows\\System32\\config\\%s", DRV, h[k]); hive_set(&L[0], b); }
    snprintf(b, sizeof b, "%s\\Windows\\appcompat\\Programs\\Amcache.hve", DRV); hive_set(&L[0], b); }
  users_hives(&L[1]);
  snprintf(b, sizeof b, "%s\\Windows\\System32\\winevt\\Logs", DRV); add_dir(&L[2], b, L"*.evtx", 0);
  snprintf(b, sizeof b, "%s\\Windows\\Prefetch", DRV); add_dir(&L[3], b, L"*.pf", 0);
  snprintf(b, sizeof b, "%s\\Windows\\System32\\sru\\SRUDB.dat", DRV); add_if(&L[4], b); snprintf(b, sizeof b, "%s\\Windows\\System32\\sru\\SRU.log", DRV); add_if(&L[4], b);
  snprintf(b, sizeof b, "%s\\Windows\\System32\\Tasks", DRV); add_dir(&L[5], b, L"*", 1);
  snprintf(b, sizeof b, "%s\\Windows\\System32\\drivers\\etc\\hosts", DRV); add_if(&L[6], b);
  for (i = 0; i < 7; i++) EST_RAW += L[i].sum;
  { char o[PM], out[PM], cmd[4 * PM]; snprintf(o, sizeof o, "%s\\raw\\info.txt", WORK); snprintf(cmd, sizeof cmd, "\"%s\" info %s", HELPER, DRV); DWORD rc; run(cmd, o, NULL, 120, &rc);
    FILE *f = fopen_u(o, L"rb"); char line[512]; while (f && fgets(line, sizeof line, f)) { unsigned long long v; if (sscanf(line, "mft_size=%llu", &v) == 1) EST_RAW += v; } if (f) fclose(f); (void)out; }
  EST_RAW += 64ULL << 20;                                            /* USN journal: size not known before reading, 64 MB assumed */

  /* space: work folder + archive (worst case: not compressed) must fit, and free space must stay above the hard floor (5 % of the volume, at least 1 GB) */
  ULARGE_INTEGER fr, tot, tf; wchar_t wo[PM]; u2w(OUTBASE, wo, PM); fr.QuadPart = tot.QuadPart = 0; GetDiskFreeSpaceExW(wo, &fr, &tot, &tf);
  uint64_t need = EST_RAW * 2, floor_ = tot.QuadPart / 20; if (floor_ < (1ULL << 30)) floor_ = 1ULL << 30; int space_ok = fr.QuadPart >= need + floor_;
  char s1[32], s2[32], s3[32], s4[32]; human(EST_RAW, s1, 32); human(need, s2, 32); human(fr.QuadPart, s3, 32); human(floor_, s4, 32);
  printf("\n==============================================================================\n  READ THIS BEFORE YOU CONTINUE\n==============================================================================\n"
         "  This program collects evidence from THIS running Windows system: registry hives, event logs,\n  $MFT, USN journal, Prefetch, tasks, processes, services and network state.\n"
         "  It writes to the output folder and the system keeps changing while it runs.\n  The result contains password hashes and personal data: authorized use only.\n\n"
         "  Output folder : %s\n  Space needed  : about %s of collected data + the same again for the archive = %s\n  Free space    : %s   (hard floor kept free: %s)  -> %s\n"
         "  Archive       : %s.7z (7-Zip AES-256, file names encrypted)\n  Password      : %s\n==============================================================================\n\n",
         OUTBASE, s1, s2, s3, s4, space_ok ? "OK" : "NOT ENOUGH SPACE", NAME, OPT_PWPROMPT ? "you will be asked" : (!strcmp(PW_SRC, "option") ? "set with --password" : "the short host name"));
  if (!space_ok) { fprintf(stderr, "Not enough free space on the output disk. Use --out to point to external media with more space.\n"); { for (int k = 0; k < 7; k++) if (L[k].f) { fclose(L[k].f); L[k].f = NULL; } discard_work(); } return 5; }
  if (OPT_DRY) { printf("Dry run: nothing collected.\n"); { for (int k = 0; k < 7; k++) if (L[k].f) { fclose(L[k].f); L[k].f = NULL; } discard_work(); } return 0; }
  if (!OPT_YES) { char ans[64]; printf("Type YES to start: "); fflush(stdout); if (!fgets(ans, sizeof ans, stdin) || strncmp(ans, "YES", 3) != 0 || (ans[3] != '\n' && ans[3] != '\r' && ans[3] != 0)) { printf("Not confirmed. Nothing collected.\n"); { for (int k = 0; k < 7; k++) if (L[k].f) { fclose(L[k].f); L[k].f = NULL; } discard_work(); } return 1; } }
  if (OPT_PWPROMPT) { HANDLE in = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0; GetConsoleMode(in, &mode); SetConsoleMode(in, mode & ~ENABLE_ECHO_INPUT); printf("Archive password: "); fflush(stdout);
    if (!fgets(PW, sizeof PW, stdin)) { PW[0] = 0; }
    SetConsoleMode(in, mode); printf("\n"); size_t n = strlen(PW); while (n && (PW[n - 1] == '\n' || PW[n - 1] == '\r')) PW[--n] = 0; strcpy(PW_SRC, "prompt"); }
  if (!PW[0]) { snprintf(PW, sizeof PW, "%s", HOST); strcpy(PW_SRC, "short hostname"); }

  utc_now(TS_START_UTC, sizeof TS_START_UTC); local_now(TS_START_LOCAL, sizeof TS_START_LOCAL); say("Collection started %s", TS_START_UTC);
  /* order of volatility: live state first, then the files on disk */
  live_system(); live_processes(); live_network(); live_services(); live_drives();
  for (i = 0; i < 7; i++) raw_category(lid[i], lwhat[i], &L[i], lf[i], ldir[i]);
  { char od[PM], cmd[4 * PM], oc[PM], det[160]; DWORD rc = 1; int r;
    snprintf(od, sizeof od, "%s\\raw\\mft", WORK); dir_make(od); snprintf(oc, sizeof oc, "%s\\raw\\mft.console.txt", WORK); snprintf(cmd, sizeof cmd, "\"%s\" mft %s \"%s\"", HELPER, DRV, od); r = run(cmd, oc, NULL, ITEM_LIMIT_SEC, &rc);
    snprintf(det, sizeof det, "raw$MFT + mft.csv + bodyfile (parsed from the copy); c0f-ntfs exit %lu", (unsigned long)rc); item("RAW-MFT", "$MFT copy, mft.csv, bodyfile", r < 0 ? "FAILED" : r == 1 ? "TIMEOUT" : rc == 0 ? "OK" : rc == 1 ? "PARTIAL" : "FAILED", det);
    snprintf(od, sizeof od, "%s\\raw\\usn", WORK); dir_make(od); snprintf(b, sizeof b, "%s\\C_UsnJrnl.J", od); snprintf(oc, sizeof oc, "%s\\raw\\usn.console.txt", WORK); snprintf(cmd, sizeof cmd, "\"%s\" usn %s \"%s\"", HELPER, DRV, b); r = run(cmd, oc, NULL, ITEM_LIMIT_SEC, &rc);
    snprintf(det, sizeof det, "$Extend\\$UsnJrnl:$J; c0f-ntfs exit %lu", (unsigned long)rc); item("RAW-USN", "USN change journal", r < 0 ? "FAILED" : r == 1 ? "TIMEOUT" : rc == 0 ? "OK" : "FAILED", det); }
  utc_now(TS_END_UTC, sizeof TS_END_UTC); local_now(TS_END_LOCAL, sizeof TS_END_LOCAL);
  say("Collection finished. Collected %d, empty %d, not found %d, failed %d, partial %d", N_OK, N_EMPTY, N_NOTFOUND, N_FAIL, N_PART);
  fclose(ITEMS); fclose(FAILS); ITEMS = FAILS = NULL; fclose(LOGF); LOGF = NULL; tools_used();
  snprintf(p, sizeof p, "%s\\hashes.csv", WORK); HASHF = fopen_u(p, L"wb"); fprintf(HASHF, "file,size,sha256,md5,last_write_utc\n"); hash_tree(WORK); fclose(HASHF);
  char rep[PM], cus[PM]; snprintf(rep, sizeof rep, "%s\\report.txt", WORK); snprintf(cus, sizeof cus, "%s\\custody.txt", WORK); write_texts(rep, cus, NULL, 0, 0);

  if (OPT_NOARC) { printf("\nNo archive requested. Working folder (NOT encrypted): %s\n", WORK); return 0; }
  say("Creating encrypted archive (7-Zip AES-256, file names encrypted) ...");
  snprintf(ARC, sizeof ARC, "%s\\%s.7z", OUTBASE, NAME); char cmd[4 * PM], split[16] = "";
  { wchar_t root[PM], fsn[64] = L""; wcscpy(root, wo); wchar_t *c = wcschr(root, L'\\'); if (c && root[1] == L':') { root[3] = 0; GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fsn, 64); if (!_wcsicmp(fsn, L"FAT") || !_wcsicmp(fsn, L"FAT32")) strcpy(split, "-v3900m "); } }
  snprintf(cmd, sizeof cmd, "\"%s\" a -t7z -mx=5 -mhe=on -bd %s\"-p%s\" \"%s\" \"%s\"", Z7, split, PW, ARC, NAME); DWORD rc = 1; char zlog[PM]; snprintf(zlog, sizeof zlog, "%s\\7za-create.txt", OUTBASE);
  int zr = run(cmd, zlog, OUTBASE, 6 * 3600, &rc); int arc_ok = 0; char sha[65] = "", md5[33] = ""; uint64_t asz = 0; char first[PM + 8];
  snprintf(first, sizeof first, "%s%s", ARC, split[0] ? ".001" : "");          /* FAT target: 7-Zip writes NAME.7z.001, .002, ... */
  if (zr == 0 && rc == 0) { snprintf(cmd, sizeof cmd, "\"%s\" t -bd \"-p%s\" \"%s\"", Z7, PW, first); snprintf(zlog, sizeof zlog, "%s\\7za-test.txt", OUTBASE); if (run(cmd, zlog, OUTBASE, 6 * 3600, &rc) == 0 && rc == 0) arc_ok = 1; }
  if (!arc_ok) { fprintf(stderr, "ARCHIVE FAILED (7za exit %lu). The working folder is kept, NOT encrypted: %s\n", (unsigned long)rc, WORK); return 6; }
  char repo[PM], cuso[PM], shaf[PM]; snprintf(repo, sizeof repo, "%s\\%s.report.txt", OUTBASE, NAME); snprintf(cuso, sizeof cuso, "%s\\%s.custody.txt", OUTBASE, NAME); snprintf(shaf, sizeof shaf, "%s\\%s.sha256", OUTBASE, NAME);
  FILE *sf = fopen_u(shaf, L"wb"); char shalist[PM] = "";
  if (!split[0]) { file_hash(ARC, sha, md5, &asz); if (sf) fprintf(sf, "%s  %s.7z\n", sha, NAME); }
  else for (int part = 1; part < 1000; part++) { char pp[PM + 8], h1[65], h2[33]; uint64_t sz1 = 0; snprintf(pp, sizeof pp, "%s.%03d", ARC, part); if (file_hash(pp, h1, h2, &sz1) != 0) break;
    asz += sz1; if (part == 1) snprintf(sha, sizeof sha, "%s", h1); if (sf) fprintf(sf, "%s  %s.7z.%03d\n", h1, NAME, part); snprintf(shalist, sizeof shalist, "%d part(s), SHA-256 of each in the .sha256 file", part); }
  if (sf) fclose(sf);
  if (shalist[0]) say("FAT target: %s", shalist);
  write_texts(repo, cuso, sha, asz, arc_ok);
  if (!OPT_KEEPWORK) { rmtree(WORK); }
  { char hs[32]; human(asz, hs, 32); printf("\n==============================================================================\n [C0F] COLLECTION FINISHED - status: %s\n", N_FAIL ? "WITH FAILURES (see failures.csv inside the archive)" : N_PART ? "PARTIAL" : "COMPLETE");
    printf(" Evidence archive : %s   size: %s\n SHA-256          : %s\n Report (readable): %s\n Custody summary  : %s\n", ARC, hs, sha, repo, cuso);
    if (!strcmp(PW_SRC, "short hostname")) printf(" Archive password : the short hostname of this system: %s\n", PW); else printf(" Archive password : set by %s\n", PW_SRC);
    printf(" Collected: %d   Empty: %d   Not found / not applicable: %d   Failed/timeout: %d   Partial: %d\n==============================================================================\n", N_OK, N_EMPTY, N_NOTFOUND, N_FAIL, N_PART); }
  return N_FAIL ? 1 : 0;
}
