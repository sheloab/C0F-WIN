/* analysis.inc - second-pass analysis over what the collection already holds (runs after the MFT and USN steps):
 *   parsed\antiforensics.csv          indicators that someone tried to hide traces (every check is listed, also when nothing was found)
 *   parsed\timestomp-candidates.csv   MFT records whose $STANDARD_INFORMATION creation time is before the $FILE_NAME one and has no sub-second part
 *   parsed\programs-analysis.csv      every program path seen as executed (Amcache, ShimCache, BAM) with where it lives and whether an installer registered it
 * These are indicators for an analyst to check, not proof: normal software can trigger some of them. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"
#define AN_MAXF 40
static int csv_split(char *line, char **f, int maxf) {          /* in place; handles "quoted, fields" and "" escapes */
  int n = 0; char *p = line; while (*p && n < maxf) {
    if (*p == '"') { p++; f[n++] = p; char *w = p; while (*p) { if (*p == '"') { if (p[1] == '"') { *w++ = '"'; p += 2; continue; } p++; break; } *w++ = *p++; } *w = 0; if (*p == ',') p++; }
    else { f[n++] = p; while (*p && *p != ',') p++; if (*p == ',') { *p = 0; p++; } } }
  return n;
}
static char *line_read(FILE *f, char **buf, size_t *cap) {
  size_t n = 0; int c; if (!*buf) { *cap = 1 << 16; *buf = (char *)malloc(*cap); if (!*buf) return NULL; }
  while ((c = fgetc(f)) != EOF) { if (c == '\n') break; if (n + 2 >= *cap) { if (*cap > (64u << 20)) { continue; } *cap *= 2; char *t = (char *)realloc(*buf, *cap); if (!t) return NULL; *buf = t; } (*buf)[n++] = (char)c; }
  if (c == EOF && n == 0) return NULL; while (n && (*buf)[n - 1] == '\r') n--; (*buf)[n] = 0; return *buf;
}
static int col_of(char **f, int n, const char *name) { for (int i = 0; i < n; i++) if (!strcmp(f[i], name)) return i; return -1; }
static void lower(char *s) { for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s += 32; }
static int reg_dw(HKEY root, const char *sub, const char *name, DWORD *out) {
  wchar_t ws[400], wn[100]; u2w(sub, ws, 400); u2w(name, wn, 100); HKEY k; if (RegOpenKeyExW(root, ws, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 0;
  DWORD t = 0, v = 0, n = sizeof v; LONG r = RegQueryValueExW(k, wn, NULL, &t, (BYTE *)&v, &n); RegCloseKey(k); if (r != ERROR_SUCCESS || t != REG_DWORD) return 0; *out = v; return 1;
}
static int reg_nvalues(HKEY root, const char *sub) {
  wchar_t ws[400]; u2w(sub, ws, 400); HKEY k; if (RegOpenKeyExW(root, ws, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return -1;
  DWORD nv = 0; RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, &nv, NULL, NULL, NULL, NULL); RegCloseKey(k); return (int)nv;
}
static FILE *AF;
static void af(const char *check, const char *result, const char *sev, int count, const char *detail) {
  if (!AF) return; csvq(AF, check); fputc(',', AF); csvq(AF, result); fputc(',', AF); csvq(AF, sev); fprintf(AF, ",%d,", count); csvq(AF, detail); fputc('\n', AF);
}
/* programs table (hash set keyed by lower-case path without the drive) */
typedef struct { char *key, *path, *src, first[32], last[32], pub[96], sha1[48]; char drive; } prog_t;
static prog_t *PG; static int NPG, CPG; static int *PH; static int PHN;
static unsigned hstr(const char *s) { unsigned h = 2166136261u; for (; *s; s++) h = (h ^ (unsigned char)*s) * 16777619u; return h; }
static void prog_add(const char *path, const char *src, const char *when, const char *pub, const char *sha1) {
  char tmp[PM], key[PM]; snprintf(tmp, sizeof tmp, "%s", path); char drive = 0; const char *r = tmp;
  if (!_strnicmp(tmp, "\\Device\\HarddiskVolume", 22)) { r = tmp + 22; while (*r >= '0' && *r <= '9') r++; }
  else if (tmp[0] && tmp[1] == ':') { drive = (char)((tmp[0] >= 'a' && tmp[0] <= 'z') ? tmp[0] - 32 : tmp[0]); r = tmp + 2; }
  else if (!strncmp(tmp, "\\\\?\\", 4) && tmp[5] == ':') { drive = tmp[4]; r = tmp + 6; }
  snprintf(key, sizeof key, "%s", r); lower(key); if (!key[0]) return;
  if (!PH) { PHN = 1 << 16; PH = (int *)malloc(sizeof(int) * (size_t)PHN); if (!PH) return; memset(PH, 0xff, sizeof(int) * (size_t)PHN); }
  if (NPG * 2 >= PHN) return;                                    /* table full: stop adding (65k distinct programs is far above any real host) */
  unsigned h = hstr(key) & (unsigned)(PHN - 1); while (PH[h] >= 0) { prog_t *p = &PG[PH[h]]; if (!strcmp(p->key, key)) {
      if (!strstr(p->src, src)) { size_t l = strlen(p->src) + strlen(src) + 4; char *n2 = (char *)malloc(l); if (n2) { snprintf(n2, l, "%s, %s", p->src, src); free(p->src); p->src = n2; } }
      if (when && when[0]) { if (!p->first[0] || strcmp(when, p->first) < 0) snprintf(p->first, sizeof p->first, "%s", when); if (strcmp(when, p->last) > 0) snprintf(p->last, sizeof p->last, "%s", when); }
      if (!p->pub[0] && pub) snprintf(p->pub, sizeof p->pub, "%s", pub); if (!p->sha1[0] && sha1) snprintf(p->sha1, sizeof p->sha1, "%s", sha1); if (!p->drive) p->drive = drive; return; }
    h = (h + 1) & (unsigned)(PHN - 1); }
  if (NPG >= CPG) { CPG = CPG ? CPG * 2 : 4096; prog_t *t = (prog_t *)realloc(PG, sizeof(prog_t) * (size_t)CPG); if (!t) return; PG = t; }
  prog_t *p = &PG[NPG]; memset(p, 0, sizeof *p); p->key = _strdup(key); p->path = _strdup(path); p->src = _strdup(src); p->drive = drive;
  if (when && when[0]) { snprintf(p->first, sizeof p->first, "%s", when); snprintf(p->last, sizeof p->last, "%s", when); }
  if (pub) snprintf(p->pub, sizeof p->pub, "%s", pub); if (sha1) snprintf(p->sha1, sizeof p->sha1, "%s", sha1); PH[h] = NPG++;
}
typedef struct { char loc[64]; } instloc_t; static char (*INST)[PM]; static int NINST;
static void an_read_csv(const char *rel, void (*row)(char **, int, const int *), const char **want, int nw) {
  char p[PM]; snprintf(p, sizeof p, "%s\\%s", WORK, rel); FILE *f = fopen_u(p, L"rb"); if (!f) return; char *buf = NULL; size_t cap = 0; char *l = line_read(f, &buf, &cap); if (!l) { fclose(f); free(buf); return; }
  if ((unsigned char)l[0] == 0xEF) memmove(l, l + 3, strlen(l) - 2);
  char *hf[AN_MAXF]; int hn = csv_split(l, hf, AN_MAXF); int idx[8]; for (int i = 0; i < nw && i < 8; i++) idx[i] = col_of(hf, hn, want[i]);
  while ((l = line_read(f, &buf, &cap)) != NULL) { char *ff[AN_MAXF]; int n = csv_split(l, ff, AN_MAXF); row(ff, n, idx); }
  fclose(f); free(buf);
}
#define FLD(i) ((idx[i] >= 0 && idx[i] < n) ? ff[idx[i]] : "")
static void r_amcache(char **ff, int n, const int *idx) { prog_add(FLD(0), "Amcache", FLD(3), FLD(2), FLD(1)); }
static void r_bam(char **ff, int n, const int *idx) { prog_add(FLD(0), "BAM", FLD(1), NULL, NULL); }
static void r_shim(char **ff, int n, const int *idx) { prog_add(FLD(0), "ShimCache", "", NULL, NULL); (void)FLD(1); }
static void r_inst(char **ff, int n, const int *idx) { const char *l = FLD(0); if (strlen(l) > 8 && NINST < 4000) { if (!INST) INST = (char (*)[PM])malloc(sizeof(char[PM]) * 4000); if (INST) { snprintf(INST[NINST], PM, "%s", l); lower(INST[NINST]); size_t k = strlen(INST[NINST]); while (k && INST[NINST][k - 1] == '\\') INST[NINST][--k] = 0; NINST++; } } }
static const char *TOOLS[][2] = { { "sdelete", "secure file wiper (Sysinternals)" }, { "eraser", "secure file wiper" }, { "ccleaner", "system cleaner" }, { "bleachbit", "system cleaner" }, { "privazer", "system cleaner" },
  { "evidence eliminator", "anti-forensics cleaner" }, { "timestomp", "timestamp changer" }, { "wevtutil", "event log tool (can clear logs)" }, { "cipher.exe", "cipher /w overwrites free space" }, { "vssadmin", "shadow copy tool (can delete shadow copies)" },
  { "fsutil", "fsutil can delete the USN journal" }, { "wipe", "wiper" }, { "shred", "wiper" }, { "wbadmin", "backup tool (can delete the catalog)" }, { "bcdedit", "boot settings tool (recovery can be disabled)" } };
static int an_class(const char *key, char *cls, size_t cn) {       /* returns 1 when the place is typical for software that was not installed */
  const char *k = key; snprintf(cls, cn, "other path");
  if (!strncmp(k, "\\windows\\", 9)) { snprintf(cls, cn, "Windows folder"); return 0; }
  if (!strncmp(k, "\\program files", 14)) { snprintf(cls, cn, "Program Files"); return 0; }
  if (!strncmp(k, "\\programdata\\", 13)) { snprintf(cls, cn, "ProgramData (writable)"); return 1; }
  if (!strncmp(k, "\\users\\public", 13)) { snprintf(cls, cn, "Public profile"); return 1; }
  if (!strncmp(k, "\\users\\", 7)) { const char *u = strchr(k + 7, '\\'); if (u) {
      if (!strncmp(u, "\\downloads\\", 11)) { snprintf(cls, cn, "user Downloads"); return 1; } if (!strncmp(u, "\\desktop\\", 9)) { snprintf(cls, cn, "user Desktop"); return 1; }
      if (!strncmp(u, "\\documents\\", 11)) { snprintf(cls, cn, "user Documents"); return 1; } if (strstr(u, "\\appdata\\local\\temp\\")) { snprintf(cls, cn, "user Temp"); return 1; }
      if (!strncmp(u, "\\appdata\\", 9)) { snprintf(cls, cn, "user AppData"); return 1; } } snprintf(cls, cn, "user profile"); return 1; }
  if (!strncmp(k, "\\temp\\", 6) || !strncmp(k, "\\tmp\\", 5)) { snprintf(cls, cn, "Temp folder"); return 1; }
  if (!strncmp(k, "\\$recycle.bin\\", 14)) { snprintf(cls, cn, "Recycle Bin"); return 1; }
  return 1;
}
static void an_programs(void) {
  static const char *wa[] = { "path", "sha1", "publisher", "key_last_write_utc" }; static const char *wb[] = { "path", "last_execution_utc" }; static const char *ws[] = { "path" }; static const char *wi[] = { "install_location" };
  an_read_csv("live\\installed-programs.csv", r_inst, wi, 1);
  an_read_csv("parsed\\amcache.csv", r_amcache, wa, 4);
  an_read_csv("parsed\\bam.csv", r_bam, wb, 2); an_read_csv("parsed\\shimcache.csv", r_shim, ws, 1);
  char p[PM]; snprintf(p, sizeof p, "%s\\parsed\\programs-analysis.csv", WORK); FILE *f = fopen_u(p, L"wb"); if (!f) return;
  fprintf(f, "path,seen_in,first_time_utc,last_time_utc,location,category,publisher,sha1\n"); int port = 0, total = 0, tool = 0;
  for (int i = 0; i < NPG; i++) { prog_t *g = &PG[i]; char cls[64]; int risky = an_class(g->key, cls, sizeof cls); int inst = 0;
    for (int q = 0; q < NINST && !inst; q++) { size_t L = strlen(INST[q]); const char *kk = g->key; char lk[PM]; snprintf(lk, sizeof lk, "%s", INST[q]); if (lk[1] == ':') memmove(lk, lk + 2, strlen(lk) - 1); L = strlen(lk); if (L > 6 && !strncmp(kk, lk, L)) inst = 1; }
    const char *cat = inst ? "installed (registered by an installer)" : (risky ? "not installed / portable (runs from a user-writable or unusual place)" : "system or program-files location");
    if (!inst && risky) port++; total++;
    char loc[100]; snprintf(loc, sizeof loc, "%s%s", cls, (g->drive && g->drive != 'C') ? " on drive " : ""); if (g->drive && g->drive != 'C') { size_t l = strlen(loc); snprintf(loc + l, sizeof loc - l, "%c:", g->drive); }
    csvq(f, g->path); fputc(',', f); csvq(f, g->src); fputc(',', f); csvq(f, g->first); fputc(',', f); csvq(f, g->last); fputc(',', f); csvq(f, loc); fputc(',', f); csvq(f, cat); fputc(',', f); csvq(f, g->pub); fputc(',', f); csvq(f, g->sha1); fputc('\n', f);
    const char *base = strrchr(g->key, '\\'); base = base ? base + 1 : g->key; for (size_t t = 0; t < sizeof TOOLS / sizeof TOOLS[0]; t++) if (strstr(base, TOOLS[t][0])) { char d[PM + 80]; snprintf(d, sizeof d, "%s: %s (%s)", g->path, TOOLS[t][1], g->src); af("anti-forensic tool seen as executed", "FOUND", !strcmp(TOOLS[t][0], "wevtutil") || !strcmp(TOOLS[t][0], "vssadmin") || !strcmp(TOOLS[t][0], "fsutil") || !strcmp(TOOLS[t][0], "cipher.exe") || !strcmp(TOOLS[t][0], "wbadmin") || !strcmp(TOOLS[t][0], "bcdedit") ? "low" : "medium", 1, d); tool++; break; } }
  fclose(f); char d[200]; snprintf(d, sizeof d, "%d program paths seen as executed, %d of them look portable / not installed (see parsed\\programs-analysis.csv)", total, port);
  af("programs run from user-writable or unusual places", port ? "FOUND" : "not found", port ? "info" : "none", port, d);
  if (!tool) af("anti-forensic tool seen as executed", "not found", "none", 0, "no wiper, cleaner or log-clearing tool name among Amcache, ShimCache and BAM paths");
  item("PARSE-PROGS", "executed-program analysis: installed versus portable, where they run from", total ? "OK" : "EMPTY", d);
}
static void an_events(void) {
  char p[PM]; snprintf(p, sizeof p, "%s\\parsed\\events-highlights.csv", WORK); FILE *f = fopen_u(p, L"rb"); if (!f) { af("event log cleared (Security 1102, System 104)", "cannot check", "none", 0, "events-highlights.csv missing"); return; }
  char *buf = NULL; size_t cap = 0; char *l = line_read(f, &buf, &cap); if (l && (unsigned char)l[0] == 0xEF) memmove(l, l + 3, strlen(l) - 2); int c1102 = 0, c104 = 0, c4616 = 0, c1100 = 0; char l1102[32] = "", l104[32] = "", l4616[32] = "", l1100[32] = "";
  while ((l = line_read(f, &buf, &cap)) != NULL) { char *ff[16]; int n = csv_split(l, ff, 8); if (n < 7) continue; int id = atoi(ff[3]); const char *ch = ff[6];
    if (id == 1102 && strstr(ch, "Security")) { c1102++; snprintf(l1102, sizeof l1102, "%s", ff[2]); } else if (id == 104 && strstr(ch, "System")) { c104++; snprintf(l104, sizeof l104, "%s", ff[2]); }
    else if (id == 4616 && strstr(ch, "Security")) { c4616++; snprintf(l4616, sizeof l4616, "%s", ff[2]); } else if (id == 1100 && strstr(ch, "Security")) { c1100++; snprintf(l1100, sizeof l1100, "%s", ff[2]); } }
  fclose(f); free(buf); char d[200];
  snprintf(d, sizeof d, "%d event(s), last %s: the Security log was cleared", c1102, l1102[0] ? l1102 : "-"); af("Security log cleared (event 1102)", c1102 ? "FOUND" : "not found", c1102 ? "high" : "none", c1102, c1102 ? d : "no event 1102 in the collected Security log");
  snprintf(d, sizeof d, "%d event(s), last %s: a log was cleared (see the event data for which one)", c104, l104[0] ? l104 : "-"); af("log cleared (System event 104)", c104 ? "FOUND" : "not found", c104 ? "high" : "none", c104, c104 ? d : "no event 104 in the collected System log");
  snprintf(d, sizeof d, "%d event(s), last %s: the system time was changed (can shift timestamps)", c4616, l4616[0] ? l4616 : "-"); af("system time changed (Security 4616)", c4616 ? "FOUND" : "not found", c4616 ? "medium" : "none", c4616, c4616 ? d : "no event 4616 (needs the audit policy for system integrity)");
  snprintf(d, sizeof d, "%d event(s), last %s: the event log service shut down", c1100, l1100[0] ? l1100 : "-"); af("event log service shut down (Security 1100)", c1100 ? "FOUND" : "not found", c1100 ? "medium" : "none", c1100, c1100 ? d : "no event 1100");
}
static void an_registry(void) {
  DWORD v; char d[240];
  if (reg_dw(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", "EnablePrefetcher", &v)) { snprintf(d, sizeof d, "EnablePrefetcher = %lu (0 = Prefetch off; Windows Server has it off by default)", (unsigned long)v); af("Prefetch disabled", v == 0 ? "FOUND" : "not found", v == 0 ? "low" : "none", v == 0, d); }
  else af("Prefetch disabled", "cannot check", "none", 0, "EnablePrefetcher value not present");
  if (reg_dw(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\FileSystem", "NtfsDisableLastAccessUpdate", &v)) { int off = (v & 1) && !(v & 0x80000000u); snprintf(d, sizeof d, "NtfsDisableLastAccessUpdate = 0x%08lx (last-access times %s)", (unsigned long)v, off ? "are NOT updated: access times are not evidence" : "managed by Windows"); af("last-access time updates disabled", off ? "FOUND" : "not found", off ? "low" : "none", off, d); }
  else af("last-access time updates disabled", "cannot check", "none", 0, "value not present");
  if (reg_dw(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security", "MaxSize", &v)) { snprintf(d, sizeof d, "Security log MaxSize = %lu bytes (a very small size makes the log wrap quickly)", (unsigned long)v); af("Security log size very small", v < 1048576 ? "FOUND" : "not found", v < 1048576 ? "medium" : "none", v < 1048576, d); }
  else af("Security log size very small", "cannot check", "none", 0, "MaxSize value not present (default size)");
  if (reg_dw(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware", &v)) { af("Defender switched off by policy", v ? "FOUND" : "not found", v ? "high" : "none", (int)(v != 0), "policy DisableAntiSpyware"); } else af("Defender switched off by policy", "not found", "none", 0, "policy value not set");
  if (reg_dw(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring", &v)) { af("Defender real-time protection off by policy", v ? "FOUND" : "not found", v ? "high" : "none", (int)(v != 0), "policy DisableRealtimeMonitoring"); } else af("Defender real-time protection off by policy", "not found", "none", 0, "policy value not set");
  int ex = reg_nvalues(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths"); int ex2 = reg_nvalues(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes");
  snprintf(d, sizeof d, "%d path exclusion(s), %d process exclusion(s) (Tamper Protection can hide them from this check)", ex < 0 ? 0 : ex, ex2 < 0 ? 0 : ex2); af("Defender exclusions", (ex > 0 || ex2 > 0) ? "FOUND" : "not found", (ex > 0 || ex2 > 0) ? "medium" : "none", (ex > 0 ? ex : 0) + (ex2 > 0 ? ex2 : 0), d);
}
static void an_shadow(void) {
  char out[PM], cmd[PM * 2]; DWORD rc = 1; snprintf(out, sizeof out, "%s\\live\\shadow-copies.txt", WORK); snprintf(cmd, sizeof cmd, "vssadmin list shadows"); int r = run(cmd, out, NULL, 60, &rc);
  if (r < 0 || r == 1) { af("volume shadow copies", "cannot check", "none", 0, "vssadmin did not run"); return; }
  FILE *f = fopen_u(out, L"rb"); int cnt = 0; if (f) { char l[512]; while (fgets(l, sizeof l, f)) if (strstr(l, "Shadow Copy ID")) cnt++; fclose(f); }
  char d[160]; snprintf(d, sizeof d, "%d shadow copy(ies) present (none on a host that normally has them can mean they were deleted; see live\\shadow-copies.txt)", cnt); af("volume shadow copies", cnt ? "present" : "none present", "info", cnt, d);
}
static void an_timestomp(void) {
  char p[PM]; snprintf(p, sizeof p, "%s\\raw\\mft\\%c_mft.csv", WORK, DRV[0]); FILE *f = fopen_u(p, L"rb"); if (!f) { af("timestamp tampering ($SI creation before $FN creation)", "cannot check", "none", 0, "MFT listing not collected"); return; }
  char *buf = NULL; size_t cap = 0; char *l = line_read(f, &buf, &cap); if (!l) { fclose(f); return; } if ((unsigned char)l[0] == 0xEF) memmove(l, l + 3, strlen(l) - 2);
  char *hf[AN_MAXF]; int hn = csv_split(l, hf, AN_MAXF); int ip = col_of(hf, hn, "path"), iu = col_of(hf, hn, "in_use"), ic = col_of(hf, hn, "si_created"), ifc = col_of(hf, hn, "fn_created"), im = col_of(hf, hn, "si_modified"), ifm = col_of(hf, hn, "fn_modified"), ib = col_of(hf, hn, "si_created_before_fn_created"), ins = col_of(hf, hn, "si_created_no_subsecond");
  if (ip < 0 || ib < 0 || ins < 0) { fclose(f); free(buf); af("timestamp tampering ($SI creation before $FN creation)", "cannot check", "none", 0, "MFT listing has no comparison columns"); return; }
  char o[PM]; snprintf(o, sizeof o, "%s\\parsed\\timestomp-candidates.csv", WORK); FILE *g = fopen_u(o, L"wb"); if (g) fprintf(g, "path,si_created,fn_created,si_modified,fn_modified\n");
  long both = 0, before = 0, listed = 0, outside = 0;
  while ((l = line_read(f, &buf, &cap)) != NULL) { char *ff[AN_MAXF]; int n = csv_split(l, ff, AN_MAXF); if (n <= ip || n <= ib || n <= ins) continue; if (iu >= 0 && n > iu && ff[iu][0] == '0') continue;
    int b = ff[ib][0] == '1', s = ff[ins][0] == '1'; if (b) before++; if (b && s) { both++; if (_strnicmp(ff[ip] + (ff[ip][1] == ':' ? 2 : 0), "\\Windows\\", 9)) outside++;
      if (g && listed < 5000) { listed++; csvq(g, ff[ip]); fputc(',', g); csvq(g, ic >= 0 && n > ic ? ff[ic] : ""); fputc(',', g); csvq(g, ifc >= 0 && n > ifc ? ff[ifc] : ""); fputc(',', g); csvq(g, im >= 0 && n > im ? ff[im] : ""); fputc(',', g); csvq(g, ifm >= 0 && n > ifm ? ff[ifm] : ""); fputc('\n', g); } } }
  fclose(f); free(buf); if (g) fclose(g); char d[300];
  snprintf(d, sizeof d, "%ld in-use records have $SI creation before $FN creation (normal for copied or moved files); %ld of those also have a creation time with no sub-second part (typical of a time-setting tool), %ld outside \\Windows; list in parsed\\timestomp-candidates.csv", before, both, outside);
  af("timestamp tampering ($SI creation before $FN creation)", outside ? "FOUND" : "not found", outside ? "medium" : "none", (int)outside, d);
}
static void analyze_all(void) {
  char p[PM]; snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\parsed\\antiforensics.csv", WORK); AF = fopen_u(p, L"wb");
  if (!AF) { item("PARSE-ANTIFOR", "anti-forensics indicators", "FAILED", "cannot write parsed\\antiforensics.csv"); return; }
  fprintf(AF, "check,result,severity,count,detail\n");
  an_events(); an_registry(); an_shadow(); an_timestomp(); an_programs(); fclose(AF); AF = NULL;
  /* summary for items.csv */
  snprintf(p, sizeof p, "%s\\parsed\\antiforensics.csv", WORK); FILE *f = fopen_u(p, L"rb"); int found = 0, rows = 0; if (f) { char l[1200]; while (fgets(l, sizeof l, f)) { rows++; if (strstr(l, ",\"FOUND\",")) found++; } fclose(f); rows--; }
  char d[200]; snprintf(d, sizeof d, "%d checks, %d with a finding (indicators for the analyst, not proof); parsed\\antiforensics.csv", rows, found); item("PARSE-ANTIFOR", "anti-forensics indicators (log clearing, timestamp tampering, wipers, Defender, shadow copies)", "OK", d);
}
#pragma GCC diagnostic pop
