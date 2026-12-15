/* live2.inc - more live data, all through documented Windows APIs, written as CSV. Included by c0f.c. */
#include <lm.h>

/* ---------------------------------------------------------------- registry */
static void reg_data(DWORD type, const BYTE *d, DWORD n, char *o, size_t on) {
  o[0] = 0;
  if ((type == REG_SZ || type == REG_EXPAND_SZ) && n >= 2) { wchar_t t[2048]; DWORD m = n / 2 < 2047 ? n / 2 : 2047; memcpy(t, d, m * 2); t[m] = 0; w2u(t, o, (int)on); }
  else if (type == REG_DWORD && n >= 4) { DWORD v; memcpy(&v, d, 4); snprintf(o, on, "%lu", (unsigned long)v); }
  else if (type == REG_QWORD && n >= 8) { unsigned long long v; memcpy(&v, d, 8); snprintf(o, on, "%llu", v); }
  else if (type == REG_MULTI_SZ && n >= 2) { wchar_t t[2048]; DWORD m = n / 2 < 2047 ? n / 2 : 2047; memcpy(t, d, m * 2); t[m] = 0; wchar_t *p = t; char one[512]; size_t used = 0;
    while (*p && used + 4 < on) { w2u(p, one, sizeof one); used += (size_t)snprintf(o + used, on - used, "%s%s", used ? " | " : "", one); p += wcslen(p) + 1; } }
  else { size_t used = 0; for (DWORD i = 0; i < n && i < 64 && used + 4 < on; i++) used += (size_t)snprintf(o + used, on - used, "%02x", d[i]); if (n > 64) snprintf(o + used, on - used, "...(%lu bytes)", (unsigned long)n); }
}
static int reg_dump(FILE *f, HKEY root, const char *rootname, const char *path, REGSAM view, int depth) {
  wchar_t wp[1040]; u2w(path, wp, 1040); HKEY k; int rows = 0; if (RegOpenKeyExW(root, wp, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return 0;
  DWORD nsub = 0, maxsub = 0, nval = 0, maxname = 0, maxdata = 0; RegQueryInfoKeyW(k, NULL, NULL, NULL, &nsub, &maxsub, NULL, &nval, &maxname, &maxdata, NULL, NULL);
  if (maxdata > 65536) maxdata = 65536;
  wchar_t *wn = (wchar_t *)malloc((maxname + 2) * sizeof(wchar_t)); BYTE *dt = (BYTE *)malloc(maxdata + 8); char nm[1040], da[4096];
  for (DWORD i = 0; wn && dt && i < nval; i++) { DWORD nl = maxname + 1, dl = maxdata, ty = 0; LONG r = RegEnumValueW(k, i, wn, &nl, NULL, &ty, dt, &dl); if (r != ERROR_SUCCESS && r != ERROR_MORE_DATA) continue;
    w2u(wn, nm, sizeof nm); reg_data(ty, dt, dl, da, sizeof da);
    fprintf(f, "%s,%s,", rootname, view == KEY_WOW64_32KEY ? "32" : "64"); csvq(f, path); fputc(',', f); csvq(f, nm[0] ? nm : "(Default)"); fprintf(f, ",%lu,", (unsigned long)ty); csvq(f, da); fputc('\n', f); rows++; }
  free(wn); free(dt);
  if (depth > 0) for (DWORD i = 0; i < nsub; i++) { wchar_t sn[512]; DWORD sl = 512; if (RegEnumKeyExW(k, i, sn, &sl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) continue;
    char s8[1040], sub[2200]; w2u(sn, s8, sizeof s8); snprintf(sub, sizeof sub, "%s\\%s", path, s8); rows += reg_dump(f, root, rootname, sub, view, depth - 1); }
  RegCloseKey(k); return rows;
}
typedef struct { const char *path; int depth, both; } rk;
static const rk HKLM_KEYS[] = {
  { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce", 0, 1 },
  { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", 0, 0 },
  { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, 0 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0, 1 },
  { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options", 1, 1 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit", 1, 0 },
  { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 1, 0 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles", 1, 0 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost", 0, 0 },
  { "SOFTWARE\\Microsoft\\Active Setup\\Installed Components", 1, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects", 1, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellExecuteHooks", 0, 1 },
  { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", 1, 0 },
  { "SOFTWARE\\Microsoft\\Windows Defender", 0, 0 }, { "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions", 2, 0 }, { "SOFTWARE\\Policies\\Microsoft\\Windows Defender", 3, 0 }, { "SOFTWARE\\Policies\\Microsoft\\Windows", 2, 0 },
  { "SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\Lsa", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders", 0, 0 },
  { "SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors", 1, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\SafeBoot", 1, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\Terminal Server", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\ComputerName", 1, 0 },
  { "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\FileSystem", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\CrashControl", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", 1, 0 },
  { "SYSTEM\\CurrentControlSet\\Services\\PortProxy", 3, 0 }, { "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy", 2, 0 }, { "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", 1, 0 },
  { "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Shares", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Services\\W32Time", 2, 0 }, { "SYSTEM\\MountedDevices", 0, 0 }, { "SYSTEM\\Select", 0, 0 },
  { "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", 3, 0 }, { "SYSTEM\\CurrentControlSet\\Enum\\USB", 3, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\ProductOptions", 0, 0 },
};
static const rk HKU_KEYS[] = {
  { "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0, 0 }, { "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0, 0 },
  { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", 0, 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", 0, 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Map Network Drive MRU", 0, 0 },
  { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist", 2, 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", 0, 0 },
  { "Software\\Microsoft\\Terminal Server Client\\Servers", 2, 0 }, { "Software\\Microsoft\\Terminal Server Client\\Default", 0, 0 }, { "Software\\Microsoft\\Command Processor", 0, 0 },
  { "Software\\Classes\\ms-settings\\shell\\open\\command", 2, 0 }, { "Software\\Classes\\mscfile\\shell\\open\\command", 2, 0 }, { "Environment", 0, 0 },
};
static int hku_sids(wchar_t sid[][200], int max) {          /* loaded user hives (not the _Classes copies) */
  HKEY k; int n = 0; if (RegOpenKeyExW(HKEY_USERS, NULL, 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
  for (DWORD i = 0; n < max; i++) { wchar_t nm[200]; DWORD l = 200; if (RegEnumKeyExW(k, i, nm, &l, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
    if (l > 8 && wcsstr(nm, L"_Classes")) { continue; }
    if (!wcsncmp(nm, L"S-1-5-", 6) || !wcscmp(nm, L".DEFAULT")) { wcscpy(sid[n++], nm); } }
  RegCloseKey(k); return n;
}
static void live_registry(void) {
  FILE *f = csvopen("registry-live.csv", "root,view,key,value_name,type,data"); if (!f) { item("LIVE-REG", "autostart and security registry values", "FAILED", "cannot write"); return; }
  int rows = 0; for (size_t i = 0; i < sizeof HKLM_KEYS / sizeof HKLM_KEYS[0]; i++) { rows += reg_dump(f, HKEY_LOCAL_MACHINE, "HKLM", HKLM_KEYS[i].path, KEY_WOW64_64KEY, HKLM_KEYS[i].depth);
    if (HKLM_KEYS[i].both && IS64) rows += reg_dump(f, HKEY_LOCAL_MACHINE, "HKLM", HKLM_KEYS[i].path, KEY_WOW64_32KEY, HKLM_KEYS[i].depth); }
  static wchar_t sid[64][200]; int ns = hku_sids(sid, 64);
  for (int s = 0; s < ns; s++) { char s8[200], rn[260]; w2u(sid[s], s8, sizeof s8); snprintf(rn, sizeof rn, "HKU\\%s", s8);
    for (size_t i = 0; i < sizeof HKU_KEYS / sizeof HKU_KEYS[0]; i++) {
      { char key[1300]; snprintf(key, sizeof key, "%s\\%s", s8, HKU_KEYS[i].path); rows += reg_dump(f, HKEY_USERS, rn, key, 0, HKU_KEYS[i].depth); } } }
  fclose(f); char d[140]; snprintf(d, sizeof d, "registry-live.csv, %d values; %d loaded user hive(s); users that are not logged in are covered by the raw NTUSER.DAT copies", rows, ns);
  item("LIVE-REG", "autostart and security-relevant registry values", rows ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- installed programs */
static int prog_scan(FILE *f, HKEY root, const char *src, const char *path, REGSAM view) {
  wchar_t wp[1040]; u2w(path, wp, 1040); HKEY k; int n = 0; if (RegOpenKeyExW(root, wp, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return 0;
  for (DWORD i = 0;; i++) { wchar_t sn[512]; DWORD sl = 512; if (RegEnumKeyExW(k, i, sn, &sl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
    HKEY s; if (RegOpenKeyExW(k, sn, 0, KEY_READ | view, &s) != ERROR_SUCCESS) continue; static const wchar_t *vn[] = { L"DisplayName", L"DisplayVersion", L"Publisher", L"InstallDate", L"InstallLocation", L"UninstallString" }; char v[6][1024]; int have = 0;
    for (int j = 0; j < 6; j++) { v[j][0] = 0; wchar_t b[1024]; DWORD sz = sizeof b - 2, ty = 0; if (RegQueryValueExW(s, vn[j], NULL, &ty, (BYTE *)b, &sz) == ERROR_SUCCESS && (ty == REG_SZ || ty == REG_EXPAND_SZ)) { b[sz / 2 < 1023 ? sz / 2 : 1023] = 0; w2u(b, v[j], sizeof v[j]); if (j == 0 || j == 5) have = 1; } }
    RegCloseKey(s); if (!have) continue; char k8[600]; w2u(sn, k8, sizeof k8);
    csvq(f, src); fputc(',', f); csvq(f, k8); for (int j = 0; j < 6; j++) { fputc(',', f); csvq(f, v[j]); } fputc('\n', f); n++; }
  RegCloseKey(k); return n;
}
static void live_programs(void) {
  FILE *f = csvopen("installed-programs.csv", "source,key,display_name,version,publisher,install_date,install_location,uninstall_string"); if (!f) { item("LIVE-PROG", "installed programs", "FAILED", "cannot write"); return; }
  const char *u = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"; int n = prog_scan(f, HKEY_LOCAL_MACHINE, "HKLM", u, KEY_WOW64_64KEY);
  if (IS64) n += prog_scan(f, HKEY_LOCAL_MACHINE, "HKLM-32bit", u, KEY_WOW64_32KEY);
  static wchar_t sid[64][200]; int ns = hku_sids(sid, 64); for (int s = 0; s < ns; s++) { char s8[200], rn[260], p[600]; w2u(sid[s], s8, sizeof s8); snprintf(rn, sizeof rn, "HKU\\%s", s8); snprintf(p, sizeof p, "%s\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", s8); n += prog_scan(f, HKEY_USERS, rn, p, 0); }
  fclose(f); char d[80]; snprintf(d, sizeof d, "installed-programs.csv, %d entries", n); item("LIVE-PROG", "installed programs (Uninstall keys)", n ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- accounts, groups, shares, sessions */
static void live_accounts(void) {
  HMODULE m = LoadLibraryA("netapi32.dll"); if (!m) { item("LIVE-ACC", "local accounts and groups", "FAILED", "netapi32 missing"); return; }
  typedef NET_API_STATUS (WINAPI *ue_t)(LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD); typedef NET_API_STATUS (WINAPI *fr_t)(LPVOID);
  typedef NET_API_STATUS (WINAPI *ge_t)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, PDWORD_PTR); typedef NET_API_STATUS (WINAPI *gm_t)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, PDWORD_PTR);
  ue_t ue = (ue_t)(void *)GetProcAddress(m, "NetUserEnum"); fr_t fr = (fr_t)(void *)GetProcAddress(m, "NetApiBufferFree"); ge_t ge = (ge_t)(void *)GetProcAddress(m, "NetLocalGroupEnum"); gm_t gm = (gm_t)(void *)GetProcAddress(m, "NetLocalGroupGetMembers");
  FILE *f = csvopen("accounts.csv", "name,enabled,privilege,password_age_days,last_logon,logon_count,bad_password_count,full_name,comment,flags"); int nu = 0;
  if (f && ue && fr) { LPBYTE b = NULL; DWORD er = 0, tot = 0, resume = 0; if (ue(NULL, 2, 0, &b, MAX_PREFERRED_LENGTH, &er, &tot, &resume) == NERR_Success && b) { USER_INFO_2 *u = (USER_INFO_2 *)b; static const char *pr[] = { "guest", "user", "administrator" };
      for (DWORD i = 0; i < er; i++, nu++) { char a[400], fn[400], cm[600], ll[40] = ""; w2u(u[i].usri2_name, a, sizeof a); w2u(u[i].usri2_full_name ? u[i].usri2_full_name : L"", fn, sizeof fn); w2u(u[i].usri2_comment ? u[i].usri2_comment : L"", cm, sizeof cm);
        if (u[i].usri2_last_logon) { time_t t = (time_t)u[i].usri2_last_logon; struct tm *g = gmtime(&t); if (g) strftime(ll, sizeof ll, "%Y-%m-%dT%H:%M:%SZ", g); }
        csvq(f, a); fprintf(f, ",%s,%s,%lu,%s,%lu,%lu,", (u[i].usri2_flags & UF_ACCOUNTDISABLE) ? "no" : "yes", u[i].usri2_priv < 3 ? pr[u[i].usri2_priv] : "?", (unsigned long)(u[i].usri2_password_age / 86400), ll, (unsigned long)u[i].usri2_num_logons, (unsigned long)u[i].usri2_bad_pw_count);
        csvq(f, fn); fputc(',', f); csvq(f, cm); fprintf(f, ",0x%lx\n", (unsigned long)u[i].usri2_flags); } fr(b); } }
  if (f) fclose(f);
  FILE *g = csvopen("group-members.csv", "group,member,member_kind"); int ng = 0, nm = 0;
  if (g && ge && gm && fr) { LPBYTE b = NULL; DWORD er = 0, tot = 0; DWORD_PTR res = 0; if (ge(NULL, 0, &b, MAX_PREFERRED_LENGTH, &er, &tot, &res) == NERR_Success && b) { LOCALGROUP_INFO_0 *gi = (LOCALGROUP_INFO_0 *)b;
      for (DWORD i = 0; i < er; i++, ng++) { char gn[300]; w2u(gi[i].lgrpi0_name, gn, sizeof gn); LPBYTE mb = NULL; DWORD me = 0, mt = 0; DWORD_PTR mr = 0;
        if (gm(NULL, gi[i].lgrpi0_name, 3, &mb, MAX_PREFERRED_LENGTH, &me, &mt, &mr) == NERR_Success && mb) { LOCALGROUP_MEMBERS_INFO_3 *mi = (LOCALGROUP_MEMBERS_INFO_3 *)mb; for (DWORD j = 0; j < me; j++, nm++) { char mn[400]; w2u(mi[j].lgrmi3_domainandname, mn, sizeof mn); csvq(g, gn); fputc(',', g); csvq(g, mn); fputs(",\n", g); } fr(mb); } }
      fr(b); } }
  if (g) { fclose(g); }
  FreeLibrary(m);
  char d[120]; snprintf(d, sizeof d, "accounts.csv %d users; group-members.csv %d groups, %d memberships", nu, ng, nm); item("LIVE-ACC", "local accounts, groups and group members", nu ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- extra network tables */
static void live_network2(void) {
  HMODULE m = LoadLibraryA("iphlpapi.dll"); if (!m) { item("LIVE-NET2", "adapters, ARP, routes", "FAILED", "iphlpapi missing"); return; }
  int na = 0, nr = 0, nd = 0, ns = 0, nw = 0; char a[24], b[24], c[24];
  typedef DWORD (WINAPI *gai_t)(PIP_ADAPTER_INFO, PULONG); gai_t gai = (gai_t)(void *)GetProcAddress(m, "GetAdaptersInfo");
  FILE *f = csvopen("adapters.csv", "name,description,mac,ip,mask,gateway,dhcp_enabled,dhcp_server");
  if (f && gai) { ULONG sz = 0; gai(NULL, &sz); IP_ADAPTER_INFO *ai = (IP_ADAPTER_INFO *)malloc(sz + 4096); if (ai && gai(ai, &sz) == NO_ERROR) for (IP_ADAPTER_INFO *p = ai; p; p = p->Next, na++) {
      char mac[40] = ""; for (UINT i = 0; i < p->AddressLength && i < 8; i++) snprintf(mac + strlen(mac), sizeof mac - strlen(mac), "%s%02x", i ? ":" : "", p->Address[i]);
      csvq(f, p->AdapterName); fputc(',', f); csvq(f, p->Description); fprintf(f, ",%s,", mac); csvq(f, p->IpAddressList.IpAddress.String); fputc(',', f); csvq(f, p->IpAddressList.IpMask.String); fputc(',', f); csvq(f, p->GatewayList.IpAddress.String);
      fprintf(f, ",%s,", p->DhcpEnabled ? "yes" : "no"); csvq(f, p->DhcpServer.IpAddress.String); fputc('\n', f); } free(ai); }
  if (f) fclose(f);
  typedef DWORD (WINAPI *gnt_t)(PMIB_IPNETTABLE, PULONG, BOOL); gnt_t gnt = (gnt_t)(void *)GetProcAddress(m, "GetIpNetTable"); f = csvopen("arp.csv", "ip,mac,type,interface_index");
  if (f && gnt) { ULONG sz = 0; gnt(NULL, &sz, TRUE); MIB_IPNETTABLE *t = (MIB_IPNETTABLE *)malloc(sz + 4096); static const char *ty[] = { "?", "other", "invalid", "dynamic", "static" };
    if (t && gnt(t, &sz, TRUE) == NO_ERROR) for (DWORD i = 0; i < t->dwNumEntries; i++, nr++) { MIB_IPNETROW *r = &t->table[i]; char mac[40] = ""; for (DWORD j = 0; j < r->dwPhysAddrLen && j < 8; j++) snprintf(mac + strlen(mac), sizeof mac - strlen(mac), "%s%02x", j ? ":" : "", r->bPhysAddr[j]);
      ip4(r->dwAddr, a); fprintf(f, "%s,%s,%s,%lu\n", a, mac, r->dwType < 5 ? ty[r->dwType] : "?", (unsigned long)r->dwIndex); } free(t); }
  if (f) fclose(f);
  typedef DWORD (WINAPI *gft_t)(PMIB_IPFORWARDTABLE, PULONG, BOOL); gft_t gft = (gft_t)(void *)GetProcAddress(m, "GetIpForwardTable"); f = csvopen("routes.csv", "destination,mask,next_hop,interface_index,metric");
  if (f && gft) { ULONG sz = 0; gft(NULL, &sz, TRUE); MIB_IPFORWARDTABLE *t = (MIB_IPFORWARDTABLE *)malloc(sz + 4096);
    if (t && gft(t, &sz, TRUE) == NO_ERROR) { for (DWORD i = 0; i < t->dwNumEntries; i++, nd++) { MIB_IPFORWARDROW *r = &t->table[i]; ip4(r->dwForwardDest, a); ip4(r->dwForwardMask, b); ip4(r->dwForwardNextHop, c); fprintf(f, "%s,%s,%s,%lu,%lu\n", a, b, c, (unsigned long)r->dwForwardIfIndex, (unsigned long)r->dwForwardMetric1); } }
    free(t); }
  if (f) { fclose(f); }
  FreeLibrary(m);
  /* DNS resolver cache: exported by dnsapi.dll without documentation; it is read only, and a failure is reported, not hidden */
  HMODULE dn = LoadLibraryA("dnsapi.dll"); f = csvopen("dns-cache.csv", "name,type");
  if (dn && f) { typedef struct dce { struct dce *next; PWSTR name; WORD type, len; ULONG flags; } dce; typedef BOOL (WINAPI *dg_t)(dce **); dg_t dg = (dg_t)(void *)GetProcAddress(dn, "DnsGetCacheDataTable");
    dce *t = NULL; if (dg && dg(&t)) for (dce *p = t; p && ns < 100000; p = p->next, ns++) { char nm[512]; if (!p->name) continue; w2u(p->name, nm, sizeof nm); csvq(f, nm); fprintf(f, ",%u\n", (unsigned)p->type); } }
  if (f) { fclose(f); }
  if (dn) { FreeLibrary(dn); }
  HMODULE nm = LoadLibraryA("netapi32.dll"); f = csvopen("shares.csv", "name,path,remark,type");
  if (nm && f) { typedef NET_API_STATUS (WINAPI *se_t)(LPWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD); typedef NET_API_STATUS (WINAPI *fr_t)(LPVOID); se_t se = (se_t)(void *)GetProcAddress(nm, "NetShareEnum"); fr_t fr = (fr_t)(void *)GetProcAddress(nm, "NetApiBufferFree");
    LPBYTE bb = NULL; DWORD er = 0, tot = 0, res = 0; if (se && fr && se(NULL, 2, &bb, MAX_PREFERRED_LENGTH, &er, &tot, &res) == NERR_Success && bb) { SHARE_INFO_2 *s = (SHARE_INFO_2 *)bb; for (DWORD i = 0; i < er; i++, nw++) { char n1[300], p1[600], r1[600]; w2u(s[i].shi2_netname, n1, sizeof n1); w2u(s[i].shi2_path ? s[i].shi2_path : L"", p1, sizeof p1); w2u(s[i].shi2_remark ? s[i].shi2_remark : L"", r1, sizeof r1);
        csvq(f, n1); fputc(',', f); csvq(f, p1); fputc(',', f); csvq(f, r1); fprintf(f, ",0x%lx\n", (unsigned long)s[i].shi2_type); } fr(bb); } }
  if (f) { fclose(f); }
  if (nm) { FreeLibrary(nm); }
  /* logon sessions of the terminal service */
  int nse = 0; HMODULE wt = LoadLibraryA("wtsapi32.dll"); f = csvopen("sessions.csv", "session_id,name,state,user,domain");
  if (wt && f) { typedef struct { DWORD id; LPWSTR name; int state; } wsi; typedef BOOL (WINAPI *es_t)(HANDLE, DWORD, DWORD, wsi **, DWORD *); typedef BOOL (WINAPI *qs_t)(HANDLE, DWORD, int, LPWSTR *, DWORD *); typedef void (WINAPI *fm_t)(PVOID);
    es_t es = (es_t)(void *)GetProcAddress(wt, "WTSEnumerateSessionsW"); qs_t qs = (qs_t)(void *)GetProcAddress(wt, "WTSQuerySessionInformationW"); fm_t fm = (fm_t)(void *)GetProcAddress(wt, "WTSFreeMemory"); wsi *s = NULL; DWORD cnt = 0;
    static const char *stn[] = { "active", "connected", "connect_query", "shadow", "disconnected", "idle", "listen", "reset", "down", "init" };
    if (es && qs && fm && es(NULL, 0, 1, &s, &cnt)) { for (DWORD i = 0; i < cnt; i++, nse++) { char u[200] = "", d[200] = "", nn[200]; LPWSTR bw = NULL; DWORD bl = 0; if (qs(NULL, s[i].id, 5, &bw, &bl) && bw) { w2u(bw, u, sizeof u); fm(bw); } bw = NULL; if (qs(NULL, s[i].id, 7, &bw, &bl) && bw) { w2u(bw, d, sizeof d); fm(bw); }
        w2u(s[i].name ? s[i].name : L"", nn, sizeof nn); fprintf(f, "%lu,", (unsigned long)s[i].id); csvq(f, nn); fprintf(f, ",%s,", s[i].state >= 0 && s[i].state < 10 ? stn[s[i].state] : "?"); csvq(f, u); fputc(',', f); csvq(f, d); fputc('\n', f); } fm(s); } }
  if (f) { fclose(f); }
  if (wt) { FreeLibrary(wt); }
  char dd[200]; snprintf(dd, sizeof dd, "adapters %d, arp %d, routes %d, dns-cache %d, shares %d, sessions %d", na, nr, nd, ns, nw, nse);
  item("LIVE-NET2", "adapters, ARP, routes, DNS cache, shares, sessions", (na + nr + nd) ? "OK" : "EMPTY", dd);
}

/* ---------------------------------------------------------------- modules per process and environment */
static void live_modules(void) {
  FILE *f = csvopen("modules.csv", "pid,process,module,path,base_address,size"); if (!f) { item("LIVE-MOD", "loaded modules of every process", "FAILED", "cannot write"); return; }
  HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); int n = 0, np = 0, denied = 0; if (s == INVALID_HANDLE_VALUE) { fclose(f); item("LIVE-MOD", "loaded modules of every process", "FAILED", "snapshot failed"); return; }
  PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
  if (Process32FirstW(s, &pe)) do { if (pe.th32ProcessID == 0) continue; np++; HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pe.th32ProcessID); if (ms == INVALID_HANDLE_VALUE) { denied++; continue; }
      MODULEENTRY32W me; me.dwSize = sizeof me; char pn[300], mn[300], mp[PM];
      if (Module32FirstW(ms, &me)) do { w2u(pe.szExeFile, pn, sizeof pn); w2u(me.szModule, mn, sizeof mn); w2u(me.szExePath, mp, sizeof mp); fprintf(f, "%lu,", (unsigned long)pe.th32ProcessID); csvq(f, pn); fputc(',', f); csvq(f, mn); fputc(',', f); csvq(f, mp); fprintf(f, ",0x%llx,%lu\n", (unsigned long long)(uintptr_t)me.modBaseAddr, (unsigned long)me.modBaseSize); n++; } while (Module32NextW(ms, &me));
      CloseHandle(ms); } while (Process32NextW(s, &pe));
  CloseHandle(s); fclose(f); char d[140]; snprintf(d, sizeof d, "modules.csv, %d modules of %d processes (%d processes not readable, normal for protected system processes)", n, np - denied, denied); item("LIVE-MOD", "loaded modules of every process", n ? "OK" : "EMPTY", d);
}
static void live_env(void) {
  FILE *f = csvopen("environment.csv", "variable,value"); if (!f) { item("LIVE-ENV", "environment variables", "FAILED", "cannot write"); return; }
  wchar_t *e = GetEnvironmentStringsW(); int n = 0; if (e) { for (wchar_t *p = e; *p; p += wcslen(p) + 1) { if (*p == L'=') continue; wchar_t *q = wcschr(p, L'='); if (!q) continue; *q = 0; char k[512], v[4096]; w2u(p, k, sizeof k); w2u(q + 1, v, sizeof v); csvq(f, k); fputc(',', f); csvq(f, v); fputc('\n', f); *q = L'='; n++; } FreeEnvironmentStringsW(e); }
  fclose(f); char d[48]; snprintf(d, sizeof d, "environment.csv, %d variables", n); item("LIVE-ENV", "environment variables of the collector", n ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- os-profile.tsv: what kind of system this is, so the report can say which items apply */
static void write_os_profile(void) {
  char p[PM]; snprintf(p, sizeof p, "%s\\os-profile.tsv", WORK); FILE *f = fopen_u(p, L"wb"); if (!f) return; fprintf(f, "key\tvalue\n");
  fprintf(f, "os_name\t%s\nos_version\t%s\narchitecture\t%s\nsystem_drive\t%s\n", OSNAME, OSVER, ARCH, DRV);
  HKEY k; char pt[64] = "", ed[128] = ""; wchar_t b[128]; DWORD sz = sizeof b - 2, ty;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", 0, KEY_READ, &k) == ERROR_SUCCESS) { if (RegQueryValueExW(k, L"ProductType", NULL, &ty, (BYTE *)b, &sz) == ERROR_SUCCESS) { b[sz / 2 < 127 ? sz / 2 : 127] = 0; w2u(b, pt, sizeof pt); } RegCloseKey(k); }
  sz = sizeof b - 2; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &k) == ERROR_SUCCESS) { if (RegQueryValueExW(k, L"EditionID", NULL, &ty, (BYTE *)b, &sz) == ERROR_SUCCESS) { b[sz / 2 < 127 ? sz / 2 : 127] = 0; w2u(b, ed, sizeof ed); } RegCloseKey(k); }
  fprintf(f, "product_type\t%s\nrole\t%s\nedition\t%s\n", pt, !strcmp(pt, "LanmanNT") ? "domain controller" : !strcmp(pt, "ServerNT") ? "server" : !strcmp(pt, "WinNT") ? "workstation" : "unknown", ed);
  static const struct { const char *key, *path; } feat[] = { { "iis", "\\Windows\\System32\\inetsrv" }, { "sql_server", "\\Program Files\\Microsoft SQL Server" }, { "docker", "\\ProgramData\\Docker" }, { "wsl", "\\Windows\\System32\\wsl.exe" }, { "hyper_v", "\\Windows\\System32\\vmms.exe" },
    { "dns_server", "\\Windows\\System32\\dns" }, { "dhcp_server", "\\Windows\\System32\\dhcp" }, { "active_directory", "\\Windows\\NTDS" }, { "sysvol", "\\Windows\\SYSVOL" }, { "exchange", "\\Program Files\\Microsoft\\Exchange Server" }, { "kubernetes_node", "\\var\\lib\\kubelet" }, { "defender", "\\ProgramData\\Microsoft\\Windows Defender" } };
  for (size_t i = 0; i < sizeof feat / sizeof feat[0]; i++) { char q[PM]; snprintf(q, sizeof q, "%s%s", DRV, feat[i].path); fprintf(f, "%s\t%s\n", feat[i].key, exists(q) ? "present" : "absent"); }
  fprintf(f, "profiles_found\t%d\n", NPROF); fclose(f);
}
