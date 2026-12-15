/* hive.inc - offline registry reader for the COPIED hive files (regf format). Never opens the live registry here.
 * Writes parsed\registry-offline.csv (selected subtrees with key last-write times) and decodes
 * UserAssist, BAM, ShimCache (AppCompatCache) and Amcache inventory into their own CSV files.
 * The valid .LOG1/.LOG2 entries are replayed in memory before reading (the copied files are never changed); the raw hive + logs stay in the archive. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"

typedef struct { unsigned char *d; uint32_t len; uint64_t visited; int replayed, log_entries; } hive;
static unsigned char *file_all(const char *path, uint32_t *len) {
  wchar_t w[PM]; u2w(path, w, PM); HANDLE f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); if (f == INVALID_HANDLE_VALUE) return NULL;
  DWORD sz = GetFileSize(f, NULL); if (sz < 512 || sz > (768u << 20)) { CloseHandle(f); return NULL; } unsigned char *b = (unsigned char *)malloc(sz); DWORD got = 0;
  if (!b || !ReadFile(f, b, sz, &got, NULL) || got != sz) { CloseHandle(f); free(b); return NULL; } CloseHandle(f); *len = sz; return b;
}
/* transaction log replay (log entries "HvLE", Windows 8.1 and later): each entry carries whole dirty pages of the hive; entries that are valid
 * start at offset 512 of a log file and run back to back; anything after the first entry that does not parse is stale data from an earlier wrap */
typedef struct { uint32_t seq, pos; int log; } hlent;
static int ent_cmp(const void *a, const void *b) { uint32_t x = ((const hlent *)a)->seq, y = ((const hlent *)b)->seq; return x < y ? -1 : x > y; }
static int hive_replay(hive *h, const char *path, int *applied) {
  unsigned char *lg[2]; uint32_t ll[2]; hlent ents[512]; int ne = 0; *applied = 0;
  for (int k = 0; k < 2; k++) { char lp[PM + 8]; snprintf(lp, sizeof lp, "%s.LOG%d", path, k + 1); lg[k] = file_all(lp, &ll[k]); if (!lg[k] || memcmp(lg[k], "regf", 4)) { free(lg[k]); lg[k] = NULL; continue; }
    uint32_t pos = 512; while (pos + 40 <= ll[k] && !memcmp(lg[k] + pos, "HvLE", 4) && ne < 512) { uint32_t esz = r32(lg[k] + pos + 4); if (esz < 512 || pos + esz > ll[k]) break; ents[ne].seq = r32(lg[k] + pos + 12); ents[ne].pos = pos; ents[ne].log = k; ne++; pos += esz; } }
  qsort(ents, (size_t)ne, sizeof ents[0], ent_cmp);
  for (int i = 0; i < ne; i++) { const unsigned char *e = lg[ents[i].log] + ents[i].pos; uint32_t esz = r32(e + 4), hb = r32(e + 16), nd = r32(e + 20); if (nd > 100000 || 40 + nd * 8 > esz) continue;
    uint64_t want = 4096ull + hb; if (want > h->len && want < (900ull << 20)) { unsigned char *nb = (unsigned char *)realloc(h->d, (size_t)want); if (!nb) continue; memset(nb + h->len, 0, (size_t)(want - h->len)); h->d = nb; h->len = (uint32_t)want; }
    uint32_t dp = 40 + nd * 8; int ok = 1; for (uint32_t j = 0; j < nd && ok; j++) { uint32_t off = r32(e + 40 + j * 8), sz = r32(e + 44 + j * 8); if (dp + sz > esz || 4096ull + off + sz > h->len) { ok = 0; break; } memcpy(h->d + 4096 + off, e + dp, sz); dp += sz; }
    if (ok) (*applied)++; }
  free(lg[0]); free(lg[1]); return ne;
}
static int hive_load(const char *path, hive *h) {
  uint32_t sz = 0; h->d = file_all(path, &sz); h->len = sz; h->visited = 0; h->replayed = 0; h->log_entries = 0;
  if (!h->d || sz < 8192 || memcmp(h->d, "regf", 4)) { free(h->d); h->d = NULL; return 0; }
  int ap = 0; h->log_entries = hive_replay(h, path, &ap); h->replayed = ap; return 1;
}
static const unsigned char *hcell(hive *h, uint32_t off, uint32_t *size) {
  uint64_t p = 0x1000ull + off; if (p + 8 > h->len) return NULL; int32_t s = (int32_t)r32(h->d + p); uint32_t sz = s < 0 ? (uint32_t)(-s) : (uint32_t)s; if (sz < 8 || p + sz > h->len) return NULL; *size = sz - 4; return h->d + p + 4;
}
static const unsigned char *hnk(hive *h, uint32_t off, uint32_t *size) { const unsigned char *c = hcell(h, off, size); if (!c || *size < 80 || c[0] != 'n' || c[1] != 'k') return NULL; return c; }
static void nk_name(const unsigned char *c, uint32_t sz, char *o, size_t on) {
  uint32_t nl = r16(c + 72); o[0] = 0; if (76 + nl > sz) return;
  if (r16(c + 2) & 0x20) { size_t n = nl < on - 1 ? nl : on - 1; memcpy(o, c + 76, n); o[n] = 0; } else { wchar_t w[300]; uint32_t m = nl / 2 < 299 ? nl / 2 : 299; memcpy(w, c + 76, m * 2); w[m] = 0; w2u(w, o, (int)on); }
}
/* visit every subkey of key nk; fn gets the child's offset */
typedef void (*sub_fn)(hive *, uint32_t child, void *arg);
static void hsubs_list(hive *h, uint32_t lo, sub_fn fn, void *arg, int lvl) {
  uint32_t sz; const unsigned char *l = hcell(h, lo, &sz); if (!l || sz < 4 || lvl > 3) return; unsigned cnt = r16(l + 2);
  if ((l[0] == 'l' && (l[1] == 'f' || l[1] == 'h')) && 4 + cnt * 8 <= sz) { for (unsigned i = 0; i < cnt; i++) fn(h, r32(l + 4 + i * 8), arg); }
  else if (l[0] == 'l' && l[1] == 'i' && 4 + cnt * 4 <= sz) { for (unsigned i = 0; i < cnt; i++) fn(h, r32(l + 4 + i * 4), arg); }
  else if (l[0] == 'r' && l[1] == 'i' && 4 + cnt * 4 <= sz) { for (unsigned i = 0; i < cnt; i++) hsubs_list(h, r32(l + 4 + i * 4), fn, arg, lvl + 1); }
}
static void hsubs(hive *h, uint32_t nkoff, sub_fn fn, void *arg) { uint32_t sz; const unsigned char *c = hnk(h, nkoff, &sz); if (!c) return; if (r32(c + 20) && r32(c + 28) != 0xFFFFFFFFu) hsubs_list(h, r32(c + 28), fn, arg, 0); }
typedef struct { const char *name; uint32_t found; } findarg;
static void find_cb(hive *h, uint32_t child, void *a) { findarg *f = (findarg *)a; if (f->found != 0xFFFFFFFFu) return; uint32_t sz; const unsigned char *c = hnk(h, child, &sz); if (!c) return; char n[300]; nk_name(c, sz, n, sizeof n); if (!_stricmp(n, f->name)) f->found = child; }
static uint32_t hfind(hive *h, uint32_t root, const char *path) {     /* key by backslash path relative to root; 0xFFFFFFFF = not found */
  char buf[1024]; snprintf(buf, sizeof buf, "%s", path); uint32_t cur = root;
  for (char *t = strtok(buf, "\\"); t; t = strtok(NULL, "\\")) { findarg f; f.name = t; f.found = 0xFFFFFFFFu; hsubs(h, cur, find_cb, &f); if (f.found == 0xFFFFFFFFu) return 0xFFFFFFFFu; cur = f.found; }
  return cur;
}
/* a value: returns data pointer + size; type out */
static const unsigned char *hvalue_data(hive *h, const unsigned char *vk, uint32_t vsz, uint32_t *size, uint32_t *type) {
  if (vsz < 20) return NULL; uint32_t len = r32(vk + 4), off = r32(vk + 8); *type = r32(vk + 12);
  if (len & 0x80000000u) { *size = len & 0x7fffffffu; if (*size > 4) *size = 4; return vk + 8; }
  if (len > 16344 * 4) { *size = 0; return NULL; } uint32_t cs; const unsigned char *dc = hcell(h, off, &cs); if (!dc) { *size = 0; return NULL; }
  if (dc[0] == 'd' && dc[1] == 'b') { *size = 0; return NULL; }                                  /* big data block: not expanded */
  *size = len < cs ? len : cs; return dc;
}
typedef void (*val_fn)(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *arg);
static void hvalues(hive *h, uint32_t nkoff, val_fn fn, void *arg) {
  uint32_t sz; const unsigned char *c = hnk(h, nkoff, &sz); if (!c) return; uint32_t nv = r32(c + 36), vl = r32(c + 40); if (!nv || vl == 0xFFFFFFFFu || nv > 100000) return;
  uint32_t ls; const unsigned char *list = hcell(h, vl, &ls); if (!list || 4u * nv > ls) return;
  for (uint32_t i = 0; i < nv; i++) { uint32_t vs; const unsigned char *vk = hcell(h, r32(list + i * 4), &vs); if (!vk || vs < 20 || vk[0] != 'v' || vk[1] != 'k') continue;
    char nm[512]; uint32_t nl = r16(vk + 2); nm[0] = 0; if (nl && 20 + nl <= vs) { if (r16(vk + 16) & 1) { size_t n = nl < 511 ? nl : 511; memcpy(nm, vk + 20, n); nm[n] = 0; } else { wchar_t w[300]; uint32_t m = nl / 2 < 299 ? nl / 2 : 299; memcpy(w, vk + 20, m * 2); w[m] = 0; w2u(w, nm, sizeof nm); } }
    uint32_t dsz = 0, ty = 0; const unsigned char *dd = hvalue_data(h, vk, vs, &dsz, &ty); fn(nm, ty, dd, dsz, arg); }
}
/* ---- generic subtree dump */
typedef struct { FILE *f; const char *hivename; char path[1100]; int depth; uint64_t rows; } dumpctx;
typedef struct { dumpctx *x; char ts[48]; } vctx;
static void dump_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) {
  vctx *vc = (vctx *)a; dumpctx *x = vc->x; char da[4096];
  if (d) reg_data(type, d, n, da, sizeof da); else snprintf(da, sizeof da, "(large or unreadable data)");
  csv_text(x->f, x->hivename); fputc(',', x->f); csv_text(x->f, x->path); fprintf(x->f, ",%s,", vc->ts); csv_text(x->f, name[0] ? name : "(Default)"); fprintf(x->f, ",%lu,", (unsigned long)type); csv_text(x->f, da); fputc('\n', x->f); x->rows++;
}
static void dump_key(hive *h, uint32_t off, dumpctx *x);
static void dump_sub_cb(hive *h, uint32_t child, void *a) {
  dumpctx *x = (dumpctx *)a; if (++h->visited > 3000000) return; uint32_t sz; const unsigned char *c = hnk(h, child, &sz); if (!c || x->depth <= 0) return;
  char nm[300]; nk_name(c, sz, nm, sizeof nm); size_t keep = strlen(x->path); snprintf(x->path + keep, sizeof x->path - keep, "\\%s", nm); x->depth--; dump_key(h, child, x); x->depth++; x->path[keep] = 0;
}
static void dump_key(hive *h, uint32_t off, dumpctx *x) {
  uint32_t sz; const unsigned char *c = hnk(h, off, &sz); if (!c) return; vctx vc; vc.x = x; ft_iso(r64(c + 4), vc.ts, sizeof vc.ts);
  uint64_t before = x->rows; hvalues(h, off, dump_val, &vc);
  if (x->rows == before) { csv_text(x->f, x->hivename); fputc(',', x->f); csv_text(x->f, x->path); fprintf(x->f, ",%s,(key has no values),,\n", vc.ts); x->rows++; }   /* keep empty keys: their name and time are evidence */
  if (x->depth > 0) hsubs(h, off, dump_sub_cb, x);
}
static uint64_t dump_path(hive *h, uint32_t root, FILE *f, const char *hivename, const char *path, int depth) {
  uint32_t k = hfind(h, root, path); if (k == 0xFFFFFFFFu) return 0; dumpctx x; memset(&x, 0, sizeof x); x.f = f; x.hivename = hivename; snprintf(x.path, sizeof x.path, "%s", path); x.depth = depth; dump_key(h, k, &x); return x.rows;
}
static void sel_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) { (void)type; if (!_stricmp(name, "Current") && d && n >= 4) *(uint32_t *)a = r32(d); }
/* ---- decoders */
static void rot13(char *s) { for (; *s; s++) { if (*s >= 'a' && *s <= 'z') *s = (char)('a' + (*s - 'a' + 13) % 26); else if (*s >= 'A' && *s <= 'Z') *s = (char)('A' + (*s - 'A' + 13) % 26); } }
typedef struct { FILE *f; const char *src, *guid; } uactx;
static void ua_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) {
  uactx *u = (uactx *)a; (void)type; if (!d || n < 68) return; char dn[1024]; snprintf(dn, sizeof dn, "%s", name); rot13(dn); char t[48]; ft_iso(r64(d + 60), t, sizeof t);
  csv_text(u->f, u->src); fputc(',', u->f); csv_text(u->f, u->guid); fputc(',', u->f); csv_text(u->f, dn); fprintf(u->f, ",%lu,%lu,%lu,%s\n", (unsigned long)r32(d + 4), (unsigned long)r32(d + 8), (unsigned long)r32(d + 12), t);
}
typedef struct { FILE *f; const char *src; hive *h; } uag;
static void ua_guid_cb(hive *h, uint32_t child, void *a) {
  uag *g = (uag *)a; uint32_t sz; const unsigned char *c = hnk(h, child, &sz); if (!c) return; char gn[300]; nk_name(c, sz, gn, sizeof gn); uint32_t cnt = hfind(h, child, "Count"); if (cnt == 0xFFFFFFFFu) return;
  uactx u; u.f = g->f; u.src = g->src; u.guid = gn; hvalues(h, cnt, ua_val, &u);
}
typedef struct { FILE *f; char sid[300]; } bamctx;
static void bam_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) {
  bamctx *b = (bamctx *)a; (void)type; if (!d || n < 8 || !strncmp(name, "Version", 7) || !strncmp(name, "SequenceNumber", 14)) return; char t[48]; ft_iso(r64(d), t, sizeof t); csv_text(b->f, b->sid); fputc(',', b->f); csv_text(b->f, name); fprintf(b->f, ",%s\n", t);
}
typedef struct { FILE *f; } bamg;
static void bam_sid_cb(hive *h, uint32_t child, void *a) { bamg *g = (bamg *)a; uint32_t sz; const unsigned char *c = hnk(h, child, &sz); if (!c) return; bamctx b; b.f = g->f; nk_name(c, sz, b.sid, sizeof b.sid); hvalues(h, child, bam_val, &b); }
typedef struct { FILE *f; int n; } shimctx;
static void shim_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) {
  shimctx *s = (shimctx *)a; (void)type; if (!d || strcmp(name, "AppCompatCache") || n < 16) return; char t[48];
  if (r32(d) == 0xBADC0FEEu) {                                                                    /* Windows 7 / 2008 R2, 64-bit entries of 32 bytes */
    uint32_t cnt = r32(d + 4); for (uint32_t i = 0; i < cnt && 128 + (i + 1) * 32 <= n; i++) { const unsigned char *e = d + 128 + i * 32; uint32_t pl = r16(e); uint64_t po = r64(e + 8); if (po + pl > n) continue;
      ft_iso(r64(e + 16), t, sizeof t); char *p = NULL; u16_to_utf8(d + po, pl / 2, &p); fprintf(s->f, "%u,", (unsigned)i); csv_text(s->f, p ? p : ""); fprintf(s->f, ",%s,win7\n", t); free(p); s->n++; } return; }
  uint32_t off = r32(d); if (off < 16 || off > 512 || off + 12 > n) return;                      /* Windows 8 / 10 / 11: entries start with "10ts" or "00ts" */
  uint32_t idx = 0; while (off + 14 <= n && (!memcmp(d + off, "10ts", 4) || !memcmp(d + off, "00ts", 4))) {
    uint32_t es = r32(d + off + 8); uint32_t pl = r16(d + off + 12); if (off + 14 + pl + 8 > n) break; ft_iso(r64(d + off + 14 + pl), t, sizeof t); char *p = NULL; u16_to_utf8(d + off + 14, pl / 2, &p);
    fprintf(s->f, "%u,", (unsigned)idx++); csv_text(s->f, p ? p : ""); fprintf(s->f, ",%s,win8+\n", t); free(p); s->n++; off += 12 + es; }
}
typedef struct { FILE *f; } amctx;
typedef struct { char path[1024], sha1[64], size[24], link[48], pub[256], prod[256], ver[96], name[256], lw[48]; } amrow;
static void am_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) {
  amrow *r = (amrow *)a; char v[1024]; if (!d) return; reg_data(type, d, n, v, sizeof v);
  if (!_stricmp(name, "LowerCaseLongPath")) snprintf(r->path, sizeof r->path, "%s", v); else if (!_stricmp(name, "FileId")) snprintf(r->sha1, sizeof r->sha1, "%s", v + (strlen(v) > 40 ? strlen(v) - 40 : 0)); else if (!_stricmp(name, "Size")) snprintf(r->size, sizeof r->size, "%s", v);
  else if (!_stricmp(name, "LinkDate")) snprintf(r->link, sizeof r->link, "%s", v); else if (!_stricmp(name, "Publisher")) snprintf(r->pub, sizeof r->pub, "%s", v); else if (!_stricmp(name, "ProductName")) snprintf(r->prod, sizeof r->prod, "%s", v);
  else if (!_stricmp(name, "Version")) snprintf(r->ver, sizeof r->ver, "%s", v); else if (!_stricmp(name, "Name")) snprintf(r->name, sizeof r->name, "%s", v);
}
static void am_cb(hive *h, uint32_t child, void *a) {
  amctx *c = (amctx *)a; uint32_t sz; const unsigned char *k = hnk(h, child, &sz); if (!k) return; amrow r; memset(&r, 0, sizeof r); ft_iso(r64(k + 4), r.lw, sizeof r.lw); hvalues(h, child, am_val, &r);
  csv_text(c->f, r.path); fputc(',', c->f); csv_text(c->f, r.sha1); fprintf(c->f, ",%s,", r.size); csv_text(c->f, r.link); fputc(',', c->f); csv_text(c->f, r.pub); fputc(',', c->f); csv_text(c->f, r.prod); fputc(',', c->f); csv_text(c->f, r.ver); fputc(',', c->f); csv_text(c->f, r.name); fprintf(c->f, ",%s\n", r.lw);
}
/* ---- targets */
typedef struct { const char *path; int depth; } tgt;
static const tgt T_SYSTEM[] = { { "Select", 0 }, { "CCS\\Control\\ComputerName", 1 }, { "CCS\\Control\\TimeZoneInformation", 0 }, { "CCS\\Control\\Session Manager", 0 }, { "CCS\\Control\\Lsa", 0 }, { "CCS\\Control\\Terminal Server", 0 }, { "CCS\\Control\\SafeBoot", 1 },
  { "CCS\\Services", 2 }, { "CCS\\Enum\\USBSTOR", 3 }, { "CCS\\Enum\\USB", 3 }, { "MountedDevices", 0 }, { "CCS\\Control\\Windows", 0 }, { "CCS\\Services\\Tcpip\\Parameters\\Interfaces", 1 }, { "CCS\\Services\\SharedAccess\\Parameters\\FirewallPolicy", 2 } };
static const tgt T_SOFTWARE[] = { { "Microsoft\\Windows\\CurrentVersion\\Run", 0 }, { "Microsoft\\Windows\\CurrentVersion\\RunOnce", 0 }, { "Microsoft\\Windows\\CurrentVersion\\Uninstall", 1 }, { "Microsoft\\Windows NT\\CurrentVersion", 0 }, { "Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0 },
  { "Microsoft\\Windows NT\\CurrentVersion\\Windows", 0 }, { "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options", 1 }, { "Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 1 }, { "Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles", 1 },
  { "Microsoft\\Windows Defender\\Exclusions", 2 }, { "Policies\\Microsoft\\Windows Defender", 3 }, { "Microsoft\\Active Setup\\Installed Components", 1 }, { "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", 0 }, { "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 1 } };
static const tgt T_USER[] = { { "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0 }, { "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", 0 },
  { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", 1 }, { "Software\\Microsoft\\Terminal Server Client\\Servers", 2 }, { "Software\\Microsoft\\Terminal Server Client\\Default", 0 },
  { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Map Network Drive MRU", 0 }, { "Environment", 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 1 } };
static void hive_name_of(const char *path, char *o, size_t on) {      /* label for the csv: hive file plus user folder when there is one */
  const char *bn = strrchr(path, '\\'); bn = bn ? bn + 1 : path; const char *us = strstr(path, "\\Users\\"); if (!us) us = strstr(path, "\\ServiceProfiles\\"); if (!us) us = strstr(path, "\\systemprofile");
  if (us && (!_stricmp(bn, "NTUSER.DAT") || !_stricmp(bn, "UsrClass.dat"))) { char u[128] = ""; const char *p = strchr(us + 1, '\\'); if (p) { p++; const char *e = strchr(p, '\\'); size_t n = e ? (size_t)(e - p) : strlen(p); if (n > 127) n = 127; memcpy(u, p, n); u[n] = 0; } snprintf(o, on, "%s:%s", u, bn); }
  else snprintf(o, on, "%s", bn);
}
static void hive_find(const char *dir, char (*names)[PM], int *n, int max) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2w(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); HANDLE hh = FindFirstFileW(w, &fd); if (hh == INVALID_HANDLE_VALUE) return;
  do { if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && _stricmp(nm, "RegBack")) hive_find(sub, names, n, max); }
    else if ((!_wcsicmp(fd.cFileName, L"SYSTEM") || !_wcsicmp(fd.cFileName, L"SOFTWARE") || !_wcsicmp(fd.cFileName, L"NTUSER.DAT") || !_wcsicmp(fd.cFileName, L"Amcache.hve") || !_wcsicmp(fd.cFileName, L"UsrClass.dat")) && *n < max) { snprintf(names[*n], PM, "%s", sub); (*n)++; } } while (FindNextFileW(hh, &fd));
  FindClose(hh);
}
static void parse_registry_all(void) {
  static char names[400][PM]; int n = 0; char rawdir[PM], p[PM]; snprintf(rawdir, sizeof rawdir, "%s\\raw\\files", WORK); hive_find(rawdir, names, &n, 400);
  if (!n) { item("PARSE-REG", "registry hives parsed to CSV", "NOT_FOUND", "no hive copy to parse"); return; }
  snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p);
  snprintf(p, sizeof p, "%s\\parsed\\registry-offline.csv", WORK); FILE *fo = fopen_u(p, L"wb"); snprintf(p, sizeof p, "%s\\parsed\\userassist.csv", WORK); FILE *fu = fopen_u(p, L"wb");
  snprintf(p, sizeof p, "%s\\parsed\\bam.csv", WORK); FILE *fb = fopen_u(p, L"wb"); snprintf(p, sizeof p, "%s\\parsed\\shimcache.csv", WORK); FILE *fs = fopen_u(p, L"wb"); snprintf(p, sizeof p, "%s\\parsed\\amcache.csv", WORK); FILE *fa = fopen_u(p, L"wb");
  if (!fo || !fu || !fb || !fs || !fa) { item("PARSE-REG", "registry hives parsed to CSV", "FAILED", "cannot write"); return; }
  fprintf(fo, "hive,key,key_last_write_utc,value_name,type,data\n"); fprintf(fu, "source,guid,name,run_count,focus_count,focus_ms,last_run_utc\n"); fprintf(fb, "sid,path,last_execution_utc\n"); fprintf(fs, "position,path,last_modified_utc,format\n");
  fprintf(fa, "path,sha1,size,link_date,publisher,product,version,name,key_last_write_utc\n"); int hives = 0, bad = 0, replayed = 0; uint64_t rows = 0;
  for (int i = 0; i < n; i++) { hive h; memset(&h, 0, sizeof h); if (!hive_load(names[i], &h)) { bad++; continue; } hives++; replayed += h.replayed; char lab[200]; hive_name_of(names[i], lab, sizeof lab); const char *bn = strrchr(names[i], '\\'); bn = bn ? bn + 1 : names[i];
    uint32_t root = r32(h.d + 0x24);
    if (!_stricmp(bn, "SYSTEM")) { uint32_t curset = 1; { uint32_t sel = hfind(&h, root, "Select"); if (sel != 0xFFFFFFFFu) hvalues(&h, sel, sel_val, &curset); } char cs[32]; snprintf(cs, sizeof cs, "ControlSet%03u", (unsigned)(curset > 0 && curset < 10 ? curset : 1));
      for (size_t t = 0; t < sizeof T_SYSTEM / sizeof T_SYSTEM[0]; t++) { char full[300]; const char *tp = T_SYSTEM[t].path; if (!strncmp(tp, "CCS\\", 4)) snprintf(full, sizeof full, "%s\\%s", cs, tp + 4); else snprintf(full, sizeof full, "%s", tp); rows += dump_path(&h, root, fo, lab, full, T_SYSTEM[t].depth); }
      { char bp[200]; snprintf(bp, sizeof bp, "%s\\Services\\bam\\State\\UserSettings", cs); uint32_t k = hfind(&h, root, bp); if (k == 0xFFFFFFFFu) { snprintf(bp, sizeof bp, "%s\\Services\\bam\\UserSettings", cs); k = hfind(&h, root, bp); } if (k != 0xFFFFFFFFu) { bamg g; g.f = fb; hsubs(&h, k, bam_sid_cb, &g); } }
      { char sp[200]; snprintf(sp, sizeof sp, "%s\\Control\\Session Manager\\AppCompatCache", cs); uint32_t k = hfind(&h, root, sp); if (k != 0xFFFFFFFFu) { shimctx s; s.f = fs; s.n = 0; hvalues(&h, k, shim_val, &s); } } }
    else if (!_stricmp(bn, "SOFTWARE")) { for (size_t t = 0; t < sizeof T_SOFTWARE / sizeof T_SOFTWARE[0]; t++) rows += dump_path(&h, root, fo, lab, T_SOFTWARE[t].path, T_SOFTWARE[t].depth); }
    else if (!_stricmp(bn, "NTUSER.DAT")) { for (size_t t = 0; t < sizeof T_USER / sizeof T_USER[0]; t++) rows += dump_path(&h, root, fo, lab, T_USER[t].path, T_USER[t].depth);
      uint32_t k = hfind(&h, root, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"); if (k != 0xFFFFFFFFu) { uag g; g.f = fu; g.src = lab; g.h = &h; hsubs(&h, k, ua_guid_cb, &g); } }
    else if (!_stricmp(bn, "Amcache.hve")) { rows += dump_path(&h, root, fo, lab, "Root\\InventoryDriverBinary", 1) + dump_path(&h, root, fo, lab, "Root\\Programs", 1) + dump_path(&h, root, fo, lab, "Root\\InventoryApplication", 1);
      uint32_t k = hfind(&h, root, "Root\\InventoryApplicationFile"); if (k != 0xFFFFFFFFu) { amctx a; a.f = fa; hsubs(&h, k, am_cb, &a); } }
    free(h.d); }
  fclose(fo); fclose(fu); fclose(fb); fclose(fs); fclose(fa);
  char d[260]; snprintf(d, sizeof d, "%d hives read (%d not readable), registry-offline.csv %llu values; userassist.csv, bam.csv, shimcache.csv, amcache.csv; transaction log entries applied: %d (raw hive + logs are in the archive)", hives, bad, (unsigned long long)rows, replayed);
  item("PARSE-REG", "registry hives parsed to CSV (key subtrees, UserAssist, BAM, ShimCache, Amcache)", hives ? (bad ? "PARTIAL" : "OK") : "FAILED", d);
}
#pragma GCC diagnostic pop
