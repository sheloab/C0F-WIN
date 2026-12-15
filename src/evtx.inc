/* evtx.inc - reads the COPIED .evtx files (never the live logs) and writes every event to CSV.
 * Own parser of the documented EVTX format (file header, 64 KB chunks, records, BinXML with templates).
 * Included by c0f.c. A damaged chunk or record is counted and skipped; the rest of the file is still read. */

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"   /* dense one-line parser statements; every other warning stays an error */
#define EV_MAXNODE 700
typedef struct { char *path, *text, *attrs; } xn;
typedef struct { xn n[EV_MAXNODE]; int cnt, stack[48], sp; const unsigned char *ck; uint32_t cklen; int err; } bx;
typedef struct { uint16_t size; uint8_t type; const unsigned char *p; } sv;

static uint16_t r16(const unsigned char *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t r32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t r64(const unsigned char *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static void sappend(char **s, const char *add, size_t n) {
  size_t o = *s ? strlen(*s) : 0; if (o + n > (1u << 20)) return;
  char *t = (char *)realloc(*s, o + n + 1); if (!t) return; memcpy(t + o, add, n); t[o + n] = 0; *s = t;
}
static void u16_to_utf8(const unsigned char *p, uint32_t nchars, char **out) {   /* UTF-16LE -> UTF-8, appended */
  wchar_t w[1024]; while (nchars) { uint32_t m = nchars > 1000 ? 1000 : nchars; memcpy(w, p, m * 2); w[m] = 0; char u[4200]; int n = WideCharToMultiByte(CP_UTF8, 0, w, (int)m, u, (int)sizeof u - 1, NULL, NULL); if (n > 0) sappend(out, u, (size_t)n); p += m * 2; nchars -= m; }
}
static void bx_free(bx *b) { for (int i = 0; i < b->cnt; i++) { free(b->n[i].path); free(b->n[i].text); free(b->n[i].attrs); } b->cnt = 0; b->sp = 0; b->err = 0; }
static int bx_bad(bx *b, uint32_t pos, uint32_t need) { if ((uint64_t)pos + need > b->cklen) { b->err = 1; return 1; } return 0; }

static int bx_name(bx *b, uint32_t *pos, char **out) {              /* name reference; the name itself follows inline when its offset equals the position */
  if (bx_bad(b, *pos, 4)) return 0; uint32_t off = r32(b->ck + *pos); *pos += 4; uint32_t at = off;
  if (off == *pos) { if (bx_bad(b, off, 8)) return 0; uint32_t nc = r16(b->ck + off + 6); *pos = off + 8 + nc * 2 + 2; }
  if (bx_bad(b, at, 8)) return 0; uint32_t nc = r16(b->ck + at + 6); if (bx_bad(b, at + 8, nc * 2)) return 0;
  *out = NULL; u16_to_utf8(b->ck + at + 8, nc, out); if (!*out) *out = _strdup(""); return 1;
}
static void val_text(int type, const unsigned char *p, uint32_t size, char **out) {
  char t[96]; int arr = type & 0x80; int bt = type & 0x7f;
  if (arr && bt != 1) { uint32_t el = bt == 3 || bt == 4 ? 1 : bt == 5 || bt == 6 ? 2 : bt == 7 || bt == 8 || bt == 13 || bt == 20 || bt == 11 ? 4 : bt == 9 || bt == 10 || bt == 12 || bt == 17 || bt == 21 ? 8 : bt == 15 || bt == 18 ? 16 : 0;
    if (!el) { sappend(out, "?", 1); return; } for (uint32_t o = 0; o + el <= size; o += el) { if (o) sappend(out, ";", 1); val_text(bt, p + o, el, out); } return; }
  switch (bt) {
    case 0: break;
    case 1: { if (arr) { uint32_t i = 0; int first = 1; while (i + 2 <= size) { uint32_t j = i; while (j + 2 <= size && r16(p + j)) j += 2; if (!first) sappend(out, ";", 1); first = 0; u16_to_utf8(p + i, (j - i) / 2, out); i = j + 2; } }
            else { uint32_t n = size / 2; while (n && r16(p + (n - 1) * 2) == 0) n--; u16_to_utf8(p, n, out); } break; }
    case 2: { uint32_t n = size; while (n && p[n - 1] == 0) n--; sappend(out, (const char *)p, n); break; }
    case 3: snprintf(t, sizeof t, "%d", (int)(signed char)p[0]); sappend(out, t, strlen(t)); break;
    case 4: snprintf(t, sizeof t, "%u", (unsigned)p[0]); sappend(out, t, strlen(t)); break;
    case 5: snprintf(t, sizeof t, "%d", (int)(int16_t)r16(p)); sappend(out, t, strlen(t)); break;
    case 6: snprintf(t, sizeof t, "%u", (unsigned)r16(p)); sappend(out, t, strlen(t)); break;
    case 7: snprintf(t, sizeof t, "%d", (int)(int32_t)r32(p)); sappend(out, t, strlen(t)); break;
    case 8: snprintf(t, sizeof t, "%u", (unsigned)r32(p)); sappend(out, t, strlen(t)); break;
    case 9: snprintf(t, sizeof t, "%lld", (long long)(int64_t)r64(p)); sappend(out, t, strlen(t)); break;
    case 10: case 16: if (size >= 8) snprintf(t, sizeof t, "%llu", (unsigned long long)r64(p)); else snprintf(t, sizeof t, "%u", (unsigned)r32(p)); sappend(out, t, strlen(t)); break;
    case 11: { float f; memcpy(&f, p, 4); snprintf(t, sizeof t, "%g", (double)f); sappend(out, t, strlen(t)); break; }
    case 12: { double f; memcpy(&f, p, 8); snprintf(t, sizeof t, "%g", f); sappend(out, t, strlen(t)); break; }
    case 13: sappend(out, r32(p) ? "true" : "false", r32(p) ? 4 : 5); break;
    case 14: { for (uint32_t i = 0; i < size && i < 4096; i++) { snprintf(t, 4, "%02x", p[i]); sappend(out, t, 2); } break; }
    case 15: if (size >= 16) { snprintf(t, sizeof t, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", (unsigned)r32(p), (unsigned)r16(p + 4), (unsigned)r16(p + 6), p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]); sappend(out, t, strlen(t)); } break;
    case 17: { uint64_t ft = r64(p); if (!ft) break; FILETIME f; f.dwLowDateTime = (DWORD)ft; f.dwHighDateTime = (DWORD)(ft >> 32); SYSTEMTIME st; if (FileTimeToSystemTime(&f, &st)) { snprintf(t, sizeof t, "%04d-%02d-%02dT%02d:%02d:%02d.%07lluZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, (unsigned long long)(ft % 10000000ULL)); sappend(out, t, strlen(t)); } break; }
    case 18: if (size >= 16) { snprintf(t, sizeof t, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", (unsigned)r16(p), (unsigned)r16(p + 2), (unsigned)r16(p + 6), (unsigned)r16(p + 8), (unsigned)r16(p + 10), (unsigned)r16(p + 12), (unsigned)r16(p + 14)); sappend(out, t, strlen(t)); } break;
    case 19: if (size >= 8) { unsigned long long ia = 0; for (int i = 0; i < 6; i++) ia = (ia << 8) | p[2 + i]; snprintf(t, sizeof t, "S-%u-%llu", (unsigned)p[0], ia); sappend(out, t, strlen(t)); for (int i = 0; i < p[1] && 8 + i * 4 + 4 <= (int)size; i++) { snprintf(t, sizeof t, "-%u", (unsigned)r32(p + 8 + i * 4)); sappend(out, t, strlen(t)); } } break;
    case 20: snprintf(t, sizeof t, "0x%x", (unsigned)r32(p)); sappend(out, t, strlen(t)); break;
    case 21: snprintf(t, sizeof t, "0x%llx", (unsigned long long)r64(p)); sappend(out, t, strlen(t)); break;
    default: sappend(out, "?", 1);
  }
}
static int bx_tokens(bx *b, uint32_t *pos, uint32_t end, const sv *S, int ns, int depth, int in_element);
static int bx_fragment(bx *b, uint32_t pos, uint32_t end, const sv *S, int ns, int depth) {
  if (depth > 12) { b->err = 1; return 0; } if (!bx_bad(b, pos, 4) && b->ck[pos] == 0x0f) pos += 4;
  return bx_tokens(b, &pos, end, S, ns, depth + 1, 0);
}
static xn *bx_cur(bx *b) { return b->sp ? &b->n[b->stack[b->sp - 1]] : NULL; }
static int bx_template(bx *b, uint32_t *pos, uint32_t end, int depth) {
  (void)end; uint32_t p = *pos + 2; if (bx_bad(b, p, 8)) return 0; p += 4; uint32_t defoff = r32(b->ck + p); p += 4; uint32_t bs, bl;
  if (defoff == p) { if (bx_bad(b, p, 24)) return 0; bl = r32(b->ck + p + 20); bs = p + 24; p += 24 + bl; } else { if (bx_bad(b, defoff, 24)) return 0; bl = r32(b->ck + defoff + 20); bs = defoff + 24; }
  if (bx_bad(b, p, 4)) return 0; uint32_t cnt = r32(b->ck + p); p += 4; if (cnt > 400 || bx_bad(b, p, cnt * 4)) { b->err = 1; return 0; }
  sv *S = (sv *)calloc(cnt ? cnt : 1, sizeof *S); if (!S) return 0; uint32_t d = p; p += cnt * 4;
  for (uint32_t i = 0; i < cnt; i++) { S[i].size = r16(b->ck + d + i * 4); S[i].type = b->ck[d + i * 4 + 2]; S[i].p = b->ck + p; if (bx_bad(b, p, S[i].size)) { free(S); return 0; } p += S[i].size; }
  if (bx_bad(b, bs, bl)) { free(S); return 0; }
  bx_fragment(b, bs, bs + bl, S, (int)cnt, depth); free(S); *pos = p; return b->err ? 0 : 1;
}
static int bx_value_into(bx *b, uint32_t *pos, const sv *S, int ns, char **dst, int depth) {   /* one value token (literal or substitution) */
  if (bx_bad(b, *pos, 1)) return 0; unsigned t = b->ck[*pos] & 0x3f;
  if (t == 5) { if (bx_bad(b, *pos, 4)) return 0; unsigned ty = b->ck[*pos + 1]; if (ty != 1) { b->err = 1; return 0; } uint32_t n = r16(b->ck + *pos + 2); if (bx_bad(b, *pos + 4, n * 2)) return 0; u16_to_utf8(b->ck + *pos + 4, n, dst); *pos += 4 + n * 2; return 1; }
  if (t == 0x0d || t == 0x0e) { if (bx_bad(b, *pos, 4)) return 0; unsigned idx = r16(b->ck + *pos + 1); *pos += 4; if (idx >= (unsigned)ns) { b->err = 1; return 0; }
    if (S[idx].type == 0x21) { xn *c = bx_cur(b); (void)c; char *tmp = NULL; (void)tmp; bx_fragment(b, (uint32_t)(S[idx].p - b->ck), (uint32_t)(S[idx].p - b->ck) + S[idx].size, S, ns, depth); return 1; }
    val_text(S[idx].type, S[idx].p, S[idx].size, dst); return 1; }
  b->err = 1; return 0;
}
static int bx_tokens(bx *b, uint32_t *pos, uint32_t end, const sv *S, int ns, int depth, int in_element) {
  while (*pos < end && !b->err) {
    if (bx_bad(b, *pos, 1)) return 0; unsigned tok = b->ck[*pos], t = tok & 0x3f;
    if (tok == 0x00) { (*pos)++; return 1; }
    if (tok == 0x04) { (*pos)++; if (in_element && b->sp) b->sp--; return 1; }                /* end element */
    if (tok == 0x0f) { *pos += 4; continue; }
    if (tok == 0x0c) { if (!bx_template(b, pos, end, depth)) return 0; continue; }
    if (t == 1) {                                                                                /* element */
      if (b->cnt >= EV_MAXNODE || b->sp >= 46) { b->err = 1; return 0; } *pos += 1; if (bx_bad(b, *pos, 6)) return 0; *pos += 6; char *nm = NULL; if (!bx_name(b, pos, &nm)) return 0;
      xn *par = bx_cur(b); xn *nn = &b->n[b->cnt]; nn->text = NULL; nn->attrs = NULL; nn->path = NULL;
      if (par && par->path) { sappend(&nn->path, par->path, strlen(par->path)); sappend(&nn->path, "/", 1); } sappend(&nn->path, nm, strlen(nm)); free(nm); b->stack[b->sp++] = b->cnt++;
      if (tok & 0x40) { if (bx_bad(b, *pos, 4)) return 0; uint32_t al = r32(b->ck + *pos); *pos += 4; uint32_t ae = *pos + al;
        while (*pos < ae && !b->err) { unsigned at = b->ck[*pos] & 0x3f; if (at != 6) { b->err = 1; return 0; } (*pos)++; char *an = NULL; if (!bx_name(b, pos, &an)) return 0; char *av = NULL;
          if (!bx_value_into(b, pos, S, ns, &av, depth)) { free(an); free(av); return 0; } xn *me = &b->n[b->stack[b->sp - 1]]; sappend(&me->attrs, an, strlen(an)); sappend(&me->attrs, "=", 1); if (av) sappend(&me->attrs, av, strlen(av)); sappend(&me->attrs, ";", 1); free(an); free(av); } }
      if (bx_bad(b, *pos, 1)) return 0; unsigned c = b->ck[*pos]; (*pos)++;
      if (c == 0x03) { b->sp--; continue; }                                                      /* empty element */
      if (c != 0x02) { b->err = 1; return 0; }
      if (!bx_tokens(b, pos, end, S, ns, depth, 1)) return 0; continue; }
    if (t == 5 || t == 0x0d || t == 0x0e) { xn *c = bx_cur(b); char *v = NULL; if (!bx_value_into(b, pos, S, ns, c ? &c->text : &v, depth)) { free(v); return 0; } free(v); continue; }
    if (t == 7) { if (bx_bad(b, *pos, 3)) return 0; uint32_t n = r16(b->ck + *pos + 1); if (bx_bad(b, *pos + 3, n * 2)) return 0; xn *c = bx_cur(b); char *v = NULL; u16_to_utf8(b->ck + *pos + 3, n, c ? &c->text : &v); free(v); *pos += 3 + n * 2; continue; }
    if (t == 8) { if (bx_bad(b, *pos, 3)) return 0; *pos += 3; continue; }
    if (t == 9) { (*pos)++; char *nm = NULL; if (!bx_name(b, pos, &nm)) return 0; free(nm); continue; }
    b->err = 1; return 0;
  }
  return 1;
}
/* ---- flat helpers over the parsed nodes */
static const char *xn_text(bx *b, const char *path) { for (int i = 0; i < b->cnt; i++) if (!strcmp(b->n[i].path, path)) return b->n[i].text ? b->n[i].text : ""; return ""; }
static const char *xn_attr(bx *b, const char *path, const char *name, char *out, size_t on) {
  out[0] = 0; char key[64]; snprintf(key, sizeof key, "%s=", name);
  for (int i = 0; i < b->cnt; i++) if (!strcmp(b->n[i].path, path) && b->n[i].attrs) { const char *a = b->n[i].attrs; while (*a) { const char *e = strchr(a, ';'); if (!e) break; if (!strncmp(a, key, strlen(key))) { size_t n = (size_t)(e - a) - strlen(key); if (n >= on) n = on - 1; memcpy(out, a + strlen(key), n); out[n] = 0; return out; } a = e + 1; } }
  return out;
}
typedef struct { unsigned id; const char *match; int on_channel; } hl_t;
static const hl_t HL[] = {   /* investigation-relevant events (JPCERT/CC report 2017 and Microsoft guidance, as listed in the design); match = text that must appear in the channel or provider */
  {4624,"Security",1},{4625,"Security",1},{4627,"Security",1},{4634,"Security",1},{4647,"Security",1},{4648,"Security",1},{4672,"Security",1},{4768,"Security",1},{4769,"Security",1},{4771,"Security",1},{4776,"Security",1},{4778,"Security",1},{4779,"Security",1},
  {4688,"Security",1},{4697,"Security",1},{4698,"Security",1},{4699,"Security",1},{4700,"Security",1},{4702,"Security",1},{4720,"Security",1},{4722,"Security",1},{4724,"Security",1},{4726,"Security",1},{4728,"Security",1},{4732,"Security",1},{4738,"Security",1},{4756,"Security",1},{4946,"Security",1},{4947,"Security",1},{4948,"Security",1},{5136,"Security",1},{5140,"Security",1},{5145,"Security",1},{1102,"Security",1},
  {104,"System",1},{1100,"Security",1},{6005,"EventLog",0},{6006,"EventLog",0},{6008,"EventLog",0},{7036,"Service Control Manager",0},{7040,"Service Control Manager",0},{7045,"Service Control Manager",0},{12,"Kernel-General",0},{13,"Kernel-General",0},
  {1149,"RemoteConnectionManager",0},{21,"LocalSessionManager",0},{22,"LocalSessionManager",0},{24,"LocalSessionManager",0},{25,"LocalSessionManager",0},{1024,"TerminalServices-ClientActiveXCore",0},{1102,"TerminalServices-ClientUSBDevices",0},
  {4103,"PowerShell",0},{4104,"PowerShell",0},{4105,"PowerShell",0},{4106,"PowerShell",0},{400,"PowerShell",0},{403,"PowerShell",0},{800,"PowerShell",0},{5857,"WMI-Activity",0},{5858,"WMI-Activity",0},{5859,"WMI-Activity",0},{5860,"WMI-Activity",0},{5861,"WMI-Activity",0},
  {106,"TaskScheduler",0},{140,"TaskScheduler",0},{141,"TaskScheduler",0},{200,"TaskScheduler",0},{201,"TaskScheduler",0},{1116,"Windows Defender",0},{1117,"Windows Defender",0},{5001,"Windows Defender",0},{5007,"Windows Defender",0},{5010,"Windows Defender",0},
  {1,"Sysmon",0},{3,"Sysmon",0},{7,"Sysmon",0},{8,"Sysmon",0},{10,"Sysmon",0},{11,"Sysmon",0},{13,"Sysmon",0},{22,"Sysmon",0},{59,"Bits-Client",0},{60,"Bits-Client",0},{20,"Bits-Client",0},{11707,"MsiInstaller",0},{11724,"MsiInstaller",0},{1033,"MsiInstaller",0},{1034,"MsiInstaller",0},
};
static int is_highlight(unsigned id, const char *chan, const char *prov) {
  for (size_t i = 0; i < sizeof HL / sizeof HL[0]; i++) if (HL[i].id == id && strstr(HL[i].on_channel ? chan : prov, HL[i].match)) return 1;
  return 0;
}
static void csv_text(FILE *f, const char *s) {   /* CSV text; newlines kept as \n so every event stays on one line */
  fputc('"', f); for (; *s; s++) { if (*s == '"') fputc('"', f); if (*s == '\r') continue; if (*s == '\n') { fputs("\\n", f); continue; } fputc(*s, f); } fputc('"', f);
}
typedef struct { uint64_t events, chunks, bad_chunks, bad_records, tail_records; } evstat;
static void ev_emit(bx *b, uint64_t rid, uint64_t ft, FILE *f, FILE *hf, const char *logname, evstat *st) {
  char ts[48] = "", lv[16], tk[16], op[16], kw[40], pid[16], tid[16], uid[96], idq[16]; FILETIME fi; SYSTEMTIME sy; fi.dwLowDateTime = (DWORD)ft; fi.dwHighDateTime = (DWORD)(ft >> 32);
  if (FileTimeToSystemTime(&fi, &sy)) snprintf(ts, sizeof ts, "%04d-%02d-%02dT%02d:%02d:%02d.%07lluZ", sy.wYear, sy.wMonth, sy.wDay, sy.wHour, sy.wMinute, sy.wSecond, (unsigned long long)(ft % 10000000ULL));
  const char *eid = xn_text(b, "Event/System/EventID"); char prov[200], chan[200]; xn_attr(b, "Event/System/Provider", "Name", prov, sizeof prov); (void)lv; (void)idq;
  snprintf(chan, sizeof chan, "%s", xn_text(b, "Event/System/Channel")); snprintf(lv, sizeof lv, "%s", xn_text(b, "Event/System/Level")); snprintf(tk, sizeof tk, "%s", xn_text(b, "Event/System/Task")); snprintf(op, sizeof op, "%s", xn_text(b, "Event/System/Opcode")); snprintf(kw, sizeof kw, "%s", xn_text(b, "Event/System/Keywords"));
  xn_attr(b, "Event/System/Execution", "ProcessID", pid, sizeof pid); xn_attr(b, "Event/System/Execution", "ThreadID", tid, sizeof tid); xn_attr(b, "Event/System/Security", "UserID", uid, sizeof uid);
  char *data = NULL; int anon = 0;
  for (int i = 0; i < b->cnt; i++) { const char *p = b->n[i].path; if (!strncmp(p, "Event/EventData/", 16) || !strncmp(p, "Event/UserData/", 15)) {
      const char *t = b->n[i].text; if (!t || !t[0]) { if (!(b->n[i].attrs && strstr(b->n[i].attrs, "Name="))) continue; t = ""; }
      char nm[128]; if (b->n[i].attrs && !strncmp(b->n[i].attrs, "Name=", 5)) { const char *e = strchr(b->n[i].attrs, ';'); size_t n = e ? (size_t)(e - b->n[i].attrs) - 5 : 0; if (n > 127) n = 127; memcpy(nm, b->n[i].attrs + 5, n); nm[n] = 0; }
      else if (!strcmp(p, "Event/EventData/Data")) snprintf(nm, sizeof nm, "Data%d", ++anon); else { const char *sl = strrchr(p, '/'); snprintf(nm, sizeof nm, "%s", sl ? sl + 1 : p); }
      if (data) sappend(&data, " | ", 3); sappend(&data, nm, strlen(nm)); sappend(&data, "=", 1); sappend(&data, t, strlen(t)); } }
  char rec[24]; { const char *xr = xn_text(b, "Event/System/EventRecordID"); snprintf(rec, sizeof rec, "%s,", xr[0] ? xr : "0"); if (!xr[0]) snprintf(rec, sizeof rec, "%llu,", (unsigned long long)rid); }   /* the event's own number, as Windows reports it; the file header number differs in exported logs */ const char *comp = xn_text(b, "Event/System/Computer");
  FILE *outs[2] = { f, hf }; int hl = is_highlight((unsigned)atoi(eid), chan, prov);
  for (int k = 0; k < 2; k++) { FILE *o = outs[k]; if (!o || (k == 1 && !hl)) continue; if (k == 1) { csv_text(o, logname); fputc(',', o); }
    fputs(rec, o); fprintf(o, "%s,%s,%s,", ts, eid, lv); csv_text(o, prov); fputc(',', o); csv_text(o, chan); fputc(',', o); csv_text(o, comp); fprintf(o, ",%s,%s,%s,%s,%s,", tk, op, kw, pid, tid); csv_text(o, uid); fputc(',', o); csv_text(o, data ? data : ""); fputc('\n', o); }
  free(data); st->events++;
}
static void evtx_one(const char *path, FILE *out, FILE *hf, const char *logname, evstat *st) {
  FILE *f = fopen_u(path, L"rb"); if (!f) return; unsigned char hdr[4096]; if (fread(hdr, 1, 4096, f) != 4096 || memcmp(hdr, "ElfFile", 8)) { fclose(f); st->bad_chunks++; return; }
  unsigned char *ck = (unsigned char *)malloc(65536); bx *b = (bx *)calloc(1, sizeof *b); if (!ck || !b) { fclose(f); free(ck); free(b); return; }
  uint64_t last_chunk_bad = 0;
  for (;;) {
    size_t got = fread(ck, 1, 65536, f); if (got < 512) break; st->chunks++;
    if (memcmp(ck, "ElfChnk", 8)) { int nz = 0; for (int q = 0; q < 512; q++) if (ck[q]) { nz = 1; break; } if (nz) { st->bad_chunks++; last_chunk_bad = 0; } continue; }
    last_chunk_bad = 0;   /* zero-filled = unused space, anything else = damaged */
    uint32_t used = r32(ck + 0x30); if (used > got) used = (uint32_t)got; uint32_t pos = 512; b->ck = ck; b->cklen = (uint32_t)got;
    while (pos + 24 <= used) {
      if (r32(ck + pos) != 0x00002a2a) break; uint32_t sz = r32(ck + pos + 4); if (sz < 28 || pos + sz > got) { st->bad_records++; last_chunk_bad++; break; }
      uint64_t rid = r64(ck + pos + 8), ft = r64(ck + pos + 16); bx_free(b); uint32_t p = pos + 24; uint32_t e = pos + sz - 4; (void)bx_fragment(b, p, e, NULL, 0, 0);
      if (b->err || !b->cnt) { st->bad_records++; last_chunk_bad++; } else ev_emit(b, rid, ft, out, hf, logname, st);
      pos += sz; }
  }
  if (last_chunk_bad && st->bad_records >= last_chunk_bad) { st->bad_records -= last_chunk_bad; st->tail_records += last_chunk_bad; }   /* damaged records in the LAST chunk = the log was being written while it was copied */
  bx_free(b); free(ck); free(b); fclose(f);
}
static const char *EV_HEAD = "record_id,time_utc,event_id,level,provider,channel,computer,task,opcode,keywords,process_id,thread_id,user_sid,event_data";
static void evtx_find(const char *dir, char (*names)[PM], int *n, int max) {   /* *.evtx under dir, recursive */
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2w(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do { if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) evtx_find(sub, names, n, max); }
    else { size_t l = wcslen(fd.cFileName); if (l > 5 && !_wcsicmp(fd.cFileName + l - 5, L".evtx") && *n < max) { snprintf(names[*n], PM, "%s", sub); (*n)++; } } } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void parse_evtx_all(void) {
  static char names[1500][PM]; int n = 0; char root[PM], od[PM]; snprintf(root, sizeof root, "%s\\raw\\files", WORK); evtx_find(root, names, &n, 1500);
  if (!n) { item("PARSE-EVTX", "event logs parsed to CSV", "NOT_FOUND", "no .evtx copy to parse"); return; }
  snprintf(od, sizeof od, "%s\\parsed", WORK); dir_make(od); snprintf(od, sizeof od, "%s\\parsed\\evtx", WORK); dir_make(od);
  char hp[PM]; snprintf(hp, sizeof hp, "%s\\parsed\\events-highlights.csv", WORK); FILE *hf = fopen_u(hp, L"wb"); if (hf) fprintf(hf, "log,%s\n", EV_HEAD);
  evstat tot; memset(&tot, 0, sizeof tot); int files = 0, empty = 0;
  for (int i = 0; i < n; i++) { const char *bn = strrchr(names[i], '\\'); bn = bn ? bn + 1 : names[i]; char csvp[PM]; snprintf(csvp, sizeof csvp, "%s\\parsed\\evtx\\%s.csv", WORK, bn);
    FILE *o = fopen_u(csvp, L"wb"); if (!o) continue; fprintf(o, "%s\n", EV_HEAD); evstat st; memset(&st, 0, sizeof st); evtx_one(names[i], o, hf, bn, &st); fclose(o);
    if (!st.events) empty++; tot.events += st.events; tot.chunks += st.chunks; tot.bad_chunks += st.bad_chunks; tot.bad_records += st.bad_records; tot.tail_records += st.tail_records; files++; }
  if (hf) fclose(hf);
  char d[300]; snprintf(d, sizeof d, "%d logs, %llu events in parsed\\evtx\\*.csv (%d logs without events), highlights in parsed\\events-highlights.csv; skipped: %llu damaged records, %llu damaged chunks; %llu incomplete trailing records (log was being written during the copy)",
    files, (unsigned long long)tot.events, empty, (unsigned long long)tot.bad_records, (unsigned long long)tot.bad_chunks, (unsigned long long)tot.tail_records);
  item("PARSE-EVTX", "event logs parsed to CSV (every event, plus highlights)", tot.events ? (tot.bad_records || tot.bad_chunks ? "PARTIAL" : "OK") : "EMPTY", d);
}
#pragma GCC diagnostic pop
