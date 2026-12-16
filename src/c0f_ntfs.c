/* c0f-ntfs: raw read-only NTFS copier for Windows (XP/2003 .. 11/2025).
 * Opens \\.\X: with GENERIC_READ only and copies files straight from the volume,
 * so locked files ($MFT, hives, evtx, $UsnJrnl:$J, pagefile metadata) can be collected
 * without any Windows tool. Every copy is hashed while reading and verified after writing
 * (the verify pass reads the output back without the file cache where the target allows it).
 *
 * usage:
 *   c0f-ntfs info   X:
 *   c0f-ntfs copy   X: <path-in-volume> <out-file> [stream]     e.g. \Windows\System32\config\SYSTEM
 *   c0f-ntfs list   X: <list-file> <out-dir> <log.csv>         list: one "path[|stream]" per line, UTF-8
 *   c0f-ntfs mft    X: <out-dir>                                $MFT copy, then mft.csv + bodyfile parsed FROM THAT COPY
 *   c0f-ntfs usn    X: <out-file>                               $Extend\$UsnJrnl:$J (sparse head skipped)
 * every command first prints "tool=c0f-ntfs version=.. sha256=.. md5=.. exe=.." (its own program file);
 * list also writes it as a TOOL row in the log
 * exit codes: 0 ok, 1 partial (see log), 2 usage, 3 volume error
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ntfs.h"
#include "mft.h"
#include "hash.h"
#include "copy.h"

#define C0F_NTFS_VERSION "0.2.3"
#define CHUNK (1u << 20)
#define PATHMAX 32768

typedef struct {
  HANDLE h; uint32_t sector; uint8_t *bounce; size_t bounce_len;
} rawvol;

static int vol_read(void *ctx, uint64_t off, void *buf, size_t len) {
  rawvol *v = (rawvol *)ctx;
  uint64_t start = off - off % v->sector;
  uint64_t end = (off + len + v->sector - 1) / v->sector * v->sector;
  size_t need = (size_t)(end - start);
  LARGE_INTEGER li; DWORD got = 0;
  if (need > v->bounce_len) {
    if (v->bounce) VirtualFree(v->bounce, 0, MEM_RELEASE);
    v->bounce = (uint8_t *)VirtualAlloc(NULL, need, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); /* page aligned */
    v->bounce_len = v->bounce ? need : 0;
    if (!v->bounce) return -1;
  }
  li.QuadPart = (LONGLONG)start;
  if (!SetFilePointerEx(v->h, li, NULL, FILE_BEGIN)) return -1;
  if (!ReadFile(v->h, v->bounce, (DWORD)need, &got, NULL) || got != need) return -1;
  memcpy(buf, v->bounce + (off - start), len);
  return 0;
}

static ntfs_vol V;
static rawvol RV;
/* own program file: path, size, hashes (filled by self_id at start) */
static char SELF_SHA[65] = "UNKNOWN", SELF_MD5[33] = "UNKNOWN", SELF_PATH[4 * MAX_PATH] = "UNKNOWN";
static uint64_t SELF_SIZE;
static int rec_rd(void *ctx, uint64_t rec, uint8_t *buf) { return ntfs_read_record((ntfs_vol *)ctx, rec, buf); }

static WCHAR *u8w(const char *s) {
  int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
  WCHAR *w = (WCHAR *)malloc((size_t)(n > 0 ? n : 1) * sizeof(WCHAR));
  if (w) { if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n); else w[0] = 0; }
  return w;
}

/* absolute path with the \\?\ prefix (\\?\UNC\ for shares): lifts the 260-character MAX_PATH limit */
static WCHAR *longw(const char *u8) {
  WCHAR *w = u8w(u8), *full, *res; DWORD n; size_t l;
  if (!w) return NULL;
  if (!wcsncmp(w, L"\\\\?\\", 4)) return w;
  n = GetFullPathNameW(w, 0, NULL, NULL);
  full = (WCHAR *)malloc((size_t)(n + 1) * sizeof(WCHAR));
  if (!n || !full || !GetFullPathNameW(w, n + 1, full, NULL)) { free(full); return w; }
  free(w);
  l = wcslen(full);
  res = (WCHAR *)malloc((l + 9) * sizeof(WCHAR));
  if (!res) return full;
  if (full[0] == L'\\' && full[1] == L'\\') { wcscpy(res, L"\\\\?\\UNC\\"); wcscat(res, full + 2); }
  else { wcscpy(res, L"\\\\?\\"); wcscat(res, full); }
  free(full);
  return res;
}

/* UTF-8 argv from wmain (-municode; msvcrt __wgetmainargs exists since NT 4) */
static char **utf8_argv(int n, wchar_t **wa) {
  int i; char **a = (char **)calloc((size_t)n + 1, sizeof(char *));
  for (i = 0; i < n && a; i++) {
    int k = WideCharToMultiByte(CP_UTF8, 0, wa[i], -1, NULL, 0, NULL, NULL);
    a[i] = (char *)malloc((size_t)(k > 0 ? k : 1));
    if (k > 0) WideCharToMultiByte(CP_UTF8, 0, wa[i], -1, a[i], k, NULL, NULL); else a[i][0] = 0;
  }
  return a;
}

static FILE *wfopen_u8(const char *path, const char *mode) {
  WCHAR *wp = longw(path), wm[8]; FILE *f; int i;
  for (i = 0; mode[i] && i < 7; i++) wm[i] = (WCHAR)mode[i];
  wm[i] = 0;
  f = wp ? _wfopen(wp, wm) : NULL; free(wp);
  return f;
}

static int exists_u8(const char *path) {
  WCHAR *w = longw(path); int r = w && GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES; free(w); return r;
}

static void now_iso(char *out, size_t n) {
  SYSTEMTIME t; GetSystemTime(&t);
  snprintf(out, n, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
}

static int open_volume(const char *drv) {
  WCHAR path[16]; char err[160]; DISK_GEOMETRY g; DWORD br;
  if (!drv[0] || drv[1] != ':') { fprintf(stderr, "volume must look like C:\n"); return -1; }
  swprintf(path, 16, L"\\\\.\\%c:", drv[0]);
  /* read only; share everything so the running system is not disturbed */
  RV.h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
  if (RV.h == INVALID_HANDLE_VALUE) { fprintf(stderr, "cannot open %s (error %lu; run as Administrator)\n", drv, GetLastError()); return -1; }
  RV.sector = 512;
  if (DeviceIoControl(RV.h, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &g, sizeof g, &br, NULL) && g.BytesPerSector >= 512)
    RV.sector = g.BytesPerSector;
  if (ntfs_open(&V, vol_read, &RV, err, sizeof err)) { fprintf(stderr, "%s: %s\n", drv, err); return -1; }
  if (V.mft_incomplete) fprintf(stderr, "WARNING: %s $MFT run list incomplete; records past the gap cannot be read\n", drv);
  if (!V.upcase) fprintf(stderr, "WARNING: %s $UpCase not loaded; path lookup folds ASCII letters only\n", drv);
  return 0;
}

/* SHA-256 + MD5 of a file; the read bypasses the file cache when the target allows it */
static int hash_file(const char *path, char sha[65], char md5[33], uint64_t *size) {
  WCHAR *w = longw(path); HANDLE h; uint8_t *buf; dualhash d; DWORD got;
  int rc = 0;
  if (!w) return -1;
  h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (h == INVALID_HANDLE_VALUE) h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  free(w);
  if (h == INVALID_HANDLE_VALUE) return -1;
  buf = (uint8_t *)VirtualAlloc(NULL, CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); /* aligned for unbuffered reads */
  if (!buf) { CloseHandle(h); return -1; }
  dual_init(&d);
  for (;;) {
    if (!ReadFile(h, buf, CHUNK, &got, NULL)) { rc = -1; break; }
    if (!got) break;
    dual_update(&d, buf, got);
  }
  CloseHandle(h); VirtualFree(buf, 0, MEM_RELEASE);
  dual_final(&d, sha, md5);
  if (size) *size = d.size;
  return rc;
}

static int write_h(void *ctx, const void *buf, size_t len) {
  DWORD put = 0;
  return !WriteFile(*(HANDLE *)ctx, buf, (DWORD)len, &put, NULL) || put != len;
}

/* stream rec[:stream] -> file, hashed; then the written file is read back and compared */
static int copy_to_file(ntfs_vol *v, uint64_t rec, const char *stream, const char *out, int usn, copy_result *res,
                        char *err, size_t errlen) {
  WCHAR *w = longw(out); HANDLE h; char sha2[65], md52[33]; uint64_t sz2 = 0; int r;
  memset(res, 0, sizeof *res);
  if (!w) { snprintf(err, errlen, "out of memory"); return -1; }
  h = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
  free(w);
  if (h == INVALID_HANDLE_VALUE) { snprintf(err, errlen, "cannot create output (error %lu)", GetLastError()); return -1; }
  r = c0f_copy_stream(v, rec, stream, usn, write_h, &h, res, err, errlen);
  if (!FlushFileBuffers(h) && !r) { snprintf(err, errlen, "flush error %lu", GetLastError()); r = -1; }
  if (!CloseHandle(h) && !r) { snprintf(err, errlen, "close error %lu", GetLastError()); r = -1; }
  if (r) { res->sha256[0] = res->md5[0] = 0; return -1; }
  if (hash_file(out, sha2, md52, &sz2)) { DWORD e = GetLastError(); snprintf(err, errlen, "cannot reopen output for verify (error %lu; an antivirus may have locked or quarantined the copy)", (unsigned long)e); res->sha256[0] = res->md5[0] = 0; return -1; }
  if (strcmp(res->sha256, sha2) || sz2 != res->written) {
    snprintf(err, errlen, "VERIFY_FAIL output differs from source (read-back sha256 %s)", sha2);
    res->sha256[0] = res->md5[0] = 0; return -1;
  }
  return 0;
}

static void csvq(FILE *f, const char *s) {
  fputc('"', f);
  if (s && (*s == '=' || *s == '+' || *s == '-' || *s == '@' || *s == '\t' || *s == '\r')) fputc('\'', f);
  for (; s && *s; s++) { if (*s == '"') fputc('"', f); fputc(*s, f); }
  fputc('"', f);
}

static int cmd_info(void) {
  printf("bytes_per_sector=%u\ncluster_size=%u\nmft_record_size=%u\nmft_lcn=%llu\nmft_size=%llu\nmft_records=%llu\nmft_runs=%u\n"
         "mft_incomplete=%d\nupcase_loaded=%d\nvolume_serial=%016llX\n",
         V.bytes_per_sector, V.cluster_size, V.rec_size, (unsigned long long)V.mft_lcn, (unsigned long long)V.mft_size,
         (unsigned long long)V.nrec, (unsigned)V.mft_runs.n, V.mft_incomplete, V.upcase != NULL, (unsigned long long)V.serial);
  return 0;
}

static int build_index(ntfs_vol *v, mft_index *ix) {
  char err[160];
  if (mft_index_build(ix, rec_rd, v, v->nrec, v->rec_size, v->upcase, err, sizeof err)) { fprintf(stderr, "MFT index: %s\n", err); return -1; }
  if (ix->io_errors || ix->corrupt_records || ix->links_dropped)
    fprintf(stderr, "WARNING: MFT records unreadable=%llu corrupt=%llu hardlink_names_dropped=%llu\n",
            (unsigned long long)ix->io_errors, (unsigned long long)ix->corrupt_records, (unsigned long long)ix->links_dropped);
  return 0;
}

static void log_line(FILE *lg, const char *drv, const char *path, const char *stream, const char *out, const char *status,
                     uint64_t size, uint64_t skipped, const char *sha, const char *md5, const char *err) {
  char ts[40]; now_iso(ts, sizeof ts);
  fprintf(lg, "%s,%s,", ts, drv); csvq(lg, path); fputc(',', lg); csvq(lg, stream ? stream : ""); fputc(',', lg);
  csvq(lg, out); fprintf(lg, ",%s,%llu,%llu,%s,%s,", status, (unsigned long long)size, (unsigned long long)skipped, sha, md5);
  csvq(lg, err); fputc('\n', lg); fflush(lg);
}

static int cmd_copy(const char *drv, const char *path, const char *out, const char *stream) {
  mft_index ix; uint64_t rec; copy_result res; char err[400] = "";
  int usn;
  if (build_index(&V, &ix)) return 3;
  rec = mft_find(&ix, path);
  if (rec == (uint64_t)-1) { fprintf(stderr, "not found: %s\n", path); mft_index_free(&ix); return 1; }
  usn = stream && !strcmp(stream, "$J");
  if (exists_u8(out)) { fprintf(stderr, "output exists, not overwritten: %s\n", out); mft_index_free(&ix); return 1; }
  if (copy_to_file(&V, rec, stream, out, usn, &res, err, sizeof err)) {
    fprintf(stderr, "copy failed: %s\n", err); mft_index_free(&ix); return 1;
  }
  printf("%s%s%s%s -> %s\nsize=%llu skipped_sparse=%llu\nsha256=%s\nmd5=%s\n", drv, path, stream ? ":" : "", stream ? stream : "",
         out, (unsigned long long)res.written, (unsigned long long)res.skipped, res.sha256, res.md5);
  mft_index_free(&ix);
  return 0;
}

/* list file: "path" or "path|stream"; '*' as last component copies all files of that directory */
typedef struct { const char *drv, *outdir; FILE *lg; int fails, oks, notfound; mft_index *ix; const char *dirpath; } listctx;

/* out-dir\<drive letter><path>[__stream]; characters Windows does not allow in names become '_'.
 * A component that Windows path normalisation would change ("." / ".." / only dots and spaces / ending in a dot
 * or space, or that is a DOS device name such as CON/NUL/AUX/COM1) gets a trailing '_', so an output can never land outside out-dir or merge with another name.
 * returns -1 when the name does not fit (never truncated silently) */
/* DOS device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, with or without an extension) cannot be created as files by name */
static int reserved_dev(const char *s, size_t len) {
  size_t b = 0; static const char *nm[] = { "con", "prn", "aux", "nul" }; int i;
  while (b < len && s[b] != '.') b++;
  while (b && s[b - 1] == ' ') b--;
  if (b == 3) { for (i = 0; i < 4; i++) if (!_strnicmp(s, nm[i], 3)) return 1; }
  if (b == 4 && (!_strnicmp(s, "com", 3) || !_strnicmp(s, "lpt", 3)) && s[3] >= '1' && s[3] <= '9') return 1;
  return 0;
}
static int out_name(const char *outdir, const char *drv, const char *path, const char *stream, char *out, size_t n) {
  size_t o, cs; const char *p; int k;
  k = snprintf(out, n, "%s\\%c", outdir, drv[0]);
  if (k < 0 || (size_t)k >= n) return -1;
  o = (size_t)k; cs = o;
  for (p = path; ; p++) {
    unsigned char ch = (unsigned char)*p;
    if (o + 3 >= n) return -1;
    if (ch == '/') ch = '\\';
    if (ch == '\\' || !ch) {            /* end of a component out[cs+1 .. o) */
      if (o > cs + 1 && (out[o - 1] == '.' || out[o - 1] == ' ')) out[o++] = '_';
      else if (o > cs + 1 && reserved_dev(out + cs + 1, o - cs - 1)) {   /* the device name is the part before the FIRST dot: CON.txt -> CON_.txt, nul -> nul_ */
        size_t b = 0, len = o - cs - 1; while (b < len && out[cs + 1 + b] != '.') b++;
        while (b && out[cs + b] == ' ') b--;
        memmove(out + cs + 1 + b + 1, out + cs + 1 + b, len - b); out[cs + 1 + b] = '_'; o++;
      }
      if (!ch) break;
      cs = o;
    } else if (ch < 0x20 || ch == ':' || ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|') ch = '_';
    out[o++] = (char)ch;
  }
  out[o] = 0;
  if (stream && *stream) {
    size_t l = strlen(out);
    const char *sp = stream[0] == '$' ? stream + 1 : stream;
    k = snprintf(out + l, n - l, "__%s", sp);
    if (k < 0 || (size_t)k >= n - l) return -1;
    for (; out[l]; l++) if ((unsigned char)out[l] < 0x20 || strchr(":*?\"<>|\\/", out[l])) out[l] = '_';
  }
  return 0;
}

/* never overwrite: name, name~2, name~3 ... (two NTFS names that differ only in case map to one Windows name) */
static int unique_name(char *out, size_t n) {
  size_t l = strlen(out); int i;
  if (!exists_u8(out)) return 0;
  for (i = 2; i < 10000; i++) {
    if (snprintf(out + l, n - l, "~%d", i) >= (int)(n - l)) return -1;
    if (!exists_u8(out)) return 0;
  }
  return -1;
}

static void mkdirs_for(const char *file) {
  WCHAR *w = longw(file); size_t i, start, l;
  if (!w) return;
  l = wcslen(w);
  /* skip \\?\C:\ or \\?\UNC\server\share\ */
  if (!wcsncmp(w, L"\\\\?\\UNC\\", 8)) {
    int seps = 0;
    for (start = 8; start < l && seps < 2; start++) if (w[start] == L'\\') seps++;
  } else start = 7;
  for (i = start; i < l; i++)
    if (w[i] == L'\\') { w[i] = 0; CreateDirectoryW(w, NULL); w[i] = L'\\'; }
  free(w);
}

static void copy_one(listctx *c, uint64_t rec, const char *path, const char *stream) {
  char *out = (char *)malloc(PATHMAX), err[400] = ""; copy_result res;
  int usn = stream && !strcmp(stream, "$J");
  memset(&res, 0, sizeof res);
  if (!out) { log_line(c->lg, c->drv, path, stream, "", "FAIL", 0, 0, "", "", "out of memory"); c->fails++; return; }
  if (out_name(c->outdir, c->drv, path, stream, out, PATHMAX) || unique_name(out, PATHMAX)) {
    log_line(c->lg, c->drv, path, stream, "", "FAIL", 0, 0, "", "", "output path too long"); c->fails++; free(out); return;
  }
  mkdirs_for(out);
  if (copy_to_file(&V, rec, stream, out, usn, &res, err, sizeof err)) {
    log_line(c->lg, c->drv, path, stream, out, "FAIL", res.written, res.skipped, "", "", err); c->fails++;
  } else { log_line(c->lg, c->drv, path, stream, out, "OK", res.written, res.skipped, res.sha256, res.md5, ""); c->oks++; }
  free(out);
}

static int child_cb(uint64_t rec, const char *name, int is_dir, void *u) {
  listctx *c = (listctx *)u; char *p;
  size_t l;
  if (is_dir) return 0;
  l = strlen(c->dirpath) + strlen(name) + 2;
  p = (char *)malloc(l);
  if (!p) return 0;
  snprintf(p, l, "%s\\%s", c->dirpath, name);
  { char *q = p + strlen(c->dirpath) + 1; for (; *q; q++) if (*q == '\\' || *q == '/') *q = '_'; }
  copy_one(c, rec, p, NULL);
  free(p);
  return 0;
}

static int cmd_list(const char *drv, const char *listfile, const char *outdir, const char *logfile) {
  mft_index ix; FILE *lf = wfopen_u8(listfile, "rb"), *lg; char line[8192]; listctx c;
  int newlog, first = 1;
  if (!lf) { fprintf(stderr, "cannot read %s\n", listfile); return 2; }
  lg = wfopen_u8(logfile, "rb"); newlog = lg == NULL; if (lg) fclose(lg);
  lg = wfopen_u8(logfile, "ab");
  if (!lg) { fclose(lf); fprintf(stderr, "cannot write %s\n", logfile); return 2; }
  if (newlog) fputs("time_utc,volume,path,stream,output,status,bytes,skipped_sparse_bytes,sha256,md5,error\n", lg);
  { char tn[64]; snprintf(tn, sizeof tn, "(tool) c0f-ntfs %s", C0F_NTFS_VERSION);   /* one TOOL row per run */
    log_line(lg, drv, tn, NULL, SELF_PATH, "TOOL", SELF_SIZE, 0, SELF_SHA, SELF_MD5, strcmp(SELF_SHA, "UNKNOWN") ? "" : "cannot read own program file"); }
  if (build_index(&V, &ix)) { fclose(lf); fclose(lg); return 3; }
  memset(&c, 0, sizeof c); c.drv = drv; c.outdir = outdir; c.lg = lg; c.ix = &ix;
  while (fgets(line, sizeof line, lf)) {
    char *nl = strpbrk(line, "\r\n"), *bar, *stream = NULL, *ln = line; size_t l; uint64_t rec;
    if (!nl && !feof(lf)) { /* longer than the buffer: skip the rest of this line */
      int ch; while ((ch = fgetc(lf)) != EOF && ch != '\n') ;
      log_line(lg, drv, "(list line too long)", NULL, "", "FAIL", 0, 0, "", "", "list line longer than 8191 bytes: skipped");
      c.fails++; first = 0; continue;
    }
    if (nl) *nl = 0;
    if (first && !memcmp(ln, "\xEF\xBB\xBF", 3)) ln += 3; /* UTF-8 BOM (Notepad) */
    first = 0;
    if (!ln[0] || ln[0] == '#') continue;
    bar = strchr(ln, '|'); if (bar) { *bar = 0; stream = bar + 1; }
    l = strlen(ln);
    if (l >= 2 && ln[l - 1] == '*' && (ln[l - 2] == '\\' || ln[l - 2] == '/')) {
      ln[l - 2] = 0;
      rec = mft_find(&ix, ln);
      if (rec == (uint64_t)-1) { log_line(lg, drv, ln, NULL, "", "NOT_FOUND", 0, 0, "", "", "directory not found"); c.notfound++; continue; }
      c.dirpath = ln; mft_children(&ix, rec, child_cb, &c);
      continue;
    }
    rec = mft_find(&ix, ln);
    if (rec == (uint64_t)-1) { log_line(lg, drv, ln, stream, "", "NOT_FOUND", 0, 0, "", "", "path not found"); c.notfound++; continue; }
    copy_one(&c, rec, ln, stream);
  }
  fclose(lf); fclose(lg); mft_index_free(&ix);
  /* NOT_FOUND is not a failure (artifacts are optional per system) but always reported */
  printf("copied=%d failed=%d not_found=%d\n", c.oks, c.fails, c.notfound);
  return c.fails ? 1 : 0;
}

/* $MFT copy as a record source (design 7A: parse the hashed copy, never the live MFT) */
typedef struct { HANDLE h; } filectx;
static int file_read(void *ctx, uint64_t off, void *buf, size_t len) {
  filectx *f = (filectx *)ctx; LARGE_INTEGER li; DWORD got = 0;
  li.QuadPart = (LONGLONG)off;
  if (!SetFilePointerEx(f->h, li, NULL, FILE_BEGIN)) return -1;
  return !ReadFile(f->h, buf, (DWORD)len, &got, NULL) || got != len;
}

static int cmd_mft(const char *drv, const char *outdir) {
  mft_index ix; char *p = (char *)malloc(PATHMAX), *mp = (char *)malloc(PATHMAX), err[400] = "", sha2[65], md52[33]; copy_result res;
  uint64_t rows, lt; FILE *csv, *bf; ntfs_vol mv; filectx fc; WCHAR *w; int rc = 0;
  if (!p || !mp) { free(p); free(mp); return 1; }
  snprintf(p, PATHMAX, "%s\\%c_$MFT", outdir, drv[0]);
  if (unique_name(p, PATHMAX)) { free(p); free(mp); return 1; }
  strcpy(mp, p);
  mkdirs_for(p);
  if (copy_to_file(&V, 0, NULL, p, 0, &res, err, sizeof err)) { fprintf(stderr, "$MFT copy failed: %s\n", err); free(p); free(mp); return 1; }
  printf("$MFT -> %s\nsize=%llu\nsha256=%s\nmd5=%s\n", p, (unsigned long long)res.written, res.sha256, res.md5);
  w = longw(p);
  fc.h = w ? CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL) : INVALID_HANDLE_VALUE;
  free(w);
  if (fc.h == INVALID_HANDLE_VALUE || ntfs_open_mft_copy(&mv, file_read, &fc, res.written, V.rec_size, V.cluster_size, V.upcase)) {
    fprintf(stderr, "cannot open the $MFT copy for parsing\n"); if (fc.h != INVALID_HANDLE_VALUE) CloseHandle(fc.h); free(p); free(mp); return 1;
  }
  if (build_index(&mv, &ix)) { CloseHandle(fc.h); ntfs_close(&mv); free(p); free(mp); return 3; }
  snprintf(p, PATHMAX, "%s\\%c_mft.csv", outdir, drv[0]); unique_name(p, PATHMAX); csv = wfopen_u8(p, "wb");
  snprintf(p, PATHMAX, "%s\\%c_mft.bodyfile", outdir, drv[0]); unique_name(p, PATHMAX); bf = wfopen_u8(p, "wb");
  if (!csv || !bf) {
    fprintf(stderr, "cannot write parse output\n"); if (csv) fclose(csv); if (bf) fclose(bf);
    mft_index_free(&ix); CloseHandle(fc.h); ntfs_close(&mv); free(p); free(mp); return 1;
  }
  fputs("\xEF\xBB\xBF", csv); /* UTF-8 BOM for spreadsheet tools */
  mft_write_csv(&ix, rec_rd, &mv, mv.rec_size, drv, csv, bf, &rows, &lt);
  if (fclose(csv) | fclose(bf)) { fprintf(stderr, "error writing parse output\n"); rc = 1; }
  printf("mft_rows=%llu si_created_before_fn_created=%llu extension_linked_bases=%llu unreadable=%llu corrupt=%llu\n",
         (unsigned long long)rows, (unsigned long long)lt, (unsigned long long)ix.ext_linked,
         (unsigned long long)ix.io_errors, (unsigned long long)ix.corrupt_records);
  mft_index_free(&ix); CloseHandle(fc.h); ntfs_close(&mv);
  /* the parser must not have changed its input */
  if (hash_file(mp, sha2, md52, NULL) || strcmp(sha2, res.sha256)) { fprintf(stderr, "PARSER_INTEGRITY_FAIL %s\n", mp); rc = 1; }
  free(p); free(mp);
  return rc;
}

/* Which program ran: its own path and SHA-256/MD5, read from disk at start. Goes into the output so the
 * examiner can later compare it, on a trusted machine, with the signed SHA256SUMS of the release.
 * (On a compromised host this line can be faked like any output: it records, the signed list proves.) */
static void self_id(void) {
  WCHAR w[MAX_PATH + 1]; DWORD n = GetModuleFileNameW(NULL, w, MAX_PATH + 1);
  char sha[65], md5[33];
  if (!n || n > MAX_PATH) return;
  w[n] = 0;
  if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, SELF_PATH, (int)sizeof SELF_PATH, NULL, NULL)) { strcpy(SELF_PATH, "UNKNOWN"); return; }
  if (!hash_file(SELF_PATH, sha, md5, &SELF_SIZE)) { strcpy(SELF_SHA, sha); strcpy(SELF_MD5, md5); }
}

int wmain(int argc, wchar_t **wargv) {
  int rc;
  char **argv = utf8_argv(argc, wargv);
  if (!argv || argc < 3) {
    fprintf(stderr, "c0f-ntfs %s - raw read-only NTFS copier\nusage: c0f-ntfs info|copy|list|mft|usn X: ...\n", C0F_NTFS_VERSION);
    return 2;
  }
  self_id();
  printf("tool=c0f-ntfs version=%s sha256=%s md5=%s exe=%s\n", C0F_NTFS_VERSION, SELF_SHA, SELF_MD5, SELF_PATH);
  if (open_volume(argv[2])) return 3;
  if (!strcmp(argv[1], "info")) rc = cmd_info();
  else if (!strcmp(argv[1], "copy") && argc >= 5) rc = cmd_copy(argv[2], argv[3], argv[4], argc > 5 ? argv[5] : NULL);
  else if (!strcmp(argv[1], "list") && argc >= 6) rc = cmd_list(argv[2], argv[3], argv[4], argv[5]);
  else if (!strcmp(argv[1], "mft") && argc >= 4) rc = cmd_mft(argv[2], argv[3]);
  else if (!strcmp(argv[1], "usn") && argc >= 4) rc = cmd_copy(argv[2], "\\$Extend\\$UsnJrnl", argv[3], "$J");
  else { fprintf(stderr, "bad arguments\n"); rc = 2; }
  ntfs_close(&V);
  CloseHandle(RV.h);
  return rc;
}
