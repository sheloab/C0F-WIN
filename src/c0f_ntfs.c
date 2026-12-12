/* c0f-ntfs: raw read-only NTFS copier for Windows (XP/2003 .. 11/2025).
 * Opens \\.\X: with GENERIC_READ only and copies files straight from the volume,
 * so locked files ($MFT, hives, evtx, $UsnJrnl:$J, pagefile metadata) can be collected
 * without any Windows tool. Every copy is hashed while reading and verified after writing.
 *
 * usage:
 *   c0f-ntfs info   X:
 *   c0f-ntfs copy   X: <path-in-volume> <out-file> [stream]     e.g. \Windows\System32\config\SYSTEM
 *   c0f-ntfs list   X: <list-file> <out-dir> <log.csv>         list: one "path[|stream]" per line
 *   c0f-ntfs mft    X: <out-dir>                                $MFT copy + mft.csv + bodyfile
 *   c0f-ntfs usn    X: <out-file>                               $Extend\$UsnJrnl:$J (sparse head skipped)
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

#define C0F_NTFS_VERSION "0.1.0"
#define CHUNK (1u << 20)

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
static int rec_rd(void *ctx, uint64_t rec, uint8_t *buf) { (void)ctx; return ntfs_read_record(&V, rec, buf); }

static WCHAR *u8w(const char *s) {
  int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
  WCHAR *w = (WCHAR *)malloc((size_t)(n > 0 ? n : 1) * sizeof(WCHAR));
  if (w) { if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n); else w[0] = 0; }
  return w;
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
  WCHAR *wp = u8w(path), wm[8]; FILE *f; int i;
  for (i = 0; mode[i] && i < 7; i++) wm[i] = (WCHAR)mode[i];
  wm[i] = 0;
  f = _wfopen(wp, wm); free(wp);
  return f;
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
  return 0;
}

/* stream rec[:stream] -> file, hashed; then re-read the written file and compare */
static int copy_stream(uint64_t rec, const char *stream, const char *out, int usn_skip, char sha[65], char md5[33],
                       uint64_t *written, uint64_t *skipped, char *err, size_t errlen) {
  ntfs_stream s; FILE *o; uint8_t *buf; uint64_t off; dualhash d; char sha2[65], md52[33];
  *written = 0; *skipped = 0; sha[0] = md5[0] = 0;
  if (ntfs_get_stream(&V, rec, stream, &s, err, errlen)) return -1;
  if (s.compressed || s.encrypted) {
    snprintf(err, errlen, "%s stream: raw copy not supported, use API fallback", s.compressed ? "compressed" : "encrypted");
    ntfs_free_stream(&s); return -1;
  }
  off = usn_skip ? ntfs_first_data_offset(&s, V.cluster_size) : 0;
  *skipped = off;
  buf = (uint8_t *)malloc(CHUNK);
  o = wfopen_u8(out, "wb");
  if (!buf || !o) { snprintf(err, errlen, "cannot create output"); free(buf); if (o) fclose(o); ntfs_free_stream(&s); return -1; }
  dual_init(&d);
  while (off < s.size) {
    size_t k = s.size - off > CHUNK ? CHUNK : (size_t)(s.size - off);
    long long r = ntfs_read_stream(&V, &s, off, buf, k);
    if (r <= 0) { snprintf(err, errlen, "read error at offset %llu", (unsigned long long)off); break; }
    if (fwrite(buf, 1, (size_t)r, o) != (size_t)r) { snprintf(err, errlen, "write error (disk full?)"); r = -1; break; }
    dual_update(&d, buf, (size_t)r);
    off += (uint64_t)r; *written += (uint64_t)r;
  }
  if (fclose(o)) snprintf(err, errlen, "close error");
  dual_final(&d, sha, md5);
  ntfs_free_stream(&s);
  if (off < s.size && s.size) { free(buf); return -1; }
  /* verify what landed on the output disk */
  o = wfopen_u8(out, "rb");
  if (!o) { free(buf); snprintf(err, errlen, "cannot reopen output for verify"); return -1; }
  dual_init(&d);
  for (;;) { size_t k = fread(buf, 1, CHUNK, o); if (!k) break; dual_update(&d, buf, k); }
  fclose(o); free(buf);
  dual_final(&d, sha2, md52);
  if (strcmp(sha, sha2)) { snprintf(err, errlen, "VERIFY_FAIL output hash differs"); return -1; }
  return 0;
}

static void csvq(FILE *f, const char *s) {
  fputc('"', f);
  for (; s && *s; s++) { if (*s == '"') fputc('"', f); fputc(*s, f); }
  fputc('"', f);
}

static int cmd_info(void) {
  printf("bytes_per_sector=%u\ncluster_size=%u\nmft_record_size=%u\nmft_lcn=%llu\nmft_size=%llu\nmft_records=%llu\nmft_runs=%u\nvolume_serial=%016llX\n",
         V.bytes_per_sector, V.cluster_size, V.rec_size, (unsigned long long)V.mft_lcn, (unsigned long long)V.mft_size,
         (unsigned long long)V.nrec, (unsigned)V.mft_runs.n, (unsigned long long)V.serial);
  return 0;
}

static int build_index(mft_index *ix) {
  char err[160];
  if (mft_index_build(ix, rec_rd, NULL, V.nrec, V.rec_size, err, sizeof err)) { fprintf(stderr, "MFT index: %s\n", err); return -1; }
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
  mft_index ix; uint64_t rec, w, sk; char sha[65], md5[33], err[200] = "";
  int usn;
  if (build_index(&ix)) return 3;
  rec = mft_find(&ix, path);
  if (rec == (uint64_t)-1) { fprintf(stderr, "not found: %s\n", path); mft_index_free(&ix); return 1; }
  usn = stream && !strcmp(stream, "$J");
  if (copy_stream(rec, stream, out, usn, sha, md5, &w, &sk, err, sizeof err)) {
    fprintf(stderr, "copy failed: %s\n", err); mft_index_free(&ix); return 1;
  }
  printf("%s%s%s -> %s\nsize=%llu skipped_sparse=%llu\nsha256=%s\nmd5=%s\n", drv, path, stream ? ":" : "", out,
         (unsigned long long)w, (unsigned long long)sk, sha, md5);
  if (stream) printf("stream=%s\n", stream);
  mft_index_free(&ix);
  return 0;
}

/* list file: "path" or "path|stream"; '*' as last component copies all files of that directory */
typedef struct { const char *drv, *outdir; FILE *lg; int fails, oks; mft_index *ix; const char *dirpath; } listctx;

static void out_name(const char *outdir, const char *drv, const char *path, const char *stream, char *out, size_t n) {
  size_t o; const char *p;
  o = (size_t)snprintf(out, n, "%s\\%c", outdir, drv[0]);
  for (p = path; *p && o + 2 < n; p++) out[o++] = (*p == '/') ? '\\' : (*p == ':' || *p == '$') ? (*p == '$' ? '$' : '_') : *p;
  out[o] = 0;
  if (stream && *stream) { size_t l = strlen(out); snprintf(out + l, n - l, "__%s", stream[0] == '$' ? stream + 1 : stream); }
}

static void mkdirs_for(const char *file) {
  char tmp[4096]; size_t i, l = strlen(file);
  if (l >= sizeof tmp) return;
  memcpy(tmp, file, l + 1);
  for (i = 3; i < l; i++) if (tmp[i] == '\\') { WCHAR *w; tmp[i] = 0; w = u8w(tmp); CreateDirectoryW(w, NULL); free(w); tmp[i] = '\\'; }
}

static void copy_one(listctx *c, uint64_t rec, const char *path, const char *stream) {
  char out[4096], sha[65], md5[33], err[200] = ""; uint64_t w, sk;
  int usn = stream && !strcmp(stream, "$J");
  out_name(c->outdir, c->drv, path, stream, out, sizeof out);
  mkdirs_for(out);
  if (copy_stream(rec, stream, out, usn, sha, md5, &w, &sk, err, sizeof err)) {
    log_line(c->lg, c->drv, path, stream, out, "FAIL", w, sk, sha, md5, err); c->fails++;
  } else { log_line(c->lg, c->drv, path, stream, out, "OK", w, sk, sha, md5, ""); c->oks++; }
}

static int child_cb(uint64_t rec, const char *name, int is_dir, void *u) {
  listctx *c = (listctx *)u; char p[4096];
  if (is_dir) return 0;
  snprintf(p, sizeof p, "%s\\%s", c->dirpath, name);
  copy_one(c, rec, p, NULL);
  return 0;
}

static int cmd_list(const char *drv, const char *listfile, const char *outdir, const char *logfile) {
  mft_index ix; FILE *lf = wfopen_u8(listfile, "rb"), *lg; char line[4096]; listctx c;
  int newlog;
  if (!lf) { fprintf(stderr, "cannot read %s\n", listfile); return 2; }
  lg = wfopen_u8(logfile, "rb"); newlog = lg == NULL; if (lg) fclose(lg);
  lg = wfopen_u8(logfile, "ab");
  if (!lg) { fclose(lf); fprintf(stderr, "cannot write %s\n", logfile); return 2; }
  if (newlog) fputs("time_utc,volume,path,stream,output,status,bytes,skipped_sparse_bytes,sha256,md5,error\n", lg);
  if (build_index(&ix)) { fclose(lf); fclose(lg); return 3; }
  memset(&c, 0, sizeof c); c.drv = drv; c.outdir = outdir; c.lg = lg; c.ix = &ix;
  while (fgets(line, sizeof line, lf)) {
    char *nl = strpbrk(line, "\r\n"), *bar, *stream = NULL; size_t l; uint64_t rec;
    if (nl) *nl = 0;
    if (!line[0] || line[0] == '#') continue;
    bar = strchr(line, '|'); if (bar) { *bar = 0; stream = bar + 1; }
    l = strlen(line);
    if (l >= 2 && line[l - 1] == '*' && (line[l - 2] == '\\' || line[l - 2] == '/')) {
      line[l - 2] = 0;
      rec = mft_find(&ix, line);
      if (rec == (uint64_t)-1) { log_line(lg, drv, line, NULL, "", "NOT_FOUND", 0, 0, "", "", "directory not found"); continue; }
      c.dirpath = line; mft_children(&ix, rec, child_cb, &c);
      continue;
    }
    rec = mft_find(&ix, line);
    if (rec == (uint64_t)-1) { log_line(lg, drv, line, stream, "", "NOT_FOUND", 0, 0, "", "", "path not found"); continue; }
    copy_one(&c, rec, line, stream);
  }
  fclose(lf); fclose(lg); mft_index_free(&ix);
  printf("copied=%d failed=%d\n", c.oks, c.fails);
  return c.fails ? 1 : 0;
}

static int cmd_mft(const char *drv, const char *outdir) {
  mft_index ix; char p[4096], sha[65], md5[33], err[200] = ""; uint64_t w, sk, rows, lt; FILE *csv, *bf;
  snprintf(p, sizeof p, "%s\\%c_$MFT", outdir, drv[0]); mkdirs_for(p);
  if (copy_stream(0, NULL, p, 0, sha, md5, &w, &sk, err, sizeof err)) { fprintf(stderr, "$MFT copy failed: %s\n", err); return 1; }
  printf("$MFT -> %s\nsize=%llu\nsha256=%s\nmd5=%s\n", p, (unsigned long long)w, sha, md5);
  if (build_index(&ix)) return 3;
  snprintf(p, sizeof p, "%s\\%c_mft.csv", outdir, drv[0]); csv = wfopen_u8(p, "wb");
  snprintf(p, sizeof p, "%s\\%c_mft.bodyfile", outdir, drv[0]); bf = wfopen_u8(p, "wb");
  if (!csv || !bf) { fprintf(stderr, "cannot write parse output\n"); if (csv) fclose(csv); if (bf) fclose(bf); mft_index_free(&ix); return 1; }
  fputs("\xEF\xBB\xBF", csv); /* UTF-8 BOM for spreadsheet tools */
  mft_write_csv(&ix, rec_rd, NULL, V.rec_size, drv, csv, bf, &rows, &lt);
  fclose(csv); fclose(bf);
  printf("mft_rows=%llu si_created_before_fn_created=%llu extension_linked_bases=%llu\n", (unsigned long long)rows,
         (unsigned long long)lt, (unsigned long long)ix.ext_linked);
  mft_index_free(&ix);
  return 0;
}

int wmain(int argc, wchar_t **wargv) {
  int rc;
  char **argv = utf8_argv(argc, wargv);
  if (argc < 3) {
    fprintf(stderr, "c0f-ntfs %s - raw read-only NTFS copier\nusage: c0f-ntfs info|copy|list|mft|usn X: ...\n", C0F_NTFS_VERSION);
    return 2;
  }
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
