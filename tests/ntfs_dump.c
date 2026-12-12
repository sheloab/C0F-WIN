/* Test harness for the NTFS reader: works on an image file opened read-only.
 * usage: ntfs_dump IMG info | cat PATH [STREAM] | csv OUT.csv [BODY] | mftcopy OUT | sha PATH [STREAM] | shaall
 *        | copytest PATH OUT STREAM|- WRITE_LIMIT READ_FAIL_AFTER | mftcsv MFTCOPY OUT.csv
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/ntfs.h"
#include "../src/mft.h"
#include "../src/hash.h"
#include "../src/copy.h"

/* fault injection for tests: fail every read once FAIL_READ_AFTER bytes of data were read */
static int g_count = 0; static uint64_t g_read = 0, g_fail_after = 0;
static int img_read(void *ctx, uint64_t off, void *buf, size_t len) {
  FILE *f = (FILE *)ctx;
  if (g_count) { g_read += len; if (g_fail_after && g_read > g_fail_after) return -1; }
  if (fseeko(f, (off_t)off, SEEK_SET)) return -1;
  return fread(buf, 1, len, f) == len ? 0 : -1;
}
static ntfs_vol V;
static int rec_rd(void *ctx, uint64_t rec, uint8_t *buf) { return ntfs_read_record(ctx ? (ntfs_vol *)ctx : &V, rec, buf); }
static uint64_t g_wlimit = 0, g_wdone = 0;
static int fwrite_cb(void *ctx, const void *b, size_t l) {
  if (g_wlimit && g_wdone + l > g_wlimit) return -1;
  g_wdone += l; return fwrite(b, 1, l, (FILE *)ctx) != l;
}


static int dump_stream(uint64_t rec, const char *stream, FILE *out, char sha[65]) {
  ntfs_stream s; char err[128]; static uint8_t buf[1 << 20]; uint64_t off = 0; dualhash d; char md5[33];
  if (ntfs_get_stream(&V, rec, stream, &s, err, sizeof err)) { fprintf(stderr, "stream: %s\n", err); return 1; }
  dual_init(&d);
  while (off < s.size) {
    size_t k = s.size - off > sizeof buf ? sizeof buf : (size_t)(s.size - off);
    long long r = ntfs_read_stream(&V, &s, off, buf, k);
    if (r <= 0) { fprintf(stderr, "read failed at %llu\n", (unsigned long long)off); ntfs_free_stream(&s); return 1; }
    if (out) fwrite(buf, 1, (size_t)r, out);
    dual_update(&d, buf, (size_t)r);
    off += (uint64_t)r;
  }
  dual_final(&d, sha, md5);
  ntfs_free_stream(&s);
  return 0;
}

int main(int argc, char **argv) {
  FILE *f; char err[256]; mft_index ix;
  if (argc < 3) { fprintf(stderr, "usage\n"); return 2; }
  f = fopen(argv[1], "rb");
  if (!f || ntfs_open(&V, img_read, f, err, sizeof err)) { fprintf(stderr, "open: %s\n", f ? err : "fopen"); return 1; }
  if (!strcmp(argv[2], "info")) {
    printf("bps=%u cluster=%u rec=%u mft_lcn=%llu mft_size=%llu nrec=%llu runs=%zu incomplete=%d upcase=%d serial=%016llx\n",
           V.bytes_per_sector, V.cluster_size, V.rec_size, (unsigned long long)V.mft_lcn, (unsigned long long)V.mft_size,
           (unsigned long long)V.nrec, V.mft_runs.n, V.mft_incomplete, V.upcase != NULL, (unsigned long long)V.serial);
    return 0;
  }
  if (mft_index_build(&ix, rec_rd, NULL, V.nrec, V.rec_size, V.upcase, err, sizeof err)) { fprintf(stderr, "index: %s\n", err); return 1; }
  if (!strcmp(argv[2], "cat") || !strcmp(argv[2], "sha")) {
    uint64_t r = mft_find(&ix, argv[3]); char sha[65];
    if (r == (uint64_t)-1) { fprintf(stderr, "not found\n"); return 1; }
    if (dump_stream(r, argc > 4 ? argv[4] : NULL, !strcmp(argv[2], "cat") ? stdout : NULL, sha)) return 1;
    if (!strcmp(argv[2], "sha")) printf("%s\n", sha);
    return 0;
  }
  if (!strcmp(argv[2], "csv")) {
    FILE *c = fopen(argv[3], "wb"), *b = argc > 4 ? fopen(argv[4], "wb") : NULL; uint64_t rows, lt;
    mft_write_csv(&ix, rec_rd, NULL, V.rec_size, "C:", c, b, &rows, &lt);
    fclose(c); if (b) fclose(b);
    printf("rows=%llu si_lt_fn=%llu io_errors=%llu corrupt=%llu\n", (unsigned long long)rows, (unsigned long long)lt,
           (unsigned long long)ix.io_errors, (unsigned long long)ix.corrupt_records);
    return 0;
  }
  if (!strcmp(argv[2], "shaall")) { /* every in-use file: sha256 <TAB> path (unnamed stream) */
    uint64_t r; char sha[65]; static char path[32768];
    for (r = 0; r < ix.n; r++) {
      if ((ix.flags[r] & 7) != 5) continue; /* in use, has name, not a directory */
      if (mft_path(&ix, r, path, sizeof path)) continue;
      if (dump_stream(r, NULL, NULL, sha)) { printf("ERROR\t%s\n", path); continue; }
      printf("%s\t%s\n", sha, path);
    }
    return 0;
  }
  if (!strcmp(argv[2], "copytest")) { /* copytest PATH OUT STREAM|- WRITE_LIMIT READ_FAIL_AFTER: exercises the copy error path */
    uint64_t r = mft_find(&ix, argv[3]); FILE *o = fopen(argv[4], "wb"); copy_result res; char e2[400]; int rc;
    const char *st = argc > 5 && strcmp(argv[5], "-") ? argv[5] : NULL;
    if (r == (uint64_t)-1 || !o) { fprintf(stderr, "not found\n"); return 1; }
    g_wlimit = argc > 6 ? strtoull(argv[6], NULL, 10) : 0;
    g_fail_after = argc > 7 ? strtoull(argv[7], NULL, 10) : 0; g_count = 1;
    rc = c0f_copy_stream(&V, r, st, st && !strcmp(st, "$J"), fwrite_cb, o, &res, e2, sizeof e2);
    fclose(o);
    printf("rc=%d status=%s written=%llu size=%llu sha256=%s err=%s\n", rc, rc ? "FAIL" : "OK", (unsigned long long)res.written,
           (unsigned long long)res.size, res.sha256, rc ? e2 : "");
    return rc ? 1 : 0;
  }
  if (!strcmp(argv[2], "mftcsv")) { /* mftcsv MFTCOPY OUT.csv: parse a copy of $MFT like c0f-ntfs mft does */
    FILE *mf = fopen(argv[3], "rb"), *c = fopen(argv[4], "wb"); ntfs_vol mv; mft_index mx; uint64_t rows, lt; off_t sz;
    if (!mf || !c) return 1;
    fseeko(mf, 0, SEEK_END); sz = ftello(mf);
    if (ntfs_open_mft_copy(&mv, img_read, mf, (uint64_t)sz, V.rec_size, V.cluster_size, V.upcase)) return 1;
    if (mft_index_build(&mx, rec_rd, &mv, mv.nrec, mv.rec_size, mv.upcase, err, sizeof err)) return 1;
    mft_write_csv(&mx, rec_rd, &mv, mv.rec_size, "C:", c, NULL, &rows, &lt);
    fclose(c); printf("rows=%llu\n", (unsigned long long)rows); return 0;
  }
  if (!strcmp(argv[2], "mftcopy")) { /* $MFT via its own record 0 */
    FILE *o = fopen(argv[3], "wb"); char sha[65]; int r = dump_stream(0, NULL, o, sha); fclose(o); printf("%s\n", sha); return r;
  }
  return 2;
}
