/* hostile run lists must fail cleanly: no endless loop, no read outside the volume, no wrapped offset */
#include "ntfs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static uint64_t VOLSZ = 64ull << 20, lastoff; static int reads;
static int rd(void *ctx, uint64_t off, void *buf, size_t len) {
  (void)ctx; reads++; lastoff = off;
  if (off >= VOLSZ || len > VOLSZ - off) return -1; memset(buf, 0xAB, len); return 0;
}
static int one(const char *name, uint64_t vcn, uint64_t lcn, uint64_t len, int want_fail) {
  ntfs_vol v; ntfs_stream s; ntfs_run r = { vcn, lcn, len, 0 }; uint8_t buf[8192]; long long got;
  memset(&v, 0, sizeof v); v.rd = rd; v.cluster_size = 4096; v.total_clusters = VOLSZ / 4096;
  memset(&s, 0, sizeof s); s.runs.r = &r; s.runs.n = 1; s.size = s.init_size = s.alloc_size = 1ull << 62;
  reads = 0; got = ntfs_read_stream(&v, &s, 0, buf, sizeof buf);
  int failed = got < 0;
  printf("%s %s (read=%lld, volume reads=%d)\n", failed == want_fail ? "PASS" : "FAIL", name, got, reads);
  return failed == want_fail ? 0 : 1;
}
int main(void) {
  int bad = 0;
  bad |= one("run length 2^52 clusters (byte count wraps to 0: 0.2.0 looped forever)", 0, 10, 1ull << 52, 1);
  bad |= one("LCN 2^45 (past the volume end)", 0, 1ull << 45, 4, 1);
  bad |= one("LCN 2^52+10 (offset wraps to a valid place)", 0, (1ull << 52) + 10, 4, 1);
  bad |= one("run ends past the volume end", 0, VOLSZ / 4096 - 1, 4, 1);
  bad |= one("normal run", 0, 100, 4, 0);
  return bad;
}
