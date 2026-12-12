/* C0F for Windows - copy one NTFS stream to an output sink while hashing it.
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#include "copy.h"
#include "hash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK (1u << 20)

int c0f_copy_stream(ntfs_vol *v, uint64_t rec, const char *stream, int usn_skip, copy_write_fn w, void *wctx,
                    copy_result *res, char *err, size_t errlen) {
  ntfs_stream s; uint8_t *buf; uint64_t off, size; dualhash d; char sha[65], md5[33];
  int fail = 0, rej = 0;
  memset(res, 0, sizeof *res);
  if (err && errlen) err[0] = 0;
  if (ntfs_get_stream(v, rec, stream, &s, err, errlen)) return -1;
  if (s.encrypted) {
    snprintf(err, errlen, "encrypted (EFS) stream: raw copy not supported, use API fallback");
    ntfs_free_stream(&s); return -1;
  }
  size = s.size;            /* keep: ntfs_free_stream clears s */
  rej = s.alist_rejected;
  res->size = size;
  off = usn_skip ? ntfs_first_data_offset(&s, v->cluster_size) : 0;
  res->skipped = off;
  buf = (uint8_t *)malloc(CHUNK);
  if (!buf) { snprintf(err, errlen, "out of memory"); ntfs_free_stream(&s); return -1; }
  dual_init(&d);
  while (off < size) {
    size_t k = size - off > CHUNK ? CHUNK : (size_t)(size - off);
    long long r = ntfs_read_stream(v, &s, off, buf, k);
    if (r <= 0) { snprintf(err, errlen, "read error at offset %llu", (unsigned long long)off); fail = 1; break; }
    if (w(wctx, buf, (size_t)r)) { snprintf(err, errlen, "write error at offset %llu (disk full?)", (unsigned long long)off); fail = 1; break; }
    dual_update(&d, buf, (size_t)r);
    off += (uint64_t)r; res->written += (uint64_t)r;
  }
  ntfs_free_stream(&s); free(buf);
  if (fail && rej) { size_t l = strlen(err); snprintf(err + l, errlen - l, "; %d attribute-list entries point to reused records", rej); }
  if (fail || off < size) {
    size_t l = strlen(err);
    snprintf(err + l, errlen - l, "; partial output %llu of %llu bytes", (unsigned long long)res->written,
             (unsigned long long)(size - res->skipped));
    return -1;
  }
  dual_final(&d, sha, md5);
  memcpy(res->sha256, sha, sizeof sha); memcpy(res->md5, md5, sizeof md5);
  return 0;
}
