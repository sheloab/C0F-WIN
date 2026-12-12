/* C0F for Windows - copy one NTFS stream to an output sink while hashing it (portable C).
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#ifndef C0F_COPY_H
#define C0F_COPY_H
#include <stdint.h>
#include <stddef.h>
#include "ntfs.h"

/* write len bytes; return 0 on success */
typedef int (*copy_write_fn)(void *ctx, const void *buf, size_t len);

typedef struct {
  uint64_t size;      /* stream size */
  uint64_t skipped;   /* sparse head not copied ($UsnJrnl:$J) */
  uint64_t written;   /* bytes handed to the sink */
  char sha256[65], md5[33];   /* set only when the whole stream was copied */
} copy_result;

/* returns 0 only when every byte from the start offset to the end of the stream was read and written.
 * On failure the hashes stay empty and err says how far the copy got. */
int c0f_copy_stream(ntfs_vol *v, uint64_t rec, const char *stream, int usn_skip, copy_write_fn w, void *wctx,
                    copy_result *res, char *err, size_t errlen);

#endif
