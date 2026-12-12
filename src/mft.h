/* C0F for Windows - MFT index (paths, lookup by path) and mft.csv / bodyfile writer.
 * Works on a COPY of $MFT (raw\...\$MFT), never on the live file.
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#ifndef C0F_MFT_H
#define C0F_MFT_H
#include <stdint.h>
#include <stdio.h>
#include "ntfs.h"

/* read MFT record rec (fixups applied, see ntfs_read_record semantics) */
typedef int (*rec_read_fn)(void *ctx, uint64_t rec, uint8_t *buf);

typedef struct {
  uint64_t n;
  uint64_t *parent;      /* parent record number */
  uint16_t *seq;
  uint8_t  *flags;       /* bit0 in use, bit1 dir, bit2 valid base record with name */
  uint32_t *name_off;    /* offset into pool, UTF-8 NUL-terminated */
  char *pool; size_t pool_len, pool_cap;
  /* hash: (parent, lowercase name) -> record */
  uint64_t *hkey_rec; size_t hcap;
  /* extension records: first_ext[base] -> rec, next_ext[rec] -> rec (0 = none) */
  uint32_t *first_ext, *next_ext;
  uint16_t *ext_bseq;    /* base sequence stored in the extension record */
  uint64_t ext_linked;
} mft_index;

int  mft_index_build(mft_index *ix, rec_read_fn rd, void *ctx, uint64_t nrec, uint32_t rec_size, char *err, size_t errlen);
void mft_index_free(mft_index *ix);
/* full path like "\Windows\System32\config\SYSTEM" (with drive prefix if given) */
int  mft_path(const mft_index *ix, uint64_t rec, char *out, size_t outlen);
/* lookup in-use record by path relative to volume root, '\' or '/' separators, case-insensitive (ASCII);
 * returns record number or (uint64_t)-1 */
uint64_t mft_find(const mft_index *ix, const char *path);
/* list in-use children of a directory record; cb returns nonzero to stop */
typedef int (*mft_child_cb)(uint64_t rec, const char *name, int is_dir, void *u);
int  mft_children(const mft_index *ix, uint64_t dir_rec, mft_child_cb cb, void *u);

/* parse base record rec together with its extension records; 0 = valid base record */
int  mft_parse_full(const mft_index *ix, rec_read_fn rd, void *ctx, uint32_t rec_size, uint64_t rec, uint8_t *buf, ntfs_entry *e);

/* write mft.csv (and bodyfile when bf != NULL); drive like "C:" */
int  mft_write_csv(const mft_index *ix, rec_read_fn rd, void *ctx, uint32_t rec_size, const char *drive,
                   FILE *csv, FILE *bf, uint64_t *rows, uint64_t *si_lt_fn);

#endif
