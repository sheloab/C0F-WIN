/* C0F for Windows - MFT index (paths, lookup by path) and mft.csv / bodyfile writer.
 * The index works on any record source: the live volume (to find files to copy) or a copy of $MFT
 * (c0f-ntfs mft parses its own hashed copy, design 7A).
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
  uint64_t *parent;      /* parent record number of the primary name */
  uint16_t *pseq;        /* parent sequence number of the primary name */
  uint16_t *seq;
  uint8_t  *flags;       /* bit0 in use, bit1 dir, bit2 valid base record with name, bit3 extension in use */
  uint32_t *name_off;    /* primary name: offset into pool, UTF-8 NUL-terminated */
  char *pool; size_t pool_len, pool_cap;
  /* every name (hard links) of in-use records: used for lookup by path and directory listing */
  uint32_t *lk_rec, *lk_parent, *lk_name; size_t nlk, lk_cap;
  uint32_t *hk; size_t hcap;     /* hash (parent, upper-cased name) -> link index */
  const uint16_t *upcase;        /* volume $UpCase table or NULL (ASCII folding) */
  /* extension records: first_ext[base] -> rec, next_ext[rec] -> rec (0 = none) */
  uint32_t *first_ext, *next_ext;
  uint16_t *ext_bseq;    /* base sequence stored in the extension record */
  uint64_t ext_linked;
  uint64_t io_errors;        /* records that could not be read (I/O error or unmapped part of $MFT) */
  uint64_t corrupt_records;  /* FILE records whose update sequence check failed */
  uint64_t links_dropped;    /* names beyond NTFS_MAX_LINKS per record */
} mft_index;

int  mft_index_build(mft_index *ix, rec_read_fn rd, void *ctx, uint64_t nrec, uint32_t rec_size, const uint16_t *upcase,
                     char *err, size_t errlen);
void mft_index_free(mft_index *ix);
/* full path like "\Windows\System32\config\SYSTEM" of the primary name; a parent whose sequence number
 * no longer matches (record reused) ends the chain under \$OrphanFiles */
int  mft_path(const mft_index *ix, uint64_t rec, char *out, size_t outlen);
/* lookup in-use record by path relative to volume root, '\' or '/' separators, case-insensitive with the
 * volume $UpCase table; any hard link name works. returns record number or (uint64_t)-1 */
uint64_t mft_find(const mft_index *ix, const char *path);
/* list in-use names in a directory (each hard link once); cb returns nonzero to stop */
typedef int (*mft_child_cb)(uint64_t rec, const char *name, int is_dir, void *u);
int  mft_children(const mft_index *ix, uint64_t dir_rec, mft_child_cb cb, void *u);

/* parse base record rec together with its extension records; 0 = valid base record */
int  mft_parse_full(const mft_index *ix, rec_read_fn rd, void *ctx, uint32_t rec_size, uint64_t rec, uint8_t *buf, ntfs_entry *e);

/* write mft.csv (and bodyfile when bf != NULL); drive like "C:" */
int  mft_write_csv(const mft_index *ix, rec_read_fn rd, void *ctx, uint32_t rec_size, const char *drive,
                   FILE *csv, FILE *bf, uint64_t *rows, uint64_t *si_lt_fn);

#endif
