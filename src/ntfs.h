/* C0F for Windows - read-only NTFS reader (portable C, no OS calls).
 * The caller supplies a read callback (raw volume on Windows, image file in tests).
 * Nothing here ever writes to the volume.
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#ifndef C0F_NTFS_H
#define C0F_NTFS_H
#include <stdint.h>
#include <stddef.h>

/* read exactly len bytes at byte offset off; return 0 on success */
typedef int (*vol_read_fn)(void *ctx, uint64_t off, void *buf, size_t len);

typedef struct { uint64_t vcn, lcn, len; int sparse; } ntfs_run;
typedef struct { ntfs_run *r; size_t n, cap; } ntfs_runlist;

typedef struct {
  vol_read_fn rd; void *ctx;
  uint32_t bytes_per_sector, cluster_size, rec_size;
  uint64_t total_sectors, mft_lcn, mftmirr_lcn, serial;
  uint64_t total_clusters; /* 0 = unknown (parsing a $MFT copy): no range check */
  ntfs_runlist mft_runs;   /* runs of $MFT:$DATA, sorted by vcn */
  uint64_t mft_size;       /* data size of $MFT */
  uint64_t nrec;           /* number of MFT records */
  int mft_incomplete;      /* runs of $MFT do not cover its whole size (records past the gap unreadable) */
  uint16_t *upcase;        /* $UpCase table (65536 entries) or NULL: ASCII-only case folding */
  int upcase_owned;
  uint8_t *rcache; uint64_t rc_off; size_t rc_len;   /* MFT read cache (1 MiB blocks) */
} ntfs_vol;

/* data stream of one file (resident or non-resident) */
typedef struct {
  int resident; uint8_t *res; size_t res_len;
  ntfs_runlist runs; uint64_t size, init_size, alloc_size;
  int compressed, encrypted, sparse;
  uint32_t cu_size;        /* compression unit in bytes (compressed streams) */
  int alist_rejected;      /* $ATTRIBUTE_LIST entries skipped: record is no longer this file's extension (reused) */
} ntfs_stream;

#define NTFS_MAX_LINKS 32
typedef struct { uint64_t parent; uint16_t parent_seq; uint8_t ns; char name[766]; } ntfs_link;

typedef struct {
  uint64_t rec, seq, parent, parent_seq, size, alloc;
  int in_use, is_dir, has_si, has_fn, fn_ns, base_ok;
  uint64_t base_ref;       /* base record number (valid when is_ext) */
  int is_ext;              /* raw base reference != 0: this is an extension record */
  uint64_t si[4], fn[4];   /* created, modified, mft_modified, accessed (FILETIME) */
  uint32_t si_attr;
  char name[768];          /* UTF-8, best namespace */
  int ads_count;
  int fn_rank;             /* namespace rank of the chosen $FILE_NAME */
  int nonres_size_set;     /* size taken from the first $DATA extent */
  int nlinks, links_dropped;            /* hard links: every non-DOS $FILE_NAME */
  ntfs_link links[NTFS_MAX_LINKS];
} ntfs_entry;

int  ntfs_open(ntfs_vol *v, vol_read_fn rd, void *ctx, char *err, size_t errlen);
/* treat a file holding a copy of $MFT as the MFT (record r at offset r * rec_size) */
int  ntfs_open_mft_copy(ntfs_vol *v, vol_read_fn rd, void *ctx, uint64_t size, uint32_t rec_size, uint32_t cluster_size,
                        const uint16_t *upcase);
void ntfs_close(ntfs_vol *v);
/* read raw MFT record (fixups applied); 0 ok, 1 not a FILE record, 2 corrupt (fixup mismatch), -1 io */
int  ntfs_read_record(ntfs_vol *v, uint64_t rec, uint8_t *buf);
int  ntfs_parse_entry(ntfs_vol *v, uint64_t rec, const uint8_t *buf, ntfs_entry *e);
/* merge the attributes of an extension record (base_ref == e->rec) into e */
int  ntfs_parse_entry_ext(ntfs_vol *v, const uint8_t *buf, ntfs_entry *e);
/* stream name: NULL/"" = unnamed $DATA; "$J" etc for named streams (case-insensitive) */
int  ntfs_get_stream(ntfs_vol *v, uint64_t rec, const char *stream, ntfs_stream *s, char *err, size_t errlen);
void ntfs_free_stream(ntfs_stream *s);
/* read stream bytes [off, off+len) into buf (sparse = zeros, LZNT1 decompressed); returns bytes read or -1 */
long long ntfs_read_stream(ntfs_vol *v, const ntfs_stream *s, uint64_t off, void *buf, size_t len);
/* first non-sparse byte offset (for $UsnJrnl:$J) */
uint64_t ntfs_first_data_offset(const ntfs_stream *s, uint32_t cluster_size);

/* FILETIME -> "YYYY-MM-DDTHH:MM:SS.fffffffZ" (empty for 0) */
void ntfs_ft_iso(uint64_t ft, char *out, size_t outlen);
/* UTF-16LE -> UTF-8 */
size_t ntfs_utf16_to_utf8(const uint8_t *u16, size_t nchars, char *out, size_t outlen);
/* UTF-8 -> UTF-16 code units (host order); returns count, or (size_t)-1 if it does not fit */
size_t ntfs_utf8_to_utf16(const char *s, uint16_t *out, size_t max);
/* upper-case one UTF-16 unit with the volume table (ASCII only when table is NULL) */
uint16_t ntfs_upcase(const uint16_t *table, uint16_t c);
/* LZNT1 decompression of one compression unit; 0 ok, -1 corrupt */
int  ntfs_lznt1(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);

#endif
