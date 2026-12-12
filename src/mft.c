/* C0F for Windows - MFT index and CSV writer.
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#include "mft.h"
#include <stdlib.h>
#include <string.h>

#define ROOT_REC 5ull
#define NONE ((uint64_t)-1)

static void seterr(char *err, size_t n, const char *m) { if (err && n) { strncpy(err, m, n - 1); err[n - 1] = 0; } }

static char lc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

static uint64_t hfn(uint64_t parent, const char *name) {
  uint64_t h = 1469598103934665603ull ^ parent;
  while (*name) { h ^= (uint8_t)lc(*name++); h *= 1099511628211ull; }
  h ^= h >> 31;
  return h;
}

static int name_eq(const char *a, const char *b) {
  while (*a && *b) { if (lc(*a) != lc(*b)) return 0; a++; b++; }
  return *a == *b;
}

static int pool_add(mft_index *ix, const char *s, uint32_t *off) {
  size_t l = strlen(s) + 1;
  if (ix->pool_len + l > ix->pool_cap) {
    size_t nc = ix->pool_cap ? ix->pool_cap * 2 : (1u << 20);
    char *np;
    while (nc < ix->pool_len + l) nc *= 2;
    if (nc > 0xFFFFFFF0u) return -1;
    np = (char *)realloc(ix->pool, nc);
    if (!np) return -1;
    ix->pool = np; ix->pool_cap = nc;
  }
  memcpy(ix->pool + ix->pool_len, s, l);
  *off = (uint32_t)ix->pool_len; ix->pool_len += l;
  return 0;
}

static void h_insert(mft_index *ix, uint64_t rec) {
  size_t i = (size_t)(hfn(ix->parent[rec], ix->pool + ix->name_off[rec]) & (ix->hcap - 1));
  while (ix->hkey_rec[i] != NONE) i = (i + 1) & (ix->hcap - 1);
  ix->hkey_rec[i] = rec;
}

static int ext_ok(const mft_index *ix, uint64_t base, uint64_t ext) {
  int bu = ix->flags[base] & 1, eu = ix->flags[ext] & 8; /* bit3 = extension record in use */
  uint16_t bs = ix->seq[base], rs = ix->ext_bseq[ext];
  if (bu && eu) return rs == bs;
  if (!bu && !eu) return rs == bs || (uint16_t)(rs + 1) == bs; /* freed records get seq+1 */
  return 0;
}

int mft_parse_full(const mft_index *ix, rec_read_fn rd, void *ctx, uint32_t rec_size, uint64_t rec, uint8_t *buf, ntfs_entry *e) {
  ntfs_vol fake;
  uint32_t x;
  int guard = 0;
  memset(&fake, 0, sizeof fake); fake.rec_size = rec_size;
  if (rd(ctx, rec, buf) != 0) return -1;
  ntfs_parse_entry(&fake, rec, buf, e);
  if (e->is_ext) return 1;
  for (x = ix->first_ext ? ix->first_ext[rec] : 0; x && guard < 4096; x = ix->next_ext[x], guard++) {
    if (!ext_ok(ix, rec, x)) continue;
    if (rd(ctx, x, buf) != 0) continue;
    ntfs_parse_entry_ext(&fake, buf, e);
  }
  return 0;
}

int mft_index_build(mft_index *ix, rec_read_fn rd, void *ctx, uint64_t nrec, uint32_t rec_size, char *err, size_t errlen) {
  uint8_t *buf = (uint8_t *)malloc(rec_size);
  ntfs_vol fake;
  ntfs_entry *e = (ntfs_entry *)malloc(sizeof *e);
  uint64_t r, named = 0;
  size_t cnt = nrec ? (size_t)nrec : 1;
  memset(ix, 0, sizeof *ix);
  memset(&fake, 0, sizeof fake); fake.rec_size = rec_size;
  if (nrec > 0xFFFFFFF0ull) { free(buf); free(e); seterr(err, errlen, "MFT too large"); return -1; }
  ix->n = nrec;
  ix->parent = (uint64_t *)calloc(cnt, sizeof *ix->parent);
  ix->seq = (uint16_t *)calloc(cnt, sizeof *ix->seq);
  ix->flags = (uint8_t *)calloc(cnt, 1);
  ix->name_off = (uint32_t *)calloc(cnt, sizeof *ix->name_off);
  ix->first_ext = (uint32_t *)calloc(cnt, sizeof *ix->first_ext);
  ix->next_ext = (uint32_t *)calloc(cnt, sizeof *ix->next_ext);
  ix->ext_bseq = (uint16_t *)calloc(cnt, sizeof *ix->ext_bseq);
  if (!buf || !e || !ix->parent || !ix->seq || !ix->flags || !ix->name_off || !ix->first_ext || !ix->next_ext ||
      !ix->ext_bseq || pool_add(ix, "", &ix->name_off[0])) {
    free(buf); free(e); mft_index_free(ix); seterr(err, errlen, "out of memory for MFT index"); return -1;
  }
  /* pass 1: sequence, flags, extension links */
  for (r = 0; r < nrec; r++) {
    if (rd(ctx, r, buf) != 0) continue;
    ntfs_parse_entry(&fake, r, buf, e);
    ix->seq[r] = (uint16_t)e->seq;
    if (e->is_ext) {
      uint64_t b = e->base_ref;
      if (b < nrec && b != r && r > 0) {
        ix->ext_bseq[r] = (uint16_t)(((uint64_t)buf[0x26] | (uint64_t)buf[0x27] << 8));
        ix->next_ext[r] = ix->first_ext[b]; ix->first_ext[b] = (uint32_t)r;
        if (e->in_use) ix->flags[r] |= 8;
      }
      continue;
    }
    ix->flags[r] = (uint8_t)((e->in_use ? 1 : 0) | (e->is_dir ? 2 : 0));
  }
  /* pass 2: names (base + extension records) */
  for (r = 0; r < nrec; r++) {
    if (mft_parse_full(ix, rd, ctx, rec_size, r, buf, e) != 0) continue;
    if (ix->first_ext[r]) ix->ext_linked++;
    if (e->has_fn) {
      ix->parent[r] = e->parent;
      if (pool_add(ix, e->name, &ix->name_off[r])) { free(buf); free(e); mft_index_free(ix); seterr(err, errlen, "out of memory (names)"); return -1; }
      ix->flags[r] |= 4;
      if (e->in_use) named++;
    }
  }
  ix->hcap = 1024;
  while (ix->hcap < named * 2 + 16) ix->hcap *= 2;
  ix->hkey_rec = (uint64_t *)malloc(ix->hcap * sizeof *ix->hkey_rec);
  if (!ix->hkey_rec) { free(buf); free(e); mft_index_free(ix); seterr(err, errlen, "out of memory (hash)"); return -1; }
  memset(ix->hkey_rec, 0xFF, ix->hcap * sizeof *ix->hkey_rec);
  for (r = 0; r < nrec; r++) if ((ix->flags[r] & 5) == 5 && r != ROOT_REC) h_insert(ix, r);
  free(buf); free(e);
  return 0;
}

void mft_index_free(mft_index *ix) {
  free(ix->parent); free(ix->seq); free(ix->flags); free(ix->name_off); free(ix->pool); free(ix->hkey_rec);
  free(ix->first_ext); free(ix->next_ext); free(ix->ext_bseq);
  memset(ix, 0, sizeof *ix);
}

int mft_path(const mft_index *ix, uint64_t rec, char *out, size_t outlen) {
  uint64_t chain[256];
  int depth = 0, i, orphan = 0;
  size_t o = 0;
  uint64_t r = rec;
  if (rec >= ix->n || !outlen) return -1;
  while (r != ROOT_REC) {
    if (r >= ix->n || !(ix->flags[r] & 4) || depth >= 256) { orphan = 1; break; }
    chain[depth++] = r;
    if (ix->parent[r] == r) { orphan = 1; break; }
    r = ix->parent[r];
  }
  out[0] = 0;
  if (orphan) { o = (size_t)snprintf(out, outlen, "\\$OrphanFiles"); if (o >= outlen) o = outlen - 1; }
  for (i = depth - 1; i >= 0; i--) {
    const char *nm = ix->pool + ix->name_off[chain[i]];
    size_t l = strlen(nm);
    if (o + 1 + l + 1 > outlen) return -1;
    out[o++] = '\\'; memcpy(out + o, nm, l); o += l; out[o] = 0;
  }
  if (!depth && !orphan) { if (outlen > 1) { out[0] = '\\'; out[1] = 0; } }
  return 0;
}

static uint64_t find_child(const mft_index *ix, uint64_t parent, const char *name) {
  size_t i = (size_t)(hfn(parent, name) & (ix->hcap - 1));
  while (ix->hkey_rec[i] != NONE) {
    uint64_t r = ix->hkey_rec[i];
    if (ix->parent[r] == parent && name_eq(ix->pool + ix->name_off[r], name)) return r;
    i = (i + 1) & (ix->hcap - 1);
  }
  return NONE;
}

uint64_t mft_find(const mft_index *ix, const char *path) {
  char comp[512];
  uint64_t cur = ROOT_REC;
  const char *p = path;
  while (*p) {
    size_t l = 0;
    while (*p == '\\' || *p == '/') p++;
    if (!*p) break;
    while (p[l] && p[l] != '\\' && p[l] != '/') l++;
    if (l >= sizeof comp) return NONE;
    memcpy(comp, p, l); comp[l] = 0; p += l;
    cur = find_child(ix, cur, comp);
    if (cur == NONE) return NONE;
  }
  return cur;
}

int mft_children(const mft_index *ix, uint64_t dir_rec, mft_child_cb cb, void *u) {
  uint64_t r;
  for (r = 0; r < ix->n; r++)
    if ((ix->flags[r] & 5) == 5 && ix->parent[r] == dir_rec && r != ROOT_REC)
      if (cb(r, ix->pool + ix->name_off[r], (ix->flags[r] & 2) != 0, u)) return 1;
  return 0;
}

static void csv_field(FILE *f, const char *s) {
  fputc('"', f);
  for (; *s; s++) { if (*s == '"') fputc('"', f); fputc(*s, f); }
  fputc('"', f);
}

/* seconds since 1970 for bodyfile (0 if unset) */
static long long ft_unix(uint64_t ft) { return ft >= 116444736000000000ull ? (long long)((ft - 116444736000000000ull) / 10000000ull) : 0; }

int mft_write_csv(const mft_index *ix, rec_read_fn rd, void *ctx, uint32_t rec_size, const char *drive,
                  FILE *csv, FILE *bf, uint64_t *rows, uint64_t *si_lt_fn) {
  uint8_t *buf = (uint8_t *)malloc(rec_size);
  ntfs_entry *e = (ntfs_entry *)malloc(sizeof *e);
  char *path = (char *)malloc(32768);
  char t[8][40];
  ntfs_vol fake;
  uint64_t r;
  int i;
  if (!buf || !e || !path) { free(buf); free(e); free(path); return -1; }
  memset(&fake, 0, sizeof fake); fake.rec_size = rec_size;
  *rows = 0; *si_lt_fn = 0;
  fputs("record,sequence,in_use,is_directory,parent_record,parent_sequence,path,name,size,ads_count,"
        "si_created,si_modified,si_mft_modified,si_accessed,fn_created,fn_modified,fn_mft_modified,fn_accessed,"
        "si_attributes,si_created_before_fn_created,si_created_no_subsecond\n", csv);
  for (r = 0; r < ix->n; r++) {
    char full[33000];
    int lt, nosub;
    if (mft_parse_full(ix, rd, ctx, rec_size, r, buf, e) != 0) continue;
    if (!e->has_si && !e->has_fn) continue;
    if (!e->has_fn) snprintf(path, 32768, "\\$NoName\\rec%llu", (unsigned long long)r);
    else if (mft_path(ix, r, path, 32768)) strcpy(path, "\\$PathTooLong");
    snprintf(full, sizeof full, "%s%s", drive ? drive : "", path);
    for (i = 0; i < 4; i++) { ntfs_ft_iso(e->si[i], t[i], sizeof t[i]); ntfs_ft_iso(e->fn[i], t[4 + i], sizeof t[4 + i]); }
    lt = e->has_si && e->has_fn && e->si[0] && e->fn[0] && e->si[0] < e->fn[0];
    nosub = e->has_si && e->si[0] && (e->si[0] % 10000000ull) == 0;
    if (lt) (*si_lt_fn)++;
    fprintf(csv, "%llu,%llu,%d,%d,%llu,%llu,", (unsigned long long)r, (unsigned long long)e->seq, e->in_use, e->is_dir,
            (unsigned long long)e->parent, (unsigned long long)e->parent_seq);
    csv_field(csv, full); fputc(',', csv); csv_field(csv, e->name);
    fprintf(csv, ",%llu,%d", (unsigned long long)e->size, e->ads_count);
    for (i = 0; i < 8; i++) fprintf(csv, ",%s", t[i]);
    fprintf(csv, ",0x%08x,%d,%d\n", (unsigned)e->si_attr, lt, nosub);
    if (bf) {
      /* TSK 3.x bodyfile: MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime */
      const char *mode = e->is_dir ? "d/drwxrwxrwx" : "r/rrwxrwxrwx";
      fprintf(bf, "0|%s%s|%llu-128-%llu|%s|0|0|%llu|%lld|%lld|%lld|%lld\n", full, e->in_use ? "" : " (deleted)",
              (unsigned long long)r, (unsigned long long)e->seq, mode, (unsigned long long)e->size,
              ft_unix(e->si[3]), ft_unix(e->si[1]), ft_unix(e->si[2]), ft_unix(e->si[0]));
      if (e->has_fn)
        fprintf(bf, "0|%s ($FILE_NAME)|%llu-48-%llu|%s|0|0|%llu|%lld|%lld|%lld|%lld\n", full, (unsigned long long)r,
                (unsigned long long)e->seq, mode, (unsigned long long)e->size, ft_unix(e->fn[3]), ft_unix(e->fn[1]),
                ft_unix(e->fn[2]), ft_unix(e->fn[0]));
    }
    (*rows)++;
  }
  free(buf); free(e); free(path);
  return 0;
}
