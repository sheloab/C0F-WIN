/* C0F for Windows - MFT index and CSV writer.
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#include "mft.h"
#include <stdlib.h>
#include <string.h>

#define ROOT_REC 5ull
#define NONE ((uint64_t)-1)
#define NOLINK 0xFFFFFFFFu
#define MAXU16 512

static void seterr(char *err, size_t n, const char *m) { if (err && n) { strncpy(err, m, n - 1); err[n - 1] = 0; } }

/* name -> upper-cased UTF-16 with the volume table; returns length or (size_t)-1 */
static size_t fold(const mft_index *ix, const char *name, uint16_t *u) {
  size_t n = ntfs_utf8_to_utf16(name, u, MAXU16), i;
  if (n == (size_t)-1) return n;
  for (i = 0; i < n; i++) u[i] = ntfs_upcase(ix->upcase, u[i]);
  return n;
}

static uint64_t hfn_u(uint64_t parent, const uint16_t *u, size_t n) {
  uint64_t h = 1469598103934665603ull ^ parent;
  size_t i;
  for (i = 0; i < n; i++) { h ^= u[i] & 0xFF; h *= 1099511628211ull; h ^= u[i] >> 8; h *= 1099511628211ull; }
  h ^= h >> 31;
  return h;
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

static int link_add(mft_index *ix, uint64_t rec, uint64_t parent, uint32_t name_off) {
  if (ix->nlk == ix->lk_cap) {
    size_t nc = ix->lk_cap ? ix->lk_cap * 2 : 4096;
    uint32_t *a = (uint32_t *)realloc(ix->lk_rec, nc * sizeof *a), *b, *c;
    if (!a) return -1;
    ix->lk_rec = a;
    b = (uint32_t *)realloc(ix->lk_parent, nc * sizeof *b); if (!b) return -1; ix->lk_parent = b;
    c = (uint32_t *)realloc(ix->lk_name, nc * sizeof *c); if (!c) return -1; ix->lk_name = c;
    ix->lk_cap = nc;
  }
  ix->lk_rec[ix->nlk] = (uint32_t)rec;
  ix->lk_parent[ix->nlk] = parent < ix->n ? (uint32_t)parent : NOLINK;
  ix->lk_name[ix->nlk] = name_off;
  ix->nlk++;
  return 0;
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

int mft_index_build(mft_index *ix, rec_read_fn rd, void *ctx, uint64_t nrec, uint32_t rec_size, const uint16_t *upcase,
                    char *err, size_t errlen) {
  uint8_t *buf = (uint8_t *)malloc(rec_size);
  ntfs_vol fake;
  ntfs_entry *e = (ntfs_entry *)malloc(sizeof *e);
  uint16_t *u = (uint16_t *)malloc(MAXU16 * sizeof *u);
  uint64_t r;
  size_t cnt = nrec ? (size_t)nrec : 1, i;
  memset(ix, 0, sizeof *ix);
  memset(&fake, 0, sizeof fake); fake.rec_size = rec_size;
  if (nrec > 0xFFFFFFF0ull) { free(buf); free(e); free(u); seterr(err, errlen, "MFT too large"); return -1; }
  ix->n = nrec; ix->upcase = upcase;
  ix->parent = (uint64_t *)calloc(cnt, sizeof *ix->parent);
  ix->pseq = (uint16_t *)calloc(cnt, sizeof *ix->pseq);
  ix->seq = (uint16_t *)calloc(cnt, sizeof *ix->seq);
  ix->flags = (uint8_t *)calloc(cnt, 1);
  ix->name_off = (uint32_t *)calloc(cnt, sizeof *ix->name_off);
  ix->first_ext = (uint32_t *)calloc(cnt, sizeof *ix->first_ext);
  ix->next_ext = (uint32_t *)calloc(cnt, sizeof *ix->next_ext);
  ix->ext_bseq = (uint16_t *)calloc(cnt, sizeof *ix->ext_bseq);
  if (!buf || !e || !u || !ix->parent || !ix->pseq || !ix->seq || !ix->flags || !ix->name_off || !ix->first_ext ||
      !ix->next_ext || !ix->ext_bseq || pool_add(ix, "", &ix->name_off[0])) {
    free(buf); free(e); free(u); mft_index_free(ix); seterr(err, errlen, "out of memory for MFT index"); return -1;
  }
  /* pass 1: sequence, flags, extension links; count unreadable and corrupt records */
  for (r = 0; r < nrec; r++) {
    int rr = rd(ctx, r, buf);
    if (rr < 0) { ix->io_errors++; continue; }
    if (rr == 2) { ix->corrupt_records++; continue; }
    if (rr) continue; /* never used / not a FILE record */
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
    int k;
    if (mft_parse_full(ix, rd, ctx, rec_size, r, buf, e) != 0) continue;
    if (ix->first_ext[r]) ix->ext_linked++;
    if (!e->has_fn) continue;
    ix->parent[r] = e->parent; ix->pseq[r] = (uint16_t)e->parent_seq;
    if (pool_add(ix, e->name, &ix->name_off[r])) goto oom;
    ix->flags[r] |= 4;
    if (!e->in_use || r == ROOT_REC) continue;
    ix->links_dropped += (uint64_t)e->links_dropped;
    for (k = 0; k < e->nlinks; k++) {
      uint32_t no = ix->name_off[r];
      if (!(e->links[k].parent == e->parent && !strcmp(e->links[k].name, e->name)) && pool_add(ix, e->links[k].name, &no)) goto oom;
      if (link_add(ix, r, e->links[k].parent, no)) goto oom;
    }
  }
  ix->hcap = 1024;
  while (ix->hcap < ix->nlk * 2 + 16) ix->hcap *= 2;
  ix->hk = (uint32_t *)malloc(ix->hcap * sizeof *ix->hk);
  if (!ix->hk) goto oom;
  memset(ix->hk, 0xFF, ix->hcap * sizeof *ix->hk);
  for (i = 0; i < ix->nlk; i++) {
    size_t n, h;
    if (ix->lk_parent[i] == NOLINK) continue;
    n = fold(ix, ix->pool + ix->lk_name[i], u);
    if (n == (size_t)-1) continue;
    h = (size_t)(hfn_u(ix->lk_parent[i], u, n) & (ix->hcap - 1));
    while (ix->hk[h] != NOLINK) h = (h + 1) & (ix->hcap - 1);
    ix->hk[h] = (uint32_t)i;
  }
  free(buf); free(e); free(u);
  return 0;
oom:
  free(buf); free(e); free(u); mft_index_free(ix); seterr(err, errlen, "out of memory (names)"); return -1;
}

void mft_index_free(mft_index *ix) {
  free(ix->parent); free(ix->pseq); free(ix->seq); free(ix->flags); free(ix->name_off); free(ix->pool); free(ix->hk);
  free(ix->lk_rec); free(ix->lk_parent); free(ix->lk_name);
  free(ix->first_ext); free(ix->next_ext); free(ix->ext_bseq);
  memset(ix, 0, sizeof *ix);
}

/* parent record still the directory the name points to: same sequence number, or freed (seq+1) and not reused */
static int pseq_ok(const mft_index *ix, uint64_t p, uint16_t ps) {
  if (!ps) return 1;
  if (ix->seq[p] == ps) return 1;
  return !(ix->flags[p] & 1) && ix->seq[p] == (uint16_t)(ps + 1);
}

int mft_path(const mft_index *ix, uint64_t rec, char *out, size_t outlen) {
  uint64_t chain[256];
  int depth = 0, i, orphan = 0;
  size_t o = 0;
  uint64_t r = rec;
  if (rec >= ix->n || !outlen) return -1;
  while (r != ROOT_REC) {
    uint64_t p;
    if (r >= ix->n || !(ix->flags[r] & 4) || depth >= 256) { orphan = 1; break; }
    chain[depth++] = r;
    p = ix->parent[r];
    if (p == r || p >= ix->n || !pseq_ok(ix, p, ix->pseq[r])) { orphan = 1; break; }
    r = p;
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
  uint16_t a[MAXU16], b[MAXU16];
  size_t na = fold(ix, name, a), h;
  if (na == (size_t)-1 || !ix->hk) return NONE;
  h = (size_t)(hfn_u(parent, a, na) & (ix->hcap - 1));
  while (ix->hk[h] != NOLINK) {
    uint32_t l = ix->hk[h];
    if (ix->lk_parent[l] == parent) {
      size_t nb = fold(ix, ix->pool + ix->lk_name[l], b);
      if (nb == na && !memcmp(a, b, na * sizeof *a)) return ix->lk_rec[l];
    }
    h = (h + 1) & (ix->hcap - 1);
  }
  return NONE;
}

uint64_t mft_find(const mft_index *ix, const char *path) {
  char comp[1024];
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
  size_t i;
  for (i = 0; i < ix->nlk; i++)
    if (ix->lk_parent[i] == dir_rec && ix->lk_rec[i] != ROOT_REC)
      if (cb(ix->lk_rec[i], ix->pool + ix->lk_name[i], (ix->flags[ix->lk_rec[i]] & 2) != 0, u)) return 1;
  return 0;
}

/* CSV field; text that a spreadsheet would run as a formula (= + - @ TAB CR first) gets a leading quote */
static int csv_field(FILE *f, const char *s) {
  int esc = (*s == '=' || *s == '+' || *s == '-' || *s == '@' || *s == '\t' || *s == '\r');
  fputc('"', f);
  if (esc) fputc('\'', f);
  for (; *s; s++) { if (*s == '"') fputc('"', f); fputc(*s, f); }
  fputc('"', f);
  return esc;
}

/* seconds since 1970 for bodyfile (0 if unset) */
static long long ft_unix(uint64_t ft) { return ft >= 116444736000000000ull ? (long long)((ft - 116444736000000000ull) / 10000000ull) : 0; }

int mft_write_csv(const mft_index *ix, rec_read_fn rd, void *ctx, uint32_t rec_size, const char *drive,
                  FILE *csv, FILE *bf, uint64_t *rows, uint64_t *si_lt_fn) {
  uint8_t *buf = (uint8_t *)malloc(rec_size);
  ntfs_entry *e = (ntfs_entry *)malloc(sizeof *e);
  char *path = (char *)malloc(32768), *full = (char *)malloc(33000), *dirp = (char *)malloc(32768);
  char t[8][40];
  uint64_t r;
  int i, pass;
  if (!buf || !e || !path || !full || !dirp) { free(buf); free(e); free(path); free(full); free(dirp); return -1; }
  *rows = 0; *si_lt_fn = 0;
  fputs("record,sequence,in_use,is_directory,parent_record,parent_sequence,path,name,size,ads_count,"
        "si_created,si_modified,si_mft_modified,si_accessed,fn_created,fn_modified,fn_mft_modified,fn_accessed,"
        "si_attributes,si_created_before_fn_created,si_created_no_subsecond,hardlink_count,text_formula_escaped,extra_link_name\n", csv);
  for (r = 0; r < ix->n; r++) {
    int lt, nosub, esc;
    if (mft_parse_full(ix, rd, ctx, rec_size, r, buf, e) != 0) continue;
    if (!e->has_si && !e->has_fn) continue;
    if (!e->has_fn) snprintf(path, 32768, "\\$NoName\\rec%llu", (unsigned long long)r);
    else if (mft_path(ix, r, path, 32768)) strcpy(path, "\\$PathTooLong");
    snprintf(full, 33000, "%s%s", drive ? drive : "", path);
    for (i = 0; i < 4; i++) { ntfs_ft_iso(e->si[i], t[i], sizeof t[i]); ntfs_ft_iso(e->fn[i], t[4 + i], sizeof t[4 + i]); }
    lt = e->has_si && e->has_fn && e->si[0] && e->fn[0] && e->si[0] < e->fn[0];
    nosub = e->has_si && e->si[0] && (e->si[0] % 10000000ull) == 0;
    if (lt) (*si_lt_fn)++;
    /* one row per name: pass -1 = the primary name, pass k = hard link k (a file such as C:\Windows\System32\cmd.exe is usually a
       hard link of a WinSxS file: without these rows the System32 names would not be listed at all) */
    for (pass = -1; pass < (e->has_fn ? e->nlinks : 0); pass++) {
      const char *nm = e->name; uint64_t par = e->parent, pseq = e->parent_seq; int extra = 0;
      if (pass >= 0) {
        const ntfs_link *lk = &e->links[pass];
        if (lk->parent == e->parent && !strcmp(lk->name, e->name)) continue;     /* the primary name again */
        if (mft_path(ix, lk->parent, dirp, 32768)) strcpy(dirp, "\\$PathTooLong");
        { size_t dl = strlen(dirp); snprintf(path, 32768, "%s%s%s", dirp, (dl && dirp[dl - 1] == '\\') ? "" : "\\", lk->name); }
        snprintf(full, 33000, "%s%s", drive ? drive : "", path);
        nm = lk->name; par = lk->parent; pseq = lk->parent_seq; extra = 1;
      }
      fprintf(csv, "%llu,%llu,%d,%d,%llu,%llu,", (unsigned long long)r, (unsigned long long)e->seq, e->in_use, e->is_dir,
              (unsigned long long)par, (unsigned long long)pseq);
      esc = csv_field(csv, full); fputc(',', csv); esc |= csv_field(csv, nm);
      fprintf(csv, ",%llu,%d", (unsigned long long)e->size, e->ads_count);
      for (i = 0; i < 8; i++) fprintf(csv, ",%s", t[i]);
      fprintf(csv, ",0x%08x,%d,%d,%d,%d,%d\n", (unsigned)e->si_attr, lt, nosub, e->nlinks + e->links_dropped, esc, extra);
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
  }
  free(buf); free(e); free(path); free(full); free(dirp);
  return 0;
}
