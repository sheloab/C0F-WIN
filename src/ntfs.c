/* C0F for Windows - read-only NTFS reader.
 * Layouts follow the documented on-disk NTFS structures (boot sector, FILE records,
 * update sequence array, attribute headers, mapping pairs).
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#include "ntfs.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define LE16(p) ((uint16_t)((p)[0] | (p)[1] << 8))
#define LE32(p) ((uint32_t)((p)[0] | (p)[1] << 8 | (p)[2] << 16 | (uint32_t)(p)[3] << 24))
static uint64_t LE64(const uint8_t *p) { return (uint64_t)LE32(p) | (uint64_t)LE32(p + 4) << 32; }

#define AT_STANDARD_INFORMATION 0x10
#define AT_ATTRIBUTE_LIST       0x20
#define AT_FILE_NAME            0x30
#define AT_DATA                 0x80
#define AT_END                  0xFFFFFFFFu

static void seterr(char *err, size_t n, const char *msg) { if (err && n) { strncpy(err, msg, n - 1); err[n - 1] = 0; } }

static int rl_add(ntfs_runlist *rl, uint64_t vcn, uint64_t lcn, uint64_t len, int sparse) {
  if (rl->n == rl->cap) {
    size_t nc = rl->cap ? rl->cap * 2 : 16;
    ntfs_run *nr = (ntfs_run *)realloc(rl->r, nc * sizeof *nr);
    if (!nr) return -1;
    rl->r = nr; rl->cap = nc;
  }
  rl->r[rl->n].vcn = vcn; rl->r[rl->n].lcn = lcn; rl->r[rl->n].len = len; rl->r[rl->n].sparse = sparse;
  rl->n++;
  return 0;
}

/* decode mapping pairs starting at p (bounded by end) for an attribute starting at lowest_vcn */
static int decode_runs(const uint8_t *p, const uint8_t *end, uint64_t vcn, ntfs_runlist *rl) {
  int64_t lcn = 0;
  while (p < end && *p) {
    int lb = *p & 0x0F, ob = *p >> 4, i;
    uint64_t len = 0; int64_t off = 0;
    p++;
    if (lb == 0 || lb > 8 || ob > 8 || p + lb + ob > end) return -1;
    for (i = 0; i < lb; i++) len |= (uint64_t)p[i] << (8 * i);
    p += lb;
    if (ob) {
      for (i = 0; i < ob; i++) off |= (int64_t)((uint64_t)p[i] << (8 * i));
      if (p[ob - 1] & 0x80) off |= (int64_t)(~(uint64_t)0 << (8 * ob)); /* sign extend */
      p += ob;
      lcn += off;
      if (lcn < 0) return -1;
      if (rl_add(rl, vcn, (uint64_t)lcn, len, 0)) return -1;
    } else {
      if (rl_add(rl, vcn, 0, len, 1)) return -1;
    }
    vcn += len;
  }
  return 0;
}

static int apply_fixup(uint8_t *buf, uint32_t size) {
  uint16_t usa_ofs = LE16(buf + 4), usa_cnt = LE16(buf + 6), i;
  if (usa_cnt < 2 || (uint32_t)usa_ofs + 2u * usa_cnt > size || (uint32_t)(usa_cnt - 1) * 512u > size) return -1;
  for (i = 1; i < usa_cnt; i++) {
    uint8_t *s = buf + (uint32_t)i * 512u - 2;
    if (s[0] != buf[usa_ofs] || s[1] != buf[usa_ofs + 1]) return -1;
    s[0] = buf[usa_ofs + 2 * i]; s[1] = buf[usa_ofs + 2 * i + 1];
  }
  return 0;
}

/* translate a byte offset in a non-resident stream to a volume offset; returns run index or -1 */
static int run_lookup(const ntfs_runlist *rl, uint64_t vcn, size_t *idx) {
  size_t i;
  for (i = 0; i < rl->n; i++)
    if (vcn >= rl->r[i].vcn && vcn < rl->r[i].vcn + rl->r[i].len) { *idx = i; return 0; }
  return -1;
}

static int read_runs(ntfs_vol *v, const ntfs_runlist *rl, uint64_t off, void *buf, size_t len) {
  uint8_t *out = (uint8_t *)buf;
  while (len) {
    uint64_t vcn = off / v->cluster_size, in = off % v->cluster_size, avail;
    size_t i, k;
    if (run_lookup(rl, vcn, &i)) return -1;
    avail = (rl->r[i].vcn + rl->r[i].len - vcn) * v->cluster_size - in;
    k = len < avail ? len : (size_t)avail;
    if (rl->r[i].sparse) memset(out, 0, k);
    else if (v->rd(v->ctx, (rl->r[i].lcn + (vcn - rl->r[i].vcn)) * v->cluster_size + in, out, k)) return -1;
    out += k; off += k; len -= k;
  }
  return 0;
}

int ntfs_read_record(ntfs_vol *v, uint64_t rec, uint8_t *buf) {
  if (rec >= v->nrec && v->nrec) return 1;
  if (read_runs(v, &v->mft_runs, rec * v->rec_size, buf, v->rec_size)) return -1;
  if (memcmp(buf, "FILE", 4)) return 1;
  if (apply_fixup(buf, v->rec_size)) return 1;
  return 0;
}

/* walk attributes of one record; cb returns nonzero to stop */
typedef int (*attr_cb)(const uint8_t *a, uint32_t alen, void *u);
static int walk_attrs(const uint8_t *buf, uint32_t rec_size, attr_cb cb, void *u) {
  uint32_t off = LE16(buf + 0x14), used = LE32(buf + 0x18);
  if (used > rec_size) used = rec_size;
  while (off + 8 <= used) {
    const uint8_t *a = buf + off;
    uint32_t type = LE32(a), alen = LE32(a + 4);
    if (type == AT_END) break;
    if (alen < 16 || off + alen > used) return -1;
    if (cb(a, alen, u)) return 1;
    off += alen;
  }
  return 0;
}

static int name_matches(const uint8_t *a, const char *stream) {
  uint8_t nl = a[9];
  uint16_t no = LE16(a + 0x0A);
  size_t i, sl = stream ? strlen(stream) : 0;
  if (nl != sl) return 0;
  for (i = 0; i < sl; i++) if (LE16(a + no + 2 * i) != (uint8_t)stream[i]) return 0;
  return 1;
}

typedef struct {
  ntfs_vol *v; const char *stream; ntfs_stream *s; int found; int err;
  uint8_t *alist; size_t alist_len; int alist_nonres; ntfs_runlist alist_runs; uint64_t alist_size;
} stream_ctx;

static int take_data_attr(const uint8_t *a, uint32_t alen, stream_ctx *c) {
  ntfs_stream *s = c->s;
  uint16_t flags = LE16(a + 0x0C);
  if (a[8] == 0) { /* resident */
    uint32_t vl = LE32(a + 0x10); uint16_t vo = LE16(a + 0x14);
    if ((uint32_t)vo + vl > alen) { c->err = 1; return 1; }
    s->resident = 1; s->res = (uint8_t *)malloc(vl ? vl : 1);
    if (!s->res) { c->err = 1; return 1; }
    memcpy(s->res, a + vo, vl); s->res_len = vl; s->size = s->init_size = s->alloc_size = vl;
  } else {
    uint64_t lowvcn = LE64(a + 0x10);
    uint16_t mpo = LE16(a + 0x20);
    if (mpo >= alen || decode_runs(a + mpo, a + alen, lowvcn, &s->runs)) { c->err = 1; return 1; }
    if (lowvcn == 0) { s->alloc_size = LE64(a + 0x28); s->size = LE64(a + 0x30); s->init_size = LE64(a + 0x38); }
  }
  if (flags & 0x00FF) s->compressed = 1;
  if (flags & 0x4000) s->encrypted = 1;
  if (flags & 0x8000) s->sparse = 1;
  c->found = 1;
  return 0;
}

static int stream_cb(const uint8_t *a, uint32_t alen, void *u) {
  stream_ctx *c = (stream_ctx *)u;
  uint32_t type = LE32(a);
  if (type == AT_DATA && name_matches(a, c->stream)) return take_data_attr(a, alen, c);
  if (type == AT_ATTRIBUTE_LIST && !c->alist && !c->alist_nonres) {
    if (a[8] == 0) {
      uint32_t vl = LE32(a + 0x10); uint16_t vo = LE16(a + 0x14);
      if ((uint32_t)vo + vl > alen) return 0;
      c->alist = (uint8_t *)malloc(vl ? vl : 1);
      if (c->alist) { memcpy(c->alist, a + vo, vl); c->alist_len = vl; }
    } else {
      uint16_t mpo = LE16(a + 0x20);
      c->alist_nonres = 1; c->alist_size = LE64(a + 0x30);
      if (mpo < alen) decode_runs(a + mpo, a + alen, 0, &c->alist_runs);
    }
  }
  return 0;
}

static int cmp_run(const void *x, const void *y) {
  const ntfs_run *a = (const ntfs_run *)x, *b = (const ntfs_run *)y;
  return a->vcn < b->vcn ? -1 : a->vcn > b->vcn;
}

/* follow $ATTRIBUTE_LIST: collect matching $DATA pieces from extension records */
static int collect_from_alist(stream_ctx *c, uint64_t base_rec) {
  ntfs_vol *v = c->v;
  const uint8_t *p = c->alist, *end = c->alist + c->alist_len;
  uint8_t *rb = (uint8_t *)malloc(v->rec_size);
  uint64_t done[256]; size_t nd = 0, i;
  if (!rb) return -1;
  while (p + 0x1A <= end) {
    uint32_t type = LE32(p); uint16_t rl = LE16(p + 4);
    uint64_t ref = LE64(p + 0x10) & 0x0000FFFFFFFFFFFFull;
    int seen = 0;
    if (rl < 0x1A || p + rl > end) break;
    if (type == AT_DATA && ref != base_rec) {
      for (i = 0; i < nd; i++) if (done[i] == ref) seen = 1;
      if (!seen && nd < 256) {
        done[nd++] = ref;
        if (ntfs_read_record(v, ref, rb) == 0) walk_attrs(rb, v->rec_size, (attr_cb)stream_cb, c);
      }
    }
    p += rl;
  }
  free(rb);
  return 0;
}

/* load a non-resident $ATTRIBUTE_LIST into c->alist (runs point to volume clusters) */
static void load_alist(ntfs_vol *v, stream_ctx *c) {
  if (!c->alist_nonres || c->alist || !c->alist_size || c->alist_size >= (1u << 24)) return;
  c->alist = (uint8_t *)malloc((size_t)c->alist_size);
  if (!c->alist) return;
  if (read_runs(v, &c->alist_runs, 0, c->alist, (size_t)c->alist_size) == 0) c->alist_len = (size_t)c->alist_size;
  else { free(c->alist); c->alist = NULL; }
}

int ntfs_get_stream(ntfs_vol *v, uint64_t rec, const char *stream, ntfs_stream *s, char *err, size_t errlen) {
  uint8_t *buf = (uint8_t *)malloc(v->rec_size);
  stream_ctx c;
  int r;
  memset(s, 0, sizeof *s);
  memset(&c, 0, sizeof c);
  if (!buf) { seterr(err, errlen, "out of memory"); return -1; }
  c.v = v; c.stream = (stream && *stream) ? stream : NULL; c.s = s;
  r = ntfs_read_record(v, rec, buf);
  if (r) { free(buf); seterr(err, errlen, r < 0 ? "read error on MFT record" : "bad MFT record"); return -1; }
  walk_attrs(buf, v->rec_size, stream_cb, &c);
  load_alist(v, &c);
  if (c.alist && !c.err) {
    /* reset and rebuild from the full attribute list so pieces are complete */
    ntfs_free_stream(s); memset(s, 0, sizeof *s); c.found = 0;
    walk_attrs(buf, v->rec_size, stream_cb, &c);
    collect_from_alist(&c, rec);
  }
  free(buf); free(c.alist); free(c.alist_runs.r);
  if (c.err) { ntfs_free_stream(s); seterr(err, errlen, "corrupt data attribute"); return -1; }
  if (!c.found) { seterr(err, errlen, "stream not found"); return -1; }
  if (!s->resident && s->runs.n > 1) qsort(s->runs.r, s->runs.n, sizeof *s->runs.r, cmp_run);
  return 0;
}

void ntfs_free_stream(ntfs_stream *s) { free(s->res); free(s->runs.r); memset(s, 0, sizeof *s); }

long long ntfs_read_stream(ntfs_vol *v, const ntfs_stream *s, uint64_t off, void *buf, size_t len) {
  if (off >= s->size) return 0;
  if (off + len > s->size) len = (size_t)(s->size - off);
  if (s->resident) { memcpy(buf, s->res + off, len); return (long long)len; }
  if (s->compressed || s->encrypted) return -1;
  /* bytes past initialized size read back as zeros */
  if (off >= s->init_size) { memset(buf, 0, len); return (long long)len; }
  if (off + len > s->init_size) {
    size_t k = (size_t)(s->init_size - off);
    if (read_runs(v, &s->runs, off, buf, k)) return -1;
    memset((uint8_t *)buf + k, 0, len - k);
    return (long long)len;
  }
  if (read_runs(v, &s->runs, off, buf, len)) return -1;
  return (long long)len;
}

uint64_t ntfs_first_data_offset(const ntfs_stream *s, uint32_t cluster_size) {
  size_t i;
  if (s->resident) return 0;
  for (i = 0; i < s->runs.n; i++) if (!s->runs.r[i].sparse) return s->runs.r[i].vcn * cluster_size;
  return s->size;
}

int ntfs_open(ntfs_vol *v, vol_read_fn rd, void *ctx, char *err, size_t errlen) {
  uint8_t bs[512], *rec;
  int8_t cpr;
  uint8_t spc;
  stream_ctx c;
  ntfs_stream s;
  memset(v, 0, sizeof *v);
  v->rd = rd; v->ctx = ctx;
  if (rd(ctx, 0, bs, sizeof bs)) { seterr(err, errlen, "cannot read boot sector"); return -1; }
  if (memcmp(bs + 3, "NTFS    ", 8)) { seterr(err, errlen, "not an NTFS volume"); return -1; }
  v->bytes_per_sector = LE16(bs + 0x0B);
  spc = bs[0x0D];
  v->cluster_size = spc <= 0x80 ? (uint32_t)spc * v->bytes_per_sector : 1u << (256 - spc);
  v->total_sectors = LE64(bs + 0x28);
  v->mft_lcn = LE64(bs + 0x30);
  v->mftmirr_lcn = LE64(bs + 0x38);
  cpr = (int8_t)bs[0x40];
  v->rec_size = cpr > 0 ? (uint32_t)cpr * v->cluster_size : 1u << (-cpr);
  v->serial = LE64(bs + 0x48);
  if (v->bytes_per_sector < 256 || v->bytes_per_sector > 4096 || v->cluster_size == 0 || v->cluster_size > (2u << 20) ||
      v->rec_size < 512 || v->rec_size > 65536) { seterr(err, errlen, "implausible NTFS geometry"); return -1; }
  /* bootstrap: read record 0 directly from mft_lcn, take its $DATA runs */
  rec = (uint8_t *)malloc(v->rec_size);
  if (!rec) { seterr(err, errlen, "out of memory"); return -1; }
  if (rd(ctx, v->mft_lcn * v->cluster_size, rec, v->rec_size) || memcmp(rec, "FILE", 4) || apply_fixup(rec, v->rec_size)) {
    free(rec); seterr(err, errlen, "cannot read $MFT record 0"); return -1;
  }
  memset(&c, 0, sizeof c); memset(&s, 0, sizeof s);
  c.v = v; c.stream = NULL; c.s = &s;
  walk_attrs(rec, v->rec_size, stream_cb, &c);
  if (!c.found || s.resident || c.err) { free(rec); free(c.alist); ntfs_free_stream(&s); seterr(err, errlen, "$MFT has no usable $DATA"); return -1; }
  v->mft_runs = s.runs; v->mft_size = s.size; s.runs.r = NULL;
  v->nrec = v->mft_size / v->rec_size;
  load_alist(v, &c);
  /* extension records of $MFT (large/fragmented MFT): now readable via the first extent */
  if (c.alist) {
    ntfs_stream s2; stream_ctx c2;
    memset(&s2, 0, sizeof s2); memset(&c2, 0, sizeof c2);
    c2.v = v; c2.stream = NULL; c2.s = &s2;
    c2.alist = c.alist; c2.alist_len = c.alist_len; c.alist = NULL;
    walk_attrs(rec, v->rec_size, stream_cb, &c2);
    collect_from_alist(&c2, 0);
    if (!c2.err && s2.runs.n >= v->mft_runs.n) {
      qsort(s2.runs.r, s2.runs.n, sizeof *s2.runs.r, cmp_run);
      free(v->mft_runs.r); v->mft_runs = s2.runs; s2.runs.r = NULL;
    }
    ntfs_free_stream(&s2); free(c2.alist); free(c2.alist_runs.r);
  }
  free(c.alist); free(c.alist_runs.r); free(rec);
  return 0;
}

void ntfs_close(ntfs_vol *v) { free(v->mft_runs.r); memset(v, 0, sizeof *v); }

size_t ntfs_utf16_to_utf8(const uint8_t *u, size_t nch, char *out, size_t outlen) {
  size_t i, o = 0;
  for (i = 0; i < nch; i++) {
    uint32_t c = LE16(u + 2 * i);
    if (c >= 0xD800 && c < 0xDC00 && i + 1 < nch) {
      uint32_t d = LE16(u + 2 * (i + 1));
      if (d >= 0xDC00 && d < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00); i++; }
    }
    if (c < 0x80) { if (o + 1 >= outlen) break; out[o++] = (char)c; }
    else if (c < 0x800) { if (o + 2 >= outlen) break; out[o++] = (char)(0xC0 | c >> 6); out[o++] = (char)(0x80 | (c & 63)); }
    else if (c < 0x10000) { if (o + 3 >= outlen) break; out[o++] = (char)(0xE0 | c >> 12); out[o++] = (char)(0x80 | ((c >> 6) & 63)); out[o++] = (char)(0x80 | (c & 63)); }
    else { if (o + 4 >= outlen) break; out[o++] = (char)(0xF0 | c >> 18); out[o++] = (char)(0x80 | ((c >> 12) & 63)); out[o++] = (char)(0x80 | ((c >> 6) & 63)); out[o++] = (char)(0x80 | (c & 63)); }
  }
  if (outlen) out[o < outlen ? o : outlen - 1] = 0;
  return o;
}

typedef struct { ntfs_entry *e; } entry_ctx;

static int ns_rank(int ns) { return ns == 1 ? 3 : ns == 3 ? 3 : ns == 0 ? 2 : 1; } /* Win32 / Win32&DOS > POSIX > DOS */

static int entry_cb(const uint8_t *a, uint32_t alen, void *u) {
  entry_ctx *c = (entry_ctx *)u;
  ntfs_entry *e = c->e;
  uint32_t type = LE32(a);
  if (a[8] == 0) {
    uint32_t vl = LE32(a + 0x10); uint16_t vo = LE16(a + 0x14);
    const uint8_t *v = a + vo;
    if ((uint32_t)vo + vl > alen) return 0;
    if (type == AT_STANDARD_INFORMATION && vl >= 0x24) {
      int i; for (i = 0; i < 4; i++) e->si[i] = LE64(v + 8 * i);
      e->si_attr = LE32(v + 0x20); e->has_si = 1;
    } else if (type == AT_FILE_NAME && vl >= 0x42) {
      int nl = v[0x40], ns = v[0x41], r = ns_rank(ns), i;
      if ((uint32_t)0x42 + 2u * nl > vl) return 0;
      if (r > e->fn_rank) {
        e->fn_rank = r;
        e->parent = LE64(v) & 0x0000FFFFFFFFFFFFull; e->parent_seq = LE64(v) >> 48;
        for (i = 0; i < 4; i++) e->fn[i] = LE64(v + 8 + 8 * i);
        if (!e->size && !e->nonres_size_set) e->size = LE64(v + 0x30);
        e->fn_ns = ns;
        ntfs_utf16_to_utf8(v + 0x42, nl, e->name, sizeof e->name);
        e->has_fn = 1;
      }
    } else if (type == AT_DATA) {
      if (a[9] == 0) e->size = vl; else e->ads_count++;
    }
  } else if (type == AT_DATA) {
    if (a[9] == 0) { if (LE64(a + 0x10) == 0) { e->size = LE64(a + 0x30); e->alloc = LE64(a + 0x28); e->nonres_size_set = 1; } }
    else if (LE64(a + 0x10) == 0) e->ads_count++;
  }
  return 0;
}

int ntfs_parse_entry(ntfs_vol *v, uint64_t rec, const uint8_t *buf, ntfs_entry *e) {
  entry_ctx c;
  uint16_t flags = LE16(buf + 0x16);
  memset(e, 0, sizeof *e);
  e->rec = rec; e->seq = LE16(buf + 0x10);
  e->in_use = flags & 1; e->is_dir = (flags & 2) != 0;
  e->base_ref = LE64(buf + 0x20) & 0x0000FFFFFFFFFFFFull;
  e->is_ext = LE64(buf + 0x20) != 0;
  c.e = e;
  walk_attrs(buf, v->rec_size, entry_cb, &c);
  return 0;
}

int ntfs_parse_entry_ext(ntfs_vol *v, const uint8_t *buf, ntfs_entry *e) {
  entry_ctx c;
  c.e = e;
  walk_attrs(buf, v->rec_size, entry_cb, &c);
  return 0;
}

void ntfs_ft_iso(uint64_t ft, char *out, size_t n) {
  /* FILETIME: 100 ns since 1601-01-01 UTC */
  uint64_t secs, frac, days, rem;
  int64_t z, era, doe, yoe, y, doy, mp, d, m;
  if (!ft) { if (n) out[0] = 0; return; }
  secs = ft / 10000000ull; frac = ft % 10000000ull;
  if (secs < 11644473600ull) { snprintf(out, n, "(before 1970:%llu)", (unsigned long long)ft); return; }
  secs -= 11644473600ull;
  days = secs / 86400; rem = secs % 86400;
  /* civil_from_days (H. Hinnant) */
  z = (int64_t)days + 719468; era = z / 146097; doe = z - era * 146097;
  yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  y = yoe + era * 400; doy = doe - (365 * yoe + yoe / 4 - yoe / 100); mp = (5 * doy + 2) / 153;
  d = doy - (153 * mp + 2) / 5 + 1; m = mp < 10 ? mp + 3 : mp - 9; if (m <= 2) y++;
  snprintf(out, n, "%04lld-%02lld-%02lldT%02llu:%02llu:%02llu.%07lluZ", (long long)y, (long long)m, (long long)d,
           (unsigned long long)(rem / 3600), (unsigned long long)(rem % 3600 / 60), (unsigned long long)(rem % 60),
           (unsigned long long)frac);
}
