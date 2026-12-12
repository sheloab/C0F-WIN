/* C0F for Windows - SHA-256 and MD5 (no external library).
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#ifndef C0F_HASH_H
#define C0F_HASH_H
#include <stdint.h>
#include <stddef.h>

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } sha256_ctx;
typedef struct { uint32_t h[4]; uint64_t len; uint8_t buf[64]; size_t n; } md5_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[32]);

void md5_init(md5_ctx *c);
void md5_update(md5_ctx *c, const void *data, size_t len);
void md5_final(md5_ctx *c, uint8_t out[16]);

/* both digests at once, hex output (65 and 33 bytes incl. NUL) */
typedef struct { sha256_ctx s; md5_ctx m; uint64_t size; } dualhash;
void dual_init(dualhash *d);
void dual_update(dualhash *d, const void *data, size_t len);
void dual_final(dualhash *d, char sha_hex[65], char md5_hex[33]);

#endif
