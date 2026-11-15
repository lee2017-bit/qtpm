/* SPDX-License-Identifier: Apache-2.0 */
/* Big-endian marshaling helpers with sticky error flags. */
#ifndef QTPM_BUF_H
#define QTPM_BUF_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct { uint8_t *p; size_t len, cap; int err; } wbuf_t;
typedef struct { const uint8_t *p; size_t len, off; int err; } rbuf_t;

static inline void w_bytes(wbuf_t *b, const void *d, size_t n) {
    if (b->err || n > b->cap - b->len) { b->err = 1; return; }
    if (n) memcpy(b->p + b->len, d, n);
    b->len += n;
}
static inline void w_u8(wbuf_t *b, uint8_t v)   { w_bytes(b, &v, 1); }
static inline void w_u16(wbuf_t *b, uint16_t v) { uint8_t t[2] = { (uint8_t)(v >> 8), (uint8_t)v }; w_bytes(b, t, 2); }
static inline void w_u32(wbuf_t *b, uint32_t v) {
    uint8_t t[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
    w_bytes(b, t, 4);
}
static inline void w_tpm2b(wbuf_t *b, const void *d, uint16_t n) { w_u16(b, n); w_bytes(b, d, n); }
static inline void w_patch_u32(wbuf_t *b, size_t at, uint32_t v) {
    if (b->err || at + 4 > b->len) { b->err = 1; return; }
    b->p[at] = (uint8_t)(v >> 24); b->p[at+1] = (uint8_t)(v >> 16);
    b->p[at+2] = (uint8_t)(v >> 8); b->p[at+3] = (uint8_t)v;
}
static inline void w_patch_u16(wbuf_t *b, size_t at, uint16_t v) {
    if (b->err || at + 2 > b->len) { b->err = 1; return; }
    b->p[at] = (uint8_t)(v >> 8); b->p[at+1] = (uint8_t)v;
}

static inline const uint8_t *r_bytes(rbuf_t *b, size_t n) {
    if (b->err || n > b->len - b->off) { b->err = 1; return NULL; }
    const uint8_t *q = b->p + b->off; b->off += n; return q;
}
static inline uint8_t r_u8(rbuf_t *b) { const uint8_t *q = r_bytes(b, 1); return q ? q[0] : 0; }
static inline uint16_t r_u16(rbuf_t *b) { const uint8_t *q = r_bytes(b, 2); return q ? (uint16_t)((q[0] << 8) | q[1]) : 0; }
static inline uint32_t r_u32(rbuf_t *b) {
    const uint8_t *q = r_bytes(b, 4);
    return q ? ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16) | ((uint32_t)q[2] << 8) | q[3] : 0;
}
/* Reads a TPM2B; returns pointer to its data and its size via *n. */
static inline const uint8_t *r_tpm2b(rbuf_t *b, uint16_t *n) {
    uint16_t sz = r_u16(b); const uint8_t *q = r_bytes(b, sz);
    if (n) *n = b->err ? 0 : sz;
    return q;
}

#endif
