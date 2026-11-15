/* SPDX-License-Identifier: Apache-2.0 */
/* qtpm: TPM 2.0 commands used for measured boot and remote attestation.
 * Structures follow TCG "TPM 2.0 Library" Part 2 (structures) and Part 3
 * (commands). All integers are big-endian on the wire. */
#define _POSIX_C_SOURCE 200809L
#include <string.h>
#include <time.h>
#include "qtpm/tpm2.h"
#include "buf.h"

const char *qtpm_strerror(int rc) {
    switch (rc) {
    case QTPM_OK:         return "ok";
    case QTPM_E_IO:       return "I/O error";
    case QTPM_E_TIMEOUT:  return "timeout waiting for TPM";
    case QTPM_E_PROTOCOL: return "interface protocol violation";
    case QTPM_E_SIZE:     return "size error";
    case QTPM_E_NODEV:    return "no TPM found";
    case QTPM_E_LOCALITY: return "locality not granted";
    case QTPM_E_ARG:      return "invalid argument";
    case QTPM_E_PARSE:    return "malformed TPM response";
    case QTPM_E_PERM:     return "permission denied";
    default:              return rc > 0 ? "TPM returned an error code" : "unknown error";
    }
}

/* ---- framing ---------------------------------------------------------- */

static void hdr_begin(wbuf_t *b, uint16_t tag, uint32_t cc) {
    w_u16(b, tag); w_u32(b, 0 /* size, patched */); w_u32(b, cc);
}
static int hdr_end(wbuf_t *b) {
    w_patch_u32(b, 2, (uint32_t)b->len);
    return b->err ? QTPM_E_SIZE : QTPM_OK;
}
/* One password session with an empty password (TPM_RS_PW). */
static void auth_empty_pw(wbuf_t *b) {
    w_u32(b, 9);              /* authorizationSize */
    w_u32(b, TPM_RS_PW);      /* sessionHandle */
    w_u16(b, 0);              /* nonceCaller: empty */
    w_u8(b, 0);               /* sessionAttributes */
    w_u16(b, 0);              /* hmac (password): empty */
}
static void pcr_selection(wbuf_t *b, uint32_t mask) {
    w_u32(b, 1);              /* count */
    w_u16(b, TPM_ALG_SHA256);
    w_u8(b, 3);               /* sizeofSelect: 24 PCRs */
    w_u8(b, (uint8_t)mask); w_u8(b, (uint8_t)(mask >> 8)); w_u8(b, (uint8_t)(mask >> 16));
}

int qtpm_exec(qtpm_transport_t *t, const uint8_t *cmd, size_t len,
              uint8_t *rsp, size_t cap, size_t *rsp_len, uint32_t *rc) {
    if (!t || !t->transmit) return QTPM_E_ARG;
    size_t n = 0;
    int r = t->transmit(t->ctx, cmd, len, rsp, cap, &n);
    if (r != QTPM_OK) return r;
    if (n < 10) return QTPM_E_PARSE;
    rbuf_t rb = { rsp, n, 0, 0 };
    uint16_t tag = r_u16(&rb);
    uint32_t size = r_u32(&rb);
    uint32_t code = r_u32(&rb);
    if ((tag != TPM_ST_NO_SESSIONS && tag != TPM_ST_SESSIONS) || size != n) return QTPM_E_PARSE;
    if (rsp_len) *rsp_len = n;
    if (rc) *rc = code;
    return QTPM_OK;
}

/* Warnings after which the same command must simply be sent again
 * (Part 2, 6.6.3): TPM_RC_YIELDED, TPM_RC_TESTING, TPM_RC_RETRY. */
static int is_retry(uint32_t rc) { return rc == 0x908u || rc == 0x90Au || rc == 0x922u; }

/* Run a command; return negative transport error, positive TPM rc, or 0. */
static int run(qtpm_transport_t *t, wbuf_t *cmd, uint8_t *rsp, size_t cap, rbuf_t *out) {
    int r = hdr_end(cmd);
    if (r) return r;
    size_t n = 0; uint32_t rc = 0;
    for (int attempt = 0; ; attempt++) {
        r = qtpm_exec(t, cmd->p, cmd->len, rsp, cap, &n, &rc);
        if (r) return r;
        if (!is_retry(rc) || attempt >= 50) break;
        struct timespec ts = { 0, 20 * 1000 * 1000 };  /* 20 ms */
        nanosleep(&ts, NULL);
    }
    if (rc != TPM_RC_SUCCESS) return (int)rc;
    out->p = rsp; out->len = n; out->off = 10; out->err = 0;
    return 0;
}

/* ---- commands --------------------------------------------------------- */

int qtpm_startup(qtpm_transport_t *t) {
    uint8_t c[16], rsp[64]; wbuf_t b = { c, 0, sizeof c, 0 }; rbuf_t r;
    hdr_begin(&b, TPM_ST_NO_SESSIONS, TPM_CC_Startup);
    w_u16(&b, TPM_SU_CLEAR);
    int rc = run(t, &b, rsp, sizeof rsp, &r);
    return rc == (int)TPM_RC_INITIALIZE ? 0 : rc;
}

int qtpm_selftest(qtpm_transport_t *t) {
    uint8_t c[16], rsp[64]; wbuf_t b = { c, 0, sizeof c, 0 }; rbuf_t r;
    hdr_begin(&b, TPM_ST_NO_SESSIONS, TPM_CC_SelfTest);
    w_u8(&b, 1); /* fullTest = YES */
    return run(t, &b, rsp, sizeof rsp, &r);
}

int qtpm_get_random(qtpm_transport_t *t, uint8_t *out, uint16_t n, uint16_t *got) {
    uint8_t c[16], rsp[128]; wbuf_t b = { c, 0, sizeof c, 0 }; rbuf_t r;
    if (n > 64) n = 64;  /* TPMs cap a single request at the largest digest size */
    hdr_begin(&b, TPM_ST_NO_SESSIONS, TPM_CC_GetRandom);
    w_u16(&b, n);
    int rc = run(t, &b, rsp, sizeof rsp, &r);
    if (rc) return rc;
    uint16_t sz; const uint8_t *d = r_tpm2b(&r, &sz);
    if (r.err || sz > n) return QTPM_E_PARSE;
    memcpy(out, d, sz);
    if (got) *got = sz;
    return 0;
}

int qtpm_pcr_read(qtpm_transport_t *t, unsigned pcr, uint8_t digest[32]) {
    if (pcr >= QTPM_PCR_COUNT) return QTPM_E_ARG;
    uint8_t c[32], rsp[256]; wbuf_t b = { c, 0, sizeof c, 0 }; rbuf_t r;
    hdr_begin(&b, TPM_ST_NO_SESSIONS, TPM_CC_PCR_Read);
    pcr_selection(&b, 1u << pcr);
    int rc = run(t, &b, rsp, sizeof rsp, &r);
    if (rc) return rc;
    (void)r_u32(&r);                         /* pcrUpdateCounter */
    uint32_t nsel = r_u32(&r);               /* pcrSelectionOut */
    for (uint32_t i = 0; i < nsel && !r.err; i++) {
        (void)r_u16(&r); uint8_t sz = r_u8(&r); (void)r_bytes(&r, sz);
    }
    uint32_t ndig = r_u32(&r);
    if (r.err || ndig != 1) return QTPM_E_PARSE;
    uint16_t sz; const uint8_t *d = r_tpm2b(&r, &sz);
    if (r.err || sz != QTPM_SHA256_LEN) return QTPM_E_PARSE;
    memcpy(digest, d, QTPM_SHA256_LEN);
    return 0;
}

int qtpm_pcr_extend(qtpm_transport_t *t, unsigned pcr, const uint8_t digest[32]) {
    if (pcr >= QTPM_PCR_COUNT) return QTPM_E_ARG;
    uint8_t c[96], rsp[64]; wbuf_t b = { c, 0, sizeof c, 0 }; rbuf_t r;
    hdr_begin(&b, TPM_ST_SESSIONS, TPM_CC_PCR_Extend);
    w_u32(&b, pcr);                          /* pcrHandle */
    auth_empty_pw(&b);
    w_u32(&b, 1);                            /* TPML_DIGEST_VALUES.count */
    w_u16(&b, TPM_ALG_SHA256);
    w_bytes(&b, digest, QTPM_SHA256_LEN);
    return run(t, &b, rsp, sizeof rsp, &r);
}

/* TPMT_PUBLIC template: restricted ECC P-256 ECDSA/SHA-256 signing key. */
static void ak_template(wbuf_t *b) {
    w_u16(b, TPM_ALG_ECC);
    w_u16(b, TPM_ALG_SHA256);                /* nameAlg */
    /* fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | restricted | sign */
    w_u32(b, (1u << 1) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 16) | (1u << 18));
    w_u16(b, 0);                             /* authPolicy: empty */
    w_u16(b, TPM_ALG_NULL);                  /* symmetric: none (signing key) */
    w_u16(b, TPM_ALG_ECDSA); w_u16(b, TPM_ALG_SHA256);  /* scheme */
    w_u16(b, TPM_ECC_NIST_P256);             /* curveID */
    w_u16(b, TPM_ALG_NULL);                  /* kdf */
    w_u16(b, 0); w_u16(b, 0);                /* unique.x, unique.y: empty */
}

int qtpm_create_ak(qtpm_transport_t *t, qtpm_ak_t *ak) {
    uint8_t c[128], rsp[1024]; wbuf_t b = { c, 0, sizeof c, 0 }; rbuf_t r;
    memset(ak, 0, sizeof *ak);
    hdr_begin(&b, TPM_ST_SESSIONS, TPM_CC_CreatePrimary);
    w_u32(&b, TPM_RH_ENDORSEMENT);           /* primaryHandle */
    auth_empty_pw(&b);
    w_u16(&b, 4); w_u16(&b, 0); w_u16(&b, 0);/* inSensitive: userAuth, data empty */
    size_t at = b.len; w_u16(&b, 0);         /* inPublic size, patched */
    ak_template(&b);
    w_patch_u16(&b, at, (uint16_t)(b.len - at - 2));
    w_u16(&b, 0);                            /* outsideInfo */
    w_u32(&b, 0);                            /* creationPCR: none */
    int rc = run(t, &b, rsp, sizeof rsp, &r);
    if (rc) return rc;
    ak->handle = r_u32(&r);
    (void)r_u32(&r);                         /* parameterSize */
    uint16_t pubsz; const uint8_t *pub = r_tpm2b(&r, &pubsz);
    if (r.err) return QTPM_E_PARSE;
    rbuf_t p = { pub, pubsz, 0, 0 };
    uint16_t type = r_u16(&p); (void)r_u16(&p); (void)r_u32(&p);
    uint16_t pol; (void)r_tpm2b(&p, &pol);
    uint16_t sym = r_u16(&p); uint16_t sch = r_u16(&p); (void)r_u16(&p);
    uint16_t curve = r_u16(&p); (void)r_u16(&p);
    uint16_t xs, ys; const uint8_t *x = r_tpm2b(&p, &xs); const uint8_t *y = r_tpm2b(&p, &ys);
    if (p.err || type != TPM_ALG_ECC || sym != TPM_ALG_NULL || sch != TPM_ALG_ECDSA ||
        curve != TPM_ECC_NIST_P256 || xs != 32 || ys != 32) return QTPM_E_PARSE;
    memcpy(ak->x, x, 32); memcpy(ak->y, y, 32);
    uint16_t sz;
    (void)r_tpm2b(&r, &sz);                  /* creationData */
    (void)r_tpm2b(&r, &sz);                  /* creationHash */
    (void)r_u16(&r); (void)r_u32(&r); (void)r_tpm2b(&r, &sz);  /* creationTicket */
    const uint8_t *nm = r_tpm2b(&r, &sz);    /* name */
    if (r.err || sz > sizeof ak->name) return QTPM_E_PARSE;
    memcpy(ak->name, nm, sz); ak->name_len = sz;
    return 0;
}

int qtpm_quote(qtpm_transport_t *t, const qtpm_ak_t *ak,
               const uint8_t *nonce, size_t nonce_len,
               uint32_t pcr_mask, qtpm_quote_t *q) {
    if (nonce_len > 64 || !pcr_mask) return QTPM_E_ARG;
    uint8_t c[192], rsp[2048]; wbuf_t b = { c, 0, sizeof c, 0 }; rbuf_t r;
    memset(q, 0, sizeof *q);
    hdr_begin(&b, TPM_ST_SESSIONS, TPM_CC_Quote);
    w_u32(&b, ak->handle);                   /* signHandle */
    auth_empty_pw(&b);
    w_tpm2b(&b, nonce, (uint16_t)nonce_len); /* qualifyingData */
    w_u16(&b, TPM_ALG_NULL);                 /* inScheme: use the key's scheme */
    pcr_selection(&b, pcr_mask);
    int rc = run(t, &b, rsp, sizeof rsp, &r);
    if (rc) return rc;
    (void)r_u32(&r);                         /* parameterSize */
    uint16_t asz; const uint8_t *a = r_tpm2b(&r, &asz);
    if (r.err || asz > sizeof q->attest) return QTPM_E_PARSE;
    memcpy(q->attest, a, asz); q->attest_len = asz;
    uint16_t alg = r_u16(&r); (void)r_u16(&r);
    uint16_t rs, ss; const uint8_t *sr = r_tpm2b(&r, &rs); const uint8_t *s = r_tpm2b(&r, &ss);
    if (r.err || alg != TPM_ALG_ECDSA || rs > 32 || ss > 32) return QTPM_E_PARSE;
    memcpy(q->sig_r, sr, rs); q->sig_r_len = rs;
    memcpy(q->sig_s, s, ss);  q->sig_s_len = ss;
    return 0;
}

int qtpm_flush(qtpm_transport_t *t, uint32_t handle) {
    uint8_t c[16], rsp[64]; wbuf_t b = { c, 0, sizeof c, 0 }; rbuf_t r;
    hdr_begin(&b, TPM_ST_NO_SESSIONS, TPM_CC_FlushContext);
    w_u32(&b, handle);
    return run(t, &b, rsp, sizeof rsp, &r);
}
