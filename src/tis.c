/* SPDX-License-Identifier: Apache-2.0 */
/* qtpm: TIS FIFO protocol (TCG PC Client Platform TPM Profile, FIFO interface).
 * Polling only; no interrupts are required. */
#include <stdlib.h>
#include <string.h>
#include "qtpm/tis.h"

typedef struct {
    tis_regs_t     r;
    unsigned       loc;
    uint32_t       base;          /* locality offset: loc * 0x1000 */
    tis_timeouts_t to;
    tis_stats_t    st;
} tis_ctx_t;

#define REG(c, off) ((c)->base + (off))

static uint8_t  rd8(tis_ctx_t *c, uint32_t o)            { return c->r.rd8(c->r.ctx, REG(c, o)); }
static void     wr8(tis_ctx_t *c, uint32_t o, uint8_t v) { c->r.wr8(c->r.ctx, REG(c, o), v); }
static uint32_t rd32(tis_ctx_t *c, uint32_t o)           { return c->r.rd32(c->r.ctx, REG(c, o)); }

/* Wait until (reg & mask) == want, with a timeout. */
static int wait8(tis_ctx_t *c, uint32_t off, uint8_t mask, uint8_t want, uint32_t timeout_us) {
    uint64_t t0 = c->r.now_us(c->r.ctx);
    unsigned backoff = 10;
    for (;;) {
        uint8_t v = rd8(c, off);
        if (v != 0xFF && (v & mask) == want) return QTPM_OK;
        if (c->r.now_us(c->r.ctx) - t0 > timeout_us) return QTPM_E_TIMEOUT;
        c->r.sleep_us(c->r.ctx, backoff);
        if (backoff < 1000) backoff *= 2;
    }
}

static uint16_t burst_count(tis_ctx_t *c) {
    uint32_t sts = rd32(c, TIS_STS);
    return (uint16_t)((sts >> 8) & 0xFFFF);
}

/* Burst count can read 0 while the TPM is busy; wait for a non-zero value. */
static int wait_burst(tis_ctx_t *c, uint16_t *bc) {
    uint64_t t0 = c->r.now_us(c->r.ctx);
    for (;;) {
        uint16_t b = burst_count(c);
        if (b) { *bc = b; return QTPM_OK; }
        if (c->r.now_us(c->r.ctx) - t0 > c->to.d_us * 10u) return QTPM_E_TIMEOUT;
        c->r.sleep_us(c->r.ctx, 20);
    }
}

static int request_locality(tis_ctx_t *c) {
    uint8_t a = rd8(c, TIS_ACCESS);
    if ((a & (TIS_ACCESS_VALID | TIS_ACCESS_ACTIVE)) == (TIS_ACCESS_VALID | TIS_ACCESS_ACTIVE))
        return QTPM_OK;
    wr8(c, TIS_ACCESS, TIS_ACCESS_REQUEST_USE);
    int r = wait8(c, TIS_ACCESS, TIS_ACCESS_VALID | TIS_ACCESS_ACTIVE,
                  TIS_ACCESS_VALID | TIS_ACCESS_ACTIVE, c->to.a_us);
    return r == QTPM_OK ? QTPM_OK : QTPM_E_LOCALITY;
}

static void release_locality(tis_ctx_t *c) {
    /* Writing activeLocality relinquishes it. */
    wr8(c, TIS_ACCESS, TIS_ACCESS_ACTIVE);
}

static int go_ready(tis_ctx_t *c) {
    wr8(c, TIS_STS, TIS_STS_COMMAND_READY);
    return wait8(c, TIS_STS, TIS_STS_COMMAND_READY, TIS_STS_COMMAND_READY, c->to.b_us);
}

static int read_fifo(tis_ctx_t *c, uint8_t *p, size_t n) {
    while (n) {
        int r = wait8(c, TIS_STS, TIS_STS_VALID | TIS_STS_DATA_AVAIL,
                      TIS_STS_VALID | TIS_STS_DATA_AVAIL, c->to.c_us);
        if (r) return r;
        uint16_t bc;
        if ((r = wait_burst(c, &bc))) return r;
        size_t chunk = bc < n ? bc : n;
        for (size_t i = 0; i < chunk; i++) *p++ = rd8(c, TIS_DATA_FIFO);
        n -= chunk;
        c->st.bursts_read++;
    }
    return QTPM_OK;
}

static int tis_transmit(void *vctx, const uint8_t *cmd, size_t len,
                        uint8_t *rsp, size_t cap, size_t *rsp_len) {
    tis_ctx_t *c = vctx;
    int r;
    memset(&c->st, 0, sizeof c->st);
    if (len < 10 || len > QTPM_MAX_COMMAND || cap < 10) return QTPM_E_ARG;
    if ((r = request_locality(c))) return r;

    if ((r = go_ready(c))) goto out;

    /* Write all but the last byte, paced by burstCount; the TPM must keep
     * Expect=1 until it has received the whole command. */
    size_t sent = 0;
    while (sent < len - 1) {
        uint16_t bc;
        if ((r = wait_burst(c, &bc))) goto out;
        size_t chunk = len - 1 - sent;
        if (chunk > bc) chunk = bc;
        for (size_t i = 0; i < chunk; i++) wr8(c, TIS_DATA_FIFO, cmd[sent + i]);
        sent += chunk;
        c->st.bursts_written++;
        if ((r = wait8(c, TIS_STS, TIS_STS_VALID, TIS_STS_VALID, c->to.c_us))) goto out;
        if (!(rd8(c, TIS_STS) & TIS_STS_EXPECT)) { r = QTPM_E_PROTOCOL; goto out; }
    }
    wr8(c, TIS_DATA_FIFO, cmd[len - 1]);
    if ((r = wait8(c, TIS_STS, TIS_STS_VALID, TIS_STS_VALID, c->to.c_us))) goto out;
    if (rd8(c, TIS_STS) & TIS_STS_EXPECT) { r = QTPM_E_PROTOCOL; goto out; }

    /* Execute */
    uint64_t t0 = c->r.now_us(c->r.ctx);
    wr8(c, TIS_STS, TIS_STS_GO);
    if ((r = wait8(c, TIS_STS, TIS_STS_VALID | TIS_STS_DATA_AVAIL,
                   TIS_STS_VALID | TIS_STS_DATA_AVAIL, c->to.cmd_us))) goto out;
    c->st.exec_us = c->r.now_us(c->r.ctx) - t0;

    /* Response: header first, then the rest as announced by its size. */
    if ((r = read_fifo(c, rsp, 10))) goto out;
    uint32_t size = ((uint32_t)rsp[2] << 24) | ((uint32_t)rsp[3] << 16) |
                    ((uint32_t)rsp[4] << 8) | rsp[5];
    if (size < 10 || size > cap) { r = QTPM_E_SIZE; goto out; }
    if ((r = read_fifo(c, rsp + 10, size - 10))) goto out;
    if ((r = wait8(c, TIS_STS, TIS_STS_VALID, TIS_STS_VALID, c->to.c_us))) goto out;
    if (rd8(c, TIS_STS) & TIS_STS_DATA_AVAIL) { r = QTPM_E_PROTOCOL; goto out; }
    *rsp_len = size;
    r = QTPM_OK;
out:
    /* commandReady aborts/finishes the command and returns the TPM to Idle. */
    wr8(c, TIS_STS, TIS_STS_COMMAND_READY);
    release_locality(c);
    return r;
}

static void tis_close(void *vctx) {
    tis_ctx_t *c = vctx;
    if (!c) return;
    if (c->r.close) c->r.close(c->r.ctx);
    free(c);
}

int tis_probe(const tis_regs_t *regs, unsigned locality, tis_info_t *info) {
    if (!regs || locality > 4) return QTPM_E_ARG;
    uint32_t base = locality * 0x1000u;
    uint32_t didvid = regs->rd32(regs->ctx, base + TIS_DID_VID);
    if (didvid == 0xFFFFFFFFu || didvid == 0) return QTPM_E_NODEV;
    uint8_t access = regs->rd8(regs->ctx, base + TIS_ACCESS);
    if (!(access & TIS_ACCESS_VALID)) return QTPM_E_NODEV;
    if (info) {
        info->vendor_id = (uint16_t)(didvid & 0xFFFF);
        info->device_id = (uint16_t)(didvid >> 16);
        info->revision = regs->rd8(regs->ctx, base + TIS_RID);
        info->interface_id = regs->rd32(regs->ctx, base + TIS_INTERFACE_ID);
        info->intf_capability = regs->rd32(regs->ctx, base + TIS_INTF_CAPABILITY);
    }
    return QTPM_OK;
}

int tis_transport_open(qtpm_transport_t *t, const tis_regs_t *regs, unsigned locality) {
    if (!t || !regs || locality > 4) return QTPM_E_ARG;
    int r = tis_probe(regs, locality, NULL);
    if (r) return r;
    tis_ctx_t *c = calloc(1, sizeof *c);
    if (!c) return QTPM_E_IO;
    c->r = *regs;
    c->loc = locality;
    c->base = locality * 0x1000u;
    c->to = (tis_timeouts_t){ 750000u, 2000000u, 200000u, 30000u, 120000000u };
    t->transmit = tis_transmit; t->close = tis_close; t->ctx = c; t->name = "tis";
    return QTPM_OK;
}

const tis_stats_t *tis_last_stats(const qtpm_transport_t *t) {
    return (t && t->ctx) ? &((const tis_ctx_t *)t->ctx)->st : NULL;
}

int tis_transport_idle(qtpm_transport_t *t) {
    if (!t || !t->ctx || t->transmit != tis_transmit) return QTPM_E_ARG;
    tis_ctx_t *c = t->ctx;
    int r = request_locality(c);
    if (r) return r;
    r = go_ready(c);
    release_locality(c);
    return r;
}
