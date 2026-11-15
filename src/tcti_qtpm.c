/* SPDX-License-Identifier: Apache-2.0 */
/* libtss2-tcti-qtpm.so — a standard TCG TCTI (TSS 2.0 TPM Command Transmission
 * Interface) over qtpmd's /dev/tpm0.
 *
 * Any TSS2 consumer that loads TCTIs by the standard Tss2_Tcti_Info entry point can
 * use it: QNX's own TPM broker (tabrm -t / "tcti_module_name") and tpm2-tools via
 * libtss2-tctildr (TPM2TOOLS_TCTI=/path/libtss2-tcti-qtpm.so:/dev/tpm0).
 *
 * Config string: the device path (default /dev/tpm0).
 * Written against the TCG "TSS 2.0 TCTI" specification and the public tss2_tcti.h. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <tss2/tss2_tcti.h>

#define QTPM_TCTI_MAGIC 0x71746d7074637469ULL      /* "qtmptcti" */
#define QTPM_TCTI_BUF   4096u

enum { ST_IDLE, ST_SENT, ST_HAVE };

typedef struct {
    TSS2_TCTI_CONTEXT_COMMON_V2 common;            /* must be first */
    int      fd;
    int      state;
    size_t   rsp_len;                              /* cached response (ST_HAVE) */
    uint8_t  rsp[QTPM_TCTI_BUF];
    char     path[256];                            /* for reconnecting after qtpmd restarts */
} qtcti_t;

/* qtpmd went away and came back: open the node again, keeping the same fd number
 * (callers such as tabrm may hold it from getPollHandles). TPM state survives a driver
 * restart, so the session can simply continue. */
static int reopen(qtcti_t *q) {
    int nfd = open(q->path, O_RDWR);
    if (nfd < 0) return -1;
    if (q->fd >= 0 && nfd != q->fd) { if (dup2(nfd, q->fd) < 0) { close(nfd); return -1; } close(nfd); }
    else q->fd = nfd;
    return 0;
}

static int lost_server(int e) {
    return e != EACCES && e != EPERM && e != EINVAL && e != EBUSY && e != EINTR && e != EAGAIN;
}

static qtcti_t *ctx_of(TSS2_TCTI_CONTEXT *c) {
    qtcti_t *q = (qtcti_t *)c;
    if (!q || q->common.v1.magic != QTPM_TCTI_MAGIC || q->common.v1.version != 2) return NULL;
    return q;
}

static size_t hdr_size(const uint8_t *p) {
    return ((size_t)p[2] << 24) | ((size_t)p[3] << 16) | ((size_t)p[4] << 8) | p[5];
}

static TSS2_RC q_transmit(TSS2_TCTI_CONTEXT *c, size_t size, const uint8_t *cmd) {
    qtcti_t *q = ctx_of(c);
    if (!q) return TSS2_TCTI_RC_BAD_CONTEXT;
    if (!cmd) return TSS2_TCTI_RC_BAD_REFERENCE;
    if (q->state != ST_IDLE) return TSS2_TCTI_RC_BAD_SEQUENCE;
    if (size < 10 || size > QTPM_TCTI_BUF || hdr_size(cmd) != size) return TSS2_TCTI_RC_BAD_VALUE;
    ssize_t w;
    do { w = write(q->fd, cmd, size); } while (w < 0 && errno == EINTR);
    if (w < 0 && lost_server(errno) && reopen(q) == 0)               /* one retry after reconnect */
        do { w = write(q->fd, cmd, size); } while (w < 0 && errno == EINTR);
    if (w < 0) return errno == EACCES || errno == EPERM ? TSS2_TCTI_RC_NOT_PERMITTED : TSS2_TCTI_RC_IO_ERROR;
    if ((size_t)w != size) return TSS2_TCTI_RC_IO_ERROR;
    q->state = ST_SENT;
    return TSS2_RC_SUCCESS;
}

/* Fetch the whole response from the device into the context buffer. On an I/O
 * error the command is lost; go back to IDLE so the caller can send it again. */
static TSS2_RC fetch(qtcti_t *q, int32_t timeout) {
    struct pollfd p = { q->fd, POLLIN, 0 };
    int pr;
    do { pr = poll(&p, 1, timeout == TSS2_TCTI_TIMEOUT_BLOCK ? -1 : timeout); } while (pr < 0 && errno == EINTR);
    if (pr < 0) { q->state = ST_IDLE; return TSS2_TCTI_RC_IO_ERROR; }
    if (pr == 0) return TSS2_TCTI_RC_TRY_AGAIN;
    size_t got = 0, want = QTPM_TCTI_BUF;
    while (got < want) {
        ssize_t r = read(q->fd, q->rsp + got, QTPM_TCTI_BUF - got);
        if (r < 0) { if (errno == EINTR) continue; q->state = ST_IDLE; return TSS2_TCTI_RC_IO_ERROR; }
        if (r == 0) { q->state = ST_IDLE; return TSS2_TCTI_RC_IO_ERROR; }
        got += (size_t)r;
        if (got >= 10 && want == QTPM_TCTI_BUF) {
            want = hdr_size(q->rsp);
            if (want < 10 || want > QTPM_TCTI_BUF) { q->state = ST_IDLE; return TSS2_TCTI_RC_MALFORMED_RESPONSE; }
        }
    }
    if (got != want) { q->state = ST_IDLE; return TSS2_TCTI_RC_MALFORMED_RESPONSE; }
    q->rsp_len = got;
    q->state = ST_HAVE;
    return TSS2_RC_SUCCESS;
}

static TSS2_RC q_receive(TSS2_TCTI_CONTEXT *c, size_t *size, uint8_t *rsp, int32_t timeout) {
    qtcti_t *q = ctx_of(c);
    if (!q) return TSS2_TCTI_RC_BAD_CONTEXT;
    if (!size) return TSS2_TCTI_RC_BAD_REFERENCE;
    if (q->state == ST_IDLE) return TSS2_TCTI_RC_BAD_SEQUENCE;
    if (timeout < TSS2_TCTI_TIMEOUT_BLOCK) return TSS2_TCTI_RC_BAD_VALUE;
    if (q->state == ST_SENT) {
        if (!rsp) { *size = QTPM_TCTI_BUF; return TSS2_RC_SUCCESS; }  /* size query before any data */
        TSS2_RC rc = fetch(q, timeout);
        if (rc) return rc;
    }
    if (!rsp) { *size = q->rsp_len; return TSS2_RC_SUCCESS; }
    if (*size < q->rsp_len) { *size = q->rsp_len; return TSS2_TCTI_RC_INSUFFICIENT_BUFFER; }  /* kept */
    memcpy(rsp, q->rsp, q->rsp_len);
    *size = q->rsp_len;
    q->rsp_len = 0;
    q->state = ST_IDLE;
    return TSS2_RC_SUCCESS;
}

static void q_finalize(TSS2_TCTI_CONTEXT *c) {
    qtcti_t *q = ctx_of(c);
    if (!q) return;
    if (q->fd >= 0) close(q->fd);
    q->fd = -1;
    q->common.v1.magic = 0;
}

static TSS2_RC q_cancel(TSS2_TCTI_CONTEXT *c) {
    return ctx_of(c) ? TSS2_TCTI_RC_NOT_IMPLEMENTED : TSS2_TCTI_RC_BAD_CONTEXT;
}

static TSS2_RC q_get_poll_handles(TSS2_TCTI_CONTEXT *c, TSS2_TCTI_POLL_HANDLE *h, size_t *n) {
    qtcti_t *q = ctx_of(c);
    if (!q) return TSS2_TCTI_RC_BAD_CONTEXT;
    if (!n) return TSS2_TCTI_RC_BAD_REFERENCE;
    if (h) {
        if (*n < 1) return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
        h[0].fd = q->fd; h[0].events = POLLIN; h[0].revents = 0;
    }
    *n = 1;
    return TSS2_RC_SUCCESS;
}

static TSS2_RC q_set_locality(TSS2_TCTI_CONTEXT *c, uint8_t loc) {
    qtcti_t *q = ctx_of(c);
    if (!q) return TSS2_TCTI_RC_BAD_CONTEXT;
    if (q->state != ST_IDLE) return TSS2_TCTI_RC_BAD_SEQUENCE;
    return loc == 0 ? TSS2_RC_SUCCESS : TSS2_TCTI_RC_NOT_IMPLEMENTED;   /* qtpmd uses locality 0 */
}

static TSS2_RC q_make_sticky(TSS2_TCTI_CONTEXT *c, TPM2_HANDLE *h, uint8_t sticky) {
    (void)h; (void)sticky;
    return ctx_of(c) ? TSS2_TCTI_RC_NOT_IMPLEMENTED : TSS2_TCTI_RC_BAD_CONTEXT;
}

TSS2_RC Tss2_Tcti_Qtpm_Init(TSS2_TCTI_CONTEXT *c, size_t *size, const char *conf) {
    if (!c) {
        if (!size) return TSS2_TCTI_RC_BAD_VALUE;
        *size = sizeof(qtcti_t);
        return TSS2_RC_SUCCESS;
    }
    if (size && *size < sizeof(qtcti_t)) return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
    const char *path = (conf && *conf) ? conf : "/dev/tpm0";
    int fd = open(path, O_RDWR);
    if (fd < 0) return errno == EACCES || errno == EPERM ? TSS2_TCTI_RC_NOT_PERMITTED : TSS2_TCTI_RC_IO_ERROR;
    qtcti_t *q = (qtcti_t *)c;
    memset(q, 0, sizeof *q);
    q->common.v1.magic = QTPM_TCTI_MAGIC;
    q->common.v1.version = 2;
    q->common.v1.transmit = q_transmit;
    q->common.v1.receive = q_receive;
    q->common.v1.finalize = q_finalize;
    q->common.v1.cancel = q_cancel;
    q->common.v1.getPollHandles = q_get_poll_handles;
    q->common.v1.setLocality = q_set_locality;
    q->common.makeSticky = q_make_sticky;
    q->fd = fd;
    q->state = ST_IDLE;
    snprintf(q->path, sizeof q->path, "%s", path);
    return TSS2_RC_SUCCESS;
}

static const TSS2_TCTI_INFO qtpm_info = {
    .version = 2,
    .name = "tcti-qtpm",
    .description = "TCTI for the qtpm /dev/tpm0 resource manager (qtpmd) on QNX",
    .config_help = "Path of the qtpmd device node (default: /dev/tpm0)",
    .init = Tss2_Tcti_Qtpm_Init,
};

const TSS2_TCTI_INFO *Tss2_Tcti_Info(void) { return &qtpm_info; }
