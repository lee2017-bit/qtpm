/* SPDX-License-Identifier: Apache-2.0 */
/* Character-device transport: write one TPM command, read its response.
 * Talks to qtpmd's /dev/tpm0 on QNX (and to the kernel's /dev/tpm0 on Linux). */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include "qtpm/transport.h"

typedef struct { int fd; } dev_ctx_t;

static int dev_transmit(void *vctx, const uint8_t *cmd, size_t len,
                        uint8_t *rsp, size_t cap, size_t *rsp_len) {
    dev_ctx_t *c = vctx;
    if (cap < 10) return QTPM_E_SIZE;
    ssize_t w;
    do { w = write(c->fd, cmd, len); } while (w < 0 && errno == EINTR);
    if (w < 0) return errno == ETIMEDOUT ? QTPM_E_TIMEOUT
                    : (errno == EPERM || errno == EACCES) ? QTPM_E_PERM    /* refused by qtpmd's policy check */
                    : QTPM_E_IO;
    if ((size_t)w != len) return QTPM_E_IO;          /* the device takes a command whole */

    /* Ask for everything at once (some kernels discard what one read leaves),
     * then keep reading until the size announced in the header has arrived. */
    size_t got = 0, want = cap;
    while (got < want) {
        ssize_t r = read(c->fd, rsp + got, cap - got);
        if (r < 0) { if (errno == EINTR) continue; return QTPM_E_IO; }
        if (r == 0) return QTPM_E_IO;
        got += (size_t)r;
        if (got >= 10 && want == cap) {
            want = ((size_t)rsp[2] << 24) | ((size_t)rsp[3] << 16) | ((size_t)rsp[4] << 8) | rsp[5];
            if (want < 10 || want > cap) return QTPM_E_SIZE;
        }
    }
    if (got != want) return QTPM_E_PROTOCOL;
    *rsp_len = got;
    return QTPM_OK;
}

static void dev_close(void *vctx) {
    dev_ctx_t *c = vctx;
    if (!c) return;
    if (c->fd >= 0) close(c->fd);
    free(c);
}

int qtpm_dev_open(qtpm_transport_t *t, const char *path) {
    if (!t || !path) return QTPM_E_ARG;
    dev_ctx_t *c = calloc(1, sizeof *c);
    if (!c) return QTPM_E_IO;
    c->fd = open(path, O_RDWR);
    if (c->fd < 0) { int e = errno; free(c); return e == ENOENT ? QTPM_E_NODEV : (e == EACCES || e == EPERM) ? QTPM_E_PERM : QTPM_E_IO; }
    t->transmit = dev_transmit; t->close = dev_close; t->ctx = c; t->name = "dev";
    return QTPM_OK;
}
