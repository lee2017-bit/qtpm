/* SPDX-License-Identifier: Apache-2.0 */
/* Host test transport: swtpm "socket" data channel carries raw TPM commands.
 * Used only for development and CI; the QNX driver uses the TIS transport. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "qtpm/transport.h"

typedef struct { int fd; } swtpm_ctx_t;

static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) { if (errno == EINTR) continue; return QTPM_E_IO; }
        p += w; n -= (size_t)w;
    }
    return QTPM_OK;
}
static int read_all(int fd, uint8_t *p, size_t n) {
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0) { if (errno == EINTR) continue; return QTPM_E_IO; }
        if (r == 0) return QTPM_E_IO;
        p += r; n -= (size_t)r;
    }
    return QTPM_OK;
}

static int swtpm_transmit(void *vctx, const uint8_t *cmd, size_t len,
                          uint8_t *rsp, size_t cap, size_t *rsp_len) {
    swtpm_ctx_t *c = vctx;
    if (cap < 10) return QTPM_E_SIZE;
    int r = write_all(c->fd, cmd, len);
    if (r) return r;
    if ((r = read_all(c->fd, rsp, 10))) return r;
    uint32_t size = ((uint32_t)rsp[2] << 24) | ((uint32_t)rsp[3] << 16) | ((uint32_t)rsp[4] << 8) | rsp[5];
    if (size < 10 || size > cap) return QTPM_E_SIZE;
    if ((r = read_all(c->fd, rsp + 10, size - 10))) return r;
    *rsp_len = size;
    return QTPM_OK;
}

static void swtpm_close(void *vctx) {
    swtpm_ctx_t *c = vctx;
    if (c) { close(c->fd); free(c); }
}

int qtpm_swtpm_open(qtpm_transport_t *t, const char *host, int port) {
    char ps[16]; snprintf(ps, sizeof ps, "%d", port);
    struct addrinfo hints = { 0 }, *res = NULL;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, ps, &hints, &res) != 0) return QTPM_E_NODEV;
    int fd = -1;
    for (struct addrinfo *a = res; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return QTPM_E_NODEV;
    swtpm_ctx_t *c = calloc(1, sizeof *c);
    if (!c) { close(fd); return QTPM_E_IO; }
    c->fd = fd;
    t->transmit = swtpm_transmit; t->close = swtpm_close; t->ctx = c; t->name = "swtpm";
    return QTPM_OK;
}
