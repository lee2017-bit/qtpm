/* SPDX-License-Identifier: Apache-2.0 */
/* dev_contract — checks the TPM character-device contract that qtpmd promises
 * (and that tpm2-tss style clients expect):
 *   idle read returns 0, O_NONBLOCK idle read is EAGAIN, poll says POLLOUT when
 *   idle and POLLIN when a response waits, oversize writes are EINVAL, a second
 *   write before the response is read is EBUSY, responses belong to the open
 *   file that wrote the command, and a response can be read in pieces.
 * usage: dev_contract [PATH]   (default /dev/tpm0); prints one line per check. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int pass, fail;
static void check(const char *name, int ok, const char *detail) {
    printf("%s  %s%s%s\n", ok ? "ok  " : "FAIL", name, detail[0] ? ": " : "", detail);
    if (ok) pass++; else fail++;
}

static short poll_now(int fd) {
    struct pollfd p = { fd, POLLIN | POLLOUT, 0 };
    return poll(&p, 1, 0) < 0 ? -1 : p.revents;
}

static const unsigned char get_random8[12] = { 0x80,0x01, 0,0,0,12, 0,0,0x01,0x7b, 0,8 };

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/dev/tpm0";
    char d[160]; unsigned char buf[4200];
    int a = open(path, O_RDWR), b = open(path, O_RDWR);
    if (a < 0 || b < 0) { printf("FAIL  open %s: %s\n", path, strerror(errno)); return 1; }

    ssize_t r = read(a, buf, sizeof buf);
    snprintf(d, sizeof d, "read=%zd", r); check("idle read returns 0", r == 0, d);

    short ev = poll_now(a);
    snprintf(d, sizeof d, "revents=0x%x", (unsigned)ev);
    check("idle poll: POLLOUT, no POLLIN", ev >= 0 && (ev & POLLOUT) && !(ev & POLLIN), d);

    int fl = fcntl(a, F_GETFL);
    fcntl(a, F_SETFL, fl | O_NONBLOCK);
    errno = 0; r = read(a, buf, sizeof buf);
    snprintf(d, sizeof d, "read=%zd errno=%s", r, strerror(errno));
    check("O_NONBLOCK idle read is EAGAIN", r < 0 && errno == EAGAIN, d);
    fcntl(a, F_SETFL, fl);

    memset(buf, 0, sizeof buf);
    buf[0] = 0x80; buf[1] = 0x01; buf[2] = 0; buf[3] = 0; buf[4] = 0x10; buf[5] = 0x01;  /* size 4097 */
    errno = 0; r = write(a, buf, 4097);
    snprintf(d, sizeof d, "write=%zd errno=%s", r, strerror(errno));
    check("oversize write (4097) is EINVAL", r < 0 && errno == EINVAL, d);

    r = write(a, get_random8, sizeof get_random8);
    snprintf(d, sizeof d, "write=%zd", r); check("GetRandom(8) write accepted", r == 12, d);

    ev = poll_now(a);
    snprintf(d, sizeof d, "revents=0x%x", (unsigned)ev);
    check("poll after write: POLLIN", ev >= 0 && (ev & POLLIN), d);

    errno = 0; r = write(a, get_random8, sizeof get_random8);
    snprintf(d, sizeof d, "write=%zd errno=%s", r, strerror(errno));
    check("second write before read is EBUSY", r < 0 && errno == EBUSY, d);

    r = read(b, buf, sizeof buf);
    snprintf(d, sizeof d, "read on other fd=%zd", r);
    check("response belongs to the writer's open file", r == 0, d);

    size_t got = 0; ssize_t p1 = read(a, buf, 4), p2 = read(a, buf + 4, 6), p3 = -1;
    if (p1 == 4 && p2 == 6) {
        size_t size = ((size_t)buf[2] << 24) | ((size_t)buf[3] << 16) | ((size_t)buf[4] << 8) | buf[5];
        got = 10;
        if (size > 10 && size < sizeof buf) { p3 = read(a, buf + 10, size - 10); if (p3 > 0) got += (size_t)p3; }
        unsigned rc = ((unsigned)buf[6] << 24) | ((unsigned)buf[7] << 16) | ((unsigned)buf[8] << 8) | buf[9];
        snprintf(d, sizeof d, "pieces %zd+%zd+%zd, size %zu, rc 0x%x", p1, p2, p3, size, rc);
        check("partial reads 4+6+rest give one whole response", got == size && size == 20 && rc == 0, d);
    } else {
        snprintf(d, sizeof d, "pieces %zd+%zd", p1, p2);
        check("partial reads 4+6+rest give one whole response", 0, d);
    }

    ev = poll_now(a); r = read(a, buf, sizeof buf);
    snprintf(d, sizeof d, "revents=0x%x read=%zd", (unsigned)ev, r);
    check("after full read: no POLLIN, read returns 0", ev >= 0 && !(ev & POLLIN) && r == 0, d);

    r = write(a, get_random8, sizeof get_random8);
    ssize_t rr = r == 12 ? read(a, buf, sizeof buf) : -1;
    snprintf(d, sizeof d, "write=%zd read=%zd", r, rr);
    check("next command works again", r == 12 && rr == 20, d);

    close(a); close(b);
    printf("QTPM_DEVTEST pass=%d fail=%d\n", pass, fail);
    return fail ? 1 : 0;
}
