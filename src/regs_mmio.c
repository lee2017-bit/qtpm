/* SPDX-License-Identifier: Apache-2.0 */
/* Memory-mapped TIS register access, shared by the QNX driver and the Linux
 * test harness. Only how the window is mapped differs:
 *   QNX:   mmap_device_memory()  (needs the PROCMGR_AID_MEM_PHYS ability)
 *   Linux: mmap() of /dev/mem    (test harness inside a QEMU guest only)  */
#ifdef __QNX__
#define _QNX_SOURCE              /* mmap_device_memory(), PROT_NOCACHE */
#endif
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "qtpm/tis.h"
#include "regs_mmio.h"

typedef struct { volatile uint8_t *base; size_t size; int fd; } mmio_ctx_t;

static uint8_t  m_rd8(void *v, uint32_t o)  { return ((mmio_ctx_t *)v)->base[o]; }
static void     m_wr8(void *v, uint32_t o, uint8_t x) { ((mmio_ctx_t *)v)->base[o] = x; }
static uint32_t m_rd32(void *v, uint32_t o) { return *(volatile uint32_t *)(((mmio_ctx_t *)v)->base + o); }
static void     m_wr32(void *v, uint32_t o, uint32_t x) { *(volatile uint32_t *)(((mmio_ctx_t *)v)->base + o) = x; }

static uint64_t m_now_us(void *v) {
    (void)v; struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}
static void m_sleep_us(void *v, unsigned us) {
    (void)v; struct timespec ts = { us / 1000000u, (long)(us % 1000000u) * 1000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

static void m_close(void *v) {
    mmio_ctx_t *c = v;
    if (!c) return;
    if (c->base) munmap((void *)c->base, c->size);
    if (c->fd >= 0) close(c->fd);
    free(c);
}

#ifdef __QNX__
#include <sys/neutrino.h>
static volatile uint8_t *map_window(uint64_t phys, size_t size, int *fd) {
    *fd = -1;
    void *p = mmap_device_memory(NULL, size, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, phys);
    return p == MAP_FAILED ? NULL : (volatile uint8_t *)p;
}
#else
static volatile uint8_t *map_window(uint64_t phys, size_t size, int *fd) {
    *fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (*fd < 0) return NULL;
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, *fd, (off_t)phys);
    if (p == MAP_FAILED) { close(*fd); *fd = -1; return NULL; }
    return (volatile uint8_t *)p;
}
#endif

int tis_regs_mmio_open(tis_regs_t *r, uint64_t phys) {
    mmio_ctx_t *c = calloc(1, sizeof *c);
    if (!c) return QTPM_E_IO;
    c->size = TIS_WINDOW_SIZE;
    c->base = map_window(phys, c->size, &c->fd);
    if (!c->base) { int e = errno; free(c); return (e == EPERM || e == EACCES) ? QTPM_E_PERM : QTPM_E_NODEV; }
    r->rd8 = m_rd8; r->wr8 = m_wr8; r->rd32 = m_rd32; r->wr32 = m_wr32;
    r->now_us = m_now_us; r->sleep_us = m_sleep_us; r->close = m_close; r->ctx = c;
    return QTPM_OK;
}
