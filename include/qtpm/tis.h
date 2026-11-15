/* SPDX-License-Identifier: Apache-2.0 */
/* qtpm: TPM Interface Specification (TIS) FIFO transport.
 *
 * Implements the FIFO interface of the TCG PC Client Platform TPM Profile
 * (PTP) for TPM 2.0: locality request, commandReady, burstCount-paced FIFO
 * writes, tpmGo, dataAvail polling and response reads.
 *
 * Register access is abstracted so the same protocol code runs:
 *   - on QNX, over memory mapped with mmap_device_memory() (the driver),
 *   - on Linux, over /dev/mem (a test harness against QEMU's tpm-tis).
 */
#ifndef QTPM_TIS_H
#define QTPM_TIS_H

#include <stdint.h>
#include "qtpm/transport.h"

#define TIS_BASE_DEFAULT      0xFED40000ull   /* x86 PC TPM MMIO window */
#define TIS_WINDOW_SIZE       0x5000u         /* localities 0..4, 4 KiB each */

/* Register offsets within a locality */
#define TIS_ACCESS            0x0000u
#define TIS_INT_ENABLE        0x0008u
#define TIS_INT_VECTOR        0x000Cu
#define TIS_INT_STATUS        0x0010u
#define TIS_INTF_CAPABILITY   0x0014u
#define TIS_STS               0x0018u
#define TIS_DATA_FIFO         0x0024u
#define TIS_INTERFACE_ID      0x0030u
#define TIS_DID_VID           0x0F00u
#define TIS_RID               0x0F04u

/* TPM_ACCESS bits */
#define TIS_ACCESS_VALID          0x80u
#define TIS_ACCESS_ACTIVE         0x20u
#define TIS_ACCESS_SEIZED         0x10u
#define TIS_ACCESS_PENDING        0x04u
#define TIS_ACCESS_REQUEST_USE    0x02u

/* TPM_STS bits (low byte) */
#define TIS_STS_VALID             0x80u
#define TIS_STS_COMMAND_READY     0x40u
#define TIS_STS_GO                0x20u
#define TIS_STS_DATA_AVAIL        0x10u
#define TIS_STS_EXPECT            0x08u
#define TIS_STS_SELFTEST_DONE     0x04u
#define TIS_STS_RESPONSE_RETRY    0x02u

typedef struct tis_regs {
    uint8_t  (*rd8)(void *ctx, uint32_t off);
    void     (*wr8)(void *ctx, uint32_t off, uint8_t v);
    uint32_t (*rd32)(void *ctx, uint32_t off);
    void     (*wr32)(void *ctx, uint32_t off, uint32_t v);
    uint64_t (*now_us)(void *ctx);           /* monotonic clock */
    void     (*sleep_us)(void *ctx, unsigned us);
    void     (*close)(void *ctx);
    void     *ctx;
} tis_regs_t;

typedef struct tis_info {
    uint16_t vendor_id, device_id;
    uint8_t  revision;
    uint32_t interface_id, intf_capability;
} tis_info_t;

/* Timeouts (microseconds). PTP defines TIMEOUT_A/B/C/D defaults of
 * 750 ms / 2 s / 200 ms / 30 ms; command duration can be much longer. */
typedef struct tis_timeouts {
    uint32_t a_us, b_us, c_us, d_us, cmd_us;
} tis_timeouts_t;

/* Probe the TIS window: reads DID/VID and interface ID. Returns QTPM_E_NODEV
 * if nothing that looks like a TPM answers (all-ones or all-zeros). */
int tis_probe(const tis_regs_t *regs, unsigned locality, tis_info_t *info);

/* Build a transport over the given register accessor. The transport owns
 * locality handling: it requests the locality before each command and
 * relinquishes it afterwards. */
int tis_transport_open(qtpm_transport_t *t, const tis_regs_t *regs, unsigned locality);

/* Statistics for diagnostics (last command). */
typedef struct tis_stats {
    uint32_t bursts_written, bursts_read;
    uint64_t exec_us;          /* tpmGo -> dataAvail */
} tis_stats_t;
const tis_stats_t *tis_last_stats(const qtpm_transport_t *t);

/* Request the locality, write commandReady (TPM to Idle/Ready) and release it.
 * Used by the resource manager once at start-up. */
int tis_transport_idle(qtpm_transport_t *t);

#endif
