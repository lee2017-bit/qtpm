/* SPDX-License-Identifier: Apache-2.0 */
/* qtpm: a TPM 2.0 stack for QNX OS 8.0 — transport interface.
 *
 * A transport moves one complete TPM command to the TPM and returns one
 * complete response. The command layer (tpm2.h) never knows whether the
 * bytes travel over the TIS FIFO registers (real driver path) or over a
 * TCP socket to swtpm (host test path).
 */
#ifndef QTPM_TRANSPORT_H
#define QTPM_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#define QTPM_MAX_COMMAND 4096u

/* Transport-level errors (negative). Positive values are TPM response codes. */
enum {
    QTPM_OK          =  0,
    QTPM_E_IO        = -1,  /* read/write/connect failed */
    QTPM_E_TIMEOUT   = -2,  /* TPM did not reach the expected state in time */
    QTPM_E_PROTOCOL  = -3,  /* TPM or peer violated the interface protocol */
    QTPM_E_SIZE      = -4,  /* buffer too small / malformed length */
    QTPM_E_NODEV     = -5,  /* no TPM found at the given location */
    QTPM_E_LOCALITY  = -6,  /* locality could not be obtained */
    QTPM_E_ARG       = -7,  /* invalid argument */
    QTPM_E_PARSE     = -8,  /* response could not be parsed */
    QTPM_E_PERM      = -9   /* not permitted: node mode, missing ability, policy */
};

typedef struct qtpm_transport {
    /* Send cmd[0..cmd_len) and receive the full response into rsp.
     * Returns QTPM_OK or a negative QTPM_E_* value. */
    int  (*transmit)(void *ctx, const uint8_t *cmd, size_t cmd_len,
                     uint8_t *rsp, size_t rsp_cap, size_t *rsp_len);
    void (*close)(void *ctx);
    void *ctx;
    const char *name;
} qtpm_transport_t;

const char *qtpm_strerror(int rc);

/* Host test transport: raw TPM command stream to swtpm's TCP data port. */
int qtpm_swtpm_open(qtpm_transport_t *t, const char *host, int port);

/* TPM character device (QNX: /dev/tpm0 from qtpmd; Linux: /dev/tpm0 or /dev/tpmrm0):
 * one write() per command, then read() the response (partial reads tolerated). */
int qtpm_dev_open(qtpm_transport_t *t, const char *path);

#endif
