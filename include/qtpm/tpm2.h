/* SPDX-License-Identifier: Apache-2.0 */
/* qtpm: minimal TPM 2.0 command layer (TCG TPM 2.0 Library, Part 3).
 *
 * Only the commands needed for measured boot and remote attestation are
 * implemented. Every function returns:
 *   0                  success
 *   negative QTPM_E_*  transport / parse error
 *   positive           TPM response code (TPM_RC_*) from the TPM itself
 */
#ifndef QTPM_TPM2_H
#define QTPM_TPM2_H

#include <stddef.h>
#include <stdint.h>
#include "qtpm/transport.h"

/* Selected TPM 2.0 constants */
#define TPM_ST_NO_SESSIONS      0x8001
#define TPM_ST_SESSIONS         0x8002
#define TPM_ST_ATTEST_QUOTE     0x8018
#define TPM_GENERATED_VALUE     0xff544347u

#define TPM_CC_CreatePrimary    0x00000131u
#define TPM_CC_SelfTest         0x00000143u
#define TPM_CC_Startup          0x00000144u
#define TPM_CC_Quote            0x00000158u
#define TPM_CC_FlushContext     0x00000165u
#define TPM_CC_GetRandom        0x0000017Bu
#define TPM_CC_PCR_Read         0x0000017Eu
#define TPM_CC_PCR_Extend       0x00000182u

#define TPM_RC_SUCCESS          0x000u
#define TPM_RC_INITIALIZE       0x100u   /* TPM already started (e.g. by firmware) */

#define TPM_RH_OWNER            0x40000001u
#define TPM_RS_PW               0x40000009u
#define TPM_RH_ENDORSEMENT      0x4000000Bu

#define TPM_ALG_SHA256          0x000Bu
#define TPM_ALG_NULL            0x0010u
#define TPM_ALG_ECDSA           0x0018u
#define TPM_ALG_ECC             0x0023u
#define TPM_ECC_NIST_P256       0x0003u

#define TPM_SU_CLEAR            0x0000u

#define QTPM_SHA256_LEN         32u
#define QTPM_PCR_COUNT          24u

typedef struct {
    uint32_t handle;            /* transient object handle */
    uint8_t  x[32];             /* P-256 public point */
    uint8_t  y[32];
    uint8_t  name[34];          /* nameAlg(2) || SHA-256(TPMT_PUBLIC) */
    size_t   name_len;
} qtpm_ak_t;

typedef struct {
    uint8_t  attest[1024];      /* TPM2B_ATTEST contents (TPMS_ATTEST) */
    size_t   attest_len;
    uint8_t  sig_r[32];
    uint8_t  sig_s[32];
    size_t   sig_r_len, sig_s_len;
} qtpm_quote_t;

/* Startup(CLEAR). TPM_RC_INITIALIZE (already started) is reported as 0. */
int qtpm_startup(qtpm_transport_t *t);
int qtpm_selftest(qtpm_transport_t *t);
int qtpm_get_random(qtpm_transport_t *t, uint8_t *out, uint16_t n, uint16_t *got);
/* Read one SHA-256 PCR. */
int qtpm_pcr_read(qtpm_transport_t *t, unsigned pcr, uint8_t digest[32]);
/* PCR[pcr] = SHA256(PCR[pcr] || digest) */
int qtpm_pcr_extend(qtpm_transport_t *t, unsigned pcr, const uint8_t digest[32]);
/* Create the attestation key: a restricted ECC P-256 ECDSA signing key,
 * primary under the endorsement hierarchy. The same template on the same TPM
 * always yields the same key, so the public key can be enrolled once. */
int qtpm_create_ak(qtpm_transport_t *t, qtpm_ak_t *ak);
/* Quote the SHA-256 PCRs in pcr_mask (bit n = PCR n) with the caller's nonce. */
int qtpm_quote(qtpm_transport_t *t, const qtpm_ak_t *ak,
               const uint8_t *nonce, size_t nonce_len,
               uint32_t pcr_mask, qtpm_quote_t *q);
int qtpm_flush(qtpm_transport_t *t, uint32_t handle);

/* Low-level: send a prepared command and return the TPM response code. */
int qtpm_exec(qtpm_transport_t *t, const uint8_t *cmd, size_t len,
              uint8_t *rsp, size_t cap, size_t *rsp_len, uint32_t *rc);

#endif
