/* SPDX-License-Identifier: Apache-2.0 */
#ifndef QTPM_REGS_MMIO_H
#define QTPM_REGS_MMIO_H
#include <stdint.h>
#include "qtpm/tis.h"
/* Map the 5-locality TIS window at phys and fill in the accessor. */
int tis_regs_mmio_open(tis_regs_t *r, uint64_t phys);
#endif
