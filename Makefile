# SPDX-License-Identifier: Apache-2.0
# Host build (Linux):   make
# QNX build (x86_64):   make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64
# QNX build (aarch64):  make CC="qcc -Vgcc_ntoaarch64le" OUT=build/qnx-aarch64le
CC     ?= cc
OUT    ?= build/host
CFLAGS ?= -O2 -g
# -Werror only for the host build: QNX SDK headers may emit warnings we do not own.
ifneq (,$(findstring qcc,$(CC)))
  WERROR ?=
  LDLIBS += -lsocket
else
  WERROR ?= -Werror
endif
override CFLAGS += -std=c11 -Wall -Wextra $(WERROR) -Iinclude
LDLIBS ?=

LIB_SRC := src/tpm2_cmds.c src/tis.c src/regs_mmio.c src/sha256.c src/transport_swtpm.c src/transport_dev.c
LIB_OBJ := $(patsubst src/%.c,$(OUT)/%.o,$(LIB_SRC))

PROGS := $(OUT)/qtpm $(OUT)/dev_contract
# qtpmd (the /dev/tpm0 resource manager) uses the QNX resmgr API: QNX builds only.
ifneq (,$(findstring qcc,$(CC)))
  PROGS += $(OUT)/qtpmd $(OUT)/libtss2-tcti-qtpm.so
endif

all: $(PROGS)

$(OUT)/qtpmd: src/qtpmd.c $(LIB_OBJ) | $(OUT)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS) -lsecpol

# Standard TSS2 TCTI over /dev/tpm0 (uses the SDP's tss2 headers).
$(OUT)/libtss2-tcti-qtpm.so: src/tcti_qtpm.c | $(OUT)
	$(CC) $(CFLAGS) -shared -fPIC -Wl,-soname,libtss2-tcti-qtpm.so $^ -o $@

$(OUT)/dev_contract: tests/dev_contract.c | $(OUT)
	$(CC) $(CFLAGS) $^ -o $@

$(OUT)/%.o: src/%.c | $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/qtpm: tools/qtpm.c $(LIB_OBJ) | $(OUT)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)

$(OUT):
	mkdir -p $@

clean:
	rm -rf build

.PHONY: all clean
