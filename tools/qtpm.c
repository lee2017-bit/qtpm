/* SPDX-License-Identifier: Apache-2.0 */
/* qtpm — command-line client for the qtpm TPM 2.0 stack.
 *
 *   qtpm [-t TRANSPORT] info
 *   qtpm [-t TRANSPORT] startup
 *   qtpm [-t TRANSPORT] random N
 *   qtpm [-t TRANSPORT] pcrread PCR
 *   qtpm [-t TRANSPORT] measure PCR FILE [EVENTLOG]   hash FILE, extend PCR, log event
 *   qtpm [-t TRANSPORT] quote NONCE_HEX PCRLIST       PCRLIST like 10 or 0,10
 *
 * TRANSPORT:
 *   swtpm[:HOST[:PORT]]   raw command channel of swtpm (default 127.0.0.1:2321)
 *   tis[:PHYS]            TIS FIFO at physical address (default 0xFED40000)
 *   dev[:PATH]            TPM character device, e.g. qtpmd's /dev/tpm0 (default)
 * Output of 'quote' is a JSON document consumed by verifier/qtpm_verify.py.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "qtpm/tpm2.h"
#include "qtpm/tis.h"
#include "../src/regs_mmio.h"
#include "../src/sha256.h"

static void hex(FILE *f, const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) fprintf(f, "%02x", p[i]); }

static int parse_hex(const char *s, uint8_t *out, size_t cap, size_t *n) {
    size_t l = strlen(s);
    if (l % 2 || l / 2 > cap) return -1;
    for (size_t i = 0; i < l / 2; i++) {
        unsigned v; if (sscanf(s + 2*i, "%2x", &v) != 1) return -1; out[i] = (uint8_t)v;
    }
    *n = l / 2; return 0;
}

static int die(const char *what, int rc) {
    if (rc > 0) fprintf(stderr, "qtpm: %s: TPM_RC 0x%03x\n", what, rc);
    else        fprintf(stderr, "qtpm: %s: %s\n", what, qtpm_strerror(rc));
    return 1;
}

static int open_transport(const char *spec, qtpm_transport_t *t) {
    if (!strncmp(spec, "swtpm", 5)) {
        char host[128] = "127.0.0.1"; int port = 2321;
        if (spec[5] == ':') {
            const char *h = spec + 6, *c = strchr(h, ':');
            size_t hl = c ? (size_t)(c - h) : strlen(h);
            if (hl && hl < sizeof host) { memcpy(host, h, hl); host[hl] = 0; }
            if (c) port = atoi(c + 1);
        }
        return qtpm_swtpm_open(t, host, port);
    }
    if (!strncmp(spec, "dev", 3))
        return qtpm_dev_open(t, spec[3] == ':' ? spec + 4 : "/dev/tpm0");
    if (!strncmp(spec, "tis", 3)) {
        uint64_t phys = TIS_BASE_DEFAULT;
        if (spec[3] == ':') phys = strtoull(spec + 4, NULL, 0);
        tis_regs_t regs;
        int r = tis_regs_mmio_open(&regs, phys);
        if (r) return r;
        r = tis_transport_open(t, &regs, 0);
        if (r && regs.close) regs.close(regs.ctx);
        return r;
    }
    return QTPM_E_ARG;
}

static int cmd_info(const char *spec) {
    if (strncmp(spec, "tis", 3)) { printf("transport: %s (no register window)\n", spec); return 0; }
    uint64_t phys = TIS_BASE_DEFAULT;
    if (spec[3] == ':') phys = strtoull(spec + 4, NULL, 0);
    tis_regs_t regs; tis_info_t info;
    int r = tis_regs_mmio_open(&regs, phys);
    if (r) return die("map TIS window", r);
    r = tis_probe(&regs, 0, &info);
    if (r) { regs.close(regs.ctx); return die("probe", r); }
    printf("TPM at 0x%llx: vendor 0x%04x device 0x%04x rev 0x%02x interface_id 0x%08x capability 0x%08x\n",
           (unsigned long long)phys, info.vendor_id, info.device_id, info.revision,
           info.interface_id, info.intf_capability);
    regs.close(regs.ctx);
    return 0;
}

static int parse_pcrlist(const char *s, uint32_t *mask) {
    *mask = 0;
    char buf[128]; snprintf(buf, sizeof buf, "%s", s);
    for (char *tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
        char *end; long v = strtol(tok, &end, 10);
        if (*end || v < 0 || v >= (long)QTPM_PCR_COUNT) return -1;
        *mask |= 1u << v;
    }
    return *mask ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *spec = "swtpm";
    int i = 1;
    if (argc > 2 && !strcmp(argv[1], "-t")) { spec = argv[2]; i = 3; }
    if (i >= argc) {
        fprintf(stderr, "usage: qtpm [-t swtpm[:host[:port]]|tis[:phys]|dev[:path]] info|startup|random N|pcrread PCR|measure PCR FILE [LOG]|quote NONCE PCRLIST\n");
        return 2;
    }
    const char *cmd = argv[i++];
    if (!strcmp(cmd, "info")) return cmd_info(spec);

    qtpm_transport_t t;
    int r = open_transport(spec, &t);
    if (r) return die("open transport", r);
    int ret = 0;

    if (!strcmp(cmd, "startup")) {
        if ((r = qtpm_startup(&t))) ret = die("Startup", r);
        else if ((r = qtpm_selftest(&t))) ret = die("SelfTest", r);
        else printf("TPM started and self-tested (%s)\n", t.name);
    } else if (!strcmp(cmd, "random") && i < argc) {
        uint8_t buf[64]; uint16_t got = 0;
        if ((r = qtpm_get_random(&t, buf, (uint16_t)atoi(argv[i]), &got))) ret = die("GetRandom", r);
        else { hex(stdout, buf, got); putchar('\n'); }
    } else if (!strcmp(cmd, "pcrread") && i < argc) {
        uint8_t d[32];
        if ((r = qtpm_pcr_read(&t, (unsigned)atoi(argv[i]), d))) ret = die("PCR_Read", r);
        else { hex(stdout, d, 32); putchar('\n'); }
    } else if (!strcmp(cmd, "measure") && i + 1 < argc) {
        unsigned pcr = (unsigned)atoi(argv[i]);
        const char *path = argv[i + 1];
        const char *log = (i + 2 < argc) ? argv[i + 2] : NULL;
        FILE *f = fopen(path, "rb");
        if (!f) { fprintf(stderr, "qtpm: %s: %s\n", path, strerror(errno)); ret = 1; goto done; }
        sha256_ctx_t c; sha256_init(&c);
        uint8_t blk[8192]; size_t n;
        while ((n = fread(blk, 1, sizeof blk, f)) > 0) sha256_update(&c, blk, n);
        fclose(f);
        uint8_t d[32]; sha256_final(&c, d);
        if ((r = qtpm_pcr_extend(&t, pcr, d))) { ret = die("PCR_Extend", r); goto done; }
        if (log) {
            FILE *lf = fopen(log, "a");
            if (!lf) { fprintf(stderr, "qtpm: %s: %s\n", log, strerror(errno)); ret = 1; goto done; }
            fprintf(lf, "{\"pcr\":%u,\"digest\":\"", pcr); hex(lf, d, 32);
            fprintf(lf, "\",\"name\":\"%s\"}\n", path);
            fclose(lf);
        }
        printf("measured %s into PCR %u: ", path, pcr); hex(stdout, d, 32); putchar('\n');
    } else if (!strcmp(cmd, "quote") && i + 1 < argc) {
        uint8_t nonce[64]; size_t nl; uint32_t mask;
        if (parse_hex(argv[i], nonce, sizeof nonce, &nl) || parse_pcrlist(argv[i + 1], &mask)) {
            fprintf(stderr, "qtpm: bad nonce or PCR list\n"); ret = 2; goto done;
        }
        qtpm_ak_t ak; qtpm_quote_t q;
        if ((r = qtpm_create_ak(&t, &ak))) { ret = die("CreatePrimary(AK)", r); goto done; }
        r = qtpm_quote(&t, &ak, nonce, nl, mask, &q);
        (void)qtpm_flush(&t, ak.handle);
        if (r) { ret = die("Quote", r); goto done; }
        printf("{\n  \"ak\": {\"x\": \""); hex(stdout, ak.x, 32);
        printf("\", \"y\": \""); hex(stdout, ak.y, 32);
        printf("\", \"name\": \""); hex(stdout, ak.name, ak.name_len);
        printf("\"},\n  \"nonce\": \""); hex(stdout, nonce, nl);
        printf("\",\n  \"pcr_mask\": %u,\n  \"attest\": \"", mask); hex(stdout, q.attest, q.attest_len);
        printf("\",\n  \"sig_r\": \""); hex(stdout, q.sig_r, q.sig_r_len);
        printf("\",\n  \"sig_s\": \""); hex(stdout, q.sig_s, q.sig_s_len);
        printf("\"\n}\n");
    } else {
        fprintf(stderr, "qtpm: unknown command or missing argument: %s\n", cmd);
        ret = 2;
    }
done:
    if (t.close) t.close(t.ctx);
    return ret;
}
