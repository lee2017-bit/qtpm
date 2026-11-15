/* SPDX-License-Identifier: Apache-2.0 */
/* qtpmd — TPM 2.0 TIS driver as a QNX resource manager.
 *
 * One process owns the TIS register window (mmap_device_memory) and registers
 * /dev/tpm0. Clients talk to it with the usual TPM character-device contract:
 *
 *   write()  exactly one complete TPM command (10..4096 bytes, and the size in
 *            its header must equal the write length). The command runs at once;
 *            the write returns when the TPM has answered.
 *   read()   the response for this open file. Partial reads are allowed; the
 *            rest stays for the next read. Read with nothing pending returns 0
 *            (EAGAIN with O_NONBLOCK).
 *   write()  while a response is still unread fails with EBUSY.
 *   poll()   POLLIN when a response is pending, POLLOUT otherwise.
 *
 * Commands from all clients are serialised: the dispatch loop is single-threaded
 * and runs one TPM command at a time. After start-up the process gives up the
 * abilities it no longer needs (physical memory, I/O, path space, spawn...).
 *
 * Security policy (secpol) integration:
 *   - /dev/tpm0 is attached with secpol_resmgr_attach(): a "mount_point" rule in the
 *     system policy can set its owner, mode and ACL (otherwise -m/-g apply).
 *   - With -P, every command is checked against the custom class "qtpm" before it
 *     reaches the TPM: use (default), extend (PCR_Extend/Event/Reset), quote
 *     (Quote/Certify/GetTime...), unseal (Unseal), admin (Clear, hierarchy and NV
 *     administration, EvictControl...). Policy example:
 *         class qtpm { use extend quote unseal admin };
 *         allow attest_t qtpmd_t:qtpm { use extend quote };
 *     A denied command is answered with EPERM and never sent to the TPM.
 *
 * usage: qtpmd [-f] [-v] [-S] [-P] [-p PHYS] [-n PATH] [-m MODE] [-g GID] [-U UID[:GID]]
 */
#define _QNX_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

struct qtpm_ocb;
#define IOFUNC_OCB_T  struct qtpm_ocb
#define RESMGR_OCB_T  struct qtpm_ocb
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <secpol/secpol.h>

#include "qtpm/tis.h"
#include "qtpm/tpm2.h"
#include "regs_mmio.h"

struct qtpm_ocb {
    iofunc_ocb_t ocb;              /* must be first */
    size_t       rsp_len, rsp_off; /* pending response, bytes already read */
    uint8_t      rsp[QTPM_MAX_COMMAND];
};

static qtpm_transport_t g_tpm;
static iofunc_attr_t    g_attr;
static iofunc_mount_t   g_mount;
static iofunc_notify_t  g_notify[3];
static uint8_t          g_cmd[QTPM_MAX_COMMAND];
static int              g_verbose;
static unsigned long    g_ncmds, g_denied;

#define LOG(...) do { fprintf(stderr, "qtpmd: " __VA_ARGS__); fputc('\n', stderr); } while (0)

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* ---- per-command permissions (secpol custom class "qtpm") -------------- */
enum { P_USE, P_EXTEND, P_QUOTE, P_UNSEAL, P_ADMIN, P_N };
static const char *const g_pname[P_N] = { "use", "extend", "quote", "unseal", "admin" };
static secpol_permission_t *g_perm[P_N];
static int      g_enforce;
static uint32_t g_self_type;

static int perm_of(uint32_t cc) {
    switch (cc) {
    case 0x182: case 0x13C: case 0x13D:                       /* PCR_Extend, PCR_Event, PCR_Reset */
        return P_EXTEND;
    case 0x158: case 0x148: case 0x14A: case 0x14C:           /* Quote, Certify, CertifyCreation, GetTime */
    case 0x184: case 0x14E:                                   /* NV_Certify, GetSessionAuditDigest */
        return P_QUOTE;
    case 0x15E:                                               /* Unseal */
        return P_UNSEAL;
    /* 0x11F NV_UndefineSpaceSpecial  0x120 EvictControl  0x121 HierarchyControl  0x122 NV_UndefineSpace
     * 0x124 ChangeEPS  0x125 ChangePPS  0x126 Clear  0x127 ClearControl  0x128 ClockSet
     * 0x129 HierarchyChangeAuth  0x12A NV_DefineSpace  0x12B PCR_Allocate  0x12C PCR_SetAuthPolicy
     * 0x12D PP_Commands  0x12E SetPrimaryPolicy  0x12F FieldUpgradeStart  0x130 ClockRateAdjust
     * 0x139 DictionaryAttackLockReset  0x13A DictionaryAttackParameters */
    case 0x11F: case 0x120: case 0x121: case 0x122: case 0x124: case 0x125:
    case 0x126: case 0x127: case 0x128: case 0x129: case 0x12A: case 0x12B:
    case 0x12C: case 0x12D: case 0x12E: case 0x12F: case 0x130: case 0x139: case 0x13A:
        return P_ADMIN;
    default:
        return P_USE;
    }
}

static int setup_permissions(void) {
    g_self_type = secpol_type_id();
    for (int i = 0; i < P_N; i++) {
        g_perm[i] = secpol_get_permission(NULL, "qtpm", g_pname[i], 0);
        if (!g_perm[i]) { LOG("secpol_get_permission(qtpm:%s): %s", g_pname[i], strerror(errno)); return -1; }
    }
    uint32_t pid = 0; secpol_get_policy_id(&pid);
    LOG("per-command secpol checks on (class qtpm, own type id %u, policy id 0x%x)", (unsigned)g_self_type, (unsigned)pid);
    return 0;
}

static struct qtpm_ocb *ocb_calloc(resmgr_context_t *ctp, iofunc_attr_t *attr) {
    (void)ctp; (void)attr;
    return calloc(1, sizeof(struct qtpm_ocb));
}
static void ocb_free(struct qtpm_ocb *o) { free(o); }

static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *o) {
    int st = iofunc_write_verify(ctp, msg, &o->ocb, NULL);
    if (st != EOK) return st;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;
    size_t n = _IO_WRITE_GET_NBYTES(msg);
    if (o->rsp_len) return EBUSY;                     /* previous response not read */
    if (n < 10 || n > QTPM_MAX_COMMAND) return EINVAL;
    if (resmgr_msgget(ctp, g_cmd, n, sizeof msg->i) != (ssize_t)n) return EIO;
    if (be32(g_cmd + 2) != n) return EINVAL;          /* one whole command per write */
    if (g_enforce) {
        int p = perm_of(be32(g_cmd + 6));
        if (secpol_check_permission(&ctp->info, g_self_type, g_perm[p]) != 0) {
            g_denied++;
            LOG("pid %d cc 0x%03x denied by policy (qtpm:%s)", ctp->info.pid, (unsigned)be32(g_cmd + 6), g_pname[p]);
            return EPERM;
        }
    }

    size_t rl = 0;
    int r = g_tpm.transmit(g_tpm.ctx, g_cmd, n, o->rsp, sizeof o->rsp, &rl);
    g_ncmds++;
    if (g_verbose || r)
        LOG("pid %d cc 0x%03x len %zu -> %s rsp %zu rc 0x%03x", ctp->info.pid,
            (unsigned)be32(g_cmd + 6), n, r ? qtpm_strerror(r) : "ok", rl,
            (!r && rl >= 10) ? (unsigned)be32(o->rsp + 6) : 0u);
    if (r) return r == QTPM_E_TIMEOUT ? ETIMEDOUT : EIO;
    o->rsp_len = rl; o->rsp_off = 0;
    _IO_SET_WRITE_NBYTES(ctp, n);
    iofunc_notify_trigger(g_notify, 1, IOFUNC_NOTIFY_INPUT);
    return EOK;
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *o) {
    int st = iofunc_read_verify(ctp, msg, &o->ocb, NULL);
    if (st != EOK) return st;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;
    if (!o->rsp_len) {
        if (o->ocb.ioflag & O_NONBLOCK) return EAGAIN;
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    size_t want = _IO_READ_GET_NBYTES(msg), left = o->rsp_len - o->rsp_off;
    size_t n = want < left ? want : left;
    SETIOV(ctp->iov, o->rsp + o->rsp_off, n);
    o->rsp_off += n;
    if (o->rsp_off == o->rsp_len) o->rsp_len = o->rsp_off = 0;  /* bytes stay valid until the reply */
    _IO_SET_READ_NBYTES(ctp, n);
    return _RESMGR_NPARTS(1);
}

static int io_notify(resmgr_context_t *ctp, io_notify_t *msg, RESMGR_OCB_T *o) {
    int trig = _NOTIFY_COND_OUTPUT;
    if (o->rsp_len) trig |= _NOTIFY_COND_INPUT;
    return iofunc_notify(ctp, msg, g_notify, trig, NULL, NULL);
}

static int io_close_ocb(resmgr_context_t *ctp, void *reserved, RESMGR_OCB_T *o) {
    iofunc_notify_remove(ctp, g_notify);
    return iofunc_close_ocb_default(ctp, reserved, &o->ocb);
}

static void drop_privileges(const char *runas) {
    if (runas) {
        char *end; long uid = strtol(runas, &end, 10), gid = uid;
        if (*end == ':') gid = strtol(end + 1, NULL, 10);
        if (setgid((gid_t)gid) || setuid((uid_t)uid)) { LOG("setuid(%s): %s", runas, strerror(errno)); exit(1); }
    }
    /* The TIS mapping and the attached path stay valid; nothing new may be mapped,
     * attached or spawned. Locked, so neither this process nor its children regain them. */
    int r = procmgr_ability(0,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_MEM_PHYS,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_IO,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_INTERRUPT,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_MEM_ADD,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_MEM_PEER,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_FORK,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SETUID,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SETGID,
        PROCMGR_AID_EOL);
    if (r != EOK) LOG("procmgr_ability: %s (continuing)", strerror(r));
}

static void usage(void) {
    fprintf(stderr, "usage: qtpmd [-f] [-v] [-S] [-P] [-p PHYS] [-n PATH] [-m MODE] [-g GID] [-U UID[:GID]]\n"
        "  -f  stay in the foreground     -v  log every command\n"
        "  -S  send TPM2_Startup(CLEAR) + SelfTest (when no firmware did)\n"
        "  -P  check each command against secpol class qtpm (use/extend/quote/unseal/admin)\n"
        "  -p  TIS physical base (default 0xFED40000)   -n  path (default /dev/tpm0)\n"
        "  -m  node mode, octal (default 0600)  -g  node group (default 0)\n"
        "  -U  run as UID[:GID] after start-up\n");
    exit(2);
}

int main(int argc, char **argv) {
    uint64_t phys = TIS_BASE_DEFAULT;
    const char *path = "/dev/tpm0", *runas = NULL;
    int fg = 0, startup = 0, c;
    mode_t mode = 0600; gid_t gid = 0;
    while ((c = getopt(argc, argv, "fvSPp:n:m:g:U:")) != -1) {
        switch (c) {
        case 'P': g_enforce = 1; break;
        case 'f': fg = 1; break;
        case 'v': g_verbose = 1; break;
        case 'S': startup = 1; break;
        case 'p': phys = strtoull(optarg, NULL, 0); break;
        case 'n': path = optarg; break;
        case 'm': mode = (mode_t)strtoul(optarg, NULL, 8); break;
        case 'g': gid = (gid_t)strtoul(optarg, NULL, 10); break;
        case 'U': runas = optarg; break;
        default: usage();
        }
    }

    tis_regs_t regs; tis_info_t info;
    int r = tis_regs_mmio_open(&regs, phys);
    if (r) { LOG("map TIS window at 0x%llx: %s (needs PROCMGR_AID_MEM_PHYS)", (unsigned long long)phys, qtpm_strerror(r)); return 1; }
    if ((r = tis_probe(&regs, 0, &info))) { LOG("no TPM at 0x%llx: %s", (unsigned long long)phys, qtpm_strerror(r)); return 1; }
    if ((r = tis_transport_open(&g_tpm, &regs, 0))) { LOG("open: %s", qtpm_strerror(r)); return 1; }
    if ((r = tis_transport_idle(&g_tpm))) { LOG("commandReady: %s", qtpm_strerror(r)); return 1; }
    LOG("TPM at 0x%llx vendor 0x%04x device 0x%04x rev 0x%02x", (unsigned long long)phys,
        info.vendor_id, info.device_id, info.revision);
    if (startup) {
        if ((r = qtpm_startup(&g_tpm)) || (r = qtpm_selftest(&g_tpm))) {
            if (r > 0) LOG("Startup/SelfTest: TPM_RC 0x%03x", r); else LOG("Startup/SelfTest: %s", qtpm_strerror(r));
            return 1;
        }
        LOG("TPM2_Startup(CLEAR) + SelfTest done");
    }

    dispatch_t *dpp = dispatch_create();
    if (!dpp) { LOG("dispatch_create: %s", strerror(errno)); return 1; }
    static resmgr_connect_funcs_t cfuncs;
    static resmgr_io_funcs_t      iofuncs;
    static iofunc_funcs_t         ocb_funcs = { .nfuncs = _IOFUNC_NFUNCS, .ocb_calloc = ocb_calloc, .ocb_free = ocb_free };
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &iofuncs);
    iofuncs.read = io_read;
    iofuncs.write = io_write;
    iofuncs.notify = io_notify;
    iofuncs.close_ocb = io_close_ocb;
    iofunc_attr_init(&g_attr, S_IFCHR | mode, NULL, NULL);
    g_attr.uid = 0; g_attr.gid = gid;
    g_mount.funcs = &ocb_funcs;
    g_mount.conf |= IOFUNC_PC_ACL;                 /* let a policy mount_point rule carry ACLs */
    g_attr.mount = &g_mount;
    IOFUNC_NOTIFY_INIT(g_notify);
    if (g_enforce && setup_permissions()) return 1;

    resmgr_attr_t rattr; memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 1; rattr.msg_max_size = 2048;
    /* Same as resmgr_attach() when no policy is loaded; with a policy, a mount_point
     * rule for this path sets owner/mode/ACL instead of -m/-g. */
    bool perms_set = false;
    if (secpol_resmgr_attach(NULL, dpp, &rattr, path, _FTYPE_ANY, 0, &cfuncs, &iofuncs, &g_attr, &perms_set) == -1) {
        LOG("secpol_resmgr_attach(%s): %s", path, strerror(errno)); return 1;
    }
    drop_privileges(runas);
    LOG("serving %s (mode %03o uid %u gid %u%s, uid now %d)", path, (unsigned)(g_attr.mode & 07777),
        (unsigned)g_attr.uid, (unsigned)g_attr.gid, perms_set ? ", set by policy" : "", (int)getuid());
    if (!fg && procmgr_daemon(EXIT_SUCCESS, PROCMGR_DAEMON_NOCLOSE | PROCMGR_DAEMON_NODEVNULL | PROCMGR_DAEMON_NOCHDIR) == -1)
        LOG("procmgr_daemon: %s", strerror(errno));

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (!ctp) { LOG("dispatch_context_alloc: %s", strerror(errno)); return 1; }
    for (;;) {
        if (!(ctp = dispatch_block(ctp))) { LOG("dispatch_block: %s", strerror(errno)); return 1; }
        dispatch_handler(ctp);
    }
}
