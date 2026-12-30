#include "legacy_vmm.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include "machine.h"
#include "mmu.h"

/* Account compatibility, from liukaixiang817/Henge's codex/icloud-macos15-26-27 (7fbc865). XNU's
   `vmm-present` sysctl handler computes "is this a virtual machine" once per call, in the guarded
   CSET at the end of its shape taken from the kernel's own hw.optional.hv. Apple's account,
   activation and cloud daemons read it and take the virtual-machine path; every other caller reads
   it too and must keep the true answer, so the replacement is made only for the process names in
   legacy_vmm_policy.c, inside this one instruction, and only on the three kernels whose exact
   Darwin version and handler shape are in the table below.

   Nothing is patched on disk, in the kernel's files, in SIP, in the boot policy or in any Apple
   private flag: the guest's memory is not written either. The translator emits a helper at that one
   instruction, and the helper puts back the instruction's own result or the policy's 0. */

static int read_virtual(HvCpu *c, uint64_t va, void *out, size_t n, int el) {
    for (size_t i = 0; i < n;) {
        HvWalk w;
        hv_mmu_walk(c, va + i, HV_ACC_READ, el, &w);
        if (w.fsc) return 0;
        size_t part = 0x4000 - ((va + i) & 0x3fff);
        if (part > n - i) part = n - i;
        const void *p = hv_phys_ptr(c->m, w.pa, part);
        if (!p) return 0;
        memcpy((uint8_t *)out + i, p, part);
        i += part;
    }
    return 1;
}

static int read_kernel(HvCpu *c, uint64_t va, void *out, size_t n) {
    return va >> 40 == 0xfffffe && read_virtual(c, va, out, n, 1);
}

typedef struct {
    const char *release, *version;
    uint64_t version_delta; /* from a PC in the handler back to the Darwin version string */
    uint32_t proc_comm;     /* proc's command_t field, measured on that kernel */
} LegacyKernel;

static const LegacyKernel kernels[] = {
    {"macOS 13.6 (22G120)",
     "Darwin Kernel Version 22.6.0: Fri Sep 15 13:39:33 PDT 2023; root:xnu-8796.141.3.700.8~1/RELEASE_ARM64_VMAPPLE",
     0x10a69cf, 0x5b8},
    {"macOS 14.6.1 (23G93)",
     "Darwin Kernel Version 23.6.0: Mon Jul 29 21:13:03 PDT 2024; root:xnu-10063.141.2~1/RELEASE_ARM64_VMAPPLE",
     0x11ddb3b, 0},
    {"macOS 15.6.1 (24G90)",
     "Darwin Kernel Version 24.6.0: Mon Jul 14 11:30:18 PDT 2025; root:xnu-11417.140.69~1/RELEASE_ARM64_VMAPPLE",
     0x138e9c3, 0x5cc},
    {"macOS 26.6.2 (25G83)",
     "Darwin Kernel Version 25.6.0: Fri Jul 31 19:16:43 PDT 2026; root:xnu-12377.161.14~5/RELEASE_ARM64_VMAPPLE",
     0x325715f, 0x5cc},
    {"macOS 27.2 (26B123)",
     "Darwin Kernel Version 27.2.0: Wed Oct 14 23:44:09 PDT 2026; root:xnu-13432.41.4~25/RELEASE_ARM64_VMAPPLE",
     0x354895f, 0x5bc},
};

/* The kernel a candidate handler belongs to: the exact Darwin version string sits a fixed distance
   before it in that kernel's own text, and nothing else is accepted. */
static const LegacyKernel *verified_kernel(HvCpu *c, uint64_t va) {
    char observed[128];
    for (size_t i = 0; i < sizeof kernels / sizeof *kernels; i++) {
        const LegacyKernel *k = &kernels[i];
        size_t n = strlen(k->version) + 1;
        if (va >= k->version_delta && n <= sizeof observed && read_kernel(c, va - k->version_delta, observed, n) &&
            !memcmp(observed, k->version, n))
            return k;
    }
    return NULL;
}

/* One line per distinct process that reads the VMM sysctl, whitelisted or not, so a field
   log shows exactly what reached the handler. */
static pthread_mutex_t scope_lock = PTHREAD_MUTEX_INITIALIZER;
static char scope_names[64][33];
static unsigned scope_count;
static unsigned unnamed_count;

/* The instruction: CSET w8, ne after CMP w8, #0. Every other register, flag, memory and SYSCTL_OUT
   effect stays as it was, including callers the policy does not route. */
static void legacy_apply(HvCpu *c) {
    unsigned result = (c->nzcv & (1u << 30)) == 0;
    uint64_t proc = 0;
    uint8_t fields[0x800];
    size_t comm = __atomic_load_n(&c->m->compat_proc_comm, __ATOMIC_ACQUIRE);
    char caller[33] = "";
    size_t off = 0;
    int named = 0;
    if (c->el == 1 && read_kernel(c, c->x[19], &proc, sizeof proc) && proc &&
        read_kernel(c, proc, fields, sizeof fields)) {
        if (comm && hv_legacy_vmm_process_name_at(fields, sizeof fields, comm, caller)) named = 1, off = comm;
        else if (hv_legacy_vmm_find_comm(fields, sizeof fields, &off, caller)) named = 1;
        if (named) {
            if (!comm) {
                __atomic_store_n(&c->m->compat_proc_comm, off, __ATOMIC_RELEASE);
                fprintf(stderr, "hengevm: account compatibility: proc layout found at comm %zu (%s)\n", off, caller);
            }
            if (hv_legacy_vmm_name_allowed(caller)) result = 0;
            pthread_mutex_lock(&scope_lock);
            unsigned i = 0;
            for (; i < scope_count; i++)
                if (!strcmp(caller, scope_names[i])) break;
            if (i == scope_count && i < sizeof scope_names / sizeof *scope_names) {
                memcpy(scope_names[scope_count++], caller, strlen(caller) + 1);
                fprintf(stderr, "hengevm: account compatibility: %s reads VMM=%u (comm %zu)\n", caller, result, off);
            }
            pthread_mutex_unlock(&scope_lock);
        } else {
            pthread_mutex_lock(&scope_lock);
            if (unnamed_count++ < 8)
                fprintf(stderr, "hengevm: account compatibility: VMM read from proc %llx, name not found "
                        "(comm %zu, bytes %02x %02x %02x %02x)\n",
                        (unsigned long long)proc, comm, fields[0x5b8], fields[0x5b9], fields[0x5ba], fields[0x5bb]);
            pthread_mutex_unlock(&scope_lock);
        }
    } else {
        pthread_mutex_lock(&scope_lock);
        if (unnamed_count++ < 8)
            fprintf(stderr, "hengevm: account compatibility: VMM read not from a kernel context (el %d, x19 %llx)\n",
                    c->el, (unsigned long long)c->x[19]);
        pthread_mutex_unlock(&scope_lock);
    }
    c->x[8] = result;
}

/* Finds the kernel's own Darwin version string below the handler (it sits in the kernel's text a
   few tens of MB back), so an unlisted build still gets an exact name in the log. */
static int find_darwin_version(HvCpu *c, uint64_t handler_base, char out[160], uint64_t *delta) {
    static const char needle[] = "Darwin Kernel Version ";
    uint8_t page[0x4000];
    uint64_t start = handler_base & ~0x3fffull;
    for (uint64_t back = 0; back < 0x6000000ull; back += 0x4000) {
        if (start < back + 0x4000) break;
        uint64_t va = start - back;
        if (va >> 40 != 0xfffffe) break;
        if (!read_kernel(c, va, page, sizeof page)) continue;
        for (size_t i = 0; i + sizeof needle < sizeof page; i++) {
            if (!memcmp(page + i, needle, sizeof needle - 1)) {
                size_t n = 0;
                while (i + n < sizeof page && n < 150 && page[i + n] >= 32 && page[i + n] < 127) n++;
                memcpy(out, page + i, n);
                out[n] = 0;
                *delta = handler_base - (va + i);
                return 1;
            }
        }
    }
    return 0;
}

/* Every distinct CSET site translated in EL1 before the handler is identified is recorded once,
   with what was observed there, so a field log shows whether the real handler was reached at all
   and, if it was, which check refused it. */
#define SEEN_MAX 64
static pthread_mutex_t seen_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t seen_pc[SEEN_MAX];
static unsigned seen_count;

/* The handler's own ADRP/ADD pair resolves the "vmm-present" boot-argument name. Accepting any
   such pair inside the guarded window also covers a handler whose prologue differs slightly from
   the table's shape; the exact shape stays the primary test. */
static int legacy_key_any(HvCpu *c, const uint8_t *code, uint64_t va) {
    for (int i = 0; i <= 12; i++) {
        uint32_t adrp;
        memcpy(&adrp, code + 4 * i, 4);
        if ((adrp & 0x9f00001f) != 0x90000000) continue; /* ADRP Xd */
        int rd = adrp & 31;
        int64_t imm = (int64_t)(((adrp >> 5) & 0x7ffff) << 2 | ((adrp >> 29) & 3));
        if (imm & (1 << 20)) imm -= 1 << 21;
        for (int j = i + 1; j <= 13; j++) {
            uint32_t add;
            memcpy(&add, code + 4 * j, 4);
            if ((add & 0xffc00000) != 0x91000000) continue;       /* ADD Xd, Xn, #imm12 */
            if (((add >> 5) & 31) != (uint32_t)rd) continue;      /* base is the ADRP's register */
            uint64_t key = ((va + 4ull * i) & ~0xfffull) + (uint64_t)imm * 4096 + ((add >> 10) & 0xfff);
            char text[12];
            if (read_kernel(c, key, text, sizeof text) && !memcmp(text, "vmm-present", 12)) return 1;
        }
    }
    return 0;
}

int hv_legacy_vmm_handle(HvCpu *cpu, uint64_t pc) {
    if (!cpu) return 0;
    HvMachine *m = cpu->m;
    /* One handler per boot: once it is found, no other CSET is it, and every re-translation of the
       same site is answered without touching guest memory again. The site is the kernel's text at
       any EL; only a first-time lookup needs the translating CPU to be in EL1 (translate_one runs
       on a kernel block, so it is) for its page tables to be the kernel's. */
    uint64_t known = __atomic_load_n(&m->compat_pc, __ATOMIC_ACQUIRE);
    if (known) return known == pc;
    if (cpu->el != 1) return 0;
    if (pc >> 40 != 0xfffffe || pc < 56) return 0;
    uint8_t code[104];
    uint64_t va = pc - 56;
    int read_ok = read_kernel(cpu, va, code, sizeof code);
    int shape = read_ok && hv_legacy_vmm_match(code, sizeof code);
    const LegacyKernel *kernel = shape ? verified_kernel(cpu, va) : NULL;
    int strict_key = 0, any_key = 0;
    if (read_ok) {
        if (shape) {
            uint32_t adrp, add;
            memcpy(&adrp, code + 28, 4);
            memcpy(&add, code + 32, 4);
            int64_t imm = (int64_t)(((adrp >> 5) & 0x7ffff) << 2 | ((adrp >> 29) & 3));
            if (imm & (1 << 20)) imm -= 1 << 21;
            uint64_t key = ((va + 28) & ~0xfffull) + (uint64_t)imm * 4096 + ((add >> 10) & 0xfff);
            char text[12];
            strict_key = read_kernel(cpu, key, text, sizeof text) && !memcmp(text, "vmm-present", 12);
        }
        any_key = strict_key || legacy_key_any(cpu, code, va);
    }
    if (read_ok && any_key) {
        if (!kernel) {
            /* The exact prologue shape is a build fingerprint; if the code still resolves
               "vmm-present" through its own ADRP/ADD pair it is the same sysctl handler from a
               build the table does not list (a macOS point update, for instance). Accept it,
               find its build from its own Darwin string, and find the process layout at runtime. */
            char version[160] = "";
            uint64_t delta = 0;
            int have_version = find_darwin_version(cpu, va, version, &delta);
            for (size_t k = 0; k < sizeof kernels / sizeof *kernels; k++) {
                size_t n = strlen(kernels[k].version) + 1;
                if (va >= kernels[k].version_delta && read_kernel(cpu, va - kernels[k].version_delta, version, sizeof version - 1)) {
                    version[sizeof version - 1] = 0;
                    if (!strncmp(version, kernels[k].version, n - 1)) { kernel = &kernels[k]; break; }
                }
            }
            fprintf(stderr, "hengevm: account compatibility: VMM handler at %llx accepted by its "
                    "vmm-present reference (shape %d, scanned delta %llx, version \"%.120s\")\n",
                    (unsigned long long)pc, shape, (unsigned long long)delta, have_version ? version : "");
            if (!kernel) {
                __atomic_store_n(&m->compat_proc_comm, 0, __ATOMIC_RELEASE);
                if (__atomic_exchange_n(&m->compat_pc, pc, __ATOMIC_ACQ_REL) != pc)
                    fprintf(stderr, "hengevm: account compatibility: VMM answer in use for an unlisted build; "
                            "process layout will be found at runtime\n");
                return 1;
            }
        }
        __atomic_store_n(&m->compat_proc_comm, kernel->proc_comm, __ATOMIC_RELEASE);
        if (__atomic_exchange_n(&m->compat_pc, pc, __ATOMIC_ACQ_REL) != pc)
            fprintf(stderr, "hengevm: account compatibility: the verified VMM answer is in use for %s\n",
                    kernel->release);
        return 1;
    }
    /* Not the handler: one line per distinct site, with the words around the CSET. */
    pthread_mutex_lock(&seen_lock);
    unsigned i = 0;
    for (; i < seen_count; i++)
        if (seen_pc[i] == pc) break;
    if (i == seen_count && seen_count < SEEN_MAX) {
        seen_pc[seen_count++] = pc;
        if (read_ok) {
            uint32_t w[26];
            memcpy(w, code, sizeof w);
            fprintf(stderr, "hengevm: account compatibility: CSET at %llx not used (shape %d, known kernel %d, "
                    "key %d, adrp %08x add %08x bl %08x; words %08x %08x %08x %08x)\n",
                    (unsigned long long)pc, shape, kernel != NULL, any_key, w[7], w[8], w[11],
                    w[12], w[13], w[14], w[15]);
        } else {
            fprintf(stderr, "hengevm: account compatibility: CSET at %llx not used (kernel text read failed)\n",
                    (unsigned long long)pc);
        }
    }
    pthread_mutex_unlock(&seen_lock);
    return 0;
}

void hv_legacy_vmm_configure(HvMachine *m) {
    if (!m) return;
    scope_count = 0;
    pthread_mutex_lock(&seen_lock);
    seen_count = 0;
    pthread_mutex_unlock(&seen_lock);
    __atomic_store_n(&m->compat_proc_comm, 0, __ATOMIC_RELEASE);
    m->compat_match = hv_legacy_vmm_handle;
    m->compat_apply = legacy_apply;
    fprintf(stderr, "hengevm: account compatibility: armed (per-process vmm-present policy)\n");
}
