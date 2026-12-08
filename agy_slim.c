#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <malloc.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_debug = 0;

#define LOGF(fmt, ...)                                                       \
    do {                                                                     \
        if (g_debug) fprintf(stderr, "[agy_slim] " fmt "\n", ##__VA_ARGS__); \
    } while (0)

static long env_long(const char *name, long defval) {
    const char *v = getenv(name);
    if (!v || !v[0]) return defval;
    char *end = NULL;
    long n = strtol(v, &end, 10);
    if (end == v) return defval;
    return n;
}

/* Remove libagy_slim.so from LD_PRELOAD so child processes are untouched */
static void strip_self_from_ld_preload(void) {
    if (env_long("AGY_SLIM_KEEP_PRELOAD", 0) != 0) return;
    const char *lp = getenv("LD_PRELOAD");
    if (!lp || !lp[0]) return;

    size_t len = strlen(lp);
    char *buf = (char *)malloc(len + 1);
    if (!buf) return;
    buf[0] = '\0';

    char *copy = strdup(lp);
    if (!copy) {
        free(buf);
        return;
    }

    int first = 1;
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, " :", &saveptr); tok;
         tok = strtok_r(NULL, " :", &saveptr)) {
        if (strstr(tok, "libagy_slim.so") != NULL) continue;
        if (!first) strcat(buf, ":");
        strcat(buf, tok);
        first = 0;
    }

    if (buf[0] == '\0') {
        unsetenv("LD_PRELOAD");
    } else {
        setenv("LD_PRELOAD", buf, 1);
    }
    free(copy);
    free(buf);
}

static int is_target_exe(void) {
    if (env_long("AGY_SLIM_FORCE", 0) != 0) return 1;
    char exe[4096];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n <= 0) return 0;
    exe[n] = '\0';
    const char *slash = strrchr(exe, '/');
    const char *base = slash ? slash + 1 : exe;
    return (strcmp(base, "agy") == 0 || strncmp(base, "agy-", 4) == 0);
}

static int is_acp_mode(void) {
    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd < 0) return 0;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    ssize_t i = 0;
    while (i < n && buf[i] != '\0') i++;
    i++;
    while (i < n) {
        const char *arg = buf + i;
        if (strcmp(arg, "acp") == 0) return 1;
        while (i < n && buf[i] != '\0') i++;
        i++;
    }
    return 0;
}

/* ---- Load bias discovery (works for both PIE ET_DYN and fixed-base ET_EXEC) ---- */
static uintptr_t g_load_bias = 0;
static int g_load_bias_found = 0;

static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    if (info->dlpi_name && info->dlpi_name[0] == '\0') {
        g_load_bias = (uintptr_t)info->dlpi_addr;
        g_load_bias_found = 1;
        return 1;
    }
    return 0;
}

/* ---- Read ELF64 sections & BuildID from /proc/self/exe ---- */
struct elf_secs {
    uintptr_t text_vaddr;
    size_t text_size;
    uintptr_t rodata_vaddr;
    off_t rodata_off;
    size_t rodata_size;
    uintptr_t lrodata_vaddr;
    off_t lrodata_off;
    size_t lrodata_size;
    uintptr_t gopclntab_vaddr;
    off_t gopclntab_off;
    size_t gopclntab_size;
    uintptr_t gomodule_vaddr;
    size_t gomodule_size;
    char build_id[80];
};

static void read_build_id(int fd, off_t off, size_t sz, char *out, size_t out_sz) {
    out[0] = '\0';
    if (sz < 16 || sz > 256) return;
    uint8_t buf[256];
    if (pread(fd, buf, sz, off) != (ssize_t)sz) return;
    uint32_t namesz = 0, descsz = 0, type = 0;
    memcpy(&namesz, buf + 0, 4);
    memcpy(&descsz, buf + 4, 4);
    memcpy(&type, buf + 8, 4);
    size_t desc_off = 12 + ((namesz + 3u) & ~3u);
    if (type != 3 || descsz == 0 || descsz > 32 || desc_off + descsz > sz) return;
    if ((size_t)descsz * 2 + 1 > out_sz) return;
    static const char hex[] = "0123456789abcdef";
    for (uint32_t i = 0; i < descsz; i++) {
        uint8_t b = buf[desc_off + i];
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0xf];
    }
    out[descsz * 2] = '\0';
}

static int read_elf_sections(int fd, struct elf_secs *out) {
    memset(out, 0, sizeof(*out));

    Elf64_Ehdr eh;
    if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh)) return -1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_shoff == 0 || eh.e_shnum == 0 || eh.e_shstrndx >= eh.e_shnum) {
        return -1;
    }

    size_t sh_bytes = (size_t)eh.e_shnum * sizeof(Elf64_Shdr);
    Elf64_Shdr *shdrs = (Elf64_Shdr *)malloc(sh_bytes);
    if (!shdrs) return -1;
    if (pread(fd, shdrs, sh_bytes, (off_t)eh.e_shoff) != (ssize_t)sh_bytes) {
        free(shdrs);
        return -1;
    }

    Elf64_Shdr *strsh = &shdrs[eh.e_shstrndx];
    char *shstr = (char *)malloc(strsh->sh_size + 1);
    if (!shstr) {
        free(shdrs);
        return -1;
    }
    if (pread(fd, shstr, strsh->sh_size, (off_t)strsh->sh_offset) != (ssize_t)strsh->sh_size) {
        free(shstr);
        free(shdrs);
        return -1;
    }
    shstr[strsh->sh_size] = '\0';

    for (uint16_t i = 0; i < eh.e_shnum; i++) {
        if (shdrs[i].sh_name >= strsh->sh_size) continue;
        const char *name = shstr + shdrs[i].sh_name;
        if (strcmp(name, ".text") == 0) {
            out->text_vaddr = shdrs[i].sh_addr;
            out->text_size = shdrs[i].sh_size;
        } else if (strcmp(name, ".rodata") == 0) {
            out->rodata_vaddr = shdrs[i].sh_addr;
            out->rodata_off = (off_t)shdrs[i].sh_offset;
            out->rodata_size = shdrs[i].sh_size;
        } else if (strcmp(name, ".lrodata") == 0) {
            out->lrodata_vaddr = shdrs[i].sh_addr;
            out->lrodata_off = (off_t)shdrs[i].sh_offset;
            out->lrodata_size = shdrs[i].sh_size;
        } else if (strcmp(name, ".gopclntab") == 0) {
            out->gopclntab_vaddr = shdrs[i].sh_addr;
            out->gopclntab_off = (off_t)shdrs[i].sh_offset;
            out->gopclntab_size = shdrs[i].sh_size;
        } else if (strcmp(name, ".go.module") == 0) {
            out->gomodule_vaddr = shdrs[i].sh_addr;
            out->gomodule_size = shdrs[i].sh_size;
        } else if (strcmp(name, ".note.gnu.build-id") == 0) {
            read_build_id(fd, (off_t)shdrs[i].sh_offset, shdrs[i].sh_size,
                          out->build_id, sizeof(out->build_id));
        }
    }

    free(shstr);
    free(shdrs);
    return 0;
}

/* ---- Safe memory patching helpers ---- */
static int patch_code(uintptr_t addr, const uint8_t *bytes, size_t len) {
    long pgsz = sysconf(_SC_PAGESIZE);
    if (pgsz <= 0) pgsz = 4096;
    uintptr_t start = addr & ~((uintptr_t)pgsz - 1);
    uintptr_t end = (addr + len + (uintptr_t)pgsz - 1) & ~((uintptr_t)pgsz - 1);
    size_t span = (size_t)(end - start);

    if (mprotect((void *)start, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGF("mprotect RWX failed at 0x%lx: %s", (unsigned long)addr, strerror(errno));
        return -1;
    }
    memcpy((void *)addr, bytes, len);
    __builtin___clear_cache((char *)addr, (char *)(addr + len));
    mprotect((void *)start, span, PROT_READ | PROT_EXEC);
    return 0;
}

static int patch_rodata(uintptr_t addr, const char *expected, const char *replacement, size_t len) {
    if (memcmp((const void *)addr, expected, len) != 0) {
        LOGF("rodata mismatch at 0x%lx", (unsigned long)addr);
        return -1;
    }
    long pgsz = sysconf(_SC_PAGESIZE);
    if (pgsz <= 0) pgsz = 4096;
    uintptr_t start = addr & ~((uintptr_t)pgsz - 1);
    uintptr_t end = (addr + len + (uintptr_t)pgsz - 1) & ~((uintptr_t)pgsz - 1);
    size_t span = (size_t)(end - start);

    if (mprotect((void *)start, span, PROT_READ | PROT_WRITE) != 0) {
        LOGF("mprotect RW failed at 0x%lx: %s", (unsigned long)addr, strerror(errno));
        return -1;
    }
    memcpy((void *)addr, replacement, len);
    mprotect((void *)start, span, PROT_READ);
    return 0;
}

static int looks_like_go_prologue(const uint8_t *p) {
    if (p[0] == 0x49 && p[1] == 0x3b && p[2] == 0x66 && p[3] == 0x10) return 1;
    if (p[0] == 0x4c && p[1] == 0x8d && (p[2] == 0x64 || p[2] == 0xa4) && p[3] == 0x24) return 1;
    if (p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xe5) return 1;
    return 0;
}

/* Patch (*SqliteStore).StepCacheTTL / GenMetadataCacheTTL fallback (<= 0 -> ttl_ns) */
static int patch_sqlite_ttl_getter(const char *label, uintptr_t addr, size_t sz, int64_t ttl_ns) {
    if (sz < 0x16) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    static const uint8_t mid[9] = {0x48, 0x85, 0xc0, 0x7e, 0x01, 0xc3, 0x31, 0xc0, 0xc3};
    if (p[0] != 0x48 || p[1] != 0x8b || p[2] != 0x40 || memcmp(p + 4, mid, sizeof(mid)) != 0) {
        LOGF("%s signature mismatch at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    for (int i = 13; i < 21; i++) {
        if (p[i] != 0xcc) {
            LOGF("%s missing int3 padding at +%d", label, i);
            return -1;
        }
    }
    uint8_t code[11];
    code[0] = 0x48;
    code[1] = 0xb8;
    memcpy(code + 2, &ttl_ns, 8);
    code[10] = 0xc3;
    if (patch_code(addr + 10, code, sizeof(code)) == 0) {
        LOGF("patched %s @ 0x%lx -> default %lds", label, (unsigned long)addr, (long)(ttl_ns / 1000000000LL));
        return 0;
    }
    return -1;
}

/* Patch (*SqliteStore).StepCacheTTL-fm / GenMetadataCacheTTL-fm closure wrapper */
static int patch_sqlite_ttl_fm(const char *label, uintptr_t addr, size_t sz, int64_t ttl_ns) {
    if (sz < 0x1a) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    static const uint8_t head[4] = {0x48, 0x8b, 0x4a, 0x08};
    static const uint8_t tail[13] = {0x48, 0x85, 0xc9, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x0f, 0x4f, 0xc1, 0xc3};
    if (memcmp(p, head, 4) != 0 || p[4] != 0x48 || p[5] != 0x8b || p[6] != 0x49 ||
        memcmp(p + 8, tail, sizeof(tail)) != 0) {
        LOGF("%s signature mismatch at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    for (int i = 21; i < 26; i++) {
        if (p[i] != 0xcc) {
            LOGF("%s missing int3 padding at +%d", label, i);
            return -1;
        }
    }
    uint8_t code[15];
    code[0] = 0x48;
    code[1] = 0xb8;
    memcpy(code + 2, &ttl_ns, 8);
    code[10] = 0x48;
    code[11] = 0x0f;
    code[12] = 0x4f;
    code[13] = 0xc1;
    code[14] = 0xc3;
    if (patch_code(addr + 11, code, sizeof(code)) == 0) {
        LOGF("patched %s @ 0x%lx -> default %lds", label, (unsigned long)addr, (long)(ttl_ns / 1000000000LL));
        return 0;
    }
    return -1;
}

static int patch_feature_ttl_getter(const char *label, uintptr_t addr, size_t sz, int64_t ttl_ns) {
    if (sz < 0x30) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    if (!looks_like_go_prologue(p)) {
        LOGF("%s prologue mismatch at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    int has_sec_mul = 0;
    for (size_t i = 0; i + 7 <= sz; i++) {
        if (p[i] == 0x48 && p[i + 1] == 0x69 && p[i + 2] == 0xc0 &&
            p[i + 3] == 0x00 && p[i + 4] == 0xca && p[i + 5] == 0x9a && p[i + 6] == 0x3b) {
            has_sec_mul = 1;
            break;
        }
    }
    if (!has_sec_mul) {
        LOGF("%s missing 1e9 ns multiplier at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    uint8_t code[11];
    code[0] = 0x48;
    code[1] = 0xb8;
    memcpy(code + 2, &ttl_ns, 8);
    code[10] = 0xc3;
    if (patch_code(addr, code, sizeof(code)) == 0) {
        LOGF("patched %s @ 0x%lx -> %lds", label, (unsigned long)addr, (long)(ttl_ns / 1000000000LL));
        return 0;
    }
    return -1;
}

static int patch_void_ret(const char *label, uintptr_t addr, size_t sz) {
    if (sz < 8 || !looks_like_go_prologue((const uint8_t *)addr)) {
        LOGF("%s prologue mismatch at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    uint8_t ret = 0xc3;
    if (patch_code(addr, &ret, 1) == 0) {
        LOGF("patched %s @ 0x%lx -> ret", label, (unsigned long)addr);
        return 0;
    }
    return -1;
}

/* Patch small atomic-bool getter (mov disp32(%rax), %ecx; test %ecx,%ecx; setne %al; ret) -> false */
static int patch_shadow_bool_false(const char *label, uintptr_t addr, size_t sz) {
    if (sz < 12) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    /* 8b 88 <disp32> 85 c9 0f 95 c0 c3 */
    if (p[0] != 0x8b || p[1] != 0x88 || p[6] != 0x85 || p[7] != 0xc9 ||
        p[8] != 0x0f || p[9] != 0x95 || p[10] != 0xc0 || p[11] != 0xc3) {
        LOGF("%s signature mismatch at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    static const uint8_t code[3] = {0x31, 0xc0, 0xc3}; /* xor %eax,%eax; ret */
    if (patch_code(addr, code, sizeof(code)) == 0) {
        LOGF("patched %s @ 0x%lx -> false", label, (unsigned long)addr);
        return 0;
    }
    return -1;
}

static int patch_nil_error(const char *label, uintptr_t addr, size_t sz) {
    if (sz < 8 || !looks_like_go_prologue((const uint8_t *)addr)) {
        LOGF("%s prologue mismatch at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    /* Go ABI reg: error interface return is (RAX=0, RBX=0) */
    static const uint8_t code[5] = {0x31, 0xc0, 0x31, 0xdb, 0xc3};
    if (patch_code(addr, code, sizeof(code)) == 0) {
        LOGF("patched %s @ 0x%lx -> nil error", label, (unsigned long)addr);
        return 0;
    }
    return -1;
}

static int patch_enry_get_language(uintptr_t addr, size_t sz) {
    if (sz < 8 || !looks_like_go_prologue((const uint8_t *)addr)) return -1;
    static const uint8_t code[5] = {0x31, 0xc0, 0x31, 0xdb, 0xc3};
    if (patch_code(addr, code, sizeof(code)) == 0) {
        LOGF("patched enry.GetLanguage @ 0x%lx -> empty string", (unsigned long)addr);
        return 0;
    }
    return -1;
}

static int patch_enry_get_languages(uintptr_t addr, size_t sz) {
    if (sz < 8 || !looks_like_go_prologue((const uint8_t *)addr)) return -1;
    static const uint8_t code[7] = {0x31, 0xc0, 0x31, 0xdb, 0x31, 0xc9, 0xc3};
    if (patch_code(addr, code, sizeof(code)) == 0) {
        LOGF("patched enry.GetLanguages @ 0x%lx -> nil slice", (unsigned long)addr);
        return 0;
    }
    return -1;
}

static int patch_text_drip_ticker(uintptr_t addr, size_t sz, long ms) {
    if (sz < 0x70 || ms <= 0 || ms > 100) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    /* Find mov $0xf42400, %eax (16 ms) => b8 00 24 f4 00 */
    static const uint8_t pat[5] = {0xb8, 0x00, 0x24, 0xf4, 0x00};
    for (size_t i = 0; i + sizeof(pat) <= sz; i++) {
        if (memcmp(p + i, pat, sizeof(pat)) == 0) {
            uint32_t ns = (uint32_t)(ms * 1000000L);
            uint8_t rep[5];
            rep[0] = 0xb8;
            memcpy(rep + 1, &ns, 4);
            if (patch_code(addr + i, rep, sizeof(rep)) == 0) {
                LOGF("patched textDrip.start ticker @ 0x%lx -> %ldms", (unsigned long)(addr + i), ms);
                return 0;
            }
            return -1;
        }
    }
    LOGF("textDrip.start 16ms immediate not found");
    return -1;
}

static int patch_evict_interval_30s(const char *label, uintptr_t addr, size_t sz, int64_t interval_ns) {
    if (sz < 0x40 || interval_ns <= 0 || interval_ns >= 30000000000LL) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    /* Find movabs $0x6fc23ac00 (30s), %rax (48 b8) or %rbx (48 bb) */
    static const uint8_t imm30s[8] = {0x00, 0xac, 0x23, 0xfc, 0x06, 0x00, 0x00, 0x00};
    for (size_t i = 0; i + 10 <= sz; i++) {
        if (p[i] == 0x48 && (p[i + 1] == 0xb8 || p[i + 1] == 0xbb) &&
            memcmp(p + i + 2, imm30s, 8) == 0) {
            uint8_t rep[8];
            memcpy(rep, &interval_ns, 8);
            if (patch_code(addr + i + 2, rep, 8) == 0) {
                LOGF("patched %s 30s timer @ 0x%lx -> %lds", label, (unsigned long)(addr + i), (long)(interval_ns / 1000000000LL));
                return 0;
            }
            return -1;
        }
    }
    LOGF("%s 30s immediate not found", label);
    return -1;
}

static int disable_mem_profile_rate(uintptr_t profilealloc_addr, size_t sz) {
    if (sz < 0x40 || sz > 0x400) return -1;
    const uint8_t *p = (const uint8_t *)profilealloc_addr;
    static const uint8_t maxint_rsi[10] = {0x48, 0xbe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
    ssize_t hit = -1;
    for (size_t i = 0; i + sizeof(maxint_rsi) <= sz; i++) {
        if (memcmp(p + i, maxint_rsi, sizeof(maxint_rsi)) == 0) {
            hit = (ssize_t)i;
            break;
        }
    }
    if (hit < 10) {
        LOGF("runtime.profilealloc pattern not found");
        return -1;
    }
    for (ssize_t j = hit - 7; j >= 0 && j >= hit - 28; j--) {
        if (p[j] == 0x48 && p[j + 1] == 0x8b && p[j + 2] == 0x35) {
            int32_t disp = 0;
            memcpy(&disp, p + j + 3, 4);
            uintptr_t rate_addr = (profilealloc_addr + (uintptr_t)j + 7) + (intptr_t)disp;
            int64_t cur = *(volatile int64_t *)rate_addr;
            if (cur == 524288) {
                *(volatile int64_t *)rate_addr = 0;
                LOGF("zeroed runtime.MemProfileRate @ 0x%lx (was %ld)", (unsigned long)rate_addr, (long)cur);
                return 0;
            }
        }
    }
    return -1;
}

/* ---- GC tuning patches (anti-thrashing + bounded memory + faster idle reclaim) ---- */
static int patch_forcegc_period(uintptr_t addr, size_t sz, int64_t period_ns) {
    if (sz < 0x80 || sz > 0x400 || period_ns <= 0) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    /* Match: sub %rcx, %rbx (48 29 cb); cmp %rbx, disp32(%rip) (48 39 1d disp32); setl %al (0f 9c c0) */
    for (size_t i = 0; i + 13 <= sz; i++) {
        if (p[i] == 0x48 && p[i + 1] == 0x29 && p[i + 2] == 0xcb &&
            p[i + 3] == 0x48 && p[i + 4] == 0x39 && p[i + 5] == 0x1d &&
            p[i + 10] == 0x0f && p[i + 11] == 0x9c && p[i + 12] == 0xc0) {
            int32_t disp = 0;
            memcpy(&disp, p + i + 6, 4);
            uintptr_t var_addr = (addr + i + 10) + (intptr_t)disp;
            int64_t cur = *(volatile int64_t *)var_addr;
            if (cur == 120000000000LL) {
                *(volatile int64_t *)var_addr = period_ns;
                LOGF("patched runtime.forcegcperiod @ 0x%lx: %lds -> %lds",
                     (unsigned long)var_addr, (long)(cur / 1000000000LL),
                     (long)(period_ns / 1000000000LL));
                return 0;
            }
            LOGF("runtime.forcegcperiod unexpected value %ld at 0x%lx", (long)cur, (unsigned long)var_addr);
            return -1;
        }
    }
    LOGF("runtime.gcTrigger.test forcegcperiod pattern not found");
    return -1;
}

static int patch_default_gomemlimit(uintptr_t addr, size_t sz, int64_t limit_bytes) {
    if (sz < 0x50 || sz > 0x400 || limit_bytes < (64LL << 20)) return -1;
    /* Respect explicit GOMEMLIMIT env var (including GOMEMLIMIT=off) */
    const char *env = getenv("GOMEMLIMIT");
    if (env && env[0]) {
        LOGF("skipping default GOMEMLIMIT patch (user set GOMEMLIMIT=%s)", env);
        return 0;
    }
    const uint8_t *p = (const uint8_t *)addr;
    /* Match: movabs $0x7fffffffffffffff, %rax; leave; ret */
    static const uint8_t pat[12] = {
        0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0xc9, 0xc3
    };
    for (size_t i = 0; i + sizeof(pat) <= sz; i++) {
        if (memcmp(p + i, pat, sizeof(pat)) == 0) {
            uint8_t rep[8];
            memcpy(rep, &limit_bytes, 8);
            if (patch_code(addr + i + 2, rep, sizeof(rep)) == 0) {
                LOGF("patched runtime.readGOMEMLIMIT default @ 0x%lx -> %ld MiB",
                     (unsigned long)(addr + i), (long)(limit_bytes >> 20));
                return 0;
            }
            return -1;
        }
    }
    LOGF("runtime.readGOMEMLIMIT MaxInt64 pattern not found");
    return -1;
}

/* ---- Network / gzip / ephemeral hint patches ---- */
static int patch_gzip_best_speed(uintptr_t addr, size_t sz) {
    if (sz < 0x30 || sz > 0x100) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    /* Match: mov $-1, %rcx (48 c7 c1 ff ff ff ff) followed by call (e8) */
    static const uint8_t pat[8] = {0x48, 0xc7, 0xc1, 0xff, 0xff, 0xff, 0xff, 0xe8};
    for (size_t i = 0; i + sizeof(pat) <= sz; i++) {
        if (memcmp(p + i, pat, sizeof(pat)) == 0) {
            static const uint8_t rep[4] = {0x01, 0x00, 0x00, 0x00}; /* gzip.BestSpeed = 1 */
            if (patch_code(addr + i + 3, rep, sizeof(rep)) == 0) {
                LOGF("patched gziphttp.init.func1 level @ 0x%lx -> BestSpeed (1)", (unsigned long)(addr + i));
                return 0;
            }
            return -1;
        }
    }
    LOGF("gziphttp.init.func1 DefaultCompression immediate not found");
    return -1;
}

static int patch_gzip_min_bytes_default(uintptr_t addr, size_t sz, int32_t min_bytes) {
    if (sz < 0x100 || sz > 0x400 || min_bytes <= 0) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    /* Match fallback return: mov disp32(%rdx), %rax (48 8b 82 disp32); leave (c9); [nop (90)]; ret (c3) */
    for (size_t i = 0; i + 10 <= sz; i++) {
        if (p[i] == 0x48 && p[i + 1] == 0x8b && p[i + 2] == 0x82 && p[i + 7] == 0xc9 &&
            (p[i + 8] == 0xc3 || (p[i + 8] == 0x90 && p[i + 9] == 0xc3))) {
            uint8_t rep[7];
            rep[0] = 0x48; rep[1] = 0xc7; rep[2] = 0xc0; /* mov $imm32, %rax */
            memcpy(rep + 3, &min_bytes, 4);
            if (patch_code(addr + i, rep, sizeof(rep)) == 0) {
                LOGF("patched GzipRequestMinBytes default @ 0x%lx -> %d bytes",
                     (unsigned long)(addr + i), (int)min_bytes);
                return 0;
            }
            return -1;
        }
    }
    LOGF("GzipRequestMinBytes fallback return pattern not found");
    return -1;
}

static int patch_bool_true_to_false(const char *label, uintptr_t addr, size_t sz) {
    if (sz < 6) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    /* Match: mov $1, %eax; ret (b8 01 00 00 00 c3) */
    static const uint8_t pat[6] = {0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3};
    if (memcmp(p, pat, sizeof(pat)) != 0) {
        LOGF("%s signature mismatch at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    static const uint8_t rep[3] = {0x31, 0xc0, 0xc3}; /* xor %eax,%eax; ret */
    if (patch_code(addr, rep, sizeof(rep)) == 0) {
        LOGF("patched %s @ 0x%lx -> false", label, (unsigned long)addr);
        return 0;
    }
    return -1;
}

static int patch_bool_return(const char *label, uintptr_t addr, size_t sz, int val) {
    if (sz < 16) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    /* Sanity-check standard Go function prologue */
    int ok = ((p[0] == 0x49 && p[1] == 0x3b && p[2] == 0x66 && p[3] == 0x10) ||
              (p[0] == 0x4c && p[1] == 0x8d && p[2] == 0xa4 && p[3] == 0x24) ||
              (p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xe5));
    if (!ok) {
        LOGF("%s prologue mismatch at 0x%lx", label, (unsigned long)addr);
        return -1;
    }
    if (val) {
        static const uint8_t rep[6] = {0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3}; /* mov $1,%eax; ret */
        if (patch_code(addr, rep, sizeof(rep)) == 0) {
            LOGF("patched %s @ 0x%lx -> true", label, (unsigned long)addr);
            return 0;
        }
    } else {
        static const uint8_t rep[3] = {0x31, 0xc0, 0xc3}; /* xor %eax,%eax; ret */
        if (patch_code(addr, rep, sizeof(rep)) == 0) {
            LOGF("patched %s @ 0x%lx -> false", label, (unsigned long)addr);
            return 0;
        }
    }
    return -1;
}

/* Force a FeatureProvider.GetBool(flag_name) indirect call (lea flag,%rbx; mov $len,%ecx; [nop]; call *%rdx) to return constant bool */
static int patch_feature_bool_call(const char *label, uintptr_t addr, size_t sz,
                                   const char *flag_name, int force_val) {
    size_t flen = strlen(flag_name);
    if (sz < 32 || flen == 0 || flen > 128) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    uint32_t flen32 = (uint32_t)flen;

    for (size_t i = 0; i + 16 <= sz; i++) {
        /* 48 8d 1d <disp32> (lea flag_name(%rip), %rbx); b9 <flen32> (mov $flen, %ecx) */
        if (p[i] == 0x48 && p[i + 1] == 0x8d && p[i + 2] == 0x1d && p[i + 7] == 0xb9) {
            uint32_t imm = 0;
            memcpy(&imm, p + i + 8, 4);
            if (imm != flen32) continue;
            int32_t disp = 0;
            memcpy(&disp, p + i + 3, 4);
            const char *str = (const char *)(addr + i + 7 + (intptr_t)disp);
            if (memcmp(str, flag_name, flen) != 0) continue;

            /* Find call *%rdx (ff d2) within next 0..6 bytes (allowing alignment NOPs) */
            for (size_t k = i + 12; k + 2 <= sz && k <= i + 18; k++) {
                if (p[k] == 0xff && p[k + 1] == 0xd2) {
                    uint8_t rep[2];
                    if (force_val) {
                        rep[0] = 0xb0; rep[1] = 0x01; /* mov $1, %al */
                    } else {
                        rep[0] = 0x31; rep[1] = 0xc0; /* xor %eax, %eax */
                    }
                    if (patch_code(addr + k, rep, sizeof(rep)) == 0) {
                        LOGF("patched %s (%s) @ 0x%lx -> %s",
                             label, flag_name, (unsigned long)(addr + k),
                             force_val ? "true" : "false");
                        return 0;
                    }
                    return -1;
                }
            }
        }
    }
    LOGF("%s (%s) call pattern not found", label, flag_name);
    return -1;
}

/* Force customizations.(*PromptPins).lookupOrPin to enable freeze-customization-prompt per conversation */
static int patch_freeze_customization_prompt(uintptr_t addr, size_t sz) {
    static const char k_flag[] = "freeze-customization-prompt";
    const size_t flen = sizeof(k_flag) - 1; /* 27 = 0x1b */
    if (sz < 0x160) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    size_t scan_lim = sz < 0x200 ? sz : 0x200;

    for (size_t i = 10; i + 20 <= scan_lim; i++) {
        /* 48 8d 0d <disp32> (lea flag(%rip), %rcx); bf 1b 00 00 00 (mov $0x1b, %edi); e8 (call mapaccess2_faststr) */
        if (p[i] == 0x48 && p[i + 1] == 0x8d && p[i + 2] == 0x0d &&
            p[i + 7] == 0xbf && p[i + 8] == (uint8_t)flen &&
            p[i + 9] == 0x00 && p[i + 10] == 0x00 && p[i + 11] == 0x00 &&
            p[i + 12] == 0xe8) {
            int32_t disp = 0;
            memcpy(&disp, p + i + 3, 4);
            const char *str = (const char *)(addr + i + 7 + (intptr_t)disp);
            if (memcmp(str, k_flag, flen) != 0) continue;

            /* Verify preceding 10 bytes: lea maptype(%rip), %rax (48 8d 05 ..); mov %rdx, %rbx (48 89 d3) */
            size_t src = i - 10;
            if (!(p[src] == 0x48 && p[src + 1] == 0x8d && p[src + 2] == 0x05 &&
                  p[src + 7] == 0x48 && p[src + 8] == 0x89 && p[src + 9] == 0xd3)) {
                continue;
            }

            /* Find cmpb $0x0, (%rdx); je unpinned (80 3a 00 0f 84 <disp32>) */
            for (size_t j = i + 17; j + 9 <= sz && j < i + 128; j++) {
                if (p[j] == 0x80 && p[j + 1] == 0x3a && p[j + 2] == 0x00 &&
                    p[j + 3] == 0x0f && p[j + 4] == 0x84) {
                    size_t dst = j + 9;
                    if (dst <= src + 2 || dst - (src + 2) > 125) return -1;
                    uint8_t rep[2] = {0xeb, (uint8_t)(dst - (src + 2))};
                    if (patch_code(addr + src, rep, sizeof(rep)) == 0) {
                        LOGF("patched PromptPins.lookupOrPin @ 0x%lx -> freeze customizations ON (jmp +0x%lx)",
                             (unsigned long)(addr + src), (unsigned long)(dst - src));
                        return 0;
                    }
                    return -1;
                }
            }
        }
    }
    LOGF("PromptPins.lookupOrPin freeze-customization-prompt pattern not found");
    return -1;
}

/* Tune media.DefaultCompressConfig (4 int64 fields in .noptrdata) via media.CompressConfigFromProto */
static int patch_media_compress_config(uintptr_t addr, size_t sz,
                                       int64_t max_bytes, int64_t max_side,
                                       int64_t jpeg_qual, int64_t min_bytes) {
    if (sz < 0x30) return -1;
    const uint8_t *p = (const uint8_t *)addr;
    size_t lim = sz < 0x50 ? sz : 0x50;

    /* Match 4 contiguous RIP-relative loads:
     * 48 8b 15 <d0> (%rdx = MaxBytes)
     * 48 8b 1d <d1> (%rbx = MaxDimension)
     * 48 8b 0d <d2> (%rcx = JpegQuality)
     * 48 8b 3d <d3> (%rdi = MinBytesThreshold)
     */
    for (size_t i = 0; i + 28 <= lim; i++) {
        if (p[i] == 0x48 && p[i + 1] == 0x8b && p[i + 2] == 0x15 &&
            p[i + 7] == 0x48 && p[i + 8] == 0x8b && p[i + 9] == 0x1d &&
            p[i + 14] == 0x48 && p[i + 15] == 0x8b && p[i + 16] == 0x0d &&
            p[i + 21] == 0x48 && p[i + 22] == 0x8b && p[i + 23] == 0x3d) {
            int32_t d0 = 0, d1 = 0, d2 = 0, d3 = 0;
            memcpy(&d0, p + i + 3, 4);
            memcpy(&d1, p + i + 10, 4);
            memcpy(&d2, p + i + 17, 4);
            memcpy(&d3, p + i + 24, 4);
            uintptr_t a0 = addr + i + 7 + (intptr_t)d0;
            uintptr_t a1 = addr + i + 14 + (intptr_t)d1;
            uintptr_t a2 = addr + i + 21 + (intptr_t)d2;
            uintptr_t a3 = addr + i + 28 + (intptr_t)d3;
            if (a1 != a0 + 8 || a2 != a0 + 16 || a3 != a0 + 24) continue;

            volatile int64_t *cfg = (volatile int64_t *)a0;
            if (cfg[0] == 5242880LL && cfg[1] == 2000LL &&
                cfg[2] == 85LL && cfg[3] == 131072LL) {
                if (max_bytes < 65536LL) max_bytes = 65536LL;
                if (max_side < 256LL) max_side = 256LL;
                if (jpeg_qual < 10LL) jpeg_qual = 10LL;
                if (jpeg_qual > 100LL) jpeg_qual = 100LL;
                if (min_bytes < 4096LL) min_bytes = 4096LL;
                cfg[0] = max_bytes;
                cfg[1] = max_side;
                cfg[2] = jpeg_qual;
                cfg[3] = min_bytes;
                LOGF("patched media.DefaultCompressConfig @ 0x%lx -> maxBytes=%lld maxSide=%lld quality=%lld minBytes=%lld",
                     (unsigned long)a0, (long long)max_bytes, (long long)max_side,
                     (long long)jpeg_qual, (long long)min_bytes);
                return 0;
            }
            LOGF("media.DefaultCompressConfig unexpected defaults @ 0x%lx (%lld, %lld, %lld, %lld)",
                 (unsigned long)a0, (long long)cfg[0], (long long)cfg[1],
                 (long long)cfg[2], (long long)cfg[3]);
            return -1;
        }
    }
    LOGF("media.CompressConfigFromProto load pattern not found");
    return -1;
}

/* Skip redundant 50-model cloneModelInfos + in-place mime scan in globalCatalog.GetModelInfos */
static int patch_fast_model_catalog(uintptr_t addr, size_t sz, uintptr_t clone_addr) {
    if (sz < 0x100 || !clone_addr) return -1;
    const uint8_t *p = (const uint8_t *)addr;

    /* Find epilogue: xor %edi,%edi; xor %esi,%esi; leave; ret (31 ff 31 f6 c9 c3) near end */
    size_t epi_off = 0;
    for (size_t i = sz > 0x40 ? sz - 0x40 : 0; i + 6 <= sz; i++) {
        if (p[i] == 0x31 && p[i + 1] == 0xff && p[i + 2] == 0x31 &&
            p[i + 3] == 0xf6 && p[i + 4] == 0xc9 && p[i + 5] == 0xc3) {
            epi_off = i;
            break;
        }
    }
    if (!epi_off) {
        LOGF("globalCatalog.GetModelInfos epilogue not found");
        return -1;
    }

    /* Find call cloneModelInfos (e8 <rel32>) */
    for (size_t i = 0; i + 5 <= epi_off; i++) {
        if (p[i] == 0xe8) {
            int32_t rel = 0;
            memcpy(&rel, p + i + 1, 4);
            if (addr + i + 5 + (intptr_t)rel == clone_addr) {
                int32_t d = (int32_t)((intptr_t)epi_off - (intptr_t)(i + 5));
                uint8_t rep[5];
                rep[0] = 0xe9;
                memcpy(rep + 1, &d, 4);
                if (patch_code(addr + i, rep, sizeof(rep)) == 0) {
                    LOGF("patched globalCatalog.GetModelInfos @ 0x%lx -> skip cloneModelInfos (jmp +0x%x)",
                         (unsigned long)(addr + i), (unsigned)d);
                    return 0;
                }
                return -1;
            }
        }
    }
    LOGF("globalCatalog.GetModelInfos call to cloneModelInfos not found");
    return -1;
}

/* ---- W^X near-.text trampoline & CascadeManager unload-on-session-close ---- */
struct tramp_arena {
    uint8_t *code;      /* 4 KiB page -> mprotect PROT_READ|PROT_EXEC when sealed */
    uintptr_t data_va;  /* 4 KiB page -> stays PROT_READ|PROT_WRITE (offset 0 = g_cascade_manager) */
    size_t used;
    size_t cap;
};

static int rel32_ok(uintptr_t from_next, uintptr_t to, int32_t *out) {
    int64_t diff = (int64_t)to - (int64_t)from_next;
    if (diff < (int64_t)INT32_MIN || diff > (int64_t)INT32_MAX) return 0;
    *out = (int32_t)diff;
    return 1;
}

static int alloc_near_trampoline(uintptr_t text_lo, uintptr_t text_hi, struct tramp_arena *ta) {
    memset(ta, 0, sizeof(*ta));
    long pgsz = sysconf(_SC_PAGESIZE);
    if (pgsz <= 0) pgsz = 4096;
    size_t total = (size_t)pgsz * 2;

    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return -1;

    char line[512];
    uintptr_t prev_end = 0;
    void *mapped = MAP_FAILED;
    const uintptr_t max_dist = 0x50000000ULL; /* 1.25 GiB, safely within +/-2 GiB rel32 */

    while (fgets(line, sizeof(line), fp)) {
        unsigned long s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) != 2) continue;
        if (prev_end != 0) {
            uintptr_t cand = (prev_end + 0x10000ULL - 1) & ~0xffffULL;
            if (cand >= prev_end && cand + total <= (uintptr_t)s) {
                uintptr_t d_lo = (cand >= text_lo) ? (cand - text_lo) : (text_lo - cand);
                uintptr_t d_hi = (cand >= text_hi) ? (cand - text_hi) : (text_hi - cand);
                if (d_lo < max_dist && d_hi < max_dist) {
                    void *m = mmap((void *)cand, total, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
                    if (m == (void *)cand) {
                        mapped = m;
                        break;
                    }
                }
            }
        }
        prev_end = (uintptr_t)e;
    }
    fclose(fp);

    if (mapped == MAP_FAILED) {
        LOGF("failed to allocate near-.text trampoline page");
        return -1;
    }
    ta->code = (uint8_t *)mapped;
    ta->data_va = (uintptr_t)mapped + (uintptr_t)pgsz;
    ta->used = 0;
    ta->cap = (size_t)pgsz;
    memset(mapped, 0xcc, (size_t)pgsz);
    memset((void *)ta->data_va, 0, (size_t)pgsz);
    return 0;
}

static int seal_trampoline(struct tramp_arena *ta) {
    if (!ta->code) return -1;
    __builtin___clear_cache((char *)ta->code, (char *)(ta->code + ta->used));
    return mprotect(ta->code, ta->cap, PROT_READ | PROT_EXEC);
}

/* Capture *CascadeManager (RAX) at prologue of ensureTrajectoryLoaded / New */
static int install_cm_capture_hook(struct tramp_arena *ta, const char *label,
                                   uintptr_t addr, size_t sz) {
    if (sz < 0x30 || ta->used + 32 > ta->cap) return -1;
    const uint8_t *p = (const uint8_t *)addr;

    /* Find push %rbp; mov %rsp, %rbp; sub $imm, %rsp within first 32 bytes */
    size_t pro_off = 0, pro_len = 0;
    for (size_t i = 0; i + 11 <= sz && i < 32; i++) {
        if (p[i] == 0x55 && p[i + 1] == 0x48 && p[i + 2] == 0x89 && p[i + 3] == 0xe5) {
            if (p[i + 4] == 0x48 && p[i + 5] == 0x83 && p[i + 6] == 0xec) {
                pro_off = i;
                pro_len = 8;
                break;
            }
            if (p[i + 4] == 0x48 && p[i + 5] == 0x81 && p[i + 6] == 0xec) {
                pro_off = i;
                pro_len = 11;
                break;
            }
        }
    }
    if (pro_len < 8) {
        LOGF("%s prologue not found for cm capture", label);
        return -1;
    }

    uintptr_t stub_va = (uintptr_t)(ta->code + ta->used);
    uint8_t *w = ta->code + ta->used;
    size_t pos = 0;

    /* mov %rax, [rip + g_cascade_manager] (48 89 05 disp32) */
    int32_t d_cm = 0;
    if (!rel32_ok(stub_va + pos + 7, ta->data_va, &d_cm)) return -1;
    w[pos++] = 0x48; w[pos++] = 0x89; w[pos++] = 0x05;
    memcpy(w + pos, &d_cm, 4); pos += 4;

    /* Original prologue instructions (no RIP-relative operands) */
    memcpy(w + pos, p + pro_off, pro_len); pos += pro_len;

    /* jmp resume_va */
    uintptr_t resume_va = addr + pro_off + pro_len;
    int32_t d_res = 0;
    if (!rel32_ok(stub_va + pos + 5, resume_va, &d_res)) return -1;
    w[pos++] = 0xe9;
    memcpy(w + pos, &d_res, 4); pos += 4;

    /* Patch prologue site with jmp rel32 -> stub_va + NOPs */
    uint8_t patch[11];
    int32_t d_jmp = 0;
    if (!rel32_ok(addr + pro_off + 5, stub_va, &d_jmp)) return -1;
    patch[0] = 0xe9;
    memcpy(patch + 1, &d_jmp, 4);
    for (size_t k = 5; k < pro_len; k++) patch[k] = 0x90;

    if (patch_code(addr + pro_off, patch, pro_len) != 0) return -1;
    ta->used += (pos + 15) & ~(size_t)15;
    LOGF("installed cm capture hook on %s @ 0x%lx -> stub 0x%lx",
         label, (unsigned long)(addr + pro_off), (unsigned long)stub_va);
    return 0;
}

/* Guard ReloadTrajectoryIfLoaded so ctx.itab == 0 unloads without calling LoadTrajectory */
static int install_reload_unload_guard(struct tramp_arena *ta,
                                       uintptr_t reload_addr, size_t reload_sz,
                                       uintptr_t load_addr) {
    if (reload_sz < 0x180 || ta->used + 48 > ta->cap) return -1;
    const uint8_t *p = (const uint8_t *)reload_addr;

    /* Find call LoadTrajectory (e8 rel32) */
    size_t call_off = 0;
    for (size_t i = 0; i + 5 <= reload_sz; i++) {
        if (p[i] == 0xe8) {
            int32_t rel = 0;
            memcpy(&rel, p + i + 1, 4);
            if ((reload_addr + i + 5) + (intptr_t)rel == load_addr) {
                call_off = i;
                break;
            }
        }
    }
    if (call_off < 32) {
        LOGF("ReloadTrajectoryIfLoaded: call LoadTrajectory not found");
        return -1;
    }

    /* Find mov disp32(%rsp), %rbx (48 8b 9c 24 disp32) within 40 bytes before call */
    size_t rbx_off = 0;
    for (size_t i = call_off - 40; i + 8 <= call_off; i++) {
        if (p[i] == 0x48 && p[i + 1] == 0x8b && p[i + 2] == 0x9c && p[i + 3] == 0x24) {
            rbx_off = i;
            break;
        }
    }
    if (rbx_off == 0) {
        LOGF("ReloadTrajectoryIfLoaded: mov disp(%%rsp), %%rbx not found");
        return -1;
    }

    /* Find test %rax,%rax; je rel8 (48 85 c0 74 XX) after call -> cleanup starts right after */
    size_t cleanup_off = 0;
    for (size_t i = call_off + 5; i + 9 <= reload_sz && i <= call_off + 24; i++) {
        if (p[i] == 0x48 && p[i + 1] == 0x85 && p[i + 2] == 0xc0 && p[i + 3] == 0x74 &&
            p[i + 5] == 0x48 && p[i + 6] == 0x89 && p[i + 7] == 0x44 && p[i + 8] == 0x24) {
            cleanup_off = i + 5;
            break;
        }
    }
    if (cleanup_off == 0) {
        LOGF("ReloadTrajectoryIfLoaded: post-call cleanup site not found");
        return -1;
    }

    uintptr_t stub_va = (uintptr_t)(ta->code + ta->used);
    uint8_t *w = ta->code + ta->used;
    size_t pos = 0;

    /* Copy original 8-byte mov disp32(%rsp), %rbx */
    memcpy(w + pos, p + rbx_off, 8); pos += 8;
    /* test %rbx, %rbx; jz +5 */
    w[pos++] = 0x48; w[pos++] = 0x85; w[pos++] = 0xdb;
    w[pos++] = 0x74; w[pos++] = 0x05;
    /* normal caller: jmp rbx_off + 8 */
    int32_t d_norm = 0;
    if (!rel32_ok(stub_va + pos + 5, reload_addr + rbx_off + 8, &d_norm)) return -1;
    w[pos++] = 0xe9; memcpy(w + pos, &d_norm, 4); pos += 4;
    /* unload-only (ctx.itab == 0): xor %eax,%eax; xor %ebx,%ebx; jmp cleanup_off */
    w[pos++] = 0x31; w[pos++] = 0xc0;
    w[pos++] = 0x31; w[pos++] = 0xdb;
    int32_t d_cln = 0;
    if (!rel32_ok(stub_va + pos + 5, reload_addr + cleanup_off, &d_cln)) return -1;
    w[pos++] = 0xe9; memcpy(w + pos, &d_cln, 4); pos += 4;

    uint8_t patch[8];
    int32_t d_jmp = 0;
    if (!rel32_ok(reload_addr + rbx_off + 5, stub_va, &d_jmp)) return -1;
    patch[0] = 0xe9; memcpy(patch + 1, &d_jmp, 4);
    patch[5] = 0x90; patch[6] = 0x90; patch[7] = 0x90;

    if (patch_code(reload_addr + rbx_off, patch, sizeof(patch)) != 0) return -1;
    ta->used += (pos + 15) & ~(size_t)15;
    LOGF("installed ReloadTrajectoryIfLoaded unload-guard @ 0x%lx -> stub 0x%lx",
         (unsigned long)(reload_addr + rbx_off), (unsigned long)stub_va);
    return 0;
}

/* Tail-call ReloadTrajectoryIfLoaded(cm, nil, sessionID) at exit of handleSessionClose */
static int install_session_close_unload_hook(struct tramp_arena *ta,
                                             uintptr_t close_addr, size_t close_sz,
                                             uintptr_t newproc_addr,
                                             uintptr_t reload_addr) {
    if (close_sz < 0x180 || ta->used + 80 > ta->cap) return -1;
    const uint8_t *p = (const uint8_t *)close_addr;

    /* 1. Find stack offset of *sessionCloseParams via: mov disp32(%rsp),%rdx; mov (%rdx),%rcx; mov 0x8(%rdx),%rdi */
    int32_t params_off = -1;
    for (size_t i = 0; i + 15 <= close_sz; i++) {
        if (p[i] == 0x48 && p[i + 1] == 0x8b && p[i + 2] == 0x94 && p[i + 3] == 0x24 &&
            p[i + 8] == 0x48 && p[i + 9] == 0x8b && p[i + 10] == 0x0a &&
            p[i + 11] == 0x48 && p[i + 12] == 0x8b && p[i + 13] == 0x7a && p[i + 14] == 0x08) {
            memcpy(&params_off, p + i + 4, 4);
            break;
        }
    }
    if (params_off <= 0 || params_off > 0x400) {
        LOGF("handleSessionClose: *sessionCloseParams stack offset not found");
        return -1;
    }

    /* 2. Find normal exit `leave; ret` right after `call runtime.newproc` */
    size_t exit_off = 0;
    for (size_t i = 0; i + 7 <= close_sz; i++) {
        if (p[i] == 0xe8 && p[i + 5] == 0xc9 && p[i + 6] == 0xc3) {
            int32_t rel = 0;
            memcpy(&rel, p + i + 1, 4);
            if ((close_addr + i + 5) + (intptr_t)rel == newproc_addr) {
                exit_off = i + 5;
                break;
            }
        }
    }
    if (exit_off == 0) {
        LOGF("handleSessionClose: normal exit after call runtime.newproc not found");
        return -1;
    }

    /* 3. Find >= 5 bytes of int3 (0xcc) padding within +127 bytes of exit_off + 2 */
    size_t pad_off = 0;
    size_t max_pad = exit_off + 2 + 127;
    if (max_pad > close_sz) max_pad = close_sz;
    for (size_t i = exit_off + 2; i + 5 <= max_pad; i++) {
        if (p[i] == 0xcc && p[i + 1] == 0xcc && p[i + 2] == 0xcc &&
            p[i + 3] == 0xcc && p[i + 4] == 0xcc) {
            pad_off = i;
            break;
        }
    }
    if (pad_off == 0) {
        LOGF("handleSessionClose: >=5 bytes int3 padding not found near exit");
        return -1;
    }
    int64_t rel8 = (int64_t)pad_off - (int64_t)(exit_off + 2);
    if (rel8 < -128 || rel8 > 127) return -1;

    /* 4. Emit W^X tail-call stub (ZERO foreign PC ever on Go stack!) */
    uintptr_t stub_va = (uintptr_t)(ta->code + ta->used);
    uint8_t *w = ta->code + ta->used;
    size_t pos = 0;

    /* mov params_off(%rsp), %rdx */
    w[pos++] = 0x48; w[pos++] = 0x8b; w[pos++] = 0x94; w[pos++] = 0x24;
    memcpy(w + pos, &params_off, 4); pos += 4;
    /* test %rdx, %rdx; jz .done */
    w[pos++] = 0x48; w[pos++] = 0x85; w[pos++] = 0xd2;
    size_t jz1 = pos; w[pos++] = 0x74; w[pos++] = 0x00;
    /* mov (%rdx), %rdi; mov 0x8(%rdx), %rsi */
    w[pos++] = 0x48; w[pos++] = 0x8b; w[pos++] = 0x3a;
    w[pos++] = 0x48; w[pos++] = 0x8b; w[pos++] = 0x72; w[pos++] = 0x08;
    /* test %rsi, %rsi; jz .done */
    w[pos++] = 0x48; w[pos++] = 0x85; w[pos++] = 0xf6;
    size_t jz2 = pos; w[pos++] = 0x74; w[pos++] = 0x00;
    /* mov [rip + g_cascade_manager], %rax */
    int32_t d_cm = 0;
    if (!rel32_ok(stub_va + pos + 7, ta->data_va, &d_cm)) return -1;
    w[pos++] = 0x48; w[pos++] = 0x8b; w[pos++] = 0x05;
    memcpy(w + pos, &d_cm, 4); pos += 4;
    /* test %rax, %rax; jz .done */
    w[pos++] = 0x48; w[pos++] = 0x85; w[pos++] = 0xc0;
    size_t jz3 = pos; w[pos++] = 0x74; w[pos++] = 0x00;
    /* xor %ebx, %ebx; xor %ecx, %ecx; leave; jmp ReloadTrajectoryIfLoaded */
    w[pos++] = 0x31; w[pos++] = 0xdb;
    w[pos++] = 0x31; w[pos++] = 0xc9;
    w[pos++] = 0xc9;
    int32_t d_rel = 0;
    if (!rel32_ok(stub_va + pos + 5, reload_addr, &d_rel)) return -1;
    w[pos++] = 0xe9; memcpy(w + pos, &d_rel, 4); pos += 4;
    /* .done: leave; ret */
    size_t done_pos = pos;
    w[pos++] = 0xc9;
    w[pos++] = 0xc3;

    w[jz1 + 1] = (uint8_t)(done_pos - (jz1 + 2));
    w[jz2 + 1] = (uint8_t)(done_pos - (jz2 + 2));
    w[jz3 + 1] = (uint8_t)(done_pos - (jz3 + 2));

    /* 5. Patch pad_off with 5-byte jmp -> stub_va, then exit_off with 2-byte jmp -> pad_off */
    uint8_t pad_jmp[5];
    int32_t d_pad = 0;
    if (!rel32_ok(close_addr + pad_off + 5, stub_va, &d_pad)) return -1;
    pad_jmp[0] = 0xe9; memcpy(pad_jmp + 1, &d_pad, 4);
    if (patch_code(close_addr + pad_off, pad_jmp, sizeof(pad_jmp)) != 0) return -1;

    uint8_t short_jmp[2] = {0xeb, (uint8_t)(int8_t)rel8};
    if (patch_code(close_addr + exit_off, short_jmp, sizeof(short_jmp)) != 0) return -1;

    ta->used += (pos + 15) & ~(size_t)15;
    LOGF("installed handleSessionClose unload hook @ 0x%lx (params=0x%x, pad=+0x%lx) -> stub 0x%lx",
         (unsigned long)(close_addr + exit_off), (unsigned)params_off,
         (unsigned long)(pad_off - exit_off), (unsigned long)stub_va);
    return 0;
}

/* Pin BuildWorkspacePrompt Active Workspaces to session's own cwd (%r10/%r11) when override (%r8/%r9) is empty */
static int install_workspace_pin_hook(struct tramp_arena *ta, uintptr_t addr, size_t sz) {
    if (sz < 0x100 || ta->used + 48 > ta->cap) return -1;
    const uint8_t *p = (const uint8_t *)addr;

    /* Find push %rbp; mov %rsp, %rbp; sub $imm, %rsp in first 32 bytes */
    size_t pro_off = 0, pro_len = 0;
    for (size_t i = 0; i + 11 <= sz && i < 32; i++) {
        if (p[i] == 0x55 && p[i + 1] == 0x48 && p[i + 2] == 0x89 && p[i + 3] == 0xe5) {
            if (p[i + 4] == 0x48 && p[i + 5] == 0x83 && p[i + 6] == 0xec) {
                pro_off = i; pro_len = 8; break;
            }
            if (p[i + 4] == 0x48 && p[i + 5] == 0x81 && p[i + 6] == 0xec) {
                pro_off = i; pro_len = 11; break;
            }
        }
    }
    if (pro_len < 8) {
        LOGF("BuildWorkspacePrompt prologue not found");
        return -1;
    }

    uintptr_t stub_va = (uintptr_t)(ta->code + ta->used);
    uint8_t *w = ta->code + ta->used;
    size_t pos = 0;

    /* if r9 == 0 && rdi > 1 { rdi = 1 } -> slice workspaceInfos[:1] (session's primary cwd) */
    w[pos++] = 0x4d; w[pos++] = 0x85; w[pos++] = 0xc9; /* test %r9, %r9 */
    w[pos++] = 0x75; w[pos++] = 0x0b;                  /* jnz +11 (.keep) */
    w[pos++] = 0x48; w[pos++] = 0x83; w[pos++] = 0xff; w[pos++] = 0x01; /* cmp $1, %rdi */
    w[pos++] = 0x76; w[pos++] = 0x05;                  /* jbe +5 (.keep) */
    w[pos++] = 0xbf; w[pos++] = 0x01; w[pos++] = 0x00; w[pos++] = 0x00; w[pos++] = 0x00; /* mov $1, %edi */
    /* .keep: original prologue + jmp resume */
    memcpy(w + pos, p + pro_off, pro_len); pos += pro_len;
    int32_t d_res = 0;
    if (!rel32_ok(stub_va + pos + 5, addr + pro_off + pro_len, &d_res)) return -1;
    w[pos++] = 0xe9; memcpy(w + pos, &d_res, 4); pos += 4;

    uint8_t patch[11];
    int32_t d_jmp = 0;
    if (!rel32_ok(addr + pro_off + 5, stub_va, &d_jmp)) return -1;
    patch[0] = 0xe9; memcpy(patch + 1, &d_jmp, 4);
    for (size_t k = 5; k < pro_len; k++) patch[k] = 0x90;

    if (patch_code(addr + pro_off, patch, pro_len) != 0) return -1;
    ta->used += (pos + 15) & ~(size_t)15;
    LOGF("installed BuildWorkspacePrompt per-session cwd pin @ 0x%lx -> stub 0x%lx",
         (unsigned long)(addr + pro_off), (unsigned long)stub_va);
    return 0;
}

/* Skip cache-hit proto.Clone in loadStepRangeLocked ONLY when called from (*dbTrajectory).StepsSlice */
static int install_steps_slice_noclone_hook(struct tramp_arena *ta,
                                            uintptr_t load_range_addr, size_t load_range_sz,
                                            uintptr_t steps_slice_addr, size_t steps_slice_sz,
                                            uintptr_t proto_clone_addr) {
    if (load_range_sz < 0x300 || steps_slice_sz < 0x40 || !proto_clone_addr || ta->used + 48 > ta->cap)
        return -1;

    /* 1. Find call loadStepRangeLocked inside StepsSlice to get exact return address */
    uintptr_t ret_va = 0;
    const uint8_t *sp = (const uint8_t *)steps_slice_addr;
    for (size_t i = 0; i + 5 <= steps_slice_sz; i++) {
        if (sp[i] == 0xe8) {
            int32_t rel = 0;
            memcpy(&rel, sp + i + 1, 4);
            if (steps_slice_addr + i + 5 + (intptr_t)rel == load_range_addr) {
                ret_va = steps_slice_addr + i + 5;
                break;
            }
        }
    }
    if (!ret_va) {
        LOGF("StepsSlice call to loadStepRangeLocked not found");
        return -1;
    }

    /* 2. Find the FIRST call proto.Clone in loadStepRangeLocked (cache-hit path: 48 8b 18; 48 8d 05 ..; [90]; e8 <proto.Clone>) */
    size_t call_off = 0;
    const uint8_t *lp = (const uint8_t *)load_range_addr;
    for (size_t i = 0; i + 16 <= load_range_sz && i < 0x350; i++) {
        if (lp[i] == 0x48 && lp[i + 1] == 0x8b && lp[i + 2] == 0x18 &&
            lp[i + 3] == 0x48 && lp[i + 4] == 0x8d && lp[i + 5] == 0x05) {
            for (size_t k = i + 10; k <= i + 12 && k + 5 <= load_range_sz; k++) {
                if (lp[k] == 0xe8) {
                    int32_t rel = 0;
                    memcpy(&rel, lp + k + 1, 4);
                    if (load_range_addr + k + 5 + (intptr_t)rel == proto_clone_addr) {
                        call_off = k;
                        break;
                    }
                }
            }
            if (call_off) break;
        }
    }
    if (!call_off) {
        LOGF("loadStepRangeLocked cache-hit proto.Clone call not found");
        return -1;
    }

    /* Store StepsSlice return address at ta->data_va + 8 (offset 0 is g_cascade_manager) */
    uintptr_t slot_va = ta->data_va + 8;
    *(volatile uint64_t *)slot_va = (uint64_t)ret_va;

    uintptr_t stub_va = (uintptr_t)(ta->code + ta->used);
    uint8_t *w = ta->code + ta->used;
    size_t pos = 0;

    /* mov [rip + slot_va], %rcx (48 8b 0d disp32) */
    int32_t d_slot = 0;
    if (!rel32_ok(stub_va + pos + 7, slot_va, &d_slot)) return -1;
    w[pos++] = 0x48; w[pos++] = 0x8b; w[pos++] = 0x0d;
    memcpy(w + pos, &d_slot, 4); pos += 4;
    /* cmp 8(%rbp), %rcx (48 39 4d 08) */
    w[pos++] = 0x48; w[pos++] = 0x39; w[pos++] = 0x4d; w[pos++] = 0x08;
    /* jne .do_clone (75 01) */
    w[pos++] = 0x75; w[pos++] = 0x01;
    /* ret (c3) -> returns (%rax=itab, %rbx=cached_step) unchanged */
    w[pos++] = 0xc3;
    /* .do_clone: jmp proto.Clone (e9 rel32) */
    int32_t d_clone = 0;
    if (!rel32_ok(stub_va + pos + 5, proto_clone_addr, &d_clone)) return -1;
    w[pos++] = 0xe9; memcpy(w + pos, &d_clone, 4); pos += 4;

    uint8_t call_patch[5];
    int32_t d_call = 0;
    if (!rel32_ok(load_range_addr + call_off + 5, stub_va, &d_call)) return -1;
    call_patch[0] = 0xe8; memcpy(call_patch + 1, &d_call, 4);

    if (patch_code(load_range_addr + call_off, call_patch, sizeof(call_patch)) != 0) return -1;
    ta->used += (pos + 15) & ~(size_t)15;
    LOGF("installed StepsSlice zero-clone cache-hit hook @ 0x%lx (ret=0x%lx) -> stub 0x%lx",
         (unsigned long)(load_range_addr + call_off), (unsigned long)ret_va, (unsigned long)stub_va);
    return 0;
}

/* ---- Symbol table & BuildID disk cache ---- */
enum {
    SYM_STEP_TTL = 0,
    SYM_GEN_TTL,
    SYM_STEP_TTL_FM,
    SYM_GEN_TTL_FM,
    SYM_FP_STEP_TTL,
    SYM_FP_GEN_TTL,
    SYM_STEPCACHE_TOUCH,
    SYM_STEPCACHE_EVICT,
    SYM_GENCACHE_LOOP,
    SYM_RECONCILE,
    SYM_BROWSER,
    SYM_ENRY_INIT,
    SYM_ENRY_GETLANGS,
    SYM_ENRY_GETLANG,
    SYM_PROFILEALLOC,
    SYM_SEARCH_LANG_INIT,
    SYM_SEARCH_LANG_INIT0,
    SYM_BLUEMONDAY_CSS_INIT,
    SYM_ACTUATOR_INIT,
    SYM_CONV_SEARCH_MAINTAIN,
    SYM_IMPLICIT_LOAD,
    SYM_CHROMA_STYLES_INIT,
    SYM_CHROMA_FMT_INIT,
    SYM_CHROMA_LEX_INIT,
    SYM_CHROMA_LEX_INIT0,
    SYM_CHROMA_LEX_INIT1,
    SYM_CHROMA_LEX_INIT2,
    SYM_GLAMOUR_STYLES_INIT,
    SYM_WINTER_INIT0,
    SYM_MTEX_INIT,
    SYM_TERMTEX_INIT,
    SYM_TERMTEX_INIT0,
    SYM_CLI_RENDER_INIT,
    SYM_CLI_RENDER_INIT0,
    SYM_CLI_RENDER_INIT1,
    SYM_EBML_INIT,
    SYM_EBML_INIT0,
    SYM_EBML_INIT1,
    SYM_WARMUP_FEATURED,
    SYM_WARMUP_UPGRADE,
    SYM_WARMUP_TITLEHINTS,
    SYM_SHADOW_DIFF,
    SYM_SHADOW_LICENSES,
    SYM_SHADOW_MODELS,
    SYM_SHADOW_SETTINGS,
    SYM_MCP_ANALYTICS,
    SYM_TELEM_UPLOAD,
    SYM_WRITE_FULL_TRANSCRIPT,
    SYM_SET_EDIT_DIFF,
    SYM_TEXT_DRIP_START,
    SYM_ACP_SESSION_CLOSE,
    SYM_CM_RELOAD_IF_LOADED,
    SYM_CM_LOAD_TRAJ,
    SYM_CM_ENSURE_LOADED,
    SYM_CM_NEW,
    SYM_RUNTIME_NEWPROC,
    SYM_GC_TRIGGER_TEST,
    SYM_READ_GOMEMLIMIT,
    SYM_BUILD_WORKSPACE_PROMPT,
    SYM_GZIPHTTP_INIT_FUNC1,
    SYM_GZIP_MIN_BYTES,
    SYM_SHADOW_AICODE_EVAL,
    SYM_SHADOW_QUOTA_EVAL,
    SYM_FALLBACK_ANALYTICS,
    SYM_BASH_HEURISTIC_TRIG,
    SYM_INJECT_BROWSER_STATE,
    SYM_PROMPT_PINS_LOOKUP,
    SYM_MEDIA_COMPRESS_CFG,
    SYM_CM_DISABLE_REHYDRATE,
    SYM_STREAM_CONV_UPDATES,
    SYM_PROFILER_IS_ENABLED,
    SYM_MEM_MON_ENABLED,
    SYM_PRIMES_TRACING_FN,
    SYM_STEPCACHE_TRACK,
    SYM_GLOBAL_CAT_INFOS,
    SYM_CLONE_MODEL_INFOS,
    SYM_DBTRAJ_LOAD_RANGE,
    SYM_DBTRAJ_STEPS_SLICE,
    SYM_PROTO_CLONE,
    SYM_CREDIT_USAGE_SUMMARY,
    SYM_COUNT
};

static const char *const k_sym_names[SYM_COUNT] = {
    [SYM_STEP_TTL]              = "google3/third_party/jetski/cortex/trajectory_store/trajectorystore.(*SqliteStore).StepCacheTTL",
    [SYM_GEN_TTL]               = "google3/third_party/jetski/cortex/trajectory_store/trajectorystore.(*SqliteStore).GenMetadataCacheTTL",
    [SYM_STEP_TTL_FM]           = "google3/third_party/jetski/cortex/trajectory_store/trajectorystore.(*SqliteStore).StepCacheTTL-fm",
    [SYM_GEN_TTL_FM]            = "google3/third_party/jetski/cortex/trajectory_store/trajectorystore.(*SqliteStore).GenMetadataCacheTTL-fm",
    [SYM_FP_STEP_TTL]           = "google3/third_party/jetski/language_server/language_server.stepCacheTTLFromFeatureProvider",
    [SYM_FP_GEN_TTL]            = "google3/third_party/jetski/language_server/language_server.genMetadataCacheTTLFromFeatureProvider",
    [SYM_STEPCACHE_TOUCH]       = "google3/third_party/jetski/cortex/trajectory/dbtrajectory/dbtrajectory.(*stepCache).touchLocked",
    [SYM_STEPCACHE_EVICT]       = "google3/third_party/jetski/cortex/trajectory/dbtrajectory/dbtrajectory.(*stepCache).checkEviction",
    [SYM_GENCACHE_LOOP]         = "google3/third_party/jetski/cortex/trajectory/dbtrajectory/dbtrajectory.(*genMetadataCache).cleanupLoop",
    [SYM_RECONCILE]             = "google3/third_party/jetski/language_server/language_server.(*Server).reconcileSummaries",
    [SYM_BROWSER]               = "google3/third_party/jetski/language_server/language_server.(*Server).registerAgentBrowserHandlers",
    [SYM_ENRY_INIT]             = "google3/third_party/golang/enry/data/data.init",
    [SYM_ENRY_GETLANGS]         = "google3/third_party/golang/enry/enry.GetLanguages",
    [SYM_ENRY_GETLANG]          = "google3/third_party/golang/enry/enry.GetLanguage",
    [SYM_PROFILEALLOC]          = "runtime.profilealloc",
    [SYM_SEARCH_LANG_INIT]      = "google3/devtools/search/lang/lang.init",
    [SYM_SEARCH_LANG_INIT0]     = "google3/devtools/search/lang/lang.init.0",
    [SYM_BLUEMONDAY_CSS_INIT]   = "google3/third_party/golang/bluemonday/css/css.init",
    [SYM_ACTUATOR_INIT]         = "google3/third_party/jetski/language_server/actuatorserver/actuatorserver.init",
    [SYM_CONV_SEARCH_MAINTAIN]  = "google3/third_party/jetski/language_server/conversationsearch/conversationsearch.(*Index).maintain",
    [SYM_IMPLICIT_LOAD]         = "google3/third_party/jetski/cortex/implicit/implicit.(*UserImplicitTrajectoryManager).asyncLoadTrajectoryKeyToIdMapFromDisk",
    [SYM_CHROMA_STYLES_INIT]    = "google3/third_party/golang/github_com/alecthomas/chroma/v/v2/styles/styles.init",
    [SYM_CHROMA_FMT_INIT]       = "google3/third_party/golang/github_com/alecthomas/chroma/v/v2/formatters/formatters.init",
    [SYM_CHROMA_LEX_INIT]       = "google3/third_party/golang/github_com/alecthomas/chroma/v/v2/lexers/lexers.init",
    [SYM_CHROMA_LEX_INIT0]      = "google3/third_party/golang/github_com/alecthomas/chroma/v/v2/lexers/lexers.init.0",
    [SYM_CHROMA_LEX_INIT1]      = "google3/third_party/golang/github_com/alecthomas/chroma/v/v2/lexers/lexers.init.1",
    [SYM_CHROMA_LEX_INIT2]      = "google3/third_party/golang/github_com/alecthomas/chroma/v/v2/lexers/lexers.init.2",
    [SYM_GLAMOUR_STYLES_INIT]   = "google3/third_party/golang/charm_land/glamour/v/v2/styles/styles.init",
    [SYM_WINTER_INIT0]          = "google3/third_party/jetski/cli/theme/winter/winter.init.0",
    [SYM_MTEX_INIT]             = "google3/third_party/golang/codeberg_org/go_latex/latex/v/v0/mtex/mtex.init",
    [SYM_TERMTEX_INIT]          = "google3/third_party/golang/github_com/doug/termtex/v/v0/termtex.init",
    [SYM_TERMTEX_INIT0]         = "google3/third_party/golang/github_com/doug/termtex/v/v0/termtex.init.0",
    [SYM_CLI_RENDER_INIT]       = "google3/third_party/jetski/cli/render/render.init",
    [SYM_CLI_RENDER_INIT0]      = "google3/third_party/jetski/cli/render/render.init.0",
    [SYM_CLI_RENDER_INIT1]      = "google3/third_party/jetski/cli/render/render.init.1",
    [SYM_EBML_INIT]             = "google3/third_party/golang/github_com/at_wat/ebml_go/v/v0/ebml.init",
    [SYM_EBML_INIT0]            = "google3/third_party/golang/github_com/at_wat/ebml_go/v/v0/ebml.init.0",
    [SYM_EBML_INIT1]            = "google3/third_party/golang/github_com/at_wat/ebml_go/v/v0/ebml.init.1",
    [SYM_WARMUP_FEATURED]       = "google3/third_party/jetski/language_server/language_server.(*Server).startFeaturedWarmup",
    [SYM_WARMUP_UPGRADE]        = "google3/third_party/jetski/language_server/language_server.(*Server).startPluginUpgradeCheck",
    [SYM_WARMUP_TITLEHINTS]     = "google3/third_party/jetski/language_server/language_server.(*Server).startTitleHintsWarmup",
    [SYM_SHADOW_DIFF]           = "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).maybeRunOrSnapshotModelsShadowDiff",
    [SYM_SHADOW_LICENSES]       = "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).ShadowCallAICodeFetchLicenses",
    [SYM_SHADOW_MODELS]         = "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).ShadowCallAICodeModels",
    [SYM_SHADOW_SETTINGS]       = "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).ShadowCallAICodeUserSettings",
    [SYM_MCP_ANALYTICS]         = "google3/third_party/jetski/cortex/utils/mcp/mcp.(*McpManager).uploadServerInitAnalytics",
    [SYM_TELEM_UPLOAD]          = "google3/third_party/jetski/cortex/trajectory/decorators/decorators.(*telemetryDecorator).maybeUploadTelemetryForIdx",
    [SYM_WRITE_FULL_TRANSCRIPT] = "google3/third_party/jetski/cortex/artifacts/trajectorylog/trajectorylog.(*ArtifactConverter).WriteFullTranscript",
    [SYM_SET_EDIT_DIFF]         = "google3/third_party/jetski/cli/acp/session/session.(*State).SetEditDiff",
    [SYM_TEXT_DRIP_START]       = "google3/third_party/jetski/cli/store/store.(*textDrip).start",
    [SYM_ACP_SESSION_CLOSE]     = "google3/third_party/jetski/cli/acp/server/server.(*Server).handleSessionClose",
    [SYM_CM_RELOAD_IF_LOADED]   = "google3/third_party/jetski/cortex/cortex.(*CascadeManager).ReloadTrajectoryIfLoaded",
    [SYM_CM_LOAD_TRAJ]          = "google3/third_party/jetski/cortex/cortex.(*CascadeManager).LoadTrajectory",
    [SYM_CM_ENSURE_LOADED]      = "google3/third_party/jetski/cortex/cortex.(*CascadeManager).ensureTrajectoryLoaded",
    [SYM_CM_NEW]                = "google3/third_party/jetski/cortex/cortex.(*CascadeManager).New",
    [SYM_RUNTIME_NEWPROC]       = "runtime.newproc",
    [SYM_GC_TRIGGER_TEST]       = "runtime.gcTrigger.test",
    [SYM_READ_GOMEMLIMIT]       = "runtime.readGOMEMLIMIT",
    [SYM_BUILD_WORKSPACE_PROMPT]= "google3/third_party/jetski/cortex/utils/utils.BuildWorkspacePrompt",
    [SYM_GZIPHTTP_INIT_FUNC1]   = "google3/third_party/jetski/model_api/transports/gziphttp/gziphttp.init.func1",
    [SYM_GZIP_MIN_BYTES]        = "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).GzipRequestMinBytes",
    [SYM_SHADOW_AICODE_EVAL]    = "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).runAICodeShadowEval",
    [SYM_SHADOW_QUOTA_EVAL]     = "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).runAICodeQuotaSummaryShadowEval",
    [SYM_FALLBACK_ANALYTICS]    = "google3/third_party/jetski/language_server/code_assist_client/codeassistclient.(*CodeAssistClient).recordFallbackAnalyticsAsync",
    [SYM_BASH_HEURISTIC_TRIG]   = "google3/third_party/jetski/cortex/handlers/ephemeral/ephemeral.(*bashCommandHeuristic).IsTriggered",
    [SYM_INJECT_BROWSER_STATE]  = "google3/third_party/jetski/cortex/handlers/ephemeral/ephemeral.maybeInjectBrowserState",
    [SYM_PROMPT_PINS_LOOKUP]    = "google3/third_party/jetski/cortex/customizations/customizations.(*PromptPins).lookupOrPin",
    [SYM_MEDIA_COMPRESS_CFG]    = "google3/third_party/jetski/cortex/utils/media/media.CompressConfigFromProto",
    [SYM_CM_DISABLE_REHYDRATE]  = "google3/third_party/jetski/cortex/cortex.(*CascadeManager).shouldDisableRehydration",
    [SYM_STREAM_CONV_UPDATES]   = "google3/third_party/jetski/cli/backend/backend.(*ServerBackend).StreamConversationUpdates",
    [SYM_PROFILER_IS_ENABLED]   = "google3/third_party/jetski/language_server/profiling/profiling.(*Profiler).IsEnabled",
    [SYM_MEM_MON_ENABLED]       = "google3/third_party/jetski/language_server/language_server.(*Server).isConversationMemoryMonitorEnabled",
    [SYM_PRIMES_TRACING_FN]     = "google3/third_party/jetski/language_server/language_server.CreateLanguageServerAndServe.func10",
    [SYM_STEPCACHE_TRACK]       = "google3/third_party/jetski/cortex/trajectory/dbtrajectory/dbtrajectory.(*stepCache).trackFullStepLocked",
    [SYM_GLOBAL_CAT_INFOS]      = "google3/third_party/jetski/models/model_config/model_config.globalCatalog.GetModelInfos",
    [SYM_CLONE_MODEL_INFOS]     = "google3/third_party/jetski/models/model_config/model_config.cloneModelInfos",
    [SYM_DBTRAJ_LOAD_RANGE]     = "google3/third_party/jetski/cortex/trajectory/dbtrajectory/dbtrajectory.(*dbTrajectory).loadStepRangeLocked",
    [SYM_DBTRAJ_STEPS_SLICE]    = "google3/third_party/jetski/cortex/trajectory/dbtrajectory/dbtrajectory.(*dbTrajectory).StepsSlice",
    [SYM_PROTO_CLONE]           = "google3/third_party/golang/protobuf/v2/proto/proto.Clone",
    [SYM_CREDIT_USAGE_SUMMARY]  = "google3/third_party/jetski/cortex/utils/utils.ComputeCreditUsageSummary",
};

#define CACHE_MAGIC 0x41475953U /* "AGYS" */
#define CACHE_VERSION 11U

struct sym_cache {
    uint32_t magic;
    uint32_t version;
    uint32_t sym_count;
    uint32_t resolved;
    uint64_t sym_vaddr[SYM_COUNT];
    uint64_t sym_size[SYM_COUNT];
    uint64_t pragma_cache_vaddr;
    uint64_t pragma_wal_vaddr;
};

static const char k_pragma_cache_old[] = "PRAGMA cache_size = -4000";
static const char k_pragma_cache_new[] = "PRAGMA cache_size = -512 ";
static const char k_pragma_wal_old[]   = "PRAGMA journal_size_limit = 67108864";
static const char k_pragma_wal_new[]   = "PRAGMA journal_size_limit = 4194304 ";

static int build_cache_path(const char *build_id, uintptr_t text_vaddr, char *out, size_t out_sz) {
    if (!build_id || !build_id[0]) return -1;
    const char *xdg = getenv("XDG_CACHE_HOME");
    const char *home = getenv("HOME");
    char dir[512];
    if (xdg && xdg[0]) {
        mkdir(xdg, 0700);
        snprintf(dir, sizeof(dir), "%s/agy-slim", xdg);
    } else if (home && home[0]) {
        char base[512];
        snprintf(base, sizeof(base), "%s/.cache", home);
        mkdir(base, 0700);
        snprintf(dir, sizeof(dir), "%s/.cache/agy-slim", home);
    } else {
        return -1;
    }
    mkdir(dir, 0700);
    snprintf(out, out_sz, "%s/%s_%lx.v%u.cache", dir, build_id, (unsigned long)text_vaddr, CACHE_VERSION);
    return 0;
}

static int load_sym_cache(const char *build_id, uintptr_t text_vaddr, struct sym_cache *sc) {
    if (env_long("AGY_SLIM_NO_CACHE", 0) != 0) return -1;
    char path[640];
    if (build_cache_path(build_id, text_vaddr, path, sizeof(path)) != 0) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, sc, sizeof(*sc));
    close(fd);
    if (n != (ssize_t)sizeof(*sc)) return -1;
    if (sc->magic != CACHE_MAGIC || sc->version != CACHE_VERSION || sc->sym_count != SYM_COUNT) {
        return -1;
    }
    return 0;
}

static void save_sym_cache(const char *build_id, uintptr_t text_vaddr, const struct sym_cache *sc) {
    if (env_long("AGY_SLIM_NO_CACHE", 0) != 0) return;
    char path[640], tmp[680];
    if (build_cache_path(build_id, text_vaddr, path, sizeof(path)) != 0) return;
    snprintf(tmp, sizeof(tmp), "%s.%d.tmp", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    ssize_t n = write(fd, sc, sizeof(*sc));
    close(fd);
    if (n == (ssize_t)sizeof(*sc)) {
        rename(tmp, path);
    } else {
        unlink(tmp);
    }
}

static uint64_t find_rodata_str(int fd, const struct elf_secs *secs, const char *needle) {
    if (!secs->rodata_vaddr || secs->rodata_size < 32) return 0;
    long pgsz = sysconf(_SC_PAGESIZE);
    if (pgsz <= 0) pgsz = 4096;
    off_t map_off = secs->rodata_off & ~((off_t)pgsz - 1);
    size_t delta = (size_t)(secs->rodata_off - map_off);
    size_t map_len = delta + secs->rodata_size;
    void *m = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, map_off);
    if (m == MAP_FAILED) return 0;
    const uint8_t *base = (const uint8_t *)m + delta;
    size_t nlen = strlen(needle);
    void *hit = memmem(base, secs->rodata_size, needle, nlen);
    uint64_t res = 0;
    if (hit) {
        res = (uint64_t)secs->rodata_vaddr + (uint64_t)((const uint8_t *)hit - base);
    }
    munmap(m, map_len);
    posix_fadvise(fd, map_off, (off_t)map_len, POSIX_FADV_DONTNEED);
    return res;
}

static int scan_binary_symbols(int fd, const struct elf_secs *secs, struct sym_cache *sc) {
    memset(sc, 0, sizeof(*sc));
    sc->magic = CACHE_MAGIC;
    sc->version = CACHE_VERSION;
    sc->sym_count = SYM_COUNT;

    uintptr_t pcln_vaddr = secs->gopclntab_vaddr ? secs->gopclntab_vaddr : secs->lrodata_vaddr;
    off_t pcln_file_off = secs->gopclntab_vaddr ? secs->gopclntab_off : secs->lrodata_off;
    size_t pcln_size = secs->gopclntab_vaddr ? secs->gopclntab_size : secs->lrodata_size;
    if (!pcln_vaddr || pcln_size < 0x50 || !secs->gomodule_vaddr || secs->gomodule_size < 0xb8) {
        LOGF("missing Go ELF sections (pcln=0x%lx mod=0x%lx)",
             (unsigned long)pcln_vaddr, (unsigned long)secs->gomodule_vaddr);
        return -1;
    }

    uintptr_t live_pch_addr = g_load_bias + pcln_vaddr;
    const uintptr_t *mod = (const uintptr_t *)(g_load_bias + secs->gomodule_vaddr);
    if (mod[0] != live_pch_addr) {
        LOGF(".go.module[0] (0x%lx) != pcHeader (0x%lx)",
             (unsigned long)mod[0], (unsigned long)live_pch_addr);
        return -1;
    }
    uintptr_t text_start_live = mod[0xa0 / sizeof(uintptr_t)];
    uintptr_t text_lo = g_load_bias + secs->text_vaddr;
    uintptr_t text_hi = text_lo + secs->text_size;
    if (text_start_live < text_lo || text_start_live >= text_hi) {
        LOGF("textStart 0x%lx outside .text", (unsigned long)text_start_live);
        return -1;
    }
    uint64_t text_start_vaddr = (uint64_t)(text_start_live - g_load_bias);

    long pgsz = sysconf(_SC_PAGESIZE);
    if (pgsz <= 0) pgsz = 4096;
    off_t map_off = pcln_file_off & ~((off_t)pgsz - 1);
    size_t map_delta = (size_t)(pcln_file_off - map_off);
    size_t map_len = map_delta + pcln_size;
    void *map_base = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, map_off);
    if (map_base == MAP_FAILED) return -1;
    const uint8_t *pch = (const uint8_t *)map_base + map_delta;

    static const uint8_t magic[8] = {0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08};
    if (memcmp(pch, magic, sizeof(magic)) != 0) {
        munmap(map_base, map_len);
        return -1;
    }

    uint64_t nfunc = 0, funcname_off = 0, pcln_off = 0;
    memcpy(&nfunc, pch + 8, 8);
    memcpy(&funcname_off, pch + 32, 8);
    memcpy(&pcln_off, pch + 64, 8);
    if (nfunc == 0 || nfunc > 2000000 || funcname_off >= pcln_size || pcln_off >= pcln_size) {
        munmap(map_base, map_len);
        return -1;
    }

    const uint32_t *ftab = (const uint32_t *)(pch + pcln_off);
    const char *fn_names = (const char *)(pch + funcname_off);
    uint32_t found = 0;

    for (uint64_t i = 0; i < nfunc && found < SYM_COUNT; i++) {
        uint32_t entry_off = ftab[i * 2];
        uint32_t func_off = ftab[i * 2 + 1];
        if (pcln_off + func_off + 8 > pcln_size) continue;
        int32_t name_off = 0;
        memcpy(&name_off, pch + pcln_off + func_off + 4, 4);
        if (name_off < 0 || funcname_off + (uint64_t)name_off >= pcln_size) continue;
        const char *name = fn_names + name_off;
        if (name[0] != 'g' && name[0] != 'r') continue;

        for (int s = 0; s < SYM_COUNT; s++) {
            if (sc->sym_vaddr[s] == 0 && strcmp(name, k_sym_names[s]) == 0) {
                uint32_t next_off = ftab[(i + 1) * 2];
                sc->sym_vaddr[s] = text_start_vaddr + entry_off;
                sc->sym_size[s] = (next_off > entry_off) ? (uint64_t)(next_off - entry_off) : 0;
                found++;
                break;
            }
        }
    }
    sc->resolved = found;

    munmap(map_base, map_len);
    posix_fadvise(fd, map_off, (off_t)map_len, POSIX_FADV_DONTNEED);

    sc->pragma_cache_vaddr = find_rodata_str(fd, secs, k_pragma_cache_old);
    sc->pragma_wal_vaddr = find_rodata_str(fd, secs, k_pragma_wal_old);
    return 0;
}

static inline uintptr_t sym_live(const struct sym_cache *sc, int idx) {
    return sc->sym_vaddr[idx] ? (g_load_bias + (uintptr_t)sc->sym_vaddr[idx]) : 0;
}

static void apply_go_patches(void) {
    dl_iterate_phdr(phdr_cb, NULL);
    if (!g_load_bias_found) {
        LOGF("could not find load bias");
        return;
    }

    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0) return;

    struct elf_secs secs;
    if (read_elf_sections(fd, &secs) != 0) {
        close(fd);
        return;
    }

    struct sym_cache sc;
    int cache_hit = 0;
    if (secs.build_id[0] && load_sym_cache(secs.build_id, secs.text_vaddr, &sc) == 0) {
        cache_hit = 1;
    } else {
        if (scan_binary_symbols(fd, &secs, &sc) != 0) {
            close(fd);
            return;
        }
        if (secs.build_id[0]) save_sym_cache(secs.build_id, secs.text_vaddr, &sc);
    }
    close(fd);

    LOGF("build_id=%s cache=%s resolved=%u/%u load_bias=0x%lx",
         secs.build_id[0] ? secs.build_id : "none",
         cache_hit ? "hit" : "miss",
         sc.resolved, (unsigned)SYM_COUNT, (unsigned long)g_load_bias);

    int acp = is_acp_mode();

    /* 1. Trajectory SQLite step + gen-metadata cache TTLs */
    long ttl_sec = env_long("AGY_SLIM_CACHE_TTL_SEC", 15);
    if (ttl_sec > 0) {
        int64_t ttl_ns = (int64_t)ttl_sec * 1000000000LL;
        if (sym_live(&sc, SYM_STEP_TTL))
            patch_sqlite_ttl_getter("StepCacheTTL", sym_live(&sc, SYM_STEP_TTL), sc.sym_size[SYM_STEP_TTL], ttl_ns);
        if (sym_live(&sc, SYM_GEN_TTL))
            patch_sqlite_ttl_getter("GenMetadataCacheTTL", sym_live(&sc, SYM_GEN_TTL), sc.sym_size[SYM_GEN_TTL], ttl_ns);
        if (sym_live(&sc, SYM_STEP_TTL_FM))
            patch_sqlite_ttl_fm("StepCacheTTL-fm", sym_live(&sc, SYM_STEP_TTL_FM), sc.sym_size[SYM_STEP_TTL_FM], ttl_ns);
        if (sym_live(&sc, SYM_GEN_TTL_FM))
            patch_sqlite_ttl_fm("GenMetadataCacheTTL-fm", sym_live(&sc, SYM_GEN_TTL_FM), sc.sym_size[SYM_GEN_TTL_FM], ttl_ns);
        if (sym_live(&sc, SYM_FP_STEP_TTL))
            patch_feature_ttl_getter("stepCacheTTLFromFeatureProvider", sym_live(&sc, SYM_FP_STEP_TTL), sc.sym_size[SYM_FP_STEP_TTL], ttl_ns);
        if (sym_live(&sc, SYM_FP_GEN_TTL))
            patch_feature_ttl_getter("genMetadataCacheTTLFromFeatureProvider", sym_live(&sc, SYM_FP_GEN_TTL), sc.sym_size[SYM_FP_GEN_TTL], ttl_ns);
        if (ttl_sec < 30) {
            if (sym_live(&sc, SYM_STEPCACHE_TOUCH))
                patch_evict_interval_30s("stepCache.touchLocked", sym_live(&sc, SYM_STEPCACHE_TOUCH), sc.sym_size[SYM_STEPCACHE_TOUCH], ttl_ns);
            if (sym_live(&sc, SYM_STEPCACHE_EVICT))
                patch_evict_interval_30s("stepCache.checkEviction", sym_live(&sc, SYM_STEPCACHE_EVICT), sc.sym_size[SYM_STEPCACHE_EVICT], ttl_ns);
            if (sym_live(&sc, SYM_GENCACHE_LOOP)) {
                int64_t tick_ns = ttl_ns / 2;
                if (tick_ns > 5000000000LL) tick_ns = 5000000000LL;
                if (tick_ns < 1000000000LL) tick_ns = 1000000000LL;
                patch_evict_interval_30s("genMetadataCache.cleanupLoop", sym_live(&sc, SYM_GENCACHE_LOOP), sc.sym_size[SYM_GENCACHE_LOOP], tick_ns);
            }
        }
    }

    /* 1a. Skip full-history gen_metadata scan for IDE/TUI credit summary in headless acp mode */
    if (env_long("AGY_SLIM_SKIP_CREDIT_SUMMARY", acp ? 1 : 0) != 0 && sym_live(&sc, SYM_CREDIT_USAGE_SUMMARY)) {
        patch_bool_return("utils.ComputeCreditUsageSummary",
                          sym_live(&sc, SYM_CREDIT_USAGE_SUMMARY),
                          sc.sym_size[SYM_CREDIT_USAGE_SUMMARY], 0);
    }

    /* 1b. Fix stepCache 64-step LRU sequential-scan thrashing (rely on StepCacheTTL + unload-on-close for bounds) */
    if (env_long("AGY_SLIM_FIX_STEPCACHE_THRASH", 1) != 0 && sym_live(&sc, SYM_STEPCACHE_TRACK)) {
        patch_void_ret("stepCache.trackFullStepLocked", sym_live(&sc, SYM_STEPCACHE_TRACK), sc.sym_size[SYM_STEPCACHE_TRACK]);
    }

    /* 1c. Fix O(N) per-step full-catalog cloneModelInfos in globalCatalog.GetModelInfos */
    if (env_long("AGY_SLIM_FAST_MODEL_CATALOG", 1) != 0 &&
        sym_live(&sc, SYM_GLOBAL_CAT_INFOS) && sym_live(&sc, SYM_CLONE_MODEL_INFOS)) {
        patch_fast_model_catalog(sym_live(&sc, SYM_GLOBAL_CAT_INFOS),
                                 sc.sym_size[SYM_GLOBAL_CAT_INFOS],
                                 sym_live(&sc, SYM_CLONE_MODEL_INFOS));
    }

    /* 2. SQLite .rodata PRAGMA patches (cache_size -4000 -> -512, WAL 64MiB -> 4MiB) */
    if (env_long("AGY_SLIM_PRAGMA_PATCH", 1) != 0) {
        if (sc.pragma_cache_vaddr) {
            uintptr_t a = g_load_bias + (uintptr_t)sc.pragma_cache_vaddr;
            if (patch_rodata(a, k_pragma_cache_old, k_pragma_cache_new, sizeof(k_pragma_cache_old) - 1) == 0) {
                LOGF("patched rodata PRAGMA cache_size = -512 @ 0x%lx", (unsigned long)a);
            }
        }
        if (sc.pragma_wal_vaddr) {
            uintptr_t a = g_load_bias + (uintptr_t)sc.pragma_wal_vaddr;
            if (patch_rodata(a, k_pragma_wal_old, k_pragma_wal_new, sizeof(k_pragma_wal_old) - 1) == 0) {
                LOGF("patched rodata PRAGMA journal_size_limit = 4194304 @ 0x%lx", (unsigned long)a);
            }
        }
    }

    /* 3. Skip startup summary reconciliation scan */
    if (env_long("AGY_SLIM_SKIP_RECONCILE", 1) != 0 && sym_live(&sc, SYM_RECONCILE)) {
        patch_void_ret("reconcileSummaries", sym_live(&sc, SYM_RECONCILE), sc.sym_size[SYM_RECONCILE]);
    }

    /* 4. Disable enry language-detection tables (~14.3 MiB) */
    if (env_long("AGY_SLIM_DISABLE_ENRY", 1) != 0 && sym_live(&sc, SYM_ENRY_INIT)) {
        patch_void_ret("enry/data.init", sym_live(&sc, SYM_ENRY_INIT), sc.sym_size[SYM_ENRY_INIT]);
        if (sym_live(&sc, SYM_ENRY_GETLANGS))
            patch_enry_get_languages(sym_live(&sc, SYM_ENRY_GETLANGS), sc.sym_size[SYM_ENRY_GETLANGS]);
        if (sym_live(&sc, SYM_ENRY_GETLANG))
            patch_enry_get_language(sym_live(&sc, SYM_ENRY_GETLANG), sc.sym_size[SYM_ENRY_GETLANG]);
    }

    /* 5. Disable browser/computer actuator handlers & init (~8.5 MiB) */
    if (env_long("AGY_SLIM_DISABLE_BROWSER", 1) != 0) {
        if (sym_live(&sc, SYM_BROWSER))
            patch_void_ret("registerAgentBrowserHandlers", sym_live(&sc, SYM_BROWSER), sc.sym_size[SYM_BROWSER]);
        if (sym_live(&sc, SYM_ACTUATOR_INIT))
            patch_void_ret("actuatorserver.init", sym_live(&sc, SYM_ACTUATOR_INIT), sc.sym_size[SYM_ACTUATOR_INIT]);
    }

    /* 6. Disable Go internal MemProfile sampler (~0.7-1.4 MiB) */
    if (env_long("AGY_SLIM_DISABLE_MEMPROF", 1) != 0 && sym_live(&sc, SYM_PROFILEALLOC)) {
        disable_mem_profile_rate(sym_live(&sc, SYM_PROFILEALLOC), sc.sym_size[SYM_PROFILEALLOC]);
    }

    /* 7. Disable zero-caller dead init() packages + ebml (~3.5+ MiB) */
    if (env_long("AGY_SLIM_DISABLE_DEAD_INITS", 1) != 0) {
        if (sym_live(&sc, SYM_SEARCH_LANG_INIT))
            patch_void_ret("devtools/search/lang.init", sym_live(&sc, SYM_SEARCH_LANG_INIT), sc.sym_size[SYM_SEARCH_LANG_INIT]);
        if (sym_live(&sc, SYM_SEARCH_LANG_INIT0))
            patch_void_ret("devtools/search/lang.init.0", sym_live(&sc, SYM_SEARCH_LANG_INIT0), sc.sym_size[SYM_SEARCH_LANG_INIT0]);
        if (sym_live(&sc, SYM_BLUEMONDAY_CSS_INIT))
            patch_void_ret("bluemonday/css.init", sym_live(&sc, SYM_BLUEMONDAY_CSS_INIT), sc.sym_size[SYM_BLUEMONDAY_CSS_INIT]);
        if (sym_live(&sc, SYM_EBML_INIT))
            patch_void_ret("ebml.init", sym_live(&sc, SYM_EBML_INIT), sc.sym_size[SYM_EBML_INIT]);
        if (sym_live(&sc, SYM_EBML_INIT0))
            patch_void_ret("ebml.init.0", sym_live(&sc, SYM_EBML_INIT0), sc.sym_size[SYM_EBML_INIT0]);
        if (sym_live(&sc, SYM_EBML_INIT1))
            patch_void_ret("ebml.init.1", sym_live(&sc, SYM_EBML_INIT1), sc.sym_size[SYM_EBML_INIT1]);
    }

    /* 8. Disable background network warmups & shadow-eval duplicate RPCs */
    if (env_long("AGY_SLIM_DISABLE_WARMUPS", 1) != 0) {
        if (sym_live(&sc, SYM_WARMUP_FEATURED))
            patch_void_ret("startFeaturedWarmup", sym_live(&sc, SYM_WARMUP_FEATURED), sc.sym_size[SYM_WARMUP_FEATURED]);
        if (sym_live(&sc, SYM_WARMUP_UPGRADE))
            patch_void_ret("startPluginUpgradeCheck", sym_live(&sc, SYM_WARMUP_UPGRADE), sc.sym_size[SYM_WARMUP_UPGRADE]);
        if (sym_live(&sc, SYM_WARMUP_TITLEHINTS))
            patch_void_ret("startTitleHintsWarmup", sym_live(&sc, SYM_WARMUP_TITLEHINTS), sc.sym_size[SYM_WARMUP_TITLEHINTS]);
    }
    if (env_long("AGY_SLIM_DISABLE_SHADOW", 1) != 0) {
        if (sym_live(&sc, SYM_SHADOW_DIFF))
            patch_void_ret("maybeRunOrSnapshotModelsShadowDiff", sym_live(&sc, SYM_SHADOW_DIFF), sc.sym_size[SYM_SHADOW_DIFF]);
        if (sym_live(&sc, SYM_SHADOW_LICENSES))
            patch_shadow_bool_false("ShadowCallAICodeFetchLicenses", sym_live(&sc, SYM_SHADOW_LICENSES), sc.sym_size[SYM_SHADOW_LICENSES]);
        if (sym_live(&sc, SYM_SHADOW_MODELS))
            patch_shadow_bool_false("ShadowCallAICodeModels", sym_live(&sc, SYM_SHADOW_MODELS), sc.sym_size[SYM_SHADOW_MODELS]);
        if (sym_live(&sc, SYM_SHADOW_SETTINGS))
            patch_shadow_bool_false("ShadowCallAICodeUserSettings", sym_live(&sc, SYM_SHADOW_SETTINGS), sc.sym_size[SYM_SHADOW_SETTINGS]);
        if (sym_live(&sc, SYM_SHADOW_AICODE_EVAL))
            patch_void_ret("runAICodeShadowEval", sym_live(&sc, SYM_SHADOW_AICODE_EVAL), sc.sym_size[SYM_SHADOW_AICODE_EVAL]);
        if (sym_live(&sc, SYM_SHADOW_QUOTA_EVAL))
            patch_void_ret("runAICodeQuotaSummaryShadowEval", sym_live(&sc, SYM_SHADOW_QUOTA_EVAL), sc.sym_size[SYM_SHADOW_QUOTA_EVAL]);
    }
    if (env_long("AGY_SLIM_DISABLE_TELEMETRY", 1) != 0) {
        if (sym_live(&sc, SYM_MCP_ANALYTICS))
            patch_void_ret("McpManager.uploadServerInitAnalytics", sym_live(&sc, SYM_MCP_ANALYTICS), sc.sym_size[SYM_MCP_ANALYTICS]);
        if (sym_live(&sc, SYM_TELEM_UPLOAD))
            patch_void_ret("telemetryDecorator.maybeUploadTelemetryForIdx", sym_live(&sc, SYM_TELEM_UPLOAD), sc.sym_size[SYM_TELEM_UPLOAD]);
        if (sym_live(&sc, SYM_FALLBACK_ANALYTICS))
            patch_void_ret("recordFallbackAnalyticsAsync", sym_live(&sc, SYM_FALLBACK_ANALYTICS), sc.sym_size[SYM_FALLBACK_ANALYTICS]);
    }

    /* 9. Disable background conversation search index + implicit IDE trajectories */
    if (env_long("AGY_SLIM_DISABLE_SEARCH_INDEX", acp ? 1 : 0) != 0 && sym_live(&sc, SYM_CONV_SEARCH_MAINTAIN)) {
        patch_void_ret("conversationsearch.Index.maintain", sym_live(&sc, SYM_CONV_SEARCH_MAINTAIN), sc.sym_size[SYM_CONV_SEARCH_MAINTAIN]);
    }
    if (env_long("AGY_SLIM_DISABLE_IMPLICIT", 1) != 0 && sym_live(&sc, SYM_IMPLICIT_LOAD)) {
        patch_void_ret("UserImplicitTrajectoryManager.asyncLoad", sym_live(&sc, SYM_IMPLICIT_LOAD), sc.sym_size[SYM_IMPLICIT_LOAD]);
    }

    /* 10. Disable TUI-only rendering inits in headless acp mode */
    if (env_long("AGY_SLIM_DISABLE_TUI_INITS", acp ? 1 : 0) != 0) {
        static const int tui_syms[] = {
            SYM_CHROMA_STYLES_INIT, SYM_CHROMA_FMT_INIT,
            SYM_CHROMA_LEX_INIT, SYM_CHROMA_LEX_INIT0, SYM_CHROMA_LEX_INIT1, SYM_CHROMA_LEX_INIT2,
            SYM_GLAMOUR_STYLES_INIT, SYM_WINTER_INIT0,
            SYM_MTEX_INIT, SYM_TERMTEX_INIT, SYM_TERMTEX_INIT0,
            SYM_CLI_RENDER_INIT, SYM_CLI_RENDER_INIT0, SYM_CLI_RENDER_INIT1,
        };
        for (size_t i = 0; i < sizeof(tui_syms) / sizeof(tui_syms[0]); i++) {
            int s = tui_syms[i];
            if (sym_live(&sc, s)) {
                const char *short_name = strrchr(k_sym_names[s], '/');
                patch_void_ret(short_name ? short_name + 1 : k_sym_names[s], sym_live(&sc, s), sc.sym_size[s]);
            }
        }
    }

    /* 11. Opt-in aggressive patches (transcript_full skip, acp editDiff drop, fast TUI drip) */
    if (env_long("AGY_SLIM_SKIP_TRANSCRIPT_FULL", 0) != 0 && sym_live(&sc, SYM_WRITE_FULL_TRANSCRIPT)) {
        patch_nil_error("WriteFullTranscript", sym_live(&sc, SYM_WRITE_FULL_TRANSCRIPT), sc.sym_size[SYM_WRITE_FULL_TRANSCRIPT]);
    }
    if (env_long("AGY_SLIM_DROP_EDIT_DIFFS", 0) != 0 && sym_live(&sc, SYM_SET_EDIT_DIFF)) {
        patch_void_ret("acp/session.State.SetEditDiff", sym_live(&sc, SYM_SET_EDIT_DIFF), sc.sym_size[SYM_SET_EDIT_DIFF]);
    }
    long drip_ms = env_long("AGY_SLIM_FAST_DRIP_MS", 0);
    if (drip_ms > 0 && sym_live(&sc, SYM_TEXT_DRIP_START)) {
        patch_text_drip_ticker(sym_live(&sc, SYM_TEXT_DRIP_START), sc.sym_size[SYM_TEXT_DRIP_START], drip_ms);
    }

    /* 12. Go GC anti-thrashing + bounded memory + faster idle reclaim */
    long forcegc_sec = env_long("AGY_SLIM_FORCEGC_SEC", 25);
    if (forcegc_sec > 0 && sym_live(&sc, SYM_GC_TRIGGER_TEST)) {
        patch_forcegc_period(sym_live(&sc, SYM_GC_TRIGGER_TEST),
                             sc.sym_size[SYM_GC_TRIGGER_TEST],
                             (int64_t)forcegc_sec * 1000000000LL);
    }
    long memlimit_mb = env_long("AGY_SLIM_GOMEMLIMIT_MB", acp ? 256 : 384);
    if (memlimit_mb > 0 && sym_live(&sc, SYM_READ_GOMEMLIMIT)) {
        patch_default_gomemlimit(sym_live(&sc, SYM_READ_GOMEMLIMIT),
                                 sc.sym_size[SYM_READ_GOMEMLIMIT],
                                 (int64_t)memlimit_mb << 20);
    }

    /* 13. Fast level-1 request gzip + default 4 KiB threshold + opt-in ephemeral reminder suppression */
    if (env_long("AGY_SLIM_FAST_GZIP", 1) != 0 && sym_live(&sc, SYM_GZIPHTTP_INIT_FUNC1)) {
        patch_gzip_best_speed(sym_live(&sc, SYM_GZIPHTTP_INIT_FUNC1), sc.sym_size[SYM_GZIPHTTP_INIT_FUNC1]);
    }
    long gzip_min = env_long("AGY_SLIM_GZIP_MIN_BYTES", 4096);
    if (gzip_min > 0 && gzip_min <= INT32_MAX && sym_live(&sc, SYM_GZIP_MIN_BYTES)) {
        patch_gzip_min_bytes_default(sym_live(&sc, SYM_GZIP_MIN_BYTES),
                                     sc.sym_size[SYM_GZIP_MIN_BYTES], (int32_t)gzip_min);
    }
    if (env_long("AGY_SLIM_DISABLE_EPHEMERAL_HINTS", 0) != 0) {
        if (sym_live(&sc, SYM_BASH_HEURISTIC_TRIG))
            patch_bool_true_to_false("bashCommandHeuristic.IsTriggered",
                                     sym_live(&sc, SYM_BASH_HEURISTIC_TRIG),
                                     sc.sym_size[SYM_BASH_HEURISTIC_TRIG]);
        if (sym_live(&sc, SYM_INJECT_BROWSER_STATE))
            patch_void_ret("ephemeral.maybeInjectBrowserState",
                           sym_live(&sc, SYM_INJECT_BROWSER_STATE),
                           sc.sym_size[SYM_INJECT_BROWSER_STATE]);
    }

    /* 13b. Freeze per-conversation customization prompt pins (rules/skills/workflows/subagents) */
    if (env_long("AGY_SLIM_FREEZE_CUSTOMIZATIONS", 1) != 0 && sym_live(&sc, SYM_PROMPT_PINS_LOOKUP)) {
        patch_freeze_customization_prompt(sym_live(&sc, SYM_PROMPT_PINS_LOOKUP),
                                          sc.sym_size[SYM_PROMPT_PINS_LOOKUP]);
    }

    /* 13c. Tighter default image compression (media.DefaultCompressConfig in .noptrdata) */
    if (env_long("AGY_SLIM_MEDIA_COMPRESS", 1) != 0 && sym_live(&sc, SYM_MEDIA_COMPRESS_CFG)) {
        patch_media_compress_config(sym_live(&sc, SYM_MEDIA_COMPRESS_CFG),
                                    sc.sym_size[SYM_MEDIA_COMPRESS_CFG],
                                    (int64_t)env_long("AGY_SLIM_MEDIA_MAX_BYTES", 1572864),
                                    (int64_t)env_long("AGY_SLIM_MEDIA_MAX_SIDE", 1280),
                                    (int64_t)env_long("AGY_SLIM_MEDIA_JPEG_QUALITY", 75),
                                    (int64_t)env_long("AGY_SLIM_MEDIA_MIN_BYTES", 32768));
    }

    /* 13d. Skip redundant legacy IDE step rehydration on streamed updates */
    if (env_long("AGY_SLIM_DISABLE_REHYDRATION", 1) != 0) {
        if (sym_live(&sc, SYM_STREAM_CONV_UPDATES))
            patch_feature_bool_call("ServerBackend.StreamConversationUpdates",
                                    sym_live(&sc, SYM_STREAM_CONV_UPDATES),
                                    sc.sym_size[SYM_STREAM_CONV_UPDATES],
                                    "cli-disable-stream-conversation-updates-rehydration", 1);
        if (sym_live(&sc, SYM_CM_DISABLE_REHYDRATE))
            patch_bool_return("CascadeManager.shouldDisableRehydration",
                              sym_live(&sc, SYM_CM_DISABLE_REHYDRATE),
                              sc.sym_size[SYM_CM_DISABLE_REHYDRATE], 1);
    }

    /* 13e. Force-disable server-gated background profilers & samplers */
    if (env_long("AGY_SLIM_DISABLE_PROFILERS", 1) != 0) {
        if (sym_live(&sc, SYM_PROFILER_IS_ENABLED))
            patch_bool_return("profiling.Profiler.IsEnabled",
                              sym_live(&sc, SYM_PROFILER_IS_ENABLED),
                              sc.sym_size[SYM_PROFILER_IS_ENABLED], 0);
        if (sym_live(&sc, SYM_MEM_MON_ENABLED))
            patch_bool_return("Server.isConversationMemoryMonitorEnabled",
                              sym_live(&sc, SYM_MEM_MON_ENABLED),
                              sc.sym_size[SYM_MEM_MON_ENABLED], 0);
        if (sym_live(&sc, SYM_PRIMES_TRACING_FN))
            patch_feature_bool_call("CreateLanguageServerAndServe.func10",
                                    sym_live(&sc, SYM_PRIMES_TRACING_FN),
                                    sc.sym_size[SYM_PRIMES_TRACING_FN],
                                    "enable-primes-tracing", 0);
    }

    /* 14. W^X near-.text trampoline hooks: per-session workspace pin + unload-on-close + StepsSlice zero-clone */
    int want_pin_ws = (env_long("AGY_SLIM_PIN_WORKSPACE", acp ? 1 : 0) != 0 &&
                       sym_live(&sc, SYM_BUILD_WORKSPACE_PROMPT) != 0);
    int want_noclone_slice = (env_long("AGY_SLIM_NOCLONE_STEPS_SLICE", 1) != 0 &&
                              sym_live(&sc, SYM_DBTRAJ_LOAD_RANGE) &&
                              sym_live(&sc, SYM_DBTRAJ_STEPS_SLICE) &&
                              sym_live(&sc, SYM_PROTO_CLONE));
    int want_unload = (env_long("AGY_SLIM_UNLOAD_ON_CLOSE", acp ? 1 : 0) != 0 &&
                       sym_live(&sc, SYM_ACP_SESSION_CLOSE) &&
                       sym_live(&sc, SYM_CM_RELOAD_IF_LOADED) &&
                       sym_live(&sc, SYM_CM_LOAD_TRAJ) &&
                       sym_live(&sc, SYM_CM_ENSURE_LOADED) &&
                       sym_live(&sc, SYM_CM_NEW) &&
                       sym_live(&sc, SYM_RUNTIME_NEWPROC));
    if (want_pin_ws || want_unload || want_noclone_slice) {
        struct tramp_arena ta;
        uintptr_t text_lo = g_load_bias + secs.text_vaddr;
        uintptr_t text_hi = text_lo + secs.text_size;
        if (alloc_near_trampoline(text_lo, text_hi, &ta) == 0) {
            if (want_pin_ws) {
                install_workspace_pin_hook(&ta,
                                           sym_live(&sc, SYM_BUILD_WORKSPACE_PROMPT),
                                           sc.sym_size[SYM_BUILD_WORKSPACE_PROMPT]);
            }
            if (want_noclone_slice) {
                install_steps_slice_noclone_hook(&ta,
                                                 sym_live(&sc, SYM_DBTRAJ_LOAD_RANGE),
                                                 sc.sym_size[SYM_DBTRAJ_LOAD_RANGE],
                                                 sym_live(&sc, SYM_DBTRAJ_STEPS_SLICE),
                                                 sc.sym_size[SYM_DBTRAJ_STEPS_SLICE],
                                                 sym_live(&sc, SYM_PROTO_CLONE));
            }
            if (want_unload) {
                int ok = 0;
                if (install_cm_capture_hook(&ta, "CascadeManager.ensureTrajectoryLoaded",
                                            sym_live(&sc, SYM_CM_ENSURE_LOADED),
                                            sc.sym_size[SYM_CM_ENSURE_LOADED]) == 0 &&
                    install_cm_capture_hook(&ta, "CascadeManager.New",
                                            sym_live(&sc, SYM_CM_NEW),
                                            sc.sym_size[SYM_CM_NEW]) == 0 &&
                    install_reload_unload_guard(&ta,
                                                sym_live(&sc, SYM_CM_RELOAD_IF_LOADED),
                                                sc.sym_size[SYM_CM_RELOAD_IF_LOADED],
                                                sym_live(&sc, SYM_CM_LOAD_TRAJ)) == 0 &&
                    install_session_close_unload_hook(&ta,
                                                      sym_live(&sc, SYM_ACP_SESSION_CLOSE),
                                                      sc.sym_size[SYM_ACP_SESSION_CLOSE],
                                                      sym_live(&sc, SYM_RUNTIME_NEWPROC),
                                                      sym_live(&sc, SYM_CM_RELOAD_IF_LOADED)) == 0) {
                    ok = 1;
                }
                if (!ok) {
                    LOGF("unload-on-close hook setup incomplete");
                }
            }
            if (ta.used > 0) {
                seal_trampoline(&ta);
            }
        }
    }
}

/* ---- Periodic C heap trimmer thread ---- */
static void *trim_thread(void *arg) {
    long interval = (long)(intptr_t)arg;
    while (1) {
        sleep((unsigned int)interval);
        malloc_trim(0);
    }
    return NULL;
}

__attribute__((constructor))
static void agy_slim_init(void) {
    if (env_long("AGY_SLIM_DISABLE", 0) != 0) return;
    g_debug = (env_long("AGY_SLIM_DEBUG", 0) != 0);

    if (!is_target_exe()) return;

    strip_self_from_ld_preload();

    long arenas = env_long("AGY_SLIM_ARENAS", 2);
    if (arenas > 0) {
        mallopt(M_ARENA_MAX, (int)arenas);
    }
    mallopt(M_MMAP_THRESHOLD, 65536);
    mallopt(M_TRIM_THRESHOLD, 65536);

    apply_go_patches();

    long trim_sec = env_long("AGY_SLIM_TRIM_SEC", 15);
    if (trim_sec > 0) {
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&attr, 65536);
        pthread_create(&th, &attr, trim_thread, (void *)(intptr_t)trim_sec);
        pthread_attr_destroy(&attr);
    }
}
