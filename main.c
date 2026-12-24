// riscvlint driver: walk the executable sections of a riscv64 ELF,
// run the checks over each, and report findings.
//
// The exit status follows the grep convention: 0 for a clean scan, 1
// when any opportunity was found, 2 on a tool failure -- a bad
// invocation, an unreadable or malformed file, an allocation failure.
// Without the third value a CI job cannot tell a dirty scan from a
// broken run, and `riscvlint ./bianry && echo clean` reports a typo as
// a clean binary.

// realpath and strnlen, for the debug-file lookup; -std=c11 hides them.
#define _XOPEN_SOURCE 700

#include "riscvlint.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// === Minimal ELF64 definitions ===

#define EI_NIDENT     16
#define EI_CLASS      4
#define ELFMAG        "\x7f""ELF"
#define SELFMAG       4
#define ELFCLASS64    2
#define ET_REL        1
#define EM_RISCV      243
#define SHT_PROGBITS  1
#define SHT_SYMTAB    2
#define SHT_DYNSYM    11
#define SHT_RELA      4
#define SHT_NOBITS    8
#define SHF_WRITE     0x1
#define SHF_ALLOC     0x2
#define SHF_EXECINSTR 0x4
#define SHF_TLS       0x400
#define STT_FUNC      2
#define SHT_RISCV_ATTRIBUTES 0x70000003
#define EF_RISCV_RVC  0x1

typedef struct {
    unsigned char e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} Elf64_Shdr;

typedef struct {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} Elf64_Sym;

typedef struct {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
} Elf64_Rela;

#define R_RISCV_BRANCH     16
#define R_RISCV_JAL        17
#define R_RISCV_CALL       18
#define R_RISCV_CALL_PLT   19
#define R_RISCV_ADD16      34
#define R_RISCV_ADD32      35
#define R_RISCV_SUB16      38
#define R_RISCV_RVC_BRANCH 44
#define R_RISCV_RVC_JUMP   45

// ---- Tag_RISCV_arch ----
//
// The build attributes say which extensions the object was compiled for.
// Suggesting a Zba instruction to something built for plain rv64gc would
// be advice that does not assemble, so the Zb-shaped checks are gated on
// this rather than on what the corpus happened to use.
//
// Layout: 'A', then per-vendor subsections of
//   uint32 length, vendor name, then tagged sub-subsections of
//   byte tag, uint32 size, attributes.
// An attribute is a ULEB128 tag followed by a ULEB128 value when the tag
// is even and a NUL-terminated string when it is odd; Tag_RISCV_arch is
// 5, so it is a string.

static uint64_t read_uleb(const uint8_t **p, const uint8_t *end)
{
    uint64_t v = 0;
    unsigned shift = 0;
    while (*p < end) {
        uint8_t b = *(*p)++;
        if (shift < 64) v |= (uint64_t)(b & 0x7f) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
    }
    return v;
}

static const char *find_arch_string(const uint8_t *base, size_t map_len,
                                    const Elf64_Ehdr *eh)
{
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_RISCV_ATTRIBUTES) continue;
        if (sh[i].sh_offset > map_len ||
            sh[i].sh_size > map_len - sh[i].sh_offset || sh[i].sh_size < 5)
            continue;
        const uint8_t *p = base + sh[i].sh_offset;
        const uint8_t *end = p + sh[i].sh_size;
        if (*p++ != 'A') continue;
        while (p + 4 <= end) {
            uint32_t sublen;
            memcpy(&sublen, p, 4);
            if (sublen < 5 || p + sublen > end) break;
            const uint8_t *sub_end = p + sublen;
            const uint8_t *q = p + 4;
            const uint8_t *vendor = q;
            while (q < sub_end && *q) q++;
            if (q >= sub_end) break;
            q++;  // past the NUL
            if (strcmp((const char *)vendor, "riscv") != 0) {
                p = sub_end;
                continue;
            }
            while (q + 5 <= sub_end) {
                uint8_t tag = *q;
                uint32_t size;
                memcpy(&size, q + 1, 4);
                if (size < 5 || q + size > sub_end) break;
                const uint8_t *attr_end = q + size;
                const uint8_t *a = q + 5;
                if (tag != 1) { q = attr_end; continue; }   // Tag_File only
                while (a < attr_end) {
                    uint64_t t = read_uleb(&a, attr_end);
                    if (t & 1) {                    // odd tags carry a string
                        const char *str = (const char *)a;
                        while (a < attr_end && *a) a++;
                        if (a < attr_end) a++;
                        if (t == 5) return str;     // Tag_RISCV_arch
                    } else {
                        read_uleb(&a, attr_end);
                    }
                }
                q = attr_end;
            }
            p = sub_end;
        }
    }
    return NULL;
}

// The section called NAME, when its contents lie inside the file.
static const Elf64_Shdr *section_named(const uint8_t *base, size_t map_len,
                                       const Elf64_Ehdr *eh, const char *name)
{
    if (eh->e_shstrndx >= eh->e_shnum) return NULL;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    const Elf64_Shdr *ss = &sh[eh->e_shstrndx];
    if (ss->sh_offset > map_len || ss->sh_size > map_len - ss->sh_offset ||
        ss->sh_size == 0 || base[ss->sh_offset + ss->sh_size - 1] != '\0')
        return NULL;
    const char *shstr = (const char *)(base + ss->sh_offset);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_name >= ss->sh_size ||
            strcmp(shstr + sh[i].sh_name, name) != 0)
            continue;
        if (sh[i].sh_type == SHT_NOBITS || sh[i].sh_offset > map_len ||
            sh[i].sh_size > map_len - sh[i].sh_offset)
            return NULL;
        return &sh[i];
    }
    return NULL;
}

// A kernel module declares no arch: Kbuild passes -mno-riscv-attribute.
// Its baseline is still known: rv64ima, plus C under CONFIG_RISCV_ISA_C,
// which e_flags records. The kernel reaches Zb*, Zacas and the rest only
// through alternatives, so a check gated on them would suggest code the
// kernel cannot run unpatched.
static bool is_kernel_module(const uint8_t *base, size_t map_len,
                             const Elf64_Ehdr *eh)
{
    return eh->e_type == ET_REL &&
           section_named(base, map_len, eh, ".modinfo") != NULL;
}

// ---- separate debug files ----
//
// Fedora's debuginfo split moves .riscv.attributes, with .comment, out of
// the shipped binary and into its -debuginfo file, which leaves 123 of
// the 126 binaries surveyed declaring nothing. The debug file is found
// the way gdb finds it: by build ID under the debug directory, then by
// .gnu_debuglink beside the binary, in its .debug/, and under the debug
// directory. A candidate counts only if its build ID matches, or failing
// that its CRC does -- a stale debug file would declare the wrong arch.

static const char *debug_dir = "/usr/lib/debug";

typedef struct {
    const uint8_t *base;
    size_t len;
} mapped_file;

static bool map_riscv_elf(const char *path, mapped_file *m)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    struct stat st;
    void *b = MAP_FAILED;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size >= (off_t)sizeof(Elf64_Ehdr))
        b = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (b == MAP_FAILED) return false;
    size_t len = (size_t)st.st_size;
    const Elf64_Ehdr *eh = b;
    if (memcmp(b, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_RISCV ||
        eh->e_shoff > len ||
        (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > len - eh->e_shoff) {
        munmap(b, len);
        return false;
    }
    m->base = b;
    m->len = len;
    return true;
}

// The descriptor of the NT_GNU_BUILD_ID note.
static const uint8_t *build_id(const uint8_t *base, size_t map_len,
                               const Elf64_Ehdr *eh, size_t *len)
{
    const Elf64_Shdr *s = section_named(base, map_len, eh,
                                        ".note.gnu.build-id");
    if (!s || s->sh_size < 16) return NULL;
    const uint8_t *p = base + s->sh_offset;
    uint32_t namesz, descsz, type;
    memcpy(&namesz, p, 4);
    memcpy(&descsz, p + 4, 4);
    memcpy(&type, p + 8, 4);
    if (type != 3 || namesz != 4 || memcmp(p + 12, "GNU", 4) != 0 ||
        descsz == 0 || descsz > s->sh_size - 16)
        return NULL;
    *len = descsz;
    return p + 16;
}

// The CRC-32 .gnu_debuglink carries: zlib's, over the whole debug file.
static uint32_t debuglink_crc(const uint8_t *p, size_t n)
{
    static uint32_t table[256];
    if (!table[1])
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = c & 1 ? 0xedb88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
    uint32_t c = 0xffffffffu;
    while (n--) c = table[(c ^ *p++) & 0xff] ^ (c >> 8);
    return c ^ 0xffffffffu;
}

// Tag_RISCV_arch from the debug file CAND, copied into OUT. ID is the
// binary's build ID, or NULL; CRC is the debuglink's, or NULL when CAND
// came from the build ID and so must match it.
static bool debug_candidate(const char *cand, const uint8_t *id, size_t idlen,
                            const uint32_t *crc, char *out, size_t out_len)
{
    mapped_file d;
    if (!map_riscv_elf(cand, &d)) return false;
    const Elf64_Ehdr *deh = (const Elf64_Ehdr *)d.base;
    size_t dlen;
    const uint8_t *did = build_id(d.base, d.len, deh, &dlen);
    bool same_id = id && did && dlen == idlen && memcmp(id, did, idlen) == 0;
    bool ok = crc ? (id && did ? same_id
                               : debuglink_crc(d.base, d.len) == *crc)
                  : same_id;
    const char *arch = ok ? find_arch_string(d.base, d.len, deh) : NULL;
    ok = arch && strlen(arch) < out_len;
    if (ok) strcpy(out, arch);
    munmap((void *)d.base, d.len);
    return ok;
}

// The arch the binary's separate debug file declares, copied into ARCH;
// the file's path goes in FOUND. False when there is none to be had.
static bool debug_arch_string(const char *path, const uint8_t *base,
                              size_t map_len, const Elf64_Ehdr *eh,
                              char *arch, size_t arch_len,
                              char *found, size_t found_len)
{
    if (!debug_dir[0]) return false;
    size_t idlen = 0;
    const uint8_t *id = build_id(base, map_len, eh, &idlen);
    if (id && idlen >= 2) {
        int n = snprintf(found, found_len, "%s/.build-id/%02x/", debug_dir,
                         id[0]);
        for (size_t i = 1; i < idlen && n > 0 && (size_t)n < found_len; i++)
            n += snprintf(found + n, found_len - n, "%02x", id[i]);
        if (n > 0 && (size_t)n < found_len &&
            (size_t)snprintf(found + n, found_len - n, ".debug") <
                found_len - n &&
            debug_candidate(found, id, idlen, NULL, arch, arch_len))
            return true;
    }

    const Elf64_Shdr *s = section_named(base, map_len, eh, ".gnu_debuglink");
    if (!s) return false;
    const char *name = (const char *)(base + s->sh_offset);
    size_t nlen = strnlen(name, s->sh_size);
    size_t crc_at = (nlen + 4) & ~(size_t)3;
    if (nlen == 0 || nlen == s->sh_size || crc_at + 4 > s->sh_size ||
        strchr(name, '/'))
        return false;
    uint32_t crc;
    memcpy(&crc, base + s->sh_offset + crc_at, 4);

    // The binary's own directory, with symlinks resolved as gdb does.
    char *real = realpath(path, NULL);
    const char *p = real ? real : path;
    const char *slash = strrchr(p, '/');
    char dir[4096];
    int dn = slash ? snprintf(dir, sizeof dir, "%.*s", (int)(slash - p), p)
                   : snprintf(dir, sizeof dir, ".");
    free(real);
    if (dn < 0 || (size_t)dn >= sizeof dir) return false;
    const char *forms[] = { "%s%s/%s", "%s%s/.debug/%s", "%s%s/%s" };
    for (int k = 0; k < 3; k++) {
        const char *root = k == 2 ? debug_dir : "";
        // Under the debug directory the path is the binary's absolute one.
        if (k == 2 && dir[0] != '/') break;
        int n = snprintf(found, found_len, forms[k], root, dir, name);
        if (n > 0 && (size_t)n < found_len &&
            debug_candidate(found, id, idlen, &crc, arch, arch_len))
            return true;
    }
    return false;
}

// ---- reporting ----

typedef struct {
    const char *title;
    uint64_t count;
} tally_entry;

// One entry per finding class that actually fired. The table grows instead
// of stopping at a fixed bound: a dropped class leaves the summary silently
// disagreeing with the total below it, and the bound is easy to outgrow
// without noticing when a check is added.
static tally_entry *tally;
static size_t ntitles, ntitles_cap;
// -v: print each opportunity as it is found, ahead of the by-type
// summary. Off by default, which is armlint's and x86lint's polarity
// and the only one that makes a bare invocation useful: libxul has
// 567,706 findings, and printing them plus their disassembly is not a
// report anyone asked for. `-q` asks for that default and is kept as a
// no-op so the corpus-scale invocations that passed it still work.
static bool verbose;
// -i: report which extensions the binary uses instead of what it could
// drop. It replaces the lint scan rather than adding to it -- the two
// answer different questions and nothing in the census is a finding.
static bool census_mode;
// -r: a register census -- which registers the code names, in what role
// and at what width, and how many four-byte instructions a compressed
// form would have held but for a register outside x8-x15. A replacement
// like -i, and combinable with it: both describe the file.
static bool regs_mode;
// -m replaces what the object declares, in both directions: it enables a
// gated check against a declaration that omits the extension ("what
// would rebuilding for RVA23 buy me?") and disables one against an
// object that declares nothing ("this Go binary is going on rv64gc
// hardware"). Neither is expressible if the flag merely unions.
static unsigned forced_exts;
static bool have_forced;
// -a: opt into an audit, a report about the code that proposes no
// rewrite. Additional rather than a replacement, like -c: audit findings
// join the summary and count toward the exit status, and the by-value
// tables below the summary are theirs.
static unsigned audits;
// -c: also report the constants the code materializes, tallied by value
// and ranked by what they cost. An additional report rather than a
// replacement, as armlint's is: it answers a question about the binary
// that the findings do not.
static bool cchain_mode;
static bool literals_mode;
// -k: also count what the link left indirect -- the calls through the
// PLT and the loads from the GOT.
static bool linkage_mode;
// -u: report the instruction pairs a fusing core would issue as one, and
// the near misses, instead of the lint scan. A replacement like -i, for
// the same reason: it describes the code for a core rather than
// proposing rewrites of it, and a pair that fuses is not a finding.
static bool fusion_mode;
// --json: the findings as a document keyed by absolute address instead
// of the human report. It replaces that report rather than adding to
// it, so the notes and the summary stay off stdout under it.
static bool json_mode;
static uint64_t total_findings;
static uint64_t total_insns;
// Bytes the scan stepped over without linting: halfwords this capstone
// build could not decode. Reported so that a resynchronized sweep of a
// data-laden section is not read as a clean one.
static uint64_t total_skipped;

// ---- the by-function tally ----
//
// A whole-binary count says how much there is; this says where to
// start. Keyed by the name the -v annotation prints, so the two cannot
// disagree about which function a finding is in.
//
// A hash rather than the by-type table's linear scan: that one has one
// entry per check and this has one per function with a finding, which
// in `gh` is tens of thousands against 1,358,204 findings.
typedef struct {
    char *name;             // owned: the file is unmapped before printing
    uint64_t count;
} func_entry;

static func_entry *func_tally;
static size_t func_cap, func_used;
// Findings the symbol tables and Go's table both place under no
// function: code before a section's first symbol, or past the end of a
// sized one. Counted apart rather than attributed to the nearest
// neighbour, which would be a guess dressed as a fact.
static uint64_t func_unattributed;

static uint64_t name_hash(const char *s)
{
    uint64_t h = 0xcbf29ce484222325ull;             // FNV-1a
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= *p;
        h *= 0x100000001b3ull;
    }
    return h;
}

static bool func_tally_grow(void)
{
    size_t cap = func_cap ? func_cap * 2 : 1024;
    func_entry *old = func_tally;
    size_t old_cap = func_cap;
    func_entry *grown = calloc(cap, sizeof *grown);
    if (!grown) return false;
    func_tally = grown;
    func_cap = cap;
    func_used = 0;
    for (size_t i = 0; i < old_cap; i++) {
        if (!old[i].name) continue;
        // Rehash by moving the owned pointer rather than copying the
        // string again.
        size_t j = name_hash(old[i].name) & (cap - 1);
        while (func_tally[j].name) j = (j + 1) & (cap - 1);
        func_tally[j] = old[i];
        func_used++;
    }
    free(old);
    return true;
}

static void func_tally_add(const char *name)
{
    if (func_used * 10 >= func_cap * 7 && !func_tally_grow()) {
        fprintf(stderr, "out of memory tallying functions\n");
        exit(2);
    }
    size_t i = name_hash(name) & (func_cap - 1);
    while (func_tally[i].name) {
        if (strcmp(func_tally[i].name, name) == 0) {
            func_tally[i].count++;
            return;
        }
        i = (i + 1) & (func_cap - 1);
    }
    // The name points into the mapped file, which is unmapped before
    // the summary prints, so it has to be copied. Written out rather
    // than reaching for strdup, which -std=c11 does not declare.
    size_t len = strlen(name);
    char *owned = malloc(len + 1);
    if (owned) memcpy(owned, name, len + 1);
    if (!owned) {
        fprintf(stderr, "out of memory tallying functions\n");
        exit(2);
    }
    func_tally[i].name = owned;
    func_tally[i].count = 1;
    func_used++;
}

static int cmp_func(const void *a, const void *b)
{
    const func_entry *fa = a, *fb = b;
    if (fa->count != fb->count) return fb->count > fa->count ? 1 : -1;
    return strcmp(fa->name, fb->name);
}

#define FUNC_TOP 10

static void func_tally_print(void)
{
    // Nothing to attribute against -- a Debian C++ or Rust binary --
    // leaves this out rather than printing one row saying so.
    if (!func_used) return;

    func_entry *rows = malloc(func_used * sizeof *rows);
    if (!rows) return;
    size_t n = 0;
    for (size_t i = 0; i < func_cap; i++)
        if (func_tally[i].name) rows[n++] = func_tally[i];
    qsort(rows, n, sizeof rows[0], cmp_func);

    printf("Optimization opportunities by function:\n");
    size_t shown = n < FUNC_TOP ? n : FUNC_TOP;
    for (size_t i = 0; i < shown; i++)
        printf("%8" PRIu64 "  %s\n", rows[i].count, rows[i].name);
    if (n > shown) {
        uint64_t rest = 0;
        for (size_t i = shown; i < n; i++) rest += rows[i].count;
        printf("%8" PRIu64 "  in %zu more function%s\n", rest, n - shown,
               n - shown == 1 ? "" : "s");
    }
    if (func_unattributed)
        printf("%8" PRIu64 "  outside every function range\n",
               func_unattributed);
    printf("\n");
    free(rows);
}

static void tally_add(const char *title)
{
    for (size_t i = 0; i < ntitles; i++)
        if (strcmp(tally[i].title, title) == 0) { tally[i].count++; return; }
    if (ntitles == ntitles_cap) {
        size_t cap = ntitles_cap ? ntitles_cap * 2 : 32;
        tally_entry *grown = realloc(tally, cap * sizeof *grown);
        if (!grown) {
            fprintf(stderr, "out of memory tallying findings\n");
            exit(2);
        }
        tally = grown;
        ntitles_cap = cap;
    }
    tally[ntitles].title = title;
    tally[ntitles].count = 1;
    ntitles++;
}

// ---- the audits' by-value tally ----
//
// An -a imm or -a const finding carries the constant it judged, and a
// by-type count of them says nothing a reader can act on: the worklist
// is the constants, most frequent first. Keyed by (kind, width, fit,
// value); a hash, like the by-function table, since libxul holds
// thousands of distinct values.
typedef struct {
    unsigned kind;
    char width;
    bool fit;
    bool used;
    int64_t value;
    uint64_t count;
} audit_entry;

static audit_entry *audit_tally;
static size_t audit_cap, audit_used;
static uint64_t audit_dropped;

static uint64_t audit_hash(unsigned kind, char width, bool fit, int64_t value)
{
    uint64_t h = (uint64_t)value * 0x9e3779b97f4a7c15ull;
    h ^= ((uint64_t)kind << 16) | ((uint64_t)(unsigned char)width << 8) |
         (fit ? 1u : 0u);
    h *= 0x100000001b3ull;
    return h ^ (h >> 29);
}

static bool audit_tally_grow(void)
{
    size_t cap = audit_cap ? audit_cap * 2 : 1024;
    audit_entry *grown = calloc(cap, sizeof *grown);
    if (!grown) return false;
    for (size_t i = 0; i < audit_cap; i++) {
        const audit_entry *e = &audit_tally[i];
        if (!e->used) continue;
        size_t j = audit_hash(e->kind, e->width, e->fit, e->value) & (cap - 1);
        while (grown[j].used) j = (j + 1) & (cap - 1);
        grown[j] = *e;
    }
    free(audit_tally);
    audit_tally = grown;
    audit_cap = cap;
    return true;
}

static void audit_tally_add(const riscvlint_finding *f)
{
    if (audit_used * 10 >= audit_cap * 7 && !audit_tally_grow()) {
        // Counted rather than fatal: the scan's own findings are intact,
        // and the table says how many it could not place.
        audit_dropped++;
        return;
    }
    size_t i = audit_hash(f->audit_kind, f->audit_width, f->audit_fit,
                          f->audit_value) & (audit_cap - 1);
    while (audit_tally[i].used) {
        audit_entry *e = &audit_tally[i];
        if (e->kind == f->audit_kind && e->width == f->audit_width &&
            e->fit == f->audit_fit && e->value == f->audit_value) {
            e->count++;
            return;
        }
        i = (i + 1) & (audit_cap - 1);
    }
    audit_tally[i].kind = f->audit_kind;
    audit_tally[i].width = f->audit_width;
    audit_tally[i].fit = f->audit_fit;
    audit_tally[i].value = f->audit_value;
    audit_tally[i].count = 1;
    audit_tally[i].used = true;
    audit_used++;
}

// Most frequent first, ties by value, so the two renderings of one
// constant sit together.
static int cmp_audit(const void *a, const void *b)
{
    const audit_entry *ea = a, *eb = b;
    if (ea->count != eb->count) return eb->count > ea->count ? 1 : -1;
    if (ea->value != eb->value) return ea->value < eb->value ? -1 : 1;
    if (ea->kind != eb->kind) return ea->kind < eb->kind ? -1 : 1;
    return (int)ea->width - (int)eb->width;
}

// The three tables: the misfits within one step of an immediate form,
// the misfits beyond it, and the constants that fit.
typedef enum { AUDIT_NEAR, AUDIT_FAR, AUDIT_FIT } audit_part;

static bool audit_in_part(const audit_entry *e, audit_part part)
{
    if (e->fit) return part == AUDIT_FIT;
    bool near = riscvlint_audit_reachable(e->kind, e->value);
    return part == (near ? AUDIT_NEAR : AUDIT_FAR);
}

#define AUDIT_TOP 40

static void audit_table_print(const char *title, const audit_entry *rows,
                              size_t n, audit_part part)
{
    size_t total = 0;
    for (size_t i = 0; i < n; i++)
        if (audit_in_part(&rows[i], part)) total++;
    if (!total) return;
    printf("%s:\n", title);
    size_t shown = 0;
    for (size_t i = 0; i < n && shown < AUDIT_TOP; i++) {
        if (!audit_in_part(&rows[i], part)) continue;
        char hint[112];
        riscvlint_audit_hint(rows[i].kind, rows[i].fit, rows[i].value, hint,
                             sizeof hint);
        printf("%8" PRIu64 "  %-14s %c  %-12" PRId64 " %s\n", rows[i].count,
               riscvlint_audit_kind_name(rows[i].kind), rows[i].width,
               rows[i].value, hint);
        shown++;
    }
    if (total > shown)
        printf("          (%zu more distinct values)\n", total - shown);
    printf("\n");
}

// Printed below the by-type and by-function summaries, and only when an
// audit found anything, so the usual run is unchanged. The misfits come
// as two tables because a real corpus is dominated by constants no
// renumbering reaches -- tags, hashes, INT64_MIN as an enum niche --
// which would otherwise bury the worklist: first the constants within
// one step of an encodable neighbour, then the rest, each with what
// would have encoded. The constant audit's table follows, with what did.
static void audit_tally_print(void)
{
    if (!audit_used && !audit_dropped) return;
    audit_entry *rows = malloc((audit_used ? audit_used : 1) * sizeof *rows);
    if (!rows) {
        printf("Constants by value (-a): %zu distinct values (table not "
               "printed: out of memory)\n\n", audit_used);
        return;
    }
    size_t n = 0;
    for (size_t i = 0; i < audit_cap; i++)
        if (audit_tally[i].used) rows[n++] = audit_tally[i];
    qsort(rows, n, sizeof rows[0], cmp_audit);
    audit_table_print("Immediate misfits by value (-a imm), within one step "
                      "of an immediate form", rows, n, AUDIT_NEAR);
    audit_table_print("Immediate misfits by value (-a imm), beyond one step "
                      "(informational)", rows, n, AUDIT_FAR);
    audit_table_print("Constants with an immediate form, by value (-a const)",
                      rows, n, AUDIT_FIT);
    if (audit_dropped)
        printf("          (%" PRIu64 " audit findings not tallied: the table "
               "could not grow)\n\n", audit_dropped);
    free(rows);
}

// ---- Go's pclntab ----
//
// A Go binary carries nothing this driver could attribute a finding
// against: `golang-1.26-go--compile` has zero STT_FUNC symbols, and no
// corpus object has a `.symtab` at all. Its runtime's own function
// table does survive the strip, because traceback needs it, and it is
// what names the Go half of the corpus -- 12 of 29 objects, the largest
// cohort here.
//
// The layout is runtime.pcHeader (runtime/symtab.go) followed by the
// regions its offsets name. Only two of them are needed for a name: the
// functab, an array of nfunc+1 {uint32 entryoff, uint32 funcoff} pairs
// sorted by entryoff, and funcnametab, which the `_func` record at each
// funcoff indexes with its second field.

#define GO_PCLN_MAGIC_118 0xfffffff0u   // Go 1.18 and 1.19
#define GO_PCLN_MAGIC_120 0xfffffff1u   // Go 1.20 and later

typedef struct {
    const uint8_t *functab;     // nfunc+1 entries, 8 bytes each
    const uint8_t *funcdata;    // the _func records funcoff indexes
    size_t funcdata_len;
    const char *funcname;       // funcnametab
    size_t funcname_len;
    uint64_t nfunc;
    uint64_t text;              // what entryoff is relative to
    bool valid;
} go_functab;

static uint32_t go_u32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

// entryoff and funcoff of functab entry `i`, which may be the sentinel
// at index nfunc.
static void go_entry(const go_functab *g, uint64_t i, uint32_t *entryoff,
                     uint32_t *funcoff)
{
    *entryoff = go_u32(g->functab + i * 8);
    *funcoff = go_u32(g->functab + i * 8 + 4);
}

// The name at a functab index, or NULL where the record or the string
// is out of bounds. The `_func` record's first two fields are entryOff
// (uint32) and nameOff (int32 into funcnametab); they have been the
// first two since Go 1.18 and are all a name needs.
static const char *go_name(const go_functab *g, uint64_t i)
{
    uint32_t entryoff, funcoff;
    go_entry(g, i, &entryoff, &funcoff);
    if (funcoff > g->funcdata_len || g->funcdata_len - funcoff < 8)
        return NULL;
    uint32_t nameoff = go_u32(g->funcdata + funcoff + 4);
    if (nameoff >= g->funcname_len) return NULL;
    // The region must hold a terminator, or the name runs off the end.
    if (!memchr(g->funcname + nameoff, '\0', g->funcname_len - nameoff))
        return NULL;
    return g->funcname + nameoff;
}

// Walk every entry once and refuse the table unless all of it holds
// together. A header field this driver cannot sanity-check is a wrong
// function name on every finding in the file, which is worse than no
// name: the whole point of the annotation is to be trusted.
static bool go_validate(const go_functab *g, const uint8_t *base,
                        const Elf64_Ehdr *eh)
{
    uint32_t prev = 0;
    for (uint64_t i = 0; i <= g->nfunc; i++) {
        uint32_t entryoff, funcoff;
        go_entry(g, i, &entryoff, &funcoff);
        if (i && entryoff < prev) return false;      // the runtime binary
        prev = entryoff;                             // searches it sorted
        if (i == g->nfunc) break;                    // sentinel: no record
        if (!go_name(g, i)) return false;
    }
    // Every function has to land in an executable section, which is
    // what catches a wrong text base: the offsets are small and a base
    // that is off by the load address puts all of them nowhere.
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    uint64_t lo = g->text, hi = g->text + prev;
    if (hi < lo) return false;
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if ((sh[i].sh_flags & SHF_EXECINSTR) == 0) continue;
        if (sh[i].sh_type != SHT_PROGBITS) continue;
        if (lo >= sh[i].sh_addr && hi <= sh[i].sh_addr + sh[i].sh_size)
            return true;
    }
    return false;
}

static go_functab go_read(const uint8_t *base, size_t map_len,
                          const Elf64_Ehdr *eh)
{
    go_functab g;
    memset(&g, 0, sizeof g);

    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    const Elf64_Shdr *pcln = NULL, *text = NULL;
    const char *shstr = NULL;
    size_t shstr_len = 0;
    if (eh->e_shstrndx < eh->e_shnum) {
        const Elf64_Shdr *s = &sh[eh->e_shstrndx];
        if (s->sh_offset < map_len && s->sh_size &&
            s->sh_size <= map_len - s->sh_offset &&
            base[s->sh_offset + s->sh_size - 1] == '\0') {
            shstr = (const char *)(base + s->sh_offset);
            shstr_len = s->sh_size;
        }
    }
    if (!shstr) return g;
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_name >= shstr_len) continue;
        const char *name = shstr + sh[i].sh_name;
        if (sh[i].sh_offset > map_len ||
            sh[i].sh_size > map_len - sh[i].sh_offset)
            continue;
        if (strcmp(name, ".gopclntab") == 0) pcln = &sh[i];
        else if (strcmp(name, ".text") == 0) text = &sh[i];
    }
    // Found by section name only. x86lint also scans the data sections
    // for the header, which is what a binary whose section names were
    // stripped needs; every Go object in this corpus names it, so that
    // is a measurement away rather than written on spec.
    if (!pcln || pcln->sh_size < 72) return g;

    const uint8_t *h = base + pcln->sh_offset;
    uint32_t magic = go_u32(h);
    if (magic != GO_PCLN_MAGIC_118 && magic != GO_PCLN_MAGIC_120) return g;
    if (h[4] || h[5]) return g;                     // pad1, pad2
    unsigned min_lc = h[6], ptr_size = h[7];
    // riscv64 is 8-byte pointers, and minLC is 2 with the C extension
    // and 4 without -- both appear in this corpus.
    if (ptr_size != 8 || (min_lc != 2 && min_lc != 4)) return g;

    uint64_t f[8];
    for (unsigned i = 0; i < 8; i++) memcpy(&f[i], h + 8 + i * 8, 8);
    // f[] is nfunc, nfiles, textStart, funcnameOffset, cuOffset,
    // filetabOffset, pctabOffset, pclnOffset.
    uint64_t nfunc = f[0], text_start = f[2], funcname_off = f[3];
    uint64_t cu_off = f[4], pcln_off = f[7];
    if (!nfunc || nfunc > (1u << 24)) return g;
    if (funcname_off >= cu_off || cu_off > pcln->sh_size) return g;
    if (pcln_off >= pcln->sh_size) return g;
    // nfunc+1 entries: the last is a sentinel carrying the end of the
    // text the table covers.
    if ((pcln->sh_size - pcln_off) / 8 < nfunc + 1) return g;

    g.functab = h + pcln_off;
    g.funcdata = h + pcln_off;
    g.funcdata_len = pcln->sh_size - pcln_off;
    g.funcname = (const char *)(h + funcname_off);
    g.funcname_len = cu_off - funcname_off;
    g.nfunc = nfunc;

    // The header's textStart is not to be trusted: of this corpus's Go
    // objects it is 0 in `gofmt` and `compile` and right in `gh`, so
    // two thirds of them would place every function at the bottom of
    // the address space. Try it when it is set, then the section
    // layout, and take whichever the whole table validates against --
    // entryoff 0 is the first function either way.
    uint64_t candidates[2];
    unsigned ncand = 0;
    if (text_start) candidates[ncand++] = text_start;
    if (text && text->sh_addr) candidates[ncand++] = text->sh_addr;
    for (unsigned i = 0; i < ncand; i++) {
        g.text = candidates[i];
        if (go_validate(&g, base, eh)) {
            g.valid = true;
            return g;
        }
    }
    memset(&g, 0, sizeof g);
    return g;
}

// Nearest preceding Go function, bounded by where the next one starts.
static const char *go_symbolize(const go_functab *g, uint64_t addr,
                                uint64_t *delta)
{
    if (!g->valid || addr < g->text) return NULL;
    uint64_t off = addr - g->text;
    if (off > 0xffffffffu) return NULL;

    // The last entry whose entryoff does not pass `off`. The sentinel
    // at nfunc is the end of the covered text, so an address at or past
    // it belongs to no function.
    uint64_t lo = 0, hi = g->nfunc;             // invariant: answer < hi
    while (hi - lo > 1) {
        uint64_t mid = lo + (hi - lo) / 2;
        uint32_t entryoff, funcoff;
        go_entry(g, mid, &entryoff, &funcoff);
        if (entryoff <= off) lo = mid;
        else hi = mid;
    }
    uint32_t entryoff, funcoff;
    go_entry(g, lo, &entryoff, &funcoff);
    if (entryoff > off) return NULL;
    uint32_t sentinel, unused;
    go_entry(g, g->nfunc, &sentinel, &unused);
    if (off >= sentinel) return NULL;

    // Go's riscv64 linker emits a `$x<arch string>` entry beside each
    // cgo function -- the ISA mapping symbol, sharing its address and
    // sorting after it. 12 of gh's 32,233 entries and 12 of restic's,
    // and naming a finding after one would be absurd, so step back off
    // them to the function they mark.
    while (lo > 0) {
        const char *name = go_name(g, lo);
        if (name && name[0] != '$') break;
        uint32_t prev_entry, prev_func;
        go_entry(g, lo - 1, &prev_entry, &prev_func);
        if (prev_entry != entryoff) break;      // a different function
        lo--;
    }
    const char *name = go_name(g, lo);
    if (!name || !name[0] || name[0] == '$') return NULL;
    go_entry(g, lo, &entryoff, &funcoff);
    *delta = off - entryoff;
    return name;
}

// ---- mapping symbols ----

// A `$d` or `$x` mapping symbol: where data or code starts in an
// executable section, as an offset into it.
typedef struct {
    unsigned shndx;
    uint64_t off;
    bool data;
} map_sym;

static int cmp_map_sym(const void *a, const void *b)
{
    const map_sym *x = a, *y = b;
    if (x->shndx != y->shndx) return x->shndx < y->shndx ? -1 : 1;
    if (x->off != y->off) return x->off < y->off ? -1 : 1;
    return y->data - x->data;   // at a tie, code wins
}

// The file's mapping symbols sorted by section and offset, read once
// rather than per section: a relocatable object can have thousands of
// sections. NULL, with *n 0, when no section has a `$d`.
static map_sym *map_syms_read(const uint8_t *base, size_t map_len,
                              const Elf64_Ehdr *eh, size_t *n)
{
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    map_sym *m = NULL;
    size_t cap = 0;
    bool any_data = false;
    *n = 0;
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_SYMTAB || sh[i].sh_link >= eh->e_shnum ||
            sh[i].sh_entsize != sizeof(Elf64_Sym))
            continue;
        const Elf64_Shdr *str = &sh[sh[i].sh_link];
        if (sh[i].sh_offset > map_len ||
            sh[i].sh_size > map_len - sh[i].sh_offset ||
            str->sh_offset > map_len || str->sh_size > map_len - str->sh_offset)
            continue;
        const Elf64_Sym *y = (const Elf64_Sym *)(base + sh[i].sh_offset);
        const char *names = (const char *)(base + str->sh_offset);
        size_t ny = sh[i].sh_size / sizeof *y;
        for (size_t j = 0; j < ny; j++) {
            unsigned k = y[j].st_shndx;
            if (k >= eh->e_shnum || !(sh[k].sh_flags & SHF_EXECINSTR) ||
                y[j].st_name >= str->sh_size ||
                str->sh_size - y[j].st_name < 3)
                continue;
            const char *nm = names + y[j].st_name;
            bool data = nm[0] == '$' && nm[1] == 'd' &&
                        (nm[2] == '\0' || nm[2] == '.');
            if (!data && !(nm[0] == '$' && nm[1] == 'x')) continue;
            if (y[j].st_value < sh[k].sh_addr ||
                y[j].st_value - sh[k].sh_addr >= sh[k].sh_size)
                continue;
            if (*n == cap) {
                size_t grown = cap ? 2 * cap : 256;
                map_sym *g = realloc(m, grown * sizeof *g);
                if (!g) break;
                m = g;
                cap = grown;
            }
            m[*n].shndx = k;
            m[*n].off = y[j].st_value - sh[k].sh_addr;
            m[*n].data = data;
            any_data |= data;
            (*n)++;
        }
    }
    if (!any_data) {
        free(m);
        *n = 0;
        return NULL;
    }
    qsort(m, *n, sizeof *m, cmp_map_sym);
    return m;
}

// Section `self`'s data as offset pairs for
// riscvlint_state_set_section_data: each `$d` up to the next `$x` or
// the end. Code until the first symbol. Returns the pair count.
static size_t data_ranges(const map_sym *m, size_t n, unsigned self,
                          uint64_t size, uint64_t **out)
{
    *out = NULL;
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (m[mid].shndx < self) lo = mid + 1;
        else hi = mid;
    }
    size_t count = 0;
    uint64_t start = 0;
    bool in_data = false;
    for (size_t i = lo; i <= n; i++) {
        bool end = i == n || m[i].shndx != self;
        if (!end && m[i].data == in_data) continue;
        if (in_data) {
            uint64_t stop = end ? size : m[i].off;
            if (stop > start) {
                uint64_t *g = realloc(*out, 2 * (count + 1) * sizeof *g);
                if (!g) break;
                *out = g;
                (*out)[2 * count] = start;
                (*out)[2 * count + 1] = stop;
                count++;
            }
        }
        if (end) break;
        in_data = m[i].data;
        start = m[i].off;
    }
    return count;
}

// ---- function symbols ----

// A function symbol that can name an address, with the range it covers
// written inclusively, so that a size of 0 -- everything from the
// symbol up -- needs no case of its own.
typedef struct {
    uint64_t value;
    uint64_t last;      // the last address it covers
    uint64_t reach;     // the highest `last` here and at every entry before
    size_t order;       // where the file's own tables list it
    const char *name;
} sym_entry;

// The ELF function symbols sorted by address, built once per file, with
// Go's table behind them for the objects that carry only that. Looking
// a finding up was a walk of every symbol, which on one part of the
// JetStream dump is 355,808 findings by 2,004 symbols and was a quarter
// of the run.
typedef struct {
    sym_entry *e;
    size_t n;
    const go_functab *go;
} sym_index;

static int cmp_sym(const void *a, const void *b)
{
    const sym_entry *x = a, *y = b;
    if (x->value != y->value) return x->value < y->value ? -1 : 1;
    return x->order < y->order ? -1 : x->order > y->order;
}

// False only when memory runs out.
static bool sym_index_build(sym_index *ix, const uint8_t *base,
                            size_t map_len, const Elf64_Ehdr *eh,
                            const go_functab *go)
{
    ix->e = NULL;
    ix->n = 0;
    ix->go = go;
    size_t cap = 0;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_SYMTAB || sh[i].sh_entsize == 0) continue;
        if (sh[i].sh_link >= eh->e_shnum) continue;
        const Elf64_Shdr *str = &sh[sh[i].sh_link];
        if (sh[i].sh_offset > map_len || sh[i].sh_size > map_len - sh[i].sh_offset)
            continue;
        if (str->sh_offset > map_len) continue;
        const Elf64_Sym *sym = (const Elf64_Sym *)(base + sh[i].sh_offset);
        size_t n = sh[i].sh_size / sh[i].sh_entsize;
        for (size_t j = 0; j < n; j++) {
            if ((sym[j].st_info & 0xf) != STT_FUNC || sym[j].st_name == 0)
                continue;
            uint64_t last = UINT64_MAX;
            if (sym[j].st_size) {
                // A size that carries past the top of the address space
                // covers nothing: no address is both at or above the
                // symbol and below where the sum wraps to.
                if (sym[j].st_value + sym[j].st_size < sym[j].st_value)
                    continue;
                last = sym[j].st_value + sym[j].st_size - 1;
            }
            if (ix->n == cap) {
                size_t grown = cap ? cap * 2 : 1024;
                sym_entry *e = realloc(ix->e, grown * sizeof *e);
                if (!e) {
                    free(ix->e);
                    ix->e = NULL;
                    ix->n = 0;
                    return false;
                }
                ix->e = e;
                cap = grown;
            }
            sym_entry *s = &ix->e[ix->n];
            s->value = sym[j].st_value;
            s->last = last;
            s->order = ix->n;
            s->name = (const char *)(base + str->sh_offset + sym[j].st_name);
            ix->n++;
        }
    }
    if (ix->n) qsort(ix->e, ix->n, sizeof *ix->e, cmp_sym);
    for (size_t i = 0; i < ix->n; i++)
        ix->e[i].reach = i && ix->e[i - 1].reach > ix->e[i].last
                             ? ix->e[i - 1].reach : ix->e[i].last;
    return true;
}

// Nearest preceding function symbol, for the "<name+0x..>" in a
// finding: the highest-addressed one that covers `addr`, and of two at
// the same address the one the file lists first. The ELF symbol table
// first, since it is what a locally built object carries, then Go's own
// table.
static const char *symbolize(const sym_index *ix, uint64_t addr,
                             uint64_t *delta)
{
    size_t lo = 0, hi = ix->n;      // to the first entry above addr
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ix->e[mid].value <= addr) lo = mid + 1;
        else hi = mid;
    }
    const sym_entry *best = NULL;
    for (size_t i = lo; i-- > 0;) {
        const sym_entry *s = &ix->e[i];
        if (best && s->value != best->value) break;
        if (s->reach < addr) break;     // nothing from here down covers it
        if (s->last >= addr) best = s;
    }
    if (!best) return ix->go ? go_symbolize(ix->go, addr, delta) : NULL;
    *delta = addr - best->value;
    return best->name;
}

// What a finding needs to be printed that the finding itself does not
// carry: the container it came out of. Passed to riscvlint_scan as the
// callback's ctx.
typedef struct {
    csh handle;
    riscvlint_state *state;
    const sym_index *syms;
    const char *section;    // name of the section being scanned
} report_ctx;

// Walk the instructions a finding covers, as decoded from the file's
// own bytes, so the report shows exactly what is in it. Each one's text goes
// through `line`; its encoding is appended to `bytes` while that has
// room. Returns how many instructions were decoded and writes their
// total byte length to `*len`, which is the true length whether or not
// the bytes fit: a run of zero stores has no fixed bound, and reporting
// a short length for one would be worse than reporting no bytes.
static unsigned walk_finding(const report_ctx *c, const riscvlint_finding *f,
                             void (*line)(void *, unsigned, const cs_insn *),
                             void *lctx, uint8_t *bytes, size_t cap,
                             size_t *len)
{
    if (len) *len = 0;
    cs_insn *insn = cs_malloc(c->handle);
    if (!insn) return 0;
    unsigned n = 0;
    uint64_t addr = f->address;
    for (unsigned i = 0; i < f->insn_count; i++) {
        uint32_t w;
        if (!riscvlint_word_at(c->state, addr, &w)) break;
        uint8_t buf[4];
        memcpy(buf, &w, 4);
        // Capstone reads no more than four bytes of a RISC-V
        // instruction, so the decode the scan left in the cache is the
        // one these four would give.
        if (!riscvlint_insn_at(c->state, addr, insn)) break;
        if (line) line(lctx, i, insn);
        if (len) {
            if (bytes && *len + insn->size <= cap)
                memcpy(bytes + *len, buf, insn->size);
            *len += insn->size;
        }
        n++;
        addr += insn->size;
    }
    cs_free(insn, 1);
    return n;
}

static void print_line(void *ctx, unsigned i, const cs_insn *insn)
{
    (void)ctx; (void)i;
    printf("  %s %s\n", insn->mnemonic, insn->op_str);
}

static void report(void *ctx, const riscvlint_finding *f)
{
    const report_ctx *c = ctx;
    tally_add(f->title);
    total_findings++;
    if (f->audit_kind) audit_tally_add(f);

    // Looked up in every mode, not only under -v: the by-function
    // summary is keyed by the same name the annotation prints, so the
    // two cannot disagree about where a finding is.
    uint64_t delta = 0;
    const char *sym = symbolize(c->syms, f->address, &delta);
    if (sym) func_tally_add(sym);
    else func_unattributed++;

    if (!verbose) return;
    printf("%s at offset: 0x%" PRIx64, f->title, f->address);
    if (sym) {
        if (delta) printf(" <%s+0x%" PRIx64 ">", sym, delta);
        else printf(" <%s>", sym);
    }
    printf(": -> %s (%u instructions)\n", f->replacement, f->insn_count);
    walk_finding(c, f, print_line, NULL, NULL, 0, NULL);
    printf("\n");
}

// ---- --json ----
//
// The findings as one document per input file, keyed by absolute
// address. x86lint's and armlint's shape, with the differences RISC-V
// forces: a finding spans a window of whole instructions, so `text` is
// an array of lines rather than one string, and `length` is a sum of
// 2-byte and 4-byte encodings rather than a multiple of four.
//
// `vaddr` is absolute and a number rather than a hex string, which is
// the point of the mode: findings compose with arithmetic and so join
// against anything else keyed by address.
//
// `arch` and `extensions` carry what the human report's `note:` lines
// say, because a gated finding means nothing without them -- a Zcb
// finding against an object that declares no Zcb is the answer to "what
// would rebuilding buy me", not a defect.

#define JSON_BYTES_MAX 256      // 64 instructions, see json_finding

static bool json_first;         // no finding written to this document yet
// The running totals as they stood when this file's document opened:
// each document reports its own file's share, and the driver's counters
// are cumulative across the argument list.
static uint64_t json_insns, json_skipped, json_findings;

// Copy a string from the file into a JSON string body. Section and
// symbol names are whatever bytes the file holds, so only what JSON
// requires is escaped and everything else is passed through: a binary
// whose string tables are not UTF-8 yields strings that are not either.
static void json_puts(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    for (;;) {
        // Most of a string needs no escaping, and goes out as one run.
        const unsigned char *run = p;
        while (*p >= 0x20 && *p != '"' && *p != '\\') p++;
        if (p > run) fwrite(run, 1, (size_t)(p - run), stdout);
        switch (*p) {
        case '\0': return;
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\n': fputs("\\n", stdout); break;
        case '\r': fputs("\\r", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        default:   printf("\\u%04x", *p);
        }
        p++;
    }
}

static void json_line(void *ctx, unsigned i, const cs_insn *insn)
{
    (void)ctx;
    if (i) fputs(", ", stdout);
    putchar('"');
    json_puts(insn->mnemonic);
    if (insn->op_str[0]) {
        putchar(' ');
        json_puts(insn->op_str);
    }
    putchar('"');
}

static void json_finding(void *ctx, const riscvlint_finding *f)
{
    const report_ctx *c = ctx;
    tally_add(f->title);
    total_findings++;
    if (f->audit_kind) audit_tally_add(f);

    // Streamed as they are found rather than collected first: libxul
    // has 567,706 of them, which is not a document to hold in memory.
    fputs(json_first ? "    {" : ",\n    {", stdout);
    json_first = false;
    printf("\"vaddr\": %" PRIu64 ", \"check\": \"", f->address);
    json_puts(f->title);
    fputs("\", \"detail\": \"", stdout);
    json_puts(f->replacement);
    fputs("\", \"section\": \"", stdout);
    json_puts(c->section ? c->section : "");
    putchar('"');

    uint64_t delta = 0;
    const char *sym = symbolize(c->syms, f->address, &delta);
    if (sym) {
        fputs(", \"function\": \"", stdout);
        json_puts(sym);
        printf("\", \"function_offset\": %" PRIu64, delta);
    }

    // Enough for every check but an unbounded run of zero stores, whose
    // window has no fixed size. `length` is still exact there; `bytes`
    // is omitted rather than truncated, so a consumer never reads a
    // short encoding as the whole finding.
    uint8_t bytes[JSON_BYTES_MAX];
    size_t len = 0;
    fputs(", \"text\": [", stdout);
    walk_finding(c, f, json_line, NULL, bytes, sizeof bytes, &len);
    printf("], \"length\": %zu", len);
    if (len && len <= sizeof bytes) {
        static const char hex[] = "0123456789abcdef";
        char digits[2 * JSON_BYTES_MAX];
        for (size_t i = 0; i < len; i++) {
            digits[2 * i] = hex[bytes[i] >> 4];
            digits[2 * i + 1] = hex[bytes[i] & 0xf];
        }
        fputs(", \"bytes\": \"", stdout);
        fwrite(digits, 1, 2 * len, stdout);
        putchar('"');
    }
    // An audit finding's tuple, so the by-value tables can be rebuilt
    // from the document -- or joined against a profile, which is what a
    // constant's cost needs. `value` is a number, like `vaddr`.
    if (f->audit_kind)
        printf(", \"audit\": \"%s\", \"class\": \"%s\", \"width\": \"%c\", "
               "\"value\": %" PRId64, f->audit_fit ? "const" : "imm",
               riscvlint_audit_kind_name(f->audit_kind), f->audit_width,
               f->audit_value);
    putchar('}');
}

// ---- the image, for the checks that resolve an address into data ----

typedef struct {
    const uint8_t *base;
    size_t map_len;
    const Elf64_Ehdr *eh;
} image;

// riscvlint_read_fn over the mapped file. Only allocated, non-writable
// sections with contents are served, which is the contract
// riscvlint_state_set_image states and the reason
// check_fp_pool_to_fli's rewrite is sound: a constant the program can
// overwrite is not a constant, and a section the dynamic linker
// relocates into is writable at load time precisely so that it can be.
// `.rodata` qualifies; `.data` and `.data.rel.ro` do not.
static bool image_read(void *ctx, uint64_t vaddr, void *out, size_t n)
{
    const image *im = ctx;
    // A relocatable object's sections all sit at address 0, so "the
    // section containing this address" names nothing. Serving reads
    // there would hand back whichever section matched first, which for
    // a .o is usually .text -- the code, read as data.
    if (im->eh->e_type == ET_REL) return false;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(im->base + im->eh->e_shoff);
    for (unsigned i = 0; i < im->eh->e_shnum; i++) {
        if ((sh[i].sh_flags & SHF_ALLOC) == 0) continue;
        if (sh[i].sh_flags & SHF_WRITE) continue;
        if (sh[i].sh_type == SHT_NOBITS) continue;   // .bss has no contents
        if (!sh[i].sh_addr || !sh[i].sh_size) continue;
        if (vaddr < sh[i].sh_addr) continue;
        uint64_t off = vaddr - sh[i].sh_addr;
        if (off >= sh[i].sh_size || sh[i].sh_size - off < n) continue;
        if (sh[i].sh_offset > im->map_len ||
            sh[i].sh_size > im->map_len - sh[i].sh_offset)
            continue;
        memcpy(out, im->base + sh[i].sh_offset + off, n);
        return true;
    }
    return false;
}

// riscvlint_section_fn for the literal report: the section an address
// lands in, and whether a load from it reads a constant. Only what
// image_read would serve is one; `.data.rel.ro` is writable, since the
// loader relocates into it, and so is the GOT, which is counted apart
// because what it holds is an address.
static const char *section_of(void *ctx, uint64_t vaddr, unsigned *kind)
{
    const image *im = ctx;
    *kind = RISCVLINT_DATA_NONE;
    // An object's sections all sit at 0, and its addresses wait on
    // relocations.
    if (im->eh->e_type == ET_REL) {
        *kind = RISCVLINT_DATA_UNLINKED;
        return NULL;
    }
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(im->base + im->eh->e_shoff);
    const char *shstr = NULL;
    size_t shstr_len = 0;
    if (im->eh->e_shstrndx < im->eh->e_shnum) {
        const Elf64_Shdr *s = &sh[im->eh->e_shstrndx];
        if (s->sh_offset < im->map_len && s->sh_size &&
            s->sh_size <= im->map_len - s->sh_offset &&
            im->base[s->sh_offset + s->sh_size - 1] == '\0') {
            shstr = (const char *)(im->base + s->sh_offset);
            shstr_len = s->sh_size;
        }
    }
    for (unsigned i = 0; i < im->eh->e_shnum; i++) {
        if ((sh[i].sh_flags & SHF_ALLOC) == 0) continue;
        if (sh[i].sh_flags & SHF_TLS) continue;     // not at its address
        if (!sh[i].sh_addr || !sh[i].sh_size) continue;
        if (vaddr < sh[i].sh_addr || vaddr - sh[i].sh_addr >= sh[i].sh_size)
            continue;
        const char *name = shstr && sh[i].sh_name < shstr_len
            ? shstr + sh[i].sh_name : NULL;
        if (name && strncmp(name, ".got", 4) == 0)
            *kind = RISCVLINT_DATA_GOT;
        else if ((sh[i].sh_flags & SHF_WRITE) || sh[i].sh_type == SHT_NOBITS)
            *kind = RISCVLINT_DATA_WRITABLE;
        else
            *kind = RISCVLINT_DATA_CONST;
        return name;
    }
    return NULL;
}

// ---- the hooks the constant census needs ----

typedef struct {
    const uint8_t *base;
    size_t map_len;
    const Elf64_Ehdr *eh;
    const sym_index *syms;
} anchor_ctx;

// riscvlint_mapped_fn: whether a value addresses something the file
// maps. Program data only -- SHT_PROGBITS and the .bss-shaped
// SHT_NOBITS -- not the linker's own metadata, which in a shared object
// is everything at the low addresses a small literal collides with.
// libLLVM's first PROGBITS section is at 0xe5ef80 and the nine below it
// are notes, symbol and version tables, hashes, strings and
// relocations; without this test `0xffff` and `0xc00` read as addresses
// because they land in `.dynstr`.
//
// This stays a heuristic, and the irreducible part is a literal that
// numerically coincides with real program data: libLLVM builds
// `0x7ffffff` 696 times, which is 2^27-1 and a mask, and it falls
// inside a loaded section all the same. Nothing in the bytes tells the
// two apart once the linker has consumed the relocation that did.
static bool value_is_mapped(void *ctx, uint64_t value)
{
    const anchor_ctx *a = ctx;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(a->base + a->eh->e_shoff);
    for (unsigned i = 0; i < a->eh->e_shnum; i++) {
        if ((sh[i].sh_flags & SHF_ALLOC) == 0) continue;
        if (sh[i].sh_type != SHT_PROGBITS && sh[i].sh_type != SHT_NOBITS)
            continue;
        if (!sh[i].sh_addr || !sh[i].sh_size) continue;
        if (value >= sh[i].sh_addr && value < sh[i].sh_addr + sh[i].sh_size)
            return true;
    }
    return false;
}

// riscvlint_anchor_fn: the start of the function holding `addr`, which
// is its identity. Derived from the same lookup the annotation and the
// by-function summary use, so all three agree on what a function is.
static uint64_t anchor_of(void *ctx, uint64_t addr)
{
    const anchor_ctx *a = ctx;
    uint64_t delta = 0;
    if (!symbolize(a->syms, addr, &delta))
        return 0;
    return addr - delta;
}

// ---- scanning ----

// Marks [at, at + len) in the section at `vaddr` as patched.
static void mark_span(riscvlint_state *state, uint64_t vaddr, uint64_t size,
                      uint64_t at, uint64_t len)
{
    for (uint64_t k = 0; k < len; k += 2) {
        uint64_t a = at + k - vaddr;
        if (at + k >= vaddr && a < size)
            riscvlint_state_set_relocs(state, &a, 1);
    }
}

// The kernel's patch sites: the code an .alternative entry replaces at
// boot, its replacement, and the nop or j a __jump_table entry toggles.
// The kernel builds them under `.option norvc` so they can be
// rewritten, which makes their words as unsettled as a relocated one's.
// Both entries are 16 bytes. An .alternative entry holds the original
// at +0 and the replacement at +4, each relative to its own field, and
// the length of both at +10; a jump label is 4 bytes, at +0, and the
// target it may jump to is at +4, which riscvlint_state_set_edges gets.
static void mark_patch_sites(riscvlint_state *state, const uint8_t *base,
                             size_t map_len, const Elf64_Ehdr *eh,
                             const Elf64_Shdr *sh, unsigned self)
{
    if (eh->e_type != ET_REL || eh->e_shstrndx >= eh->e_shnum) return;
    const Elf64_Shdr *ss = &sh[eh->e_shstrndx];
    if (ss->sh_offset > map_len || ss->sh_size > map_len - ss->sh_offset ||
        ss->sh_size == 0 || base[ss->sh_offset + ss->sh_size - 1] != '\0')
        return;
    const char *shstr = (const char *)(base + ss->sh_offset);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *rs = &sh[i];
        if (rs->sh_type != SHT_RELA || rs->sh_info >= eh->e_shnum ||
            rs->sh_link >= eh->e_shnum ||
            rs->sh_entsize != sizeof(Elf64_Rela))
            continue;
        const Elf64_Shdr *ds = &sh[rs->sh_info], *ys = &sh[rs->sh_link];
        if (ds->sh_name >= ss->sh_size) continue;
        bool alt = strcmp(shstr + ds->sh_name, ".alternative") == 0;
        if (!alt && strcmp(shstr + ds->sh_name, "__jump_table") != 0)
            continue;
        if (rs->sh_offset > map_len || rs->sh_size > map_len - rs->sh_offset ||
            ds->sh_offset > map_len || ds->sh_size > map_len - ds->sh_offset ||
            ys->sh_offset > map_len || ys->sh_size > map_len - ys->sh_offset ||
            ys->sh_entsize != sizeof(Elf64_Sym))
            continue;
        const Elf64_Rela *r = (const Elf64_Rela *)(base + rs->sh_offset);
        const Elf64_Sym *y = (const Elf64_Sym *)(base + ys->sh_offset);
        size_t n = rs->sh_size / sizeof *r, ny = ys->sh_size / sizeof *y;
        uint64_t *edges = NULL;
        size_t nedges = 0;
        for (size_t j = 0; j < n; j++) {
            uint64_t o = r[j].r_offset, e = o - o % 16;
            uint64_t sym = r[j].r_info >> 32;
            if ((uint32_t)r[j].r_info != R_RISCV_ADD32 ||
                (o % 16 != 0 && !(alt && o % 16 == 4)) ||
                e > ds->sh_size || ds->sh_size - e < 16 || sym >= ny ||
                y[sym].st_shndx != self)
                continue;
            uint64_t at = y[sym].st_value + (uint64_t)r[j].r_addend;
            uint16_t len = 4;
            if (alt) {
                // The length is a label difference, which GCC leaves to
                // an R_RISCV_ADD16 and R_RISCV_SUB16 on the field.
                memcpy(&len, base + ds->sh_offset + e + 10, sizeof len);
                uint64_t v = len;
                for (size_t k = j > 8 ? j - 8 : 0; k < n && k < j + 8; k++) {
                    uint64_t s = r[k].r_info >> 32;
                    if (r[k].r_offset != e + 10 || s >= ny) continue;
                    uint64_t sv = y[s].st_value + (uint64_t)r[k].r_addend;
                    if ((uint32_t)r[k].r_info == R_RISCV_ADD16) v += sv;
                    if ((uint32_t)r[k].r_info == R_RISCV_SUB16) v -= sv;
                }
                len = (uint16_t)v;
            }
            mark_span(state, 0, sh[self].sh_size, at, len);
            if (alt) continue;
            // A target in another section, or none found, is outside
            // this one, where the walk stops.
            uint64_t target = UINT64_MAX;
            for (size_t k = j > 8 ? j - 8 : 0; k < n && k < j + 8; k++) {
                uint64_t s = r[k].r_info >> 32;
                if (r[k].r_offset == e + 4 &&
                    (uint32_t)r[k].r_info == R_RISCV_ADD32 && s < ny &&
                    y[s].st_shndx == self)
                    target = y[s].st_value + (uint64_t)r[k].r_addend;
            }
            uint64_t *g = realloc(edges, 2 * (nedges + 1) * sizeof *g);
            if (!g) {
                // The walk must not miss a path: a site with no edge
                // goes nowhere it can follow.
                target = UINT64_MAX;
                riscvlint_state_set_edges(state, (uint64_t[]){ at, target },
                                          1);
                continue;
            }
            edges = g;
            edges[2 * nedges] = at;
            edges[2 * nedges + 1] = target;
            nedges++;
        }
        riscvlint_state_set_edges(state, edges, nedges);
        free(edges);
    }
}

// A patch site in a linked image, by address.
typedef struct {
    uint64_t at;
    uint64_t target;    // a jump label's; 0 for an alternative
    uint16_t len;
} patch_span;

// The file bytes behind [vaddr, vaddr + n) in a linked image, or NULL.
static const uint8_t *image_bytes(const uint8_t *base, size_t map_len,
                                  const Elf64_Ehdr *eh, uint64_t vaddr,
                                  uint64_t n)
{
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (!(sh[i].sh_flags & SHF_ALLOC) || sh[i].sh_type != SHT_PROGBITS ||
            vaddr < sh[i].sh_addr || vaddr - sh[i].sh_addr > sh[i].sh_size ||
            n > sh[i].sh_size - (vaddr - sh[i].sh_addr) ||
            sh[i].sh_offset > map_len || sh[i].sh_size > map_len - sh[i].sh_offset)
            continue;
        return base + sh[i].sh_offset + (vaddr - sh[i].sh_addr);
    }
    return NULL;
}

// Appends the sites of the 16-byte entries in [lo, hi).
static void patch_table(const uint8_t *base, size_t map_len,
                        const Elf64_Ehdr *eh, uint64_t lo, uint64_t hi,
                        bool alt, patch_span **out, size_t *n)
{
    if (hi <= lo) return;
    const uint8_t *p = image_bytes(base, map_len, eh, lo, hi - lo);
    if (!p) return;
    size_t count = (hi - lo) / 16;
    patch_span *g = realloc(*out, (*n + 2 * count) * sizeof *g);
    if (!g) return;
    *out = g;
    for (size_t k = 0; k < count; k++) {
        int32_t old, rep;
        uint16_t len = 4;
        memcpy(&old, p + 16 * k, 4);
        memcpy(&rep, p + 16 * k + 4, 4);
        if (alt) memcpy(&len, p + 16 * k + 10, 2);
        uint64_t e = lo + 16 * k;
        uint64_t to = e + 4 + (uint64_t)(int64_t)rep;
        g[(*n)++] = (patch_span){ e + (uint64_t)(int64_t)old,
                                  alt ? 0 : to, len };
        if (alt) g[(*n)++] = (patch_span){ to, 0, len };
    }
}

// A linked kernel's patch sites, as mark_patch_sites reads them from a
// module's relocations. vmlinux keeps .alternative as a section but
// links __jump_table into .data..ro_after_init, between
// __start___jump_table and __stop___jump_table.
static patch_span *linked_patch_sites(const uint8_t *base, size_t map_len,
                                      const Elf64_Ehdr *eh, size_t *n)
{
    *n = 0;
    if (eh->e_type == ET_REL || eh->e_shstrndx >= eh->e_shnum) return NULL;
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    const Elf64_Shdr *ss = &sh[eh->e_shstrndx];
    if (ss->sh_offset > map_len || ss->sh_size > map_len - ss->sh_offset ||
        ss->sh_size == 0 || base[ss->sh_offset + ss->sh_size - 1] != '\0')
        return NULL;
    const char *shstr = (const char *)(base + ss->sh_offset);
    patch_span *out = NULL;
    bool jump_section = false;
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_name >= ss->sh_size) continue;
        const char *nm = shstr + sh[i].sh_name;
        bool alt = strcmp(nm, ".alternative") == 0;
        if (!alt && strcmp(nm, "__jump_table") != 0) continue;
        jump_section |= !alt;
        patch_table(base, map_len, eh, sh[i].sh_addr,
                    sh[i].sh_addr + sh[i].sh_size, alt, &out, n);
    }
    if (jump_section) return out;
    uint64_t start = 0, stop = 0;
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_SYMTAB || sh[i].sh_link >= eh->e_shnum ||
            sh[i].sh_entsize != sizeof(Elf64_Sym))
            continue;
        const Elf64_Shdr *str = &sh[sh[i].sh_link];
        if (sh[i].sh_offset > map_len ||
            sh[i].sh_size > map_len - sh[i].sh_offset ||
            str->sh_offset > map_len || str->sh_size > map_len - str->sh_offset)
            continue;
        const Elf64_Sym *y = (const Elf64_Sym *)(base + sh[i].sh_offset);
        const char *names = (const char *)(base + str->sh_offset);
        for (size_t j = 0; j < sh[i].sh_size / sizeof *y; j++) {
            static const char s1[] = "__start___jump_table";
            static const char s2[] = "__stop___jump_table";
            if (y[j].st_name >= str->sh_size) continue;
            const char *nm = names + y[j].st_name;
            size_t room = str->sh_size - y[j].st_name;
            if (room >= sizeof s1 && !memcmp(nm, s1, sizeof s1))
                start = y[j].st_value;
            if (room >= sizeof s2 && !memcmp(nm, s2, sizeof s2))
                stop = y[j].st_value;
        }
    }
    patch_table(base, map_len, eh, start, stop, false, &out, n);
    return out;
}

// A branch's immediate, rewritten to `off`. False where the word is not
// the form the relocation names or `off` does not fit it.
static bool set_branch_offset(uint8_t *at, size_t room, uint32_t type,
                              int64_t off)
{
    uint32_t w = 0, i = (uint32_t)off;
    if (off & 1) return false;
    if (type == R_RISCV_BRANCH || type == R_RISCV_JAL) {
        if (room < 4) return false;
        memcpy(&w, at, 4);
    } else {
        if (room < 2) return false;
        memcpy(&w, at, 2);
    }
    switch (type) {
    case R_RISCV_BRANCH:
        if ((w & 0x7f) != 0x63 || off < -4096 || off > 4094) return false;
        w = (w & 0x01fff07f) | (i >> 12 & 1) << 31 | (i >> 5 & 0x3f) << 25 |
            (i >> 1 & 0xf) << 8 | (i >> 11 & 1) << 7;
        break;
    case R_RISCV_JAL:
        if ((w & 0x7f) != 0x6f || off < -(1 << 20) || off >= 1 << 20)
            return false;
        w = (w & 0xfff) | (i >> 20 & 1) << 31 | (i >> 1 & 0x3ff) << 21 |
            (i >> 11 & 1) << 20 | (i >> 12 & 0xff) << 12;
        break;
    case R_RISCV_RVC_BRANCH:    // c.beqz, c.bnez
        if ((w & 0xc003) != 0xc001 || off < -256 || off > 254) return false;
        w = (w & 0xe383) | (i >> 8 & 1) << 12 | (i >> 3 & 3) << 10 |
            (i >> 6 & 3) << 5 | (i >> 1 & 3) << 3 | (i >> 5 & 1) << 2;
        break;
    case R_RISCV_RVC_JUMP:      // c.j, c.jal
        if ((w & 0x6003) != 0x2001 || off < -2048 || off > 2046)
            return false;
        w = (w & 0xe003) | (i >> 11 & 1) << 12 | (i >> 4 & 1) << 11 |
            (i >> 8 & 3) << 9 | (i >> 10 & 1) << 8 | (i >> 6 & 1) << 7 |
            (i >> 7 & 1) << 6 | (i >> 1 & 7) << 3 | (i >> 5 & 1) << 2;
        break;
    default:
        return false;
    }
    memcpy(at, &w, type == R_RISCV_BRANCH || type == R_RISCV_JAL ? 4 : 2);
    return true;
}

// Section `self` of a relocatable object with its local branches
// resolved. Under relaxation the assembler leaves every branch to a
// label as a zero offset and a relocation, so each reads as a branch to
// itself and the code has no loops. A label in the same section is
// known up to relaxation, which only moves it closer; written into a
// copy, the branch reaches the instruction it names. NULL where there is
// nothing to resolve or no memory, and the file's bytes stand.
static uint8_t *resolve_branches(const uint8_t *base, size_t map_len,
                                 const Elf64_Ehdr *eh, const Elf64_Shdr *sh,
                                 unsigned self)
{
    const Elf64_Shdr *cs = &sh[self];
    uint8_t *copy = NULL;
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        const Elf64_Shdr *rs = &sh[i];
        if (rs->sh_type != SHT_RELA || rs->sh_info != self ||
            rs->sh_link >= eh->e_shnum ||
            rs->sh_entsize != sizeof(Elf64_Rela))
            continue;
        const Elf64_Shdr *ys = &sh[rs->sh_link];
        if (rs->sh_offset > map_len || rs->sh_size > map_len - rs->sh_offset ||
            ys->sh_offset > map_len || ys->sh_size > map_len - ys->sh_offset ||
            ys->sh_entsize != sizeof(Elf64_Sym))
            continue;
        const Elf64_Rela *r = (const Elf64_Rela *)(base + rs->sh_offset);
        const Elf64_Sym *y = (const Elf64_Sym *)(base + ys->sh_offset);
        size_t n = rs->sh_size / sizeof *r, ny = ys->sh_size / sizeof *y;
        for (size_t j = 0; j < n; j++) {
            uint32_t type = (uint32_t)r[j].r_info;
            uint64_t sym = r[j].r_info >> 32, at = r[j].r_offset;
            if (type != R_RISCV_BRANCH && type != R_RISCV_JAL &&
                type != R_RISCV_RVC_BRANCH && type != R_RISCV_RVC_JUMP)
                continue;
            if (sym >= ny || y[sym].st_shndx != self || at >= cs->sh_size)
                continue;
            if (!copy) {
                copy = malloc(cs->sh_size);
                if (!copy) return NULL;
                memcpy(copy, base + cs->sh_offset, cs->sh_size);
            }
            int64_t off = (int64_t)(y[sym].st_value + (uint64_t)r[j].r_addend -
                                    at);
            set_branch_offset(copy + at, cs->sh_size - at, type, off);
        }
    }
    return copy;
}

// The functions .eh_frame_hdr's search table lists: every function
// with unwind information, which a stripped file keeps. Only the table
// encoding linkers write, 4-byte offsets from the section's start, is
// read.
static void mark_unwind_starts(riscvlint_state *state, const uint8_t *base,
                               size_t map_len, const Elf64_Ehdr *eh)
{
    const Elf64_Shdr *h = section_named(base, map_len, eh, ".eh_frame_hdr");
    if (!h || h->sh_size < 12) return;
    const uint8_t *p = base + h->sh_offset;
    // version 1; eh_frame_ptr, fde_count and table encodings.
    if (p[0] != 1 || (p[1] & 0x0f) != 0x0b || p[2] != 0x03 || p[3] != 0x3b)
        return;
    uint32_t count;
    memcpy(&count, p + 8, 4);
    if (count > (h->sh_size - 12) / 8) return;
    for (uint32_t i = 0; i < count; i++) {
        int32_t rel;
        memcpy(&rel, p + 12 + 8 * (size_t)i, 4);
        uint64_t v = h->sh_addr + (uint64_t)(int64_t)rel;
        riscvlint_state_set_entries(state, &v, 1);
    }
}

// Every defined function symbol's address, from .symtab and from
// .dynsym, which is all a stripped shared object keeps, Go's function
// table, and the unwind tables.
static void mark_function_starts(riscvlint_state *state, const uint8_t *base,
                                 size_t map_len, const Elf64_Ehdr *eh,
                                 const sym_index *syms)
{
    for (size_t i = 0; i < syms->n; i++)
        riscvlint_state_set_entries(state, &syms->e[i].value, 1);
    mark_unwind_starts(state, base, map_len, eh);
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_DYNSYM ||
            sh[i].sh_entsize != sizeof(Elf64_Sym))
            continue;
        if (sh[i].sh_offset > map_len ||
            sh[i].sh_size > map_len - sh[i].sh_offset)
            continue;
        const Elf64_Sym *sym = (const Elf64_Sym *)(base + sh[i].sh_offset);
        size_t n = sh[i].sh_size / sizeof(Elf64_Sym);
        for (size_t j = 0; j < n; j++) {
            if ((sym[j].st_info & 0xf) != STT_FUNC || sym[j].st_shndx == 0)
                continue;
            uint64_t v = sym[j].st_value;
            riscvlint_state_set_entries(state, &v, 1);
        }
    }
}

// `set` says the state already holds this section, set for -c and
// read since only by the chain scan, which changes nothing the checks
// read; setting it again would decode the section a second time.
static void scan_section(csh handle, riscvlint_state *state,
                         const uint8_t *code, size_t size, uint64_t vaddr,
                         const uint64_t *data, size_t ndata,
                         const patch_span *spans, size_t nspans, unsigned self,
                         const uint8_t *base, size_t map_len,
                         const Elf64_Ehdr *eh, const sym_index *syms,
                         bool set, const char *name)
{
    if (!set &&
        !riscvlint_state_set_section_data(state, handle, code, size, vaddr,
                                          data, ndata))
        return;
    // Function starts: the audit walks must not run from one function
    // into the next, and the vector configuration dataflow knows
    // nothing on entry to one.
    mark_function_starts(state, base, map_len, eh, syms);

    // Relocations against this section make its call immediates
    // placeholders; collect them so the checks can skip those sites.
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_RELA || sh[i].sh_info != self) continue;
        if (sh[i].sh_entsize == 0 || sh[i].sh_offset > map_len ||
            sh[i].sh_size > map_len - sh[i].sh_offset)
            continue;
        const Elf64_Rela *r = (const Elf64_Rela *)(base + sh[i].sh_offset);
        size_t n = sh[i].sh_size / sh[i].sh_entsize;
        // R_RISCV_CALL and R_RISCV_CALL_PLT sit on the auipc but patch
        // the jalr after it too.
        uint64_t *offs = malloc(2 * n * sizeof *offs);
        if (!offs) continue;
        size_t m = 0;
        for (size_t j = 0; j < n; j++) {
            uint32_t type = (uint32_t)r[j].r_info;
            offs[m++] = r[j].r_offset;
            if (type == R_RISCV_CALL || type == R_RISCV_CALL_PLT)
                offs[m++] = r[j].r_offset + 4;
        }
        riscvlint_state_set_relocs(state, offs, m);
        free(offs);
    }
    mark_patch_sites(state, base, map_len, eh, sh, self);
    uint64_t *edges = malloc(2 * nspans * sizeof *edges + 1);
    size_t nedges = 0;
    for (size_t k = 0; k < nspans; k++) {
        mark_span(state, vaddr, size, spans[k].at, spans[k].len);
        if (!spans[k].target || spans[k].at < vaddr ||
            spans[k].at - vaddr >= size)
            continue;
        if (!edges) {
            // As in mark_patch_sites: a site with no edge is a dead end.
            riscvlint_state_set_edges(state,
                                      (uint64_t[]){ spans[k].at,
                                                    UINT64_MAX }, 1);
            continue;
        }
        edges[2 * nedges] = spans[k].at;
        edges[2 * nedges + 1] = spans[k].target;
        nedges++;
    }
    riscvlint_state_set_edges(state, edges, nedges);
    free(edges);

    report_ctx ctx = { handle, state, syms, name };
    riscvlint_scan(state, handle, code, size, vaddr,
                   json_mode ? json_finding : report, &ctx,
                   &total_insns, &total_skipped);
}

// ---- linkage census, -k ----
//
// What the link left indirect in an executable or shared library: the
// calls that go through a PLT entry and the loads that fetch an address
// from the GOT, each split by whether the symbol behind it is one the
// binary defines itself. A call through the PLT to a function defined
// here, and a GOT load of data defined here, are the price of leaving the
// symbol preemptible; a GOT load of an address no symbol names is one
// `auipc` and `addi` would have computed, and so is one of a symbol the
// link has already bound, whose slot names no symbol either and is told
// from the last by the address it holds. The census counts sites, not
// executions, and is informational: it does not change the exit status.
//
// It is the driver's, over the dynamic symbols and relocations, and reads
// the code itself rather than through Capstone: the five encodings it
// needs are fixed fields, and what else an instruction is matters only
// for the register it may write.

#define SHT_RELR          19
#define SHN_UNDEF         0
#define R_RISCV_RELATIVE  3
#define R_RISCV_TLS_FIRST 6     // R_RISCV_TLS_DTPMOD32
#define R_RISCV_TLS_LAST  12    // R_RISCV_TLSDESC

typedef struct {
    uint64_t offset;    // the slot the relocation fills
    uint64_t addend;    // of a .rela.dyn entry
    uint32_t type;      // 0 for a .relr.dyn entry
    uint32_t sym;       // index in .dynsym, 0 for none
} link_reloc;

typedef struct {
    uint64_t addr;      // of the entry's auipc
    uint32_t sym;
} link_plt;

typedef struct {
    uint32_t sites;
    uint32_t sym;
} link_top;

typedef struct {
    const Elf64_Sym *syms;
    size_t nsyms;
    const char *names;
    uint64_t names_len;
    link_reloc *relocs;
    size_t nrelocs, relocs_cap;
    link_plt *plt;
    size_t nplt, plt_cap;
    uint32_t *by_addr;  // the symbols defined here, by address
    size_t nby_addr;
    bool failed;        // an allocation failed
} link_ctx;

static int cmp_link_reloc(const void *a, const void *b)
{
    const link_reloc *ra = a, *rb = b;
    return ra->offset < rb->offset ? -1 : ra->offset > rb->offset;
}

static const link_reloc *link_reloc_find(const link_ctx *c, uint64_t offset)
{
    size_t lo = 0, hi = c->nrelocs;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (c->relocs[mid].offset < offset) lo = mid + 1;
        else hi = mid;
    }
    return lo < c->nrelocs && c->relocs[lo].offset == offset
        ? &c->relocs[lo] : NULL;
}

static void link_reloc_add(link_ctx *c, uint64_t offset, uint32_t type,
                           uint64_t sym, uint64_t addend)
{
    if (c->nrelocs == c->relocs_cap) {
        size_t cap = c->relocs_cap ? c->relocs_cap * 2 : 256;
        link_reloc *g = realloc(c->relocs, cap * sizeof *g);
        if (!g) { c->failed = true; return; }
        c->relocs = g;
        c->relocs_cap = cap;
    }
    c->relocs[c->nrelocs].offset = offset;
    c->relocs[c->nrelocs].addend = addend;
    c->relocs[c->nrelocs].type = type;
    c->relocs[c->nrelocs++].sym = sym < c->nsyms ? (uint32_t)sym : 0;
}

static const char *link_name(const link_ctx *c, uint32_t sym)
{
    uint32_t n = c->syms[sym].st_name;
    return n < c->names_len ? c->names + n : "";
}

static bool link_defined(const link_ctx *c, uint32_t sym)
{
    return c->syms[sym].st_shndx != SHN_UNDEF;
}

static bool link_is_plt(const char *name)
{
    return strcmp(name, ".plt") == 0 || strcmp(name, ".iplt") == 0 ||
           strncmp(name, ".plt.", 5) == 0;
}

static int64_t link_sext(uint64_t v, unsigned bits)
{
    return (int64_t)(v << (64 - bits)) >> (64 - bits);
}

// The symbols with sites, most first, for the lists the report closes
// with; the names break ties so that the order is the binary's alone.
static const link_ctx *link_sort_ctx;

static int cmp_link_addr(const void *a, const void *b)
{
    uint32_t sa = *(const uint32_t *)a, sb = *(const uint32_t *)b;
    uint64_t va = link_sort_ctx->syms[sa].st_value;
    uint64_t vb = link_sort_ctx->syms[sb].st_value;
    if (va != vb) return va < vb ? -1 : 1;
    int d = strcmp(link_name(link_sort_ctx, sa), link_name(link_sort_ctx, sb));
    return d ? d : (sa > sb) - (sa < sb);
}

// The dynamic symbol defined at an address, 0 for none; of several, the
// first by name.
static uint32_t link_sym_at(const link_ctx *c, uint64_t addr)
{
    size_t lo = 0, hi = c->nby_addr;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (c->syms[c->by_addr[mid]].st_value < addr) lo = mid + 1;
        else hi = mid;
    }
    return lo < c->nby_addr && c->syms[c->by_addr[lo]].st_value == addr
        ? c->by_addr[lo] : 0;
}

static int cmp_link_top(const void *a, const void *b)
{
    const link_top *ta = a, *tb = b;
    if (ta->sites != tb->sites) return ta->sites > tb->sites ? -1 : 1;
    return strcmp(link_name(link_sort_ctx, ta->sym),
                  link_name(link_sort_ctx, tb->sym));
}

static void link_print_top(const link_ctx *c, const char *title,
                           const uint32_t *sites, bool defined, size_t limit)
{
    link_top *top = malloc((c->nsyms ? c->nsyms : 1) * sizeof *top);
    if (!top) return;
    size_t n = 0;
    for (size_t s = 1; s < c->nsyms; s++) {
        if (sites[s] == 0 || link_defined(c, (uint32_t)s) != defined)
            continue;
        top[n].sites = sites[s];
        top[n++].sym = (uint32_t)s;
    }
    link_sort_ctx = c;
    qsort(top, n, sizeof *top, cmp_link_top);
    if (n) printf("  %s:\n", title);
    for (size_t k = 0; k < n && k < limit; k++)
        printf("    %8u  %s\n", top[k].sites, link_name(c, top[k].sym));
    if (n > limit)
        printf("    ... and %zu more%s\n", n - limit,
               limit < 20 ? " (-v lists 20)" : "");
    free(top);
}

// A register holds a known address from an auipc until something may
// write it. What an instruction may write is read off its fields, and
// read generously: forgetting a register that was not written loses a
// site to count and adds none.
static uint32_t link_forget(uint32_t have, uint32_t w, unsigned len)
{
    if (len == 4) {
        uint32_t op = w & 0x7f;
        // A store and a branch have immediate bits where rd would be.
        if (op != 0x23 && op != 0x27 && op != 0x63)
            have &= ~(1u << ((w >> 7) & 31));
        return have;
    }
    unsigned f3 = (w >> 13) & 7;
    switch (w & 3) {
    case 0:
        have &= ~(1u << (8 + ((w >> 2) & 7)));
        break;
    case 1:
        if (f3 == 4) have &= ~(1u << (8 + ((w >> 7) & 7)));
        else if (f3 < 4) have &= ~(1u << ((w >> 7) & 31));
        break;
    default:
        if (f3 < 5) have &= ~(1u << ((w >> 7) & 31));
        break;
    }
    return have;
}

static void linkage_print(const uint8_t *base, size_t map_len,
                          const Elf64_Ehdr *eh, const char *path, bool v)
{
    // An object's calls and address loads are relocations the link has
    // yet to decide.
    if (eh->e_type == ET_REL) {
        printf("Linkage in %s: a relocatable object is not linked; nothing "
               "to count\n", path);
        return;
    }
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    const char *shstr = NULL;
    uint64_t shstr_len = 0;
    if (eh->e_shstrndx < eh->e_shnum) {
        const Elf64_Shdr *ss = &sh[eh->e_shstrndx];
        if (ss->sh_type != SHT_NOBITS && ss->sh_offset <= map_len &&
            ss->sh_size <= map_len - ss->sh_offset && ss->sh_size != 0 &&
            base[ss->sh_offset + ss->sh_size - 1] == '\0') {
            shstr = (const char *)(base + ss->sh_offset);
            shstr_len = ss->sh_size;
        }
    }
    if (!shstr) {
        printf("Linkage in %s: no section names; nothing to count\n", path);
        return;
    }
#define LINK_MAPPED(s) ((s)->sh_type != SHT_NOBITS && \
                        (s)->sh_offset <= map_len && \
                        (s)->sh_size <= map_len - (s)->sh_offset)
#define LINK_NAME(s) ((s)->sh_name < shstr_len ? shstr + (s)->sh_name : "")

    link_ctx c = {0};
    uint32_t *plt_sites = NULL, *got_sites = NULL;

    // The dynamic symbols, and every dynamic relocation by its slot. A
    // .relr.dyn entry is a relative relocation of the word it names.
    unsigned dynsym_index = eh->e_shnum;
    for (unsigned i = 0; i < eh->e_shnum && !c.syms; i++) {
        if (sh[i].sh_type != SHT_DYNSYM || !LINK_MAPPED(&sh[i]) ||
            sh[i].sh_link >= eh->e_shnum)
            continue;
        const Elf64_Shdr *st = &sh[sh[i].sh_link];
        if (!LINK_MAPPED(st) || st->sh_size == 0 ||
            base[st->sh_offset + st->sh_size - 1] != '\0')
            continue;
        c.syms = (const Elf64_Sym *)(base + sh[i].sh_offset);
        c.nsyms = sh[i].sh_size / sizeof(Elf64_Sym);
        c.names = (const char *)(base + st->sh_offset);
        c.names_len = st->sh_size;
        dynsym_index = i;
    }
    plt_sites = calloc(c.nsyms ? c.nsyms : 1, sizeof *plt_sites);
    got_sites = calloc(c.nsyms ? c.nsyms : 1, sizeof *got_sites);
    if (!plt_sites || !got_sites) c.failed = true;
    for (unsigned i = 0; i < eh->e_shnum && !c.failed; i++) {
        if (!LINK_MAPPED(&sh[i])) continue;
        const uint8_t *p = base + sh[i].sh_offset;
        if (sh[i].sh_type == SHT_RELA && sh[i].sh_link == dynsym_index) {
            size_t n = sh[i].sh_size / sizeof(Elf64_Rela);
            for (size_t k = 0; k < n && !c.failed; k++) {
                Elf64_Rela r;
                memcpy(&r, p + k * sizeof r, sizeof r);
                link_reloc_add(&c, r.r_offset, (uint32_t)r.r_info,
                               r.r_info >> 32, (uint64_t)r.r_addend);
            }
        } else if (sh[i].sh_type == SHT_RELR) {
            uint64_t where = 0;
            for (size_t k = 0; k + 8 <= sh[i].sh_size && !c.failed; k += 8) {
                uint64_t e;
                memcpy(&e, p + k, 8);
                if ((e & 1) == 0) {
                    link_reloc_add(&c, e, 0, 0, 0);
                    where = e + 8;
                    continue;
                }
                for (unsigned b = 1; b < 64; b++)
                    if (e >> b & 1)
                        link_reloc_add(&c, where + (b - 1) * 8, 0, 0, 0);
                where += 63 * 8;
            }
        }
    }
    if (c.nrelocs)
        qsort(c.relocs, c.nrelocs, sizeof *c.relocs, cmp_link_reloc);

    // The functions and data defined here, by address: a relative
    // relocation names no symbol, and the address it stores may be one's.
    c.by_addr = malloc((c.nsyms ? c.nsyms : 1) * sizeof *c.by_addr);
    if (!c.by_addr) c.failed = true;
    for (size_t s = 1; s < c.nsyms && !c.failed; s++) {
        // No type, an object or a function, in a section of its own.
        if (c.syms[s].st_shndx != SHN_UNDEF && c.syms[s].st_shndx < 0xff00 &&
            (c.syms[s].st_info & 0xf) <= STT_FUNC)
            c.by_addr[c.nby_addr++] = (uint32_t)s;
    }
    if (c.nby_addr) {
        link_sort_ctx = &c;
        qsort(c.by_addr, c.nby_addr, sizeof *c.by_addr, cmp_link_addr);
    }

    // The PLT entries: auipc t3, then ld t3, <slot>(t3). The header
    // loads through t2 and so matches nothing.
    size_t plt_here = 0;
    for (unsigned i = 0; i < eh->e_shnum && !c.failed; i++) {
        if (sh[i].sh_type != SHT_PROGBITS ||
            !(sh[i].sh_flags & SHF_EXECINSTR) || !LINK_MAPPED(&sh[i]) ||
            !link_is_plt(LINK_NAME(&sh[i])))
            continue;
        const uint8_t *p = base + sh[i].sh_offset;
        for (uint64_t o = 0; o + 8 <= sh[i].sh_size; o += 4) {
            uint32_t a, l;
            memcpy(&a, p + o, 4);
            memcpy(&l, p + o + 4, 4);
            if ((a & 0xfff) != 0xe17 || (l & 0xfffff) != 0xe3e03) continue;
            uint64_t pc = sh[i].sh_addr + o;
            uint64_t slot = pc + (uint64_t)link_sext(a & 0xfffff000u, 32) +
                            (uint64_t)link_sext(l >> 20, 12);
            const link_reloc *r = link_reloc_find(&c, slot);
            if (!r) continue;
            if (c.nplt == c.plt_cap) {
                size_t cap = c.plt_cap ? c.plt_cap * 2 : 256;
                link_plt *g = realloc(c.plt, cap * sizeof *g);
                if (!g) { c.failed = true; break; }
                c.plt = g;
                c.plt_cap = cap;
            }
            // A section's entries come in address order, and so do the
            // sections of a linked binary; the lookup checks.
            c.plt[c.nplt].addr = pc;
            c.plt[c.nplt++].sym = r->sym;
            plt_here += r->sym != 0 && link_defined(&c, r->sym);
        }
    }
    bool plt_sorted = true;
    for (size_t k = 1; k < c.nplt; k++)
        plt_sorted &= c.plt[k - 1].addr < c.plt[k].addr;

    // The GOT, by name: the dynamic table bounds only a part of it.
    uint64_t got_lo[4], got_hi[4];
    size_t ngot = 0;
    for (unsigned i = 0; i < eh->e_shnum && ngot < 4; i++) {
        const char *n = LINK_NAME(&sh[i]);
        if (strcmp(n, ".got") == 0 || strcmp(n, ".got.plt") == 0) {
            got_lo[ngot] = sh[i].sh_addr;
            got_hi[ngot++] = sh[i].sh_addr + sh[i].sh_size;
        }
    }

    // The code. jal, c.j, and jalr through a known register are the
    // transfers with a target to look up; ld and c.ld through a known
    // register are the loads with a slot to classify.
    size_t calls = 0, plt_calls = 0, plt_tails = 0;
    size_t plt_to_here = 0, plt_to_far = 0, plt_to_none = 0;
    size_t got_loads = 0, got_far = 0, got_here = 0, got_local = 0;
    size_t got_bound = 0;
    size_t got_tls = 0, got_guard = 0, got_fixed = 0;
    // What a call leaves alone: s0, s1 and s2-s11.
    const uint32_t kept = (3u << 8) | (0x3ffu << 18);
    for (unsigned i = 0; i < eh->e_shnum && !c.failed; i++) {
        if (sh[i].sh_type != SHT_PROGBITS ||
            !(sh[i].sh_flags & SHF_EXECINSTR) || !LINK_MAPPED(&sh[i]) ||
            link_is_plt(LINK_NAME(&sh[i])))
            continue;
        const uint8_t *p = base + sh[i].sh_offset;
        uint64_t known[32];
        uint32_t have = 0;      // bit r: known[r] holds x<r>
        for (uint64_t o = 0; o + 2 <= sh[i].sh_size;) {
            uint16_t h;
            memcpy(&h, p + o, 2);
            unsigned len = (h & 3) == 3 ? 4 : 2;
            if (o + len > sh[i].sh_size) break;
            uint32_t w = h;
            if (len == 4) memcpy(&w, p + o, 4);
            uint64_t pc = sh[i].sh_addr + o, target = 0;
            o += len;
            uint32_t op = w & 0x7f, rd = (w >> 7) & 31, rs1 = (w >> 15) & 31;
            unsigned f3 = len == 4 ? (w >> 12) & 7 : (w >> 13) & 7;
            // 1 a call, 2 a jump, 3 a load, 4 a transfer with no target
            int kind = 0;
            if (len == 4 && op == 0x17) {                       // auipc
                if (rd != 0) {
                    known[rd] = pc + (uint64_t)link_sext(w & 0xfffff000u, 32);
                    have |= 1u << rd;
                }
                continue;
            } else if (len == 4 && op == 0x6f) {                // jal
                uint64_t imm = (uint64_t)(w >> 31) << 20 |
                               ((w >> 12) & 0xff) << 12 |
                               ((w >> 20) & 1) << 11 | ((w >> 21) & 0x3ff) << 1;
                target = pc + (uint64_t)link_sext(imm, 21);
                kind = rd == 0 ? 2 : 1;
            } else if (len == 4 && op == 0x67 && f3 == 0) {     // jalr
                kind = 4;
                if (have >> rs1 & 1) {
                    target = known[rs1] + (uint64_t)link_sext(w >> 20, 12);
                    kind = rd == 0 ? 2 : 1;
                }
                if (rd != 0 && kind == 4) kind = 5;             // a call
            } else if (len == 4 && op == 0x03 && f3 == 3) {     // ld
                if (have >> rs1 & 1) {
                    target = known[rs1] + (uint64_t)link_sext(w >> 20, 12);
                    kind = 3;
                }
            } else if (len == 2 && (h & 3) == 1 && f3 == 5) {   // c.j
                uint64_t imm = ((h >> 12) & 1) << 11 | ((h >> 11) & 1) << 4 |
                               ((h >> 9) & 3) << 8 | ((h >> 8) & 1) << 10 |
                               ((h >> 7) & 1) << 6 | ((h >> 6) & 1) << 7 |
                               ((h >> 3) & 7) << 1 | ((h >> 2) & 1) << 5;
                target = pc + (uint64_t)link_sext(imm, 12);
                kind = 2;
            } else if (len == 2 && (h & 3) == 0 && f3 == 3) {   // c.ld
                unsigned b = 8 + ((h >> 7) & 7);
                if (have >> b & 1) {
                    target = known[b] + (((h >> 10) & 7) << 3 |
                                         ((h >> 5) & 3) << 6);
                    kind = 3;
                }
            } else if (len == 2 && (h & 3) == 2 && f3 == 4 &&
                       ((h >> 2) & 31) == 0 && rd != 0) {  // c.jr, c.jalr
                kind = (h >> 12) & 1 ? 5 : 4;
            }
            if (kind == 1 || kind == 2) {
                calls += kind == 1;
                size_t lo = 0, hi = plt_sorted ? c.nplt : 0;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (c.plt[mid].addr < target) lo = mid + 1;
                    else hi = mid;
                }
                if (plt_sorted && lo < c.nplt && c.plt[lo].addr == target) {
                    uint32_t symi = c.plt[lo].sym;
                    plt_calls += kind == 1;
                    plt_tails += kind == 2;
                    if (symi == 0) {
                        plt_to_none++;
                    } else {
                        if (link_defined(&c, symi)) plt_to_here++;
                        else plt_to_far++;
                        plt_sites[symi]++;
                    }
                }
            }
            if (kind == 3) {
                bool in_got = false;
                for (size_t g = 0; g < ngot; g++)
                    in_got |= target >= got_lo[g] && target < got_hi[g];
                if (in_got) {
                    const link_reloc *r = link_reloc_find(&c, target);
                    got_loads++;
                    if (!r) {
                        got_fixed++;
                    } else if (r->type >= R_RISCV_TLS_FIRST &&
                               r->type <= R_RISCV_TLS_LAST) {
                        got_tls++;
                    } else if (r->sym == 0) {
                        // A relative relocation stores its addend, and
                        // a .relr.dyn entry adds to the word in place.
                        uint64_t to = r->addend;
                        bool is_addr = r->type == R_RISCV_RELATIVE;
                        for (unsigned g = 0; r->type == 0 && !is_addr &&
                                             g < eh->e_shnum; g++) {
                            if (!LINK_MAPPED(&sh[g]) ||
                                !(sh[g].sh_flags & SHF_ALLOC) ||
                                target < sh[g].sh_addr ||
                                target - sh[g].sh_addr > sh[g].sh_size ||
                                sh[g].sh_size - (target - sh[g].sh_addr) < 8)
                                continue;
                            memcpy(&to, base + sh[g].sh_offset +
                                        (target - sh[g].sh_addr), 8);
                            is_addr = true;
                        }
                        uint32_t symi = is_addr ? link_sym_at(&c, to) : 0;
                        if (symi) {
                            got_here++;
                            got_bound++;
                            got_sites[symi]++;
                        } else {
                            got_local++;
                        }
                    } else if (link_defined(&c, r->sym)) {
                        got_here++;
                        got_sites[r->sym]++;
                    } else {
                        got_far++;
                        got_sites[r->sym]++;
                        got_guard += strcmp(link_name(&c, r->sym),
                                            "__stack_chk_guard") == 0;
                    }
                }
            }
            // A call keeps the saved registers; a jump ends the run.
            if (kind == 1 || kind == 5) have &= kept;
            else if (kind == 2 || kind == 4) have = 0;
            else have = link_forget(have, w, len);
        }
    }
#undef LINK_MAPPED
#undef LINK_NAME

    if (c.failed) {
        fprintf(stderr, "%s: failed to allocate the linkage census\n", path);
        goto out;
    }
    printf("Linkage in %s: %zu direct call%s, %zu of them through the PLT",
           path, calls, calls == 1 ? "" : "s", plt_calls);
    if (calls) printf(" (%.1f%%)", 100.0 * (double)plt_calls / (double)calls);
    printf("\n");
    printf("  %-44s %9zu\n", "PLT entries", c.nplt);
    printf("  %-44s %9zu\n", "  for a function defined here", plt_here);
    printf("  %-44s %9zu\n", "calls and tail calls through the PLT",
           plt_calls + plt_tails);
    printf("  %-44s %9zu\n", "  to a function defined here", plt_to_here);
    printf("  %-44s %9zu\n", "  to a function defined elsewhere", plt_to_far);
    if (plt_to_none)
        printf("  %-44s %9zu\n", "  to an indirect function", plt_to_none);
    printf("  %-44s %9zu\n", "loads from the GOT", got_loads);
    printf("  %-44s %9zu\n", "  of a symbol defined elsewhere", got_far);
    if (got_guard)
        printf("  %-44s %9zu\n", "    of them the stack guard", got_guard);
    printf("  %-44s %9zu\n", "  of a symbol defined here", got_here);
    if (got_bound)
        printf("  %-44s %9zu\n", "    of them one the link bound", got_bound);
    printf("  %-44s %9zu\n", "  of an address no symbol names", got_local);
    printf("  %-44s %9zu\n", "  of a thread-local offset or descriptor",
           got_tls);
    if (got_fixed)
        printf("  %-44s %9zu\n", "  of a value the link fixed", got_fixed);
    if (!plt_sorted)
        printf("  the PLT entries are out of address order; the calls "
               "through them are not counted\n");
    size_t limit = v ? 20 : 5;
    link_print_top(&c, "defined here and called through the PLT", plt_sites,
                   true, limit);
    link_print_top(&c, "defined here and loaded from the GOT", got_sites,
                   true, limit);
    if (v) {
        link_print_top(&c, "defined elsewhere and called through the PLT",
                       plt_sites, false, limit);
        link_print_top(&c, "defined elsewhere and loaded from the GOT",
                       got_sites, false, limit);
    }
out:
    free(c.relocs);
    free(c.plt);
    free(c.by_addr);
    free(plt_sites);
    free(got_sites);
}

static int scan_file(csh handle, const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror(path); return -1; }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "%s: not a readable binary\n", path);
        close(fd);
        return -1;
    }
    size_t map_len = (size_t)st.st_size;
    const uint8_t *base = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (base == MAP_FAILED) { perror(path); return -1; }

    int rc = 0;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
    if (memcmp(base, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_RISCV) {
        fprintf(stderr, "%s: not a RISC-V ELF64\n", path);
        rc = -1;
    } else if (eh->e_shoff > map_len ||
               (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) >
                   map_len - eh->e_shoff) {
        fprintf(stderr, "%s: section headers out of bounds\n", path);
        rc = -1;
    } else {
        const char *arch = find_arch_string(base, map_len, eh);
        char debug_arch[4096], debug_path[4096];
        bool from_debug = !arch &&
            debug_arch_string(path, base, map_len, eh, debug_arch,
                              sizeof debug_arch, debug_path,
                              sizeof debug_path);
        if (from_debug) arch = debug_arch;
        image im = { base, map_len, eh };
        // Read once per file rather than per finding: validating it is
        // a walk of every entry.
        go_functab go = go_read(base, map_len, eh);
        sym_index syms;
        if (!sym_index_build(&syms, base, map_len, eh, &go)) {
            perror(path);
            munmap((void *)base, map_len);
            return -1;
        }
        // The census reads the arch string for its own report and gates
        // nothing on it, so it needs no state and no extension mask.
        riscvlint_state *state = NULL;
        riscvlint_census *census = NULL;
        riscvlint_regs *regs = NULL;
        riscvlint_fusion *fusion = NULL;
        anchor_ctx actx = { base, map_len, eh, &syms };
        riscvlint_cchain *cchain = NULL;
        riscvlint_literals *literals = NULL;
        if (literals_mode) {
            literals = riscvlint_literals_create();
            if (!literals) {
                free(syms.e);
                munmap((void *)base, map_len);
                return -1;
            }
            riscvlint_literals_set_hooks(literals, section_of, &im,
                                         image_read, &im);
        }
        if (cchain_mode) {
            cchain = riscvlint_cchain_create();
            if (!cchain) {
                riscvlint_literals_destroy(literals);
                free(syms.e);
                munmap((void *)base, map_len);
                return -1;
            }
            riscvlint_cchain_set_hooks(cchain, value_is_mapped, &actx,
                                       anchor_of, &actx);
        }
        if (fusion_mode) {
            fusion = riscvlint_fusion_create();
            if (!fusion) {
                riscvlint_cchain_destroy(cchain);
                riscvlint_literals_destroy(literals);
                free(syms.e);
                munmap((void *)base, map_len);
                return -1;
            }
        }
        if (census_mode) {
            census = riscvlint_census_create();
            if (!census) {
                riscvlint_fusion_destroy(fusion);
                riscvlint_cchain_destroy(cchain);
                riscvlint_literals_destroy(literals);
                free(syms.e);
                munmap((void *)base, map_len);
                return -1;
            }
        }
        if (regs_mode) {
            regs = riscvlint_regs_create();
            if (!regs) {
                riscvlint_census_destroy(census);
                riscvlint_fusion_destroy(fusion);
                riscvlint_cchain_destroy(cchain);
                riscvlint_literals_destroy(literals);
                free(syms.e);
                munmap((void *)base, map_len);
                return -1;
            }
        }
        // The fusion report needs a state for the side-entry map and the
        // liveness walk, though not the extension notes: it gates
        // nothing on the arch string.
        if ((!census_mode && !regs_mode) || fusion_mode) {
            state = riscvlint_state_create();
            if (!state) {
                riscvlint_regs_destroy(regs);
                riscvlint_census_destroy(census);
                riscvlint_fusion_destroy(fusion);
                riscvlint_cchain_destroy(cchain);
                riscvlint_literals_destroy(literals);
                free(syms.e);
                munmap((void *)base, map_len);
                return -1;
            }
        }
        if (!census_mode && !regs_mode && !fusion_mode) {
            // Say which extension set is in force whenever it was not
            // simply read from the object. Reporting a Zba finding
            // because nothing said otherwise is a guess, and a guess the
            // reader cannot see is the shape of every wrong number this
            // project has produced.
            unsigned declared = riscvlint_parse_arch(arch);
            unsigned effective;
            const char *source;
            if (have_forced) {
                effective = forced_exts | RISCVLINT_EXT_DECLARED;
                source = "forced";
                if (declared & RISCVLINT_EXT_DECLARED && !json_mode)
                    printf("note: %s: -m overrides the arch declared in the "
                           "object\n", path);
            } else if (!(declared & RISCVLINT_EXT_DECLARED) &&
                       is_kernel_module(base, map_len, eh)) {
                bool rvc = eh->e_flags & EF_RISCV_RVC;
                effective = RISCVLINT_EXT_DECLARED |
                            (rvc ? RISCVLINT_EXT_C : 0);
                source = "kernel";
                if (!json_mode)
                    printf("note: %s: kernel module without arch "
                           "attributes; linted as rv64ima%s (pass -m to "
                           "override)\n", path, rvc ? "c" : "");
            } else {
                effective = declared;
                source = declared & RISCVLINT_EXT_DECLARED ? "declared"
                                                           : "unrestricted";
                if (!(declared & RISCVLINT_EXT_DECLARED) && !json_mode)
                    printf("note: %s: no RISC-V arch attributes; "
                           "extension-gated checks left unrestricted "
                           "(pass -m to pin)\n", path);
                else if (from_debug && !json_mode)
                    printf("note: %s: arch attributes read from %s\n", path,
                           debug_path);
            }
            riscvlint_state_set_extensions(state, effective);
            riscvlint_state_set_audits(state, audits);
            // Go keeps its own register convention, which the
            // correctness audit's register claims do not hold for.
            riscvlint_state_set_go(state, go.valid);
            riscvlint_state_set_image(state, image_read, &im);
            // The two notes above as fields: a reader of the document
            // needs them for the same reason a reader of the report
            // does, and stdout is the document's now.
            if (json_mode) {
                fputs("{\"file\": \"", stdout);
                json_puts(path);
                fputs("\", \"arch\": ", stdout);
                if (arch) {
                    putchar('"');
                    json_puts(arch);
                    putchar('"');
                } else {
                    fputs("null", stdout);
                }
                if (from_debug) {
                    fputs(", \"debug_file\": \"", stdout);
                    json_puts(debug_path);
                    putchar('"');
                }
                printf(", \"extensions\": \"%s\",\n  \"findings\": [\n",
                       source);
                json_first = true;
            }
        }
        const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
        // The section header string table, for --json's `section`. A
        // name is used only when its offset lands inside the table and
        // the table's last byte is a NUL, so a truncated or hostile
        // table yields no name rather than a read off the end.
        const char *shstr = NULL;
        size_t shstr_len = 0;
        if (eh->e_shstrndx < eh->e_shnum) {
            const Elf64_Shdr *s = &sh[eh->e_shstrndx];
            if (s->sh_offset < map_len && s->sh_size &&
                s->sh_size <= map_len - s->sh_offset &&
                base[s->sh_offset + s->sh_size - 1] == '\0') {
                shstr = (const char *)(base + s->sh_offset);
                shstr_len = s->sh_size;
            }
        }
        size_t nmsyms;
        map_sym *msyms = map_syms_read(base, map_len, eh, &nmsyms);
        size_t nspans;
        patch_span *spans = linked_patch_sites(base, map_len, eh, &nspans);
        for (unsigned i = 0; i < eh->e_shnum; i++) {
            if ((sh[i].sh_flags & SHF_EXECINSTR) == 0 ||
                sh[i].sh_type != SHT_PROGBITS || sh[i].sh_size == 0)
                continue;
            if (sh[i].sh_offset > map_len ||
                sh[i].sh_size > map_len - sh[i].sh_offset)
                continue;
            uint8_t *copy = eh->e_type == ET_REL
                ? resolve_branches(base, map_len, eh, sh, i) : NULL;
            const uint8_t *code = copy ? copy : base + sh[i].sh_offset;
            uint64_t *data;
            size_t ndata = data_ranges(msyms, nmsyms, i, sh[i].sh_size,
                                       &data);
            bool set = false;
            if (cchain || fusion || literals) {
                // Both scans want the side-entry map to know where a
                // branch lands, and only the lint state builds one. A
                // -i -c run has no state, so the chains a target splits
                // are read as one -- stated in the report rather than
                // silently absorbed.
                set = state &&
                      riscvlint_state_set_section_data(state, handle, code,
                                                       sh[i].sh_size,
                                                       sh[i].sh_addr, data,
                                                       ndata);
            }
            if (cchain)
                riscvlint_cchain_scan(cchain, handle, set ? state : NULL,
                                      code, sh[i].sh_size, sh[i].sh_addr);
            if (literals)
                riscvlint_literals_scan(literals, handle, set ? state : NULL,
                                        code, sh[i].sh_size, sh[i].sh_addr);
            if (fusion)
                riscvlint_fusion_scan(fusion, handle, set ? state : NULL,
                                      code, sh[i].sh_size, sh[i].sh_addr);
            if (census)
                riscvlint_census_scan(census, handle, code,
                                      sh[i].sh_size, sh[i].sh_addr);
            if (regs)
                riscvlint_regs_scan(regs, handle, code,
                                    sh[i].sh_size, sh[i].sh_addr);
            if (!census && !regs && !fusion)
                scan_section(handle, state, code, sh[i].sh_size,
                             sh[i].sh_addr, data, ndata, spans, nspans, i,
                             base, map_len, eh, &syms, set,
                             shstr && sh[i].sh_name < shstr_len
                                 ? shstr + sh[i].sh_name : NULL);
            free(data);
            free(copy);
        }
        free(msyms);
        free(spans);
        if (json_mode && !census && !fusion) {
            // The totals close the document because the scan only knows
            // them then. They are this file's share, which is why they
            // are recorded before the next file resets them.
            printf("%s  ],\n  \"instructions\": %" PRIu64
                   ", \"skipped\": %" PRIu64 ", \"opportunities\": %" PRIu64
                   "}\n", json_first ? "" : "\n",
                   total_insns - json_insns, total_skipped - json_skipped,
                   total_findings - json_findings);
            json_insns = total_insns;
            json_skipped = total_skipped;
            json_findings = total_findings;
        }
        if (census) {
            // -v adds the sample addresses, which are the census's
            // per-finding detail: the same thing -v adds to a scan.
            riscvlint_census_print(census, path, arch, verbose);
            riscvlint_census_destroy(census);
        }
        if (regs) {
            riscvlint_regs_print(regs, path, verbose);
            riscvlint_regs_destroy(regs);
        }
        if (fusion) {
            riscvlint_fusion_print(fusion, path, verbose);
            riscvlint_fusion_destroy(fusion);
        }
        riscvlint_state_destroy(state);
        if (cchain) {
            riscvlint_cchain_print(cchain, path, verbose);
            riscvlint_cchain_destroy(cchain);
        }
        if (literals) {
            riscvlint_literals_print(literals, path, verbose);
            riscvlint_literals_destroy(literals);
        }
        if (linkage_mode) linkage_print(base, map_len, eh, path, verbose);
        free(syms.e);
    }
    munmap((void *)base, map_len);
    return rc;
}

static int cmp_tally(const void *a, const void *b)
{
    const tally_entry *ta = a, *tb = b;
    if (ta->count != tb->count) return tb->count > ta->count ? 1 : -1;
    return strcmp(ta->title, tb->title);
}

// The command line. Every option has a long name, which is the documented
// spelling, and a one-letter alias, kept because the letters predate the
// names and scripts use them. The letters shared with armlint and x86lint
// (-v, -i, -c, -m, -a and --json) mean the same thing in all three tools,
// and -l and -k the same as in armlint, so a reader of one report can read
// the others, and so do the long names.
// Both of them spell --function -f, which is why the fusion report is -u.
// This table is also what --help and a usage error print, so no option can
// be parsed without being documented.
enum option_id {
    OPT_VERBOSE,
    OPT_QUIET,
    OPT_ISA,
    OPT_REGISTERS,
    OPT_FUSION,
    OPT_CONSTANTS,
    OPT_LITERALS,
    OPT_LINKAGE,
    OPT_JSON,
    OPT_ASSUME,
    OPT_DEBUG_DIR,
    OPT_ENABLE,
    OPT_HELP,
};

struct option_spec {
    enum option_id id;
    const char *shrt;   // the one-letter alias, or NULL
    const char *lng;    // the long name
    const char *arg;    // what the help calls the value, or NULL for a switch
    const char *help;   // wrapped at its newlines
};

static const struct option_spec options[] = {
    {OPT_VERBOSE, "-v", "--verbose", NULL,
     "print each finding with its disassembly"},
    // What the default already does. Accepted rather than refused: it was
    // the flag for corpus-scale runs, and those are the last place to add
    // a line of noise.
    {OPT_QUIET, "-q", "--quiet", NULL,
     "the default; kept for the scripts that passed it"},
    // The census and the fusion report replace the lint scan.
    {OPT_ISA, "-i", "--isa", NULL,
     "an ISA census in place of the lint scan"},
    {OPT_REGISTERS, "-r", "--registers", NULL,
     "a register census"},
    {OPT_FUSION, "-u", "--fusion", NULL,
     "a macro-op fusion report in place of the lint scan"},
    {OPT_CONSTANTS, "-c", "--constants", NULL,
     "also report the constants the code builds, by cost"},
    {OPT_LITERALS, "-l", "--literals", NULL,
     "also report the constants the code loads, and their pools"},
    {OPT_LINKAGE, "-k", "--linkage", NULL,
     "also count the calls through the PLT and the loads\n"
     "from the GOT"},
    {OPT_JSON, NULL, "--json", NULL,
     "the findings as a JSON document on stdout"},
    {OPT_ASSUME, "-m", "--assume", "EXT",
     "the target has EXT: zba, zbb, zbs, zcb, zfa, zilx, zibi,\n"
     "zacas or c; rva20, rva22 and rva23 name a profile"},
    {OPT_DEBUG_DIR, NULL, "--debug-dir", "DIR",
     "where separate debug files live (default /usr/lib/debug;\n"
     "empty for none)"},
    {OPT_ENABLE, "-a", "--enable", "AUDIT",
     "also run the imm, const, lrsc, correctness or shrinkwrap\n"
     "audit"},
    {OPT_HELP, "-h", "--help", NULL,
     "print this help"},
};

static void usage(FILE *to, const char *argv0)
{
    fprintf(to, "usage: %s [OPTION]... <ELF_FILE>...\n", argv0);
    for (size_t k = 0; k < sizeof options / sizeof options[0]; k++) {
        const struct option_spec *o = &options[k];
        char name[32];
        snprintf(name, sizeof name, "%s%s%s", o->lng,
                 o->arg != NULL ? " " : "", o->arg != NULL ? o->arg : "");
        fprintf(to, "  %s%s %-18s ", o->shrt != NULL ? o->shrt : "  ",
                o->shrt != NULL ? "," : " ", name);
        // A help text wraps at its newlines, continued under itself.
        for (const char *h = o->help; *h != '\0'; h++) {
            fputc(*h, to);
            if (*h == '\n') fprintf(to, "%25s", "");
        }
        fputc('\n', to);
    }
}

// The option argv[i] spells, or NULL for a non-option. A long name may
// carry its value as --name=VALUE, which *value then points at; otherwise
// *value is NULL and a valued option takes the next argument.
static const struct option_spec *option_match(const char *arg,
                                              const char **value)
{
    *value = NULL;
    for (size_t k = 0; k < sizeof options / sizeof options[0]; k++) {
        const struct option_spec *o = &options[k];
        if (o->shrt != NULL && strcmp(arg, o->shrt) == 0) return o;
        size_t n = strlen(o->lng);
        if (strncmp(arg, o->lng, n) == 0) {
            if (arg[n] == '\0') return o;
            if (arg[n] == '=') {
                *value = arg + n + 1;
                return o;
            }
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    // The non-option arguments are the files. They are compacted to the
    // front of argv[1..] as they are met, which never overwrites an
    // argument not yet read: at most one file lands per argument consumed.
    char **files = argv + 1;
    int nfiles = 0;
    for (int i = 1; i < argc; i++) {
        const char *value;
        const struct option_spec *o = option_match(argv[i], &value);
        if (o == NULL) {
            if (argv[i][0] != '-' || argv[i][1] == '\0') {
                files[nfiles++] = argv[i];
                continue;
            }
            fprintf(stderr, "%s: unknown option '%s'\n", argv[0], argv[i]);
            usage(stderr, argv[0]);
            return 2;
        }
        if (o->arg == NULL && value != NULL) {
            fprintf(stderr, "%s: %s takes no value\n", argv[0], o->lng);
            return 2;
        }
        if (o->arg != NULL && value == NULL) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: %s needs a value\n", argv[0], o->lng);
                usage(stderr, argv[0]);
                return 2;
            }
            value = argv[++i];
        }
        switch (o->id) {
        case OPT_VERBOSE:
            verbose = true;
            break;
        case OPT_QUIET:
            break;
        case OPT_ISA:
            census_mode = true;
            break;
        case OPT_REGISTERS:
            regs_mode = true;
            break;
        case OPT_FUSION:
            fusion_mode = true;
            break;
        case OPT_CONSTANTS:
            cchain_mode = true;
            break;
        case OPT_LITERALS:
            literals_mode = true;
            break;
        case OPT_LINKAGE:
            linkage_mode = true;
            break;
        case OPT_JSON:
            json_mode = true;
            break;
        case OPT_ASSUME: {
            unsigned e;
            if (!riscvlint_parse_ext_name(value, &e)) {
                fprintf(stderr, "%s: unknown --assume name '%s' (known: zba, "
                        "zbb, zbs, zcb, zfa, zilx, zibi, zacas, c, rva20, "
                        "rva22, rva23)\n", argv[0], value);
                return 2;
            }
            forced_exts |= e;
            have_forced = true;
            break;
        }
        case OPT_DEBUG_DIR:
            debug_dir = value;
            break;
        case OPT_ENABLE: {
            unsigned a;
            if (!riscvlint_parse_audit_name(value, &a)) {
                fprintf(stderr, "%s: unknown --enable audit '%s' (known: imm, "
                        "const, lrsc, correctness, shrinkwrap)\n", argv[0],
                        value);
                return 2;
            }
            audits |= a;
            break;
        }
        case OPT_HELP:
            usage(stdout, argv[0]);
            return 0;
        }
    }
    if (nfiles == 0) {
        usage(stderr, argv[0]);
        return 2;
    }
    // -m pins what the checks may assume, and the census assumes
    // nothing: it reports the extensions that are there. Saying so beats
    // ignoring a flag the caller thought was doing something.
    if (census_mode && have_forced)
        fprintf(stderr, "%s: --assume has no effect with --isa; the census "
                "reports what the binary uses\n", argv[0]);
    if (regs_mode && have_forced)
        fprintf(stderr, "%s: --assume has no effect with --registers; the "
                "census counts the encodings as they stand\n", argv[0]);
    if (fusion_mode && have_forced)
        fprintf(stderr, "%s: --assume has no effect with --fusion; fusion "
                "depends on the core, not the extensions\n", argv[0]);
    // The audits are checks, and neither the census nor the fusion
    // report runs any.
    if ((census_mode || regs_mode || fusion_mode) && audits)
        fprintf(stderr, "%s: --enable has no effect with %s; that report "
                "runs no checks\n", argv[0],
                census_mode ? "--isa" : regs_mode ? "--registers"
                                                  : "--fusion");
    // --json describes the lint scan. The census is a separate report
    // whose output would interleave with the document, so the two are
    // refused rather than one of them chosen for the caller.
    if (census_mode && json_mode) {
        fprintf(stderr, "%s: --json and --isa are separate reports; pick "
                "one\n", argv[0]);
        return 2;
    }
    if (regs_mode && json_mode) {
        fprintf(stderr, "%s: --json and --registers are separate reports; "
                "pick one\n", argv[0]);
        return 2;
    }
    // -v prints the human report's per-finding half, which would
    // interleave with the document line for line. Refused for the same
    // reason -i is: the caller gets to pick, rather than being picked
    // for.
    if (json_mode && verbose) {
        fprintf(stderr, "%s: --json and --verbose are separate reports; "
                "pick one\n", argv[0]);
        return 2;
    }
    if (json_mode && fusion_mode) {
        fprintf(stderr, "%s: --json and --fusion are separate reports; "
                "pick one\n", argv[0]);
        return 2;
    }
    if (json_mode && cchain_mode) {
        fprintf(stderr, "%s: --json and --constants are separate reports; "
                "pick one\n", argv[0]);
        return 2;
    }
    if (json_mode && literals_mode) {
        fprintf(stderr, "%s: --json and --literals are separate reports; "
                "pick one\n", argv[0]);
        return 2;
    }
    if (json_mode && linkage_mode) {
        fprintf(stderr, "%s: --json and --linkage are separate reports; "
                "pick one\n", argv[0]);
        return 2;
    }
    csh handle;
    if (cs_open(CS_ARCH_RISCV, RISCVLINT_CS_MODE, &handle) != CS_ERR_OK) {
        fprintf(stderr, "capstone: cs_open failed\n");
        return 2;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    unsigned failures = 0;
    for (int i = 0; i < nfiles; i++)
        if (scan_file(handle, files[i]) != 0) failures++;
    cs_close(&handle);

    // The census is the whole report of a -i run; there are no findings
    // to summarize below it. It is a description of the file rather than
    // a verdict on it, so it never sets the "found something" status --
    // but a file that could not be read is still a tool failure.
    if (census_mode || regs_mode || fusion_mode) return failures ? 2 : 0;

    // --json already closed each file's document with that file's
    // totals; there is no cross-file summary to print below them.
    if (!json_mode) {
        if (ntitles) {
            qsort(tally, ntitles, sizeof tally[0], cmp_tally);
            printf("Optimization opportunities by type:\n");
            for (size_t i = 0; i < ntitles; i++)
                printf("%8" PRIu64 "  %s\n", tally[i].count, tally[i].title);
            printf("\n");
        }
        func_tally_print();
        audit_tally_print();
        // Only when there were any, so the usual run is unchanged: a
        // scan that resynchronized past undecodable halfwords is not a
        // clean sweep of the section, and nothing else said so.
        if (total_skipped)
            printf("%" PRIu64 " bytes skipped unlinted\n", total_skipped);
        printf("%" PRIu64 " optimization opportunities in %" PRIu64
               " instructions\n", total_findings, total_insns);
    }
    // A tool failure outranks a dirty scan: if one of five files could
    // not be read, what the other four reported is not the answer to the
    // question that was asked.
    if (failures) return 2;
    return total_findings ? 1 : 0;
}
