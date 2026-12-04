// candscan: size candidate checks by counting the shapes they would fire
// on, with each candidate's real preconditions applied.
//
// pairscan ranks adjacent pairs by frequency and defuse profiles def-use
// distance; both answer "is there something here?". Neither answers "how
// many findings would this check actually report?", which is the question
// that decides what gets written next -- and the gap between the two has
// been an order of magnitude every time it was measured (see "What the
// measurements changed" in TODO.md). This tool closes that gap for one
// candidate at a time: it decodes operands, applies the register,
// immediate and encodability conditions the check would apply, and runs
// the same bounded liveness walk defuse uses where a fold needs one.
//
// Every probe here corresponds to a row in TODO.md, including the ones
// that came back empty. A candidate measured at zero is worth as much as
// one measured at a hundred thousand -- it is what stops the shape being
// re-derived from intuition later -- so the rejected probes stay in.
//
// Two things it reports that a fold count alone would misstate:
//
//   * the xbr split. A conditional branch between a def and its use
//     means the intermediate may escape on the taken path, which a walk
//     starting after the use cannot see. Sites carrying one are counted
//     apart rather than claimed.
//   * the ABI split. The liveness walk answers UNKNOWN at every call and
//     return because what a callee may read and what a return exposes
//     differ between the C and Go conventions. Some candidates live or
//     die on that answer, so each such probe is run twice, once with the
//     LP64D convention asserted, and both verdicts are reported. Where
//     the two agree the candidate is ABI-independent; where the ABI run
//     turns UNKNOWN into LIVE rather than DEAD, the candidate is not an
//     opportunity at all and no ABI flag would rescue it.
//
// Output is one row per key: a count plus the def-use distance
// histogram, sorted by count. `-e SUBSTR` prints the disassembled site
// behind each finding whose key matches, which is how these counts were
// checked against the code rather than trusted.
//
// Usage: candscan [-e SUBSTR -n MAX] <binary>...

#define _GNU_SOURCE
#include <capstone/capstone.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// === Minimal ELF64 definitions (mirrors tools/pairscan.c) ===


#define EI_NIDENT     16
#define EI_CLASS      4
#define ELFMAG        "\x7f""ELF"
#define SELFMAG       4
#define ELFCLASS64    2
#define EM_RISCV      243
#define SHT_PROGBITS  1
#define SHF_EXECINSTR 0x4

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

#define RV_MODE (CS_MODE_RISCV64 | CS_MODE_RISCV_C | CS_MODE_RISCV_FD |    \
                 CS_MODE_RISCV_A | CS_MODE_RISCV_V |                       \
                 CS_MODE_RISCV_ZBA |                                       \
                 CS_MODE_RISCV_ZBB | CS_MODE_RISCV_ZBC |                   \
                 CS_MODE_RISCV_ZBS | CS_MODE_RISCV_ZBKB |                  \
                 CS_MODE_RISCV_ZBKC | CS_MODE_RISCV_ZBKX)

#define NSLOT 96  // 1-31 GPR, 32+ FP, 64+ vector

static const char *example_cat = NULL;
static long example_max = 20, example_printed = 0;
static uint64_t total_insns = 0, total_undecodable = 0;

typedef struct {
    uint64_t c[6];  // distance buckets 1,2,3,4-7,8-15,16+
} hist;

static int bucket(long d)
{
    return d <= 1 ? 0 : d == 2 ? 1 : d == 3 ? 2 : d <= 7 ? 3 : d <= 15 ? 4 : 5;
}

// key -> histogram, tiny open hash
typedef struct { char *key; hist h; uint64_t n; } entry;
#define HB 16
#define HS (1u << HB)
static entry table[HS];

static void bump(const char *key, long dist)
{
    uint32_t h = 5381;
    for (const char *s = key; *s; s++) h = h * 33 + (uint8_t)*s;
    h &= HS - 1;
    for (;;) {
        if (!table[h].key) { table[h].key = strdup(key); break; }
        if (!strcmp(table[h].key, key)) break;
        h = (h + 1) & (HS - 1);
    }
    table[h].n++;
    if (dist >= 0) table[h].h.c[bucket(dist)]++;
}

// x0 is -1: it reads as zero and discards writes, carrying no dependency.
static int reg_slot(unsigned r)
{
    if (r >= RISCV_REG_X0 && r <= RISCV_REG_X31) {
        int n = (int)(r - RISCV_REG_X0);
        return n == 0 ? -1 : n;
    }
    if (r >= RISCV_REG_F0_D && r <= RISCV_REG_F31_D)
        return 32 + (int)(r - RISCV_REG_F0_D);
    if (r >= RISCV_REG_F0_F && r <= RISCV_REG_F31_F)
        return 32 + (int)(r - RISCV_REG_F0_F);
    if (r >= RISCV_REG_F0_H && r <= RISCV_REG_F31_H)
        return 32 + (int)(r - RISCV_REG_F0_H);
    if (r >= RISCV_REG_V0 && r <= RISCV_REG_V31)
        return 64 + (int)(r - RISCV_REG_V0);
    return -1;
}

static bool has_group(const cs_insn *insn, unsigned g)
{
    for (int i = 0; i < insn->detail->groups_count; i++)
        if (insn->detail->groups[i] == g) return true;
    return false;
}

static bool mn_in(const char *m, const char *const *set)
{
    for (int i = 0; set[i]; i++)
        if (strcmp(m, set[i]) == 0) return true;
    return false;
}

// The second capstone handle the liveness walks disassemble through,
// so a walk never disturbs the iterator driving the main scan.
static csh probe_handle;

static bool is_cond_branch(const cs_insn *insn)
{
    return insn->mnemonic[0] == 'b' &&
           has_group(insn, RISCV_GRP_BRANCH_RELATIVE);
}

// Any jal/jalr links into a register and ends the region. The group is
// not enough: capstone marks `jalr ra, 86(ra)` -- the ordinary PLT call
// sequence, and by far the most common call in the corpus -- as JUMP
// rather than CALL, and marks `jal <imm>` as neither. Missing those
// leaves argument setup tracked across the call, where the callee's
// clobbers make it look like a dead definition and its memory writes
// make a reload look redundant. The rd == x0 spellings print as `j` and
// `jr`, so any surviving jal/jalr mnemonic links.
static bool is_call(const cs_insn *insn)
{
    return has_group(insn, RISCV_GRP_CALL) ||
           strcmp(insn->mnemonic, "jal") == 0 ||
           strcmp(insn->mnemonic, "jalr") == 0;
}

static bool uncond_transfer(const cs_insn *insn)
{
    const char *m = insn->mnemonic;
    return strcmp(m, "j") == 0 || strcmp(m, "jr") == 0 ||
           strcmp(m, "ret") == 0 || strcmp(m, "mret") == 0 ||
           strcmp(m, "sret") == 0 || strcmp(m, "uret") == 0;
}

// capstone leaves the ra-implicit link aliases writing nothing and `ret`
// reading nothing; without the fix a reloaded ra looks like a dead def.
static void fix_implicit_ra(const cs_insn *insn, cs_regs rr, uint8_t *nr,
                            cs_regs rw, uint8_t *nw)
{
    const char *m = insn->mnemonic;
    if ((strcmp(m, "jal") == 0 || strcmp(m, "jalr") == 0) && *nw == 0)
        rw[(*nw)++] = RISCV_REG_X1;
    else if (strcmp(m, "ret") == 0 && *nr == 0)
        rr[(*nr)++] = RISCV_REG_X1;
}

// Branch-target bitset, one bit per 2-byte unit (see pairscan.c).
static uint8_t *mark_branch_targets(csh handle, const uint8_t *code,
                                    size_t size, uint64_t vaddr)
{
    uint8_t *bits = calloc(size / 2 / 8 + 1, 1);
    if (!bits) return NULL;
    cs_insn *insn = cs_malloc(handle);
    if (!insn) { free(bits); return NULL; }
    const uint8_t *p = code;
    size_t remain = size;
    uint64_t addr = vaddr;
    while (remain >= 2) {
        if (!cs_disasm_iter(handle, &p, &remain, &addr, insn)) {
            p += 2; remain -= 2; addr += 2;
            continue;
        }
        // BRANCH_RELATIVE only. An indirect `jalr rd,<off>(rs)` is in
        // the JUMP group and carries an immediate too, but that
        // immediate is an offset from a register, not an address --
        // recording it marks an unrelated instruction as a side entry
        // and suppresses findings there.
        if (!has_group(insn, RISCV_GRP_BRANCH_RELATIVE))
            continue;
        const cs_riscv *a = &insn->detail->riscv;
        for (int i = 0; i < a->op_count; i++) {
            if (a->operands[i].type != RISCV_OP_IMM) continue;
            int64_t t = a->operands[i].imm - (int64_t)vaddr;
            if (t >= 0 && (uint64_t)t < size)
                bits[(size_t)t / 2 / 8] |= (uint8_t)(1u << ((size_t)t / 2 % 8));
        }
    }
    cs_free(insn, 1);
    return bits;
}

// ---- bounded liveness, for the compare-then-branch category ----
//
// Folding `slt rd,a,b` + `bnez rd,L` into `blt a,b,L` only removes an
// instruction if rd is dead on every path leaving the branch. defuse
// scans linearly and cannot see the taken path, so this walks it: a
// bounded breadth-first search from both successors, answering DEAD only
// when every path redefines rd (or discards it) before reading it.
//
// Everything ambiguous answers UNKNOWN rather than guessing: an
// exhausted budget, an indirect jump, a branch out of the section, or a
// call that might read rd as an argument. UNKNOWN is counted separately
// from LIVE so the split between "provably not foldable" and "not
// provable either way" stays visible.

enum { LIVE_DEAD, LIVE_READ, LIVE_UNKNOWN };

#define LIVE_BUDGET 96   // instructions examined per query
#define LIVE_PATHS  16   // distinct path starts before giving up

// Absolute target of a relative branch/jump, or 0 if it has none.
static uint64_t branch_target(const cs_insn *insn)
{
    const cs_riscv *a = &insn->detail->riscv;
    for (int i = 0; i < a->op_count; i++)
        if (a->operands[i].type == RISCV_OP_IMM)
            return (uint64_t)a->operands[i].imm;
    return 0;
}

static int liveness(csh handle, cs_insn *probe, const uint8_t *code,
                    size_t size, uint64_t vaddr, const uint64_t *starts,
                    int nstarts, int slot)
{
    uint64_t queue[LIVE_PATHS], seen[LIVE_PATHS];
    int nq = 0, nseen = 0, budget = LIVE_BUDGET;
    for (int i = 0; i < nstarts && nq < LIVE_PATHS; i++)
        queue[nq++] = starts[i];

    while (nq > 0) {
        uint64_t addr = queue[--nq];
        bool dup = false;
        for (int i = 0; i < nseen; i++)
            if (seen[i] == addr) dup = true;
        if (dup) continue;
        if (nseen >= LIVE_PATHS) return LIVE_UNKNOWN;
        seen[nseen++] = addr;
        if (addr < vaddr || addr >= vaddr + size) return LIVE_UNKNOWN;

        const uint8_t *p = code + (addr - vaddr);
        size_t remain = size - (size_t)(addr - vaddr);
        uint64_t a = addr;
        for (;;) {
            if (budget-- <= 0) return LIVE_UNKNOWN;
            if (remain < 2 ||
                !cs_disasm_iter(handle, &p, &remain, &a, probe))
                return LIVE_UNKNOWN;

            cs_regs rr, rw; uint8_t nr = 0, nw = 0;
            cs_regs_access(handle, probe, rr, &nr, rw, &nw);
            fix_implicit_ra(probe, rr, &nr, rw, &nw);
            for (int i = 0; i < nr; i++)
                if (reg_slot(rr[i]) == slot) return LIVE_READ;
            bool written = false;
            for (int i = 0; i < nw; i++)
                if (reg_slot(rw[i]) == slot) written = true;
            if (written) break;          // redefined before any read

            const char *m = probe->mnemonic;
            if (is_call(probe)) {
                // No shortcut for the caller-saved temporaries: that a
                // callee cannot read t0-t6 holds for the C ABI, not for
                // every ABI, and Go passes arguments in t0/t1.
                return LIVE_UNKNOWN;
            }
            if (!strcmp(m, "ret")) {
                // Which registers a return exposes is ABI-specific --
                // a0/a1 under the C ABI, a0-a7 under Go's -- so the walk
                // declines rather than guessing.
                return LIVE_UNKNOWN;
            }
            if (is_cond_branch(probe)) {
                uint64_t t = branch_target(probe);
                if (!t) return LIVE_UNKNOWN;
                if (nq >= LIVE_PATHS) return LIVE_UNKNOWN;
                queue[nq++] = t;
                continue;                        // and fall through
            }
            if (uncond_transfer(probe)) {
                uint64_t t = branch_target(probe);
                if (!t) return LIVE_UNKNOWN;     // jr/ret-like: indirect
                if (nq >= LIVE_PATHS) return LIVE_UNKNOWN;
                queue[nq++] = t;
                break;
            }
        }
    }
    return LIVE_DEAD;
}

static int load_size(const char *m)
{
    if (!strcmp(m, "lb") || !strcmp(m, "lbu")) return 1;
    if (!strcmp(m, "lh") || !strcmp(m, "lhu")) return 2;
    if (!strcmp(m, "lw") || !strcmp(m, "lwu")) return 4;
    if (!strcmp(m, "ld")) return 8;
    return 0;
}

// The width an ordinary load or store moves, and which register file it
// moves it through. Zero for everything else -- the vector and atomic
// accesses included, which the window below has to treat as opaque
// rather than as a slot it can reason about.
static int mem_width(const char *m, bool *store, bool *fp)
{
    static const struct { const char *m; int w; bool st, fp; } t[] = {
        {"lb", 1, false, false},  {"lbu", 1, false, false},
        {"lh", 2, false, false},  {"lhu", 2, false, false},
        {"lw", 4, false, false},  {"lwu", 4, false, false},
        {"ld", 8, false, false},
        {"flw", 4, false, true},  {"fld", 8, false, true},
        {"sb", 1, true, false},   {"sh", 2, true, false},
        {"sw", 4, true, false},   {"sd", 8, true, false},
        {"fsw", 4, true, true},   {"fsd", 8, true, true},
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++)
        if (!strcmp(m, t[i].m)) {
            *store = t[i].st;
            *fp = t[i].fp;
            return t[i].w;
        }
    return 0;
}

// The one instruction a load becomes when the bytes it reads are still
// in a register: a move where the two widths match exactly, and the
// extension the load's own signedness implies where they do not. The
// bracketed forms need an extension the target may not declare, which
// is why the probe keys on the form rather than reporting one total.
//
// `zext.b` is bracketless because `andi rd,rs,255` needs no extension;
// `zext.h` and `zext.w` have no such spelling and cost two shifts
// without Zbb and Zba, which is no longer a rewrite worth making.
static const char *fwd_form(const char *st, const char *ld)
{
    if (!strcmp(st, "sd") && !strcmp(ld, "ld")) return "mv";
    if (!strcmp(st, "fsd") && !strcmp(ld, "fld")) return "fmv.d";
    if (!strcmp(st, "fsw") && !strcmp(ld, "flw")) return "fmv.s";
    if (!strcmp(st, "sw") && !strcmp(ld, "lw")) return "sext.w";
    if (!strcmp(st, "sw") && !strcmp(ld, "lwu")) return "zext.w [Zba]";
    if (!strcmp(st, "sh") && !strcmp(ld, "lh")) return "sext.h [Zbb]";
    if (!strcmp(st, "sh") && !strcmp(ld, "lhu")) return "zext.h [Zbb]";
    if (!strcmp(st, "sb") && !strcmp(ld, "lb")) return "sext.b [Zbb]";
    if (!strcmp(st, "sb") && !strcmp(ld, "lbu")) return "zext.b";
    return NULL;
}

// ---- a bit-cast routed through a frame slot ----
//
// The store-to-load probe above counts a store and a load across the two
// register files as a reason its own fold is unavailable, and never
// applied any precondition of its own to them. This does: the move that
// stands in for the pair exists only for exact widths, and only where
// the stored register still holds what it stored.
//
// `fmv.x.w` sign-extends the 32-bit value it moves, which `lw` does and
// `lwu` does not, so that pairing is not one of these.
static const char *bitcast_form(const char *st, const char *ld)
{
    if (!strcmp(st, "fsd") && !strcmp(ld, "ld")) return "fmv.x.d";
    if (!strcmp(st, "fsw") && !strcmp(ld, "lw")) return "fmv.x.w";
    if (!strcmp(st, "sd") && !strcmp(ld, "fld")) return "fmv.d.x";
    if (!strcmp(st, "sw") && !strcmp(ld, "flw")) return "fmv.w.x";
    return NULL;
}

// ---- per-region tracking ----
//
// One record per register: what wrote it, from which sources, how many
// instructions ago, and how many reads it has had since. `cgen` is a
// per-register generation counter, so a probe can ask whether a def's
// *sources* are still intact -- folding `addi rd,rs,i1` into a later
// consumer is only legal if nothing redefined rs in between, and a
// liveness query on rd cannot answer that.

typedef struct {
    bool live;
    char mn[32];   // long enough for the vector mnemonics
    long idx;
    uint64_t addr;
    int rs1, rs2;
    unsigned g1, g2;
    int64_t imm;
    bool has_imm;
    int uses;
    int nwrite;
    bool xbr;       // a conditional branch sits between the def and here
} cdr;

static cdr cd[NSLOT];
static unsigned cgen[NSLOT];

// region-local address materializations: auipc(+addi) results
typedef struct { uint64_t val; int slot; unsigned gen; bool page; } amat;
static amat amats[64];
static int namats;

// ---- a frame slot stored twice with nothing reading it between ----
//
// The store analogue of the dead-definition check, and it shares the
// windowed memory table the TODO already wants for redundant reloads.
// Only frame-relative slots (sp/fp base) are considered: a heap address
// may alias anything, and nothing in the encoding says it does not. Any
// call, fence, or write to the base register ends the window, as does a
// load from the same slot.
typedef struct { bool live; int base; int64_t disp; int sz; long idx;
                 uint64_t adr; } strec;
static strec stores[48];
static int nstores;

// ---- a slot stored and then loaded straight back ----
//
// The same window looked at from the other side: `sd rD,K(rB)` followed
// by `ld rT,K(rB)` reads back the bytes the store just wrote, so the
// load is a move from rD. TODO.md records this as a redundancy the
// windowed table could see and does not claim; this is the count behind
// that sentence.
//
// Unlike its neighbours it needs no liveness walk and no ABI split,
// because nothing is deleted -- the store stays and the load becomes a
// register move. Both of its questions are backward ones the window can
// answer: are the bytes still what the store left, and does rD still
// hold the value it stored.
typedef struct { bool live; int base; unsigned bgen; int64_t disp; int sz;
                 int data; unsigned dgen; bool fp; bool xbr; long idx;
                 uint64_t adr; char mn[32]; } fwdrec;
static fwdrec fwds[48];
static int nfwds;

// ---- a store of bytes the slot already holds ----
//
// The dual of the candidate above it: that one deletes a load whose
// destination already holds the value, this one deletes a store whose
// slot already holds it. `ld a0,K(sp)` ... `sd a0,K(sp)` writes back
// exactly what it read.
//
// A record is established by a load as well as by a store, because both
// leave the slot equal to a named register, and it survives exactly the
// accesses this window can prove miss it. The store's width has to match
// the record's: a narrower store leaves the high bytes alone and a wider
// one writes bytes the record never covered.
typedef struct { bool live; int base; unsigned bgen; int64_t disp; int sz;
                 int data; unsigned dgen; bool fp; bool xbr; bool fromst;
                 long idx; uint64_t adr; } holdrec;
static holdrec holds[48];
static int nholds;

// ---- a run of zero stores one wider store would do ----
//
// The pairwise question above undercounts what is actually there: GCC
// zeroes a frame buffer one `sb` at a time, seven in a row, and the
// opportunity is the whole run rather than three disjoint pairs. This
// tracks a contiguous byte range built by consecutive zero stores and
// prices it against the cheapest aligned cover of the same range.
static struct {
    bool live; int base; unsigned bgen; long lastidx;
    int64_t lo, hi; int n; unsigned bytes; uint64_t adr, last;
    unsigned usz; bool mixed;   // whether the run is all one width
} zr;

// How many aligned zero stores it takes to cover [lo,hi): the widest
// store whose natural alignment the offset satisfies, repeatedly.
static int zr_cover(int64_t lo, int64_t hi)
{
    int n = 0;
    for (int64_t pos = lo; pos < hi; ) {
        int64_t w = 8;
        while (w > 1 && (pos % w != 0 || pos + w > hi)) w /= 2;
        n++;
        pos += w;
    }
    return n;
}

static void show(const char *key, uint64_t from, uint64_t to);

static void zr_flush(void)
{
    if (zr.live && zr.n >= 2) {
        int k = zr_cover(zr.lo, zr.hi);
        // Price the survivors at the same encoding the run already used.
        // Crediting a merged `sd zero,K(sp)` with `c.sdsp` would report
        // Go's uncompressed stores as a merge when what they are is the
        // missed compression candidate 3 already counts, and four `sd`
        // covering 32 bytes merge into nothing at all.
        unsigned unit = zr.bytes / (unsigned)zr.n;
        unsigned cost = (unsigned)k * unit;
        if (k < zr.n && cost < zr.bytes) {
            char key[80];
            const char *bk = zr.base == 2 ? "sp"
                             : zr.base == 8 ? "fp" : "other";
            snprintf(key, sizeof key, "zrun|%d stores -> %d|%s", zr.n, k, bk);
            bump(key, zr.n);
            snprintf(key, sizeof key, "zrun|BYTES|%s|%u", bk,
                     zr.bytes - cost);
            bump(key, zr.n);
            snprintf(key, sizeof key, "zrun|TOTAL|%s", bk);
            bump(key, zr.n);
            // Where a run mixes encoded widths there is no single
            // "the encoding the run used", and the average this prices
            // it at is not a real instruction size. The check written
            // from this probe prices each store on its own instead.
            if (zr.mixed) {
                snprintf(key, sizeof key, "zrun|mixed widths|%s", bk);
                bump(key, zr.n);
            }
            show(key, zr.adr, zr.last);
        }
    }
    zr.live = false;
}

static void creset(void)
{
    memset(cd, 0, sizeof cd);
    namats = 0;
    nstores = 0;
    nfwds = 0;
    nholds = 0;
    zr_flush();
}

// ---- the same computation performed twice ----
//
// `check_const_remat` asks this question about `li`; this asks it about
// everything else that writes one register as a function of registers.
// Eligibility is structural rather than a mnemonic whitelist, because
// the match itself is on the mnemonic: two instructions with the same
// mnemonic, the same sources and the same immediate compute the same
// value. What the test has to exclude is instructions whose result is
// not a function of their register operands at all.
static bool cse_eligible(const cs_insn *insn, const char *m, int nw)
{
    if (nw != 1) return false;
    if (is_call(insn) || has_group(insn, RISCV_GRP_BRANCH_RELATIVE) ||
        has_group(insn, RISCV_GRP_JUMP) || has_group(insn, RISCV_GRP_RET))
        return false;
    const cs_riscv *a = &insn->detail->riscv;
    for (int i = 0; i < a->op_count; i++)
        if (a->operands[i].type == RISCV_OP_MEM) return false;
    // csrr/rdtime read state this window does not model; the f-prefixed
    // GPR writers (`fmv.x.d`, `fcvt.l.d`, `feq.d` ...) read the other
    // register file; li/lui/auipc are constants, which candidate 6 has,
    // and `mv` is move coalescing, which was measured and rejected.
    if (!strncmp(m, "csr", 3) || !strncmp(m, "rd", 2) || m[0] == 'f')
        return false;
    return strcmp(m, "li") && strcmp(m, "lui") && strcmp(m, "auipc") &&
           strcmp(m, "mv");
}

static int op_reg(const cs_insn *in, int i)
{
    const cs_riscv *a = &in->detail->riscv;
    if (i >= a->op_count || a->operands[i].type != RISCV_OP_REG) return -2;
    return reg_slot(a->operands[i].reg);
}

static bool op_imm(const cs_insn *in, int i, int64_t *v)
{
    const cs_riscv *a = &in->detail->riscv;
    if (i >= a->op_count || a->operands[i].type != RISCV_OP_IMM) return false;
    *v = a->operands[i].imm;
    return true;
}

// Producer classes for the redundant-extension probe. A producer
// "guarantees" an extension when its result already has the bit pattern
// the extension would produce, so the extension is a no-op.
static const char *const G_SEXTW[] = {
    "lw", "lb", "lh", "lbu", "lhu", "addw", "subw", "mulw", "divw", "divuw",
    "remw", "remuw", "addiw", "sllw", "srlw", "sraw", "slliw", "srliw",
    "sraiw", "negw", "sext.w", "sext.b", "sext.h", "zext.h", "zext.b",
    "lui", "li", NULL};
static const char *const G_ZEXTW[] = {
    "lwu", "zext.w", "zext.h", "zext.b", "lbu", "lhu", NULL};
static const char *const G_ZEXTH[] = {
    "lhu", "zext.h", "zext.b", "lbu", NULL};
static const char *const G_SEXTB[] = {"lb", "sext.b", NULL};
static const char *const G_SEXTH[] = {"lh", "sext.h", "sext.b", "lb", NULL};
static const char *const G_ZEXTB[] = {"lbu", "zext.b", NULL};

// Instructions whose sole effect is writing one GPR, so that redirecting
// that write to another register is a legal rewrite.
static const char *const PURE_DEF[] = {
    "ld", "lw", "lwu", "lh", "lhu", "lb", "lbu",
    "addi", "add", "sub", "and", "or", "xor", "andi", "ori", "xori",
    "sll", "srl", "sra", "slli", "srli", "srai", "addiw", "addw", "subw",
    "sllw", "srlw", "sraw", "slliw", "srliw", "sraiw",
    "mul", "mulw", "mulh", "mulhu", "div", "divu", "divw", "divuw",
    "rem", "remu", "remw", "remuw",
    "sext.w", "sext.b", "sext.h", "zext.w", "zext.h", "zext.b",
    "sh1add", "sh2add", "sh3add", "sh1add.uw", "sh2add.uw", "sh3add.uw",
    "add.uw", "slli.uw", "li", "lui", "auipc", "mv",
    "czero.eqz", "czero.nez", "min", "max", "minu", "maxu",
    "slt", "sltu", "slti", "sltiu", "seqz", "snez", "neg", "not",
    "andn", "orn", "xnor", "clz", "ctz", "cpop", "rev8", "orc.b",
    "bset", "bclr", "binv", "bext", "bseti", "bclri", "binvi", "bexti",
    "rol", "ror", "rori", "rolw", "rorw", "roriw", NULL};


// ---- the same walk, told the LP64D C ABI ----
//
// The ABI-agnostic walk answers UNKNOWN at every call and every return,
// because what a callee may read and what a return exposes differ
// between the C and Go conventions. That is the right default for a
// corpus holding both. But a riscv64 object that carries
// .riscv.attributes was built by a C toolchain -- Go emits none -- so
// the convention can be asserted rather than guessed. This measures what
// asserting it would buy.
static bool abi_caller_saved(int s)
{
    return s == 1 || (s >= 5 && s <= 7) || (s >= 10 && s <= 17) ||
           (s >= 28 && s <= 31);          // ra, t0-t2, a0-a7, t3-t6
}
static bool abi_arg_reg(int s) { return s >= 10 && s <= 17; }   // a0-a7
static bool abi_ret_reg(int s) { return s == 10 || s == 11; }   // a0, a1

static int liveness_abi(csh handle, cs_insn *probe, const uint8_t *code,
                        size_t size, uint64_t vaddr, const uint64_t *starts,
                        int nstarts, int slot)
{
    uint64_t queue[LIVE_PATHS], seen[LIVE_PATHS];
    int nq = 0, nseen = 0, budget = LIVE_BUDGET;
    for (int i = 0; i < nstarts && nq < LIVE_PATHS; i++) queue[nq++] = starts[i];

    while (nq > 0) {
        uint64_t addr = queue[--nq];
        bool dup = false;
        for (int i = 0; i < nseen; i++) if (seen[i] == addr) dup = true;
        if (dup) continue;
        if (nseen >= LIVE_PATHS) return LIVE_UNKNOWN;
        seen[nseen++] = addr;
        if (addr < vaddr || addr >= vaddr + size) return LIVE_UNKNOWN;

        const uint8_t *p = code + (addr - vaddr);
        size_t remain = size - (size_t)(addr - vaddr);
        uint64_t a = addr;
        for (;;) {
            if (budget-- <= 0) return LIVE_UNKNOWN;
            if (remain < 2 || !cs_disasm_iter(handle, &p, &remain, &a, probe))
                return LIVE_UNKNOWN;
            cs_regs rr, rw; uint8_t nr = 0, nw = 0;
            cs_regs_access(handle, probe, rr, &nr, rw, &nw);
            fix_implicit_ra(probe, rr, &nr, rw, &nw);
            for (int i = 0; i < nr; i++)
                if (reg_slot(rr[i]) == slot) return LIVE_READ;
            bool written = false;
            for (int i = 0; i < nw; i++)
                if (reg_slot(rw[i]) == slot) written = true;
            if (written) break;
            if (is_call(probe)) {
                if (abi_arg_reg(slot)) return LIVE_READ;   // may be an argument
                if (abi_caller_saved(slot)) break;         // clobbered: dead
                continue;                                  // callee-saved
            }
            if (!strcmp(probe->mnemonic, "ret"))
                return abi_ret_reg(slot) ? LIVE_READ : LIVE_DEAD;
            if (is_cond_branch(probe)) {
                uint64_t t = branch_target(probe);
                if (!t) return LIVE_UNKNOWN;
                if (nq >= LIVE_PATHS) return LIVE_UNKNOWN;
                queue[nq++] = t;
                continue;
            }
            if (uncond_transfer(probe)) {
                uint64_t t = branch_target(probe);
                if (!t) return LIVE_UNKNOWN;
                if (nq >= LIVE_PATHS) return LIVE_UNKNOWN;
                queue[nq++] = t;
                break;
            }
        }
    }
    return LIVE_DEAD;
}


// ---- frame-pointer teardown over a static frame ----
//
// Region discipline cannot see this one: the fp is set in the prologue
// and read in the epilogue, with every call and branch of the function
// in between. What makes `addi sp,fp,-K` removable is not locality but
// that the frame is static -- sp is written only by `addi sp,sp,imm`
// anywhere in the function, so no alloca or VLA moved it. Tracked
// linearly across the whole function, which for a contiguous function
// covers a superset of every path between the two.
static int fp_k;              // K from `addi s0,sp,K`, or INT_MIN when idle
static bool fp_dirty;         // sp written by something other than addi imm
static uint64_t fp_setup_addr;
#define FP_IDLE (-100000)

static bool fits12(int64_t v) { return v >= -2048 && v <= 2047; }

static const char *verdict(int v)
{
    return v == LIVE_DEAD ? "fold" : v == LIVE_READ ? "live" : "unk";
}

// Print the site behind a finding when -e names its category, so the
// counts can be read against the actual code rather than trusted.
static const uint8_t *ex_code;
static size_t ex_size;
static uint64_t ex_vaddr;
static const char *ex_path;

static void show(const char *key, uint64_t from, uint64_t to)
{
    if (!example_cat || !strstr(key, example_cat)) return;
    if (example_printed++ >= example_max) return;
    printf("EX %s [%s]\n", key, ex_path);
    cs_insn *in = cs_malloc(probe_handle);
    if (!in) return;
    const uint8_t *p = ex_code + (from - ex_vaddr);
    size_t rem = ex_size - (size_t)(from - ex_vaddr);
    uint64_t a = from;
    while (a <= to && rem >= 2 && cs_disasm_iter(probe_handle, &p, &rem, &a, in))
        printf("   %#" PRIx64 ": %s %s\n", in->address, in->mnemonic,
               in->op_str);
    cs_free(in, 1);
}

// One instruction of the czero window.
enum { CZ_OTHER, CZ_ZERO, CZ_MV, CZ_BR, CZ_PURE };
typedef struct {
    int kind;
    uint64_t addr, tgt;
    unsigned size;
    int rd, rs;           // CZ_BR: rs is the register tested against zero
    bool istgt;
} czrec;
static uint64_t czbytes;

// One instruction of the LR/SC window: what the constrained-loop rule
// holds against it.
enum { LB_LOAD = 1, LB_STORE = 2, LB_NONBASE = 4, LB_JALR = 8, LB_SYS = 16,
       LB_BACK = 32, LB_BACKJ = 64 };
typedef struct { uint64_t addr; long idx; unsigned bad; char mn[16]; } lrent;
#define LRRING 32
static lrent lring[LRRING];
static struct {
    bool live; uint64_t addr; long idx; int w, base; bool basemod;
    unsigned bad; char badmn[16];
} lrs;
static struct {
    bool live; uint64_t addr, lraddr; long idx, lridx;
    unsigned bad, rbad; char badmn[16]; bool mismatch;
} scs;

static const char *const BASE_I[] = {
    "add", "addi", "addw", "addiw", "sub", "subw", "and", "andi", "or",
    "ori", "xor", "xori", "sll", "slli", "sllw", "slliw", "srl", "srli",
    "srlw", "srliw", "sra", "srai", "sraw", "sraiw", "slt", "slti", "sltu",
    "sltiu", "lui", "auipc", "li", "mv", "nop", "not", "neg", "negw",
    "sext.w", "seqz", "snez", "sltz", "sgtz", "zext.b", "beq", "bne", "blt",
    "bge", "bltu", "bgeu", "beqz", "bnez", "blez", "bgez", "bltz", "bgtz",
    "bgt", "ble", "bgtu", "bleu", "j", "jal", "addi16sp", "addi4spn", NULL};

static void lr_emit(bool loop, long len)
{
    char key[96];
    unsigned bad = scs.bad | (loop ? scs.rbad : 0);
    static const struct { unsigned f; const char *s; } why[] = {
        {LB_LOAD, "a load"}, {LB_STORE, "a store"}, {LB_JALR, "a jalr"},
        {LB_SYS, "a fence or system instruction"},
        {LB_BACK, "a backward conditional branch"},
        {LB_BACKJ, "a backward jump"}};
    for (size_t i = 0; i < sizeof why / sizeof *why; i++)
        if (bad & why[i].f) {
            snprintf(key, sizeof key, "lrsc|violation|%s", why[i].s);
            bump(key, -1); show(key, scs.lraddr, scs.addr + 12);
        }
    if (bad & LB_NONBASE) {
        snprintf(key, sizeof key, "lrsc|violation|outside base I: %s",
                 scs.badmn);
        bump(key, -1); show(key, scs.lraddr, scs.addr + 12);
    }
    if (scs.mismatch) {
        bad |= 256;
        bump("lrsc|violation|sc width or address differs from lr", -1);
        show("lrsc|violation|sc width or address differs from lr",
             scs.lraddr, scs.addr + 12);
    }
    if (loop && len > 16) {
        bad |= 512;
        bump("lrsc|violation|loop over 16 instructions", -1);
        show("lrsc|violation|loop over 16 instructions", scs.lraddr,
             scs.addr + 12);
    }
    if (loop) {
        if (len > 16) snprintf(key, sizeof key, "lrsc|looplen|over 16");
        else snprintf(key, sizeof key, "lrsc|looplen|%02ld", len);
        bump(key, -1);
    }
    snprintf(key, sizeof key, "lrsc|TOTAL|%s, %s",
             loop ? "retry loop" : "no retry branch within 8",
             bad ? "violating" : "constrained");
    bump(key, -1); show(key, scs.lraddr, scs.addr + 12);
    scs.live = false;
}

// sp bookkeeping for the stack probe.
static struct { long idx; int64_t disp; uint64_t addr; } sppend[8];
static int nsppend;
static struct { long idx; int64_t k; } sprel;
static int spmis;

static void sp_flush(long idx, bool reserve, int64_t k)
{
    int n = 0;
    for (int i = 0; i < nsppend; i++) {
        if (reserve && k <= sppend[i].disp) {
            bump("stack|below sp|store, then reserved within 8", -1);
            show("stack|below sp|store, then reserved within 8",
                 sppend[i].addr, sppend[i].addr + 20);
        } else if (reserve || idx - sppend[i].idx > 8 || idx < 0) {
            bump("stack|below sp|store, never reserved", -1);
            show("stack|below sp|store, never reserved", sppend[i].addr,
                 sppend[i].addr + 20);
        } else {
            sppend[n++] = sppend[i];
        }
    }
    nsppend = n;
}

static void scan_section(csh handle, const char *path, const uint8_t *code,
                         size_t size, uint64_t vaddr)
{
    ex_code = code; ex_size = size; ex_vaddr = vaddr; ex_path = path;
    fp_k = FP_IDLE; fp_dirty = true; nstores = 0; nfwds = 0;
    uint8_t *bits = mark_branch_targets(handle, code, size, vaddr);
    if (!bits) return;
    cs_insn *insn = cs_malloc(handle);
    cs_insn *probe = cs_malloc(probe_handle);
    if (!insn || !probe) { free(bits); return; }

    const uint8_t *p = code;
    size_t remain = size;
    uint64_t addr = vaddr;
    long idx = 0;
    bool prev_cb = false;
    uint64_t prev_cb_addr = 0, prev_cb_tgt = 0;
    unsigned prev_cb_size = 0;
    czrec czp = {CZ_OTHER}, czb = {CZ_OTHER};
    char key_lr[96];
    lrs.live = scs.live = false; nsppend = 0; sprel.idx = 0; spmis = 0;
    memset(lring, 0, sizeof lring);
    creset();
    memset(cgen, 0, sizeof cgen);

    while (remain >= 2) {
        uint64_t here = addr;
        if (!cs_disasm_iter(handle, &p, &remain, &addr, insn)) {
            p += 2; remain -= 2; addr += 2;
            total_undecodable++;
            creset();
            czp.kind = czb.kind = CZ_OTHER;
            lrs.live = false;
            if (scs.live) lr_emit(false, 0);
            sp_flush(-1, false, 0); sprel.idx = 0; spmis = 0;
            continue;
        }
        total_insns++;
        idx++;
        uint64_t off = here - vaddr;
        if (bits[off / 2 / 8] & (1u << (off / 2 % 8)))
            creset();                       // side entry: nothing carries in

        const char *m = insn->mnemonic;
        uint64_t next = addr;               // address after this instruction
        cs_regs rr, rw; uint8_t nr = 0, nw = 0;
        cs_regs_access(handle, insn, rr, &nr, rw, &nw);
        fix_implicit_ra(insn, rr, &nr, rw, &nw);

        int d0 = op_reg(insn, 0), s1 = op_reg(insn, 1), s2 = op_reg(insn, 2);
        int64_t i2 = 0, i1 = 0;
        bool hasi2 = op_imm(insn, 2, &i2), hasi1 = op_imm(insn, 1, &i1);

        // ---- an extension whose producer already guarantees it ----
        {
            const char *const *g = NULL;
            const char *tag = NULL;
            int src = s1;
            if (!strcmp(m, "sext.w")) { g = G_SEXTW; tag = "sext.w"; }
            else if (!strcmp(m, "zext.w")) { g = G_ZEXTW; tag = "zext.w"; }
            else if (!strcmp(m, "zext.h")) { g = G_ZEXTH; tag = "zext.h"; }
            else if (!strcmp(m, "sext.b")) { g = G_SEXTB; tag = "sext.b"; }
            else if (!strcmp(m, "sext.h")) { g = G_SEXTH; tag = "sext.h"; }
            else if (!strcmp(m, "zext.b")) { g = G_ZEXTB; tag = "zext.b"; }
            else if (!strcmp(m, "andi") && hasi2 && i2 == 255) {
                g = G_ZEXTB; tag = "zext.b(andi)";
            }
            if (g && src >= 0 && cd[src].live && mn_in(cd[src].mn, g)) {
                bool inplace = (d0 == src);
                char key[96];
                snprintf(key, sizeof key, "redext|%s|after %s|%s", tag,
                         cd[src].mn, inplace ? "delete" : "->mv");
                bump(key, idx - cd[src].idx);
                snprintf(key, sizeof key, "redext|BYTES|%s|%u",
                         inplace ? "delete" : "->mv", insn->size);
                bump(key, idx - cd[src].idx);
                snprintf(key, sizeof key, "redext|TOTAL|%s|%s",
                         inplace ? "delete" : "->mv",
                         cd[src].xbr ? "xbr" : "clean");
                bump(key, idx - cd[src].idx);
                show(key, cd[src].addr, here);
            }
        }

        // ---- addi + addi chain ----
        if ((!strcmp(m, "addi") || !strcmp(m, "mv")) && d0 >= 0 && s1 >= 0 &&
            cd[s1].live && cd[s1].uses == 0 &&
            (!strcmp(cd[s1].mn, "addi") || !strcmp(cd[s1].mn, "mv")) &&
            cd[s1].rs1 >= 0 && cd[s1].g1 == cgen[cd[s1].rs1]) {
            int64_t add2 = hasi2 ? i2 : 0;
            int64_t sum = cd[s1].imm + add2;
            const char *kind = strcmp(m, "mv") ? "addi" : "mv";
            char key[96];
            if (!fits12(sum)) {
                snprintf(key, sizeof key, "addichain|%s|sum does not fit "
                         "imm12", kind);
                bump(key, idx - cd[s1].idx);
            } else if (d0 == s1) {
                snprintf(key, sizeof key, "addichain|%s|writeback (free)|%s",
                         kind, cd[s1].xbr ? "xbr" : "clean");
                bump(key, idx - cd[s1].idx);
            } else {
                int v = liveness(probe_handle, probe, code, size, vaddr,
                                 &next, 1, s1);
                int va = liveness_abi(probe_handle, probe, code, size, vaddr,
                                      &next, 1, s1);
                // The dominant shape is the frame-pointer teardown
                // `addi s0,sp,N` ... `addi sp,s0,-N`, which folds to
                // `addi sp,sp,0` -- nothing at all. Count it apart: it is
                // one idiom rather than a general opportunity, and both
                // instructions go, not one.
                int root = cd[s1].rs1;
                const char *shape =
                    (d0 == 2 && root == 2) ? "sp restore from fp"
                    : (sum == 0 && d0 == root) ? "folds to a nop"
                    : (sum == 0) ? "folds to mv" : "folds to one addi";
                snprintf(key, sizeof key, "addichain|%s|third reg|%s|%s",
                         kind, verdict(v), cd[s1].xbr ? "xbr" : "clean");
                bump(key, idx - cd[s1].idx);
                if (v == LIVE_DEAD) {
                    snprintf(key, sizeof key, "addishape|%s|%s|%s", kind,
                             shape, cd[s1].xbr ? "xbr" : "clean");
                    bump(key, idx - cd[s1].idx);
                }
                show(key, cd[s1].addr, here);
                snprintf(key, sizeof key, "addichain|%s|third reg|ABI %s|%s",
                         kind, verdict(va), cd[s1].xbr ? "xbr" : "clean");
                bump(key, idx - cd[s1].idx);
            }
        }

        // ---- addi folded into the memory offset that follows it ----
        //
        // The shape `check_base_add_to_offset` fires on, counted before
        // the liveness condition rather than after, so the raw column in
        // TODO.md has a number of the same kind as its neighbours. The
        // check requires the two to be adjacent, so this asks for the
        // base's def to be the immediately preceding instruction.
        {
            const cs_riscv *ra = &insn->detail->riscv;
            int mbase = -1; int64_t mdisp = 0;
            for (int i = 0; i < ra->op_count; i++)
                if (ra->operands[i].type == RISCV_OP_MEM) {
                    mbase = reg_slot(ra->operands[i].mem.base);
                    mdisp = ra->operands[i].mem.disp;
                }
            int sz = load_size(m);
            bool store = !strcmp(m, "sd") || !strcmp(m, "sw") ||
                         !strcmp(m, "sh") || !strcmp(m, "sb");
            // The float forms fold the same way; their data register is
            // in the other file, so neither the self-killing case nor the
            // store-data exclusion can apply to them.
            bool fp = !strcmp(m, "flw") || !strcmp(m, "fld") ||
                      !strcmp(m, "fsw") || !strcmp(m, "fsd");
            if (mbase > 0 && (sz || store || fp) && cd[mbase].live &&
                cd[mbase].idx == idx - 1 && cd[mbase].rs1 > 0 &&
                mbase != 2 && mbase != 3 && mbase != 4 &&
                (!strcmp(cd[mbase].mn, "addi") || !strcmp(cd[mbase].mn, "mv")) &&
                cd[mbase].g1 == cgen[cd[mbase].rs1]) {
                int64_t sum = (cd[mbase].has_imm ? cd[mbase].imm : 0) + mdisp;
                if (fits12(sum) && !(store && !fp && d0 == mbase)) {
                    const char *br = cd[mbase].xbr ? "xbr" : "clean";
                    char key[96];
                    bump("baseadd|TOTAL", -1);
                    // A load into its own base kills the address by
                    // construction; everything else has to ask the walk.
                    if (sz && !fp && d0 == mbase) {
                        snprintf(key, sizeof key, "baseadd|self-killing|%s", br);
                        bump(key, -1);
                    } else {
                        int v = liveness(probe_handle, probe, code, size,
                                         vaddr, &next, 1, mbase);
                        snprintf(key, sizeof key, "baseadd|walk %s|%s",
                                 verdict(v), br);
                        bump(key, -1);
                    }
                }
            }
        }

        // ---- slli + srli/srai with equal shifts ----
        if ((!strcmp(m, "srli") || !strcmp(m, "srai")) && s1 >= 0 && hasi2 &&
            cd[s1].live && cd[s1].uses == 0 && !strcmp(cd[s1].mn, "slli") &&
            cd[s1].rs1 >= 0 && cd[s1].g1 == cgen[cd[s1].rs1]) {
            int64_t a = cd[s1].imm, b = i2;
            const char *rewrite = NULL;
            bool arith = !strcmp(m, "srai");
            if (a == b) {
                int keep = 64 - (int)a;
                if (!arith) {
                    if (keep == 32) rewrite = "zext.w (implemented)";
                    else if (keep == 16) rewrite = "zext.h [Zbb]";
                    else if (keep <= 11) rewrite = "andi [base ISA]";
                } else {
                    if (keep == 32) rewrite = "sext.w [base ISA]";
                    else if (keep == 16) rewrite = "sext.h [Zbb]";
                    else if (keep == 8) rewrite = "sext.b [Zbb]";
                }
            }
            char key[96];
            if (rewrite)
                snprintf(key, sizeof key, "shiftpair|%s|%s", rewrite,
                         d0 == s1 ? "in-place" : "third reg");
            else if (a == b)
                snprintf(key, sizeof key, "shiftpair|equal shift, no 1-insn "
                         "form|keep=%d", 64 - (int)a);
            else
                snprintf(key, sizeof key, "shiftpair|bitfield extract "
                         "(a!=b)|-");
            bump(key, idx - cd[s1].idx);
        }

        // ---- slli.uw / zext.w feeding an add: the Zba .uw forms ----
        if (!strcmp(m, "add") && d0 >= 0 && s1 >= 0 && s2 >= 0) {
            for (int which = 0; which < 2; which++) {
                int prod = which ? s2 : s1, other = which ? s1 : s2;
                if (prod < 0 || !cd[prod].live || cd[prod].uses != 0) continue;
                if (d0 != prod || other == prod) continue;
                if (cd[prod].rs1 < 0 || cd[prod].g1 != cgen[cd[prod].rs1])
                    continue;
                if (!strcmp(cd[prod].mn, "slli.uw") && cd[prod].imm >= 1 &&
                    cd[prod].imm <= 3) {
                    char key[64];
                    snprintf(key, sizeof key, "zba.uw|sh%dadd.uw [Zba]",
                             (int)cd[prod].imm);
                    bump(key, idx - cd[prod].idx);
                } else if (!strcmp(cd[prod].mn, "zext.w")) {
                    bump("zba.uw|add.uw [Zba]", idx - cd[prod].idx);
                }
            }
        }

        // ---- a producer immediately consumed by a move ----
        if (!strcmp(m, "mv") && d0 >= 0 && s1 >= 0 && cd[s1].live &&
            cd[s1].uses == 0 && cd[s1].idx == idx - 1 && d0 != s1 &&
            cd[s1].nwrite == 1 && mn_in(cd[s1].mn, PURE_DEF) &&
            strcmp(cd[s1].mn, "mv")) {
            int v = liveness(probe_handle, probe, code, size, vaddr,
                             &next, 1, s1);
            int va = liveness_abi(probe_handle, probe, code, size, vaddr,
                                  &next, 1, s1);
            char key[96];
            snprintf(key, sizeof key, "movecoal|%s", verdict(v));
            bump(key, 1);
            snprintf(key, sizeof key, "movecoal|ABI %s", verdict(va));
            bump(key, 1);
            if (v == LIVE_DEAD) {
                snprintf(key, sizeof key, "movecoal|fold|producer %s",
                         cd[s1].mn);
                bump(key, 1);
            } else if (v == LIVE_UNKNOWN) {
                // The walk stops at a call because a callee may read the
                // register as an argument -- true of no ABI in particular.
                // Split it out: under the C ABI these are folds.
                const uint8_t *q = code + (next - vaddr);
                size_t rem2 = size - (size_t)(next - vaddr);
                uint64_t a2 = next;
                bool call_next = rem2 >= 2 &&
                    cs_disasm_iter(probe_handle, &q, &rem2, &a2, probe) &&
                    is_call(probe);
                bump(call_next ? "movecoal|unk|blocked by the call after it"
                               : "movecoal|unk|other", 1);
            }
        }

        // ---- li feeding an op that has an immediate form ----
        {
            static const char *const COMM[] = {"add", "and", "or", "xor",
                                               NULL};
            static const char *const SND[] = {"sll", "srl", "sra", "slt",
                                              "sltu", "sub", NULL};
            bool comm = mn_in(m, COMM), snd = mn_in(m, SND);
            if ((comm || snd) && d0 >= 0 && s1 >= 0 && s2 >= 0) {
                for (int which = 0; which < 2; which++) {
                    if (which == 0 && !comm) continue;   // s1 side
                    int prod = which ? s2 : s1, other = which ? s1 : s2;
                    if (prod < 0 || other == prod) continue;
                    if (!cd[prod].live || cd[prod].uses != 0) continue;
                    if (strcmp(cd[prod].mn, "li")) continue;
                    int64_t c = cd[prod].imm;
                    bool ok = fits12(c);
                    if (!strcmp(m, "sub")) ok = fits12(-c);
                    if (!strcmp(m, "sll") || !strcmp(m, "srl") ||
                        !strcmp(m, "sra"))
                        ok = (c >= 0 && c <= 63);
                    if (!ok) { bump("liimm|constant does not fit", -1); continue; }
                    int v = (d0 == prod)
                        ? LIVE_DEAD
                        : liveness(probe_handle, probe, code, size, vaddr,
                                   &next, 1, prod);
                    char key[96];
                    snprintf(key, sizeof key, "liimm|%s|%s", m, verdict(v));
                    bump(key, idx - cd[prod].idx);
                    snprintf(key, sizeof key, "liimm|TOTAL|%s", verdict(v));
                    bump(key, idx - cd[prod].idx);
                    break;
                }
            }
        }


        // ---- not + logic: the Zbb andn/orn/xnor forms ----
        if ((!strcmp(m, "and") || !strcmp(m, "or") || !strcmp(m, "xor")) &&
            d0 >= 0 && s1 >= 0 && s2 >= 0) {
            for (int w = 0; w < 2; w++) {
                int prod = w ? s2 : s1, other = w ? s1 : s2;
                if (prod < 0 || other == prod) continue;
                if (!cd[prod].live || cd[prod].uses != 0) continue;
                if (strcmp(cd[prod].mn, "not")) continue;
                char key[96];
                snprintf(key, sizeof key, "zbblogic|%sn [Zbb]|%s",
                         !strcmp(m, "xor") ? "x" : m,
                         d0 == prod ? "writeback" : "third reg");
                bump(key, idx - cd[prod].idx);
                break;
            }
        }

        // ---- srli + andi 1: the Zbs bexti form ----
        if (!strcmp(m, "andi") && hasi2 && i2 == 1 && s1 >= 0 &&
            cd[s1].live && cd[s1].uses == 0 && cd[s1].has_imm &&
            (!strcmp(cd[s1].mn, "srli") || !strcmp(cd[s1].mn, "srliw")) &&
            cd[s1].rs1 >= 0 && cd[s1].g1 == cgen[cd[s1].rs1]) {
            bump("zbs|srli+andi 1 -> bexti [Zbs]", idx - cd[s1].idx);
        }

        // ---- li of a mask + and: a one-instruction extension ----
        if (!strcmp(m, "and") && d0 >= 0 && s1 >= 0 && s2 >= 0) {
            for (int w = 0; w < 2; w++) {
                int prod = w ? s2 : s1, other = w ? s1 : s2;
                if (prod < 0 || other == prod) continue;
                if (!cd[prod].live || cd[prod].uses != 0) continue;
                if (strcmp(cd[prod].mn, "li") && strcmp(cd[prod].mn, "lui"))
                    continue;
                int64_t c = cd[prod].imm;
                const char *rw = NULL;
                if (c == 0xffff) rw = "zext.h [Zbb]";
                else if (c == 0xffffffffLL) rw = "zext.w [Zba]";
                else if (c == 0xff) rw = "andi (base ISA)";
                if (!rw) continue;
                char key[96];
                snprintf(key, sizeof key, "maskconst|%s", rw);
                bump(key, idx - cd[prod].idx);
                break;
            }
        }

        // ---- 4-byte encodings a Zcb form would spell in 2 ----
        //
        // The whole C++/Rust corpus declares zcb1p0, so any of these is
        // two bytes the assembler left on the table. Zcb's register
        // fields are three bits: x8-x15 only.
        if (insn->size == 4) {
            bool r0 = d0 >= 8 && d0 <= 15, rs = s1 >= 8 && s1 <= 15;
            bool r2 = s2 >= 8 && s2 <= 15;
            const char *form = NULL;
            if (r0 && d0 == s1) {
                if (!strcmp(m, "zext.b")) form = "c.zext.b";
                else if (!strcmp(m, "sext.b")) form = "c.sext.b";
                else if (!strcmp(m, "zext.h")) form = "c.zext.h";
                else if (!strcmp(m, "sext.h")) form = "c.sext.h";
                else if (!strcmp(m, "zext.w")) form = "c.zext.w";
                else if (!strcmp(m, "not")) form = "c.not";
                else if (!strcmp(m, "andi") && hasi2 && i2 == 255)
                    form = "c.zext.b (andi rd,rd,255)";
            }
            // c.mul is `rd = rd * rs2'`, and multiplication commutes, so
            // either source may be the destination. This probe first
            // required the destination to be the *first* source and
            // undercounted every corpus by the commuted form -- 303
            // sites in libQt6Core, 18,943 in libxul. check_zcb_compressible
            // decodes it correctly and is what found the gap.
            if (!form && !strcmp(m, "mul") && r0 &&
                ((d0 == s1 && r2) || (d0 == s2 && rs)))
                form = "c.mul";
            if (form) {
                char key[96];
                snprintf(key, sizeof key, "zcb|%s", form);
                bump(key, -1);
                bump("zcb|TOTAL", -1);
            }
            // c.lbu/c.lhu/c.lh/c.sb/c.sh: base and data both x8-x15, and a
            // displacement inside the two-bit (byte) or one-bit (half) field
            const cs_riscv *ra = &insn->detail->riscv;
            if (ra->op_count == 2 && ra->operands[1].type == RISCV_OP_MEM) {
                int base = reg_slot(ra->operands[1].mem.base);
                int64_t disp = ra->operands[1].mem.disp;
                bool ok = r0 && base >= 8 && base <= 15;
                const char *f2 = NULL;
                if (ok && !strcmp(m, "lbu") && disp >= 0 && disp <= 3)
                    f2 = "c.lbu";
                else if (ok && !strcmp(m, "lhu") && (disp == 0 || disp == 2))
                    f2 = "c.lhu";
                else if (ok && !strcmp(m, "lh") && (disp == 0 || disp == 2))
                    f2 = "c.lh";
                else if (ok && !strcmp(m, "sb") && disp >= 0 && disp <= 3)
                    f2 = "c.sb";
                else if (ok && !strcmp(m, "sh") && (disp == 0 || disp == 2))
                    f2 = "c.sh";
                if (f2) {
                    char key[96];
                    snprintf(key, sizeof key, "zcb|%s", f2);
                    bump(key, -1);
                    bump("zcb|TOTAL", -1);
                }
            }
        }

        // ---- two shifts of one source ORed together: Zbb rori ----
        if (!strcmp(m, "or") && d0 >= 0 && s1 >= 0 && s2 >= 0 && s1 != s2 &&
            cd[s1].live && cd[s2].live && cd[s1].uses == 0 &&
            cd[s2].uses == 0 && cd[s1].has_imm && cd[s2].has_imm &&
            cd[s1].rs1 >= 0 && cd[s1].rs1 == cd[s2].rs1 &&
            cd[s1].g1 == cgen[cd[s1].rs1] && cd[s2].g1 == cgen[cd[s2].rs1]) {
            bool a_l = !strcmp(cd[s1].mn, "slli"), a_r = !strcmp(cd[s1].mn, "srli");
            bool b_l = !strcmp(cd[s2].mn, "slli"), b_r = !strcmp(cd[s2].mn, "srli");
            if ((a_l && b_r) || (a_r && b_l)) {
                if (cd[s1].imm + cd[s2].imm == 64)
                    bump("rotate|slli+srli+or -> rori [Zbb]", -1);
                else
                    bump("rotate|shift pair ORed, not a rotation", -1);
            }
        }

        // ---- a frame slot stored twice with nothing reading it between ----
        {
            const cs_riscv *ra = &insn->detail->riscv;
            int msz = 0;
            if (!strcmp(m, "sd")) msz = 8;
            else if (!strcmp(m, "sw")) msz = 4;
            else if (!strcmp(m, "sh")) msz = 2;
            else if (!strcmp(m, "sb")) msz = 1;
            int lsz = load_size(m);
            int mbase = -1; int64_t mdisp = 0;
            for (int i = 0; i < ra->op_count; i++)
                if (ra->operands[i].type == RISCV_OP_MEM) {
                    mbase = reg_slot(ra->operands[i].mem.base);
                    mdisp = ra->operands[i].mem.disp;
                }
            if (msz && (mbase == 2 || mbase == 8)) {
                for (int i = 0; i < nstores; i++)
                    if (stores[i].live && stores[i].base == mbase &&
                        stores[i].disp == mdisp && stores[i].sz == msz) {
                        char key[64];
                        snprintf(key, sizeof key, "deadstore|%s|sz%d",
                                 mbase == 2 ? "sp" : "fp", msz);
                        bump(key, idx - stores[i].idx);
                        bump("deadstore|TOTAL", idx - stores[i].idx);
                        stores[i].live = false;
                        break;
                    }
                if (nstores < 48)
                    stores[nstores++] = (strec){true, mbase, mdisp, msz, idx,
                                                here};
            } else if (lsz || msz) {
                // a load from the slot keeps the earlier store alive; a
                // store through any other base may alias it
                for (int i = 0; i < nstores; i++)
                    if (stores[i].live &&
                        (mbase < 0 || (stores[i].base == mbase &&
                                       stores[i].disp == mdisp) ||
                         (mbase != 2 && mbase != 8)))
                        stores[i].live = false;
            }
            if (is_call(insn)) nstores = 0;
        }

        // ---- a slot stored and then loaded straight back ----
        //
        // The width has to match exactly. A narrower load of a wider
        // store is a field extraction rather than a move, and a wider
        // load reads bytes the store never wrote.
        {
            const cs_riscv *ra = &insn->detail->riscv;
            int mbase = -1; int64_t mdisp = 0; bool hasmem = false;
            for (int i = 0; i < ra->op_count; i++)
                if (ra->operands[i].type == RISCV_OP_MEM) {
                    hasmem = true;
                    mbase = reg_slot(ra->operands[i].mem.base);
                    mdisp = ra->operands[i].mem.disp;
                }
            bool st = false, isfp = false;
            int w = mem_width(m, &st, &isfp);
            if (!w && (hasmem || m[0] == 'v' || !strncmp(m, "fence", 5) ||
                       !strncmp(m, "amo", 3) || !strncmp(m, "lr.", 3) ||
                       !strncmp(m, "sc.", 3))) {
                // An access the window cannot model -- vector, atomic,
                // or an ordering barrier. Nothing held survives it. The
                // mnemonics are listed rather than left to `hasmem`
                // because whether capstone gives one of these a memory
                // operand is exactly the kind of thing its RISC-V model
                // has been wrong about before.
                nfwds = 0;
            } else if (w && st && mbase >= 0) {
                // A store through another base may alias what is held;
                // through this one, overlapping bytes replace it and
                // disjoint bytes provably miss it. That is the only
                // aliasing question this window answers positively.
                for (int i = 0; i < nfwds; i++)
                    if (fwds[i].live &&
                        !(fwds[i].base == mbase &&
                          (mdisp + w <= fwds[i].disp ||
                           fwds[i].disp + fwds[i].sz <= mdisp)))
                        fwds[i].live = false;
                if (nfwds < 48 && d0 >= -1) {
                    fwdrec *r = &fwds[nfwds++];
                    *r = (fwdrec){true, mbase, cgen[mbase], mdisp, w, d0,
                                  d0 >= 0 ? cgen[d0] : 0, isfp, false, idx,
                                  here, {0}};
                    snprintf(r->mn, sizeof r->mn, "%s", m);
                }
            } else if (w && !st && mbase >= 0) {
                for (int i = 0; i < nfwds; i++) {
                    fwdrec *r = &fwds[i];
                    if (!r->live || r->base != mbase || r->disp != mdisp ||
                        r->sz != w)
                        continue;
                    long d = idx - r->idx;
                    char key[80];
                    const char *why = NULL;
                    // Every shape that reaches a matching load and is not
                    // an opportunity is counted under the reason it is
                    // not one. Those reasons are the part of this that
                    // intuition gets wrong, and each row is a key `-e`
                    // can be pointed at.
                    if (cgen[mbase] != r->bgen) {
                        // Mostly one idiom: `addi sp,s0,-K` restores sp
                        // to the value it already had, so the address is
                        // in fact unchanged. Recognising that means
                        // modelling the teardown candidate 8 measures,
                        // and a probe that cannot prove the address is
                        // the same declines rather than guesses.
                        snprintf(key, sizeof key,
                                 "fwd|base moved since the store|%s",
                                 mbase == 2 ? "sp" : "other");
                        why = key;
                    } else if (r->fp != isfp) {
                        // A bit-cast through memory. `fmv.w.x` and
                        // `fmv.x.w`, or their 64-bit counterparts, do it
                        // in one instruction and no memory at all --
                        // a different rewrite from this one, so it is
                        // counted rather than claimed.
                        why = "fwd|across the register files";
                        // Candidate 22, sized with its own
                        // preconditions rather than as a rejection.
                        const char *bf = bitcast_form(r->mn, m);
                        if (!bf) {
                            bump("bitcast|width or kind does not match", d);
                        } else if (r->data < 0) {
                            bump("bitcast|stored zero", d);
                        } else if (cgen[r->data] != r->dgen) {
                            bump("bitcast|source overwritten", d);
                        } else {
                            char bk[80];
                            snprintf(bk, sizeof bk, "bitcast|%s", bf);
                            bump(bk, d);
                            bump(r->base == 2 || r->base == 8
                                     ? "bitcast|base sp/fp"
                                     : "bitcast|base other", d);
                            // Every one of these moves is four bytes and
                            // has no compressed spelling, so the rewrite
                            // shortens nothing where the load was
                            // already two and breaks even where it was
                            // four. What it removes is the memory.
                            bump(insn->size == 2 ? "bitcast|load already 2 bytes"
                                                 : "bitcast|load 4 bytes", d);
                            if (r->xbr) bump("bitcast|xbr", d);
                            bump("bitcast|TOTAL", d);
                            show(bk, r->adr, here);
                        }
                    } else if (r->data < 0) {
                        why = "fwd|stored zero -> li rd,0";
                    } else if (cgen[r->data] != r->dgen) {
                        why = "fwd|source overwritten";
                    } else if (r->data == d0) {
                        // The value is already where the load puts it, so
                        // the load is redundant on its own and the store
                        // with it -- a different finding from this one.
                        why = "fwd|already in that register";
                    }
                    if (why) {
                        bump(why, d);
                        show(why, r->adr, here);
                    } else {
                        const char *f = fwd_form(r->mn, m);
                        if (f) {
                            snprintf(key, sizeof key, "fwd|%s", f);
                            bump(key, d);
                            bump(r->base == 2 || r->base == 8
                                     ? "fwd|base sp/fp"
                                     : "fwd|base other", d);
                            // `c.mv` names any two registers, so the
                            // move is two bytes whenever it is a move at
                            // all; every extension form writes a second
                            // register and so stays four. The rewrite
                            // therefore saves bytes only where a
                            // four-byte load becomes `mv`, and the split
                            // is reported rather than assumed.
                            bump(insn->size == 2 ? "fwd|load already 2 bytes"
                                                 : "fwd|load 4 bytes", d);
                            if (insn->size == 4 && !strcmp(f, "mv"))
                                bump("fwd|BYTES|2", d);
                            if (r->xbr) bump("fwd|xbr", d);
                            bump("fwd|TOTAL", d);
                            show(key, r->adr, here);
                        }
                    }
                    break;
                }
            }
        }

        // ---- a store of bytes the slot already holds ----
        {
            const cs_riscv *ra = &insn->detail->riscv;
            int mbase = -1; int64_t mdisp = 0; bool hasmem = false;
            for (int i = 0; i < ra->op_count; i++)
                if (ra->operands[i].type == RISCV_OP_MEM) {
                    hasmem = true;
                    mbase = reg_slot(ra->operands[i].mem.base);
                    mdisp = ra->operands[i].mem.disp;
                }
            bool st = false, isfp = false;
            int w = mem_width(m, &st, &isfp);
            if (!w && (hasmem || m[0] == 'v' || !strncmp(m, "fence", 5) ||
                       !strncmp(m, "amo", 3) || !strncmp(m, "lr.", 3) ||
                       !strncmp(m, "sc.", 3))) {
                nholds = 0;
            } else if (w && mbase >= 0) {
                if (st) {
                    for (int i = 0; i < nholds; i++) {
                        holdrec *r = &holds[i];
                        if (!r->live || r->base != mbase || r->disp != mdisp ||
                            r->sz != w || r->data != d0)
                            continue;
                        long dd = idx - r->idx;
                        char key[96];
                        if (cgen[mbase] != r->bgen) {
                            snprintf(key, sizeof key,
                                     "silent|base moved since the record|%s",
                                     mbase == 2 ? "sp" : "other");
                            bump(key, dd);
                        } else if (d0 >= 0 && cgen[d0] != r->dgen) {
                            bump("silent|source overwritten", dd);
                        } else {
                            snprintf(key, sizeof key, "silent|%s back|%s|%s",
                                     r->fromst ? "stored" : "loaded", m,
                                     isfp ? "fp" : "gpr");
                            bump(key, dd);
                            // A store-established record with no branch
                            // between the two is a site check_dead_store
                            // already reports, from the other end: it
                            // deletes the first store, this would delete
                            // the second. With a branch between, only
                            // this one is sound.
                            snprintf(key, sizeof key, "silent|%s|%s",
                                     r->fromst ? "second store"
                                               : "written back after a load",
                                     r->xbr ? "branch between"
                                            : "straight line");
                            bump(key, dd);
                            // The two splits above are independent, so
                            // subtracting both from the total double
                            // counts what is in each. The joint key is
                            // what reconciles with the check: it reports
                            // a frame slot that check_dead_store does
                            // not already own.
                            if (r->fromst && !r->xbr)
                                bump(mbase == 2 || mbase == 8
                                         ? "silent|dead store owns it|sp/fp"
                                         : "silent|dead store owns it|other",
                                     dd);
                            bump(r->base == 2 || r->base == 8
                                     ? "silent|base sp/fp"
                                     : "silent|base other", dd);
                            snprintf(key, sizeof key, "silent|BYTES|%u",
                                     insn->size);
                            bump(key, dd);
                            if (r->xbr) bump("silent|xbr", dd);
                            bump("silent|TOTAL", dd);
                            show("silent", r->adr, here);
                        }
                        break;
                    }
                    // A store replaces the bytes it overlaps and provably
                    // misses the ones it does not; a load changes nothing.
                    for (int i = 0; i < nholds; i++)
                        if (holds[i].live &&
                            !(holds[i].base == mbase &&
                              (mdisp + w <= holds[i].disp ||
                               holds[i].disp + holds[i].sz <= mdisp)))
                            holds[i].live = false;
                }
                // The load's own write has not been booked yet, so its
                // generation is one ahead; a load that overwrites its own
                // base names an address the record no longer describes.
                bool rec = st ? (d0 >= -1) : (d0 >= 0 && d0 != mbase);
                if (rec && nholds < 48)
                    holds[nholds++] = (holdrec){
                        true, mbase, cgen[mbase], mdisp, w, d0,
                        d0 >= 0 ? cgen[d0] + (st ? 0u : 1u) : 0u,
                        isfp, false, st, idx, here};
            }
            // The run ends at the first instruction that is not the
            // next zero store abutting it; a wider store may only stand
            // in for the whole contiguous range.
            bool zst = w && st && mbase >= 0 && d0 == -1;
            if (zst && zr.live && zr.base == mbase && cgen[mbase] == zr.bgen &&
                idx == zr.lastidx + 1 &&
                (mdisp == zr.hi || mdisp + w == zr.lo)) {
                if (mdisp < zr.lo) zr.lo = mdisp;
                if (mdisp + w > zr.hi) zr.hi = mdisp + w;
                zr.n++; zr.bytes += insn->size; zr.lastidx = idx;
                if ((unsigned)insn->size != zr.usz) zr.mixed = true;
                zr.last = here;
            } else {
                zr_flush();
                if (zst) {
                    zr.live = true; zr.base = mbase; zr.bgen = cgen[mbase];
                    zr.lastidx = idx; zr.lo = mdisp; zr.hi = mdisp + w;
                    zr.n = 1; zr.bytes = insn->size; zr.adr = here;
                    zr.usz = insn->size; zr.mixed = false;
                    zr.last = here;
                }
            }

            if (!zst) zr_flush();
            if (is_call(insn)) nholds = 0;
        }

        // ---- the same computation performed twice ----
        if (d0 >= 1 && d0 <= 31 && s1 < 32 && s2 < 32 &&
            cse_eligible(insn, m, nw)) {
            int cs1 = s1 >= 0 ? s1 : -1, cs2 = s2 >= 0 ? s2 : -1;
            for (int j = 1; j <= 31; j++) {
                const cdr *r = &cd[j];
                if (!r->live || strcmp(r->mn, m)) continue;
                if (r->rs1 != cs1 || r->rs2 != cs2) continue;
                // A def that wrote one of its own sources does not leave
                // that source in the register the record names, so the
                // generation test below would be asking the wrong thing.
                if (j == r->rs1 || j == r->rs2) continue;
                if (r->has_imm != hasi2 || (hasi2 && r->imm != i2)) continue;
                if (r->rs1 >= 0 && cgen[r->rs1] != r->g1) continue;
                if (r->rs2 >= 0 && cgen[r->rs2] != r->g2) continue;
                long dd = idx - r->idx;
                char key[96];
                if (j == d0) {
                    snprintf(key, sizeof key, "cse|DELETE|%s", m);
                    bump(key, dd);
                    snprintf(key, sizeof key, "cse|DELETE|%s|%u bytes",
                             !strcmp(m, "addi") && (cs1 == 2 || cs1 == 8)
                                 ? "FRAME ADDRESS" : "ARITHMETIC",
                             insn->size);
                    bump(key, dd);
                    bump(!strcmp(m, "addi") && (cs1 == 2 || cs1 == 8)
                             ? "cse|DELETE|FRAME ADDRESS"
                             : "cse|DELETE|ARITHMETIC", dd);
                    snprintf(key, sizeof key, "cse|DELETE|BYTES|%u",
                             insn->size);
                    bump(key, dd);
                    bump("cse|DELETE|TOTAL", dd);
                } else {
                    snprintf(key, sizeof key, "cse|%s", m);
                    bump(key, dd);
                    // `addi rd,sp/s0,K` is a frame address rather than a
                    // computation, and it is most of this family. Read as
                    // one number the family is large and unremarkable.
                    bool frame = !strcmp(m, "addi") &&
                                 (cs1 == 2 || cs1 == 8);
                    snprintf(key, sizeof key, "cse|%s|%u bytes",
                             frame ? "FRAME ADDRESS" : "ARITHMETIC",
                             insn->size);
                    bump(key, dd);
                    bump(frame ? "cse|FRAME ADDRESS" : "cse|ARITHMETIC", dd);
                    bump(insn->size == 2 ? "cse|already 2 bytes"
                                         : "cse|4 bytes -> mv", dd);
                    if (insn->size == 4) bump("cse|BYTES|2", dd);
                }
                if (r->xbr) bump("cse|xbr", dd);
                // What the written check reports of this family, as one
                // key rather than two splits: sp, gp and tp stand down,
                // and a match already spelled in two bytes saves
                // nothing unless it deletes. Subtracting the two splits
                // separately double-counts wherever they meet, which is
                // the arithmetic candidate 18's reconciliation got
                // wrong before it was measured jointly.
                if (d0 == 2 || d0 == 3 || d0 == 4)
                    bump("cse|CHECK|rd is sp/gp/tp", dd);
                else if (j == d0 || insn->size == 4)
                    bump("cse|CHECK|reported", dd);
                else
                    bump("cse|CHECK|no saving at 2 bytes", dd);
                bump("cse|TOTAL", dd);
                show(key, r->addr, here);
                break;
            }
        }

        // ---- a transfer to the instruction that follows it, and a
        //      conditional branch over an unconditional jump ----
        {
            bool tgt_here = (bits[off / 2 / 8] & (1u << (off / 2 % 8))) != 0;
            uint64_t t = has_group(insn, RISCV_GRP_BRANCH_RELATIVE)
                             ? branch_target(insn) : 0;
            char key[80];
            if (t && t == next) {
                snprintf(key, sizeof key, "jnext|%s|%u bytes",
                         is_cond_branch(insn) ? "branch" : "jump", insn->size);
                bump(key, -1);
                bump("jnext|TOTAL", -1);
                show(key, here, next);
            }
            // `beqz a0,L` + `j X` + `L:` is `bnez a0,X` with the jump
            // gone. The jump must not be a branch target itself, or the
            // paths that reach it lose their transfer.
            if (prev_cb && !tgt_here && !strcmp(m, "j") && t &&
                prev_cb_tgt == next) {
                int64_t reach = (int64_t)t - (int64_t)prev_cb_addr;
                bool inrange = reach >= -4096 && reach <= 4094;
                unsigned nbr = (prev_cb_size == 2 && reach >= -256 &&
                                reach <= 254) ? 2u : 4u;
                snprintf(key, sizeof key, "brinv|%s|branch %u|j %u",
                         inrange ? "in range" : "out of range",
                         prev_cb_size, insn->size);
                bump(key, -1);
                if (inrange) {
                    snprintf(key, sizeof key, "brinv|BYTES|%u",
                             insn->size + prev_cb_size - nbr);
                    bump(key, -1);
                    bump("brinv|TOTAL", -1);
                    show("brinv", prev_cb_addr, here);
                }
            }
            prev_cb = is_cond_branch(insn);
            prev_cb_addr = here;
            prev_cb_tgt = prev_cb ? t : 0;
            prev_cb_size = insn->size;
        }

        // ---- a branch on zero around a zeroing: Zicond's czero ----
        //
        // A  `bnez rc,L; li rd,0; L:`          -> czero.eqz rd,rd,rc
        //    and with `mv rd,rs` before it     -> czero.eqz rd,rs,rc
        // B  `li rd,0; beqz rc,L; mv rd,rs; L:` -> czero.eqz rd,rs,rc
        //    with any other pure op for the mv -> op; czero.eqz rd,rd,rc
        // beqz/bnez swap to czero.nez. No instruction skipped or kept may
        // be a branch target but the first. czero has no compressed form.
        {
            const char *mm = strncmp(m, "c.", 2) ? m : m + 2;
            czrec cur = {CZ_OTHER, here, 0, insn->size, -2, -2,
                         (bits[off / 2 / 8] & (1u << (off / 2 % 8))) != 0};
            int64_t iv;
            if (d0 > 0 && ((!strcmp(mm, "li") && op_imm(insn, 1, &iv) &&
                            iv == 0) || (!strcmp(mm, "mv") && s1 == -1))) {
                cur.kind = CZ_ZERO; cur.rd = d0;
            } else if (!strcmp(mm, "mv") && d0 > 0 && s1 > 0 && d0 != s1) {
                cur.kind = CZ_MV; cur.rd = d0; cur.rs = s1;
            } else if (!strcmp(mm, "beqz") || !strcmp(mm, "bnez") ||
                       !strcmp(mm, "beq") || !strcmp(mm, "bne")) {
                int rc = mm[3] == 'z' ? d0 : d0 == -1 ? s1 : s1 == -1 ? d0 : -2;
                if (rc > 0) {
                    cur.kind = CZ_BR; cur.rs = rc; cur.tgt = branch_target(insn);
                }
            } else if (!strncmp(mm, "czero.", 6)) {
                bump("czero|existing czero", -1);
            } else if (d0 > 0 && nw == 1 && reg_slot(rw[0]) == d0 &&
                       mn_in(mm, PURE_DEF) && !load_size(mm)) {
                bool reads = false;
                for (int i = 0; i < nr; i++)
                    if (reg_slot(rr[i]) == d0) reads = true;
                if (!reads) { cur.kind = CZ_PURE; cur.rd = d0; }
            }
            char key[96];
            const char *shape = NULL;
            int saved = 0;
            if (czb.kind == CZ_BR && czb.tgt == next && !cur.istgt &&
                cur.kind == CZ_ZERO) {
                int rd = cur.rd, rc = czb.rs;
                if (rd == rc) {
                    shape = "A rd==rc, a nop or li";
                    saved = (int)(czb.size + cur.size);
                } else if (czp.kind == CZ_MV && czp.rd == rd &&
                           czp.rs != rc && !czb.istgt) {
                    shape = "A mv+br+li 3->1";
                    saved = (int)(czp.size + czb.size + cur.size) - 4;
                } else {
                    shape = "A br+li 2->1";
                    saved = (int)(czb.size + cur.size) - 4;
                }
            } else if (czp.kind == CZ_ZERO && czb.kind == CZ_BR &&
                       czb.tgt == next && !czb.istgt && !cur.istgt &&
                       czb.rs != czp.rd && cur.rd == czp.rd) {
                if (cur.kind == CZ_MV && cur.rs == czb.rs) {
                    shape = "B selects rc itself, a mv";
                    saved = (int)(czp.size + czb.size + cur.size) - 2;
                } else if (cur.kind == CZ_MV) {
                    shape = "B li+br+mv 3->1";
                    saved = (int)(czp.size + czb.size + cur.size) - 4;
                } else if (cur.kind == CZ_PURE) {
                    shape = "B li+br+op 3->2";
                    saved = (int)(czp.size + czb.size) - 4;
                }
            }
            if (shape) {
                snprintf(key, sizeof key, "czero|%s|saves %d", shape, saved);
                bump(key, -1);
                snprintf(key, sizeof key, "czero|TOTAL|%s", shape);
                bump(key, -1);
                bump("czero|BYTES", -1);
                czbytes += saved > 0 ? (uint64_t)saved : 0;
                show(key, shape[0] == 'A' && strstr(shape, "3->1")
                              ? czp.addr : shape[0] == 'A' ? czb.addr
                              : czp.addr, here);
            }
            czp = czb;
            czb = cur;
        }

        // ---- LR/SC: is this the loop the spec guarantees terminates? ----
        //
        // A constrained loop is at most 16 sequential instructions, base I
        // only between lr and sc and in the retry code, with no load,
        // store, jalr, fence, system instruction or backward transfer but
        // the retry itself, and an sc of the lr's width and address.
        {
            const char *mm = strncmp(m, "c.", 2) ? m : m + 2;
            bool islr = !strncmp(mm, "lr.", 3), issc = !strncmp(mm, "sc.", 3);
            bool cb = is_cond_branch(insn);
            bool hastgt = cb || !strcmp(mm, "j") || !strcmp(mm, "jal");
            uint64_t tgt = hastgt ? branch_target(insn) : 0;
            unsigned b = 0;
            bool mst = false, mfp = false;
            bool hasmem = false;
            const cs_riscv *ra = &insn->detail->riscv;
            for (int i = 0; i < ra->op_count; i++)
                if (ra->operands[i].type == RISCV_OP_MEM) hasmem = true;
            if (islr || issc) {
                ;
            } else if (mem_width(mm, &mst, &mfp)) {
                b = mst ? LB_STORE : LB_LOAD;
            } else if (hasmem) {
                b = (mm[0] == 's' || !strncmp(mm, "fs", 2) ||
                     !strncmp(mm, "vs", 2)) ? LB_STORE : LB_LOAD;
            } else if (!strcmp(mm, "jalr") || !strcmp(mm, "jr") ||
                       !strcmp(mm, "ret")) {
                b = LB_JALR;
            } else if (!strncmp(mm, "fence", 5) || !strcmp(mm, "ecall") ||
                       !strcmp(mm, "ebreak") || !strncmp(mm, "csr", 3) ||
                       !strcmp(mm, "unimp") || !strcmp(mm, "pause")) {
                b = LB_SYS;
            } else if (!mn_in(mm, BASE_I)) {
                b = LB_NONBASE;
            }
            if (hastgt && tgt <= here) b |= cb ? LB_BACK : LB_BACKJ;

            if (scs.live) {
                if (hastgt && tgt <= scs.lraddr) {
                    long len = 99;
                    for (int i = 0; i < LRRING; i++)
                        if (lring[i].addr == tgt && idx - lring[i].idx < LRRING)
                            len = idx - lring[i].idx + 1;
                    // the setup the retry re-runs ahead of the lr
                    for (int i = 0; i < LRRING; i++)
                        if (lring[i].addr >= tgt && lring[i].addr < scs.lraddr &&
                            idx - lring[i].idx < LRRING && lring[i].bad) {
                            if ((lring[i].bad & LB_NONBASE) && !scs.badmn[0])
                                snprintf(scs.badmn, sizeof scs.badmn, "%.15s",
                                         lring[i].mn);
                            scs.rbad |= lring[i].bad;
                        }
                    lr_emit(true, len);
                } else if (idx - scs.idx > 8 || islr || uncond_transfer(insn)) {
                    lr_emit(false, 0);
                } else {
                    if ((b & LB_NONBASE) && !scs.badmn[0])
                        snprintf(scs.badmn, sizeof scs.badmn, "%.15s", mm);
                    scs.rbad |= b;
                }
            }
            if (issc) {
                int w = mm[3] == 'w' ? 4 : 8;
                int base = -2;
                for (int i = 0; i < ra->op_count; i++)
                    if (ra->operands[i].type == RISCV_OP_MEM)
                        base = reg_slot(ra->operands[i].mem.base);
                if (!lrs.live) {
                    bump("lrsc|unpaired|sc, no lr in the 24 before it", -1);
                    show("lrsc|unpaired|sc, no lr in the 24 before it",
                         here - 16, here);
                } else {
                    if (scs.live) lr_emit(false, 0);
                    scs.live = true; scs.addr = here; scs.idx = idx;
                    scs.lraddr = lrs.addr; scs.lridx = lrs.idx;
                    scs.bad = lrs.bad; scs.rbad = 0;
                    memcpy(scs.badmn, lrs.badmn, sizeof scs.badmn);
                    scs.mismatch = w != lrs.w || lrs.basemod ||
                                   (base != -2 && base != lrs.base);
                    snprintf(key_lr, sizeof key_lr, "lrsc|gap|lr to sc %02ld",
                             idx - lrs.idx > 16 ? 17 : idx - lrs.idx);
                    bump(key_lr, -1);
                }
                lrs.live = false;
            } else if (lrs.live) {
                if (islr || uncond_transfer(insn) || idx - lrs.idx > 24) {
                    const char *k = islr ? "lrsc|unpaired|lr, another lr first"
                        : idx - lrs.idx > 24 ? "lrsc|unpaired|lr, no sc within 24"
                        : "lrsc|unpaired|lr, block ends first";
                    bump(k, -1); show(k, lrs.addr, here);
                    lrs.live = false;
                } else {
                    if ((b & LB_NONBASE) && !lrs.badmn[0])
                        snprintf(lrs.badmn, sizeof lrs.badmn, "%.15s", mm);
                    lrs.bad |= b;
                    for (int i = 0; i < nw; i++)
                        if (reg_slot(rw[i]) == lrs.base) lrs.basemod = true;
                }
            }
            if (islr) {
                memset(&lrs, 0, sizeof lrs);
                lrs.live = true; lrs.addr = here; lrs.idx = idx;
                lrs.w = mm[3] == 'w' ? 4 : 8;
                lrs.base = -2;
                for (int i = 0; i < ra->op_count; i++)
                    if (ra->operands[i].type == RISCV_OP_MEM)
                        lrs.base = reg_slot(ra->operands[i].mem.base);
                bump("lrsc|lr", -1);
            }
            lrent *e = &lring[idx % LRRING];
            e->addr = here; e->idx = idx; e->bad = b;
            snprintf(e->mn, sizeof e->mn, "%.15s", mm);

            // ---- the stack: accesses below sp, and its alignment ----
            //
            // The psABI has no red zone, so what sits below sp is a signal
            // handler's to overwrite, and sp is 16-byte aligned at a call.
            bool wr_sp2 = false;
            for (int i = 0; i < nw; i++)
                if (reg_slot(rw[i]) == 2) wr_sp2 = true;
            int64_t spk = 0;
            bool spadj = false;
            if (!strcmp(mm, "addi") && d0 == 2 && s1 == 2 && hasi2) {
                spadj = true; spk = i2;
            } else if (!strcmp(mm, "addi16sp") && d0 == 2) {
                spadj = op_imm(insn, 1, &spk) || op_imm(insn, 2, &spk);
            }
            if (hasmem && !islr && !issc && strncmp(mm, "amo", 3)) {
                for (int i = 0; i < ra->op_count; i++) {
                    if (ra->operands[i].type != RISCV_OP_MEM) continue;
                    int64_t disp = ra->operands[i].mem.disp;
                    if (reg_slot(ra->operands[i].mem.base) != 2 || disp >= 0)
                        continue;
                    if (b & LB_STORE) {
                        if (nsppend == 8) sp_flush(-1, false, 0);
                        sppend[nsppend].idx = idx;
                        sppend[nsppend].disp = disp;
                        sppend[nsppend++].addr = here;
                    } else if (sprel.idx && idx - sprel.idx <= 8 &&
                               disp >= -sprel.k) {
                        bump("stack|below sp|load, after a release within 8", -1);
                        show("stack|below sp|load, after a release within 8",
                             here, here + 8);
                    } else {
                        bump("stack|below sp|load, no release before it", -1);
                        show("stack|below sp|load, no release before it",
                             here, here + 8);
                    }
                }
            }
            if (wr_sp2) {
                sp_flush(idx, spadj && spk < 0, spk);
                sprel.idx = 0;
                if (spadj) {
                    if (spk > 0) { sprel.idx = idx; sprel.k = spk; }
                    if (spk & 15) {
                        snprintf(key_lr, sizeof key_lr,
                                 "stack|adjust not a multiple of 16|mod %d",
                                 (int)(spk & 15));
                        bump(key_lr, -1); show(key_lr, here, here);
                    }
                    spmis = (spmis + (int)(spk & 15)) & 15;
                } else {
                    spmis = 0;
                }
            } else {
                sp_flush(idx, false, 0);
            }
            if (uncond_transfer(insn)) {
                sp_flush(-1, false, 0);
                spmis = 0;
            } else if (is_call(insn) && spmis) {
                bump("stack|call with sp misaligned", -1);
                show("stack|call with sp misaligned", here, here);
            }
        }

        // ---- frame pointer set from sp, later used to restore it ----
        {
            bool wr_sp = false, wr_fp = false;
            for (int i = 0; i < nw; i++) {
                int t = reg_slot(rw[i]);
                if (t == 2) wr_sp = true;
                if (t == 8) wr_fp = true;         // x8 == s0/fp
            }
            bool is_setup = !strcmp(m, "addi") && d0 == 8 && s1 == 2 && hasi2;
            bool is_teardown = !strcmp(m, "addi") && d0 == 2 && s1 == 8 &&
                               hasi2 && fp_k != FP_IDLE && i2 == -fp_k;
            if (is_teardown && !fp_dirty) {
                bump("fpteardown|sp restore over a static frame", -1);
                { char k2[64];
                  snprintf(k2, sizeof k2, "fpteardown|BYTES|%u", insn->size);
                  bump(k2, -1); }
                show("fpteardown", fp_setup_addr, here);
            } else if (is_teardown) {
                bump("fpteardown|frame moved (alloca/VLA): forced", -1);
            }
            // Strict: any write to sp between the two disqualifies the
            // site, including the balanced `addi sp,sp,imm` pair a body
            // may use, because a linear scan cannot prove a branch did
            // not skip one half of it. `ret` clears the flag, so a
            // second exit path is judged from the same static frame the
            // first one was rather than from the first one's epilogue.
            if (wr_sp && !is_teardown) fp_dirty = true;
            if (!strcmp(m, "ret")) fp_dirty = false;
            if (is_setup) { fp_k = (int)i2; fp_dirty = false;
                            fp_setup_addr = here; }
            else if (wr_fp) fp_k = FP_IDLE;
        }

        // ---- address re-materialization (auipc / auipc+addi) ----
        //
        // capstone hands back auipc's raw imm20 field rather than the
        // sign-extended addend, so the page is decoded from the word.
        bool new_page = false;
        uint64_t page_val = 0;
        if (!strcmp(m, "auipc") && d0 >= 0 && off + 4 <= size) {
            uint32_t w;
            memcpy(&w, code + off, 4);
            page_val = here + (uint64_t)(int64_t)(int32_t)(w & 0xfffff000u);
            new_page = true;
            for (int i = 0; i < namats; i++)
                if (amats[i].page && amats[i].val == page_val &&
                    amats[i].slot >= 0 &&
                    cgen[amats[i].slot] == amats[i].gen) {
                    bump("addrcse|auipc: page already in a live register", -1);
                    break;
                }
        }
        // auipc + addi is the full symbol address; a repeat of the same
        // one is 8 bytes that a 2-byte mv would replace.
        bool new_addr = false;
        uint64_t addr_val = 0;
        if (!strcmp(m, "addi") && d0 >= 0 && s1 == d0 && hasi2 &&
            cd[s1].live && !strcmp(cd[s1].mn, "auipc") &&
            cd[s1].idx == idx - 1 && cd[s1].has_imm) {
            addr_val = (uint64_t)cd[s1].imm + (uint64_t)i2;
            new_addr = true;
            for (int i = 0; i < namats; i++)
                if (!amats[i].page && amats[i].val == addr_val &&
                    amats[i].slot >= 0 &&
                    cgen[amats[i].slot] == amats[i].gen) {
                    bump("addrcse|auipc+addi: same address materialized "
                         "again", -1);
                    break;
                }
        }

        // ---- bookkeeping ----
        for (int i = 0; i < nr; i++) {
            int s = reg_slot(rr[i]);
            if (s >= 0 && cd[s].live) cd[s].uses++;
        }
        bool isc = is_call(insn);
        for (int i = 0; i < nw; i++) {
            int s = reg_slot(rw[i]);
            if (s < 0) continue;
            cgen[s]++;
            memset(&cd[s], 0, sizeof cd[s]);
            for (int j = 0; j < namats; j++)
                if (amats[j].slot == s) amats[j].slot = -1;
            if (isc) continue;
            cd[s].live = true;
            snprintf(cd[s].mn, sizeof cd[s].mn, "%s", m);
            cd[s].idx = idx;
            cd[s].addr = here;
            cd[s].nwrite = nw;
            cd[s].rs1 = s1 >= 0 ? s1 : -1;
            cd[s].rs2 = s2 >= 0 ? s2 : -1;
            cd[s].g1 = cd[s].rs1 >= 0 ? cgen[cd[s].rs1] : 0;
            cd[s].g2 = cd[s].rs2 >= 0 ? cgen[cd[s].rs2] : 0;
            if (!strcmp(m, "auipc")) {
                cd[s].has_imm = new_page;
                cd[s].imm = (int64_t)page_val;
                cd[s].rs1 = -1;
            } else if (!strcmp(m, "li") || !strcmp(m, "lui")) {
                cd[s].has_imm = hasi1;
                cd[s].imm = i1;
                cd[s].rs1 = -1;
            } else if (hasi2) {
                cd[s].has_imm = true;
                cd[s].imm = i2;
            } else if (!strcmp(m, "mv")) {
                cd[s].has_imm = true;
                cd[s].imm = 0;
            }
        }
        if (new_page && namats < 64 && d0 >= 0) {
            amats[namats++] = (amat){page_val, d0, cgen[d0], true};
        } else if (new_addr && namats < 64 && d0 >= 0) {
            amats[namats++] = (amat){addr_val, d0, cgen[d0], false};
        }
        if (is_cond_branch(insn)) {
            for (int i = 0; i < NSLOT; i++) cd[i].xbr = true;
            for (int i = 0; i < nfwds; i++) fwds[i].xbr = true;
            for (int i = 0; i < nholds; i++) holds[i].xbr = true;
        }
        if (isc || uncond_transfer(insn)) creset();
    }
    cs_free(insn, 1);
    cs_free(probe, 1);
    free(bits);
}
static int scan_elf(csh handle, const char *path, const uint8_t *base,
                    size_t map_len)
{
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
    if (map_len < sizeof *eh || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_machine != EM_RISCV) {
        fprintf(stderr, "%s: not a RISC-V ELF64\n", path);
        return -1;
    }
    if (eh->e_shoff > map_len ||
        (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > map_len - eh->e_shoff) {
        fprintf(stderr, "%s: section headers out of bounds\n", path);
        return -1;
    }
    const Elf64_Shdr *sh = (const Elf64_Shdr *)(base + eh->e_shoff);
    for (unsigned i = 0; i < eh->e_shnum; i++) {
        if ((sh[i].sh_flags & SHF_EXECINSTR) == 0 ||
            sh[i].sh_type != SHT_PROGBITS || sh[i].sh_size == 0)
            continue;
        if (sh[i].sh_offset > map_len ||
            sh[i].sh_size > map_len - sh[i].sh_offset)
            continue;
        scan_section(handle, path, base + sh[i].sh_offset, sh[i].sh_size,
                     sh[i].sh_addr);
    }
    return 0;
}

static int scan_file(csh handle, const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror(path); return -1; }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 4) {
        fprintf(stderr, "%s: not a readable binary\n", path);
        close(fd);
        return -1;
    }
    size_t map_len = (size_t)st.st_size;
    uint8_t *base = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (base == MAP_FAILED) { perror(path); return -1; }
    int rc;
    if (memcmp(base, ELFMAG, SELFMAG) == 0) {
        rc = scan_elf(handle, path, base, map_len);
    } else {
        fprintf(stderr, "%s: unsupported file format\n", path);
        rc = -1;
    }
    munmap(base, map_len);
    return rc;
}
static int cmp_entry(const void *a, const void *b)
{
    const entry *ea = a, *eb = b;
    if (eb->n != ea->n) return eb->n > ea->n ? 1 : -1;
    return strcmp(ea->key, eb->key);
}

int main(int argc, char **argv)
{
    int argi = 1;
    while (argi < argc && argv[argi][0] == '-') {
        if (strcmp(argv[argi], "-e") == 0 && argi + 1 < argc) {
            example_cat = argv[++argi];
        } else if (strcmp(argv[argi], "-n") == 0 && argi + 1 < argc) {
            example_max = atol(argv[++argi]);
        } else {
            fprintf(stderr, "usage: %s [-e SUBSTR -n MAX] <binary>...\n",
                    argv[0]);
            return 2;
        }
        argi++;
    }
    if (argi >= argc) {
        fprintf(stderr, "usage: %s [-e SUBSTR -n MAX] <binary>...\n", argv[0]);
        return 2;
    }
    csh handle;
    if (cs_open(CS_ARCH_RISCV, RV_MODE, &handle) != CS_ERR_OK) {
        fprintf(stderr, "capstone: cs_open failed\n");
        return 2;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    if (cs_open(CS_ARCH_RISCV, RV_MODE, &probe_handle) != CS_ERR_OK) {
        fprintf(stderr, "capstone: cs_open failed\n");
        return 2;
    }
    cs_option(probe_handle, CS_OPT_DETAIL, CS_OPT_ON);
    for (; argi < argc; argi++)
        scan_file(handle, argv[argi]);
    cs_close(&handle);
    cs_close(&probe_handle);

    size_t n = 0;
    for (size_t i = 0; i < HS; i++)
        if (table[i].key) n++;
    entry *flat = malloc(n * sizeof *flat);
    if (!flat) { fprintf(stderr, "out of memory\n"); return 2; }
    size_t k = 0;
    for (size_t i = 0; i < HS; i++)
        if (table[i].key) flat[k++] = table[i];
    qsort(flat, n, sizeof *flat, cmp_entry);
    fprintf(stderr, "TOTAL insns=%" PRIu64 " undecodable=%" PRIu64
            " keys=%zu czero_bytes=%" PRIu64 "\n", total_insns,
            total_undecodable, n, czbytes);
    printf("%-44s %10s  %7s %7s %7s %7s %7s %7s\n", "key", "n",
           "d=1", "d=2", "d=3", "d4-7", "d8-15", "d16+");
    for (size_t i = 0; i < n; i++)
        printf("%-44s %10" PRIu64 "  %7" PRIu64 " %7" PRIu64 " %7" PRIu64
               " %7" PRIu64 " %7" PRIu64 " %7" PRIu64 "\n",
               flat[i].key, flat[i].n, flat[i].h.c[0], flat[i].h.c[1],
               flat[i].h.c[2], flat[i].h.c[3], flat[i].h.c[4], flat[i].h.c[5]);
    free(flat);
    return 0;
}
