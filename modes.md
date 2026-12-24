# Census and audit modes

The reports riscvlint makes besides the lint scan: six that
replace or join it, and five audits that report review items rather
than rewrites. The [README](README.md#checks) lists them.

## ISA census (`-i`, `--isa`)

`riscvlint -i` replaces the lint scan with a census: every instruction
in the binary's executable sections, attributed to the extensions it
needs. AArch64 versions its architecture, so armlint reads a ladder off
Armv8.x; RISC-V names its extensions instead, and the rung here is the
RVA profile that made each one mandatory -- Zba/Zbb/Zbs and Zfhmin at
RVA22U64, V and Zicond and Zcb and Zfa and Zawrs at RVA23U64. The
question is the same one: what was this binary compiled for. `-m` pins
what the *checks* may assume and so has nothing to say here; passing
both says so rather than quietly ignoring the flag.

```console
$ ./riscvlint -i corpus/cpp/firefox-esr--libxul.so
ISA census of corpus/cpp/firefox-esr--libxul.so: 35581433 instructions, 0 undecodable halfwords skipped
  RV64I baseline: 15279008
  RVA20U64: C (18752804), F (1062316), M (220322), D (176508), A (140873)
  RVA22U64: none
  RVA23U64: none
  outside the RVA profiles: none
  hint space: Zihintpause (646)
  vendor: none
  minimum profile implied: RVA20U64
  declared: rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_ziccamoa1p0_..._zca1p0_zcd1p0
  used but not declared: Zihintpause
```

The rungs are transcribed from `llvm/lib/Target/RISCV/RISCVProfiles.td`
rather than from memory, because the membership is not what anyone
guesses: Zifencei is mandated by RVA20S64 and by no RVA U-mode profile
at all, Zicbop is in RVA22U64, and Zbc, Zacas and Zfh are in none of
them.

Three lines never raise the level. Zihintpause's `pause`, Zihintntl's
`ntl.*` and Zicbop's `prefetch.*` are hints -- their encodings are a
FENCE, an `add x0,x0,x5` and an `ori x0,...` that a core without the
extension executes as written and ignores -- so they get a line of
their own, exactly as armlint's hint-space PAC and BTI do. libxul's 646
are a backoff spin loop in mozglue, and they are why that binary is
reported as RVA20U64 despite using an RVA22 extension: it runs on
rv64gc hardware. Everything no RVA profile mandates gets the other
line, since a single `-march=` token bolts any of it onto an older
target; vendor extensions get a third, being outside the standard
encoding space entirely.

The attribution is capstone's own, read from the feature groups its
RISC-V module generates out of LLVM's instruction predicates, and
matched by group *name* -- the numbers are generated content with no
assigned values past the first, so they move whenever capstone
regenerates against a newer LLVM. This is the second thing riscvlint
trusts capstone for, and it is sound where the operand model is not: a
predicate says which extension defines an encoding, which is exactly
what a census asks. The exceptions are the CSR instructions, `fence.i`
and the two uncompressed hints, which carry no feature group at all and
are picked out of the encoding instead -- otherwise `csrr a0,cycle`
would be reported as base RV64I, which is what it is not.

An instruction can need two extensions at once: `c.zext.w` needs Zcb
for the encoding and Zba for the instruction, `c.fld` needs C and D.
Each is counted under both, so the per-extension counts sum past the
instruction total by exactly the instructions that do. The baseline
line does not overlap them -- it counts what needed nothing beyond
RV64I.

Since RISC-V objects say what they were built for, the census also
reports `Tag_RISCV_arch` and names anything used that the string does
not declare. Only the `Z*` and `X*` extensions are cross-checked: the
single-letter ones live in the base token, which a producer may spell
`rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0` or `rv64gc` as it likes, and
reading the second as declaring nothing would report six extensions
undeclared on every object built that way.

Read the census as presence, not requirement: an extension reached only
through a runtime dispatch counts the same as one on every path. An
undecodable halfword may be data in text or an extension this capstone
cannot decode, so the skipped count bounds what the census could have
missed -- and treat a small exotic tally in a binary with many skipped
halfwords with suspicion. With `-v` the census prints up to four sample
addresses per extension, which is what checking one in a disassembler
takes.

Three results from the corpus. Firefox is a plain rv64gc build
throughout -- no Zba, no Zbb, no Zbs anywhere in 35.5 million
instructions -- which is why the extension-gated checks find so much in
it. Debian's libLLVM, libQt6Core and all six Rust binaries are the
opposite, every one of them RVA23U64 with Zba, Zbb, Zbs, V, Zcb and
Zicond woven through, and all eight declare a matching arch string.

The twelve Go binaries declare nothing at all, and every one of them
still reports RVA23U64 -- off a tally of a couple of hundred
instructions, which is where the difference between presence and
requirement stops being abstract. Go 1.26's own toolchain binaries
carry the same 208 vector instructions each, a compare loop the runtime
reaches only through a byte-sized HasV flag: they run on rv64gc
hardware and never execute it, exactly as glibc's outline-atomics LSE
does on AArch64. `gh` and `restic` carry a different twelve, an inlined
48-byte copy in the cgo glue beside a `getpwnam_r` call, compiled by
Debian's GCC for a V-capable target with no guard at all -- that one
faults. The census counts both the same way, because from the
encodings they are the same thing; the sample addresses are what tells
them apart.

## Register census (`-r`, `--registers`)

`riscvlint -r` replaces the lint scan with a census of registers: which
architectural registers the code names, in what role and in which
encoding width, and how many bytes the choice of register number cost.
It is x86lint's `-r` with the axis RISC-V has. x86-64 numbers a register
with three bits and takes the fourth from a REX prefix, so r8-r15 cost a
byte per use; the compressed CL, CS, CA and CB formats name a register
with three bits and nothing else, so an operand outside x8-x15 costs the
whole two-byte form and the instruction is spelled in four. It sweeps
the same bytes as `-i` and combines with it.

```console
$ ./riscvlint -r corpus/rust/ripgrep--rg
register census of corpus/rust/ripgrep--rg: 819303 instructions, 0 undecodable halfwords skipped
  general-purpose registers: references by role and by encoding width;
  * marks x8-x15, the eight a three-bit compressed field can name
    reg       insns  share   operand      base    2-byte    4-byte   blocked
    zero      17979   2.2%     18154         0         6     18148      1847
    ra       107676  13.1%    107698        14     15851     91861        64
    sp       114174  13.9%     49198     81489    114852     15835       200
    ...
    s0       120636  14.7%     58857     61779     22550     98086         0  *
    s1        74267   9.1%     62623     17067     45920     33770         0  *
    a0       215330  26.3%    221978     26889     99164    149703         0  *
    ...
    a6         8371   1.0%      8346       526      2126      6746      1075
    a7         6830   0.8%      6914       338      1534      5718       906
    s2        38916   4.7%     31959      7866     20488     19337      8237
    s3        34095   4.2%     27871      6991     16302     18560      7494
    ...
  vector registers: 19129 references in 17580 instructions
  implicit ra: 931 links write it and 6644 returns read it without showing it
  encoding cost of register numbering: 89734 bytes
    base C forms kept at four bytes by a register outside x8-x15 alone: 44867 sites
      c.ld 23491 (base 19549, data 7018), c.sd 11584 (base 8498, data 5585),
      c.beqz 2783, c.sw 1275 (base 753, data 785), c.or 1215, c.and 1077,
      c.bnez 921, c.lw 848 (base 602, data 418), c.sub 775, c.xor 647,
      c.addi4spn 178, c.subw 40, c.srli 16, c.addw 10, c.andi 7
    the blocking register: s2-s11 44041, t0-t6 and a6-a7 5029, zero/ra/sp/gp/tp 2111, f-registers outside f8-f15 0
    Zcb forms, counted apart because the target may lack them: 3892 sites, 7784 bytes
      c.lbu 2281 (base 1720, data 870), c.sb 1265 (base 573, data 849),
      c.mul 165, c.sh 123 (base 96, data 60), c.lhu 24 (base 5, data 19),
      c.sext.h 12, c.lh 8, c.zext.b 7, c.zext.w 7
    accesses through s0: 61779, 61740 at a negative offset -- frame-pointer locals, below the reach of the unsigned compressed offset
```

References are counted per operand, so `add a0,a0,a1` names a0 twice,
and `insns` counts each instruction once; `operand` is a register the
disassembly shows and `base` the address register of a load or store.
The disassembler expands compressed instructions, so `c.add a0,a1`
counts as `add a0,a0,a1`, and the `2-byte` and `4-byte` columns say
which spelling each reference sat in. The table is read from capstone's
operand model -- the question is what the rendering names, and the
rendering is capstone's -- and the one thing that model leaves out, the
ra a `jal`, a `jalr rs` or a `ret` uses without showing it, is counted
on its own line by raw decode rather than folded into ra's row.
Floating-point rows print only when used, and vector registers as a
total, since no compressed form names one.

The cost section is the reason the census exists. Every four-byte
instruction is put to the same predicates the compressibility checks
use, asked a second question with the same code: would a compressed
form hold it if the registers it names were in x8-x15. Every other
condition is still tested -- an `ld` at offset 256 or a `sub` that is
not in place is not counted -- so what remains is the sites a register
alone kept at four bytes, two bytes each. Each is attributed to the
registers that blocked it in the `blocked` column and grouped by what
they are:

* **s2-s11** hold values that live across a call, and only two
  callee-saved registers, s0 and s1, are nameable -- one of them taken
  by the frame pointer where there is one -- so this share has no
  alternative within the ABI. It is 44,041 of ripgrep's 51,181 blocking
  registers.
* **t0-t6, a6 and a7** are caller-saved like a0-a5 and could have been
  a0-a5 whenever those were free. This is the share an allocator could
  move, and the one LLVM's compressible-register allocation hints exist
  to shrink.
* **zero, ra, sp, gp and tp** are fixed: `sd zero,0(a0)` has no two-byte
  spelling because no three-bit field names x0.

Zcb's forms are counted on their own line, since the base figure has to
hold on an rv64gc target where they do not exist; on an RVA23 target,
add the two. The s0 line is the frame pointer's cost in this axis:
ripgrep addresses 61,779 locals through s0 and 61,740 of them sit below
it, where the unsigned compressed offset cannot reach, while the
sp-based forms take any register and reach 504 bytes. That is the
compression side of the frame-pointer cost the redundant stack-pointer
restore check reports.

The total is what register numbering cost, not what a better allocation
would save: most registers outside x8-x15 are in use because the eight
were occupied. It is 3.5% of ripgrep's code bytes and 5.6% of
libmozsqlite3's, against the 2.2-2.9% x86lint measures for REX bytes.
Offsets are the other axis -- past 248 a load costs the same two bytes,
and a probe over ripgrep's disassembly counts 33,409 `ld` kept wide by
their offset against the 23,491 kept wide by a register -- and that one
is the audit TODO.md sketches rather than this census's. Relocated
sites are counted as the bytes stand, which the compressibility checks
exclude, so the two can disagree by that much. With `-v` the census
prints up to four sample addresses per form.

## Macro-op fusion (`-u`, `--fusion`)

`riscvlint -u` replaces the lint scan with a fusion report: the
adjacent instruction pairs a fusing core would issue as one operation,
and the pairs that would fuse after one small rewrite. Fusion is a
property of a core rather than of the ISA, so the report has one block
per core. The cores and pairs come from LLVM, not from memory or from
the papers: `llvm/lib/Target/RISCV/RISCVMacroFusion.td` defines each
pair as a predicate on two instructions, and `RISCVProcessors.td` says
which processors enable which. Three families enable any:

| core | pairs |
|---|---|
| `spacemit-x100` | and/or/xor + and/or/xor, + andi/ori/xori, andi/ori/xori + and/or/xor; `mul`+`add`; `add`+load/store; `slli`+`srli`/`srai` (LLVM b10d6a501e0, from SpacemiT) |
| `sifive-p450` to `p870` | a branch over one `c.mv`; `lui`+`addi`; `auipc`+`addi` |
| `xiangshan-nanhu`, `-kunminghu` | `slli 32`+`srli 32`, `slli 32`+`srli <32`, `slli 48`+`srli 48` |

GCC's `riscv-fusion.cc` has a similar list but enables less of it. Its
`spacemit-x100` tuning fuses nothing. LLVM also defines some pairs that
no in-tree processor enables: Ventana's add+load family, and
Qualcomm's RV32 Xqci pairs. Those are left out, because a count that no
core realizes is not a fact about the binary.

The register rule is where an eyeballed pair goes wrong. Every pair
except add+load/store is a `SimpleFusion`: the second instruction reads
the first one's destination as its first operand and writes it back,
so the fused operation writes one register. `slli t0,a0,32` +
`srli a1,t0,32` computes the same thing as the fusible spelling and
does not fuse. add+load/store asks the opposite of its add, a
destination that is neither source, and asks the access for offset 0
from that destination. Pairs are taken greedily in address order, as a
decoder takes them: an instruction already fused with the one before it
cannot also fuse with the one after it.

Three kinds of near miss are counted next to the fused pairs. Each one
is a single rewrite away from fusing:

* **split**: the pair meets its predicate, but up to seven instructions
  sit between its halves. None of them is a branch target or a
  transfer, and either the first half can move down or the second half
  can move up past all of them without changing what any of them reads
  or writes. A scheduler that knew about the pair would have made it
  adjacent.
* **rename**: the pair is adjacent and dependent and fails only the
  same-destination rule, and the liveness walk proves the first
  destination dead after the second instruction.
* **swap**: the second instruction commutes and reads the first one's
  result as its second operand.

```console
$ ./riscvlint -u out/rv/d8
Fusion report of out/rv/d8: 8477352 instructions
  spacemit-x100: 13557 pairs fuse, 0.2% fewer macro-ops; near misses 8047 split, 1570 rename, 111 swap
    pair                      fused      split     rename       swap
    logic + logic              2964       4575        168         67
    logic + logic imm           556         78         49          -
    logic imm + logic           278        325         16         44
    mul + add                   578        440         41          0
    add + load/store           4383       1691          -          -
    slli + srli/srai           4798        938       1296          -
  sifive-p450/p470/p550/p670/p870: 51101 pairs fuse, 0.6% fewer macro-ops; ...
```

### What the X100 does on the bench

LLVM's tables say what the vendor told the compiler, not what the
silicon does. The X100 is the core in the SpacemiT K3, and a K3
(marchid 0x8000000058000002, mimpid 0x33d8a600, the IDs LLVM's
`spacemit-x100` entry carries) ran each pair two ways. In a latency
test, a repeated pair forms a dependency chain. In a throughput test,
eight chains are interleaved. Each pair was timed against a control
with the same dependency shape that breaks the fusion predicate,
usually by giving the second instruction its own destination. Figures
are cycles per pair from `perf stat`, minimum of three, and
`tools/fusion_bench.py` reproduces them on any riscv64 host:

| pair | fusible | control | |
|---|---:|---:|---|
| `and`+`or` latency | 1.01 | 2.03 | fuses; the same for every logic pair, compressed or not |
| `and`+`or` throughput | 0.52 | 0.69 | 3.9 instructions per cycle against 3.0 |
| `and a0,a0,a1` + `or a0,a2,a0` (commuted) | 1.52 | 2.03 | partial |
| `and a0,a1,a0` + `or a0,a2,a0` (commuted) | 2.03 | 2.03 | no gain |
| `mul`+`add` latency | 3.01 | 4.01 | fuses, `mulw`+`addw` too; `mul`+`addw` does not |
| `mul a0,a0,a1` + `add a0,a2,a0` | 4.01 | 4.01 | the commuted add does not fuse |
| `add t0,a1,a0` + `ld a0,0(t0)` | 3.01 | 4.01 | the add costs nothing |
| `add t0,a0,a1` + `ld a0,0(t0)` | 7.01 | 4.01 | fused and three cycles *slower* |
| `slli`+`srli` latency, any amounts | 2.03 | 2.03 | no measurable effect |
| `slli`+`srli` throughput, also mixed with loads or `nop`s | 0.69 | 0.69 | no measurable effect |
| `add`+`sd 0` throughput | 1.02 | 1.02 | no measurable effect |

So the report departs from LLVM in one place. LLVM marks the logic
pairs commutable and counts their commuted spelling as fused. On the
X100 that spelling is reported as a swap, because swapping the operands
is free and runs faster. The add+load row matters for pointer-chasing
code. The fused pair reaches the loaded value three cycles sooner than
unfused code through the add's second operand, and three cycles later
through its first. A static report cannot tell which operand arrives
late, so it counts the pair as fused and says so here. The shift pairs
and stores are counted because LLVM says they fuse. Nothing above could
tell what fusing them buys, if anything: perhaps physical registers or
ROB entries, which these tests do not exhaust.

### Results

Static counts, with "fewer macro-ops" the fused pairs as a share of
the instructions:

| binary | instructions | x100 fused | x100 near misses | sifive-p fused | xiangshan fused |
|---|---:|---:|---:|---:|---:|
| V8 JetStream JIT dump (34 parts) | 37,896,111 | 105,122 (0.28%) | 6,627 | 867,832 (2.29%) | 2,517 |
| `d8`, clang 21, RVA23 | 8,477,352 | 13,557 (0.16%) | 9,728 | 51,101 (0.60%) | 52 |
| `libLLVM.so.21.1`, Bianbu | 17,193,468 | 33,445 (0.19%) | 21,743 | 91,625 (0.53%) | 4 |
| `python3.14`, GCC 15, RVA23 | 984,085 | 1,271 (0.13%) | 1,396 | 8,953 (0.91%) | 0 |
| `libc.so.6`, GCC 15, RVA23 | 318,238 | 648 (0.20%) | 570 | 6,200 (1.95%) | 0 |

The X100's pairs are rare in all of them. Under 0.3% of the
instructions would go away, and the two pairs that measurably help,
logic+logic and mul+add, are under 0.1% everywhere. In the V8 dump,
79,847 of the 105,122 are add+load, and 75,166 of those are irregexp's
current-character load, `add s3,s6,s4; lbu s5,0(s3)`. The position,
which changes every iteration, is the add's second operand, which is
the fast case in the table above. 4,926 more are add+store, and 19,735
are `slli 61`+`srli 61`, a `DecodeField` of the OSR urgency bits.
4,557 of the dump's 5,786 split logic pairs are V8's overflow check
`sub t5,s1,t3; xor t2,s1,t5; xor t3,s1,t3; and t2,t2,t3`. Swapping the
two `xor`s would make the pair fuse. SiFive's pairs are
the common ones, because V8 loads every constant as `lui`+`addi(w)`,
which is 836,602 adjacent pairs. XiangShan's three are the shift
spellings of `zext.w` and `zext.h`, and an RVA23 build spells those
with Zba and Zbb instead.

## Constant chains (`-c`, `--constants`)

`riscvlint -c` adds a second report to the scan: every constant the
code materializes, tallied by value and ranked by the instructions it
costs. armlint's `-c` with the axis RISC-V forces -- there a chain is
`movz`/`movn` plus `movk`s and its length is the value's width in
halfwords, here it is whatever `RISCVMatInt` chose, so "how much does
this constant cost" has an answer per value rather than per width.

A chain is an instruction that builds a value out of x0 and an
immediate -- `li`, `lui`, `c.li`, `c.lui` -- followed by however many
`addi`/`addiw`/`slli` steps read only its own result. That is what
`RISCVMatInt` emits and what GNU as emits for `li`. A branch into the
middle ends it, since the instructions after the target are then
reached without the ones before.

**The steps need not be adjacent.** One chain is tracked per register
and it ends when its value is *consumed* -- the first instruction to
read the register closes it, so a later `addi` on the same register
begins a new chain rather than extending a finished one. A step may
also write a register other than the one it reads, because the
allocator puts the finished constant elsewhere whenever the partial
value is still live.

That costs something and buys more. The cost: instructions shared
between a value and a value derived from it are counted under each. The
purchase, measured against an oracle that needs no chain recognizer at
all -- `lui rd,imm20` is one word per `rd`, so the encoding can simply
be counted -- is that the census now agrees with it to within 1.3% on
the four SWAR popcount masks, across libxul and both `libllvm22`
builds. An adjacency rule put libxul's `0x0f0f0f0f` at 27 against a
true 3,972, because of sequences like this one at 0x3267b2a:

```
lui  a1,0x55555      four luis together, so an adjacency rule closes
lui  a2,0x33333      each after one instruction at 0x55555000 and
lui  a3,0xf0f1       friends, and bins all four as untallied
lui  a4,0x1010       one-instruction values
srai s0,s6,0x3f      unrelated work in the middle
addi s1,a1,1365      a1's chain completes into *s1*, not a1
addi a2,a2,819       this one completes in place
```

Composition through a register-register `add` or `or` is followed too,
which is how `RISCVMatInt` joins the halves of a 64-bit value. There is
no ambiguity about what that does -- the sum or union of two known
constants is a constant whatever else is true -- so both sources are
closed without being counted and their instructions are charged to the
value they were built for, taking the larger rather than the sum where
the two halves grew from the same root. That is what makes a 64-bit
constant visible as itself: libxul's 2,867 `0x5555555555555555` chains
used to report as `0x5555555500000000`, the shifted half.

Still not followed: anything else that combines two known values --
`sub`, `xor`, `and`, a shift by a register. Those barely appear in
`RISCVMatInt`'s output, and each one added is another chance to absorb
an instruction that was *using* a constant rather than building one.

```console
$ ./riscvlint -c -q corpus/cpp/firefox-esr--libxul.so
Constant chains in corpus/cpp/firefox-esr--libxul.so: 2697870 materializations, 3171535 instructions
  one instruction: 2318741
  two or more: 379129 chains, 852794 instructions, 29031 distinct values
    of which addresses: 13611 chains, 27236 instructions
    of which constants: 365518 chains, 825558 instructions
  costliest values:
       56386 insns  0x8000000000000000 (-9223372036854775808) 27952 chains
       37256 insns  0xfff9800000000000 (-1829587348619264) 18628 chains
       27476 insns  0xfffe000000000000 (-562949953421312) 13738 chains
       24970 insns  0x2000100000000 (562954248388608) 12485 chains
       23946 insns  0x8000000000000001 (-9223372036854775807) 7973 chains
       20796 insns  0x101010101010101 (72340172838076673) 5199 chains
       ...
  rebuilt inside one function: not counted, nothing named the functions
```Read off that one run: the sign bit 18,757 times, then four values of
the form `0xfff?800000000000`, which are SpiderMonkey's NaN-boxed JSVal
tags -- 30,000 materializations of a handful of type tags -- and
further down `0xffffffff80004005`, which is `NS_ERROR_FAILURE`, 2,569
times. libLLVM's list is led by `0xaaaaaaab` 1,346 times and
`0xcccccccd` 425: the divide-by-3 and divide-by-5 magic numbers, one
chain per inlined division.

Three things the report does that a by-value tally alone would not.

**Single-instruction values are counted and not tallied.** `li a0,0`
has no cheaper spelling, and libxul materializes something in one
instruction 2,318,741 times, so ranking those by cost would make the
report a list of "build zero". The totals keep them; the ranked list
starts at two.

**Addresses are told from literals.** In a linked object `lui`+`addi`
of a symbol's `%hi`/`%lo` is indistinguishable from arithmetic on a
literal, and conflating them buries the constants: libxul reports
13,611 address chains against 365,518 constant ones, where the naive
test -- any allocated section -- put a large part of the second column
in the first. Two
conditions, both principled. The value must land in a section holding
*program* data -- `SHT_PROGBITS` or `SHT_NOBITS`, not the linker's own
tables, which in a shared object are everything at the low addresses a
small literal collides with (libLLVM's first `PROGBITS` section is at
0xe5ef80 and the nine below it are notes, symbol and version tables,
hashes, strings and relocations, which is why `0xffff` and `0xc00` used
to read as addresses). And the chain must be exactly two instructions,
since `lui` sets bits 31:12 and the `addi` the low twelve: the
`%hi`/`%lo` idiom is two and anything longer is arithmetic. What
remains is irreducible -- libLLVM builds `0x7ffffff` 696 times, which
is 2^27-1 and a mask, and it falls inside a loaded section anyway.
Nothing in the bytes tells the two apart once the linker has consumed
the relocation that did.

**Rebuilds are reported per function.** A value its own function
already built is the difference between a constant that is expensive
and one that is expensive repeatedly: `golang-1.26-go--compile` rebuilds
`0x15c5` 458 times out of 730 builds. This needs function boundaries,
so it reads them from the same place the annotation does -- and says
`not counted, nothing named the functions` rather than `none` on an
object that has no symbols, which is every C++ and Rust binary here.
Note what a rebuild is not: it is not necessarily a miss. Telling those
apart needs dominance and liveness, which this does not have.

`-v` adds up to four sample addresses per value, which is what checking
one in a disassembler takes. `--json` describes the lint scan alone, so
the combination is refused.

## Literal pools (`-l`, `--literals`)

`riscvlint -l` adds a report on the constants the code loads instead
of building: armlint's `-l`, and the complement of
[`-c`](#constant-chains--c---constants). RISC-V has no PC-relative
load, so a literal is a load through a register holding an address the
code fixed:

* an `auipc`, the spelling of PIC and of the medany model;
* a `lui` or `c.lui`, the absolute spelling of medlow;
* either followed by `addi`, `c.addi` or `c.mv`;
* gp, once the code is seen setting it with `auipc gp` + `addi gp,gp`,
  as startup code does. The loads through gp are resolved after the
  scan, since that code may come later in the file.

The registers are followed within a straight line, as the chain scan
follows them: a branch target, a call or a jump forgets them all, and
any write forgets the register written.

Whether the load reads a constant depends on where it lands. Only a
non-writable section with contents holds one. The GOT holds addresses
the loader filled, and anything else writable holds a variable; those
loads are counted on the second line and set aside.

```console
$ ./riscvlint -l /usr/bin/ls     # Debian 13
Literal pools in /usr/bin/ls: 25442 instructions, 28 constant loads (0.11%)
  not constants: 290 read the GOT, 399 writable data, 0 no section
  by form: lb 0, lbu 0, lh 0, lhu 0, lw 5, lwu 0, ld 16, flw 6, fld 1, vector 0
  by base: auipc 28 (7 directly before the load), lui 0, gp 0
  entries: 19 in 3 pools, 112 bytes, the largest pool 64 bytes; in .rodata 19
  loads per entry: one 12, two 5, 3 or more 2
  alignment: 0 of 19 entries wider than a byte not at a multiple of their size, 0 across a 64-byte line
  li would build the integer loads' values in: one instruction 9, two 10, three 2, four 0, five 0, six or more 0
  the floating-point loads: +0.0 0 (fmv from x0), fli 1 (Zfa), the rest 6
  values: 15 distinct; 4 entries (24 bytes) repeat a value pooled elsewhere
  most loaded values:
       loads  entries  value
           6        3  ld  0x0000000000000000
           3        1  ld  0x4002400000000000
   ...
```

* **by form**: the loads by instruction. A vector load is counted, but
  its width is `vl`'s, so it makes no entry.
* **by base**: what set the base register, and how many `auipc`s are
  the instruction before their load. Cores that fuse the pair need it
  adjacent.
* **entries**: an entry is the bytes one or more loads read at one
  address and width, and a pool is a run of entries with no gap
  between them. The sections are where the entries are.
* **alignment**: entries not at a multiple of their width, and those
  across a 64-byte line.
* **li would build**: for each integer load, the instructions `li`
  needs for the value the load leaves in the register, under the
  object's extensions. `auipc` + the load is two instructions and a
  data access, so a value one or two instructions build is cheaper
  built. What a longer one costs depends on the core; see below.
* **the floating-point loads**: +0.0 is `fmv.d.x` from x0, and Zfa's
  `fli` builds 32 values; the
  [`fli` check](checks.md#floating-point-constant-fli-would-have-built)
  reports those loads. The rest need an integer chain and an `fmv`.
* **values**: entries are grouped by width and bits, so a value pooled
  at two addresses is two entries and the second repeats the first.
  `-v` adds the addresses of a value's first three entries.

A load from read-only data is not always a pooled constant. The bytes
of a `const` object the compiler could not fold read the same way, and
once linked nothing tells the two apart. Both are values fixed when
the file was linked, and the report counts both.

| input (Debian 13 unless named) | instructions | constant loads | entries | `li` in 1-2 | `li` in 6+ |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ls` | 25,442 | 28 | 19 | 19 | 0 |
| `bash` | 212,861 | 130 | 114 | 130 | 0 |
| `perl` | 441,077 | 352 | 142 | 67 | 155 |
| `python3.13` | 966,017 | 740 | 562 | 652 | 88 |
| `libc.so.6` | 303,521 | 461 | 209 | 243 | 36 |
| `libcrypto.so.3` | 734,601 | 417 | 214 | 257 | 56 |
| `mold` | 5,734,119 | 7,406 | 2,229 | 5,511 | 1,132 |
| `rust-analyzer` | 6,639,241 | 453 | 132 | 447 | 0 |
| `riscv64-linux-gnu-lto-dump-14` | 11,142,486 | 3,330 | 2,234 | 3,209 | 20 |
| `libLLVM.so.19.1` | 15,445,137 | 6,177 | 773 | 497 | 5,240 |
| Alpine 3.25 `busybox` | 209,010 | 73 | 39 | 0 | 6 |

* `libLLVM` is the one that pools by policy. LLVM loads an integer
  from the pool when building it would take more instructions than the
  target's load latency plus one, so 5,240 of its 5,737 integer loads
  are values of six or more instructions: hash multipliers such as `0xbf58476d1ce4e5b9` (1,062
  loads) and `0x9ddfea08eb382d69`, and the magic numbers of division
  by a constant, `0x0555555555555556` and its family.
* The one- and two-instruction values are mostly bytes. `mold` loads
  5,001 single characters of string literals with `lbu`, `'_'` 521
  times from 185 entries, where `li` would build each; `bash` and
  `rust-analyzer` do the same on a smaller scale.
* GCC pools floating-point constants, and Zfa's `fli` would build 26
  of `busybox`'s 65 and 70 of `libc`'s 153.
* No input loads through gp. Debian and Alpine link PIE, where the
  linker does not relax to gp.

Whether a pooled 64-bit constant is the right choice was measured by
pointer-chasing loads of 12-, 32- and 64-bit constants on a
VisionFive 2 (U74), a SpacemiT K1 (X60) and a K3 (X100). Building a
12- or 32-bit value inline never lost. A 64-bit value took about 4.9
cycles to build on the in-order cores against about 1 for a `c.ld`
from L1, but about 14 from L2 on the X60 and 25 to 70 from DRAM; the
X100 hid everything but DRAM, at about 21. So a pool of 64-bit values
pays while it stays in L1.

`--json` describes the lint scan alone, so the combination is refused.
Not covered: loads through a base set on another path, through a
pointer loaded from the GOT, or through gp set by anything but
`auipc` + `addi`; and in an unlinked object every address waits on a
relocation, so its loads are counted as waiting on the linker.

## Linkage census (`-k`, `--linkage`)

`riscvlint -k` adds a count of what the link left indirect in an
executable or shared library: the calls that reach their function
through a PLT entry, and the loads that fetch an address from the GOT
before using it. Each is split by whether the symbol behind it is one
the binary defines itself. It is armlint's `-k`.

```console
$ riscvlint -k -r libmozsqlite3.so
...
Linkage in libmozsqlite3.so: 11591 direct calls, 2617 of them through the PLT (22.6%)
  PLT entries                                         88
    for a function defined here                       36
  calls and tail calls through the PLT              2669
    to a function defined here                       529
    to a function defined elsewhere                 2140
  loads from the GOT                                1093
    of a symbol defined elsewhere                    549
      of them the stack guard                        546
    of a symbol defined here                          25
    of an address no symbol names                    519
    of a thread-local offset or descriptor             0
  defined here and called through the PLT:
         190  sqlite3_log
          93  sqlite3_initialize
          38  sqlite3_result_error_nomem
          37  sqlite3_mprintf
          21  sqlite3_snprintf
    ... and 31 more (-v lists 20)
  defined here and loaded from the GOT:
          19  sqlite3_free
           4  sqlite3_temp_directory
           2  sqlite3_version
```

What each line means for the build:

* A call through the PLT **to a function defined here** is the price
  of leaving the function preemptible: the caller and callee are in
  one library, and the call still runs the entry's `auipc`, load and
  indirect jump so that another library could replace the callee.
  `-Wl,-Bsymbolic` or `-Bsymbolic-functions`,
  `-fno-semantic-interposition` with protected or hidden visibility,
  or a hidden alias for internal callers binds them directly.
* A GOT load **of a symbol defined here** is the same for data, and
  for a function whose address is taken. A further line, **of them
  one the link bound**, counts those the link has already made
  direct: an executable's own symbols, a protected one, a function
  under `-Bsymbolic-functions`. The slot's relocation is relative and
  names no symbol, so the symbol is found by the address the slot
  holds. The load is left over from a compiler that could not see the
  binding, and the remedy is at compile time, not at the link.
* A GOT load **of an address no symbol names** fills its slot with a
  local address (a relative relocation, in `.rela.dyn` or
  `.relr.dyn`) that no dynamic symbol is defined at: the `auipc` and
  `ld` could have been an `auipc` and `addi`, with no load.
* Calls and loads **defined elsewhere** are what dynamic linking
  costs and nothing in this binary changes them. The stack guard is
  counted apart because it is most of them wherever the stack
  protector is on: riscv64 glibc keeps the guard in a global,
  `__stack_chk_guard`, and each protected function finds it through
  the GOT.
* The thread-local line counts loads of a TLS offset (initial-exec)
  or descriptor. A further line, **of a value the link fixed**,
  appears when a load reads a slot no dynamic relocation fills; in an
  executable those are mostly thread-local offsets the link already
  knew.

`-v` lengthens the two lists to 20 and adds the symbols defined
elsewhere. The census rides along with the scan or another report,
is informational and does not change the exit status; `--json`
describes the lint scan alone, so the combination is refused.

Site counts over the corpus, as `tools/fetch_corpus.py` now fetches
it:

| Objects | direct calls | through the PLT | to a function defined here | GOT loads | stack guard | defined here | no symbol |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| libxul.so | 1,829,822 | 594,292 (32.5%) | 0 | 150,339 | 92,239 | 0 | 4,513 |
| 8 other Firefox objects | 59,566 | 20,021 (33.6%) | 1,576 | 6,973 | 2,990 | 1,258 | 2,366 |
| Debian libLLVM 22 | 989,934 | 254,578 (25.7%) | 0 | 100,902 | 47,920 | 31,667 | 16,636 |
| libLLVM 20 | 930,893 | 236,200 (25.4%) | 0 | 98,919 | 45,101 | 33,141 | 15,899 |
| Ubuntu libLLVM 22 | 981,834 | 244,335 (24.9%) | 0 | 98,745 | 47,420 | 30,348 | 16,368 |
| Qt6Core | 59,957 | 15,988 (26.7%) | 0 | 7,588 | 4,644 | 2,898 | 0 |
| 6 Rust | 237,710 | 44,410 (18.7%) | 1 | 4,978 | 0 | 0 | 4,758 |
| 12 Go | 948,636 | 108 (0.0%) | 0 | 16 | 0 | 8 | 0 |
| all | 6,038,352 | 1,409,932 (23.3%) | 1,577 | 468,460 | 240,314 | 99,320 | 60,540 |

The to-a-function-defined-here column includes tail calls, which the
call columns do not.

* The large libraries bind their own functions: libxul, the three
  libLLVM builds and Qt6Core have no PLT entry for a function they
  define. All but one of the 1,577 are in Firefox's small libraries,
  most in libmozavutil (860, `av_freep` and `av_log` first) and
  libmozsqlite3 (529).
* A quarter to a third of the direct calls in the C++ libraries still
  go through the PLT, to a few functions of libc and libstdc++:
  libxul's are `free` (172,526), `__stack_chk_fail` (92,239) and
  `memcpy` (69,172).
* The stack guard is 240,314 of the 468,460 GOT loads. Its count in
  libxul and in Debian's libLLVM 22 is exactly that of the calls to
  `__stack_chk_fail`: one load a protected function.
* libLLVM's GOT loads of its own symbols are mostly vtables and the
  analysis keys (`llvm::cl::Option`'s vtable 1,507 times in Debian's
  libLLVM 22), which default visibility leaves preemptible; Qt6Core's
  are `QString::_empty`, `QByteArray::_empty` and the static meta
  objects.
* 2,876 of the loads of a symbol defined here are of one the link
  bound: about 500 in each libLLVM, Qt6Core's 369 (its own signals,
  such as `QObject::destroyed`, whose address is taken), and 1,025 in
  the `firefox-esr` and `pingsender` executables, 849 of them
  `gMozCrashReason`.
* 47,728 of libxul's loads of a symbol defined elsewhere are of one
  variable, `gMozCrashReason`.
* The Go toolchain's binaries have no PLT; `gh` and `restic`, built
  with cgo, have 60 calls through one each.

Limits:

* The counts are of sites. Nothing here says how often a site runs.
* A register holds a known address from an `auipc` until an
  instruction that may write it, a jump, or a call that does not
  preserve it; an `ld` or `jalr` through it then is one to look up. A
  pair the compiler's scheduler split is found, which matters: a tenth
  of the corpus's GOT loads are not next to their `auipc`. A pair split
  by a branch target is taken as one all the same.
* "Defined here" is the dynamic symbol table's answer, so it covers
  exported symbols. A hidden function never has a PLT entry.
* The PLT is recognized by its entries' `auipc t3` and `ld t3`, the
  form GNU ld and lld write. A relocatable object has no linkage yet.

## Audits (`-a`, `--enable`)

`-a <audit>` is a different kind of flag from `-m`. `-m` asserts what
the target can run, so that a rewrite may use it; `-a` opts into a
report about the code that proposes no rewrite. Every audit finding is
a review item rather than a missed fold -- nothing at the site can be
respelled. For two of the five the review item is a constant, so the
summary tallies them by value, most frequent first, and those tables
are the report. Those two are armlint's `-a imm` and `-a const`. The
third, `-a lrsc`, is RISC-V's own and is about correctness rather than
cost, and so is the fourth, `-a correctness`, armlint's audit of code
suspected wrong. The fifth, armlint's `-a shrinkwrap`, is about cost
again: saves that a path pays for and never uses. armlint's PAC audit
has no RISC-V shape.

Audit findings count toward the total and the exit status like any
other, so a test suite that gates on a clean run should not pass `-a`.
`-a` may be repeated, and is accepted under `--json`, where each audit
finding carries its tuple as fields.

### Immediate-misfit audit (`-a imm`)

The complement of the constant folds. The [immediate-operand check](checks.md#constant-loaded-for-an-immediate-operand)
reports `li rc,K` whose consumer could have taken K as an
immediate; the audit reports the constant whose consumer has an
immediate form the value *misses*: `lui a5,1; add a0,a1,a5`, where 4096
is one past `addi`'s reach. Four consumer classes, each against its own
field:

* `add`, `addw`, `sub`, `subw`, `slt`, `sltu` against the 12-bit
  immediate of `addi`, `addiw`, `slti`, `sltiu`, a subtrahend as `addi`
  of its negation (-2047..2048);
* `and`, `or`, `xor` against `andi`, `ori`, `xori`, where a mask of the
  low n bits counts as fitting -- `zext.h`, `zext.w` or the shift pair
  takes it, and the mask check reports those sites;
* `beq`, `bne` against Zibi's `beqi`/`bnei` imm5 (1..31 and -1), only
  under `-m zibi`: without the extension the branch has no immediate
  form to miss, RV64I having no compare-immediate-and-branch at all;
* a load or store through a base computed from the constant -- `lui` +
  `add` or `lui` + `sub` and then the access, or `addi` and then the
  access -- against the access's own 12-bit offset, tallied as the byte
  offset the access would carry: `lui t,1; sub t,s0,t; sd a5,2040(t)`
  is the frame slot at -2056, one step past the field.

The constant is `li`, `lui`, or the chain the constant-chain check
follows, and the consumer follows it directly. The operand rules are
the folds' own: the constant in an immediate-capable slot (`sub`, `slt`
and `sltu` take it second only), the other operand neither `x0` nor the
constant's register. The shifts are left out, since a shift amount is
read modulo the width and never misses; zero and all-ones under a
logical operation are identities and are skipped.

Nothing at the site can be rewritten -- `lui`+`addiw` is already the
cheapest spelling of 4095 -- so the finding is informational and the
review item is the constant itself. A value the code's author chose (an
object-size limit, a sentinel, a field's offset) that lands one step
past the field costs an instruction and a register at every use, and
choosing it one step differently turns every site into the immediate
form. No liveness proof is made: a constant hoisted into a live
register amortizes its materialization, but each use still pays for the
register operand the immediate form would not need.

The summary adds two tables below the by-type one: the constants within
one step of an immediate form -- a magnitude up to 4096 for a 12-bit
field or offset, up to 63 for Zibi's imm5 -- which is the renumbering
worklist, and then everything beyond reach, whose whole magnitude is
the point: tags, hashes, `INT64_MIN` as an enum niche. A real corpus is
dominated by the second kind, which is why they are kept apart. Each
row is a count of sites, the consumer class, a width letter (`x` or `w`
for an operation; the access size `b`, `h`, `w` or `d` for a load or
store), the constant, and what would have encoded:

```console
$ ./riscvlint -a imm -m zibi ./app
...
Immediate misfits by value (-a imm), within one step of an immediate form:
     ...  add/sub imm12  x  4096         addi/slti immediates cover -2048..2047; sub -2047..2048
     ...  branch imm5    x  32           beqi/bnei immediates cover 1..31 and -1
     ...  ld/st offset   d  2056         immediate offsets cover -2048..2047

Immediate misfits by value (-a imm), beyond one step (informational):
     ...  logic imm12    x  65536        0x10000; andi/ori/xori cover -2048..2047; low-bit masks zext
```

Where AArch64's `-a imm` has bitmask hints and a shifted `add`
immediate to aim at, RISC-V's field is one signed range, so the hint is
the range and the only encodable neighbour of a misfit is the field's
edge. Two things are larger here instead. The branch class is a
question about the extension rather than the code: TODO.md's entry 30
counted 238,018 equality shapes with a constant outside Zibi's imm5
beside 461,300 inside it, and this table says *which* values those are.
And the load/store class is harsher: base RISC-V has no register-offset
addressing, so a field past the 12-bit reach costs `lui`, `add` and the
access, three instructions for one, at every width.

To find the sites of one value, `-v` prints each finding as
`... (imm audit) at offset: 0x...: -> 4096; addi/slti ...`, so a grep
for the constant lists them with their functions.

### Constant audit (`-a const`)

The misfit audit's twin, for the constants that fit: the same four
consumers under the same operand rules, where the consumer's immediate
form would have held the value -- `li a5,5; add a0,a1,a5` where
`addi a0,a1,5` was available. The folds report this shape as a
two-for-one once the liveness walk proves the constant's register dead,
since their rewrite deletes the materialization; the audit reports
every site with no proof, since the immediate form is a valid rewrite
with the materialization kept, and renders it: `-> addi a0, a1, 5`;
`-> addi a0, a1, -5` for a subtraction; `-> zext.h a0, a1` for a mask;
`-> beqi a4, 17, 0x100a` under `-m zibi`; `-> ld a1, 24(a0)` for an
access through a computed base. A site the fold proves is reported
under both names.

Why no proof: in compiler output the deletion proof fails for reasons
unrelated to the site -- the walk stops at a call, or the allocator
keeps the register for a second use -- and a JIT whose register
allocator materializes every constant input produces the shape at
every compare, with a deoptimization exit the walk cannot see past.
That is TODO.md's entry 44 exactly: riscv64's Maglev takes a constant
right input in a register where arm64's takes an immediate, the miner
counted 20,743 of the shape and the fold proves 1,738. The fold's count
is what a peephole could delete; the audit's is the population an
instruction-selection change reaches, which riscvlint could until now
only cite from a miner.

The summary's third table tallies the audit by value, with the form
that takes each constant as its hint.

Over the corpus the two constant audits report 657,596 misfits and 685,744
constants with a form; TODO.md's entry 53 has the tables. The constant
audit's branch class, 461,307 sites under `-m zibi`, is entry 30's
in-range shape count to within seven sites, measured by the tool itself
this time, and the fold reports 177,581 of it. The misfit audit's answer
to the Zibi question is that imm5 covers 59% of the corpus's equality
comparisons against a constant, one more bit would reach 69%, and a
12-bit immediate 87%; the leading out-of-range constants are LLVM's
`DenseMap` empty key, rustc's enum niche and SpiderMonkey's shifted
JS::Value tags, none of which a renumbering reaches.

### LR/SC audit (`-a lrsc`)

The A extension guarantees that an LR/SC retry loop eventually succeeds
only if it is a *constrained* loop ("Eventual Success of
Store-Conditional Instructions"); any other "might never succeed" on a
conforming core. The audit reports the loops that are not constrained:

* longer than 16 instructions, counted from the retry's target -- which
  may be setup ahead of the `lr` -- to the retry;
* a load, a store or an AMO anywhere in the loop;
* an instruction outside base I and its compressed forms: M, B, F, V,
  Zicond and the rest. The spec excludes them so that a core which
  traps and emulates one does not lose the reservation every time
  round;
* a fence or a system instruction;
* a backward branch between the `lr` and the `sc` that lands after the
  `lr`, so that part of the sequence runs again before the `sc`;
* an `sc` of another width or through another register than its `lr`.

One finding per loop, at the loop's first instruction, titled by the
first rule it breaks with every one in the detail:

```console
$ ./riscvlint -v -a lrsc libnode.so
LR/SC loop longer than 16 instructions (lrsc audit) at offset: 0x885738: -> 18 instructions, 16 at most (18 instructions)
  lr.w t1, (a6)
  sra a5, t1, a7
  ...
```

Three shapes are left alone. An `lr` with no `sc` laid out after it is
not a loop: Go's atomic load is `lr.w.aq a0,(a0); ret`. Neither is a
pair nothing retries. And a conditional branch between the pair that
goes back to the `lr` or past it starts the sequence again: the
compare-fail exit to an outer loop, which is how LLVM lays out most
compare-exchanges, or a spin lock waiting on its own `lr`. No `sc` runs
when it is taken, so nothing can starve.

The rule is about a guarantee, not about any one core, and many cores
are more lenient than it. That is what makes the audit worth running on
a JIT: nothing at hand shows the fault. Over Ubuntu 26.10's libnode it
reports four loops, V8's 8-bit compare-exchange at 18 instructions with
the insertion mask rebuilt on every iteration; over the 31-object
corpus it reports none. It once reported libxul's spin lock in
SpiderMonkey's `MonotonicNow`, which branches back to its own `lr` while
the lock is held; that is the compare-fail exit with the outer loop
merged into the retry, and is no longer reported. TODO.md's entry on the two correctness probes has the sizing.

### Correctness audit (`-a correctness`)

`-a correctness` reports code suspected wrong, where every other
finding says it is longer or slower than it need be: armlint's audit,
with the checks that have a RISC-V shape. Two of them, each a walk
along a straight line.

* **A register read after an indirect call left it undefined.** A
  `jalr ra` or `c.jalr`, then a read of t0-t6 or a2-a7 before anything
  writes it. The psABI keeps none of them across a call and returns
  nothing in them, so the reader acts on whatever the callee left.
  Reported at the call:

  ```
  register read after an indirect call left it undefined (correctness audit) at offset: 0x4: -> t0 read at 0x6 before anything wrote it (2 instructions)
    jalr a5
    add a0, a0, t0
  ```

  A call to a named function is exempt, `auipc` + `jalr` or `auipc` +
  `ld` + `jalr` through the GOT: a compiler that sees the callee may
  keep values in its scratch registers across it, as GCC's
  `-fipa-ra` does.
* **A return that leaves the frame wrong.** From an allocation `addi
  sp,sp,-N` to the `ret`: sp still below where the allocation found
  it, or ra or one of s0-s11 stored through sp or s0 before anything
  wrote it, then written, and not loaded again. sp is followed through
  the frame pointer, `addi s0,sp,K` and `addi sp,s0,-J`, and any load
  counts as a restore, wherever from, as `longjmp` restores. Reported
  at the allocation, with the `ret`.

A walk ends at a branch target, a jump, data, a function symbol, or a
trap, and never claims what holds only on some paths. The rest of what
stops it is what the first run over the corpus below reported wrongly,
41 files' worth:

* *Calls that do not return.* An error handler called through a
  pointer -- iptables' `exit_err`, bfd's error handler -- is followed
  by the next function, whose prologue reads its own arguments. So the
  first walk ends at an allocation of stack and at a function symbol,
  from `.symtab` or `.dynsym`, and the second does not judge a return
  after a call with no epilogue since. A call through the GOT is
  exempt for the same reason: in libLLVM and libprotobuf the code
  after such calls was another function or a cold path.
* *Traps.* The kernel's `BUG()` is an `ebreak` and `__builtin_trap()`
  an `unimp`, and what follows either is another path or function.
  Every frame finding in the kernel modules, Rust and D was this.
* *OCaml.* Its frames move sp by 8 and its exception handlers are
  entered with sp set by the runtime, so a frame moved by other than a
  multiple of 16, which the psABI never does, is not judged.

Go keeps its own convention -- results in a2-a7 and more, arguments in
t0 and t1, no callee-saved register but ra -- so the register claims
stand down where the file has Go's function table, and only sp is
judged.

| corpus | files | indirect calls followed | returns judged | findings |
| --- | ---: | ---: | ---: | ---: |
| Debian 13 riscv64 (cfarm95) | 4,745 | 1,940,494 | 649,827 | 0 |
| Alpine 3.25 riscv64 (cfarm94) | 2,334 | 800,757 | 300,891 | 0 |
| both | 7,079 | 2,741,251 | 950,718 | 0 |

"Indirect calls followed" excludes the calls to a named function.
`fixtures/correctness.s` holds one of each finding and one of each
shape that must not be one. Not covered: the floating-point
registers, a read or a return on a path that joins another, a tail
call, and `.eh_frame`, which armlint's audit also holds to the code.

### Shrink-wrap audit (`-a shrinkwrap`)

`-a shrinkwrap` reports a return that some path from its function's
entry reaches having saved callee-saved registers and used none of
them: armlint's audit. A compiler that shrink-wraps puts the saves
after the branch that takes that path; where it does not, the path
runs a store and a load for each register, and they do nothing. RV64
has no store pair -- Zilsd is RV32's, and Zcmp is in no RVA profile --
so each register costs an `sd` and an `ld` of its own, where on
AArch64 an unused register can share a needed one's `stp`.

```
early:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s1, 16(sp)		# saved here
	sd	s2, 8(sp)
	sd	s3, 0(sp)
	beqz	a0, 1f			# and this path uses none of them
	mv	s1, a0
	...
1:
	ld	ra, 24(sp)
	ld	s1, 16(sp)
	ld	s2, 8(sp)
	ld	s3, 0(sp)
	addi	sp, sp, 32
	ret				# reported
```

```
callee-saved registers saved on a path that uses none (shrink-wrap audit) at offset: 0x26 <early+0x26>: -> a path from the entry at 0x0 saves s1-s3 and uses none of them (1 instructions)
  ret 
```

* The registers judged are s1-s11. A read counts as a use as much as
  a write; the stores through sp or s0 that save and the loads that
  restore do not. s0 is a base only where every path there set it
  with `addi s0,sp,K`; anywhere else it is an ordinary register, and
  a store of s1 through it is a use. s0 itself is not judged, as
  armlint does not judge x29: a frame pointer is kept whether the
  path needs one or not.
* The registers named are those every path from the entry to the
  return has stored, so a function already shrink-wrapped, whose
  early path saves nothing, is not reported, and where some saves
  come before the branch and some after, as GCC's separate
  shrink-wrapping places them, only those before are named. A
  function that saves registers and uses them on no path at all is
  reported at each return.
* A forward dataflow over each region between function starts -- the
  symbol tables', the unwind tables' and each call's target -- on the
  blocks the vector-configuration checks use. A block reached from
  somewhere the region does not show, a jump table's target say,
  constrains nothing: no path from the entry starts there.
* A path ends, reporting nothing, at a jump through a register, a
  trap, a call linked through anything but ra -- millicode, such as
  `-msave-restore`'s, which saves registers itself -- and a write of
  sp by anything but `addi sp,sp,K` or `addi sp,s0,K`: a context
  switch stores every callee-saved register and loads another stack.
  A return reached past a call with no part of an epilogue since is
  not judged, the call perhaps one that does not return and the
  return the next function's.
* Left out as armlint leaves them out: a function a branch from
  another enters past its start, and one with no branch and at most
  64 instructions, which may be an outlined fragment. Go keeps no
  register across a call but ra, so where the file has Go's function
  table nothing is judged.
* The early path may still need the frame: when it calls, ra must be
  saved, and only the callee-saved stores are wasted. The finding is
  a review item and has no rewrite. Whether moving the saves pays
  depends on how often the path runs, which a profile answers and the
  code does not; many such paths are error exits.
  [`weigh_findings.py`](tools.md#ranking-findings-by-a-profile)
  weighs a finding by the samples on its return, which every path
  there shares, so the weight bounds the early path's from above.

Over the [corpus](tools.md#corpus) as `tools/fetch_corpus.py` now
fetches it:

| object | instructions | findings | functions | registers | per million |
| --- | ---: | ---: | ---: | ---: | ---: |
| `libxul.so` (Debian) | 35,560,763 | 17,742 | 17,527 | 46,728 | 499 |
| 8 other Firefox objects | 1,647,199 | 608 | 606 | 2,952 | 369 |
| 6 Rust binaries (Ubuntu) | 3,776,695 | 1,144 | 1,132 | 3,809 | 303 |
| `libLLVM.so.22.1` (Debian) | 17,411,179 | 4,971 | 4,971 | 16,482 | 286 |
| `libLLVM.so.20.1` (Ubuntu) | 16,893,142 | 3,020 | 3,020 | 11,560 | 179 |
| `libLLVM.so.22.1` (Ubuntu) | 17,616,540 | 3,089 | 3,089 | 11,655 | 175 |
| `libQt6Core.so.6` (Ubuntu) | 955,382 | 20 | 17 | 64 | 21 |
| 12 Go binaries | 14,310,206 | 0 | 0 | 0 | 0 |
| all | 108,171,106 | 30,594 | 30,362 | 93,250 | 283 |

"Registers" counts each finding's, so the paths reported run 186,500
memory operations that do nothing, 3.05 registers' worth each. armlint
counts 18,095 in 29.2M AArch64 instructions of a libxul.so, against
17,742 in 35.6M here: about as many, but here no register rides in
another's store. The
two libLLVM 22 builds are one release and differ by 63% per
instruction, Debian's ahead, but they differ in compiler as well as in
`-march` (see [the libllvm22 pair](tools.md#the-libllvm22-pair)), so
the gap is not attributed. Every finding read by hand was real:
fourteen, from fd, ripgrep, libmozsqlite3, Debian's libLLVM 22,
libxul and Qt6Core. One is an empty-slice exit in fd that saves
s0-s11 and sets up a frame pointer before the branch that skips all
of it. `fixtures/shrinkwrap.s` holds three findings -- the saves
before the branch, separate shrink-wrapping, the frame pointer -- and
four shapes that must not be one. Not judged: the floating-point
registers fs0-fs11, and exits by tail call.
