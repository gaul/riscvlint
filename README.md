# riscvlint

riscvlint examines riscv64 machine code to find missed peephole
opportunities. For example, indexing an array of 8-byte elements as

```asm
slli a0, a0, 3
add  a0, a0, a1
```

is two instructions where one would do, because Zba, part of RVA23,
scales the index itself:

```asm
sh3add a0, a0, a1
```

riscvlint helps compiler writers and assembly authors generate tighter
code, and documents corners of the RISC-V instruction set.

## Checks

Each row links to the check's entry in [checks.md](checks.md): what
it matches, what makes the rewrite sound, and what it found. What
every check reports over the corpus is in
[TODO.md](TODO.md#findings-by-check), with every candidate measured and
the ones rejected on that evidence: the corpus, not intuition, decided
what got written.

<details>
<summary>All 50+ checks (click to expand)</summary>

| Pattern | Rewrite |
| --- | --- |
| [`auipc rd` + `jalr rd` to a target within 1 MiB](checks.md#call-pair-foldable-to-jal) | `jal rd, target` |
| [`auipc rt` + `jr` to a target within 1 MiB, rt dead](checks.md#jump-pair-foldable-to-j) | `j target` |
| [`auipc rt` + `jalr ra, (rt)` to a target within 1 MiB, rt dead](checks.md#call-through-a-scratch-register-foldable-to-jal) | `jal ra, target` |
| [`jalr ra, (t0)` / `c.jalr t0` where t0 holds a loaded or computed target](checks.md#call-through-t0-that-pops-the-return-address-stack) | the same call through another register, which only pushes |
| [`slli` by 1, 2 or 3 + `add`](checks.md#slli--add-foldable-to-shnadd) | `sh1add`/`sh2add`/`sh3add` (Zba) |
| [`li 3`/`5`/`9` + `mul`](checks.md#li--mul-foldable-to-shnadd) | `sh1add`/`sh2add`/`sh3add rd, rx, rx` (Zba) |
| [`lr` + `bne` + `sc` + `bnez` retry loop](checks.md#compare-exchange-loop-foldable-to-amocas) | `mv`/`li` + `amocas` (Zacas) |
| [`li K` + `beq`/`bne`](checks.md#constant-loaded-for-one-equality-branch) | `beqi`/`bnei` (Zibi) |
| [`li 0`/`1` + `blt`/`bge`/`bltu`/`bgeu`](checks.md#constant-loaded-for-a-branch-against-zero) | the same branch against x0, or `beqz`/`bnez` |
| [`li 0` + `beq`/`bne`](checks.md#zero-loaded-for-an-equality-branch) | `beqz`/`bnez` |
| [`li K` + `beq`/`bne` with both registers dead](checks.md#constant-loaded-for-an-equality-branch-cbeqz-could-make) | `c.addi rx, -K` + `c.beqz`/`c.bnez` |
| [`li 2^k` + `divu`/`divuw`/`remu`/`remuw`](checks.md#unsigned-divide-or-remainder-by-a-power-of-two) | `srli`/`srliw`/`andi` |
| [`not` + `and`/`or`/`xor`](checks.md#not--andorxor-foldable-to-andnornxnor) | `andn`/`orn`/`xnor` (Zbb) |
| [`slli` + `srai` by 56 or 48](checks.md#slli--srai-foldable-to-sextb-or-sexth) | `sext.b`/`sext.h` (Zbb) |
| [`slli` + `srli` by 48](checks.md#slli--srli-foldable-to-zexth) | `zext.h` (Zbb) |
| [`slli` + `srli` by 32](checks.md#slli--srli-foldable-to-zextw) | `zext.w` (Zba) |
| [`slli` + `srli` by 53 or more](checks.md#slli--srli-foldable-to-andi) | `andi` |
| [`addi sp, s0, -K` where the frame `addi s0, sp, K` set up never moved](checks.md#redundant-stack-pointer-restore) | delete |
| [`addi sp, sp, -n` + `sd`, again and again](checks.md#pushes-one-stack-adjustment-would-do) | one `addi` by the total, the stores re-offset |
| [`ld` + `addi sp, sp, n`, again and again](checks.md#releases-one-stack-adjustment-would-do) | one `addi` by the total, the loads re-offset |
| [`addi sp, sp, a` + `addi sp, sp, -b`](checks.md#release-followed-by-a-reservation) | one `addi sp, sp, a-b`, or nothing |
| [`slt`/`sltu`/`xor`/`sub` + `beqz`/`bnez`](checks.md#comparison-a-branch-could-have-made) | `blt`/`bgeu`/`beq`/`bne` |
| [`b<cond>` over a `j`](checks.md#conditional-branch-over-an-unconditional-jump) | `b<inverse cond>` to the jump's target |
| [ordered branch over a `mv`/`li` between the registers it compared](checks.md#branch-over-a-move-foldable-to-max-or-min) | `max`/`min`/`maxu`/`minu` (Zbb) |
| [branch or jump to the next instruction](checks.md#transfer-to-the-instruction-that-follows-it) | delete |
| [`beq r, r`, `bgeu r, x0`, `bne r, r`, `bltu r, x0` and the like](checks.md#conditional-branch-whose-operands-fix-its-outcome) | `j`, or delete |
| [branch or jump to a `j` or a far `auipc` + `jr`](checks.md#transfer-to-an-unconditional-jump) | the same transfer straight to the final target |
| [the same instructions before every jump to one label](checks.md#tail-every-jump-to-one-label-repeats) | one copy before the label, the jumps retargeted |
| [`mv x, x`, `addi x, x, 0`, a shift by 0, a write to x0 that is no hint](checks.md#instruction-with-no-architectural-effect) | delete |
| [`or rd, rs, x0`, `xor rd, rs, rs` and the like](checks.md#move-or-zeroing-spelled-other-than-mv-or-li) | `mv rd, rs` / `li rd, 0` |
| [a load of what an earlier load still holds](checks.md#redundant-reload) | `mv` from the first load's register |
| [a store and a load of the same bytes](checks.md#load-of-a-just-stored-value) | `mv`, or the extension the load implies |
| [a load into the register already holding the value](checks.md#load-of-a-value-the-register-still-holds) | delete |
| [a frame store overwritten before any read](checks.md#dead-store-to-a-frame-slot) | delete the first store |
| [a frame store of the value the slot holds](checks.md#store-of-a-value-the-slot-already-holds) | delete the second store |
| [`sb`/`sh`/`sw zero` to abutting frame slots](checks.md#run-of-zero-stores-one-wider-store-would-do) | fewer, wider stores of zero |
| [`li rt, 0` + stores of rt](checks.md#zero-loaded-for-a-store) | stores of x0 |
| [`li rc, K` + `add`/`and`/`or`/`xor`/`sub`/`slt`/shift reading rc](checks.md#constant-loaded-for-an-immediate-operand) | `addi`/`andi`/`ori`/`xori`/`slti`/immediate shift |
| [a low-bit mask built and only `and`ed with](checks.md#mask-loaded-for-a-zero-extension) | `zext.h`, `zext.w` or `slli` + `srli` |
| [`lui`/`li`/`bseti` chain longer than `li` needs](checks.md#constant-built-in-more-instructions-than-li-needs) | the sequence `li` expands to |
| [constant for `and`/`or`/`xor` whose complement is cheaper to build](checks.md#andorxor-constant-whose-complement-builds-shorter) | the complement, with `andn`/`orn`/`xnor` (Zbb) |
| [a constant too wide for `c.li` built while another register holds it](checks.md#constant-re-materialization) | `mv` from that register |
| [an operation another register already computed](checks.md#computation-a-live-register-already-holds) | `mv rd, rprev`, or delete |
| [`fsw`/`fsd` + `lw`/`ld` of the slot, or the reverse](checks.md#bit-cast-routed-through-a-frame-slot) | `fmv.x.w`/`fmv.w.x`/`fmv.x.d`/`fmv.d.x` |
| [`addi rd, rs, a` + a load or store at `b(rd)`, rd dead](checks.md#base-add-foldable-into-memory-offset) | the access at `a+b(rs)` |
| [four-byte encoding C spells in two](checks.md#instruction-compressible-to-a-base-c-form) | the `c.` form |
| [four-byte encoding Zcb spells in two](checks.md#instruction-compressible-to-a-zcb-form) | the Zcb `c.` form |
| [extension of a value that already has that form](checks.md#redundant-sign-or-zero-extension) | delete, or `mv` |
| [register write nothing reads](checks.md#dead-register-definition) | delete |
| [`mv rd, rs` whose one reader could read rs](checks.md#copy-its-only-reader-could-do-without) | the reader reads rs, the `mv` deleted |
| [`add` + load at 0](checks.md#address-computed-for-one-indexed-load) | `lx<w>` (Zilx) |
| [`slli` + `add` + load at 0](checks.md#address-scaled-for-one-indexed-load) | `lxs<w>` (Zilx) |
| [`slli 32` + `srli` + `add` + load at 0](checks.md#address-scaled-from-a-zero-extended-index) | `lxsu<w>` (Zilx) |
| [the twelve-instruction SWAR population count](checks.md#a-bit-count-spelled-out-longhand) | `cpop` (Zbb) |
| [`auipc` + `fld`/`flw` of a pooled constant](checks.md#floating-point-constant-fli-would-have-built) | `fli.d`/`fli.s` (Zfa) |
| [`li` chain + `fmv.d.x`/`fmv.w.x`](checks.md#floating-point-constant-built-through-an-integer-register) | `fli.d`/`fli.s` (Zfa) |
| [`vsetvli` that sets the vtype and vl every path left](checks.md#vector-configuration-already-in-force) | delete |
| [`vsetvli` in a loop that sets what the last iteration left](checks.md#vector-configuration-a-loop-sets-on-every-iteration) | the same `vsetvli` once, before the loop |

</details>

Besides the lint scan riscvlint makes six reports and five audits,
each described in [modes.md](modes.md):

| Mode | Reports |
| --- | --- |
| [`-i`, `--isa`](modes.md#isa-census--i---isa) | every instruction attributed to the extensions it needs, and the RVA profile they imply |
| [`-r`, `--registers`](modes.md#register-census--r---registers) | which registers the code names, in what role and encoding width, and what the choice cost in compressed forms |
| [`-u`, `--fusion`](modes.md#macro-op-fusion--u---fusion) | the adjacent pairs each fusing core would issue as one operation, and the pairs one rewrite from fusing |
| [`-c`, `--constants`](modes.md#constant-chains--c---constants) | every constant the code materializes, by value and by the instructions it costs |
| [`-l`, `--literals`](modes.md#literal-pools--l---literals) | the constants the code loads instead: their loads, entries and pools, and what `li` or `fli` would take to build them |
| [`-k`, `--linkage`](modes.md#linkage-census--k---linkage) | what the link left indirect: the calls through the PLT and the loads from the GOT, split by whether the binary defines the symbol itself |
| [`-a imm`](modes.md#immediate-misfit-audit--a-imm) | constants whose consumer has an immediate form the value misses |
| [`-a const`](modes.md#constant-audit--a-const) | constants whose consumer has an immediate form that would have held them |
| [`-a lrsc`](modes.md#lrsc-audit--a-lrsc) | LR/SC retry loops outside the constrained form the spec guarantees will succeed |
| [`-a correctness`](modes.md#correctness-audit--a-correctness) | code suspected wrong: a register read after an indirect call left it undefined, and a return that leaves sp or a saved register wrong |
| [`-a shrinkwrap`](modes.md#shrink-wrap-audit--a-shrinkwrap) | returns reached on a path that saved callee-saved registers and used none: the saves a shrink-wrapping compiler would have moved past the branch |

## Building

riscvlint requires Capstone 6. Capstone 5.0.x, what most systems still
ship, lacks the extension mode flags that let a disassembler see
Zba/Zbb/Zbs and the vector encodings a current distro binary contains.

```sh
git clone https://github.com/capstone-engine/capstone   # branch: next
cd capstone && cmake -B build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF -DCAPSTONE_RISCV_SUPPORT=ON \
    -DBUILD_SHARED_LIBS=OFF -DCMAKE_INSTALL_PREFIX=$PWD/install
ninja -C build && ninja -C build install
```

Build:

```sh
git clone https://github.com/gaul/riscvlint.git riscvlint
cd riscvlint
make CAPSTONE_PREFIX=/path/to/capstone/install
```

The link is static on purpose: with a shared link the system's
Capstone 5 wins at run time and reports subtly wrong output rather than
failing.

`make test` runs the unit tests and `make integration-test` the
snapshot suite under `fixtures/`; on a riscv64 host `make rwfuzz-test`
also runs each finding's rewrite natively against the original.
[Tests](design.md#tests) describes the other suites, the decoder
sweep, the compressibility audit and CI, which runs `rwfuzz` under
qemu-user.

## Usage

riscvlint is intended to be part of compiler test suites which should
`#include "riscvlint.h"` and link `libriscvlint.a` (`make lib`).
Hand the just-emitted machine code to `riscvlint_scan`; its return
value is the number of opportunities found, which a test can assert is
zero:

```c
#include <stdio.h>
#include "riscvlint.h"   // also includes <capstone/capstone.h>

static void print(void *ctx, const riscvlint_finding *f)
{
    (void)ctx;
    printf("%#llx: %s -> %s\n", (unsigned long long)f->address, f->title,
           f->replacement);
}

// code/code_len: the riscv64 bytes to check (e.g. a function the
// compiler just emitted); base_addr is the address they load at.
// Returns the opportunity count (0 == clean), or -1 on an error.
long lint(const uint8_t *code, size_t code_len, uint64_t base_addr)
{
    csh handle;
    if (cs_open(CS_ARCH_RISCV, RISCVLINT_CS_MODE, &handle) != CS_ERR_OK) {
        return -1;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    unsigned exts = 0;
    riscvlint_parse_ext_name("rva23", &exts);   // what the target runs
    riscvlint_state *state = riscvlint_state_create();
    riscvlint_state_set_extensions(state, exts | RISCVLINT_EXT_DECLARED);
    long findings = -1;
    if (riscvlint_state_set_section(state, handle, code, code_len,
                                    base_addr)) {
        findings = (long)riscvlint_scan(state, handle, code, code_len,
                                        base_addr, print, /*ctx=*/NULL,
                                        /*instructions=*/NULL,
                                        /*skipped=*/NULL);
    }
    riscvlint_state_destroy(state);
    cs_close(&handle);
    return findings;
}
```

The callback is optional -- pass `NULL` to only count -- and is called
once per opportunity with its check, the address of its first
instruction and the rewrite. For an unlinked object,
`riscvlint_state_set_relocs` marks the words that carry a relocation,
whose placeholder immediates a range test would misread;
`riscvlint_state_set_image` lets the one check that reads a constant
pool resolve it. `riscvlint.h` documents each.

The `riscvlint` command scans ELF executables, shared libraries,
objects and kernel images:

```sh
./riscvlint /bin/ls
./riscvlint -m rva23 /bin/ls   # what would rebuilding for RVA23 buy?
./riscvlint -a lrsc /bin/ls    # also audit the LR/SC loops
```

Every option has a long name and a one-letter alias, and `riscvlint
--help` prints the table. The letters shared with armlint and x86lint
(`-v`, `-i`, `-c`, `-m`, `-a` and `--json`) mean the same thing in all
three tools, `-r` the same as in x86lint and `-l` and `-k` as in armlint, and so
do their long names;
both of them spell `--function` `-f`, which is why the fusion report is
`-u`. A value follows its option as the next argument or joined with
`=` (`--assume=rva23`), and options are read wherever they stand among
the files.

| Option | Effect |
| --- | --- |
| `-v`, `--verbose` | print each finding with its disassembly |
| `-q`, `--quiet` | the default; kept for the scripts that passed it |
| `-i`, `--isa` | an ISA census in place of the lint scan |
| `-r`, `--registers` | a register census |
| `-u`, `--fusion` | a macro-op fusion report in place of the lint scan |
| `-c`, `--constants` | also report the constants the code builds, by cost |
| `-l`, `--literals` | also report the constants the code loads, and their pools |
| `-k`, `--linkage` | also count the calls through the PLT and the loads from the GOT |
| `--json` | the findings as a JSON document on stdout |
| `-m EXT`, `--assume EXT` | the target has EXT: `zba`, `zbb`, `zbs`, `zcb`, `zfa`, `zilx`, `zibi`, `zacas` or `c`; `rva20`, `rva22` and `rva23` name a profile |
| `--debug-dir DIR` | where separate debug files live, for a binary whose arch attributes are there (default `/usr/lib/debug`; empty for none) |
| `-a AUDIT`, `--enable AUDIT` | also run the `imm`, `const`, `lrsc`, `correctness` or `shrinkwrap` audit |
| `-h`, `--help` | print this table |

Pass `-m NAME` (`--assume`), which may be repeated, to pin the
extensions the checks may assume. It replaces what the object
declares, in both directions: `-m rva23` asks what rebuilding for
RVA23 would buy, and `-m rva20` keeps quiet about code bound for
rv64gc hardware. `zilx`, `zibi` and `zacas` are in no profile and
arrive only by name. Without `-m` the object's arch attribute decides,
and a file that carries none is reported as such rather than silently
assumed permissive. [Selecting the target](design.md#selecting-the-target--m)
explains how the profiles expand.

By default riscvlint prints a summary: the opportunities by type, most
frequent first, then a total and the instruction count:

```console
$ ./riscvlint /bin/ls      # Debian 13's coreutils
Optimization opportunities by type:
      32  instruction compressible to a base C form
      22  transfer to an unconditional jump
      14  redundant sign or zero extension
      10  conditional branch over an unconditional jump
       9  constant loaded for an equality branch c.beqz could make
      ...

113 optimization opportunities in 25442 instructions
```

Pass `-v` to also print each opportunity -- its rewrite and the
instructions it covers -- ahead of the summary:

```console
$ ./riscvlint -v /bin/ls
instruction compressible to a base C form at offset: 0x3bac: -> c.jr (4 -> 2 bytes) (1 instructions)
  jr t3

conditional branch over an unconditional jump at offset: 0x46d6: -> beq s7, a5, 0x56bc (8 -> 4 bytes) (2 instructions)
  bne s7, a5, 0x46de
  j 0x56bc
...
```

Where the object has a symbol table or Go's function table, each
finding also names its containing function, so findings can be
triaged per function.

Pass `--json` to replace the report with one document per input file,
each finding keyed by its absolute address so that it joins against an
execution profile:

```console
$ ./riscvlint --json /bin/ls
{"file": "/bin/ls", "arch": "rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0_zaamo1p0_zalrsc1p0", "extensions": "declared",
  "findings": [
    {"vaddr": 15276, "check": "instruction compressible to a base C form", "detail": "c.jr (4 -> 2 bytes)", "section": ".plt", "text": ["jr t3"], "length": 4, "bytes": "67000e00"},
    {"vaddr": 18134, "check": "conditional branch over an unconditional jump", "detail": "beq s7, a5, 0x56bc (8 -> 4 bytes)", "section": ".text", "text": ["bne s7, a5, 0x46de", "j 0x56bc"], "length": 8, "bytes": "6394fb006f00307e"},
    ...
  ],
  "instructions": 25442, "skipped": 0, "opportunities": 113}
```

[design.md](design.md) describes [the report](design.md#the-report--v---verbose),
[the document](design.md#--json) and
[where function names come from](design.md#attribution).

The exit status follows the grep convention -- 0 for a clean scan, 1
when any opportunity is found, 2 on a tool failure (a bad invocation,
an unknown `-m` name, an unreadable or malformed file) -- so riscvlint
can gate a compiler test suite and CI can tell a dirty scan from a
broken run. A failure on any one file outranks what the others found.
`-a` audit findings set the exit status like any other; the `-i`
census and the `-r` and `-u` reports are informational and never set it.

## Design

riscvlint is a peephole analyzer: it decodes each RISC-V instruction
from its encoding and matches it, or a short window of nearby
instructions, against a table of checks. Soundness comes before recall,
since a wrong rewrite is worse than a missed one, so every check errs
toward false negatives.

* The checks decode raw encodings rather than Capstone's operand model,
  which reports some operands in a form a range test would misread;
  Capstone supplies the register accesses the liveness walk reads.
* A window ends at a side entry: no check reads a value across a branch
  into the middle of a region, and a finding is withdrawn when a branch
  lands inside it.
* A rewrite that deletes a register write is reported only when the
  consumer overwrites it or a bounded walk proves it dead on every
  path; an exhausted
  budget, an indirect jump, a branch out of the section or a call that
  might read it counts as live.
* A rewrite that needs an extension is reported only where the object's
  arch attribute, or `-m`, allows it.
* Findings are opportunities, not guaranteed speedups: each check's
  entry in [checks.md](checks.md) says what its rewrite saves.
* A sweep of every encoding holds riscvlint's instruction lengths, pure
  definitions and memory accesses to Capstone's; the compressibility
  audit holds its compressed forms to LLVM's `CompressPat` records; and
  `make rwfuzz-test` runs every finding's rewrite against the original.

[design.md](design.md) gives the full argument and the test layers.

## Tools

`tools/` holds the research utilities behind the check backlog, built
with `make tools`. [tools.md](tools.md) describes each, and the
[corpus](tools.md#corpus) the figures here and in TODO.md come from.

| Tool | Does |
| --- | --- |
| `candscan` | sizes a candidate check with the check's own preconditions and liveness walk |
| `pairscan` | counts adjacent-instruction pairs by normalized shape |
| `defuse` | profiles block-local def-to-use distances and multi-instruction redundancies |
| `rank.py` | groups `pairscan` output into candidate-check families |
| `tblgen_probe`, `tblgen_audit.py` | the compressibility audit against LLVM's `CompressPat` records |
| `rwfuzz` | runs each finding's rewrite natively against the original (`make rwfuzz-test`) |
| `fusion_bench.py` | times the fusion pairs on a riscv64 host |
| `perf2weights.py`, `weigh_findings.py` | rank the findings by a `perf` profile |
| `fetch_corpus.py` | fetches the corpus |
| `v8dump2elf.py`, `v8_*` | turn V8 code dumps into ELF objects and analyse the findings |
| `smdump2elf.py`, `sm_*` | the same for SpiderMonkey |

## Found with riscvlint

Compiler changes whose commit message credits riscvlint:

* [Firefox (SpiderMonkey)](https://github.com/mozilla-firefox/firefox/search?q=riscvlint&type=commits)
* [LLVM](https://github.com/llvm/llvm-project/search?q=riscvlint&type=commits)
* [V8](https://github.com/v8/v8/search?q=riscvlint&type=commits)

## References

* [RISC-V Instruction Set Manual](https://github.com/riscv/riscv-isa-manual) - per-instruction reference
* [RISC-V Profiles (RVA23)](https://github.com/riscv/riscv-profiles) - the extension set Ubuntu 26.04 targets
* [RISC-V Optimization Guide](https://riscv-optimization-guide.riseproject.dev/) - RISE's vendor-neutral code-generation advice; the return-address-stack hints are not in it but in the ISA manual's section 2.5.1
* [RISC-V ELF psABI](https://github.com/riscv-non-isa/riscv-elf-psabi-doc) - relocations and linker relaxation
* [LLVM RISCVMacroFusion.td](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/RISCV/RISCVMacroFusion.td) and [RISCVProcessors.td](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/RISCV/RISCVProcessors.td) - the fusion pairs and which cores enable them; the X100's came in [#178594](https://github.com/llvm/llvm-project/pull/178594)
* [Capstone disassembly framework](https://www.capstone-engine.org/) - library to parse instructions
* [armlint](https://github.com/gaul/armlint) - AArch64 equivalent, and the source of these tools
* [x86lint](https://github.com/gaul/x86lint) - x86-64 equivalent

## License

Copyright (C) 2026 Andrew Gaul

Licensed under the Apache License, Version 2.0
