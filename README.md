# riscvlint

A RISC-V analogue of [armlint](https://github.com/gaul/armlint): a static
checker for missed peephole opportunities in riscv64 binaries.

Fifty-six checks and three audits (`-a imm`, `-a const`, `-a lrsc`) are
implemented,
and the ledger's candidate list is empty.
[TODO.md](TODO.md) is that ledger:
every candidate that was measured, the population it came back with,
and the ones rejected on that evidence.
What got written was decided by the corpus rather than by intuition,
and what did not get written was rejected the same way.

## Checks

Each row links to the check's entry in [checks.md](checks.md): what
it matches, what makes the rewrite sound, and what it found. What
every check reports over the corpus is in
[TODO.md](TODO.md#findings-by-check), with the candidates measured and
rejected.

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

## Building

Requires Capstone 6. Capstone 5.0.x decodes RISC-V too thinly to be
useful here -- it lacks the extension mode flags that let a disassembler
see Zba/Zbb/Zbs and the vector encodings a current distro binary
contains, and 5.0.6 is what most systems still ship.

```sh
git clone https://github.com/capstone-engine/capstone   # branch: next
cd capstone && cmake -B build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF -DCAPSTONE_RISCV_SUPPORT=ON \
    -DBUILD_SHARED_LIBS=OFF -DCMAKE_INSTALL_PREFIX=$PWD/install
ninja -C build && ninja -C build install
```

Then `make`, or `make CAPSTONE_PREFIX=/path/to/install`. The link is
static on purpose: with a shared link the system's Capstone 5 wins at run
time and reports subtly wrong output rather than failing.

`make test` runs the unit suite, `make integration-test` the snapshot
fixtures under `fixtures/`, `make driver-test` the driver's exit
statuses and verbosity default, `make json-test` the `--json` document,
`make gopclntab-test` the Go function-table parser, and `make tools`
the mining utilities. `scripts/check_table.py` regenerates
TODO.md's per-check table from a corpus scan, and `--check` makes it say
whether the committed one is stale. Every shell suite exits 2 rather than 0 when it
cannot find a clang that targets riscv64 -- and, for the linked
fixtures, an lld that can link it -- so a missing toolchain cannot pass
by testing nothing.

CI (`.github/workflows/ci.yml`) runs those suites on x86-64 and arm64
Ubuntu and in a Fedora container, and the [decoder sweep](design.md#the-exhaustive-decoder-sweep), none of
which needs RISC-V hardware. `tools/rwfuzz` does, and GitHub hosts no
RISC-V runners, so CI cross-builds it and runs `make rwfuzz-test` under
qemu-user:

```sh
make CC=riscv64-linux-gnu-gcc AR=riscv64-linux-gnu-ar \
    CAPSTONE_PREFIX=/path/to/riscv64/install tools/rwfuzz
QEMU_LD_PREFIX=/usr/riscv64-linux-gnu \
    RWFUZZ_EXEC="qemu-riscv64 -cpu max" make rwfuzz-test
```

`scripts/build_capstone.sh` builds the pinned Capstone as the start of
this section does, for the host or, given cmake cross arguments, riscv64.

[Tests](design.md#tests) describes the decoder sweep and the
compressibility audit, which hold riscvlint's decoders to Capstone
and to LLVM.

## Options

Every option has a long name and a one-letter alias, and `riscvlint
--help` prints the table. The letters shared with armlint and x86lint
(`-v`, `-i`, `-c`, `-m`, `-a` and `--json`) mean the same thing in all
three tools, `-r` the same as in x86lint, and so do their long names;
both of them spell `--function` `-f`, which is why the fusion report is
`-u`. A value
follows its option as the next argument or joined with `=`
(`--assume=rva23`), and options are read wherever they stand among the
files.

| option | effect |
| --- | --- |
| `-v`, `--verbose` | print each finding with its disassembly |
| `-q`, `--quiet` | the default; kept for the scripts that passed it |
| `-i`, `--isa` | an ISA census in place of the lint scan |
| `-r`, `--registers` | a register census |
| `-u`, `--fusion` | a macro-op fusion report in place of the lint scan |
| `-c`, `--constants` | also report the constants the code builds, by cost |
| `--json` | the findings as a JSON document on stdout |
| `-m EXT`, `--assume EXT` | the target has EXT: `zba`, `zbb`, `zbs`, `zcb`, `zfa`, `zilx`, `zibi`, `zacas` or `c`; `rva20`, `rva22` and `rva23` name a profile |
| `--debug-dir DIR` | where separate debug files live, for a binary whose arch attributes are there (default `/usr/lib/debug`; empty for none) |
| `-a AUDIT`, `--enable AUDIT` | also run the `imm`, `const` or `lrsc` audit |
| `-h`, `--help` | print this table |

[modes.md](modes.md) names each mode by its letter, which is how the
examples spell it.

## Selecting the target

`-m <name>` (`--assume`) pins the extensions the checks may assume,
and may be repeated. Names are either extensions (`zba`, `zbb`,
`zbs`, `zcb`, `zfa`, `zilx`, `zibi`, `zacas`, `c`) or profiles that
bundle them
(`rva20`, `rva22`, `rva23`). `zilx`, `zibi` and `zacas` are the three no
profile contains, so they only ever arrive by being named -- and the
checks behind them are the five that want the extension positively
present rather than merely un-denied.

`-m` replaces what the object declares, in both directions, because both
are useful and neither is expressible if the flag merely adds to the
declaration:

```sh
riscvlint -m rva23 ./app     # what would rebuilding for RVA23 buy me?
riscvlint -m rva20 ./app     # this is going on rv64gc hardware; stay quiet
```

Every profile from RVA20 up mandates C, so `-m rva20` silences the Zb
families and the Zcb check but leaves the base C one on -- rv64gc
hardware does have the C extension, and an instruction that could be two
bytes on it still could be.

`rva22` and `rva23` do not expand alike. Zcb missed RVA22's
ratification window and is mandatory in RVA23U64, so it is the first
extension gated here that tells the two profiles apart -- and on the
corpus's one baseline build it is by far the largest difference between
them. Zfa is mandatory there too, and is the second.

Without `-m`, the arch string decides, and a file that carries none is
reported as such rather than silently assumed permissive.

## Modes

Besides the lint scan riscvlint makes four reports and three audits,
each described in [modes.md](modes.md):

| option | reports |
| --- | --- |
| [`-i`, `--isa`](modes.md#isa-census--i---isa) | every instruction attributed to the extensions it needs, and the RVA profile they imply |
| [`-r`, `--registers`](modes.md#register-census--r---registers) | which registers the code names, in what role and encoding width, and what the choice cost in compressed forms |
| [`-u`, `--fusion`](modes.md#macro-op-fusion--u---fusion) | the adjacent pairs each fusing core would issue as one operation, and the pairs one rewrite from fusing |
| [`-c`, `--constants`](modes.md#constant-chains--c---constants) | every constant the code materializes, by value and by the instructions it costs |
| [`-a imm`](modes.md#immediate-misfit-audit--a-imm) | constants whose consumer has an immediate form the value misses |
| [`-a const`](modes.md#constant-audit--a-const) | constants whose consumer has an immediate form that would have held them |
| [`-a lrsc`](modes.md#lrsc-audit--a-lrsc) | LR/SC retry loops outside the constrained form the spec guarantees will succeed |

## Output

By default riscvlint prints a summary: the opportunities by type, most
frequent first, then a total and the instruction count. `-v` prints
each opportunity ahead of it, with its rewrite and the instructions it
covers, and names the containing function where the object has a
symbol table or Go's function table. `--json` replaces the report with
one document per input file, each finding keyed by its absolute
address so that it joins against an execution profile.
[design.md](design.md) describes [the report](design.md#the-report--v---verbose),
[the document](design.md#--json) and
[where function names come from](design.md#attribution).

## Exit status

The grep convention, so riscvlint can gate a test suite and CI can tell
a dirty scan from a broken run:

* **0** -- a clean scan, no opportunities found;
* **1** -- at least one opportunity found;
* **2** -- a tool failure: a bad invocation, an unknown `-m` name, an
  unreadable or malformed file, an allocation failure.

A tool failure outranks a dirty scan, so a run over five binaries one of
which could not be read exits 2 whatever the other four reported: what
they found is not the answer to the question that was asked. The `-i`
census is a description of the file rather than a verdict on it and so
never returns 1 -- nothing in it is a finding -- but a file it could not
read is still a 2. The `-r` register census and the `-u` fusion report
are the same.

An `-a` audit's findings count toward the total like any other, so a
run that passes it exits 1 whenever the audit found anything to review;
a suite that gates on a clean run should not pass it.

`make driver-test` covers all three; the snapshot suite cannot, because
it compares stdout and discards the status.

## Design

The checks decode raw encodings rather than Capstone's operand model,
which reports some operands in a form a range test would misread;
Capstone decodes the bytes and supplies the register accesses the
liveness walk reads. Both halves are checked: the decoder sweep holds
riscvlint's instruction lengths, pure definitions and memory accesses
to Capstone over every encoding, the compressibility audit holds its
compressed forms to LLVM's `CompressPat` records, and `tools/rwfuzz`
runs each rewrite against the original. [design.md](design.md) gives
the argument.

## Tools

`tools/` holds the research utilities behind the check backlog, built
with `make tools`. [tools.md](tools.md) describes each, and the
[corpus](tools.md#corpus) the figures here and in TODO.md come from.

| tool | does |
| --- | --- |
| `candscan` | sizes a candidate check with the check's own preconditions and liveness walk |
| `pairscan` | counts adjacent-instruction pairs by normalized shape |
| `defuse` | profiles block-local def-to-use distances and multi-instruction redundancies |
| `rank.py` | groups `pairscan` output into candidate-check families |
| `tblgen_probe`, `tblgen_audit.py` | the compressibility audit against LLVM's `CompressPat` records |
| `rwfuzz` | runs each finding's rewrite natively against the original (`make rwfuzz-test`) |
| `fusion_bench.py` | times the fusion pairs on a riscv64 host |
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
