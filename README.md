# riscvlint

A RISC-V analogue of [armlint](https://github.com/gaul/armlint): a static
checker for missed peephole opportunities in riscv64 binaries.

Fifty-five checks and two audits (`-a imm`, `-a const`) are implemented,
and the ledger's candidate list is empty.
[TODO.md](TODO.md) is that ledger:
every candidate that was measured, the population it came back with,
and the ones rejected on that evidence.
What got written was decided by the corpus rather than by intuition,
and what did not get written was rejected the same way.

## Checks

Fifty-five of them, and the table lists the forty-six that report
something over the corpus. Twelve of those -- the jump pair, the
constant chain, the no-op, the push run, the zero store, the zero
branch, the andi pair, the max clamp, the immediate operand, the mask,
the jump threading and the floating-point constant built through an
integer register -- were written for the JetStream corpus of TODO.md
and measured there first, and the release run, the cancelling pair, the
needless copy, the scratch-register call and the shared tail were sized
over the SpiderMonkey corpus there, the complement check came out of a
SpiderMonkey patch, the t0 call out of a probe for what only RISC-V
has, and the move spelling and the fixed branch out of the ISA manual's
and RISE's optimization guide's advice; their rows here are what they
report over this corpus, and their entries in the ledger say what that
is. Nine report nothing
over this corpus -- the bit count because no baseline object declares
Zbb; the three indexed loads, the equality branch and the
compare-exchange loop because those five require their extension to be
positively present rather than merely un-denied, and no object declares
Zilx, Zibi or Zacas; the unsigned divide by a power of two because
all three toolchains already do that fold themselves; and the release
run and the scratch-register call because each of them frees a frame
with one adjustment and calls through the link register. Those
entries in [checks.md](checks.md) say why. Every figure is what the check itself reports over the
[corpus](tools.md#corpus) -- 108,165,211 instructions of three toolchains across
31 objects -- rather than what a mining tool estimated for it. The two
have differed by an order of magnitude every time both were measured.

The table is generated, not maintained: `scripts/check_table.py` scans
the corpus and prints it, which is how adding two objects stopped
silently leaving every figure describing the other 29. Each object is
read under its **own** declared extensions, no `-m`, so a Zcb figure is
what riscvlint would tell that object's owner rather than what
rebuilding it would buy. `bytes` comes from each finding's own stated
saving and `sized` says how many findings stated one -- `assumed` marks
the row where no finding does and the arithmetic is uniform instead.

| check | C++ | Rust | Go | sites | bytes | sized |
|---|---:|---:|---:|---:|---:|---:|
| [instruction compressible to a base C form](checks.md#instruction-compressible-to-a-base-c-form) | 33,792 | 1,235 | 2,961,593 | 2,996,620 | 5,993,240 | all |
| [call pair foldable to jal](checks.md#call-pair-foldable-to-jal) | 120,580 | 171,665 | 56 | 292,301 | 1,169,204 | assumed |
| [redundant stack-pointer restore](checks.md#redundant-stack-pointer-restore) | 204,543 | 11,683 | 0 | 216,226 | 864,904 | all |
| [computation a live register already holds](checks.md#computation-a-live-register-already-holds) | 42,573 | 3,450 | 4,915 | 50,938 | 106,004 | all |
| [call through t0 that pops the return-address stack](checks.md#call-through-t0-that-pops-the-return-address-stack) | 1 | 0 | 48,207 | 48,208 | 0 | all |
| [instruction compressible to a Zcb form](checks.md#instruction-compressible-to-a-zcb-form) | 706 | 181 | 29,762 | 30,649 | 61,298 | all |
| [dead register definition](checks.md#dead-register-definition) | 14,151 | 265 | 7,876 | 22,292 | 60,126 | all |
| [load of a value the register still holds](checks.md#load-of-a-value-the-register-still-holds) | 13,957 | 519 | 5,592 | 20,068 | 50,496 | all |
| [constant re-materialization](checks.md#constant-re-materialization) | 16,410 | 571 | 1,457 | 18,438 | 36,876 | all |
| [slli + srli foldable to zext.w](checks.md#slli--srli-foldable-to-zextw) | 2 | 52 | 18,071 | 18,125 | 50,178 | all |
| [slli + add foldable to shNadd](checks.md#slli--add-foldable-to-shnadd) | 73 | 165 | 13,180 | 13,418 | 23,842 | all |
| [redundant sign or zero extension](checks.md#redundant-sign-or-zero-extension) | 8,283 | 333 | 1,593 | 10,209 | 25,074 | all |
| [copy its only reader could do without](checks.md#copy-its-only-reader-could-do-without) | 4,307 | 1,027 | 4,399 | 9,733 | 22,428 | all |
| [conditional branch over an unconditional jump](checks.md#conditional-branch-over-an-unconditional-jump) | 9,031 | 340 | 331 | 9,702 | 28,072 | all |
| [load of a just-stored value](checks.md#load-of-a-just-stored-value) | 5,244 | 267 | 4,041 | 9,552 | 8,200 | all |
| [slli + srli foldable to zext.h](checks.md#slli--srli-foldable-to-zexth) | 0 | 0 | 9,522 | 9,522 | 29,634 | all |
| [transfer to an unconditional jump](checks.md#transfer-to-an-unconditional-jump) | 7,221 | 301 | 1,824 | 9,346 | 0 | all |
| [base add foldable into memory offset](checks.md#base-add-foldable-into-memory-offset) | 5,768 | 429 | 2,993 | 9,190 | 26,216 | all |
| [constant built in more instructions than li needs](checks.md#constant-built-in-more-instructions-than-li-needs) | 3,553 | 257 | 4,964 | 8,774 | 13,944 | all |
| [redundant reload](checks.md#redundant-reload) | 3,631 | 231 | 4,408 | 8,270 | 10,878 | all |
| [run of zero stores one wider store would do](checks.md#run-of-zero-stores-one-wider-store-would-do) | 5,942 | 143 | 1,292 | 7,377 | 37,928 | all |
| [store of a value the slot already holds](checks.md#store-of-a-value-the-slot-already-holds) | 1,552 | 225 | 5,341 | 7,118 | 21,128 | all |
| [comparison a branch could have made](checks.md#comparison-a-branch-could-have-made) | 6,880 | 42 | 0 | 6,922 | 17,422 | all |
| [transfer to the instruction that follows it](checks.md#transfer-to-the-instruction-that-follows-it) | 4,299 | 831 | 20 | 5,150 | 10,354 | all |
| [dead store to a frame slot](checks.md#dead-store-to-a-frame-slot) | 395 | 1 | 4,172 | 4,568 | 17,160 | all |
| [branch over a move foldable to max or min](checks.md#branch-over-a-move-foldable-to-max-or-min) | 0 | 5 | 3,459 | 3,464 | 9,964 | all |
| [slli + srai foldable to sext.b or sext.h](checks.md#slli--srai-foldable-to-sextb-or-sexth) | 0 | 0 | 2,562 | 2,562 | 6,450 | all |
| [not + and/or/xor foldable to andn/orn/xnor](checks.md#not--andorxor-foldable-to-andnornxnor) | 2 | 1 | 2,518 | 2,521 | 9,152 | all |
| [constant loaded for an immediate operand](checks.md#constant-loaded-for-an-immediate-operand) | 2,267 | 209 | 0 | 2,476 | 7,784 | all |
| [jump pair foldable to j](checks.md#jump-pair-foldable-to-j) | 46 | 1,973 | 12 | 2,031 | 8,124 | all |
| [tail every jump to one label repeats](checks.md#tail-every-jump-to-one-label-repeats) | 1,035 | 119 | 430 | 1,584 | 35,132 | all |
| [instruction with no architectural effect](checks.md#instruction-with-no-architectural-effect) | 1,223 | 63 | 282 | 1,568 | 4,394 | all |
| [conditional branch whose operands fix its outcome](checks.md#conditional-branch-whose-operands-fix-its-outcome) | 1,460 | 19 | 23 | 1,502 | 4,028 | all |
| [mask loaded for a zero extension](checks.md#mask-loaded-for-a-zero-extension) | 589 | 0 | 808 | 1,397 | 4,280 | all |
| [bit-cast routed through a frame slot](checks.md#bit-cast-routed-through-a-frame-slot) | 1,149 | 0 | 10 | 1,159 | 0 | all |
| [zero loaded for a store](checks.md#zero-loaded-for-a-store) | 8 | 0 | 944 | 952 | 2,192 | all |
| [move or zeroing spelled other than mv or li](checks.md#move-or-zeroing-spelled-other-than-mv-or-li) | 799 | 23 | 12 | 834 | 1,652 | all |
| [li + mul foldable to shNadd](checks.md#li--mul-foldable-to-shnadd) | 0 | 0 | 416 | 416 | 1,046 | all |
| [constant loaded for a branch against zero](checks.md#constant-loaded-for-a-branch-against-zero) | 79 | 0 | 202 | 281 | 1,050 | all |
| [floating-point constant built through an integer register](checks.md#floating-point-constant-built-through-an-integer-register) | 0 | 0 | 205 | 205 | 1,672 | all |
| [and/or/xor constant whose complement builds shorter](checks.md#andorxor-constant-whose-complement-builds-shorter) | 74 | 7 | 58 | 139 | 132 | all |
| [floating-point constant fli would have built](checks.md#floating-point-constant-fli-would-have-built) | 0 | 0 | 120 | 120 | 480 | all |
| [release followed by a reservation](checks.md#release-followed-by-a-reservation) | 12 | 0 | 0 | 12 | 42 | all |
| [pushes one stack adjustment would do](checks.md#pushes-one-stack-adjustment-would-do) | 0 | 0 | 12 | 12 | 28 | all |
| [zero loaded for an equality branch](checks.md#zero-loaded-for-an-equality-branch) | 9 | 0 | 0 | 9 | 24 | all |
| [slli + srli foldable to andi](checks.md#slli--srli-foldable-to-andi) | 0 | 1 | 0 | 1 | 4 | all |
| **total** | **521,646** | **196,633** | **3,147,682** | **3,865,961** | **8,782,236** | |

Do not read the total row as a result. One row is 78% of it, and that
row is Go's assembler declining to select RVC at all, which is a
different kind of finding from the forty-five around it. The second row
is 8% and belongs to the linker. The `assumed` in the call-pair row is
the one byte figure that is arithmetic rather than measurement: that
check prints no size, and every site is eight bytes in and four out
except a handful of `jalr ra,0(ra)` that were already two.

Each row links to the check's entry in [checks.md](checks.md),
which says what it matches, what makes the rewrite sound and where
its findings come from.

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
the mining utilities. `scripts/check_table.py` regenerates the
per-check table above from a corpus scan, and `--check` makes it say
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
| `-a AUDIT`, `--enable AUDIT` | also run the `imm` or `const` audit |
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

Besides the lint scan riscvlint makes four reports and two audits,
each described in [modes.md](modes.md):

| option | reports |
| --- | --- |
| [`-i`, `--isa`](modes.md#isa-census--i---isa) | every instruction attributed to the extensions it needs, and the RVA profile they imply |
| [`-r`, `--registers`](modes.md#register-census--r---registers) | which registers the code names, in what role and encoding width, and what the choice cost in compressed forms |
| [`-u`, `--fusion`](modes.md#macro-op-fusion--u---fusion) | the adjacent pairs each fusing core would issue as one operation, and the pairs one rewrite from fusing |
| [`-c`, `--constants`](modes.md#constant-chains--c---constants) | every constant the code materializes, by value and by the instructions it costs |
| [`-a imm`](modes.md#immediate-misfit-audit--a-imm) | constants whose consumer has an immediate form the value misses |
| [`-a const`](modes.md#constant-audit--a-const) | constants whose consumer has an immediate form that would have held them |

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

## References

* [RISC-V Instruction Set Manual](https://github.com/riscv/riscv-isa-manual) - per-instruction reference
* [RISC-V Profiles (RVA23)](https://github.com/riscv/riscv-profiles) - the extension set Ubuntu 26.04 targets
* [RISC-V Optimization Guide](https://riscv-optimization-guide.riseproject.dev/) - RISE's vendor-neutral code-generation advice; the return-address-stack hints are not in it but in the ISA manual's section 2.5.1
* [RISC-V ELF psABI](https://github.com/riscv-non-isa/riscv-elf-psabi-doc) - relocations and linker relaxation
* [LLVM RISCVMacroFusion.td](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/RISCV/RISCVMacroFusion.td) and [RISCVProcessors.td](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/RISCV/RISCVProcessors.td) - the fusion pairs and which cores enable them; the X100's came in [#178594](https://github.com/llvm/llvm-project/pull/178594)
* [Capstone disassembly framework](https://www.capstone-engine.org/) - library to parse instructions
* [armlint](https://github.com/gaul/armlint) - AArch64 equivalent, and the source of these tools
* [x86lint](https://github.com/gaul/x86lint) - x86-64 equivalent
