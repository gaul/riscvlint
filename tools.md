# Tools

The research utilities in `tools/`, and the corpus they and
TODO.md's figures were measured on.

## Mining tools

`tools/` holds the research utilities that feed the check backlog. They
are ports of armlint's, and the port is not mechanical: AArch64
instructions are 4 bytes, RISC-V mixes 2 and 4, so the branch-target
bitsets are halfword-granular and filled by a Capstone pre-pass instead
of hand-decoded branch immediates. RISC-V also has no condition flags, so
the categories built around them have flagless replacements.

* `tools/pairscan` counts adjacent-instruction pairs by normalized shape
  (registers collapsed to ABI classes, immediates to `#0`/`#i`) across
  the executable sections of riscv64 ELF files, surfacing frequent
  patterns worth a new check. `-e SUBSTR` prints example sites for shapes
  matching a substring.

  Two RISC-V-specific additions. Capstone prints `c.mv` as `mv` and
  `c.addi` as `addi`, so a `:c` suffix on the mnemonic marks a 2-byte
  encoding; without it the most RISC-V-specific question there is --
  did this instruction take the compressed form it was entitled to? --
  cannot be asked of the pair data at all. And `-x` keeps small
  immediates verbatim instead of collapsing them, which is the
  difference between an upper bound and a population: the collapsed
  counts overstate the foldable shift-add family by 2.4x and the
  collapsible call family by 26x.

  `-1` counts single instructions by shape rather than pairs. A pair
  table cannot answer "how many instructions of shape X are there" --
  each instruction appears in up to two pairs, and region boundaries
  drop some entirely -- and that census is what sizing missed
  compression needs.

* `tools/defuse` profiles block-local def-to-use distances (how far a
  value's sole consumer sits from its producer) and the
  multi-instruction redundancies no pair statistic can see: dead
  definitions, redundant reloads of the same address, re-materialized
  constants, and -- replacing armlint's `cmp #0` category, which has no
  meaning without flags -- conditions materialized into a GPR by
  `slt`/`xor`/`sub` and then tested with `beqz`/`bnez`, where one
  compare-branch would have done both.

* `tools/candscan` sizes a candidate check by counting the shapes it
  would fire on with the check's own preconditions applied -- decoded
  operands, immediate ranges, encodability -- and running the same
  bounded liveness walk where a fold needs one. `pairscan` and `defuse`
  answer "is there something here?"; this answers "how many findings
  would the check report?", and the two have differed by an order of
  magnitude every time both were measured.

  Two splits it reports that a fold count alone would misstate. Sites
  with a conditional branch between the def and its use are counted
  apart (`xbr`), because the intermediate may escape on the taken path
  and no walk starting after the use can see it. And every probe whose
  verdict depends on a call or a return is run twice, once with the
  LP64D convention asserted, so a candidate can be told from one whose
  population only exists because the ABI-agnostic walk said UNKNOWN --
  move coalescing turned out to be the latter, 73,017 shapes of which
  69,611 come back *live* once the ABI is named.

  Probes that measured zero stay in the tool. A candidate rejected on
  evidence is worth as much as one accepted, and leaving the probe there
  is what stops the shape being re-derived from intuition later.

* `tools/tblgen_probe` and `tools/tblgen_audit.py` are the
  compressibility audit, documented in
  [design.md](design.md#the-compressibility-audit): the probe enumerates every
  compressed form riscvlint's decoders will name, and the script diffs
  that against LLVM's `CompressPat` records. They and `tools/rwfuzz`
  are the tools here that check riscvlint against an oracle rather than
  measure a corpus, and the ones whose failure is a defect rather than a
  number.

* `tools/rwfuzz` checks a check's advice by running it. It generates
  random riscv64 programs with the shapes a group of checks looks for
  planted in them, applies each rewrite riscvlint suggests to a copy,
  and runs original and rewrite natively from the same random registers
  and memory: any difference in the registers, the frame, the stack or
  the scratch buffer is a soundness bug. What it applies is the
  replacement text, through an assembler of its own, so a rendering that
  names the wrong register fails as surely as a proof that misses a
  write. A control arm applies the same kind of rewrite where riscvlint
  refused to, so a harness that stopped seeing differences would show
  it. Modes cover the redundant extension, dead definition, value reuse,
  memory window, constant, stack adjustment, floating-point, pair fold,
  control-flow and copy checks (`tools/rwfuzz -n 100000 ext`), the
  Zilx, Zibi and Zacas checks through base-ISA expansions of what they
  suggest, which the K3 cannot run; `all` plants every family's shapes
  in one program and tests every mode's findings, so that a check meets
  what the others plant, and `self` checks rwfuzz's own encoders; a new
  rewrite gets a mode, or a shape in one. It is armlint's `tools/rwfuzz` with a program made of
  slots rather than words, laid out again after each rewrite, since a
  RISC-V rewrite changes sizes as often as not. Needs a riscv64 host
  with Zba, Zbb and Zbs, or qemu-user, since the programs run natively,
  and links `libriscvlint.a`. `make rwfuzz-test` runs every mode.

* `tools/rank.py` groups `pairscan` output into candidate-check families
  and prints each family's population, because raw frequency ranking
  puts the by-design majority (prologue stores, argument moves) on top
  and buries what a check could act on. Families that depend on an
  immediate are only honest against `pairscan -x` output; run against a
  plain file, `rank.py` says so rather than reporting the upper bound as
  a number.

* `tools/v8dump2elf.py` turns a V8 code dump (`d8 --print-opt-code
  --print-maglev-code --print-code --print-regexp-code` on a build with
  `v8_enable_disassembler=true`) into ELF objects the checker can scan:
  one executable section per contiguous run of instructions, a symbol
  per section naming the tier and the function (`TF_foo`, `ML_foo`,
  `BL_foo`, `RE_<pattern>`, ...; a recompile gets `.2`, `.3`), and two
  sidecars, `--map` (section, size, JIT address) and `--relocs` (every
  object's RelocInfo entries by offset). V8 prints every instruction as
  an 8-digit word, a compressed one zero-extended, so the bytes are
  sliced by the encoding's own length bits and cross-checked against
  the next line's address. Constant pools and jump tables split the
  section rather than staying in it, since the checker has no mode that
  steps over them. Sections get unique synthetic addresses rather than
  their JIT addresses, because V8 frees code and reuses addresses: over
  a JetStream run a third of the objects share an address with an
  earlier one, and nothing keyed by address could tell them apart.
  `--arch` declares the host's ISA string (in the assembler's spelling,
  `rv64i2p1_..._c2p0_zba1p0...`) so the extension gate reads `declared`
  rather than `unrestricted`. The output is split into ELFs of 2,000
  sections by default, which is the unit the runs divide into. The
  split was first needed because the checker attributed each finding
  by a linear scan of the symbol table; it now searches a sorted index,
  and the ELF limit of 65,535 sections is the only hard one.

  `tools/v8_analyze_findings.py` then joins `riscvlint --json` output
  for those ELFs with the two sidecars, attributing by symbol and offset
  rather than address: findings by check and tier, the share that
  repeat an earlier copy of the same function (a JIT recompiles after
  every deopt; copies are matched on name, code size, offset and
  bytes), the share containing a relocated instruction (toolchain-forced
  rather than a missed fold; deopt entries, which only annotate call
  return addresses, do not count), and samples per check.
  `tools/v8_jetstream_dump.sh` runs JetStream 3 under `d8` with the
  printers on, and `tools/v8_analyze.sh` runs the whole chain over a
  dump. The run script leaves out the Wasm workloads: `--print-code`
  also prints every Wasm function from the background compile threads,
  which interleaves with and corrupts the JS listing, and `bomb-workers`,
  whose Worker isolates do the same to stdout.
  `tools/v8_corpus_mine.py` is the dump's `pairscan`: objdump over the
  converted parts, a set of shape detectors and an abstracted-trigram
  census per tier, in parallel across the parts. Its output is the
  JetStream section of TODO.md.

* The `tools/sm_*` scripts do the same for SpiderMonkey, which has no
  code printer to read, so the shell writes the bytes out itself.
  `tools/sm_code_dump.patch` adds a `JS_CODE_DUMP` hook to a Firefox
  checkout: every JitCode the linker makes (Baseline, Ion, RegExp, and
  the trampolines and stubs of kind Other) and every Wasm code segment
  is appended raw to `<prefix>.<pid>.bin`. `tools/sm_jetstream_dump.sh`
  runs each JetStream 3 test in its own shell, natively on riscv64 or
  under `--enable-simulator=riscv64` elsewhere; natively on a SpacemiT K3
  the whole suite takes six minutes at four jobs. `tools/smdump2elf.py`
  makes one section per blob, named `ION_`, `BL_`, `RE_`, `TR_` or `WA_`
  plus the test and an index, since raw bytes carry no function name.
  The section never has to be split as V8's are: the riscv64 backend emits no
  compressed instructions and no constant pools, and its veneer pools
  are code. `--dedupe-startup` keeps one copy of the trampolines and
  Wasm builtin thunks that every process links first. `tools/sm_analyze.sh`
  runs the chain over a run directory: riscvlint per part,
  `tools/sm_analyze_findings.py` for the checks by tier,
  `tools/sm_census.py` for the words taken by the fixed-shape sequences
  the assembler emits whatever the operand (the six-instruction
  patchable `li_ptr`, the eight-instruction `li_constant`, the
  breakpoint code word, and `auipc` + `jr` veneers, with which veneer
  slots any branch still targets), and `tools/sm_constants.py` for what
  each patchable load holds and what reads it. `tools/sm_context.py`
  disassembles around sample findings and `tools/sm_li_context.py`
  around sample patchable loads of one tier and use.
  `tools/sm_corpus_mine.py` sized the five checks of entries 48 to 52
  in TODO.md, before they were written, over the parts with one probe
  each, the way
  `tools/v8_corpus_mine.py` mines V8's. It reads each blob's name with
  readelf, since llvm-objdump labels every blob of a part `<.text>`.

## Ranking findings by a profile

A count of findings says how often a compiler emits a shape, not how
often the shape runs. Two tools weigh the findings by a `perf` profile
instead, so that the checks worth a compiler patch come first. They are
armlint's, for a binary on disk rather than a JIT's code.

`tools/perf2weights.py` reads `perf script -F ip,dsoff` (perf 6.5 and
later), which gives each sample's offset in the file it landed in
whatever the load bias, and writes the samples per address of one ELF
file, turning the offsets into the vaddrs riscvlint's `--json` uses
through the program headers. `tools/weigh_findings.py` then sums, per
check, the samples on the instructions its findings name:

```console
$ perf record -e cpu-clock:u -- python3 -c 'import json; [json.loads(json.dumps({"a":[i]*50,"b":str(i)})) for i in range(100000)]'
$ perf script -F ip,dsoff > samples.txt
$ tools/perf2weights.py /usr/bin/python3.13 samples.txt > python.weights
86185 samples, 80598 (93.5%) in python3.13
$ ./riscvlint --json /usr/bin/python3.13 > findings.json
$ tools/weigh_findings.py findings.json python.weights
565 samples on 4393 findings, 0.66% of 86185 (a sample under two findings counts twice)

Optimization opportunities by samples:
  samples  share  sampled   sites  check
      213  0.25%        6     311  redundant sign or zero extension
      112  0.13%        5     104  load of a value the register still holds
       75  0.09%        3     591  constant re-materialization
       56  0.06%        5    1537  instruction compressible to a base C form
...
```

That is Debian 13's Python on cfarm95, in December 2026. Its cores
take no overflow interrupt from `cycles`, which records nothing there,
so the profile is the timer's `cpu-clock`. By count the list is led by
the compressible instructions, with 1,537 findings; they are fourth
here. Two `sext.w` in the interpreter hold 198 of the first line's
213 samples. `--check TEXT` lists a check's hottest sites with their
rewrites, which is where a patch starts:

```console
$ tools/weigh_findings.py findings.json python.weights --check 'sign or zero' --top 2
...
redundant sign or zero extension: 213 samples at 6 of 311 sites
      122  <0x281666>: delete; a5 is already sext.w (2 bytes)
             sext.w a5, a5
       76  <0xa80ec>: mv a4, a5; a5 is already sext.w (4 -> 2 bytes)
             sext.w a4, a5
```

A finding's weight is the samples on every instruction it names, so the
column is an upper bound on what a rewrite touches, not the time it
saves: a sample lands on the instruction waiting to retire, often the
one after a slow load or a taken branch. A sample counts toward the ELF
when its file has the ELF's name, or `--dso`'s when the profiled copy
had another. `make tools-test` runs both tools' self-tests.

## Corpus

The figures in TODO.md come from 108,165,211 instructions of riscv64
code -- three toolchains, so a finding can be attributed to one rather
than assumed universal:

| language | binaries | source packages |
|---|---|---|
| C++ | 13 | `libllvm22` (twice), `libllvm20`, `libqt6core6t64`, `firefox-esr` |
| Rust | 6 | `ripgrep`, `fd-find`, `bat`, `hyperfine`, `rust-coreutils` |
| Go | 12 | `golang-1.26-go`, `gh`, `restic` |

Which distro a package comes from is the most important thing about it,
and it is surveyed rather than assumed. Over the 100 most-installed
packages of each (popcon order), unpacked and read:

| | riscv64 ELFs | distinct `Tag_RISCV_arch` | Zba/Zbb/Zbs/Zcb/Zfa/V |
|---|---:|---:|---|
| Ubuntu 26.10 (stonking) | 407 | 1 | all of them, in all 407 |
| Debian sid | 494 | 3 | **none, in any** |

So **Ubuntu riscv64 is uniformly RVA23 and Debian riscv64 is uniformly
rv64gc baseline**, with no per-package variation on either side worth
hunting for. Read every extension-gated figure in TODO.md with that in
mind: a Zba result from an Ubuntu object is a compiler miss on a target
that has the instructions, and the same check against a Debian object
is a question about what rebuilding would buy.

### The libllvm22 pair

`libllvm22` is in the corpus twice, from both distros, at the same
upstream release (22.1.8) and the same Debian packaging lineage:

| | instructions | RVA22 | RVA23 |
|---|---:|---|---|
| `debian-libllvm22` | 17,409,506 | none | none |
| `ubuntu-libllvm22` | 17,616,540 | Zba 297,616, Zbb 56,930, Zbs 53,217 | V 380,719, Zcb 166,673, Zicond 118,139, Zfa 381 |

It was added to be the control every "what would rebuilding for RVA23
buy me" figure lacks -- those are all predictions about an object
nobody rebuilt. **It is not a clean control, and the reason is worth
more than the pair was.** The two builds differ in compiler as well as
in `-march`: Ubuntu's has 140,895 `addi sp,s0,-K` frame-pointer
teardowns and Debian's has 1, which is the idiom TODO.md already
attributes to clang against GCC. Both binaries are stripped of
`.comment`, so that inference is from codegen rather than from a
producer string, but a 140,000-to-1 ratio in one idiom is not a
`-march` effect.

So read the pair as two baseline-versus-RVA23 builds of the same
source, not as one variable changed. What it establishes anyway:

* riscvlint predicts 174,980 Zcb-compressible instructions in the
  baseline build under `-m rva23`; the RVA23 build of the same release
  contains 166,673 actual Zcb instructions. Within 5%, across two
  compilers -- suggestive, and confounded, and the first time any such
  prediction has been held against a real rebuild at all;
* the Zba checks predict 39,460 (21,627 shift-add plus 17,833
  `zext.w`) against 297,616 Zba instructions realized, which is the
  honest shape of a *subset* predictor: riscvlint checks two Zba idioms
  and the compiler uses `add.uw`, `slli.uw` and the `sh*add.uw` family
  besides;
* and it overturned a rejection this project had already recorded, by
  exposing a 147-fold undercount in the `-c` census rather than by
  disagreeing with libxul. TODO.md's popcount entry has it.

`libxul.so` remains the other baseline C++ member, and at 35,581,433
instructions it is still the largest single object from one source. It
was never the problem, though -- the lesson the pair taught is about the
tool, not the corpus. A check about counting bits measured 27 sites
against libxul and looked dead; the real figure is 3,972, and the `-c`
census had undercounted it 147-fold because LLVM's scheduler splits the
`lui` from its `addi`. A second object is what made that visible.

`corpus/` is not checked in. Fetch it with
`tools/fetch_corpus.py`. The archives keep only current versions, and
three packages have moved on since the figures above were taken: it
now fetches rust-coreutils 0.12.0, firefox-esr 153.8.0esr and Debian's
libllvm22 22.1.8-4+b1, 108,171,106 instructions in all (libxul
35,560,763, `debian-libllvm22` 17,411,179). A figure recorded at the
old versions stands as measured; a new one says which corpus it is
over. Then:

```sh
make
./tools/pairscan -x corpus/*/* > results/pairsx-all.txt
./tools/defuse       corpus/*/* > results/defuse-all.txt
python3 tools/rank.py results/pairsx-all.txt
```
