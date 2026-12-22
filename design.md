# riscvlint design

How the checks decode, what the report and the `--json` document
carry, where function names come from, how `-m` selects the target,
and the tests, including the two that hold the decoders to Capstone
and LLVM.

## Decoding

The checks in `riscvlint.c` decode raw encodings rather than reading
Capstone's operand model, and the reason is not stylistic. Capstone
reports `auipc`'s operand as the raw imm20 field rather than the
sign-extended addend, so a range test written against it silently drops
every backward call -- which is how the call family was first sized at
30,175 instead of 89,860. The mining tools do lean on that model, and
correct it where they must: `jal <imm>` and `jalr <rs>` are the aliases of
`jal ra, <imm>` and `jalr ra, 0(<rs>)` and report no write, and `ret`
reports no read of `ra`. Left alone, a reloaded `ra` looks like a dead
definition. This mirrors armlint's correction for the AArch64 compare
aliases, and the lesson is the same: the mining tools lean on Capstone's
model, and the checker itself should decode raw encodings.

## The report (`-v`, `--verbose`)

By default riscvlint prints only the summary: the opportunities grouped
by type and sorted by prevalence, then a total and the instruction
count. A large binary has hundreds of thousands of them -- libxul alone
has 567,706 -- so the per-opportunity detail is suppressed unless asked
for:

```console
$ ./riscvlint corpus/rust/ripgrep--rg
Optimization opportunities by type:
   31420  call pair foldable to jal
    5200  redundant stack-pointer restore
     604  computation a live register already holds
     259  transfer to the instruction that follows it
     179  instruction compressible to a base C form
     ...
       1  dead store to a frame slot

38295 optimization opportunities in 819303 instructions
```

Pass `-v` to print each opportunity ahead of that summary -- its
one-line rewrite plus the instructions it covers, disassembled fresh
from the file so the report shows exactly what is in it:

```console
$ ./riscvlint -v corpus/rust/ripgrep--rg
instruction compressible to a base C form at offset: 0x6da7c: -> c.jr (4 -> 2 bytes) (1 instructions)
  jr t3

call pair foldable to jal at offset: 0x6e382: -> jal ra, 0xf2e72 (2 instructions)
  auipc ra, 0x85
  jalr -0x510(ra)
...
```

The `<...>` names the containing function, from the ELF symbol table
where there is one and from Go's own function table otherwise -- see
[Attribution](#attribution). A Debian C++ or Rust binary has neither and
prints the unannotated form.

This is armlint's and x86lint's polarity, and riscvlint had the
opposite one until it was flipped: every finding printed unless `-q`
said otherwise, which made a bare invocation on a real binary unusable
and the flag a thing you had to know. `-q` (`--quiet`) still asks for
what is now the default and is still accepted, silently, so the
corpus-scale invocations that passed it keep working -- and those are
the last place to add a line of noise. `-v` is also what adds the sample addresses to
the `-i` census, which is that report's own per-finding detail.

Every fixture under `fixtures/` passes `-v`, since what they snapshot is
the per-finding text; `make driver-test` is what covers the default.

## `--json`

`riscvlint --json` replaces the human report with the findings as a
document, one per input file, keyed by absolute address:

```console
$ ./riscvlint --json corpus/rust/ripgrep--rg
{"file": "corpus/rust/ripgrep--rg", "arch": "rv64i2p1_m2p0_a2p1_...", "extensions": "declared",
  "findings": [
    {"vaddr": 451458, "check": "call pair foldable to jal", "detail": "jal ra, 0xf2e72", "section": ".text", "text": ["auipc ra, 0x85", "jalr -0x510(ra)"], "length": 8, "bytes": "97500800e78000af"},
    ...
  ],
  "instructions": 819303, "skipped": 0, "opportunities": 38295}
```

`vaddr` is the finding's **absolute** address, and a number rather than
a hex string so that it composes with arithmetic. That is the point of
the mode: findings become joinable against anything else keyed by
address, and the join worth making is an execution profile. How often a
compiler emits a suboptimal encoding is a poor proxy for what it costs
-- one inside a hot loop outweighs thousands in cold initialization
code, and only a profile tells the two apart.
[tools.md](tools.md#ranking-findings-by-a-profile) makes that join with
`perf`.

It is [x86lint's](https://github.com/gaul/x86lint) and armlint's shape,
with the differences RISC-V forces. A finding spans a window of whole
instructions, so `text` is an array of its disassembled lines rather
than one string, and `length` is a sum of 2- and 4-byte encodings
rather than a multiple of four. `bytes` is the window's encoding, and is
*omitted* rather than truncated for a finding longer than 256 bytes --
a run of zero stores has no fixed bound, and a consumer must never read
a short encoding as the whole finding; `length` stays exact either way.
`function` and `function_offset` appear when the object kept a symbol
table to attribute against, which a Debian binary has not.

Two fields armlint has no counterpart for. `arch` is the object's
`Tag_RISCV_arch` string, or `null` where it declares none, and
`extensions` is how the gate was decided -- `declared`, `forced` (`-m`
was given), `kernel` (a kernel module's baseline) or `unrestricted` (no
attributes and no `-m`). When the string came from a separate debug
file, `debug_file` names it. These carry what the human report's
`note:` lines say, and a gated finding means nothing without them: a
Zcb finding against an object that declares no Zcb is the answer to
"what would rebuilding buy me", not a defect.

A constant audit's finding (`-a imm`, `-a const`) carries four more:
`audit` (`imm` or `const`),
`class` (the consumer class as the by-value tables name it), `width`
(the table's letter) and `value`, the constant as the consumer read it,
a number like `vaddr`. The by-value tables can be rebuilt from them, or
joined against a profile, which is what a constant's cost needs.

Findings are written as they are found rather than collected first, so
libxul's 567,706 stream instead of accumulating in memory; the totals
close the document because the scan only knows them then. Section and
symbol names are copied from the file verbatim, so a binary whose
string tables are not UTF-8 yields strings that are not either. Several
files give several documents in argument order, each reporting its own
file's share, which is a stream of JSON values rather than one -- `jq`
reads it unadorned, `json.JSONDecoder().raw_decode` in a loop in
Python. A file the driver rejects leaves stdout empty rather than half a
document, and the exit status is unchanged by the mode.

`-i`, `-r`, `-u` and `-v` are separate reports whose output would interleave
with the document, so those combinations are refused rather than chosen
for the caller. `-q` asks for what `--json` already does and is accepted, so
a script that passed it still gets a document.

The library side is what the mode is built on:

```c
typedef void (*riscvlint_finding_fn)(void *ctx, const riscvlint_finding *f);

size_t riscvlint_scan(riscvlint_state *state, csh handle,
                      const uint8_t *code, size_t len, uint64_t vaddr,
                      riscvlint_finding_fn on_finding, void *ctx,
                      uint64_t *instructions, uint64_t *skipped);
```

`riscvlint_scan` runs every check over a prepared state, in the order
the checks need -- each judges its instruction against the window as it
stood *before* it -- and calls back once per finding. Where a by-type
tally answers "how many of each kind", the callback answers "which
instructions, at what address". A compiler test suite can assert the
return value is zero over a function it just emitted; `*skipped`
reports the bytes stepped over without linting, so an incomplete sweep
is not mistaken for a clean one.

## Attribution

A finding is worth more with a function name on it than without, and
which name is available depends entirely on what the toolchain left
behind. It buys two things: the `<name+0x..>` on each `-v` line, and
the by-function block in the summary, which is what turns a
whole-binary count into "and here is where to start":

```console
$ ./riscvlint corpus/go/golang-1.26-go--gofmt
Optimization opportunities by type:
   ...
Optimization opportunities by function:
     229  go/ast.Walk
     164  go/parser.(*resolver).Visit
     114  time.parse
      98  fmt.(*pp).printValue
      94  internal/fmtsort.compare
      94  runtime.selectgo
     ...
   22205  in 3124 more functions
```

The ten holding the most, the tail summed into a residue line, and --
where there are any -- an `outside every function range` row for the
findings no name covers: code before a section's first symbol, past the
end of a sized one, or past the end of what Go's table describes.
Counted apart rather than charged to the nearest neighbour, which would
be a guess dressed as a fact. It is tallied at the finding sink with the
same lookup the annotation uses, in every mode and not only under `-v`,
so the two cannot disagree about where a finding is. An object with
nothing to attribute against leaves the block out rather than printing
one row saying so.

Two sources are tried, in this order:

* the ELF symbol table's `STT_FUNC` entries, bounded by `st_size` where
  the symbol carries one. This is what a locally built object has, and
  it is the case that matters for a compiler test suite;
* **Go's `.gopclntab`**, the runtime's own function table. It survives
  `strip`, because traceback needs it, and it is the only thing a Go
  binary offers: `golang-1.26-go--compile` has zero `STT_FUNC` symbols
  and no corpus object has a `.symtab` at all. With it, every one of
  the Go cohort's 3,066,703 findings is named -- 12 of the corpus's 29
  objects, and its largest population by a wide margin.

The layout parsed is `runtime.pcHeader` (`runtime/symtab.go`) plus two
of the regions its offsets name: the functab, an array of `nfunc+1`
`{uint32 entryoff, uint32 funcoff}` pairs sorted by `entryoff`, and
`funcnametab`, which the `_func` record at each `funcoff` indexes with
its second field. Magic `0xfffffff0` (Go 1.18, 1.19) and `0xfffffff1`
(Go 1.20 and later) share that layout; an older binary is refused
rather than misread.

Two things it has to get right that reading the struct does not give
you.

**The text base is not in the header.** `pcHeader.textStart` is what
`entryoff` is nominally relative to, and in this corpus it is zero in
`gofmt` and `compile` and correct in `gh` -- so trusting it would put
every function in two thirds of the Go objects at the bottom of the
address space. The base is instead tried from the header and then from
the `.text` section address, and whichever the whole table validates
against is the one used. `entryoff` 0 is the first function either way.

**Validation is all-or-nothing.** Every entry is walked once before the
table is believed: the `entryoff`s must be sorted, since the runtime
binary-searches them; every `funcoff` must address a record inside the
region; every name must be NUL-terminated inside `funcnametab`; and the
whole covered text range must fall inside one executable section, which
is what catches a wrong base. A table that fails any of these is
dropped whole and the findings print unannotated, because a wrong
function name on every finding in a file is worse than no name -- being
trusted is the entire value of the annotation. `make gopclntab-test`
covers a mutant per field, each of which must cost the names and leave
the scan untouched.

One RISC-V-specific wrinkle. Go's riscv64 linker emits a
`$x<arch string>` functab entry beside each cgo function -- the ISA
mapping symbol, sharing the function's address and sorting after it:
12 of `gh`'s 32,233 entries and 12 of `restic`'s, none in a pure-Go
binary. A lookup that takes the last entry at an address would name
findings after those, so it steps back off them to the function they
mark.

Not done: finding the header by scanning the data sections, which is
what a binary whose section names were stripped would need. Every Go
object here names `.gopclntab`, so that is a measurement away rather
than written on spec. Nor is `.dynsym` consulted as a fallback for the
C++ and Rust half -- Debian keeps only exports there, 43,176 of them in
libLLVM covering 16.9 MB of a 51.9 MB `.text`, so it would name about a
third of the findings and leave the rest looking like they belong to
whichever export preceded them.

## Selecting the target (`-m`)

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

## Tests

`make test` runs the unit suite, `make integration-test` the snapshot
fixtures under `fixtures/`, `make driver-test` the driver's exit
statuses and verbosity default, `make json-test` the `--json` document,
`make gopclntab-test` the Go function-table parser, `make tools-test`
the profile tools' self-tests, and `make tools` the mining utilities. `scripts/check_table.py` regenerates
TODO.md's per-check table from a corpus scan, and `--check` makes it say
whether the committed one is stale. Every shell suite exits 2 rather
than 0 when it cannot find a clang that targets riscv64 -- and, for the
linked fixtures, an lld that can link it -- so a missing toolchain
cannot pass by testing nothing.

CI (`.github/workflows/ci.yml`) runs those suites on x86-64 and arm64
Ubuntu and in a Fedora container, and the
[decoder sweep](#the-exhaustive-decoder-sweep), none of which needs
RISC-V hardware. `tools/rwfuzz` does, and GitHub hosts no
RISC-V runners, so CI cross-builds it and runs `make rwfuzz-test` under
qemu-user:

```sh
make CC=riscv64-linux-gnu-gcc AR=riscv64-linux-gnu-ar \
    CAPSTONE_PREFIX=/path/to/riscv64/install tools/rwfuzz
QEMU_LD_PREFIX=/usr/riscv64-linux-gnu \
    RWFUZZ_EXEC="qemu-riscv64 -cpu max" make rwfuzz-test
```

`scripts/build_capstone.sh` builds the pinned Capstone as the README's
[Building](README.md#building) section does, for the host or, given
cmake cross arguments, riscv64.

Two tests check riscvlint's own decoding against an oracle rather
than a fixture: Capstone for the raw decoders, LLVM's `CompressPat`
records for the compressed forms.

### The exhaustive decoder sweep

riscvlint's checks decode raw encodings; capstone decodes the same
bytes from LLVM's tables. Where the two disagree one of them is wrong,
and on the properties below it is riscvlint that would be wrong in a
way that costs a user something -- `check_dead_def` deletes an
instruction on `rv_pure_def`'s word, so a "pure def" that is not pure
is a deleted side effect.

Unlike armlint there is no liveness classifier to sweep:
`riscvlint_liveness` reads `cs_regs_access` directly, with two
documented corrections. What is riscvlint's own is the raw decoding,
and the sweep checks three claims against capstone over every encoding
there is:

* `rv_insn_len` must agree about how long an instruction is. A skew
  here desynchronizes every scan.
* `rv_pure_def` claims the instruction's only effect is writing rd.
  Capstone must report no *other* register written, no memory operand,
  and no control transfer. Capstone reporting no write at all is its
  own under-reporting, counted rather than failed, because riscvlint
  corrects for that elsewhere.
* `rv_decode_mem` says an instruction touches memory. Capstone must
  agree there is a memory operand.

The compressed half runs in every `make test`: 2^16 words, milliseconds,
and it is where the implicit operands are -- `c.jalr` writes ra,
`c.addi4spn` reads sp -- which is where a hand decode goes wrong. The
four-byte half is opt-in, since it is 2^30 decodes:

```sh
RISCVLINT_SWEEP=1 RISCVLINT_SWEEP_THREADS="$(nproc)" make test
```

384,410,780 four-byte encodings decode, 96,507,712 of them claimed as
pure definitions, and all three properties hold on every one. 24
seconds of wall time across 16 workers. That is the argument for
`rv_pure_def` being written as a rule over whole opcode spaces rather
than a list of mnemonics: the rule is checkable, and checked.

### The compressibility audit

`check_c_compressible` and `check_zcb_compressible` are between them
59% of the corpus's findings, and both rest on one judgement: would the
assembler have spelled this four-byte instruction in two? riscvlint
answers from a hand decode. LLVM answers from its `CompressPat`
records, which is what its assembler actually applies -- so those are
the oracle, and `tools/tblgen_audit.py` diffs the two:

```sh
make tools && tools/tblgen_audit.py --llvm ~/work/llvm-project
```

```
LLVM CompressPat records: 147, naming 57 compressed forms
riscvlint names 48 forms over the whole four-byte space

rules riscvlint declines on purpose:
  c.nop          riscvlint does not report `nop` at all; see TODO.md
  c.sspopchk     Zicfiss, which RISCVLINT_CS_MODE does not enable
  c.sspush       Zicfiss, which RISCVLINT_CS_MODE does not enable
  c.unimp        a trap, with no cheaper spelling to suggest

rv32-only rules, not a gap for an rv64 tool: c.flw c.flwsp c.fsw c.fswsp c.jal

Every rule LLVM has for rv64, riscvlint models; every form riscvlint names, LLVM has a rule for.
```

48 modelled, 5 rv32-only, 4 declined: the accounting is exact, and a
rule that stops being declined has to be fixed or moved rather than
quietly dropped. The two directions fail differently -- a form LLVM can
produce that riscvlint never names is a finding quietly missing, which
no corpus run reveals because the shape simply never reports; a form
riscvlint names that LLVM has no rule for is advice that will not
assemble, which is worse.

riscvlint's side is enumerated by `tools/tblgen_probe`, which asks
`rv_c_form` and `rv_zcb_form` about all 2^30 four-byte words in two
seconds. Reading the source would not do: the claims live in C control
flow, not in a table.

It earned its keep on the first run. `c.not` came back as a form
riscvlint never names -- while TODO.md records `c.not` as most of the
Zcb residue it actually reports on the corpus. The decoder was right
and the probe was wrong: the exclusive end of the four-byte space is
2^32, a `uint32_t` holds that as 0, and the last worker's range was
therefore empty. A sixteenth of the space went unread while both the
probe and the sweep reported a clean pass, and `c.not`'s encodings all
live at 0xfff4_4413 and up.
