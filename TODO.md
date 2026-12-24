# The measurements behind the checks

The corpus is the one described in tools.md: 73,139,165 instructions of
riscv64 code (C++, Rust and Go), 0 of them undecodable. `firefox-esr`
(libxul.so) and `rust-coreutils` (uutils) joined it after most of this
was first written, more than doubling it and overturning three results
outright -- see "What the second corpus changed" at the bottom.

Two kinds of number appear below. The `actionable` column, and every
figure a section attributes to a `check_*` function, is what that check
reports. The `raw pattern` column is what a shape scan saw before that
check's own operand, immediate and encodability conditions were applied.
Both are now measured over the whole current corpus with the current
tools, and the gap between them across a row is the point of the file.

The raw column used to be first-corpus throughout, which was checked
rather than assumed: re-run over the corpus with `firefox-esr` and
`rust-coreutils` removed, `defuse` returns 47,655 dead definitions,
193,398 re-materializations and 21,986 compare-then-branch shapes, and
`candscan` returns 133,670 teardowns -- each the figure this file used to
carry, to the digit. Two rows were stale for a different reason: the Zcb
shape count predated the `c.mul` commuted-form fix, and the reload count
predated keying `defuse`'s records on the exact mnemonic.

`candscan` is the one that reports populations rather than shapes: it
applies each candidate's own operand, immediate and encodability
conditions and runs the liveness walk where a fold needs one, so its
figures need no "upper bound" caveat. Rows sized by it say so.

Every row is implemented, so `actionable` is no longer an estimate of
what a check could fire on -- it is what one does. Applying the operand
and encodability conditions is what moved most of these numbers between
the columns; see "What the measurements changed" at the bottom, which
records where a first figure was wrong and why.

## Findings by check

Of the fifty-eight checks, the table lists the forty-nine that report
something over the corpus. Twelve of those -- the jump pair, the
constant chain, the no-op, the push run, the zero store, the zero
branch, the andi pair, the max clamp, the immediate operand, the mask,
the jump threading and the floating-point constant built through an
integer register -- were written for the JetStream corpus below
and measured there first, and the release run, the cancelling pair, the
needless copy, the scratch-register call and the shared tail were sized
over the SpiderMonkey corpus there, the complement check came out of a
SpiderMonkey patch, the t0 call out of a probe for what only RISC-V
has, and the move spelling and the fixed branch out of the ISA manual's
and RISE's optimization guide's advice; their rows here are what they
report over this corpus, and their entries below say what that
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
| [constant loaded for an equality branch c.beqz could make](checks.md#constant-loaded-for-an-equality-branch-cbeqz-could-make) | 63,298 | 1,298 | 293 | 64,889 | 131,734 | all |
| [computation a live register already holds](checks.md#computation-a-live-register-already-holds) | 42,573 | 3,450 | 4,915 | 50,938 | 106,004 | all |
| [call through t0 that pops the return-address stack](checks.md#call-through-t0-that-pops-the-return-address-stack) | 1 | 0 | 48,207 | 48,208 | 0 | all |
| [instruction compressible to a Zcb form](checks.md#instruction-compressible-to-a-zcb-form) | 706 | 181 | 29,762 | 30,649 | 61,298 | all |
| [dead register definition](checks.md#dead-register-definition) | 12,876 | 235 | 7,792 | 20,903 | 57,208 | all |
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
| [tail every jump to one label repeats](checks.md#tail-every-jump-to-one-label-repeats) | 1,035 | 119 | 430 | 1,584 | 35,114 | all |
| [instruction with no architectural effect](checks.md#instruction-with-no-architectural-effect) | 1,223 | 63 | 282 | 1,568 | 4,394 | all |
| [conditional branch whose operands fix its outcome](checks.md#conditional-branch-whose-operands-fix-its-outcome) | 1,460 | 19 | 23 | 1,502 | 4,028 | all |
| [mask loaded for a zero extension](checks.md#mask-loaded-for-a-zero-extension) | 589 | 0 | 808 | 1,397 | 4,280 | all |
| [bit-cast routed through a frame slot](checks.md#bit-cast-routed-through-a-frame-slot) | 1,149 | 0 | 10 | 1,159 | 0 | all |
| [vector configuration a loop sets on every iteration](checks.md#vector-configuration-a-loop-sets-on-every-iteration) | 673 | 349 | 0 | 1,022 | 0 | 0 |
| [zero loaded for a store](checks.md#zero-loaded-for-a-store) | 8 | 0 | 944 | 952 | 2,192 | all |
| [move or zeroing spelled other than mv or li](checks.md#move-or-zeroing-spelled-other-than-mv-or-li) | 799 | 23 | 12 | 834 | 1,652 | all |
| [li + mul foldable to shNadd](checks.md#li--mul-foldable-to-shnadd) | 0 | 0 | 416 | 416 | 1,046 | all |
| [constant loaded for a branch against zero](checks.md#constant-loaded-for-a-branch-against-zero) | 79 | 0 | 202 | 281 | 1,050 | all |
| [floating-point constant built through an integer register](checks.md#floating-point-constant-built-through-an-integer-register) | 0 | 0 | 205 | 205 | 1,672 | all |
| [and/or/xor constant whose complement builds shorter](checks.md#andorxor-constant-whose-complement-builds-shorter) | 74 | 7 | 58 | 139 | 132 | all |
| [floating-point constant fli would have built](checks.md#floating-point-constant-fli-would-have-built) | 0 | 0 | 120 | 120 | 480 | all |
| [vector configuration already in force](checks.md#vector-configuration-already-in-force) | 20 | 0 | 0 | 20 | 80 | all |
| [release followed by a reservation](checks.md#release-followed-by-a-reservation) | 12 | 0 | 0 | 12 | 42 | all |
| [pushes one stack adjustment would do](checks.md#pushes-one-stack-adjustment-would-do) | 0 | 0 | 12 | 12 | 28 | all |
| [zero loaded for an equality branch](checks.md#zero-loaded-for-an-equality-branch) | 9 | 0 | 0 | 9 | 24 | all |
| [slli + srli foldable to andi](checks.md#slli--srli-foldable-to-andi) | 0 | 1 | 0 | 1 | 4 | all |
| **total** | **584,362** | **198,250** | **3,147,891** | **3,930,503** | **8,911,114** | |

Do not read the total row as a result. One row is 76% of it, and that
row is Go's assembler declining to select RVC at all, which is a
different kind of finding from the forty-six around it. The second row
is 7% and belongs to the linker. The `assumed` in the call-pair row is
the one byte figure that is arithmetic rather than measurement: that
check prints no size, and every site is eight bytes in and four out
except a handful of `jalr ra,0(ra)` that were already two.

## Pooled corpus

Regenerated by `scripts/check_table.py` over all 31 objects --
108,165,211 instructions -- rather than maintained by hand. The raw
column is still the mining tools' and still hand-recorded, since those
scans are not rerun per corpus change.

| # | opportunity | actionable | raw pattern | status |
|---|---|---:|---:|---|
| 13 | base-C-compressible 4-byte encodings | 2,996,620 | - | **implemented** |
| 1 | `auipc`+`jalr` within `jal` reach | 292,301 | 2,378,898 | **implemented** |
| 8 | frame-pointer teardown over a static frame | 216,226 | 135,045 | **implemented** |
| 11 | Zcb-compressible 4-byte encodings | 30,649 | 386,257 | **implemented** |
| 16+20 | a computation a live register already holds | 50,938 | 39,274 | **implemented** |
| 5 | dead register definitions | 20,903 | 120,647 | **implemented** |
| 3 | Zba `zext.w` | 18,125 | 203,831 | **implemented** |
| 15 | a load into the register that still holds it | 20,068 | - | **implemented** |
| 2 | Zba shift-add | 13,418 | 180,591 | **implemented** |
| 6 | constant re-materialization | 18,438 | 329,926 | **implemented** |
| 9 | extension the producer already guarantees | 10,209 | - | **implemented** |
| 14 | a slot stored and then loaded back | 9,552 | 162,811 | **implemented** |
| 18 | a store of bytes the slot already holds | 7,118 | 7,330 | **implemented** |
| 17 | a run of zero stores one wider store would do | 7,377 | 30,321 | **implemented** |
| 4 | redundant reloads | 8,270 | 33,110 | **implemented** |
| 12 | `addi` folded into a memory offset | 9,190 | 86,564 | **implemented** |
| 19 | a conditional branch over an unconditional jump | 9,702 | 128,361 | **implemented** |
| 10 | dead store to a frame slot | 4,568 | 15,199 | **implemented** |
| 21 | a transfer to the instruction that follows it | 5,150 | 3,718 | **implemented** |
| 7 | compare-then-branch folding | 6,922 | 26,513 | **implemented** |
| 22 | a bit-cast routed through a frame slot | 1,159 | 3,258 | **implemented** |

Where the raw figure comes from: `pairscan` for rows 1, 2 and 3 (the two
Zba rows read shift-blind, which is exactly what a collapsed file
forces); `defuse` for 4, 5, 6 and 7; `candscan` for 8, 10, 11, 12, 14,
16+20, 17, 18, 19, 21 and 22. Rows 9 and 15 have no dash-free entry because no shape scan sizes
them whole -- row 9's producer has to be tracked, which is `candscan`'s
job and not `pairscan`'s, and row 15 is half a shape `candscan` counts
only as a reason some other fold is unavailable. Row 13's raw entry is in its own section: a shape token
can only ask about `mv` and `li`, and that census found 384.

Sections below carry the `#` from that table and appear in the order they
were first written, which is not the order of the column; 11 and 13 have
top-level sections of their own. Every "candidate N" in the prose means
that number.

### 6. Constant re-materialization -- 10,998 of 329,926  [implemented]

A constant loaded into a register while the same value is still live in
another. Rewriting the duplicate as `mv` only saves bytes when the
constant did not already fit `c.li`, because `mv` is two bytes either
way -- and it trades an independent instruction for a dependent one, so
where it saves nothing it is a small pessimization. `defuse` now splits
the population on that test rather than assuming it:

| | count | d=1 |
|---|---:|---:|
| `remat\|li\|fits-c.li` (no saving) | 317,443 | 205,902 |
| `remat\|li\|wide` | 9,697 | 3,516 |
| `remat\|lui\|wide` | 2,775 | 450 |
| `remat\|lui\|fits-c.li` | 11 | 1 |

The reason the split is so lopsided: 73.8% of re-materialized constants
are 0 and another 16% are 1. Compilers re-load small constants freely
because it costs them nothing, which is exactly why the raw count is a
bad guide: 96% of the shapes sit in the row that saves nothing. `defuse`
puts the actionable population at 12,472 rather than 329,926, and
`check_const_remat` reports 10,998 -- see "The windowed memory table"
below, where the two rules part company over whether the test is the
constant's magnitude or the encoding's width.

### 5. Dead register definitions -- 19,865  [implemented]

An instruction whose only effect is to write a register nothing goes on
to read. Deleting it is free.

| corpus | findings |
|---|---:|
| C++ | 11,741 |
| Go | 7,876 |
| Rust | 248 |

C++ overtook Go with the second corpus: libxul contributes 5,239 and
libQt6Core 5,203, which nearly tie, and libLLVM adds 1,256.

`check_dead_def` finds four times what `defuse` called clean (4,806),
because the bounded liveness walk proves deadness across branches and
jumps that a region-local redefinition test cannot follow. The commonest
shape is a frame pointer established and never used.

The walk carries **no ABI assumptions**, and arriving there cost two
rounds of false positives:

* It first treated the caller-saved temporaries as unreadable across a
  call, which is true of the C ABI. Go's runtime calling sequences pass
  arguments in t0 and t1, so 22,452 argument set-ups in one binary were
  reported as dead definitions.
* It then treated a return as exposing only a0/a1. Go returns multiple
  values in a0-a7, so return-value set-up was reported the same way.

Both now answer UNKNOWN, and UNKNOWN is not a finding. What survives is
deadness proved by redefinition before any read, which holds under any
convention. Validated mechanically against an independent linear pass
over the disassembly of one C++ and one Go binary: 0 false positives,
with 75% of the C++ findings and 14% of the Go ones confirmable without
following a branch at all.

### 1. Call pairs that fit in `jal` -- 292,299  [implemented]

`auipc ra,X` + `jalr ra,Y(ra)` reaches +/-2GB in 8 bytes; a single `jal`
reaches +/-1MB in 4. Measured by `check_call_pair_to_jal` itself:

| corpus | foldable | instructions | bytes saved |
|---|---:|---:|---:|
| C++ | 120,578 | 55,085,770 | ~471 KB |
| Rust | 171,665 | 3,743,189 | ~670 KB |
| Go | 56 | 14,310,206 | 224 |

All of the C++ population is libxul; libLLVM and libQt6Core contribute 0.
All of the Rust population is spread evenly -- uutils 79,664, ripgrep
31,420, fd 24,041, bat 22,065, hyperfine 12,278 -- which at 4.6% of that
text makes it a large finding for Rust binaries specifically.

It is a linker-relaxation finding, not a compiler one. The C++ half was
recorded as 0 until libxul arrived; see "What the second corpus changed".

This supersedes the 30,175 first reported here, which was three times too
low; see "Raw fields versus decoded values" below.

### 7. A comparison a branch could have made -- 2,937  [implemented]

`slt`/`sltu`/`xor`/`sub` writing a condition into a GPR, then
`beqz`/`bnez` testing it, where one `blt`/`bgeu`/`beq`/`bne` would have
done both. The flagless analogue of armlint's `cmp #0` check: RISC-V has
no condition codes, so the comparison is a value and the test is a
branch on it.

Measured by `check_cond_to_branch` itself:

| corpus | findings |
|---|---:|
| C++ | 2,895 |
| Rust | 42 |
| Go | 0 |

libLLVM is 1,796 of the C++ figure and libxul 1,069; libQt6Core has
none at all. Go's zero is what `defuse` predicted.

`seqz` and `snez` fold although they are immediate forms -- `seqz` is
`sltiu rd,rs,1` and `snez` is `sltu rd,x0,rs`, and both compare against
zero, which `beqz` and `bnez` already do. Everything else with an
immediate is out, since RISC-V has no compare-immediate-and-branch.
`snez` has to be recognised before the general `sltu` rule, which would
otherwise fold it to `bltu zero,a0` -- correct, and not what anyone
wrote.

The fold only removes an instruction if the condition register is dead
on **both** successors, which is why this needs the walk and not a scan:
the taken path is elsewhere in the section. `defuse` sized that filter
at `live` 47.3%, `unk` 38.8%, `fold` 13.8%, and the shapes explain it --
`sub rd,a,b; beqz rd` is usually a subtraction whose difference is
wanted, and `xor rd,a,b; bnez rd` is usually the stack-canary idiom,
whose walk correctly refuses to decide because the canary sits in an
argument register.

### The CB immediate, and why it survived a decoder that was wrong

The two-byte `c.beqz` and `c.bnez` pack their displacement as
`imm[8|4:3]` in bits 12:10 and `imm[7:6|2:1|5]` in bits 6:2. The first
decoder here read those two fields swapped.

That does not fail loudly. A swapped pair still yields a displacement in
range and still points at an instruction, so the check kept working and
reported plausible wrong addresses -- and, worse, ran the taken-path
liveness walk over the wrong code. It came out in the first finding read
against the disassembly: the replacement named `0x287016` where the
branch went to `0x28704e`. Fixing it moved libLLVM from 1,167 findings
to 1,796.

The decoders are now checked against `riscv64-linux-gnu-as` over 168
branches -- both encodings, both directions, displacements in and out of
the compressed field's range -- and agree on every one, as does the size
model that decides whether the folded branch keeps two bytes or takes
four.

### 2. Zba shift-add (`sh1add`/`sh2add`/`sh3add`) -- 13,412  [implemented]

`slli rd,rs,{1,2,3}` + `add rd,rd,rs2` in two dependent instructions,
where `sh1add`/`sh2add`/`sh3add` does it in one.

`check_slli_add_to_shadd` reports only the pairs whose add writes back
the register the slli wrote and reads it exactly once. That makes the
shifted value dead by construction, so no liveness query is needed --
and it is what separates 13,412 from the 69,552 the pair shapes counted,
the difference being adds that write elsewhere and leave the shifted
value alive.

| corpus | foldable |
|---|---:|
| Go | 13,180 |
| Rust | 165 |
| C++ | 67 |

Both halves have compressed spellings, and c.slli + c.add is the
commonest form, which matters for what the fix is worth:

| spelling | count | saving |
|---|---:|---|
| `c.slli` + `c.add` | 5,526 | one instruction, no bytes |
| mixed | 3,852 | one instruction, 2 bytes |
| both 4-byte | 4,034 | one instruction, 4 bytes |

So the win is 13,412 instructions and 23,840 bytes, not 13,412 x 4.
Reporting it as space alone would overstate it by more than twice.

Gating: suggesting a Zba instruction to an object built without Zba is
advice that does not assemble, so the check reads `Tag_RISCV_arch`. The
gate has to be three-valued rather than two, because **Go emits no
`.riscv.attributes` section at all** -- and Go holds 99% of this
population. Treating "absent" as "no" would have silenced the check on
exactly the binaries it exists for. It suppresses only on positive
evidence of absence: an arch string that is present and does not name
Zba, and it says so when the set was assumed rather than read.

`-m zba` / `-m rva23` overrides the object either way, which is what
makes "what would rebuilding for RVA23 buy me?" answerable at all: the
13,412 figure above is what today's binaries leave on the table, whereas
`riscvlint -m rva23` over an rv64gc build sizes the gain from switching
`-march`. The 232 sites that are not Go are the residue after GCC and
LLVM have already taken the extension; running C++ with `-m rva23` does
not change them, because those objects already declare Zba.

163 of those 232 are uutils, which was 2 sites' worth of Rust before the
second corpus. It declares `zba1p0` and rustc still left them, so "the
compilers already take it" is a claim about how much they leave, not
about whether they leave any. All 163 have at least one compressed half:
the both-4-byte row above did not move at all.

### 3. Zba `zext.w` -- 18,125  [implemented]

`slli rd,rs,32` + `srli rd,rd,32` clears the upper word in two dependent
instructions; `zext.w` (an alias of `add.uw rd,rs,x0`) does it in one.
Go 18,071, Rust 52, C++ 2 -- the Rust column was 0 before uutils, and
all 52 of them are uutils.

Unlike the shift-add family, applying the precondition costs nothing
here: the check requires the srli to both read and overwrite the
register the slli wrote, and every site in the corpus is written that
way: shapes and findings are the same number, now 18,125 of each -- no
third-register variants exist to need liveness.

| spelling | count | saving |
|---|---:|---|
| both 4-byte | 8,505 | one instruction, 4 bytes |
| mixed | 8,079 | one instruction, 2 bytes |
| `c.slli` + `c.srli` | 1,541 | one instruction, no bytes |

So 50,178 bytes and 18,125 instructions. The compressed-pair share is far
smaller here than in the shift-add family (8% against 41%), because
`c.srli` is CB-format and can only name x8-x15, so half the register
file forces the four-byte spelling.

The rewrite is costed at `zext.w`'s four bytes. Zcb has a two-byte
`c.zext.w` for a destination in x8-x15 that would save two more, but
claiming it means gating on Zcb as well, so the figure is a floor.

`sext.w` -- the same shape with `srai` -- is a separate rewrite the base
ISA already spells `addiw rd,rs,0`, needing no extension at all. It does
not appear in the Go corpus and totals 341 sites overall, so it is not
worth a check; the zext check rejects it explicitly rather than
mis-folding it.

### 4. Redundant reloads -- 6,725 of 33,110  [implemented]

Same (base, displacement, size) loaded twice with no intervening store,
call or fence: 33,110 by `defuse`'s count -- heap sz8 21,368, sp sz8
4,234, heap sz1 3,749, heap sz4 3,559, and 200 in the smaller widths.
Distances cluster at 4-15 instructions, so this one genuinely needs the
window; no pair check can see it.

`check_redundant_reload` reports 6,725 of those, split in "The windowed
memory table" below, which also records the three rules the mining tools
did not have -- and the one the window itself was missing, which was
worth 1,697 of this figure.

### 8. Frame-pointer teardown over a static frame -- 112,401  [implemented]

`addi s0,sp,K` in the prologue and `addi sp,s0,-K` at each exit. When
nothing writes sp in between, the teardown assigns sp the value it
already holds, and deleting it is free.

Measured by `check_redundant_sp_restore` itself:

| corpus | findings | shapes candscan counted |
|---|---:|---:|
| C++ | 100,718 | 119,584 |
| Rust | 11,683 | 14,086 |
| Go | 0 | 0 |

The C++ figure is 100,716 from libLLVM, 2 from libgkcodecs.so and **0
from libQt6Core**, and that split is the finding. GCC emits an
sp-relative epilogue and leaves two of these shapes in the whole of
Qt6Core; clang and rustc emit the fp-relative restore unconditionally.
It is an LLVM code-generation finding the way check 1 is a Rust
linker-relaxation one, and it is the largest population measured in this
corpus outside Go.

Every site is a 4-byte encoding -- `c.addi16sp` can only spell
`sp,sp`, so this shape never compresses -- which puts it at 112,401
instructions and 439 KB, the only figure here where the byte count is
simply four times the instruction count. It was recorded as 111,445 and
435 KB, which was four times `candscan`'s count rather than four times
its own.

What made it cheap to write: **it needs no liveness walk, no ABI
assumption and no extension gate.** Deleting an instruction that writes
a register the value it already has is unconditionally safe. Nor is the
call in the middle of every one of these functions an ABI assumption: a
callee that returned with sp and s0 no longer a fixed distance apart
would have invalidated the caller's frame, not merely this rewrite.

Two things separate the 135,045 shapes from the 112,401 findings, a gap
of 22,644 or 17% of the shapes.

The check gives up a restore that something branches to. A shared
epilogue can be entered from code at a higher address, which a linear
scan has not walked yet and which may have moved sp. Nothing short of a
backward analysis decides those, and the check declines rather than
assume. This is the larger half of the gap; it is a count the check
would have to be instrumented to report exactly, and it is not.

The rest is where `candscan` was looser than the check: it allowed a
balanced `addi sp,sp,imm` pair in the body, and the check disqualifies
any write to sp at all, because a linear scan cannot prove a branch did
not skip one half of such a pair.

Both counts are floors. fd carries 3,021 shapes of the teardown and the
check reports 2,261; the difference is the branch-target rule, frames
that really did move -- `candscan` counts 86 of those in fd on its
own -- and restores whose prologue the scan never saw.

The finding is reported as "delete this instruction", never as "drop the
frame pointer". Ubuntu builds with `-fno-omit-frame-pointer`
deliberately, and the frame pointer stays. Where the fp is not also used
to address locals, `check_dead_def` then reports the setup on its own,
so the two checks compose to two instructions per exit without either
having to know about the other.

### 9. An extension whose producer already guarantees it -- 8,515  [implemented]

`sext.w`/`zext.w`/`sext.b`/`sext.h`/`zext.h`, or `andi rd,rd,255`, on a
register whose producer already left it in exactly that form.

`candscan`'s census of which producer leaves the guarantee, re-run over
the second corpus (8,204 shapes, delete and `->mv` together):

| producer -> extension | shapes |
|---|---:|
| `lw` -> `sext.w` | 3,418 |
| `lbu` -> `andi rd,rd,255` | 2,655 |
| `lbu` -> `sext.w` | 1,104 |
| `sraiw` -> `sext.w` | 418 |
| `lhu` -> `sext.w` / `zext.h` / `zext.w` | 262 |
| `lb` -> `sext.b` | 133 |
| `li`, `lh`, `sraw`, `lui`, `addiw` ... | 214 |

The `lbu` + `andi` row went from 680 to 2,655, and 1,870 of it is
libxul: that one producer/extension pair is 91% of everything the check
finds there.

Measured by `check_redundant_extension` itself:

| corpus | findings | shapes candscan counted |
|---|---:|---:|
| C++ | 6,589 | 6,366 |
| Rust | 333 | 245 |
| Go | 1,593 | 1,593 |

By what is left behind: `sext.w` 5,317, `zext.b` 2,939, `sext.b` 137,
`zext.h` 53, `sext.h` 41, `zext.w` 28. 6,416 delete and 2,099 become
`mv`.

libxul contributes 2,253 of the C++ figure, measured after the fact --
the check was written against the first corpus and neither its rules nor
its numbers needed adjusting for the second.

C++ is 3,433 Qt6Core and 817 libLLVM, so this is GCC's residue where
candidate 8 is LLVM's -- each toolchain leaves a different thing behind,
which is the argument for keeping both in the corpus.

Like the `zext.w` check and unlike everything else here, **it needs no
liveness query**: most of these write back the register they read, so
deleting them leaves it bit-identical, and the rest become `mv`. Nothing
downstream has to be proved about either.

The check finds slightly more than the measurement did, which is the
first time that has happened here. `candscan` keyed the producer on a
list of mnemonics; the check bounds the value by an `andi` mask as well,
so `andi a0,a1,1` followed by a `zext.b` is a finding the mining tool
had no way to see. Three of them were checked against binutils by hand.

Report it as instructions rather than space. `sext.w rd,rd` after `lw`
assembles to `c.addiw rd,0`, two bytes, and the assembler picks
`c.zext.b` over the four-byte `andi rd,rd,255` whenever the register is
in x8-x15, so most deletions save two bytes rather than four. The family
is 20,864 bytes -- costing it at four bytes a site would overstate it by
more than half.

Which of the two it is turns out to be a statement about the target
rather than about the site. 4,499 deletions save two bytes and 1,917
save four -- and 1,733 of those 1,917 are libxul, the one baseline
rv64gc member, where `andi rd,rd,255` stays four bytes because there is
no `c.zext.b` to pick. Everywhere else the assembler had already taken
half the saving before the check got there.

This supersedes "redundant mask after a zero-extending load -- 148"
below, which was measured on adjacent pairs only. With the region window
the `lbu`/`andi` half alone is 2,655, and the family it belongs to is
8,515. The lesson is the reverse of the usual one here: applying a
precondition cut every other candidate, but widening the window from a
pair to a region grew this one 18-fold.

### 10. Dead store to a frame slot -- 4,376 of 15,199  [implemented]

The store analogue of the dead-definition check: the same
(base, displacement, width) written twice with no load from it, call,
fence or write to the base in between. Only sp- and fp-relative slots
are counted; a heap address may alias anything and nothing in the
encoding says it does not.

| corpus | shapes | findings |
|---|---:|---:|
| Go | 8,279 | 4,172 |
| C++ | 6,618 | 203 |
| Rust | 302 | 1 |

For C++ and Rust this sits below compare-then-branch and is not worth
writing on its own. What makes it worth recording is that it wants
exactly the windowed memory table candidate 4 (redundant reloads) wants,
so the machinery pays for two checks, and Go is where the second one
lands.

The C++ column is the one the shape count misled about worst -- 6,618
shapes and 203 findings -- and the rule that closed the gap was the
conditional branch between the two stores, which makes the overwrite
uncertain. See "The windowed memory table" below.

## Missed compression -- base C is Go's alone, Zcb is not

| corpus | instructions | 2-byte encodings |
|---|---|---:|
| C++ | 55,085,770 | 50.5% |
| Rust | 3,743,189 | 45.0% |
| Go | 14,310,206 | 25.5% |

The C++ and Rust shares rose with the second corpus -- 45.9% to 50.5%
and 40.3% to 45.0% -- because libxul and uutils are both denser than
what they joined. Go's is unchanged; its corpus did not grow.

Capstone prints `c.mv` as `mv`, so this axis is invisible unless the
instruction size is carried explicitly; `pairscan` marks 2-byte encodings
with a `:c` suffix for that reason.

Sizing it means applying the C-extension register and immediate
constraints, which needs an instruction census rather than a pair table
-- `pairscan -1`. Done for the two rules a shape token can decide on its
own (`c.mv` needs only both registers non-zero, `c.li` only a non-zero
destination and an immediate in [-32,31]; both checked against the
assembler first), the GCC/LLVM cohort leaves 384 of 4,629,930 `mv` and 0
of 3,065,349 in-range `li` uncompressed.

So the base C extension is not a general opportunity. RVC selection is
an assembler pass and GNU as / LLVM MC take it whenever it is legal; the
25-point spread is Go's toolchain alone, and the C++/Rust 50.2% is the
instruction mix rather than a shortfall.

Zcb is the part of this that is not settled by that argument, and it gets
its own section below.

## Base C compression -- 22,596 in C++ and Rust, 2,961,593 in Go  [implemented]

A four-byte encoding the base C extension spells in two. The sibling of
the Zcb check, and the same kind of finding: RVC selection is an
assembler pass, so a finding means the instruction was legal to compress
and was not.

| corpus | findings | share of instructions |
|---|---:|---:|
| Go | 2,961,593 | 20.7% |
| C++ | 21,361 | 0.04% |
| Rust | 1,235 | 0.03% |

Those are two results wearing one name. Go's assembler does not select
RVC at all, and its figure is not a list anybody will work through -- it
is the size of what a compressing assembler would buy, about 5.6 MB. The
GCC and LLVM residue is the interesting one, because both of those do
select RVC.

### What an assembler that compresses still leaves behind

This entry was recorded at 93 sites, from the two RVC rules a shape
token could decide on its own (`c.mv` needs both registers non-zero,
`c.li` a non-zero destination and an immediate in [-32,31]). That census
now reads 384 of 4,629,930 `mv` and 0 of 3,065,349 in-range `li`. The
full pass finds 22,596 in the same cohort, and every class of the
difference is an immediate the assembler did not yet know:

* The `addi` or `ld` half of an `auipc` pair. Its immediate was a
  relocation at assembly time and a small number after the linker
  resolved it -- `addi a2,a2,-26` completing a `%pcrel_hi`, or
  `ld s1,8(s1)` loading through the GOT.
* A branch or jump whose displacement landed inside the compressed field
  only once relaxation had run. One of libQt6Core's is a `beqz` at
  exactly -256, the furthest `c.beqz` reaches.

So on a toolchain that compresses, this is a linker-level finding, in
the same family as the `auipc`+`jalr` check rather than the Zcb one. A
census that can only ask about `mv` and `li` cannot see a `%pcrel_lo`
addi, which is why the first figure was two orders of magnitude low.

### `nop` is not reported

A four-byte `nop` is alignment padding, which exists for its width and
stops working if it shrinks, or it is dead and wants deleting. Neither
is what this check has to say, and it is 1,621 sites in the GCC/LLVM
cohort that would otherwise be noise.

### The fourth spelling-sensitive gap in GNU as

`jr a5` compresses to `c.jr`; `jalr zero, 0(a5)`, the same instruction,
does not. Written as `c.jr a5` the assembler emits it happily, so the
encoding is not in question -- only which spelling reaches it.

That makes four, all found the same way and all in the same assembler:
`not` against `xori`, `mul rd,rs1,rd` against `mul rd,rd,rs2`, `ret`
against `jalr zero,0(ra)`, and now `jr` against its own long form.

### How the rules were checked

The same 2,922 instructions are assembled twice, once with RVC and once
under `.option norvc`, and this decoder's answer for each wide encoding
is compared against the assembler's own choice. They agree on 2,904 and
disagree on 18, all of them the `jalr` spelling above -- so the decoder
claims nothing the assembler would refuse, and misses nothing it takes.

The matrix sweeps each form's boundaries deliberately: registers inside
and outside x8-x15, immediates one step either side of every field, the
scaled offsets at and past their limits, and the commutative
two-register forms with the destination in each source slot. That last
one earned its place -- `addw a5,a1,a5` compresses because the assembler
swaps the operands, and a first version of this decoder missed 25 sites
by requiring the destination to be the first source.

## The windowed memory table, and the seven checks it serves  [implemented]

Seven checks need the same thing: a region-local record of what is
already in a register and what is already in a frame slot.
`riscvlint_state_observe` owns it and the driver calls it once per
instruction **after** the checks, so each of the seven judges the
instruction under the cursor against the table as it stood before it.

It is three tables in one structure with one owner and one region
discipline: the memory slots, the constant table, and the computation
table candidates 16 and 20 added. They do not have the same lifetime,
which is the subject of "What the three tables do not share" below.

Measured by the checks themselves:

| corpus | reload | dead store | remat | just-stored | still holds | silent store | computation |
|---|---:|---:|---:|---:|---:|---:|---:|
| C++ | 2,086 | 203 | 8,970 | 3,676 | 10,445 | 1,199 | 21,230 |
| Go | 4,408 | 4,172 | 1,457 | 4,041 | 5,592 | 5,341 | 4,915 |
| Rust | 231 | 1 | 571 | 267 | 519 | 225 | 3,450 |
| **total** | **6,725** | **4,376** | **10,998** | **7,984** | **16,556** | **6,765** | **29,595** |

### What the three tables do not share

A record in the memory table is a claim about a *place*: the bytes at
(base, disp) are what some access left there. A record in the constant
or computation table is a claim about a *register*. Nothing that
happens to memory can disturb the second kind, and three events in the
corpus separate them:

* **An access through an address the decoder cannot name.** A vector
  load or store lands somewhere `rv_decode_mem` cannot say, so every
  place claim goes -- but the register claims stand, because whatever
  the instruction wrote is already gone from the write scan that runs
  first. `vse64.v v8,(a0)` between two `addi a0,s0,-K` is **145 of
  ripgrep's 646 probe sites**, and dropping the whole window at it lost
  every one.
* **A fence or an atomic.** Both change memory; an atomic writes one
  register, and the write scan sees it. 3 more of ripgrep's 646.
* **A CSR access.** `csrr t0,vlenb` is how a vector prologue asks the
  hardware its own register width, and it writes t0 and nothing else.
  It shares opcode 0x73 with `ecall`, which can change anything, and the
  funct3 field tells them apart: 25 of libLLVM's 17,132 probe sites are
  a `csrr` between the two halves.

The constant table does not take advantage of any of the three -- it is
still dropped wherever the memory window is. Nothing here re-measures
candidate 6 to find out what that costs; the observation is recorded
rather than acted on.

### What the mining tools had wrong

The shape counts these replace are 33,110 reloads and 15,199 dead
stores. The checks find 20% and 29% of that, and most of the difference
is not a precondition being applied -- it is three rules `defuse` and
`candscan` did not have. Each was found by reading the disassembly around a
finding, and none by any test:

* **A load that overwrites its own base.** `ld a1,0(a1)` walks a
  pointer, so the `ld a2,0(a1)` after it reads somewhere else entirely.
  The record was keyed on the base *register*, and that register no
  longer names the address the first load used. 67 of ripgrep's first
  151 reload findings.
* **A conditional branch between two stores.** "Dead" means the
  overwrite is certain to happen before anyone reads the slot, and on
  the taken path it does not happen at all -- the shape is
  `sd a1,-624(s0); beqz a1,L; ...; sd a0,-624(s0)`. 32 of ripgrep's
  first 37 dead-store findings. Held values are unaffected: the
  instruction that reads one is reached by falling through, and if it can
  also be branched to it is a side entry the window already drops at.
* **A memory access the decoder cannot place.** The vector loads share
  LOAD-FP with `flw` and `fld` and are told apart by a width field
  `rv_decode_mem` does not model, so a `vle64.v` through an address
  taken with `addi a0,s0,-272` was read as touching nothing at all. It
  reads the frame slot a store had just written. Anything that touches
  memory and cannot be placed now drops the whole window.

All three are fixtures now. The lesson is the one this file keeps
learning from the other end: a mining tool's figure is an upper bound
even when it looks like a population, and the way to find out is to read
the code under a finding rather than to trust the count.

What survives was checked against an independent pass over objdump's
output -- all 83 of ripgrep's reload findings at the time, and each of
its dead-store findings by hand. Relaxing the store rule later added two
reload findings there and took its just-stored count from 17 to 42, and
those are the only sites in ripgrep with a store between the two halves;
the two, and three of the twenty-five, were read the same way. That 83
is also a check on the arithmetic: it is what is left when the newly
admitted findings are subtracted from today's 85.

### Re-materialization went up, and the corpus is why

`defuse`'s 4,580 became the check's 10,998, which is the one figure here
that grew when a check replaced an estimate. 6,107 of it is libxul,
which was not in the corpus when the first number was taken;
C++ without it is 2,863 against the 2,969 first measured for C++ and
Rust together.

The rule changed too, and in the direction that reports less. `defuse`
asked whether the constant fits `c.li`; the check first asked whether
the *encoding* was four bytes, which are the same question wherever the
assembler selects RVC and not the same question in Go, whose assembler
does not. Keyed on width it reported 41,813 Go sites whose constants all
fit `c.li` -- and on a toolchain that left the `li` wide to begin with,
rewriting it as `mv` saves nothing. The magnitude is what decides.

### What the window will not claim

Reloads carry a caveat no binary can resolve: a load from a volatile or
device address must be repeated, and nothing in the encoding says which
loads those are. Dead stores carry the mirror of it, which is why only
sp- and fp-relative slots are counted -- a heap address may alias
anything.

Two accesses through the same base with disjoint byte ranges provably
miss each other, and that is the only aliasing question the window
answers positively. It answers it in both directions: a store that
misses a held value leaves it held, and a load that misses an unread
store leaves the store unread. Through different bases it answers
nothing -- any store ends every held value, and any load takes away
every claim that a store was unread.

Store-to-load forwarding -- `sd a0,8(sp)` then `ld a1,8(sp)` becoming
`mv a1,a0` -- was for a long time a real redundancy this window could
see and did not claim. It is a different rewrite from collapsing two
loads, and it is now a check of its own: candidate 14, below.

### 14. A slot stored and then loaded back -- 7,984 of 162,811  [implemented]

`sd rD,K(rB)` then `ld rT,K(rB)` reads back the bytes the store just
wrote, so the load is `mv rT,rD`. The paragraph above records it as a
redundancy the window could see and did not claim; `candscan`'s `fwd|`
probe is the count behind that sentence and `check_store_to_load` is the
check behind it.

It is cheaper to decide than any of the three checks the window already
served. Nothing is deleted -- the store stays and the load becomes a
register move -- so there is no liveness walk and no ABI split, and both
questions it does ask are backward ones the window already answers: are
the bytes still what the store left, and does rD still hold the value it
stored. The width has to match exactly. A narrower load of a wider store
is a field extraction rather than a move, and a wider load reads bytes
the store never wrote.

Three numbers, and the distance between them is the entry:

| | pooled | C++ | Go | Rust |
|---|---:|---:|---:|---:|
| shapes reaching a matching load | 162,811 | 134,458 | 20,340 | 8,013 |
| foldable by the probe's rules | 9,737 | 5,344 | 4,119 | 274 |
| reported by the check | 7,984 | 3,676 | 4,041 | 267 |

libxul alone holds 4,542 of the probe's C++ figure. The check saves 6,866
bytes across the corpus, which is the smaller half of what it does: 3,433
of its 7,984 sites are a four-byte load becoming a two-byte `mv`, and
every one of the 7,984 is a memory access that stops happening.

### The rule this candidate changed

The check first reported 2,442, and the missing two thirds were one rule
rather than anything in the encoding. `riscvlint_state_observe` used to
end every held value at any store at all, where the probe keeps one
across a store to a disjoint range through the same base. Run the probe
under the old rule and it returns 3,152 instead of 9,737, which sized
the gap at 6,585 before anything was changed to close it.

The shape behind them is ordinary: a spill sequence writes several
adjacent slots before reading any of them back, so the first claim died
at the second store.

    sb  a0, 3(s1)
    sb  a0, 8(s1)
    sb  a0, 9(s1)
    sb  a0, 10(s1)
    sb  a0, 11(s1)
    lb  a1, 3(s1)          -> sext.b a1, a0

The window already proved disjointness the other way for its `unread`
flag -- a store lands on the same bytes or it "neither reads nor
overwrites" -- so the strict rule on `held` was never a limit of what
the encoding gives, just an asymmetry. `held` now asks the same
question, and the two checks that read it both moved:

| check | strict rule | disjointness rule |
|---|---:|---:|
| a slot stored and then loaded back | 2,442 | 7,984 |
| redundant reload | 5,028 | 6,725 |

### What the check still will not claim that the probe does

The remaining 1,753:

* 409 are floating-point pairs, refused on both sides. The window drops
  a held value when the register holding it is written, and its write
  scan reads `cs_reg_to_num`, which cannot see the f registers at all --
  so an f-register claim would never be taken away.
* 1,344 are the byte rule, the stand-down and relocated sites together.
  Every extension form is four bytes, so against a load the assembler
  already compressed the rewrite spends two bytes to save an access,
  which is the trade check_const_remat refuses. And where a redundant
  reload of the same address is also available, that check has the
  nearer source, so this one reports nothing rather than the site twice
  -- those sites are in the tool's output, under the other check's
  name.

What the probe's 9,737 turn into, and what each spelling costs:

| form | pooled | needs |
|---|---:|---|
| `mv` | 7,220 | - |
| `sext.w` | 771 | - |
| `zext.w` | 505 | Zba |
| `zext.b` | 398 | - |
| `fmv.s` | 396 | F |
| `sext.h` | 327 | Zbb |
| `zext.h` | 97 | Zbb |
| `fmv.d` | 13 | D |
| `sext.b` | 10 | Zbb |

`sext.w` is `addiw rd,rs,0` and `zext.b` is `andi rd,rs,255`, so neither
needs an extension, and F and D are in rv64gc; `zext.h` and `zext.w` have
no such spelling and cost two shifts without theirs, which is no longer a
rewrite worth making. The 939 sites that do need an extension would go
behind the same three-valued gate the Zba and Zbb checks already use.

What it removes is a memory access rather than bytes. `c.mv` names any
two registers, so a move is two bytes whenever it is a move at all, while
every extension form writes a second register and stays four -- so the
rewrite saves two bytes only where a four-byte load becomes `mv`, which
is 3,645 of the 9,737. The rest trade a load for an ALU instruction at
the same size, which is the trade the redundant-reload check already
reports and accepts.

9,154 of the 9,737 are sp- or fp-relative. The other 583 are through some
other base, which this candidate can afford where the dead-store check
cannot: it never claims a slot went unread, only that nothing wrote it
between the store and the load, and the window refuses that claim at any
store it cannot place.

4,029 of the 9,737 carry a conditional branch between the store and the
load. Unlike the folds elsewhere in this file that is not a soundness
condition here: a path reaching the load without having executed the
store has to enter the region at a side entry, and `candscan` clears the
window at every one. The split is reported because the other probes
report theirs.

### Where the other 153,074 shapes go

Each is a load that reads a slot an earlier store in the same region
wrote, and each row is a reason the shape is not an opportunity:

| why not | pooled |
|---|---:|
| the source register was overwritten | 69,432 |
| the base register was written since the store, base sp | 49,806 |
| the value is already in the register the load writes | 15,387 |
| the base register was written since the store, other base | 13,355 |
| the store and the load use different register files | 3,258 |
| the store wrote `zero` | 1,836 |

The two base rows are the probe declining rather than the shape being
absent, and the sp row is one idiom: `addi sp,s0,-K` restores sp to the
value it already held, so the address really is unchanged. Recognising
that means modelling the teardown candidate 8 measures, and a probe that
cannot prove two addresses are the same declines instead of guessing. A
check would want most of those 49,806 back.

Three rows are separate candidates rather than losses.

"The value is already in the register the load writes" is the shape where
the load is redundant by itself: `sw a0,-0x468(s0)` ... `lw a0,-0x468(s0)`
with nothing writing a0 in between, so the reload reads back a value that
never left. 15,387 across the corpus, and the larger finding of the two:
it is candidate 15, below.

"Different register files" is a bit-cast through memory, and in the
corpus it is nearly always the 32-bit one:

    sw   a1, 8(sp)
    flw  fa5, 8(sp)        -> fmv.w.x fa5, a1

`fmv.w.x` and `fmv.x.w` are in F and their 64-bit counterparts
`fmv.d.x` and `fmv.x.d` are in D, so a baseline rv64gc target has all
four and the rewrite needs no extension gate at all -- one instruction,
no memory, no frame slot. 3,258 across the corpus, 2,981 of them in
libxul, and 2,005 of the 3,258 have the two instructions adjacent.

The `zero` row is a third: the rewrite there is `li rT,0` rather than a
move, which is better than the one this candidate claims -- it drops the
dependency as well as the load. 1,836 sites.

### 15. A load into the register that still holds it -- 16,556  [implemented]

The shape candidate 14 counts only as a reason a forward is unavailable,
and the larger finding of the two. `sd a0,K(rB)` then `ld a0,K(rB)`, or
the same load twice: the destination is the register the value is
already in, so there is no move to make and the load itself goes.

Both of the checks above refuse it for exactly that reason -- each
rewrites a load into a move, and there is no move to make -- which is
what left it unclaimed until it had a check of its own. It deletes an
instruction rather than shortening one, which puts its byte figure ahead
of any other the window produces.

| corpus | from a store | from a load | sites | bytes |
|---|---:|---:|---:|---:|
| C++ | 8,733 | 1,712 | 10,445 | 23,822 |
| Go | 4,933 | 659 | 5,592 | 15,888 |
| Rust | 374 | 145 | 519 | 1,522 |
| **total** | **14,040** | **2,516** | **16,556** | **41,232** |

The two halves come from different mistakes. The store half is
overwhelmingly a prologue and epilogue built around nothing:

    7fade: sd   ra, 8(sp)
    7fae0: addi s0, sp, 16
    ...                          (no call, so nothing writes ra)
    7fb00: ld   s0, 0(sp)
    7fb02: ld   ra, 8(sp)        -> delete

Candidate 5 already deletes the `addi s0,sp,K` in the middle of such a
frame and this takes the reload of `ra`, so between them the idiom is
down to its two stores. Those stay: an unwinder is told `ra` lives in
that slot, and nothing here proves it is never read.

The load half is a value read twice across something that cannot have
changed it:

    fc5f2: ld   a0, 8(a1)
    fc5f4: beqz a0, ...
    fc5f6: ld   a0, 8(a1)        -> delete

Both halves have to be exact, and the store half is exact only at the
full width. `sw a0,K(sp)` then `lw a0,K(sp)` leaves a0 sign-extended
from bit 31, which is a0 again only if it already was -- a fact about
the value rather than about the two encodings. The `guarantees` table
`check_redundant_extension` keeps would answer it, but not from here:
that check updates the table during the check pass, so by the time this
one runs the entry describes the load being judged rather than the
register before it. The load half needs no such condition, because two
loads of the same kind from the same unchanged bytes produce the same
value at any width.

That is the whole of the gap to `candscan`'s figure. The probe counts
15,387 store-then-load shapes whose register still holds the value
against this check's 14,040, and the 1,347 are the narrower widths, the
floating-point pairs the window does not track, and relocated sites. The
probe never looked for the load-then-load half at all, which is why the
pooled table gives this row no raw figure: half of it has never been
sized by a shape scan.

### 12. `addi` folded into a memory offset -- 6,344  [implemented]

`addi rd,rs,imm1` + `<load|store> rt,imm2(rd)` is one access at
`imm1+imm2` from rs whenever the sum fits the 12-bit immediate and
nothing goes on to read rd. The direct analogue of armlint's `add` +
`ldr` check, its largest.

Measured by `check_base_add_to_offset` itself:

| corpus | findings |
|---|---:|
| Go | 2,993 |
| C++ | 2,922 |
| Rust | 429 |

This entry used to carry a shape count and a warning that the shape
count was not a population. The warning was right; the number attached
to it was measuring something else. `candscan` now carries a `baseadd`
probe with the check's own encoding conditions -- the access's base is
the immediately preceding `addi`'s destination, and the two immediates
sum inside imm12 -- and its self-killing and `fold` rows add up to the
check's findings exactly, binary for binary:

| binary | shapes | self-killing | walk says fold | findings |
|---|---:|---:|---:|---:|
| C++ Qt6Core | 2,594 | 1,119 | 274 | 1,393 |
| Go gh | 1,460 | 174 | 509 | 683 |
| Rust ripgrep | 418 | 9 | 2 | 11 |
| **corpus** | **86,564** | **4,311** | **2,033** | **6,344** |

So the liveness condition cuts the shape count 13.6x across the corpus,
and 38x for ripgrep. The figures this entry used to carry -- 12,530 for
Qt6Core and 24,705 for gh, "roughly nine times over" -- counted `addi`
results consumed by an access anywhere later in the region. The check
only ever looks at the next instruction, so most of what that counted
was never a candidate for it.

Where the access is a load that overwrites its own base, the computed
address is dead by construction and no query is needed:

| corpus | self-killing | needed the walk |
|---|---:|---:|
| C++ | 1,961 (67%) | 962 |
| Rust | 309 (72%) | 121 |
| Go | 2,041 (68%) | 953 |

Steady at about two thirds across all three toolchains, and much less
steady between binaries inside one -- Qt6Core 80%, gh 25%. The fixture's
comments first put it at 52%; the shape of the claim was right and the
number was low. The liveness walk earns the remaining third everywhere,
so neither half of the check carries this on its own.

### Sizing the fold

Both halves may be two or four bytes going in, and what comes out
depends on whether a compressed form can hold the folded offset -- a
different question for the new base than for the old one, since the
offset changed and so did the register.

The case worth naming is a fold onto sp. No quadrant-0 form can name sp,
which is what the fixture first assumed settled it; but `c.sdsp` and
`c.ldsp` can, and they reach 504 bytes rather than 248. Those sites come
out at two bytes, and reporting them as four would understate the check.

`rv_decode_mem` and `rv_mem_encoded_size` were checked against
`clang -march=rv64gc_zba_zbb_zcb` over 3,632 loads and stores -- every
width, both register files, offsets in and out of each compressed
field's range -- and agree with the assembler on every one. The decoder
does not claim the quadrant-2 forms as *input*, which costs nothing:
their base is always sp, so the only address computation one could pair
with is a write to sp, and the check refuses sp as a destination.

## Zcb -- 30,648 reportable, 320,550 more behind the gate  [implemented]

Zcb adds two-byte spellings for byte and halfword memory access
(`c.lbu`, `c.lhu`, `c.lh`, `c.sb`, `c.sh`), for the extension pseudo-ops
(`c.zext.b`, `c.sext.b`, `c.zext.h`, `c.sext.h`, `c.zext.w`), and for
`c.not` and `c.mul`. Every one of them names registers with a three-bit
field, so x8-x15 only, and the memory forms carry a two-bit byte offset
or a one-bit halfword offset. Those constraints are the whole check:
`candscan` counts four-byte encodings that satisfy them.

The count splits on something other than the compiler, so read it in two
halves. Measured by `check_zcb_compressible` itself:

| target | declares zcb | findings | bytes |
|---|---|---:|---:|
| Go (no attributes) | unknown | 29,762 | ~58 KB |
| libQt6Core | yes | 705 | 1,410 |
| uutils | yes | 181 | 362 |
| libLLVM, ripgrep, fd, bat, hyperfine | yes | 0 | 0 |
| libxul (Debian, rv64gc) | **no** | 0 | 0 |
| libxul under `-m zcb` | forced | 320,550 | ~626 KB |

The last two rows are the same binary and the two figures must not be
added: 30,648 is what the assemblers left on targets that have Zcb, and
320,550 is what enabling it on a baseline build would buy.

These are higher than the figures this section first carried
(301,607 / 28,806 / 402 / 179), and the difference is one rule the
mining probe did not have -- see the `c.mul` note below. With that rule
added, `candscan` and the check agree exactly, form by form, on every
binary here.

By form, where the population is:

| form | libxul (`-m zcb`) | Go |
|---|---:|---:|
| `c.lbu` | 152,976 | 15,714 |
| `c.sb` | 76,633 | 4,900 |
| `c.mul` | 43,858 | 2,020 |
| `c.not` | 15,727 | 491 |
| `c.zext.b` (`andi rd,rd,255`) | 12,754 | 5,328 |
| `c.lhu` / `c.sh` / `c.lh` | 18,602 | 1,309 |

Nothing in the libxul column is reportable as things stand and the gate
is right to keep it that way: it declares no Zcb, and suggesting an
instruction the target may not implement is advice that does not
assemble. What that column sizes is the other question -- `riscvlint -m
zcb` over a baseline build -- where 626 KB off one shared object is the
largest single figure this project has measured, and the largest thing
`-m` has to say about any binary in the corpus.

Go declares nothing at all, so the three-valued gate leaves it open and
its 29,762 are reported. Whether Go's linker would accept them is a
question the object cannot answer.

### The 705 in libQt6Core are two gaps in GNU as

402 of them are `not`, and 303 are `c.mul`. Both are the same shape: a
pair of spellings that assemble to the same instruction, one of which
GNU as compresses and the other of which it does not.

#### `not` against `xori`

Every site is `not rd,rd` with rd in x8-x15, left at four bytes in an
object that declares Zcb -- and the same binary contains 21 of the
compressed form, interleaved with them by address, so it is not a
per-object `-march` split.

Assembling both spellings settles it:

| source | GNU as | clang |
|---|---|---|
| `not a5, a5` | `9ff5` (2 bytes) | `9ff5` |
| `xori a5, a5, -1` | `fff7c793` (4 bytes) | `9ff5` |
| `andi a5, a5, 255` | `9fe1` | `9fe1` |
| `zext.b a5, a5` | `9fe1` | `9fe1` |

The two `not` spellings are the same instruction. GNU as compresses the
pseudo-op and not the `xori` it expands to; clang's integrated assembler
compresses both. The gap is specific to that pair -- `andi rd,rd,255` and
`zext.b rd,rd` are also the same instruction under two spellings, and
both assemblers compress both. So GCC emitting `xori rd,rd,-1` rather
than `not rd,rd` costs two bytes a site, and that is the entire C++
residue on a Zcb target.

A binary cannot tell the two spellings apart -- they assemble to the same
four bytes -- so the check reports the site and the reader takes it up
with the assembler.

#### `mul rd,rs1,rd`

`c.mul` is `rd = rd * rs2'`, and multiplication commutes, so either
source may be the destination:

| source | GNU as | clang |
|---|---|---|
| `mul a0, a0, a1` | `9d4d` (2 bytes) | `9d4d` |
| `mul a0, a1, a0` | `02a58533` (4 bytes) | `9d4d` |

clang swaps the operands to fit the format; GNU as does not try. That is
303 of libQt6Core's findings, 956 of Go's, and 18,943 of libxul's.

`candscan` had this wrong: its probe required the destination to be the
*first* source, so it undercounted every corpus by the commuted form.
The check found what the mining tool missed, which is the first time
that has happened in this direction -- and it only happened because the
two are separate implementations of the same rule rather than shared
code. The probe now carries the corrected rule and the two agree form by
form on every binary in the corpus.

### The 181 in uutils are one binary with two targets

uutils declares `zcb1p0` and still has 181 shrinkable sites, mostly
`c.lbu` and `c.sb`, where the other four Rust binaries have none. GNU ld
merges `Tag_RISCV_arch` by taking the union of extensions, so a declared
extension means *some* object used it, not all of them. The shape of the
residue -- byte loads and stores -- points at C compiled through cc-rs,
which does not inherit the target features rustc passes to LLVM.

Worth remembering wherever the arch gate is read as a property of a
whole binary: it is a property of the loudest object in it.

### The gate

`RISCVLINT_EXT_ZCB` is read from `_zcb` in `Tag_RISCV_arch` and is
settable with `-m zcb`. It is also the first extension gated here that
tells `rva22` and `rva23` apart -- Zcb missed RVA22's ratification window
and is mandatory in RVA23U64 -- so the two profile names stopped
expanding alike when this landed.

## Constant chains, as the `-c` report measures them  [implemented]

Not a candidate check -- a report, armlint's `-c` ported. Recorded here
because it sizes a population the backlog never did, and because its
first version was wrong in a way worth keeping.

**Adjacency was the wrong model, by 147x.** The recognizer first
required a chain's steps to be consecutive. LLVM's scheduler batches
the `lui`s of several constants and completes them out of order and
sometimes into other registers, so libxul's `0x0f0f0f0f` read as 27
sites against a true 3,972. The sequence that makes it obvious, at
libxul 0x3267b2a, is a 64-bit SWAR popcount:

```
lui  a1,0x55555      four luis together: an adjacency rule closes each
lui  a2,0x33333      after one instruction, at 0x55555000 and friends,
lui  a3,0xf0f1       and bins all four as untallied one-instruction
lui  a4,0x1010       values
srai s0,s6,0x3f      unrelated work in the middle
addi s1,a1,1365      a1's chain completes into *s1*
addi a2,a2,819       this one completes in place
```

One chain per register now, closed when its value is first read, and a
step may write a register other than the one it reads. Two iterations
were needed and the middle one was worse than either end: dropping the
source register on a cross-register step lost 23% of the mask chains,
because `addi rd,rs,imm` reading a built constant is as often an
address computation *using* it as a completion *of* it, and nothing in
the instruction says which. Keeping the source in flight counts both,
at the price of counting shared instructions under each.

**Held to an oracle that needs no recognizer.** `lui rd,imm20` is one
word per rd, so the encoding can be counted directly:

| mask | census | `lui` encodings | |
|---|---:|---:|---|
| libxul `0x55555555` | 3,976 | 4,007 | -0.8% |
| libxul `0x33333333` | 3,972 | 3,983 | -0.3% |
| libxul `0x0f0f0f0f` | 3,969 | 3,972 | -0.1% |
| debian-libllvm22 `0x0f0f0f0f` | 3,107 | 3,109 | -0.1% |

The residual is the right sign: a `lui` whose completion never arrives
is counted as a one-instruction value rather than guessed at.

**Composition is followed too.** A register-register `add` or `or` of
two registers both holding chains in flight joins them, which is how
RISCVMatInt builds a 64-bit value out of halves. Unlike the `addi`
case there is nothing to guess -- the sum or union of two known
constants is a constant -- so both sources close without being counted
and their instructions are charged to the value they were built for.
Where both halves grew from the same root instruction, which is what a
cross-register step leaves behind, the larger count is taken rather
than the sum: adding them would charge the shared `lui` twice.

That is what makes a 64-bit constant visible as itself. libxul's
`0x5555555555555555` reported as `0x5555555500000000` before it, and
the split is now 2,867 chains reaching the full 64-bit mask against
1,109 that stop at `0x55555555` -- 3,976 against the 4,007 `lui`
encodings, so the accounting still reconciles after the change. The
64-bit popcount is the expensive one and it was the invisible one.

Still not followed: anything else combining two known values -- `sub`,
`xor`, `and`, a shift by a register. They barely appear in
RISCVMatInt's output, and each one added is another chance to absorb an
instruction that was *using* a constant rather than building one.

### What the corpus builds

| object | materializations | chains of 2+ | insns | distinct values |
|---|---:|---:|---:|---:|
| libxul | 2,697,870 | 379,129 | 852,794 | 29,031 |
| debian-libllvm22 | 1,465,226 | 127,162 | 291,274 | 21,142 |
| ubuntu-libllvm22 | 1,376,978 | 69,045 | 149,950 | 19,581 |

The last two rows are the same source at the same release, so the
difference between them is mostly what RVA23 removes: 58,117 fewer
multi-instruction chains, because `cpop` replaces a dozen instructions
and four masks, `zext.w` replaces a shift pair, and the Zb families
replace idioms that needed a mask built first.

The costliest values are diagnostic on sight, which is the argument for
the report existing. libxul: the sign bit 27,954 times, then values
shaped `0xfff?800000000000` -- SpiderMonkey's NaN-boxed JSVal tags --
and `0xffffffff80004005`, `NS_ERROR_FAILURE`, 6,434 times.
`0x101010101010101` 5,199 times is the 64-bit popcount's sum
multiplier, which only became visible as itself once composition was
followed.

### Why none of this became a check

A chain is not a finding. `lui`+`addiw` is the shortest way to build
`0xaaaaaaab` and riscvlint has nothing shorter to suggest; what the
report says is that the *source* builds the same thing thousands of
times, which is a compiler or a program question rather than a
peephole. The rebuild figure is the closest thing to actionable and it
is explicitly not a miss count: proving a rebuild unnecessary needs
dominance and liveness over the whole function, which no check here
has.

What the report did earn is the popcount candidate below, which it had
first buried and then, once the recognizer was right, reopened.

## Literal pools, as the `-l` report measures them  [implemented]

Not a candidate check -- a report, armlint's `-l` ported; see
[modes.md](modes.md#literal-pools--l---literals). Over Debian 13's
binaries it found two populations a check could take up:

* **A string literal's bytes loaded one at a time.** `mold` loads
  5,001 single characters with `lbu` from `.rodata`, `'_'` 521 times
  from 185 entries, and `bash` and `rust-analyzer` do the same on a
  smaller scale. `li` builds each in one instruction where the load
  takes `auipc` + `lbu` and a data access. Not yet traced to the
  compiler pass that emits it.
* **LLVM pooling 64-bit integers.** 5,240 of `libLLVM`'s 5,737
  integer loads read a value `li` needs six or more instructions for,
  which is LLVM's policy: pool when building takes more than the load
  latency plus one. The literal-pool benchmark says that pays while the
  pool stays in L1 and loses from L2 on the X60, so whether a check
  should say anything depends on the core.

## Correctness audit, as `-a correctness` measures it  [implemented]

Two of armlint's correctness checks with a RISC-V shape: a read of a
scratch register an indirect call left undefined, and a return that
leaves sp or a saved register wrong; see
[modes.md](modes.md#correctness-audit--a-correctness). Over 7,079 ELF
files from Debian 13 and Alpine 3.25 the first version reported 41
files, every one wrong: calls through a pointer or the GOT that do not
return, walks past `ebreak` and `unimp`, and OCaml's 8-byte frames.
With those handled it reports none, having followed 2,741,251
indirect calls and judged 950,718 returns.

Not yet done: armlint's `.eh_frame` check, which holds the unwind
tables to the prologues, and the floating-point registers.

## Linkage census, as the `-k` report measures it  [implemented]

Not a candidate check -- a report, armlint's `-k` ported; see
[modes.md](modes.md#linkage-census--k---linkage). Ported expecting
calls through the PLT to a library's own functions, as armlint found
in Debian's libcrypto, and the corpus has almost none: 1,577 of
1,462,388, all but one in Firefox's small libraries. What it has
instead is in the GOT, 468,460 loads over 108 million instructions:

* **The stack guard, 240,314.** One `auipc` + `ld` a protected
  function to find `__stack_chk_guard`, before the load of the guard
  itself. A guard at an offset from tp would need neither.
* **A symbol the library defines, 99,320.** All but 4,164 in the
  three libLLVM builds: vtables and analysis keys left preemptible.
  Each is a load where `auipc` + `addi` would do, and the remedy is
  the build's (`-Bsymbolic`, or visibility). 2,876 are of a symbol
  the link had already bound, found by the address in the slot.
* **An address no symbol names, 60,540.** The slot holds a local
  address, so nothing about preemption asks for the load. All are
  relative relocations, none an indirect function: the compiler could
  not tell the symbol was local and the link bound it without
  removing the load. 48,903 are in the three libLLVM builds, mostly
  tables in `.data.rel.ro`; the Rust binaries' 4,758 and libxul's
  4,513 are mostly function addresses stored to memory. The binaries
  are stripped, so the targets go unnamed.

The first version, a probe outside the tree, paired an `auipc` only
with the instruction after it and found 419,307 loads; following the
register finds the tenth that the scheduler split.

## Shrink-wrap audit, as `-a shrinkwrap` measures it  [implemented]

armlint's audit: a return that some path from the entry reaches
having saved one of s1-s11 and used none of them; see
[modes.md](modes.md#shrink-wrap-audit--a-shrinkwrap). 30,594 returns
in 30,362 functions over the corpus as it is now fetched, 108,171,106
instructions, naming 93,250 registers -- each an `sd` and an `ld`,
RV64 having no store pair. libxul.so is 17,742 of them, 499 per
million instructions; Qt6Core is 21 per million and Go, which keeps
no register across a call, none. Fourteen read by hand, all real.

The first version, a probe outside the tree, reported 29,945 and
differed in two ways the corpus showed mattered:

* *A block reached from outside the region.* Started as nothing known,
  it emptied the saved set wherever it joined a path from the entry,
  and a jump table's targets join many exits: 756 findings more when
  it constrains nothing instead, and those read were real -- among
  them the fd function that saves s0-s11 for an empty slice.
* *s0 as a base.* Counting every access through s0 as a save or
  restore took `mv s0,a0 ; ld s1,0(s0)` in libmozsqlite3 for a
  restore. s0 is a base now only after `addi s0,sp,K` on every path.

With those, and a path ended at a write of sp by other than an
immediate, the probe's 30,701 (29,945 and the 756) became the
audit's 30,594.

Not yet done: fs0-fs11, exits by tail call, and the weight of the
early path, which needs a profile per branch rather than per return.

## Measured and rejected

Worth recording so nobody re-derives them from intuition.

### LR/SC compare-and-swap loop -> Zacas `amocas` -- 9,459, and in no profile

armlint's `-m lse` row asked to the ISA RISC-V has. The A extension
carries `amoadd`/`amoand`/`amoor`/`amoxor`/`amomin`/`amomax` and **no
compare-and-swap**, so every CAS in a riscv64 binary is an `lr`/`sc`
retry loop. Zacas adds `amocas.w`/`.d`.

The shape, from ripgrep 0x70a5a and repeated almost verbatim thousands
of times:

```
1: lr.d.aq  a3,(a0)
   bnez     a3,2f        # expected zero: someone else holds it
   sc.d.rl  a4,a1,(a0)
   bnez     a4,1b        # spurious failure: retry
2:
```

`compare_exchange(p, 0, a1)`, which `amocas.d a3,a1,(a0)` does with no
retry and no backward branch. Four instructions and a loop become two
and a branch.

Sized by classifying every `lr` site's forward window out to the `sc`:
a compare-and-branch-out before the store is a CAS, an ALU op with no
compare is a fetch-op, and the branch after the `sc` is the retry. Four
objects, one per toolchain plus the baseline C++ one, which is as far as
this needed to go -- the shape turns out to be uniform.

| object | lr sites | CAS-shaped | fetch-op | no `sc` nearby |
|---|---:|---:|---:|---:|
| libxul | 8,656 | 8,625 | 31 | 0 |
| go compile | 6,161 | 381 | 1 | 5,779 |
| libQt6Core | 283 | 283 | 0 | 0 |
| ripgrep | 170 | 170 | 0 | 0 |

In the C++ and Rust objects every single `lr` is one shape or the
other, with nothing unclassified: these are compiler-emitted atomics
and there is no hand-written variety to account for.

**Go's column is the one worth keeping.** 5,779 of its 6,161 `lr`
instructions have no `sc` within thirteen instructions, because they
are not retry loops at all:

```
142f0: lr.w.aq a0,(a0)
142f4: ret
```

That is `runtime/internal/atomic.Load` -- a load-reserved used as an
acquire load, taking a reservation it never uses. It explains the
corpus-wide asymmetry that made this candidate look bigger than it is:
37,248 `lr` against 14,234 `sc`, which reads as "thousands of loops
with no store" until you look. Whether `lr.w.aq` is a worse acquire
load than `lw`+`fence r,rw` on real hardware is a microarchitectural
question this tool cannot answer and has no business guessing at, so it
is recorded rather than sized. Note it would be a Go-toolchain finding,
not a compiler-peephole one.

**It is not written, and the gate is the first reason.** Zacas is in no
RVA profile: zero occurrences in `RISCVProfiles.td`, and `RVB23U64`
does not carry it either. No corpus object declares it. Every other
gated check here names an extension some profile mandates, which is
what makes `-m rva23` a question worth asking -- "what would rebuilding
for RVA23 buy me". `-m zacas` would answer a question no profile asks,
which is armlint's `-m cssc` position, except that cssc at least has
cores that implement it.

The second reason is the shape. Every check that ships is a pair, a
window lookup, or one instruction plus a liveness walk. This is a
*region*: four instructions spanning a backward branch, needing the
retry branch verified to target the `lr` and no side entry into the
middle. And the rewrite is a judgement rather than a transcription --
it moves which register holds the expected value, and `lr.aq`+`sc.rl`
-> `amocas.aqrl` is a decision about ordering rather than a
substitution.

**The 31 are the more interesting number.** Those are fetch-op loops
whose body is a single `add`/`and`/`or`/`xor`/`sub` -- exactly what the
A extension's AMOs already do, at RVA20 baseline, with no `-m` needed.
That is armlint's fetch-op row, and against libxul's own 123,561 AMO
instructions it is 0.025%: the compilers emit the atomic directly, and
what is left is the handful of places they could not. Sized, and too
small to write.

### Redundant mask after a zero-extending load -- 1,354

`lbu` already zero-extends, so `andi rd,rd,255` after it is dead. The
pair family "load then extend" counts 136,309 across the corpus -- but
with the mask value applied, only 1,360 are actually redundant, 1,354 of
them in C++ and Rust. The rest are masks after `lb`/`lh` (which
sign-extend, so the mask does real work: 6,045) or masks other than 255.
A check written off the 136,309 figure would have been wrong 99.0% of
the time.

### Consecutive register moves -- 1,355,450 in C++/Rust

The second largest pair family, 2.5% of all pairs, and almost all of it
is argument shuffling that is doing real work. The sound subset is the
dead `mv` already counted under 2. Ranking off pair frequency would put
this near the top of the backlog.

### `auipc`+`addi` address materialization -- 875,853 in C++/Rust

PC-relative addressing genuinely costs 8 bytes. gp-relative relaxation
only reaches +/-2KB around `__global_pointer$`, nowhere near this
population.

### Move coalescing -- 192 of 73,017

`op rd,...` immediately followed by `mv rt,rd` folds to `op rt,...`
whenever rd is dead after the move. The shape is common -- 73,017 sites
in C++ and Rust with the producer's value used exactly once -- and the
population is essentially zero: 192 fold, 15,693 are provably live, and
57,132 come back UNKNOWN because the walk stops at the call or the
return that follows.

The UNKNOWNs are what make this worth recording. Run again with the
LP64D convention asserted, 69,611 of them turn **live**, not dead: the
moves are argument set-up, and the producer's register is read again or
is itself an argument. Only 691 become folds. So this is the
`mv`-after-`mv` rejection reached from the other direction, and it also
says something reassuring about the checks that do ship -- where the
ABI-agnostic walk declines, it is usually hiding a live value rather
than a finding, so no `--abi` flag is being left on the table.

The verdict held through a corpus that tripled the shape count: 0.32% of
shapes folded then and 0.26% fold now.

Go behaves the same way: 7,792 folds against 60,085 ABI-live.

### The Zbb, Zbs and Zcb idioms -- 1,025 on an RVA23 target

Every shape below is a one-instruction rewrite the target's declared
extensions permit, and GCC and LLVM have already taken all of them.
Measured with `candscan` so the operand conditions are applied. The
first column is the C++ and Rust members that declare the extensions --
libLLVM, libQt6Core and the Rust binaries -- and the second is the whole
C++/Rust cohort, which is that plus the nine Debian Firefox objects that
declare none of them:

| idiom | RVA23 | all C++/Rust | Go |
|---|---:|---:|---:|
| `slli`+`srli` (equal shift) -> `zext.h` | 0 | 6,074 | 9,522 |
| `slli`+`srli`+`or` -> `rori` | 0 | 1,068 | 7,690 |
| `slli`+`srai` -> `sext.h` / `sext.b` | 0 | 6,607 | 2,562 |
| `not`+`and`/`or`/`xor` -> `andn`/`orn`/`xnor` | 38 | 15,747 | 2,774 |
| `srli`+`andi 1` -> `bexti` | 48 | 166 | 295 |
| `zext.w`/`slli.uw` + `add` -> `add.uw`/`sh#add.uw` | 44 | 44 | 0 |
| `li` of a mask + `and` -> `zext.h`/`andi` | 9 | 42 | 4 |
| 4-byte encodings a Zcb form would spell in 2 | 886 | 356,495 | 29,762 |

The middle column is the whole argument for keeping a baseline member in
the corpus, and it is why the first column is the one this entry is
about: a rejection reads "the compilers already do this" only where the
compiler was allowed to. The `zext.w`/`slli.uw` row is the one that does
not move, because an object with no Zba has no `slli.uw` to begin with.

The Zcb row has its own section above; on a baseline target it is
320,550 in libxul alone, and the 886 here is 705 in libQt6Core and 181
in uutils, which turned out to be two gaps in GNU as and one binary with
two targets rather than anything a compiler chose.

The Go column is not the same finding. Go emits no `.riscv.attributes`
and its assembler does not select Zcb, so those rows are the toolchain's
own compression and extension selection -- the entry under "Missed
compression" -- rather than a peephole either compiler missed.

The C++/Rust Zcb residue is 705 sites and all of it is `c.not` and
`c.mul`; `c.zext.b`, `c.sext.b`, `c.zext.h`, `c.sext.h`, `c.zext.w`,
`c.lbu`, `c.lhu`, `c.lh`, `c.sb` and `c.sh` come back at zero on targets
that declare the extension. That matches the earlier `c.mv`/`c.li`
census: RVC selection is an assembler pass and GNU as takes it wherever
it is legal, with two gaps.

### `slli rd,rs,a` + `srli rd,rd,a` with a >= 53 -> `andi` -- 2

The obvious sibling of the `zext.w` check: an equal shift pair keeping
64-a low bits is an `andi` whenever the mask fits a 12-bit immediate,
needing no extension at all. It was 0 in all three corpora and is now 2,
both of them in uutils and both writing a third register. Compilers emit
the `andi` directly. Worth recording because the shape looks like it
should be there and the `zext.w` result invites the generalisation --
and 2 sites in 73 million instructions is the same answer as 0. A JIT
answers differently: the JetStream corpus has 17,097, and they are
check 45.

### `li` of a small constant feeding an op with an immediate form -- 942

`li rd,C` then `add`/`and`/`or`/`xor`/`slt`/`sll` reading it, where the
immediate form of the op would do both. 942 in C++ and Rust, 0 in Go.
The JetStream corpus estimated 20,743 and check 44 reports 1,738.

### Address re-materialization -- 39

The same `auipc`+`addi` symbol address built twice in one region with
the first copy still in a live register. 39 in C++ and Rust, 441 in Go.
Linker relaxation and the compilers' own CSE have this covered.

### `addi` chaining, once the frame-pointer idiom is removed -- 212

`addi rd,rs,i1` + `addi rd2,rd,i2` folds to one `addi` when the sum fits
a 12-bit immediate. 27,903 sites in C++ and Rust look like this and
27,691 of them are candidate 8 in a region-local disguise; what is left
once that is subtracted is 212. Copy propagation into an addi source
(`mv` first) adds 4,244 more, with another 1,416 in Go.

This is the shape that led to candidate 8, and it is the reason the
`sp restore from fp` split exists in `candscan` at all: read as one
family the number is large and unremarkable, and split on what the
second instruction writes it is one dominant idiom plus nothing.

### A branch on zero around a zeroing -> Zicond `czero` -- 487

From corsix.org's "RISC-V Conditional Moves": `li rd,0; beqz rc,L;
mv rd,rs; L:` is `czero.eqz rd,rs,rc`. `candscan` counts the adjacent
shapes with no side entry: `bnez rc,L; li rd,0` (one `czero`), the same
after `mv rd,rs` (one), `li rd,0; beqz rc,L; mv rd,rs` (one), and with
another pure op in place of the `mv` (the op and a `czero`). The two
surveys' 121 non-module binaries each:

| | Ubuntu 26.10, RVA23 | Fedora 45, rv64gc |
|---|---:|---:|
| `czero` already emitted | 364,145 | 1 |
| `bnez rc,L; li rd,0` | 310 | 886 |
| `li rd,0; beqz rc,L; op rd,...` | 147 | 1,007 |
| `li rd,0; beqz rc,L; mv rd,rs` | 5 | 245 |
| `mv rd,rs; bnez rc,L; li rd,0` | 4 | 12 |
| rd == rc, a nop or one `li`/`mv` | 21 | 15 |
| bytes saved | 548 | 1,900 |

Ubuntu's column is the miss: 487 sites in 206M instructions, half of
them in binaries built without Zicond (libnode 146, the snap's libxul
55) or by Go (114), whose toolchain emits 10 `czero` in all. GCC misses
about 20 per `cc1` against some 9,000 it emits. Fedora's column is what
an RVA23 build would take, and a compiler targeting it does that
already. Most two-instruction sites are `c.beqz` + `c.li`, the size of
one `czero`, so they save a branch and no bytes.

Two-register selects stay out: check 42 found Zicond makes them longer.
The post's caveat is worth keeping for any check: a branch orders every
later store after the load behind its condition, and `czero` does not.
C never promised that ordering; a kernel's control dependencies rely on
it.

### LR/SC loops outside the constrained form, and the stack below sp -- 4 and 2  [the first implemented as `-a lrsc`]

Two correctness audits rather than rewrites, sized before either was
written. The spec guarantees an LR/SC loop eventually succeeds only if
it is at most 16 sequential instructions, base I between `lr` and `sc`
and in the retry code, with no load, store, `jalr`, fence, system
instruction or backward transfer but the retry. The psABI has no red
zone and aligns sp to 16 bytes at a call. `candscan` pairs each `lr`
with the next `sc` and its retry branch, and tracks `addi sp,sp,K` and
sp-based accesses linearly. The two surveys' 126 binaries each:

| | Ubuntu 26.10 | Fedora 45 |
|---|---:|---:|
| `lr` | 62,386 | 63,690 |
| retry loop, constrained | 39,525 | 40,484 |
| backward conditional branch between `lr` and `sc` | 8,641 | 8,969 |
| loop over 16 instructions | 4 | 4 |
| `lr` with no `sc` | 14,216 | 14,233 |
| store below sp, reserved within 8 | 68,824 | 68,349 |
| `addi sp` not a multiple of 16 | 121,980 | 120,124 |
| call with sp misaligned | 57,997 | 57,017 |
| load below sp | 14 | 19 |
| store below sp, never reserved | 2 | 0 |

The four long loops are libnode's: V8's sub-word compare-exchange, 18
instructions from `lr.w` to the retry, with 20 more at exactly 16. The
backward branch is the compare-fail exit to a label ahead of the `lr`,
WebKit's and libxul's for the most part; no `sc` runs when it is taken,
so it is not a retry that could starve. Every unpaired `lr` is Go's
atomic load, `lr.w.aq a0,(a0); ret`. No pair has a load, a store, a
`jalr`, an instruction outside base I, or an `sc` of another width or
address.

The stack rows are conventions, not bugs. Go stores ra below sp and
then reserves, moves sp by 8, and takes signals on another stack; the
rest of the alignment rows are libnode's, V8's builtins pushing 8 bytes
at a time. What is left is Ubuntu's libmozjs, two loops incrementing a
counter at `-0x70(sp)` with nothing reserved; the loads in libxul, of which the three in the corpus copy are a
`LinkedList` sentinel on the stack, read as an element at `-8(sp)` on
a path its sentinel flag never takes; and four in each Go runtime,
around raw syscalls.

The libmozjs loops are ICU's `DateIntervalInfo::parseSkeleton`,
`++skeletonFieldWidth[(int8_t)skeleton.charAt(i) - 0x41]`. `charAt`
returns 0xffff past the end, which is index -66 of an array at
`152(sp)`, and GCC kept that arm of the bounds check with the address
folded. `i < length()` is the loop's own condition, so it never runs.

The stack probe did not become an audit: it needs Go and V8 excluded
to say anything. The LR/SC one did, as `-a lrsc`, once V8's four turned
out to be a loop worth fixing there: it leaves the exit branch alone and
reports those four. It also reported a spin lock in the corpus's
libxul, SpiderMonkey's `MonotonicNow` at 0x6b83d16, which turned out
sound: LLVM merged the wait loop's back edge into the compare-fail
exit, so `lr.w.aq; bnez` goes back to the `lr` itself, and no `sc` runs
when it is taken. A backward branch now counts only when it lands after
the `lr`.

Over JetStream 3's JIT code it reports nothing, and there is next to
nothing for it to read: V8 at c4b5aac99ee emits six `lr` in 33,928,246
instructions, all five-instruction constrained loops, and SpiderMonkey
at 84642cd6b003 none in 59,912,946, Wasm included. V8's long loops are
in its builtins, which the dump does not print.

### The guides' other recommendations -- six shapes, none worth a check

The ISA manual's non-normative advice and RISE's RISC-V Optimization
Guide were read for recommendations a binary can be checked against
that riscvlint did not already cover. Two became checks, entries 56 and
57. The other six were sized with a throwaway probe over the package
corpus and the two JetStream dumps, and, where the question was the
hardware's, on the K3's X100:

| recommendation | package | V8 | SpiderMonkey |
|---|---:|---:|---:|
| `mulh[[s]u]` then `mul` of the same sources, adjacent, so a core can fuse them: pairs not so | 1,767 of 6,836 | 2 of 2 | 2 of 2 |
| `div[u]` then `rem[u]`, likewise | 88 of 111 | 0 of 37 | 0 of 90 |
| `auipc rd,0` rather than `jal rd,.+4` to read the pc | 24 | 0 | 0 |
| no frm write around operations that could carry a static rounding mode | 0 | 0 | 0 |
| no jump through ra or t0 that is not a return, which pops | 24 | 0 | 2 |
| no return through another register, `ld rX,0(sp)` ... `jr rX`, which leaves its entry | 258 | 0 | 3 |

The multiply pair is the only one with a population, and it is mostly
clang's and rustc's: libxul 692, the clang-built libLLVMs 363 and the
Rust tools 529, against 62 in Debian's GCC-built libLLVM. The common
shape is an overflow check that computes the low half first and then
the high half into one of the sources, libxul's `mul s10,s0,s9; mulhu
a0,s0,s9`. Go's `bits.Mul64` is in the fusible order 98% of the time.
But on the X100 eight multiplies cost eight cycles in every order --
`mulhu` then `mul` of the same sources, the reverse, the sources
swapped, or two unrelated products -- so it fuses none of them, and
LLVM's RISCVMacroFusion.td has no such pair for any core. A check would
report a fusion no measured or modelled core performs. The division
pair is a tenth the size, and V8's and SpiderMonkey's are all in order
already.

The rest are too few. The frm row is zero outside SpiderMonkey, whose
546 writes are of fcsr, clearing the flags around a conversion it then
tests, with no dynamic-rounding operation between. The two
return-address-stack rows came out of entry 55's probe, and
SpiderMonkey's two jumps through t0 are in its trampolines: the
bailout tail's jump into Baseline code and the debug-mode OSR handler's
jump to the resume address.

## The JetStream corpus -- V8's riscv64 JIT, 37,896,111 instructions

A corpus of a different kind: not what compilers wrote into packages
but what a JIT wrote into memory. V8 main (5dba721424b, 2026-10-30,
built without pointer compression, which is riscv64's default) ran
JetStream 3 on a SpacemiT K3 with its code printers on, and the tools
under "Mining tools" in tools.md turned the listing into 34 ELFs of
66,216 code objects: 34,688 Sparkplug (BL), 24,698 Maglev (ML), 3,813
TurboFan (TF), 3,016 regexp (RE) and a few hundred wrappers the dump
does not name (UN). By instructions that is BL 11.77M, ML 19.65M, TF
4.41M, RE 2.00M and UN 0.07M. The ELFs carry no relocations -- the
dump's own relocation table is a sidecar, `code.relocs`, which
`tools/v8_analyze_findings.py` reads afterwards -- so every check sees
the bytes the processor executes.

`tools/v8_corpus_mine.py` mined it: objdump over every part, a set of
shape detectors, and a census of abstracted instruction trigrams per
tier, so that the shapes nobody thought to ask about rank next to the
ones somebody did. Its figures are raw-column figures in the sense the
top of this file uses -- a scan's count before a check's own operand,
reach, side-entry and liveness conditions -- and each one that becomes
a check is expected to come in under its estimate. Where the miner
overlaps a check it agrees: it counts 2,517 `slli 32`+`srli 32` pairs,
which is to the digit what check 3 reports over this corpus.

| # | opportunity | estimate | where | status |
|---|---|---:|---|---|
| 36 | `auipc rd,hi` + `jr lo(rd)` to a target inside `j`'s reach | 1,116,777 | ML 703K, TF 224K, BL 111K, RE 73K | **implemented**, 720,121; fixed in V8 |
| 37 | a constant built in more instructions than `li` needs | 558,869 | ML 404K, TF 83K, BL 49K, RE 21K | **implemented**, 562,957 |
| 38 | an instruction with no architectural effect | 812,586 | ML 764K | **implemented**, 812,586 |
| 39 | a conditional branch whose target is an unconditional jump | 177,202 | ML 137K, TF 17K, RE 14K | **implemented**, 165,318 |
| 40 | pushes one stack adjustment would do | 81,103 runs | ML 78K | **implemented**, 259,684 |
| 41 | `li rt,0` + a store of rt | 43,002 | BL 20K, ML 13K, RE 7K | **implemented**, 31,052 |
| 42 | a branch over a constant move that Zbb `max`/`min` does | 31,906 | ML | **implemented**, 28,292 |
| 43 | `li rc,0` + `beq`/`bne rx,rc` | 29,089 | TF 25K | **implemented**, 1,658; 2,436 following far jumps |
| 44 | an immediate operand materialized into a register | 20,743 | ML | **implemented**, 1,738 |
| 45 | `slli k` + `srli k`, k >= 53 -> `andi` | 17,097 | BL 12K, ML 5K | **implemented**, 17,097 |
| 46 | `and` with a materialized 0xffff -> `zext.h` | 1,499 | ML | **implemented**, 1,142 |
| 47 | a constant `fli` builds, built in an integer register and moved with `fmv` | 1,483 | TF | **implemented**, 312 |

38's figure is the miner's 1,259,133 less the 431,020 `ebreak` it
counted alongside them (a trap is an effect) and the 15,527 `nop`,
which this file already declines to report.

## 36. A far jump that `j` would reach -- 720,121 of 1,116,777  [implemented]

`auipc t6,hi` + `jr lo(t6)`: the jump with +/-2GB of reach, spelled in
eight bytes through a scratch register, where `j` reaches +/-1MB in
four. Not one of the 1,116,777 targets is outside that reach, and
1,099,260 land in the same function. It is candidate 1's shape with x0
for the link register, which candidate 1 declines on purpose: `jr`
does not write the auipc's destination, so folding needs that register
dead where control lands, and check_call_pair_to_jal asks no liveness
question. A check for this shape has to, and its walk starts at the
target rather than at the fall-through, since there is none.

V8 at 5dba721424b emitted it from `MacroAssembler::BranchLong` for
every branch to a label not yet bound once the code object's trampoline
pool had gone out, because a `jal` after the pool had no trampoline to
fall back on. The pool comes out within 4 KiB of the first pending
short branch, so that was most forward branches in most code objects:
Maglev's deopt exits and deferred code, TurboFan's out-of-line code.
683,166 of the pairs sit under a conditional branch that skips exactly
them, the inverted-condition spelling check 19 reads when the jump is a
`j`; a three-part sample puts 55% of those targets inside the branch's
own +/-4KB, where the three instructions are one, and the rest at
`bcc`+`j`. Folding the pair first is what lets check 19 see them.

What check_jump_pair_to_j reports: 720,121 of the 1,116,777 -- 426,516
Maglev, 135,370 TurboFan, 115,518 baseline, 40,284 regexp, 2,433
wrappers -- worth 2,880,484 bytes, 1.9% of the corpus's code. The
396,656 it does not report are the liveness walk's: a target that reads
the register first, or one where an indirect jump or a call comes
before any write to it, where the walk answers UNKNOWN and only DEAD
licenses a rewrite. In Maglev the first instruction of a deopt exit is
usually a `li` into another register followed by a call, and the walk
treats a call as possibly reading its arguments; t6 is not one, so most
exits pass, and the ones that do not are the ones that jump on.

### Fixed in V8 b3ea9977c24

V8 b3ea9977c24, "[riscv] Keep forward jumps short after the trampoline
pool" (2026-11-01, credited to riscvlint), emits a `jal` after the pool
and keeps it in reach with a far-jump pool that `bind_to` routes it
through when its label is further away. Over JetStream 3 at
c4b5aac99ee, 33,928,246 instructions, the check reports 182,253.
122,181 are `auipc t6,0; jr t6`, unused trampoline-pool slots that jump
to themselves; a sample of the rest is slots in use and switch-table
entries. Both are fixed-size by design, as the V8 commit says of the
jumps it left.

The conditional half is left. `Branch(Label*, Condition, Register,
const Operand&, Label::Distance)` never reads its `distance`, so after
the pool it still spells a conditional branch as the inverted branch
over `BranchFar`, now a `jal`. check_branch_over_jump reports 494,289 of
those in the same dump, and check_transfer_to_jump 170,709.

A d8 at c4b5aac99ee with counters in that fallback and in `bind_to`
(code unchanged; the `RootIndex` overload made to pass its `distance`
on) ran the same JetStream 3 suite, whose dump check_branch_over_jump
puts at 491,537. The fallback ran 658,738 times for a forward label and
128,540 for a bound one out of reach, none of the latter `kNear`. 47,708
of the forward ones, 7.2%, were `kNear`; 47,676 of those bound within
+/-4KB of the branch, 47,674 within +/-256 bytes, and 32 further. Of the
611,030 `kFar`, 365,353 bound within +/-4KB. Honouring `kNear` would
leave out about 47,700 jumps, a tenth of the findings, and needs a
fallback for the 32. Within reach without the hint, 413,029 in all, is
78,508 short of the findings; the rest come from elsewhere,
unattributed.

## 37. A constant built in more instructions than `li` needs -- 562,957  [implemented]

A chain of `lui` or `li` followed by `addi`/`addiw`/`slli`/`ori`/`xori`
on one register, longer than the plain RV64I recurrence needs for the
value it ends up holding: `lui`+`addiw` for a 32-bit value, otherwise
the high part recursively, `slli` by its trailing zeros plus twelve,
and an `addi` for the low twelve bits. 554,655 are six where four
suffice, and all of those are V8's fixed-length load of a 48-bit
builtin or code address: `lui`, `addi`, `slli 11`, `ori`, `slli 6`,
`ori`, the last `ori` by zero when the address ends that way. 402,172
of them feed a `jalr`: a builtin call is seven instructions on this
port. 2,292 more are six where three suffice and 1,922 are two or three
where one or two do.

The sequence is the length it is so that `set_target_address` can
patch any 48-bit value into it, which is a property of the JIT rather
than of the constant, and a check reports the constant. In an unlinked
object the same shape carries HI20/LO12 relocations and its immediates
are placeholders, which riscvlint_is_relocated already handles and
leaves the check nothing to say about them; over a linked object it is
a measurement of the compiler's `li`.

What check_long_li reports: 562,957 chains worth 4,488,784 bytes, 3.0%
of the corpus's code -- 407,910 Maglev, 85,201 TurboFan, 48,735
baseline, 21,056 regexp, 55 wrappers. By what the value needs: 554,655
four instructions, 2,292 three, 1,288 two and 4,722 one, the last being
pairs such as `lui a5,4; slli a5,a5,4` for what `lui a5,0x40` holds.
The check and the miner agree to the digit on the 554,655 and differ
only on the short pairs, where the check sees 4,722 that one instruction
holds and the miner's grammar saw 772. The replacement is priced at the
chain's own encoding class, four bytes an instruction here since V8
emits no compressed instruction, so a six-for-four site saves eight.

Since entry 54 the reference is LLVM's planner rather than the
recurrence, and the figures above are the recurrence's; entry 54 has
the planner's over this corpus, which had to be dumped again.

## 38. An instruction with no architectural effect -- 812,586  [implemented]

Three spellings make it up. `lui zero,0x54321`, 425,026: the second
half of `Assembler::stop()`, which is `ebreak` followed by a `lui` into
x0 carrying a stop code for the simulator, emitted by `Trap()` after
every Maglev deferred block -- eight bytes on hardware, which decodes
neither as anything. `mv sp,sp`, 206,424: `addi sp,sp,0` from
`MultiPush` and `MultiPop` handed an empty register list around a call.
`ori t6,t6,0`, 181,136: the last instruction of the fixed load above
when the low six bits of the address are zero. Check 5 reports a dead
definition and these are not dead -- `sp` is live and x0 is not a
register -- so none of it is reported today.

`nop` stays unreported, for the reason given under the compression
check: alignment padding exists for its width. The forms here have no
such alibi. The `lui` into x0 is a hint encoding by the ISA's own
reckoning, and the ones in this corpus are markers the JIT reads back
through its own disassembler, which is the JIT's business to keep. The
two hint families the ISA has assigned to writes of x0 -- Zicbop's
prefetches, `ori x0,rs,imm`, and Zihintntl's `add x0,x0,x2..x5` -- are
left alone, since a processor that implements them does act on them.

What check_no_effect reports: all 812,586, to the digit what the miner
counted once `ebreak` and `nop` are set aside, worth 3,250,344 bytes,
2.1% of the corpus's code -- 763,931 Maglev, 27,568 TurboFan, 18,700
baseline, 2,250 regexp, 137 wrappers. One encoding needed a gate on the
way in: Capstone prints `auipc x0,imm` as `lpad`, because that is what
it is -- Zicfilp's landing pad, which an object built for that
extension relies on -- so the check reports it only where the declared
architecture positively lacks Zicfilp, and never where the architecture
is unknown. V8's lacks it, and uses the encoding as its constant-pool
guard.

## 40. Pushes one stack adjustment would do -- 259,684  [implemented]

`addi sp,sp,-8` + `sd r,0(sp)`, again and again. `MacroAssembler::push`
on this port is exactly that pair, and Maglev's prologue calls it for
the context, the function and the argument count and then once per
tagged stack slot to zero it -- fully unrolled below sixteen slots, a
loop of eight above -- before a bare `Sub64` for the untagged slots.
The variadic `Push(r1, r2, ...)` in the same header adjusts once and
stores at offsets; the prologue does not use it. Baseline pushes each
argument just after loading it through s0, the interleaved form the
miner counted as 329,280 triples.

The fold is one `addi sp,sp,-total` at the first decrement, with every
sp-relative access in the run re-offset by what the decrements after it
would have subtracted: the same stores to the same addresses in the same
order, and only sp's intermediate values gone. So the run can carry
anything between its decrements that neither reads nor writes sp, which
is what admits baseline's loads. It ends at a side entry, a transfer, a
release, an access that stores or loads sp itself, or a total past one
`addi`'s reach, and a re-offset access must still fit its immediate.
Reported once, at the first decrement.

What check_push_run reports: 259,684 runs worth 2,093,116 bytes, 1.4%
of the corpus's code -- 523,279 `addi`s -- 129,227 baseline, 127,370
Maglev, 3,020 regexp, 67 wrappers. By adjustments: 148,192 of two,
55,306 of three, 24,740 of four, 12,063 of five and 19,383 of six or
more, the longest 22. It is the first of these checks to come in above
its estimate rather than under it. The miner counted runs of adjacent
pairs only, so every run with a load between its pushes -- all of
baseline's and part of Maglev's -- fell outside its 81,103, and a
prologue ending in the untagged-slot `Sub64` counted one adjustment
short. Regexp code agrees with it: 3,020 against 3,016.

## 41. Zero loaded for a store -- 31,052  [implemented]

`li rt,0` and then a store of rt, where `sd zero` stores the same bytes
and the `li` goes. In baseline code the accumulator is a0, so a bytecode
that loads zero followed by one that stores the accumulator to a
register is `li a0,0` + `sd a0,slot(s0)`, and the next bytecode's load
into a0 is what proves it dead.

The check collects every integer store of rt that follows before
anything else might name it, up to sixteen instructions with no side
entry or transfer among them, so a zero stored four times is one finding
and one `li`. rt must be dead after the last store, by the liveness
walk.

What check_zero_for_store reports: 31,052 sites rewriting 40,979 stores,
worth 124,208 bytes -- exactly the `li`s, since no store here is
compressed and none grows -- 18,695 baseline, 6,584 regexp, 4,743
Maglev, 969 TurboFan, 61 wrappers. 27,324 have one store and 3,014 store
the same zero four times. Against the miner's 43,002 stores the check
comes in under, and the shortfall is Maglev's and TurboFan's: there the
zero is usually stored or pushed as a call's argument, and the call
comes before anything redefines the register, which the liveness walk
treats as a possible read.

## 43. Zero loaded for an equality branch -- 1,658  [implemented]

`li rc,0` + `beq`/`bne` comparing rc with another register: `beqz` or
`bnez` on that register, with no `li`. The equality half of 31's shape
at zero, which no check had: Zibi leaves zero out of `beqi`'s range
because x0 already compares against it, so 30 never sees the pair, and
31 takes only the ordered comparisons.

What check_zero_eq_branch reports: 1,658 sites worth 8,154 bytes, every
one in TurboFan, 947 becoming `beqz` and 711 `bnez`; 761 of them give
back the branch's two bytes as well, where the register is one of
x8-x15 and the target near, priced as 31 prices its own. The conditions
are 31's -- the `li` immediately before the branch, no side entry into
it, neither relocated, the zero dead on both successors -- and the last
is where the population goes. Of the miner's 29,089, which allowed two
instructions between the `li` and the branch, 24,383 are adjacent, so
6.8% survive.

A sample part, code.elf.10, says why: 79 of its 906 adjacent pairs are
reported, and of the 827 declined, 165 reach an `auipc`+`jr` on the
fall-through before anything touches the register, 83 read the zero
again, 44 reach a call, and 388 leave through a `j` first, whose target
decides. The `jr` is V8's far jump, 36's shape, and the liveness walk
could not follow an indirect jump, so every liveness proof in this
corpus stopped at one. The target is in the two immediates, as
check_jump_pair_to_j computes it, and the walk now follows the pair;
the next section has what that bought, which is less than the 165
promised.

### Following the far jump -- 7,092 more over V8, 14,894 over SpiderMonkey

The walk takes `auipc rx,hi` + `jr lo(rx)` as a `j` to the address
the immediates name when it reaches the `jr` through the `auipc`. A
walk that starts on the `jr`, as one from a branch to it does, arrives
with anything in rx and still gives up, and neither half may carry a
relocation; check_jump_pair_to_j and check_transfer_to_jump share the
decoding. Nothing else about the walk changes: it used to give up at
the pair, so only an UNKNOWN can become DEAD or READ, and no finding
was lost anywhere.

Measured finding by finding against the binary without it, over the
JetStream dump taken again for entry 54 -- where this check stood at
1,649 rather than 1,658 -- the SpiderMonkey corpus and the package
corpus:

| check | V8 | bytes | SpiderMonkey | bytes |
|---|---:|---:|---:|---:|
| dead register definition | +3,315 | +13,260 | +2,848 | +11,392 |
| comparison a branch could have made | +1,833 | +7,332 | +194 | +912 |
| zero loaded for an equality branch | +787 | +4,062 | 0 | 0 |
| zero loaded for a store | +606 | +2,424 | +668 | +2,672 |
| copy its only reader could do without | +309 | +1,236 | +1,635 | +6,540 |
| base add foldable into memory offset | +96 | +390 | +7,567 | +30,872 |
| call through a scratch register foldable to jal | 0 | 0 | +1,456 | +5,824 |
| jump pair foldable to j | 0 | 0 | +474 | +1,896 |
| five others | +146 | +792 | +52 | +208 |
| total | +7,092 | +29,496 | +14,894 | +60,316 |

This check goes from 1,649 to 2,436, all TurboFan still, and the
dead-definition check gains a fifth. This entry first said the package
corpus does not move, and it does: regenerating the README table for
entry 55 found 755 more dead register definitions than the commit
before this walk -- 738 in C++ (libllvm20 219, libxul 204, Ubuntu's
libLLVM 22 158, Debian's 157) and 17 in Rust (uutils 10, ripgrep 7) --
and no other check moved. They are walks that follow a tail call,
`auipc t1` + `jr`, into a callee that overwrites the argument register
before reading it: ripgrep's `mv a0,a2; mv a1,a3` ahead of one whose
callee loads a0 from a2 and builds a1 from it.

### Why the 165 did not come back

In code.elf.10, 18,866 walk queries follow at least one far jump. 2.2%
of them end DEAD and 26.5% READ; 61.8% stop at a call, 6.1% at the
walk's bound on path starts, 2.5% at its instruction budget and 1% at
a return. 8,149 of the 11,651 calls are a block of identical `jal`s to
one stub -- V8's deoptimization exits -- and 3,016 are builtin calls
through `auipc`+`jalr`. The deoptimizer reads whatever registers the
frame state names, so UNKNOWN is the right answer there rather than a
gap in the walk -- the wall entry 44's constants hit, as it predicted.
The SpiderMonkey site traced by hand went the other way: its far jump
lands on an Ion out-of-line bailout, which writes t4 with the
snapshot's offset before anything reads it.

## 45. slli + srli foldable to andi -- 17,097  [implemented]

`slli rd,rs,k` + `srli rd,rd,k` with k of 53 or more: the low 64-k bits,
eleven or fewer, which `andi rd,rs,2^(64-k)-1` keeps in one RV64I
instruction. The package corpus has 2, and the rejection above says why
its compilers never produce more; V8 produces them because `DecodeField`
is `ExtractBits`, and `ExtractBits` is the shift pair wherever the field
sits, a field at bit 0 included. Testing for `pos == 0` and a size of
eleven or less there would take every site in this entry.

What check_slli_srli_to_andi reports: 17,097 sites worth 68,388 bytes,
the miner's figure to the site, every one written as one register
shifted in place. 12,011 are baseline's and 5,086 Maglev's. 14,135 keep
three bits -- `OsrUrgencyBits`, which baseline decodes at every
`JumpLoop` and Maglev in its deferred OSR attempt -- 2,134 keep seven and
828 keep ten, Maglev decoding fields of a byte and a word it has just
loaded. The `andi` is priced as `c.andi` where both shifts were
compressed and the mask fits six bits, which no site here is.

## 42. A branch over a move foldable to max or min -- 28,292  [implemented]

`li t2,K; blt t2,a5,1f; li a5,K; 1:` keeps a5 when it is above K and
gives it K otherwise: `max a5,a5,t2`, with the first `li` kept and the
branch and second `li` gone. Maglev's `Return` writes it to drop the
greater of the actual and formal argument counts --
`Branch(gt, actual, Operand(formal))` materializes the formal count in
the scratch register for the comparison, and the `Move` after it loads
it again -- where `Max` would do. The check takes the general shape, an
ordered branch over a move into one of the two registers it compared
from the other, so `mv` and `li rd,0` against x0 are moves as well, and
the four ordered comparisons give `max`, `min`, `maxu` and `minu` by
which register the taken branch keeps.

What check_branch_to_minmax reports: 28,292 sites worth 113,168 bytes,
28,237 Maglev's and 55 TurboFan's. All but 96 are the clamp, K from 1
to 18, 11,586 of them at 2; the 96 are `mv` forms, 49 `min` and 47
`max`. The rest of the miner's 31,906 branches over a `li` and 4,162
over a `mv` move into a register the branch did not compare, every one
of them in four sample parts. Of the 536 `li`s there, 528 clamp a
`sext.w` copy -- `sext.w t2,a1; bgez t2,1f; li a1,0`, where a1's upper
word need not match t2's and `max` would compare the wrong value -- and
8 are selects, `bltu s10,s11,1f; li s9,1`. A clamp whose a1 is already
sign-extended, as the `addw` before the one sampled leaves it, is
`max a1,a1,zero` after all; check 9's guarantee table could prove that,
and the check does not ask it. All 334 `mv`s are selects,
which Zicond's `czero` pair would make longer rather than shorter. The
892 over an `fsgnj.d` have no single instruction.

## 44. A constant loaded for an immediate operand -- 1,738  [implemented]

`li rc,K` and then register-register operations reading rc where their
immediate forms would take K: `add`, `addw`, `and`, `or` and `xor` with
rc on either side, `sub`, `subw`, `slt`, `sltu` and the shifts with rc
second, which become `addi`, `addiw`, `andi`, `ori`, `xori`, `addi -K`,
`addiw -K`, `slti`, `sltiu` and the immediate shifts. The walk is 41's,
so a constant read by two operations is one finding, and rc must be dead
after the last, or overwritten by it. The rejection above sized this
shape at 942 over the package corpus.

The miner's 20,743 are almost all Maglev's overflow-checked arithmetic,
`li a3,1; add t2,a2,a3; addw a4,a2,a3; bne t2,a4,deopt`. riscv64's
`Int32AddWithOverflow` asks for both inputs in registers, where arm64's
takes a right input that fits an add immediate with `UseAny` and x64's
any constant -- that is the CL. The check cannot prove those constants
dead: the `bne` leaves for an eager deopt exit, `auipc`+`jr` to a call into the
deoptimizer, which reads whatever registers the frame state names, and
a frame state is not in the instruction stream. Teaching the walk the
far jump would not change that.

What check_const_for_imm reports: 1,738 sites worth 6,952 bytes, 1,006
in code the dump does not name, 469 Maglev's and 263 TurboFan's. 993
subtract a small constant, every one in the unnamed code --
`li a3,7; sub a3,a4,a3` -- and 625 load zero for what is a copy:
Maglev's `li s1,0; sub t6,t1,s1` and TurboFan's `li a7,0; xor s1,a0,a7`,
reported in the `addi` and `xori` spelling. 98 are the overflow-checked
pair, 81 adds and 17 subtracts, where the W operation overwrites the
constant's own register and no liveness proof is needed.

## 46. A mask loaded for a zero extension -- 1,142  [implemented]

`lui t2,0x10; addiw t2,t2,-1; and a0,t1,t2` builds 0xffff in two
instructions to use it once, where Zbb's `zext.h a0,t1` is the `and`
alone. The check takes any mask of the low n bits too wide for `andi`,
built by a chain check_long_li would follow and then only anded with:
`zext.h` at 16 under Zbb, `zext.w` at 32 under Zba, and otherwise the
shift pair that keeps n bits, which still drops the materialization.
The uses are 44's walk, which the two checks share, and the mask must be
dead after the last `and` or overwritten by it. V8's `And` loads any
immediate `andi` cannot hold into a scratch register, the mask included.

What check_mask_for_zext reports: 1,142 sites worth 9,024 bytes, 846
Maglev's, 159 TurboFan's, 132 regexp code's and 5 in unnamed code: 1,100
`zext.h`, one of them two `and`s of one mask, 7 `zext.w`, and 35 shift
pairs, for masks of 24 bits (18), 28 (10), 15 (3), 12 (2) and 31 (2).
Against the miner's 1,499, which counted an `and` within three
instructions of the mask with no liveness condition, the shortfall is
the liveness walk again: the declined `and`s are mostly followed by a
transfer, and a `j` to V8's far jump ends the proof as it ends 43's.

Of the 1,608 adjacent `lui`, `addiw`, `and` triples in the corpus, 694
store the result with `sh` at once, and a halfword store keeps the low
sixteen bits whatever is above them. Where the result dies there, no
instruction at all is needed in place of the three.
That is a dead-bits question rather than a peephole, and this check
does not ask it.

## 39. A transfer to an unconditional jump -- 165,318  [implemented]

`bcc L; ...; L: j X` reaches X by way of L, where `bcc X` would go
there directly whenever X is inside the branch's +/-4KB: jump
threading. A `j` to a `j` is the same with +/-1MB of reach, and V8's
far jump `auipc t6,hi; jr lo(t6)` is a jump to go around as well,
though going around it skips the auipc, so t6 must be dead where
control lands, as 36 asks. Check 19 reads `bcc L1; j X; L1:` and
removes the `j`. Many sites are both shapes at once
(`bnez a0,L1; j A; L1: j B`), and where 19 folds the branch this
stands down.

The check retargets and does nothing else. The transfer keeps its
encoding, so a finding reads `(4 -> 4 bytes)` or `(2 -> 2 bytes)`, and
what goes is one taken jump from every path through it. The jump at L
stays: deleting it needs every reference to L, and a jump table or
another code object can hold one where the branch-target map does not
look. Counted before the check was written, 41,362 `j`s and 50,830 far
jumps are reached only by transfers that could all go around them, with
nothing falling into them -- 572,088 bytes if those references are the
only ones, 13,094 of the `j`s going with check 19 anyway. That is an
upper bound, and a different check.

What check_transfer_to_jump reports: 165,318 sites, 105,721 Maglev's,
29,800 baseline's, 15,845 TurboFan's, 13,700 regexp code's and 252 in
unnamed code. 120,774 are conditional branches and 44,544 `j`s; no
`jal` in the corpus calls through a jump. 123,073 go around a `j` first
and 42,245 around a far jump; 155,871 skip one jump, 8,545 two, 898
three and 4 four. 13,020 are check 19's shape where that check
declined. The census before the check found 111,148 retargets around a
`j` and 61,166 around a far jump outside 19's shape; the `j` half comes
in at about that plus the 13,020, and the far half falls short by the
liveness proof, which ends at calls and at the next far jump as it does
for 36. 28 sites, every one in regexp code, are `j`s whose chain leads
back to the instruction after them -- `j L; ...; L: j next` -- and are
reported for deletion: 112 bytes, the check's only bytes.

Two sources are traced. Sparkplug's `JumpIfUndefinedOrNull` binds the
label its undefined test branches to just before `Jump(target)`, so the
`beq` lands on a `j` where `JumpIfRoot(..., target)` would go straight
there; that is every architecture's code, not the port's. And 36,710 of
Maglev's sites and 5,207 of TurboFan's end on a `jal`, the call each
deopt exit makes into the shared deopt entry: a branch that leaves for
an eager deopt does so by way of a `j` (`bnez t6,0x4c354`, then
`j 0x4cb70`, then the exit, in code.elf.1). What emits that `j` is not
traced. Maglev already threads jumps through empty blocks and TurboFan
has `--turbo-jt`, so these are jumps neither pass sees.

## 47. A floating-point constant built through an integer register -- 312  [implemented]

`li t3,1023; slli t3,t3,52; fmv.d.x ft6,t3` builds 1.0 in an integer
register and moves it across, where Zfa's `fli.d ft6,1.0` is one
instruction. 23 cannot see it: that check asks about `auipc`+`fld`, and
V8 never loads a floating-point constant into a floating-point register
from its pool. Its `LoadFPRImmediate` builds every constant in an
integer register unless `fli` can, and only the overloads taking a
`float` or a `double` ask whether `fli` can. Maglev calls those, and its
code in this corpus has 1,467 `fli`. TurboFan passes the bits of its
Float64 constants instead, so its code has 4,266 `fmv.d.x` and 2 `fli`,
both `fli.s`, from the Float32 constants it does pass as values.
Liftoff passes bits for both widths, but the corpus has no Wasm.

The check takes a chain 37 would follow and the move directly after
it, `fmv.d.x`, or `fmv.w.x` with the low 32 bits, where the value is an
`fli` entry and the integer register is dead after the move. A pool
load into the integer register would be the other spelling, and it
measures zero by construction: no entry takes more than three
instructions to build, and V8's `li` goes to the pool only for a
constant that takes four.

What check_fp_int_to_fli reports: 312 sites worth 2,496 bytes, every
one TurboFan's and every one `li` + `slli`: 1.0 (162), 0.5 (49), the
canonical NaN (30), 2.0 (17), 0.25 (16), 3.0 (15), -1.0 (10), infinity
(5), 8.0 (4), 0.0625 (2) and 128.0 (2). None overlaps 37, since every
chain is as short as `li` makes it.

Straight-line constant propagation over the listing finds 1,483
`fmv.d.x` of an `fli` value in TurboFan's code, led by the canonical
NaN (474) and 1.0 (449). 1,479 of them have the shape, adjacent and with
no side entry, and dropping the liveness condition reports exactly
those. Refusing only a register the walk proves read reports them all
too, so not one of the 1,167 the check declines reads its register
again: the walk returns unknown before it sees the register written, the
limit 43 and 46 record.
The shortfall is the proof's, not the shape's.

That is a CL rather than a peephole: TurboFan and Liftoff passing the
value instead of its bits.

## What else the JetStream corpus says

Not in the table: 188,118 ordered branches against a constant just
loaded, which no instruction folds (see 31), and 132,364 equality ones,
which are 30's Zibi shape and need the extension.

### What the corpus says about V8

Nine habits of the riscv64 port account for 36, 37, 38, 40, 42, 45, 46
and 47, each a CL as well as a check's finding. `BranchLong` emitted
`auipc`+`jr` for every unbound label after the trampoline pool, where
`bcc`+`j` would do and `j` alone reaches any function in this corpus;
V8 b3ea9977c24 fixed that, and its conditional branches are still an
inverted branch over a jump (entry 36). Short builtin calls are
disabled whenever pointer compression is off (the
`v8_enable_short_builtin_calls` clause in `BUILD.gn`), which is
riscv64's default, so Maglev and TurboFan call every builtin through a
six-instruction `li` and baseline through `lui; add s6; ld; jalr` --
940,521 of those, about a quarter of all baseline instructions.
`Assembler::stop()` spends eight bytes on a trap that `ebreak` alone, or
`c.ebreak` in two, expresses on hardware. `MultiPush`/`MultiPop` with
nothing to push still adjust `sp` by zero. Maglev's prologue pushes the
context, the function, the argument count and a zero for every tagged
slot with one `Push()` each, where the variadic `Push` beside it adjusts
once. `Return` clamps the argument count with a branch where Zbb's `max`
would do. `DecodeField` shifts a field at bit 0 up and back down where
one `andi` would mask it, and `And` with a mask too wide for `andi`
loads the mask rather than using `zext.h`, `zext.w` or a shift pair.
`LoadFPRImmediate` asks whether `fli` can build a constant only when it
is handed a `float` or a `double`, and TurboFan hands it the bits. A
tenth is behind 44's estimate rather than its findings: Maglev's
overflow-checked arithmetic takes a constant right input in a register
on riscv64 alone.

Two things it says about check 9, the extension the producer already
guarantees: `srai` and `srli` by 32 or more leave a sign- or
zero-extended word the guarantee table does not record (about 48K more
findings, almost all Smi untags), and a `lui`+`addi` pair's range is
not tracked (about 75K, every one a dispatch handle that a later
`zext.w` re-extends). Both are table entries rather than checks.

## Register census -- a report, not a check

`-r` counts what register numbering costs under C: the four-byte
instructions a compressed form would hold but for a register outside
x8-x15 (modes.md, "Register census"). It is not a check because the
register is rarely the compiler's to change. Over ripgrep 44,041 of the
51,181 blocking registers are s2-s11, values live across a call with
only s0 and s1 as nameable alternatives, and 5,029 are the temporaries
an allocator could have placed in a0-a5 -- 10,058 bytes at most, which
is the whole of what a renumbering could claim there. The census also
puts a figure on the frame pointer's second cost: 61,740 of ripgrep's
61,779 accesses through s0 sit below it, out of the unsigned compressed
offset's reach, where an sp-based frame would have compressed them.

## Macro-op fusion -- a report, not a check

`-u` counts the pairs a fusing core issues as one operation, per core,
from LLVM's `RISCVMacroFusion.td` and the processors that enable each
pair (modes.md, "Macro-op fusion"). It is not a check because a fused
pair is not a defect. Its near misses are as close as it comes: split
pairs a scheduler could have made adjacent, pairs one destination
register away from fusing, and commuted pairs one operand swap away.
None of the three saves a byte, and each matters only on the core
named.

The X100 rows were checked on the K3 before being trusted, because
the table is what SpacemiT told LLVM, and the bench disagreed twice.
LLVM marks logic+logic commutable, but the commuted second runs at 1.5
or 2.0 cycles per pair against 1.0. So for the X100 that spelling is a
swap, not a fused pair. And `slli`+`srli`/`srai` and `add`+store show
no effect on latency, on ALU throughput, or in a mix that leaves the
ALUs spare. They are still counted, as LLVM's, with that stated. The
add+load pair has two faces: the add is free when the late operand is
its second, and costs three cycles more than not fusing when it is its
first.

What it found, statically:

| binary | instructions | x100 fused | split | rename | swap |
|---|---:|---:|---:|---:|---:|
| JetStream JIT dump | 37,896,111 | 105,122 | 5,963 | 535 | 129 |
| `d8` (clang 21) | 8,477,352 | 13,557 | 8,047 | 1,570 | 111 |
| `libLLVM.so.21.1` | 17,193,468 | 33,445 | 17,640 | 3,669 | 434 |
| `python3.14` (GCC 15) | 984,085 | 1,271 | 1,200 | 159 | 37 |
| `libc.so.6` (GCC 15) | 318,238 | 648 | 553 | 1 | 16 |

Under 0.3% of instructions fuse on the X100 anywhere, and under 0.1%
in the two pairs the bench says help. In the JIT dump, 75,166 of the
fused pairs are irregexp's character load, `add s3,s6,s4;
lbu s5,0(s3)`, which already puts the changing position in the add's
second operand. The largest near miss is V8's 64-bit overflow check,
`sub; xor t2; xor t3; and t2,t2,t3`, which accounts for 4,557 of the
5,963 splits. Swapping its two `xor`s would make the pair fuse, a
one-line change in V8 with no cost on any other core. The SiFive
P-series would fuse 2.29% of the dump, almost all of it the
`lui`+`addi(w)` V8 builds every constant from.

Not modeled: alignment. In a three-instruction loop on the K3, only
about a quarter of add+load pairs fused, so the decoder evidently
declines some pairs at a fetch or decode boundary. A static count
cannot know where those boundaries fall at run time.

## The SpiderMonkey corpus -- riscv64 JIT, 66,779,491 instructions

The second JIT. A SpiderMonkey shell from Firefox main (390cc2e14ea7,
2026-11-03) ran JetStream 3 natively on the SpacemiT K3 with
`tools/sm_code_dump.patch` applied, and `tools/smdump2elf.py` turned the
75 tests' dumps into 24 ELFs of 92,008 blobs. By instructions, as
riscvlint counts them: Baseline (BL) 22.73M, Ion 21.06M, Wasm (WA)
21.81M, regexp (RE) 1.08M, and trampolines and stubs (TR) 0.10M. Wasm
code is one blob per code segment, so a Wasm blob holds a module's
functions rather than one. Unlike V8's, the backend emits no constant
pools and no compressed instructions, and the ELFs carry no relocations.

The checks written before this corpus report 4,118,517 findings over
it. The five entries below are shapes none of them reported, found by
`pairscan`, `defuse` and `tools/sm_corpus_mine.py`, and sized by that
last one. Each figure carries its entry's own conditions -- side
entries, reach, offset range, and a liveness walk where the fold needs
one -- but it is a miner's figure all the same, read from objdump text,
so a check is expected to come in under it. The dumps were not at hand
when the checks were written, so the `check` column is what each check
reports over the package corpus, and none has yet been run over this
corpus or V8's: `tools/sm_analyze.sh` over a run directory would.

| # | candidate | Ion | BL | WA | RE+TR | sites | bytes | check |
|---|---|---:|---:|---:|---:|---:|---:|---|
| 48 | releases one stack adjustment would do | 40,599 | 78,538 | 186,474 | 2,114 | 307,725 runs | 1,396,600 | **implemented**, 0 in the package corpus |
| 49 | a release followed by a reservation | 21,630 | 154,493 | 515 | 47 | 176,685 | 1,147,716 | **implemented**, 12 in the package corpus |
| 52 | a tail every jump to one label repeats | 7,713 | 1,786 | 346 | 143 | 9,988 labels | 787,776 | **implemented**, 1,584 in the package corpus |
| 50 | a copy its only reader could do without | 1,951 | 24,340 | 110,444 | 466 | 137,201 | 548,804 | **implemented**, 9,733 in the package corpus |
| 51 | a call through a scratch register that `jal` would reach | 0 | 0 | 44,115 | 0 | 44,115 of 203,833 | 176,460 | **implemented**, 0 in the package corpus |

Together that is 4,057,356 bytes, 1.5% of the corpus's code. 48 and 49
meet at 11,314 sites, and there the two add up except in one case: of
the pairs 49 counts as cancelling, 11,233 follow a run 48 merges, and
once it has, the release no longer matches the reservation and the pair
saves four bytes rather than eight -- 44,932 bytes fewer.

## 48. Releases one stack adjustment would do -- 307,725 runs  [implemented]

Check 40 read backwards. `ld r,0(sp)` + `addi sp,sp,8`, again and
again: one `addi sp,sp,+total` at the last release does the same, with
each sp-relative access before it re-offset by what had been released
ahead of it. A release can always be delayed -- the memory stays
reserved longer and nothing is read below sp -- so this is the safe
direction, where check 40 brings a reservation forward.

The probe starts a run at a release and carries sp-relative accesses and
anything that neither reads nor writes sp, as check 40 does, for up to
64 instructions. It ends the run at a side entry, at any control
transfer, at a reservation, at a load into sp, or at a total one `addi`
cannot add, and it drops a run with a re-offset access that would leave
its immediate's range. It finds 268,577 runs of two releases, 37,190 of
three, 1,877 of four and 81 of five or more: 349,150 `addi`s fewer,
1,396,600 bytes.

The Wasm runs sampled are function epilogues: `addi sp,sp,N` frees the
frame, `ld ra` and `ld s0` restore the pair the prologue saved, and
`addi sp,sp,16` frees them, where `ld ra,N+8(sp); ld s0,N(sp); addi
sp,sp,N+16` would do. The Ion runs sampled pop s0 and ra one at a time
(`ld s0,0(sp); addi sp,sp,8; ld ra,0(sp); addi sp,sp,8`), and the
Baseline ones free a call's arguments and then pop the values under them
one by one.

The check is `check_push_run` with the sign reversed and the one
adjustment at the end of the run instead of the start. The run takes
every release and every sp-relative access up to the last release, and
the accesses after the last release are not in it: they see sp at its
final value either way. An access before it is re-offset by what the
run had released when it executed, which must still fit the immediate,
and the run is priced as 40 prices its own -- the one addi at the run's
encoding class, a four-byte access staying four bytes. A run's last
release may be the first half of a pair 49 reads, and the two must not
count that addi twice: this check keeps it, since the run is reported
first, and 49 has to stand down there.

What check_release_run reports over the package corpus: nothing, in
108,165,211 instructions. GCC, LLVM and Go's assembler free a frame
with one adjustment, so two releases in a row occur only where one
`addi` cannot free the frame: a disassembly probe finds three such
pairs in libmozsqlite3 (`addi sp,sp,0x7f0` then `addi sp,sp,0x680`,
and two like it) and none in gofmt or ripgrep, and the check declines
all three, since their total is what it has to stop at. The shape is a
JIT's, which pushes and pops values as its own interpreter would. The
SpiderMonkey dumps were not at hand for this run, so the 307,725 above
stays the miner's figure until `tools/sm_analyze.sh` is run over a dump
directory with this check in the binary.

## 49. A release followed by a reservation -- 176,685  [implemented]

`addi sp,sp,+a` immediately followed by `addi sp,sp,-b` is one `addi
sp,sp,a-b`, or nothing at all when a == b, which is 110,244 of them
(eight bytes each); the other 66,441 save four. The second must not be a
side entry. 1,147,716 bytes.

Both check 40 and 48 stop here, since 40 begins a run only at a
reservation and 48 ends one at it. 154,493 are Baseline popping one
value and pushing the next -- `ld a2,0(sp); addi sp,sp,8; addi
sp,sp,-8; sd s1,0(sp)` -- or freeing an IC call's arguments and then
pushing its result. 11,314 of the pairs begin at the last release of a
run 48 reports; the table's total says what that costs.

One check could take 40, 48 and 49 together, as runs of adjustments of
either sign, provided the adjustment that remains goes where no access
in the run falls below sp. Written as three, the three must not count
the same `addi` twice, and check_release_reserve is the one that stands
down: a release that is the last of a run 48 reported is left to 48,
which the state records as it reports, and a reservation that would
begin a run 40 reports is left to 40, which the pair asks of
check_push_run itself over a probe before reporting. The run saves
more than the pair's half would, and is what the miner's table above
already discounted. Priced at the pair's encoding class: a cancelling
pair is its own bytes, an unequal one is the pair less one addi.

What check_release_reserve reports over the package corpus: 12 pairs,
42 bytes, six in each of the two LLVM 22 and 20 builds and none in the
other 29 objects. Every one is GCC's outgoing-argument area: a call
with stack-passed arguments is followed by `addi sp,sp,16` freeing
them, and the next such call reserves its own area directly after,
`addi sp,sp,-16` nine times and a larger area three times
(`ModuloScheduleExpander::generatePhis` at 0x4c8220c in LLVM 20 is the
cancelling shape, `addi sp,sp,16; addi sp,sp,-48` at 0x6719f9c the
other). GCC could hoist the area to the frame, which is what
`-maccumulate-outgoing-args` does on the targets that have it. Rust and
Go never move sp between calls. The SpiderMonkey dumps were not at
hand, so the 176,685 above stays the miner's figure.

## 50. A copy its only reader could do without -- 137,201  [implemented]

`mv rd,rs` whose one reader could name rs instead, with rd written
again before anything else reads it: the move goes and the reader is
rewritten. This is the forward direction of the move coalescing this
file rejected below (an operation followed by a move of its result,
192 of 73,017 in the package corpus); it reads the other way round
and has not been measured there.

The probe requires rs to stay unwritten up to the reader, the reader not
to be a branch or transfer, and rd's next access after it to be a
write, all within 32 instructions of straight line without a side entry
or a control transfer. 649,807 moves leave that line before the walk
decides; 296,974 overwrite rs before rd is read; 107,227 are read twice,
which a check could still take when both readers can name rs; 10,210 are
never read at all, which are check 5's dead definitions; and 9,023 are
read by a branch or transfer.

Of the 137,201, 124,494 readers are stores, and 102,753 of those are in
two Wasm GC programs, Kotlin's 90,382 and Dart's 12,371. Every one
sampled is the set-up of the same builtin call: `mv a1,t0`, then
pushes of t0, s1 and a1 (`sd a1,0(sp)` stores what t0 holds), then a
reload of a1 from the slot it was pushed to, which is check 14's, and
`mv a0,s4` for the instance. The Baseline ones sampled are `dup`, which
copies the top of the stack to s1 and pushes both (`mv s1,a2; push s1;
push a2`).

The check is the probe with two things the probe could not ask. For
rd's fate after the reader it runs the liveness walk of check 5 rather
than reading the straight line, so a reader followed by a branch is
decided by every path from it, and a reader that writes rd itself needs
no walk. And for whether the reader *can* name rs it reads the reader's
own encoding: capstone says which registers an instruction reads, not
through which field, and the field is the question -- a compressed
three-bit field names only x8-x15, a compressed read-modify-write field
(`c.addi rd,K`, `c.add rd,rs2`) cannot change its source alone, and an
implicit read (`ret` of ra, the sp-based forms of sp) has no field at
all. The first two widen the reader to four bytes, which the finding
prices; the third is declined. Copies into sp, gp and tp are left alone.

What check_copy_for_reader reports over the package corpus: 9,733
sites, 22,428 bytes -- C++ 4,307, Go 4,399, Rust 1,027 -- the first of
the SpiderMonkey entries to find a compiler's code at all. 3,698 are a
copy of sp that is then stored: `mv a2,sp` and, after the other
arguments are set up, `sd a2,0x68(sp)`, where `sd sp,0x68(sp)` is a
legal instruction that GCC and LLVM do not emit, apparently because sp
is not an allocatable register to their copy propagation. 771 more are
vector loads and stores through a copy of sp (`mv a0,sp; vse64.v
v8,(a0)`), 417 a `sub` from one. Go's 4,399 are in every object: 1,923
are `mv t1,s11; ld t1,0x180(t1)`, a load through a copy of the g
register where `ld t1,0x180(s11)` would do, and 729 are `mv t0,a0; neg
t0,t0` for `neg t0,a0`. libxul holds 2,653, the Debian LLVM 22 build
1,353 against the Ubuntu build's 96 and LLVM 20's 113, and 1,024 of
Rust's 1,027 are rust-coreutils. The SpiderMonkey dumps were not at
hand, so the 137,201 above stays the miner's figure.

## 51. A call through a scratch register that `jal` would reach -- 44,115 of 203,833  [implemented]

Check 1 folds `auipc ra,hi` + `jalr ra,lo(ra)` to `jal ra` and asks no
liveness question, because the `jalr` overwrites what the `auipc` wrote.
SpiderMonkey's Wasm calls spell the pair through a scratch register --
`auipc t4,hi; jalr ra,lo(t4)` -- which check 1 declines on purpose, and
which check 36 would take if it were a jump. Folding it stops writing
t4, so t4 must be dead at both places control goes next: the callee and
the return address.

All 203,833 are Wasm. 124,953 targets are outside `jal`'s +/-1 MiB,
since a module's code is one segment and a large one; of the 78,880
within it, the probe's walk finds t4 written before it is read at both
the target and the return address for 44,115, and stops at a branch or
transfer first for 34,765 (176,460 bytes for the 44,115). It found no
site where t4 is read first.

The check is check 1 with check 36's walk run twice, once at each
destination. It takes any link register but the scratch one -- `jalr
t0,lo(t4)` folds to `jal t0` -- and only the four-byte `jalr`, as the
other two pair checks do; `auipc rx` + `c.jalr rx` is another encoding.
Its walk is riscvlint_liveness rather than the probe's straight line,
so a destination that branches before writing the register is decided
by every path from it, and a `ret` or a call before any write answers
unknown, as it does for 36 and 43.

What check_scratch_call_to_jal reports over the package corpus:
nothing. GCC and LLVM call through the link register -- `auipc ra` +
`jalr ra`, check 1's shape, or `jal` once the linker has relaxed the
pair -- and Go calls with `jal` or indirectly through a register loaded
from a table. A disassembly probe over ripgrep, gofmt and libmozsqlite3
finds 45,390 pairs through ra and 18 through another register, all 18
ripgrep's `auipc t0` + `jalr t0,lo(t0)`, which writes its link into the
scratch register and so is the call pair's finding, not this one's. The
PLT stub, `auipc t3; ld t3,off(t3); jalr t1,0(t3)`, has a load between
its two halves. The shape is a JIT's: SpiderMonkey's Wasm backend keeps
t4 for every far transfer and links through ra. The SpiderMonkey dumps
were not at hand, so the 44,115 above stays the miner's figure.

## 52. A tail every jump to one label repeats -- 9,988 labels  [implemented]

Cross-jumping: a label reached only by unconditional jumps, each
preceded by the same k instructions, can hold those instructions once,
saving (jumps - 1) x k of them. The probe takes a label only when every
transfer to it is a `j` or an `auipc` + `jr` veneer (no branch and no
call), when the instruction before it does not fall through (`j`, `jr`
or `ret`), and when the k instructions match exactly, register and
immediate included. A tail may not hold a pc-relative instruction, a
branch target below its top, or a branch target at the jump itself,
since a path entering there would run the part of the tail it had
skipped. 787,776 bytes, 196,944 instructions.

748,512 of the bytes are Ion's, and 734,712 of those are one tail: the
out-of-line bailout, which pushes the snapshot's offset and jumps to the
script's shared deopt label -- `li t4,offset; addi sp,sp,-8; sd
t4,0(sp); j deopt` -- with the same push before 97,559 jumps to 5,720
labels. That is well short of the stubs there are: Ion code holds
403,311 of exactly that four-instruction shape, and a label any veneer
reaches fails the test, since what comes before a veneer is the
previous veneer. SpiderMonkey could keep the offset in a register and
push it once at the deopt label for all of them.

General-purpose compilers merge tails themselves (GCC's
`-fcrossjumping`, LLVM's branch folding), so the package corpus should
have few, but it has not been measured. The probe also cannot see an
indirect jump into a label, which a check shares with every other use
of `mark_branch_targets`.

The check is the probe with the two things a per-instruction scan has
to be given: every unconditional jump in the section by target, and
where each instruction starts, so that a walk can go backwards through
a variable-length encoding. set_section's pass now records both, plus
the targets a branch or a call reaches, which no tail may be hoisted to.
At a `j`, a `c.j` or a veneer's auipc the check looks its label up,
and if it is the lowest of two or more jumps there and the label is
reached by nothing else, walks every site backwards in step: one more
instruction into the tail while all the sites agree on its encoding and
it is neither a transfer nor pc-relative nor relocated, and no site's
current top is a branch target, up to 32 instructions where the probe
stopped at eight. The veneer's reach is unlimited; a `j` must still
reach the tail's new place and a `c.j` within 2 KiB. The finding spans
the lowest site's tail and jump.

What check_cross_jump reports over the package corpus: 1,584 labels,
35,114 bytes -- C++ 1,035 and 28,938 bytes, Go 430 and 3,602, Rust 119
and 2,574 -- so the compilers' own tail merging leaves something, and
what it leaves is the epilogue before a sibling call. GCC emits `addi
sp,s0,-16; ld ra,8(sp); ld s0,0(sp); addi sp,sp,16` before every `j
callee` or `tail callee` that leaves a function, after its own
crossjumping has run, and the two LLVM builds it compiled hold 559 of
the labels and 21,242 of the bytes: in LLVM 20 one callee is reached by
103 such jumps, the ten-byte epilogue repeated 103 times where one copy
before the callee would do, 1,020 bytes for one label, and a second
label is the same. libxul's 309 are Clang's: the argument moves and
the restores before a tail call, `mv a0,s0; mv a1,s1; mv a2,s2; ld
ra..ld s2; addi sp,sp,32; j`, eight instructions before 24 jumps. 1,217
of the labels have two jumps, 151 three, 94 four; the four-instruction
tail is the commonest at 216 of LLVM 20's and libxul's 581, and the
one-instruction tail next at 111. Go's 430 are reloads before a join,
`ld t0,0xa0(sp); j`, five jumps at most; Rust's 119 are the GCC
epilogue shape before a `tail` veneer, which the check reads as a jump
with the tail before its auipc. The SpiderMonkey dumps were not at
hand, so the 9,988 above stays the miner's figure.

# Remaining candidates

None. Fifty-eight checks, the two audits of entry 53 and the LR/SC audit
are implemented,
36 to 47 being the twelve from the JetStream corpus above, 48 to 52
the five from the SpiderMonkey corpus, 54 a SpiderMonkey patch's, 55 a
probe for what only RISC-V has, 56 and 57 the ISA manual's and
RISE's optimization guide's advice, and 58 an LLVM issue's, and
everything this file sized over the package corpus is either written or
recorded as rejected with the evidence that rejected it. Thirteen of
the package entries, 23 to 35, did not come from a corpus probe at all:
23 came from walking armlint's check table against this one, 24 came
from a rejection in this file being wrong, 25, 26 and 27 are the three
addressing modes of a ratification plan for an extension that does not
exist in hardware yet, and 28, 29 and 30 all came out of one pair dump
being re-counted for an unrelated question. 28's own entry records the
columns of that count which were sized and rejected, the largest of
them 16,313 sites with no instruction to fold them into; 29 is the one
entry here whose check was written and then measured at 0, and says why
it was kept anyway; 30 is the largest thing this file has added since
the corpus doubled, and it was found by asking what a constant that is
*not* multiplied by gets used for instead; 31 is the base-ISA half of
30's shape, and records why 30's leftover 273,747 is not a candidate
for anyone; 32 came from ranking the pair dump by dependent frequency
and finding a shape one already-written check had left half-done; 33 is
that same shape with one funct6 bit flipped, which 32's own test
asserted was silent; and 34 came from walking armlint's check table
against this one a second time, which is where 23 came from too; and 35
came from finishing that walk, the second half of armlint's table having
gone unread when 34 turned up in the first.

That last one is worth reading as a worked example rather than a
number. The SWAR popcount was rejected on a bound that was not a bound
-- the `-c` census required a constant's materialization to be
contiguous, LLVM's scheduler splits it, and the smallest of four mask
counts, 27 in libxul, was taken for a limit on how many complete
sequences could exist. The true figure is 3,972. Two things had to
change before that was even visible: a second baseline C++ object,
since libxul alone made the result look like a property of one binary,
and a census that tracks chains per register.

Six left this list by being written, and each cost something different.
18 needed nothing new -- the window already held base, displacement,
width and register, and the check is the dead store read backwards. 16
and 20 turned out to be one check rather than two. 19 and 21 needed no
state at all: two adjacent instructions, a range test and a bit lookup
in the table `mark_branch_targets` already builds. 17 needed a run
tracker, a cover cost, and one more pass at the pricing than the probe
had had. 22 needed the windowed table extended to the second register
file, and was the only one whose own figure fell when its preconditions
were finally applied.

What is left is not a shortage of ideas but a shortage of *measured*
ones. The rejected sections below are the other half of this file and
the reason the list is empty rather than long.

Everything else this file ever sized is written. The last entry, base-C
compression, was recorded at 384 sites on the strength of the two RVC
rules a shape token could decide; the full encodability pass found
22,596 in the same cohort, and the difference is entirely instructions
whose immediates were relocations when the assembler saw them. A census
that can only ask about `mv` and `li` cannot see a `%pcrel_lo` addi.

## 23. A floating-point constant `fli` would have built -- 3,428  [implemented]

Not sized from a `pairscan` family. It came out of walking armlint's
hundred-row check table against riscvlint's twenty-one, where almost
everything either had no RISC-V analogue (the flag folds), or was
already written, or had already been rejected here with a number -- the
Zbb/Zbs/Zcb idiom table below, `li`+immediate-form at 942, equal-shift
`andi` at 2. One row was none of those: armlint's "`ldr` literal of an
encodable constant".

**The interesting part is that armlint closed that check and this one
ships.** armlint measured 35 encodable of 42,324 FP pool loads -- 0.08%
-- and the premise turned out to be wrong as well as the count:
librustc_driver's `ldr d` loads from `__TEXT,__const` are mostly 8-byte
struct blobs moved through the FP file, not doubles, and of the real FP
constants LLVM had already taken every encodable one through FMOV/MOVI.
AArch64 has `fmov #imm8` and `movi` at baseline, so the pool holds only
what does not encode.

RV64GC has no floating-point immediate at all. `fli.s`/`fli.d` arrive
with Zfa, which is mandatory in RVA23U64 and in nothing below it. So on
a baseline target every FP constant is a pool load, and the question is
only how many of them Zfa's 32 entries cover.

### Sizing it

A python probe over the whole corpus: find every adjacent 4-byte
`auipc` + `fld`/`flw` whose load reads the auipc's register, resolve
the target, read the pooled bytes out of the file, and run them through
a transcription of LLVM's `RISCVLoadFPImm::getLoadFPImm`.

| cohort | objects | adjacent pool loads | `fli`-encodable |
|---|---:|---:|---:|
| Firefox, baseline rv64gc | 9 | 16,653 | 3,907 |
| declares `zfa1p0` | 8 | 598 | **0** |
| Go, no attributes | 12 | 1,288 | 421 |
| total | 29 | 18,539 | 4,328 |

Zero on every object that declares Zfa, against 798 `fli` instructions
the corpus already contains (688 `fli.d`, 110 `fli.s`). That is the same
shape as the Zb table below and reads the same way: the rejection "the
compilers already do this" only holds where the compiler was allowed
to, and here it holds exactly.

What libxul's pool holds, in order: 1.0 x909, nan x787, 0.5 x664, inf
x468, -1.0 x207, 1.5 x61, 3.0 x54, 2.0 x45, then a tail. These are the
constants an FP-heavy C++ codebase actually writes down.

### What the check reports -- 3,428 and 13,712 bytes

Three preconditions beyond the shape, measured on libxul: of 3,459
encodable loads, 3,441 survive the branch-target and relocation tests
and 2,966 survive the liveness one. The liveness proof is the
expensive precondition and it is not optional -- the rewrite stops
writing the `auipc`'s register, and a pool address is routinely used
again for the slot next door.

In Go that proof costs most of the population: 84 encodable, 14
reported. The gc assembler routes pool addresses through `t6`, its
REGTMP, and reuses it; this is the same register that made armlint's
split-pair candidate worthless, from the other direction.

The corpus split, by what the object declares rather than by which
compiler built it:

| cohort | default | `-m rva23` |
|---|---:|---:|
| Firefox (9) | 0 | 3,308 |
| declares `zfa1p0` (8) | 0 | 0 |
| Go (12) | 120 | 120 |

So the honest reading is the Zcb one: an `-m rva23` answer to "what
would rebuilding buy me", plus a small real population in Go.

### The two things it needed that no other check has

**Reading outside the section.** Every other check decides from the
instruction stream. This one has to resolve an address into data, which
the library takes as a caller-supplied reader
(`riscvlint_state_set_image`) so that ELF stays the driver's business.
Its contract is the soundness argument: only allocated, non-writable
contents may be served. `.data` is out because the program can
overwrite it, and `.data.rel.ro` is out because it is writable at load
time precisely so the dynamic linker can relocate into it -- in both
cases the bytes in the file are not the bytes the load would see. A
relocatable object is refused whole, since every section there sits at
address 0 and "the section holding this address" names nothing; that is
also why `fixtures/fp_pool_to_fli` is the first fixture to be linked
rather than left as a `.o`.

**An encodability test against the assembler.** A finding is only
advice if the immediate it names exists, so `rv_fli_entry` is a port of
LLVM's own function rather than a reading of the spec table -- the same
rule the census followed in taking its profile rungs from
`RISCVProfiles.td`. It is integer arithmetic rather than a float
conversion, so the answer does not depend on the host's rounding mode
or on what a double-to-float conversion does with a NaN payload: a
binary64 pattern is a binary32 one with at most two mantissa bits
exactly when its low 50 mantissa bits are clear and its exponent is in
range, which is the whole test.

### What it does not claim

The absolute `lui %hi` + `fld %lo` spelling, which is the same fold,
measures **zero** across the corpus in its four-byte form: where that
shape appears at all its `lui` fits `c.lui`, which pairs with a
two-byte `c.fld`. The arm was written, measured at 0, and removed
rather than shipped unmeasured.

Non-adjacent pairs are not matched, by the project's standing adjacency
rule. Neither is the compressed `c.fld` pair, for the same reason as
the `lui` arm -- it is a different population and has not been sized.

## 24. A bit count spelled out longhand -- 1,560  [implemented]

Rejected on a bound that was not a bound, reopened by a second baseline
C++ object, and then written. All three steps are kept, because the
rejection is the most instructive thing in this file.

### How it was rejected, and why that was wrong by 147x

Rejected here on a bound, then overturned by the second baseline C++
object, which is the whole reason that object was added. The figure was
wrong by two orders of magnitude and the cause was a defect in one of
this project's own tools, so the whole episode is kept rather than
quietly replaced.

**What the rejection said.** Without Zbb, `llvm.ctpop` expands to the
Hacker's Delight sequence, whose four masks a detector would key on.
The `-c` census counts the chains that build each, and came back with
53, 706, **27** and 1,475 for libxul. A sequence needs all four, so --
the argument went -- the smallest column bounds how many can be
co-located: at most 27. libxul also had zero `cpop` while libllvm20,
which declares Zbb, had 1,291, so the population looked like a fact
about which binaries had been collected.

**The bound was not a bound.** riscvlint's `-c` census only matches a
chain whose steps are **contiguous**, and LLVM's scheduler interleaves
them. Here is a real 32-bit SWAR popcount, at `debian-libllvm22`
0x4c92640:

```
4c92640: lui  a3,0x33333
4c92644: addi a3,a3,819        # a3 = 0x33333333, counted
4c92648: sub  a1,a1,a2         # x -= (x>>1) & 0x5555...
4c9264a: and  a2,a1,a3
4c9264e: srli a1,a1,0x2
4c92650: and  a1,a1,a3
4c92652: lui  a3,0xf0f1        <-- this chain starts here
4c92656: add  a1,a1,a2
4c92658: srli a2,a1,0x4
4c9265c: add  a1,a1,a2
4c9265e: lui  a2,0x1010
4c92662: addi a3,a3,-241       <-- and finishes five instructions later
4c92666: and  a1,a1,a3         #    0x0f0f0f0f, not counted
```

So the smallest column was the most undercounted rather than the
binding one, and using it as a bound inverted the error.

**What the masks actually number.** Counted by encoding --
`lui rd,imm20` is one word per rd, so the count needs no disassembly
and no adjacency at all -- and, since the census was fixed, by the
census too:

| | `0x55555` | `0x33333` | `0xf0f1` | `0x1010` |
|---|---:|---:|---:|---:|
| libxul (baseline) | 4,007 | 3,983 | **3,972** | 6,647 |
| debian-libllvm22 (baseline) | 3,097 | 3,113 | 3,109 | 3,158 |
| ubuntu-libllvm22 (RVA23) | 17 | 9 | 5 | 97 |

libxul's `0x0f0f0f0f` is 3,972, not 27: the census had undercounted it
**147-fold**, and now reports 3,969. The measurement validates itself
besides -- the first three masks have no use outside this sequence and
they agree to within 1%, which a coincidence does not do, while the
fourth is in excess because `0x01010101` is also the byte broadcast
every `memchr` uses.

**So libxul does count bits**, about 3,970 times, and "the one baseline
object does not count bits" was the undercount talking rather than an
observation. The `libllvm22` pair settles what the alternative is: the
RVA23 build of that release uses `cpop`/`cpopw` 2,016 times and emits 5
of these masks, the baseline build emits 3,109 of them and no `cpop` at
all, and neither calls out to `__popcountdi2`.

**Where that leaves the candidate.** Around 3,900 sites in libxul and
3,100 in the baseline libllvm22, which would place it above ten of the
twenty-two shipped checks. The detector it needs now exists in part --
the `-c` census finds the masks -- but a check has to do more than find
them: it must prove the twelve-odd instructions between them really are
the sequence, and nothing else, before suggesting one `cpop`. That is
a larger fold than anything shipped, where every check rewrites one
instruction, two, or a short run.

One thing the old entry got wrong in the same breath: the 64-bit masks
are not absent, they were invisible for a second reason. RISCVMatInt
joins a 64-bit value's halves with a register-register `add`, which the
census did not follow until it was taught to, so
`0x5555555555555555` surfaced as `0x5555555500000000`. It is now
2,867 chains in libxul against 1,109 that stop at 32 bits, so most of
this candidate is the 64-bit sequence -- a dozen instructions and four
64-bit masks to one `cpop`, which is the expensive case and was the
hidden one.

### What the check reports -- 1,560 and about 60 KB

Under `-m rva23`: 933 in libxul, 595 in `debian-libllvm22`, and 32
across four smaller Firefox objects. **0** under any object's own
declaration, and 0 in every Rust and Go object either way. The objects that declare
Zbb have no sequences to find -- Ubuntu's build of that libLLVM release
uses `cpop` 2,016 times -- and the baseline ones declare no Zbb for the
gate to open. It is the third check whose figure answers "what would
rebuilding buy me", and the first that reports nothing at all without
`-m`.

The byte figure is the largest per site of any check here: 38 bytes for
the 32-bit form and 44 to 50 for the 64-bit one, against four. The mask
materializations are not counted, so even that is a floor.

### The first check matched as dataflow

Every other check reads adjacent instructions, or a table keyed by
address, and neither works here. The scheduler interleaves the four
mask materializations with the arithmetic and reorders the two
independent halves of the middle stage, so there is no window to read
and no pair to match. Each register instead carries which stage of the
expansion it holds and which register the sequence began from, and the
finding is reported at the final shift, when one register's history
reaches all the way back to an opening `srli rd,rs,1`.

Three things had to be got right, and two of them were got wrong first.

**The sibling half.** The rule that a write to a register invalidates
every stage computed *from* it is necessary -- the rewrite names the
source, so a stage whose source is gone cannot be spelled `cpop
rd,src`. But the sequence overwrites its own source as a matter of
course: `sub a1,a1,a2` is stage one. Applying the sweep there took the
sibling half of the very sequence being matched, because `and a6,a0,a2`
holds `stage1 & M33` computed from a1 while `srli a1,a1,2` writes a1.
Stages reached the middle 2,597 times and got past it 51. Sparing the
sequence's own stages, and recording that the source was clobbered so
the check can demand it dead instead, took that to 2,448.

**The shared prefix.** The two halves of the middle stage both descend
from stage one, so adding their instruction counts charges that prefix
twice -- the first byte figure read 50 where the sequence is 38. Stage
one's count is carried forward and subtracted at the join.

**The final shift's width.** The 32-bit form on RV64 shifts with plain
`srli` throughout and finishes with `srliw ...,24`; the 64-bit form
finishes with `srli ...,56`. Reading only `srli` found nothing at all,
which is how this check first measured zero.

### What soundness costs: 74%

2,312 sequences in `debian-libllvm22` complete the dataflow and 595
survive the liveness proof. The sequence computes in place, so `cpop
rd,src` leaves src holding what it held where the sequence left it
holding a partial sum; the source must be dead, and the bounded
ABI-agnostic walk says so a quarter of the time. The walk declines for
the same reason it declines in move coalescing -- it will not assume a
calling convention -- and this is the second candidate whose population
is mostly decided by it.

Measured, so nobody has to re-derive it: of the three tests at the
final shift, the shift-width test costs 5 sites, the branch-target test
0, and the liveness proof 1,717.

## 25. An address computed for one indexed load -- 157,829  [implemented]

Not sized from a probe either. It came from the Zilx ratification plan:
the extension that gives RV64 the addressing mode it has never had, and
the one this project has been circling since the first corpus run
without naming it. The base ISA has exactly one addressing mode,
`imm12(base)`, which is why `a[i]` costs a shift, an add and a load
where AArch64 writes `ldr x0,[x1,x2,lsl #3]`, and why
RISCVMergeBaseOffset and RISCVFoldMemOffset exist at all.

Encodings from LLVM's RISCVInstrInfoZilx.td rather than the plan's
prose, for the reason the `fli` check gives: the assembler is what has
to accept the suggestion. They reuse the AMO major opcode with funct5
values that were reserved -- `0b10010` unscaled, `0b11010` scaled,
`0b11110` scaled with a zero-extended 32-bit index -- and put the index
in rs1 with the base in rs2, the reverse of a normal load. Worth noting
for the census: capstone does not decode them, so a binary that
actually contained Zilx would have those words read as atomics.

### What the check reports -- 157,829, and nearly half of it free

Corpus-wide under `-m zilx`, by language and with the two deeper
columns beside it for the reason entries 26 and 27 give:

| language | objects | unscaled | scaled | zext32 |
|---|---:|---:|---:|---:|
| C++ | 13 | 134,238 | 20,002 | 4,686 |
| Rust | 6 | 3,850 | 50 | 0 |
| Go | 12 | 19,741 | 5,170 | 277 |
| **total** | **31** | **157,829** | **25,222** | **4,963** |

Those three columns sum to 188,014, which is what this check alone
reported before the other two existed: every site either of them finds
was already one of this one's. The largest individual objects here:
52,435 in libxul, 38,183 in debian-libllvm22, 18,860 in
ubuntu-libllvm22, 18,697 in libllvm20.

**Nearly half saves no space.** In libxul 24,602 of the 52,435 are a
compressed `c.add` and a compressed load folding to a four-byte `lxd`
-- four bytes for four. The finding prints `(4 -> 4 bytes)` so a reader
can tell, and the rewrite still removes an instruction and an address
dependency; 20,212 save two bytes and 7,621 save four, for 70,908 in
all. This is the branch-over-jump situation again, where the byte
column understates what the fold does and is the honest number anyway.

ripgrep's 927 against libxul's 52,435 is not a compiler difference. It
declares Zba, so its `slli`+`add` pairs are already single `sh*add`
instructions and the shapes mostly do not arise.

**A correction to what this entry first said.** It was written as
"118,569 sites -- 62,620 libxul, 51,494 debian-libllvm22, 3,528 Go,
927 ripgrep", and three of those four figures were right about the
wrong thing. 118,569 is the sum over *four objects*, not the corpus,
and the 3,528 was one Go object (`compile`) read as all twelve. Every
other headline in this file is a corpus figure, so that one did not
mean what its position implied. The four-object sum was also measured
before entry 26 existed and so counts the scaled triples as unscaled
finds; 62,620 and 51,494 are now 54,170 + 8,450 and 40,929 + 10,565.

The two deeper shapes are entries 26 and 27 below, and no two of the
three ever fire at one site: a scaled or zero-extending finding
replaces the unscaled one at the same `add` rather than standing beside
it.

### The gate, and the one place the standing rule does not hold

`-m zilx` is the only extension name here that no profile turns on:
Zilx is in none of RVA20, RVA22, RVA23 or RVB23 as of LLVM's
RISCVProfiles.td. So unlike Zcb, Zfa or the bit count there is no "what
would rebuilding for RVA23 buy me" reading -- it asserts a specific
target, which is armlint's `-m cssc` position.

This check and entries 26 and 27 are also the only three that require
their extension to be **positively present** rather than merely
un-denied,
and that is a deliberate departure. The standing rule, written down
when the Zba checks were first gated, is that an object declaring no
attributes leaves a check unrestricted, because Go emits no
`.riscv.attributes` and treating "absent" as "no" would silence a check
on the code it exists for. That rule assumes the extension is one some
target plausibly has. Zilx is in no profile and no shipping core, so
the permissive reading put 25,188 findings on the Go objects alone,
suggesting an instruction nobody can execute -- which is advice, not a
finding. They fire on a declared `_zilx` or on `-m zilx`, and otherwise
not at all, so nothing from either reaches the generated table.

## 26. An address scaled for one indexed load -- 25,222  [implemented]

`slli rt,ri,3` + `add rd,rb,rt` + `ld rt2,0(rd)`, which Zilx's scaled
form does in one: `lxsd rt2,(rb),ri`. Entry 25 is the two-instruction
shape; this is the three-instruction one, and it is the shape the base
ISA actually pays for `a[i]` with.

### What the check reports -- 25,222, and all of it saves space

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 20,002 |
| Rust | 6 | 50 |
| Go | 12 | 5,170 |
| **total** | **31** | **25,222** |

Largest objects: 10,565 in debian-libllvm22, 8,450 in libxul, 969 in
go `compile`, 811 in `gh`.

Every site saves at least two bytes, which entry 25 cannot say: three
instructions is six bytes at the very least and the fold is four, so
there is no `(4 -> 4 bytes)` row to apologise for. libxul's 8,450 are
4,664 at `(6 -> 4)`, 2,837 at `(8 -> 4)`, 946 at `(10 -> 4)` and 3 at
`(12 -> 4)` -- 26,376 bytes.

### These are not new sites, and that is the point

Each scaled triple's `add` was already an unscaled finding, so this
check reclassifies rather than discovers. The arithmetic is exact: per
object the three Zilx columns sum to what entry 25 reported alone.
libxul 8,450 + 1,735 + 52,435 = 62,620; debian-libllvm22
10,565 + 2,746 + 38,183 = 51,494; go `compile` 969 + 22 + 2,537 =
3,528; ripgrep 0 + 0 + 927 = 927.

Which is why the two checks do not both fire. `check_scaled_indexed_load`
records the `add` it covered and `check_indexed_load` declines there,
because with Zilx present the site is one `lxsd` and not an `lxd`
beside a surviving `slli`. Counting both would double the site and
credit the worse fold.

What the deeper folds buy is bytes, not sites. At libxul's same 62,620
sites the saving goes from 78,260 bytes to 108,844, a 39% increase, and
it reconciles down to the instruction. Of the 8,450 that moved to the
scaled check, 6,226 were `(4 -> 4)` and saved nothing, 2,221 saved two
and 3 saved four: 4,454 bytes before, 26,376 after. Of the 1,735 that
moved to entry 27, 286 were `(4 -> 4)` and 1,449 saved two: 2,898
before, 11,560 after. What is left in entry 25 saves 70,908.

The state field is `zilx_scaled`, a watermark in the same spirit as
`zrun_end`: the driver walks a section in address order and the `slli`
precedes the `add`, so one address is enough.

### The shift must agree with the width, and that is the whole number

The scale factor is log2 of the access size and nothing else, so a
`slli` by an amount the load's width does not match is a different
computation and folding it would change the address. Measured on the
shapes that reach the test:

| object | right shape | shift/width or byte | reported |
|---|---:|---:|---:|
| libxul | 20,881 | 7,897 | 8,450 |
| debian-libllvm22 | 33,789 | 16,476 | 10,565 |
| go `compile` | 3,018 | 1,222 | 969 |

Subtracting those leaves the probe's own figures exactly -- 12,984,
17,313 and 1,796 -- which is how the check was checked against the
sizing that preceded it. Of the rejected column, 2,468 in libxul and
13,561 in debian-libllvm22 are genuine shift/width disagreements and
the rest are byte loads, whose scale factor is 1 and whose shift is
therefore zero; those sites belong to entry 25. Reading the triple
without the width test would overstate libLLVM by 78%.

### What soundness costs here

Two writes disappear rather than one, so both have to be gone, and the
liveness walk is asked twice. Against the 12,984 width-matching
triples in libxul:

| declined by | sites |
|---|---:|
| the address still read after | 3,092 |
| the shifted index still read after | 1,345 |
| a branch into the middle of the triple | 97 |
| **reported** | **8,450** |

Both writes die by construction in the common case -- the `add` over
the shift and the load over either, which is what `slli a5,a5,3` +
`add a5,a0,a5` + `ld a5,0(a5)` is -- and 7,338 of the 8,450 have the
`add` overwriting the shifted register, which is also
`check_slli_add_to_shadd`'s precondition. The relocation test and the
sp/gp/tp test cost 0 on each of the three objects instrumented; they
are there because the shape allows them rather than because the corpus
exercises them.

### The clearest extension result in the corpus

Of the 25,222 sites, **77** are in the nine objects that declare Zba
and 25,145 are in the twenty-two that do not:

| | objects | scaled sites |
|---|---:|---:|
| declares `zba1p0` | 9 | 77 |
| does not | 22 | 25,145 |

Where Zba is available the `slli`+`add` is already one `sh3add` and
this triple never forms. ripgrep, libQt6Core and Ubuntu's libLLVM 22
have none of it at all, against 10,565 in Debian's build of that same
LLVM release -- and those two builds are *not* a controlled pair, since
the toolchains differ too (see the frame-pointer figures above), but
the other eight Zba objects say the same thing without needing to be.

So the sequence has two answers at two prices, which is the argument
this project started from: Zba halves it, and Zilx removes it.

### The zero-extending mode is entry 27, below.

LLVM's `RISCVInstrInfoZilx.td` has a third addressing mode at funct5
`0b11110`, `lxsuw*`, which zero-extends a 32-bit index before scaling
it. It was recorded here as unsized and unwritten; it is now written,
and the figure is 4,963.

## 27. An address scaled from a zero-extended index -- 4,963  [implemented]

`slli rt,ri,32` + `srli rt,rt,32-N` + `add rd,rb,rt` + `ld rt2,0(rd)`,
which Zilx's third addressing mode does in one: `lxsuwd rt2,(rb),ri`.
Funct5 `0b11110`, computing base + (zext32(index) << log2(size)), so
it folds the zero-extension as well as the scale.

This is what `a[i]` costs when the index is a 32-bit unsigned value and
the array is reached through a 64-bit base. The RV64 ABI keeps a 32-bit
value sign-extended in its register, an `unsigned` index is not, so the
top word has to be cleared before the value can be an offset -- which
the base ISA spells as a shift left and a shift back. Four instructions
on rv64gc, two with Zba's `shNadd.uw`, one with Zilx.

### What the check reports -- 4,963, and all of it saves four bytes

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 4,686 |
| Rust | 6 | 0 |
| Go | 12 | 277 |
| **total** | **31** | **4,963** |

Largest objects: 2,746 in debian-libllvm22, 1,735 in libxul, 135 in go
`link`, 78 in libmozsqlite3.

Four instructions is eight bytes at the very least against a four-byte
fold, so every site saves at least four. libxul's 1,735 are 216 at
`(8 -> 4)`, 728 at `(10 -> 4)` and 791 at `(12 -> 4)` -- 11,560 bytes;
debian-libllvm22's 2,746 are 1,096, 1,457 and 193 of those three --
14,670 bytes. Nothing reaches `(14 -> 4)` or `(16 -> 4)` in either,
because `c.slli` and `c.srli` cover the shift amounts this shape uses
and at least two of the four are always compressed.

### The width test, and why its value is not uniform

The `slli` must be by 32 exactly, since the zero-extension is from bit
31 and nothing else. The `srli` then carries the scale, and the scale
is the access width: `slli x,32` + `srli x,28` scales by 16, a stride
through 16-byte structures that no load width names.

What that test costs differs between the two big C++ objects by a
factor of thirty:

| object | integer loads of a foldable width | shift disagrees | share |
|---|---:|---:|---:|
| libxul | 3,829 | 82 | 2% |
| debian-libllvm22 | 18,411 | 12,799 | 70% |

10,133 of libLLVM's rejections are `srli 28` alone, a stride of 16.
What riscvlint sees is the stride and not the type, so read that as one
program's data structures showing through rather than as a fact about
16-byte records. Either way the same test is nearly free on one object
and decides the number on the other, which is the argument for keeping
it rather than reporting the quad on its shape: reading the shape alone
would put libLLVM at 18,411 against a real 5,612.

### What soundness costs here

Three writes disappear rather than the scaled shape's two -- the
widened index, the narrowed index and the address -- so the liveness
walk can be asked three times:

| | libxul | debian-libllvm22 | go `compile` |
|---|---:|---:|---:|
| width-matching quads | 3,747 | 5,612 | 52 |
| branch into the middle | 29 | 19 | 0 |
| the address still read | 1,352 | 2,210 | 25 |
| the narrowed index still read | 531 | 422 | 5 |
| the widened index still read | 100 | 215 | 0 |
| **reported** | **1,735** | **2,746** | **22** |

The common case writes one register throughout and needs no walk at
all: `slli a5,a5,32` + `srli a5,a5,29` + `add a5,a0,a5` +
`ld a5,0(a5)`. The `srli` writing a register the `slli` did not is
allowed, and is the case needing all three proofs at once; it is 1,194
of libxul's 3,747 and 347 of libLLVM's 5,612, so refusing it to save a
query would cost real sites. The relocation and sp/gp/tp tests cost 0
on all three objects.

All three width-matching rows reproduce the probe that preceded the
check exactly -- 3,747, 5,612 and 52 -- which is how the check was
checked.

### Zero on every object that declares Zba

Not 77 as in entry 26, but **0**, and the difference is not noise.
Zba's `add.uw` and `shNadd.uw` compute base + (zext32(index) << N) in
a *single* instruction, so where Zba is available the four-instruction
sequence does not exist at all rather than merely being rarer. ripgrep
has no `slli ...,32` + `srli` pair anywhere in it.

Which gives the shape three prices rather than two: four instructions
on rv64gc, two with Zba, one with Zilx.

### Deliberately not suppressed: the byte case and zext.w

A byte load's scale is 1, so its pair is `slli 32` + `srli 32`, which
is `check_slli_srli_to_zext`'s exact match. Both fire, and that is
deliberate: they are different extensions answering differently, the
same way the scaled shape's `slli`+`add` is also the `shNadd` check's.
Suppression is for two checks claiming one site under one extension,
which is what `zilx_folded` is for.

### 16 and 20. A computation a live register already holds -- 29,595 of 39,274  [implemented]

These were sized as two candidates and are one check. They come out of
one probe, split by one boolean: `cse|FRAME ADDRESS` is `addi` whose
base is sp or s0, `cse|ARITHMETIC` is everything else, and nothing in
`check_comp_remat` tells them apart. Same table, same match, same byte
rule. Written together the family is `cse|TOTAL` -- 27,908 C++, 5,786
Rust, 5,580 Go, which is 34,687 + 4,587 to the site.

#### 16, as measured -- 34,687

`addi rd,sp,K` or `addi rd,s0,-K` computing an address a live register
already holds, which is `mv rd,rprev` -- or a deletion where the address
is already in rd, 515 of the sites. ripgrep, adjacent:

```
   6f730: addi a0, s0, -0x70
   6f734: addi s3, s0, -0x70      -> mv s3, a0
```

25,251 C++, 5,660 Rust, 3,776 Go. 8,690 of them are already two bytes --
`c.addi4spn` -- and `c.mv` in place of one saves nothing, so the byte
figure counts the 25,482 four-byte rewrites at two bytes each and the
515 deletes at what they are encoded in, and no more. That is the same
byte rule `check_const_remat` applies, and here it removes a quarter of
the population rather than 97% of it.

The preconditions are generation tests rather than walks: the base
register unmoved since the first `addi`, and the earlier result still in
the register that received it. A conditional branch between the two does
not matter, for the reason the window's held values do not care about
one -- the second instruction is reached by falling through, and a side
entry resets the region. 4,972 sites across the probe's whole family sit
behind such a branch.

This is not the `auipc`+`addi` symbol address measured at 39 and
rejected above. That one is a linker-relaxed global address; this is a
frame slot, and the two populations do not overlap.

#### What the check reports -- 29,595 and 62,212 bytes

| corpus | sites | bytes | delete | mv |
|---|---:|---:|---:|---:|
| C++ | 21,230 | 43,756 | 650 | 20,580 |
| Rust | 3,450 | 6,924 | 20 | 3,430 |
| Go | 4,915 | 11,532 | 873 | 4,042 |
| **total** | **29,595** | **62,212** | **1,543** | **28,052** |

The check and the probe agree exactly, in all three cohorts, once the
probe is asked the check's own question rather than the family's. That
question is one key rather than two splits -- `cse|CHECK|reported`
against `cse|CHECK|no saving at 2 bytes` and `cse|CHECK|rd is sp/gp/tp`
-- because the two conditions are independent and subtracting them
separately double-counts wherever they meet. That was the arithmetic
candidate 18's reconciliation got wrong before it was measured jointly,
and the lesson is the only reason this one came out clean.

What the probe counts and the check does not report:

* **9,622 already spelled in two bytes.** `c.addi4spn` names the
  destination and `c.mv` would name it too, so the rewrite saves nothing
  and trades an instruction that depends on nothing for one that depends
  on another register. Same byte rule as candidate 6, where it removes
  97% of the population; here it removes a quarter.
* **64 writing sp, gp or tp.** `addi sp,s0,-K` over a frame that never
  moved is `check_redundant_sp_restore`'s finding, which says more; the
  other two hold what the ABI says they hold. 27 of ripgrep's 646 probe
  sites write one of the three, and 26 of those are already reported as
  that restore.

The delete/mv split is the one place the check reports *more* than the
probe: 1,543 against 1,517. The probe scans registers in order and takes
the first match, so where both the destination and some other register
hold the value it reports the move; the check tries the destination
first, because deleting is worth more than moving.

#### Where the probe and the check part

Nowhere, in the end -- but three rules had to be found first, and each
was worth a measurement. All three are the same distinction: a record in
the memory table is a claim about a place, and a record in the
computation table is a claim about a register, so a memory event takes
the first kind and leaves the second. Written the obvious way -- drop
the whole window wherever the window is dropped today -- the check
reported 456 of ripgrep's 646 sites instead of 601. The vector case was
145 of that 190, the fence and atomic 3, and a `csrr` between the halves
another 25 in libLLVM. "What the three tables do not share" above has
the detail.

#### What it collides with -- 232 of 29,595

Measured by intersecting the check's own reported addresses with every
other check's, per binary: 140 base-C compressible, 33 Zcb, 25 redundant
extension, 23 dead register definition, 11 `zext.w`. 0.78% of the
family, against 16,913 double-reports the other sixteen checks already
carry between them.

No stand-down was written for any of them, which is the opposite of the
decision candidate 18 needed. There the two findings *contradicted*:
`check_dead_store` deletes the first of two stores and
`check_silent_store` deletes the second, and applying both loses the
value. Here they agree -- an instruction that is both compressible and
redundant is both, and either rewrite is sound on its own. What is
double-counted is bytes, not correctness.

### 17. A run of zero stores one wider store would do -- 6,348  [implemented]

GCC zeroes a frame buffer one byte at a time. libQt6Core, seven in a
row, 28 bytes of instructions to zero 7 bytes of frame:

```
   f65ca: sb zero, -0x6f(s0)
   f65ce: sb zero, -0x6e(s0)
   ...
   f65e2: sb zero, -0x69(s0)
```

Covering [-111,-104) with stores whose offsets are naturally aligned
takes three -- `sb -111`, `sh -110`, `sw -108` -- so 16 of the 28 bytes
go. Only a zero value merges: `sd rD` in place of two `sw rD` would
write rD's high half to the second slot, and nothing says a register's
halves are the two values that were stored.

Two things this measurement had wrong before it was right, both worth
recording because both inflate:

* **Read as pairs it is the wrong shape.** Adjacent pairs come to 50,755
  sites; the same code read as runs is 30,321. A run of seven `sb` is
  one finding worth 16 bytes, not three pair-merges worth 4 each, and
  the pair count cannot see the difference.
* **Pricing the survivors as compressible credits candidate 3.** Four
  `sd zero,K(sp)` cover 32 bytes and merge into nothing at all, and Go
  leaves them uncompressed; a cost model that gave the merged store
  `c.sdsp` reported 11,333 Go sites and 61,388 bytes whose whole saving
  was the compression candidate 3 already counts. Priced in the encoding
  the run itself uses, Go's sp figure is 1,239 sites and 5,906 bytes
  rather than 12,572 and 67,294.

Restricted to sp and fp, where the ABI fixes the base alignment and the
offset decides the rest. Another 23,973 sites and 232,960 bytes -- four
times the sites and seven times the bytes -- run through a base whose
alignment the encoding does not give, and those are the ones where a
byte-at-a-time store may be the deliberate choice rather than the missed
one. The frame sites are the ones where the compiler knew the alignment
and emitted the run anyway.

#### What the check reports -- 6,348 and 32,960 bytes

| corpus | sp | fp | sites | bytes |
|---|---:|---:|---:|---:|
| C++ | 3,153 | 1,760 | 4,913 | 24,340 |
| Rust | 9 | 134 | 143 | 588 |
| Go | 1,239 | 53 | 1,292 | 8,032 |
| **total** | **4,401** | **1,947** | **6,348** | **32,960** |

The site count is the probe's exactly, in both cohort and base splits.
The byte figure is 1,151 higher, and that is a third pass at the
pricing rather than a difference of opinion -- the first two are
recorded above and both were wrong in the same place.

#### The third pricing, and why it is the one that adds up

The probe prices the whole replacement at the run's *average* encoded
size. That is fine for a run of one width and meaningless for a run of
several: 100 of the 6,348 mix widths (63 C++, 37 Go), and for those the
average is not the size of any instruction. gofmt 0x82198 is one:

```
   82198: sb zero,47(sp)     4 bytes
   8219c: sd zero,48(sp)     2, c.sdsp
   8219e: sd zero,56(sp)     2, c.sdsp
   821a0: sb zero,46(sp)     4 bytes
```

12 bytes covering [46,64), which three stores cover: `sh 46`, `sd 48`,
`sd 56` -- 4 + 2 + 2 = 8. The saving is 4. The probe's average of 3 puts
it at 3, and a first version of the check that priced the whole
replacement at the run's *widest* encoding put it at 0 and lost the site
entirely.

What the check does instead is price every store on both sides at the
smallest base C encoding that can hold it. That is not an accounting
convenience; it is what makes this check's figure and
`check_c_compressible`'s add up rather than overlap. gh 0x52ff4:

```
   52ff4: sw zero,48(sp)     left wide by Go
   52ff8: sw zero,52(sp)     left wide by Go
```

Eight bytes are there and one `c.sdsp` would do, so two survive and six
go. The compression check reports both stores at 4 -> 2, which is four
of the six. This check reports 4 -> 2, which is the other two. Priced at
the bytes the binary carries it would have reported 8 -> 2 and the two
checks would have claimed ten between them against a true six.

The 514 instructions where the two checks meet are all of this shape,
and none of them is double counted. 507 more sit under a
`check_dead_store` finding, and those are a real either/or: a slot the
code goes on to overwrite is better deleted than merged.

#### What the k test is for

`zrun_cover` counts the cheapest aligned cover and the check requires it
to be shorter than the run. That test never decides on its own: the
run's own stores are already a cover of the range, so an aligned cover
that costs less is necessarily a shorter one, and where the run is
misaligned enough that the aligned cover is *longer*, it costs more as
well. Removing it changes nothing in any of the three cohorts. It stays
because it is what the finding claims, and the byte test is only its
price.

### 18. A store of bytes the slot already holds -- 6,765 of 7,330  [implemented]

The dead store read from the other end: `check_dead_store` deletes the
first of two stores, this deletes the second. ripgrep, adjacent:

```
  14cd22: ld s2, -0x178(s0)
  14cd26: sd s2, -0x178(s0)      -> delete
```

The check reports 6,765 sites and 20,194 bytes -- 5,341 Go, 1,199 C++,
225 Rust. 5,635 of them are a slot stored and stored again and 1,130 are
a slot loaded and written back unchanged, and the two cohorts sit at
opposite ends of that split: Go is 5,332 of the first and 9 of the
second, C++ and Rust together are 303 and 1,121.

Its whole content is that `held` and `unread` do not have the same
lifetime. Two things take `unread` away and leave `held` alone -- a
conditional branch, because "dead" means the overwrite is certain and on
the taken path it does not happen, and a load through a base that cannot
be shown to miss the slot, which may be the read that keeps the earlier
store alive. Neither disturbs the register, so both are this check's
findings and not the dead store's. What is left over, two stores of the
same register with neither between them, is 274 sites, and this check
stands down on them.

It compares the record's width and not its kind, which is the one place
it differs from the three window checks around it. They claim something
about the register a load produced, where `lb` and `lbu` are the same
bytes and not the same value; this claims something about the bytes,
which do not record how they were read. A slot armed by `lwu a0,K(sp)`
is written back unchanged by `sw a0,K(sp)` exactly as one armed by `lw`.
x0 is a finding rather than a refusal for the same reason the width
rule is the way it is: the checks that rewrite a load refuse a stored
zero because their rewrite becomes `li rd,0` rather than a move, and
this one deletes. It has to split the case its neighbours refuse whole,
though. A record armed by a *store* of x0 says the bytes are zero and x0
cannot change, so storing zero again is a finding. A record armed by a
*load* into x0 -- `ld x0,K(sp)`, a legal no-op -- says only that x0
holds what is at the address, which is not true of any address. The
corpus has no site either way and the guard costs nothing; it is here
because the two look identical in the record, and N11 of the fixture
fails without it.

Frame slots only, which is `check_dead_store`'s restriction for
`check_dead_store`'s reason: a heap address may alias anything and may
be a device register that has to be written whatever it holds. It costs
319 of the probe's 7,330 sites.

#### Where the probe and the check part

The two reconcile to 28 sites in 6,765, and it took two corrections to
get there rather than one.

The first was arithmetic. The probe reports the base split and the
dead-store overlap as separate keys, and subtracting both from the total
double counts the sites that are in each -- 232 - 107 - 13 = 112 for
libLLVM against the check's 123. A joint key was added, and nine of the
eleven C++ binaries then reconcile exactly.

What is left is 28 sites the check finds and the probe does not, and it
is the second of the two flag lifetimes above: the probe modelled the
conditional branch and not the load. A store, then `ld a1,0(a3)`, then
the same store again is a site the probe files under "the dead store
owns it" and the check reports, because that load took `unread` away.
Positive 6 of the fixture is that shape.

Two sites go the other way, and they are the same function statically
linked into `firefox-esr` and into `pingsender`:

```
   38654: sb a1, 33(sp)
   38658: sb a2, 34(sp)
   3865c: sb a3, 35(sp)
   38660: ld a2, 32(sp)
   38662: ld a0, 0(s8)
   38666: srli a1, a1, 0x38
   38668: sd a2, 32(sp)          <- the probe reports this, the check does not
```

Assembled into a file of its own the check finds it, so the rule is not
the problem: the 24-slot window has filled before the `ld` gets to arm a
record. Rebuilt with 64 slots both binaries report 17 instead of 16,
which is the whole of that difference and the only place in the corpus
the bound costs anything. It stays at 24: raising it re-measures five
other checks to buy two sites.

### 19. A conditional branch over an unconditional jump -- 5,362  [implemented]

`beqz a0,L` + `j X` + `L:` is `bnez a0,X` with the jump gone, whenever X
is inside the branch's +/-4KB. libQt6Core:

```
   e8254: bne s1, s5, 0xe825c
   e8258: j 0xe91a4               -> beq s1, s5, 0xe91a4
```

The shape itself is 128,361 sites and almost all of it is the standard
way to spell a conditional branch out of range: 122,999 have a target
the branch could not reach, which is not a finding but the encoding
working as designed. 5,362 are in range. 73 of those save nothing -- a
two-byte `c.beqz` whose new target is outside its own +/-256 has to grow
to four, giving back what the jump gave -- and the byte figure excludes
them.

The jump must not itself be a branch target, or the paths that reach it
lose their transfer. That is a bit lookup in the table
`mark_branch_targets` already builds.

#### What the check reports -- 5,362 and 15,514 bytes

| corpus | sites | bytes |
|---|---:|---:|
| C++ | 4,691 | 13,136 |
| Rust | 340 | 1,054 |
| Go | 331 | 1,324 |
| **total** | **5,362** | **15,514** |

Exactly the probe, in all three cohorts and on both columns. Two rules
the check has and the probe did not turned out to cost nothing: the jump
must be `j` rather than `jal` -- the second writes a link register that
would stop being written, and no site in the corpus is that shape -- and
neither half may be relocated, which no site is either.

A third rule is new and is the one worth recording. Where the jump goes
exactly where the branch goes, both paths already meet: the pair is dead
rather than foldable, and inverting the branch would leave a branch to
the next instruction rather than removing anything. Those sites are
candidate 21's, and the check hands them over rather than reporting a
worse rewrite. None occur in the corpus; the fixture has one.

The inverted branch is priced at the original's own encoding class. A
four-byte branch stays four even where the new displacement would fit
`c.beqz`, because Go leaves compressible branches wide and that saving
is `check_c_compressible`'s. Pricing it the other way is the mistake
candidate 17's first cost model made, one candidate above.

Four shapes come out of that, and they account for the byte figure
exactly:

| branch | jump | inverted | sites | each |
|---|---|---|---:|---:|
| 4 | 4 | 4 | 2,468 | 4 |
| 4 | 2 | 4 | 360 | 2 |
| 2 | 4 | 4 | 2,272 | 2 |
| 2 | 2 | 2 | 189 | 2 |
| 2 | 2 | 4 | 73 | 0 |

The last row is reported anyway: an instruction and a taken branch go,
and the finding says the size did not change. That is the same call
`check_slli_add_to_shadd` makes for the pair that is four bytes either
way.

98 of the 5,362 are also reported by `check_c_compressible`, which has
the branch as a four-byte encoding with a two-byte spelling. The fold is
the better of the two -- it saves four bytes where the compression saves
two, and removes an instruction as well -- but no stand-down is written,
for the reason candidate 16's section gives.

### 20. The same arithmetic computed twice -- 4,587  [implemented]

Written as part of candidate 16 above, which has the check's figures and
its reconciliation. This section is what the probe measured on its own.

Candidate 16 without the frame-address idiom in it: the same mnemonic,
the same sources, the same immediate, with nothing written in between.
1,002 of the sites are already in the destination register and delete.

```
   c69d4: srliw a3, a5, 0x17
   c69d8: srliw a2, a5, 0x17      -> mv a2, a3
```

```
   43934: sext.w t1, t0
   43938: bltz t1, 0x43972
   4393c: sext.w t0, t0           -> mv t0, t1
```

Eligibility is structural rather than a mnemonic list, because the match
is on the mnemonic anyway: one GPR written, no memory operand, not a
transfer, and not one of the instructions whose result is not a function
of its register operands -- `csrr` and `rdtime` read state the window
does not model, the f-prefixed GPR writers read the other register file,
`li` and `lui` are candidate 6, `auipc` is the address
re-materialization rejected above at 39, and `mv` is move coalescing,
rejected at 192.

One rule here was a false positive before it was a rule: a record whose
def wrote one of its own sources (`add a0,a0,a1`) does not leave that
source in the register the record names, so the generation test would be
asking the wrong question and every later `add rd,a0,a1` would match.

### 21. A transfer to the instruction that follows it -- 3,702 of 3,718  [implemented]

```
   70c9c: j 0x70c9e
   70c9e: ld a1, -0x50(s0)        -> delete the j
```

3,674 of the 3,718 are a two-byte `c.j` to the next instruction -- a
block-placement leftover in LLVM's output. The smallest candidate here
and the smallest check: no state, no window, one comparison against the
address that follows.

The check reports 3,702 of them and 7,458 bytes: 2,851 C++, 831 Rust and
20 Go. The 16 it declines are the whole content of the measurement, and
they were found by reading the probe's own examples rather than its
counts. `jnext|jump|4 bytes` is 19 sites, and capstone prints two
different instructions the same way in that key:

```
   2d670: jal 0x2d674          firefox-esr -- writes ra
  418ba4: j 0x418ba8           restic -- writes nothing
```

`jal rd,X` with rd other than x0 leaves the address of the following
instruction in a register, which makes it a PC materialization rather
than a no-op. All 16 are in Firefox; restic's three four-byte jumps are
the x0 link and are reported. A check that keyed on "an unconditional
transfer to the next address" and not on rd would delete a write.

The other 25 are conditional branches to the next instruction -- 24
four-byte and one two-byte. They are the same no-op and are reported.

4 of the 3,702 are also reported by `check_c_compressible` -- a
four-byte jump that has a `c.j` spelling. Deleting beats compressing,
and no stand-down is written.

### 22. A bit-cast routed through a frame slot -- 1,155 of 3,258  [implemented]

`fsd fa0,K(sp)` then `ld a0,K(sp)`, which `fmv.x.d` does in one
instruction and no memory at all. It was counted by the `fwd|` probe as
a reason a store-to-load forward is unavailable -- 3,238 C++ and 20 Go
-- rather than by a probe of its own, and it was the one row here that
had never had its own preconditions applied.

The same probe says the FP-to-FP case is not worth a check: 409 sites
where both halves are floating point (`fwd|fmv.s` 396, `fwd|fmv.d` 13),
all of them C++.

#### What the preconditions cost -- 2,380 of 3,258

A `bitcast|` probe with the check's own rules puts the family at 2,380:

| reason | sites |
|---|---:|
| **reportable** | **2,380** |
| the stored register was overwritten | 850 |
| the widths or the extension do not line up | 23 |
| the stored register was x0 | 5 |

878 of the ledger's 3,258 were never opportunities. That is what a
rejection key measures when nobody asks it a question of its own, and it
is the last row of this file to have had one.

#### The byte figure, which is zero

| form | sites |
|---|---:|
| `fmv.w.x` | 867 |
| `fmv.x.w` | 1,082 |
| `fmv.x.d` | 223 |
| `fmv.d.x` | 208 |

None of the four has a compressed spelling. Against a four-byte load the
rewrite breaks even; against a two-byte one it costs two, and 869 of the
2,380 are that. The check refuses those, which leaves **1,155 sites and
0 bytes** -- 1,145 C++ and 10 Go.

It is the only check here whose value is not bytes. What it removes is a
load, a store-to-load dependency through memory, and often the frame
slot with it. The byte rule it does apply is the tool's usual one: never
report a rewrite that grows the code.

#### What the window bound costs it

1,511 of the 2,380 have a four-byte load, and the check reports 1,155 of
them. 327 of the difference is the window filling: `RVL_SLOTS` is 24 and
`slot_for` stops recording once they are gone, so the store never arms a
record. Rebuilt at 64 the check finds 1,482. The last 29 are the two
tables keying differently -- the probe holds 48 records keyed on
(base, displacement, width), and the window holds 24 keyed on
(base, displacement, *kind*), so the same code fills them at different
rates.

Raising the bound is now measured rather than guessed, and it is the
same trade candidate 18's section declines, priced properly for the
first time. `RVL_SLOTS 64` would add 1,344 sites across six checks:

| check | +sites |
|---|---:|
| a slot stored and then loaded back | 688 |
| a bit-cast routed through a frame slot | 327 |
| a load into the register that still holds it | 160 |
| redundant reloads | 87 |
| dead store to a frame slot | 47 |
| a store of bytes the slot already holds | 35 |

It stays at 24 here: raising it re-measures six published figures, which
is a decision of its own rather than part of writing this check.

#### What it cost the table

The window refused floating-point accesses before this, and the comment
saying so gave the reason: its write scan reads `cs_reg_to_num`, which
cannot see the f registers, so an f-register claim would never have been
taken away. Capstone does report them -- `cs_regs_access` on
`fadd.d fa0,fa0,fa1` names fa0 and fa1 -- so the scan gained a second
pass and the records arm.

Every other reader of the table then has to skip a record whose register
is in the other file, since f10 and x10 are two registers and `data`
alone cannot tell them apart. `rv_mem_is_fp` of the record's kind is the
discriminator, and exactly one reader needs it: `check_silent_store`,
which matches on `data`. Two others were given the same guard and both
turned out to be unreachable, one of them provably:
`check_store_to_load` looks for a held *store* record at exactly
(base, displacement) and two store records at the same displacement
always share the byte there, so a store arriving clears whatever was
held before it and at most one is ever held. Both guards were removed
after the corpus confirmed the argument.

### Missed compression in the base C extension  [implemented]

Missed compression in the base C extension is Go's alone. The two RVC
rules a shape token can decide showed GCC and LLVM leaving essentially
nothing on the table (384 of 4,629,930 `mv`, 0 of 3,065,349 in-range
`li`), so a check here is worth writing only for Go-built binaries, and
sizing it means an encodability pass over the whole C extension rather
than the handful of forms Zcb needed.

## 28. A multiply by 3, 5 or 9 -- 416  [implemented]

`li rc,{3,5,9}` + `mul rd,rx,rc`, which one Zba instruction does:
`sh1add rd,rx,rx` is rx + (rx << 1), and `sh2add`/`sh3add` give five
and nine the same way. Both operands name the multiplicand -- the shift
supplies the even part of the factor and the addend the odd one.

The entry exists because a pair dump was being re-counted for something
else and this fell out of it. The question asked was which constants a
`li` feeds into a multiply or divide, in the hope that strength
reduction had been left undone somewhere; the answer was mostly that it
had not, and the one column with anything in it was 3, 5 and 9.

### What the check reports -- 416, all of it Go

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 0 |
| Rust | 6 | 0 |
| Go | 12 | 416 |
| **total** | **31** | **416** |

Per object: 66 in `compile`, 58 in restic, 55 in `go`, 49 in gh, 37 in
`fix` and `vet`, 31 in `link`, 24 in `cover`, 20 in `asm`, 17 in `cgo`,
12 in `gofmt`, 10 in `preprofile`.

1,046 bytes: 309 sites at `(6 -> 4)` where the `li` was compressed and
107 at `(8 -> 4)` where it was not. 416 instructions. By factor, 385
threes, 19 fives and 12 nines -- nine tenths of the population is one
factor. What that 3 is doing in the source the check cannot see: a
three-word stride and a `* 3` written out are the same two instructions
here.

The two byte figures are two builds rather than a mixture. Every one of
gh's 49 and restic's 58 has a wide `li`, and every one of the ten
`golang-1.26-go` tools' 309 has a `c.li`; nothing is mixed within an
object, which puts the difference in the build rather than in the code.
It is the same assembler behaviour the base-C row of the table is about,
visible here at 107 sites instead of 2.9 million. All 107 are also
reported as compressible to a base C form -- the only overlap with
another check found at any of these sites.

### The zeros are real, not the gate

The C++ objects mostly declare an arch string without Zba, so the gate
alone would explain a zero. It is not the gate. With the gate forced
open by `-m zba`:

| object | `li` of 3/5/9 | no `mul` next | reads it once | folds |
|---|---:|---:|---:|---:|
| libxul | 105,450 | 105,431 | 2 | 0 |
| debian-libllvm22 | 75,090 | 75,080 | 0 | 0 |
| ubuntu-libllvm22 | 72,533 | 72,530 | 0 | 0 |
| libllvm20 | 66,201 | 66,193 | 0 | 0 |
| uutils coreutils | 7,644 | 7,635 | 0 | 0 |
| ripgrep | 3,065 | 3,065 | 0 | 0 |
| **all 19 C++/Rust** | **343,378** | **343,323** | **2** | **0** |

libxul's two are both branch targets, which is why its `folds` column is
0 rather than 2. 53 more across the 19 objects have a multiply adjacent
to the `li` that does not read it exactly once -- an unrelated multiply
standing next to a loaded constant, not a near miss.

The middle column is the result. These toolchains load 3, 5 and 9 by the
hundred thousand and almost never to multiply by one. Of the 82,825
pairs corpus-wide where such a constant feeds the next instruction, 69%
feed a conditional branch and 21% a store -- a comparison against a
small number, or writing one into a field -- against 1,099 that feed a
multiply and 25 a divide. GCC and LLVM reduce a multiply by a small
constant to shifts and adds in the compiler, with or without Zba, so
nothing reaches the encoder in this form.

This is the same division as the two shift-add families above it, and
for the same reason: 13,180 of 13,418 shNadd sites and 18,071 of 18,125
zext.w sites are Go's too.

### What it costs: one liveness query, and nothing else

712 pairs across the Go objects have the shape and 416 are reported. The
entire difference is the constant still being live after the multiply:
296 sites, 42%. Per object the proof costs 50 of `compile`'s 116, 37 of
restic's 95, 31 of gh's 80, 25 of `asm`'s 45.

Every other precondition costs nothing measurable. No Go site is lost to
a relocation, to an sp/gp/tp destination, or to a multiply adjacent to
the `li` that does not read it exactly once -- that last test rejects 53
sites corpus-wide and every one of them is in a C++ or Rust object. The
only branch-target rejections anywhere are libxul's two. That is unusual
for this file, where the indexed-load entries spend most of their
population on their preconditions, and it follows from the shape being
two adjacent instructions with one register between them rather than
three or four.

The 712 also reconciles exactly with the probe, which is rarer in this
file than the check itself. The pair dump counted 712 dependent
`li {3,5,9}` + `mul` pairs, and the check counts 712 shapes reaching its
liveness query across the Go objects. The two extra shapes in the corpus
-- libxul's -- are absent from the probe for the same reason the check
rejects them: `pairscan` does not emit a pair whose second instruction
is a branch target, so both sides apply that rule and agree to the
instruction. Every other entry here has a gap between what a shape scan
sees and what a check with preconditions reports; there is none here
because the probe's `dep` column already encodes this check's only other
structural precondition.

### What the same probe turned up and did not become a check

The probe classified every `li` feeding a multiply, divide or remainder.
Four columns were worth sizing: one is this entry, one became entry 29,
and two were rejected here.

| shape | dependent sites | verdict |
|---|---:|---|
| `li` 3/5/9 + `mul` | 712 | this entry |
| `li` 2^k + `mul` | 4 | compilers already shift |
| `li` 2^k + `divu`/`remu` | 134 | written: entry 29, and **0** |
| `li` other + `mul` | 16,313 | no fold exists |

The 4 is the headline rejection. A multiply by a power of two is a
shift, and in 108 million instructions four dependent pairs load one --
so the classic strength reduction is one a check has nothing to say
about, which was the opposite of what the probe was looking for.

The 134 looked like a real fold and is entry 29, where it was written
and measured at 0. The probe found 165 dependent pairs loading a power
of two into a divide or remainder: 122 unsigned divides, which become
one `srli`, 12 unsigned remainders, which become one `andi` of the mask,
and 31 signed -- 22 `div`, 8 `divw`, 1 `remw` -- where a bare shift is
wrong without the bias correction `div` performs. What that count could
not see is which operand the dependency runs through, which for a
non-commutative operation is the whole question; entry 29 says what
happened to it.

The 16,313 is not arithmetic at all. Its constants are 24 (2,933 sites),
40 (2,029), 88 (1,396), 10 (1,215), 104 (919), 48 (757) and a long tail
-- record sizes, `i * sizeof(T)`. Most are 2^k +/- 2^j, which is already
two shifts and an add, and the rest a power of two times a small odd
(88 = 8*11, 104 = 8*13, 152 = 8*19, 100 = 4*25). There is no
one-instruction form to fold them into, Zba or otherwise, so the column
is large and empty.

## 29. An unsigned divide or remainder by a power of two -- 0  [implemented]

`li rc,2^k` + `divu rd,rx,rc` is `srli rd,rx,k`. `divuw` divides the low
words and sign-extends its 32-bit quotient, which is exactly what
`srliw` does with its shift; `remu` and `remuw` by 2^k are the low k
bits, which is `andi rd,rx,2^k-1`. All three replacements are RV64I, so
there is no extension gate -- the finding stands whatever an object's
arch string says, as it does for the dozen other checks here whose
rewrite is a base-ISA instruction or a deletion.

It is also the only check here whose population is zero with no gate to
blame for it. The bit count and the three indexed loads report nothing
under the corpus's own declarations and plenty under `-m`; this one has
nothing to force on, so zero is the whole answer. The measurement is
the entry.

### Why the probe's 134 was not a population

Entry 28's probe counted 134 dependent pairs where a `li` of a power of
two is followed by an unsigned divide or remainder. `pairscan`'s `dep`
column says the second instruction reads a register the first wrote. It
does not say *which* operand, and for a non-commutative operation that
is the entire question: `divu rd,rx,rc` is a shift and `divu rd,rc,rx`
is a constant divided by a variable, and both are `dep`.

What the check finds, counting both `li` and `lui` and every immediate
rather than the probe's small-immediate `li` tokens. The first row is a
ceiling rather than a count of constants: a `lui` whose immediate is a
power of two is often the high half of something else, and only its
being adjacent to a divide makes it interesting.

| | sites |
|---|---:|
| `li`/`lui` whose immediate alone is a power of two | 1,593,373 |
| followed by an unsigned divide or remainder on it | 618 |
| -- the constant as the **dividend** | 603 |
| -- neither operand the constant | 31 |
| -- the constant as the divisor: the real shape | 15 |
| reported | **0** |

603 of 618. The remaining 15 all fail a precondition: 13 are branch
targets and 2 leave the divisor live afterwards. The two bounds that
come from the replacement rather than the shape -- `andi`'s 12-bit
signed immediate capping a mask at 2047, `srliw`'s five-bit shift
amount -- reject nothing, and neither does the relocation or sp/gp/tp
test.

This is the lesson of the entry and it generalises past this check: for
any non-commutative operation, a `dep` count is an upper bound with no
stated error, because the direction of the dependency is exactly what
decides whether a fold exists. `sub`, the shifts and the stores are all
in the same position.

### The 13 are not near misses

One of them, in `golang-1.26-go--go` inside `debug/elf.(*File).DynString`:

```
0x3fa172:  j 0x3fa178          <- jumps over the li
0x3fa176:  c.li t1, 8
0x3fa178:  remu t1, a1, t1
```

A path reaches the `remu` without executing the `li`, so on that path t1
is not 8 and `andi t1,a1,7` computes something else. The branch-target
rule is doing correctness work here rather than being conservative --
decoded by hand, by scanning the enclosing function for branches whose
target is the `remu`, which found exactly that one `j`.

All 13 are branch targets by construction, and the one decoded above is
what that means in practice: two instructions adjacent across a
control-flow merge rather than a missed peephole. The other twelve were
not decoded individually. Read with the 603, the conclusion is that all
three toolchains in this corpus reduce an unsigned divide by a power of
two in the compiler, and what the shape scan saw afterwards was noise.

### Why it is kept rather than removed

Entry 23 has the opposite precedent: its absolute `lui %hi` + `fld %lo`
arm was written, measured at 0, and removed rather than shipped
unmeasured. The difference is what a zero means in each case. That arm
was zero because the *spelling* it looked for does not occur here --
where the shape appears at all its `lui` is compressed, so there was no
four-byte form to find. This check is zero because the three toolchains
in this corpus already do the fold. The rewrite needs no extension, so
anything built by a compiler that does not do it -- older toolchains,
`-O0` output, hand-written assembly, a JIT -- would be reported, and the
planned JIT corpus is the obvious place for it to come back non-zero.

Shipping it on those grounds is a judgement rather than a measurement,
and this paragraph is here so that the judgement is on the record with
its number next to it: 0 of 108,165,211 instructions.

## 30. A constant loaded for one equality branch -- 177,581  [implemented]

`li rc,K` + `beq`/`bne rx,rc,L`, which Zibi's `beqi`/`bnei rx,K,L` does
in one instruction with K as a five-bit immediate. RV64I has no
compare-immediate-and-branch, so a comparison against a constant has to
materialize it into a register first. This is that shape, and it is the
reason for the extension.

### How it was found

Entry 28 ended with a question it did not need to answer. It found the
constants 3, 5 and 9 being loaded by the hundred thousand and almost
never multiplied by -- so what are they for? The successor distribution
answered it: of 82,825 dependent pairs corpus-wide where such a
constant feeds the instruction after it, **69% feed a conditional
branch** and 21% a store, against 1% feeding a multiply.

Those branches were most of what the distribution found and none of
what entry 28's check reports. Asking what a one-instruction form for
*them* would look like turned up `RISCVInstrInfoZibi.td`.

### What Zibi is, from the tablegen

| | |
|---|---|
| instructions | `beqi`, `bnei`, and nothing else |
| condition | equality only -- `ZibiCond` is `isIntEqualitySetCC` |
| immediate | `imm5_zibi`: 1..31, **or -1** |
| encoding | funct3 010 and 011 in OPC_BRANCH, four bytes, B-type |
| status | `RISCVExperimentalExtension` at **0.1**; the specification is 1.0, released for ratification 2026-12-04 |
| profiles | none |
| capstone | does not decode it |

Zero is absent from the immediate range deliberately, and the evidence
was `imm5_zibi`'s own predicate, there being no specification to read
when this was written: `(Imm != 0 && isUInt<5>(Imm)) || Imm == -1`. The
1.0 text agrees: a `cimm` of 0 encodes -1, and 1 to 31 themselves.
`beq rs,x0`
already compares against zero, so the encoding spends that slot on -1.
The detail is worth having -- a check that assumed a plain five-bit
unsigned field would miss every -1 and would wrongly offer a fold for
every comparison against zero, which is a population of its own that
`beqz` already covers. 18 of libmozsqlite3's 726 sites are -1.

Zibi was a stage earlier than Zilx when the check was written, 0.1 and
experimental in LLVM, and has since passed it: 1.0, released for
ratification. Both are in no profile, so this check reads the
extension set the same way the three Zilx checks do -- positively
present, not merely un-denied -- and reports nothing under any object's
own declaration.

One difference from Zilx is worth recording. The *instruction* does
exist in shipping silicon, as a vendor extension: CORE-V has
`cv.beqimm` and `cv.bneimm`, which capstone does decode even though it
does not decode Zibi. So unlike the indexed loads, this fold is one
some real hardware can execute today, under another name and with its
own immediate range, which has not been checked against this one.

### What the check reports -- 177,581 under `-m zibi`

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 166,378 |
| Rust | 6 | 5,766 |
| Go | 12 | 5,437 |
| **total** | **31** | **177,581** |

Largest objects: 47,115 in libxul, 39,641 in debian-libllvm22, 38,997 in
ubuntu-libllvm22, 36,710 in libllvm20, 1,869 in uutils, 1,683 in
libgkcodecs, 1,360 in go `compile`, 1,307 in ripgrep.

This is the first entry in the file whose population is C++'s rather
than Go's -- 94% of it, with the four largest contributors being three
LLVM builds and libxul. The two shift-add families and the base-C row
are Go's assembler, and the contrast is worth noting, but what these
comparisons are in the source the check cannot see: it reads `li` and
`beq` and not the switch arm or enum test they may have come from. The
measured fact is the concentration in the largest C++ objects.

It would be fourth in the table of reported checks if it appeared there,
behind base-C compression (2,996,620), the call pair (292,301) and the
stack-pointer restore (216,226).

358,328 bytes. 175,998 sites are `c.li` + `beq` at `(6 -> 4)` and 1,583
are a wide `li` at `(8 -> 4)`, so 99% save exactly the two bytes the
compressed `li` took. Nothing saves more: the branch keeps its own
displacement and so its reach, `beqi` is four bytes with no compressed
form, and the branch being replaced was never compressed either --
`c.beqz` and `c.bnez` compare against x0 and these compare two
registers.

### What it costs: one proof made twice

| | sites |
|---|---:|
| shapes with an in-range immediate | 461,300 |
| -- constant live on a successor | 280,487 |
| -- branch reachable from elsewhere | 3,232 |
| reported | **177,581** |

61% of the raw shape goes, nearly all of it to liveness. The constant
has to be dead on **both** successors and a linear scan sees only the
fall-through, so the proof is made twice -- at the fall-through and at
the branch target -- exactly as `check_cond_to_branch` makes it, whose
own comment says the taken path is where half of its raw population
turns out to be live. Relocations and the sp/gp/tp test cost nothing
here.

### What Zibi does not cover, measured

Two populations sit next to this one and have no Zibi form:

| shape | dependent sites |
|---|---:|
| `li` + `beq`/`bne`, immediate outside 1..31 and -1 | 238,018 |
| `li` + `blt`/`bltu`/`bge`/`bgeu`, any immediate | 273,747 |

The second is the larger and is the extension's own design decision:
equality only. An ordered comparison against a small constant is at
least as common as an equality one and gets nothing. Both figures are
recorded here because they are the obvious next question about the
extension, and because they bound what a later version of it could add.

### What else the same pass turned up and did not become a check

`li rc,K` + `mv rd,rc` folds to `li rd,K`, and no existing check reports
it -- verified directly rather than assumed. The pair dump sized it at
50,044 dependent pairs, which looked like a fourth-ranking check.

Written as a throwaway with the real preconditions it reports almost
nothing: 0 of go `compile`'s 10,175 shapes, 0 of ripgrep's 424, 5 of
libQt6Core's 306. 91% to 94% is lost to liveness, and the reason is the
shape itself -- a compiler emits `li` then `mv` precisely when it needs
the constant in two registers, which is exactly when the `li` cannot be
deleted. Rematerializing instead of copying would break the dependency
without changing the size, and this project reports size and instruction
count rather than latency.

One oddity fell out of the same count and is recorded for its own sake:
53 dependent pairs of `li rc,0` + `bnez rc,L`, a branch on a register
just proved zero. That is a never-taken branch rather than a missed
peephole, and at 53 sites across 108 million instructions it is not
worth a rule.

## 31. A constant loaded for a branch against zero -- 281  [implemented]

`li rc,{0,1}` + `blt`/`bge`/`bltu`/`bgeu` against it, where the
comparison is already a zero test and x0 serves where the loaded
register did. `rx <u 1` is `rx == 0`, so that pair is `beqz rx`; `rx <
1` is `rx <= 0`, which is `bge x0,rx`; against 0 the signed forms are a
plain substitution of x0 for the constant.

Ten of the sixteen (comparison, constant, operand-position)
combinations have such a form. Two are settled rather than folded --
`bltu rx,0` is never taken and `bgeu rx,0` always is, which is a
dead-branch finding and not this one -- and four are `K,rx` with K of 1,
where `1 <u rx` and `1 >=u rx` are two-value tests with no zero form.
Every row was checked by brute force over both signed extremes, 0, 1 and
values straddling the sign bit rather than reasoned about twice, which
is cheap insurance on ten hand-derived equivalences.

### This is not entry 30's 273,747, and no check is

Entry 30 recorded 273,747 dependent `li` + ordered-branch pairs as the
population Zibi's equality-only design leaves behind. That is not a
candidate, and the reason is worth stating plainly: **no extension gives
riscv64 an ordered compare-immediate-branch.** Searched rather than
assumed, across every `.td` in LLVM's RISC-V backend -- which is this
project's oracle of record for what an assembler will accept, and the
limit of the claim: an extension LLVM does not model is one this search
cannot see.

| | |
|---|---|
| Zibi | `beqi`/`bnei` only -- `ZibiCond` is `isIntEqualitySetCC` |
| Xqcibi (Qualcomm) | has the full ordered set, `qc.blti` through `qc.bgeui`, and is `IsRV32` |
| XCVbi (CORE-V) | `cv.beqimm`/`cv.bneimm`, equality only, and `IsRV32` |

So the ordered half has no one-instruction form at all on a 64-bit
target, and the 273,747 stays a measurement of what the ISA cannot do
rather than a backlog item. What *is* foldable is the slice where the
constant is 0 or 1, because then no immediate is needed -- and that
needs no extension, which is this entry.

### What the check reports -- 281

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 79 |
| Rust | 6 | 0 |
| Go | 12 | 202 |
| **total** | **31** | **281** |

Per object: 109 in gh, 93 in restic, 28 in ubuntu-libllvm22, 26 in
libllvm20, 15 in debian-libllvm22, 9 in libxul, 1 in libgkcodecs.

1,050 bytes, from four different deltas: 34 at `(8 -> 2)`, 168 at
`(8 -> 4)`, 8 at `(6 -> 2)` and 71 at `(6 -> 4)`. The 42 that reach two
bytes give back the branch's two as well as the `li`'s, because `beqz`
and `bnez` compress when the register is one of x8-x15 and the
displacement fits CB format; the `(8 -> 2)` sites save six bytes each,
the largest single-site saving of any check here. libxul shows both
halves of that rule at once: `beqz s1` compresses and `beqz s3` does
not, s3 being x19.

By rewrite, 260 of the 281 are `beqz` and 17 `bnez` -- the two unsigned
forms, where comparison against 0 or 1 collapses to equality -- against
2 `blez` and 2 `bgtz`. Every site whose `li` is wide also carries
check_c_compressible's finding, verified on gh at 109 of 109: two checks
saying the same instruction is too long for different reasons, and this
one subsumes the other by removing it rather than shrinking it. The same
overlap entry 28 has. No site in the corpus becomes `bltz` or `bgez`:
the 101 shapes that would have (`blt rx,0` and `bge rx,0`) all lose to
liveness or a branch target. Every Go site loads the constant with a
wide `li`, and 199 of the 202 are `bltu rx,1` becoming `beqz rx`.

### Where the population goes, and the same lesson a third time

| | sites |
|---|---:|
| `li`/`lui` whose immediate alone is 0 or 1 | 3,098,703 |
| followed by an ordered branch reading it exactly once | 41,929 |
| -- no zero form exists | 39,596 |
| -- a form exists | 2,333 |
| ---- branch reachable from elsewhere | 420 |
| ---- constant live on a successor | 1,632 |
| reported | **281** |

94% of the shape has no form, and 39,523 of those 39,596 are one thing:
K of 1 with the constant as **rs1**.

| combination | sites | |
|---|---:|---|
| `bltu 1,rx` | 19,745 | `rx >u 1`, no zero form |
| `bgeu 1,rx` | 10,868 | `rx <=u 1`, no zero form |
| `blt 1,rx` | 5,493 | no zero form |
| `bge 1,rx` | 3,417 | no zero form |
| `bltu rx,1` | 1,840 | -> `beqz` |
| `bge 0,rx` | 122 | -> `blez` |
| `bgeu rx,1` | 107 | -> `bnez` |
| `bgeu 0,rx` | 87 | -> `beqz` |
| `bge rx,0` | 74 | -> `bgez` |
| `bltu rx,0` | 67 | never taken |
| `bltu 0,rx` | 38 | -> `bnez` |
| `blt rx,0` | 27 | -> `bltz` |
| `blt 0,rx` | 27 | -> `bgtz` |
| `bge rx,1` | 9 | -> `bgtz` |
| `bgeu rx,0` | 6 | always taken |
| `blt rx,1` | 2 | -> `blez` |

This is entry 29's lesson for the third time, and the first two were
warnings about it: an ordered comparison does not commute, so which
operand holds the constant decides whether a fold exists, and no count
that reads mnemonics alone can see it. Entry 29 said that about
division, and said it generalises to "sub, the shifts and the stores";
the ordered branches belong on that list, and here the blindness is
worth a factor of eighteen -- 2,333 shapes with a form against 41,929
read as a family.

The dominant real pattern, `1 >=u rx` and `1 <u rx`, is a test for
whether a value is at most one or more than one. Neither is a zero test
and neither has a one-instruction form on any riscv64 target: the best
either gets is `srli rt,rx,1` + a zero test, which is two instructions
for two.

## 32. slli + srli foldable to zext.h -- 9,522  [implemented]

`slli rd,rs,48` + `srli rd,rd,48` clears all but the low halfword in two
dependent instructions where Zbb's `zext.h` does it in one.
`(rs << 48) >> 48` logical is `rs & 0xffff`; LLVM spells the instruction
`ZEXT_H_RV64` under `[HasStdExtZbbOrZbkb, IsRV64]`, encoded as
`packw rd,rs,x0` and marked `IsSignExtendingOpW`, which changes nothing
here because a value below 0x10000 is its own sign extension.

### How it was found: a check that was written half-way

Entry 3 is the same shape at 32, folding to Zba's `zext.w`, and it has
been in the tool since early on. Nobody asked what the *other* shift
amounts did until the pair dump was ranked by dependent frequency and
`slli -> srli` came up fourteenth at 188,828. Split by the two amounts:

| amounts | dependent sites | |
|---|---:|---|
| 32 / 32 | 75,900 | entry 3's check, already |
| 48 / 48 | **14,808** | this entry -- nothing was looking at it |
| a == b, mask wider than `andi`'s 11 bits | 25,365 | no single instruction |
| a == b, mask fits `andi` (a >= 53) | 2 | base ISA, and two sites |
| b == 63 (single bit -> Zbs `bexti`) | 3,893 | sized below, not written |
| b > a (field extract) | 39,917 | no single instruction |
| b < a (field insert) | 28,943 | no single instruction |

The lesson is narrower than entry 29's and worth its own line: a check
written for one immediate is not a check written for the family. Nothing
in entry 3 was wrong, and nothing in this file recorded that its
sibling existed.

### What the check reports -- 9,522, all of it Go

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 0 |
| Rust | 6 | 0 |
| Go | 12 | 9,522 |
| **total** | **31** | **9,522** |

3,746 in `compile`, 3,262 in `asm`, 863 in `link`, 560 in gh, 362 in
restic, 290 in `go`, then a tail.

29,634 bytes: 5,907 sites at `(8 -> 4)`, 3,003 at `(6 -> 4)` and 612 at
`(4 -> 4)`, where `c.slli` and `c.srli` had already covered it and the
rewrite buys an instruction and a dependency rather than space. That 6%
compares with the 8% entry 3 measures for the 32-bit shape, and the
reason is the same: `c.srli` is CB-format and can only name x8-x15.

### The zeros are the usual division, and both kinds of zero appear

Three LLVM builds and libQt6Core declare Zbb, so the gate is open, and
they have **no shapes at all** -- their compilers emit `zext.h`
directly. The firefox objects and debian-libllvm22 declare an arch
string without Zbb, so `riscvlint_may_use` suppresses the check there;
forced open with `-m zbb` they do have the shape, 151 in libgkcodecs and
63 in libmozsqlite3. Both kinds of zero in one check, which is the
clearest illustration in this file of why the three-valued gate exists.

### One arm the sibling does not have

Entry 3 requires the `srli` to overwrite the register the `slli` wrote,
which makes the intermediate dead by construction and needs no liveness
query; its doc says every site in its corpus is written that way. For
this shape that is true of all 9,522 Go sites and false of 43 of
libgkcodecs's 151, so the arm is here and costs one query. The check
sits at the end of riscvlint.c only because that is where new checks go;
`riscvlint_liveness` is declared in the header and would have been
callable beside the sibling just as well.

Whether entry 3 would gain sites from the same arm has not been
measured. It is the obvious next question and is recorded here rather
than answered.

### Also sized, not written: bexti

`slli rd,rs,63-k` + `srli rd,rd,63` extracts bit k, which Zbs does as
`bexti rd,rs,k`. 3,893 dependent pairs in the dump, and with a
throwaway check: 100 shapes in libgkcodecs, 41 in libmozsqlite3, 5 in
uutils, 1 in go `compile`. All but the uutils and Go ones are in objects
whose own arch string has no Zbs, so under own declarations it reports
about **1**, and about 128 under `-m zbs`. That is the unsigned-divide
entry's situation again -- correct, cheap, and with nothing to say about
this corpus -- and it was left unwritten rather than shipped at one
site.

## 33. slli + srai foldable to sext.b or sext.h -- 2,562  [implemented]

`slli rd,rs,48` + `srai rd,rd,48` sign-extends the low halfword and the
same pair at 56 the low byte, where Zbb's `sext.h` and `sext.b` do
either in one instruction.

### How it was found: the entry above, one bit away

Entry 32's check refuses `srai` and its test says so in as many words --
"srai shifts the sign in: that is sext.h, a different rewrite". Writing
that sentence was the whole of the discovery; the shift amounts needed
measuring and nothing else did.

| amounts | dependent sites | |
|---|---:|---|
| 48 / 55 | 6,738 | a signed field extract, no single instruction |
| **48 / 48** | **3,660** | `sext.h` -- this entry |
| **56 / 56** | **2,405** | `sext.b` -- this entry |
| 63 / 63 | 440 | broadcast of bit 0, no single instruction |
| 48 / 54 | 402 | field extract |
| 32 / 32 | 1 | `sext.w`, base ISA, and one site |

The 6,738 at 48/55 is the thing worth keeping: the near misses outnumber
the hits nearly two to one. A check matching on the left shift alone
would have found 10,990 pairs beginning `slli 48` and been wrong about
two thirds of them -- 3,660 correct out of 10,990. Both amounts have to
agree, and the test for that is the precondition this check rests on.

### What the check reports -- 2,562, all of it Go

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 0 |
| Rust | 6 | 0 |
| Go | 12 | 2,562 |
| **total** | **31** | **2,562** |

1,305 `sext.h` and 1,257 `sext.b`. 1,783 in `compile`, 323 in `asm`, 167
in restic, 100 in gh, 76 in `link`, then a tail. 6,450 bytes: 783 at
`(8 -> 4)`, 1,659 at `(6 -> 4)` and 120 at `(4 -> 4)`, where `c.slli`
and `c.srai` had already covered it.

The zeros are entry 32's division exactly. libQt6Core, libllvm20 and
ripgrep declare Zbb and have no shapes -- their compilers emit the
instruction -- while libgkcodecs declares no Zbb and has 309 `sext.h`
and 165 `sext.b` shapes that only `-m zbb` reveals, 294 and 157 of them
reportable.

### One check, not two, and why 32 is not in it

The zext family needs two checks because 32 is Zba's `zext.w` and 48 is
Zbb's `zext.h`. Both sign extensions are Zbb, so one check with one
title covers them and the replacement names which instruction it meant.

32 would have been a third arm needing *no* gate -- `sext.w` is base-ISA
`addiw rd,rs,0` -- and a check that is partly gated and partly not is
worse than the measurement justifies: one dependent pair in 108 million
instructions. Both compilers emit `sext.w` directly, as they emit
`beqz` rather than loading a zero.

### What this cost: a decoder the project had avoided

`rv_decode_srli` has refused `srai` since it was written, with a comment
saying why. This is the first check that wants the other funct6 value,
so `rv_decode_srai` is new -- the four-byte form and `c.srai`, which
sits one bit from `c.srli` and one from `c.andi`. Nothing else needed to
change: `rv_decode_extension` already decoded `sext.b` and `sext.h`
themselves, as OP-IMM funct3 001 with immediates 0x604 and 0x605, so
that check_redundant_extension could recognise them as guarantees. What
was missing was only the two-instruction producer.

## 34. A compare-exchange loop foldable to amocas -- 321  [implemented]

```
L: lr.d.aq  rt, (ra)
   bne      rt, rexp, fail      <- the comparison, and the whole body
   sc.d.rl  rs, rnew, (ra)
   bnez     rs, L               <- retry on a failed store
```

becomes `mv rt,rexp` and `amocas.d.aqrl rt, rnew, (ra)`, with the
comparison left where it is. `amocas` writes the loaded value to rt
exactly as the loop did, on both paths, so the `bne` after it still
decides the same thing.

### How it was found

By walking armlint's check table against this one, which is how entry 23
was found and had not been done since. armlint has `check_lse_rmw` for
the AArch64 shape -- an `ldxr`/`stxr` loop where one LSE atomic would do
-- and riscvlint had no atomics check at all.

### Two measurements that matter more than the population

The corpus holds 37,669 `lr` instructions and 14,655 of them begin a
loop this shape recognises: an `sc` within twelve instructions followed
by a branch back to the `lr`.

| | loops |
|---|---:|
| compare-exchange -- a branch out before the `sc` | 14,499 |
| plain read-modify-write, which an existing AMO folds | **0** |
| sub-word, which Zabha would fold | **0** |
| body of exactly one instruction | 13,072 |

The two zeros are the useful half. There is **no** LR/SC loop anywhere
in 108 million instructions that today's `amoadd`, `amoand`, `amoor`,
`amoxor`, `amoswap`, `amomax` or `amomin` would fold, and none that
Zabha's byte and halfword atomics would. Whenever an AMO exists for the
operation, all three toolchains emit it. Both of those were candidates
worth an hour before they were measured, and neither survives it.

What is left is compare-exchange, for which the A extension has no
single instruction and Zacas does.

### What the check reports -- 321 under `-m zacas`

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 194 |
| Rust | 6 | 34 |
| Go | 12 | 93 |
| **total** | **31** | **321** |

175 are in libxul, 12 in fd, 11 in libQt6Core, 10 in go `compile`, and
9 in ripgrep, in uutils and in most of the other Go tools.

1,470 bytes: 106 sites at `(12 -> 8)`, 122 at `(14 -> 10)` and 93 at
`(16 -> 10)`. 208 need a `mv` to place the expected value and 113 a
`li`, the comparison there having been against zero.

It reported 469 until tools/rwfuzz's emu mode, which runs amocas as the
ratified specification defines it, showed the word form unsound. On
RV64 `amocas.w` compares the word with the low 32 bits of rt, where the
loop's `bne` compares all 64 bits of the word `lr.w` sign-extended with
the expected value. The two agree only when the expected value is
itself sign-extended. x0 is; of another register nothing here can say
so, since the loop head is a branch target and no producer before it is
known to have run. With the expected value 0x100000000 and the word 0,
the loop stores nothing and `amocas.w` stores. So a word-sized loop
compared against a register is no longer reported: 148 sites, 79 of
them in libxul and 26 in go `compile`. Every word form left compares
against zero.

### 321 of 14,499, and the preconditions that take the rest

The store-conditional's result register disappears with the fold --
nothing writes it afterwards -- so it has to be dead on both ways out of
the loop. It usually cannot be proved so: this project's liveness
establishes deadness only by a redefinition before any read, declining
at a call or a return, and a compare-exchange is normally followed by
one or the other. In ripgrep that costs 173 of 191 loops, in libQt6Core
278 of 295, in go `compile` 402 of 439.

Nothing else costs anything measurable. No site is lost to a
relocation, a mis-shaped retry branch, a width mismatch between the load
and the store, or a comparison against the wrong register -- the four
tests that make the shape a compare-exchange rather than something else
reject only `beq` bodies, 173 of them in `compile`.

There is an option here that was not taken. The fold could be offered
with an added `li rs,0` -- on the fall-through path the loop guarantees
the store succeeded, so the register it would have written is zero --
which would recover most of the 14,030 and make the replacement three
instructions saving about two bytes. That trades a proof for an
assumption about what the following code wants, which is not the trade
the rest of this file makes, so it is recorded here instead.

### Why this one looks different from the other thirty-three

Two departures, both forced by the instruction rather than chosen.

`amocas` ties its destination to its expected-value operand -- LLVM
spells the constraint `$rd = $rd_wb` -- so the expected value has to
arrive in the register the loaded value leaves in, and getting it there
costs an instruction the loop did not need. That is why the replacement
is two instructions where every other check's is one.

And the window is a loop. The head is a branch target by construction,
its own retry branch pointing at it, so unlike every other check this
one cannot refuse branch targets at its first instruction -- it asks
about the three after it instead. The comparison's exit is required to
leave the four-instruction window rather than land inside it.

The ordering bits are the union of the pair's, so `lr.aq` with `sc.rl`
becomes `amocas.aqrl`. That is at least as strong as the two
instructions it replaces and never weaker, which is the direction a
suggestion may err in. All four variants occur in the corpus.

## 35. A complement folded into its logical operation -- 2,518  [implemented]

Zbb's `andn rd,rs1,rs2` is rs1 & ~rs2, `orn` the same with or, and
`xnor` is ~(rs1 ^ rs2). So a `not` feeding any of the three logical
operations folds away, and so does an `xor` feeding a `not`:

```
not rt,rb     and rd,ra,rt   ->  andn rd,ra,rb
not rt,rb     or  rd,ra,rt   ->  orn  rd,ra,rb
not rt,rb     xor rd,ra,rt   ->  xnor rd,ra,rb
xor rt,ra,rb  not rd,rt      ->  xnor rd,ra,rb
```

The last two are the same instruction because `~a ^ b` and `~(a ^ b)`
are the same value, which is also why `xor` is the only one of the three
whose two orders both fold.

### How it was found, and why it took three attempts

Entry 34 came from walking armlint's check table against this one. That
walk stopped at the first hit -- `check_lse_rmw` -- and the second half
of the table went unread. Reading it through turned up
`check_mvn_logic_fold`, the AArch64 `bic` equivalent, and nothing in
riscvlint answered it.

It had also survived three earlier probes without showing up, for one
reason: **`not` is `xori rd,rs,-1`**. Every probe in entries 28 through
33 looked for a `li` or an `slli` as the first instruction, and a
complement is neither. It took asking what armlint folds rather than
what the pair dump ranks highest.

| shape | dependent pairs | |
|---|---:|---|
| `not` + `and` | 8,870 | `andn` |
| `xor` + `not` | 3,182 | `xnor` |
| `not` + `or` | 422 | `orn` |
| `not` + `xor` | 2 | `xnor`, the other order |
| `or` + `not` | 5,369 | NOR -- Zbb has none |
| `and` + `not` | 108 | NAND -- Zbb has none |

12,474 fold and 5,477 do not, which is why the check tests the direction
rather than just the pair of mnemonics.

### What the check reports -- 2,518, all of it Go

| language | objects | sites |
|---|---:|---:|
| C++ | 13 | 2 |
| Rust | 6 | 1 |
| Go | 12 | 2,518 |
| **total** | **31** | **2,521** |

Of the Go sites, 2,151 are `andn`, 319 `xnor` and 48 `orn`: 345 in gh,
337 in restic, 333 in `go`, 273 in `compile`, 201 in `link`, 191 in
`asm`, 178 in `cover`, 174 in `cgo`, `fix` and `vet`, 69 in `gofmt` and
`preprofile`.

The three non-Go sites matter more than their number. Every other Zb
entry in this file reports exactly zero outside Go, because an object
that declares the extension has a compiler that already uses it. Three
here do not, which makes this the only Zbb check with a C++ or Rust site
at all: two in ubuntu-libllvm22, `c.xor a0,a1` + `c.not a0` and
`c.not a1` + `c.and a0,a1`, and one in uutils, `not a4,a5` +
`c.and a4,a1`. All three are the in-place compressed spellings, which is
what clang's own `andn` selection leaves behind rather than catches.

9,152 bytes: 2,057 sites at `(8 -> 4)`, 462 at `(6 -> 4)` and **2** at
`(4 -> 4)`, where `c.not` and `c.and` had already covered it and the
rewrite buys an instruction and a dependency rather than space. Those
two are among the three non-Go sites; all 2,518 Go ones are six or eight
bytes. This entry first said 9,150 bytes over 2,518 sites, counted from
the Go objects alone, and the generated table disagreed by two bytes and
three sites -- which is the argument for the table being generated.

### The best survival rate in the file

2,518 of the Go objects' 3,093 shapes, 81%. The only losses are 575 to the liveness
proof on the complement; branch targets and relocations reject nothing
at all, and neither does the x0 test or the read-exactly-once test.

That is worth noting against the rest of this file, where the usual
figure is a third to a twentieth. The reason is the shape: a complement
exists to be consumed, so the register holding it is normally dead
immediately, and in two thirds of these the consuming instruction
overwrites it outright and no query is needed.

### The usual Zbb division, and one overlap

ripgrep and libQt6Core declare Zbb and have **no shapes at all** --
their compilers emit `andn` directly. libgkcodecs declares an arch
string without Zbb and has 63 shapes that only `-m zbb` reveals. Go
declares nothing and holds the whole reported population.

In the `xor`-then-`not` order the `not` is also
check_zcb_compressible's finding: `c.not` is two bytes where the wide
form is four. Both stand, as the shNadd and base-C overlap does -- Zcb
shrinks the instruction and Zbb removes it, and the second subsumes the
first.

## 53. The immediate audits, `-a imm` and `-a const` -- 657,596 and 685,744  [implemented]

Not a check: a report about the code that proposes no rewrite, which is
armlint's `-a` class, and the two of its three audits that have a
RISC-V shape. `-a imm` reports a materialized constant whose consumer
has an immediate form the value misses -- `lui a5,1; add a0,a1,a5`,
4096 being one past `addi`'s reach -- and `-a const` its twin, the
constant the consumer's form would have held, with no liveness proof.
Both are tallied by value in the summary. modes.md's "Audits" section
has the consumer classes, the operand rules and the tables.

### Why it was written before it was measured

Every other entry here was sized before it was written. This one was
asked for three times by entries that already existed, each recording
a figure the tool could not produce itself:

| entry | what it recorded | what it could not say |
|---|---|---|
| 30 | 238,018 `li`+`beq`/`bne` with a constant outside Zibi's imm5 | which values: one bit short of the field, or tags and hashes nothing reaches |
| 44 | the fold proves 1,738 of the miner's 20,743 Maglev shapes | the population behind the liveness proof, as riscvlint's own figure |
| 46 | 1,142 masks of 1,608 adjacent `lui`+`addiw`+`and` triples | the same |

Each is a question the `-a const` or `-a imm` table answers, and each
was answered from a miner or a one-off probe rather than by the tool.
The audits are the generalisation of those probes, under the folds' own
operand rules, so that the next such question is a flag rather than a
throwaway.

### What is different from armlint's

* No bitmask immediates. The logical class is a range test, the hint is
  the range, and armlint's bit-flip hints have no counterpart. A mask of
  the low n bits counts as fitting, since `zext.h`, `zext.w` or the
  shift pair takes it -- the mask check's own forms.
* No shifted add immediate, so "within one step" is a magnitude bound:
  4096 for a 12-bit field or offset, 63 for Zibi's imm5. The only
  encodable neighbour of a misfit is the field's edge.
* The branch class exists only under `-m zibi`. RV64I has no
  compare-immediate-and-branch, so without the extension there is no
  form to miss; with it the table measures whether imm5 was sized
  right, which is a question about the extension rather than the code.
* The load/store class has no register-offset addressing mode to
  audit; its shape is a base computed from the constant -- `lui`+`add`,
  `lui`+`sub`, or `addi` -- and then the access, tallied as the byte
  offset the access would carry, under check_base_add_to_offset's
  operand rules. The subtraction was added after the first corpus run,
  which put 42,481 sites of "4096" at the top of the add/sub table;
  every one was `lui t,1; sub t,s0,t` and then a frame-slot access, a
  slot one step below -2048 rather than an addition of a page.
* The shifts are left out of the arithmetic class: a shift amount is
  read modulo the width and never misses.

### Not written: the compressed rung

RISC-V has a second encoding step AArch64 does not. Past the 12-bit
field a constant costs an instruction; past the compressed forms'
fields it costs two bytes per site. A `ld` at offset 256 through an
x8-x15 register is two bytes dearer than one at 248, which is `c.ld`'s
reach, and `addi rd,rd,32` two bytes dearer than 31, `c.addi`'s. The
compression check reports what compresses; a third audit would report
what one renumbering step away would, which is a worklist AArch64
cannot have. It is not written here because it is a different audit --
its review item is a struct layout or a loop step, not an immediate --
and because it is meaningless for Go, whose assembler compresses
nothing, so it needs gating on the object compressing at all. Recorded
so it is not rediscovered.

### Population

Run over the 31 objects with `-a imm -a const -m zibi`. `-m zibi` adds
the branch class and changes nothing else about the audits, so one run
gives both the with- and the without-Zibi figures.

| audit | class | C++ | Rust | Go | sites |
|---|---|---:|---:|---:|---:|
| `-a imm` | add/sub imm12 | 63,009 | 2,630 | 21,985 | 87,624 |
| | logic imm12 | 51,206 | 695 | 6,195 | 58,096 |
| | branch imm5 (`-m zibi`) | 235,635 | 4,830 | 76,986 | 317,451 |
| | ld/st offset | 111,455 | 11,269 | 71,701 | 194,425 |
| | all | 461,305 | 19,424 | 176,867 | **657,596** |
| `-a const` | add/sub imm12 | 7,133 | 345 | 185 | 7,663 |
| | logic imm12 | 4,588 | 49 | 3,317 | 7,954 |
| | branch imm5 (`-m zibi`) | 418,104 | 16,700 | 26,503 | 461,307 |
| | ld/st offset | 167,122 | 10,570 | 31,128 | 208,820 |
| | all | 596,947 | 27,664 | 61,133 | **685,744** |

libxul holds 184,737 of the misfits and 248,493 of the constants; the
three LLVM builds 82,731 to 91,248 and 98,107 to 125,328 each; Go's
`compile` and `gh` lead the rest at 51,908 and 54,627 misfits.

#### What the run confirmed

The constant audit's branch class, 461,307, is entry 30's 461,300
in-range shapes to within seven sites, measured by the tool rather than
a pair dump, and the check reports 177,581 of them: the two-sided
liveness proof costs 61.5%, the figure entry 30 gave. The misfit
audit's branch class is 317,451 against the probe's 238,018, and the
difference is mostly the chains: 103,202 of the constants lie beyond 12
bits and were built by `lui`, which a probe counting `li` tokens never
saw.

The constant audit's add/sub class is 7,663 where check_const_for_imm's
rejection figure over this corpus was 942, and its load/store class
208,820 where check_base_add_to_offset reports 9,190: the fold's
deadness proof hides 23 of every 24 sites of that shape. 35,993 of the
208,820 are offset zero, which is two idioms -- `mv rt,rs` and then an
access through rt, a copy made for a call argument that the access
uses too, and `addi s0,sp,K` and then a spill through s0, the
frame-pointer prologue, which on four objects was 4% to 12% of the
class. Both are what the operand rules admit, and neither is a
constant anyone renumbers; the table says so by its values.

#### Zibi's immediate, measured

| band of the out-of-range constant | C++ | Rust | Go | sites |
|---|---:|---:|---:|---:|
| 32..63 | 55,473 | 1,446 | 14,062 | 70,981 |
| -63..-2 | 3,393 | 101 | 231 | 3,725 |
| 64..2047 | 102,606 | 1,893 | 34,598 | 139,097 |
| -2048..-64 | 421 | 8 | 17 | 446 |
| above 2047 | 23,225 | 1,272 | 27,980 | 52,477 |
| below -2048 | 50,517 | 110 | 98 | 50,725 |

Of 778,758 equality comparisons against a constant, imm5 covers
461,307, 59.2%. One more bit would add 74,706 and reach 68.8%; a 12-bit
immediate, which the B-type encoding has no field for, would reach
86.7%. The in-range distribution is steep -- 1 is 189,505 sites, 2 is
58,067, 3 is 26,087 and -1 is 24,779 -- so most of what imm5 covers it
covers with its first two bits.

The leading out-of-range values have owners. -4096 is 16,490 sites,
every one in the three LLVM builds: `DenseMapInfo` for pointers shifts
-1 by `Log2MaxAlign`, which is 12, for its empty key, and a `beq`
against it is the empty-bucket test. INT64_MIN is 9,350 sites, 9,268 of
them libxul's, and INT64_MIN + 1 is 3,289 more, all libxul's: the same
constant armlint's `-a imm` finds under `cmp` in the same object and
attributes to the niche rustc gives the dataless variants of an enum
carrying a `Vec` or a `String`. 0xfff9800000000000, 6,990 sites, all
libxul's, is `JSVAL_TAG_UNDEFINED` shifted into place, `value ==
undefined`, and 0xfffa000000000000, 2,439, is `null`. 50 and 37 are
6,626 and 5,485 sites led by libxul; 32 is 5,531 spread over the LLVM
builds.

#### The misfit tables

Within one step: 179,444 sites over 3,421 distinct values, 74,706 of
them the two branch bands above. The load/store class contributes
97,782: 68,651 offsets in 2048..4096, fields just past the reach of the
field -- 2064 the most common at 1,058 sites, and Go holding 19,171 --
and 29,131 in -4096..-2049, frame slots just below it, 25,290 of them
C++'s from the `lui t,1; sub t,s0,t` spelling and spread over 277
values. The add/sub class keeps 3,551, 2,061 of them a genuine addition
of 4096, and the logic class 3,405, led by masks of 4096, 3072, -4096
and 2048.

Beyond one step: 478,152 sites over 38,544 values. libxul's JS::Value
tags lead the logic class -- 0xfffe000000000000 is `SHIFTED_TAG_OBJECT`
at 4,599 sites, the `xor` that unboxes an object; 0xfffb000000000000 is
`SHIFTED_TAG_STRING` at 3,606; the int32 and boolean tags follow at 831
and 769 -- with -65536 (4,772, nearly all the LLVM builds') and the
sign bit (4,259) between them. The load/store class's far offsets are
LLVM's largest objects and Go's runtime structures: 500736 is 2,406
sites in the two libllvm22 builds, 412424 is 1,086 in libllvm20,
125808 and 134520..134552 are `gh`'s, 10976 and 10992 are `compile`'s.
The add/sub class beyond reach is 84,073 sites, 66,753 of them above
4096 and spread over 10,435 values: sizes, strides and addresses, not a
renumbering list.

#### What the first run got wrong

The first pass put 42,481 sites of "4096" at the top of the add/sub
misfit table, 36,103 of them C++'s and some 17,000 in each of two LLVM
builds. Every one sampled was `lui t,1; sub t,s0,t` and then a load or
store through t: a frame slot between -2049 and -4096, reached by
subtracting a page from the frame pointer because `addi` cannot. The
classifier read only `add` as a base computation. It now reads `sub`
too, with the constant negated, which moved 49,155 sites into the
load/store class at their real offsets -- 40,420 of them that shape --
and left 2,061 additions of 4096. A table whose top row is one idiom in
disguise is the thing this entry exists to avoid, and the lesson is
entry 29's: the direction of the operand decides what the constant
*is*.

## 54. A constant whose complement builds shorter -- 67,705, 2,018 and 139  [implemented]

Found by a SpiderMonkey patch rather than by the corpus. The riscv64
backend's `getGCThingValueChunk` built `ValueGCThingPayloadChunkMask`,
0x7ffffff00000, with `lui`/`addiw`/`slli` and then anded it in, at
66,590 post-barrier nursery checks in a JetStream run. The first
rewrite, `slli 17; srli 37; slli 20`, was an instruction shorter and,
measured on the K3's X100, two cycles later on the check's critical
path: all three shifts wait on the Value, where the old constant's
three did not. Zbb's `andn` has both. The mask's complement, a run of
ones from bit 47 around to bit 19, is `0xfffffffff8000000` rotated, so
`lui; rori` builds it and `andn` clears its bits -- three instructions,
one of them waiting on the Value. That patch is Firefox bug 2090641.

riscvlint had said nothing about any of the 66,590, for two reasons,
which became this check and an amendment to check_long_li:

* three instructions is the shortest `li` of the mask itself under any
  extension -- no one instruction builds a run of 27 ones, and
  rotation does not shorten a run -- so nothing about the chain was
  long. The saving is in changing the consumer, which no check looked
  at;
* check_long_li measured chains against the plain RV64I recurrence,
  which knows no `rori` and is not even the shortest RV64I spelling:
  LLVM's RISCVMatInt, the planner compilers actually emit, retries with
  the trailing zeros shifted in, the leading zeros shifted out and the
  value inverted, and V8's fixed 48-bit loads come out three
  instructions there rather than four.

### What changed in check_long_li (entry 37)

The reference is now RISCVMatInt, ported to count rather than emit,
under the object's own extensions, plus `rori` of any one-instruction
value under Zbb, which LLVM tries only for negative twelve-bit
immediates. The chain recognizer follows every operation the planner
ends a sequence with -- `srli`, `srai`, `andi`, `rori`, `bseti`,
`bclri`, `binvi`, `slli.uw`, `zext.w`, `shNadd` of the register with
itself, and the compressed `srli`, `srai`, `andi`, `zext.w` and `not` --
and also starts at `bseti` from x0. check_mask_for_zext and
check_fp_int_to_fli follow the same chains. The replacement names the
plan's mnemonics.

A planner that returns a wrong sequence would make every finding wrong
in a way no snapshot notices, so it was held to a simulator before any
corpus saw it: 4,000,000 values of nine shapes -- random, 32-bit,
rotated runs, sparse, two bits set and cleared, multiples of 3, 5 and 9
-- planned under no extension, each of Zba, Zbb and Zbs alone, and all
three, with every plan executed. All 20,000,000 built their value, and
none was longer than the recurrence it replaced.

What that does to check_long_li's figures, before and after, over the
three corpora -- the package corpus re-fetched and checked to reproduce
README.md's table to the digit under the old binary before the new one
ran; the SpiderMonkey corpus as it was; and V8's taken again, since the
dump entry 37 was measured on had been deleted, with the same d8 build
(5dba721424b, plus a local Maglev change to integer modulus that builds
no constants) and the same JetStream selection, 65,968 code objects and
37,743,326 instructions:

| corpus | sites before | after | bytes before | after |
|---|---:|---:|---:|---:|
| package, 31 objects | 2,913 | 8,774 | 4,090 | 13,944 |
| SpiderMonkey | 1,520,364 | 1,625,803 | 15,036,496 | 16,717,192 |
| V8, the new dump | 559,340 | 687,606 | 4,462,244 | 5,579,580 |

* **Package.** The two rv64gc builds gain with no extension at all:
  libxul 1,400 to 1,695 and Debian's libLLVM 594 to 710, from the
  retries and from chains followed through `andi`, `srli` and `sext.w`.
  The RVA23 builds gain both ways -- Ubuntu's libLLVM 476 to 574, 61 of
  them Zb sequences; libLLVM 20 335 to 538, 172 -- and Rust's six
  objects go from 17 to 257, 200 of them Zb sequences, mostly `bseti`
  for the sign bit with a small value added. Go goes from 60 to 4,964,
  of which 4,668 are Zb sequences and 4,365 `bseti` for `li 1; slli k`:
  Go declares no extension, so every gate opens, and under `-m rva20`
  Go has 296, 236 of them `lui; slli` the recurrence missed.
* **SpiderMonkey.** The fixed-length patchable loads are the same
  sites, 1,054,091 `li_ptr` and 415,425 `li_constant`, now priced at
  what the planner needs. The rest rose from 50,817 to 156,287, and
  about 80,000 of the new ones are boxed constant Values --
  `0xfffc000000000001`, `true`, 34,316 times, and `0xfff9000000000001`,
  `0xfffd000000000005` and `0xfff9000000000002` after it -- built
  `li; slli; addi` where `lui; rori` takes two. That is the planner's
  one non-LLVM step, so SpiderMonkey's own port of RISCVMatInt, which
  has LLVM's rotate and not this one, could take it too.
* **V8.** 403,843 of the fixed 48-bit loads need four instructions and
  148,631 three. 74,632 findings are `bseti` for values such as
  `0x100000000` and `0x200000000`, which V8 builds `li 1; slli k` and
  the K3's RVA23 declaration lets Zbs build in one; 53,523 findings,
  against 2,830 before, contain a JS dispatch handle's relocation, so
  V8 may patch them. By tier: 463,982 Maglev, 102,437 baseline, 97,289
  TurboFan, 23,820 regexp.

check_mask_for_zext follows the same chains and goes from 1,267 to
1,397 over the package corpus; check_fp_int_to_fli does not change.

### What check_const_complement reports

| corpus | Ion / ML | BL | WA | RE | other | sites | bytes |
|---|---:|---:|---:|---:|---:|---:|---:|
| SpiderMonkey | 24,101 | 42,495 | 250 | 854 | 5 | 67,705 | 270,824 |
| V8, the new dump | 30 | 0 | - | 1,980 | 8 TF | 2,018 | 8,072 |

The package corpus has 139 -- C++ 74, Rust 7, Go 58 -- worth 132
bytes.

SpiderMonkey's 67,705 are 66,596 chunk masks and about 1,100 others,
32-bit masks such as `0xf0f0ffff` that are `lui`+`addiw` and whose
complement is a `lui`, most of them in regexps. The 66,596 is the
66,590 the patch's own scan counted in another run of the same build,
to within run-to-run noise, and a dump with the patch has none left:
its 1,109 findings are all the other masks. V8's 2,018 are the same kind of
mask in its regexp code, `0xf0f0ffff` and `0x8080ffff` among them,
where the complement is `lui; slli`.

Over the package corpus the check finds instructions more than bytes:
the RVA23 objects are compressed, the plain operation was often a
two-byte `c.and`, and the swapped one is four, so a site that would
grow is not reported and most of the rest break even on bytes. The
59 `xnor`, 48 `andn` and 32 `orn` are mostly constants such as
`0xffff`, `0x3fffffff` and `0x7fffffff`, `lui`+`addiw`, used by `xor`
and `or`, whose complements are one `lui`. Go's 58 are behind a gate an object that declares nothing never
closes, and `-m rva20` leaves none.

A mask of the low bits that is only anded with is check_mask_for_zext's,
and the first run, before that rule, reported two of its fixture's sites
as well: the complement of `0xffff` is one `lui`, so `lui`+`andn` is
shorter than the mask, but `zext.h` is shorter still.

## 55. A call through t0 that pops the return-address stack -- 48,208 and 105,240  [implemented]

Found by asking what RISC-V has that AArch64 and x86-64 do not, rather
than by porting a check from armlint or x86lint. Those two call and
return with their own opcodes, `bl`/`ret` and `call`/`ret`, and their
return-address stacks follow the opcode. RISC-V calls and returns with
`jal` and `jalr`, and its return-address stack follows the registers
they name (the unprivileged spec, section 2.5.1): ra and t0 are the
link registers, writing one pushes, jumping through one pops, and a
`jalr` naming two different ones pops and then pushes. That last is
for coroutines, which return to rs1 and leave their own continuation
in rd. A call through t0, `jalr ra,lo(t0)` or `c.jalr t0`, is one
whether it means it or not: it discards its caller's entry.

### What it costs on the X100

A driver loop calls a chain of D frames, the innermost calls a leaf --
a bare `ret` -- through the register under test, and every frame
returns. Pinned to one X100 core, user-mode cycles from perf per
iteration, the fastest of three runs of 22 million iterations:

| D | direct call | t1, t2, a5 | t0 | extra | returns that mispredict | each |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 11.1 | 13.0-13.1 | 38.2 | +25.2 | 2 | 12.6 |
| 2 | 16.0 | 16.1 | 52.9 | +36.8 | 3 | 12.3 |
| 4 | 24.0 | 24.1-24.2 | 82.3 | +58.2 | 5 | 11.6 |
| 8 | 41.5 | 41.1-41.2 | 138.2 | +97.1 | 9 | 10.8 |
| 16 | 132.0 | 134-136 | 249.0 | +113 | -- | -- |

The instruction counts are the same in every column, and the three
runs agree within 1%. One call through t0 leaves the stack an entry
short, so each return above it -- D frames and the driver's --
mispredicts, until control is back where new calls refill it. At 16
frames the stack overflows by itself: the direct baseline jumps between
8 and 16, so it holds between 10 and 17 entries. perf's
`branch-misses` stays at about zero throughout and does not count
these; only cycles see them. The A100 cores were not measured.

### Who emits it

Go before 1.27 calls closures and interfaces through X5:
`ld t0,0(s10); ... jalr t0`, 13,033 of gh's indirect calls and 7,731 of
the compiler's, about nine in ten. golang/go#76654 (2d1f571c6b, January
2026, in Go 1.27) takes X5 out of those calls' register masks, and its
commit message reports about 7% on golang.org/x/benchmarks/json on a
SpacemiT K1. The corpus's Go is 1.26.

SpiderMonkey's JIT loads a callee's code into t0 and calls through it,
`ld t0,...; ld t0,0(t0); jalr t0`, in Wasm and Ion code. Its
`CallTempReg0` is t0, but no call goes through that name, so the
register is each call path's own choice.

LLVM has not since 2021. D105875 (July 2021) created its GPRJALR
register class, which indirect calls are allocated from, as GPR without
x0-x5, so neither link register, sp, gp nor tp can be a call's target.
GCC's output in the corpus has none either, and V8 calls through t6
and a2.

### What check_t0_call reports

| corpus | sites | |
|---|---:|---|
| package, Go | 48,207 | gh 12,982, restic 10,894, the toolchain's ten binaries the rest |
| package, C++ | 1 | libxul's `NS_InvokeByIndex` |
| package, Rust | 0 | |
| V8 JetStream dump | 0 | |
| SpiderMonkey JetStream dump | 105,240 | Wasm 67,594, Ion 37,646 |

libxul's one is hand-written:
`xpcom/reflect/xptcall/md/unix/xptcinvoke_asm_riscv64.S` loads the
method from the vtable with `ld t0,0(s2)` and calls it with `jalr t0`,
which assembles to `c.jalr t0` -- so the two-byte form is not
theoretical.

Every finding is size-neutral, `(4 -> 4 bytes)` or `(2 -> 2 bytes)`:
the rewrite is a different register, not fewer instructions. The
probe that found the shape counted every `jalr` with rd and rs1 two
different link registers -- 48,471 in the Go objects, 108,017 in the
SpiderMonkey dump, 1 in libxul -- and the check keeps 99.5% and 97.4%
of them. The rest are calls whose t0 the walk cannot see written: the
call is a side entry, a call comes first, or the writer is more than
16 instructions back. Those are the cases where t0 could hold a
continuation, and pop-then-push would be right.

The check takes only rd = ra and rs1 = t0. `jalr t0,lo(ra)`, the
other pop-then-push spelling, jumps to a return address and links t0,
which is a coroutine yielding rather than a call. `jalr t0,lo(t0)`,
the machine outliner's call, names one link register twice and only
pushes, and its `jr t0` return pops it.

### Fixed elsewhere

HotSpot used t0 as its main scratch register, and JDK-8340241 (October
2024, JDK 24) moved its calls and jumps off it, measuring up to 16% on
Renaissance on a VisionFive 2.

SpiderMonkey's fix is bug 2091213, D341209 (November 2026). It swaps t0
and t3 in every riscv64 register definition that names either, so
CallTempReg0 and ABINonArgReg0, the registers its calls load a target
into, become t3, and `MacroAssembler::call(Register)` moves a target
still in t0 to t6 first. A JetStream 3 dump of the patched shell has no
call through t0, where the base build's has 107,960 and the check
reports 105,092 of them. On the K3 at 2.15 GHz, six alternating pairs
of JetStream 3 runs score 3.77% higher (pair sd 0.51%, t = 17.9), with
no test slower beyond noise; richards-wasm gains 39%, hash-map 27%,
ai-astar 17% and richards 12%. A chain of four Wasm `call_indirect`
calls takes 38.6% less time, `call_ref` 52.3%, and recursive fib in Ion
52.9%.

## 56. A move or zeroing spelled other than mv or li -- 834, 37,944 and 2,732  [implemented]

From RISE's RISC-V Optimization Guide, whose "Use Canonical Move
Idioms" and "Make effective use of the x0 register" ask for `mv rd,rs`
and `li rd,0` -- `addi rd,rs,0` and `addi rd,x0,0`, the ISA manual's
pseudo-instructions -- over every other spelling, on the ground that
those are what a core recognizes. Whether one does is the hardware's
question, so the X100 was asked before the check was written.

### What it costs on the X100

Each block below runs 16 times over in a loop of 10 million
iterations, pinned to one X100 core at 2.15 GHz; user-mode cycles from
perf, the fastest of three runs. The move block is the chain `addi
a0,a0,1; MOVE a1,a0; addi a1,a1,1; MOVE a0,a1`: two cycles if both
moves vanish at rename, four if each is a one-cycle operation.

| move | cycles per block |
|---|---:|
| `addi rd,rs,0`, which is `mv` | 3.07 |
| `c.mv` | 3.27 |
| `add rd,x0,rs`, c.mv's own expansion in four bytes | 4.00 |
| `or rd,rs,x0` | 4.01 |
| `ori rd,rs,0` | 4.02 |
| `xor rd,rs,x0` | 4.01 |
| `slli rd,rs,0` | 4.01 |
| `addi rd,rs,1`, an add rather than a move | 4.01 |

The zeroing block is `mul a0,a0,a2; mul a0,a0,a2; ZERO a0; addi
a0,a0,3`. If the zeroing does not wait for a0, the blocks overlap and
the multiplier, one a cycle, sets the cost at two; if it does, the cost
is two multiply latencies of three cycles and two more.

| zeroing | cycles per block |
|---|---:|
| `li a0,0`, which is `addi a0,x0,0` | 2.00 |
| `xor a0,a0,a0` | 8.00 |
| `sub a0,a0,a0` | 8.00 |
| `andi a0,a0,0` | 8.00 |
| `addi a0,a0,0`, which keeps the chain | 8.00 |

So the X100 eliminates most canonical moves -- 3.07 rather than 2, not
every one, but about half a cycle saved per move in a chain -- and
recognizes nothing else as a move, not even the four-byte encoding of
c.mv. It has no zeroing idiom but `li`: x86's `xor reg,reg` habit costs
a full dependency on the register's last writer here.

### Who emits it

| corpus | moves | zeroings | |
|---|---:|---:|---|
| package, C++ | 677 | 122 | libxul 636, libllvm20 142 |
| package, Rust | 1 | 22 | 20 `sub rd,rs,rs` |
| package, Go | 0 | 12 | `xor rd,rd,rd` |
| V8 JetStream dump | 2,706 | 26 | 2,704 `slli rd,rs,0`, all in regexp code |
| SpiderMonkey JetStream dump | 27,425 | 10,519 | 27,131 `or rd,sp,zero`, 10,500 `xor rd,rd,rd` |

libxul's are LLVM's 8- and 16-bit compare-and-exchange: it expands the
`lr.w`/`sc.w` loop after register allocation, and the masked merge's
first `xor` keeps the x0 that a zero being stored arrived in, `xor
a3,a2,zero`, 591 times. SpiderMonkey's `or rd,sp,zero` is
`setupUnalignedABICall`'s copy of sp before every call into C++ that
needs realigning (`or_(scratch, StackPointer, zero)`,
MacroAssembler-riscv64.cpp), in every tier -- Ion 12,746, Baseline
10,757, regexp 3,153, trampolines 769 -- and its `xor rd,rd,rd` is
mostly Wasm code's, 7,544, with Ion 2,713 and Baseline 243. Both are
one-line fixes in the riscv64 macro-assembler.

### What check_odd_move reports

The table above is the check's own output. A zeroing is reported only
when it reads a register other than x0, since the dependency is what
it costs: one from x0 alone -- `or rd,x0,x0`, `lui rd,0` -- waits for
nothing, and leaving it alone also leaves alone the `lui rd,0` opening
each of SpiderMonkey's fixed-length patchable constants, 295,108 of
them, which the probe that sized this counted. A move onto its own
source or a write to x0 is check_no_effect's. `add rd,x0,rs` is c.mv's
expansion: where C is available check_c_compressible already offers
c.mv, and the check reports it only where C is not.

## 57. A conditional branch whose operands fix its outcome -- 1,502  [implemented]

From the ISA manual's advice on unconditional branches: a jump is
`jal x0`, not a conditional branch whose condition always holds, so
that it is predicted as a jump. `beq`, `bge` or `bgeu` of a register
with itself, or `bgeu r,x0`, is always taken; `bne`, `blt` or `bltu`
of a register with itself, or `bltu r,x0`, never is. The first becomes
`j`, two bytes within c.j's reach; the second is deleted.

| object | compiler | always | never |
|---|---|---:|---:|
| ubuntu-libllvm22 | clang | 170 | 370 |
| libllvm20 | clang | 241 | 117 |
| libxul | clang | 77 | 76 |
| libgkcodecs, libmozsqlite3 | clang | 2 | 1 |
| debian-libllvm22 | GCC | 222 | 184 |
| Rust | rustc | 4 | 15 |
| Go | gc | 0 | 23 |
| SpiderMonkey JetStream dump | | 1 | 8 |
| V8 JetStream dump | | 0 | 0 |

The compilers are the corpus's attribution, from codegen rather than
from a producer string (tools.md, "The libllvm22 pair"). Ubuntu's
libLLVM shows where they come from:

```
 4dfe630: mv s10, s11
 4dfe632: mv a1, s11
 4dfe634: bne s11, s11, 0x4dfe684
```

a comparison of two registers that a copy has made one, and nothing
after the copy folded the branch. 169 of libllvm20's compare x0 with
itself, `beq zero,zero` and `bne zero,zero`, which no other object
has. A branch to the next instruction is check_transfer_to_next's,
which deletes it whatever it compares, and is not reported here.

## 58. A constant compared by subtracting it from a dead register -- 64,889  [implemented]

From LLVM issue 105539 (and 158728, its duplicate): `li rc,K` +
`beq`/`bne rx,rc,L` where rx dies too is `c.addi rx,-K` +
`c.beqz`/`c.bnez rx,L`. The branch names two registers, so `li` +
`beq` cannot compress it; subtracting first makes it a zero test.
Found auditing both trackers' RISC-V missed-optimization reports for
binary-local shapes.

| object | sites | wide `li` |
|---|---:|---:|
| libxul | 16,207 | 100 |
| debian-libllvm22 | 16,141 | 258 |
| ubuntu-libllvm22 | 15,257 | 237 |
| libllvm20 | 14,717 | 212 |
| the other nine C++ objects | 976 | 29 |
| Rust | 1,298 | 8 |
| Go | 293 | 134 |
| **total** | **64,889** | **978** |

131,734 bytes: 63,911 sites at `(6 -> 4)` and 978 at `(8 -> 4)`.
Liveness takes most of the shape. libxul has 161,360 `li K` + `beq`/`bne`
pairs with K in range and rx in x8-x15, and 16,207 keep both registers
dead on both successors. GCC emits the shape far less: a probe version
of the check over GCC-built binaries from the K3 board found bash 18, libc 54, libcrypto 113, python3.14
170.

Under `-m zibi` it defers wherever K is in `beqi`'s range, since
`beqi` keeps rx and the Zibi check's conditions are a subset of these.

The same audit sized four other shapes and rejected them:

| shape | tracker | sites |
|---|---|---:|
| frame reserved and released with nothing between | GCC 94173 | 0 |
| `j` to a `ret` | GCC 127375 | 917 libxul, 178 Go `compile`; saves no bytes |
| wide load then `andi 255` | LLVM 208549 | 229 Go `compile`, 11 libxul |
| `fmv.d.x f,zero` + `fsd` | GCC 110748 | 140 libxul, 16 Go `compile` |

The SWAR zero-byte test (LLVM 220555, GCC 125178) has an `orc.b` form,
but it needs Zbb, which no corpus object declares.

# Ranked for C++ and Rust specifically

Restricted to the GCC/LLVM cohort -- 58,828,959 instructions, 50.1% of
them compressed, 53,690,808 pairs:

| # | opportunity | actionable | raw pattern |
|---|---|---:|---:|
| 1 | `auipc`+`jalr` within `jal` reach | 292,243 | 2,378,734 |
| 2 | frame-pointer teardown over a static frame | 112,401 | 135,045 |
| 3 | a computation a live register already holds | 24,680 | 33,694 |
| 4 | base-C-compressible, on a toolchain that compresses | 22,596 | 384 |
| 5 | dead register definitions | 11,989 | 117,538 |
| 6 | a load into the register that still holds it | 10,964 | - |
| 7 | constant re-materialization | 9,541 | 230,973 |
| 8 | extension the producer already guarantees | 6,922 | 6,611 |
| 9 | a conditional branch over an unconditional jump | 5,031 | 117,619 |
| 10 | a run of zero stores one wider store would do | 5,056 | - |
| 11 | a slot stored and then loaded back | 3,943 | 142,471 |
| 12 | a transfer to the instruction that follows it | 3,682 | 3,698 |
| 13 | `addi` folded into a memory offset | 3,351 | 58,930 |
| 14 | a comparison a branch could have made | 2,937 | 26,417 |
| 15 | redundant reloads | 2,317 | 29,193 |
| 16 | a store of bytes the slot already holds | 1,424 | 1,791 |
| 17 | a bit-cast routed through a frame slot | 1,145 | 3,238 |
| 18 | Zcb-compressible, target declares Zcb | 886 | - |
| 19 | dead store to a frame slot | 204 | 6,920 |
| - | Zba shift-add | 232 | 49,881 |
| - | Zbb/Zbs/Zcb idioms on an RVA23 target | 1,025 | - |
| - | move coalescing | 192 | 73,017 |
| - | Zba `zext.w` | 54 | 57,829 |
| - | equal shift pair foldable to `andi` | 2 | 2 |

Both columns are measured over this cohort of the current corpus, and no
row's raw figure carries a precondition -- that is what the actionable
column is for, and row 11's two columns are the widest apart of any here
for a reason candidate 14 sets out. Row 6 has no raw figure at all: its
shape is one `candscan` counts only as a reason some other fold is
unavailable, which candidate 15 explains.

Row 3 changes this table's shape: it is the first check to place above
base-C compression in the cohort where GCC and LLVM leave almost no
compression on the table at all. Its two columns are close because the
probe carries nearly every precondition the check does: of the 9,014
between them, 8,959 are matches already spelled in two bytes, where a
`c.mv` saves nothing, and 55 write sp.

Rows 9 and 12 are the two ends of how far a raw figure can be from a
population. 9's shape is 117,619 sites here and 5,031 of them are
findings, because the shape *is* the standard way to spell a branch out
of range and the question is only whether this one was. 12's two columns
differ by 16, and every one of those 16 is a `jal` that capstone prints
like a `j`.

Row 10 has no raw entry because the shape it would count is the wrong
shape: adjacent zero-store pairs are 50,755 across the whole corpus and
runs are 30,321, and neither number is about this cohort in particular.
Candidate 17 sets out why the pair reading is the wrong one.

Row 1 used to read "121,543+", the `pairscan -x` pairs
whose `auipc` immediate was inside `jal`'s reach, and the plus sign was
there because that test cannot be done on a collapsed immediate at all;
it is the mistake "Raw fields versus decoded values" below is about, so
the row now carries the family total instead.

Two rows have a raw figure *smaller* than the actionable one, which is
worth knowing rather than hiding. Row 8: `candscan` keys the producer on
a mnemonic and the check also bounds the value by an `andi` mask, so the
check sees shapes the scan cannot. Row 4 is the row where a shape scan
was least use at all -- it can only ask about `mv` and `li`, and the
answer is 384 wide `mv` out of 4,629,930 and 0 wide in-range `li` out of
3,065,349, against 22,596 from the full encodability pass.

The `redundant mask after lbu` row is gone from this table: it was 142
here and is now part of row 8, which subsumes it at 2,634 in this
cohort once the window is a region rather than a pair.

Items 2 and 8 are the two toolchains taking turns. Candidate 2 is
100,716 libLLVM and 0 libQt6Core -- clang and rustc restore sp from the
frame pointer unconditionally, GCC does not. Candidate 7 is 3,433
Qt6Core against 817 libLLVM -- GCC re-extends a value its own load
already extended, clang mostly does not. Neither would have been visible
in a corpus with one C++ compiler in it.

Item 1 is 171,665 Rust and 120,578 C++, all of the latter in libxul; see
"What the second corpus changed" for why C++ was once recorded at 0.

"actionable" applies each family's real precondition: the target being
inside `jal`'s reach, the killing write not sitting past a conditional
branch, the duplicated constant not already fitting `c.li`. The gap
between the two columns is the whole point of the exercise.

The two families that drop out of this cohort -- Zba and compression --
belong to Go's toolchain, not to RISC-V generally.

# What the measurements changed

## Immediates

`pairscan` collapses immediates to `#0`/`#i` by default, as armlint's
does. Every immediate-sensitive family is an upper bound in that mode.
`pairscan -x` keeps small immediates verbatim; the difference:

| family | collapsed | exact | overstatement |
|---|---:|---:|---:|
| auipc+jalr collapsible to `jal` | 2,378,898 | 128,155 | 18.6x |
| Zba shift-add | 180,591 | 69,552 | 2.6x |
| Zba `zext.w` | 203,831 | 75,900 | 2.7x |
| redundant mask after `lbu` | 136,309 | 1,360 | 100.2x |

Read "collapsed" as the same family predicate with its immediate test
dropped, because a collapsed file gives a reader no way to apply one:
`slli`+`add` at any shift, `slli`+`srli`/`srai` at any shift,
`lbu`/`lhu`+`andi` at any mask, `auipc`+`jalr` at any displacement.

The first row's exact column is what `pairscan -x` can answer and is
itself far too low -- the real figure is 292,299 -- for the reason the
next section gives. It is in the table because the collapsed-to-exact
ratio is what the table is about, not because 128,155 is a population.

The shift pairs that are *not* foldable -- shift amounts other than 32,
which are bitfield extracts -- number 113,301 on their own, still larger
than either foldable family but no longer larger than both together, as
they were on the first corpus. The two foldable families grew 3.5x and
4.2x with the second corpus where the bitfield one grew 2.7x, which is
what a member that cannot use Zba does to the ratio. The lesson survives
the reversal and is the reason to keep stating it: any check in this
area has to read the shift amount, and any sizing that does not is
fiction in whichever direction the corpus happens to point.

## Extensions that share encoding space

`RISCVLINT_CS_MODE` originally enabled Zcmp alongside the FD extension.
Zcmp is mutually exclusive with Zcd and occupies the same encodings, so
capstone read `fsd fs0,24(sp)` as `cm.mvsa01 s0,s0` -- an instruction
that writes s0 where the real one writes no register at all. That put two
false positives into the dead-definition check, both of the form "s0 is
redefined here" where nothing of the sort happened.

The corpus settles it: `Tag_RISCV_arch` names `zcd1p0` and never names
zcmp. Zcmp is out of the mode in the checker and in both mining tools.
Nothing ever failed to decode -- the wrong reading was a valid
instruction, which is why the "0 undecodable" figure never caught it.

## Raw fields versus decoded values

The first sizing of the call family came from `pairscan -x`, testing the
auipc immediate against `|imm| <= 254` to mean "within a megabyte". That
counted forward calls and missed every backward one.

Capstone reports auipc's operand as the **raw imm20 field**, not the
sign-extended addend: `auipc ra,0xfffff` is a displacement of -4096 and
capstone hands back 1048575. Anything with a negative displacement fell
outside the exact-immediate window, printed as `#i`, and was counted as
out of range -- and a call to a PLT stub near the start of `.text` is
exactly that shape.

| | pooled | Rust |
|---|---:|---:|
| via capstone's operand | 30,175 | 30,119 |
| via raw decode | 89,860 | 89,804 |

The check decodes the field and sign-extends it itself, which is what
riscvlint.h means by not reading capstone's operand model. Both counts
were cross-checked against an independent objdump-driven pass over
ripgrep: 31,420 sites, the same set address for address -- but only after
that pass was fixed, because it had made the identical mistake.

## Region discipline

The first version of `defuse` ended a region on capstone's CALL group
plus the `jal` mnemonic. That misses `jalr ra, <off>(<rs>)` -- the
ordinary PLT call, and the most common call shape in the corpus at
679,812 sites in C++ alone -- because capstone marks that form JUMP
rather than CALL. Argument setup was therefore tracked across the call,
where the callee's clobbers made it look dead and the callee's stores
made a later reload look redundant:

| category | before the fix | after | inflation |
|---|---:|---:|---:|
| dead definitions (C++/Rust) | 615,633 | 44,550 | 13.8x |
| redundant reloads (C++/Rust) | 25,084 | 5,781 | 4.3x |
| constant re-materialization | 112,146 | 96,641 | 1.16x |
| compare-then-branch | 21,934 | 21,890 | 1.00x |

That reordered the backlog: dead definitions were ranked first and are
now second behind re-materialization, and once the `xbr` subset is set
aside the clean population is 4,528 rather than 615,633.

The lesson is armlint's, reached from the other direction: the mining
tools lean on capstone's model, and capstone's model of RISC-V control
flow has holes in exactly the places that matter. `is_call` now treats
any surviving `jal`/`jalr` mnemonic as linking, since the `rd == x0`
spellings print as `j` and `jr`.

# What the second corpus changed

`firefox-esr` (libxul.so, 35,581,433 instructions) and `rust-coreutils`
(uutils) were added after everything above was first measured. The
corpus went from 34.4M instructions to 73.1M, and three results did not
survive it.

## The C++ zero in the call-pair family

Reported here as "0 in C++, because libLLVM's text segment is far past
`jal`'s reach so every one of its 679,812 call pairs is forced." The
first half is right and the second is not. libLLVM's pairs are all
`auipc ra,0x31ad` + `jalr`, which lands in the PLT about 52 MB away: the
distance that matters is to the PLT, not to the end of `.text`.

libxul's `.text` is 105 MB, twice libLLVM's, and 120,578 of its call
pairs are inside `jal`'s reach and unrelaxed -- local intra-module calls
rather than PLT stubs. C++ now contributes 120,578 to a family it was
recorded as contributing nothing to, and the corrected figure for the
check is 292,299 rather than 89,860.

Two binaries agreeing on zero is not a property of a language, and the
explanation offered for it was reasoning from a number rather than from
the code that produced it.

7 of libxul's sites are `auipc ra,0` + `jalr ra,0(ra)`, a call to the
site's own address -- what a call to an undefined weak symbol
degenerates into. Folding one changes nothing and 7 does not earn a rule.

## What the frame-pointer restore actually requires

libxul has 0 findings and 52 forced sites in 35.6M instructions, because
Debian does not default to `-fno-omit-frame-pointer` and there is no
frame pointer to restore from. Ubuntu's Qt6Core has 0 for the other
reason: GCC emits an sp-relative epilogue.

So the finding needs Ubuntu's frame-pointer policy **and** an LLVM-family
compiler, and calling it "an LLVM code-generation finding" was half of
it. Each zero in the corpus fails a different one of the two conditions,
which is only visible because the corpus now contains both kinds.

## The Zbb, Zbs and Zcb rejections were about the target, not the compilers

Recorded here as 521 sites in C++ and Rust, on the reasoning that GCC and
LLVM already take these extensions. True -- of an RVA23 target. libxul is
the first baseline rv64gc member of the corpus, and the same families on
it are:

| idiom | libxul | RVA23 C++/Rust |
|---|---:|---:|
| 4-byte encodings a Zcb form would spell in 2 | 320,550 | 886 |
| `not`+logic -> `andn`/`orn`/`xnor` | 15,506 | 38 |
| `slli`+`srli` -> `zext.h`, `slli`+`srai` -> `sext.h`/`sext.b` | 11,060 | 0 |
| `slli`+`srli`+`or` -> `rori` | 1,056 | 0 |

The RVA23 column is 1,025 now rather than 521, and all of the growth is
uutils: it joined that column at the same time libxul joined the other,
and it is the binary the Zcb section calls one binary with two targets.

None of it is reportable as things stand: libxul declares none of those
extensions, and the gate correctly stays shut. What it sizes is the
other question -- `riscvlint -m rva23 libxul.so` adds 45,309 `zext.w`
and 25,388 shift-add findings on top of what is reported today, 70,697
instructions from the two implemented Zba checks alone.

That is the first time `-m` has had anything to say about a real binary,
and it is why a baseline-target member was worth adding: every
"the compilers already do that" result here was a statement about RVA23.

## What did not change

The two checks added most recently were measured before libxul existed
and hold up: the extension check found 2,253 sites in it and the
stack-restore check found none, both for reasons the corpus explains
rather than for reasons that needed the numbers adjusted.
