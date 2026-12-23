#!/bin/sh
# Driver test: riscvlint's exit status, which the snapshot suite under
# fixtures/ cannot cover because it compares stdout and discards the
# status (`|| true`).
#
# The convention is grep's -- 0 clean, 1 findings, 2 tool failure -- and
# the third value is the one worth a test: without it a CI job cannot
# tell a dirty scan from a broken run.
#
# Exit codes: 0 all cases passed, 1 a case failed, 2 the suite could not
# run (no riscvlint binary, or no assembler able to target riscv64).

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PASS=0
FAIL=0

if [ ! -x "$ROOT/riscvlint" ]; then
    echo "driver_test: no riscvlint binary; run make first" >&2
    exit 2
fi

CC=${CC:-clang}
CC_FLAGS="--target=riscv64-unknown-linux-gnu -march=rv64gc -mno-relax"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

printf '\t.text\n\tauipc\tra, 0\n\tjalr\tra, 16(ra)\n' > "$WORK/dirty.s"
if ! probe_err=$($CC $CC_FLAGS -c -o "$WORK/dirty.o" "$WORK/dirty.s" 2>&1); then
    echo "driver_test: $CC $CC_FLAGS -c cannot assemble RISC-V" >&2
    echo "$probe_err" >&2
    exit 2
fi
# Nothing to fold: one instruction that no check matches.
printf '\t.text\n\tnop\n' > "$WORK/clean.s"
$CC $CC_FLAGS -c -o "$WORK/clean.o" "$WORK/clean.s"
# Not an ELF at all, and an ELF that is not riscv64.
printf 'not an elf\n' > "$WORK/text.txt"

ok()  { printf "  ok      %s\n" "$1"; PASS=$((PASS + 1)); }
bad() { printf "  FAIL    %s\n" "$1"; shift; [ $# -eq 0 ] || printf "          %s\n" "$@"; FAIL=$((FAIL + 1)); }

expect()
{
    want=$1
    shift
    set +e
    "$ROOT/riscvlint" "$@" > "$WORK/out" 2>&1
    got=$?
    set -e
    if [ "$got" = "$want" ]; then
        printf "  ok      %s -> %s\n" "$*" "$got"
        PASS=$((PASS + 1))
    else
        printf "  FAIL    %s -> %s, want %s\n" "$*" "$got" "$want"
        sed 's/^/          /' "$WORK/out"
        FAIL=$((FAIL + 1))
    fi
}

expect 0 -q "$WORK/clean.o"
expect 1 -q "$WORK/dirty.o"
# A tool failure outranks a dirty scan, in either argument order.
expect 2 -q "$WORK/dirty.o" "$WORK/does-not-exist"
expect 2 -q "$WORK/does-not-exist" "$WORK/dirty.o"
expect 2 -q "$WORK/text.txt"
expect 2 -q /dev/null
expect 2 --no-such-flag "$WORK/clean.o"
expect 2 -m no-such-extension "$WORK/clean.o"
expect 2
# The census describes a file rather than judging it, so a dirty binary
# is not a finding there -- but an unreadable one is still a failure.
expect 0 -q -i "$WORK/dirty.o"
expect 2 -q -i "$WORK/does-not-exist"
# The fusion report likewise: a pair that fuses is not a finding.
expect 0 -u "$WORK/dirty.o"
expect 2 -u "$WORK/does-not-exist"
# And the register census, alone or beside the ISA census.
expect 0 -r "$WORK/dirty.o"
expect 0 -i -r "$WORK/dirty.o"
expect 2 -r "$WORK/does-not-exist"
# The literal report rides along with the scan and changes nothing about
# its status.
expect 0 -l "$WORK/clean.o"
expect 1 -l "$WORK/dirty.o"
expect 0 -i -l "$WORK/dirty.o"
# The linkage census likewise, beside the scan or a census; an object
# has no linkage yet, which is an answer and not a failure. It is not
# part of the JSON document.
expect 0 -k "$WORK/clean.o"
expect 1 -k "$WORK/dirty.o"
expect 0 -i -k "$WORK/dirty.o"
expect 2 -k "$WORK/does-not-exist"
expect 2 --json -k "$WORK/clean.o"
if "$ROOT/riscvlint" -k "$WORK/clean.o" 2> /dev/null |
        grep -q '^Linkage in .*: a relocatable object is not linked'; then
    ok "-k says an object is not linked"
else
    bad "-k says an object is not linked"
fi
# -q asks for the default and is kept only so the invocations that
# passed it still work, so it must stay accepted.
expect 1 -q "$WORK/dirty.o"
expect 1 -v "$WORK/dirty.o"

# Every long name runs the same scan as its letter, with a value as the
# next argument or joined with '='.
expect 1 --verbose "$WORK/dirty.o"
expect 1 --quiet "$WORK/dirty.o"
expect 0 --isa "$WORK/dirty.o"
expect 0 --registers "$WORK/dirty.o"
expect 0 --fusion "$WORK/dirty.o"
expect 1 --constants "$WORK/dirty.o"
expect 1 --literals "$WORK/dirty.o"
expect 1 --linkage "$WORK/dirty.o"
expect 1 -m rva23 "$WORK/dirty.o"
expect 1 --assume rva23 "$WORK/dirty.o"
expect 1 --assume=rva23 "$WORK/dirty.o"
expect 1 --enable=imm "$WORK/dirty.o"
expect 0 -a lrsc "$WORK/clean.o"
expect 0 -a correctness "$WORK/clean.o"
expect 0 -a shrinkwrap "$WORK/clean.o"
# Options are read wherever they stand, so a file may come first.
expect 1 "$WORK/dirty.o" -v
# The error paths: a value on a switch, a valued option without one, an
# unknown value, and the old fusion letter -- -f is --function in armlint
# and x86lint, so it is refused here rather than given a third meaning.
expect 2 --verbose=yes "$WORK/dirty.o"
expect 2 -m
expect 2 --assume
expect 2 --assume=no-such-extension "$WORK/clean.o"
expect 2 --enable no-such-audit "$WORK/clean.o"
expect 2 -f "$WORK/dirty.o"
# --help is an answer rather than a scan: it exits 0 and needs no file,
# and it names every option.
expect 0 --help
expect 0 -h
missing=""
for name in verbose quiet isa registers fusion constants literals linkage json \
            assume enable help; do
    "$ROOT/riscvlint" --help | grep -q -- "--$name" || missing="$missing --$name"
done
if [ -z "$missing" ]; then
    ok "--help names every option"
else
    bad "--help names every option" "missing:$missing"
fi

# The verbosity default, which is the other thing the snapshot suite
# cannot see: every fixture passes -v, so nothing there would notice the
# polarity flipping back.
lines()
{
    set +e
    "$ROOT/riscvlint" "$@" "$WORK/dirty.o" 2> /dev/null |
        grep -c 'at offset: 0x'
    set -e
}
n=$(lines)
if [ "$n" = 0 ]; then
    ok "the default prints no per-finding lines"
else
    bad "the default prints no per-finding lines" "got $n"
fi
n=$(lines -v)
if [ "$n" -gt 0 ]; then
    ok "-v prints them ($n)"
else
    bad "-v prints them" "got $n"
fi
# And the summary is in both, so the default is a report rather than a
# silence.
set +e
"$ROOT/riscvlint" "$WORK/dirty.o" 2>/dev/null | grep -q 'optimization opportunities in'
got=$?
set -e
if [ "$got" = 0 ]; then
    ok "the default still prints the summary"
else
    bad "the default still prints the summary"
fi

# A separate debug file. Fedora's debuginfo split leaves the shipped
# binary without .riscv.attributes, so riscvlint reads the arch from the
# debug file, found by build ID under --debug-dir or by .gnu_debuglink.
# The code is a slli + add that Zba folds to sh2add: reported when the
# arch is unknown, not when the debug file says plain rv64gc.
NOATTR="-mllvm -riscv-add-build-attributes=false"
code='\t.text\n\tslli\ts0, t2, 2\n\tadd\ts0, s0, t2\n\tret\n'
bid() { printf '\t.section .note.gnu.build-id,"a",@note\n\t.p2align 2\n\t.4byte 4, 8, 3\n\t.asciz "GNU"\n\t.byte %s\n' "$1"; }
ID_A='0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89'
ID_B='0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x88'
mkdir -p "$WORK/dd/.build-id/ab" "$WORK/dl" "$WORK/bad"
{ printf "$code"; bid "$ID_A"; } > "$WORK/bid.s"
$CC $CC_FLAGS $NOATTR -c -o "$WORK/bid.o" "$WORK/bid.s"
$CC $CC_FLAGS -c -o "$WORK/dd/.build-id/ab/cdef0123456789.debug" "$WORK/bid.s"
# B's debug file sits at A's path, so its build ID disagrees.
{ printf "$code"; bid "$ID_B"; } > "$WORK/bidb.s"
mkdir -p "$WORK/ddb/.build-id/ab"
$CC $CC_FLAGS -c -o "$WORK/ddb/.build-id/ab/cdef0123456789.debug" "$WORK/bidb.s"
# The debuglink names a file beside the binary, with its CRC.
printf "$code" > "$WORK/code.s"
$CC $CC_FLAGS -c -o "$WORK/dl/prog.debug" "$WORK/code.s"
cp "$WORK/dl/prog.debug" "$WORK/bad/prog.debug"
crc=$(python3 -c 'import sys, zlib; print(zlib.crc32(open(sys.argv[1], "rb").read()))' "$WORK/dl/prog.debug")
link() { printf "$code"; printf '\t.section .gnu_debuglink,"",@progbits\n\t.asciz "prog.debug"\n\t.p2align 2\n\t.4byte %s\n' "$1"; }
link "$crc" > "$WORK/link.s"
$CC $CC_FLAGS $NOATTR -c -o "$WORK/dl/prog" "$WORK/link.s"
link $((crc ^ 1)) > "$WORK/badlink.s"
$CC $CC_FLAGS $NOATTR -c -o "$WORK/bad/prog" "$WORK/badlink.s"

debug_case()
{
    desc=$1 want=$2
    shift 2
    "$ROOT/riscvlint" "$@" > "$WORK/out" 2>&1 || true
    case $want in
    read:*)  grep -q "arch attributes read from .*${want#read:}" "$WORK/out" &&
             ! grep -q 'foldable to shNadd' "$WORK/out" ;;
    unrestricted) grep -q 'no RISC-V arch attributes' "$WORK/out" &&
             grep -q 'foldable to shNadd' "$WORK/out" ;;
    esac
    if [ $? = 0 ]; then ok "$desc"; else bad "$desc" "$(cat "$WORK/out")"; fi
}
debug_case "no debug file: unrestricted" unrestricted \
    -v --debug-dir "$WORK/none" "$WORK/bid.o"
debug_case "debug file by build ID" read:dd/.build-id/ab/cdef0123456789.debug \
    -v --debug-dir "$WORK/dd" "$WORK/bid.o"
debug_case "build ID that disagrees: ignored" unrestricted \
    -v --debug-dir "$WORK/ddb" "$WORK/bid.o"
debug_case "--debug-dir '' turns the lookup off" unrestricted \
    -v --debug-dir= "$WORK/bid.o"
debug_case "debug file by .gnu_debuglink" read:dl/prog.debug \
    -v --debug-dir "$WORK/none" "$WORK/dl/prog"
debug_case "debuglink CRC that disagrees: ignored" unrestricted \
    -v --debug-dir "$WORK/none" "$WORK/bad/prog"
"$ROOT/riscvlint" --json --debug-dir "$WORK/dd" "$WORK/bid.o" > "$WORK/out" 2>&1 || true
if grep -q '"debug_file": ".*cdef0123456789.debug", "extensions": "declared"' "$WORK/out"; then
    ok "--json names the debug file"
else
    bad "--json names the debug file" "$(head -2 "$WORK/out")"
fi

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
