#!/usr/bin/env python3
"""Turn a perf profile into the samples per address of one ELF file.

tools/weigh_findings.py wants samples keyed by the address riscvlint's
--json vaddr uses: the ELF's own virtual address, not where the loader
put it. perf's `dsoff` field (perf 6.5 and later) gives each sample's
offset in the file it landed in, whatever the load bias, and the
program headers turn that into the vaddr:

  perf record -e cycles:u -- prog args
  perf script -F ip,dsoff > samples.txt
  perf2weights.py /usr/bin/prog samples.txt > prog.weights

A sample counts toward the ELF when its file is named like the ELF, or
like --dso when the profiled copy had another name. Every sample in the
profile counts toward the total, so that a share is of the whole run.

Usage: perf2weights.py ELF [SAMPLES] [--dso NAME]
       perf2weights.py --selftest
"""

import argparse
import collections
import os
import re
import struct
import sys

PT_LOAD = 1
PF_X = 1

# "    3fa0012345 (/usr/lib/libc.so.6+0x2e6a4)", with the dso last.
SAMPLE = re.compile(r'^\s*[0-9a-f]+\s+\((.*)\+0x([0-9a-f]+)\)\s*$')
UNPLACED = re.compile(r'^\s*[0-9a-f]+\s+\(.*\)\s*$')


def load_segments(data):
    """Return [(p_offset, p_filesz, p_vaddr)] of DATA's PT_LOADs,
    executable ones first."""
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise ValueError('not a little-endian ELF64 file')
    phoff, = struct.unpack_from('<Q', data, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
    segs = []
    for i in range(phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
            '<IIQQQQ', data, phoff + i * phentsize)
        if p_type == PT_LOAD and p_filesz:
            segs.append((not p_flags & PF_X, p_offset, p_filesz, p_vaddr))
    return [s[1:] for s in sorted(segs)]


def to_vaddr(segs, off):
    for p_offset, p_filesz, p_vaddr in segs:
        if p_offset <= off < p_offset + p_filesz:
            return off - p_offset + p_vaddr
    return None


def convert(segs, dso, lines):
    """Return ({vaddr: samples}, total, samples in DSO, outside its
    segments)."""
    weights = collections.Counter()
    total = mine = stray = 0
    for line in lines:
        m = SAMPLE.match(line)
        if not m:
            total += bool(UNPLACED.match(line))
            continue
        total += 1
        if os.path.basename(m.group(1)) != dso and m.group(1) != dso:
            continue
        mine += 1
        vaddr = to_vaddr(segs, int(m.group(2), 16))
        if vaddr is None:
            stray += 1
        else:
            weights[vaddr] += 1
    return weights, total, mine, stray


def write(weights, total, out):
    out.write('total %d\n' % total)
    for a in sorted(weights):
        out.write('0x%x %d\n' % (a, weights[a]))


def selftest():
    import io
    # Two PT_LOADs, as lld lays out a PIE: read-only data at offset 0,
    # then code at offset 0x1000 that runs at 0x2000.
    ph = struct.pack('<IIQQQQQQ', PT_LOAD, 4, 0, 0, 0, 0x800, 0x800, 0x1000)
    ph += struct.pack('<IIQQQQQQ', PT_LOAD, 5, 0x1000, 0x2000, 0x2000,
                      0x400, 0x400, 0x1000)
    hdr = bytearray(0x40)
    hdr[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', hdr, 0x20, 0x40)
    struct.pack_into('<HH', hdr, 0x36, 56, 2)
    segs = load_segments(bytes(hdr) + ph)
    assert segs == [(0x1000, 0x400, 0x2000), (0, 0x800, 0)], segs
    assert to_vaddr(segs, 0x1002) == 0x2002 and to_vaddr(segs, 0x900) is None
    lines = [
        '     3fa0001002 (/usr/bin/prog+0x1002)\n',
        '     3fa0001002 (/usr/bin/prog+0x1002)\n',
        '     3fa0001010 (/old/prog+0x1010)\n',
        '     3fa0001900 (/usr/bin/prog+0x1900)\n',
        '     3fb0000040 (/usr/lib/libc.so.6+0x40)\n',
        '                0 ([unknown])\n',
        'not a sample\n',
    ]
    weights, total, mine, stray = convert(segs, 'prog', lines)
    assert weights == {0x2002: 2, 0x2010: 1}, weights
    assert (total, mine, stray) == (6, 4, 1), (total, mine, stray)
    assert convert(segs, '/old/prog', lines)[0] == {0x2010: 1}
    out = io.StringIO()
    write(weights, total, out)
    assert out.getvalue() == 'total 6\n0x2002 2\n0x2010 1\n', out.getvalue()
    try:
        load_segments(b'\x7fELF\x01\x01' + bytes(58))
    except ValueError:
        pass
    else:
        raise AssertionError('accepted ELF32')
    print('perf2weights selftest: passed')
    return 0


def main():
    p = argparse.ArgumentParser(
        description='Write the samples per address of ELF from the output '
                    'of perf script -F ip,dsoff.')
    p.add_argument('elf', nargs='?')
    p.add_argument('samples', nargs='?', help='default: standard input')
    p.add_argument('--dso', help='the name the profile gives the file '
                   '(default: the ELF\'s basename)')
    p.add_argument('--selftest', action='store_true')
    args = p.parse_args()
    if args.selftest:
        return selftest()
    if args.elf is None:
        p.error('ELF is required')
    try:
        with open(args.elf, 'rb') as f:
            segs = load_segments(f.read())
    except (OSError, ValueError, struct.error) as e:
        print('%s: %s' % (args.elf, e), file=sys.stderr)
        return 1
    dso = args.dso or os.path.basename(args.elf)
    src = open(args.samples) if args.samples else sys.stdin
    with src:
        weights, total, mine, stray = convert(segs, dso, src)
    if total == 0:
        print('no samples; perf script needs -F ip,dsoff', file=sys.stderr)
        return 1
    write(weights, total, sys.stdout)
    print('%d samples, %d (%.1f%%) in %s%s'
          % (total, mine, 100.0 * mine / total, dso,
             ', %d outside its segments' % stray if stray else ''),
          file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
