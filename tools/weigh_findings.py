#!/usr/bin/env python3
"""Rank riscvlint's findings by the profile samples on their instructions.

A static count says how often a compiler emits a shape, not how often
it runs, and the checks with the most findings need not be the ones
with the most samples. This script reads `riscvlint --json` documents
and a weights file and reports, per check, the samples that landed on
its findings. It is armlint's, stepping by the 2 bytes of a compressed
instruction.

The weights file gives the samples per instruction address, in the
address space the JSON's vaddr uses:

  total 522976          optional: every sample of the profile
  0x10000a08 1294       samples on the instruction at that address

tools/perf2weights.py writes one for a binary on disk from
`perf script -F ip,dsoff`.

A finding's weight is the sum over the instructions it names, so a
sample under two overlapping findings counts for both, and the column
is an upper bound on what the rewrites touch. It is not the time a
rewrite would save: a sample lands on the instruction that was waiting
to retire, often the one after a slow load or a taken branch.

Usage: weigh_findings.py FINDINGS.json... WEIGHTS [--check TEXT] [--top N]
       weigh_findings.py --selftest
"""

import argparse
import collections
import json
import sys


def read_weights(lines):
    """Return ({address: samples}, total samples of the profile)."""
    weights = collections.Counter()
    total = None
    for n, line in enumerate(lines, 1):
        fields = line.split('#')[0].split()
        if not fields:
            continue
        try:
            if len(fields) != 2:
                raise ValueError
            if fields[0] == 'total':
                total = int(fields[1])
            else:
                weights[int(fields[0], 16)] += int(fields[1])
        except ValueError:
            raise ValueError('line %d: expected "total N" or "ADDRESS N"'
                             % n) from None
    listed = sum(weights.values())
    return weights, listed if total is None else total


def weigh(findings, weights):
    """Return [(samples, finding)] for FINDINGS, all of them."""
    out = []
    for f in findings:
        start = f['vaddr']
        samples = sum(weights.get(a, 0)
                      for a in range(start, start + f['length'], 2))
        out.append((samples, f))
    return out


def where(f):
    """A finding's place, as riscvlint -v prints it."""
    if 'function' in f:
        offset = f.get('function_offset', 0)
        return f['function'] + ('+0x%x' % offset if offset else '')
    return '0x%x' % f['vaddr']


def report(weighed, total, check, top, out):
    by_check = collections.defaultdict(lambda: [0, 0, 0])
    for samples, f in weighed:
        row = by_check[f['check']]
        row[0] += samples
        row[1] += 1
        row[2] += samples != 0
    on_findings = sum(row[0] for row in by_check.values())
    share = 100.0 * on_findings / total if total else 0.0
    out.write('%d samples on %d findings, %.2f%% of %d (a sample under two '
              'findings counts twice)\n\n'
              % (on_findings, len(weighed), share, total))

    out.write('Optimization opportunities by samples:\n')
    out.write('  samples  share  sampled   sites  check\n')
    rows = sorted(by_check.items(), key=lambda kv: (-kv[1][0], kv[0]))
    for name, (samples, sites, sampled) in rows:
        if samples == 0:
            continue
        out.write('  %7d %5.2f%% %8d %7d  %s\n'
                  % (samples, 100.0 * samples / total if total else 0.0,
                     sampled, sites, name))
    unsampled = sum(1 for _, row in rows if row[0] == 0)
    if unsampled:
        out.write('  %d more check%s with no samples\n'
                  % (unsampled, '' if unsampled == 1 else 's'))

    if check is None:
        return
    for name, (samples, sites, sampled) in rows:
        if check.lower() not in name.lower() or samples == 0:
            continue
        out.write('\n%s: %d samples at %d of %d sites\n'
                  % (name, samples, sampled, sites))
        hot = sorted(((s, f) for s, f in weighed
                      if f['check'] == name and s != 0),
                     key=lambda sf: (-sf[0], sf[1]['vaddr']))
        for s, f in hot[:top]:
            out.write('  %7d  <%s>: %s\n' % (s, where(f), f['detail']))
            for line in f['text']:
                out.write('             %s\n' % line)


def selftest():
    import io
    weights, total = read_weights([
        'total 1000\n', '# a comment\n', '0x1004 30\n', '1008 12  # hex\n',
        '0x2000 5\n', '\n', '0x1004 10\n'])
    assert total == 1000 and weights == {0x1004: 40, 0x1008: 12, 0x2000: 5}
    assert read_weights(['0x10 3\n', '0x14 4\n'])[1] == 7
    for bad in ('0x10\n', 'total many\n', 'zz 1\n'):
        try:
            read_weights([bad])
        except ValueError:
            continue
        raise AssertionError('accepted %r' % bad)

    # A compressed instruction at 0x1006 between two full ones: 0x1004
    # is sampled, and so would 0x1006 be.
    findings = [
        {'vaddr': 0x1000, 'check': 'pair', 'detail': '-> ldp', 'length': 8,
         'function': 'f', 'function_offset': 0, 'text': ['ld', 'ld']},
        {'vaddr': 0x1004, 'check': 'pair', 'detail': '-> ldp', 'length': 6,
         'function': 'f', 'function_offset': 4, 'text': ['c.ld', 'ld']},
        {'vaddr': 0x2000, 'check': 'move', 'detail': '-> mv', 'length': 2,
         'text': ['c.addi']},
        {'vaddr': 0x3000, 'check': 'cold', 'detail': '', 'length': 4,
         'text': ['nop']},
    ]
    weighed = weigh(findings, weights)
    assert [s for s, _ in weighed] == [40, 52, 5, 0]
    assert weigh([{'vaddr': 0x1006, 'length': 4}],
                 {0x1006: 3, 0x1008: 2})[0][0] == 5
    out = io.StringIO()
    report(weighed, total, 'PAIR', 1, out)
    text = out.getvalue()
    assert text.startswith('97 samples on 4 findings, 9.70% of 1000'), text
    assert '       92  9.20%        2       2  pair\n' in text, text
    assert '        5  0.50%        1       1  move\n' in text, text
    assert '  1 more check with no samples\n' in text, text
    assert 'pair: 92 samples at 2 of 2 sites\n' in text, text
    assert '       52  <f+0x4>: -> ldp\n' in text, text
    assert '<f>' not in text and '0x2000' not in text, text
    assert where(findings[2]) == '0x2000'
    print('weigh_findings selftest: passed')
    return 0


def main():
    if sys.argv[1:] == ['--selftest']:
        return selftest()
    ap = argparse.ArgumentParser(
        description="Rank riscvlint's findings by profile samples.")
    ap.add_argument('findings', nargs='+', metavar='FINDINGS.json',
                    help='riscvlint --json output; several for a split ELF')
    ap.add_argument('weights', metavar='WEIGHTS')
    ap.add_argument('--check', metavar='TEXT',
                    help='also list the hottest sites of the checks whose '
                         'name contains TEXT')
    ap.add_argument('--top', type=int, default=10, metavar='N',
                    help='how many sites --check lists (default 10)')
    args = ap.parse_args()

    try:
        with open(args.weights) as f:
            weights, total = read_weights(f)
    except ValueError as e:
        print('%s: %s' % (args.weights, e), file=sys.stderr)
        return 1
    findings = []
    for path in args.findings:
        with open(path) as f:
            findings += json.load(f)['findings']
    report(weigh(findings, weights), total, args.check, args.top, sys.stdout)
    return 0


if __name__ == '__main__':
    sys.exit(main())
