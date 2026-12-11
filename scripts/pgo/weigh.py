#!/usr/bin/env python3
# weigh.py <parts dir> <profile dir>: merges the profiles of the training's parts, each scaled to the same sum of counts.
# Every runtime runs in a process of its own, but GCC draws one line between hot and cold for the whole program, at the
# count above which 99 % of all counts lie: merged as they came, a quiet runtime's hot paths (stream, mail, storage, dns)
# fell below the counts of a busy one's and were built for size. Scaled to one sum, each part is weighed as if it were
# the only one, as it is in its process.
# The .gcda files are read and written here: GCC 12's gcov-tool aborts on the topn counters when it scales them.
import os, struct, sys

ARCS, TOPN, INDIR, IOR, TIME, SUMMARY, FUNCTION = 0x01a10000, 0x01a70000, 0x01a90000, 0x01ad0000, 0x01af0000, 0xa1000000, 0x01000000
TOPN_MAX = 32       # the values a topn counter keeps (GCOV_TOPN_MAXIMUM_TRACKED_VALUES)


def is_counter(tag):
    return tag & 0xff010000 == 0x01010000


def read(path):
    """The header's 16 bytes and the records as [tag, payload]: counters as int64s, others as raw bytes; the end marker
    after them stays with the header's bytes."""
    b = open(path, 'rb').read()
    head, at, recs = b[:16], 16, []
    if b[:4] != b'adcg':
        raise ValueError(f'{path}: not a .gcda file')
    while at + 8 <= len(b):
        tag, length = struct.unpack_from('<Ii', b, at)
        at += 8
        if is_counter(tag):
            if length < 0:      # all zero: GCC writes the count without the values
                recs.append([tag, [0] * (-length // 8)])
            else:
                recs.append([tag, list(struct.unpack_from(f'<{length // 8}q', b, at))])
                at += length
        else:
            recs.append([tag, b[at:at + length]])
            at += length
    return (head, b[at:]), recs


def write(path, head, recs):
    out = [head[0]]
    for tag, p in recs:
        if is_counter(tag):
            if any(p) or tag in (TOPN, INDIR):     # GCC writes topn counters out even when they are zero
                out.append(struct.pack(f'<Ii{len(p)}q', tag, 8 * len(p), *p))
            else:
                out.append(struct.pack('<Ii', tag, -8 * len(p)))
        else:
            out.append(struct.pack('<Ii', tag, len(p)) + p)
    out.append(head[1])
    with open(path, 'wb') as f:
        f.write(b''.join(out))


def topn_groups(p):
    """[total, n, value, count, ...] per counter, total negative when values were dropped."""
    gs, i = [], 0
    while i < len(p):
        n = p[i + 1]
        gs.append([p[i], {p[i + 2 + 2 * j]: p[i + 3 + 2 * j] for j in range(n)}])
        i += 2 + 2 * n
    return gs


def topn_flat(gs):
    p = []
    for total, vals in gs:
        full = total < 0
        if len(vals) > TOPN_MAX:
            vals = dict(sorted(vals.items(), key=lambda kv: -kv[1])[:TOPN_MAX])
            full = True
        p += [-abs(total) if full else total, len(vals)]
        for v, c in vals.items():
            p += [v, c]
    return p


def scaled(recs, s):
    out = []
    for tag, p in recs:
        if tag in (TOPN, INDIR):
            p = topn_flat([[t * s, {v: c * s for v, c in vals.items()}] for t, vals in topn_groups(p)])
        elif tag in (IOR, TIME):
            p = list(p)
        elif is_counter(tag):
            p = [c * s for c in p]
        elif tag == SUMMARY:
            runs, sum_max = struct.unpack('<II', p)
            p = struct.pack('<II', runs, min(sum_max * s, 0xffffffff))
        out.append([tag, p])
    return out


def merged(a, b, name):
    if [t for t, _ in a] != [t for t, _ in b]:
        raise ValueError(f'{name}: the parts were built from different objects')
    out = []
    for (tag, p), (_, q) in zip(a, b):
        if tag == FUNCTION:
            if p != q:
                raise ValueError(f'{name}: the parts were built from different objects')
        elif tag == SUMMARY:
            r1, m1 = struct.unpack('<II', p)
            r2, m2 = struct.unpack('<II', q)
            p = struct.pack('<II', r1 + r2, min(m1 + m2, 0xffffffff))
        elif tag in (TOPN, INDIR):
            gs = []
            for (t1, v1), (t2, v2) in zip(topn_groups(p), topn_groups(q)):
                vals = dict(v1)
                for v, c in v2.items():
                    vals[v] = vals.get(v, 0) + c
                total = abs(t1) + abs(t2)
                gs.append([-total if t1 < 0 or t2 < 0 else total, vals])
            p = topn_flat(gs)
        elif tag == IOR:
            p = [x | y for x, y in zip(p, q)]
        elif tag == TIME:       # the first run's order: the smallest that is set
            p = [min(x, y) if x and y else x or y for x, y in zip(p, q)]
        elif is_counter(tag):
            p = [x + y for x, y in zip(p, q)]
        out.append([tag, p])
    return out


def gcda_dir(part):
    for root, _, files in os.walk(part):
        if any(f.endswith('.gcda') for f in files):
            return root
    return None


# What every part runs to start its runtimes rather than to serve them (the CLI, the daemon, a worker's start): weighed
# as it ran, else the factor of a part that served little makes it the hottest code of the profile.
SETUP_DIRS = ('socketley/cli', 'socketley/daemon', 'socketley/runtime/worker')


def setup_objects():
    out = set()
    for d in SETUP_DIRS:
        if os.path.isdir(d):
            out |= {f[:-4] + '.gcda' for f in os.listdir(d) if f.endswith('.cpp')}
    return out


def is_setup(f):
    return f.split('#')[-1] in SETUP


parts_dir, prof = sys.argv[1], sys.argv[2]
SETUP = setup_objects()
if not SETUP:
    sys.exit('error: weigh.py runs from the source tree, which has socketley/cli')
parts = []
for name in sorted(os.listdir(parts_dir)):
    d = gcda_dir(os.path.join(parts_dir, name))
    files = {f: read(os.path.join(d, f)) for f in os.listdir(d) if f.endswith('.gcda')} if d else {}
    mass = sum(sum(p) for f, (_, recs) in files.items() if not is_setup(f) for tag, p in recs if tag == ARCS)
    if mass:
        parts.append((name, files, mass))
    else:
        print(f'weigh: {name} wrote no counts')
if not parts:
    sys.exit('error: no part wrote a profile')
top = max(m for _, _, m in parts)
acc = {}
for name, files, mass in parts:
    # A whole factor: every counter of a part times the same integer keeps its flow, which GCC checks edge by edge.
    s = max(1, round(top / mass))
    for f, (head, recs) in files.items():
        recs = scaled(recs, 1 if is_setup(f) else s)
        acc[f] = (head, merged(acc[f][1], recs, f) if f in acc else recs)
    print(f'weigh: {name} {mass:.3e} x{s}')
for f in os.listdir(prof):
    if f.endswith('.gcda'):
        os.remove(os.path.join(prof, f))
for f, (head, recs) in acc.items():
    write(os.path.join(prof, f), head, recs)
print(f'weigh: {len(parts)} parts, {len(acc)} profiles')
