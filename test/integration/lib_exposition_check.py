# A strict reader of Prometheus's text exposition format 0.0.4: lib_exposition_check.py < metrics.
#
# What promtool's parser refuses is refused here too, whether or not promtool is installed: a family's HELP or TYPE
# given twice, a family's series that do not follow its head, a family that comes back after another's, a sample whose
# name is not its family's (a histogram's _bucket, _sum and _count are), a line that is no sample. Prints each fault,
# "ok" and the family count when there is none.
import re, sys

sample = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(?:[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\.)*",?)*\})? (\S+)( \d+)?$')
faults, heads, done, current, kinds = [], {}, set(), None, {}
for n, line in enumerate(sys.stdin.read().split("\n"), 1):
    if not line:
        continue
    if line.startswith("# HELP ") or line.startswith("# TYPE "):
        parts = line.split(" ", 3)
        if len(parts) < 3:
            faults.append("%d: a comment that names no family" % n)
            continue
        what, fam = parts[1], parts[2]
        if (fam, what) in heads:
            faults.append("%d: %s of %s given again (first at %d)" % (n, what, fam, heads[(fam, what)]))
        heads[(fam, what)] = n
        if fam != current:
            if fam in done:
                faults.append("%d: %s comes back after other families" % (n, fam))
            if current is not None:
                done.add(current)
            current = fam
        if what == "TYPE":
            kinds[fam] = parts[3] if len(parts) > 3 else ""
        continue
    if line.startswith("#"):
        continue
    m = sample.match(line)
    if not m:
        faults.append("%d: no sample: %s" % (n, line[:120]))
        continue
    name = m.group(1)
    fam = name
    if kinds.get(current) in ("histogram", "summary"):
        for suffix in ("_bucket", "_sum", "_count"):
            if name.endswith(suffix) and name[:-len(suffix)] == current:
                fam = current
    if fam != current:
        faults.append("%d: %s under the head of %s" % (n, name, current))
for f in faults[:20]:
    print(f)
print("ok %d" % len({f for f, _ in heads}) if not faults else "faults %d" % len(faults))
sys.exit(1 if faults else 0)
