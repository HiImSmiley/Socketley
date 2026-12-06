#!/usr/bin/env python3
# Postgres' isolation tester (src/test/isolation) over psycopg: reads a .spec, runs every permutation it names (or
# every interleaving of its sessions' steps) on one connection per session, and prints what isolationtester prints,
# so the output compares with Postgres' expected/<spec>.out line by line.  A step that has not answered within
# --wait seconds is a step that waits (isolationtester asks pg_locks; a timer serves where no lock is shown).
import argparse, difflib, itertools, os, re, sys, threading
import psycopg


def parse(text):
    """The spec's setups, teardown, sessions [(name, setup, [(step, sql)], teardown)] and permutations."""
    toks = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == '#':
            while i < len(text) and text[i] != '\n':
                i += 1
        elif c.isspace():
            i += 1
        elif c == '{':
            j = text.index('}', i)
            toks.append(('sql', text[i + 1:j].strip()))
            i = j + 1
        elif c == '"':
            j = text.index('"', i + 1)
            toks.append(('id', text[i + 1:j]))
            i = j + 1
        elif c in '()*,':
            toks.append((c, c))
            i += 1
        else:
            j = i
            while j < len(text) and (text[j].isalnum() or text[j] in '_-'):
                j += 1
            if j == i:
                raise ValueError('unexpected %r' % c)
            toks.append(('id', text[i:j]))
            i = j
    setups, teardown, sessions, perms = [], None, [], []
    k = 0
    while k < len(toks):
        kind, v = toks[k]
        if v == 'setup' and toks[k + 1][0] == 'sql':
            setups.append(toks[k + 1][1])
            k += 2
        elif v == 'teardown':
            teardown = toks[k + 1][1]
            k += 2
        elif v == 'session':
            name = toks[k + 1][1]
            k += 2
            s_setup, s_teardown, steps = None, None, []
            while k < len(toks) and toks[k][1] in ('setup', 'step', 'teardown') and toks[k][0] == 'id':
                if toks[k][1] == 'setup':
                    s_setup = toks[k + 1][1]
                    k += 2
                elif toks[k][1] == 'teardown':
                    s_teardown = toks[k + 1][1]
                    k += 2
                else:
                    steps.append((toks[k + 1][1], toks[k + 2][1]))
                    k += 3
            sessions.append((name, s_setup, steps, s_teardown))
        elif v == 'permutation':
            k += 1
            p = []
            while k < len(toks) and toks[k][0] == 'id' and toks[k][1] not in ('permutation', 'session', 'setup',
                                                                              'teardown'):
                p.append(toks[k][1])
                k += 1
                # A blocker annotation, step(other, *): this runner times the wait, the annotation is skipped.
                if k < len(toks) and toks[k][0] == '(':
                    while toks[k][0] != ')':
                        k += 1
                    k += 1
            perms.append(p)
        else:
            raise ValueError('unexpected %r' % v)
    return setups, teardown, sessions, perms


def interleavings(seqs):
    """Every order of the sessions' steps that keeps each session's own order, as isolationtester's run_all."""
    if all(not s for s in seqs):
        yield []
        return
    for i, s in enumerate(seqs):
        if s:
            rest = seqs[:i] + [s[1:]] + seqs[i + 1:]
            for tail in interleavings(rest):
                yield [s[0]] + tail


def table(cur):
    """PQprint with header, align and '|': numeric columns right-aligned, '(n rows)' and a blank line after."""
    # The text Postgres sent, not psycopg's Python values: isolationtester prints PQgetvalue.
    res = cur.pgresult
    names = [d.name for d in cur.description]
    rows = []
    for i in range(res.ntuples):
        rows.append([(res.get_value(i, j) or b'').decode() for j in range(res.nfields)])
    width = [len(n.encode()) for n in names]
    notnum = [False] * len(names)
    for r in rows:
        for j, v in enumerate(r):
            if not v:
                continue
            if not notnum[j]:
                if any(ch not in '0123456789.Ee -' for ch in v) or v[0] in 'Ee' or not v[-1].isdigit():
                    notnum[j] = True
            width[j] = max(width[j], len(v.encode()))
    border = '+'.join('-' * w for w in width)

    def cell(v, j):
        pad = ' ' * (width[j] - len(v.encode()))
        return v + pad if notnum[j] else pad + v
    out = ['|'.join(cell(n, j) for j, n in enumerate(names)), border]
    out += ['|'.join(cell(v, j) for j, v in enumerate(r)) for r in rows]
    out.append('(%d row%s)' % (len(rows), '' if len(rows) == 1 else 's'))
    out.append('')
    return out


def results(cur):
    """What one step answered: each result that has rows, as isolationtester prints it."""
    out = []
    while True:
        if cur.description is not None:
            out += table(cur)
        if not cur.nextset():
            break
    return out


def error_line(e):
    d = e.diag
    if d.severity and d.message_primary:
        return '%s:  %s' % (d.severity, d.message_primary)
    return str(e).rstrip('\n')


class Session:
    def __init__(self, name, dsn, out):
        self.name = name
        self.conn = connect(dsn)
        self.conn.add_notice_handler(lambda d: out.append('%s: %s:  %s' % (name, d.severity, d.message_primary)))
        self.thread = None
        self.lines = None

    def start(self, sql):
        self.lines = []

        def run():
            try:
                with self.conn.cursor() as cur:
                    cur.execute(sql)
                    self.lines = results(cur)
            except psycopg.Error as e:
                self.lines = [error_line(e)]
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def done(self, wait):
        self.thread.join(wait)
        return not self.thread.is_alive()

    def finish(self, limit):
        """Waits for a step that waits; past `limit` seconds cancels it, as a hang would never end the spec."""
        if self.done(limit):
            return True
        self.conn.cancel()
        self.thread.join()
        return False


def run_sql(conn, sql, out, what):
    with conn.cursor() as cur:
        try:
            cur.execute(sql)
            out += results(cur)
        except psycopg.Error as e:
            raise SystemExit('%s failed: %s' % (what, error_line(e)))


LIMIT = 20   # seconds a waiting step may take at the end of a permutation


def connect(dsn):
    # pg_regress's environment: PGDATESTYLE and PGTZ, as Postgres' expected files were made under them.
    c = psycopg.connect(dsn, autocommit=True)
    c.execute("SET datestyle = 'Postgres, MDY'")
    c.execute("SET timezone = 'America/Los_Angeles'")
    return c


def run_spec(spec_text, dsn, wait):
    setups, teardown, sessions, perms = parse(spec_text)
    out = ['Parsed test spec with %d sessions' % len(sessions)]
    control = connect(dsn)
    conns = {}
    for name, _, _, _ in sessions:
        conns[name] = Session(name, dsn, out)
    step_of = {}
    for name, _, steps, _ in sessions:
        for sname, sql in steps:
            step_of[sname] = (name, sql)
    if not perms:
        perms = list(interleavings([[s for s, _ in steps] for _, _, steps, _ in sessions]))
    for p in perms:
        out.append('')
        out.append('starting permutation: ' + ' '.join(p))
        for sql in setups:
            run_sql(control, sql, out, 'setup')
        for name, s_setup, _, _ in sessions:
            if s_setup:
                run_sql(conns[name].conn, s_setup, out, 'setup of session ' + name)
        waiting = []   # (step, session) in the order they began to wait
        for sname in p:
            sess, sql = step_of[sname]
            c = conns[sess]
            if c.thread is not None and c.thread.is_alive():
                # isolationtester refuses a step of a session that still waits; Postgres' specs never ask for it.
                c.finish(LIMIT)
            c.start(sql)
            if c.done(wait):
                out += ('step %s: %s' % (sname, sql)).split('\n')
                out += c.lines
            else:
                out += ('step %s: %s <waiting ...>' % (sname, sql)).split('\n')
                waiting.append((sname, c))
            # A step that waited and has answered since: its completion, in the order they waited.
            still = []
            for wname, wc in waiting:
                if wc.done(wait if wc is not c else 0):
                    out.append('step %s: <... completed>' % wname)
                    out += wc.lines
                else:
                    still.append((wname, wc))
            waiting = still
        for wname, wc in waiting:
            out.append('step %s: <... completed>' % wname if wc.finish(LIMIT) else
                       'step %s: <... never completed, cancelled after %d s>' % (wname, LIMIT))
            out += wc.lines
        for name, _, _, s_teardown in sessions:
            if s_teardown:
                run_sql(conns[name].conn, s_teardown, out, 'teardown of session ' + name)
        # A session left in a transaction ends it, as isolationtester's teardown leaves no block open behind it.
        for name in conns:
            if conns[name].conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                conns[name].conn.execute('ROLLBACK')
        if teardown:
            run_sql(control, teardown, out, 'teardown')
    for c in conns.values():
        c.conn.close()
    control.close()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dsn', required=True)
    ap.add_argument('--dir', required=True, help="Postgres' src/test/isolation")
    ap.add_argument('--wait', type=float, default=0.5)
    ap.add_argument('--diff', help='a file for the differences of every spec that differs')
    ap.add_argument('--fewer-cancels', action='append', default=[],
                    help="a spec where Postgres' coarser predicate locks (an index page, GIN's pending list) may "
                         "cancel with 40001 where this runtime commits: equal but for such lines, never more of them")
    ap.add_argument('specs', nargs='+')
    a = ap.parse_args()
    diffs = []
    bad = 0
    for name in a.specs:
        with open(os.path.join(a.dir, 'specs', name + '.spec')) as f:
            spec = f.read()
        try:
            got = run_spec(spec, a.dsn, a.wait)
        except SystemExit as e:
            got = ['spec stopped: %s' % e]
        expected = []
        for alt in sorted(os.listdir(os.path.join(a.dir, 'expected'))):
            if re.fullmatch(re.escape(name) + r'(_\d+)?\.out', alt):
                with open(os.path.join(a.dir, 'expected', alt)) as f:
                    expected.append(f.read().rstrip('\n').split('\n'))
        ok = any(got == e for e in expected)
        note = ''
        if not ok and name in a.fewer_cancels:
            f = 'ERROR:  could not serialize access due to read/write dependencies among transactions'
            for e in expected:
                if [x for x in got if x != f] == [x for x in e if x != f] and got.count(f) <= e.count(f):
                    ok = True
                    note = ' (%d fewer 40001 than Postgres)' % (e.count(f) - got.count(f))
        print('%s %s%s' % ('PASS' if ok else 'FAIL', name, note), flush=True)
        if not ok:
            bad += 1
            best = expected[0] if expected else []
            diffs += list(difflib.unified_diff(best, got, name + '.out', name + ' (ours)', lineterm='', n=4))
    if a.diff:
        with open(a.diff, 'w') as f:
            f.write('\n'.join(diffs) + '\n')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
