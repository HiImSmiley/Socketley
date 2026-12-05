#!/usr/bin/env python3
"""The frontend/backend messages of Postgres 18 and of the sql runtime side by side: each scenario sends the same
bytes to both and compares what comes back, message by message.  Only what differs by design is masked: the cancel
key (BackendKeyData), a table's OID in RowDescription, server_version, and the F/L/R fields of an error or notice
(Postgres' own source file, line and routine).

Usage: sql_wire_diff.py <host> <oracle-port> <oracle-user> <oracle-pw> <our-port> <our-user> <our-pw> [scenario...]
Prints PASS/FAIL per scenario and the two message lists where they differ; exit 1 when any differs."""
import base64, hashlib, hmac, os, socket, struct, sys, time

HOST = sys.argv[1]


def msg(t, payload=b''):
    return t + struct.pack('!i', len(payload) + 4) + payload


def cstr(s):
    return s.encode() + b'\0'


class Conn:
    def __init__(self, port, user, pw, proto=(3, 0), db='postgres'):
        self.s = socket.create_connection((HOST, port), timeout=20)
        self.buf = b''
        self.key = None
        self.startup = []
        params = cstr('user') + cstr(user) + cstr('database') + cstr(db) + cstr('client_encoding') + cstr('UTF8')
        body = struct.pack('!hh', *proto) + params + b'\0'
        self.s.sendall(struct.pack('!i', len(body) + 4) + body)
        while True:
            t, p = self.read()
            if t == b'R':
                self.auth(struct.unpack('!i', p[:4])[0], p[4:], user, pw)
            elif t == b'K':
                self.key = p
                self.startup.append(norm(t, p))
            elif t == b'Z':
                self.startup.append(norm(t, p))
                return
            elif t == b'E':
                raise RuntimeError('startup refused: ' + repr(fields(p)))
            else:
                self.startup.append(norm(t, p))

    def auth(self, code, p, user, pw):
        if code == 0:
            return
        if code == 3:
            self.s.sendall(msg(b'p', cstr(pw)))
        elif code == 10:
            self.nonce = base64.b64encode(os.urandom(18)).decode()
            self.first_bare = 'n=,r=' + self.nonce
            data = ('n,,' + self.first_bare).encode()
            self.s.sendall(msg(b'p', cstr('SCRAM-SHA-256') + struct.pack('!i', len(data)) + data))
        elif code == 11:
            server_first = p.decode()
            a = dict(x.split('=', 1) for x in server_first.split(','))
            salted = hashlib.pbkdf2_hmac('sha256', pw.encode(), base64.b64decode(a['s']), int(a['i']))
            ck = hmac.new(salted, b'Client Key', 'sha256').digest()
            final = 'c=biws,r=' + a['r']
            auth_msg = ','.join((self.first_bare, server_first, final)).encode()
            sig = hmac.new(hashlib.sha256(ck).digest(), auth_msg, 'sha256').digest()
            proof = bytes(x ^ y for x, y in zip(ck, sig))
            self.s.sendall(msg(b'p', (final + ',p=' + base64.b64encode(proof).decode()).encode()))
        elif code == 12:
            pass
        else:
            raise RuntimeError(f'authentication {code} not spoken here')

    def read(self):
        while True:
            if len(self.buf) >= 5:
                n = struct.unpack('!i', self.buf[1:5])[0]
                if len(self.buf) >= n + 1:
                    t, p = self.buf[:1], self.buf[5:n + 1]
                    self.buf = self.buf[n + 1:]
                    return t, p
            d = self.s.recv(65536)
            if not d:
                raise RuntimeError('connection closed')
            self.buf += d

    def exchange(self, data, syncs):
        """Sends `data` and reads until `syncs` ReadyForQuery messages came back."""
        self.s.sendall(data)
        out = []
        while syncs:
            t, p = self.read()
            out.append(norm(t, p))
            if t == b'Z':
                syncs -= 1
        return out

    def close(self):
        try:
            self.s.sendall(msg(b'X'))
        except OSError:
            pass
        self.s.close()


def fields(p):
    out = []
    for f in p.split(b'\0'):
        if f:
            out.append((chr(f[0]), f[1:].decode(errors='replace')))
    return out


def norm(t, p):
    k = t.decode()
    if k in 'EN':
        # F, L and R name Postgres' own C source; everything a client reads is compared.
        return k + ' ' + ' '.join(f'{c}={v!r}' for c, v in fields(p) if c not in 'FLR')
    if k == 'K':
        return f'K <key of {len(p) - 4} bytes>'
    if k == 'S':
        name, value = p[:-1].split(b'\0', 1)
        return f'S {name.decode()}=' + ('<version>' if name == b'server_version' else value.decode())
    if k == 'T':
        n = struct.unpack('!h', p[:2])[0]
        cols, at = [], 2
        for _ in range(n):
            e = p.index(b'\0', at)
            name = p[at:e].decode()
            table, attnum, typ, typlen, typmod, fmt = struct.unpack('!ihihih', p[e + 1:e + 19])
            cols.append(f'{name}:{"t" if table else 0}.{attnum}:{typ}/{typlen}/{typmod}/{fmt}')
            at = e + 19
        return 'T ' + ' '.join(cols)
    if k == 'D':
        n = struct.unpack('!h', p[:2])[0]
        vals, at = [], 2
        for _ in range(n):
            ln = struct.unpack('!i', p[at:at + 4])[0]
            at += 4
            vals.append('NULL' if ln < 0 else repr(p[at:at + ln]))
            at += max(ln, 0)
        return 'D ' + ' '.join(vals)
    if k == 'v':
        return f'v {struct.unpack("!i", p[:4])[0]} ' + repr(p[4:])
    return k + (' ' + repr(p) if p else '')


# ── the frontend's messages ──────────────────────────────────────────────────────────────────────────────────────────
def Q(sql): return msg(b'Q', cstr(sql))
def P(name, sql, types=()): return msg(b'P', cstr(name) + cstr(sql) + struct.pack('!h', len(types)) +
                                       b''.join(struct.pack('!i', x) for x in types))
def B(portal, stmt, params=(), result_formats=()):
    body = cstr(portal) + cstr(stmt) + struct.pack('!h', 0) + struct.pack('!h', len(params))
    for v in params:
        body += struct.pack('!i', -1) if v is None else struct.pack('!i', len(v)) + v
    return msg(b'B', body + struct.pack('!h', len(result_formats)) + b''.join(struct.pack('!h', f) for f in result_formats))
def D(kind, name): return msg(b'D', kind + cstr(name))
def E(portal, rows=0): return msg(b'E', cstr(portal) + struct.pack('!i', rows))
def C(kind, name): return msg(b'C', kind + cstr(name))
S = msg(b'S')
H = msg(b'H')
def CD(data): return msg(b'd', data)
CDONE = msg(b'c')
def CF(why): return msg(b'f', cstr(why))

T = 'wirediff'
SCENARIOS = {
    'simple': ([Q("SELECT 1 AS a, 'x'::text AS b, NULL::int4 AS c, 1.50::numeric(5,2) AS n, true AS t")], 1),
    'simple_two': ([Q('SELECT 1 AS a; SELECT 2 AS b, 3 AS c')], 1),
    'simple_error': ([Q('SELECT 1/0')], 1),
    'simple_error_second': ([Q('SELECT 1; SELECT 1/0; SELECT 3')], 1),
    'empty': ([Q('')], 1),
    'empty_statements': ([Q(';;')], 1),
    'syntax_error_position': ([Q('SELECT 1 +* 2')], 1),
    'unknown_column_position': ([Q('SELECT nosuch FROM pg_class')], 1),
    'notice': ([Q(f'DROP TABLE IF EXISTS {T}_nosuch')], 1),
    'set_parameter_status': ([Q("SET application_name = 'wire-diff'"), Q("RESET application_name")], 2),
    'set_local_reset_all_status': ([Q('BEGIN'), Q("SET LOCAL application_name = 'wire-local'"), Q('COMMIT'),
                                    Q("SET TimeZone = 'Europe/Berlin'"), Q('RESET ALL'), Q('SELECT 1')], 6),
    'ddl_dml_tags': ([Q(f'CREATE TABLE {T}_t (id int4 PRIMARY KEY, v text)'),
                      Q(f"INSERT INTO {T}_t VALUES (1, 'a'), (2, 'b'), (3, NULL)"),
                      Q(f"UPDATE {T}_t SET v = 'z' WHERE id > 1 RETURNING id, v"),
                      Q(f'DELETE FROM {T}_t WHERE id = 3'),
                      Q(f'SELECT * FROM {T}_t ORDER BY id'),
                      Q(f'DROP TABLE {T}_t')], 6),
    'extended': ([P('s1', 'SELECT $1::int4 + 1 AS x', [23]), D(b'S', 's1'), B('', 's1', [b'41']), D(b'P', ''),
                  E(''), S], 1),
    'extended_inferred': ([P('', 'SELECT $1 = 1 AS eq, $2::text || $1 AS cat'), D(b'S', ''), S], 1),
    'extended_binary': ([P('', 'SELECT $1::int8 * 2 AS d'), B('', '', [b'21'], [1]), D(b'P', ''), E(''), S], 1),
    # record_send of anonymous records (field types in the binary form) and array_send of them, nested.
    'extended_binary_record': ([P('', "SELECT ROW(1, 'a'::text, NULL::int4, ARRAY[ROW(2, 'b'::text)]) AS r, "
                                      "ARRAY[ROW(3, 4.5::numeric), NULL] AS a, ROW(true, '2024-01-02'::date) AS d"),
                                B('', '', [], [1]), D(b'P', ''), E(''), S], 1),
    'extended_nodata': ([P('', 'SET search_path = public'), D(b'S', ''), B('', ''), D(b'P', ''), E(''), S], 1),
    'extended_empty': ([P('', ''), B('', ''), D(b'P', ''), E(''), S], 1),
    'portal_suspended': ([P('', 'SELECT g FROM generate_series(1, 5) g'), B('p', ''), E('p', 2), E('p', 2), E('p', 2),
                          S], 1),
    'pipeline_error_middle': ([P('', 'SELECT 1 AS a'), B('', ''), E(''),
                               P('', 'SELECT 1/0 AS b'), B('', ''), E(''),
                               P('', 'SELECT 3 AS c'), B('', ''), E(''), S, Q('SELECT 4 AS d')], 2),
    'pipeline_syncs': ([P('', 'SELECT 1 AS a'), B('', ''), E(''), S,
                        P('', 'SELECT 1/0 AS b'), B('', ''), E(''), S,
                        P('', 'SELECT 3 AS c'), B('', ''), E(''), S], 3),
    'pipeline_bind_error': ([P('s2', 'SELECT $1::int4 AS i', [23]), B('', 's2', [b'nope']), E(''), S,
                             B('', 's2', [b'7']), E(''), S], 2),
    'close': ([P('s3', 'SELECT 1'), C(b'S', 's3'), C(b'S', 'never'), C(b'P', 'never'), S,
               D(b'S', 's3'), S], 2),
    'flush': ([P('', 'SELECT 5 AS f'), B('', ''), E(''), H, S], 1),
    'transaction_failed': ([Q('BEGIN'), Q('SELECT 1/0'), Q('SELECT 1'), Q('ROLLBACK'), Q('SELECT 2 AS after')], 5),
    'transaction_extended': ([Q('BEGIN'), P('', 'SELECT 1/0'), B('', ''), E(''), S, P('', 'SELECT 1'), B('', ''), E(''),
                              S, Q('COMMIT')], 4),
    # ROLLBACK through Parse/Bind/Execute ends the failed block, and a COMMIT prepared before it says ROLLBACK.
    'transaction_failed_extended_rollback': ([Q('BEGIN'), P('', 'SELECT 1/0'), B('', ''), E(''), S,
                                              P('', 'ROLLBACK'), B('', ''), E(''), S, Q('SELECT 2 AS after')], 4),
    'transaction_failed_prepared_commit': ([P('cm', 'COMMIT'), S, Q('BEGIN'), Q('SELECT 1/0'), B('', 'cm'), E(''), S,
                                            Q('SELECT 3 AS after')], 5),
    'copy_in': ([Q(f'CREATE TABLE {T}_c (id int4, v text)'), Q(f'COPY {T}_c FROM STDIN'),
                 CD(b'1\tone\n2\t'), CD(b'\\N\n3\tthree\n'), CDONE,
                 Q(f'COPY {T}_c TO STDOUT'), Q(f"COPY (SELECT id FROM {T}_c ORDER BY id) TO STDOUT WITH (FORMAT csv, HEADER)"),
                 Q(f'DROP TABLE {T}_c')], 5),
    'copy_fail': ([Q(f'CREATE TABLE {T}_f (id int4)'), Q(f'COPY {T}_f FROM STDIN'), CD(b'1\n'), CF('client gave up'),
                   Q(f'SELECT count(*) FROM {T}_f'), Q(f'DROP TABLE {T}_f')], 4),
    'copy_bad_row': ([Q(f'CREATE TABLE {T}_b (id int4)'), Q(f'COPY {T}_b FROM STDIN'), CD(b'1\nx\n'), CDONE,
                      Q(f'DROP TABLE {T}_b')], 3),
}


def run(conn_args, name):
    c = Conn(*conn_args)
    try:
        sends, syncs = SCENARIOS[name]
        return c.exchange(b''.join(sends), syncs)
    finally:
        c.close()


def cancel(conn_args):
    c = Conn(*conn_args)
    try:
        c.s.sendall(Q('SELECT pg_sleep(5)'))
        time.sleep(0.5)
        k = socket.create_connection((HOST, conn_args[0]), timeout=10)
        k.sendall(struct.pack('!ii', 16, 80877102) + c.key)
        k.close()
        out = []
        while True:
            t, p = c.read()
            out.append(norm(t, p))
            if t == b'Z':
                return out
    finally:
        c.close()


def startup(conn_args, proto):
    c = Conn(*conn_args, proto=proto)
    c.close()
    # Postgres sends its settings in its order; the set is what a client reads.
    return sorted(c.startup)


def main():
    pg = (int(sys.argv[2]), sys.argv[3], sys.argv[4])
    ours = (int(sys.argv[5]), sys.argv[6], sys.argv[7])
    names = sys.argv[8:] or list(SCENARIOS) + ['cancel', 'startup_3.0', 'startup_3.2']
    bad = 0
    for name in names:
        try:
            if name == 'cancel':
                a, b = cancel(pg), cancel(ours)
            elif name.startswith('startup_'):
                proto = tuple(int(x) for x in name.split('_')[1].split('.'))
                a, b = startup(pg, proto), startup(ours, proto)
            else:
                a, b = run(pg, name), run(ours, name)
        except Exception as e:      # a scenario that breaks is a difference, not the end of the run
            print(f'FAIL {name}: {e}')
            bad += 1
            continue
        if a == b:
            print(f'PASS {name} ({len(a)} messages)')
            continue
        bad += 1
        print(f'FAIL {name}')
        for i in range(max(len(a), len(b))):
            x = a[i] if i < len(a) else '-'
            y = b[i] if i < len(b) else '-'
            print(('   ' if x == y else ' ! ') + f'postgres: {x}')
            if x != y:
                print(f'    ours:     {y}')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
