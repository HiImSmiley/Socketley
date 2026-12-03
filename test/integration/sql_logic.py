#!/usr/bin/env python3
# sqllogictest files run against two Postgres-speaking servers at once, Postgres 18 as the oracle and the sql runtime:
# every record goes to both, and the runtime must answer as Postgres does (not as SQLite's expectations say).
# usage: sql_logic.py --oracle DSN --ours DSN [--jobs N] [--detail FILE] files...
# prints one line per file: <file> <records> <agree> <differ> <skipped>, then the commonest differences.
import argparse, collections, multiprocessing, os, re, sys, threading
import psycopg

ENGINE = "postgresql"


def records(path):
    # (kind, condition-ok, sql, extra) per record; extra is "ok"/"error" for a statement, (types, sort) for a query.
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().split("\n")
    i, n = 0, len(lines)
    while i < n:
        line = lines[i].strip()
        if not line or line.startswith("#"):
            i += 1
            continue
        skip = False
        while line.startswith(("skipif", "onlyif")):
            w = line.split()
            if (w[0] == "skipif" and w[1] == ENGINE) or (w[0] == "onlyif" and w[1] != ENGINE):
                skip = True
            i += 1
            line = lines[i].strip()
        w = line.split()
        if w[0] == "halt":
            if not skip:
                return
            i += 1
            continue
        if w[0] == "hash-threshold":
            i += 1
            continue
        if w[0] not in ("statement", "query"):
            i += 1
            continue
        i += 1
        body = []
        while i < n and lines[i].strip() and lines[i].strip() != "----":
            body.append(lines[i])
            i += 1
        if i < n and lines[i].strip() == "----":
            i += 1
            while i < n and lines[i].strip():
                i += 1
        sql = "\n".join(body)
        if w[0] == "statement":
            yield ("statement", not skip, sql, w[1] if len(w) > 1 else "ok")
        else:
            yield ("query", not skip, sql, (w[1] if len(w) > 1 else "", w[2] if len(w) > 2 else "nosort"))


def fmt(v, t):
    if v is None:
        return "NULL"
    if t == "I":
        if isinstance(v, bool):
            return str(int(v))
        try:
            return str(int(v))
        except (TypeError, ValueError):
            return str(v)
    if t == "R":
        try:
            return "%.3f" % float(v)
        except (TypeError, ValueError):
            return str(v)
    s = str(v)
    return s if s else "(empty)"


class side:
    def __init__(self, dsn):
        self.c = psycopg.connect(dsn, autocommit=True)

    def run(self, sql, types=None, sort="nosort"):
        # (error text or None, the rows formatted)
        timer = threading.Timer(30, self.cancel)
        timer.start()
        try:
            cur = self.c.execute(sql)
            if types is None:
                return None, None
            rows = cur.fetchall() if cur.description else []
            ncols = len(cur.description) if cur.description else 0
            if types and ncols != len(types):
                return None, ["<%d columns>" % ncols]
            t = types or "T" * ncols
            out = [[fmt(v, t[k] if k < len(t) else "T") for k, v in enumerate(r)] for r in rows]
            if sort == "rowsort":
                out.sort()
                return None, [" ".join(r) for r in out]
            vals = [x for r in out for x in r]
            if sort == "valuesort":
                vals.sort()
            return None, vals
        except psycopg.Error as e:
            msg = (e.diag.message_primary or str(e)) if hasattr(e, "diag") else str(e)
            msg = " ".join(msg.split())
            if self.c.closed or self.c.broken:
                raise
            return "ERROR: " + msg, None
        finally:
            timer.cancel()

    def cancel(self):
        try:
            self.c.cancel()
        except Exception:
            pass


def norm(msg):
    return re.sub(r'"[^"]*"|\b\d+\b', "_", " ".join((msg or "").split()))[:120]


def run_file(job):
    path, oracle, ours, idx = job
    db = "slt_%d_%d" % (os.getpid(), idx)
    res = {"file": path, "records": 0, "agree": 0, "differ": 0, "skipped": 0, "details": [], "kinds": collections.Counter()}
    admins = []
    try:
        for dsn in (oracle, ours):
            a = psycopg.connect(dsn, autocommit=True)
            a.execute("DROP DATABASE IF EXISTS " + db)
            a.execute("CREATE DATABASE " + db)
            admins.append(a)
        o = side(psycopg.conninfo.make_conninfo(oracle, dbname=db))
        u = side(psycopg.conninfo.make_conninfo(ours, dbname=db))
        for kind, ok, sql, extra in records(path):
            res["records"] += 1
            if not ok:
                res["skipped"] += 1
                continue
            if kind == "statement":
                eo, _ = o.run(sql)
                eu, _ = u.run(sql)
                same = (eo is None) == (eu is None)
                ro = ru = None
            else:
                types, sort = extra
                eo, ro = o.run(sql, types, sort)
                eu, ru = u.run(sql, types, sort)
                same = (eo is not None and eu is not None) or (eo is None and eu is None and ro == ru)
            if same:
                res["agree"] += 1
                continue
            res["differ"] += 1
            if eu and not eo:
                key = "ours error: " + norm(eu)
            elif eo and not eu:
                key = "ours accepts what Postgres refuses: " + norm(eo)
            else:
                key = "other result"
            res["kinds"][key] += 1
            if len(res["details"]) < 25:
                res["details"].append((sql, eo or (ro[:8] if ro else ro), eu or (ru[:8] if ru else ru)))
    except psycopg.Error as e:
        res["details"].append(("<file aborted>", "", " ".join(str(e).split())[:300]))
        res["kinds"]["file aborted: " + norm(str(e))] += 1
        res["aborted"] = True
    finally:
        for dsn, a in zip((oracle, ours), admins):
            try:
                a.execute("DROP DATABASE IF EXISTS " + db + " WITH (FORCE)")
            except psycopg.Error:
                try:
                    a.execute("DROP DATABASE IF EXISTS " + db)
                except psycopg.Error:
                    pass
            a.close()
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oracle", required=True)
    ap.add_argument("--ours", required=True)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--detail")
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    jobs = [(f, a.oracle, a.ours, i) for i, f in enumerate(a.files)]
    total = collections.Counter()
    kinds = collections.Counter()
    det = open(a.detail, "w") if a.detail else None
    with multiprocessing.Pool(a.jobs) as pool:
        for r in pool.imap_unordered(run_file, jobs):
            print("%s %d %d %d %d%s" % (r["file"], r["records"], r["agree"], r["differ"], r["skipped"],
                                        " ABORTED" if r.get("aborted") else ""), flush=True)
            for k in ("records", "agree", "differ", "skipped"):
                total[k] += r[k]
            total["files_green"] += r["differ"] == 0 and not r.get("aborted")
            total["files"] += 1
            kinds.update(r["kinds"])
            if det:
                for sql, eo, eu in r["details"]:
                    det.write("== %s\n%s\n-- postgres: %s\n-- ours:     %s\n" % (r["file"], sql, eo, eu))
                det.flush()
    print("TOTAL files %d green %d records %d agree %d differ %d skipped %d" % (
        total["files"], total["files_green"], total["records"], total["agree"], total["differ"], total["skipped"]))
    for k, c in kinds.most_common(40):
        print("%8d  %s" % (c, k))


if __name__ == "__main__":
    main()
