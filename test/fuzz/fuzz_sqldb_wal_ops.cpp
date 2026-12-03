// Fuzz target: a database's recovery from its write-ahead log (socketley/runtime/sql/db_storage.h, db_wal.h).
//
// A template database is made once: a tree and six bundles committed after the first checkpoint, the process gone
// without another, so the six live only in the log.  Each input then damages that log in one of three ways, chosen by
// its first byte: its bytes follow the valid records (a torn or stale tail), they overwrite the records from an offset
// the next two bytes choose, or the log is cut at that offset (a write that never finished).  The database is opened.
//
// Properties checked, beyond "did it crash" (ASan in the pair):
//   * the open succeeds, or fails saying why;
//   * an open database reads as the template did after some whole number of its bundles -- never a part of one, never
//     a state no commit made -- and after at least every bundle that lies wholly before the damage;
//   * a commit after the open is answered, and a second open reads it back: recovery left a log that can go on.
//
// WHAT THIS TARGET DOES NOT COVER: damage to `control` or the page file (test_sqldb_storage), several segments
// (rotation at a checkpoint), the ring.

#include "fuzz_common.h"
#include "runtime/sql/db_keys.h"
#include "runtime/sql/db_storage.h"
#include "runtime/sql/db_wal.h"

#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace db = socketley::sql::db;
namespace fs = std::filesystem;

namespace
{

using state = std::map<std::string, std::string>;

std::string key(int64_t i)
{
    std::string k;
    db::keys::put_int(k, i);
    return k;
}

std::string read_all(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

void write_all(const std::string& path, std::string_view bytes)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

std::unique_ptr<db::disk_store> open_store(const std::string& dir, std::string& why)
{
    auto s = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = dir;
    o.cache_bytes = 1u << 20;
    o.checkpoint_bytes = 64u << 20;
    o.sync_each_commit = true;
    if (!s->open(o, nullptr, why))
        return nullptr;
    return s;
}

bool commit(db::disk_store& s, db::commit c)
{
    bool ok = false;
    std::vector<db::commit> v;
    v.push_back(std::move(c));
    s.commit(std::move(v), [&](bool r, std::vector<uint64_t>) { ok = r; });
    return ok;
}

bool scan(db::disk_store& s, db::tree_id t, state& out)
{
    db::snapshot at = s.latest();
    auto c = s.scan(at, t, {}, false);
    std::string_view k;
    db::row_view r;
    for (int guard = 0; guard < 1000000; ++guard)
    {
        const db::step st = c->next(k, r);
        if (st == db::step::end)
            return true;
        if (st == db::step::wait)
        {
            c->when_ready([] {});
            continue;
        }
        if (st != db::step::row)
            return false;
        out[std::string(k)] = std::string(r.bytes);
    }
    return false;
}

struct tmpl
{
    std::string root, dir, control, data, seg_name, seg;   // seg: header and the valid records, no zeros after
    std::map<std::string, std::string> others;            // the log's other files (spares), as they were
    std::vector<size_t> ends;                             // each record's end in seg
    std::vector<state> after;                             // after[i]: the tree after i bundles
    db::tree_id t{0};
    bool ok{false};
};

tmpl make_template()
{
    tmpl m;
    m.root = "/dev/shm/fuzz_sqldb_wal_" + std::to_string(::getpid());
    if (!fs::is_directory("/dev/shm"))
        m.root = "/tmp/fuzz_sqldb_wal_" + std::to_string(::getpid());
    fs::remove_all(m.root);
    fs::create_directories(m.root);
    // The template and the copies go with the process: /dev/shm is memory.
    static std::string gone_at_exit;
    gone_at_exit = m.root;
    std::atexit([] {
        std::error_code ec;
        fs::remove_all(gone_at_exit, ec);
    });
    const std::string t = m.root + "/template";
    std::string why;
    {
        auto s = open_store(t, why);
        if (!s)
            return m;
        m.t = s->new_tree();
        db::commit c;
        c.created = {m.t};
        state now;
        m.after.push_back(now);
        for (int b = 0; b < 6; ++b)
        {
            if (b > 0)
                c = db::commit{};
            for (int j = 0; j < 3 + b; ++j)
            {
                const int64_t k = (b * 7 + j * 3) % 17;
                if (b > 1 && j == 0)
                {
                    c.changes.push_back({m.t, key(k), std::nullopt});
                    now.erase(key(k));
                    continue;
                }
                // One row past a page, so its overflow chain is in the log too.
                const std::string v = b == 3 && j == 1 ? std::string(9000, 'o') : std::string(1 + b * 5 + j, char('a' + b));
                c.changes.push_back({m.t, key(k), v});
                now[key(k)] = v;
            }
            if (!commit(*s, std::move(c)))
                return m;
            m.after.push_back(now);
        }
        // The process dies: no checkpoint after the bundles, which the log alone holds.
    }
    m.control = read_all(t + "/control");
    m.data = read_all(t + "/data");
    // The newest segment holds the bundles; spares and older segments go along unchanged.
    for (const auto& e : fs::directory_iterator(t + "/wal"))
    {
        const std::string n = e.path().filename();
        if (n.ends_with(".seg") && !n.starts_with("spare.") && n > m.seg_name)
            m.seg_name = n;
    }
    for (const auto& e : fs::directory_iterator(t + "/wal"))
        if (const std::string n = e.path().filename(); n != m.seg_name)
            m.others[n] = read_all(e.path());
    const std::string seg = read_all(t + "/wal/" + m.seg_name);
    uint64_t end = 0;
    std::vector<uint64_t> lsns;
    if (!db::wal::replay(t + "/wal", 0, [&](uint64_t lsn, std::string_view) { lsns.push_back(lsn); }, end, why))
        return m;
    const uint64_t start = std::stoull(m.seg_name, nullptr, 16);
    for (const uint64_t l : lsns)
        if (l > start)
            m.ends.push_back(16 + (l - start));
    if (m.ends.size() < 6 || m.ends.back() > seg.size())
        return m;
    m.seg = seg.substr(0, m.ends.back());
    m.dir = m.root + "/db";
    m.ok = true;
    return m;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const tmpl m = make_template();
    FUZZ_CHECK(m.ok, "the template database could not be made");
    if (size < 3)
        return 0;
    fuzz::set_current(data, size);
    const std::string_view rest(reinterpret_cast<const char*>(data) + 3, size - 3);
    const size_t span = m.seg.size() - 16;
    const size_t off = 16 + ((size_t(data[1]) << 8 | data[2]) % (span + 1));
    std::string seg = m.seg;
    size_t intact = m.seg.size();   // the bytes before the first one damaged
    switch (data[0] % 3)
    {
    case 0:
        seg.append(rest);
        break;
    case 1:
        if (seg.size() < off + rest.size())
            seg.resize(off + rest.size());
        std::memcpy(seg.data() + off, rest.data(), rest.size());
        intact = off;
        break;
    default:
        seg.resize(off);
        intact = off;
        break;
    }
    // Bytes the input wrote as they were are no damage: the records up to the first byte that changed are whole.
    while (intact < m.seg.size() && intact < seg.size() && seg[intact] == m.seg[intact])
        ++intact;
    size_t whole = 0;
    while (whole < m.ends.size() && m.ends[whole] <= intact)
        ++whole;

    fs::remove_all(m.dir);
    fs::create_directories(m.dir + "/wal");
    write_all(m.dir + "/control", m.control);
    write_all(m.dir + "/data", m.data);
    for (const auto& [n, bytes] : m.others)
        write_all(m.dir + "/wal/" + n, bytes);
    write_all(m.dir + "/wal/" + m.seg_name, seg);

    std::string why;
    state got;
    {
        auto s = open_store(m.dir, why);
        if (!s)
        {
            FUZZ_CHECK(!why.empty(), "a refused recovery says why");
            return 0;
        }
        FUZZ_CHECK(scan(*s, m.t, got), "a recovered tree does not read");
        size_t n = 0;
        while (n < m.after.size() && m.after[n] != got)
            ++n;
        FUZZ_CHECK(n < m.after.size(), "a recovered state no whole number of bundles made");
        FUZZ_CHECK(n >= whole, "a bundle before the damage was lost");
        // Without the first bundle the tree was never made, and a commit to it is rightly refused.
        if (n == 0)
            return 0;
        db::commit c;
        c.changes.push_back({m.t, key(1000), std::string("after")});
        FUZZ_CHECK(commit(*s, std::move(c)), "a commit after recovery was refused");
        got[key(1000)] = "after";
    }
    auto s = open_store(m.dir, why);
    FUZZ_CHECK(s != nullptr, "the database does not open again after a commit on the recovered log");
    state again;
    FUZZ_CHECK(scan(*s, m.t, again), "the tree does not read after the second open");
    FUZZ_CHECK(again == got, "the commit after recovery, or what recovery found, is gone at the next open");
    return 0;
}
