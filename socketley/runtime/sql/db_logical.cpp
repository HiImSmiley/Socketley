#include "db_logical.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <fstream>
#include <sstream>

#include <fcntl.h>
#include <unistd.h>

#include "db_engine.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/sql/pg_logical.h"
#include "../../shared/sql/pg_repl.h"
#include "../../shared/util/byte_codec.h"

namespace socketley::sql::db
{

namespace
{

int64_t now_us()
{
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// A slot's name as Postgres allows it: lower-case letters, digits and underscores, at most 63 bytes.
bool slot_name_ok(std::string_view n)
{
    return !n.empty() && n.size() <= 63 &&
           std::all_of(n.begin(), n.end(), [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; });
}

}   // namespace

// ── slots ───────────────────────────────────────────────────────────────────

logical_log::~logical_log()
{
    if (m_shapes_fd >= 0)
        ::close(m_shapes_fd);
}

uint64_t logical_log::floor_of(const std::string& dir)
{
    std::ifstream f(dir + "/slots");
    std::string word;
    uint64_t lsn = 0;
    while (f >> word)
        if (word == "#floor" && (f >> lsn))
            return lsn;
    return 0;
}

void logical_log::open(std::string dir, std::vector<disk_store::fed_commit> feeds, bool whole)
{
    m_dir = std::move(dir);
    std::ifstream f(m_dir + "/slots");
    std::string line;
    // One line a slot: name plugin confirmed restart two_phase failover; and "#floor <lsn>".
    while (std::getline(f, line))
    {
        std::istringstream in(line);
        if (line.starts_with("#floor "))
        {
            std::string w;
            in >> w >> m_floor;
            continue;
        }
        replication_slot s;
        int tp = 0, fo = 0;
        if (!(in >> s.name >> s.plugin >> s.confirmed >> s.restart >> tp >> fo) || !slot_name_ok(s.name))
            continue;
        s.two_phase = tp != 0;
        s.failover = fo != 0;
        m_slots[s.name] = s;
    }
    if (m_slots.empty())
    {
        ::unlink((m_dir + "/slot_shapes").c_str());
        m_floor = 0;
        return;
    }
    capture(true);
    load_shapes();
    uint64_t keep = UINT64_MAX;
    for (const auto& [n, s] : m_slots)
        keep = std::min(keep, s.confirmed);
    m_head = std::max(keep, m_e.store().latest().at().commit_ts);
    m_from = keep;
    // A log cut short of the floor: what it lost cannot be told apart from what it kept, so no slot behind is served.
    if (!whole)
        m_from = m_head;
    else
        for (const disk_store::fed_commit& c : feeds)
        {
            if (c.ts <= keep)
                continue;
            if (!replay(c.ts, c.txid, static_cast<int64_t>(c.wall_us), c.feed))
            {
                m_ring.clear();
                m_bytes = 0;
                m_from = c.ts;
            }
            m_head = std::max(m_head, c.ts);
        }
    trim();
}

replication_slot* logical_log::slot(std::string_view name)
{
    const auto it = m_slots.find(std::string(name));
    return it == m_slots.end() ? nullptr : &it->second;
}

void logical_log::capture(bool on)
{
    // The change feed of /_changes keeps capture on for itself.
    m_e.txns().set_capture(on || m_e.changes().on());
}

void logical_log::save()
{
    if (m_dir.empty())
        return;
    std::string out = m_floor ? "#floor " + std::to_string(m_floor) + "\n" : std::string();
    for (const auto& [n, s] : m_slots)
        if (!s.temporary)
            out += n + " " + s.plugin + " " + std::to_string(s.confirmed) + " " + std::to_string(s.restart) + " " +
                   (s.two_phase ? "1" : "0") + " " + (s.failover ? "1" : "0") + "\n";
    std::string why;
    if (!replace_file(m_dir + "/slots", out, durability::data_and_dir, &why))
        m_dirty = true;   // the next tick writes it again
    else
        m_dirty = false;
}

void logical_log::create(replication_slot s, std::function<void(db_error, uint64_t)> done)
{
    if (!slot_name_ok(s.name))
        return done(db_error{"42602", "replication slot name \"" + s.name +
                                          "\" contains invalid character"}, 0);
    if (m_slots.count(s.name) || std::any_of(m_pending.begin(), m_pending.end(), [&](const pending& p) {
            return p.s.name == s.name;
        }))
        return done(db_error{"42710", "replication slot \"" + s.name + "\" already exists"}, 0);
    if (s.plugin != "pgoutput")
        return done(db_error{"58P01", "could not access file \"" + s.plugin + "\": No such file or directory"}, 0);
    capture(true);
    // A transaction begun before its changes were kept commits without them: the slot is consistent once none is open.
    pending p{std::move(s), m_e.txns().next_id(), std::move(done)};
    m_pending.push_back(std::move(p));
    tick();
}

db_error logical_log::drop(std::string_view name)
{
    const auto it = m_slots.find(std::string(name));
    if (it == m_slots.end())
        return db_error{"42704", "replication slot \"" + std::string(name) + "\" does not exist"};
    if (it->second.active_pid)
        return db_error{"55006", "replication slot \"" + std::string(name) + "\" is active for PID " +
                                     std::to_string(it->second.active_pid)};
    const bool durable = !it->second.temporary;
    m_slots.erase(it);
    if (durable)
        save();
    if (m_slots.empty() && m_pending.empty())
    {
        capture(false);
        m_ring.clear();
        m_bytes = 0;
        // Nothing names a shape or needs the log any more.
        m_floor = 0;
        m_ckpts.clear();
        save();
        m_e.store().keep_for_slots(UINT64_MAX);
        if (m_shapes_fd >= 0)
        {
            ::close(m_shapes_fd);
            m_shapes_fd = -1;
        }
        ::unlink((m_dir + "/slot_shapes").c_str());
        m_saved.clear();
        m_saved_of.clear();
        m_shapes.clear();
    }
    trim();
    return {};
}

void logical_log::session_ended(uint32_t pid)
{
    std::vector<std::string> gone;
    for (auto& [n, s] : m_slots)
    {
        if (s.active_pid == pid)
            s.active_pid = 0;
        if (s.temporary && s.owner_pid == pid)
            gone.push_back(n);
    }
    for (const std::string& n : gone)
        drop(n);
}

void logical_log::confirm(std::string_view name, uint64_t lsn)
{
    replication_slot* s = slot(name);
    // A subscriber may report a position before the slot's (its own origin's): the slot never goes back.
    if (!s || lsn <= s->confirmed)
        return;
    s->confirmed = std::min(lsn, m_head);
    s->restart = s->confirmed;
    m_dirty = !s->temporary || m_dirty;
}

// ── the changes ─────────────────────────────────────────────────────────────

logical_log::shape* logical_log::shape_of(const relation_desc& r, const std::shared_ptr<const catalog_view>& view)
{
    shape& s = m_shapes[r.id];
    if (s.seen == &r && s.held == view)
        return &s;
    auto rel = std::make_shared<logical_rel>();
    rel->id = r.id;
    const schema_desc* sc = view->schema(r.schema);
    rel->schema = sc ? sc->name : std::string();
    rel->table = r.name;
    rel->replica_identity = r.replica_identity;
    std::vector<bool> key(r.columns.size() + 1, false);
    if (const index_desc* pk = r.hidden_key ? nullptr : r.primary())
        for (const int16_t a : pk->columns)
            if (a > 0 && static_cast<size_t>(a) <= r.columns.size())
                key[static_cast<size_t>(a - 1)] = true;
    s.types.clear();
    s.all.clear();
    s.column_of.clear();
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        const column_desc& c = r.columns[i];
        s.types.push_back(c.type);
        s.all.push_back(static_cast<uint16_t>(i));
        if (c.dropped)
        {
            s.column_of.push_back(-1);
            continue;
        }
        s.column_of.push_back(static_cast<int>(rel->columns.size()));
        // A replica identity of the primary key (default, or USING INDEX of it) marks its columns; FULL marks them too.
        rel->columns.push_back({c.name, c.type.oid, c.type.typmod, key[i] && r.replica_identity != 'n'});
    }
    const bool same = s.rel && s.rel->schema == rel->schema && s.rel->table == rel->table &&
                      s.rel->replica_identity == rel->replica_identity && s.rel->columns.size() == rel->columns.size() &&
                      std::equal(rel->columns.begin(), rel->columns.end(), s.rel->columns.begin(), [](const auto& a, const auto& b) {
                          return a.name == b.name && a.type_oid == b.type_oid && a.typmod == b.typmod && a.key == b.key;
                      });
    if (!same)
    {
        const auto saved = m_saved_of.find(r.id);
        const auto equal = [](const logical_rel& a, const logical_rel& b) {
            return a.schema == b.schema && a.table == b.table && a.replica_identity == b.replica_identity &&
                   a.columns.size() == b.columns.size() &&
                   std::equal(a.columns.begin(), a.columns.end(), b.columns.begin(), [](const auto& x, const auto& y) {
                       return x.name == y.name && x.type_oid == y.type_oid && x.typmod == y.typmod && x.key == y.key;
                   });
        };
        if (saved != m_saved_of.end() && equal(*saved->second, *rel))
            s.rel = saved->second;
        else
        {
            rel->version = ++m_versions;
            save_shape(*rel);
            s.rel = std::move(rel);
        }
    }
    s.missing = missing_values_of(r);
    s.seen = &r;
    s.held = view;
    return &s;
}

bool logical_log::values_of(const shape& s, std::string_view row, std::vector<std::pair<uint32_t, uint32_t>>& side,
                            std::string& blob)
{
    m_arena.clear();
    std::vector<datum> vals(s.types.size());
    const auto nb = std::make_unique<bool[]>(s.types.size() + 1);
    std::span<bool> nulls(nb.get(), s.types.size());
    if (!decode_row(s.types, row, s.all, m_arena, vals, nulls, s.missing.get()))
        return false;
    side.assign(s.rel->columns.size(), {0, logical_change::null_len});
    for (size_t i = 0; i < s.types.size(); ++i)
    {
        const int at = s.column_of[i];
        if (at < 0 || nulls[i])
            continue;
        const size_t from = blob.size();
        to_text(s.types[i], vals[i], blob, &m_utc);
        side[static_cast<size_t>(at)] = {static_cast<uint32_t>(from), static_cast<uint32_t>(blob.size() - from)};
    }
    return true;
}

void logical_log::encode(bool whole, const std::vector<txn::captured>& cs,
                         const std::shared_ptr<const catalog_view>& view, encoded& out)
{
    out = {};
    // A transaction that kept no changes whole (past txn::capture_bound) is a place no stream can cross; its feed of
    // one zero byte says so to a restart.
    if (!whole || !view)
    {
        out.whole = false;
        out.feed.assign(1, '\0');
        return;
    }
    out.feed.assign(1, '\1');
    std::string body;
    uint64_t n = 0;
    const auto side = [&](const logical_change& f, const std::vector<std::pair<uint32_t, uint32_t>>& v) {
        socketley::bytes::append_uvarint(body, v.empty() ? 0 : v.size() + 1);
        for (const auto& [at, len] : v)
        {
            socketley::bytes::append_uvarint(body, len == logical_change::null_len ? 0 : uint64_t{len} + 1);
            if (len != logical_change::null_len)
                body.append(f.blob, at, len);
        }
    };
    for (const txn::captured& c : cs)
    {
        const relation_desc* r = view->by_tree(c.tree);
        // Temporary tables are a session's own, as Postgres' logical decoding leaves them out.
        if (!r || r->k != relation_desc::kind::table || r->temporary)
            continue;
        shape* s = shape_of(*r, view);
        logical_change f;
        f.op = c.op;
        f.rel = s->rel;
        if (!c.before.empty() && !values_of(*s, c.before, f.before, f.blob))
            continue;
        if (!c.after.empty() && !values_of(*s, c.after, f.after, f.blob))
            continue;
        for (const auto& [pub, bits] : c.passes)
            f.passes.emplace_back(pub, bits);
        socketley::bytes::append_uvarint(body, f.rel->version);
        body += f.op;
        side(f, f.before);
        side(f, f.after);
        socketley::bytes::append_uvarint(body, f.passes.size());
        for (const auto& [pub, bits] : f.passes)
        {
            socketley::bytes::append_uvarint(body, pub);
            body += static_cast<char>(bits);
        }
        ++n;
        out.changes.push_back(std::move(f));
    }
    socketley::bytes::append_uvarint(out.feed, n);
    out.feed += body;
}

void logical_log::committed(uint64_t ts, uint64_t xid, encoded* e)
{
    if (!ts || ts <= m_head)
        return;
    m_head = ts;
    if (m_slots.empty())
    {
        m_from = ts;
        if (!m_pending.empty())
            tick();
        return;
    }
    if (!e || !e->whole)
    {
        m_ring.clear();
        m_bytes = 0;
        m_from = ts;
        tell();
        return;
    }
    const int64_t at_us = now_us();
    for (logical_change& f : e->changes)
    {
        f.ts = ts;
        f.xid = xid;
        f.ts_us = at_us;
        m_bytes += f.bytes();
        m_ring.push_back(std::move(f));
    }
    if (!e->changes.empty())
        m_ring.back().last = true;
    if (!m_pending.empty())
        tick();
    tell();
}

bool logical_log::replay(uint64_t ts, uint64_t xid, int64_t at_us, std::string_view feed)
{
    if (feed.empty() || feed[0] != '\1')
        return false;
    size_t at = 1;
    const auto num = [&](uint64_t& v) { return socketley::bytes::load_uvarint(feed.data(), feed.size(), at, v); };
    uint64_t n = 0;
    if (!num(n))
        return false;
    const size_t first = m_ring.size();
    const auto side = [&](logical_change& f, std::vector<std::pair<uint32_t, uint32_t>>& v) {
        uint64_t count = 0;
        if (!num(count) || count > feed.size())
            return false;
        v.clear();
        for (uint64_t i = 0; i + 1 < count; ++i)
        {
            uint64_t len = 0;
            if (!num(len) || (len && len - 1 > feed.size() - at))
                return false;
            if (!len)
            {
                v.emplace_back(0, logical_change::null_len);
                continue;
            }
            v.emplace_back(static_cast<uint32_t>(f.blob.size()), static_cast<uint32_t>(len - 1));
            f.blob.append(feed.substr(at, len - 1));
            at += len - 1;
        }
        return true;
    };
    for (uint64_t i = 0; i < n; ++i)
    {
        uint64_t version = 0;
        if (!num(version) || at >= feed.size())
            return false;
        const auto rel = m_saved.find(version);
        if (rel == m_saved.end())
            return false;
        logical_change f;
        f.ts = ts;
        f.xid = xid;
        f.ts_us = at_us;
        f.op = feed[at++];
        f.rel = rel->second;
        if (!side(f, f.before) || !side(f, f.after) || f.before.size() > f.rel->columns.size() ||
            f.after.size() > f.rel->columns.size())
            return false;
        uint64_t np = 0;
        if (!num(np) || np > feed.size())
            return false;
        for (uint64_t k = 0; k < np; ++k)
        {
            uint64_t pub = 0;
            if (!num(pub) || at >= feed.size())
                return false;
            f.passes.emplace_back(static_cast<uint32_t>(pub), static_cast<uint8_t>(feed[at++]));
        }
        m_bytes += f.bytes();
        m_ring.push_back(std::move(f));
    }
    if (m_ring.size() > first)
        m_ring.back().last = true;
    return at == feed.size();
}

// ── the shapes a feed names ─────────────────────────────────────────────────

void logical_log::load_shapes()
{
    std::ifstream f(m_dir + "/slot_shapes", std::ios::binary);
    const std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    size_t at = 0;
    // Each record: its length, then number, oid, replica identity, schema, table, and per column name, type, typmod
    // (+1) and key; a torn last one ends the file.
    while (at < data.size())
    {
        uint64_t len = 0;
        if (!socketley::bytes::load_uvarint(data.data(), data.size(), at, len) || len > data.size() - at)
            break;
        const std::string_view rec(data.data() + at, len);
        at += len;
        size_t p = 0;
        const auto num = [&](uint64_t& v) { return socketley::bytes::load_uvarint(rec.data(), rec.size(), p, v); };
        const auto str = [&](std::string& out) {
            uint64_t n = 0;
            if (!num(n) || n > rec.size() - p)
                return false;
            out.assign(rec.substr(p, n));
            p += n;
            return true;
        };
        auto r = std::make_shared<logical_rel>();
        uint64_t id = 0, ri = 0, cols = 0;
        if (!num(r->version) || !num(id) || !num(ri) || !str(r->schema) || !str(r->table) || !num(cols) || cols > rec.size())
            break;
        r->id = static_cast<oid>(id);
        r->replica_identity = static_cast<char>(ri);
        bool ok = true;
        for (uint64_t i = 0; i < cols && ok; ++i)
        {
            logical_rel::column c;
            uint64_t type = 0, typmod = 0, key = 0;
            ok = str(c.name) && num(type) && num(typmod) && num(key);
            c.type_oid = static_cast<uint32_t>(type);
            c.typmod = static_cast<int32_t>(static_cast<int64_t>(typmod) - 1);
            c.key = key != 0;
            r->columns.push_back(std::move(c));
        }
        if (!ok)
            break;
        m_versions = std::max(m_versions, r->version);
        m_saved_of[r->id] = r;
        m_saved[r->version] = std::move(r);
    }
}

void logical_log::save_shape(const logical_rel& r)
{
    if (m_dir.empty())
        return;
    std::string rec;
    const auto str = [&](std::string_view v) {
        socketley::bytes::append_uvarint(rec, v.size());
        rec += v;
    };
    socketley::bytes::append_uvarint(rec, r.version);
    socketley::bytes::append_uvarint(rec, r.id);
    socketley::bytes::append_uvarint(rec, static_cast<uint8_t>(r.replica_identity));
    str(r.schema);
    str(r.table);
    socketley::bytes::append_uvarint(rec, r.columns.size());
    for (const auto& c : r.columns)
    {
        str(c.name);
        socketley::bytes::append_uvarint(rec, c.type_oid);
        socketley::bytes::append_uvarint(rec, static_cast<uint64_t>(static_cast<int64_t>(c.typmod) + 1));
        socketley::bytes::append_uvarint(rec, c.key ? 1 : 0);
    }
    std::string out;
    socketley::bytes::append_uvarint(out, rec.size());
    out += rec;
    if (m_shapes_fd < 0)
        m_shapes_fd = ::open((m_dir + "/slot_shapes").c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    // Synced here, once per new shape (a DDL, a table's first change since the start): a feed naming it comes after.
    if (m_shapes_fd < 0 || ::write(m_shapes_fd, out.data(), out.size()) != static_cast<ssize_t>(out.size()) ||
        ::fdatasync(m_shapes_fd) != 0)
    {
        m_shapes_broken = true;
        return;
    }
    auto keep = std::make_shared<logical_rel>(r);
    m_saved_of[r.id] = keep;
    m_saved[r.version] = std::move(keep);
}

void logical_log::tell()
{
    std::vector<uint64_t> ids;
    ids.reserve(m_listeners.size());
    for (const auto& [id, f] : m_listeners)
        ids.push_back(id);
    for (const uint64_t id : ids)
        if (const auto it = m_listeners.find(id); it != m_listeners.end())
        {
            auto f = it->second;
            f();
        }
}

uint64_t logical_log::listen(std::function<void()> f)
{
    const uint64_t id = m_next_listener++;
    m_listeners.emplace(id, std::move(f));
    return id;
}

void logical_log::unlisten(uint64_t id)
{
    m_listeners.erase(id);
}

void logical_log::trim()
{
    if (m_slots.empty())
        return;
    uint64_t keep = UINT64_MAX;
    for (const auto& [n, s] : m_slots)
        keep = std::min(keep, s.confirmed);
    while (!m_ring.empty() && (m_ring.front().ts <= keep || m_bytes > max_ring_bytes))
    {
        m_from = std::max(m_from, m_ring.front().ts);
        m_bytes -= m_ring.front().bytes();
        m_ring.pop_front();
    }
}

void logical_log::tick()
{
    // The slots being made: consistent once every transaction begun before capture went on has ended.
    if (!m_pending.empty() && m_e.txns().oldest_live() >= m_pending.front().before)
    {
        auto ready = std::move(m_pending);
        m_pending.clear();
        const uint64_t at = std::max(m_head, m_e.store().latest().at().commit_ts);
        m_head = at;
        if (m_slots.empty())
        {
            m_ring.clear();
            m_bytes = 0;
            m_from = at;
        }
        for (pending& p : ready)
        {
            p.s.confirmed = p.s.restart = at;
            m_slots[p.s.name] = p.s;
        }
        // The log is kept from the last checkpoint on: every commit after `at` is past it.
        if (!m_floor)
            m_floor = std::max<uint64_t>(m_e.store().checkpoint_index(), 1);
        if (std::any_of(ready.begin(), ready.end(), [](const pending& p) { return !p.s.temporary; }))
            save();
        for (pending& p : ready)
            p.done({}, at);
    }
    else if (!m_pending.empty())
    {
        if (!m_e.after(50, [this] { tick(); }))
            m_e.later([this] { tick(); });
    }
    advance_floor();
    if (m_dirty)
        save();
    trim();
    const int64_t now = now_us();
    for (walsender* w : std::vector<walsender*>(m_senders.begin(), m_senders.end()))
        if (m_senders.count(w))
            w->tick(now);
}

void logical_log::advance_floor()
{
    if (!m_floor || m_dir.empty())
        return;
    const disk_store& st = m_e.store();
    if (m_ckpts.empty() || m_ckpts.back().first != st.checkpoint_index())
        m_ckpts.emplace_back(st.checkpoint_index(), st.checkpoint_ts());
    uint64_t keep = UINT64_MAX;
    for (const auto& [n, s] : m_slots)
        if (!s.temporary)
            keep = std::min(keep, s.confirmed);
    uint64_t floor = m_floor;
    while (!m_ckpts.empty() && m_ckpts.front().second <= keep)
    {
        floor = std::max(floor, m_ckpts.front().first);
        m_ckpts.pop_front();
    }
    // Written with the slots' positions before the store may drop the log under it; kept where it was if not.
    if (floor != m_floor)
    {
        const uint64_t was = m_floor;
        m_floor = floor;
        save();
        if (m_dirty)
            m_floor = was;
    }
    m_e.store().keep_for_slots(m_floor);
}

// ── the walsender ───────────────────────────────────────────────────────────

walsender::walsender(db_engine& e, options o, std::function<void(std::string_view)> send, std::function<bool()> room,
                     std::function<void(db_error)> ended)
    : m_e(e), m_o(std::move(o)), m_send(std::move(send)), m_room(std::move(room)), m_ended(std::move(ended))
{
}

walsender::~walsender()
{
    *m_alive = false;
    stop();
}

db_error walsender::check() const
{
    logical_log& log = m_e.logical();
    const replication_slot* s = log.slot(m_o.slot);
    if (!s)
        return db_error{"42704", "replication slot \"" + m_o.slot + "\" does not exist"};
    if (s->active_pid && s->active_pid != m_o.pid)
        return db_error{"55006", "replication slot \"" + m_o.slot + "\" is active for PID " + std::to_string(s->active_pid)};
    if (s->plugin != "pgoutput")
        return db_error{"0A000", "only the output plugin pgoutput is served"};
    if (std::max(m_o.from, s->confirmed) < log.from())
        return db_error{"55000", "can no longer get changes from replication slot \"" + m_o.slot + "\"",
                        "This slot has been invalidated because it exceeded the maximum reserved size."};
    const auto v = m_e.catalog_now();
    for (const std::string& p : m_o.publications)
    {
        const publication_desc* d = v ? v->publication(p) : nullptr;
        if (!d)
            return db_error{"42704", "publication \"" + p + "\" does not exist"};
    }
    return {};
}

void walsender::start()
{
    logical_log& log = m_e.logical();
    replication_slot* s = log.slot(m_o.slot);
    s->active_pid = m_o.pid;
    m_sent = std::max(m_o.from, s->confirmed);
    log.m_senders.insert(this);
    m_last_us = now_us();
    std::weak_ptr<bool> alive = m_alive;
    m_listener = log.listen([this, alive] {
        if (!alive.expired())
            pump();
    });
    pump();
}

void walsender::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    logical_log& log = m_e.logical();
    log.m_senders.erase(this);
    if (m_listener)
        log.unlisten(m_listener);
    if (replication_slot* s = log.slot(m_o.slot); s && s->active_pid == m_o.pid)
        s->active_pid = 0;
}

walsender::published walsender::publication_of(const logical_rel& rel)
{
    const auto v = m_e.catalog_now();
    if (v != m_pub_view)
    {
        m_pub.clear();
        m_pub_view = v;
    }
    if (const auto it = m_pub.find(rel.id); it != m_pub.end())
        return it->second;
    published out;
    const relation_desc* r = v ? v->relation(rel.id) : nullptr;
    for (const std::string& name : m_o.publications)
    {
        const publication_desc* p = v ? v->publication(name) : nullptr;
        if (!p)
            continue;
        bool in = p->all_tables;
        const std::vector<int16_t>* cols = nullptr;
        bool filtered = false;
        for (const auto& t : p->tables)
            if (t.relation == rel.id)
            {
                in = true;
                if (!t.columns.empty())
                    cols = &t.columns;
                filtered = t.where.has_value();
            }
        for (const auto& [id, schema] : p->schemas)
            in = in || (r && r->schema == schema);
        if (!in)
            continue;
        // Postgres ORs the row filters of the publications of an operation; one of them without a filter takes all.
        const bool ops[3] = {p->insert, p->update, p->remove};
        for (int o = 0; o < 3; ++o)
        {
            if (!ops[o])
                continue;
            const bool before = (o == 0 ? out.insert : o == 1 ? out.update : out.remove);
            if (!filtered)
                out.filters[o] = {UINT32_MAX};
            else if (!before || out.filters[o].empty() || out.filters[o][0] != UINT32_MAX)
                out.filters[o].push_back(p->id);
        }
        out.any = true;
        out.insert = out.insert || p->insert;
        out.update = out.update || p->update;
        out.remove = out.remove || p->remove;
        out.truncate = out.truncate || p->truncate;
        // A column list of one publication; another publication with every column publishes every column.
        if (cols && r)
        {
            std::vector<bool> keep(rel.columns.size(), false);
            size_t at = 0;
            for (size_t i = 0; i < r->columns.size(); ++i)
            {
                if (r->columns[i].dropped)
                    continue;
                if (at < keep.size())
                    keep[at] = std::find(cols->begin(), cols->end(), static_cast<int16_t>(i + 1)) != cols->end();
                ++at;
            }
            if (out.columns.empty())
                out.columns = std::move(keep);
            else
                for (size_t i = 0; i < keep.size() && i < out.columns.size(); ++i)
                    out.columns[i] = out.columns[i] || keep[i];
        }
        else
            out.columns.assign(rel.columns.size(), true);
    }
    if (!out.columns.empty() && std::all_of(out.columns.begin(), out.columns.end(), [](bool b) { return b; }))
        out.columns.clear();
    m_pub.emplace(rel.id, out);
    return out;
}

bool walsender::passes(const published& p, int op, const logical_change& c, uint8_t side)
{
    const auto& f = p.filters[op];
    if (f.empty() || f[0] == UINT32_MAX)
        return true;
    for (const uint32_t pub : f)
    {
        const auto it = std::find_if(c.passes.begin(), c.passes.end(), [&](const auto& x) { return x.first == pub; });
        // A filter the publication got after the change was made held nothing back then.
        if (it == c.passes.end() || (it->second & side))
            return true;
    }
    return false;
}

void walsender::keepalive(bool reply)
{
    std::string b(1, 'k');
    socketley::bytes::append_be64(b, m_e.logical().head());
    socketley::bytes::append_be64(b, static_cast<uint64_t>(now_us() - pg::pg_epoch_offset_us));
    b += reply ? '\1' : '\0';
    m_send(b);
    m_last_us = now_us();
}

void walsender::pump()
{
    if (m_stopped || m_pumping)
        return;
    m_pumping = true;
    logical_log& log = m_e.logical();
    const auto& ring = log.ring();
    if (m_sent < log.from())
    {
        m_pumping = false;
        stop();
        return m_ended(db_error{"55000", "can no longer get changes from replication slot \"" + m_o.slot + "\"",
                                "This slot has been invalidated because it exceeded the maximum reserved size."});
    }
    auto it = std::upper_bound(ring.begin(), ring.end(), m_sent, [](uint64_t ts, const logical_change& c) {
        return ts < c.ts;
    });
    const int64_t clock = now_us() - pg::pg_epoch_offset_us;
    // Each pgoutput message in an XLogData of its own, as Postgres' walsender sends them.
    const auto xlog = [&](uint64_t lsn) {
        std::string w(1, 'w');
        socketley::bytes::append_be64(w, lsn);
        socketley::bytes::append_be64(w, log.head());
        socketley::bytes::append_be64(w, static_cast<uint64_t>(clock));
        w += m_buf;
        m_send(w);
        m_buf.clear();
    };
    std::vector<pg::tuple_value> row, old;
    const auto tuple = [&](const logical_change& c, const std::vector<std::pair<uint32_t, uint32_t>>& side,
                           const published& p, bool keys_only, std::vector<pg::tuple_value>& out) {
        out.clear();
        for (size_t i = 0; i < side.size(); ++i)
        {
            if (!p.columns.empty() && !p.columns[i])
                continue;
            const auto [at, len] = side[i];
            if (len == logical_change::null_len || (keys_only && !c.rel->columns[i].key))
                out.push_back({pg::tuple_value::kind::null, {}});
            else
                out.push_back({pg::tuple_value::kind::text, std::string_view(c.blob).substr(at, len)});
        }
    };
    while (it != ring.end() && !m_stopped && m_room())
    {
        // One transaction: its changes up to the one marked last.
        auto end = it;
        while (end != ring.end() && !end->last)
            ++end;
        if (end == ring.end())
            break;
        ++end;
        const uint64_t ts = it->ts;
        bool begun = false;
        for (auto c = it; c != end; ++c)
        {
            const published p = publication_of(*c->rel);
            const bool wanted = p.any && ((c->op == 'c' && p.insert) || (c->op == 'u' && p.update) ||
                                          (c->op == 'd' && p.remove) || (c->op == 't' && p.truncate));
            if (!wanted)
                continue;
            // The row filters: an update whose old row passes and new one does not goes out as a delete, the other
            // way round as an insert, as Postgres' pgoutput_row_filter turns it.
            char op = c->op;
            if (op == 'c' && !passes(p, 0, *c, 2))
                continue;
            if (op == 'd' && !passes(p, 2, *c, 1))
                continue;
            if (op == 'u')
            {
                const bool was = c->before.empty() || passes(p, 1, *c, 1), is = passes(p, 1, *c, 2);
                if (!was && !is)
                    continue;
                op = was && is ? 'u' : was ? 'd' : 'c';
            }
            pg::logical_writer w{m_buf};
            if (!begun)
            {
                w.begin(ts, c->ts_us - pg::pg_epoch_offset_us, static_cast<uint32_t>(c->xid));
                xlog(ts);
                begun = true;
            }
            const auto told = m_told.find(c->rel->id);
            if (told == m_told.end() || told->second != c->rel->version)
            {
                pg::relation_info ri;
                ri.id = c->rel->id;
                ri.schema = c->rel->schema;
                ri.table = c->rel->table;
                ri.replica_identity = c->rel->replica_identity;
                for (size_t i = 0; i < c->rel->columns.size(); ++i)
                    if (p.columns.empty() || p.columns[i])
                    {
                        const auto& col = c->rel->columns[i];
                        ri.columns.push_back({col.key, col.name, col.type_oid, col.typmod});
                    }
                w.relation(ri);
                xlog(ts);
                m_told[c->rel->id] = c->rel->version;
            }
            const bool full = c->rel->replica_identity == 'f';
            switch (op)
            {
            case 'c':
                tuple(*c, c->after, p, false, row);
                w.insert(c->rel->id, row);
                break;
            case 'u':
            {
                tuple(*c, c->after, p, false, row);
                bool key_changed = false;
                if (!full && !c->before.empty())
                    for (size_t i = 0; i < c->rel->columns.size() && !key_changed; ++i)
                        if (c->rel->columns[i].key)
                        {
                            const auto [ba, bl] = c->before[i];
                            const auto [aa, al] = c->after[i];
                            key_changed = bl != al ||
                                          (bl != logical_change::null_len &&
                                           std::string_view(c->blob).substr(ba, bl) != std::string_view(c->blob).substr(aa, al));
                        }
                const char kind = c->before.empty() ? 0 : full ? 'O' : key_changed ? 'K' : 0;
                if (kind)
                    tuple(*c, c->before, p, kind == 'K', old);
                else
                    old.clear();
                w.update(c->rel->id, kind, old, row);
                break;
            }
            case 'd':
                tuple(*c, c->before, p, !full, old);
                w.remove(c->rel->id, full ? 'O' : 'K', old);
                break;
            case 't':
            {
                const uint32_t id = c->rel->id;
                w.truncate(std::span<const uint32_t>(&id, 1), false, false);
                break;
            }
            default:
                continue;
            }
            xlog(ts);
        }
        if (begun)
        {
            pg::logical_writer w{m_buf};
            w.commit(ts, ts, std::prev(end)->ts_us - pg::pg_epoch_offset_us);
            xlog(ts);
            m_last_us = now_us();
        }
        m_sent = ts;
        it = end;
    }
    m_pumping = false;
}

void walsender::feedback(std::string_view body)
{
    if (body.empty() || m_stopped)
        return;
    if (body[0] == 'r')
    {
        uint64_t written = 0, flushed = 0;
        if (!socketley::bytes::load_be64(body, 1, written) || !socketley::bytes::load_be64(body, 9, flushed))
            return;
        m_e.logical().confirm(m_o.slot, flushed);
        if (body.size() >= 34 && body[33])
            keepalive(false);
    }
    pump();
}

void walsender::tick(int64_t now)
{
    if (m_stopped)
        return;
    pump();
    // Postgres' walsender asks for an answer at half of wal_sender_timeout; a subscriber's own timeout is a minute.
    if (now - m_last_us >= 10'000'000)
        keepalive(true);
}

}   // namespace socketley::sql::db
