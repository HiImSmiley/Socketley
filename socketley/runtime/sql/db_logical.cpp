#include "db_logical.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <fstream>
#include <sstream>
#include <unordered_set>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "db_engine.h"
#include "db_wal.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/persist/replaced_file_ring.h"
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

// A feed's format: 0 a transaction whose changes were lost, 3 this one (1 and 2 earlier forms, no longer read).
constexpr char feed_lost = '\0', feed_v3 = '\3';
// A change's first byte: its op in the low two bits, then how its new row is named (none, by its place among the
// bundle's changes, or itself after the byte), then whether an old row and the publications' filter results follow.
constexpr uint8_t row_none = 0, row_ref = 1, row_own = 2, has_before = 16, has_passes = 32;
constexpr std::string_view feed_ops = "cudt";

void put_str(std::string& out, std::string_view v)
{
    socketley::bytes::append_uvarint(out, v.size());
    out += v;
}

// Whether two shapes' rows read the same values for the columns they lack.
bool same_missing(const logical_rel& a, const logical_rel& b)
{
    if (!a.missing || !b.missing)
        return !a.missing && !b.missing;
    if (a.missing->has != b.missing->has)
        return false;
    std::string x, y;
    for (size_t i = 0; i < a.missing->has.size() && i < a.types.size(); ++i)
        if (a.missing->has[i])
        {
            x.clear();
            y.clear();
            to_text(a.types[i], a.missing->v[i], x, nullptr);
            to_text(b.types[i], b.missing->v[i], y, nullptr);
            if (x != y)
                return false;
        }
    return true;
}

// A pgoutput xid: the transaction's number, never 0 (a stream's messages carry it only when set).
uint32_t xid32(uint64_t xid)
{
    const auto x = static_cast<uint32_t>(xid);
    return x ? x : 1;
}

}   // namespace

// ── slots ───────────────────────────────────────────────────────────────────

logical_log::~logical_log()
{
    *m_alive = false;
    if (m_shapes_fd >= 0)
        ::close(m_shapes_fd);
}

uint64_t logical_log::restart_of(const std::string& dir)
{
    std::ifstream f(dir + "/slots");
    std::string name, plugin;
    uint64_t confirmed = 0, restart = 0, keep = UINT64_MAX;
    int tp = 0, fo = 0;
    while (f >> name >> plugin >> confirmed >> restart >> tp >> fo)
        keep = std::min(keep, restart);
    return keep;
}

void logical_log::open(std::string dir)
{
    m_dir = std::move(dir);
    m_head = m_from = m_e.store().latest().at().lsn;
    std::ifstream f(m_dir + "/slots");
    std::string line;
    // One line a slot: name plugin confirmed restart two_phase failover.
    while (std::getline(f, line))
    {
        std::istringstream in(line);
        replication_slot s;
        int tp = 0, fo = 0;
        if (line.starts_with("#") || !(in >> s.name >> s.plugin >> s.confirmed >> s.restart >> tp >> fo) ||
            !slot_name_ok(s.name))
            continue;
        s.two_phase = tp != 0;
        s.failover = fo != 0;
        m_saved_restart = std::min(m_saved_restart, s.restart);
        m_saved_confirmed = std::min(m_saved_confirmed, s.confirmed);
        m_slots[s.name] = s;
    }
    // A spill file of a transaction that may have committed: kept until every slot is past the log's end now.
    if (DIR* d = ::opendir((m_dir + "/logical").c_str()))
    {
        while (const dirent* e = ::readdir(d))
            if (std::string_view(e->d_name).ends_with(".spill"))
            {
                const std::string path = m_dir + "/logical/" + e->d_name;
                if (m_slots.empty())
                    ::unlink(path.c_str());
                else
                    m_spills.emplace(m_e.store().wal_end(), path);
            }
        ::closedir(d);
    }
    if (m_slots.empty())
    {
        ::unlink((m_dir + "/slot_shapes").c_str());
        return;
    }
    capture(true);
    load_shapes();
    tick();
}

replication_slot* logical_log::slot(std::string_view name)
{
    const auto it = m_slots.find(std::string(name));
    return it == m_slots.end() ? nullptr : &it->second;
}

bool logical_log::lost(const replication_slot& s) const
{
    const std::vector<uint64_t> segs = wal::segments(m_e.store().wal_dir());
    return !segs.empty() && segs.front() > s.restart;
}

uint64_t logical_log::wal_end() const
{
    return std::max(m_head, m_e.store().wal_end());
}

void logical_log::capture(bool on)
{
    if (on && !m_dir.empty())
    {
        ::mkdir((m_dir + "/logical").c_str(), 0700);
        m_e.txns().set_spill_dir(m_dir + "/logical");
    }
    else if (!on)
        m_e.txns().set_spill_dir({});
    // The change feed of /_changes keeps capture on for itself, and every update's old row.
    m_e.txns().set_capture(on || m_e.changes().on());
    m_e.txns().set_keep_before(m_e.changes().on());
}

std::string logical_log::slots_text(uint64_t& restart, uint64_t& confirmed) const
{
    std::string out;
    restart = confirmed = UINT64_MAX;
    for (const auto& [n, s] : m_slots)
        if (!s.temporary)
        {
            out += n + " " + s.plugin + " " + std::to_string(s.confirmed) + " " + std::to_string(s.restart) + " " +
                   (s.two_phase ? "1" : "0") + " " + (s.failover ? "1" : "0") + "\n";
            restart = std::min(restart, s.restart);
            confirmed = std::min(confirmed, s.confirmed);
        }
    return out;
}

void logical_log::save()
{
    if (m_dir.empty())
        return;
    ++m_save_gen;
    uint64_t restart = 0, confirmed = 0;
    const std::string out = slots_text(restart, confirmed);
    std::string why;
    m_saved_us = now_us();
    if (!replace_file(m_dir + "/slots", out, durability::data_and_dir, &why))
    {
        m_dirty = true;   // the next tick writes it again
        return;
    }
    m_dirty = false;
    // What a restart reads back: the log and the spill files stay for these, not for the positions confirmed since.
    m_saved_restart = restart;
    m_saved_confirmed = confirmed;
}

void logical_log::save_async()
{
    socketley::file_io* io = m_e.io();
    if (!io)
        return save();
    if (m_dir.empty() || m_saving)
        return;
    const uint64_t gen = ++m_save_gen;
    uint64_t restart = 0, confirmed = 0;
    const std::string out = slots_text(restart, confirmed);
    m_saved_us = now_us();
    auto alive = m_alive;
    // A save begun since holds newer positions, a slot made or dropped among them: this one gives way to it.
    auto keep = [this, alive, gen] { return *alive && gen == m_save_gen; };
    auto done = [this, alive, gen, restart, confirmed](int r) {
        if (!*alive)
            return;
        m_saving = false;
        if (r < 0)
            m_dirty = true;   // the next tick writes it again
        else if (r == 0 && gen == m_save_gen)
        {
            m_saved_restart = restart;
            m_saved_confirmed = confirmed;
        }
    };
    if (socketley::replace_file_on_ring(*io, m_dir + "/slots", out, std::move(keep), std::move(done)))
    {
        m_dirty = false;
        m_saving = true;
    }
}

bool logical_log::reset_stats(const std::optional<std::string>& name, int64_t now)
{
    for (auto& [n, s] : m_slots)
        if (!name || n == *name)
        {
            s.stats = {};
            s.stats.reset_us = now;
        }
    return !name || m_slots.contains(*name);
}

void logical_log::create(replication_slot s, std::function<void(db_error, uint64_t)> done)
{
    if (m_dir.empty())
        return done(db_error{"0A000", "logical replication slots are served by a database of one node only"}, 0);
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
    // A transaction that wrote before its changes were kept commits without them: the slot is consistent once none is open.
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
        m_from = m_head;
        // Nothing names a shape or needs the log any more.
        save();
        m_e.store().keep_for_slots(UINT64_MAX);
        drop_spills(UINT64_MAX);
        if (m_shapes_fd >= 0)
        {
            ::close(m_shapes_fd);
            m_shapes_fd = -1;
        }
        ::unlink((m_dir + "/slot_shapes").c_str());
        m_saved.clear();
        m_saved_of.clear();
        m_shapes.clear();
        m_shapes_broken = false;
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

std::shared_ptr<const logical_rel> logical_log::shape_of(const relation_desc& r,
                                                         const std::shared_ptr<const catalog_view>& view)
{
    shape_cache& s = m_shapes[r.id];
    if (s.seen == &r && s.held == view)
        return s.rel;
    auto rel = std::make_shared<logical_rel>();
    rel->id = r.id;
    const schema_desc* sc = view->schema(r.schema);
    rel->schema = sc ? sc->name : std::string();
    rel->table = r.name;
    rel->replica_identity = r.replica_identity;
    std::vector<bool> key(r.columns.size() + 1, false);
    if (const index_desc* pk = r.identity_index())
        for (const int16_t a : pk->columns)
            if (a > 0 && static_cast<size_t>(a) <= r.columns.size())
                key[static_cast<size_t>(a - 1)] = true;
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        const column_desc& c = r.columns[i];
        rel->types.push_back(c.type);
        rel->all.push_back(static_cast<uint16_t>(i));
        if (c.dropped)
        {
            rel->column_of.push_back(-1);
            continue;
        }
        rel->column_of.push_back(static_cast<int>(rel->columns.size()));
        // The identity index's columns are the key; FULL makes every column one, as Postgres' Relation message does.
        rel->columns.push_back({c.name, c.type.oid, c.type.typmod, key[i] || r.replica_identity == 'f'});
    }
    rel->missing = missing_values_of(r);
    // The same shape as the file's newest of the relation keeps its number; a changed one is written first.
    const auto equal = [&](const logical_rel& a) {
        return a.schema == rel->schema && a.table == rel->table && a.replica_identity == rel->replica_identity &&
               a.types == rel->types && a.column_of == rel->column_of && a.columns.size() == rel->columns.size() &&
               std::equal(a.columns.begin(), a.columns.end(), rel->columns.begin(), [](const auto& x, const auto& y) {
                   return x.name == y.name && x.type_oid == y.type_oid && x.typmod == y.typmod && x.key == y.key;
               }) &&
               same_missing(a, *rel);
    };
    const auto saved = m_saved_of.find(r.id);
    if (saved != m_saved_of.end() && equal(*saved->second))
        s.rel = saved->second;
    else
    {
        rel->version = ++m_versions;
        save_shape(*rel);
        s.rel = std::move(rel);
    }
    s.seen = &r;
    s.held = view;
    return s.rel;
}

void logical_log::encode(txn& t, const std::shared_ptr<const catalog_view>& view, bool inline_rows, encoded& out)
{
    out = {};
    // A transaction whose changes were not all kept is a place no stream can cross; its feed of one zero byte says so.
    if (!t.captured_kept() || !view || m_shapes_broken)
    {
        out.whole = false;
        out.feed.assign(1, feed_lost);
        return;
    }
    out.at_us = now_us();
    out.feed.assign(1, feed_v3);
    // Changes made before a DDL of the transaction take the shapes of the catalog they were made at, as Postgres'
    // decoding reads each at its own place in the log; a tree a rewrite replaced is found only there.
    const auto& views = t.capture_views();
    const auto table_at = [&](tree_id tree, const std::shared_ptr<const catalog_view>& v) -> std::shared_ptr<const logical_rel> {
        const relation_desc* r = v->by_tree(tree);
        // Temporary tables are a session's own, as Postgres' logical decoding leaves them out.
        if (!r || r->k != relation_desc::kind::table || r->temporary)
            return nullptr;
        return shape_of(*r, v);
    };
    // A spilled change is named by its tree alone: the newest catalog that holds the tree describes it.
    const auto table = [&](tree_id tree) -> std::shared_ptr<const logical_rel> {
        auto rel = table_at(tree, view);
        for (size_t k = views.size(); !rel && k-- > 0;)
            rel = table_at(tree, views[k].second);
        return rel;
    };
    if (t.capture_file())
    {
        out.file = t.take_capture_file();
        auto sp = std::make_shared<logical_spill>();
        sp->path = out.file->path;
        sp->count = out.file->count;
        sp->bytes = out.file->bytes;
        for (const tree_id tree : out.file->trees)
            if (auto rel = table(tree))
                sp->rels.emplace(tree, std::move(rel));
        socketley::bytes::append_uvarint(out.feed, 1);
        put_str(out.feed, sp->path.substr(sp->path.rfind('/') + 1));
        socketley::bytes::append_uvarint(out.feed, sp->count);
        socketley::bytes::append_uvarint(out.feed, sp->bytes);
        socketley::bytes::append_uvarint(out.feed, sp->rels.size());
        for (const auto& [tree, rel] : sp->rels)
        {
            socketley::bytes::append_uvarint(out.feed, tree);
            socketley::bytes::append_uvarint(out.feed, rel->version);
        }
        out.spill = std::move(sp);
    }
    else
        socketley::bytes::append_uvarint(out.feed, 0);
    auto& cs = t.captured_changes();
    out.rels.resize(cs.size());
    // A change whose key the transaction changes again carries its own new row; the last one's is the bundle's.
    std::vector<bool> own(cs.size(), inline_rows);
    if (!inline_rows && cs.size() > 1 && cs.size() <= 16)
    {
        for (size_t i = 0; i + 1 < cs.size(); ++i)
            for (size_t j = i + 1; j < cs.size() && !own[i]; ++j)
                own[i] = cs[j].tree == cs[i].tree && cs[j].key == cs[i].key;
    }
    else if (!inline_rows && cs.size() > 1)
    {
        std::unordered_set<std::string> seen;
        for (size_t i = cs.size(); i-- > 0;)
        {
            std::string k(reinterpret_cast<const char*>(&cs[i].tree), sizeof(tree_id));
            k += cs[i].key;
            own[i] = !seen.insert(std::move(k)).second;
        }
    }
    size_t n = 0;
    std::string body;
    const uint64_t spilled = out.spill ? out.spill->count : 0;
    size_t run = 0;
    for (size_t i = 0; i < cs.size(); ++i)
    {
        txn::captured& c = cs[i];
        c.ref = false;
        while (run < views.size() && views[run].first <= spilled + i)
            ++run;
        out.rels[i] = table_at(c.tree, run < views.size() ? views[run].second : view);
        if (!out.rels[i])
            continue;
        ++n;
        const size_t op = feed_ops.find(c.op);
        c.ref = !c.after.empty() && !own[i];
        uint8_t first = static_cast<uint8_t>(op == std::string_view::npos ? 0 : op);
        first |= static_cast<uint8_t>((c.after.empty() ? row_none : c.ref ? row_ref : row_own) << 2);
        if (!c.before.empty())
            first |= has_before;
        if (!c.passes.empty())
            first |= has_passes;
        body += static_cast<char>(first);
        socketley::bytes::append_uvarint(body, out.rels[i]->version);
        if (!c.after.empty() && !c.ref)
            put_str(body, c.after);
        if (!c.before.empty())
            put_str(body, c.before);
        if (!c.passes.empty())
        {
            socketley::bytes::append_uvarint(body, c.passes.size());
            for (const auto& [pub, bits] : c.passes)
            {
                socketley::bytes::append_uvarint(body, pub);
                body += static_cast<char>(bits);
            }
        }
    }
    socketley::bytes::append_uvarint(out.feed, n);
    out.feed += body;
    // The places of the rows named by reference follow, one per such change, put there by the commit (txn::commit_now).
}

void logical_log::committed(uint64_t lsn, uint64_t xid, encoded* e, std::vector<txn::captured>& cs, bool take)
{
    if (!lsn || lsn <= m_head)
        return;
    m_head = lsn;
    if (m_slots.empty())
    {
        m_from = lsn;
        if (!m_pending.empty())
            tick();
        return;
    }
    if (!e || !e->whole)
    {
        // A stream reaching it reads the log and stops there.
        m_ring.clear();
        m_bytes = 0;
        m_from = lsn;
        tell();
        return;
    }
    const size_t first = m_ring.size();
    if (e->spill)
    {
        e->file->kept = true;
        m_spills.emplace(lsn, e->spill->path);
        logical_change f;
        f.lsn = lsn;
        f.xid = xid;
        f.ts_us = e->at_us;
        f.op = 'x';
        f.spill = e->spill;
        m_bytes += f.bytes();
        m_ring.push_back(std::move(f));
    }
    for (size_t i = 0; i < cs.size() && i < e->rels.size(); ++i)
    {
        if (!e->rels[i])
            continue;
        txn::captured& c = cs[i];
        logical_change f;
        f.lsn = lsn;
        f.xid = xid;
        f.ts_us = e->at_us;
        f.op = c.op;
        f.rel = e->rels[i];
        f.before = take ? std::move(c.before) : c.before;
        f.after = take ? std::move(c.after) : c.after;
        f.passes = c.passes;
        m_bytes += f.bytes();
        m_ring.push_back(std::move(f));
    }
    if (m_ring.size() > first)
        m_ring.back().last = true;
    if (!m_pending.empty())
        tick();
    trim();
    tell();
}

bool logical_log::read_feed(uint64_t lsn, const db::commit& c, int64_t at_us, std::deque<logical_change>& out,
                            std::string& why)
{
    const std::string_view feed = c.feed;
    if (feed.empty())
        return true;
    if (feed[0] != feed_v3)
    {
        why = "the changes of the transaction at " + pg::format_lsn(lsn) + " were not kept";
        return false;
    }
    size_t at = 1;
    const auto num = [&](uint64_t& v) { return socketley::bytes::load_uvarint(feed.data(), feed.size(), at, v); };
    const auto str = [&](std::string& v) {
        uint64_t n = 0;
        if (!num(n) || n > feed.size() - at)
            return false;
        v.assign(feed.substr(at, n));
        at += n;
        return true;
    };
    const auto bad = [&] {
        why = "the feed of the transaction at " + pg::format_lsn(lsn) + " does not read";
        return false;
    };
    uint64_t spilled = 0;
    if (!num(spilled))
        return bad();
    const size_t first = out.size();
    if (spilled)
    {
        auto sp = std::make_shared<logical_spill>();
        uint64_t rels = 0;
        if (!str(sp->path) || sp->path.find('/') != std::string::npos || !num(sp->count) || !num(sp->bytes) || !num(rels) ||
            rels > feed.size())
            return bad();
        sp->path = m_dir + "/logical/" + sp->path;
        for (uint64_t i = 0; i < rels; ++i)
        {
            uint64_t tree = 0, version = 0;
            if (!num(tree) || !num(version))
                return bad();
            auto rel = shape(version);
            if (!rel)
                return why = "the shape " + std::to_string(version) + " a feed names is not kept", false;
            sp->rels.emplace(static_cast<tree_id>(tree), std::move(rel));
        }
        logical_change f;
        f.lsn = lsn;
        f.xid = c.txid;
        f.ts_us = at_us;
        f.op = 'x';
        f.spill = std::move(sp);
        out.push_back(std::move(f));
    }
    uint64_t n = 0;
    if (!num(n) || n > feed.size())
        return bad();
    const size_t changes_at = out.size();
    size_t refs = 0;
    for (uint64_t i = 0; i < n; ++i)
    {
        uint64_t version = 0, np = 0;
        logical_change f;
        if (at >= feed.size())
            return bad();
        const uint8_t head = static_cast<uint8_t>(feed[at++]);
        const uint8_t row = (head >> 2) & 3;
        if (head & ~0x3f || row > row_own || !num(version))
            return bad();
        f.op = feed_ops[head & 3];
        if (row == row_own && !str(f.after))
            return bad();
        if ((head & has_before) && !str(f.before))
            return bad();
        if (head & has_passes)
        {
            if (!num(np) || np > feed.size())
                return bad();
            for (uint64_t k = 0; k < np; ++k)
            {
                uint64_t pub = 0;
                if (!num(pub) || at >= feed.size())
                    return bad();
                f.passes.emplace_back(static_cast<uint32_t>(pub), static_cast<uint8_t>(feed[at++]));
            }
        }
        f.rel = shape(version);
        if (!f.rel)
            return why = "the shape " + std::to_string(version) + " a feed names is not kept", false;
        f.lsn = lsn;
        f.xid = c.txid;
        f.ts_us = at_us;
        // A new row named by reference is filled from the places after the changes; `last` marks it until then.
        f.last = row == row_ref;
        refs += f.last;
        out.push_back(std::move(f));
    }
    for (size_t i = changes_at; refs; ++i)
    {
        logical_change& f = out[i];
        if (!f.last)
            continue;
        uint64_t k = 0;
        if (!num(k))
            return bad();
        if (k >= c.changes.size() || !c.changes[k].row)
            return why = "the row a feed names is not in the bundle at " + pg::format_lsn(lsn), false;
        f.after = *c.changes[k].row;
        f.last = false;
        --refs;
    }
    if (out.size() > first)
        out.back().last = true;
    return at == feed.size() || bad();
}

std::shared_ptr<const logical_rel> logical_log::shape(uint64_t version) const
{
    const auto it = m_saved.find(version);
    return it == m_saved.end() ? nullptr : it->second;
}

// ── the shapes a feed names ─────────────────────────────────────────────────

void logical_log::load_shapes()
{
    std::ifstream f(m_dir + "/slot_shapes", std::ios::binary);
    const std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    size_t at = 0;
    // Each record: its length, then number, oid, replica identity, schema, table, per column name, type, typmod (+1)
    // and key, then per stored column its type, typmod (+1), column (+1) and missing value (0, or its text's length +1);
    // a torn last one ends the file.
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
        uint64_t id = 0, ri = 0, cols = 0, stored = 0;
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
        ok = ok && num(stored) && stored <= rec.size();
        std::shared_ptr<missing_values> missing;
        for (uint64_t i = 0; i < stored && ok; ++i)
        {
            uint64_t type = 0, typmod = 0, col = 0, miss = 0;
            ok = num(type) && num(typmod) && num(col) && num(miss) && col <= cols && (!miss || miss - 1 <= rec.size() - p);
            if (!ok)
                break;
            const type_ref t{static_cast<type_oid>(type), static_cast<int32_t>(static_cast<int64_t>(typmod) - 1)};
            r->types.push_back(t);
            r->all.push_back(static_cast<uint16_t>(i));
            r->column_of.push_back(static_cast<int>(col) - 1);
            if (!miss)
                continue;
            if (!missing)
            {
                missing = std::make_shared<missing_values>();
                missing->has.assign(stored, false);
                missing->v.assign(stored, datum{});
            }
            db_error e;
            missing->has[i] = from_text(t, rec.substr(p, miss - 1), missing->a, missing->v[i], e, nullptr);
            p += miss - 1;
        }
        if (!ok)
            break;
        r->missing = std::move(missing);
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
    socketley::bytes::append_uvarint(rec, r.version);
    socketley::bytes::append_uvarint(rec, r.id);
    socketley::bytes::append_uvarint(rec, static_cast<uint8_t>(r.replica_identity));
    put_str(rec, r.schema);
    put_str(rec, r.table);
    socketley::bytes::append_uvarint(rec, r.columns.size());
    for (const auto& c : r.columns)
    {
        put_str(rec, c.name);
        socketley::bytes::append_uvarint(rec, c.type_oid);
        socketley::bytes::append_uvarint(rec, static_cast<uint64_t>(static_cast<int64_t>(c.typmod) + 1));
        socketley::bytes::append_uvarint(rec, c.key ? 1 : 0);
    }
    socketley::bytes::append_uvarint(rec, r.types.size());
    std::string text;
    for (size_t i = 0; i < r.types.size(); ++i)
    {
        socketley::bytes::append_uvarint(rec, r.types[i].oid);
        socketley::bytes::append_uvarint(rec, static_cast<uint64_t>(static_cast<int64_t>(r.types[i].typmod) + 1));
        socketley::bytes::append_uvarint(rec, static_cast<uint64_t>(r.column_of[i] + 1));
        if (!r.missing || i >= r.missing->has.size() || !r.missing->has[i])
        {
            socketley::bytes::append_uvarint(rec, 0);
            continue;
        }
        text.clear();
        to_text(r.types[i], r.missing->v[i], text, nullptr);
        socketley::bytes::append_uvarint(rec, text.size() + 1);
        rec += text;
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
    // Once per turn of the loop, after the commits' answers: a sender renders and sends what they all brought.
    if (m_telling)
        return;
    m_telling = true;
    m_e.later([this] {
        m_telling = false;
        tell_now();
    });
}

void logical_log::tell_now()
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
    // Whole transactions go, so the ring never begins inside one.
    while (!m_ring.empty() && (m_ring.front().lsn <= keep || m_bytes > max_ring_bytes))
    {
        const uint64_t lsn = m_ring.front().lsn;
        while (!m_ring.empty() && m_ring.front().lsn == lsn)
        {
            m_bytes -= m_ring.front().bytes();
            m_ring.pop_front();
        }
        m_from = std::max(m_from, lsn);
    }
}

void logical_log::drop_spills(uint64_t confirmed)
{
    while (!m_spills.empty() && m_spills.begin()->first <= confirmed)
    {
        ::unlink(m_spills.begin()->second.c_str());
        m_spills.erase(m_spills.begin());
    }
}

void logical_log::tick()
{
    // The slots being made: consistent once every transaction begun before capture went on has ended.
    if (!m_pending.empty() && m_e.txns().captures_since(m_pending.front().before))
    {
        auto ready = std::move(m_pending);
        m_pending.clear();
        const uint64_t at = std::max(m_head, m_e.store().latest().at().lsn);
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
    // Confirmed positions reach the disk every few seconds, as Postgres' reach it at a checkpoint: a restart may send
    // a subscriber commits it confirmed since, which its origin skips.
    if (m_dirty && now_us() - m_saved_us >= save_every_us)
        save_async();
    trim();
    if (!m_slots.empty())
    {
        // The log stays from the oldest place a slot may restart from, as written or still only in memory (a
        // temporary slot's); a spill file until every slot is past its commit.
        uint64_t restart = m_saved_restart, confirmed = m_saved_confirmed;
        for (const auto& [n, s] : m_slots)
            if (s.temporary)
            {
                restart = std::min(restart, s.restart);
                confirmed = std::min(confirmed, s.confirmed);
            }
        m_e.store().keep_for_slots(restart);
        drop_spills(confirmed);
    }
    const int64_t now = now_us();
    for (walsender* w : std::vector<walsender*>(m_senders.begin(), m_senders.end()))
        if (m_senders.count(w))
            w->tick(now);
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
    if (log.lost(*s))
        return db_error{"55000", "can no longer get changes from replication slot \"" + m_o.slot + "\"",
                        "This slot has been invalidated because the required WAL has been removed."};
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
    m_slot = s;
    m_sent = std::max(m_o.from, s->confirmed);
    m_state.start_us = now_us() - pg::pg_epoch_offset_us;
    m_state.sent = m_state.write = m_state.flush = m_state.apply = s->confirmed;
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

void walsender::fail(db_error e)
{
    // The answer may end this sender: nothing of it is touched after.
    stop();
    auto ended = m_ended;
    ended(std::move(e));
}

const walsender::published& walsender::publication_of(const logical_rel& rel)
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
    return m_pub.emplace(rel.id, std::move(out)).first->second;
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
    socketley::bytes::append_be64(b, sent_through());
    socketley::bytes::append_be64(b, static_cast<uint64_t>(now_us() - pg::pg_epoch_offset_us));
    b += reply ? '\1' : '\0';
    m_send(b);
    m_last_us = now_us();
}

void walsender::xlog(uint64_t lsn, bool ends)
{
    // Each pgoutput message in an XLogData of its own, as Postgres' walsender sends them; a subscriber confirms what
    // the headers say it received, so a message before the commit names the commit before it.
    const uint64_t at = ends ? lsn : m_sent;
    m_msg.assign(1, 'w');
    socketley::bytes::append_be64(m_msg, at);
    socketley::bytes::append_be64(m_msg, at);
    socketley::bytes::append_be64(m_msg, static_cast<uint64_t>(now_us() - pg::pg_epoch_offset_us));
    m_msg += m_buf;
    m_send(m_msg);
    m_txn_bytes += m_buf.size();
    m_state.sent = std::max(m_state.sent, at);
    m_buf.clear();
}

uint64_t walsender::sent_through() const
{
    // Past the ring's last commit every commit up to the head published nothing: the stream is there.
    const logical_log& log = m_e.logical();
    if (m_txn == 0 && m_sent >= log.from() && (log.ring().empty() || log.ring().back().lsn <= m_sent))
        return std::max(m_sent, log.head());
    return m_sent;
}

bool walsender::caught_up() const
{
    return sent_through() >= m_e.logical().head();
}

walsender::state walsender::progress() const
{
    state s = m_state;
    s.sent = std::max(s.sent, sent_through());
    return s;
}

bool walsender::read_cold()
{
    logical_log& log = m_e.logical();
    if (m_cold_at < m_sent)
        m_cold_at = m_sent;
    const std::string& dir = m_e.store().wal_dir();
    const std::vector<uint64_t> segs = wal::segments(dir);
    if (segs.empty() || segs.front() > m_cold_at)
    {
        fail(db_error{"58P01", "requested WAL segment " + pg::format_lsn(m_cold_at) + " has already been removed"});
        return false;
    }
    const size_t i = wal::first_needed(segs, m_cold_at);
    uint64_t end = 0;
    std::string why;
    bool ok = true;
    std::vector<db::commit> commits;
    const bool read = wal::read_segment(
        dir, segs[i], m_cold_at,
        [&](uint64_t lsn, std::string_view bundle) {
            if (!ok)
                return;
            commits.clear();
            uint64_t wall = 0;
            if (!read_bundle(bundle, commits, &wall))
            {
                ok = false;
                why = "the log's bundle at " + pg::format_lsn(lsn) + " does not read";
                return;
            }
            // The commits of a bundle end at its end, one byte apart.
            for (size_t k = 0; k < commits.size() && ok; ++k)
                ok = log.read_feed(lsn - (commits.size() - 1 - k), commits[k], static_cast<int64_t>(wall), m_cold, why);
        },
        end, why);
    if (!read || !ok)
    {
        fail(db_error{"XX000", why});
        return false;
    }
    // The newest segment read to its end: what comes after is in the ring.
    if (end <= m_cold_at && i + 1 < segs.size())
        end = segs[i + 1];
    m_cold_at = std::max(m_cold_at, end);
    return true;
}

bool walsender::read_spill(const logical_change& c)
{
    const logical_spill& sp = *c.spill;
    const int fd = ::open(sp.path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        fail(db_error{"58P01", "could not open the changes of the transaction at " + pg::format_lsn(c.lsn) + ": " + sp.path});
        return false;
    }
    std::string data;
    size_t want = spill_read_bytes;
    txn::captured cap;
    for (;;)
    {
        data.resize(static_cast<size_t>(std::min<uint64_t>(want, sp.bytes - m_spill_at)));
        const ssize_t n = ::pread(fd, data.data(), data.size(), static_cast<off_t>(m_spill_at));
        if (n != static_cast<ssize_t>(data.size()))
            break;
        size_t at = 0, last = 0;
        uint64_t got = 0;
        while (m_spill_done + got < sp.count && txn::get_captured(data, at, cap))
        {
            ++got;
            last = at;
            const auto rel = sp.rels.find(cap.tree);
            logical_change f;
            f.lsn = c.lsn;
            f.xid = c.xid;
            f.ts_us = c.ts_us;
            f.op = cap.op;
            if (rel != sp.rels.end())
                f.rel = rel->second;
            f.before = std::move(cap.before);
            f.after = std::move(cap.after);
            f.passes = std::move(cap.passes);
            m_spill_part.push_back(std::move(f));
        }
        if (got)
        {
            if (m_slot && !m_streamed)
            {
                ++m_slot->stats.spill_count;
                m_slot->stats.spill_bytes += last;
            }
            m_spill_at += last;
            ::close(fd);
            return true;
        }
        // One change longer than a piece: read it whole.
        if (data.size() >= sp.bytes - m_spill_at)
            break;
        want *= 2;
    }
    ::close(fd);
    fail(db_error{"XX000", "the changes of the transaction at " + pg::format_lsn(c.lsn) + " do not read: " + sp.path});
    return false;
}

void walsender::send_change(const logical_change& c, uint64_t lsn)
{
    if (!c.rel)
        return;
    const logical_rel& rel = *c.rel;
    const published& p = publication_of(rel);
    const bool wanted = p.any && ((c.op == 'c' && p.insert) || (c.op == 'u' && p.update) || (c.op == 'd' && p.remove) ||
                                  (c.op == 't' && p.truncate));
    if (!wanted)
        return;
    // The row filters: an update whose old row passes and new one does not goes out as a delete, the other way round
    // as an insert, as Postgres' pgoutput_row_filter turns it.
    char op = c.op;
    if (op == 'c' && !passes(p, 0, c, 2))
        return;
    if (op == 'd' && !passes(p, 2, c, 1))
        return;
    if (op == 'u')
    {
        const bool was = c.before.empty() || passes(p, 1, c, 1), is = passes(p, 1, c, 2);
        if (!was && !is)
            return;
        op = was && is ? 'u' : was ? 'd' : 'c';
    }
    // The rows as text: the new row's columns, then the old row's, each an offset and length in m_text.
    const size_t ncol = rel.columns.size();
    m_text.clear();
    m_cols.assign(2 * ncol, {0, UINT32_MAX});
    const auto render = [&](std::string_view row, size_t base) {
        m_arena.clear();
        m_vals.assign(rel.types.size(), datum{});
        if (m_nulls_n < rel.types.size() + 1)
        {
            m_nulls_n = rel.types.size() + 1;
            m_nulls = std::make_unique<bool[]>(m_nulls_n);
        }
        std::span<bool> nulls(m_nulls.get(), rel.types.size());
        if (!decode_row(rel.types, row, rel.all, m_arena, m_vals, nulls, rel.missing.get()))
            return false;
        for (size_t i = 0; i < rel.types.size(); ++i)
        {
            const int at = rel.column_of[i];
            if (at < 0 || nulls[i])
                continue;
            const size_t from = m_text.size();
            to_text(rel.types[i], m_vals[i], m_text, &m_utc);
            m_cols[base + static_cast<size_t>(at)] = {static_cast<uint32_t>(from), static_cast<uint32_t>(m_text.size() - from)};
        }
        return true;
    };
    const bool full = rel.replica_identity == 'f';
    if ((op != 'd' && op != 't' && !render(c.after, 0)) || (op != 'c' && !c.before.empty() && !render(c.before, ncol)))
        return;
    std::vector<pg::tuple_value>& row = m_row;
    std::vector<pg::tuple_value>& old = m_old;
    const auto tuple = [&](size_t base, bool keys_only, std::vector<pg::tuple_value>& out) {
        out.clear();
        for (size_t i = 0; i < ncol; ++i)
        {
            if (!p.columns.empty() && !p.columns[i])
                continue;
            const auto [at, len] = m_cols[base + i];
            if (len == UINT32_MAX || (keys_only && !rel.columns[i].key))
                out.push_back({pg::tuple_value::kind::null, {}});
            else
                out.push_back({pg::tuple_value::kind::text, std::string_view(m_text).substr(at, len)});
        }
    };
    const uint32_t sx = m_streamed ? xid32(c.xid) : 0;
    // The transaction opens with its first change sent: Begin, or a block of a streamed one.
    if (m_streamed && !m_in_block)
    {
        pg::logical_writer{m_buf}.stream_start(xid32(c.xid), m_blocks == 0);
        xlog(lsn);
        m_in_block = true;
        ++m_blocks;
    }
    else if (!m_streamed && !m_begun)
    {
        pg::logical_writer{m_buf}.begin(lsn, c.ts_us - pg::pg_epoch_offset_us, xid32(c.xid));
        xlog(lsn);
        m_begun = true;
    }
    pg::logical_writer w{m_buf, sx};
    const auto told = m_told.find(rel.id);
    const bool tell = m_streamed ? !m_stream_told.count(rel.id) : told == m_told.end() || told->second != rel.version;
    if (tell)
    {
        pg::relation_info ri;
        ri.id = rel.id;
        ri.schema = rel.schema;
        ri.table = rel.table;
        ri.replica_identity = rel.replica_identity;
        for (size_t i = 0; i < ncol; ++i)
            if (p.columns.empty() || p.columns[i])
            {
                const auto& col = rel.columns[i];
                ri.columns.push_back({col.key, col.name, col.type_oid, col.typmod});
            }
        w.relation(ri);
        xlog(lsn);
        if (m_streamed)
            m_stream_told[rel.id] = rel.version;
        else
            m_told[rel.id] = rel.version;
    }
    switch (op)
    {
    case 'c':
        tuple(0, false, row);
        w.insert(rel.id, row);
        break;
    case 'u':
    {
        tuple(0, false, row);
        bool key_changed = false;
        if (!full && !c.before.empty())
            for (size_t i = 0; i < ncol && !key_changed; ++i)
                if (rel.columns[i].key)
                {
                    const auto [ba, bl] = m_cols[ncol + i];
                    const auto [aa, al] = m_cols[i];
                    key_changed = bl != al || (bl != UINT32_MAX && std::string_view(m_text).substr(ba, bl) !=
                                                                       std::string_view(m_text).substr(aa, al));
                }
        const char kind = c.before.empty() ? 0 : full ? 'O' : key_changed ? 'K' : 0;
        if (kind)
            tuple(ncol, kind == 'K', old);
        else
            old.clear();
        w.update(rel.id, kind, old, row);
        break;
    }
    case 'd':
        tuple(ncol, !full, old);
        w.remove(rel.id, full ? 'O' : 'K', old);
        break;
    case 't':
        w.truncate(std::span<const uint32_t>(&rel.id, 1), false, false);
        break;
    default:
        return;
    }
    xlog(lsn);
}

void walsender::pump()
{
    if (m_stopped || m_pumping)
        return;
    m_pumping = true;
    logical_log& log = m_e.logical();
    const std::weak_ptr<bool> alive = m_alive;
    while (!m_stopped && m_room())
    {
        // The ring holds every commit after log.from(); a stream behind it reads the log a segment at a time.
        const std::deque<logical_change>* src = nullptr;
        size_t at = 0;
        if (m_sent >= log.from())
        {
            m_cold.clear();
            m_cold_at = 0;
            src = &log.ring();
            at = static_cast<size_t>(std::upper_bound(src->begin(), src->end(), m_sent, [](uint64_t lsn, const logical_change& c) {
                                         return lsn < c.lsn;
                                     }) - src->begin());
            if (at == src->size())
                break;
        }
        else
        {
            while (!m_cold.empty() && m_cold.front().lsn <= m_sent)
                m_cold.pop_front();
            if (m_cold.empty())
            {
                const uint64_t was = m_cold_at;
                if (!read_cold())
                    return;   // ended: this sender may be gone
                if (m_cold.empty())
                {
                    // Nothing published up to where the log was read: the stream is there.
                    if (m_cold_at > was)
                        m_sent = std::max(m_sent, std::min(m_cold_at, log.from()));
                    if (m_cold_at >= log.from() || m_cold_at <= was)
                        m_sent = std::max(m_sent, log.from());
                    // A long stretch of the log with nothing to send goes on in the next turn of the loop.
                    m_e.later([this, alive] {
                        if (!alive.expired())
                            pump();
                    });
                    break;
                }
            }
            src = &m_cold;
        }
        const std::deque<logical_change>& q = *src;
        const uint64_t lsn = q[at].lsn;
        size_t end = at;
        while (end < q.size() && q[end].lsn == lsn)
            ++end;
        if (m_txn != lsn)
        {
            m_txn = lsn;
            m_txn_bytes = 0;
            m_entry = 0;
            m_begun = m_in_block = false;
            m_blocks = 0;
            m_spill_done = m_spill_at = 0;
            m_spill_part.clear();
            m_stream_told.clear();
            // A spilled transaction goes to a streaming subscriber in blocks before its commit, as Postgres streams one
            // past logical_decoding_work_mem.
            m_streamed = m_o.streaming && m_o.proto >= 2 && q[at].op == 'x';
        }
        bool paused = false;
        for (size_t k = at + m_entry; k < end && !paused && !m_stopped; ++k)
        {
            const logical_change& c = q[k];
            if (c.op == 'x')
            {
                while (m_spill_done < c.spill->count && !m_stopped)
                {
                    if (!m_room())
                    {
                        paused = true;
                        break;
                    }
                    if (m_spill_part.empty() && !read_spill(c))
                        return;   // ended: this sender may be gone
                    while (!m_spill_part.empty())
                    {
                        send_change(m_spill_part.front(), lsn);
                        m_spill_part.pop_front();
                        ++m_spill_done;
                    }
                    if (m_in_block)
                    {
                        pg::logical_writer{m_buf}.stream_stop();
                        xlog(lsn);
                        m_in_block = false;
                    }
                }
                if (paused || m_stopped)
                    break;
            }
            else
                send_change(c, lsn);
            ++m_entry;
            // A long transaction yields to the connection's room every so many changes.
            if ((m_entry & 255) == 0 && !m_room())
                paused = true;
        }
        if (paused || m_stopped || m_entry < end - at)
            break;
        // `lsn` stands for both the commit record's start and its end: one position per commit.
        if (m_slot)
        {
            replication_slot::counts& st = m_slot->stats;
            const bool big = q[at].op == 'x';
            ++st.total_txns;
            st.total_bytes += m_txn_bytes;
            st.spill_txns += big && !(m_streamed && m_blocks);
            st.stream_txns += m_streamed && m_blocks;
            st.stream_count += m_streamed ? m_blocks : 0;
            st.stream_bytes += m_streamed && m_blocks ? m_txn_bytes : 0;
        }
        m_txn_bytes = 0;
        if (m_streamed && m_blocks)
        {
            if (m_in_block)
            {
                pg::logical_writer{m_buf}.stream_stop();
                xlog(lsn);
            }
            pg::logical_writer{m_buf}.stream_commit(xid32(q[at].xid), lsn, lsn, q[at].ts_us - pg::pg_epoch_offset_us);
            xlog(lsn, true);
            for (const auto& [rel, v] : m_stream_told)
                m_told[rel] = v;
            m_last_us = now_us();
        }
        else if (m_begun)
        {
            pg::logical_writer{m_buf}.commit(lsn, lsn, q[at].ts_us - pg::pg_epoch_offset_us);
            xlog(lsn, true);
            m_last_us = now_us();
        }
        m_sent = lsn;
        m_txn = 0;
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
        uint64_t applied = 0, sent_at = 0;
        if (socketley::bytes::load_be64(body, 17, applied) && socketley::bytes::load_be64(body, 25, sent_at))
        {
            m_state.apply = applied;
            m_state.reply_us = static_cast<int64_t>(sent_at);
        }
        m_state.write = written;
        m_state.flush = flushed;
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
