#include "db_storage.h"
#include "db_twophase.h"
#include "db_slice.h"
#include "db_catalog.h"

#include <fcntl.h>
#include <malloc.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <optional>
#include <set>

#include "../../shared/persist/replaced_file_ring.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/disk_room.h"

namespace socketley::sql::db
{

namespace
{
uint64_t now_us()
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}
}   // namespace

namespace
{

// The catalog tree maps each other tree to its root under a key no encoded column can begin with (keys start 0x01
// or 0x02), so db_catalog's own rows in that tree never meet these.
std::string root_key(tree_id t)
{
    std::string k(1, '\0');
    socketley::bytes::append_be32(k, t);
    return k;
}

std::string root_row(page_no p)
{
    std::string r(4, '\0');
    std::memcpy(r.data(), &p, 4);
    return r;
}

// A bundle as the log holds it: the first commit_ts, then each commit's txid, changes, created and dropped trees, the
// next tree number, the loaded trees and the wall clock it was logged at.
std::string encode_bundle(const std::vector<db::commit>& commits, uint64_t first_ts, tree_id next_tree, uint64_t wall_us)
{
    std::string out;
    socketley::bytes::append_uvarint(out, first_ts);
    socketley::bytes::append_uvarint(out, commits.size());
    for (const db::commit& c : commits)
    {
        socketley::bytes::append_uvarint(out, c.txid);
        socketley::bytes::append_uvarint(out, c.changes.size());
        for (const change& x : c.changes)
        {
            socketley::bytes::append_uvarint(out, x.tree);
            socketley::bytes::append_uvarint(out, x.key.size());
            out += x.key;
            if (x.row)
            {
                socketley::bytes::append_uvarint(out, x.row->size() + 1);
                out += *x.row;
            }
            else
                socketley::bytes::append_uvarint(out, 0);
        }
        socketley::bytes::append_uvarint(out, c.created.size());
        for (const tree_id t : c.created)
            socketley::bytes::append_uvarint(out, t);
        socketley::bytes::append_uvarint(out, c.dropped.size());
        for (const tree_id t : c.dropped)
            socketley::bytes::append_uvarint(out, t);
    }
    // The next tree number, since ids are handed out as object ids too (a database's, a type's) that no commit creates.
    socketley::bytes::append_uvarint(out, next_tree);
    // The trees loaded whole, then after the wall clock the delta trees, each with its commit, root and pages as runs
    // of numbers.
    const auto trees = [&](std::vector<loaded_tree> db::commit::*which) {
        size_t n = 0;
        for (const db::commit& c : commits)
            n += (c.*which).size();
        socketley::bytes::append_uvarint(out, n);
        for (size_t i = 0; i < commits.size(); ++i)
            for (const loaded_tree& l : commits[i].*which)
            {
                socketley::bytes::append_uvarint(out, i);
                socketley::bytes::append_uvarint(out, l.tree);
                socketley::bytes::append_uvarint(out, l.root);
                std::vector<page_no> pages = l.pages;
                std::sort(pages.begin(), pages.end());
                std::vector<std::pair<page_no, uint64_t>> runs;
                for (const page_no p : pages)
                    if (!runs.empty() && runs.back().first + runs.back().second == p)
                        ++runs.back().second;
                    else
                        runs.emplace_back(p, 1);
                socketley::bytes::append_uvarint(out, runs.size());
                for (const auto& [first, n] : runs)
                {
                    socketley::bytes::append_uvarint(out, first);
                    socketley::bytes::append_uvarint(out, n);
                }
            }
    };
    trees(&db::commit::loaded);
    socketley::bytes::append_uvarint(out, wall_us);
    // A bundle with no delta trees and no feed ends here, as one written before they were carried.
    const bool feed = std::any_of(commits.begin(), commits.end(), [](const db::commit& c) { return !c.feed.empty(); });
    if (feed || std::any_of(commits.begin(), commits.end(), [](const db::commit& c) { return !c.deltas.empty(); }))
        trees(&db::commit::deltas);
    if (feed)
        for (const db::commit& c : commits)
        {
            socketley::bytes::append_uvarint(out, c.feed.size());
            out += c.feed;
        }
    return out;
}

bool decode_bundle(std::string_view b, std::vector<db::commit>& out, uint64_t& first_ts, tree_id& next_tree,
                   uint64_t* wall_us = nullptr)
{
    size_t at = 0;
    const auto num = [&](uint64_t& v) { return socketley::bytes::load_uvarint(b.data(), b.size(), at, v); };
    const auto bytes = [&](uint64_t n, std::string& s) {
        if (n > b.size() - at)
            return false;
        s.assign(b.substr(at, n));
        at += n;
        return true;
    };
    uint64_t n = 0;
    if (!num(first_ts) || !num(n) || n > b.size())
        return false;
    out.resize(n);
    for (db::commit& c : out)
    {
        uint64_t k = 0;
        if (!num(c.txid) || !num(k) || k > b.size())
            return false;
        c.changes.resize(k);
        for (change& x : c.changes)
        {
            uint64_t t = 0, kl = 0, rl = 0;
            if (!num(t) || t > UINT32_MAX || !num(kl) || !bytes(kl, x.key) || !num(rl))
                return false;
            x.tree = static_cast<tree_id>(t);
            if (rl)
            {
                std::string r;
                if (!bytes(rl - 1, r))
                    return false;
                x.row = std::move(r);
            }
        }
        for (std::vector<tree_id>* list : {&c.created, &c.dropped})
        {
            uint64_t m = 0;
            if (!num(m) || m > b.size())
                return false;
            list->resize(m);
            for (tree_id& t : *list)
            {
                uint64_t v = 0;
                if (!num(v) || v > UINT32_MAX)
                    return false;
                t = static_cast<tree_id>(v);
            }
        }
    }
    // A bundle written before the next tree number was carried ends here.
    next_tree = 0;
    uint64_t nt = 0;
    if (at < b.size() && (!num(nt) || nt > UINT32_MAX))
        return false;
    next_tree = static_cast<tree_id>(nt);
    const auto trees = [&](std::vector<loaded_tree> db::commit::*which) {
        uint64_t count = 0;
        if (!num(count) || count > b.size())
            return false;
        for (uint64_t k = 0; k < count; ++k)
        {
            uint64_t i = 0, t = 0, rt = 0, runs = 0;
            if (!num(i) || i >= out.size() || !num(t) || t > UINT32_MAX || !num(rt) || rt > UINT32_MAX || !num(runs) ||
                runs > b.size())
                return false;
            loaded_tree l;
            l.tree = static_cast<tree_id>(t);
            l.root = static_cast<page_no>(rt);
            for (uint64_t r = 0; r < runs; ++r)
            {
                uint64_t first = 0, n = 0;
                if (!num(first) || !num(n) || first > UINT32_MAX || n > UINT32_MAX - first)
                    return false;
                for (uint64_t p = first; p < first + n; ++p)
                    l.pages.push_back(static_cast<page_no>(p));
            }
            (out[i].*which).push_back(std::move(l));
        }
        return true;
    };
    if (at < b.size() && !trees(&db::commit::loaded))
        return false;
    // A bundle written before the wall clock was carried ends before it.
    uint64_t wall = 0;
    if (at < b.size() && !num(wall))
        return false;
    if (wall_us)
        *wall_us = wall;
    if (at < b.size() && !trees(&db::commit::deltas))
        return false;
    if (at < b.size())
        for (db::commit& c : out)
        {
            uint64_t n = 0;
            if (!num(n) || !bytes(n, c.feed))
                return false;
        }
    return at == b.size();
}

std::string inflight_key(tree_id t, std::string_view key)
{
    std::string k;
    socketley::bytes::append_be32(k, t);
    k += key;
    return k;
}

bool change_before(const change& a, tree_id t, std::string_view key)
{
    return a.tree != t ? a.tree < t : std::string_view(a.key) < key;
}

// The first change of `changes` at or after (t, key), which are in (tree, key) order.
std::vector<change>::const_iterator change_at(const std::vector<change>& changes, tree_id t, std::string_view key)
{
    return std::lower_bound(changes.begin(), changes.end(), key,
                            [t](const change& a, std::string_view k) { return change_before(a, t, k); });
}

}   // namespace

bool bundle_wall_us(std::string_view bundle, uint64_t& wall_us)
{
    std::vector<db::commit> commits;
    uint64_t first = 0;
    tree_id next = 0;
    return decode_bundle(bundle, commits, first, next, &wall_us);
}

// A scan of one tree at one snapshot: its root found in the catalog first, then btree's cursor.
class disk_cursor final : public cursor
{
public:
    disk_cursor(disk_store& s, root at, uint64_t version, tree_id t, std::string from, bool reverse)
        : m_s(s), m_at(at), m_version(version), m_tree(t), m_from(std::move(from)), m_reverse(reverse) {}

    step next(std::string_view& key, row_view& row) override
    {
        if (const step st = open(); st != step::row)
            return st;
        uint64_t ts = 0;
        const step st = m_s.settled(m_inner->next(m_key, m_row, ts, m_missing));
        if (st == step::row)
        {
            key = m_key;
            row = {m_row, ts};
        }
        return st;
    }

    step next_run(row_run& out, size_t max) override
    {
        out.n = 0;
        if (const step st = open(); st != step::row)
            return st;
        return m_s.settled(m_inner->next_run(out, max, m_key, m_row, m_missing));
    }

    bool next_cells(cell_run& out, size_t max, step& st) override
    {
        out.n = 0;
        if ((st = open()) == step::row)
            st = m_s.settled(m_inner->next_cells(out, max, m_missing));
        return true;
    }

    void took(size_t k) override { m_inner->took(k); }

    void when_ready(std::function<void()> ready) override { m_s.bring(m_missing, std::move(ready)); }

private:
    // The store still whole and the tree's cursor made: `step::row`.
    step open()
    {
        if (!m_s.m_broken.empty())
            return step::error;
        if (m_s.m_reader)
            m_s.m_reader->reading(m_version);
        if (!m_inner)
        {
            page_no rt = m_at.catalog_page;
            if (m_tree != catalog_tree)
            {
                const step st = m_s.settled(m_s.root_of(m_at.catalog_page, m_tree, rt, m_missing));
                if (st != step::row)
                    return st;
            }
            m_inner = std::make_unique<btree::cursor>(m_s.src(), rt, m_from, m_reverse);
        }
        return step::row;
    }

    disk_store& m_s;
    root m_at;
    uint64_t m_version;
    tree_id m_tree;
    std::string m_from;
    bool m_reverse;
    std::unique_ptr<btree::cursor> m_inner;
    std::string m_key, m_row;
    page_no m_missing{0};
};

disk_store::disk_store() = default;

disk_store::~disk_store()
{
    *m_alive = false;
    close();
}

bool disk_store::open(const options& o, socketley::file_io* io, std::string& why)
{
    m_opts = o;
    if (::mkdir(o.dir.c_str(), 0700) != 0 && errno != EEXIST)
        return why = o.dir + ": " + std::strerror(errno), false;
    m_control_path = o.dir + "/control";
    control c;
    bool exists = false;
    if (!read_control(m_control_path, c, exists, why))
        return false;
    m_pool = std::make_unique<buffer_pool>(o.cache_bytes);
    if (o.shared_frames)
    {
        m_shared = std::make_unique<shared_pages>();
        if (!m_shared->create(o.shared_frames, why))
            return false;
        if (o.shard >= shared_pages::max_shards)
            return why = "shard " + std::to_string(o.shard) + " has no slot in the shared pages", false;
        m_shared->be_shard(o.shard);
        m_pool->share(m_shared.get());
    }
    if (!m_pool->open(o.dir + "/data", c.file_pages, c.free, nullptr, why))
        return false;
    if (!exists)
    {
        // A new database: an empty catalog tree, made durable by the first checkpoint below.
        c.at = root{btree::create(*m_pool, 0), 0, 0};
        m_pool->take_fresh();
    }
    m_versions = std::make_unique<versions>(c.at);
    m_versions->checkpointed(1);
    m_next_tree = c.next_tree;
    m_next_ts = c.at.commit_ts + 1;
    m_working = c.at;
    m_ckpt_lsn = c.at.lsn;
    // Recovery: every bundle after the checkpoint applied in order, the pages read at once (the ring comes after).
    uint64_t end = 0;
    std::string fail;
    // Recovery stays within the cache as tick() keeps a running store: dirty pages over the bound written early,
    // clean ones evicted, between spans and bundles only, as a span needs the pages its tries read.  Without it a
    // commit of 200k rows replayed at --cache 64M held 823 MB.
    const auto spans_done = [&] {
        size_t n = 0;
        if (m_partial)
            for (const auto& [t, d] : m_partial->done)
                n += d;
        return n;
    };
    // A page whose early write fails stays dirty in memory, as in a running store: on a full disk the database still
    // opens, read-only once its checkpoint fails too.
    bool early_failed = false;
    const auto within_bound = [&] {
        if (m_pool->resident() <= m_pool->frames_bound())
            return;
        // An eighth of the bound written beyond what is over, so the dirty pages are walked once per that many.
        if (const size_t over = m_pool->trim(); over && !early_failed)
        {
            const std::vector<page_no> d = m_pool->dirty();
            for (size_t i = 0; i < over + m_pool->frames_bound() / 8 && i < d.size() && !early_failed; ++i)
                m_pool->write(d[i], [&](bool ok) { early_failed = !ok; });
            m_pool->trim();
        }
    };
    // On a node of a cluster the log is the Raft group's: it gives the entries after the checkpoint as they commit.
    if (o.replicated)
        m_seen_index = c.at.lsn;
    // The pages of the loads the log's commits carry, on the disk before their commits were: none is handed out by
    // the bundles replayed before them.
    if (!o.replicated)
    {
        std::vector<page_no> held;
        uint64_t scanned = 0;
        std::string scan_why;
        const bool ok = wal::replay(
            o.dir + "/wal", c.at.lsn,
            [&](uint64_t, std::string_view bundle) {
                std::vector<db::commit> commits;
                uint64_t first = 0;
                tree_id next = 0;
                if (!decode_bundle(bundle, commits, first, next))
                    return;
                for (const db::commit& cm : commits)
                {
                    for (const loaded_tree& l : cm.loaded)
                        held.insert(held.end(), l.pages.begin(), l.pages.end());
                    for (const loaded_tree& l : cm.deltas)
                        held.insert(held.end(), l.pages.begin(), l.pages.end());
                }
            },
            scanned, scan_why);
        if (ok)
            m_pool->reserve(held);
    }
    const bool replayed = o.replicated || wal::replay(
        o.dir + "/wal", c.at.lsn,
        [&](uint64_t lsn, std::string_view bundle) {
            if (!fail.empty())
                return;
            std::vector<db::commit> commits;
            uint64_t first = 0;
            tree_id next = 0;
            if (!decode_bundle(bundle, commits, first, next))
            {
                fail = "the bundle before log position " + std::to_string(lsn) + " does not decode";
                return;
            }
            std::vector<uint64_t> ts(commits.size());
            for (size_t i = 0; i < ts.size(); ++i)
                ts[i] = first + i;
            size_t done = 0;
            for (int tries = 0;; ++tries)
            {
                root out;
                std::vector<page_no> missing;
                std::string w;
                if (apply_bundle(m_working, commits, ts, lsn, out, missing, w))
                {
                    m_working = out;
                    break;
                }
                if (!w.empty() || tries > 1000000)
                {
                    fail = w.empty() ? std::string("recovery found no end of pages to read") : w;
                    return;
                }
                if (const size_t now = spans_done(); now != done)
                {
                    done = now;
                    within_bound();
                }
                for (const page_no p : missing)
                    m_pool->fetch(p, [&](bool ok, const std::string& e) {
                        if (!ok)
                            fail = e;
                    });
                if (!fail.empty())
                    return;
            }
            // As pump() publishes: pages made since the checkpoint and replaced again are free at once, no one reads them.
            const uint64_t version = m_versions->current_version() + 1;
            for (const page_no p : m_pool->take_fresh())
                note_born(p, version);
            std::vector<page_no> replaced = m_pool->take_replaced(), young;
            std::erase_if(replaced, [&](page_no p) {
                if (!m_born.count(p))
                    return false;
                young.push_back(p);
                return true;
            });
            m_versions->publish(m_working, std::move(replaced), std::move(young));
            collect();
            within_bound();
            m_next_version = m_versions->current_version() + 1;
            m_next_ts = std::max(m_next_ts, ts.empty() ? m_next_ts : ts.back() + 1);
            m_next_tree = std::max(m_next_tree, next);
            for (const db::commit& cm : commits)
                for (const tree_id t : cm.created)
                    m_next_tree = std::max<tree_id>(m_next_tree, t + 1);
        },
        end, why);
    if (!replayed)
        return false;
    if (!fail.empty())
        return why = "recovery of " + o.dir + ": " + fail, false;
    m_next_version = m_versions->current_version() + 1;
    if (!o.replicated && !m_wal.open(o.dir + "/wal", end, nullptr, why))
        return false;
    m_wal.keep_for_slots(o.keep_for_slots);
    // The state recovered goes into `control` before anything new comes, so a second crash starts from it.
    if (!exists || m_versions->current_version() > 1)
    {
        bool ok = false;
        checkpoint([&](bool r) { ok = r; });
        // On a full disk the recovered state is served read-only; the log keeps it for the next start.
        if (!ok && m_full.empty())
            return why = "the first checkpoint of " + o.dir + " failed" + (m_broken.empty() ? "" : ": " + m_broken), false;
    }
    m_io = io;
    m_pool->set_io(io);
    if (io && !o.replicated && !m_wal.open(o.dir + "/wal", m_wal.end(), io, why))
        return false;
    m_wal.set_lazy(!o.sync_each_commit);
    show_published();
    return true;
}

bool disk_store::open_mirror(const std::string& dir, int pages_fd, uint32_t shard, std::string& why)
{
    m_opts.dir = dir;
    m_shared = std::make_unique<shared_pages>();
    if (!m_shared->attach(pages_fd, why))
        return false;
    if (shard >= shared_pages::max_shards)
        return why = "shard " + std::to_string(shard) + " has no slot in the shared pages", false;
    m_shared->be_shard(shard);
    const int fd = ::open((dir + "/data").c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return why = dir + "/data: " + std::strerror(errno), false;
    m_reader = std::make_unique<shared_reader>(*m_shared, fd, shard);
    return true;
}

bool disk_store::failure(std::string& sqlstate, std::string& message)
{
    if (!m_reader)
        return false;
    if (m_reader->owner_held())
    {
        sqlstate = needs_owner_state;
        message = "a page the owning shard holds";
        return true;
    }
    if (m_reader->error().empty())
        return false;
    sqlstate = "XX001";
    message = m_reader->error();
    return true;
}

void disk_store::warm(const std::vector<page_no>& pages)
{
    if (!m_pool || m_reader)
        return;
    for (const page_no p : pages)
        if (p && p < m_pool->file_pages())
            m_pool->fetch(p, [](bool, const std::string&) {});
}

void disk_store::show_published()
{
    if (m_shared)
        m_shared->publish(m_versions->current(), m_versions->current_version(), m_catalog_gen, m_schema_gen);
}

bool disk_store::all_read_from(uint64_t version) const
{
    const uint64_t mine = m_versions ? m_versions->oldest_pinned_version() : 0;
    const uint64_t theirs = m_shared ? m_shared->oldest_pin() : 0;
    return (mine == 0 || mine >= version) && (theirs == 0 || theirs >= version);
}

void disk_store::collect()
{
    if (!m_versions)
        return;
    std::vector<page_no> freed;
    m_versions->collect(freed, m_shared ? m_shared->oldest_pin() : 0);
    release_pages(freed);
}

void disk_store::release_pages(const std::vector<page_no>& freed)
{
    if (freed.empty())
        return;
    // A young page freed is no longer made since the checkpoint: the control lists it as free once, from the pool.
    for (const page_no p : freed)
        m_born.erase(p);
    m_pool->release(freed);
}

void disk_store::close()
{
    m_reader.reset();
    for (auto& j : m_jobs)
        if (j->done)
            j->done(false, {});
    m_jobs.clear();
    m_wal.close();
    if (m_pool)
        m_pool->close();
}

void disk_store::release(uint64_t epoch)
{
    if (m_reader)
        return m_reader->give_back(epoch);
    if (!m_versions)
        return;
    m_versions->unpin(epoch);
    std::vector<page_no> freed;
    m_versions->collect(freed, m_shared ? m_shared->oldest_pin() : 0);
    release_pages(freed);
}

snapshot disk_store::latest()
{
    if (m_reader)
    {
        shared_pages::published pb;
        if (!m_reader->take(pb))
            return make_snapshot(root{}, 0);
        m_taken_gen = pb.catalog_gen;
        m_taken_schema_gen = pb.schema_gen;
        return make_snapshot(pb.r, pb.version);
    }
    return make_snapshot(m_versions->current(), m_versions->pin());
}

snapshot disk_store::taken_at(const shared_pages::published& v)
{
    if (!m_reader || !m_reader->take_at(v))
        return make_snapshot(root{}, 0);
    return make_snapshot(v.r, v.version);
}

snapshot disk_store::taken_at(const root& r, uint64_t version)
{
    // The owner: a state a mirror read, while no page it reaches was freed.
    if (!m_reader)
        return m_versions && m_versions->pin_at(version, r.commit_ts) ? make_snapshot(r, version) : snapshot{};
    shared_pages::published v;
    v.r = r;
    v.version = version;
    return taken_at(v);
}

bool disk_store::shown_at(uint64_t version, uint64_t& schema_gen) const
{
    // Only a published version: the pages it reaches are mapped for the other shards.
    if (!m_shared || m_reader)
        return false;
    const shared_pages::published pb = m_shared->read_root();
    if (pb.version != version)
        return false;
    schema_gen = pb.schema_gen;
    return true;
}

void disk_store::bring(page_no p, std::function<void()> then)
{
    // Page 0 is no page of a tree: a cursor asked before it waited for anything has nothing to bring.
    if (!p)
    {
        if (then)
            then();
        return;
    }
    m_pool->fetch(p, [this, then = std::move(then), alive = std::weak_ptr<bool>(m_alive)](bool ok, const std::string& why) {
        if (!alive.lock())
            return;
        if (!ok && m_broken.empty())
            m_broken = why;
        if (then)
            then();
    });
}

step disk_store::root_of(page_no catalog, tree_id t, page_no& out, page_no& missing)
{
    std::string row;
    uint64_t ts = 0;
    const step st = btree::get(src(), catalog, root_key(t), row, ts, missing);
    if (st != step::row)
        return st;
    if (row.size() != 4)
        return step::error;
    std::memcpy(&out, row.data(), 4);
    return step::row;
}

step disk_store::get(const snapshot& s, tree_id t, std::string_view key, row_view& out, std::function<void()> ready)
{
    if (!m_broken.empty())
        return step::error;
    if (m_reader)
        m_reader->reading(epoch_of(s));
    page_no rt = s.at().catalog_page, missing = 0;
    if (t != catalog_tree)
    {
        const step st = settled(root_of(s.at().catalog_page, t, rt, missing));
        if (st == step::wait)
            bring(missing, std::move(ready));
        if (st != step::row)
            return st;
    }
    uint64_t ts = 0;
    const step st = settled(btree::get(src(), rt, key, m_row, ts, missing));
    if (st == step::wait)
        bring(missing, std::move(ready));
    if (st == step::row)
        out = {m_row, ts};
    return st;
}

step disk_store::tree_pages(const snapshot& s, tree_id t, uint64_t& pages, std::function<void()> ready)
{
    pages = 0;
    if (!m_broken.empty())
        return step::error;
    if (m_reader)
        m_reader->reading(epoch_of(s));
    page_no rt = s.at().catalog_page, missing = 0;
    if (t != catalog_tree)
    {
        const step st = settled(root_of(s.at().catalog_page, t, rt, missing));
        if (st == step::wait)
            bring(missing, std::move(ready));
        if (st != step::row)
            return st;
    }
    if (btree::count_pages(src(), rt, pages, missing))
        return step::row;
    if (m_reader)
        return step::error;
    bring(missing, std::move(ready));
    return step::wait;
}

step disk_store::split_keys(const snapshot& s, tree_id t, size_t want, std::vector<std::string>& out,
                              std::function<void()> ready)
{
    out.clear();
    if (!m_broken.empty())
        return step::error;
    if (m_reader)
        m_reader->reading(epoch_of(s));
    page_no rt = 0, missing = 0;
    const step st = settled(root_of(s.at().catalog_page, t, rt, missing));
    if (st == step::wait)
        bring(missing, std::move(ready));
    if (st == step::end)
        return step::row;   // not durable yet: one range
    if (st != step::row)
        return st;
    if (btree::split_keys(src(), rt, want, out, missing))
        return step::row;
    if (m_reader)
        return step::error;
    bring(missing, std::move(ready));
    return step::wait;
}

std::unique_ptr<cursor> disk_store::scan(const snapshot& s, tree_id t, std::string_view from, bool reverse)
{
    return std::make_unique<disk_cursor>(*this, s.at(), epoch_of(s), t, std::string(from), reverse);
}

step disk_store::newest_ts(tree_id t, std::string_view key, uint64_t& commit_ts, std::function<void()> ready)
{
    if (m_reader)
        return step::error;   // a writer's question, which no mirror is asked
    uint64_t newest = 0;
    if (const auto it = m_inflight.find(inflight_key(t, key)); it != m_inflight.end())
        newest = it->second.commit_ts;
    for (const inflight_run& r : m_inflight_runs)
    {
        const auto& ch = r.j->commits[r.i].changes;
        if (const auto x = change_at(ch, t, key); x != ch.end() && x->tree == t && x->key == key)
            newest = std::max(newest, r.j->ts[r.i]);
    }
    if (newest)
    {
        commit_ts = newest;
        return step::row;
    }
    const root& at = m_versions->current();
    page_no rt = at.catalog_page, missing = 0;
    if (t != catalog_tree)
    {
        const step st = root_of(at.catalog_page, t, rt, missing);
        if (st == step::wait)
            bring(missing, std::move(ready));
        if (st == step::end)
            commit_ts = 0;
        if (st != step::row)
            return st == step::end ? step::row : st;
    }
    std::string row;
    const step st = btree::get(*m_pool, rt, key, row, commit_ts, missing);
    if (st == step::wait)
        bring(missing, std::move(ready));
    if (st == step::end)
    {
        commit_ts = 0;
        return step::row;
    }
    return st;
}

tree_id disk_store::new_tree()
{
    return m_next_tree++;
}

void disk_store::note_born(page_no p, uint64_t version)
{
    m_born[p] = version;
}

bool disk_store::apply_bundle(const root& base, const std::vector<db::commit>& commits, const std::vector<uint64_t>& ts,
                              uint64_t lsn, root& out, std::vector<page_no>& missing, std::string& why)
{
    std::vector<const db::commit*> each;
    for (const db::commit& c : commits)
        each.push_back(&c);
    return apply_bundle(base, each, ts, lsn, out, missing, why);
}

bool disk_store::apply_bundle(const root& base, const std::vector<const db::commit*>& commits,
                              const std::vector<uint64_t>& ts, uint64_t lsn, root& out, std::vector<page_no>& missing,
                              std::string& why)
{
    // A walk of a dropped tree holds for the state it began in alone.
    if (m_drop_base != base.catalog_page)
    {
        m_drop_walks.clear();
        m_drop_base = base.catalog_page;
    }
    const page_no catalog = base.catalog_page;
    if (!m_partial || m_partial->lsn != lsn || m_partial->base_catalog != catalog)
    {
        // Every tree's changes in key order, a later commit's change of a key winning over an earlier one's.
        // Views into the commits, which outlive the apply: a load of millions of rows is not copied once more.
        std::map<tree_id, std::vector<tree_change>> by_tree;
        m_partial = std::make_unique<partial>();
        m_partial->lsn = lsn;
        m_partial->base_catalog = catalog;
        for (size_t i = 0; i < commits.size(); ++i)
        {
            for (const change& x : commits[i]->changes)
                by_tree[x.tree].push_back({x.key, x.row ? &*x.row : nullptr, ts[i]});
            m_partial->created.insert(commits[i]->created.begin(), commits[i]->created.end());
            m_partial->dropped.insert(commits[i]->dropped.begin(), commits[i]->dropped.end());
            for (const loaded_tree& l : commits[i]->loaded)
                m_partial->loaded[l.tree] = &l;
            for (const loaded_tree& d : commits[i]->deltas)
                m_partial->deltas[d.tree].emplace_back(&d, ts[i]);
        }
        for (const tree_id t : m_partial->dropped)
            m_partial->deltas.erase(t);
        // A tree with delta trees alone is changed all the same: its root row is written.
        for (const auto& [t, d] : m_partial->deltas)
            m_partial->changes[t];
        for (const tree_id t : m_partial->dropped)
            if (t != catalog_tree)
                by_tree.erase(t);
        // A load's or a rewrite's changes come in key order already: sorted only when they do not.
        for (auto& [t, v] : by_tree)
        {
            const auto before = [](const tree_change& a, const tree_change& b) { return a.key < b.key; };
            if (std::adjacent_find(v.begin(), v.end(), [](const tree_change& a, const tree_change& b) {
                    return !(a.key < b.key);
                }) != v.end())
            {
                std::stable_sort(v.begin(), v.end(), before);
                // Of a key's changes the last, the latest commit's.
                size_t w = 0;
                for (size_t r = 0; r < v.size(); ++r)
                {
                    if (w && v[w - 1].key == v[r].key)
                        v[w - 1] = v[r];
                    else
                        v[w++] = v[r];
                }
                v.resize(w);
            }
            m_partial->changes[t] = std::move(v);
        }
        // A tree made in the batch starts empty: nothing to read.
        for (const tree_id t : m_partial->created)
            if (!m_partial->dropped.count(t) && !m_partial->loaded.count(t))
                m_partial->roots[t] = btree::create(*m_pool, lsn);
        // A loaded tree starts from its load's root; one dropped again gives its pages back.
        for (const auto& [t, l] : m_partial->loaded)
            if (m_partial->dropped.count(t))
                for (const page_no p : l->pages)
                    m_pool->replaced(p);
            else
                m_partial->roots[t] = l->root;
    }
    partial& ps = *m_partial;
    const auto failed = [&](std::string w) {
        m_partial.reset();
        why = std::move(w);
        return false;
    };
    // Each tree a span at a time: a span's pages read, then the span applied; the first span whose pages are out
    // stops that tree, and the others go on, so one round of reads serves them all.
    const size_t span = std::max<size_t>(16, m_pool->frames_bound() / 8);
    std::vector<std::string> keys, cells;   // a delta span's, reused by the next
    std::vector<tree_change> changes;
    // A running store stops between spans while the pool stands a quarter over its bound, for pump() to write first.
    const size_t bound = m_pool->frames_bound();
    bool paused = false;
    const auto over_bound = [&] {
        return m_io && !m_pause_off && m_pool->resident() > bound + bound / 4 && m_pool->trim() > bound / 8;
    };
    // A running store also stops between spans past the turn's budget: raft's heartbeats and the sessions go between.
    const turn_slice slice;
    const auto over_budget = [&] { return m_io && slice.over() && (m_apply_yield = true); };
    for (auto& [t, v] : ps.changes)
    {
        if (t == catalog_tree)
            continue;
        if (paused)
            break;
        if (!ps.roots.count(t))
        {
            page_no rt = 0, miss = 0;
            const step st = root_of(catalog, t, rt, miss);
            if (st == step::wait)
            {
                missing.push_back(miss);
                continue;
            }
            if (st != step::row)
                return failed("a change of tree " + std::to_string(t) + ", which does not exist");
            ps.roots[t] = rt;
        }
        // Its delta trees first, each read a span at a time from its own pages.
        if (const auto d = ps.deltas.find(t); d != ps.deltas.end())
        {
            size_t& at = ps.delta_at[t];
            bool stop = false;
            while (at < d->second.size() && !stop)
            {
                if (over_bound() || over_budget())
                {
                    paused = true;
                    break;
                }
                const auto [dt, dts] = d->second[at];
                std::string& from = ps.delta_from[t];
                btree::cursor cur(*m_pool, dt->root, from, false);
                size_t n = 0;
                bool end = false;
                while (n < span)
                {
                    // The strings of the span before are written over, so a row costs no allocation of its own.
                    if (n == keys.size())
                    {
                        keys.emplace_back();
                        cells.emplace_back();
                    }
                    std::string& k = keys[n];
                    std::string& r = cells[n];
                    uint64_t cts = 0;
                    page_no miss = 0;
                    const step st = cur.next(k, r, cts, miss);
                    if (st == step::wait)
                    {
                        missing.push_back(miss);
                        stop = true;
                        break;
                    }
                    if (st != step::row)
                    {
                        end = true;
                        break;
                    }
                    if (r.empty() || (r[0] != spill_row && r[0] != spill_deleted))
                        return failed("a cell of a delta tree of tree " + std::to_string(t) + " does not read");
                    ++n;
                }
                if (stop)
                    break;
                std::vector<tree_change>& s = changes;
                s.clear();
                for (size_t i = 0; i < n; ++i)
                {
                    const bool row = cells[i][0] == spill_row;
                    cells[i].erase(0, 1);
                    s.push_back({keys[i], row ? &cells[i] : nullptr, dts});
                }
                const size_t before = missing.size();
                btree::missing(*m_pool, ps.roots[t], s, missing);
                if (missing.size() != before)
                    break;
                if (!s.empty())
                {
                    page_no nr = 0;
                    std::string w;
                    if (!btree::apply(*m_pool, ps.roots[t], s, lsn, nr, w))
                        return failed(std::move(w));
                    ps.roots[t] = nr;
                }
                if (end)
                {
                    ++at;
                    from.clear();
                }
                else
                {
                    from = keys[n - 1];
                    from.push_back('\0');
                }
            }
            if (at < d->second.size())
                continue;
        }
        size_t& done = ps.done[t];
        while (done < v.size())
        {
            if (over_bound() || over_budget())
            {
                paused = true;
                break;
            }
            const std::span<const tree_change> s(v.data() + done, std::min(span, v.size() - done));
            const size_t before = missing.size();
            btree::missing(*m_pool, ps.roots[t], s, missing);
            if (missing.size() != before)
                break;
            page_no nr = 0;
            std::string w;
            if (!btree::apply(*m_pool, ps.roots[t], s, lsn, nr, w))
                return failed(std::move(w));
            ps.roots[t] = nr;
            done += s.size();
        }
    }
    // Paused with no page to read: false with `missing` and `why` empty.
    if (paused && missing.empty())
        return false;
    // The trees dropped, and the empty trees a load replaced, walked for their pages.
    std::vector<tree_id> walked(ps.dropped.begin(), ps.dropped.end());
    for (const auto& [t, l] : ps.loaded)
        if (!ps.created.count(t) && !ps.dropped.count(t))
            walked.push_back(t);
    for (const tree_id t : walked)
    {
        page_no rt = 0, miss = 0;
        const step st = root_of(catalog, t, rt, miss);
        if (st == step::wait)
        {
            missing.push_back(miss);
            continue;
        }
        if (st != step::row)
            continue;   // dropped before it was ever made durable: nothing to free
        drop_walk& w = m_drop_walks[rt];
        if (w.all.empty() && w.todo.empty())
            w.todo.push_back(rt);
        btree::gather(*m_pool, w.todo, w.all, missing);
    }
    // The catalog's changes: each tree's root row, the catalog tree's own rows.
    std::vector<std::string> root_keys;
    std::set<tree_id> mapped;
    for (const auto& [t, v] : ps.changes)
        if (t != catalog_tree)
            mapped.insert(t);
    mapped.insert(ps.created.begin(), ps.created.end());
    mapped.insert(ps.dropped.begin(), ps.dropped.end());
    for (const auto& [t, l] : ps.loaded)
        mapped.insert(t);
    std::vector<tree_change> probe;
    for (const tree_id t : mapped)
        root_keys.push_back(root_key(t));
    for (const auto& k : root_keys)
        probe.push_back({k, nullptr, 0});
    btree::missing(*m_pool, catalog, probe, missing);
    const auto own = ps.changes.find(catalog_tree);
    if (own != ps.changes.end())
        btree::missing(*m_pool, catalog, own->second, missing);
    if (!missing.empty())
    {
        std::sort(missing.begin(), missing.end());
        missing.erase(std::unique(missing.begin(), missing.end()), missing.end());
        return false;
    }
    // Now the catalog.
    std::map<std::string, std::optional<std::string>> cat;
    const uint64_t last_ts = ts.empty() ? base.commit_ts : ts.back();
    for (const tree_id t : ps.created)
        if (!ps.dropped.count(t))
            cat[root_key(t)] = root_row(ps.roots[t]);
    for (const auto& [t, v] : ps.changes)
        if (t != catalog_tree)
            cat[root_key(t)] = root_row(ps.roots[t]);
    for (const auto& [t, l] : ps.loaded)
        if (!ps.dropped.count(t))
        {
            cat[root_key(t)] = root_row(ps.roots[t]);
            page_no rt = 0, miss = 0;
            if (!ps.created.count(t) && root_of(catalog, t, rt, miss) == step::row)
                if (const auto w = m_drop_walks.find(rt); w != m_drop_walks.end())
                {
                    for (const page_no p : w->second.all)
                        m_pool->replaced(p);
                    m_drop_walks.erase(w);
                }
        }
    for (const tree_id t : ps.dropped)
    {
        page_no rt = 0, miss = 0;
        if (!ps.created.count(t) && root_of(catalog, t, rt, miss) == step::row)
            if (const auto w = m_drop_walks.find(rt); w != m_drop_walks.end())
            {
                for (const page_no p : w->second.all)
                    m_pool->replaced(p);
                m_drop_walks.erase(w);
            }
        cat[root_key(t)] = std::nullopt;
    }
    // The catalog tree's own rows go with the root rows, all sorted together.
    std::map<std::string, std::pair<std::optional<std::string>, uint64_t>> merged;
    for (auto& [k, r] : cat)
        merged[k] = {r, last_ts};
    if (own != ps.changes.end())
        for (const tree_change& c : own->second)
            merged[std::string(c.key)] = {c.row ? std::optional<std::string>(*c.row) : std::nullopt, c.commit_ts};
    std::vector<tree_change> cv;
    for (auto& [k, p] : merged)
        cv.push_back({k, p.first ? &*p.first : nullptr, p.second});
    page_no new_catalog = catalog;
    std::string w;
    if (!btree::apply(*m_pool, catalog, cv, lsn, new_catalog, w))
        return failed(std::move(w));
    out = root{new_catalog, last_ts, lsn};
    // A delta tree's pages are read by no one after its apply, and free once a checkpoint holds it.
    for (const auto& [t, d] : ps.deltas)
        for (const auto& [dt, dts] : d)
            for (const page_no p : dt->pages)
                m_pool->replaced(p);
    m_drop_walks.clear();
    m_partial.reset();
    return true;
}

void disk_store::commit(std::vector<db::commit> commits, std::function<void(bool, std::vector<uint64_t>)> done)
{
    if (m_reader)
        return done(false, {});
    if (commits.empty())
        return done(m_broken.empty(), {});
    if (!m_broken.empty() || !m_full.empty())
        return done(false, {});
    auto j = std::make_shared<job>();
    j->ts.resize(commits.size());
    for (uint64_t& t : j->ts)
        t = m_next_ts++;
    std::string why;
    // The wall clock a restore to a point in time cuts the log at; only an archived log is ever cut so.
    const uint64_t wall = m_opts.archived ? static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                                std::chrono::system_clock::now().time_since_epoch()).count())
                                          : 0;
    if (m_opts.replicated)
    {
        // Durable once most nodes hold it: committed() says so, when the group commits it in this term.
        std::string state;
        if (!m_opts.replicated->propose(encode_bundle(commits, j->ts.front(), m_next_tree, wall), j->lsn, j->term, state,
                                        why))
        {
            m_refusal_state = std::move(state);
            m_refusal_message = std::move(why);
            done(false, {});
            m_refusal_state.clear();
            return;
        }
    }
    else
        j->lsn = m_wal.append(encode_bundle(commits, j->ts.front(), m_next_tree, wall), why);
    j->logged_us = now_us();
    if (!j->lsn)
    {
        refused(why);
        done(false, {});
        return;
    }
    j->commits = std::move(commits);
    for (size_t i = 0; i < j->commits.size(); ++i)
    {
        const std::vector<change>& ch = j->commits[i].changes;
        if (ch.size() >= inflight_run_min && std::adjacent_find(ch.begin(), ch.end(), [](const change& a, const change& b) {
                                                 return !change_before(a, b.tree, b.key);
                                             }) == ch.end())
        {
            m_inflight_runs.push_back(inflight_run{j.get(), i});
            continue;
        }
        for (const change& x : ch)
            m_inflight[inflight_key(x.tree, x.key)] = inflight{j->ts[i], j->lsn, &x.row};
    }
    j->done = std::move(done);
    m_jobs.push_back(j);
    if (m_opts.replicated) {}
    else if (!m_opts.sync_each_commit)
        j->durable = true;
    else
        m_wal.when_durable([this, j, alive = std::weak_ptr<bool>(m_alive)](bool ok) {
            if (!alive.lock())
                return;
            if (!ok)
            {
                fail_all(m_wal.error().empty() ? std::string("the log could not be synced") : m_wal.error());
                return;
            }
            j->durable = true;
            m_log_to_durable_us += now_us() - j->logged_us;
            pump();
        });
    pump();
}

void disk_store::pending(tree_id t, std::string_view prefix, bool exact,
                         const std::function<bool(const pending_row&)>& each)
{
    const std::string from = inflight_key(t, prefix);
    const auto in = [&](std::string_view k) { return exact ? k == prefix : k.starts_with(prefix); };
    if (m_inflight_runs.empty())
    {
        for (auto it = m_inflight.lower_bound(from); it != m_inflight.end(); ++it)
        {
            if (exact ? it->first.size() != from.size() || it->first != from : !it->first.starts_with(from))
                break;
            if (!each(pending_row{std::string_view(it->first).substr(4), it->second.row, it->second.commit_ts, it->second.lsn}))
                break;
        }
        return;
    }
    // Beside a large commit's changes: each key once, at its newest commit, in key order.
    std::map<std::string_view, pending_row> rows;
    const auto add = [&](const pending_row& r) {
        auto [it, fresh] = rows.try_emplace(r.key, r);
        if (!fresh && r.commit_ts > it->second.commit_ts)
            it->second = r;
    };
    for (auto it = m_inflight.lower_bound(from); it != m_inflight.end(); ++it)
    {
        if (exact ? it->first.size() != from.size() || it->first != from : !it->first.starts_with(from))
            break;
        add(pending_row{std::string_view(it->first).substr(4), it->second.row, it->second.commit_ts, it->second.lsn});
    }
    for (const inflight_run& r : m_inflight_runs)
    {
        const auto& ch = r.j->commits[r.i].changes;
        for (auto x = change_at(ch, t, prefix); x != ch.end() && x->tree == t && in(x->key); ++x)
            add(pending_row{x->key, &x->row, r.j->ts[r.i], r.j->lsn});
    }
    for (const auto& [k, r] : rows)
        if (!each(r))
            break;
}

void disk_store::drop_inflight(const job& j)
{
    for (size_t i = 0; i < j.commits.size(); ++i)
    {
        if (const auto r = std::find_if(m_inflight_runs.begin(), m_inflight_runs.end(),
                                        [&](const inflight_run& x) { return x.j == &j && x.i == i; });
            r != m_inflight_runs.end())
        {
            m_inflight_runs.erase(r);
            continue;
        }
        for (const change& x : j.commits[i].changes)
            if (const auto it = m_inflight.find(inflight_key(x.tree, x.key)); it != m_inflight.end() && it->second.commit_ts == j.ts[i])
                m_inflight.erase(it);
    }
}

std::shared_ptr<bulk_load> disk_store::load(bool ascending)
{
    // An archived database logs every row, as Postgres' wal_level replica does for COPY: a load's pages are no record.
    if (!takes_loads())
        return nullptr;
    return new_load(ascending);
}

std::shared_ptr<bulk_load> disk_store::spill_run()
{
    return takes_runs() ? new_load(true) : nullptr;
}

std::shared_ptr<bulk_load> disk_store::new_load(bool ascending)
{
    // Its rows carry the newest commit_ts now, older than the commit's own: no snapshot without that commit sees them.
    const uint64_t id = ++m_next_load;
    m_load_pages[id];
    return std::make_shared<bulk_load>(static_cast<load_pages&>(*this), m_alive, id,
                                       ascending ? bulk_load::order::ascending : bulk_load::order::any,
                                       std::max<uint64_t>(1, m_versions->current().commit_ts));
}

char* disk_store::take(uint64_t load, page_no& p)
{
    char* f = m_pool->fresh_load(p);
    m_load_pages[load].insert(p);
    return f;
}

void disk_store::write(page_no p, std::function<void(bool)> done)
{
    m_pool->write(p, std::move(done));
}

void disk_store::give_back(uint64_t load, const std::vector<page_no>& pages)
{
    if (const auto it = m_load_pages.find(load); it != m_load_pages.end())
    {
        for (const page_no p : pages)
            it->second.erase(p);
        if (it->second.empty())
            m_load_pages.erase(it);
    }
    m_pool->release(pages);
}

size_t disk_store::load_pages_open() const
{
    size_t n = 0;
    for (const auto& [id, pages] : m_load_pages)
        n += pages.size();
    return n;
}

step disk_store::get_at(uint32_t rt, std::string_view key, row_view& out, std::function<void()> ready)
{
    if (!m_broken.empty() || m_reader)
        return step::error;
    page_no missing = 0;
    uint64_t ts = 0;
    const step st = btree::get(*m_pool, rt, key, m_row, ts, missing);
    if (st == step::wait)
        bring(missing, std::move(ready));
    if (st == step::row)
        out = {m_row, ts};
    return st;
}

std::unique_ptr<cursor> disk_store::scan_at(uint32_t rt, std::string_view from, bool reverse)
{
    // The catalog tree's cursor reads the root it is given as the tree itself.
    return std::make_unique<disk_cursor>(*this, root{rt, 0, 0}, 0, catalog_tree, std::string(from), reverse);
}

void disk_store::sync_loads(std::function<void(bool)> then)
{
    if (!m_broken.empty() || !m_full.empty())
        return then(false);
    m_pool->sync([this, then = std::move(then), alive = std::weak_ptr<bool>(m_alive)](bool ok) {
        if (!alive.lock())
            return;
        if (!ok && m_broken.empty())
            m_broken = "a load's pages could not be synced";
        then(ok);
    });
}

void disk_store::when_durable(uint64_t lsn, std::function<void(bool)> then)
{
    if (m_opts.replicated)
    {
        if (!m_broken.empty() || m_failed_own.count(lsn))
            return then(false);
        if (m_seen_index >= lsn)
            return then(true);
        m_durable_waits.emplace(lsn, std::move(then));
        return;
    }
    if (!m_opts.sync_each_commit || !m_broken.empty() || m_wal.durable() >= lsn)
        return then(m_broken.empty());
    m_wal.when_durable(std::move(then));
}

bool disk_store::commit_refusal(std::string& sqlstate, std::string& message) const
{
    if (m_refusal_state.empty())
        return false;
    sqlstate = m_refusal_state;
    message = m_refusal_message;
    return true;
}

void disk_store::committed(uint64_t index, uint64_t term, std::string_view bundle)
{
    if (!m_opts.replicated || m_reader || index <= m_seen_index)
        return;
    m_seen_index = index;
    // This node's first proposal still waiting: durable when the log holds it at its index as it was proposed.
    size_t own = m_jobs.size();
    for (size_t i = 0; i < m_jobs.size(); ++i)
        if (m_jobs[i]->term && !m_jobs[i]->durable)
        {
            own = i;
            break;
        }
    if (own < m_jobs.size())
    {
        const auto& j = m_jobs[own];
        if (j->lsn == index && j->term == term && !bundle.empty())
        {
            j->durable = true;
            m_repl_bytes += bundle.size();
            m_log_to_durable_us += now_us() - j->logged_us;
            for (auto it = m_durable_waits.begin(); it != m_durable_waits.end() && it->first <= index;)
            {
                auto fn = std::move(it->second);
                it = m_durable_waits.erase(it);
                fn(true);
            }
            pump();
            return;
        }
        // Another entry at its index: a later leader's log, which holds none of this node's proposals from here on.
        if (j->lsn <= index)
            fail_own_from(own, "40001",
                          "could not serialize access: the database's leader changed before this commit reached most "
                          "nodes, and nothing of it is committed");
    }
    for (auto it = m_durable_waits.begin(); it != m_durable_waits.end() && it->first <= index;)
    {
        auto fn = std::move(it->second);
        it = m_durable_waits.erase(it);
        fn(true);
    }
    if (bundle.empty() || !m_broken.empty())
    {
        settle_reads();
        return;
    }
    auto j = std::make_shared<job>();
    uint64_t first = 0;
    tree_id next = 0;
    if (!decode_bundle(bundle, j->commits, first, next))
    {
        fail_all("the log's entry " + std::to_string(index) + " does not decode");
        return;
    }
    j->ts.resize(j->commits.size());
    for (size_t i = 0; i < j->ts.size(); ++i)
        j->ts[i] = first + i;
    m_next_ts = std::max(m_next_ts, j->ts.empty() ? m_next_ts : j->ts.back() + 1);
    m_next_tree = std::max(m_next_tree, next);
    for (const db::commit& cm : j->commits)
        for (const tree_id t : cm.created)
            m_next_tree = std::max<tree_id>(m_next_tree, t + 1);
    j->lsn = index;
    j->durable = true;
    j->logged_us = now_us();
    m_repl_bytes += bundle.size();
    // Before any proposal of this node's still waiting: those come after it in the log, if they are in it at all.
    size_t at = m_jobs.size();
    for (size_t i = 0; i < m_jobs.size(); ++i)
        if (m_jobs[i]->term && !m_jobs[i]->durable)
        {
            at = i;
            break;
        }
    m_jobs.insert(m_jobs.begin() + static_cast<std::ptrdiff_t>(at), std::move(j));
    pump();
}

void disk_store::fail_own_from(size_t from, const char* sqlstate, const std::string& why)
{
    std::vector<std::shared_ptr<job>> gone(m_jobs.begin() + static_cast<std::ptrdiff_t>(from), m_jobs.end());
    m_jobs.erase(m_jobs.begin() + static_cast<std::ptrdiff_t>(from), m_jobs.end());
    if (gone.empty())
        return;
    const uint64_t first = gone.front()->lsn;
    for (const auto& j : gone)
    {
        m_failed_own.insert(j->lsn);
        drop_inflight(*j);
    }
    std::vector<std::function<void(bool)>> waits;
    for (auto it = m_durable_waits.lower_bound(first); it != m_durable_waits.end();)
    {
        waits.push_back(std::move(it->second));
        it = m_durable_waits.erase(it);
    }
    m_refusal_state = sqlstate;
    m_refusal_message = why;
    for (auto& j : gone)
        if (auto fn = std::exchange(j->done, nullptr))
            fn(false, {});
    m_refusal_state.clear();
    for (auto& w : waits)
        w(false);
}

void disk_store::abandon_pending(const std::string& why)
{
    std::vector<std::function<void(bool, std::vector<uint64_t>)>> told;
    for (auto& j : m_jobs)
        if (j->term && !j->durable && j->done)
            told.push_back(std::exchange(j->done, nullptr));
    if (told.empty())
        return;
    m_refusal_state = "40003";
    m_refusal_message = why;
    for (auto& fn : told)
        fn(false, {});
    m_refusal_state.clear();
}

void disk_store::when_published(uint64_t index, std::function<void()> then)
{
    m_read_waits.emplace(index, std::move(then));
    settle_reads();
}

void disk_store::settle_reads()
{
    // Published through the bundle before the first in line, and through the newest index while none waits.
    uint64_t through = m_seen_index;
    if (!m_jobs.empty())
        through = std::min(through, m_jobs.front()->lsn - 1);
    std::vector<std::function<void()>> ready;
    for (auto it = m_read_waits.begin(); it != m_read_waits.end() && it->first <= through;)
    {
        ready.push_back(std::move(it->second));
        it = m_read_waits.erase(it);
    }
    for (auto& fn : ready)
        fn();
}

void disk_store::refused(const std::string& why)
{
    // Less room than a log segment: the disk is full, and what is on it is whole, so commits wait for room.
    if (!m_wal.broken() && disk_room(m_opts.dir) < wal::segment_bytes)
    {
        if (m_full.empty())
            m_full = why;
    }
    else if (m_broken.empty())
        m_broken = why;
}

void disk_store::fail_all(const std::string& why)
{
    if (m_broken.empty())
        m_broken = why;
    auto jobs = std::move(m_jobs);
    m_jobs.clear();
    m_partial.reset();
    for (auto& j : jobs)
        if (j->done)
            j->done(false, {});
}

void disk_store::pump()
{
    // The bundles on the disk and not yet applied, applied together in log order on the state before them, as one
    // version: a page the batch changes many times is made once (a hot row's leaf and every root above it).
    bool foreign_catalog = false;
    for (bool again = true; again;)
    {
        again = false;
        size_t first = 0, last = 0;
        while (first < m_jobs.size() && m_jobs[first]->applied)
            ++first;
        for (last = first; last < m_jobs.size() && m_jobs[last]->durable; ++last) {}
        // A bundle alone is applied at once, while its sync runs (one client waits for nothing else).
        if (last == first && m_jobs.size() == 1 && !m_jobs[0]->applied && !m_opts.replicated)
            last = 1;
        // A commit with delta trees is applied alone, after the ones before it: its trees are read a span at a time.
        for (size_t i = first; i < last; ++i)
            if (std::any_of(m_jobs[i]->commits.begin(), m_jobs[i]->commits.end(),
                            [](const db::commit& c) { return !c.deltas.empty(); }))
            {
                last = i == first ? first + 1 : i;
                break;
            }
        // A batch applied in part goes on as it began, whatever became durable since.
        if (m_partial)
            for (last = first; last < m_jobs.size(); ++last)
                if (m_jobs[last]->lsn == m_partial->lsn)
                {
                    ++last;
                    break;
                }
        // While an apply waits for its pages only their arrival tries it again, as each try walks the whole batch.
        if (first < last && !m_apply_reading)
        {
            std::vector<const db::commit*> commits;
            std::vector<uint64_t> ts;
            for (size_t i = first; i < last; ++i)
                for (size_t k = 0; k < m_jobs[i]->commits.size(); ++k)
                {
                    commits.push_back(&m_jobs[i]->commits[k]);
                    ts.push_back(m_jobs[i]->ts[k]);
                }
            auto& j = m_jobs[last - 1];
            root out;
            std::vector<page_no> missing;
            std::string why;
            if (!apply_bundle(m_working, commits, ts, j->lsn, out, missing, why))
            {
                if (!why.empty())
                {
                    fail_all(why);
                    return;
                }
                if (missing.empty() && std::exchange(m_apply_yield, false))
                {
                    m_apply_reading = true;
                    m_io->after(std::chrono::nanoseconds(0), [this, alive = std::weak_ptr<bool>(m_alive)](int64_t) {
                        if (!alive.lock())
                            return;
                        m_apply_reading = false;
                        pump();
                    });
                    return;
                }
                m_apply_yield = false;
                if (!j->waited)
                    ++m_apply_waits;
                ++m_apply_tries;
                j->waited = true;
                if (missing.empty())
                {
                    // Paused over the bound: what stands over it and an eighth more written, then the apply goes on.
                    m_apply_reading = true;
                    const std::vector<page_no> d = m_pool->dirty();
                    const size_t n = std::min(d.size(), m_pool->trim() + m_pool->frames_bound() / 8);
                    auto left = std::make_shared<size_t>(n + 1);
                    auto failed = std::make_shared<bool>(false);
                    const auto one = [this, left, failed, alive = std::weak_ptr<bool>(m_alive)](bool ok) {
                        *failed = *failed || !ok;
                        if (!alive.lock() || --*left != 0)
                            return;
                        m_apply_reading = false;
                        // A write the disk refused (full) leaves its page dirty, as tick()'s do: this apply goes on unpaused.
                        m_pause_off = *failed;
                        m_pool->trim();
                        pump();
                    };
                    for (size_t i = 0; i < n; ++i)
                        m_pool->write(d[i], one);
                    one(true);
                    return;
                }
                m_apply_reading = true;
                auto left = std::make_shared<size_t>(missing.size());
                for (const page_no p : missing)
                    bring(p, [this, left] {
                        if (--*left == 0)
                        {
                            m_apply_reading = false;
                            pump();
                        }
                    });
                return;
            }
            for (size_t i = first; i + 1 < last; ++i)
            {
                m_jobs[i]->applied = true;
                m_jobs[i]->merged = true;
            }
            m_pause_off = false;
            j->applied = true;
            j->after = out;
            m_working = out;
            j->replaced = m_pool->take_replaced();
            j->version = m_next_version++;
            // A load's pages are the batch's version's now: free in `control` until a checkpoint holds that version.
            for (size_t i = first; i < last; ++i)
                for (const db::commit& cm : m_jobs[i]->commits)
                    for (const loaded_tree& l : cm.loaded)
                        if (const auto it = m_load_pages.find(l.load); it != m_load_pages.end())
                        {
                            m_loads_published.emplace_back(j->version, std::vector<page_no>(it->second.begin(), it->second.end()));
                            m_load_pages.erase(it);
                        }
            // A delta tree's pages went with the apply's replaced ones.
            for (size_t i = first; i < last; ++i)
                for (const db::commit& cm : m_jobs[i]->commits)
                    for (const loaded_tree& l : cm.deltas)
                        m_load_pages.erase(l.load);
            for (const page_no p : m_pool->take_fresh())
                note_born(p, j->version);
            // What became durable while this batch read was passed over then, and no later call is owed for it.
            again = true;
        }
        // Published from the front, each once it is applied and on the disk; answered after, as an answer may commit.
        std::vector<std::shared_ptr<job>> answered;
        while (!m_jobs.empty() && m_jobs.front()->applied && m_jobs.front()->durable)
        {
            auto j = m_jobs.front();
            m_jobs.pop_front();
            // A page made after the last checkpoint and the running one is on no disk's path: it waits for readers
            // alone, other shards' pins and frame epochs as any freed page does.
            std::vector<page_no> young;
            std::erase_if(j->replaced, [&](page_no p) {
                const auto b = m_born.find(p);
                if (b == m_born.end() || (m_ckpt_running && b->second <= m_ckpt_version))
                    return false;
                young.push_back(p);
                return true;
            });
            // Before the commits are visible, so a snapshot that holds one finds its rows in an index's graph too.
            if (on_published)
                for (size_t i = 0; i < j->commits.size() && i < j->ts.size(); ++i)
                    on_published(j->commits[i], j->ts[i]);
            // A bundle applied with later ones is published with the last of them.
            if (!j->merged)
                m_versions->publish(j->after, std::move(j->replaced), std::move(young));
            // Another shard reads the catalog again when a bundle wrote its rows; its snapshots hold across ANALYZE's.
            bool cat = false, schema = false;
            for (const db::commit& cm : j->commits)
                if (std::any_of(cm.changes.begin(), cm.changes.end(),
                                [](const change& x) {
                                    return x.tree == catalog_tree && !is_prepared_key(x.key) &&
                                           !is_part_decision_key(x.key);
                                }))
                {
                    cat = true;
                    schema = schema || !cm.statistics_only;
                }
            m_catalog_gen += cat;
            m_schema_gen += schema;
            foreign_catalog = foreign_catalog || (cat && m_opts.replicated && !j->term);
            drop_inflight(*j);
            m_commits += j->commits.size();
            ++m_bundles;
            m_log_to_answer_us += now_us() - j->logged_us;
            answered.push_back(std::move(j));
        }
        if (!answered.empty())
            show_published();
        collect();
        for (auto& j : answered)
            if (j->done)
            {
                m_answer_lsn = m_opts.replicated ? 0 : j->lsn;
                j->done(true, j->ts);
            }
        m_answer_lsn = 0;
    }
    if (!m_read_waits.empty())
        settle_reads();
    if (foreign_catalog && on_foreign_catalog)
        on_foreign_catalog();
}

void disk_store::tick()
{
    if (!m_pool || m_reader)
        return;
    relocate_when_idle();
    // Pages other shards stopped reading since the last bundle.
    if (m_shared)
        collect();
    // Dirty pages over the bound are written early, then evicted: their numbers are free in every durable control
    // (8.3a), so a page on the disk before its checkpoint harms nothing.
    if (const size_t over = m_pool->trim())
    {
        const std::vector<page_no> d = m_pool->dirty();
        auto left = std::make_shared<size_t>(std::min(over, d.size()) + 1);
        const auto one = [this, left, alive = std::weak_ptr<bool>(m_alive)](bool) {
            if (alive.lock() && --*left == 0)
                m_pool->trim();
        };
        for (size_t i = 0; i < over && i < d.size(); ++i)
            m_pool->write(d[i], one);
        one(true);
    }
    // Frames past the bound come from the heap: once 16 MB of them are evicted, the heap goes back to the system.
    m_heap_owed += m_pool->take_heap_freed();
    if (m_heap_owed >= (16u << 20))
    {
        malloc_trim(0);
        m_heap_owed = 0;
    }
    if (!m_opts.sync_each_commit && !m_opts.replicated)
        m_wal.sync_soon();
    // Commits again once the disk has room for a segment and the checkpoint's pages, and nothing is in flight.
    if (!m_full.empty() && m_jobs.empty() && !m_ckpt_running && !m_wal.syncing() && !m_opts.replicated &&
        disk_room(m_opts.dir) >= wal::segment_bytes + m_pool->dirty_count() * page_size)
    {
        std::string why;
        if (m_wal.is_open() || m_wal.open(m_opts.dir + "/wal", m_wal.end(), m_io, why))
            m_full.clear();
    }
    // By the log, as Postgres' max_wal_size: dirty pages past the bound are written early above, so memory needs none.
    if (!m_ckpt_running && !m_ckpt_holds && m_broken.empty() && m_full.empty() &&
        (log_since_checkpoint() > m_opts.checkpoint_bytes ||
         // Copy-on-write makes pages for small commits too, and only a checkpoint frees the ones they replaced.
         (m_opts.checkpoint_born_share && m_born.size() > std::max<size_t>(m_pool->file_pages(), 1024) / m_opts.checkpoint_born_share)))
        checkpoint([](bool) {}, true);
    pace_checkpoint(false);
}

void disk_store::pace_checkpoint(bool hurry)
{
    // A copy runs: the last page's answer can end this checkpoint and begin the next, which sets a pace of its own.
    if (const auto f = m_ckpt_pace; f && !(*f)(hurry) && m_ckpt_pace == f)
        m_ckpt_pace = nullptr;
}

void disk_store::checkpoint_after(std::function<void(bool)> done)
{
    if (!m_ckpt_running)
        return checkpoint(std::move(done));
    m_ckpt_next.push_back(std::move(done));
    // Someone waits for the next one: the running one sends the rest of its pages now.
    pace_checkpoint(true);
}

void disk_store::shrink(std::function<void(bool)> done)
{
    std::weak_ptr<bool> alive = m_alive;
    checkpoint_after([this, alive, done](bool ok) {
        if (!alive.lock())
            return;
        if (!ok)
            return done(false);
        // The pages in use, and a sixteenth beside them, are where every small tree can go.
        const uint32_t used = m_pool->file_pages() - static_cast<uint32_t>(m_pool->free_count());
        m_relocate_limit = used + used / 16 + 16;
        m_relocated = [this, alive, done](bool ok) {
            if (!alive.lock())
                return;
            if (!ok)
                return done(false);
            // Once more, so the pages the moved trees left are free before the end is cut.
            checkpoint_after([this, alive, done](bool ok) {
                if (!alive.lock())
                    return;
                if (!ok)
                    return done(false);
                m_pool->cut_tail();
                checkpoint_after([this, alive, done](bool ok) {
                    if (!alive.lock())
                        return;
                    // A cut the disk refused leaves free pages past the end, which later pages reuse.
                    done(ok && m_pool->truncate_file());
                });
            });
        };
        relocate_when_idle();
    });
}

void disk_store::relocate_when_idle()
{
    if (!m_relocated)
        return;
    if (!m_jobs.empty() || m_partial || m_ckpt_running || !m_broken.empty())
        return;   // tick() asks again
    std::vector<page_no> missing;
    std::string why;
    if (!relocate_small(m_relocate_limit, missing, why))
    {
        if (!why.empty() || ++m_relocate_tries > 10000)
        {
            refused(why.empty() ? std::string("VACUUM FULL found no end of pages to read") : why);
            return std::exchange(m_relocated, {})(false);
        }
        auto left = std::make_shared<size_t>(missing.size());
        std::weak_ptr<bool> alive = m_alive;
        for (const page_no p : missing)
            m_pool->fetch(p, [this, alive, left](bool ok, const std::string& e) {
                if (!alive.lock())
                    return;
                if (!ok && m_broken.empty())
                    refused(e);
                if (--*left == 0)
                    relocate_when_idle();
            });
        return;
    }
    m_relocate_tries = 0;
    std::exchange(m_relocated, {})(true);
}

bool disk_store::relocate_small(uint32_t limit, std::vector<page_no>& missing, std::string& why)
{
    // A tree of the newest state is rebuilt into the lowest free pages when one of its pages lies at or past `limit` and
    // it is small enough to hold in memory; the big ones are VACUUM FULL's tables, rebuilt as loads before.  Nothing in
    // the log changes: the rows are the same, and a crash before the next checkpoint finds the old pages intact.
    constexpr size_t small = 1024;
    const root at = m_working;
    const auto pages_of = [&](page_no rt, std::vector<page_no>& all) {
        std::vector<page_no> todo{rt}, miss;
        while (!todo.empty() && miss.empty())
            btree::gather(*m_pool, todo, all, miss);
        missing.insert(missing.end(), miss.begin(), miss.end());
        return miss.empty();
    };
    const auto rows_of = [&](page_no rt, std::vector<std::tuple<std::string, std::string, uint64_t>>& out) {
        btree::cursor c(*m_pool, rt, std::string(), false);
        std::string k, r;
        uint64_t ts = 0;
        page_no miss = 0;
        for (;;)
        {
            const step st = c.next(k, r, ts, miss);
            if (st == step::row)
                out.emplace_back(k, r, ts);
            else if (st == step::wait)
                return missing.push_back(miss), false;
            else
                return st == step::end;
        }
    };
    const auto rebuild = [&](const std::vector<std::tuple<std::string, std::string, uint64_t>>& rows, page_no& out) {
        std::vector<tree_change> ch;
        ch.reserve(rows.size());
        for (const auto& [k, r, ts] : rows)
            ch.push_back({k, &r, ts});
        out = btree::create(*m_pool, at.lsn);
        return btree::apply(*m_pool, out, ch, at.lsn, out, why);
    };
    std::vector<page_no> cat_pages;
    std::vector<std::tuple<std::string, std::string, uint64_t>> cat_rows;
    if (!pages_of(at.catalog_page, cat_pages) || !rows_of(at.catalog_page, cat_rows))
        return false;
    // Every tree's root is a row of the catalog's tree, under a key of its own.
    struct moved
    {
        size_t row;
        std::vector<page_no> old;
        std::vector<std::tuple<std::string, std::string, uint64_t>> rows;
    };
    std::vector<moved> todo;
    for (size_t i = 0; i < cat_rows.size(); ++i)
    {
        const auto& [k, r, ts] = cat_rows[i];
        if (k.size() != 5 || k[0] != '\0' || r.size() != 4)
            continue;
        page_no rt = 0;
        std::memcpy(&rt, r.data(), 4);
        moved m{i, {}, {}};
        if (!pages_of(rt, m.old))
            continue;
        if (m.old.size() > small || std::ranges::none_of(m.old, [limit](page_no p) { return p >= limit; }))
            continue;
        if (rows_of(rt, m.rows))
            todo.push_back(std::move(m));
    }
    const bool cat_high = std::ranges::any_of(cat_pages, [limit](page_no p) { return p >= limit; });
    if (!missing.empty())
        return false;
    if (todo.empty() && !cat_high)
        return true;
    // The trees first, then the catalog with their new roots: rebuilt whole when it reaches past `limit` too.
    for (moved& m : todo)
    {
        page_no rt = 0;
        if (!rebuild(m.rows, rt))
            return false;
        std::get<1>(cat_rows[m.row]) = root_row(rt);
        for (const page_no p : m.old)
            m_pool->replaced(p);
    }
    page_no cat = at.catalog_page;
    if (cat_high)
    {
        if (!rebuild(cat_rows, cat))
            return false;
        for (const page_no p : cat_pages)
            m_pool->replaced(p);
    }
    else
    {
        std::vector<tree_change> ch;
        for (const moved& m : todo)
            ch.push_back({std::get<0>(cat_rows[m.row]), &std::get<1>(cat_rows[m.row]), std::get<2>(cat_rows[m.row])});
        if (!btree::apply(*m_pool, cat, ch, at.lsn, cat, why))
            return false;
    }
    // Published as pump() publishes a bundle: a page made since the last checkpoint and replaced again is free at once.
    m_working = root{cat, at.commit_ts, at.lsn};
    const uint64_t version = m_next_version++;
    for (const page_no p : m_pool->take_fresh())
        note_born(p, version);
    std::vector<page_no> replaced = m_pool->take_replaced(), young;
    std::erase_if(replaced, [&](page_no p) {
        const auto b = m_born.find(p);
        if (b == m_born.end())
            return false;
        young.push_back(p);
        return true;
    });
    m_versions->publish(m_working, std::move(replaced), std::move(young));
    collect();
    return true;
}

void disk_store::hold_checkpoints()
{
    ++m_ckpt_holds;
}

void disk_store::release_checkpoints()
{
    if (m_ckpt_holds && --m_ckpt_holds == 0)
        for (auto& f : std::exchange(m_ckpt_held, {}))
            checkpoint_after(std::move(f));
}

void disk_store::checkpoint(std::function<void(bool)> done, bool paced)
{
    // A base backup reads the pages of the last checkpoint: none of them is freed for reuse until it is done.
    if (m_ckpt_holds)
    {
        m_ckpt_held.push_back(std::move(done));
        return;
    }
    if (m_ckpt_running || !m_broken.empty() || !m_full.empty())
    {
        done(false);
        return;
    }
    m_ckpt_running = true;
    std::string why;
    if (!m_opts.replicated && !m_wal.rotate(why))
    {
        m_ckpt_running = false;
        refused(why);
        done(false);
        return;
    }
    // The published state now; what bundles add meanwhile is written too, harmlessly, at places it does not reach.
    const uint64_t version = m_versions->current_version();
    m_ckpt_version = version;
    const root at = m_versions->current();
    const uint64_t log_at = m_repl_bytes;
    auto pages = std::make_shared<std::vector<page_no>>(m_pool->dirty());
    auto left = std::make_shared<size_t>(pages->size() + 1);
    auto ok = std::make_shared<bool>(true);
    auto finish = [this, version, at, log_at, done, ok, alive = std::weak_ptr<bool>(m_alive)]() {
        if (!alive.lock())
            return;
        m_pool->sync([this, version, at, log_at, done, ok, alive](bool synced) {
            if (!alive.lock())
                return;
            // What follows the control file on the disk, or its refusal.
            auto after = [this, version, at, log_at, done, ok, synced, alive](bool good, std::string w) {
                if (!alive.lock())
                    return;
                if (good)
                {
                    m_versions->checkpointed(version);
                    std::erase_if(m_loads_published, [version](const auto& l) { return l.first <= version; });
                    if (m_opts.replicated)
                    {
                        m_repl_bytes -= std::min(m_repl_bytes, log_at);
                        m_opts.replicated->checkpointed(at.lsn);
                        std::erase_if(m_failed_own, [&](uint64_t l) { return l <= at.lsn; });
                    }
                    else
                        m_wal.drop_before(at.lsn);
                    m_ckpt_lsn = at.lsn;
                    for (auto it = m_born.begin(); it != m_born.end();)
                        it = it->second <= version ? m_born.erase(it) : std::next(it);
                    collect();
                    ++m_checkpoints;
                }
                else if (*ok && !synced)
                {
                    // A sync that failed may have dropped pages it marked written: no checkpoint is trusted after it.
                    if (m_broken.empty())
                        m_broken = "a checkpoint's pages could not be synced";
                }
                else
                    refused("a checkpoint failed" + (w.empty() ? std::string() : ": " + w));
                m_ckpt_running = false;
                done(good);
                // The CHECKPOINTs asked for meanwhile share one more, begun after this one.
                if (!m_ckpt_next.empty() && alive.lock())
                    checkpoint([waiting = std::exchange(m_ckpt_next, {})](bool r) {
                        for (const auto& w : waiting)
                            w(r);
                    });
            };
            if (!(*ok && synced))
                return after(false, {});
            // Free in `control`: what is free now, what newer versions made, what versions up to it replaced
            // and readers still hold -- none of it reached from the root it records.
            control c;
            c.at = at;
            c.file_pages = m_pool->file_pages();
            c.next_tree = m_next_tree;
            c.free = m_pool->free_pages();
            c.free.insert(c.free.end(), m_pool->made().begin(), m_pool->made().end());
            for (const auto& [p, born] : m_born)
                if (born > version)
                    c.free.push_back(p);
            m_versions->held_upto(version, c.free);
            // A load's pages, until a version this checkpoint holds carries them: recovery takes back those of a
            // commit in the log after it.
            for (const auto& [id, pages] : m_load_pages)
                c.free.insert(c.free.end(), pages.begin(), pages.end());
            for (const auto& [v, pages] : m_loads_published)
                if (v > version)
                    c.free.insert(c.free.end(), pages.begin(), pages.end());
            std::sort(c.free.begin(), c.free.end());
            c.free.erase(std::unique(c.free.begin(), c.free.end()), c.free.end());
            // The control file's syncs on the ring: the loop serves on while the journal commits them.
            if (m_io && socketley::replace_file_on_ring(*m_io, m_control_path, encode_control(c), nullptr,
                                                       [after, path = m_control_path](int r) mutable {
                                                           after(r == 0, r == 0 ? std::string()
                                                                                : path + ": " + std::strerror(-r));
                                                       }))
                return;
            std::string w;
            const bool good = write_control(m_control_path, c, w);
            after(good, std::move(w));
        });
    };
    const auto one_done = [left, ok, finish](bool written) {
        if (!written)
            *ok = false;
        if (--*left == 0)
            finish();
    };
    // As PostgreSQL's checkpoint_completion_target and checkpoint_flush_after, a paced checkpoint's pages go out as fast
    // as the next one comes due, each slice's writeback begun once it is written, so no sync meets them all at once.
    struct pace
    {
        size_t next{0};
        bool hurry{false};
        std::chrono::steady_clock::time_point t0{std::chrono::steady_clock::now()};
        uint64_t log0{0};
        size_t born0{0};
    };
    auto ps = std::make_shared<pace>();
    ps->hurry = !paced;
    ps->log0 = log_since_checkpoint();
    ps->born0 = m_born.size();
    m_ckpt_pace = std::make_shared<std::function<bool(bool)>>([this, pages, ps, one_done](bool hurry) {
        constexpr size_t slice = 64;   // 512 KiB, PostgreSQL's checkpoint_flush_after is 256 kB
        constexpr double finish_at = 0.6;   // of the way to the next checkpoint
        constexpr double longest_s = 30;    // an idle store's checkpoint still ends
        ps->hurry = ps->hurry || hurry;
        size_t want = pages->size();
        if (!ps->hurry)
        {
            const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - ps->t0).count();
            double due = std::max(secs / longest_s, double(log_since_checkpoint() - ps->log0) / double(m_opts.checkpoint_bytes));
            if (m_opts.checkpoint_born_share)
            {
                const size_t share = std::max<size_t>(m_pool->file_pages(), 1024) / m_opts.checkpoint_born_share;
                due = std::max(due, double(m_born.size() - std::min(m_born.size(), ps->born0)) / double(share));
            }
            want = std::min(want, std::max(ps->next + slice, static_cast<size_t>(double(pages->size()) * due / finish_at)));
        }
        while (ps->next < want)
        {
            const size_t a = ps->next, b = std::min(pages->size(), a + slice);
            ps->next = b;
            auto slice_left = std::make_shared<size_t>(b - a);
            const page_no first = (*pages)[a], last = (*pages)[b - 1];
            for (size_t i = a; i < b; ++i)
                m_pool->write((*pages)[i], [this, slice_left, first, last, one_done](bool written) {
                    if (--*slice_left == 0)
                        m_pool->write_out(first, last);
                    one_done(written);
                });
        }
        if (ps->next < pages->size())
            return true;
        one_done(true);
        return false;
    });
    pace_checkpoint(false);
}

std::string write_bundle(const std::vector<db::commit>& commits) { return encode_bundle(commits, 0, 0, 0); }

bool read_bundle(std::string_view bundle, std::vector<db::commit>& out, uint64_t* wall_us)
{
    uint64_t first = 0;
    tree_id next = 0;
    return decode_bundle(bundle, out, first, next, wall_us);
}

}   // namespace socketley::sql::db
