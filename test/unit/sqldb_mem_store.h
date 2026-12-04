#pragma once
// A store of the sql database's contract (runtime/sql/db_store.h) in memory, for the transaction layer's tests: a
// map per tree with each key's versions by commit_ts, snapshots at a commit_ts, and the version store as the
// superseded versions held since the oldest open snapshot, freed in commit order as db_versions frees pages.  Reads say `wait` at random and commits complete later, both when
// run_pending() runs, so the tests walk the paths a page read from the disk and a group sync take.
#include <algorithm>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <random>
#include <string>
#include <vector>

#include "runtime/sql/db_store.h"

namespace socketley::sql::db::test
{

class mem_store final : public store
{
public:
    struct version
    {
        uint64_t ts;
        std::optional<std::string> row;
    };

    // The chance a read says `wait` first, and the bound of retained_bound().
    double wait_chance = 0.0;
    uint64_t bound = UINT64_MAX;
    // The next commit call fails as a full disk would (53100).
    bool fail_next_commit = false;

    explicit mem_store(uint32_t seed = 1) : m_rng(seed) {}

    // Runs what waits: pages that arrived, bundles that synced; until nothing is left.
    size_t run_pending()
    {
        size_t n = 0;
        while (!m_pending.empty())
        {
            auto f = std::move(m_pending.front());
            m_pending.pop_front();
            f();
            ++n;
        }
        return n;
    }
    bool idle() const { return m_pending.empty(); }

    snapshot latest() override
    {
        const uint64_t e = ++m_epoch;
        m_open[e] = m_ts;
        return make_snapshot(root{0, m_ts, 0}, e);
    }

    step get(const snapshot& s, tree_id t, std::string_view key, row_view& out, std::function<void()> ready) override
    {
        if (maybe_wait(ready))
            return step::wait;
        const version* v = visible(t, key, s.at().commit_ts);
        if (!v || !v->row)
            return step::end;
        out.bytes = *v->row;
        out.commit_ts = v->ts;
        return step::row;
    }

    std::unique_ptr<cursor> scan(const snapshot& s, tree_id t, std::string_view from, bool reverse) override
    {
        return std::make_unique<mem_cursor>(*this, t, std::string(from), reverse, s.at().commit_ts);
    }

    step newest_ts(tree_id t, std::string_view key, uint64_t& commit_ts, std::function<void()> ready) override
    {
        if (maybe_wait(ready))
            return step::wait;
        // As disk_store: the newest row's commit_ts, 0 where the newest commit deleted it (no tombstones).
        commit_ts = 0;
        const auto tr = m_trees.find(t);
        if (tr != m_trees.end())
        {
            const auto k = tr->second.find(std::string(key));
            if (k != tr->second.end() && !k->second.empty() && k->second.back().row)
                commit_ts = k->second.back().ts;
        }
        return step::row;
    }

    tree_id new_tree() override { return m_next_tree++; }

    void commit(std::vector<db::commit> commits, std::function<void(bool, std::vector<uint64_t>)> done) override
    {
        const bool fail = fail_next_commit;
        fail_next_commit = false;
        ++m_bundles;
        m_pending.push_back([this, commits = std::move(commits), done = std::move(done), fail]() mutable {
            if (fail)
            {
                done(false, {});
                return;
            }
            std::vector<uint64_t> ts;
            for (const db::commit& c : commits)
            {
                const uint64_t at = ++m_ts;
                for (const change& ch : c.changes)
                    m_trees[ch.tree][ch.key].push_back({at, ch.row});
                for (const tree_id d : c.dropped)
                    m_dropped[d] = at;
                ts.push_back(at);
                m_commits.push_back(c);
            }
            collect();
            done(true, std::move(ts));
        });
    }

    uint64_t retained_bytes() const override
    {
        uint64_t n = 0;
        for (const auto& [t, keys] : m_trees)
            for (const auto& [k, vs] : keys)
                for (size_t i = 0; i + 1 < vs.size(); ++i)
                    n += k.size() + (vs[i].row ? vs[i].row->size() : 0) + 16;
        return n;
    }
    uint64_t retained_bound() const override { return bound; }
    uint64_t oldest_snapshot_ts() const override
    {
        uint64_t o = 0;
        for (const auto& [e, ts] : m_open)
            if (o == 0 || ts < o)
                o = ts;
        return o;
    }

    // ── for the tests ────────────────────────────────────────────────────────
    uint64_t commit_ts() const { return m_ts; }
    size_t open_snapshots() const { return m_open.size(); }
    size_t oldest_snapshot_pins() const override
    {
        const uint64_t o = oldest_snapshot_ts();
        size_t n = 0;
        for (const auto& [e, ts] : m_open)
            n += ts == o;
        return n;
    }
    size_t bundles() const { return m_bundles; }
    const std::vector<db::commit>& commits() const { return m_commits; }
    // The committed row under `key` now, as a test reads the outcome.
    std::optional<std::string> now(tree_id t, std::string_view key) const
    {
        const version* v = visible(t, key, m_ts);
        return v ? v->row : std::nullopt;
    }
    // Writes a row as a committed bundle of its own would, at once.
    void seed(tree_id t, std::string key, std::string row) { m_trees[t][std::move(key)].push_back({++m_ts, std::move(row)}); }

protected:
    void release(uint64_t epoch) override
    {
        m_open.erase(epoch);
        collect();
    }

private:
    class mem_cursor final : public cursor
    {
    public:
        mem_cursor(mem_store& s, tree_id t, std::string from, bool reverse, uint64_t ts)
            : m_s(s), m_t(t), m_at(std::move(from)), m_reverse(reverse), m_ts(ts)
        {
        }

        step next(std::string_view& key, row_view& row) override
        {
            if (m_s.maybe_wait(m_ready))
                return step::wait;
            if (m_s.dropped_at(m_t, m_ts))
                return step::end;
            const auto tr = m_s.m_trees.find(m_t);
            if (tr == m_s.m_trees.end())
                return step::end;
            const auto& keys = tr->second;
            for (;;)
            {
                std::map<std::string, std::vector<version>>::const_iterator it;
                if (!m_reverse)
                {
                    it = m_started ? keys.upper_bound(m_at) : keys.lower_bound(m_at);
                    if (it == keys.end())
                        return step::end;
                }
                else
                {
                    if (!m_started && m_at.empty())
                        it = keys.end();
                    else
                        it = m_started ? keys.lower_bound(m_at) : keys.upper_bound(m_at);
                    if (it == keys.begin())
                        return step::end;
                    --it;
                }
                m_started = true;
                m_at = it->first;
                const version* v = m_s.visible(m_t, it->first, m_ts);
                if (v && v->row)
                {
                    m_key = it->first;
                    m_row = *v->row;
                    key = m_key;
                    row.bytes = m_row;
                    row.commit_ts = v->ts;
                    return step::row;
                }
            }
        }
        void when_ready(std::function<void()> ready) override { m_ready = std::move(ready); }

    private:
        mem_store& m_s;
        tree_id m_t;
        std::string m_at;
        bool m_reverse;
        uint64_t m_ts;
        bool m_started = false;
        std::string m_key, m_row;
        std::function<void()> m_ready;
    };

    bool dropped_at(tree_id t, uint64_t ts) const
    {
        const auto d = m_dropped.find(t);
        return d != m_dropped.end() && d->second <= ts;
    }

    const version* visible(tree_id t, std::string_view key, uint64_t ts) const
    {
        if (dropped_at(t, ts))
            return nullptr;
        const auto tr = m_trees.find(t);
        if (tr == m_trees.end())
            return nullptr;
        const auto k = tr->second.find(std::string(key));
        if (k == tr->second.end())
            return nullptr;
        const version* best = nullptr;
        for (const version& v : k->second)
            if (v.ts <= ts)
                best = &v;
        return best;
    }

    bool maybe_wait(const std::function<void()>& ready)
    {
        if (wait_chance <= 0.0 || !ready || std::uniform_real_distribution<double>(0, 1)(m_rng) >= wait_chance)
            return false;
        m_pending.push_back(ready);
        return true;
    }

    // Drops the versions superseded at or before the oldest open snapshot.
    void collect()
    {
        const uint64_t oldest = oldest_snapshot_ts();
        for (auto& [t, keys] : m_trees)
            for (auto& [k, vs] : keys)
            {
                std::vector<version> keep;
                for (size_t i = 0; i < vs.size(); ++i)
                {
                    if (i + 1 == vs.size())
                    {
                        keep.push_back(std::move(vs[i]));
                        break;
                    }
                    if (oldest != 0 && vs[i + 1].ts > oldest)
                        keep.push_back(std::move(vs[i]));
                }
                vs = std::move(keep);
            }
    }

    std::mt19937 m_rng;
    std::map<tree_id, std::map<std::string, std::vector<version>>> m_trees;
    std::map<tree_id, uint64_t> m_dropped;
    std::map<uint64_t, uint64_t> m_open;   // epoch -> commit_ts of its snapshot
    std::deque<std::function<void()>> m_pending;
    std::vector<db::commit> m_commits;
    uint64_t m_ts = 1, m_epoch = 0;
    tree_id m_next_tree = 100;
    size_t m_bundles = 0;
};

}   // namespace socketley::sql::db::test
