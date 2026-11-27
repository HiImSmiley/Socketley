#include "mail_search.h"

#include <dirent.h>
#include <filesystem>
#include <sys/stat.h>

#include <algorithm>
#include <cstdio>

#include "imap_store.h"
#include "mail_compose.h"
#include "mail_instance.h"
#include "mail_mime.h"
#include "mail_run.h"
#include "../../shared/search/search.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::mail
{

namespace
{

// Past this many bytes a message is left to the search that reads it, as its parse would hold the pool too long.
// A message past this is read last, one at a time and alone in its batch, so the writer holds one such at once.
constexpr uint64_t most_bytes = 64ull << 20;
// How many messages one pass of the writer adds before it writes them, and reads from the bucket at once.
constexpr size_t batch_docs = 256;
constexpr size_t reads_at_once = 8;
// A reader looks for the writer's newer index at most this often, and lets an index go unused this long.
constexpr int64_t refresh_ms = 1000;
constexpr int64_t let_go_ms = 600000;

// A test aid: 0 keeps every search on the messages as read, so a test can compare the two.
bool indexing()
{
    static const bool on = settings::number<int>("SOCKETLEY_MAIL_SEARCH_INDEX").value_or(1) != 0;
    return on;
}

std::string hex_of(uint64_t h)
{
    char b[17];
    std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(h));
    return b;
}

uint64_t hash_of_hex(std::string_view s)
{
    uint64_t h = 0;
    for (const char c : s)
        h = h << 4 | static_cast<uint64_t>(c <= '9' ? c - '0' : c - 'a' + 10);
    return h;
}

}   // namespace


mail_search::mail_search(imap_store& store, mail_run& run) : m_store(store), m_run(run) {}

mail_search::~mail_search()
{
    *m_alive = false;
}

uint32_t writer_of(std::string_view name, uint32_t shards)
{
    uint64_t h = 1469598103934665603ull;
    for (const unsigned char c : name)
        h = (h ^ c) * 1099511628211ull;
    return shards <= 1 ? 0 : static_cast<uint32_t>(h % shards);
}

bool mail_search::writes(const std::string& name) const
{
    const uint32_t shards = std::max<uint32_t>(1, m_run.owner().get_shards());
    return shards <= 1 || writer_of(name, shards) == m_run.shard();
}

bool mail_search::on() const
{
    return indexing() && m_run.owner().get_search_index();
}

std::string mail_search::dir_of(const std::string& name) const
{
    return m_store.search_dir(name);
}

uint64_t mail_search::log_stamp(const std::string& name) const
{
    const std::string dir = dir_of(name);
    struct stat st{};
    if (::stat((dir.substr(0, dir.size() - 7) + ".log").c_str(), &st) != 0)
        return 0;
    uint64_t h = 1469598103934665603ull;
    for (const uint64_t x : {static_cast<uint64_t>(st.st_ino), static_cast<uint64_t>(st.st_size),
                             static_cast<uint64_t>(st.st_mtim.tv_sec), static_cast<uint64_t>(st.st_mtim.tv_nsec)})
        h = (h ^ x) * 1099511628211ull;
    return h;
}

std::shared_ptr<const mail_search::held> mail_search::hold(std::shared_ptr<const search::view> v)
{
    auto h = std::make_shared<held>();
    for (size_t i = 0; i < v->segs.size(); ++i)
        for (size_t l = 0; l < v->segs[i]->size(); ++l)
            if (!v->deleted[i]->contains(v->segs[i]->ordinals[l]))
                h->by_hash[hash_of_hex(v->segs[i]->keys[l])] = v->segs[i]->ordinals[l];
    h->v = std::move(v);
    return h;
}

std::shared_ptr<const mail_search::held> mail_search::of(const std::string& name)
{
    if (!indexing() || !m_run.owner().get_search_index())
        return nullptr;
    user& u = m_users[name];
    u.used_ms = wall::now_ms_coarse();
    if (!u.busy && !u.ix)
        open(name, u);
    else if (!u.busy && u.ix && !writes(name) && u.used_ms - u.refreshed_ms >= refresh_ms)
        refresh(name, u);
    return u.now;
}

void mail_search::open(const std::string& name, user& u)
{
    const bool writer = writes(name);
    // A reader looks for an index the writer has not made yet once a while, not on every search.
    if (!writer && u.missing && u.used_ms - u.refreshed_ms < refresh_ms)
        return;
    u.busy = true;
    u.refreshed_ms = u.used_ms;
    struct result
    {
        std::unique_ptr<search::index> ix;
        std::shared_ptr<const held> now;
    };
    auto r = std::make_shared<result>();
    m_run.pool().submit(
        m_run.cpu_lane(),
        [r, dir = dir_of(name), old = m_store.old_search_dir(name), writer] {
            // An index of the build before folded its runs as ASCII alone; this one makes the user's again.
            if (writer)
            {
                std::error_code ec;
                std::filesystem::remove_all(old, ec);
            }
            search::index::options o;
            o.dir = dir;
            o.reader = !writer;
            std::string why;
            struct stat st{};
            if (::stat((dir + "/MANIFEST").c_str(), &st) == 0)
                r->ix = search::index::open(o, why);
            else if (writer)
                r->ix = search::index::create(o, std::string("id"), why);
            if (!r->ix)
                return;
            r->ix->adopt_settings(kept_settings());
            r->now = hold(r->ix->current());
        },
        [this, r, name, writer, alive = m_alive] {
            if (!*alive)
                return;
            user& u = m_users[name];
            u.busy = false;
            u.missing = !r->ix;
            if (!r->ix)
            {
                // A writer's index that cannot be opened is left alone, its messages searched as before.
                if (writer && !u.broken)
                    std::fprintf(stdout, "mail: the search index of %s could not be opened\n", name.c_str());
                u.broken = writer;
                return;
            }
            u.ix = std::move(r->ix);
            u.now = std::move(r->now);
        });
}

void mail_search::refresh(const std::string& name, user& u)
{
    u.busy = true;
    u.refreshed_ms = u.used_ms;
    struct result
    {
        std::unique_ptr<search::index> ix;
        std::shared_ptr<const held> now;
    };
    auto r = std::make_shared<result>();
    r->ix = std::move(u.ix);
    m_run.pool().submit(
        m_run.cpu_lane(),
        [r] {
            const uint64_t was = r->ix->current()->generation;
            std::string why;
            if (r->ix->refresh(why) && r->ix->current()->generation != was)
                r->now = hold(r->ix->current());
        },
        [this, r, name, alive = m_alive] {
            if (!*alive)
                return;
            user& u = m_users[name];
            u.busy = false;
            u.ix = std::move(r->ix);
            if (r->now)
                u.now = std::move(r->now);
        });
}

std::vector<std::pair<std::string, std::string>> journal_users(const std::string& dir)
{
    std::vector<std::pair<std::string, std::string>> out;
    if (DIR* d = ::opendir(dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
        {
            std::string n = e->d_name;
            if (n.empty() || n.front() == '.' || n.size() <= 4 || n.compare(n.size() - 4, 4, ".log") != 0)
                continue;
            n.resize(n.size() - 4);
            // The file's name back to the user's, each %XX a byte; a name it does not give back is no user's.
            std::string name;
            const auto hex = [](char c) {
                return c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : -1;
            };
            for (size_t i = 0; i < n.size(); ++i)
                if (n[i] == '%' && i + 2 < n.size() && hex(n[i + 1]) >= 0 && hex(n[i + 2]) >= 0)
                {
                    name += static_cast<char>(hex(n[i + 1]) << 4 | hex(n[i + 2]));
                    i += 2;
                }
                else if (n[i] != '%')
                    name += n[i];
            out.emplace_back(std::move(name), std::move(n));
        }
        ::closedir(d);
    }
    return out;
}

std::vector<std::string> mail_search::listed_users() const
{
    std::vector<std::string> out;
    const std::string dir = m_store.list_path("");
    for (auto& [name, file] : journal_users(dir))
        if (writes(name) && m_store.search_dir(name) == dir + file + std::string(imap_store::search_suffix))
            out.push_back(std::move(name));
    return out;
}

size_t mail_search::reindex(const std::string& only)
{
    if (!indexing() || !m_run.owner().get_search_index())
        return 0;
    size_t n = 0;
    if (!only.empty())
    {
        if (writes(only))
            n += m_rebuild.insert(only).second;
    }
    else
        for (std::string& name : listed_users())
            n += m_rebuild.insert(std::move(name)).second;
    return n;
}

void mail_search::take_away(int64_t now_ms)
{
    for (auto it = m_rebuild.begin(); it != m_rebuild.end();)
    {
        user& u = m_users[*it];
        // One out on the pool is come back to on a later turn.
        if (u.busy || u.reconciling || u.reading)
        {
            ++it;
            continue;
        }
        const bool filters_gone = u.filters_gone;
        u = user{};
        u.filters_gone = filters_gone;
        u.used_ms = now_ms;
        u.busy = true;
        m_log_stamps.erase(*it);
        // The files go on the pool; the user's next reconcile, once they are gone, makes the index anew.
        m_run.pool().submit(
            m_run.cpu_lane(),
            [dir = dir_of(*it)] {
                std::error_code ec;
                std::filesystem::remove_all(dir, ec);
            },
            [this, name = *it, alive = m_alive] {
                if (!*alive)
                    return;
                user& v = m_users[name];
                v.busy = false;
                v.checked_ms = 0;
            });
        it = m_rebuild.erase(it);
    }
}

void mail_search::tick(int64_t now_ms)
{
    if (!indexing() || !m_run.owner().get_search_index())
        return;
    take_away(now_ms);
    // A user no search asked for a while is let go, unless this shard is bringing its index up to its folders.
    for (auto it = m_users.begin(); it != m_users.end();)
    {
        user& u = it->second;
        if (!u.busy && !u.reconciling && now_ms - u.used_ms > let_go_ms)
            it = m_users.erase(it);
        else
            ++it;
    }
    // One user brought up to its folders a turn: those held here first, then every user in turn, which fills in the
    // mailboxes made before the index was.
    for (const std::string& name : m_store.held_users())
        if (writes(name))
        {
            user& u = m_users[name];
            u.used_ms = std::max(u.used_ms, now_ms);
            if (now_ms - u.checked_ms < 1000)
                continue;
            u.checked_ms = now_ms;
            if (reconcile(name, u))
                return;
        }
    if (m_backlog.empty() && now_ms - m_backlog_ms >= 60000)
    {
        m_backlog_ms = now_ms;
        m_backlog = listed_users();
    }
    while (!m_backlog.empty())
    {
        const std::string name = std::move(m_backlog.back());
        m_backlog.pop_back();
        // A journal as it was when the user's index was last brought up to it is passed without reading the user.
        const auto seen = m_log_stamps.find(name);
        if (seen != m_log_stamps.end() && seen->second == log_stamp(name))
            continue;
        user& u = m_users[name];
        u.used_ms = std::max(u.used_ms, now_ms);
        const bool working = reconcile(name, u);
        // An index still being opened is come back to on the next turn.
        if ((!u.ix || u.busy) && !u.broken && !u.reconciling)
            m_backlog.push_back(name);
        if (working || !u.ix || u.busy)
            return;
    }
}

bool mail_search::reconcile(const std::string& name, user& u)
{
    if (u.busy || u.reconciling || u.broken)
        return u.reconciling;
    if (!u.ix)
    {
        open(name, u);
        return true;
    }
    m_log_stamps[name] = log_stamp(name);
    // The folders' state in one number, which changes with every message gained or lost; a user this shard did not
    // hold is let go again once read, so the index alone holds no user here.
    const bool was_held = m_store.holds_user(name);
    std::unordered_map<uint64_t, std::pair<std::string, uint64_t>> want;
    uint64_t stamp = 1469598103934665603ull;
    {
        const auto folders = m_store.known_unused(name);
        for (const auto& f : folders)
            for (const uint64_t x : {uint64_t{f->uidvalidity}, f->highestmodseq, uint64_t{f->msgs.size()}})
                stamp = (stamp ^ x) * 1099511628211ull;
        if (stamp != u.stamp || !u.todo.empty())
            for (const auto& f : folders)
                for (const auto& m : f->msgs)
                    want.try_emplace(imap_store::email_hash(m.key), m.key, m.size);
    }
    if (!was_held)
        m_store.let_go(name);
    if (stamp == u.stamp && u.todo.empty())
        return false;

    const held& h = *u.now;
    for (const auto& [hash, o] : h.by_hash)
        if (!want.count(hash))
        {
            search::write_op op;
            op.k = search::write_op::kind::remove;
            op.key = hex_of(hash);
            u.batch.push_back(std::move(op));
        }
    u.todo.clear();
    std::vector<std::pair<std::string, uint64_t>> big;
    for (auto& [hash, km] : want)
        if (!h.by_hash.count(hash) && !u.unreadable.count(hash))
        {
            if (km.second <= most_bytes)
                u.todo.emplace_back(std::move(km.first), km.second);
            else
                big.emplace_back(std::move(km.first), km.second);
        }
    for (auto& b : big)
        u.todo.push_back(std::move(b));
    u.stamp = stamp;
    if (u.todo.empty() && u.batch.empty())
        return false;
    u.reconciling = true;
    read_more(name);
    return true;
}

void mail_search::read_more(const std::string& name)
{
    user& u = m_users[name];
    while (u.reading < reads_at_once && !u.todo.empty() && u.batch.size() + u.reading < batch_docs)
    {
        // A large one waits until nothing else is read or waiting to be written, and nothing joins its batch.
        if (u.batch_big || (u.todo.front().second > most_bytes && (u.reading > 0 || !u.batch.empty())))
            break;
        auto [key, size] = std::move(u.todo.front());
        u.todo.pop_front();
        ++u.reading;
        const uint64_t hash = imap_store::email_hash(key);
        m_store.body(
            key, size,
            [this, name, hash, big = size > most_bytes, alive = m_alive](std::shared_ptr<const std::string> bytes) {
                if (!*alive)
                    return;
                if (!bytes || bytes->empty())
                {
                    user& u = m_users[name];
                    u.unreadable.insert(hash);
                    --u.reading;
                    return read_more(name);
                }
                auto doc = std::make_shared<json::jvalue>();
                m_run.pool().submit(
                    m_run.cpu_lane(), [doc, bytes, hash] { *doc = kept_document(hash, *bytes); },
                    [this, name, doc, big, alive] {
                        if (!*alive)
                            return;
                        user& u = m_users[name];
                        u.batch_big = u.batch_big || big;
                        search::write_op op;
                        op.k = search::write_op::kind::replace;
                        op.doc = std::move(*doc);
                        u.batch.push_back(std::move(op));
                        --u.reading;
                        read_more(name);
                    });
            },
            false, false);
    }
    const bool big_next = !u.todo.empty() && u.todo.front().second > most_bytes && !u.batch.empty();
    if (u.reading == 0 && !u.busy && (u.todo.empty() || u.batch.size() >= batch_docs || u.batch_big || big_next))
        commit(name, u);
}

void mail_search::commit(const std::string& name, user& u)
{
    if (u.batch.empty())
    {
        u.reconciling = !u.todo.empty();
        if (u.reconciling && u.reading == 0)
            read_more(name);
        return;
    }
    struct job
    {
        search::staged_batch staged;
        search::built_batch built;
        std::optional<search::built_batch> merged;
        std::unique_ptr<search::index> ix;
        size_t added{0};
        // The view last published and its table, made on the pool.
        std::shared_ptr<const search::view> view;
        std::shared_ptr<const held> now;
    };
    auto j = std::make_shared<job>();
    for (const auto& op : u.batch)
        j->added += op.k == search::write_op::kind::replace;
    j->staged = u.ix->stage(u.batch, std::string("id"), kept_settings());
    u.batch.clear();
    u.batch_big = false;
    j->ix = std::move(u.ix);
    u.busy = true;
    m_run.pool().submit(
        m_run.cpu_lane(), [j] { j->built = j->ix->build(j->staged); },
        [this, j, name, alive = m_alive] {
            if (!*alive)
                return;
            user& u = m_users[name];
            u.ix = std::move(j->ix);
            u.busy = false;
            if (!j->built.ok || !j->staged.error.empty())
            {
                std::fprintf(stdout, "mail: the search index of %s was not written: %s%s\n", name.c_str(),
                             j->built.error.c_str(), j->staged.error.c_str());
                u.reconciling = false;
                u.todo.clear();
                return;
            }
            u.ix->publish(j->staged, j->built);
            m_indexed += j->added;
            // The table of the mailbox's messages by hash is made on the pool with the merge's plan, never here: it
            // walks every message the index holds, a batch after a batch.  Until it is in, searches read the view
            // and table before it, which name no message of this batch, so each of those is judged by its text.
            j->view = u.ix->current();
            // Segments merged as they pile up, on the pool, the index lent to it meanwhile.
            j->ix = std::move(u.ix);
            u.busy = true;
            const auto settle = [this, name](user& u) {
                u.ix->collect();
                u.reconciling = !u.todo.empty() || !u.batch.empty();
                if (u.reconciling)
                    read_more(name);
                // The index holds every message the folders have: the per-message filters serve no search now.
                else if (u.unreadable.empty() && !u.filters_gone)
                {
                    u.filters_gone = true;
                    m_store.drop_text_filters(name);
                }
            };
            m_run.pool().submit(
                m_run.cpu_lane(),
                [j] {
                    j->now = hold(j->view);
                    j->merged = j->ix->plan_merge();
                },
                [this, j, name, alive, settle] {
                    if (!*alive)
                        return;
                    user& u = m_users[name];
                    u.ix = std::move(j->ix);
                    u.busy = false;
                    u.now = std::move(j->now);
                    if (!j->merged || !j->merged->ok)
                    {
                        settle(u);
                        return;
                    }
                    u.ix->publish_merge(*j->merged);
                    j->view = u.ix->current();
                    j->ix = std::move(u.ix);
                    u.busy = true;
                    m_run.pool().submit(
                        m_run.cpu_lane(), [j] { j->now = hold(j->view); },
                        [this, j, name, alive, settle] {
                            if (!*alive)
                                return;
                            user& u = m_users[name];
                            u.ix = std::move(j->ix);
                            u.busy = false;
                            u.now = std::move(j->now);
                            settle(u);
                        });
                });
        });
}



}   // namespace socketley::mail
