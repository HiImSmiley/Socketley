// The WebDAV drive's locks, enforced: LOCK and UNLOCK over fs::lock_table, and the check every changing method makes.
//
// Every shard holds the same table and checks it where the request is. Shard 0 decides each lock, refresh, unlock and
// drop, tells every other shard the entry it made or the token it gave up, and answers only then, so a change any
// shard takes after the answer sees the lock. A shard that starts takes in the locks its siblings hold.
#include "storage_run.h"
#include "storage_dav.h"

#include "s3_xml.h"
#include "s3_names.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/xml_doc.h"

namespace socketley::storage
{

namespace
{

constexpr std::string_view ns_dav = "DAV:";
// A dump of the table sent to a starting shard stops short of this, which is far past what a drive holds.
constexpr size_t dump_max = 4u << 20;
// The longest token this server hands out is well under this, and a lock's owner is a client's note about itself.
constexpr size_t max_token = 64, max_owner = 8192;

uint32_t timeout_of(std::string_view h)
{
    // "Infinite, Second-4100000000": the first one the server can give.
    const std::string_view first = h.substr(0, h.find(','));
    const size_t b = first.find_first_not_of(" \t");
    const std::string_view t = b == std::string_view::npos ? std::string_view{} : first.substr(b);
    if (t.starts_with("Infinite"))
        return fs::lock_table::max_timeout_s;
    if (!t.starts_with("Second-"))
        return 0;
    uint64_t n = 0;
    for (const char d : t.substr(7))
    {
        if (d < '0' || d > '9')
            break;
        n = std::min<uint64_t>(n * 10 + static_cast<uint64_t>(d - '0'), UINT32_MAX);
    }
    return static_cast<uint32_t>(n);
}

std::string activelock(const fs::lock_entry& e)
{
    std::string x = "<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope>";
    x += e.scope == fs::lock_scope::exclusive ? "<D:exclusive/>" : "<D:shared/>";
    x += "</D:lockscope><D:depth>";
    x += e.infinite ? "infinity" : "0";
    x += "</D:depth>";
    x += e.owner;
    x += "<D:timeout>Second-" + std::to_string(e.timeout_s) + "</D:timeout><D:locktoken><D:href>";
    x += e.token;
    x += "</D:href></D:locktoken><D:lockroot><D:href>";
    xml_escape_to(x, dav_href(e.bucket, e.root));
    x += "</D:href></D:lockroot></D:activelock>";
    return x;
}

// The client's <D:owner>, written back as an href or as its text, the only two forms clients send.
std::string lock_owner_xml(const xml::node* owner)
{
    if (!owner)
        return {};
    std::string x = "<D:owner>";
    if (const xml::node* href = owner->child("href", ns_dav))
    {
        x += "<D:href>";
        xml_escape_to(x, href->text);
        x += "</D:href>";
    }
    else
        xml_escape_to(x, owner->text);
    x += "</D:owner>";
    return x;
}

std::string err_reply(fs::fs_err e, const fs::lock_entry* lock = nullptr)
{
    std::string out(1, static_cast<char>(e));
    if (lock)
        out += fs::encode_lock(*lock);
    return out;
}

}   // namespace

std::string storage_run::lock_principal(const conn& c) const
{
    if (c.user && !c.anonymous)
        return c.user->id;
    return c.principal.empty() ? std::string("anonymous") : c.principal;
}

void storage_run::fs_setup()
{
    // A start of its own in every handle id, never 0, so what an earlier start held can be told apart and dropped.
    uint16_t e = 0;
    if (!socketley::random_bytes(&e, sizeof e))
        e = static_cast<uint16_t>(m_store.now_ms());
    m_handle_epoch = e ? e : 1;
    m_node.set_fs_handler([this](std::string_view body, shard_node::fs_reply reply) { fs_serve(body, std::move(reply)); });
}

void storage_run::fs_tick()
{
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    m_locks.sweep(now);
    // Whatever this shard held open in shard 0's table before it started is no longer held.
    if (!m_handles_dropped && m_store.shards() > 1 && m_store.shard() != 0)
    {
        bytes::writer w;
        w.u32(m_store.shard());
        w.u32(m_handle_epoch);
        std::weak_ptr<bool> alive = m_store.alive_token();
        m_handles_dropped = true;
        handle_op("Z" + w.take(), [this, alive](fs::fs_err e)
        {
            if (!alive.expired() && *alive.lock() && e != fs::fs_err::ok)
                m_handles_dropped = false;
        });
    }
    if (!m_ranges_synced && !m_ranges_syncing && m_store.shards() > 1)
        ranges_sync();
    if (m_locks_synced || m_store.shards() <= 1)
    {
        m_locks_synced = true;
        return;
    }
    if (m_locks_syncing)
        return;
    // Every sibling's locks, which are the same table, so a shard that was gone serves none it never heard of.
    m_locks_syncing = true;
    auto all = std::make_shared<bool>(true);
    m_node.fs_each(std::string(1, 'D'), [this, all](uint32_t, bool ok, std::string_view reply)
    {
        *all = *all && ok;
        bytes::reader r(reply);
        uint32_t n = 0;
        if (!ok || !r.u32(n))
            return;
        for (uint32_t i = 0; i < n; ++i)
        {
            std::string_view one;
            fs::lock_entry e;
            if (!r.view(one, 64 * 1024) || !fs::decode_lock(one, e))
                return;
            m_locks.apply(e);
        }
    }, [this, all]()
    {
        m_locks_syncing = false;
        m_locks_synced  = *all || ++m_locks_sync_tries > 30;
    });
}

void storage_run::ranges_sync()
{
    std::weak_ptr<bool> alive = m_store.alive_token();
    m_ranges_syncing = true;
    // Shard 0 that started knows no lock, so none its siblings were told of before holds any more.
    if (m_store.shard() == 0)
    {
        m_node.fs_each(std::string(1, 'W'), [](uint32_t, bool, std::string_view) {}, [this, alive]()
        {
            if (alive.expired() || !*alive.lock())
                return;
            m_ranges_syncing = false;
            m_ranges_synced  = true;
        });
        return;
    }
    m_ranges_told_since.clear();
    m_node.fs_call(0, std::string(1, 'Q'), [this, alive](bool ok, std::string_view answer)
    {
        if (alive.expired() || !*alive.lock())
            return;
        m_ranges_syncing = false;
        bytes::reader r(answer.empty() ? answer : answer.substr(1));
        uint32_t n = 0;
        if (!ok || answer.empty() || answer[0] != static_cast<char>(fs::fs_err::ok) || !r.u32(n))
            return;
        for (uint32_t i = 0; i < n; ++i)
        {
            std::string_view one;
            std::string key;
            std::vector<fs::range_lock> held;
            if (!r.view(one, dump_max) || !fs::decode_ranges(one, key, held))
                return;
            if (!m_ranges_told_since.contains(key))
                ranges_apply(key, std::move(held));
        }
        m_ranges_told_since.clear();
        m_ranges_synced = true;
    });
}

void storage_run::fs_serve(std::string_view body, shard_node::fs_reply reply)
{
    if (body.empty())
    {
        reply(false, {});
        return;
    }
    const char kind = body[0];
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    switch (kind)
    {
        // From shard 0: a lock it made or refreshed, and a token it gave up.
        case 'A':
        {
            fs::lock_entry e;
            if (!fs::decode_lock(body.substr(1), e))
            {
                reply(false, {});
                return;
            }
            m_locks.apply(e);
            reply(true, {});
            return;
        }
        case 'F':
            m_locks.forget(body.substr(1));
            reply(true, {});
            return;
        // From shard 0: a key's byte-range locks as they now are, and all of them gone with a shard 0 that started.
        case 'P':
        {
            std::string key;
            std::vector<fs::range_lock> held;
            if (!fs::decode_ranges(body.substr(1), key, held))
            {
                reply(false, {});
                return;
            }
            if (m_ranges_syncing)
                m_ranges_told_since.insert(key);
            ranges_apply(key, std::move(held));
            reply(true, {});
            return;
        }
        case 'W':
        {
            std::vector<std::string> keys;
            for (const auto& [k, v] : m_ranges)
                keys.push_back(k);
            for (const std::string& k : keys)
                ranges_apply(k, {});
            reply(true, {});
            return;
        }
        case 'D':
        {
            bytes::writer w;
            std::vector<std::string> enc;
            size_t total = 0;
            for (const fs::lock_entry& e : m_locks.all(now))
            {
                enc.push_back(fs::encode_lock(e));
                total += enc.back().size() + 4;
                if (total > dump_max)
                    break;
            }
            w.u32(static_cast<uint32_t>(enc.size()));
            for (const std::string& e : enc)
                w.bytes(e);
            reply(true, w.take());
            return;
        }
        default:
            break;
    }
    // The rest change the table and are shard 0's to decide.
    if (m_store.shard() != 0)
    {
        reply(false, {});
        return;
    }
    lock_decide(std::string(body), [reply](std::string answer) { reply(true, std::move(answer)); });
}

void storage_run::lock_decide(std::string body, std::function<void(std::string)> answer)
{
    const char kind = body.empty() ? '\0' : body[0];
    bytes::reader r(std::string_view(body).substr(body.empty() ? 0 : 1));
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    std::string bucket, root, token, principal, owner;
    uint8_t scope = 0;
    bool infinite = false, tree = false;
    uint32_t timeout = 0;
    // Each entry made goes to every sibling before the answer, and each token given up likewise.
    const auto tell = [this, answer](std::vector<std::string> msgs, std::string out)
    {
        if (msgs.empty() || m_store.shards() <= 1)
        {
            answer(std::move(out));
            return;
        }
        auto left = std::make_shared<size_t>(msgs.size());
        auto done = [left, answer, out = std::move(out)]() mutable
        {
            if (--*left == 0)
                answer(std::move(out));
        };
        for (std::string& m : msgs)
            m_node.fs_each(std::move(m), [](uint32_t, bool, std::string_view) {}, done);
    };
    switch (kind)
    {
        case 'L':
        {
            if (!r.bytes(bucket, 255) || !r.bytes(root, 1024) || !r.flag(infinite) || !r.u8(scope) || scope > 1 ||
                !r.u32(timeout) || !r.bytes(owner, max_owner) || !r.bytes(principal, 1024))
                break;
            fs::lock_entry e;
            const fs::fs_err s = m_locks.lock(bucket, root, infinite, static_cast<fs::lock_scope>(scope), timeout,
                                              std::move(owner), std::move(principal), now, e);
            if (s != fs::fs_err::ok)
            {
                answer(err_reply(s));
                return;
            }
            tell({"A" + fs::encode_lock(e)}, err_reply(s, &e));
            return;
        }
        case 'R':
        {
            if (!r.bytes(token, max_token) || !r.bytes(principal, 1024) || !r.u32(timeout))
                break;
            fs::lock_entry e;
            const fs::fs_err s = m_locks.refresh(token, principal, timeout, now, e);
            if (s != fs::fs_err::ok)
            {
                answer(err_reply(s));
                return;
            }
            tell({"A" + fs::encode_lock(e)}, err_reply(s, &e));
            return;
        }
        case 'U':
        {
            if (!r.bytes(bucket, 255) || !r.bytes(root, 1024) || !r.bytes(token, max_token) || !r.bytes(principal, 1024))
                break;
            const fs::fs_err s = m_locks.unlock(bucket, root, token, principal, now);
            if (s != fs::fs_err::ok)
            {
                answer(err_reply(s));
                return;
            }
            tell({"F" + token}, err_reply(s));
            return;
        }
        case 'H':
        {
            uint64_t id = 0;
            uint32_t uses = 0, shares = 0;
            if (!r.bytes(bucket, 2048) || !r.u64(id) || !r.u32(uses) || !r.u32(shares))
                break;
            answer(err_reply(m_handles.admit(bucket, id, uses, shares)));
            return;
        }
        // What G, N and Z let go or move of an open's byte-range locks is told before the answer, as B's locks are.
        case 'G':
        {
            uint64_t id = 0;
            if (!r.u64(id))
                break;
            ranges_told(m_handles.release(id), [answer]() { answer(err_reply(fs::fs_err::ok)); });
            return;
        }
        case 'N':
        {
            uint64_t id = 0;
            if (!r.u64(id) || !r.bytes(bucket, 2048))
                break;
            ranges_told(m_handles.rename(id, bucket), [answer]() { answer(err_reply(fs::fs_err::ok)); });
            return;
        }
        case 'Z':
        {
            uint32_t shard = 0, epoch = 0;
            if (!r.u32(shard) || !r.u32(epoch))
                break;
            ranges_told(m_handles.drop_shard(shard, epoch), [answer]() { answer(err_reply(fs::fs_err::ok)); });
            return;
        }
        case 'B':
        {
            uint64_t id = 0;
            bool unlock = false;
            uint32_t n = 0;
            if (!r.u64(id) || !r.flag(unlock) || !r.u32(n) || n == 0 || n > 4096 || r.left() != 17ull * n)
                break;
            std::vector<fs::range_req> want(n);
            bool read = true;
            for (fs::range_req& q : want)
                read = read && r.u64(q.off) && r.u64(q.len) && r.flag(q.exclusive);
            if (!read)
                break;
            std::string key;
            const fs::fs_err s = unlock ? m_handles.unlock(id, want, key) : m_handles.lock(id, want, key);
            // An unlock refused part way has given up the ranges before the one it was refused at.
            if (key.empty() || (!unlock && s != fs::fs_err::ok))
            {
                answer(err_reply(s));
                return;
            }
            ranges_told({key}, [answer, s]() { answer(err_reply(s)); });
            return;
        }
        // A shard that starts: every key's locks, which it then checks its reads and writes against.
        case 'Q':
        {
            bytes::writer w;
            std::vector<std::string> enc;
            size_t total = 0;
            for (const std::string& k : m_handles.locked_keys())
            {
                enc.push_back(fs::encode_ranges(k, m_handles.ranges_of(k)));
                total += enc.back().size() + 4;
                if (total > dump_max)
                    break;
            }
            w.u32(static_cast<uint32_t>(enc.size()));
            for (const std::string& e : enc)
                w.bytes(e);
            answer(err_reply(fs::fs_err::ok) + w.take());
            return;
        }
        case 'X':
        {
            if (!r.bytes(bucket, 255) || !r.bytes(root, 1024) || !r.flag(tree))
                break;
            std::vector<std::string> msgs;
            for (std::string& t : m_locks.drop(bucket, root, tree))
                msgs.push_back("F" + t);
            tell(std::move(msgs), err_reply(fs::fs_err::ok));
            return;
        }
        default:
            break;
    }
    answer(err_reply(fs::fs_err::io));
}

void storage_run::handle_op(std::string body, std::function<void(fs::fs_err)> cb)
{
    auto read = [cb](std::string_view answer)
    {
        if (answer.empty() || static_cast<uint8_t>(answer[0]) > static_cast<uint8_t>(fs::fs_err_last))
            cb(fs::fs_err::busy);
        else
            cb(static_cast<fs::fs_err>(answer[0]));
    };
    if (m_store.shard() == 0)
    {
        lock_decide(std::move(body), [read](std::string answer) { read(answer); });
        return;
    }
    m_node.fs_call(0, std::move(body), [read, cb](bool ok, std::string_view answer)
    {
        if (!ok)
        {
            cb(fs::fs_err::busy);
            return;
        }
        read(answer);
    });
}

void storage_run::ranges_told(const std::vector<std::string>& keys, std::function<void()> then)
{
    if (keys.empty())
    {
        then();
        return;
    }
    for (const std::string& k : keys)
        ranges_apply(k, m_handles.ranges_of(k));
    if (m_store.shards() <= 1)
    {
        then();
        return;
    }
    auto left = std::make_shared<size_t>(keys.size());
    for (const std::string& k : keys)
        m_node.fs_each("P" + fs::encode_ranges(k, m_handles.ranges_of(k)), [](uint32_t, bool, std::string_view) {},
                       [left, then]()
                       {
                           if (--*left == 0)
                               then();
                       });
}

void storage_run::ranges_apply(const std::string& key, std::vector<fs::range_lock> held)
{
    if (held.empty())
        m_ranges.erase(key);
    else
        m_ranges[key] = std::move(held);
    // The waiting locks are woken on the next turn, never inside the change: a handle let go mid-close tells one.
    if (m_range_wake_due)
        return;
    std::weak_ptr<bool> alive = m_store.alive_token();
    m_range_wake_due = m_io.after(std::chrono::nanoseconds(0), [this, alive](int64_t)
    {
        if (alive.expired() || !*alive.lock())
            return;
        m_range_wake_due = false;
        auto watchers = m_range_watchers;
        std::erase_if(m_range_watchers, [](const auto& w) { return w.expired(); });
        for (const auto& w : watchers)
            if (const auto fn = w.lock())
                (*fn)();
    });
}

bool storage_run::ranges_blocked(const std::string& key, uint64_t id, uint64_t off, uint64_t len, bool write) const
{
    const auto it = m_ranges.find(key);
    return it != m_ranges.end() && fs::range_blocked(it->second, id, off, len, write);
}

void storage_run::lock_op(std::string body, std::function<void(fs::fs_err, fs::lock_entry)> cb)
{
    auto read = [cb](std::string_view answer)
    {
        fs::lock_entry e;
        if (answer.empty() || static_cast<uint8_t>(answer[0]) > static_cast<uint8_t>(fs::fs_err_last))
        {
            cb(fs::fs_err::busy, {});
            return;
        }
        const auto s = static_cast<fs::fs_err>(answer[0]);
        if (answer.size() > 1 && !fs::decode_lock(answer.substr(1), e))
        {
            cb(fs::fs_err::io, {});
            return;
        }
        cb(s, std::move(e));
    };
    if (m_store.shard() == 0)
    {
        lock_decide(std::move(body), [read](std::string answer) { read(answer); });
        return;
    }
    m_node.fs_call(0, std::move(body), [read, cb](bool ok, std::string_view answer)
    {
        if (!ok)
        {
            cb(fs::fs_err::busy, {});
            return;
        }
        read(answer);
    });
}

namespace
{

// The bucket and key an If list is about: its tag's, or the request's own; false for a tag that is no drive's URL.
bool if_resource(const fs::if_list& l, const std::string& bucket, const std::string& path, std::string& b,
                 std::string& k)
{
    b = bucket;
    k = path;
    if (l.resource.empty())
        return true;
    const size_t at = l.resource.find("/~dav/");
    std::string decoded;
    if (at == std::string::npos || !percent_decode(std::string_view(l.resource).substr(at + 6), decoded, false))
        return false;
    split_dav(decoded, b, k);
    return true;
}

}   // namespace

bool storage_run::dav_if_fetch(const std::shared_ptr<conn>& c, std::function<void(const std::shared_ptr<conn>&)> again)
{
    if (c->dav_if_fetched)
        return true;
    c->dav_if_fetched = true;
    const std::string_view ih = c->req.header("if");
    if (ih.find('[') == std::string_view::npos)
        return true;
    const fs::if_header h = fs::parse_if(ih);
    if (!h.ok)
        return true;
    std::string bucket, path;
    split_dav(c->req.key, bucket, path);
    std::vector<std::pair<std::string, std::string>> want;
    for (const fs::if_list& l : h.lists)
    {
        std::string b, k;
        if (!if_resource(l, bucket, path, b, k) || m_store.owns(b, k))
            continue;
        for (const fs::if_condition& cond : l.conditions)
            if (cond.etag && c->dav_if_etags.try_emplace(b + '\0' + k).second)
            {
                want.emplace_back(b, k);
                break;
            }
    }
    if (want.empty())
        return true;
    // Every shard judges another's key by the ETag its owner has, so the answer is the same wherever it lands.
    auto left = std::make_shared<size_t>(want.size());
    std::weak_ptr<conn> weak = c;
    for (auto& [b, k] : want)
        m_store.stat_foreign(b, k, [weak, left, again, at = b + '\0' + k](st s, const object_meta& m)
        {
            auto cc = weak.lock();
            if (!cc)
                return;
            if (s == st::ok)
                cc->dav_if_etags[at] = "\"" + m.etag() + "\"";
            if (--*left == 0 && !cc->dead)
                again(cc);
        });
    return false;
}

bool storage_run::dav_if_holds(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& path)
{
    const std::string_view ih = c->req.header("if");
    if (ih.empty())
        return true;
    const fs::if_header h = fs::parse_if(ih);
    if (!h.ok)
    {
        app_reply(c, 400, "The If header does not parse.\n");
        return false;
    }
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    // The header holds when one of its lists does: each token a live lock of its resource, each ETag its ETag.
    for (const fs::if_list& l : h.lists)
    {
        std::string b, k;
        if (!if_resource(l, bucket, path, b, k))
            continue;
        bool all = true;
        for (const fs::if_condition& cond : l.conditions)
        {
            bool yes;
            if (cond.etag)
            {
                if (m_store.owns(b, k))
                {
                    const object_meta* m = m_store.find(b, k);
                    yes = m && cond.value == "\"" + m->etag() + "\"";
                }
                else
                {
                    const auto it = c->dav_if_etags.find(b + '\0' + k);
                    yes = it != c->dav_if_etags.end() && !it->second.empty() && cond.value == it->second;
                }
            }
            else
                // A token holds for what its lock covers, and for a name in a folder its lock covers: making or
                // removing that name changes the folder (RFC 4918 7.4), whose token the client gives untagged.
                yes = m_locks.covers(cond.value, b, k, now) || m_locks.covers(cond.value, b, fs::parent_folder(k), now);
            all = all && yes != cond.negated;
        }
        if (all)
            return true;
    }
    app_reply(c, 412, "The If header does not hold.\n");
    return false;
}

bool storage_run::dav_may_change(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& path,
                                 bool tree, bool binding, bool request_uri)
{
    if (request_uri && !dav_if_holds(c, bucket, path))
        return false;
    if (m_locks.size() == 0)
        return true;
    const fs::if_header h = fs::parse_if(c->req.header("if"));
    const std::vector<std::string> tokens = h.ok ? fs::submitted_tokens(h) : std::vector<std::string>{};
    std::string in_the_way;
    if (m_locks.may_change(bucket, path, tree, binding, tokens, lock_principal(*c),
                           static_cast<int64_t>(m_store.now_ms()), &in_the_way) == fs::fs_err::ok)
        return true;
    std::string x = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\"><D:lock-token-submitted><D:href>";
    xml_escape_to(x, dav_href(bucket, in_the_way));
    x += "</D:href></D:lock-token-submitted></D:error>";
    app_reply(c, 423, std::move(x), "application/xml; charset=utf-8");
    return false;
}

void storage_run::dav_locks_gone(const std::string& bucket, const std::string& path, bool tree,
                                 std::function<void()> then)
{
    // Only a lock this shard knows can be there to drop, since every shard holds the same table.
    if (m_locks.size() == 0)
    {
        then();
        return;
    }
    bytes::writer w;
    w.bytes(bucket);
    w.bytes(path);
    w.flag(tree);
    lock_op("X" + w.take(), [then = std::move(then)](fs::fs_err, fs::lock_entry) { then(); });
}

std::string storage_run::dav_lockdiscovery(const std::string& bucket, const std::string& path)
{
    std::string x = "<D:lockdiscovery>";
    for (const fs::lock_entry& e : m_locks.locks_on(bucket, path, static_cast<int64_t>(m_store.now_ms())))
        x += activelock(e);
    x += "</D:lockdiscovery><D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype>"
         "<D:write/></D:locktype></D:lockentry><D:lockentry><D:lockscope><D:shared/></D:lockscope><D:locktype>"
         "<D:write/></D:locktype></D:lockentry></D:supportedlock>";
    return x;
}

void storage_run::dav_lock(const std::shared_ptr<conn>& c, std::string bucket, std::string key)
{
    s3_request& r = c->req;
    if (bucket.empty())
    {
        app_reply(c, 403, "The drive's root is not locked; a bucket or a file in it is.\n");
        return;
    }
    if (!app_allowed(c, "PUT", bucket, key))
    {
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    const uint32_t timeout = timeout_of(r.header("timeout"));
    std::weak_ptr<conn> weak = c;
    const auto answer = [this, weak](int status, const fs::lock_entry& e)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        response resp;
        resp.status = status;
        resp.headers.emplace_back("Lock-Token", "<" + e.token + ">");
        resp.headers.emplace_back("Content-Type", "application/xml; charset=utf-8");
        resp.body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:prop xmlns:D=\"DAV:\"><D:lockdiscovery>" +
                    activelock(e) + "</D:lockdiscovery></D:prop>";
        send_response(cc, std::move(resp));
    };
    const auto failed = [this, weak](fs::fs_err s)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s == fs::fs_err::lock_conflict)
            app_reply(cc, 423, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\"><D:no-conflicting-lock/>"
                      "</D:error>", "application/xml; charset=utf-8");
        else
            app_reply(cc, fs::http_status(s), std::string("Not locked: ") + fs::name_of(s) + ".\n");
    };
    // No body is a refresh of the lock the If header names.
    if (c->body.empty())
    {
        const fs::if_header h = fs::parse_if(r.header("if"));
        const std::vector<std::string> tokens = h.ok ? fs::submitted_tokens(h) : std::vector<std::string>{};
        if (tokens.size() != 1)
        {
            app_reply(c, 400, "A LOCK without a body refreshes the one lock its If header names.\n");
            return;
        }
        // A token longer than any this server hands out names no lock of it.
        if (tokens[0].size() > max_token)
        {
            app_reply(c, 412, "No such lock.\n");
            return;
        }
        bytes::writer w;
        w.bytes(tokens[0]);
        w.bytes(lock_principal(*c));
        w.u32(timeout);
        lock_op("R" + w.take(), [answer, failed](fs::fs_err s, fs::lock_entry e)
        {
            if (s == fs::fs_err::ok)
                answer(200, e);
            else
                failed(s);
        });
        return;
    }
    xml::node doc;
    const xml::node* info = xml::reader(c->body).document(doc) && doc.name == "lockinfo" && doc.ns == ns_dav ? &doc : nullptr;
    const xml::node* scope = info ? info->child("lockscope", ns_dav) : nullptr;
    const xml::node* type = info ? info->child("locktype", ns_dav) : nullptr;
    if (!scope || !type || !type->child("write", ns_dav) ||
        (!scope->child("exclusive", ns_dav) && !scope->child("shared", ns_dav)))
    {
        app_reply(c, 400, "A LOCK's body is a lockinfo of a write lock, exclusive or shared.\n");
        return;
    }
    const std::string_view depth = r.header("depth");
    if (!depth.empty() && depth != "0" && depth != "infinity" && depth != "Infinity")
    {
        app_reply(c, 400, "A lock's Depth is 0 or infinity.\n");
        return;
    }
    const bool shared = scope->child("shared", ns_dav) != nullptr;
    std::string owner = lock_owner_xml(info->child("owner", ns_dav));
    if (owner.size() > max_owner)
    {
        app_reply(c, 400, "A lock's owner is at most 8 KiB.\n");
        return;
    }
    // What the path is decides what the lock covers: a folder's to the bottom unless Depth says 0, and an unmapped name
    // is made an empty file, as RFC 4918 9.10.4 has it.
    const auto take = [this, weak, bucket, timeout, shared, depth = std::string(depth), owner, answer, failed](
                          std::string root, bool folder, bool make)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        bytes::writer w;
        w.bytes(bucket);
        w.bytes(root);
        w.flag(folder && depth != "0");
        w.u8(shared ? 1 : 0);
        w.u32(timeout);
        w.bytes(owner);
        w.bytes(lock_principal(*cc));
        lock_op("L" + w.take(), [this, bucket, root, make, answer, failed](fs::fs_err s, fs::lock_entry e)
        {
            if (s != fs::fs_err::ok)
            {
                failed(s);
                return;
            }
            if (!make)
            {
                answer(200, e);
                return;
            }
            s3_error err;
            auto put = put_whole(bucket, root, object_meta{}, std::string{}, [answer, e](st ps, const put_result*)
            {
                answer(ps == st::ok ? 201 : 500, e);
            }, err);
            if (!put)
                answer(500, e);
        });
    };
    if (key.empty() || key.back() == '/')
    {
        take(key, true, false);
        return;
    }
    m_store.stat_object(bucket, key, [this, weak, bucket, key, take](st s, const object_meta&)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s == st::ok)
        {
            take(key, false, false);
            return;
        }
        list_query q;
        q.prefix   = key + "/";
        q.max_keys = 1;
        m_node.list(bucket, q, [weak, key, take](st s2, list_page p)
        {
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            const bool folder = s2 == st::ok && (!p.objects.empty() || !p.prefixes.empty());
            take(folder ? key + "/" : key, folder, !folder);
        });
    });
}

void storage_run::dav_unlock(const std::shared_ptr<conn>& c, std::string bucket, std::string key)
{
    std::string_view t = c->req.header("lock-token");
    if (t.size() >= 2 && t.front() == '<' && t.back() == '>')
        t = t.substr(1, t.size() - 2);
    if (t.empty())
    {
        app_reply(c, 400, "UNLOCK names its lock in a Lock-Token header.\n");
        return;
    }
    if (t.size() > max_token)
    {
        app_reply(c, 409, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\"><D:lock-token-matches-request-uri/>"
                          "</D:error>\n");
        return;
    }
    // A folder named without its slash is unlocked by the lock it is under all the same.
    std::string path = std::move(key);
    if (!path.empty() && path.back() != '/' && !m_locks.covers(t, bucket, path, static_cast<int64_t>(m_store.now_ms())) &&
        m_locks.covers(t, bucket, path + "/", static_cast<int64_t>(m_store.now_ms())))
        path += '/';
    bytes::writer w;
    w.bytes(bucket);
    w.bytes(path);
    w.bytes(t);
    w.bytes(lock_principal(*c));
    std::weak_ptr<conn> weak = c;
    lock_op("U" + w.take(), [this, weak](fs::fs_err s, fs::lock_entry)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s == fs::fs_err::ok)
            app_reply(cc, 204);
        else if (s == fs::fs_err::conflict)
            app_reply(cc, 409, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\"><D:lock-token-matches-request-uri/>"
                      "</D:error>", "application/xml; charset=utf-8");
        else
            app_reply(cc, fs::http_status(s), std::string("Not unlocked: ") + fs::name_of(s) + ".\n");
    });
}

}   // namespace socketley::storage
