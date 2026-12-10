// The WebDAV drive's locks, enforced: LOCK and UNLOCK over fs::lock_table, and the check every changing method makes.
//
// Every shard holds the same table and checks it where the request is. Shard 0 decides each lock, refresh, unlock and
// drop, tells every other shard the entry it made or the token it gave up, and answers only then, so a change any
// shard takes after the answer sees the lock. A shard that starts takes in the locks its siblings hold.
#include <algorithm>
#include <charconv>

#include "s3_notify.h"
#include "storage_run.h"
#include "storage_dav.h"
#include "storage_fs.h"

#include "s3_xml.h"
#include "s3_names.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/xml_doc.h"
#include "../../shared/loop/coarse_clock.h"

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

std::string activelock(const fs::lock_entry& e, const dav_view* v = nullptr)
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
    xml_escape_to(x, dav_href(e.bucket, e.root, v));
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

void storage_run::keep_folder_times()
{
    const auto due = m_store.take_folder_times_due();
    const std::string path = m_store.options().dir + "/.fs/folder-times." + std::to_string(m_store.shard());
    if (due.empty())
        return;
    std::string out;
    for (const auto& [bucket, folder, ms] : due)
        out += bucket + '\t' + hex_encode(folder) + '\t' + std::to_string(ms) + '\n';
    const std::string tmp = path + ".tmp";
    if (::mkdir((m_store.options().dir + "/.fs").c_str(), 0700) != 0 && errno != EEXIST)
        return;
    if (FILE* f = std::fopen(tmp.c_str(), "w"))
    {
        const bool ok = std::fwrite(out.data(), 1, out.size(), f) == out.size() && std::fflush(f) == 0 &&
                        ::fsync(::fileno(f)) == 0;
        std::fclose(f);
        if (ok && ::rename(tmp.c_str(), path.c_str()) == 0)
            return;
    }
    LOG_WARN("storage: the folders' times not yet in their markers are not kept for the next start");
}

void storage_run::restore_folder_times()
{
    const std::string path = m_store.options().dir + "/.fs/folder-times." + std::to_string(m_store.shard());
    FILE* f = std::fopen(path.c_str(), "r");
    if (!f)
        return;
    char line[8192];
    while (std::fgets(line, sizeof line, f))
    {
        std::string_view l(line);
        while (!l.empty() && (l.back() == '\n' || l.back() == '\r'))
            l.remove_suffix(1);
        const size_t a = l.find('\t'), b = a == std::string_view::npos ? a : l.find('\t', a + 1);
        std::string folder;
        int64_t ms = 0;
        if (b == std::string_view::npos || !hex_decode(l.substr(a + 1, b - a - 1), folder) ||
            std::from_chars(l.data() + b + 1, l.data() + l.size(), ms).ec != std::errc{})
            continue;
        m_store.restore_folder_time(l.substr(0, a), folder, ms);
    }
    std::fclose(f);
    ::unlink(path.c_str());
}

void storage_run::fs_setup()
{
    // A start of its own in every handle id, never 0, so what an earlier start held can be told apart and dropped.
    uint16_t e = 0;
    if (!socketley::random_bytes(&e, sizeof e))
        e = static_cast<uint16_t>(m_store.now_ms());
    m_handle_epoch = e ? e : 1;
    m_node.set_fs_handler([this](std::string_view body, shard_node::fs_reply reply) { fs_serve(body, std::move(reply)); });
    // Read now, before this start renames a folder of its own, whose record would look like one left behind.
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    m_tree_moves_pending = m_fs_backing->tree_moves_left();
}

void storage_run::fs_tick()
{
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    m_locks.sweep(now);
    lock_home_tick();
    // A break no client acknowledged in time is taken as given, and the opens that waited on it go on.
    if (m_store.shard() == 0)
        if (auto keys = m_handles.expire(now); !keys.empty())
            state_told(keys, []() {});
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
    // A folder's rename a crash cut short is ended: forward, or back where it was being taken back.
    if (!m_tree_moves_pending.empty())
        m_fs_backing->resume_tree_moves();
    if (!m_state_synced && !m_state_syncing && m_store.shards() > 1)
        state_sync();
    if (m_locks_synced || m_store.shards() <= 1)
    {
        m_locks_synced = true;
        return;
    }
    if (m_locks_syncing)
        return;
    // Every sibling's locks, which are the same table, so a shard that was gone serves none it never heard of: each
    // sibling's a page at a time, and synced only when every one's last page is in.
    m_locks_syncing = true;
    auto all = std::make_shared<bool>(true);
    auto left = std::make_shared<uint32_t>(m_store.shards() - 1);
    for (uint32_t peer = 0; peer < m_store.shards(); ++peer)
        if (peer != m_store.shard())
            locks_page(peer, {}, all, left);
}

void storage_run::locks_page(uint32_t peer, std::string after, std::shared_ptr<bool> all, std::shared_ptr<uint32_t> left)
{
    std::weak_ptr<bool> alive = m_store.alive_token();
    m_node.fs_call(peer, "D" + after, [this, alive, peer, all, left](bool ok, std::string_view reply)
    {
        if (alive.expired() || !*alive.lock())
            return;
        bytes::reader r(reply);
        uint32_t n = 0;
        bool more = false;
        std::string last;
        bool whole = ok && r.u32(n);
        for (uint32_t i = 0; whole && i < n; ++i)
        {
            std::string_view one;
            fs::lock_entry e;
            whole = r.view(one, 64 * 1024) && fs::decode_lock(one, e);
            if (whole)
            {
                last = e.token;
                m_locks.apply(e);
            }
        }
        whole = whole && r.flag(more) && (!more || !last.empty());
        if (whole && more)
        {
            locks_page(peer, std::move(last), all, left);
            return;
        }
        *all = *all && whole;
        if (--*left != 0)
            return;
        m_locks_syncing = false;
        m_locks_synced  = *all || ++m_locks_sync_tries > 30;
    });
}

void storage_run::state_sync()
{
    std::weak_ptr<bool> alive = m_store.alive_token();
    m_state_syncing = true;
    // Shard 0 that started knows no lock, so none its siblings were told of by the one before holds any more. It says
    // so at its first tick, when clients may hold opens and leases of it already, which its siblings were told of:
    // the wipe names this start, and a sibling forgets only the entries of another (a wipe of all took those leases
    // away, and a write landing on a sibling or an S3 PUT on the key's owner broke none of them --
    // test_storage_drive_multiproto_live, 7 of 10 red in the first second after a start).
    if (m_store.shard() == 0)
    {
        bytes::writer w;
        w.u64(m_table_epoch);
        m_node.fs_each("W" + w.take(), [](uint32_t, bool, std::string_view) {}, [this, alive]()
        {
            if (alive.expired() || !*alive.lock())
                return;
            m_state_syncing = false;
            m_state_synced  = true;
        });
        return;
    }
    m_state_told_since.clear();
    state_page({});
}

void storage_run::state_page(std::string after)
{
    std::weak_ptr<bool> alive = m_store.alive_token();
    m_node.fs_call(0, "Q" + after, [this, alive](bool ok, std::string_view answer)
    {
        if (alive.expired() || !*alive.lock())
            return;
        bytes::reader r(answer.empty() ? answer : answer.substr(1));
        uint32_t n = 0;
        uint64_t epoch = 0;
        bool more = false;
        std::string last;
        bool whole = ok && !answer.empty() && answer[0] == static_cast<char>(fs::fs_err::ok) && r.u64(epoch) &&
                     r.u32(n);
        for (uint32_t i = 0; whole && i < n; ++i)
        {
            std::string_view one;
            std::string key;
            std::vector<fs::range_lock> held;
            std::vector<fs::lease_entry> leases;
            whole = r.view(one, dump_max) && fs::decode_state(one, key, held, leases);
            if (!whole)
                break;
            last = key;
            if (!m_state_told_since.contains(key))
                state_apply(key, std::move(held), std::move(leases), epoch);
        }
        whole = whole && r.flag(more) && (!more || !last.empty());
        // The next page, or done; a page that did not come whole leaves the shard unsynced, to ask again.
        if (whole && more)
        {
            state_page(std::move(last));
            return;
        }
        m_state_syncing = false;
        if (!whole)
            return;
        m_state_told_since.clear();
        m_state_synced = true;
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
        // A changes_since: this shard's changes of a folder after a token's number for it (share_P76 8.2.7).
        case 'e':
            reply(true, changes_part(body.substr(1)));
            return;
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
        // A lock home's change to its WebDAV locks, or the resync of them (storage_lock_home.cpp).
        case 'M':
            lock_mirror_here(body.substr(1));
            reply(true, {});
            return;
        // From shard 0: the shards that watch a bucket.
        case 'V':
            watch_told(body);
            reply(true, {});
            return;
        // From the shard storage_rpc asked: this shard's part of `sessions` or `disconnect <who>` (storage_rpc v5).
        case 'v':
        {
            std::vector<std::string> words;
            std::string_view rest = body.substr(1);
            while (!rest.empty() && words.size() < 4)
            {
                const size_t nl = rest.find('\n');
                words.emplace_back(rest.substr(0, nl));
                rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            }
            if (words.empty() || (words[0] != "sessions" && words[0] != "disconnect"))
            {
                reply(false, {});
                return;
            }
            reply(true, drive_verb_part(words));
            return;
        }
        // From the owner of a key: a change of it, for this shard's watches of its bucket.
        case 'n':
        {
            bytes::reader r(body.substr(1));
            std::string bucket;
            uint8_t action = 0;
            fs::key_change c;
            if (!r.bytes(bucket, 255) || !r.u8(action) || action < 1 || action > 6 || !r.bytes(c.key, 4096) ||
                !r.bytes(c.old_key, 4096))
            {
                reply(false, {});
                return;
            }
            c.action = static_cast<fs::change_action>(action);
            changed_here(bucket, c);
            reply(true, {});
            return;
        }
        // From shard 0: a key's byte-range locks and leases as they now are, and all of them gone with a shard 0 that
        // started.
        case 'P':
        {
            std::string key;
            std::vector<fs::range_lock> held;
            std::vector<fs::lease_entry> leases;
            bytes::reader r(body.substr(1));
            uint64_t epoch = 0;
            if (!r.u64(epoch) || !fs::decode_state(r.rest(), key, held, leases))
            {
                reply(false, {});
                return;
            }
            if (m_state_syncing)
                m_state_told_since.insert(key);
            state_apply(key, std::move(held), std::move(leases), epoch);
            reply(true, {});
            return;
        }
        case 'W':
        {
            bytes::reader r(body.substr(1));
            uint64_t epoch = 0;
            if (!r.u64(epoch))
            {
                reply(false, {});
                return;
            }
            std::vector<std::string> keys;
            for (const auto& [k, v] : m_key_state)
                if (v.epoch != epoch)
                    keys.push_back(k);
            for (const std::string& k : keys)
                state_apply(k, {}, {}, 0);
            reply(true, {});
            return;
        }
        // From the shard renaming a file: this shard's staging of it commits first, or takes its new name after.
        case 'm':
        {
            bytes::reader r(body.substr(1));
            std::string bucket, from, to;
            bool after = false;
            if (!r.bytes(bucket, 255) || !r.bytes(from, 4096) || !r.bytes(to, 4096) || !r.flag(after))
            {
                reply(false, {});
                return;
            }
            moved_elsewhere(bucket, from, to, after, [reply]() { reply(true, {}); });
            return;
        }
        // From shard 0: an open of this shard is to have its writes committed, for another shard's open to read.
        case 'C':
        {
            bytes::reader r(body.substr(1));
            uint64_t open = 0;
            if (!r.u64(open))
            {
                reply(false, {});
                return;
            }
            flush_delivered(open, [reply]() { reply(true, {}); });
            return;
        }
        // From shard 0: a break of the lease an open of this shard holds, for its client.
        case 'K':
        {
            fs::lease_break b;
            bytes::reader r(body.substr(1));
            uint32_t epoch = 0;
            uint8_t why = 0, spoke = 0;
            if (!r.u64(b.open) || !r.bytes(b.key, 2048) || !r.u32(b.from) || !r.u32(b.to) || !r.u32(epoch) ||
                !r.flag(b.ack) || !r.flag(b.forced) || !r.u8(why) || !r.u8(spoke) || why >= fs::break_causes ||
                spoke >= fs::break_protos)
            {
                reply(false, {});
                return;
            }
            b.epoch = static_cast<uint16_t>(epoch);
            b.cause = static_cast<fs::break_cause>(why);
            b.proto = static_cast<fs::break_proto>(spoke);
            break_delivered(b);
            reply(true, {});
            return;
        }
        // What this shard holds of a bucket, its owner's buckets and the store, for a drive's free space.
        case 'q':
        {
            bytes::reader r(body.substr(1));
            std::string bucket;
            if (!r.bytes(bucket, 255))
            {
                reply(false, {});
                return;
            }
            const object_store::space_report sp = m_store.space_of(bucket);
            bytes::writer w;
            w.u64(sp.bucket_bytes);
            w.u64(sp.owner_bytes);
            w.u64(sp.store_bytes);
            reply(true, w.take());
            return;
        }
        // A folder's change value: this shard's count of changes under it, and when this shard started.
        case 'g':
        {
            bytes::reader r(body.substr(1));
            std::string bucket, folder;
            if (!r.bytes(bucket, 255) || !r.bytes(folder, 4096))
            {
                reply(false, {});
                return;
            }
            bytes::writer w;
            w.u64(m_store.folder_change_count(bucket, folder));
            w.u64(m_store.started_ms());
            w.u64(static_cast<uint64_t>(m_store.folder_named_ms(bucket, folder)));
            reply(true, w.take());
            return;
        }
        // A folder's rename begins (its listings here wait, and one under way is made again) or ends.
        case 'r':
        case 'u':
        {
            bytes::reader r(body.substr(1));
            std::string bucket, from, to;
            if (!r.bytes(bucket, 255) || !r.bytes(from, 4096) || !r.bytes(to, 4096))
            {
                reply(false, {});
                return;
            }
            if (body[0] == 'u')
                tree_rename_over(bucket, from, to);
            else
                tree_rename_told(std::move(bucket), std::move(from), std::move(to));
            reply(true, {});
            return;
        }
        // A file looked up by its id: this shard's key with it, empty for none -- or for another generation than the
        // one after the id, where one is.
        case 'i':
        {
            bytes::reader r(body.substr(1));
            std::string bucket;
            uint64_t fid = 0;
            if (!r.bytes(bucket, 255) || !r.u64(fid))
            {
                reply(false, {});
                return;
            }
            uint32_t gen = 0;
            const bool checked = r.left() >= 4 && r.u32(gen);
            reply(true, m_store.key_of_id(bucket, fid, checked ? &gen : nullptr));
            return;
        }
        // A name looked up ignoring case: this shard's keys of the bucket with that folding.
        case 'f':
        {
            bytes::reader r(body.substr(1));
            std::string bucket, folded;
            if (!r.bytes(bucket, 255) || !r.bytes(folded, 4096))
            {
                reply(false, {});
                return;
            }
            const std::vector<std::string> keys = m_store.folded_keys(bucket, folded);
            bytes::writer w;
            w.u32(static_cast<uint32_t>(std::min<size_t>(keys.size(), 64)));
            for (size_t i = 0; i < keys.size() && i < 64; ++i)
                w.bytes(keys[i]);
            reply(true, w.take());
            return;
        }
        // A page of the table after the token given, and whether more follow: an answer holds dump_max, the table more.
        case 'D':
        {
            bytes::writer w;
            bool more = false;
            const std::vector<fs::lock_entry> some = m_locks.page(body.substr(1), dump_max, now, more);
            w.u32(static_cast<uint32_t>(some.size()));
            for (const fs::lock_entry& e : some)
                w.bytes(fs::encode_lock(e));
            w.flag(more);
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
    // Each entry made goes to every sibling before the answer, and each token given up likewise; called before this returns.
    const auto tell = [this, &answer](std::vector<std::string> msgs, std::string out)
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
        // A shard's watches of a bucket began or ended: every shard is told which shards watch it now.
        case 'S':
        {
            uint32_t shard = 0;
            bool on = false;
            if (!r.bytes(bucket, 255) || !r.u32(shard) || !r.flag(on))
                break;
            auto& counts = m_watch_counts[bucket];
            if (on)
                counts[shard] = 1;
            else
                counts.erase(shard);
            bytes::writer w;
            w.bytes(bucket);
            w.u32(static_cast<uint32_t>(counts.size()));
            for (const auto& [sh, n] : counts)
                w.u32(sh);
            if (counts.empty())
                m_watch_counts.erase(bucket);
            std::string told = "V" + w.take();
            watch_told(told);
            tell({std::move(told)}, err_reply(fs::fs_err::ok));
            return;
        }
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
            lock_home_push(bucket, {"a" + fs::encode_lock(e)});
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
            lock_home_push(e.bucket, {"a" + fs::encode_lock(e)});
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
            lock_home_push(bucket, {"f" + token});
            tell({"F" + token}, err_reply(s));
            return;
        }
        // An open: admitted, its lease granted, and every lease it breaks told to its holder; what it changed of the
        // key's leases is told every shard before the answer, so a write anywhere after it meets the new lease.
        case 'H':
        {
            uint64_t id = 0;
            uint32_t epoch = 0;
            uint8_t spoke = 0;
            fs::open_ask ask;
            if (!r.bytes(bucket, 2048) || !r.u64(id) || !r.u32(ask.uses) || !r.u32(ask.shares) ||
                !r.bytes(ask.lease.key, 64) || !r.u32(ask.lease.want) || !r.u32(epoch) ||
                !r.flag(ask.lease.level_only) || !r.flag(ask.overwrite) || !r.flag(ask.directory) ||
                !r.flag(ask.may_wait) || !r.flag(ask.not_stat) || !r.flag(ask.not_stat_oplock) || !r.flag(ask.waited) || !r.flag(ask.delete_on_close) || !r.bytes(ask.app, 16) || !r.flag(ask.app_versioned) || !r.u64(ask.app_high) ||
                !r.u64(ask.app_low) || !r.bytes(ask.client, 16) || !r.flag(ask.new_name) || !r.flag(ask.only_new) ||
                !r.u8(spoke) || spoke >= fs::break_protos)
                break;
            ask.proto = static_cast<fs::break_proto>(spoke);
            ask.lease.epoch = static_cast<uint16_t>(epoch);
            open_decide(std::move(bucket), id, ask, [answer = std::move(answer)](fs::fs_err s, const fs::open_got& got)
            {
                answer(err_reply(s) + open_answer(got));
            });
            return;
        }
        case 'k':
        {
            uint64_t id = 0;
            std::string lease;
            uint32_t state = 0;
            if (!r.u64(id) || !r.bytes(lease, 64) || !r.u32(state))
                break;
            std::string key;
            std::vector<fs::lease_break> breaks;
            const fs::fs_err s = m_handles.ack(id, lease, state, key, now, breaks);
            if (s != fs::fs_err::ok)
            {
                answer(err_reply(s));
                return;
            }
            // A WRITE that came during the break breaks the lease on once it is acknowledged.
            breaks_sent(std::move(breaks));
            state_told({key}, [answer = std::move(answer)]() { answer(err_reply(fs::fs_err::ok)); });
            return;
        }
        // A rename about to be made: a folder's refused while a file under it is open, a file's once the other
        // leases of it have given up their handles.
        case 'T':
        {
            bool tree = false;
            std::string lease;
            if (!r.bytes(bucket, 2048) || !r.flag(tree) || !r.bytes(lease, 64))
                break;
            // A folder: its rename begins in the table (the lease field names where it goes, bucket\0to).
            if (tree)
            {
                if (lease.empty())
                {
                    answer(err_reply(m_handles.rename_under(bucket)));
                    return;
                }
                std::vector<fs::lease_break> breaks;
                std::vector<std::string> keys;
                uint8_t spoke = 0;
                if (r.left() > 0 && (!r.u8(spoke) || spoke >= fs::break_protos))
                    break;
                const fs::fs_err s = m_handles.begin_tree_move(bucket, lease, now, breaks, keys);
                caused(breaks, fs::break_cause::rename, static_cast<fs::break_proto>(spoke));
                const bool any = !breaks.empty();
                breaks_sent(std::move(breaks));
                if (!any)
                {
                    answer(err_reply(s));
                    return;
                }
                state_told(std::move(keys), [answer = std::move(answer), s]() { answer(err_reply(s)); });
                return;
            }
            // The key it replaces, where it replaces one (absent in an older message).
            std::string onto;
            if (r.left() > 0 && !r.bytes(onto, 2048))
                break;
            uint8_t spoke = 0;
            if (r.left() > 0 && (!r.u8(spoke) || spoke >= fs::break_protos))
                break;
            std::vector<fs::lease_break> breaks;
            const fs::fs_err s = m_handles.renaming(bucket, lease, now, breaks, onto);
            caused(breaks, fs::break_cause::rename, static_cast<fs::break_proto>(spoke));
            const bool any = !breaks.empty();
            breaks_sent(std::move(breaks));
            if (!any)
            {
                answer(err_reply(s));
                return;
            }
            state_told({bucket}, [answer = std::move(answer), s]() { answer(err_reply(s)); });
            return;
        }
        // A folder's rename over: its keys are open to every client again.
        case 'E':
        {
            std::string to;
            if (!r.bytes(bucket, 2048) || !r.bytes(to, 2048))
                break;
            m_handles.end_tree_move(bucket, to);
            answer(err_reply(fs::fs_err::ok));
            return;
        }
        // A child of a folder changed: its directory leases' read caching broken.
        case 'p':
        {
            std::string spared;
            uint8_t why = 0, spoke = 0;
            if (!r.bytes(bucket, 2048) || !r.bytes(spared, 64) || !r.u8(why) || !r.u8(spoke) ||
                why >= fs::break_causes || spoke >= fs::break_protos)
                break;
            std::vector<fs::lease_break> breaks = m_handles.child_changed(bucket, now, spared);
            caused(breaks, static_cast<fs::break_cause>(why), static_cast<fs::break_proto>(spoke));
            const bool any = !breaks.empty();
            breaks_sent(std::move(breaks));
            if (!any)
            {
                answer(err_reply(fs::fs_err::ok));
                return;
            }
            state_told({bucket}, [answer = std::move(answer)]() { answer(err_reply(fs::fs_err::ok)); });
            return;
        }
        case 'Y':
        {
            std::string lease;
            uint8_t why = 0, spoke = 0;
            if (!r.bytes(bucket, 2048) || !r.bytes(lease, 64) || !r.u8(why) || !r.u8(spoke) ||
                why >= fs::break_causes || spoke >= fs::break_protos)
                break;
            std::vector<fs::lease_break> breaks = m_handles.written(bucket, lease, now);
            caused(breaks, static_cast<fs::break_cause>(why), static_cast<fs::break_proto>(spoke));
            const bool any = !breaks.empty();
            breaks_sent(std::move(breaks));
            if (!any)
            {
                answer(err_reply(fs::fs_err::ok));
                return;
            }
            state_told({bucket}, [answer = std::move(answer)]() { answer(err_reply(fs::fs_err::ok)); });
            return;
        }
        // What G, N and Z let go or move of an open's byte-range locks is told before the answer, as B's locks are.
        case 'G':
        {
            uint64_t id = 0;
            if (!r.u64(id))
                break;
            state_told(m_handles.release(id), [answer = std::move(answer)]() { answer(err_reply(fs::fs_err::ok)); });
            return;
        }
        // An open closed by its client, answered with whether it was the last of a delete-pending file (bit 1: the
        // closer removes it now) and, for a named stream's, the last of that stream set to be removed (bit 2).
        case 'c':
        {
            uint64_t id = 0;
            if (!r.u64(id))
                break;
            bool remove_now = false, remove_stream = false;
            m_remote_opens.erase(id);
            std::vector<std::string> changed = m_handles.release(id, remove_now, &remove_stream);
            state_told(std::move(changed), [answer = std::move(answer), remove_now, remove_stream]()
            {
                answer(err_reply(fs::fs_err::ok) +
                       std::string(1, static_cast<char>((remove_now ? 1 : 0) | (remove_stream ? 2 : 0))));
            });
            return;
        }
        // Another node still holds these opens of buckets kept here.
        case 'O':
        {
            uint32_t n = 0;
            if (!r.u32(n))
                break;
            for (uint32_t i = 0; i < n; ++i)
            {
                uint64_t id = 0;
                if (!r.u64(id))
                    break;
                if (auto it = m_remote_opens.find(id); it != m_remote_opens.end())
                    it->second = now;
            }
            answer(err_reply(fs::fs_err::ok));
            return;
        }
        // A file set to be removed when its last open closes (a disposition), or that no longer is.
        case 'd':
        {
            uint64_t id = 0;
            bool on = false;
            if (!r.u64(id) || !r.flag(on))
                break;
            std::vector<fs::lease_break> breaks;
            std::string key;
            const fs::fs_err s = m_handles.set_delete_pending(id, on, now, breaks, key);
            const bool any = !breaks.empty();
            breaks_sent(std::move(breaks));
            if (!any)
            {
                answer(err_reply(s));
                return;
            }
            state_told({key}, [answer = std::move(answer), s]() { answer(err_reply(s)); });
            return;
        }
        case 'N':
        {
            uint64_t id = 0;
            if (!r.u64(id) || !r.bytes(bucket, 2048))
                break;
            state_told(m_handles.rename(id, bucket), [answer = std::move(answer)]() { answer(err_reply(fs::fs_err::ok)); });
            return;
        }
        case 'Z':
        {
            uint32_t shard = 0, epoch = 0;
            if (!r.u32(shard) || !r.u32(epoch))
                break;
            state_told(m_handles.drop_shard(shard, epoch), [answer = std::move(answer)]() { answer(err_reply(fs::fs_err::ok)); });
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
            state_told({key}, [answer = std::move(answer), s]() { answer(err_reply(s)); });
            return;
        }
        // A POSIX lock owner's ranges changed at once (handle_table::relock): those given up, those taken.
        case 'b':
        {
            uint64_t id = 0;
            if (!r.u64(id))
                break;
            std::vector<fs::range_req> lists[2];
            bool read = true;
            for (auto& list : lists)
            {
                uint32_t n = 0;
                if (!r.u32(n) || n > 4096 || r.left() < 17ull * n)
                {
                    read = false;
                    break;
                }
                list.resize(n);
                for (fs::range_req& q : list)
                    read = read && r.u64(q.off) && r.u64(q.len) && r.flag(q.exclusive);
            }
            if (!read || r.left() != 0)
                break;
            std::string key;
            const fs::fs_err s = m_handles.relock(id, lists[0], lists[1], key);
            if (key.empty() || s != fs::fs_err::ok)
            {
                answer(err_reply(s));
                return;
            }
            state_told({key}, [answer = std::move(answer), s]() { answer(err_reply(s)); });
            return;
        }
        // A password about to be checked on some shard, counted as failed before it is, so tries made side by side
        // on many shards are no more than the bar lets through; J takes the count back when it held.
        case 'I':
        case 'J':
        {
            std::string who;
            bool held = false;
            if (!r.bytes(who, 64) || (kind == 'J' && !r.flag(held)))
                break;
            if (kind == 'J')
            {
                if (held)
                    m_misses.forgive(who);
                answer(err_reply(fs::fs_err::ok));
                return;
            }
            // The bar counts in minutes: the kernel's tick is clock enough, here as in storage_dav.cpp.
            const auto t = socketley::coarse_now();
            const int64_t wait = m_misses.barred_for(who, t);
            if (!wait)
                m_misses.missed(who, t);
            bytes::writer w;
            w.u64(static_cast<uint64_t>(wait));
            answer(err_reply(fs::fs_err::ok) + w.take());
            return;
        }
        // A shard that starts: every key's locks, which it then checks its reads and writes against.
        // A page of them after the key given, in the keys' order, and whether more follow.
        case 'Q':
        {
            bytes::writer w;
            std::vector<std::string> keys = m_handles.locked_keys();
            std::sort(keys.begin(), keys.end());
            const std::string_view after = body.substr(1);
            std::vector<std::string> enc;
            size_t total = 0;
            bool more = false;
            for (auto k = after.empty() ? keys.begin() : std::upper_bound(keys.begin(), keys.end(), after); k != keys.end(); ++k)
            {
                std::string one = fs::encode_state(*k, m_handles.ranges_of(*k), m_handles.leases_of(*k));
                if (!enc.empty() && total + one.size() + 4 > dump_max)
                {
                    more = true;
                    break;
                }
                total += one.size() + 4;
                enc.push_back(std::move(one));
            }
            w.u64(m_table_epoch);
            w.u32(static_cast<uint32_t>(enc.size()));
            for (const std::string& e : enc)
                w.bytes(e);
            w.flag(more);
            answer(err_reply(fs::fs_err::ok) + w.take());
            return;
        }
        case 'X':
        {
            if (!r.bytes(bucket, 255) || !r.bytes(root, 1024) || !r.flag(tree))
                break;
            std::vector<std::string> msgs, pushed;
            for (std::string& t : m_locks.drop(bucket, root, tree))
            {
                pushed.push_back("f" + t);
                msgs.push_back("F" + t);
            }
            lock_home_push(bucket, std::move(pushed));
            tell(std::move(msgs), err_reply(fs::fs_err::ok));
            return;
        }
        default:
            break;
    }
    answer(err_reply(fs::fs_err::io));
}

void storage_run::open_decide(std::string key, uint64_t id, const fs::open_ask& ask,
                              std::function<void(fs::fs_err, const fs::open_got&)> answer)
{
    // What a call's 'H' can carry is all an open entered here may name.
    if (key.size() > 2048 || ask.lease.key.size() > 64 || ask.app.size() > 16 || ask.client.size() > 16)
    {
        answer(fs::fs_err::io, {});
        return;
    }
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    fs::open_got got;
    std::vector<fs::lease_break> breaks;
    // The leases before, in a vector of a per-thread pool, one for each open decided at once, so none is copied anew.
    static thread_local std::vector<std::vector<fs::lease_entry>> spare_snaps;
    std::vector<fs::lease_entry> before;
    if (!spare_snaps.empty())
    {
        before = std::move(spare_snaps.back());
        spare_snaps.pop_back();
    }
    const size_t had = m_handles.leases_into(key, before);
    const fs::fs_err s = m_handles.admit(key, id, ask, now, got, breaks);
    // An open that removes its file at its close breaks as a delete does.
    caused(breaks, ask.delete_on_close ? fs::break_cause::remove : fs::break_cause::open, ask.proto);
    // Another node's open of a bucket kept here lasts while that node renews it (lock_home_tick).
    if (s == fs::fs_err::ok && (id >> 48) >= m_store.shards())
        m_remote_opens[id] = now;
    // The answer holds what a call's answer carries, the same for an open entered here and one of another shard.
    fs::open_got told;
    told.lease_state = got.lease_state;
    told.epoch = got.epoch;
    told.breaking = got.breaking;
    told.flushed = !got.flush.empty();
    told.existed = got.existed;
    // An open of the instance closed for this one changed what the key holds (its ranges too).
    // The opens closed for this one's application instance are told so once what they wrote is committed
    // (they are among the flushes), so the new open reads it.
    std::vector<fs::lease_break> forced;
    for (auto it = breaks.begin(); it != breaks.end();)
        if (it->forced)
        {
            forced.push_back(std::move(*it));
            it = breaks.erase(it);
        }
        else
            ++it;
    breaks_sent(std::move(breaks));
    const bool changed = !forced.empty() || !m_handles.leases_are(key, before, had);
    if (spare_snaps.size() < 8)
        spare_snaps.push_back(std::move(before));
    // What other shards' opens wrote is committed first, so the open reads it.
    // With nothing of other shards' to commit first, as an open on one shard is, answered here.
    if (got.flush.empty())
    {
        breaks_sent(std::move(forced));
        if (!changed)
            answer(s, told);
        else
            state_told(key, [answer = std::move(answer), s, told]() { answer(s, told); });
        return;
    }
    flushes_sent(got.flush, [this, key = std::move(key), changed, answer = std::move(answer), forced = std::move(forced),
                             s, told]() mutable
    {
        breaks_sent(std::move(forced));
        if (!changed)
        {
            answer(s, told);
            return;
        }
        state_told(key, [answer = std::move(answer), s, told]() { answer(s, told); });
    });
}

std::string storage_run::open_answer(const fs::open_got& got)
{
    bytes::writer w;
    w.u32(got.lease_state);
    w.u32(got.epoch);
    w.flag(got.breaking);
    w.flag(got.flushed);
    w.flag(got.existed);
    return w.take();
}

bool storage_run::open_answer_read(std::string_view more, fs::open_got& got)
{
    bytes::reader r(more);
    uint32_t epoch = 0;
    if (!r.u32(got.lease_state) || !r.u32(epoch) || !r.flag(got.breaking) || !r.flag(got.flushed) || !r.flag(got.existed))
        return false;
    got.epoch = static_cast<uint16_t>(epoch);
    return true;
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
    m_node.fs_call_patiently(0, std::move(body), [read, cb](bool ok, std::string_view answer)
    {
        if (!ok)
        {
            cb(fs::fs_err::busy);
            return;
        }
        read(answer);
    });
}

std::string storage_run::open_call(std::string_view bucket_key, uint64_t id, const fs::open_ask& ask)
{
    bytes::writer bw;
    bw.bytes(fs::table_key(std::string(bucket_key), ask));
    bw.u64(id);
    bw.u32(ask.uses);
    bw.u32(ask.shares);
    bw.bytes(ask.lease.key);
    bw.u32(ask.lease.want);
    bw.u32(ask.lease.epoch);
    bw.flag(ask.lease.level_only);
    bw.flag(ask.overwrite);
    bw.flag(ask.directory);
    bw.flag(ask.may_wait);
    bw.flag(ask.not_stat);
    bw.flag(ask.not_stat_oplock);
    bw.flag(ask.waited);
    bw.flag(ask.delete_on_close);
    bw.bytes(ask.app);
    bw.flag(ask.app_versioned);
    bw.u64(ask.app_high);
    bw.u64(ask.app_low);
    bw.bytes(ask.client);
    bw.flag(ask.new_name);
    bw.flag(ask.only_new);
    bw.u8(static_cast<uint8_t>(ask.proto));
    return "H" + bw.take();
}

void storage_run::handle_call(std::string body, std::function<void(fs::fs_err, std::string_view)> cb)
{
    // The callback moves into the one closure the answer takes.
    if (m_store.shard() == 0)
    {
        lock_decide(std::move(body), [cb = std::move(cb)](std::string answer)
        {
            if (answer.empty() || static_cast<uint8_t>(answer[0]) > static_cast<uint8_t>(fs::fs_err_last))
                cb(fs::fs_err::busy, {});
            else
                cb(static_cast<fs::fs_err>(answer[0]), std::string_view(answer).substr(1));
        });
        return;
    }
    auto read = [cb](std::string_view answer)
    {
        if (answer.empty() || static_cast<uint8_t>(answer[0]) > static_cast<uint8_t>(fs::fs_err_last))
            cb(fs::fs_err::busy, {});
        else
            cb(static_cast<fs::fs_err>(answer[0]), answer.substr(1));
    };
    m_node.fs_call_patiently(0, std::move(body), [read, cb](bool ok, std::string_view answer)
    {
        if (!ok)
        {
            cb(fs::fs_err::busy, {});
            return;
        }
        read(answer);
    });
}

void storage_run::state_told(const std::string& key, std::function<void()> then)
{
    state_told(std::span<const std::string>(&key, 1), std::move(then));
}

void storage_run::state_told(std::span<const std::string> keys, std::function<void()> then)
{
    if (keys.empty())
    {
        then();
        return;
    }
    for (const std::string& k : keys)
        state_apply(k, m_handles.ranges_of(k), m_handles.leases_of(k), m_table_epoch);
    if (m_store.shards() <= 1)
    {
        then();
        return;
    }
    auto left = std::make_shared<size_t>(keys.size());
    bytes::writer ew;
    ew.u64(m_table_epoch);
    const std::string told = "P" + ew.take();
    for (const std::string& k : keys)
        m_node.fs_each(told + fs::encode_state(k, m_handles.ranges_of(k), m_handles.leases_of(k)),
                       [](uint32_t, bool, std::string_view) {},
                       [left, then]()
                       {
                           if (--*left == 0)
                               then();
                       });
}

void storage_run::state_apply(const std::string& key, std::vector<fs::range_lock> held,
                              std::vector<fs::lease_entry> leases, uint64_t epoch)
{
    if (held.empty() && leases.empty())
        m_key_state.erase(key);
    else
        m_key_state[key] = {std::move(held), std::move(leases), epoch};
    // The waiting locks are woken on the next turn, never inside the change: a handle let go mid-close tells one.
    if (m_state_wake_due)
        return;
    std::weak_ptr<bool> alive = m_store.alive_token();
    m_state_wake_due = m_io.after(std::chrono::nanoseconds(0), [this, alive](int64_t)
    {
        if (alive.expired() || !*alive.lock())
            return;
        m_state_wake_due = false;
        auto watchers = m_state_watchers;
        std::erase_if(m_state_watchers, [](const auto& w) { return w.expired(); });
        for (const auto& w : watchers)
            if (const auto fn = w.lock())
                (*fn)();
    });
}

bool storage_run::ranges_blocked(const std::string& key, uint64_t id, uint64_t off, uint64_t len, bool write) const
{
    const auto it = m_key_state.find(key);
    return it != m_key_state.end() && fs::range_blocked(it->second.ranges, id, off, len, write);
}

bool storage_run::leases_stale_on_write(const std::string& key, std::string_view mine) const
{
    const auto it = m_key_state.find(key);
    return it != m_key_state.end() && fs::breaks_on_write(it->second.leases, mine);
}

bool storage_run::writes_cached(const std::string& key) const
{
    const auto it = m_key_state.find(key);
    if (it == m_key_state.end())
        return false;
    for (const fs::lease_entry& l : it->second.leases)
        if ((l.state & fs::cache_write) || ((l.state & fs::cache_read) && l.key.starts_with("nfs:")))
            return true;
    return false;
}

void storage_run::recall_writes(const std::string& bucket, const std::string& key, fs::break_proto proto,
                                std::function<void()> then)
{
    if (key.empty() || key.back() == '/' || !writes_cached(bucket + '\0' + key))
    {
        then();
        return;
    }
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    struct recall
    {
        std::function<void()> then;
        std::shared_ptr<std::function<void()>> attempt, watch;
        bool done{false}, trying{false}, again{false}, waited{false};
    };
    auto rc = std::make_shared<recall>();
    rc->then = std::move(then);
    const auto finish = [rc]()
    {
        if (rc->done)
            return;
        rc->done = true;
        rc->watch.reset();
        rc->attempt.reset();
        auto t = std::move(rc->then);
        t();
    };
    std::weak_ptr<bool> alive = m_store.alive_token();
    rc->attempt = std::make_shared<std::function<void()>>();
    std::weak_ptr<recall> weak = rc;
    *rc->attempt = [this, alive, weak, bucket, key, proto, finish]()
    {
        auto r = weak.lock();
        if (!r || r->done)
            return;
        if (r->trying)
        {
            r->again = true;
            return;
        }
        r->trying = true;
        fs::who w;
        w.protocol = proto == fs::break_proto::webdav ? "webdav" : "s3";
        fs::share sh;
        sh.name = bucket;
        sh.bucket = bucket;
        fs::open_ask ask;
        ask.uses = fs::use_write;
        ask.shares = fs::use_all;
        // The bytes are replaced: the reads cached go too, an NFS read delegation's with them.
        ask.overwrite = true;
        ask.waited = r->waited;
        m_fs_backing->open(w, sh, key, ask, [this, alive, weak, finish, bucket, key](fs::fs_err e,
                                                                                     std::shared_ptr<fs::handle> h,
                                                                                     fs::open_got)
        {
            // Asked only for the breaks it makes: let go of at once.
            if (h)
                h->closing([](bool, bool) {});
            if (alive.expired() || !*alive.lock())
                return;
            auto r2 = weak.lock();
            if (!r2 || r2->done)
                return;
            r2->trying = false;
            // Done once the table's copy here says nobody caches it any more: a break still going on (breaking) or a
            // delegation not yet returned is waited for, anything else lets the write go on (S3 keeps no share modes).
            if (!writes_cached(bucket + '\0' + key))
            {
                finish();
                return;
            }
            r2->waited = r2->waited || e == fs::fs_err::breaking;
            if (!r2->watch)
            {
                std::weak_ptr<std::function<void()>> a = r2->attempt;
                r2->watch = std::make_shared<std::function<void()>>([a]()
                {
                    if (const auto fn = a.lock())
                        (*fn)();
                });
                m_state_watchers.push_back(r2->watch);
            }
            if (r2->again)
            {
                r2->again = false;
                (*r2->attempt)();
            }
        });
    };
    // A holder that never acknowledges holds the write no longer than a SMB client may take for a break.
    m_io.after(std::chrono::duration_cast<std::chrono::nanoseconds>(recall_wait), [alive, rc, finish](int64_t)
    {
        if (alive.expired() || !*alive.lock())
            return;
        finish();
    });
    (*rc->attempt)();
}

void storage_run::breaks_sent(std::vector<fs::lease_break> breaks)
{
    for (fs::lease_break& b : breaks)
    {
        const uint32_t shard = static_cast<uint32_t>(b.open >> 48);
        // Another node's open (a lock home's) holds no lease, so there is none to break there.
        if (shard >= m_store.shards())
            continue;
        if (shard == m_store.shard())
        {
            break_delivered(b);
            continue;
        }
        bytes::writer w;
        w.u64(b.open);
        w.bytes(b.key);
        w.u32(b.from);
        w.u32(b.to);
        w.u32(b.epoch);
        w.flag(b.ack);
        w.flag(b.forced);
        w.u8(static_cast<uint8_t>(b.cause));
        w.u8(static_cast<uint8_t>(b.proto));
        // Waits for room rather than leave the break to its deadline; a shard that does not take it has lost the open.
        m_node.fs_call_patiently(shard, "K" + w.take(), [](bool, std::string_view) {});
    }
}

void storage_run::repin(const std::string& key, std::function<void()> then)
{
    std::vector<std::shared_ptr<std::function<void(std::function<void()>)>>> sinks;
    for (auto [it, end] = m_pin_sinks.equal_range(key); it != end;)
    {
        if (auto s = it->second.lock())
        {
            sinks.push_back(std::move(s));
            ++it;
        }
        else
            it = m_pin_sinks.erase(it);
    }
    if (sinks.empty())
    {
        then();
        return;
    }
    // One pin, as an open handle of the key is, takes `then` itself.
    if (sinks.size() == 1)
    {
        (*sinks.front())(std::move(then));
        return;
    }
    auto left = std::make_shared<size_t>(sinks.size());
    const auto then_at = std::make_shared<const std::function<void()>>(std::move(then));
    for (const auto& s : sinks)
        (*s)([left, then_at]()
        {
            if (--*left == 0)
                (*then_at)();
        });
}

void storage_run::unpin(const std::string& key)
{
    for (auto [it, end] = m_unpin_sinks.equal_range(key); it != end;)
    {
        if (auto s = it->second.lock())
        {
            (*s)();
            ++it;
        }
        else
            it = m_unpin_sinks.erase(it);
    }
}

// ─── Watches of folders ─────────────────────────────────────────────────────

uint64_t storage_run::watch(std::string bucket, std::string folder, bool tree,
                            std::function<void(const fs::key_change&)> sink, std::function<void()> ready)
{
    bool first = true;
    for (const auto& [id, w] : m_watches)
        if (w.bucket == bucket)
        {
            first = false;
            break;
        }
    const uint64_t id = m_watch_next++;
    m_watches.emplace(id, fs_watch{bucket, std::move(folder), tree, std::move(sink)});
    if (first)
        watching(bucket, true, std::move(ready));
    else
        ready();
    return id;
}

void storage_run::unwatch(uint64_t id)
{
    const auto it = m_watches.find(id);
    if (it == m_watches.end())
        return;
    const std::string bucket = it->second.bucket;
    m_watches.erase(it);
    for (const auto& [other, w] : m_watches)
        if (w.bucket == bucket)
            return;
    watching(bucket, false, []() {});
}

void storage_run::watching(const std::string& bucket, bool on, std::function<void()> then)
{
    bytes::writer w;
    w.bytes(bucket);
    w.u32(m_store.shard());
    w.flag(on);
    handle_op("S" + w.take(), [then = std::move(then)](fs::fs_err) { then(); });
}

void storage_run::watch_told(std::string_view body)
{
    bytes::reader r(body.substr(1));
    std::string bucket;
    uint32_t n = 0;
    if (!r.bytes(bucket, 255) || !r.u32(n) || n > 4096)
        return;
    std::vector<uint32_t> shards(n);
    for (uint32_t& sh : shards)
        if (!r.u32(sh))
            return;
    if (shards.empty())
        m_watch_shards.erase(bucket);
    else
        m_watch_shards[bucket] = std::move(shards);
}

void storage_run::fs_changed(const change_note& n)
{
    const auto it = m_watch_shards.find(n.bucket);
    // Tags and locks are nothing a drive's client sees.
    if (it == m_watch_shards.end() || n.event == 0 || n.lock_change || (n.event & (ev_tagging_put | ev_tagging_del)))
        return;
    fs::key_change c;
    c.key = n.key;
    if (n.event & (ev_delete | ev_marker | ev_lc_delete | ev_lc_marker))
        c.action = fs::change_action::removed;
    else if (!n.renamed_from.empty())
    {
        c.action = fs::change_action::renamed;
        c.old_key = n.renamed_from;
    }
    else
        c.action = n.existed ? fs::change_action::modified : fs::change_action::added;
    fs_send(n.bucket, c, it->second);
}

void storage_run::fs_attrs_changed(const std::string& bucket, const std::string& key, fs::change_action action)
{
    const auto it = m_watch_shards.find(bucket);
    if (it == m_watch_shards.end())
        return;
    fs::key_change c;
    c.action = action;
    c.key = key;
    fs_send(bucket, c, it->second);
}

void storage_run::fs_send(const std::string& bucket, const fs::key_change& c, const std::vector<uint32_t>& shards)
{
    bytes::writer w;
    w.bytes(bucket);
    w.u8(static_cast<uint8_t>(c.action));
    w.bytes(c.key);
    w.bytes(c.old_key);
    const std::string body = "n" + w.take();
    for (const uint32_t sh : shards)
    {
        if (sh == m_store.shard())
            changed_here(bucket, c);
        else
            m_node.fs_call(sh, body, [](bool, std::string_view) {});
    }
}

namespace
{

// Whether `key` is what a watch of `folder` sees: a child of it, or with `tree` anything below it.
bool watched_by(const std::string& folder, bool tree, std::string_view key)
{
    if (key.size() <= folder.size() || !key.starts_with(folder))
        return false;
    std::string_view rest = key.substr(folder.size());
    if (rest.ends_with('/'))
        rest.remove_suffix(1);
    return tree || rest.find('/') == std::string_view::npos;
}

}   // namespace

void storage_run::changed_here(const std::string& bucket, const fs::key_change& c)
{
    const std::string k = bucket + '\0' + (c.action == fs::change_action::renamed ? c.old_key : c.key);
    // A rename's removal of the key it had comes after the rename, which told it already.
    if (c.action == fs::change_action::removed)
        if (const auto it = m_renamed_away.find(k); it != m_renamed_away.end())
        {
            if (--it->second == 0)
                m_renamed_away.erase(it);
            return;
        }
    if (c.action == fs::change_action::renamed)
    {
        if (m_renamed_away.size() > 4096)
            m_renamed_away.clear();
        ++m_renamed_away[k];
    }
    std::vector<uint64_t> ids;
    for (const auto& [id, w] : m_watches)
        if (w.bucket == bucket &&
            (watched_by(w.folder, w.tree, c.key) ||
             (c.action == fs::change_action::renamed && watched_by(w.folder, w.tree, c.old_key)) ||
             // The folder itself removed: what waits on it ends (SMB: DELETE_PENDING).
             (c.action == fs::change_action::removed && c.key == w.folder)))
            ids.push_back(id);
    // A sink may end its watch, or another's.
    for (const uint64_t id : ids)
        if (const auto it = m_watches.find(id); it != m_watches.end())
        {
            auto sink = it->second.sink;
            sink(c);
        }
}

void storage_run::flushes_sent(const std::vector<uint64_t>& opens, std::function<void()> then)
{
    if (opens.empty())
    {
        then();
        return;
    }
    auto left = std::make_shared<size_t>(opens.size());
    const auto one = [left, then]()
    {
        if (--*left == 0)
            then();
    };
    std::weak_ptr<bool> alive = m_store.alive_token();
    for (const uint64_t id : opens)
    {
        const uint32_t shard = static_cast<uint32_t>(id >> 48);
        // Another node's open commits its writes there, and they come here as the cluster's changes do.
        if (shard >= m_store.shards())
        {
            one();
            continue;
        }
        if (shard == m_store.shard())
        {
            flush_delivered(id, one);
            continue;
        }
        bytes::writer w;
        w.u64(id);
        // A shard that does not answer has lost the open, whose writes are then as committed as they will be.
        m_node.fs_call_patiently(shard, "C" + w.take(), [alive, one](bool, std::string_view)
        {
            if (!alive.expired() && *alive.lock())
                one();
        });
    }
}

void storage_run::flush_delivered(uint64_t open, std::function<void()> done)
{
    const auto it = m_flush_sinks.find(open);
    const auto sink = it == m_flush_sinks.end() ? nullptr : it->second.lock();
    if (!sink || !*sink)
    {
        done();
        return;
    }
    (*sink)(std::move(done));
}

void storage_run::break_delivered(const fs::lease_break& b)
{
    const auto it = m_break_sinks.find(b.open);
    if (it == m_break_sinks.end())
        return;
    if (const auto sink = it->second.lock(); sink && *sink)
        (*sink)(b);
    else
        m_break_sinks.erase(it);
}


void storage_run::fs_folder_touched(const std::string& bucket, const std::string& key, const std::string& spared,
                                    fs::break_cause cause, fs::break_proto proto)
{
    if (spared == fs_folder_told)
        return;
    // The folder the key is named in: up to its last '/', the bucket's root for a top-level one.
    std::string_view k(key);
    if (!k.empty() && k.back() == '/')
        k.remove_suffix(1);
    const size_t slash = k.rfind('/');
    const std::string folder = bucket + '\0' + std::string(slash == std::string_view::npos ? std::string_view{} : k.substr(0, slash + 1));
    const auto it = m_key_state.find(folder);
    if (it == m_key_state.end() ||
        std::none_of(it->second.leases.begin(), it->second.leases.end(), [&spared](const fs::lease_entry& l)
                     { return !l.level_only && (l.state & fs::cache_read) && !fs::parent_lease_spares(l.key, spared); }))
        return;
    bytes::writer w;
    w.bytes(folder);
    w.bytes(spared);
    w.u8(static_cast<uint8_t>(cause));
    w.u8(static_cast<uint8_t>(proto));
    handle_op("p" + w.take(), [](fs::fs_err) {});
}

void storage_run::fs_touched(const std::string& bucket, const std::string& key, fs::break_cause cause,
                             fs::break_proto proto)
{
    const std::string k = bucket + '\0' + key;
    if (!leases_stale_on_write(k, {}))
        return;
    bytes::writer w;
    w.bytes(k);
    w.bytes({});
    w.u8(static_cast<uint8_t>(cause));
    w.u8(static_cast<uint8_t>(proto));
    handle_op("Y" + w.take(), [](fs::fs_err) {});
}

void storage_run::lock_op(std::string body, std::function<void(fs::fs_err, fs::lock_entry)> cb)
{
    // A bucket another node keeps the locks of: asked of that node, and what it decided put in this node's table.
    if (lock_home_dav(body, cb))
        return;
    lock_op_here(std::move(body), std::move(cb));
}

void storage_run::lock_op_here(std::string body, std::function<void(fs::fs_err, fs::lock_entry)> cb)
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
                 std::string& k, const dav_view* v)
{
    b = bucket;
    k = path;
    if (l.resource.empty())
        return true;
    std::string decoded;
    if (!dav_url_rest(l.resource, v, decoded))
        return false;
    return split_dav(decoded, b, k, v);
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
    // A name no file may have is refused by the request itself, after this.
    if (!split_dav(c->req.key, bucket, path, c->dav_share.get()))
        return true;
    std::vector<std::pair<std::string, std::string>> want;
    for (const fs::if_list& l : h.lists)
    {
        std::string b, k;
        if (!if_resource(l, bucket, path, b, k, c->dav_share.get()) || m_store.owns(b, k))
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
        if (!if_resource(l, bucket, path, b, k, c->dav_share.get()))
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
    xml_escape_to(x, dav_href(bucket, in_the_way, c->dav_share.get()));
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

void storage_run::dav_try_again(const std::shared_ptr<conn>& c, std::string why)
{
    response resp;
    resp.status = 503;
    resp.headers.emplace_back("Retry-After", "10");
    resp.headers.emplace_back("Content-Type", "text/plain; charset=utf-8");
    resp.body = std::move(why);
    send_response(c, std::move(resp));
}

std::string storage_run::dav_lockdiscovery(const std::string& bucket, const std::string& path, const dav_view* v)
{
    std::string x = "<D:lockdiscovery>";
    for (const fs::lock_entry& e : m_locks.locks_on(bucket, path, static_cast<int64_t>(m_store.now_ms())))
        x += activelock(e, v);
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
                    activelock(e, cc->dav_share.get()) + "</D:lockdiscovery></D:prop>";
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
        else if (s == fs::fs_err::busy)
            dav_try_again(cc, "Not locked: the node that keeps this bucket's locks does not answer; try again.\n");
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
            // Made only where no file is there: a PUT that finished since the name was looked up keeps its bytes, and
            // the lock is then of that file (200), not of a new one.
            s3_error err;
            put_condition absent;
            absent.if_none_match = "*";
            auto put = put_whole(bucket, root, object_meta{}, std::string{}, [answer, e](st ps, const put_result*)
            {
                answer(ps == st::ok ? 201 : ps == st::precondition_failed ? 200 : 500, e);
            }, err, absent);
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
        else if (s == fs::fs_err::busy)
            dav_try_again(cc, "Not unlocked: the node that keeps this bucket's locks does not answer; try again.\n");
        else
            app_reply(cc, fs::http_status(s), std::string("Not unlocked: ") + fs::name_of(s) + ".\n");
    });
}

}   // namespace socketley::storage
