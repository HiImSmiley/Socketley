// Lock homes (share_P76 6.16, `lock_home = <node>`): one node's table decides a bucket's opens for writing, their
// byte-range locks and its WebDAV locks for every node of the cluster, asked over the cluster's signed link; a node
// that is not the home grants no lease on such a bucket, and decides alone (and says so) while the home does not
// answer. The home sends every change of its WebDAV locks to the other nodes, and each asks for them all again every
// 20 seconds, so a node's own table -- which its WebDAV writes and its drive opens check at once -- holds the home's;
// a WebDAV LOCK, refresh or UNLOCK the home does not answer is refused (503, Retry-After), not decided alone.
#include "storage_run.h"

#include "cluster.h"
#include "fs_shares.h"

#include "../../shared/util/byte_codec.h"
#include "../../shared/util/logging.h"

namespace socketley::storage
{

namespace
{

// An open of another node in a home's table: the top bit of its shard field, so no shard of the home takes it for its
// own, and the shard that entered it beside.
constexpr uint64_t remote_bit = uint64_t{0x8000} << 48;
// A holder renews its tokens this often, and a home drops those not renewed for three times as long.
constexpr int64_t renew_ms = 20'000;
constexpr int64_t expire_ms = 60'000;
// The most requests in flight to one home, each on a connection of its own.
constexpr size_t link_peers = 4;
// What a lock request of the cluster link is.
constexpr std::string_view lock_query = "lock";
// The tokens given up a node keeps, so a change that overtook another on the link does not bring one back.
constexpr size_t forgotten_kept = 4096;

}   // namespace

struct storage_run::lock_link
{
    replication_target target;
    std::vector<std::unique_ptr<http_peer>> peers;
    std::vector<bool> busy;
    struct call
    {
        std::string body;
        std::function<void(bool, std::string)> done;
    };
    std::deque<call> queue;
};

const replication_target* storage_run::lock_home_elsewhere(const std::string& bucket)
{
    if (m_cluster_self.empty())
        return nullptr;
    const share_set* shares = current_shares();
    if (!shares)
        return nullptr;
    const std::string home = lock_home_of(*shares, bucket);
    if (home.empty() || home == m_cluster_self)
        return nullptr;
    for (const replication_target& t : m_cluster_nodes)
        if (t.name == home)
            return &t;
    // A home the cluster file does not name is no home: the bucket is decided here, said once a minute.
    if (const int64_t now = static_cast<int64_t>(m_store.now_ms()); now - m_lock_home_warned_ms > 60'000)
    {
        m_lock_home_warned_ms = now;
        LOG_WARN(("storage: lock_home " + home + " of bucket " + bucket +
                  " is no node of the cluster file; its opens are decided on each node").c_str());
    }
    return nullptr;
}

void storage_run::lock_home_send(const replication_target& home, std::string body,
                                 std::function<void(bool, std::string)> done)
{
    auto& slot = m_lock_links[home.name];
    if (!slot)
    {
        slot = std::make_shared<lock_link>();
        slot->target = home;
    }
    if (!m_lock_resolver_attached)
    {
        http_endpoint e;
        if (!literal_endpoint(home.http.host, home.http.port, e))
            m_lock_resolver_attached = m_lock_resolver.attach(m_io);
    }
    slot->queue.push_back({std::move(body), std::move(done)});
    lock_home_pump(*slot);
}

void storage_run::lock_home_pump(lock_link& l)
{
    while (!l.queue.empty())
    {
        size_t free = l.peers.size();
        for (size_t i = 0; i < l.peers.size(); ++i)
            if (!l.busy[i])
            {
                free = i;
                break;
            }
        if (free == l.peers.size())
        {
            if (l.peers.size() >= link_peers)
                return;
            l.peers.push_back(std::make_unique<http_peer>(m_loop, m_io, m_lock_resolver, l.target.http, std::string(),
                                                          "storage: the lock home " + l.target.name));
            l.busy.push_back(false);
        }
        auto c = std::move(l.queue.front());
        l.queue.pop_front();
        http_request rq;
        std::string path = l.target.http.path;
        while (!path.empty() && path.back() == '/')
            path.pop_back();
        rq.body = std::move(c.body);
        rq.head = signed_s3_head(l.target, "POST", path + "/", std::string(cluster_query) + "=" + std::string(lock_query),
                                 {{"content-type", "application/octet-stream"}}, rq.body.size(),
                                 "socketley-storage-lock-home");
        rq.answer_secs = 5;
        l.busy[free] = true;
        std::weak_ptr<bool> alive = m_store.alive_token();
        lock_link* lp = &l;
        auto done = std::move(c.done);
        l.peers[free]->exchange(std::move(rq), [this, alive, lp, free, done](http_answer a)
        {
            if (alive.expired() || !*alive.lock())
                return;
            lp->busy[free] = false;
            done(a.status == 200, std::move(a.body));
            lock_home_pump(*lp);
        });
    }
}

void storage_run::lock_home_unreached(const std::string& home, const std::string& why)
{
    ++m_c.lock_home_unreached;
    if (const int64_t now = static_cast<int64_t>(m_store.now_ms()); now - m_lock_home_warned_ms > 60'000)
    {
        m_lock_home_warned_ms = now;
        LOG_WARN(("storage: the lock home " + home + " did not answer (" + why +
                  "); its buckets' opens are decided on this node until it does").c_str());
    }
}

void storage_run::lock_home_open(const replication_target& home, const std::string& bucket, const std::string& key,
                                 const fs::open_ask& ask, const std::string& principal, bool dav_locks,
                                 std::function<void(fs::fs_err, uint64_t)> cb)
{
    bytes::writer w;
    w.u8('o');
    w.bytes(m_cluster_self);
    w.bytes(bucket + '\0' + key);
    w.u32(ask.uses);
    w.u32(ask.shares);
    w.flag(ask.overwrite);
    w.flag(ask.directory);
    w.bytes(principal);
    w.flag(dav_locks);
    const std::string name = home.name;
    lock_home_send(home, w.take(), [this, name, cb](bool ok, std::string answer)
    {
        bytes::reader r(answer);
        uint8_t status = 0;
        uint64_t token = 0;
        if (!ok || !r.u8(status) || !r.u64(token) || status > static_cast<uint8_t>(fs::fs_err_last))
        {
            lock_home_unreached(name, ok ? "an answer it could not read" : "no answer");
            cb(fs::fs_err::ok, 0);
            return;
        }
        const auto s = static_cast<fs::fs_err>(status);
        if (s == fs::fs_err::ok && token)
            m_lock_tokens[name].insert(token);
        cb(s, s == fs::fs_err::ok ? token : 0);
    });
}

void storage_run::lock_home_ranges(const std::string& home, uint64_t token, const std::vector<fs::range_req>& ranges,
                                   bool unlock, std::function<void(fs::fs_err)> cb)
{
    const replication_target* t = nullptr;
    for (const replication_target& n : m_cluster_nodes)
        if (n.name == home)
            t = &n;
    if (!t)
    {
        cb(fs::fs_err::ok);
        return;
    }
    bytes::writer w;
    w.u8('b');
    w.u64(token);
    w.flag(unlock);
    w.u32(static_cast<uint32_t>(ranges.size()));
    for (const fs::range_req& r : ranges)
    {
        w.u64(r.off);
        w.u64(r.len);
        w.flag(r.exclusive);
    }
    lock_home_send(*t, w.take(), [this, home, cb](bool ok, std::string answer)
    {
        if (!ok || answer.empty() || static_cast<uint8_t>(answer[0]) > static_cast<uint8_t>(fs::fs_err_last))
        {
            lock_home_unreached(home, "no answer");
            cb(fs::fs_err::ok);
            return;
        }
        cb(static_cast<fs::fs_err>(answer[0]));
    });
}

void storage_run::lock_home_release(const std::string& home, uint64_t token)
{
    auto it = m_lock_tokens.find(home);
    if (it == m_lock_tokens.end() || !it->second.erase(token))
        return;
    for (const replication_target& n : m_cluster_nodes)
        if (n.name == home)
        {
            bytes::writer w;
            w.u8('r');
            w.u64(token);
            // One the home does not hear of is dropped there once it is not renewed.
            lock_home_send(n, w.take(), [](bool, std::string) {});
            return;
        }
}

void storage_run::lock_home_tick()
{
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    for (auto& [name, l] : m_lock_links)
        for (auto& p : l->peers)
            p->tick(std::chrono::steady_clock::now());
    // A home's shard 0 lets go of the opens of other nodes that were not renewed: the node is gone or restarted.
    if (m_store.shard() == 0 && !m_remote_opens.empty())
    {
        std::vector<uint64_t> gone;
        for (const auto& [id, seen] : m_remote_opens)
            if (now - seen > expire_ms)
                gone.push_back(id);
        std::vector<std::string> changed;
        for (const uint64_t id : gone)
        {
            m_remote_opens.erase(id);
            for (std::string& k : m_handles.release(id))
                changed.push_back(std::move(k));
        }
        if (!changed.empty())
            state_told(std::move(changed), []() {});
    }
    if (now - m_lock_renewed_ms < renew_ms)
        return;
    m_lock_renewed_ms = now;
    if (m_store.shard() == 0)
        lock_home_resync();
    for (const auto& [home, tokens] : m_lock_tokens)
    {
        if (tokens.empty())
            continue;
        for (const replication_target& n : m_cluster_nodes)
            if (n.name == home)
            {
                bytes::writer w;
                w.u8('w');
                w.u32(static_cast<uint32_t>(tokens.size()));
                for (const uint64_t t : tokens)
                    w.u64(t);
                lock_home_send(n, w.take(), [](bool, std::string) {});
            }
    }
}

void storage_run::op_cluster_lock(const std::shared_ptr<conn>& c)
{
    std::weak_ptr<conn> weak = c;
    auto reply = [this, weak](std::string body)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        app_reply(cc, 200, body, "application/octet-stream");
    };
    bytes::reader r(c->body);
    uint8_t op = 0;
    if (!r.u8(op))
    {
        send_error(c, make_error("InvalidRequest"));
        return;
    }
    if (op == 'o')
    {
        std::string node, key, principal;
        fs::open_ask ask;
        bool dav_locks = false;
        if (!r.bytes(node, 128) || !r.bytes(key, 2048) || !r.u32(ask.uses) || !r.u32(ask.shares) ||
            !r.flag(ask.overwrite) || !r.flag(ask.directory) || !r.bytes(principal, 1024) || !r.flag(dav_locks) ||
            r.left() != 0)
        {
            send_error(c, make_error("InvalidRequest"));
            return;
        }
        // A WebDAV lock is a share mode to the other node's drive client as to this node's: checked here too, so a
        // lock taken a moment ago that has not reached that node's table yet holds.
        const size_t z = key.find('\0');
        if (dav_locks && z != std::string::npos && m_locks.size() && (ask.uses & (fs::use_write | fs::use_delete)) &&
            m_locks.may_change(std::string_view(key).substr(0, z), std::string_view(key).substr(z + 1), ask.directory,
                               (ask.uses & fs::use_delete) != 0, {}, principal,
                               static_cast<int64_t>(m_store.now_ms())) != fs::fs_err::ok)
        {
            bytes::writer out;
            out.u8(static_cast<uint8_t>(fs::fs_err::lock_conflict));
            out.u64(0);
            reply(out.take());
            return;
        }
        // Entered under an id no shard of this node makes, in the table shard 0 keeps, holding no lease and waiting
        // for no break: the other node's client is answered while the breaks go on, as a client that may not wait is.
        const uint64_t id = remote_bit | static_cast<uint64_t>(m_store.shard()) << 48 |
                            (m_next_remote_open++ & 0xFFFFFFFFFFFFull);
        bytes::writer bw;
        bw.bytes(key);
        bw.u64(id);
        bw.u32(ask.uses);
        bw.u32(ask.shares);
        bw.bytes({});
        bw.u32(0);
        bw.u32(0);
        bw.flag(false);
        bw.flag(ask.overwrite);
        bw.flag(ask.directory);
        bw.flag(false);
        handle_call("H" + bw.take(), [reply, id](fs::fs_err e, std::string_view)
        {
            bytes::writer out;
            out.u8(static_cast<uint8_t>(e));
            out.u64(e == fs::fs_err::ok ? id : 0);
            reply(out.take());
        });
        return;
    }
    if (op == 'r')
    {
        uint64_t id = 0;
        if (!r.u64(id) || !(id & remote_bit))
        {
            send_error(c, make_error("InvalidRequest"));
            return;
        }
        bytes::writer w;
        w.u64(id);
        handle_call("c" + w.take(), [reply](fs::fs_err e, std::string_view) { reply(std::string(1, static_cast<char>(e))); });
        return;
    }
    if (op == 'b')
    {
        uint64_t id = 0;
        bool unlock = false;
        uint32_t n = 0;
        if (!r.u64(id) || !(id & remote_bit) || !r.flag(unlock) || !r.u32(n) || n > fs::handle_table::max_locks_per_key)
        {
            send_error(c, make_error("InvalidRequest"));
            return;
        }
        bytes::writer w;
        w.u64(id);
        w.flag(unlock);
        w.u32(n);
        for (uint32_t i = 0; i < n; ++i)
        {
            uint64_t off = 0, len = 0;
            bool exclusive = false;
            if (!r.u64(off) || !r.u64(len) || !r.flag(exclusive))
            {
                send_error(c, make_error("InvalidRequest"));
                return;
            }
            w.u64(off);
            w.u64(len);
            w.flag(exclusive);
        }
        handle_op("B" + w.take(), [reply](fs::fs_err e) { reply(std::string(1, static_cast<char>(e))); });
        return;
    }
    if (op == 'w')
    {
        uint32_t n = 0;
        if (!r.u32(n) || n > 1'000'000)
        {
            send_error(c, make_error("InvalidRequest"));
            return;
        }
        bytes::writer w;
        w.u32(n);
        for (uint32_t i = 0; i < n; ++i)
        {
            uint64_t id = 0;
            if (!r.u64(id))
            {
                send_error(c, make_error("InvalidRequest"));
                return;
            }
            w.u64(id);
        }
        handle_op("O" + w.take(), [reply](fs::fs_err e) { reply(std::string(1, static_cast<char>(e))); });
        return;
    }
    // Another node's WebDAV lock request: decided in this node's table, whatever it thinks the home is, so two nodes
    // whose share files disagree do not hand it back and forth.
    if (op == 'l')
    {
        lock_op_here(c->body.substr(1), [reply](fs::fs_err e, fs::lock_entry got)
        {
            std::string out(1, static_cast<char>(e));
            if (!got.token.empty())
                out += fs::encode_lock(got);
            reply(std::move(out));
        });
        return;
    }
    // A home's change of its WebDAV locks.
    if (op == 'a')
    {
        uint32_t n = 0;
        if (!r.u32(n) || n > fs::lock_table::max_locks)
        {
            send_error(c, make_error("InvalidRequest"));
            return;
        }
        std::vector<std::string> msgs(n);
        for (std::string& m : msgs)
            if (!r.bytes(m, 1u << 16) || m.empty() || (m[0] != 'a' && m[0] != 'f'))
            {
                send_error(c, make_error("InvalidRequest"));
                return;
            }
        lock_mirror(std::move(msgs), [reply]() { reply(std::string(1, static_cast<char>(fs::fs_err::ok))); });
        return;
    }
    // A resync: every WebDAV lock this node has of the buckets named.
    if (op == 'd')
    {
        uint32_t n = 0;
        if (!r.u32(n) || n > 4096)
        {
            send_error(c, make_error("InvalidRequest"));
            return;
        }
        std::set<std::string> buckets;
        for (uint32_t i = 0; i < n; ++i)
        {
            std::string b;
            if (!r.bytes(b, 255))
            {
                send_error(c, make_error("InvalidRequest"));
                return;
            }
            buckets.insert(std::move(b));
        }
        std::vector<std::string> enc;
        for (const fs::lock_entry& e : m_locks.all(static_cast<int64_t>(m_store.now_ms())))
            if (buckets.count(e.bucket))
                enc.push_back(fs::encode_lock(e));
        bytes::writer w;
        w.u32(static_cast<uint32_t>(enc.size()));
        for (const std::string& e : enc)
            w.bytes(e);
        reply(w.take());
        return;
    }
    send_error(c, make_error("InvalidRequest"));
}

bool storage_run::lock_home_dav(const std::string& body, const std::function<void(fs::fs_err, fs::lock_entry)>& cb)
{
    const char kind = body.empty() ? '\0' : body[0];
    if (m_cluster_self.empty() || (kind != 'L' && kind != 'R' && kind != 'U' && kind != 'X'))
        return false;
    bytes::reader r(std::string_view(body).substr(1));
    std::string bucket, root, token;
    if (kind == 'R')
    {
        // A refresh names its token alone, whose lock this node's table has as the home's has it.
        if (!r.bytes(token, 1024))
            return false;
        const fs::lock_entry* e = m_locks.find(token);
        if (!e)
            return false;
        bucket = e->bucket;
    }
    else if (!r.bytes(bucket, 255) || (kind == 'U' && (!r.bytes(root, 1024) || !r.bytes(token, 1024))))
        return false;
    const replication_target* home = lock_home_elsewhere(bucket);
    if (!home)
        return false;
    std::weak_ptr<bool> alive = m_store.alive_token();
    const std::string name = home->name;
    lock_home_send(*home, "l" + body, [this, alive, name, body, kind, token, cb](bool ok, std::string answer)
    {
        if (alive.expired() || !*alive.lock())
            return;
        fs::lock_entry e;
        if (!ok || answer.empty() || static_cast<uint8_t>(answer[0]) > static_cast<uint8_t>(fs::fs_err_last) ||
            (answer.size() > 1 && !fs::decode_lock(std::string_view(answer).substr(1), e)))
        {
            lock_home_unreached(name, ok ? "an answer it could not read" : "no answer");
            // A lock the home cannot say yes to is no lock: refused (503, try again), as one held here alone would
            // vanish once the home answers. The drop of a removed path's locks is this node's table's own.
            if (kind == 'X')
                lock_op_here(body, cb);
            else
                cb(fs::fs_err::busy, {});
            return;
        }
        const auto s = static_cast<fs::fs_err>(answer[0]);
        if (s != fs::fs_err::ok)
        {
            cb(s, std::move(e));
            return;
        }
        // The drop of a removed path is done in this node's table as well; a lock or a refresh is put in it, and an
        // unlock taken out, before the client hears, so its next request here meets what the home decided.
        if (kind == 'X')
        {
            lock_op_here(body, cb);
            return;
        }
        std::vector<std::string> msgs;
        msgs.push_back(kind == 'U' ? "f" + token : "a" + fs::encode_lock(e));
        lock_mirror(std::move(msgs), [cb, s, e]() { cb(s, e); });
    });
    return true;
}

void storage_run::lock_home_push(const std::string& bucket, std::vector<std::string> msgs)
{
    if (msgs.empty() || m_cluster_self.empty() || m_cluster_nodes.empty())
        return;
    const share_set* shares = current_shares();
    if (!shares || lock_home_of(*shares, bucket) != m_cluster_self)
        return;
    bytes::writer w;
    w.u8('a');
    w.u32(static_cast<uint32_t>(msgs.size()));
    for (const std::string& m : msgs)
        w.bytes(m);
    const std::string out = w.take();
    // Not waited for: a node that does not hear it has the change from its next resync, and a drive open there for
    // writing is asked of this node, which checks its own table.
    for (const replication_target& t : m_cluster_nodes)
        if (t.name != m_cluster_self)
            lock_home_send(t, out, [](bool, std::string) {});
}

void storage_run::lock_mirror(std::vector<std::string> msgs, std::function<void()> then)
{
    for (const std::string& m : msgs)
        lock_mirror_here(m);
    if (msgs.empty() || m_store.shards() <= 1)
    {
        then();
        return;
    }
    auto left = std::make_shared<size_t>(msgs.size());
    for (std::string& m : msgs)
        m_node.fs_each("M" + m, [](uint32_t, bool, std::string_view) {}, [left, then]()
        {
            if (--*left == 0)
                then();
        });
}

void storage_run::lock_mirror_here(std::string_view msg)
{
    if (msg.empty())
        return;
    const std::string_view rest = msg.substr(1);
    if (msg[0] == 'a')
    {
        fs::lock_entry e;
        if (fs::decode_lock(rest, e) && !m_lock_forgotten.count(e.token))
            m_locks.apply(e);
        return;
    }
    if (msg[0] == 'r')
    {
        m_locks.forget(rest);
        return;
    }
    if (msg[0] != 'f')
        return;
    m_locks.forget(rest);
    std::string t(rest);
    if (!m_lock_forgotten.insert(t).second)
        return;
    m_lock_forgotten_order.push_back(std::move(t));
    if (m_lock_forgotten_order.size() > forgotten_kept)
    {
        m_lock_forgotten.erase(m_lock_forgotten_order.front());
        m_lock_forgotten_order.pop_front();
    }
}

void storage_run::lock_home_resync()
{
    if (m_cluster_self.empty())
        return;
    const share_set* shares = current_shares();
    if (!shares)
        return;
    std::map<std::string, std::set<std::string>> by_home;
    for (const share_rule& rule : shares->shares)
        if (!rule.lock_home.empty() && rule.lock_home != m_cluster_self)
            by_home[rule.lock_home].insert(rule.bucket);
    for (auto& [home, buckets] : by_home)
    {
        const replication_target* t = nullptr;
        for (const replication_target& n : m_cluster_nodes)
            if (n.name == home)
                t = &n;
        if (!t)
            continue;
        bytes::writer w;
        w.u8('d');
        w.u32(static_cast<uint32_t>(buckets.size()));
        for (const std::string& b : buckets)
            w.bytes(b);
        std::weak_ptr<bool> alive = m_store.alive_token();
        lock_home_send(*t, w.take(), [this, alive, buckets](bool ok, std::string answer)
        {
            if (alive.expired() || !*alive.lock() || !ok)
                return;
            bytes::reader r(answer);
            uint32_t n = 0;
            if (!r.u32(n) || n > fs::lock_table::max_locks)
                return;
            std::unordered_map<std::string, fs::lock_entry> theirs;
            for (uint32_t i = 0; i < n; ++i)
            {
                std::string enc;
                fs::lock_entry e;
                if (!r.bytes(enc, 1u << 16) || !fs::decode_lock(enc, e))
                    return;
                theirs.emplace(e.token, std::move(e));
            }
            std::vector<std::string> msgs;
            for (const fs::lock_entry& e : m_locks.all(static_cast<int64_t>(m_store.now_ms())))
                if (buckets.count(e.bucket) && !theirs.count(e.token))
                    msgs.push_back("r" + e.token);
            for (const auto& [token, e] : theirs)
                if (const fs::lock_entry* mine = m_locks.find(token); !mine || !(*mine == e))
                    msgs.push_back("a" + fs::encode_lock(e));
            if (!msgs.empty())
                lock_mirror(std::move(msgs), []() {});
        });
    }
}

}   // namespace socketley::storage
