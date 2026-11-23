// Lock homes (share_P76 6.16, `lock_home = <node>`): one node's table decides a bucket's opens for writing and their
// byte-range locks for every node of the cluster, asked over the cluster's signed link; a node that is not the home
// grants no lease on such a bucket, and decides alone (and says so) while the home does not answer.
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
                                 const fs::open_ask& ask, std::function<void(fs::fs_err, uint64_t)> cb)
{
    bytes::writer w;
    w.u8('o');
    w.bytes(m_cluster_self);
    w.bytes(bucket + '\0' + key);
    w.u32(ask.uses);
    w.u32(ask.shares);
    w.flag(ask.overwrite);
    w.flag(ask.directory);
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
        std::string node, key;
        fs::open_ask ask;
        if (!r.bytes(node, 128) || !r.bytes(key, 2048) || !r.u32(ask.uses) || !r.u32(ask.shares) ||
            !r.flag(ask.overwrite) || !r.flag(ask.directory) || r.left() != 0)
        {
            send_error(c, make_error("InvalidRequest"));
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
    send_error(c, make_error("InvalidRequest"));
}

}   // namespace socketley::storage
