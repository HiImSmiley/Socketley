// A bucket's event notifications over S3: setting and reading its NotificationConfiguration, and the events the
// owner of a key queues for each change it makes.
#include "storage_run.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "cluster.h"
#include "s3_names.h"
#include "s3_notify.h"
#include "s3_xml.h"
#include "../../shared/util/byte_codec.h"

namespace socketley::storage
{

void storage_run::op_put_notification(const std::shared_ptr<conn>& c)
{
    const s3_request& q = c->req;
    if (!m_store.has_bucket(q.bucket))
    {
        send_error_st(c, st::no_such_bucket);
        return;
    }
    s3_error err;
    if (!body_md5_ok(q, c->body, err))
    {
        send_error(c, err);
        return;
    }
    notify_config cfg;
    if (!parse_notify_config(c->body, cfg, err))
    {
        send_error(c, err);
        return;
    }
    // A destination is one the runtime was given, unless the request asks for it not to be checked, as S3 lets it.
    if (!http_token_equals(http_trim_ows(q.header("x-amz-skip-destination-validation")), "true", 4))
        for (const notify_rule& r : cfg.rules)
            if (!m_notify.has_target(r.target))
            {
                s3_error e = make_error("InvalidArgument");
                e.message  = "Unable to validate the following destination configurations";
                send_error(c, e, false, "ArgumentName", r.arn);
                return;
            }
    std::weak_ptr<conn> weak = c;
    m_node.set_doc(bucket_doc::notification, q.bucket, cfg.rules.empty() ? std::string() : notify_config_xml(cfg),
                   [this, weak](st s)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s != st::ok)
        {
            send_error_st(cc, s);
            return;
        }
        send_response(cc, response{});
    });
}

void storage_run::op_get_notification(const std::shared_ptr<conn>& c)
{
    if (!m_store.has_bucket(c->req.bucket))
    {
        send_error_st(c, st::no_such_bucket);
        return;
    }
    // A bucket with no configuration answers an empty one, as S3 does.
    const auto cfg = m_store.bucket_notify(c->req.bucket);
    response r;
    r.headers.emplace_back("Content-Type", "application/xml");
    r.body = notify_config_xml(cfg ? *cfg : notify_config{});
    send_response(c, std::move(r));
}

change_origin storage_run::origin_of(const conn& c) const
{
    change_origin o;
    o.parent_lease = c.parent_lease;
    o.replica = c.replica;
    o.spoke = static_cast<uint8_t>(c.cluster ? fs::break_proto::cluster
                                   : c.dav_share || !c.drive_gated.empty() ? fs::break_proto::webdav
                                                                           : fs::break_proto::s3);
    if (o.replica)
        o.source_version = std::string(c.req.header(replica_version_header));
    // Another node's change is one no node sends on, made with that node's stamp.
    if (c.cluster)
    {
        o.replica = true;
        o.cluster = true;
        o.stamp   = std::string(http_trim_ows(c.req.header(cluster_stamp_header)));
    }
    if (!m_store.bucket_notify(c.req.bucket))
        return o;
    o.principal = c.user ? c.user->id : "anonymous";
    struct sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (::getpeername(c.sock(), reinterpret_cast<struct sockaddr*>(&ss), &len) < 0)
        return o;
    char host[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const struct sockaddr_in*>(&ss)->sin_addr, host, sizeof(host));
    else if (ss.ss_family == AF_INET6)
    {
        const auto& a6 = reinterpret_cast<const struct sockaddr_in6*>(&ss)->sin6_addr;
        // An IPv4 client on a dual-stack socket is named by its IPv4 address, as S3 names it.
        if (IN6_IS_ADDR_V4MAPPED(&a6))
            ::inet_ntop(AF_INET, &a6.s6_addr[12], host, sizeof(host));
        else
            ::inet_ntop(AF_INET6, &a6, host, sizeof(host));
    }
    o.source_ip = host;
    return o;
}

std::vector<std::pair<std::string, std::string>> storage_run::change_events(const change_note& n)
{
    std::vector<std::pair<std::string, std::string>> out;
    // The node that made a change sends its events, and a removal of nothing is no event.
    const auto cfg = n.who.cluster || n.absent ? nullptr : m_store.bucket_notify(n.bucket);
    if (cfg)
    {
        // Sixteen hex digits that grow with every event of this shard, which owns the key, so a key's events sort by it.
        const uint64_t now_us = m_store.now_ms() * 1000;
        m_notify_seq = std::max(m_notify_seq + 1, now_us);
        char seq[17];
        static constexpr char digits[] = "0123456789ABCDEF";
        for (int i = 15; i >= 0; --i)
            seq[15 - i] = digits[(m_notify_seq >> (4 * i)) & 15];
        seq[16] = 0;

        notify_fields f;
        f.bucket     = n.bucket;
        f.key        = n.key;
        f.owner      = owner_of(n.bucket);
        f.principal  = n.who.principal;
        f.source_ip  = n.who.source_ip;
        f.etag       = n.etag;
        f.version_id = n.version_id;
        f.sequencer  = seq;
        f.size       = n.size;
        f.has_object = n.has_object;
        f.time_ms    = static_cast<int64_t>(m_store.now_ms());
        for (const notify_rule& r : cfg->rules)
        {
            if (!notify_matches(r, n.event, n.key))
                continue;
            f.config_id = r.id;
            out.emplace_back(r.target, notify_event_json(n.event, f));
        }
    }
    return out;
}

uint64_t storage_run::stage(const change_note& n)
{
    const std::string check = encode_change_check(n);
    staged_change s;
    if (auto events = change_events(n); !events.empty())
        s.notify = m_notify.stage(check, std::move(events));
    bool copied = false;
    s.copies = stage_copies(n, check, copied);
    // A version written PENDING that nothing copies is marked FAILED once it is made, as a change already made is.
    if (!copied && n.has_object && n.replication == replication_pending)
        s.uncopied = n;
    if (s.notify == 0 && s.copies == 0 && !s.uncopied)
        return 0;
    const uint64_t ticket = m_next_ticket++;
    m_staged.emplace(ticket, std::move(s));
    return ticket;
}

void storage_run::staged(uint64_t ticket, std::function<void()> then)
{
    const auto it = m_staged.find(ticket);
    if (it == m_staged.end())
    {
        // A change settled before its answer, as a commit is, still waits for the nodes its sync asks.
        if (const auto c = m_settled_copies.find(ticket); c != m_settled_copies.end())
        {
            const uint64_t copies = c->second;
            m_settled_copies.erase(c);
            m_repl.synced(copies, std::move(then));
            return;
        }
        then();
        return;
    }
    it->second.answered = true;
    const uint64_t copies = it->second.copies;
    m_notify.staged(it->second.notify, [this, copies, then = std::move(then)]() mutable
    {
        m_repl.staged(copies, [this, copies, then = std::move(then)]() mutable { m_repl.synced(copies, std::move(then)); });
    });
}

void storage_run::settle(uint64_t ticket, bool made, std::function<void()> then)
{
    const auto it = m_staged.find(ticket);
    if (it == m_staged.end())
    {
        then();
        return;
    }
    staged_change s = std::move(it->second);
    m_staged.erase(it);
    if (!s.answered && m_repl.sync_waits(s.copies))
        m_settled_copies.emplace(ticket, s.copies);
    std::optional<change_note> uncopied = made ? std::move(s.uncopied) : std::nullopt;
    m_notify.settle(s.notify, made, [this, copies = s.copies, made, uncopied = std::move(uncopied),
                                     then = std::move(then)]() mutable
    {
        m_repl.settle(copies, made, [this, uncopied = std::move(uncopied), then = std::move(then)]() mutable
        {
            // The key's lane is handed on by `then`, so the status written after it does not wait on itself.
            then();
            if (uncopied)
                replicate_change(*uncopied);
        });
    });
}

void storage_run::made(change_note n, std::function<void()> answer)
{
    cluster_change cc;
    const bool to_nodes = node_change(n, cc) && m_repl.enqueue_nodes(cc);
    const bool copied = replicate_change(n) || to_nodes;
    bool queued = false;
    for (auto& [target, json] : change_events(n))
        queued = m_notify.add(target, std::move(json)) || queued;
    if (queued && copied)
        m_notify.sync([this, answer = std::move(answer)]() mutable { m_repl.sync(std::move(answer)); });
    else if (queued)
        m_notify.sync(std::move(answer));
    else if (copied)
        m_repl.sync(std::move(answer));
    else
        answer();
}

std::string storage_run::encode_change_check(const change_note& n)
{
    bytes::writer w;
    w.u32(n.event);
    w.bytes(n.bucket);
    w.bytes(n.key);
    w.bytes(n.version_id);
    w.flag(n.has_object);
    w.u64(n.size);
    w.bytes(n.etag);
    w.u64(static_cast<uint64_t>(n.mtime_ms));
    return w.take();
}

bool storage_run::decode_change_check(std::string_view b, change_note& n)
{
    bytes::reader r(b);
    uint32_t event = 0;
    uint64_t mtime = 0;
    if (!r.u32(event) || !r.bytes(n.bucket, 1024) || !r.bytes(n.key, 4096) || !r.bytes(n.version_id, 256) ||
        !r.flag(n.has_object) || !r.u64(n.size) || !r.bytes(n.etag, 256) || !r.u64(mtime))
        return false;
    n.event      = static_cast<uint16_t>(event);
    n.mtime_ms   = static_cast<int64_t>(mtime);
    // A bucket's name is a directory the check reads below, so anything else is no change this store made.
    return valid_bucket_name(n.bucket) && !n.key.empty();
}

}   // namespace socketley::storage
