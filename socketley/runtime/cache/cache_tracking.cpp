// CLIENT TRACKING, as Redis 8 keeps it: a default-mode tracker is told once when a key it read changes, a BCAST one
// whenever a key under one of its prefixes does, OPTIN and OPTOUT decide by CLIENT CACHING which reads count, NOLOOP
// leaves out the tracker's own writes, and a flush or an eviction tells every tracker the whole keyspace.  The
// invalidation is a push (`>2 invalidate [key]`) on a RESP3 connection, a message on __redis__:invalidate to a RESP2
// REDIRECT target that has subscribed to something, and nothing on a RESP2 connection without one or to a target
// that reads replies, which is Redis's rule too.  A redirect ends with its target's connection: the descriptor's next
// owner is told nothing.
#include "cache_instance.h"
#include "resp_parser.h"
#include "resp_command_table.h"
#include "../../cli/command_hashing.h"
#include "../../shared/ipc/cache_shard_map.h"
#include "../../shared/util/number_parse.h"

#include <algorithm>
#include <array>
#include <iostream>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace
{

// The most keys the table remembers; past it the oldest-placed key is invalidated to make room (Redis's
// tracking-table-max-keys default).
constexpr size_t tracking_max_keys = 1'000'000;

void put_invalidate(std::string& out, bool push, const std::string_view* keys, size_t n)
{
    if (push) out.append(">2\r\n$10\r\ninvalidate\r\n", 21);
    else      out.append("*3\r\n$7\r\nmessage\r\n$20\r\n__redis__:invalidate\r\n", 44);
    if (!keys) out.append(push ? "_\r\n" : "$-1\r\n");
    else
    {
        out.push_back('*');
        out.append(std::to_string(n));
        out.append("\r\n", 2);
        for (size_t i = 0; i < n; ++i) resp::encode_bulk_into(out, keys[i]);
    }
}

}   // namespace

// The keys a command names, by the command table's first/last/step (a negative last counts from the end), EVAL's by
// its key count and XREAD's by the half after STREAMS.
void cache_instance::command_keys(uint32_t h, const std::string_view* args, int argc, std::vector<std::string_view>& out)
{
    out.clear();
    if (h == fnv1a("eval") || h == fnv1a("evalsha"))
    {
        int n = 0;
        if (argc < 3 || !socketley::parse_whole(args[2], n)) return;
        for (int i = 0; i < n && 3 + i < argc; ++i) out.push_back(args[3 + i]);
        return;
    }
    if (h == fnv1a("xread") || h == fnv1a("xreadgroup"))
    {
        for (int i = 1; i < argc; ++i)
            if (fnv1a_lower(args[i]) == fnv1a("streams"))
            {
                const int n = (argc - i - 1) / 2;
                for (int k = 0; k < n; ++k) out.push_back(args[i + 1 + k]);
                return;
            }
        return;
    }
    // Every other command by Redis's key specs, which name the keys of the movable ones too (ZUNIONSTORE's numkeys,
    // SORT's STORE, GEORADIUS's STORE...).
    cache_spec_keys(args, argc, out, false);
}

void cache_instance::client_tracking(client_connection* conn, std::string_view* args, int argc, std::string& rb)
{
    const uint32_t onoff = fnv1a_lower(args[2]);
    int redir = -1;
    bool bcast = false, optin = false, optout = false, noloop = false;
    std::vector<std::string_view> prefixes;
    for (int j = 3; j < argc; ++j)
    {
        const bool more = j + 1 < argc;
        const uint32_t o = fnv1a_lower(args[j]);
        if (o == fnv1a("redirect") && more)
        {
            ++j;
            if (redir != -1)
            {
                resp::encode_error_code_into(rb, "ERR A client can only redirect to a single other client");
                return;
            }
            int64_t id = -1;
            if (!socketley::parse_whole(args[j], id) || id < 0)
            {
                resp::encode_error_code_into(rb, "ERR value is not an integer or out of range");
                return;
            }
            const int to = client_fd(id);
            if (to < 0 || !m_conn_idx[to])
            {
                resp::encode_error_code_into(rb, "ERR The client ID you want redirect to does not exist");
                return;
            }
            redir = to;
        }
        else if (o == fnv1a("bcast"))  bcast = true;
        else if (o == fnv1a("optin"))  optin = true;
        else if (o == fnv1a("optout")) optout = true;
        else if (o == fnv1a("noloop")) noloop = true;
        else if (o == fnv1a("prefix") && more) prefixes.push_back(args[++j]);
        else { resp::encode_error_code_into(rb, "ERR syntax error"); return; }
    }
    if (onoff == fnv1a("off"))
    {
        tracking_off(conn);
        resp::encode_ok_into(rb);
        return;
    }
    if (onoff != fnv1a("on")) { resp::encode_error_code_into(rb, "ERR syntax error"); return; }
    if (!bcast && !prefixes.empty())
    {
        resp::encode_error_code_into(rb, "ERR PREFIX option requires BCAST mode to be enabled");
        return;
    }
    if (conn->tracking && conn->tr_bcast != bcast)
    {
        resp::encode_error_code_into(rb, "ERR You can't switch BCAST mode on/off before disabling tracking for this "
                                         "client, and then re-enabling it with a different mode.");
        return;
    }
    if (bcast && (optin || optout))
    {
        resp::encode_error_code_into(rb, "ERR OPTIN and OPTOUT are not compatible with BCAST");
        return;
    }
    if (optin && optout)
    {
        resp::encode_error_code_into(rb, "ERR You can't specify both OPTIN mode and OPTOUT mode");
        return;
    }
    if (conn->tracking && ((optin && conn->tr_optout) || (optout && conn->tr_optin)))
    {
        resp::encode_error_code_into(rb, "ERR You can't switch OPTIN/OPTOUT mode before disabling tracking for this "
                                         "client, and then re-enabling it with a different mode.");
        return;
    }
    if (bcast)
    {
        // A prefix of another, given before or now, would send one change twice.
        for (size_t i = 0; i < prefixes.size(); ++i)
        {
            for (const std::string& had : conn->tr_prefixes)
                if (had.starts_with(prefixes[i]) || prefixes[i].starts_with(had))
                {
                    rb.append("-ERR Prefix '");
                    resp::append_one_line(rb, prefixes[i]);
                    rb.append("' overlaps with an existing prefix '");
                    resp::append_one_line(rb, had);
                    rb.append("'. Prefixes for a single client must not overlap.\r\n");
                    return;
                }
            for (size_t k = i + 1; k < prefixes.size(); ++k)
                if (prefixes[i].starts_with(prefixes[k]) || prefixes[k].starts_with(prefixes[i]))
                {
                    rb.append("-ERR Prefix '");
                    resp::append_one_line(rb, prefixes[i]);
                    rb.append("' overlaps with another provided prefix '");
                    resp::append_one_line(rb, prefixes[k]);
                    rb.append("'. Prefixes for a single client must not overlap.\r\n");
                    return;
                }
        }
    }
    // The table's entries follow every shard's own keyspace, which a tracker on one shard does not see.
    if (m_shard_n > 1)
    {
        resp::encode_error_code_into(rb, "ERR CLIENT TRACKING is not served by a sharded cache: its keys are "
                                         "written on other shards' processes");
        return;
    }
    if (!conn->tracking)
    {
        conn->tracking = true;
        conn->tr_epoch = ++m_tr_epoch;
        m_trackers.insert(conn->fd);
        m_tr_evicted_seen = m_store.evicted();
    }
    conn->tr_bcast = bcast;
    conn->tr_optin = optin;
    conn->tr_optout = optout;
    conn->tr_noloop = noloop;
    conn->tr_redirect = redir;
    conn->tr_redirect_broken = false;
    for (const std::string_view p : prefixes) conn->tr_prefixes.emplace_back(p);
    resp::encode_ok_into(rb);
}

void cache_instance::client_caching(client_connection* conn, std::string_view* args, int argc, std::string& rb)
{
    if (argc < 3) { cache_arity_error(rb, "client|caching"); return; }
    if (!conn->tracking)
    {
        resp::encode_error_code_into(rb, "ERR CLIENT CACHING can be called only when the client is in tracking mode "
                                         "with OPTIN or OPTOUT mode enabled");
        return;
    }
    const uint32_t o = fnv1a_lower(args[2]);
    if (o == fnv1a("yes"))
    {
        if (!conn->tr_optin)
        {
            resp::encode_error_code_into(
                rb, "ERR CLIENT CACHING YES is only valid when tracking is enabled in OPTIN mode.");
            return;
        }
        conn->tr_caching = 1;
    }
    else if (o == fnv1a("no"))
    {
        if (!conn->tr_optout)
        {
            resp::encode_error_code_into(
                rb, "ERR CLIENT CACHING NO is only valid when tracking is enabled in OPTOUT mode.");
            return;
        }
        conn->tr_caching = 0;
    }
    else { resp::encode_error_code_into(rb, "ERR syntax error"); return; }
    resp::encode_ok_into(rb);
}

void cache_instance::client_trackinginfo(const client_connection* conn, std::string& rb) const
{
    std::vector<std::string_view> flags;
    flags.push_back(conn->tracking ? "on" : "off");
    if (conn->tracking)
    {
        if (conn->tr_bcast) flags.push_back("bcast");
        if (conn->tr_optin)
        {
            flags.push_back("optin");
            if (conn->tr_caching == 1) flags.push_back("caching-yes");
        }
        if (conn->tr_optout)
        {
            flags.push_back("optout");
            if (conn->tr_caching == 0) flags.push_back("caching-no");
        }
        if (conn->tr_noloop) flags.push_back("noloop");
        if (conn->tr_redirect >= 0 && (conn->tr_redirect_broken || !m_conn_idx[conn->tr_redirect]))
            flags.push_back("broken_redirect");
    }
    // RESP2's flat form; a HELLO 3 connection's reply is made a map with `flags` a set (resp3_shape_of).
    resp::encode_array_header_into(rb, 6);
    resp::encode_bulk_into(rb, "flags");
    resp::encode_array_header_into(rb, static_cast<int>(flags.size()));
    for (const std::string_view f : flags) resp::encode_bulk_into(rb, f);
    resp::encode_bulk_into(rb, "redirect");
    resp::encode_integer_into(rb, !conn->tracking ? -1 : conn->tr_redirect >= 0 ? client_id(conn->tr_redirect) : 0);
    resp::encode_bulk_into(rb, "prefixes");
    // BCAST without a prefix tracks every key, which Redis lists as the empty prefix.
    if (conn->tracking && conn->tr_bcast && conn->tr_prefixes.empty())
    {
        resp::encode_array_header_into(rb, 1);
        resp::encode_bulk_into(rb, "");
        return;
    }
    resp::encode_array_header_into(rb, static_cast<int>(conn->tr_prefixes.size()));
    for (const std::string& p : conn->tr_prefixes) resp::encode_bulk_into(rb, p);
}

void cache_instance::tracking_note_write(uint32_t h, std::string_view* args, int argc)
{
    if (cache_is_read_only(h) || cache_flagged_readonly(args, argc)) return;
    if (h == fnv1a("flushall") || h == fnv1a("flushdb"))
    {
        m_tr_pending_all = true;
        return;
    }
    std::vector<std::string_view> keys;
    command_keys(h, args, argc, keys);
    for (const std::string_view k : keys) m_tr_pending.emplace_back(k);
}

void cache_instance::tracking_note_read(client_connection* conn, uint32_t h, std::string_view* args, int argc)
{
    std::vector<std::string_view> keys;
    command_keys(h, args, argc, keys);
    for (const std::string_view k : keys)
    {
        auto [it, fresh] = m_tracked.try_emplace(std::string(k));
        // One entry a descriptor, in descriptor order: its latest owner's epoch, so a key nobody writes holds at most
        // MAX_FDS readers however many connections came and went.
        std::vector<tracker>& readers = it->second;
        const auto at = std::lower_bound(readers.begin(), readers.end(), conn->fd,
                                         [](const tracker& t, int fd) { return t.fd < fd; });
        if (at != readers.end() && at->fd == conn->fd) at->epoch = conn->tr_epoch;
        else readers.insert(at, tracker{conn->fd, conn->tr_epoch});
        if (fresh && m_tracked.size() > tracking_max_keys)
        {
            // The table is full: some other key is told as changed and forgotten, as Redis makes room.
            auto victim = m_tracked.begin();
            if (victim == it) ++victim;
            if (victim != m_tracked.end())
            {
                const std::string key = victim->first;
                tracking_invalidate(key, nullptr);
            }
        }
    }
}

void cache_instance::tracking_after(client_connection* conn, uint32_t h, std::string_view* args, int argc,
                                    size_t mark)
{
    // An eviction changed keys nobody named, so every tracker drops everything.
    if (const uint64_t ev = m_store.evicted(); SOCKETLEY_UNLIKELY(ev != m_tr_evicted_seen))
    {
        m_tr_evicted_seen = ev;
        if (!m_trackers.empty()) m_tr_pending_all = true;
    }
    // A command refused changed nothing, so it invalidates nothing.
    const bool refused = conn->response_buf.size() > mark && conn->response_buf[mark] == '-';
    tracking_writes_done(conn, refused);
    tracking_expired(conn);

    // A read-only script is tracked by the reads inside it (script_command), not by the keys it declares.
    const bool script = h == fnv1a("eval_ro") || h == fnv1a("evalsha_ro") || h == fnv1a("fcall_ro");
    // A command only queued in a MULTI has read nothing yet; EXEC notes its reads as they run.
    if (conn->tracking && !conn->tr_bcast && !refused && !script && !conn->in_multi && tracking_takes(conn) &&
        cache_flagged_readonly(args, argc))
        tracking_note_read(conn, h, args, argc);
    // CACHING's word lasts until the next command that is not CLIENT, or through a whole MULTI.
    if (h != fnv1a("client") && !conn->in_multi) conn->tr_caching = -1;
}

void cache_instance::tracking_send(const tracker& t, const std::string_view* keys, size_t n,
                                   client_connection* writer)
{
    if (t.fd < 0 || t.fd >= MAX_FDS) return;
    client_connection* c = m_conn_idx[t.fd];
    if (!c || c->closing || !c->tracking || c->tr_epoch != t.epoch) return;
    if (c->tr_noloop && c == writer) return;
    client_connection* to = c;
    std::string frame;
    if (c->tr_redirect >= 0)
    {
        to = c->tr_redirect_broken ? nullptr : m_conn_idx[c->tr_redirect];
        if (!to || to->closing)
        {
            // A RESP3 tracker is told its redirect is gone each time an invalidation finds it so, as Redis tells it.
            if (!c->resp_mode || c->resp_proto != 3) return;
            frame.append(std::string_view(">2\r\n$21\r\ntracking-redir-broken\r\n"));
            resp::encode_integer_into(frame, client_id(c->tr_redirect));
            tracking_deliver(c, frame, writer);
            return;
        }
    }
    if (!to->resp_mode) return;
    const bool push = to->resp_proto == 3;
    // A RESP2 connection without a redirect has nowhere to be told, as in Redis, and a RESP2 target is told only
    // once it subscribed: a message in a stream of replies would be read as the answer to its next command.
    if (!push && (to == c || to->sub_count == 0)) return;
    put_invalidate(frame, push, keys, n);
    tracking_deliver(to, frame, writer);
}

void cache_instance::tracking_deliver(client_connection* to, const std::string& frame, client_connection* writer)
{
    // The writer's own message follows its reply; anyone else's is queued and sent now, as a publish is.
    if (to == writer || (to == m_tr_here && to))
    {
        // Inside EXEC it waits for the transaction's whole reply, as Redis holds it until the EXEC has answered.
        (to->in_exec ? m_tr_deferred : to->response_buf).append(frame);
        return;
    }
    // The bound publish holds a subscriber to: one that stopped reading is dropped, said once.
    if (to->write_queue.bytes() >= write_buffer_bytes())
    {
        std::cerr << "[cache] client " << to->fd << " is not draining its tracking invalidations ("
                  << to->write_queue.bytes() << " bytes queued), closing\n";
        to->closing = true;
        return;
    }
    to->write_queue.push_coalesced(frame, client_connection::WRITE_COALESCE_LIMIT);
    if (!to->write_pending && SOCKETLEY_UNLIKELY(!flush_write_queue(to)))
        to->closing = true;
}

void cache_instance::tracking_invalidate(std::string_view key, client_connection* writer)
{
    const std::string k(key);
    if (auto it = m_tracked.find(k); it != m_tracked.end())
    {
        // Told once, then forgotten until it is read again.
        const std::vector<tracker> readers = std::move(it->second);
        m_tracked.erase(it);
        const std::string_view kv(k);
        for (const tracker& t : readers) tracking_send(t, &kv, 1, writer);
    }
    const int w = writer ? writer->fd : -1;
    for (const int fd : m_trackers)
    {
        client_connection* c = m_conn_idx[fd];
        if (!c || !c->tracking || !c->tr_bcast) continue;
        // A BCAST tracker hears of the key once per prefix it falls under, at the turn's end.
        if (c->tr_prefixes.empty()) tracking_bcast_note(std::string(), k, w);
        else
            for (const std::string& p : c->tr_prefixes)
                if (k.starts_with(p)) tracking_bcast_note(p, k, w);
    }
}

void cache_instance::tracking_bcast_note(const std::string& prefix, const std::string& key, int writer)
{
    auto& keys = m_tr_bcast[prefix];
    const auto [it, fresh] = keys.try_emplace(key, writer);
    // A key two connections wrote is told even to a NOLOOP one of them, as Redis forgets its writer then.
    if (!fresh && it->second != writer) it->second = -1;
}

void cache_instance::tracking_bcast_flush()
{
    std::vector<std::string_view> keys;
    for (const auto& [prefix, written] : m_tr_bcast)
        for (const int fd : m_trackers)
        {
            client_connection* c = m_conn_idx[fd];
            if (!c || !c->tracking || !c->tr_bcast) continue;
            const bool under = c->tr_prefixes.empty()
                ? prefix.empty()
                : std::find(c->tr_prefixes.begin(), c->tr_prefixes.end(), prefix) != c->tr_prefixes.end();
            if (!under) continue;
            keys.clear();
            for (const auto& [k, by] : written)
                if (!c->tr_noloop || by != fd) keys.emplace_back(k);
            if (!keys.empty()) tracking_send(tracker{fd, c->tr_epoch}, keys.data(), keys.size(), nullptr);
        }
    m_tr_bcast.clear();
}

void cache_instance::tracking_invalidate_all(client_connection* writer)
{
    m_tracked.clear();
    const std::vector<int> all(m_trackers.begin(), m_trackers.end());
    for (const int fd : all)
        if (client_connection* c = m_conn_idx[fd]; c && c->tracking)
            tracking_send(tracker{fd, c->tr_epoch}, nullptr, 0, writer);
}

void cache_instance::tracking_off(client_connection* conn)
{
    if (!conn->tracking) return;
    // Its entries in the key table carry its epoch, which no connection has any more, and are dropped as they come.
    m_trackers.erase(conn->fd);
    // With nobody tracking, no entry can reach a reader, and the writes that would drop them no longer look.
    if (m_trackers.empty()) m_tracked.clear();
    conn->tracking = conn->tr_bcast = conn->tr_optin = conn->tr_optout = conn->tr_noloop = false;
    conn->tr_caching = -1;
    conn->tr_redirect = -1;
    conn->tr_redirect_broken = false;
    conn->tr_epoch = 0;
    conn->tr_prefixes.clear();
}

void cache_instance::tracking_target_gone(int fd)
{
    for (const int t : m_trackers)
        if (client_connection* c = m_conn_idx[t]; c && c->tr_redirect == fd)
            c->tr_redirect_broken = true;
}

void cache_instance::tracking_text_command(client_connection* conn, std::string_view line)
{
    const cache_text_parts parts = cache_split_text(line);
    const uint32_t h = fnv1a_lower(parts.cmd);
    if (!cache_is_read_only(h))
    {
        // The line protocol's key is its first word, or the whole rest for the verbs that take it so; anything else
        // it writes is told to every tracker as the whole keyspace, which is never wrong.
        if (h == fnv1a("flushall") || h == fnv1a("flushdb") || cache_classify_text(h) != cache_cmd_class::single_key)
            m_tr_pending_all = true;
        else if (h == fnv1a("del") || h == fnv1a("exists") || h == fnv1a("touch") || h == fnv1a("unlink"))
            m_tr_pending.emplace_back(parts.args);
        else
            m_tr_pending.emplace_back(parts.args.substr(0, parts.args.find(' ')));
    }
    const size_t mark = conn->response_buf.size();
    process_command_local(conn, line);
    const bool refused = conn->response_buf.compare(mark, 6, "error:") == 0;
    if (!refused)
    {
        if (m_tr_pending_all) tracking_invalidate_all(conn);
        else
            for (const std::string& k : m_tr_pending) tracking_invalidate(k, conn);
    }
    m_tr_pending.clear();
    m_tr_pending_all = false;
    tracking_expired(conn);
}

void cache_instance::tracking_writes_done(client_connection* conn, bool refused)
{
    if (!refused && !m_trackers.empty())
    {
        if (m_tr_pending_all) tracking_invalidate_all(conn);
        else
            for (const std::string& k : m_tr_pending) tracking_invalidate(k, conn);
    }
    m_tr_pending.clear();
    m_tr_pending_all = false;
}

void cache_instance::tracking_expired(client_connection* conn)
{
    if (SOCKETLEY_LIKELY(m_tr_expired.empty())) return;
    // A lazy expiry has no writer, so even a NOLOOP tracker hears of it, after the reply of the command that found it.
    std::vector<std::string> keys;
    keys.swap(m_tr_expired);
    m_tr_here = conn;
    for (const std::string& k : keys) tracking_invalidate(k, nullptr);
    m_tr_here = nullptr;
}

// A socket's address as Redis prints it in CLIENT LIST and MONITOR: ip:port, or /unix.
std::string cache_peer_addr(int fd, bool local)
{
    sockaddr_storage ss{};
    socklen_t len = sizeof ss;
    const int r = local ? ::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len)
                        : ::getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &len);
    if (r != 0) return std::string();
    char ip[INET6_ADDRSTRLEN] = {};
    uint16_t port = 0;
    if (ss.ss_family == AF_INET)
    {
        const auto* a = reinterpret_cast<const sockaddr_in*>(&ss);
        ::inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip);
        port = ntohs(a->sin_port);
    }
    else if (ss.ss_family == AF_INET6)
    {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(&ss);
        ::inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof ip);
        port = ntohs(a->sin6_port);
    }
    else return std::string("/unix");
    return std::string(ip) + ':' + std::to_string(port);
}

