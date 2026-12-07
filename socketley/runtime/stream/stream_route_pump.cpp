// A stream's --routes: each rule reads the partitions this shard leads, one record a partition at a time, and hands it
// to its target, keeping where it stands over a restart and writing a record it cannot deliver to <topic>.dlq.
#include "stream_run.h"
#ifndef SOCKETLEY_NO_LUA
#include "../../shared/lua/lua_context.h"
#endif

#include <charconv>
#include <optional>
#include <sys/stat.h>
#include <unistd.h>

#include "stream_instance.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/ipc/route_relay.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/lua/db_call.h"
#include "../../shared/ipc/runtime_target.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/persist/segment_log_batch.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace
{
std::string escape_tab(std::string_view s)
{
    std::string out;
    for (const char ch : s)
        out += ch == '\t' ? ' ' : ch == '\n' ? ' ' : ch;
    return out;
}
}   // namespace

bool stream_run::load_routes(bool first, std::string* refusal)
{
    const std::string path(m_owner.get_routes());
    if (path.empty())
        return true;
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
    {
        if (refusal)
            *refusal = "--routes " + path + " could not be read";
        return !first;
    }
    const std::string stamp = std::to_string(st.st_ino) + ":" + std::to_string(st.st_size) + ":" +
                              std::to_string(st.st_mtim.tv_sec) + "." + std::to_string(st.st_mtim.tv_nsec);
    if (stamp == m_routes_stamp)
        return true;
    std::string text, why;
    std::vector<stream_route> fresh;
    if (!socketley::read_file(path, text) || !parse_routes(text, fresh, why))
    {
        if (refusal)
            *refusal = "--routes " + path + ": " + (why.empty() ? std::string("unreadable") : why);
        LOG_WARN(("stream " + std::string(m_owner.get_name()) + ": --routes " + path + ": " +
                  (why.empty() ? std::string("unreadable") : why) + "; the rules it had are kept").c_str());
        if (!first)
            m_routes_stamp = stamp;
        return false;
    }
    m_routes_stamp = stamp;
    // Where each rule stood, by its text, so an edit that keeps a rule keeps its place.
    std::map<std::tuple<std::string, std::string, int32_t>, int64_t> kept;
    for (const auto& [k, c] : m_route_cursors)
        if (std::get<0>(k) < m_routes.size() && c.next >= 0)
            kept[{m_routes[std::get<0>(k)].text, std::get<1>(k), std::get<2>(k)}] = c.next;
    if (first)
    {
        std::string saved;
        if (socketley::read_file(m_state_dir + "/meta/routes-" + std::to_string(m_shard), saved))
            for (std::string_view rest = saved; !rest.empty();)
            {
                const size_t nl = rest.find('\n');
                const std::string_view line = rest.substr(0, nl);
                rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
                const size_t a = line.find('\t'), b = a == std::string_view::npos ? a : line.find('\t', a + 1),
                             c = b == std::string_view::npos ? b : line.find('\t', b + 1);
                if (c == std::string_view::npos)
                    continue;
                int32_t part = 0;
                int64_t next = -1;
                std::from_chars(line.data() + b + 1, line.data() + c, part);
                std::from_chars(line.data() + c + 1, line.data() + line.size(), next);
                kept[{std::string(line.substr(0, a)), std::string(line.substr(a + 1, b - a - 1)), part}] = next;
            }
    }
    m_routes = std::move(fresh);
    m_route_cursors.clear();
    m_route_counts.assign(m_routes.size(), {});
    m_route_peers.clear();
    m_route_peers.resize(m_routes.size());
    for (const auto& [k, next] : kept)
        for (size_t i = 0; i < m_routes.size(); ++i)
            if (escape_tab(m_routes[i].text) == escape_tab(std::get<0>(k)))
                m_route_cursors[{i, std::get<1>(k), std::get<2>(k)}].next = next;
    for (size_t i = 0; i < m_routes.size(); ++i)
        if (m_routes[i].target.kind == socketley::target_kind::webhook)
        {
            if (!m_resolver.enabled() && !m_resolver.attach(m_io))
                m_resolver.stop();
            m_route_peers[i] = std::make_unique<socketley::http_peer>(
                m_loop, m_io, m_resolver, m_routes[i].target.http, std::string{},
                "stream " + std::string(m_owner.get_name()) + ": the webhook of " + m_routes[i].text);
            m_route_peers[i]->prime();
        }
    m_routes_dirty = true;
    return true;
}

bool stream_run::route_read(partition& p, int64_t from, route_record& out)
{
    seglog::span s;
    if (p.log->read(from, 1u << 20, s) != seglog::read_status::ok || s.len == 0)
        return false;
    std::string buf(s.len, '\0');
    if (::pread(s.fd, buf.data(), s.len, static_cast<off_t>(s.pos)) != static_cast<ssize_t>(s.len))
        return false;
    std::string opened;
    size_t at = 0;
    while (at + seglog::batch_prefix <= buf.size())
    {
        seglog::batch_view b;
        const char* bad = nullptr;
        if (!seglog::batch_view::parse(buf.data() + at, buf.size() - at, b, bad))
            return false;
        bool found = false;
        const char* bad_open = nullptr;
        seglog::for_each_record_opened(buf.data() + at, b, opened, [&](const seglog::record_view& rec) {
            if (found || rec.offset < from)
                return;
            found = true;
            out.topic = p.topic;
            out.partition = p.index;
            out.offset = rec.offset;
            out.timestamp = rec.timestamp;
            out.key_null = rec.key_null;
            out.key = std::string(rec.key);
            out.value = std::string(rec.value);
            out.value_null = rec.value_null;
            out.headers.clear();
            for (const auto& h : rec.headers)
                out.headers.emplace_back(std::string(h.key), std::string(h.value));
        }, bad_open);
        if (found)
            return true;
        at += b.size();
    }
    return false;
}

void stream_run::pump_routes(int64_t now_ms)
{
    if (m_routes.empty() || m_stopped)
        return;
    for (size_t i = 0; i < m_routes.size(); ++i)
        for (auto& [name, parts] : m_parts)
        {
            if (!m_routes[i].matches(name) || name.ends_with(".dlq"))
                continue;
            for (auto& pp : parts)
            {
                if (!pp || !pp->log)
                    continue;
                partition& p = *pp;
                route_cursor& c = m_route_cursors[{i, name, p.index}];
                if (c.next < 0)
                {
                    // A partition the rule has not read: from its end, or its start with from=earliest.
                    c.next = m_routes[i].from_earliest ? p.log->start() : readable_end(p);
                    m_routes_dirty = true;
                }
                if (c.busy || now_ms < c.retry_at_ms || c.next >= readable_end(p))
                    continue;
                c.next = std::max(c.next, p.log->start());
                route_record rec;
                if (!route_read(p, c.next, rec))
                    continue;
                if (c.to_dlq)
                {
                    c.busy = true;
                    route_dead(i, name, p.index, std::move(rec), c.why);
                    continue;
                }
                route_send(i, p, c, std::move(rec));
            }
        }
    if (m_routes_dirty && now_ms - m_routes_saved_ms >= 1000)
        save_route_cursors();
}

void stream_run::route_send(size_t i, partition& p, route_cursor& c, route_record rec)
{
    const stream_route& r = m_routes[i];
    const auto kind = r.target.kind;
    // A record that has gone round eight stream or mqtt rules is a loop, and goes no further.
    if (kind == socketley::target_kind::stream || kind == socketley::target_kind::mqtt)
        for (const auto& [k, v] : rec.headers)
        {
            int hops = 0;
            if (k == hops_header && std::from_chars(v.data(), v.data() + v.size(), hops).ec == std::errc() &&
                hops >= route_max_hops)
            {
                c.busy = true;
                route_dead(i, p.topic, p.index, std::move(rec), "it has passed " + std::to_string(hops) + " rules, a loop");
                return;
            }
        }
    c.busy = true;
    const std::string topic = p.topic;
    const int32_t part = p.index;
    const int64_t offset = rec.offset;
    std::string body = route_request(r, rec);
    if (kind == socketley::target_kind::webhook)
    {
        socketley::http_peer* peer = m_route_peers[i].get();
        if (!peer || peer->busy())
        {
            c.busy = false;
            return;
        }
        const socketley::http_target& t = peer->target();
        socketley::http_request rq;
        std::string signature;
        if (!r.secret.empty())
        {
            // Standard Webhooks: the id names the record, the time is now, both signed with the body.
            std::string key;
            socketley::base64::decode(std::string_view(r.secret).substr(6), key);
            const std::string id = topic + "-" + std::to_string(part) + "-" + std::to_string(offset);
            const std::string ts = std::to_string(socketley::wall::now_sec());
            signature = "webhook-id: " + id + "\r\nwebhook-timestamp: " + ts + "\r\nwebhook-signature: v1," +
                        socketley::base64::encode(socketley::crypto::hmac_sha256(key, id + "." + ts + "." + body)) + "\r\n";
        }
        rq.head = "POST " + (t.path.empty() ? std::string("/") : t.path) + " HTTP/1.1\r\nHost: " + t.authority() +
                  "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n" + signature +
                  "Connection: keep-alive\r\nUser-Agent: socketley-stream\r\n\r\n";
        rq.body = std::move(body);
        peer->exchange(std::move(rq), [this, alive = m_alive, i, topic, part, offset](socketley::http_answer a) {
            if (!*alive)
                return;
            socketley::reply_verdict v = socketley::reply_verdict::delivered;
            std::string why;
            if (!a.failure.empty() || a.status == 0)
            {
                v = socketley::reply_verdict::retry;
                why = a.failure.empty() ? "no answer" : a.failure;
            }
            else if (a.status >= 300)
            {
                why = "the webhook answered " + std::to_string(a.status);
                v = a.status >= 500 || a.status == 408 || a.status == 429 ? socketley::reply_verdict::retry
                                                                           : socketley::reply_verdict::refused;
            }
            later([this, i, topic, part, offset, v, why] { route_done(i, topic, part, offset, v, why); });
        });
        return;
    }
    auto* mgr = m_owner.get_runtime_manager();
    if (kind == socketley::target_kind::server)
    {
        const bool sent = mgr && route_relay::broadcast(mgr, r.target.runtime, m_owner.get_name(), body);
        later([this, i, topic, part, offset, sent, rt = r.target.runtime] {
            route_done(i, topic, part, offset, sent ? socketley::reply_verdict::delivered : socketley::reply_verdict::retry,
                       sent ? std::string() : "no server called " + rt + " is running");
        });
        return;
    }
    const uint64_t cookie = m_next_cookie++;
    if (!mgr || !mgr->requests().post(this, cookie, r.target.runtime, std::move(body), request_class::background))
    {
        later([this, i, topic, part, offset, rt = r.target.runtime] {
            route_done(i, topic, part, offset, socketley::reply_verdict::retry, rt + " could not be asked");
        });
        return;
    }
    m_route_asks.emplace(cookie, route_ask{i, topic, part, offset});
}

void stream_run::route_done(size_t i, const std::string& topic, int32_t part, int64_t offset,
                            socketley::reply_verdict v, std::string why)
{
    if (i >= m_routes.size())
        return;
    auto it = m_route_cursors.find({i, topic, part});
    if (it == m_route_cursors.end())
        return;
    route_cursor& c = it->second;
    c.busy = false;
    route_count& n = m_route_counts[i];
    if (v == socketley::reply_verdict::delivered)
    {
        c.next = offset + 1;
        c.tries = 0;
        c.pause.reset();
        ++n.delivered;
        m_routes_dirty = true;
        later([this] { pump_routes(wall::now_ms_coarse()); });
        return;
    }
    n.last_error = why;
    ++c.tries;
    // Refused for good, or out of tries: the record goes to the dead letters, and the rule goes on.
    if (v == socketley::reply_verdict::refused || c.tries >= m_routes[i].attempts)
    {
        c.to_dlq = true;
        c.why = why + " (after " + std::to_string(c.tries) + (c.tries == 1 ? " try)" : " tries)");
        later([this] { pump_routes(wall::now_ms_coarse()); });
        return;
    }
    ++n.retried;
    c.retry_at_ms = wall::now_ms_coarse() + c.pause.next();
}

void stream_run::route_dead(size_t i, const std::string& topic, int32_t part, route_record rec, std::string why)
{
    const std::string dlq = topic + ".dlq";
    std::string lines;
    for (const auto& [k, v] : rec.headers)
        if (k.find_first_of("=\n") == std::string::npos && v.find('\n') == std::string::npos)
            lines += k + "=" + v + "\n";
    const auto c = m_route_cursors.find({i, topic, part});
    lines += "socketley-dlq-reason=" + escape_tab(why) + "\n";
    lines += "socketley-origin=" + topic + "/" + std::to_string(part) + "/" + std::to_string(rec.offset) + "\n";
    lines += "socketley-attempts=" + std::to_string(c == m_route_cursors.end() ? 0 : c->second.tries) + "\n";
    lines += "socketley-route=" + escape_tab(m_routes[i].text) + "\n";
    const int64_t offset = rec.offset;
    std::string record = publish_request(dlq, rec.key, rec.key_null, rec.value, lines);
    const auto written = [this, i, topic, part, offset](bool ok, std::string_view reply) {
        auto it = m_route_cursors.find({i, topic, part});
        if (it == m_route_cursors.end())
            return;
        route_cursor& cc = it->second;
        cc.busy = false;
        if (!ok || reply.starts_with("error: "))
        {
            if (i < m_route_counts.size())
                m_route_counts[i].last_error = "the dead letter could not be written: " + std::string(reply);
            cc.retry_at_ms = wall::now_ms_coarse() + cc.pause.next();
            return;
        }
        cc.next = offset + 1;
        cc.tries = 0;
        cc.to_dlq = false;
        cc.pause.reset();
        if (i < m_route_counts.size())
            ++m_route_counts[i].dead;
        m_routes_dirty = true;
        later([this] { pump_routes(wall::now_ms_coarse()); });
    };
    // The dead-letter topic is made on first use, one partition, by shard 0; then the record goes to it.
    if (m_topics.find(dlq))
    {
        ask(m_shard, std::move(record), written);
        return;
    }
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::topic_create));
    w.bytes(dlq);
    w.u32(1);
    w.bytes(std::string());
    ask(0, w.take(), [this, record = std::move(record), written](bool, std::string_view) mutable {
        topics_changed();
        ask(m_shard, std::move(record), written);
    });
}

void stream_run::pump_transforms(int64_t now_ms)
{
#ifndef SOCKETLEY_NO_LUA
    lua_context* lua = m_owner.lua();
    if (!lua || m_stopped)
        return;
    lua_State* L = lua->state().lua_state();
    const int top = lua_gettop(L);
    lua_getfield(L, LUA_REGISTRYINDEX, "socketley_stream_transforms");
    if (lua_type(L, -1) != LUA_TTABLE)
    {
        lua_settop(L, top);
        return;
    }
    if (!m_tx_loaded)
    {
        // Where each transform stood at the last stop, by its group.
        m_tx_loaded = true;
        std::string saved;
        if (socketley::read_file(m_state_dir + "/meta/transforms-" + std::to_string(m_shard), saved))
            for (std::string_view rest = saved; !rest.empty();)
            {
                const size_t nl = rest.find('\n');
                const std::string_view line = rest.substr(0, nl);
                rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
                const size_t a = line.find('\t'), b = a == std::string_view::npos ? a : line.find('\t', a + 1),
                             c = b == std::string_view::npos ? b : line.find('\t', b + 1);
                if (c == std::string_view::npos)
                    continue;
                int32_t part = 0;
                int64_t next = -1;
                std::from_chars(line.data() + b + 1, line.data() + c, part);
                std::from_chars(line.data() + c + 1, line.data() + line.size(), next);
                m_tx_cursors[{std::string(line.substr(0, a)), std::string(line.substr(a + 1, b - a - 1)), part}].next =
                    next;
            }
    }
    const int list = lua_gettop(L);
    const auto n = static_cast<int>(lua_objlen(L, list));
    for (int i = 1; i <= n; ++i)
    {
        lua_rawgeti(L, list, i);
        const int entry = lua_gettop(L);
        const auto str = [&](const char* k) {
            lua_getfield(L, entry, k);
            size_t len = 0;
            const char* p = lua_type(L, -1) == LUA_TSTRING ? lua_tolstring(L, -1, &len) : nullptr;
            std::string out = p ? std::string(p, len) : std::string();
            lua_pop(L, 1);
            return out;
        };
        const std::string from = str("from"), to = str("to"), group = str("group");
        auto it = m_parts.find(from);
        if (it == m_parts.end())
        {
            lua_settop(L, entry - 1);
            continue;
        }
        for (auto& pp : it->second)
        {
            if (!pp || !pp->log)
                continue;
            partition& p = *pp;
            transform_cursor& cur = m_tx_cursors[{group, from, p.index}];
            // A transform new to a partition begins at its start, as a Kafka Streams application does (earliest):
            // a topic made and written before the first pass would otherwise lose those records to it.
            if (cur.next < 0)
            {
                cur.next = p.log->start();
                m_tx_dirty = true;
            }
            if (cur.busy || cur.next >= readable_end(p))
                continue;
            cur.next = std::max(cur.next, p.log->start());
            route_record rec;
            if (!route_read(p, cur.next, rec))
                continue;
            // The record as a table, the function called on it, what it returned made records.
            lua_getfield(L, entry, "fn");
            lua_createtable(L, 0, 7);
            lua_pushlstring(L, rec.topic.data(), rec.topic.size());
            lua_setfield(L, -2, "topic");
            lua_pushinteger(L, p.index);
            lua_setfield(L, -2, "partition");
            lua_pushnumber(L, static_cast<lua_Number>(rec.offset));
            lua_setfield(L, -2, "offset");
            lua_pushnumber(L, static_cast<lua_Number>(rec.timestamp));
            lua_setfield(L, -2, "timestamp");
            if (!rec.key_null)
            {
                lua_pushlstring(L, rec.key.data(), rec.key.size());
                lua_setfield(L, -2, "key");
            }
            lua_pushlstring(L, rec.value.data(), rec.value.size());
            lua_setfield(L, -2, "value");
            lua_createtable(L, 0, static_cast<int>(rec.headers.size()));
            for (const auto& [hk, hv] : rec.headers)
            {
                lua_pushlstring(L, hv.data(), hv.size());
                lua_setfield(L, -2, hk.c_str());
            }
            lua_setfield(L, -2, "headers");
            std::vector<std::string> outputs;
            bool failed = false;
            std::string why;
            if (lua_pcall(L, 1, 1, 0) != 0)
            {
                failed = true;
                why = lua_tostring(L, -1) ? lua_tostring(L, -1) : "the function failed";
            }
            else
            {
                const auto one = [&](int idx) {
                    if (lua_type(L, idx) != LUA_TTABLE)
                        return;
                    std::string topic = to, key, value, headers;
                    bool key_null = true, value_null = false;
                    // topic= routes the output; the source's own name (the record given back as it came) means `to`,
                    // since a transform writing into the topic it reads would read its own output for ever.
                    lua_getfield(L, idx, "topic");
                    if (lua_type(L, -1) == LUA_TSTRING && std::string_view(lua_tostring(L, -1)) != from)
                        topic = lua_tostring(L, -1);
                    lua_pop(L, 1);
                    lua_getfield(L, idx, "key");
                    if (lua_type(L, -1) == LUA_TSTRING || lua_type(L, -1) == LUA_TNUMBER)
                    {
                        size_t len = 0;
                        const char* kp = lua_tolstring(L, -1, &len);
                        key.assign(kp, len);
                        key_null = false;
                    }
                    lua_pop(L, 1);
                    lua_getfield(L, idx, "value");
                    if (lua_type(L, -1) == LUA_TNIL)
                        value_null = true;
                    else
                    {
                        size_t len = 0;
                        const char* vp = lua_tolstring(L, -1, &len);
                        if (vp)
                            value.assign(vp, len);
                    }
                    lua_pop(L, 1);
                    lua_getfield(L, idx, "headers");
                    if (lua_type(L, -1) == LUA_TTABLE)
                    {
                        lua_pushnil(L);
                        while (lua_next(L, -2) != 0)
                        {
                            if (lua_type(L, -2) == LUA_TSTRING && lua_type(L, -1) == LUA_TSTRING)
                            {
                                const std::string hk = lua_tostring(L, -2), hv = lua_tostring(L, -1);
                                if (hk.find_first_of("=\n") == std::string::npos && hv.find('\n') == std::string::npos)
                                    headers += hk + "=" + hv + "\n";
                            }
                            lua_pop(L, 1);
                        }
                    }
                    lua_pop(L, 1);
                    if (!topic.empty())
                        outputs.push_back(publish_request(topic, key, key_null, value, headers, value_null));
                };
                const int res = lua_gettop(L);
                if (lua_type(L, res) == LUA_TTABLE)
                {
                    lua_getfield(L, res, "value");
                    const bool single = lua_type(L, -1) != LUA_TNIL;
                    lua_pop(L, 1);
                    lua_getfield(L, res, "key");
                    const bool keyed = lua_type(L, -1) != LUA_TNIL;
                    lua_pop(L, 1);
                    if (single || keyed)
                        one(res);
                    else
                        for (int k = 1, m = static_cast<int>(lua_objlen(L, res)); k <= m; ++k)
                        {
                            lua_rawgeti(L, res, k);
                            one(lua_gettop(L));
                            lua_pop(L, 1);
                        }
                }
            }
            lua_settop(L, entry);
            const int64_t offset = rec.offset;
            const auto key = std::make_tuple(group, from, p.index);
            if (failed)
            {
                // A record the function cannot take goes to the dead letters of its topic, and the transform goes on.
                ++m_tx_failed;
                std::string lines = "socketley-dlq-reason=" + escape_tab(why) + "\nsocketley-origin=" + from + "/" +
                                    std::to_string(p.index) + "/" + std::to_string(offset) + "\nsocketley-transform=" +
                                    escape_tab(group) + "\n";
                outputs.clear();
                outputs.push_back(publish_request(from + ".dlq", rec.key, rec.key_null, rec.value, lines));
            }
            if (outputs.empty())
            {
                ++m_tx_dropped;
                cur.next = offset + 1;
                m_tx_dirty = true;
                continue;
            }
            cur.busy = true;
            auto left = std::make_shared<size_t>(outputs.size());
            auto ok_all = std::make_shared<bool>(true);
            for (auto& o : outputs)
                ask(m_shard, std::move(o), [this, key, offset, left, ok_all, failed](bool ok, std::string_view reply) {
                    if (!ok || reply.starts_with("error: "))
                        *ok_all = false;
                    if (--*left > 0)
                        return;
                    auto c = m_tx_cursors.find(key);
                    if (c == m_tx_cursors.end())
                        return;
                    c->second.busy = false;
                    if (*ok_all)
                    {
                        c->second.next = offset + 1;
                        m_tx_dirty = true;
                        if (!failed)
                            ++m_tx_done;
                    }
                });
        }
        lua_settop(L, entry - 1);
    }
    lua_settop(L, top);
    if (m_tx_dirty && now_ms - m_tx_saved_ms >= 1000)
        save_transform_cursors();
#else
    (void)now_ms;
#endif
}

void stream_run::save_transform_cursors()
{
    std::string out;
    for (const auto& [k, c] : m_tx_cursors)
        if (c.next >= 0)
            out += escape_tab(std::get<0>(k)) + "\t" + std::get<1>(k) + "\t" + std::to_string(std::get<2>(k)) + "\t" +
                   std::to_string(c.next) + "\n";
    std::string why;
    if (!socketley::replace_file(m_state_dir + "/meta/transforms-" + std::to_string(m_shard), out,
                                 socketley::durability::data, &why))
        return;
    m_tx_dirty = false;
    m_tx_saved_ms = wall::now_ms_coarse();
    for (const auto& [k, c] : m_tx_cursors)
        if (c.next >= 0)
        {
            socketley::bytes::writer w(command_prefix);
            w.u8(static_cast<uint8_t>(verb::commit));
            w.bytes("__transform." + std::get<0>(k));
            w.bytes(std::get<1>(k));
            w.u32(static_cast<uint32_t>(std::get<2>(k)));
            w.u64(static_cast<uint64_t>(c.next));
            w.bytes(std::string());
            ask(m_shard, w.take(), [](bool, std::string_view) {});
        }
}

void stream_run::save_route_cursors()
{
    std::string out;
    for (const auto& [k, c] : m_route_cursors)
        if (std::get<0>(k) < m_routes.size() && c.next >= 0)
            out += escape_tab(m_routes[std::get<0>(k)].text) + "\t" + std::get<1>(k) + "\t" + std::to_string(std::get<2>(k)) +
                   "\t" + std::to_string(c.next) + "\n";
    std::string why;
    if (socketley::replace_file(m_state_dir + "/meta/routes-" + std::to_string(m_shard), out, socketley::durability::data, &why))
    {
        m_routes_dirty = false;
        m_routes_saved_ms = wall::now_ms_coarse();
    }
    // Each rule's place as the committed offsets of a group __route.<n>, so `lag`, kafka-consumer-groups and the
    // lag figures see how far behind a rule is; the file above is what a start goes on from.
    for (const auto& [k, c] : m_route_cursors)
        if (std::get<0>(k) < m_routes.size() && c.next >= 0)
        {
            socketley::bytes::writer w(command_prefix);
            w.u8(static_cast<uint8_t>(verb::commit));
            w.bytes("__route." + std::to_string(std::get<0>(k) + 1));
            w.bytes(std::get<1>(k));
            w.u32(static_cast<uint32_t>(std::get<2>(k)));
            w.u64(static_cast<uint64_t>(c.next));
            w.bytes(std::string());
            ask(m_shard, w.take(), [](bool, std::string_view) {});
        }
}

}   // namespace socketley::stream

// ─── db CDC ─────────────────────────────────────────────────────────────────

namespace socketley::stream
{

void stream_run::pump_cdc(int64_t now_ms)
{
    // A topic follows its db while its settings name one, and stops when they no longer do.
    for (const auto& [name, t] : m_topics.all())
    {
        const auto get = [&](const char* k) {
            auto it = t.configs.find(k);
            return it == t.configs.end() ? std::string() : it->second;
        };
        const std::string url = get("source"), key = get("source.key");
        std::string coll = get("source.collection"), runtime, tables;
        // db://<runtime>/<collection>: the db is named, its collection in the address, and no key is asked; and
        // sql://<runtime>/<database>[/<tables>] likewise, the database standing for the collection.
        const bool sql = url.starts_with("sql://");
        if (url.starts_with("db://") || sql)
        {
            socketley::runtime_target target;
            std::string why;
            const auto kind = sql ? socketley::target_kind::sql : socketley::target_kind::db;
            if (socketley::parse_runtime_target(url, {socketley::kind_bit(kind), false, 0}, target, why))
            {
                runtime = target.runtime;
                coll = target.name;
                tables = target.detail;
            }
        }
        auto it = m_cdc.find(name);
        // storage:// is a bucket's objects, followed by pump_bucket_sources. In a cluster one node follows a source,
        // the one leading the topic's first partition, or every node would write each change once.
        if (url.empty() || url.starts_with("storage://") || coll.empty() || (runtime.empty() && key.empty()) ||
            (m_clustered && (t.owners.empty() || !led_on_this_node(t.owners[0]))))
        {
            if (it != m_cdc.end())
                m_cdc.erase(it);
            continue;
        }
        if (it != m_cdc.end() && (it->second.url != url || it->second.collection != coll || it->second.key_file != key ||
                                  it->second.tables != tables))
        {
            m_cdc.erase(it);
            it = m_cdc.end();
        }
        if (it == m_cdc.end())
        {
            cdc_topic ct;
            ct.url = url;
            ct.collection = coll;
            ct.key_file = key;
            ct.runtime = runtime;
            ct.tables = tables;
            // No cursor yet: the topic begins with a snapshot of the collection.  A sql source's is "<since> <skip>".
            std::string saved;
            std::optional<uint64_t> since;
            if (socketley::read_file(m_state_dir + "/meta/cdc-" + name, saved))
            {
                const auto r = std::from_chars(saved.data(), saved.data() + saved.size(), ct.written);
                if (sql && r.ptr < saved.data() + saved.size() && *r.ptr == ' ')
                    std::from_chars(r.ptr + 1, saved.data() + saved.size(), ct.written_skip);
                since = ct.written;
            }
            // Where the node that followed it before stood, when that is further on.
            if (const std::string shared = shared_cursor(name); shared.starts_with("cdc:"))
            {
                uint64_t at = 0;
                uint32_t skip = 0;
                const auto r = std::from_chars(shared.data() + 4, shared.data() + shared.size(), at);
                if (sql && r.ptr < shared.data() + shared.size() && *r.ptr == ' ')
                    std::from_chars(r.ptr + 1, shared.data() + shared.size(), skip);
                if (r.ec == std::errc() && (!since || at > *since || (at == *since && skip > ct.written_skip)))
                {
                    ct.written = at;
                    ct.written_skip = skip;
                    since = at;
                }
            }
            if (sql)
                ct.sql = std::make_unique<sql_cdc_reader>(
                    since ? std::optional<std::pair<uint64_t, uint32_t>>({*since, ct.written_skip}) : std::nullopt);
            else if (runtime.empty())
                ct.follower = std::make_unique<db_follower>(url, coll, key, since);
            else
                ct.reader = std::make_unique<cdc_reader>(coll, since);
            it = m_cdc.emplace(name, std::move(ct)).first;
        }
        // Only the form of what is written: taken up at the next record, where the topic stands kept.
        it->second.schemas = get("source.schemas") == "true";
        it->second.server = get("source.name");
    }
    std::erase_if(m_cdc, [&](const auto& e) { return !m_topics.find(e.first); });
    pump_bucket_sources(now_ms);
    for (auto& [name, ct] : m_cdc)
    {
        if (ct.follower && ct.pending.size() < 1000)
            for (auto& c : ct.follower->take(1000 - ct.pending.size()))
                ct.pending.push_back(std::move(c));
        if ((ct.reader || ct.sql) && !ct.asking && ct.pending.size() < 1000 && now_ms >= ct.ask_at_ms)
            ask_cdc(name, ct);
        if (!ct.inflight && !ct.pending.empty())
            cdc_next(name);
        if (ct.dirty && now_ms - m_cdc_saved_ms >= 1000)
            save_cdc(name, ct);
    }
    if (now_ms - m_cdc_saved_ms >= 1000)
        m_cdc_saved_ms = now_ms;
}

void stream_run::ask_cdc(const std::string& topic, cdc_topic& t)
{
    // The db's own call, as a script of this daemon makes one: no key, and the db found by its name wherever it runs.
    // A sql runtime answers the same call for a database's tables.
    std::string q = std::string(socketley::db::call_marker);
    if (t.sql)
        q += t.sql->query(t.collection, t.tables);
    else
    {
        q += "{\"cdc\":{\"collection\":";
        socketley::json::quote_into(q, t.collection);
        if (!t.after.empty())
        {
            q += ",\"after\":";
            socketley::json::quote_into(q, t.after);
            q += ",\"at\":" + std::to_string(t.at);
        }
        else
            q += ",\"since\":\"" + t.reader->since_query() + "\"";
        // Each change with the version it replaced, for Debezium's `before`.
        q += ",\"before\":true,\"limit\":500}}";
    }
    auto* mgr = m_owner.get_runtime_manager();
    const uint64_t cookie = m_next_cookie++;
    if (!mgr || !mgr->requests().post(this, cookie, t.runtime, std::move(q), request_class::background))
    {
        t.state = "no runtime called " + t.runtime + " answers";
        t.ask_at_ms = wall::now_ms() + 1000;
        return;
    }
    t.asking = true;
    m_cdc_asks.emplace(cookie, topic);
}

void stream_run::took_cdc(const std::string& topic, request_status st, std::string_view reply)
{
    auto it = m_cdc.find(topic);
    if (it == m_cdc.end() || (!it->second.reader && !it->second.sql))
        return;
    cdc_topic& t = it->second;
    t.asking = false;
    const int64_t now = wall::now_ms();
    t.ask_at_ms = now + 1000;
    if (st != request_status::ok)
    {
        t.state = st == request_status::no_target ? "no runtime called " + t.runtime + " is running"
                                                  : "the db " + t.runtime + " did not answer: " + request_status_text(st);
        return;
    }
    socketley::json::jvalue v;
    const socketley::json::jvalue* body = nullptr;
    if (!socketley::json::json_reader(reply).document(v) || !(body = socketley::json::member(v, "body")))
    {
        t.state = t.runtime + " is not a db";
        return;
    }
    if (socketley::json::int_of(v, "status") != 200)
    {
        const std::string_view msg = socketley::json::string_of(*body, "message");
        t.state = t.runtime + " refused: " + (msg.empty() ? std::string("status ") + std::to_string(socketley::json::int_of(v, "status")) : std::string(msg));
        return;
    }
    if (t.sql)
    {
        // The topic's settings name the schemas (Debezium's topic.prefix); the runtime's name when they do not.
        const size_t before = t.pending.size();
        std::vector<db_change> got;
        std::string why;
        t.sql->take(*body, t.server.empty() ? t.runtime : t.server, t.schemas, now, got, why);
        for (auto& c : got)
            t.pending.push_back(std::move(c));
        const std::string where = t.runtime + "/" + t.collection;
        t.state = !why.empty() ? "a change of " + where + " not read: " + why
                  : t.sql->in_snapshot() ? "copying " + where : "following " + where;
        t.ask_at_ms = t.sql->more() || t.pending.size() > before + 1 ? now : now + 250;
        return;
    }
    const socketley::json::jvalue* events = socketley::json::member(*body, "events");
    const socketley::json::jvalue* next = socketley::json::member(*body, "next");
    size_t changes = 0;
    if (events && events->k == socketley::json::jvalue::kind::array)
        for (const auto& e : events->items)
        {
            socketley::http::sse::received ev;
            ev.id = std::string(socketley::json::string_of(e, "id"));
            ev.name = std::string(socketley::json::string_of(e, "event"));
            if (const socketley::json::jvalue* d = socketley::json::member(e, "data"))
                socketley::json::write_into(ev.data, *d);
            std::vector<db_change> got;
            t.reader->take(ev, got);
            for (auto& c : got)
            {
                changes += c.synced ? 0 : 1;
                t.pending.push_back(std::move(c));
            }
        }
    t.after = next ? std::string(socketley::json::string_of(*next, "after")) : std::string();
    t.at = next ? static_cast<uint64_t>(socketley::json::int_of(*next, "at")) : 0;
    t.state = t.reader->in_snapshot() ? "copying " + t.runtime + "/" + t.collection : "following " + t.runtime + "/" + t.collection;
    // More to read is asked for at once; a quiet db a quarter of a second later.
    const socketley::json::jvalue* more = next ? socketley::json::member(*next, "more") : nullptr;
    if (changes || !t.after.empty() || (more && more->k == socketley::json::jvalue::kind::boolean && more->b))
        t.ask_at_ms = now;
    else
        t.ask_at_ms = now + 250;
}

void stream_run::cdc_next(const std::string& topic)
{
    auto it = m_cdc.find(topic);
    if (it == m_cdc.end() || it->second.pending.empty())
        return;
    cdc_topic& ct = it->second;
    // The snapshot's end is where the topic stands, though nothing is written for it; a sql page's end the same.
    while (!ct.pending.empty() && ct.pending.front().synced)
    {
        if (ct.sql)
        {
            ct.written = ct.pending.front().seq;
            ct.written_skip = ct.pending.front().skip;
        }
        else
            ct.written = std::max(ct.written, ct.pending.front().seq);
        ct.pending.pop_front();
        ct.dirty = true;
    }
    if (ct.pending.empty())
        return;
    // The changes up to the next marker go in one ask, 500 at most: one ask a change wrote ten a second under load.
    constexpr size_t most = 500;
    std::vector<batch_record> batch;
    size_t n = 0;
    const int64_t now = wall::now_ms();
    for (; n < ct.pending.size() && n < most && !ct.pending[n].synced; ++n)
    {
        const db_change& c = ct.pending[n];
        batch_record r;
        // The db is named by its address in the envelope's source, as Debezium names a server.
        if (c.rendered)
        {
            r.key = c.id;
            r.value = c.doc;
        }
        else
            debezium_record(c, ct.url, ct.server, ct.collection, now, ct.schemas, r.key, r.value);
        r.headers = c.rendered ? std::string() : "socketley-db-seq=" + std::to_string(c.seq) + "\n";
        r.key_null = c.key_null;
        // After a delete's envelope, its tombstone, so a compacted topic lets the key go.
        std::optional<batch_record> tombstone;
        if (c.del)
            tombstone = batch_record{r.key, {}, r.headers, r.key_null, true};
        batch.push_back(std::move(r));
        if (tombstone)
            batch.push_back(std::move(*tombstone));
    }
    ct.inflight = true;
    ask(m_shard, publish_batch_request(topic, batch), [this, alive = m_alive, topic, n](bool ok, std::string_view reply) {
        if (!*alive)
            return;
        auto it2 = m_cdc.find(topic);
        if (it2 == m_cdc.end())
            return;
        cdc_topic& t = it2->second;
        t.inflight = false;
        if (!ok || reply.starts_with("error: "))
            return;
        // Each change whose records were taken, up to the first one refused: that one and the rest are asked again.
        auto taken = [&reply, at = size_t{0}]() mutable {
            const size_t nl = std::min(reply.find('\n', at), reply.size());
            const bool good = at < reply.size() && !reply.substr(at, nl - at).starts_with("error: ");
            at = nl + 1;
            return good;
        };
        for (size_t i = 0; i < n && !t.pending.empty(); ++i)
        {
            const db_change& c = t.pending.front();
            const bool envelope = taken();
            if (!envelope || (c.del && !taken()))
                break;
            if (!c.snapshot && !t.sql)
                t.written = std::max(t.written, c.seq);
            t.pending.pop_front();
            t.dirty = true;
            ++m_cdc_records;
        }
        if (!t.pending.empty())
            cdc_next(topic);
    });
}

void stream_run::save_cdc(const std::string& topic, cdc_topic& t)
{
    std::string why;
    const std::string at = std::to_string(t.written) + (t.sql ? " " + std::to_string(t.written_skip) : std::string());
    if (socketley::replace_file(m_state_dir + "/meta/cdc-" + topic, at + "\n", socketley::durability::data, &why))
        t.dirty = false;
    share_cursor(topic, "cdc:" + at);
}

void stream_run::share_cursor(const std::string& topic, const std::string& value)
{
    if (!m_clustered || !m_cluster)
        return;
    const std::string key = "cursor." + topic;
    if (const auto it = m_topics.broker().find(key); it != m_topics.broker().end() && it->second == value)
        return;
    const int64_t now = wall::now_ms_coarse();
    int64_t& last = m_cursor_shared_ms[topic];
    if (now - last < 5000)
        return;
    last = now;
    m_topics.set_broker(key, value);
    topics_saved();
}

std::string stream_run::shared_cursor(const std::string& topic) const
{
    const auto it = m_topics.broker().find("cursor." + topic);
    return it == m_topics.broker().end() ? std::string() : it->second;
}

}   // namespace socketley::stream
