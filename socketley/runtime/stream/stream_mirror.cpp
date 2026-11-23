#include "stream_mirror.h"

#include <algorithm>
#include <charconv>

#include <unistd.h>

#include "stream_instance.h"
#include "stream_run.h"
#include "kafka/kafka_errors.h"
#include "kafka/kafka_messages.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/net/endpoint.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;
namespace err = socketley::kafka::err;

namespace
{
constexpr int64_t metadata_every_ms = 30000;
constexpr int64_t groups_every_ms = 60000;

std::string_view trim(std::string_view v)
{
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
        v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r'))
        v.remove_suffix(1);
    return v;
}

bool host_port(std::string_view s, std::string& host, uint16_t& port)
{
    size_t colon = s.rfind(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 == s.size())
        return false;
    std::string_view h = s.substr(0, colon);
    if (h.size() > 2 && h.front() == '[' && h.back() == ']')
        h = h.substr(1, h.size() - 2);
    uint32_t p = 0;
    const auto [ptr, ec] = std::from_chars(s.data() + colon + 1, s.data() + s.size(), p);
    if (ec != std::errc() || ptr != s.data() + s.size() || p == 0 || p > 65535)
        return false;
    host.assign(h);
    port = static_cast<uint16_t>(p);
    return true;
}
}   // namespace

bool parse_mirror_sources(std::string_view list, std::string_view key_file, std::vector<mirror_source>& out,
                          std::string& why)
{
    out.clear();
    while (!list.empty())
    {
        const size_t comma = list.find(',');
        const std::string_view one = trim(list.substr(0, comma));
        list = comma == std::string_view::npos ? std::string_view() : list.substr(comma + 1);
        if (one.empty())
            continue;
        mirror_source s;
        const size_t eq = one.find('=');
        const std::string_view addr = eq == std::string_view::npos ? one : one.substr(eq + 1);
        if (!host_port(addr, s.host, s.port))
        {
            why = "--replicate: '" + std::string(one) + "' is no <name>=<host:port>";
            return false;
        }
        s.name = eq == std::string_view::npos ? std::string(addr) : std::string(one.substr(0, eq));
        if (s.name.empty() || s.name.find_first_of(": \t") != std::string::npos ||
            std::any_of(out.begin(), out.end(), [&](const mirror_source& o) { return o.name == s.name; }))
        {
            why = "--replicate: a source's name is unique and holds no ':' or space: '" + s.name + "'";
            return false;
        }
        out.push_back(std::move(s));
    }
    if (key_file.empty())
        return true;
    std::string text;
    if (!socketley::read_file(std::string(key_file), text))
    {
        why = "--replicate-key " + std::string(key_file) + " cannot be read";
        return false;
    }
    size_t line_no = 0;
    for (size_t at = 0; at < text.size();)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        std::string_view line = text.substr(at, nl - at);
        at = nl + 1;
        ++line_no;
        if (const size_t hash = line.find('#'); hash != std::string_view::npos)
            line = line.substr(0, hash);
        line = trim(line);
        if (line.empty())
            continue;
        const size_t sp = std::min(line.find_first_of(" \t"), line.size());
        const std::string name(line.substr(0, sp));
        auto it = std::find_if(out.begin(), out.end(), [&](const mirror_source& o) { return o.name == name; });
        if (it == out.end())
        {
            why = "--replicate-key line " + std::to_string(line_no) + ": no source named " + name + " in --replicate";
            return false;
        }
        std::string_view rest = trim(line.substr(sp));
        while (!rest.empty())
        {
            const size_t end = std::min(rest.find_first_of(" \t"), rest.size());
            const std::string_view kv = rest.substr(0, end);
            rest = trim(rest.substr(end));
            const size_t e = kv.find('=');
            const std::string_view key = kv.substr(0, e), value = e == std::string_view::npos ? std::string_view() : kv.substr(e + 1);
            if (key == "mechanism" && (value == "PLAIN" || value == "SCRAM-SHA-256" || value == "SCRAM-SHA-512"))
                it->auth.mechanism = std::string(value);
            else if (key == "user")
                it->auth.user = std::string(value);
            else if (key == "password")
                it->auth.password = std::string(value);
            else if (key == "tls" && (value == "true" || value == "false"))
                it->tls = value == "true";
            else if (key == "ca")
                it->ca = std::string(value);
            else
            {
                why = "--replicate-key line " + std::to_string(line_no) + ": '" + std::string(kv) +
                      "' is none of mechanism=PLAIN|SCRAM-SHA-256|SCRAM-SHA-512, user=, password=, tls=true, ca=";
                return false;
            }
        }
        if (!it->auth.user.empty() && it->auth.mechanism.empty())
            it->auth.mechanism = "PLAIN";
    }
    return true;
}

mirror::mirror(stream_run& run, event_loop& loop, std::vector<mirror_source> sources) : m_run(run), m_loop(loop)
{
    for (auto& s : sources)
    {
        auto st = std::make_unique<source_state>();
        st->cfg = std::move(s);
        m_sources.emplace(st->cfg.name, std::move(st));
    }
}

mirror::~mirror()
{
    *m_alive = false;
}

void mirror::stop()
{
    *m_alive = false;
    for (auto& [n, s] : m_sources)
    {
        if (s->boot)
            s->boot->stop();
        for (auto& [b, l] : s->links)
            if (l.conn)
                l.conn->stop();
    }
}

bool mirror::drained() const
{
    for (const auto& [n, s] : m_sources)
    {
        if (s->boot && !s->boot->idle_for_ring())
            return false;
        for (const auto& [b, l] : s->links)
            if (l.conn && !l.conn->idle_for_ring())
                return false;
    }
    return std::all_of(m_dead.begin(), m_dead.end(), [](const auto& c) { return c->idle_for_ring(); });
}

bool mirror::has_source(std::string_view name) const
{
    return m_sources.contains(std::string(name));
}

std::map<std::string, std::string> mirror::topics_of(const std::string& source) const
{
    std::map<std::string, std::string> out;
    for (const auto& [name, t] : m_run.m_topics.all())
        if (auto it = t.configs.find("mirror"); it != t.configs.end())
        {
            const size_t colon = it->second.find(':');
            if (colon != std::string::npos && it->second.substr(0, colon) == source)
                out[it->second.substr(colon + 1)] = name;
        }
    return out;
}

std::unique_ptr<kafka_client> mirror::dial(source_state& s, const std::string& host, uint16_t port)
{
    auto eps = resolve_all(host, std::to_string(port).c_str(), AF_UNSPEC);
    if (eps.empty())
        return nullptr;
    // Over the Internet only with TLS, as a node link: the records and the credentials would go in the clear.
    if (!s.cfg.tls && socketley::is_public_address(reinterpret_cast<const sockaddr*>(&eps.front().addr)))
    {
        LOG_WARN(("stream " + std::string(m_run.m_owner.get_name()) + ": the mirror source " + s.cfg.name + " (" + host +
                  ") is at a public address; its --replicate-key line needs tls=true")
                     .c_str());
        return nullptr;
    }
    if (s.cfg.tls && !s.tls_ready)
    {
        if (!s.tls.init_client(s.cfg.ca))
            return nullptr;
        s.tls_ready = true;
    }
    auto c = std::make_unique<kafka_client>(m_loop, eps.front().addr, eps.front().len, s.cfg.tls ? &s.tls : nullptr, host,
                                            s.cfg.auth, "socketley-mirror");
    c->start();
    return c;
}

void mirror::ask_metadata(source_state& s, int64_t now_ms)
{
    if (s.meta_asked || !s.boot || s.boot->dead())
        return;
    const auto topics = topics_of(s.cfg.name);
    if (topics.empty())
        return;
    s.meta_asked = true;
    s.meta_ms = now_ms;
    k::MetadataRequest q;
    q.allow_auto_topic_creation = false;
    std::vector<std::string> names;
    for (const auto& [src, local] : topics)
        names.push_back(src);
    for (const auto& n : names)
        q.topics.push_back({k::uuid{}, n, false});
    k::writer w;
    q.encode(w, 12);
    const std::string name = s.cfg.name;
    s.boot->request(3, 12, w.out(), [this, alive = m_alive, name, names](bool ok, std::string_view body) {
        if (!*alive)
            return;
        auto it = m_sources.find(name);
        if (it == m_sources.end())
            return;
        source_state& st = *it->second;
        st.meta_asked = false;
        k::MetadataResponse resp;
        k::reader r(body);
        if (!ok || !resp.decode(r, 12))
            return;
        st.backoff.reset();
        st.brokers.clear();
        for (const auto& b : resp.brokers)
            st.brokers[b.node_id] = {std::string(b.host), static_cast<uint16_t>(b.port)};
        for (const auto& t : resp.topics)
        {
            if (t.error_code)
                continue;
            const std::string topic(t.name);
            st.counts[topic] = static_cast<int32_t>(t.partitions.size());
            for (const auto& p : t.partitions)
                st.leaders[{topic, p.partition_index}] = p.leader_id;
        }
        if (m_run.m_shard == 0)
            grow(st);
    });
}

void mirror::grow(source_state& s)
{
    bool changed = false;
    for (const auto& [src, local] : topics_of(s.cfg.name))
    {
        const auto c = s.counts.find(src);
        topic_meta* tm = m_run.m_topics.find_mut(local);
        if (c == s.counts.end() || !tm || c->second <= static_cast<int32_t>(tm->owners.size()) || c->second > 10000)
            continue;
        m_run.grow_topic(*tm, c->second);
        changed = true;
    }
    if (!changed)
        return;
    std::string why;
    if (!m_run.save_topics(why))
        LOG_ERROR(("stream " + std::string(m_run.m_owner.get_name()) + ": " + why).c_str());
    if (!m_run.open_partitions(why))
        LOG_ERROR(("stream " + std::string(m_run.m_owner.get_name()) + ": " + why).c_str());
    m_run.tell_siblings();
}

void mirror::fetch_from(source_state& s, int32_t broker_id)
{
    auto lit = s.links.find(broker_id);
    if (lit == s.links.end() || !lit->second.conn || lit->second.conn->dead() || lit->second.fetching)
        return;
    k::FetchRequest q;
    q.replica_id = -1;
    q.max_wait_ms = 500;
    q.min_bytes = 1;
    q.max_bytes = 16 << 20;
    q.isolation_level = 0;
    q.session_id = 0;
    q.session_epoch = -1;
    // Kept until the request is encoded: its topic names are views into it.
    const auto topics = topics_of(s.cfg.name);
    for (const auto& [src, local] : topics)
    {
        k::FetchRequest::FetchTopic* ft = nullptr;
        const topic_meta* tm = m_run.m_topics.find(local);
        if (!tm)
            continue;
        for (int32_t i = 0; i < static_cast<int32_t>(tm->owners.size()); ++i)
        {
            partition* p = m_run.local(local, i);
            const auto leader = s.leaders.find({src, i});
            if (!p || !p->log || !p->leader || leader == s.leaders.end() || leader->second != broker_id)
                continue;
            if (!ft)
            {
                ft = &q.topics.emplace_back();
                ft->topic = src;
            }
            auto& fp = ft->partitions.emplace_back();
            fp.partition = i;
            fp.fetch_offset = p->log->end();
            fp.current_leader_epoch = -1;
            fp.last_fetched_epoch = -1;
            fp.log_start_offset = -1;
            fp.partition_max_bytes = 1 << 20;
        }
    }
    if (q.topics.empty())
        return;
    k::writer w;
    q.encode(w, 12);
    lit->second.fetching = true;
    const std::string name = s.cfg.name;
    lit->second.conn->request(1, 12, w.out(), [this, alive = m_alive, name, broker_id](bool ok, std::string_view body) {
        if (!*alive)
            return;
        auto it = m_sources.find(name);
        if (it == m_sources.end())
            return;
        source_state& st = *it->second;
        auto lt = st.links.find(broker_id);
        if (lt != st.links.end())
            lt->second.fetching = false;
        if (!ok)
        {
            ++failures;
            st.meta_ms = 0;
            return;
        }
        if (lt != st.links.end())
            lt->second.backoff.reset();
        apply(st, broker_id, body);
        fetch_from(st, broker_id);
    });
}

void mirror::apply(source_state& s, int32_t broker_id, std::string_view body)
{
    (void)broker_id;
    k::FetchResponse resp;
    k::reader r(body);
    if (!resp.decode(r, 12))
    {
        ++failures;
        return;
    }
    const auto topics = topics_of(s.cfg.name);
    const int64_t now = socketley::wall::now_ms_coarse();
    for (const auto& tr : resp.responses)
    {
        const auto lt = topics.find(std::string(tr.topic));
        if (lt == topics.end())
            continue;
        for (const auto& pd : tr.partitions)
        {
            partition* p = m_run.local(lt->second, pd.partition_index);
            if (!p || !p->log || !p->leader)
                continue;
            if (pd.error_code == err::offset_out_of_range && pd.log_start_offset > p->log->end())
            {
                // The source's log starts past this copy's end: the copy begins there.
                p->log->start_at(pd.log_start_offset);
                continue;
            }
            if (pd.error_code)
            {
                if (pd.error_code == err::not_leader_or_follower || pd.error_code == err::unknown_topic_or_partition ||
                    pd.error_code == err::fenced_leader_epoch)
                    s.meta_ms = 0;
                continue;
            }
            s.source_end[{std::string(tr.topic), pd.partition_index}] = pd.high_watermark;
            const std::string_view recs = pd.records.mem;
            bool any = false;
            for (size_t at = 0; at + seglog::batch_prefix <= recs.size();)
            {
                seglog::batch_view b;
                const char* why = nullptr;
                if (!seglog::batch_view::parse(recs.data() + at, recs.size() - at, b, why))
                    break;
                if (b.last_offset() >= p->log->end())
                {
                    seglog::log::appended ap;
                    if (!p->log->append_as_is(std::string(recs.substr(at, b.size())), now, ap))
                        break;
                    m_run.track_replicated(*p, recs.data() + at, b);
                    bytes += b.size();
                    ++batches;
                    any = true;
                }
                at += b.size();
            }
            if (any)
                m_run.wake_fetches(*p);
        }
    }
}

void mirror::carry_groups(source_state& s)
{
    if (s.groups_busy || !s.boot || !s.boot->ready())
        return;
    const auto topics = topics_of(s.cfg.name);
    if (topics.empty())
        return;
    s.groups_busy = true;
    const std::string name = s.cfg.name;
    k::ListGroupsRequest lq;
    k::writer lw;
    lq.encode(lw, 4);
    // Every group of the source, its coordinators found, their offsets of the mirrored topics asked, and each one
    // committed here where the local group has no members (the commit verb takes only such a group).
    s.boot->request(16, 4, lw.out(), [this, alive = m_alive, name](bool ok, std::string_view body) {
        if (!*alive)
            return;
        auto it = m_sources.find(name);
        if (it == m_sources.end())
            return;
        source_state& st = *it->second;
        k::ListGroupsResponse lr;
        k::reader r(body);
        if (!ok || !lr.decode(r, 4) || lr.groups.empty())
        {
            st.groups_busy = false;
            return;
        }
        auto groups = std::make_shared<std::vector<std::string>>();
        for (const auto& g : lr.groups)
            if (groups->size() < 1000)
                groups->emplace_back(g.group_id);
        k::FindCoordinatorRequest fq;
        fq.key_type = 0;
        for (const auto& g : *groups)
            fq.coordinator_keys.push_back(g);
        k::writer fw;
        fq.encode(fw, 4);
        st.boot->request(10, 4, fw.out(), [this, alive, name, groups](bool ok2, std::string_view fbody) {
            if (!*alive)
                return;
            auto jt = m_sources.find(name);
            if (jt == m_sources.end())
                return;
            source_state& s2 = *jt->second;
            k::FindCoordinatorResponse fr;
            k::reader rr(fbody);
            if (!ok2 || !fr.decode(rr, 4))
            {
                s2.groups_busy = false;
                return;
            }
            std::map<int32_t, std::vector<std::string>> by_coordinator;
            for (const auto& c : fr.coordinators)
                if (!c.error_code)
                {
                    by_coordinator[c.node_id].emplace_back(c.key);
                    if (!s2.brokers.contains(c.node_id))
                        s2.brokers[c.node_id] = {std::string(c.host), static_cast<uint16_t>(c.port)};
                }
            auto left = std::make_shared<size_t>(by_coordinator.size());
            if (*left == 0)
            {
                s2.groups_busy = false;
                return;
            }
            for (auto& [node, gs] : by_coordinator)
            {
                auto& link = s2.links[node];
                if (!link.conn || link.conn->dead())
                {
                    const auto b = s2.brokers.find(node);
                    if (b != s2.brokers.end())
                        link.conn = dial(s2, b->second.host, b->second.port);
                }
                if (!link.conn)
                {
                    if (--*left == 0)
                        s2.groups_busy = false;
                    continue;
                }
                k::OffsetFetchRequest oq;
                for (const auto& g : gs)
                {
                    auto& og = oq.groups.emplace_back();
                    og.group_id = g;
                    og.topics_null = true;
                }
                k::writer ow;
                oq.encode(ow, 8);
                link.conn->request(9, 8, ow.out(), [this, alive, name, left](bool ok3, std::string_view obody) {
                    if (!*alive)
                        return;
                    auto kt = m_sources.find(name);
                    if (kt == m_sources.end())
                        return;
                    source_state& s3 = *kt->second;
                    if (--*left == 0)
                        s3.groups_busy = false;
                    k::OffsetFetchResponse orsp;
                    k::reader r3(obody);
                    if (!ok3 || !orsp.decode(r3, 8))
                        return;
                    const auto topics2 = topics_of(name);
                    for (const auto& g : orsp.groups)
                    {
                        if (g.error_code)
                            continue;
                        for (const auto& t : g.topics)
                        {
                            const auto lt = topics2.find(std::string(t.name));
                            if (lt == topics2.end())
                                continue;
                            for (const auto& p : t.partitions)
                            {
                                if (p.error_code || p.committed_offset < 0)
                                    continue;
                                const std::string group(g.group_id);
                                const topic_meta* tm = m_run.m_topics.find(lt->second);
                                if (!tm || static_cast<size_t>(p.partition_index) >= tm->owners.size())
                                    continue;
                                // The same offset: the copy keeps the source's.
                                const auto have = m_run.m_groups.find(group);
                                if (have)
                                    if (auto ot = have->offsets.find(lt->second); ot != have->offsets.end())
                                        if (auto op = ot->second.find(p.partition_index);
                                            op != ot->second.end() && op->second.offset == p.committed_offset)
                                            continue;
                                socketley::bytes::writer w(command_prefix);
                                w.u8(static_cast<uint8_t>(verb::commit));
                                w.bytes(group);
                                w.bytes(lt->second);
                                w.u32(static_cast<uint32_t>(p.partition_index));
                                w.u64(static_cast<uint64_t>(p.committed_offset));
                                w.bytes("");
                                const int32_t broker =
                                    m_run.m_clustered ? m_run.coordinator_broker("__consumer_offsets", group)
                                                      : m_run.broker_id(m_run.coordinator_shard(group));
                                if (broker < 0)
                                    continue;
                                m_run.ask_broker(broker, w.take(), [this, alive](bool ok4, std::string_view a) {
                                    if (*alive && ok4 && a == "ok")
                                        ++offsets_carried;
                                });
                            }
                        }
                    }
                });
            }
        });
    });
}

void mirror::tick(int64_t now_ms)
{
    std::erase_if(m_dead, [&](const std::unique_ptr<kafka_client>& c) {
        if (!c->idle_for_ring())
            return false;
        m_loop.deregister_owner(c.get());
        return true;
    });
    for (auto& [name, sp] : m_sources)
    {
        source_state& s = *sp;
        const auto topics = topics_of(name);
        if (topics.empty())
            continue;
        if (!s.boot || s.boot->dead())
        {
            if (s.boot)
                m_dead.push_back(std::move(s.boot));
            if (now_ms >= s.boot_after_ms)
            {
                s.boot = dial(s, s.cfg.host, s.cfg.port);
                s.boot_after_ms = now_ms + s.backoff.next();
                s.meta_asked = false;
                s.meta_ms = 0;
            }
            if (!s.boot)
                continue;
        }
        s.boot->tick(now_ms);
        if (now_ms - s.meta_ms >= metadata_every_ms)
            ask_metadata(s, now_ms);
        // The leaders of the partitions this shard leads here, each fetched from.
        std::set<int32_t> wanted;
        for (const auto& [src, local] : topics)
        {
            const topic_meta* tm = m_run.m_topics.find(local);
            if (!tm)
                continue;
            for (int32_t i = 0; i < static_cast<int32_t>(tm->owners.size()); ++i)
                if (partition* p = m_run.local(local, i); p && p->leader)
                    if (auto l = s.leaders.find({src, i}); l != s.leaders.end() && l->second >= 0)
                        wanted.insert(l->second);
        }
        for (const int32_t b : wanted)
        {
            auto& link = s.links[b];
            if (link.conn && link.conn->dead())
            {
                m_dead.push_back(std::move(link.conn));
                link.fetching = false;
                link.dial_after_ms = now_ms + link.backoff.next();
                s.meta_ms = 0;
            }
            if (!link.conn && now_ms >= link.dial_after_ms)
                if (auto br = s.brokers.find(b); br != s.brokers.end())
                {
                    link.conn = dial(s, br->second.host, br->second.port);
                    link.dial_after_ms = now_ms + link.backoff.next();
                }
            if (link.conn)
            {
                link.conn->tick(now_ms);
                fetch_from(s, b);
            }
        }
        if (now_ms - s.groups_ms >= groups_every_ms)
        {
            s.groups_ms = now_ms;
            if (m_run.m_shard == 0)
                carry_groups(s);
            import_checkpoints(s);
        }
    }
}

void mirror::import_checkpoints(source_state& s)
{
    const std::string name = s.cfg.name + ".checkpoints.internal";
    const topic_meta* cp = m_run.m_topics.find(name);
    if (!cp)
        return;
    const auto topics = topics_of(s.cfg.name);
    // The newest checkpoint of each group and partition, of the partitions of the checkpoints topic led here.
    std::map<std::tuple<std::string, std::string, int32_t>, int64_t> latest;
    for (int32_t i = 0; i < static_cast<int32_t>(cp->owners.size()); ++i)
    {
        partition* p = m_run.local(name, i);
        if (!p || !p->log || !p->leader)
            continue;
        int64_t& from = m_checkpoints_read[{name, i}];
        from = std::max(from, p->log->start());
        const int64_t end = stream_run::readable_end(*p);
        std::string opened;
        while (from < end)
        {
            seglog::span sp;
            if (p->log->read(from, 1u << 20, sp) != seglog::read_status::ok || sp.len == 0)
                break;
            std::string buf(sp.len, '\0');
            if (::pread(sp.fd, buf.data(), sp.len, static_cast<off_t>(sp.pos)) != static_cast<ssize_t>(sp.len))
                break;
            bool progressed = false;
            for (size_t at = 0; at + seglog::batch_prefix <= buf.size();)
            {
                seglog::batch_view b;
                const char* bad = nullptr;
                if (!seglog::batch_view::parse(buf.data() + at, buf.size() - at, b, bad) || b.base_offset >= end)
                    break;
                if (!b.control())
                    seglog::for_each_record_opened(buf.data() + at, b, opened, [&](const seglog::record_view& r) {
                        if (r.offset < from || r.value_null)
                            return;
                        // Checkpoint's key: group, topic (int16 length each), partition int32; its value: version
                        // int16, upstream offset int64, downstream offset int64, metadata.
                        size_t k = 0;
                        const auto str = [&](std::string_view in, std::string& out) {
                            if (k + 2 > in.size())
                                return false;
                            const size_t n = static_cast<uint8_t>(in[k]) << 8 | static_cast<uint8_t>(in[k + 1]);
                            if (k + 2 + n > in.size())
                                return false;
                            out.assign(in.substr(k + 2, n));
                            k += 2 + n;
                            return true;
                        };
                        std::string group, topic;
                        if (!str(r.key, group) || !str(r.key, topic) || k + 4 > r.key.size() || r.value.size() < 18)
                            return;
                        const int32_t part = static_cast<int32_t>(seglog::load_be32(r.key.data() + k));
                        int64_t upstream = 0;
                        for (int b8 = 0; b8 < 8; ++b8)
                            upstream = upstream << 8 | static_cast<uint8_t>(r.value[2 + b8]);
                        if (upstream >= 0 && part >= 0)
                            latest[{group, topic, part}] = upstream;
                    }, bad);
                from = std::max(from, b.last_offset() + 1);
                at += b.size();
                progressed = true;
            }
            if (!progressed)
                break;
        }
    }
    const auto alive = m_alive;
    for (const auto& [key, upstream] : latest)
    {
        const auto& [group, topic, part] = key;
        // MM2 names a checkpoint's partition as it is called on the target: "<source>.<topic>" under its default
        // replication policy, the bare topic under IdentityReplicationPolicy. Its upstream offset is the source
        // topic's, which is this mirror's own.
        auto lt = topics.find(topic);
        if (lt == topics.end() && topic.size() > s.cfg.name.size() + 1 && topic.starts_with(s.cfg.name) &&
            topic[s.cfg.name.size()] == '.')
            lt = topics.find(topic.substr(s.cfg.name.size() + 1));
        if (lt == topics.end())
            continue;
        const topic_meta* tm = m_run.m_topics.find(lt->second);
        if (!tm || static_cast<size_t>(part) >= tm->owners.size())
            continue;
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::commit));
        w.bytes(group);
        w.bytes(lt->second);
        w.u32(static_cast<uint32_t>(part));
        w.u64(static_cast<uint64_t>(upstream));
        w.bytes("");
        w.flag(true);   // only where the group has no offset there yet
        const int32_t broker = m_run.m_clustered ? m_run.coordinator_broker("__consumer_offsets", group)
                                                 : m_run.broker_id(m_run.coordinator_shard(group));
        if (broker < 0)
            continue;
        m_run.ask_broker(broker, w.take(), [this, alive](bool ok, std::string_view a) {
            if (*alive && ok && a == "ok")
                ++checkpoints_carried;
        });
    }
}

void mirror::partitions_of(const std::string& source, const std::string& topic,
                           std::function<void(int32_t, std::string, std::string)> done)
{
    auto it = m_sources.find(source);
    if (it == m_sources.end())
        return done(-1, "no source named " + source + " in --replicate", {});
    source_state& s = *it->second;
    if (!s.boot || s.boot->dead())
        s.boot = dial(s, s.cfg.host, s.cfg.port);
    if (!s.boot)
        return done(-1, "the source " + source + " cannot be reached", {});
    k::MetadataRequest q;
    q.allow_auto_topic_creation = false;
    q.topics.push_back({k::uuid{}, topic, false});
    k::writer w;
    q.encode(w, 12);
    kafka_client* boot = s.boot.get();
    s.boot->request(3, 12, w.out(), [alive = m_alive, boot, &s, topic, done](bool ok, std::string_view body) {
        if (!*alive)
            return;
        k::MetadataResponse resp;
        k::reader r(body);
        if (!ok || !resp.decode(r, 12))
            return done(-1, "the source did not answer its metadata", {});
        int32_t n = -1;
        for (const auto& t : resp.topics)
            if (t.name == topic)
            {
                if (t.error_code)
                    return done(-1, "the source has no topic " + topic + " (error " + std::to_string(t.error_code) + ")", {});
                n = static_cast<int32_t>(t.partitions.size());
            }
        if (n < 0)
            return done(-1, "the source has no topic " + topic, {});
        const std::string cluster =
            resp.cluster_id_null || resp.cluster_id.size() > 64 ? std::string() : std::string(resp.cluster_id);
        // The topic's mirror.origin, which only a socketley stream has; any other source is the origin itself.
        if (s.boot.get() != boot || boot->dead())
            return done(n, {}, cluster);
        k::DescribeConfigsRequest dq;
        dq.resources.push_back({2, topic, {"mirror.origin"}, false});
        k::writer dw;
        dq.encode(dw, 4);
        boot->request(32, 4, dw.out(), [alive, n, cluster, done](bool ok2, std::string_view body2) {
            if (!*alive)
                return;
            std::string origin = cluster;
            k::DescribeConfigsResponse dr;
            k::reader r2(body2);
            if (ok2 && dr.decode(r2, 4))
                for (const auto& res : dr.results)
                    if (!res.error_code)
                        for (const auto& c : res.configs)
                            // A cluster id is 22 characters; anything longer is no origin of ours.
                            if (c.name == "mirror.origin" && !c.value_null && !c.value.empty() && c.value.size() <= 64)
                                origin = std::string(c.value);
            done(n, {}, origin);
        });
    });
}

std::string mirror::list() const
{
    std::string out;
    for (const auto& [name, sp] : m_sources)
        for (const auto& [src, local] : topics_of(name))
        {
            const topic_meta* tm = m_run.m_topics.find(local);
            if (!tm)
                continue;
            for (int32_t i = 0; i < static_cast<int32_t>(tm->owners.size()); ++i)
            {
                partition* p = const_cast<stream_run&>(m_run).local(local, i);
                if (!p || !p->log || !p->leader)
                    continue;
                const auto e = sp->source_end.find({src, i});
                const int64_t source_end = e == sp->source_end.end() ? -1 : e->second;
                out += local + "\t" + std::to_string(i) + "\t" + name + ":" + src + "\t" + std::to_string(p->log->end()) +
                       "\t" + std::to_string(source_end) + "\t" +
                       (source_end < 0 ? std::string("-") : std::to_string(std::max<int64_t>(0, source_end - p->log->end()))) +
                       "\t" + (sp->boot && sp->boot->ready() ? "linked" : "unlinked") + "\n";
            }
        }
    return out;
}

uint64_t mirror::lag() const
{
    uint64_t n = 0;
    for (const auto& [name, sp] : m_sources)
        for (const auto& [src, local] : topics_of(name))
            for (const auto& [key, end] : sp->source_end)
                if (key.first == src)
                    if (partition* p = const_cast<stream_run&>(m_run).local(local, key.second); p && p->log && p->leader)
                        n += static_cast<uint64_t>(std::max<int64_t>(0, end - p->log->end()));
    return n;
}

// ─── the run's side ─────────────────────────────────────────────────────────

void stream_run::mirror_verb(uint64_t ticket, std::string_view payload)
{
    socketley::bytes::reader r(payload);
    uint8_t vb = 0;
    if (!r.marker(command_prefix) || !r.u8(vb))
        return complete(ticket, "error: no stream command");
    if (static_cast<verb>(vb) == verb::mirror_list)
        return complete(ticket, m_mirror ? m_mirror->list() : std::string());
    std::string topic;
    if (!r.bytes(topic, 255))
        return complete(ticket, "error: the command is cut off");
    if (std::string why; !runtime_admin_may(acl_op::alter, acl_resource::topic, topic, why))
        return complete(ticket, why);
    if (m_shard != 0)
        return complete(ticket, "error: a mirror is shard 0's to change");
    if (static_cast<verb>(vb) == verb::mirror_promote)
    {
        topic_meta* t = m_topics.find_mut(topic);
        if (!t || !t->configs.erase("mirror"))
            return complete(ticket, "error: " + topic + " is no mirror");
        // Its records from here on are written here.
        t->configs.erase("mirror.origin");
        audit("mirror.promote", "topic:" + topic, true);
        topics_saved();
        return when_meta_done([this, alive = m_alive, ticket](bool ok) {
            if (*alive)
                complete(ticket, ok ? "ok" : "error: the topics could not be saved");
        });
    }
    std::string source, from;
    if (!r.bytes(source, 255) || !r.bytes(from, 255))
        return complete(ticket, "error: the command is cut off");
    if (!m_mirror || !m_mirror->has_source(source))
        return complete(ticket, "error: no source named " + source + " in --replicate");
    if (from.empty())
        from = topic;
    if (m_topics.find(topic))
        return complete(ticket, "error: topic " + topic + " exists; a mirror is made new");
    // The source's partitions, then the topic made with as many, mirroring it.
    m_mirror->partitions_of(source, from, [this, alive = m_alive, ticket, topic, source, from](int32_t n, std::string why,
                                                                                           std::string origin) {
        if (!*alive)
            return;
        if (n < 1)
            return complete(ticket, "error: " + why);
        // Active-active's loop: the source's topic holds this site's own records (it mirrors one of ours).
        if (!origin.empty() && origin == m_cluster_id)
            return complete(ticket, "error: " + source + ":" + from + " is a mirror of this site's own records; "
                                    "mirroring it back would copy them in a loop");
        std::string err_why;
        const int16_t e = create_topic(topic, n, {}, false, err_why, -1);
        if (e)
            return complete(ticket, "error: " + err_why);
        if (topic_meta* t = m_topics.find_mut(topic))
        {
            t->configs["mirror"] = source + ":" + from;
            if (!origin.empty())
                t->configs["mirror.origin"] = origin;
        }
        topics_saved();
        when_meta_done([this, alive, ticket](bool ok) {
            if (*alive)
                complete(ticket, ok ? "ok" : "error: the topics could not be saved");
        });
    });
}

}   // namespace socketley::stream
