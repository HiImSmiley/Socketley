#include "stream_groups.h"

#include <algorithm>

#include "kafka/kafka_errors.h"
#include "../../shared/util/random_id.h"

namespace socketley::stream
{

namespace err = socketley::kafka::err;

namespace
{

bool names(const member_info& m, std::string_view name)
{
    return std::any_of(m.protocols.begin(), m.protocols.end(), [&](const protocol_md& q) { return q.name == name; });
}

// A member's protocols added to or taken from the group's counts, each name once however often it is listed.
void count_protocols(group& g, const member_info& m, int by)
{
    for (size_t i = 0; i < m.protocols.size(); ++i)
    {
        const std::string& name = m.protocols[i].name;
        if (std::any_of(m.protocols.begin(), m.protocols.begin() + i, [&](const protocol_md& q) { return q.name == name; }))
            continue;
        if (by > 0)
            ++g.speakers[name];
        else if (auto n = g.speakers.find(name); n != g.speakers.end() && --n->second == 0)
            g.speakers.erase(n);
    }
}

void drop_member(group& g, const std::string& id)
{
    if (auto it = g.members.find(id); it != g.members.end())
    {
        count_protocols(g, it->second, -1);
        g.members.erase(it);
    }
}

}  // namespace

const char* group_state_name(group_state s)
{
    switch (s)
    {
        case group_state::empty: return "Empty";
        case group_state::preparing: return "PreparingRebalance";
        case group_state::completing: return "CompletingRebalance";
        case group_state::stable: return "Stable";
        case group_state::dead: return "Dead";
    }
    return "Dead";
}

group& group_coordinator::get_or_make(std::string_view id)
{
    auto it = m_groups.find(std::string(id));
    if (it != m_groups.end())
        return *it->second;
    auto g = std::make_unique<group>();
    g->id = std::string(id);
    group& ref = *g;
    m_groups.emplace(ref.id, std::move(g));
    return ref;
}

const group* group_coordinator::find(std::string_view id) const
{
    auto it = m_groups.find(std::string(id));
    return it == m_groups.end() ? nullptr : it->second.get();
}

group* group_coordinator::find(std::string_view id)
{
    auto it = m_groups.find(std::string(id));
    return it == m_groups.end() ? nullptr : it->second.get();
}

std::string group_coordinator::new_member_id(std::string_view client_id)
{
    std::string id(client_id.empty() ? std::string_view("member") : client_id.substr(0, 128));
    id += '-';
    std::string r = socketley::random_hex(16);
    if (r.empty())
        r = std::to_string(++m_seq);
    return id + r;
}

void group_coordinator::join(int64_t now_ms, const join_request& r, join_cb cb)
{
    join_reply out;
    out.member_id = r.member_id;
    if (r.group.empty())
    {
        out.error = err::invalid_group_id;
        return cb(out);
    }
    if (r.session_timeout_ms < min_session_ms || r.session_timeout_ms > max_session_ms)
    {
        out.error = err::invalid_session_timeout;
        return cb(out);
    }
    if (r.protocol_type.empty() || r.protocols.empty())
    {
        out.error = err::inconsistent_group_protocol;
        return cb(out);
    }
    group& g = get_or_make(r.group);
    if (g.kind == group_kind::consumer)
    {
        // A KIP-848 group with members takes a classic member that speaks the consumer protocol (online
        // migration); one without members becomes classic again.
        if (!memberless(g))
        {
            if (r.protocol_type == "consumer" && topics_now && topics_now())
                return classic_join(g, now_ms, r, std::move(cb));
            out.error = err::inconsistent_group_protocol;
            return cb(out);
        }
        g.kind = group_kind::classic;
        g.cg.reset();
        g.protocol_type.clear();
    }
    if (!g.members.empty())
    {
        if (g.protocol_type != r.protocol_type)
        {
            out.error = err::inconsistent_group_protocol;
            return cb(out);
        }
        // Some protocol every member, this one included, can speak: counted as members came, not visited now.
        const auto old = g.members.find(r.member_id);
        const size_t others = g.members.size() - (old != g.members.end());
        bool shared = false;
        for (const auto& p : r.protocols)
        {
            const auto n = g.speakers.find(p.name);
            const size_t speak = (n == g.speakers.end() ? 0 : n->second) - (old != g.members.end() && names(old->second, p.name));
            if (speak == others)
            {
                shared = true;
                break;
            }
        }
        if (!shared)
        {
            out.error = err::inconsistent_group_protocol;
            return cb(out);
        }
    }

    std::string id = r.member_id;
    if (id.empty())
    {
        // A static member coming back takes its place, and the instance it replaces is fenced.
        if (!r.instance_id.empty())
            for (auto it = g.members.begin(); it != g.members.end(); ++it)
                if (it->second.instance_id == r.instance_id)
                {
                    const std::string old = it->first;
                    if (auto w = g.waiting_join.find(old); w != g.waiting_join.end())
                    {
                        join_reply fenced;
                        fenced.error = err::fenced_instance_id;
                        fenced.member_id = old;
                        auto fn = std::move(w->second);
                        g.waiting_join.erase(w);
                        fn(fenced);
                    }
                    drop_member(g, old);
                    break;
                }
        id = new_member_id(r.client_id);
        if (r.require_known_member && r.instance_id.empty())
        {
            g.pending_ids[id] = now_ms;
            out.error = err::member_id_required;
            out.member_id = id;
            return cb(out);
        }
    }
    else if (!g.members.contains(id))
    {
        if (!g.pending_ids.contains(id))
        {
            out.error = err::unknown_member_id;
            return cb(out);
        }
        g.pending_ids.erase(id);
    }
    const bool fresh = !g.members.contains(id);
    if (fresh && max_size && g.members.size() >= max_size)
    {
        out.error = err::group_max_size_reached;
        out.member_id = id;
        return cb(out);
    }
    member_info& m = g.members[id];
    m.id = id;
    m.instance_id = r.instance_id;
    m.client_id = r.client_id;
    m.client_host = r.client_host;
    m.session_timeout_ms = r.session_timeout_ms;
    m.rebalance_timeout_ms = r.rebalance_timeout_ms;
    count_protocols(g, m, -1);
    m.protocols = r.protocols;
    count_protocols(g, m, 1);
    m.last_heard_ms = now_ms;
    if (g.members.size() == 1)
        g.protocol_type = r.protocol_type;
    if (auto w = g.waiting_join.find(id); w != g.waiting_join.end())
    {
        // The same member asked again before its first join was answered; the first one is told it is superseded.
        join_reply again;
        again.error = err::rebalance_in_progress;
        again.member_id = id;
        auto fn = std::move(w->second);
        g.waiting_join.erase(w);
        fn(again);
    }
    g.waiting_join[id] = std::move(cb);
    if (g.state == group_state::preparing)
    {
        if (fresh && g.initial_delay_until_ms > now_ms)
            g.initial_delay_until_ms = std::min(now_ms + initial_delay_ms, g.rebalance_deadline_ms);
        maybe_complete_join(g, now_ms, false);
    }
    else
        prepare_rebalance(g, now_ms);
}

void group_coordinator::prepare_rebalance(group& g, int64_t now_ms, int32_t)
{
    if (on_event)
        on_event("rebalance", g.id);
    // Syncs waiting on the generation now ended are told to join again.
    auto syncs = std::move(g.waiting_sync);
    g.waiting_sync.clear();
    for (auto& [id, fn] : syncs)
    {
        sync_reply r;
        r.error = err::rebalance_in_progress;
        fn(r);
    }
    for (auto& [id, m] : g.members)
        m.assignment.clear();
    const bool was_empty = g.state == group_state::empty;
    g.state = group_state::preparing;
    int32_t timeout = 0;
    for (const auto& [id, m] : g.members)
        timeout = std::max(timeout, m.rebalance_timeout_ms);
    g.rebalance_deadline_ms = now_ms + timeout;
    g.initial_delay_until_ms = was_empty && initial_delay_ms > 0 ? std::min(now_ms + initial_delay_ms, g.rebalance_deadline_ms) : 0;
    ++rebalances;
    maybe_complete_join(g, now_ms, false);
}

void group_coordinator::maybe_complete_join(group& g, int64_t now_ms, bool deadline)
{
    if (g.state != group_state::preparing)
        return;
    if (!deadline && g.initial_delay_until_ms > now_ms)
        return;
    // Fewer joins waiting than members is the common answer, and needs no visit.
    bool all = g.waiting_join.size() >= g.members.size();
    if (all)
        for (const auto& [id, m] : g.members)
            if (!g.waiting_join.contains(id))
            {
                all = false;
                break;
            }
    if (!all && !deadline)
        return;
    if (!all)
    {
        // Members that did not come back within the rebalance timeout are out of the group.
        std::vector<std::string> gone;
        for (const auto& [id, m] : g.members)
            if (!g.waiting_join.contains(id))
                gone.push_back(id);
        for (const auto& id : gone)
            drop_member(g, id);
    }
    complete_join(g);
}

void group_coordinator::complete_join(group& g)
{
    ++g.generation;
    g.waiting_sync.clear();
    if (g.members.empty())
    {
        g.state = group_state::empty;
        g.protocol_name.clear();
        g.leader.clear();
        g.waiting_join.clear();
        if (on_event)
            on_event("empty", g.id);
        return;
    }
    // The protocol every member speaks that most members name first among those.
    std::map<std::string, int> votes;
    const auto& first = g.members.begin()->second;
    for (const auto& p : first.protocols)
    {
        bool everyone = true;
        for (const auto& [id, m] : g.members)
            if (std::none_of(m.protocols.begin(), m.protocols.end(), [&](const protocol_md& q) { return q.name == p.name; }))
                everyone = false;
        if (everyone)
            votes[p.name] = 0;
    }
    for (const auto& [id, m] : g.members)
        for (const auto& p : m.protocols)
            if (votes.contains(p.name))
            {
                ++votes[p.name];
                break;
            }
    std::string chosen;
    int best = -1;
    for (const auto& p : first.protocols)
        if (votes.contains(p.name) && votes[p.name] > best)
        {
            best = votes[p.name];
            chosen = p.name;
        }
    g.protocol_name = chosen;
    if (!g.members.contains(g.leader))
        g.leader = g.members.begin()->first;
    g.state = group_state::completing;
    int32_t timeout = 0;
    for (const auto& [id, m] : g.members)
        timeout = std::max(timeout, m.rebalance_timeout_ms);
    auto joins = std::move(g.waiting_join);
    g.waiting_join.clear();
    // Stamped with the moment of the answer, so the sync that follows has its whole session.
    int64_t latest = 0;
    for (const auto& [id, m] : g.members)
        latest = std::max(latest, m.last_heard_ms);
    g.rebalance_deadline_ms = latest + timeout;
    for (auto& [id, fn] : joins)
    {
        join_reply r;
        r.generation = g.generation;
        r.protocol_type = g.protocol_type;
        r.protocol_name = chosen;
        r.leader = g.leader;
        r.member_id = id;
        if (id == g.leader)
            for (const auto& [mid, m] : g.members)
            {
                std::string md;
                for (const auto& p : m.protocols)
                    if (p.name == chosen)
                        md = p.metadata;
                r.members.emplace_back(mid, md);
                r.member_instances.push_back(m.instance_id);
            }
        fn(r);
    }
}

void group_coordinator::sync(int64_t now_ms, std::string_view group_id, int32_t generation, std::string_view member_id,
                             std::string_view protocol_type, std::string_view protocol_name,
                             const std::vector<std::pair<std::string, std::string>>& assignments, sync_cb cb)
{
    sync_reply out;
    group* g = find(group_id);
    if (g && g->kind == group_kind::consumer && g->cg)
        return classic_sync(*g, now_ms, generation, member_id, std::move(cb));
    if (!g || !g->members.contains(std::string(member_id)))
    {
        out.error = err::unknown_member_id;
        return cb(out);
    }
    if (generation != g->generation)
    {
        out.error = err::illegal_generation;
        return cb(out);
    }
    if ((!protocol_type.empty() && protocol_type != g->protocol_type) ||
        (!protocol_name.empty() && protocol_name != g->protocol_name))
    {
        out.error = err::inconsistent_group_protocol;
        return cb(out);
    }
    out.protocol_type = g->protocol_type;
    out.protocol_name = g->protocol_name;
    member_info& m = g->members[std::string(member_id)];
    m.last_heard_ms = now_ms;
    switch (g->state)
    {
        case group_state::preparing:
            out.error = err::rebalance_in_progress;
            return cb(out);
        case group_state::stable:
            out.assignment = m.assignment;
            return cb(out);
        case group_state::completing:
            break;
        default:
            out.error = err::unknown_member_id;
            return cb(out);
    }
    if (member_id != g->leader)
    {
        g->waiting_sync[std::string(member_id)] = std::move(cb);
        return;
    }
    for (auto& [id, mem] : g->members)
        mem.assignment.clear();
    for (const auto& [id, a] : assignments)
        if (auto it = g->members.find(id); it != g->members.end())
            it->second.assignment = a;
    g->state = group_state::stable;
    auto waiting = std::move(g->waiting_sync);
    g->waiting_sync.clear();
    for (auto& [id, fn] : waiting)
    {
        sync_reply r = out;
        if (auto it = g->members.find(id); it != g->members.end())
        {
            r.assignment = it->second.assignment;
            it->second.last_heard_ms = now_ms;
        }
        else
            r.error = err::unknown_member_id;
        fn(r);
    }
    out.assignment = g->members[std::string(member_id)].assignment;
    cb(out);
}

int16_t group_coordinator::heartbeat(int64_t now_ms, std::string_view group_id, int32_t generation, std::string_view member_id)
{
    group* g = find(group_id);
    if (g && g->kind == group_kind::consumer && g->cg)
        return classic_heartbeat(*g, now_ms, generation, member_id);
    if (!g || g->state == group_state::empty || g->state == group_state::dead)
        return err::unknown_member_id;
    auto it = g->members.find(std::string(member_id));
    if (it == g->members.end())
        return err::unknown_member_id;
    if (generation != g->generation)
        return err::illegal_generation;
    it->second.last_heard_ms = now_ms;
    if (g->state == group_state::preparing)
        return err::rebalance_in_progress;
    return err::none;
}

void group_coordinator::remove_member(group& g, const std::string& id, int64_t now_ms)
{
    if (auto w = g.waiting_join.find(id); w != g.waiting_join.end())
    {
        join_reply r;
        r.error = err::unknown_member_id;
        r.member_id = id;
        auto fn = std::move(w->second);
        g.waiting_join.erase(w);
        fn(r);
    }
    if (auto w = g.waiting_sync.find(id); w != g.waiting_sync.end())
    {
        sync_reply r;
        r.error = err::unknown_member_id;
        auto fn = std::move(w->second);
        g.waiting_sync.erase(w);
        fn(r);
    }
    drop_member(g, id);
    // A group that rebalances now is told empty when the rebalance leaves it so (complete_join), not before.
    if (on_event && memberless(g) && g.state != group_state::stable && g.state != group_state::completing &&
        g.state != group_state::preparing)
        on_event("empty", g.id);
    switch (g.state)
    {
        case group_state::stable:
        case group_state::completing:
            prepare_rebalance(g, now_ms);
            break;
        case group_state::preparing:
            maybe_complete_join(g, now_ms, false);
            break;
        default:
            break;
    }
}

std::vector<int16_t> group_coordinator::leave(int64_t now_ms, std::string_view group_id,
                                              const std::vector<std::string>& members,
                                              const std::vector<std::string>& instances)
{
    std::vector<int16_t> out;
    group* g = find(group_id);
    for (size_t i = 0; i < members.size(); ++i)
    {
        if (!g)
        {
            out.push_back(err::unknown_member_id);
            continue;
        }
        std::string id = members[i];
        if (g->kind == group_kind::consumer && g->cg)
        {
            // A classic member of a consumer group leaving.
            if (id.empty() && i < instances.size() && !instances[i].empty())
                for (const auto& [mid, m] : g->cg->members)
                    if (m.instance_id == instances[i])
                        id = mid;
            if (!g->cg->members.contains(id))
            {
                out.push_back(err::unknown_member_id);
                continue;
            }
            consumer_remove(*g, id, now_ms);
            out.push_back(err::none);
            continue;
        }
        if (id.empty() && i < instances.size() && !instances[i].empty())
            for (const auto& [mid, m] : g->members)
                if (m.instance_id == instances[i])
                    id = mid;
        if (!g->members.contains(id))
        {
            out.push_back(err::unknown_member_id);
            continue;
        }
        remove_member(*g, id, now_ms);
        out.push_back(err::none);
    }
    return out;
}

std::vector<std::tuple<std::string, std::string, int32_t>> group_coordinator::expired_offsets(int64_t now_ms,
                                                                                               int64_t retention_ms)
{
    std::vector<std::tuple<std::string, std::string, int32_t>> out;
    for (auto it = m_groups.begin(); it != m_groups.end();)
    {
        group& g = *it->second;
        if (!memberless(g) || !g.waiting_join.empty() || !g.waiting_sync.empty())
        {
            g.empty_since_ms = 0;
            ++it;
            continue;
        }
        if (g.empty_since_ms == 0)
            g.empty_since_ms = now_ms;
        for (const auto& [topic, parts] : g.offsets)
            for (const auto& [p, c] : parts)
                if (now_ms - std::max(g.empty_since_ms, c.commit_ms) > retention_ms)
                    out.emplace_back(g.id, topic, p);
        if (g.offsets.empty() && g.pending_ids.empty() && now_ms - g.empty_since_ms > retention_ms)
        {
            if (on_event)
                on_event("dead", g.id);
            it = m_groups.erase(it);
        }
        else
            ++it;
    }
    return out;
}

void group_coordinator::tick(int64_t now_ms)
{
    for (auto& [gid, gp] : m_groups)
    {
        group& g = *gp;
        if (g.kind == group_kind::consumer)
        {
            consumer_tick(g, now_ms);
            continue;
        }
        std::vector<std::string> expired;
        for (const auto& [id, m] : g.members)
            if (!g.waiting_join.contains(id) && !g.waiting_sync.contains(id) && now_ms - m.last_heard_ms > m.session_timeout_ms)
                expired.push_back(id);
        for (const auto& id : expired)
            remove_member(g, id, now_ms);
        std::erase_if(g.pending_ids, [&](const auto& e) { return now_ms - e.second > 300000; });
        if (g.state == group_state::preparing)
            maybe_complete_join(g, now_ms, now_ms >= g.rebalance_deadline_ms);
        else if (g.state == group_state::completing && now_ms >= g.rebalance_deadline_ms)
        {
            // The leader never sent the assignment: those who did not sync are out, and the rest join again.
            std::vector<std::string> gone;
            for (const auto& [id, m] : g.members)
                if (id == g.leader || !g.waiting_sync.contains(id))
                    gone.push_back(id);
            for (const auto& id : gone)
                drop_member(g, id);
            prepare_rebalance(g, now_ms);
        }
    }
}

int16_t group_coordinator::may_commit(std::string_view group_id, int32_t generation, std::string_view member_id,
                                      int16_t version)
{
    if (group_id.empty())
        return err::invalid_group_id;
    const group* g = find(group_id);
    if (generation < 0 && member_id.empty())
        return !g || memberless(*g) ? err::none : err::unknown_member_id;
    if (!g)
        return err::unknown_member_id;
    // A Kafka Streams member commits with its member epoch, as a KIP-848 member does.
    if (g->kind == group_kind::streams)
    {
        if (!g->sg)
            return err::unknown_member_id;
        auto it = g->sg->members.find(std::string(member_id));
        if (it == g->sg->members.end())
            return err::unknown_member_id;
        if (generation != it->second.epoch && generation != it->second.previous_epoch)
            return err::stale_member_epoch;
        return err::none;
    }
    if (g->kind == group_kind::consumer)
    {
        if (!g->cg)
            return err::unknown_member_id;
        auto it = g->cg->members.find(std::string(member_id));
        if (it == g->cg->members.end())
            return err::unknown_member_id;
        // A classic member commits as a classic consumer does, its member epoch its generation.
        if (it->second.classic)
            return generation == it->second.epoch ? err::none : err::illegal_generation;
        if (version < 9)
            return err::unsupported_version;
        // A commit sent just before the heartbeat that raised its epoch still counts.
        if (generation != it->second.epoch && generation != it->second.previous_epoch)
            return err::stale_member_epoch;
        return err::none;
    }
    if (g->state == group_state::completing)
        return err::rebalance_in_progress;
    if (!g->members.contains(std::string(member_id)))
        return err::unknown_member_id;
    if (generation != g->generation)
        return err::illegal_generation;
    return err::none;
}

void group_coordinator::apply_commit(const std::string& group_id, const std::string& topic, int32_t partition,
                                     const committed& c)
{
    get_or_make(group_id).offsets[topic][partition] = c;
}

void group_coordinator::apply_delete(const std::string& group_id, const std::string& topic, int32_t partition)
{
    group* g = find(group_id);
    if (!g)
        return;
    auto t = g->offsets.find(topic);
    if (t == g->offsets.end())
        return;
    t->second.erase(partition);
    if (t->second.empty())
        g->offsets.erase(t);
    if (g->offsets.empty() && memberless(*g))
        m_groups.erase(group_id);
}

void group_coordinator::forget(std::string_view id)
{
    auto it = m_groups.find(std::string(id));
    if (it == m_groups.end())
        return;
    std::unique_ptr<group> g = std::move(it->second);
    m_groups.erase(it);
    for (auto& [mid, fn] : g->waiting_join)
    {
        join_reply r;
        r.error = err::not_coordinator;
        r.member_id = mid;
        fn(r);
    }
    for (auto& [mid, fn] : g->waiting_sync)
    {
        sync_reply r;
        r.error = err::not_coordinator;
        fn(r);
    }
}

int16_t group_coordinator::remove(std::string_view id, std::vector<std::pair<std::string, int32_t>>& offsets_out)
{
    auto it = m_groups.find(std::string(id));
    if (it == m_groups.end())
        return err::group_id_not_found;
    group& g = *it->second;
    if (!memberless(g))
        return err::non_empty_group;
    for (const auto& [t, parts] : g.offsets)
        for (const auto& [p, c] : parts)
            offsets_out.emplace_back(t, p);
    if (on_event)
        on_event("dead", g.id);
    m_groups.erase(it);
    return err::none;
}

}   // namespace socketley::stream
