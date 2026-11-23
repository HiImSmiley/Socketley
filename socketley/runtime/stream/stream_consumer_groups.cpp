// KIP-848's consumer groups: the coordinator resolves each member's subscription, computes the group's target
// assignment with a server-side assignor, and takes each member to its share one heartbeat at a time, handing a
// partition to its new member only once the one before has said it gave it up.
#include "stream_groups.h"

#include <algorithm>

#include "kafka/kafka_errors.h"
#include "../../shared/util/random_id.h"

namespace socketley::stream
{

namespace err = socketley::kafka::err;
using socketley::kafka::uuid;

namespace
{
using part_key = std::pair<uuid, int32_t>;

bool contains(const tp_set& s, const uuid& t, int32_t p)
{
    auto it = s.find(t);
    return it != s.end() && it->second.contains(p);
}

void put_in(tp_set& s, const uuid& t, int32_t p) { s[t].insert(p); }

void take_out(tp_set& s, const uuid& t, int32_t p)
{
    auto it = s.find(t);
    if (it == s.end())
        return;
    it->second.erase(p);
    if (it->second.empty())
        s.erase(it);
}

// What `a` holds that `b` does not.
tp_set minus(const tp_set& a, const tp_set& b)
{
    tp_set out;
    for (const auto& [t, ps] : a)
        for (const int32_t p : ps)
            if (!contains(b, t, p))
                put_in(out, t, p);
    return out;
}

bool overlaps(const tp_set& a, const tp_set& b)
{
    for (const auto& [t, ps] : a)
        for (const int32_t p : ps)
            if (contains(b, t, p))
                return true;
    return false;
}

bool subset(const tp_set& a, const tp_set& b) { return minus(a, b).empty(); }

// Every partition of the group's topics shared out so the members' counts differ by at most one where their
// subscriptions allow it, each partition kept by the member that had it as far as that balance lets it.
std::map<std::string, tp_set> uniform(const consumer_group& cg)
{
    std::map<std::string, tp_set> out;
    std::map<std::string, size_t> count;
    for (const auto& [id, m] : cg.members)
    {
        out[id];
        count[id] = 0;
    }
    struct slot
    {
        uuid topic;
        int32_t part;
        std::vector<std::string> eligible;
        std::string owner;
    };
    std::vector<slot> slots;
    for (const auto& [name, layout] : cg.layout)
    {
        std::vector<std::string> eligible;
        for (const auto& [id, m] : cg.members)
            if (m.resolved.contains(name))
                eligible.push_back(id);
        if (eligible.empty())
            continue;
        for (int32_t p = 0; p < layout.second; ++p)
            slots.push_back({layout.first, p, eligible, {}});
    }
    // The partition stays with the member whose target held it, if that member still subscribes to its topic.
    for (auto& s : slots)
        for (const auto& [id, t] : cg.target)
            if (contains(t, s.topic, s.part) && std::find(s.eligible.begin(), s.eligible.end(), id) != s.eligible.end())
            {
                s.owner = id;
                ++count[id];
                break;
            }
    const auto least = [&](const slot& s) {
        const std::string* best = nullptr;
        for (const auto& id : s.eligible)
            if (!best || count[id] < count[*best])
                best = &id;
        return *best;
    };
    // The partitions with fewest candidates go first, so a member that can take only them is not left without.
    std::vector<size_t> order(slots.size());
    for (size_t i = 0; i < order.size(); ++i)
        order[i] = i;
    std::stable_sort(order.begin(), order.end(),
                     [&](size_t a, size_t b) { return slots[a].eligible.size() < slots[b].eligible.size(); });
    for (const size_t i : order)
        if (slots[i].owner.empty())
        {
            slots[i].owner = least(slots[i]);
            ++count[slots[i].owner];
        }
    // A partition moves from a member that has two more than another that could take it, until none does.
    for (size_t pass = 0; pass <= slots.size(); ++pass)
    {
        bool moved = false;
        for (const size_t i : order)
        {
            slot& s = slots[i];
            const std::string to = least(s);
            if (count[s.owner] > count[to] + 1)
            {
                --count[s.owner];
                ++count[to];
                s.owner = to;
                moved = true;
            }
        }
        if (!moved)
            break;
    }
    for (const auto& s : slots)
        put_in(out[s.owner], s.topic, s.part);
    return out;
}

// Each topic's partitions in ranges over its subscribers sorted by id, the first ones a partition more, as Kafka's
// RangeAssignor shares them, so topics of the same partition count are co-partitioned.
std::map<std::string, tp_set> range(const consumer_group& cg)
{
    std::map<std::string, tp_set> out;
    for (const auto& [id, m] : cg.members)
        out[id];
    for (const auto& [name, layout] : cg.layout)
    {
        std::vector<std::string> eligible;
        for (const auto& [id, m] : cg.members)
            if (m.resolved.contains(name))
                eligible.push_back(id);
        if (eligible.empty())
            continue;
        const int32_t n = layout.second;
        const int32_t each = n / static_cast<int32_t>(eligible.size());
        const int32_t extra = n % static_cast<int32_t>(eligible.size());
        int32_t at = 0;
        for (size_t i = 0; i < eligible.size(); ++i)
        {
            const int32_t take = each + (static_cast<int32_t>(i) < extra ? 1 : 0);
            for (int32_t p = at; p < at + take; ++p)
                put_in(out[eligible[i]], layout.first, p);
            at += take;
        }
    }
    return out;
}
}   // namespace

const char* consumer_state_name(const consumer_group& cg)
{
    if (cg.members.empty())
        return "Empty";
    if (cg.epoch > cg.assignment_epoch)
        return "Assigning";
    for (const auto& [id, m] : cg.members)
        if (m.epoch != cg.assignment_epoch || m.state != member_state::stable)
            return "Reconciling";
    return "Stable";
}

bool group_coordinator::memberless(const group& g)
{
    if (g.kind == group_kind::consumer)
        return !g.cg || g.cg->members.empty();
    if (g.kind == group_kind::streams)
        return !g.sg || g.sg->members.empty();
    return g.members.empty() && g.waiting_join.empty() && g.state == group_state::empty;
}

bool group_coordinator::subscribed_to(const group& g, std::string_view topic)
{
    if (g.kind == group_kind::streams)
        return g.sg && !g.sg->members.empty();
    if (g.kind != group_kind::consumer)
        return g.state != group_state::empty;
    if (g.cg)
        for (const auto& [id, m] : g.cg->members)
            if (m.resolved.contains(std::string(topic)))
                return true;
    return false;
}

bool group_coordinator::consumer_refresh(consumer_group& cg, const std::map<std::string, topic_meta>& topics)
{
    std::map<std::string, std::pair<uuid, int32_t>> layout;
    for (const auto& [id, m] : cg.members)
        for (const auto& name : m.resolved)
            if (auto it = topics.find(name); it != topics.end())
                layout[name] = {it->second.id, static_cast<int32_t>(it->second.owners.size())};
    if (layout == cg.layout)
        return false;
    cg.layout = std::move(layout);
    return true;
}

void group_coordinator::consumer_reassign(group& g)
{
    if (on_event)
        on_event("rebalance", g.id);
    consumer_group& cg = *g.cg;
    ++cg.epoch;
    ++rebalances;
    // The assignor most members asked for, else the default.
    std::map<std::string, int> votes;
    for (const auto& [id, m] : cg.members)
        if (!m.assignor.empty())
            ++votes[m.assignor];
    cg.assignor = "uniform";
    int best = 0;
    for (const auto& [name, n] : votes)
        if (n > best)
        {
            best = n;
            cg.assignor = name;
        }
    cg.target = cg.assignor == "range" ? range(cg) : uniform(cg);
    cg.assignment_epoch = cg.epoch;
}

void group_coordinator::consumer_reconcile(consumer_group& cg, consumer_member& m, const std::optional<tp_set>& owned,
                                           int64_t now_ms)
{
    if (m.static_left)
        return;
    const tp_set& want = cg.target[m.id];
    if (m.state == member_state::unrevoked)
    {
        // It said what it holds, and none of what it was to give up is among it.
        if (owned && !overlaps(*owned, m.revoking))
        {
            for (const auto& [t, ps] : m.revoking)
                for (const int32_t p : ps)
                    if (auto h = cg.holder.find({t, p}); h != cg.holder.end() && h->second == m.id)
                        cg.holder.erase(h);
            m.revoking.clear();
            m.revoke_deadline_ms = 0;
            m.state = member_state::stable;
        }
    }
    // What it holds and is no longer meant to: given up before it takes anything new or a new epoch.
    tp_set drop = minus(m.assigned, want);
    if (!drop.empty())
    {
        for (const auto& [t, ps] : drop)
            for (const int32_t p : ps)
            {
                take_out(m.assigned, t, p);
                put_in(m.revoking, t, p);
            }
        if (m.state != member_state::unrevoked)
            m.revoke_deadline_ms = now_ms + m.rebalance_timeout_ms;
        m.state = member_state::unrevoked;
        return;
    }
    if (m.state == member_state::unrevoked)
        return;
    if (m.epoch != cg.assignment_epoch)
    {
        m.previous_epoch = m.epoch;
        m.epoch = cg.assignment_epoch;
    }
    // What is new to it, taken where no other member still holds it.
    bool all = true;
    for (const auto& [t, ps] : want)
        for (const int32_t p : ps)
        {
            if (contains(m.assigned, t, p))
                continue;
            auto h = cg.holder.find({t, p});
            if (h != cg.holder.end() && h->second != m.id && cg.members.contains(h->second))
            {
                all = false;
                continue;
            }
            cg.holder[{t, p}] = m.id;
            put_in(m.assigned, t, p);
        }
    m.state = all ? member_state::stable : member_state::unreleased;
}

void group_coordinator::consumer_remove(group& g, const std::string& id, int64_t now_ms)
{
    consumer_group& cg = *g.cg;
    std::erase_if(cg.holder, [&](const auto& e) { return e.second == id; });
    cg.members.erase(id);
    cg.target.erase(id);
    if (on_event && cg.members.empty())
        on_event("empty", g.id);
    // The topics only it subscribed to are no longer the group's.
    std::erase_if(cg.layout, [&](const auto& e) {
        return std::none_of(cg.members.begin(), cg.members.end(),
                            [&](const auto& m) { return m.second.resolved.contains(e.first); });
    });
    // Its last KIP-848 member gone, a group of classic members only is a classic group again (bidirectional
    // migration), its members told to join again.
    if (!cg.members.empty() &&
        std::all_of(cg.members.begin(), cg.members.end(), [](const auto& m) { return m.second.classic; }))
        return to_classic(g, now_ms);
    consumer_reassign(g);
}

consumer_answer group_coordinator::consumer_heartbeat(int64_t now_ms, const consumer_beat& b,
                                                      const std::map<std::string, topic_meta>& topics,
                                                      const std::function<bool(std::string_view)>& may_describe,
                                                      uint64_t topics_generation)
{
    consumer_answer out;
    const auto refuse = [&](int16_t e, std::string why) {
        out.error = e;
        out.message = std::move(why);
        return out;
    };
    if (b.group.empty())
        return refuse(err::invalid_request, "GroupId can't be empty.");
    if (b.instance_id && b.instance_id->empty())
        return refuse(err::invalid_request, "InstanceId can't be empty.");
    if (b.rack_id && b.rack_id->empty())
        return refuse(err::invalid_request, "RackId can't be empty.");
    if (b.epoch < -2)
        return refuse(err::invalid_request, "MemberEpoch is invalid.");
    if (b.member_id.empty() && !(b.epoch == 0 && b.may_name))
        return refuse(err::invalid_request, "MemberId can't be empty.");
    if (b.member_id.size() > 255)
        return refuse(err::invalid_request, "MemberId is longer than 255 bytes.");
    if (b.epoch == 0)
    {
        if (b.rebalance_timeout_ms == -1)
            return refuse(err::invalid_request, "RebalanceTimeoutMs must be provided in first request.");
        if (!b.topics && !b.regex)
            return refuse(err::invalid_request,
                          "SubscribedTopicNames or SubscribedTopicRegex must be set in first request.");
        if (!b.owned || !b.owned->empty())
            return refuse(err::invalid_request, "TopicPartitions must be empty when (re-)joining.");
    }
    if (b.epoch == -2 && !b.instance_id)
        return refuse(err::invalid_request, "InstanceId can't be null when MemberEpoch is -2.");
    if (b.assignor && !known_assignor(*b.assignor))
        return refuse(err::unsupported_assignor, "ServerAssignor " + *b.assignor + " is not supported; uniform and range are.");
    std::shared_ptr<socketley::regex> re;
    if (b.regex && !b.regex->empty())
    {
        if (b.regex->size() > 4096)
            return refuse(err::invalid_regular_expression, "SubscribedTopicRegex is longer than 4096 bytes.");
        re = std::make_shared<socketley::regex>();
        std::string why;
        if (!re->compile(*b.regex, why))
            return refuse(err::invalid_regular_expression, "SubscribedTopicRegex " + *b.regex + " is invalid: " + why);
    }

    group* gp = find(b.group);
    consumer_member* known = nullptr;
    if (b.epoch != 0)
    {
        // A member this coordinator does not know, as after a restart, joins again rather than giving up.
        if (gp && gp->kind == group_kind::consumer && gp->cg)
            if (auto it = gp->cg->members.find(b.member_id); it != gp->cg->members.end())
                known = &it->second;
        if (!known)
        {
            if (b.epoch < 0)
            {
                out.member_id = b.member_id;
                out.epoch = b.epoch;
                return out;
            }
            return refuse(err::unknown_member_id, "Member " + b.member_id + " is not a member of group " + b.group + ".");
        }
        // An answer it missed: the epoch before, with nothing it was not given, is still its own.
        if (b.epoch > 0 && b.epoch != known->epoch &&
            (b.epoch > known->epoch || b.epoch != known->previous_epoch || !b.owned || !subset(*b.owned, known->assigned)))
            return refuse(err::fenced_member_epoch, "The consumer group member has a stale member epoch " +
                                                        std::to_string(b.epoch) + "; it is at " +
                                                        std::to_string(known->epoch) + ".");
    }
    else if (gp && gp->kind == group_kind::classic && !memberless(*gp) && !to_consumer(*gp, topics))
        return refuse(err::group_id_not_found, "Group " + b.group + " is a classic group with members that cannot "
                                               "move to the consumer protocol now (it rebalances, or a member is no "
                                               "consumer).");

    // What its names and regex reach now, among the topics it may describe; a named one it may not is refused.
    static const std::vector<std::string> no_names;
    const std::vector<std::string>& names = b.topics ? *b.topics : known ? known->topics : no_names;
    const socketley::regex* pattern = b.regex ? re.get() : known ? known->regex.get() : nullptr;
    std::set<std::string> resolved;
    std::string refused;
    for (const auto& name : names)
        if (auto t = topics.find(name); t != topics.end() && !t->second.internal)
        {
            if (may_describe(name))
                resolved.insert(name);
            else
                refused += (refused.empty() ? "" : ", ") + name;
        }
    // The regex is matched against the topics when it or they changed, not at every beat, and within a budget.
    static const std::string no_text;
    const std::string& pattern_text = b.regex ? *b.regex : known ? known->regex_text : no_text;
    std::set<std::string> matched;
    if (pattern && known && topics_generation && known->regex_matched_of == topics_generation &&
        known->regex_matched_for == pattern_text)
        matched = known->regex_matched;
    else if (pattern)
    {
        uint64_t bytes = 0;
        for (const auto& [name, t] : topics)
            bytes += name.size() + 1;
        if (pattern->program_size() * bytes > regex_budget)
            return refuse(err::invalid_regular_expression,
                          "SubscribedTopicRegex costs more than " + std::to_string(regex_budget) +
                              " (its program's size times the topics' names' bytes) to match; make it simpler");
        for (const auto& [name, t] : topics)
            if (!t.internal && pattern->matches(name))
                matched.insert(name);
    }
    for (const auto& name : matched)
        if (may_describe(name))
            resolved.insert(name);
    if (!refused.empty())
        return refuse(err::topic_authorization_failed, "Topics " + refused + " are not authorized for this member.");

    std::string id = b.member_id;
    if (id.empty())
        id = socketley::random_hex(16);
    if (id.empty())
        return refuse(err::coordinator_not_available, "No member id could be made.");

    if (b.epoch == 0)
    {
        if (gp && gp->kind == group_kind::consumer && gp->cg)
        {
            const consumer_group& cg = *gp->cg;
            if (b.instance_id)
                for (const auto& [mid, other] : cg.members)
                    if (mid != id && other.instance_id == *b.instance_id && !other.static_left)
                        return refuse(err::unreleased_instance_id,
                                      "Static member " + *b.instance_id + " is still in the group as " + mid + ".");
            if (max_size && !cg.members.contains(id) && cg.members.size() >= max_size &&
                !(b.instance_id && std::any_of(cg.members.begin(), cg.members.end(), [&](const auto& e) {
                      return e.second.instance_id == *b.instance_id;
                  })))
                return refuse(err::group_max_size_reached, "The group has reached its maximum size.");
        }
        if (!gp)
            gp = &get_or_make(b.group);
        if (gp->kind != group_kind::consumer || !gp->cg)
        {
            gp->kind = group_kind::consumer;
            gp->cg = std::make_unique<consumer_group>();
            gp->state = group_state::empty;
            gp->protocol_type = "consumer";
        }
    }
    group& g = *gp;
    consumer_group& cg = *g.cg;
    out.member_id = id;

    if (b.epoch == -1 || b.epoch == -2)
    {
        if (b.epoch == -2)
        {
            // It keeps its partitions for its session, and a member with its instance id may take them on.
            known->static_left = true;
            known->last_heard_ms = now_ms;
        }
        else
            consumer_remove(g, id, now_ms);
        out.epoch = b.epoch;
        return out;
    }

    bool changed = false;
    if (b.epoch == 0)
    {
        bool took_over = false;
        if (b.instance_id)
            for (auto& [mid, other] : cg.members)
                if (mid != id && other.instance_id == *b.instance_id)
                {
                    // The static member's place, its partitions and its epoch, taken on under the new id.
                    consumer_member moved = std::move(other);
                    const std::string old = mid;
                    cg.members.erase(old);
                    moved.id = id;
                    moved.static_left = false;
                    moved.told = false;
                    for (auto& [k, holder] : cg.holder)
                        if (holder == old)
                            holder = id;
                    if (auto t = cg.target.find(old); t != cg.target.end())
                    {
                        tp_set kept = std::move(t->second);
                        cg.target.erase(t);
                        cg.target[id] = std::move(kept);
                    }
                    cg.members[id] = std::move(moved);
                    took_over = true;
                    break;
                }
        auto it = cg.members.find(id);
        if (it == cg.members.end())
        {
            cg.members[id].id = id;
            changed = true;
        }
        else if (!took_over)
        {
            // The same member joining again has given up what it held, and starts over.
            std::erase_if(cg.holder, [&](const auto& e) { return e.second == id; });
            it->second.assigned.clear();
            it->second.revoking.clear();
            it->second.told = false;
            it->second.state = member_state::stable;
            it->second.static_left = false;
            it->second.epoch = 0;
            changed = true;
        }
    }
    consumer_member& m = cg.members[id];
    m.last_heard_ms = now_ms;
    if (!b.client_id.empty())
        m.client_id = b.client_id;
    if (!b.client_host.empty())
        m.client_host = b.client_host;
    if (b.instance_id)
        m.instance_id = *b.instance_id;
    if (b.rack_id)
        m.rack_id = *b.rack_id;
    if (b.rebalance_timeout_ms > 0)
        m.rebalance_timeout_ms = b.rebalance_timeout_ms;
    if (b.topics && *b.topics != m.topics)
    {
        m.topics = *b.topics;
        changed = true;
    }
    if (b.regex && *b.regex != m.regex_text)
    {
        m.regex_text = *b.regex;
        m.regex = re;
        changed = true;
    }
    if (b.assignor && *b.assignor != m.assignor)
    {
        m.assignor = *b.assignor;
        changed = true;
    }
    m.regex_matched = std::move(matched);
    m.regex_matched_of = topics_generation;
    m.regex_matched_for = pattern_text;
    if (resolved != m.resolved)
    {
        m.resolved = std::move(resolved);
        changed = true;
    }
    if (consumer_refresh(cg, topics))
        changed = true;
    if (changed)
        consumer_reassign(g);

    consumer_reconcile(cg, m, b.owned, now_ms);
    out.epoch = m.epoch;
    out.interval_ms = m.state == member_state::stable && m.epoch == cg.assignment_epoch
                          ? heartbeat_ms
                          : std::min(heartbeat_ms, reconciling_heartbeat_ms);
    if (!m.told || m.sent != m.assigned || b.epoch == 0)
    {
        out.assignment = m.assigned;
        m.sent = m.assigned;
        m.told = true;
    }
    return out;
}

// ─── online migration (KIP-848) ─────────────────────────────────────────────

namespace
{
// The embedded protocol's fields, big-endian as Kafka's non-flexible messages are.
struct proto_reader
{
    std::string_view b;
    size_t at{0};
    bool ok{true};
    int16_t i16()
    {
        if (at + 2 > b.size())
            return ok = false, 0;
        const auto v = static_cast<int16_t>((static_cast<uint8_t>(b[at]) << 8) | static_cast<uint8_t>(b[at + 1]));
        at += 2;
        return v;
    }
    int32_t i32()
    {
        if (at + 4 > b.size())
            return ok = false, 0;
        uint32_t v = 0;
        for (int k = 0; k < 4; ++k)
            v = (v << 8) | static_cast<uint8_t>(b[at + k]);
        at += 4;
        return static_cast<int32_t>(v);
    }
    std::string str()
    {
        const int16_t n = i16();
        if (!ok || n < 0 || at + static_cast<size_t>(n) > b.size())
            return ok = false, std::string();
        std::string s(b.substr(at, static_cast<size_t>(n)));
        at += static_cast<size_t>(n);
        return s;
    }
    // An array's count, bounded by what is left so a forged one asks for nothing.
    int32_t count(size_t least_each)
    {
        const int32_t n = i32();
        if (!ok || n < -1 || (n > 0 && static_cast<size_t>(n) * least_each > b.size() - at))
            return ok = false, 0;
        return n;
    }
    bool parts(std::map<std::string, std::set<int32_t>>& out)
    {
        const int32_t nt = count(6);
        for (int32_t i = 0; ok && i < nt; ++i)
        {
            std::string t = str();
            const int32_t np = count(4);
            auto& set = out[t];
            for (int32_t j = 0; ok && j < np; ++j)
                set.insert(i32());
        }
        return ok;
    }
};

void put_i16(std::string& o, int16_t v)
{
    o += static_cast<char>((v >> 8) & 0xff);
    o += static_cast<char>(v & 0xff);
}
void put_i32(std::string& o, int32_t v)
{
    for (int k = 3; k >= 0; --k)
        o += static_cast<char>((static_cast<uint32_t>(v) >> (8 * k)) & 0xff);
}

// Names to the ids a consumer group keeps partitions by, and back.
tp_set by_id(const std::map<std::string, std::set<int32_t>>& parts, const std::map<std::string, topic_meta>& topics)
{
    tp_set out;
    for (const auto& [name, ps] : parts)
        if (auto t = topics.find(name); t != topics.end())
            for (const int32_t p : ps)
                if (p >= 0 && static_cast<size_t>(p) < t->second.owners.size())
                    put_in(out, t->second.id, p);
    return out;
}
std::map<std::string, std::set<int32_t>> by_name(const tp_set& parts, const std::map<std::string, topic_meta>& topics)
{
    std::map<std::string, std::set<int32_t>> out;
    for (const auto& [name, t] : topics)
        if (auto it = parts.find(t.id); it != parts.end())
            out[name] = it->second;
    return out;
}
}   // namespace

bool decode_subscription(std::string_view b, consumer_subscription& out)
{
    proto_reader r{b};
    const int16_t version = r.i16();
    if (!r.ok || version < 0)
        return false;
    const int32_t n = r.count(2);
    for (int32_t i = 0; r.ok && i < n; ++i)
        out.topics.push_back(r.str());
    const int32_t ud = r.i32();   // user data, skipped
    if (r.ok && ud > 0)
    {
        if (r.at + static_cast<size_t>(ud) > b.size())
            return false;
        r.at += static_cast<size_t>(ud);
    }
    if (r.ok && version >= 1 && r.at < b.size())
    {
        out.owned_given = r.parts(out.owned);
        if (!out.owned_given)
            return false;
    }
    return r.ok;
}

bool decode_assignment(std::string_view b, std::map<std::string, std::set<int32_t>>& out)
{
    if (b.empty())
        return true;
    proto_reader r{b};
    if (r.i16() < 0 || !r.ok)
        return false;
    return r.parts(out);
}

std::string encode_assignment(const std::map<std::string, std::set<int32_t>>& parts)
{
    std::string o;
    put_i16(o, 0);
    put_i32(o, static_cast<int32_t>(parts.size()));
    for (const auto& [name, ps] : parts)
    {
        put_i16(o, static_cast<int16_t>(name.size()));
        o += name;
        put_i32(o, static_cast<int32_t>(ps.size()));
        for (const int32_t p : ps)
            put_i32(o, p);
    }
    put_i32(o, -1);   // no user data
    return o;
}

bool group_coordinator::to_consumer(group& g, const std::map<std::string, topic_meta>& topics)
{
    if (g.state != group_state::stable || g.protocol_type != "consumer" || !g.waiting_join.empty() ||
        !g.waiting_sync.empty())
        return false;
    auto cg = std::make_unique<consumer_group>();
    cg->epoch = cg->assignment_epoch = g.generation;
    for (const auto& [id, mi] : g.members)
    {
        consumer_subscription sub;
        const auto proto = std::find_if(mi.protocols.begin(), mi.protocols.end(),
                                        [&](const protocol_md& q) { return q.name == g.protocol_name; });
        if (proto == mi.protocols.end() || !decode_subscription(proto->metadata, sub))
            return false;
        std::map<std::string, std::set<int32_t>> held;
        if (!decode_assignment(mi.assignment, held))
            return false;
        consumer_member m;
        m.id = id;
        m.instance_id = mi.instance_id;
        m.client_id = mi.client_id;
        m.client_host = mi.client_host;
        m.classic = true;
        m.protocols = mi.protocols;
        m.session_timeout_ms = mi.session_timeout_ms;
        m.rebalance_timeout_ms = mi.rebalance_timeout_ms;
        m.epoch = g.generation;
        m.topics = sub.topics;
        for (const auto& name : sub.topics)
            if (auto t = topics.find(name); t != topics.end() && !t->second.internal)
                m.resolved.insert(name);
        m.assigned = by_id(held, topics);
        m.sent = m.assigned;
        m.told = true;
        m.last_heard_ms = mi.last_heard_ms;
        for (const auto& [t, ps] : m.assigned)
            for (const int32_t p : ps)
                cg->holder[{t, p}] = id;
        cg->target[id] = m.assigned;
        cg->members.emplace(id, std::move(m));
    }
    consumer_refresh(*cg, topics);
    g.kind = group_kind::consumer;
    g.cg = std::move(cg);
    g.members.clear();
    g.speakers.clear();
    g.leader.clear();
    if (on_event)
        on_event("migrated", g.id);
    return true;
}

void group_coordinator::to_classic(group& g, int64_t now_ms)
{
    auto cg = std::move(g.cg);
    g.kind = group_kind::classic;
    g.protocol_type = "consumer";
    g.generation = cg->epoch;
    g.members.clear();
    g.speakers.clear();
    for (const auto& [id, m] : cg->members)
    {
        member_info mi;
        mi.id = id;
        mi.instance_id = m.instance_id;
        mi.client_id = m.client_id;
        mi.client_host = m.client_host;
        mi.session_timeout_ms = m.session_timeout_ms > 0 ? m.session_timeout_ms : 45000;
        mi.rebalance_timeout_ms = m.rebalance_timeout_ms;
        mi.protocols = m.protocols;
        mi.last_heard_ms = now_ms;
        for (size_t i = 0; i < mi.protocols.size(); ++i)
            if (std::none_of(mi.protocols.begin(), mi.protocols.begin() + i,
                             [&](const protocol_md& q) { return q.name == mi.protocols[i].name; }))
                ++g.speakers[mi.protocols[i].name];
        g.members.emplace(id, std::move(mi));
    }
    g.state = group_state::stable;
    if (on_event)
        on_event("migrated", g.id);
    // Every member joins again, the classic way, and the group's leader assigns.
    prepare_rebalance(g, now_ms);
}

void group_coordinator::classic_join(group& g, int64_t now_ms, const join_request& r, join_cb cb)
{
    join_reply out;
    const std::map<std::string, topic_meta>& topics = *topics_now();
    consumer_group& cg = *g.cg;
    consumer_subscription sub;
    if (!decode_subscription(r.protocols.front().metadata, sub))
    {
        out.error = err::inconsistent_group_protocol;
        return cb(out);
    }
    std::string id = r.member_id;
    if (id.empty())
    {
        id = new_member_id(r.client_id);
        if (r.require_known_member)
        {
            // KIP-394: told its id first, as in a classic group.
            g.pending_ids[id] = now_ms;
            out.error = err::member_id_required;
            out.member_id = id;
            return cb(out);
        }
    }
    else if (!cg.members.contains(id) && !g.pending_ids.erase(id))
    {
        out.error = err::unknown_member_id;
        out.member_id = id;
        return cb(out);
    }
    if (max_size && !cg.members.contains(id) && cg.members.size() >= max_size)
    {
        out.error = err::group_max_size_reached;
        return cb(out);
    }
    if (auto it = cg.members.find(id); it != cg.members.end() && !it->second.classic)
    {
        out.error = err::inconsistent_group_protocol;
        return cb(out);
    }
    const bool fresh = !cg.members.contains(id);
    consumer_member& m = cg.members[id];
    m.id = id;
    m.classic = true;
    m.protocols = r.protocols;
    m.session_timeout_ms = r.session_timeout_ms;
    m.rebalance_timeout_ms = r.rebalance_timeout_ms;
    m.instance_id = r.instance_id;
    m.client_id = r.client_id;
    m.client_host = r.client_host;
    m.last_heard_ms = now_ms;
    bool changed = fresh;
    if (sub.topics != m.topics)
    {
        m.topics = sub.topics;
        changed = true;
    }
    std::set<std::string> resolved;
    for (const auto& name : sub.topics)
        if (auto t = topics.find(name); t != topics.end() && !t->second.internal)
            resolved.insert(name);
    if (resolved != m.resolved)
    {
        m.resolved = std::move(resolved);
        changed = true;
    }
    // What it says it still owns (an eager member owns nothing on a join); what it gave up is free for others.
    const tp_set owned = sub.owned_given ? by_id(sub.owned, topics) : tp_set{};
    for (const auto& [t, ps] : minus(m.assigned, owned))
        for (const int32_t p : ps)
        {
            take_out(m.assigned, t, p);
            if (auto h = cg.holder.find({t, p}); h != cg.holder.end() && h->second == id)
                cg.holder.erase(h);
        }
    if (consumer_refresh(cg, topics))
        changed = true;
    if (changed)
        consumer_reassign(g);
    consumer_reconcile(cg, m, owned, now_ms);
    if (m.epoch <= 0)
        m.epoch = cg.assignment_epoch;
    out.member_id = id;
    out.generation = m.epoch;
    out.protocol_type = "consumer";
    out.protocol_name = r.protocols.front().name;
    // No leader: the coordinator assigns, and every classic member syncs as a follower.
    cb(out);
}

void group_coordinator::classic_sync(group& g, int64_t now_ms, int32_t generation, std::string_view member_id, sync_cb cb)
{
    sync_reply out;
    auto it = g.cg->members.find(std::string(member_id));
    if (it == g.cg->members.end() || !it->second.classic)
    {
        out.error = err::unknown_member_id;
        return cb(out);
    }
    consumer_member& m = it->second;
    if (generation != m.epoch)
    {
        out.error = err::illegal_generation;
        return cb(out);
    }
    m.last_heard_ms = now_ms;
    out.protocol_type = "consumer";
    out.protocol_name = m.protocols.empty() ? std::string() : m.protocols.front().name;
    static const std::map<std::string, topic_meta> none;
    const auto* topics = topics_now ? topics_now() : nullptr;
    out.assignment = encode_assignment(by_name(m.assigned, topics ? *topics : none));
    m.sent = m.assigned;
    m.told = true;
    cb(out);
}

int16_t group_coordinator::classic_heartbeat(group& g, int64_t now_ms, int32_t generation, std::string_view member_id)
{
    consumer_group& cg = *g.cg;
    auto it = cg.members.find(std::string(member_id));
    if (it == cg.members.end() || !it->second.classic)
        return err::unknown_member_id;
    consumer_member& m = it->second;
    if (generation != m.epoch)
        return err::illegal_generation;
    m.last_heard_ms = now_ms;
    // Partitions to give up, ones now free to take, or a new epoch: it joins again to learn them.
    if (m.state != member_state::stable || m.epoch != cg.assignment_epoch || cg.target[m.id] != m.assigned)
        return err::rebalance_in_progress;
    return err::none;
}

void group_coordinator::consumer_tick(group& g, int64_t now_ms)
{
    if (!g.cg)
        return;
    std::vector<std::string> gone;
    for (const auto& [id, m] : g.cg->members)
        if (now_ms - m.last_heard_ms > (m.classic ? m.session_timeout_ms : consumer_session_ms) ||
            (m.state == member_state::unrevoked && m.revoke_deadline_ms && now_ms > m.revoke_deadline_ms))
            gone.push_back(id);
    for (const auto& id : gone)
        if (g.kind == group_kind::consumer && g.cg && g.cg->members.contains(id))
            consumer_remove(g, id, now_ms);
}

int16_t group_coordinator::may_fetch(std::string_view group_id, std::string_view member_id, int32_t epoch) const
{
    const group* g = find(group_id);
    if (g && g->kind == group_kind::streams && g->sg)
    {
        auto st = g->sg->members.find(std::string(member_id));
        if (st == g->sg->members.end())
            return err::unknown_member_id;
        return epoch == st->second.epoch || epoch == st->second.previous_epoch ? err::none : err::stale_member_epoch;
    }
    if (!g || g->kind != group_kind::consumer || !g->cg)
        return err::none;
    auto it = g->cg->members.find(std::string(member_id));
    if (it == g->cg->members.end())
        return err::unknown_member_id;
    if (epoch != it->second.epoch && epoch != it->second.previous_epoch)
        return err::stale_member_epoch;
    return err::none;
}

}   // namespace socketley::stream
