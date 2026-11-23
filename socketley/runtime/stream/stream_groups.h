#pragma once
// Kafka's consumer groups and the offsets a group commits, as a state machine without sockets: the classic protocol
// (JoinGroup, SyncGroup, Heartbeat, LeaveGroup), where a join or a sync that has to wait is answered through its
// callback on a later tick, and KIP-848's (ConsumerGroupHeartbeat), where the coordinator assigns the partitions itself
// and every heartbeat is answered at once. The stream persists offsets through the hook it is given.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "stream_streams.h"
#include "stream_topics.h"
#include "../../shared/util/regex.h"

namespace socketley::stream
{

enum class group_state : uint8_t { empty, preparing, completing, stable, dead };
const char* group_state_name(group_state s);

struct protocol_md
{
    std::string name;
    std::string metadata;
};

struct member_info
{
    std::string id;
    std::string instance_id;
    std::string client_id;
    std::string client_host;
    int32_t session_timeout_ms{10000};
    int32_t rebalance_timeout_ms{300000};
    std::vector<protocol_md> protocols;
    std::string assignment;
    int64_t last_heard_ms{0};
};

struct join_reply
{
    int16_t error{0};
    int32_t generation{-1};
    std::string protocol_type;
    std::string protocol_name;
    std::string leader;
    std::string member_id;
    // The members and their metadata for the chosen protocol, sent to the leader only.
    std::vector<std::pair<std::string, std::string>> members;
    std::vector<std::string> member_instances;
};

struct sync_reply
{
    int16_t error{0};
    std::string protocol_type;
    std::string protocol_name;
    std::string assignment;
};

using join_cb = std::function<void(const join_reply&)>;
using sync_cb = std::function<void(const sync_reply&)>;

struct join_request
{
    std::string group;
    std::string member_id;
    std::string instance_id;
    std::string client_id;
    std::string client_host;
    std::string protocol_type;
    int32_t session_timeout_ms{10000};
    int32_t rebalance_timeout_ms{300000};
    std::vector<protocol_md> protocols;
    // KIP-394: a first join without a member id is told the id to come back with.
    bool require_known_member{false};
};

struct committed
{
    int64_t offset{-1};
    int32_t leader_epoch{-1};
    std::string metadata;
    int64_t commit_ms{0};
};

// A member's partitions under KIP-848, by topic id.
using tp_set = std::map<socketley::kafka::uuid, std::set<int32_t>>;

// Where a KIP-848 member is on its way to its target: there, still to give partitions up, or waiting for others to.
enum class member_state : uint8_t { stable, unrevoked, unreleased };

struct consumer_member
{
    std::string id;
    std::string instance_id;
    std::string rack_id;
    std::string client_id;
    std::string client_host;
    int32_t epoch{0};
    int32_t previous_epoch{-1};
    member_state state{member_state::stable};
    int32_t rebalance_timeout_ms{300000};
    std::vector<std::string> topics;
    std::string regex_text;
    std::shared_ptr<socketley::regex> regex;
    std::string assignor;
    // The topics its names and its regex reach now, those it may describe.
    std::set<std::string> resolved;
    // What its regex matched, of which topic set and for which pattern: matched again only when either changes.
    std::set<std::string> regex_matched;
    uint64_t regex_matched_of{0};
    std::string regex_matched_for;
    // What it holds, what it is to give up, and what it was last told it holds.
    tp_set assigned, revoking, sent;
    bool told{false};
    int64_t last_heard_ms{0};
    int64_t revoke_deadline_ms{0};
    // A static member that left with epoch -2 and keeps its partitions until its session ends or it is back.
    bool static_left{false};
    // A classic member in a consumer group (KIP-848's online migration): it speaks JoinGroup, SyncGroup and
    // Heartbeat, its subscription read from its JoinGroup's ConsumerProtocolSubscription, its partitions given in
    // SyncGroup as a ConsumerProtocolAssignment; its protocols kept for a group that becomes classic again.
    bool classic{false};
    std::vector<protocol_md> protocols;
    int32_t session_timeout_ms{0};
};

// The embedded consumer protocol's two messages (ConsumerProtocolSubscription v0-3, ConsumerProtocolAssignment), by
// topic name; false for bytes that do not read as one.
struct consumer_subscription
{
    std::vector<std::string> topics;
    std::map<std::string, std::set<int32_t>> owned;
    bool owned_given{false};
};
bool decode_subscription(std::string_view b, consumer_subscription& out);
bool decode_assignment(std::string_view b, std::map<std::string, std::set<int32_t>>& out);
std::string encode_assignment(const std::map<std::string, std::set<int32_t>>& parts);

struct consumer_group
{
    int32_t epoch{0};
    int32_t assignment_epoch{0};
    std::string assignor{"uniform"};
    std::map<std::string, consumer_member> members;
    std::map<std::string, tp_set> target;
    // The member holding each partition, assigned or still to give it up.
    std::map<std::pair<socketley::kafka::uuid, int32_t>, std::string> holder;
    // The subscribed topics' ids and partition counts the target was computed for.
    std::map<std::string, std::pair<socketley::kafka::uuid, int32_t>> layout;
};

// One ConsumerGroupHeartbeat, a field that did not change since the last one left out.
struct consumer_beat
{
    std::string group;
    std::string member_id;
    std::string client_id;
    std::string client_host;
    int32_t epoch{0};
    int32_t rebalance_timeout_ms{-1};
    std::optional<std::string> instance_id, rack_id, regex, assignor;
    std::optional<std::vector<std::string>> topics;
    std::optional<tp_set> owned;
    // Version 0 lets the coordinator name a member that comes without an id.
    bool may_name{false};
};

struct consumer_answer
{
    int16_t error{0};
    std::string message;
    std::string member_id;
    int32_t epoch{-1};
    int32_t interval_ms{0};
    std::optional<tp_set> assignment;
};

enum class group_kind : uint8_t { classic, consumer, streams };
// KIP-848's state of a consumer group: Empty, Assigning, Reconciling, Stable.
const char* consumer_state_name(const consumer_group& cg);
// KIP-1071's state of a streams group: Empty, NotReady, Assigning, Reconciling, Stable.
inline const char* streams_state_name(const streams::group& g)
{
    if (g.members.empty())
        return "Empty";
    if (!g.status.empty() && g.status.front().first != streams::assignment_delayed)
        return "NotReady";
    if (g.assignment_epoch < g.epoch)
        return "Assigning";
    for (const auto& [id, m] : g.members)
        if (m.epoch != g.assignment_epoch)
            return "Reconciling";
    return "Stable";
}

struct group
{
    std::string id;
    group_kind kind{group_kind::classic};
    std::unique_ptr<consumer_group> cg;
    // A Kafka Streams group (KIP-1071).
    std::shared_ptr<streams::group> sg;
    group_state state{group_state::empty};
    std::string protocol_type;
    std::string protocol_name;
    std::string leader;
    int32_t generation{0};
    std::map<std::string, member_info> members;
    // How many members name each protocol, kept as members come, change and go, so a join checks its own
    // protocols against the group without visiting every member.
    std::unordered_map<std::string, uint32_t> speakers;
    // Ids handed out with MEMBER_ID_REQUIRED, which a join may then come back with.
    std::map<std::string, int64_t> pending_ids;
    std::map<std::string, join_cb> waiting_join;
    std::map<std::string, sync_cb> waiting_sync;
    int64_t rebalance_deadline_ms{0};
    int64_t initial_delay_until_ms{0};
    // topic -> partition -> committed offset
    std::map<std::string, std::map<int32_t, committed>> offsets;
    // When it was last seen without a member, 0 while it has one: offsets.retention.minutes counts from it.
    int64_t empty_since_ms{0};
};

class group_coordinator
{
public:
    // How long a new group waits for more members before its first generation (group.initial.rebalance.delay.ms).
    int64_t initial_delay_ms{3000};
    size_t max_size{0};
    // Told when a group begins a rebalance, is left without members ("empty") and is let go ("dead"): a stream's
    // on_group callback.
    std::function<void(std::string_view event, const std::string& group)> on_event;
    // The topics as they are, for a classic member in a consumer group (online migration): without it a classic
    // member is refused by a consumer group with members, as before KIP-848's migration.
    std::function<const std::map<std::string, topic_meta>*()> topics_now;
    int32_t min_session_ms{6000};
    int32_t max_session_ms{1800000};

    // KIP-848: how often a member beats when it holds its target, how long it may stay silent, and the assignors.
    int32_t heartbeat_ms{5000};
    int32_t consumer_session_ms{45000};
    static constexpr int32_t reconciling_heartbeat_ms = 500;
    static bool known_assignor(std::string_view name) { return name == "uniform" || name == "range"; }

    void join(int64_t now_ms, const join_request& r, join_cb cb);
    // A KIP-848 heartbeat against the topics as they are, `may_describe` saying which a member may subscribe to.
    // `topics_generation` names the topic set, so a regex is matched only when it or the set changed (0: every time).
    consumer_answer consumer_heartbeat(int64_t now_ms, const consumer_beat& b,
                                       const std::map<std::string, topic_meta>& topics,
                                       const std::function<bool(std::string_view)>& may_describe,
                                       uint64_t topics_generation = 0);
    // What a regex may cost to match against the topics: its program's size times their names' bytes.
    static constexpr uint64_t regex_budget = 100'000'000;
    void sync(int64_t now_ms, std::string_view group_id, int32_t generation, std::string_view member_id,
              std::string_view protocol_type, std::string_view protocol_name,
              const std::vector<std::pair<std::string, std::string>>& assignments, sync_cb cb);
    int16_t heartbeat(int64_t now_ms, std::string_view group_id, int32_t generation, std::string_view member_id);
    // Every member named leaves; the error for each, in order.
    std::vector<int16_t> leave(int64_t now_ms, std::string_view group_id, const std::vector<std::string>& members,
                               const std::vector<std::string>& instances);
    // Deadlines that passed: rebalances completed, members whose session ran out removed.
    void tick(int64_t now_ms);

    // Whether a commit for this generation (a member epoch under KIP-848) and member is accepted now, NONE when it
    // is; `version` is the OffsetCommit's, since a KIP-848 member commits with v9 or later.
    int16_t may_commit(std::string_view group_id, int32_t generation, std::string_view member_id, int16_t version = 9);
    // Whether a KIP-848 member's OffsetFetch names a member and epoch the group has, NONE when it does.
    int16_t may_fetch(std::string_view group_id, std::string_view member_id, int32_t epoch) const;
    // A commit made durable, or read back from the offsets log at start.
    void apply_commit(const std::string& group_id, const std::string& topic, int32_t partition, const committed& c);
    void apply_delete(const std::string& group_id, const std::string& topic, int32_t partition);
    const group* find(std::string_view id) const;
    group* find(std::string_view id);
    const std::map<std::string, std::unique_ptr<group>>& all() const { return m_groups; }
    // Kafka's offsets.retention.minutes: the offsets of a group without members that were committed, and the group
    // emptied, longer than `retention_ms` ago; the caller tombstones them and then apply_delete()s each. A group left
    // with neither members nor offsets is let go.
    std::vector<std::tuple<std::string, std::string, int32_t>> expired_offsets(int64_t now_ms, int64_t retention_ms);
    // NONE, NON_EMPTY_GROUP or GROUP_ID_NOT_FOUND; the offsets it had, for the caller to tombstone.
    int16_t remove(std::string_view id, std::vector<std::pair<std::string, int32_t>>& offsets_out);
    // A group let go whole, members and offsets, without telling anyone: its coordinator is another broker now.
    // Joins and syncs still waiting are told NOT_COORDINATOR, so their members find the new one.
    void forget(std::string_view id);

    uint64_t rebalances{0};

    // A group of either kind that has no member now.
    static bool memberless(const group& g);
    // The partitions of a KIP-848 group's topics no member is subscribed to, for OffsetDelete.
    static bool subscribed_to(const group& g, std::string_view topic);

    // The group of that id, made when there is none.
    group& make(std::string_view id) { return get_or_make(id); }

private:
    group& get_or_make(std::string_view id);
    // KIP-848's steps: the group's epoch raised and its target computed again, a member taken towards its target,
    // and a member removed with its partitions let go.
    void consumer_reassign(group& g);
    void consumer_reconcile(consumer_group& cg, consumer_member& m, const std::optional<tp_set>& owned, int64_t now_ms);
    void consumer_remove(group& g, const std::string& id, int64_t now_ms);
    // Online migration: a classic group whose members all speak the consumer protocol made a consumer group (its
    // members classic members in it, keeping their partitions), and back when its last KIP-848 member leaves.
    bool to_consumer(group& g, const std::map<std::string, topic_meta>& topics);
    void to_classic(group& g, int64_t now_ms);
    void classic_join(group& g, int64_t now_ms, const join_request& r, join_cb cb);
    void classic_sync(group& g, int64_t now_ms, int32_t generation, std::string_view member_id, sync_cb cb);
    int16_t classic_heartbeat(group& g, int64_t now_ms, int32_t generation, std::string_view member_id);
    bool consumer_refresh(consumer_group& cg, const std::map<std::string, topic_meta>& topics);
    void consumer_tick(group& g, int64_t now_ms);
    void prepare_rebalance(group& g, int64_t now_ms, int32_t extra_delay_ms = 0);
    void maybe_complete_join(group& g, int64_t now_ms, bool deadline);
    void complete_join(group& g);
    void remove_member(group& g, const std::string& id, int64_t now_ms);
    std::string new_member_id(std::string_view client_id);

    std::map<std::string, std::unique_ptr<group>> m_groups;
    uint64_t m_seq{0};
};

}   // namespace socketley::stream
