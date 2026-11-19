#pragma once
// The classic consumer-group protocol of Kafka (JoinGroup, SyncGroup, Heartbeat, LeaveGroup) and the offsets a group
// commits, as a state machine without sockets: a join or a sync that has to wait is answered through its callback on
// a later tick, and the stream persists offsets through the hook it is given.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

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

struct group
{
    std::string id;
    group_state state{group_state::empty};
    std::string protocol_type;
    std::string protocol_name;
    std::string leader;
    int32_t generation{0};
    std::map<std::string, member_info> members;
    // Ids handed out with MEMBER_ID_REQUIRED, which a join may then come back with.
    std::map<std::string, int64_t> pending_ids;
    std::map<std::string, join_cb> waiting_join;
    std::map<std::string, sync_cb> waiting_sync;
    int64_t rebalance_deadline_ms{0};
    int64_t initial_delay_until_ms{0};
    // topic -> partition -> committed offset
    std::map<std::string, std::map<int32_t, committed>> offsets;
};

class group_coordinator
{
public:
    // How long a new group waits for more members before its first generation (group.initial.rebalance.delay.ms).
    int64_t initial_delay_ms{3000};
    size_t max_size{0};
    int32_t min_session_ms{6000};
    int32_t max_session_ms{1800000};

    void join(int64_t now_ms, const join_request& r, join_cb cb);
    void sync(int64_t now_ms, std::string_view group_id, int32_t generation, std::string_view member_id,
              std::string_view protocol_type, std::string_view protocol_name,
              const std::vector<std::pair<std::string, std::string>>& assignments, sync_cb cb);
    int16_t heartbeat(int64_t now_ms, std::string_view group_id, int32_t generation, std::string_view member_id);
    // Every member named leaves; the error for each, in order.
    std::vector<int16_t> leave(int64_t now_ms, std::string_view group_id, const std::vector<std::string>& members,
                               const std::vector<std::string>& instances);
    // Deadlines that passed: rebalances completed, members whose session ran out removed.
    void tick(int64_t now_ms);

    // Whether a commit for this generation and member is accepted now, NONE when it is.
    int16_t may_commit(std::string_view group_id, int32_t generation, std::string_view member_id);
    // A commit made durable, or read back from the offsets log at start.
    void apply_commit(const std::string& group_id, const std::string& topic, int32_t partition, const committed& c);
    void apply_delete(const std::string& group_id, const std::string& topic, int32_t partition);
    const group* find(std::string_view id) const;
    group* find(std::string_view id);
    const std::map<std::string, std::unique_ptr<group>>& all() const { return m_groups; }
    // NONE, NON_EMPTY_GROUP or GROUP_ID_NOT_FOUND; the offsets it had, for the caller to tombstone.
    int16_t remove(std::string_view id, std::vector<std::pair<std::string, int32_t>>& offsets_out);

    uint64_t rebalances{0};

private:
    group& get_or_make(std::string_view id);
    void prepare_rebalance(group& g, int64_t now_ms, int32_t extra_delay_ms = 0);
    void maybe_complete_join(group& g, int64_t now_ms, bool deadline);
    void complete_join(group& g);
    void remove_member(group& g, const std::string& id, int64_t now_ms);
    std::string new_member_id(std::string_view client_id);

    std::map<std::string, std::unique_ptr<group>> m_groups;
    uint64_t m_seq{0};
};

}   // namespace socketley::stream
