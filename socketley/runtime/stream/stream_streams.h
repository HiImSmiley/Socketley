#pragma once
// Kafka Streams groups (P4, KIP-1071): a Kafka Streams application with group.protocol=streams sends its topology in
// StreamsGroupHeartbeat, and the coordinator counts its tasks (a subtopology's partitions), makes its internal topics
// (changelogs, repartition topics), assigns active and standby tasks to its members, sticky and balanced over the
// processes, and hands each member its tasks once no other member still holds them. State only, no clock or socket of
// its own, so a test drives it.
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::stream::streams
{

using task_set = std::map<std::string, std::set<int32_t>>;   // subtopology → partitions

struct topic_info
{
    std::string name;
    int32_t partitions{0};
    int16_t replication{0};
    std::vector<std::pair<std::string, std::string>> configs;
};

struct subtopology
{
    std::string id;
    std::vector<std::string> sources, source_regex, repartition_sinks;
    std::vector<topic_info> changelogs, repartition_sources;
};

struct topology
{
    int32_t epoch{0};
    std::vector<subtopology> subs;
    // Its shape as text, two topologies of one epoch compared by it.
    std::string text() const;
};

struct member
{
    std::string id, instance_id, rack_id, client_id, client_host, process_id, host;
    // The login its heartbeats came with: a DeleteRecords on the group's repartition topic is its own under it.
    std::string principal;
    uint16_t port{0};
    std::vector<std::pair<std::string, std::string>> tags;
    int32_t epoch{0}, previous_epoch{-1}, topology_epoch{0}, rebalance_timeout_ms{300000};
    // What it reported holding, its target, and what it was last told.
    task_set owned_active, owned_standby, owned_warmup;
    task_set target_active, target_standby;
    task_set sent_active, sent_standby;
    bool told{false};
    int64_t last_heard_ms{0};
    std::vector<std::tuple<std::string, int32_t, int64_t>> task_offsets, task_end_offsets;
};

// Kafka's status codes a heartbeat answer carries.
enum status_code : int8_t
{
    stale_topology = 0, missing_source_topics = 1, incorrectly_partitioned = 2, missing_internal_topics = 3,
    shutdown_application = 4, assignment_delayed = 5,
};

struct group
{
    int32_t epoch{0}, assignment_epoch{0}, endpoint_epoch{0};
    bool has_topology{false};
    topology topo;
    std::map<std::string, member> members;
    // Each subtopology's task count, as the topics made it at the last assignment.
    std::map<std::string, int32_t> tasks;
    std::vector<std::pair<int8_t, std::string>> status;
    bool shutdown{false};
    int32_t standbys{0};
};

// What the topology needs of the topics now: its subtopologies' task counts, the internal topics still to be made
// (with their partitions), and the status the group is in.
struct layout
{
    std::map<std::string, int32_t> tasks;
    std::vector<topic_info> to_create;
    std::vector<std::pair<int8_t, std::string>> status;
};
// `partitions_of` gives a topic's partition count, -1 when it does not exist; `topic_names` the topics a source
// pattern is matched against (RE2's syntax, the whole name).
layout configure(const topology& t, const std::function<int32_t(std::string_view)>& partitions_of,
                 const std::vector<std::string>* topic_names);

// The target of every member: each task active on one member, the same member while it stays and its share holds,
// spread evenly over the processes, then `g.standbys` standby replicas each on another process.
void assign(group& g);

// What `m` is told now: its target less what another member still holds active, or while it still holds tasks it is
// to give up, what it holds of its target; and its epoch, the assignment's once it gave up what it was to.
void reconcile(const group& g, member& m, task_set& active, task_set& standby, int32_t& epoch);

// Every active task's source partitions, by topic: what a member's tasks read, for interactive queries.
std::map<std::string, std::set<int32_t>> source_partitions(const topology& t, const task_set& tasks);

}   // namespace socketley::stream::streams
