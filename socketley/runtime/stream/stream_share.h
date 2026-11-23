#pragma once
// Kafka's share groups (P3, KIP-932): consumers that share partitions, each record handed to one of them under a lock
// and acknowledged, released or rejected one by one, as a queue. The share-partition's state, kept by the partition's
// leader, and the decisions on it as functions without a clock or a log of their own, so a test drives them.
//
// A share-partition holds its start (SPSO: below it every record is done), and for each record at or above it that was
// ever handed out, its state (available again, acquired by a member until its lock ends, acknowledged, archived) and
// how often it was delivered. A record delivered `delivery_limit` times and not acknowledged is archived, and, where the
// group names a dead-letter topic (KIP-1191), copied there.
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::stream::share
{

enum class rec_state : uint8_t { available = 0, acquired = 1, acknowledged = 2, archived = 4 };

struct entry
{
    rec_state state{rec_state::available};
    int16_t deliveries{0};
    int64_t lock_until{0};
    std::string member;
};

struct partition_state
{
    int64_t start{-1};
    int32_t state_epoch{0};
    std::map<int64_t, entry> inflight;
    // Offsets below it were looked at in the log (each either in `inflight` or no record).
    int64_t seen_end{-1};
};

// A batch of the log as acquisition sees it.
struct batch_span
{
    int64_t base, last;
    bool control;
};

struct acquired
{
    int64_t first, last;
    int16_t deliveries;
};

struct limits
{
    int64_t lock_ms{30000};
    int16_t delivery_limit{5};
    size_t max_inflight{2000};
};

// Locks past `now` let go: the record available again, or archived when it was delivered `delivery_limit` times
// (its offset into `archived`). True when anything changed.
bool expire(partition_state& s, int64_t now, const limits& l, std::vector<int64_t>& archived);

// Records for `member`: those available again first, then new ones from `batches` (which start at `seen_end`), up to
// `max_records`; each acquired until now + lock. Control batches are archived as they are seen.
std::vector<acquired> acquire(partition_state& s, const std::vector<batch_span>& batches, const std::string& member,
                              int64_t now, const limits& l, int32_t max_records);

// An acknowledgement of [first, last] by `member`: one type for the range or one an offset (0 gap, 1 accept,
// 2 release, 3 reject, 4 renew). NONE, or INVALID_RECORD_STATE for a record the member does not hold.
int16_t acknowledge(partition_state& s, const std::string& member, int64_t first, int64_t last,
                    const std::vector<int8_t>& types, int64_t now, const limits& l, std::vector<int64_t>& archived);

// Every record `member` holds let go (its session closed or it left).
bool release_member(partition_state& s, const std::string& member, const limits& l, std::vector<int64_t>& archived);

// The start moved past the records that are done, and up to `log_start` when retention took what was below.
void advance(partition_state& s, int64_t log_start);

// The state as written to __share_group_state (acquired records written as available: locks do not survive), and back.
std::string snapshot(const partition_state& s);
bool load(std::string_view b, partition_state& s);

// The simple assignor: each member's partitions of the topics it subscribes to, every partition to at least one member
// and, with more members than partitions, shared.
struct member_sub
{
    std::string id;
    std::vector<std::string> topics;
};
std::map<std::string, std::map<std::string, std::vector<int32_t>>> assign(
    const std::vector<member_sub>& members, const std::map<std::string, int32_t>& partitions);

}   // namespace socketley::stream::share
