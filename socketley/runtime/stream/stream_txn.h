#pragma once
// Kafka's transactions (P3, 6.4; KIP-98, KIP-447, KIP-890 parts 1 and 2): a transactional id's state as its coordinator keeps
// it in __transaction_state, written in Kafka's own TransactionLogKey/Value form, and the decisions on it as functions
// of that state alone, so a test drives them without a broker. The coordinator is the broker leading the id's
// partition of __transaction_state, as a group's leads its partition of __consumer_offsets.
//
// A partition's side: the producers with a transaction open in it (its first offset there, which holds the last
// stable offset back), the aborted ones a read_committed fetch is told of, and the markers that end them, control
// batches of one record as Kafka writes them.
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace socketley::stream::txn
{

// TransactionStatus as Kafka numbers it in the log.
enum class status : int8_t
{
    empty = 0,
    ongoing = 1,
    prepare_commit = 2,
    prepare_abort = 3,
    complete_commit = 4,
    complete_abort = 5,
    dead = 6,
    prepare_epoch_fence = 7,
};
const char* status_name(status s);

using topic_part = std::pair<std::string, int32_t>;

struct meta
{
    std::string id;
    int64_t producer_id{-1};
    int16_t epoch{-1};
    int32_t timeout_ms{60000};
    status state{status::empty};
    std::set<topic_part> partitions;
    // Groups whose offsets the transaction commits (AddOffsetsToTxn), each one's coordinator told the outcome.
    std::set<std::string> groups;
    int64_t started_ms{-1};
    int64_t updated_ms{0};
    // Markers still to write for a prepared transaction, and whether a client waits on the end.
    std::set<topic_part> markers_due;
    std::set<std::string> groups_due;
    // KIP-890 part 2: 2 once the client ends with EndTxn v5 or adds by Produce v12 (each end then raises the epoch),
    // the producer id an end past the last epoch moves to, and the one it moved from, which a retry of that end names.
    int16_t client_tv{0};
    int64_t next_producer_id{-1};
    int64_t prev_producer_id{-1};
};

// TransactionLogKey v0 and TransactionLogValue v0, as Kafka's coordinator writes them (groups kept in a tagged
// field of our own after them, which Kafka's reader skips as trailing bytes it does not know).
std::string log_key(std::string_view id);
std::string log_value(const meta& m);
bool parse_log_key(std::string_view b, std::string& id);
bool parse_log_value(std::string_view b, meta& m);

// The control record a marker batch holds: key (version 0, type 0 abort / 1 commit), value (version 0, the
// coordinator's epoch).
std::string marker_key(bool commit);
std::string marker_value(int32_t coordinator_epoch);
// -1 for no marker, else 0 abort / 1 commit.
int marker_type(std::string_view key);

// The answer to InitProducerId for a transactional id, as a decision on its state: a new producer id needed, the
// epoch bumped, a running transaction to abort first (the client asks again), or a refusal.
struct init_decision
{
    int16_t error{0};
    bool new_id{false};          // the caller gives a fresh producer id, epoch 0
    bool abort_first{false};     // an ongoing transaction is aborted (epoch bumped to fence its producer)
    int64_t producer_id{-1};
    int16_t epoch{-1};
};
init_decision decide_init(const meta* m, int64_t asked_pid, int16_t asked_epoch, int32_t timeout_ms,
                          int32_t max_timeout_ms);

// Whether (pid, epoch) may act on the transaction now: NONE, or the error a client is told.
int16_t check_producer(const meta& m, int64_t pid, int16_t epoch);

// EndTxn: NONE with `prepare` true when the transaction is to be prepared now; NONE with it false for a retry of an
// end already reached; an error otherwise.
int16_t decide_end(const meta& m, bool commit, bool& prepare);

// EndTxn under transaction.version 2, where every end raises the epoch: the producer's (pid, epoch) is either the
// transaction's own (NONE with `prepare`, or an abort of nothing begun: `prepare` with nothing to mark), or the one
// the end just raised from, a retry answered by the end it repeats; anything else is fenced.
int16_t decide_end_v2(const meta& m, bool commit, int64_t pid, int16_t epoch, bool& prepare);
// The producer id and epoch a client goes on with after an end: the next id at epoch 0 when the epochs ran out.
inline std::pair<int64_t, int16_t> after_end(const meta& m)
{
    return m.next_producer_id >= 0 ? std::pair<int64_t, int16_t>{m.next_producer_id, 0}
                                   : std::pair<int64_t, int16_t>{m.producer_id, m.epoch};
}

// A partition's transactions.
struct aborted
{
    int64_t producer_id;
    int64_t first;
    int64_t last;
};

}   // namespace socketley::stream::txn
