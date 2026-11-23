// Fuzz target: a stream's transaction state as __transaction_state holds it (socketley/runtime/stream/stream_txn.cpp):
// TransactionLogKey and TransactionLogValue in Kafka's form with the stream's fields after them, the marker records'
// key, and the coordinator's decisions on a state read from them. A coordinator taking over a partition of
// __transaction_state reads what another node wrote, so the reader must hold against any bytes.
//
// The first byte picks the reader (0 key, 1 value, 2 marker key), the rest is the record.
//
// Properties checked, beyond "did it crash":
//   * a key that reads is written again to bytes that read to the same id;
//   * a value that reads is written again to bytes that read to the same state, partitions, groups, epochs and
//     KIP-890 part 2 fields, so a coordinator restarted on what it wrote has the transactions it had;
//   * the decisions on such a state (InitProducerId, a producer's check, EndTxn of both versions) never prepare an
//     end of a transaction that is not open, but for the abort of nothing that transaction.version 2 allows, and a
//     retry under v2 is only ever one by the epoch just raised from or the producer id just moved from;
//   * a marker key reads to abort, commit or none, and what marker_key writes reads back to its outcome.

#include "fuzz_common.h"
#include "runtime/stream/stream_txn.h"
#include "runtime/stream/kafka/kafka_errors.h"

#include <string>

namespace tx = socketley::stream::txn;
namespace err = socketley::kafka::err;

namespace
{
bool same(const tx::meta& a, const tx::meta& b)
{
    return a.producer_id == b.producer_id && a.epoch == b.epoch && a.timeout_ms == b.timeout_ms && a.state == b.state &&
           a.partitions == b.partitions && a.groups == b.groups && a.started_ms == b.started_ms &&
           a.updated_ms == b.updated_ms && a.client_tv == b.client_tv && a.next_producer_id == b.next_producer_id &&
           a.prev_producer_id == b.prev_producer_id;
}
}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    const std::string_view b(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 3)
    {
        case 0:
        {
            std::string id;
            if (!tx::parse_log_key(b, id))
                return 0;
            std::string back;
            FUZZ_CHECK(tx::parse_log_key(tx::log_key(id), back), "a key written does not read");
            FUZZ_CHECK(back == id, "a key written reads to another id");
            return 0;
        }
        case 1:
        {
            tx::meta m;
            if (!tx::parse_log_value(b, m))
                return 0;
            tx::meta back;
            FUZZ_CHECK(tx::parse_log_value(tx::log_value(m), back), "a value written does not read");
            FUZZ_CHECK(same(m, back), "a value written reads to another state");
            // The decisions on it, for its own producer and one off by an epoch.
            for (const int16_t de : {int16_t(0), int16_t(-1), int16_t(1)})
            {
                const int16_t ep = static_cast<int16_t>(m.epoch + de);
                for (const bool commit : {false, true})
                {
                    bool prepare = false;
                    const int16_t e1 = tx::decide_end(m, commit, prepare);
                    if (prepare)
                        FUZZ_CHECK(e1 == err::none && m.state == tx::status::ongoing, "v1 prepares an end of no open transaction");
                    prepare = false;
                    const int16_t e2 = tx::decide_end_v2(m, commit, m.producer_id, ep, prepare);
                    if (prepare)
                    {
                        FUZZ_CHECK(e2 == err::none && ep == m.epoch, "v2 prepares an end for another epoch");
                        FUZZ_CHECK(m.state == tx::status::ongoing ||
                                       (!commit && (m.state == tx::status::empty || m.state == tx::status::complete_commit ||
                                                    m.state == tx::status::complete_abort)),
                                   "v2 prepares an end of no open transaction but an abort of nothing");
                    }
                    if (!prepare && e2 == err::none)
                        FUZZ_CHECK(ep == m.epoch - 1 || (m.prev_producer_id == m.producer_id && m.epoch == 0),
                                   "v2 answers as a retry what is no retry");
                }
                (void)tx::check_producer(m, m.producer_id, ep);
                (void)tx::decide_init(&m, m.producer_id, ep, 60000, 900000);
            }
            const auto [pid, ep] = tx::after_end(m);
            FUZZ_CHECK(m.next_producer_id < 0 ? pid == m.producer_id && ep == m.epoch : pid == m.next_producer_id && ep == 0,
                       "after_end names another producer than the end moved to");
            return 0;
        }
        default:
        {
            const int t = tx::marker_type(b);
            FUZZ_CHECK(t == -1 || t == 0 || t == 1, "a marker reads to an outcome Kafka has none of");
            FUZZ_CHECK(tx::marker_type(tx::marker_key(true)) == 1 && tx::marker_type(tx::marker_key(false)) == 0,
                       "a marker written reads to the other outcome");
            return 0;
        }
    }
}
