#include "stream_txn.h"

#include <cstring>

#include "kafka/kafka_errors.h"

namespace socketley::stream::txn
{

namespace err = socketley::kafka::err;

namespace
{
void put16(std::string& o, int16_t v)
{
    o += static_cast<char>((static_cast<uint16_t>(v) >> 8) & 0xff);
    o += static_cast<char>(static_cast<uint16_t>(v) & 0xff);
}
void put32(std::string& o, int32_t v)
{
    for (int k = 3; k >= 0; --k)
        o += static_cast<char>((static_cast<uint32_t>(v) >> (8 * k)) & 0xff);
}
void put64(std::string& o, int64_t v)
{
    for (int k = 7; k >= 0; --k)
        o += static_cast<char>((static_cast<uint64_t>(v) >> (8 * k)) & 0xff);
}
void put_str(std::string& o, std::string_view s)
{
    put16(o, static_cast<int16_t>(s.size()));
    o.append(s);
}

struct rd
{
    std::string_view b;
    size_t at{0};
    bool ok{true};
    uint64_t get(int n)
    {
        if (at + static_cast<size_t>(n) > b.size())
        {
            ok = false;
            return 0;
        }
        uint64_t v = 0;
        for (int k = 0; k < n; ++k)
            v = (v << 8) | static_cast<uint8_t>(b[at + static_cast<size_t>(k)]);
        at += static_cast<size_t>(n);
        return v;
    }
    int16_t i16() { return static_cast<int16_t>(get(2)); }
    int32_t i32() { return static_cast<int32_t>(get(4)); }
    int64_t i64() { return static_cast<int64_t>(get(8)); }
    int8_t i8() { return static_cast<int8_t>(get(1)); }
    std::string str()
    {
        const int16_t n = i16();
        if (!ok || n < 0 || at + static_cast<size_t>(n) > b.size())
        {
            ok = false;
            return {};
        }
        std::string s(b.substr(at, static_cast<size_t>(n)));
        at += static_cast<size_t>(n);
        return s;
    }
    // A count no larger than the bytes left could hold at `each` bytes apiece.
    int32_t count(size_t each)
    {
        const int32_t n = i32();
        if (!ok || n < -1 || (n > 0 && static_cast<size_t>(n) * each > b.size() - at))
        {
            ok = false;
            return 0;
        }
        return n;
    }
};
}   // namespace

const char* status_name(status s)
{
    switch (s)
    {
        case status::empty: return "Empty";
        case status::ongoing: return "Ongoing";
        case status::prepare_commit: return "PrepareCommit";
        case status::prepare_abort: return "PrepareAbort";
        case status::complete_commit: return "CompleteCommit";
        case status::complete_abort: return "CompleteAbort";
        case status::dead: return "Dead";
        case status::prepare_epoch_fence: return "PrepareEpochFence";
    }
    return "Unknown";
}

std::string log_key(std::string_view id)
{
    std::string o;
    put16(o, 0);
    put_str(o, id);
    return o;
}

std::string log_value(const meta& m)
{
    std::string o;
    put16(o, 0);
    put64(o, m.producer_id);
    put16(o, m.epoch);
    put32(o, m.timeout_ms);
    o += static_cast<char>(static_cast<int8_t>(m.state));
    // The partitions, by topic.
    std::map<std::string, std::vector<int32_t>> by_topic;
    for (const auto& [t, p] : m.partitions)
        by_topic[t].push_back(p);
    put32(o, static_cast<int32_t>(by_topic.size()));
    for (const auto& [t, ps] : by_topic)
    {
        put_str(o, t);
        put32(o, static_cast<int32_t>(ps.size()));
        for (const int32_t p : ps)
            put32(o, p);
    }
    put64(o, m.updated_ms);
    put64(o, m.started_ms);
    // Ours after Kafka's fields: the groups, then KIP-890 part 2's client version and producer ids.
    put32(o, static_cast<int32_t>(m.groups.size()));
    for (const auto& g : m.groups)
        put_str(o, g);
    put16(o, m.client_tv);
    put64(o, m.next_producer_id);
    put64(o, m.prev_producer_id);
    return o;
}

bool parse_log_key(std::string_view b, std::string& id)
{
    rd r{b};
    const int16_t v = r.i16();
    if (!r.ok || v < 0 || v > 1)
        return false;
    id = r.str();
    return r.ok;
}

bool parse_log_value(std::string_view b, meta& m)
{
    rd r{b};
    const int16_t v = r.i16();
    if (!r.ok || v != 0)
        return false;
    m.producer_id = r.i64();
    m.epoch = r.i16();
    m.timeout_ms = r.i32();
    const int8_t st = r.i8();
    if (!r.ok || st < 0 || st > 7)
        return false;
    m.state = static_cast<status>(st);
    m.partitions.clear();
    const int32_t nt = r.count(6);
    for (int32_t i = 0; r.ok && i < nt; ++i)
    {
        std::string t = r.str();
        const int32_t np = r.count(4);
        for (int32_t j = 0; r.ok && j < np; ++j)
            m.partitions.insert({t, r.i32()});
    }
    m.updated_ms = r.i64();
    m.started_ms = r.i64();
    m.groups.clear();
    if (r.ok && r.at < b.size())
    {
        const int32_t ng = r.count(2);
        for (int32_t i = 0; r.ok && i < ng; ++i)
            m.groups.insert(r.str());
    }
    m.client_tv = 0;
    m.next_producer_id = m.prev_producer_id = -1;
    if (r.ok && r.at + 18 <= b.size())
    {
        m.client_tv = r.i16();
        m.next_producer_id = r.i64();
        m.prev_producer_id = r.i64();
    }
    return r.ok;
}

std::string marker_key(bool commit)
{
    std::string o;
    put16(o, 0);
    put16(o, commit ? 1 : 0);
    return o;
}

std::string marker_value(int32_t coordinator_epoch)
{
    std::string o;
    put16(o, 0);
    put32(o, coordinator_epoch);
    return o;
}

int marker_type(std::string_view key)
{
    if (key.size() < 4)
        return -1;
    const int16_t type = static_cast<int16_t>((static_cast<uint8_t>(key[2]) << 8) | static_cast<uint8_t>(key[3]));
    return type == 0 || type == 1 ? type : -1;
}

init_decision decide_init(const meta* m, int64_t asked_pid, int16_t asked_epoch, int32_t timeout_ms,
                          int32_t max_timeout_ms)
{
    init_decision d;
    if (timeout_ms <= 0 || timeout_ms > max_timeout_ms)
    {
        d.error = err::invalid_transaction_timeout;
        return d;
    }
    if (!m || m->state == status::dead || m->producer_id < 0)
    {
        d.new_id = true;
        d.epoch = 0;
        return d;
    }
    // KIP-360: a producer naming its id and epoch must be the one the coordinator has (or the one just before).
    if (asked_pid >= 0 && (asked_pid != m->producer_id || (asked_epoch != m->epoch && asked_epoch != m->epoch - 1)))
    {
        d.error = err::producer_fenced;
        return d;
    }
    switch (m->state)
    {
        case status::prepare_commit:
        case status::prepare_abort:
        case status::prepare_epoch_fence:
            d.error = err::concurrent_transactions;
            return d;
        case status::ongoing:
            // The open transaction is aborted with the epoch raised, fencing the producer that began it.
            d.abort_first = true;
            d.error = err::concurrent_transactions;
            return d;
        default:
            break;
    }
    if (m->epoch >= INT16_MAX - 1)
    {
        d.new_id = true;
        d.epoch = 0;
        return d;
    }
    d.producer_id = m->producer_id;
    d.epoch = static_cast<int16_t>(m->epoch + 1);
    return d;
}

int16_t check_producer(const meta& m, int64_t pid, int16_t epoch)
{
    if (pid != m.producer_id)
        return err::invalid_producer_id_mapping;
    if (epoch < m.epoch)
        return err::producer_fenced;
    if (epoch > m.epoch)
        return err::producer_fenced;
    return err::none;
}

int16_t decide_end(const meta& m, bool commit, bool& prepare)
{
    prepare = false;
    switch (m.state)
    {
        case status::ongoing:
            prepare = true;
            return err::none;
        case status::complete_commit:
            return commit ? err::none : err::invalid_txn_state;
        case status::complete_abort:
            return commit ? err::invalid_txn_state : err::none;
        case status::prepare_commit:
            return commit ? err::concurrent_transactions : err::invalid_txn_state;
        case status::prepare_abort:
            return commit ? err::invalid_txn_state : err::concurrent_transactions;
        case status::empty:
            return err::invalid_txn_state;
        default:
            return err::invalid_txn_state;
    }
}

int16_t decide_end_v2(const meta& m, bool commit, int64_t pid, int16_t epoch, bool& prepare)
{
    prepare = false;
    // The end before this one, asked again: by the id and epoch it raised from, or, the epochs having run out, by the
    // id it moved from now that the next one is at 0.
    const bool retry = (pid == m.producer_id && epoch >= 0 && epoch == m.epoch - 1) ||
                       (m.prev_producer_id >= 0 && pid == m.prev_producer_id && m.epoch == 0 &&
                        (m.state == status::complete_commit || m.state == status::complete_abort));
    if (retry)
        switch (m.state)
        {
            case status::prepare_commit: return commit ? err::concurrent_transactions : err::invalid_txn_state;
            case status::prepare_abort: return commit ? err::invalid_txn_state : err::concurrent_transactions;
            case status::complete_commit: return commit ? err::none : err::invalid_txn_state;
            case status::complete_abort: return commit ? err::invalid_txn_state : err::none;
            default: return err::producer_fenced;
        }
    if (const int16_t e = check_producer(m, pid, epoch))
        return e;
    switch (m.state)
    {
        case status::ongoing:
            prepare = true;
            return err::none;
        // Nothing was added, as a client that wrote nothing knows only from here: an abort ends it all the same,
        // raising the epoch; a commit of nothing is not one.
        case status::empty:
        case status::complete_commit:
        case status::complete_abort:
            if (commit)
                return err::invalid_txn_state;
            prepare = true;
            return err::none;
        case status::prepare_commit:
        case status::prepare_abort:
            return err::concurrent_transactions;
        default:
            return err::invalid_txn_state;
    }
}

}   // namespace socketley::stream::txn
