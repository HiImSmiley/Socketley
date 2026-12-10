#pragma once
// What a runtime admits under load, decided in one place for every runtime: connections in all and per client network,
// requests per client and in all, work that waited too long in a queue, and the pressure on its own cgroup.  A refusal
// is cheap -- a connection is closed before anything is read from it, a request gets the refusal its protocol has --
// and counted by its reason.
#include <array>
#include <cstdint>
#include <string_view>
#include <unordered_map>

#include <sys/socket.h>

#include "../net/rate_bucket.h"

namespace socketley::overload
{

// banned: the client's address is one its --shield banned.
enum class reason : uint8_t { connections, network, rate, global_rate, queue, pressure, banned };
inline constexpr size_t reasons = 7;
// The label value socketley_runtime_shed_total carries.
const char* reason_name(reason r);
// What a client is told when its connection is refused for r, in a protocol that answers with words.
const char* reason_text(reason r);

// A client network as a connection is counted by: IPv4 by its /24 and IPv6 by its /56, what one subscriber is handed.
struct network_key
{
    uint64_t bits{0};
    uint8_t  family{0};

    static network_key of(const sockaddr_storage& a);
    bool operator==(const network_key&) const = default;
};

struct network_key_hash
{
    size_t operator()(const network_key& k) const noexcept;
};

// What the runtime's flags say; zero is no limit, which is the behaviour of before for every field.
struct limits
{
    // --max-connections <all>[,<per network>]
    uint32_t connections = 0;
    uint32_t per_network = 0;
    // --rate-limit per client, --global-rate-limit for the runtime, a second each, with a second's worth kept.
    double   rate = 0;
    double   global_rate = 0;
    // How long work may wait in a queue once the queue is standing, in milliseconds.
    uint32_t queue_target_ms = 0;
    // The share of the last ten seconds its cgroup waited on memory (PSI some) above which no new connection is taken.
    double   pressure = 0.10;

    bool operator==(const limits&) const = default;
};

// The most client networks kept, past which the ones with no connection open are forgotten first.
inline constexpr size_t max_networks = 65536;
// The interval a queue's shortest wait is judged over, as CoDel's.
inline constexpr int64_t queue_interval_ms = 100;

class gate
{
public:
    gate() : m_clients(4096) {}

    void configure(const limits& l);
    const limits& configured() const { return m_limits; }

    // A connection from `peer` (null when it has none, a unix socket's) while the runtime holds `open` of them, its
    // sibling shards counted: admitted and counted against its network until leave(), or refused with the reason.
    bool admit_connection(size_t open, const sockaddr_storage* peer, reason& why);
    void leave(const sockaddr_storage* peer);
    // A request from `who` at `now_ms`, against its own rate and the runtime's.
    bool admit_request(const client_key& who, int64_t now_ms, reason& why);
    // Work about to start that waited `waited_ms`: once the shortest wait over an interval stayed above the target,
    // the queue is standing and what waited longer than the target is shed until a wait under it is seen again.
    bool admit_queued(int64_t waited_ms, int64_t now_ms, reason& why);

    // What the runtime's cgroup said about memory pressure lately, negative where the kernel keeps none.
    void set_pressure(double memory_some) { m_pressure = memory_some; }
    double pressure() const { return m_pressure; }

    // Counted by the runtime for a refusal it made itself through this gate's rules.
    void count(reason r) { ++m_shed[static_cast<size_t>(r)]; }
    uint64_t shed(reason r) const { return m_shed[static_cast<size_t>(r)]; }
    // How many networks hold a connection now.
    size_t networks() const { return m_networks.size(); }
    // The connections open from one network.
    uint32_t open_from(const sockaddr_storage& peer) const;

private:
    void refuse(reason r, reason& why) { why = r; count(r); }

    limits m_limits;
    std::unordered_map<network_key, uint32_t, network_key_hash> m_networks;
    rate_table  m_clients;
    rate_bucket m_global;
    double      m_pressure = -1;
    // The queue's state: the interval being judged, the shortest wait seen in it, and whether it stands.
    int64_t     m_interval_end = 0;
    int64_t     m_min_wait = -1;
    bool        m_standing = false;
    std::array<uint64_t, reasons> m_shed{};
};

}   // namespace socketley::overload
