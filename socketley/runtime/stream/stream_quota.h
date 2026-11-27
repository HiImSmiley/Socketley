#pragma once
// Kafka's client quotas (KIP-13, KIP-55, KIP-124, KIP-219): produce and fetch bytes a second and the share of a
// thread's time spent on requests, set for a user, a client id, both, or their defaults, and the throttle each
// shard, a broker of its own, asks of a client that went over, from the rate over the last eleven seconds.
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace socketley::stream
{

// What a quota bounds: the keys Kafka names them by.
enum class quota_kind : uint8_t { produce, fetch, request };
inline constexpr std::array<std::string_view, 3> quota_keys{"producer_byte_rate", "consumer_byte_rate",
                                                            "request_percentage"};
std::optional<quota_kind> quota_key(std::string_view key);

// An entity a quota is set for: a user, a client id, or a user and a client id, each a name or the default.
struct quota_entity
{
    // nullopt: the entity does not name it; an empty optional string inside: the default.
    std::optional<std::optional<std::string>> user, client;

    bool operator==(const quota_entity&) const = default;
    auto operator<=>(const quota_entity&) const = default;
    // `user=<name|<default>>` and `client-id=...`, space-separated and percent-escaped, as the quotas file has it.
    std::string text() const;
    static bool parse(std::string_view text, quota_entity& out);
};

class quota_table
{
public:
    // The quotas file read, `entity key=value...` a line; false with `why` for a line that does not read.
    bool load(std::string_view text, std::string& why);
    std::string save() const;

    void set(const quota_entity& e, quota_kind k, double value);
    void remove(const quota_entity& e, quota_kind k);
    const std::map<quota_entity, std::map<quota_kind, double>>& all() const { return m_quotas; }

    // The bound on `k` for `user` and `client` by Kafka's precedence, most specific first, and the bucket the bound
    // is metered in: a default applies to each user or client on its own.
    struct bound
    {
        double value{0};
        std::string bucket;
    };
    std::optional<bound> resolve(std::string_view user, std::string_view client, quota_kind k) const;

private:
    std::map<quota_entity, std::map<quota_kind, double>> m_quotas;
};

// The rate of one bucket over the last eleven one-second windows, and the throttle Kafka's ClientQuotaManager asks:
// (rate - bound) / bound times the time the windows span, at most their eleven seconds.
class quota_meter
{
public:
    static constexpr int windows = 11;
    // At most this many buckets: past it a new one shares one bucket with every other new one, so a client naming a
    // new client id each request holds no memory for each and still has its rate metered, with theirs.
    static constexpr size_t max_buckets = 100000;
    // `amount` recorded now, and the milliseconds the client is to wait so its rate comes back to `bound`.
    int64_t record(const std::string& bucket, double amount, double bound, int64_t now_ms);
    // Buckets not touched for a minute let go.
    void sweep(int64_t now_ms);
    size_t size() const { return m_buckets.size(); }

private:
    struct bucket
    {
        std::array<double, windows> sum{};
        std::array<int64_t, windows> second{};
        int64_t first_ms{0};
        int64_t last_ms{0};
    };
    std::unordered_map<std::string, bucket> m_buckets;
};

}   // namespace socketley::stream
