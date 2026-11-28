#pragma once
// The services the indexes' embedders name, asked on the loop: each service a few connections kept between
// exchanges, the texts of documents sent in batches with retries backing off (a 429's Retry-After heeded), a query's
// sent first and given up at its deadline, and every vector kept in a cache by its embedder's fingerprint and text, so
// the same text is never sent twice.  Addresses of a cloud's metadata service are never connected to.
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../shared/http/outbound_http.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/search/embedder.h"

namespace socketley::search
{

class embed_service
{
public:
    using done_fn = std::function<void(bool ok, std::vector<std::vector<float>> vectors, std::string why)>;

    // At most this many connections to one service, and texts' vectors kept in the cache up to this many bytes.
    static constexpr size_t max_peers = 4;
    static constexpr size_t cache_bytes = 64u << 20;
    // A document batch is tried this often before it fails; a query once.
    static constexpr int max_tries = 6;

    embed_service(event_loop& loop, file_io& io, io_handler* owner, std::string what);
    ~embed_service();

    // The vectors of `texts` (no more than c.batch_limit()), from the cache where it holds them all, to `done`, which
    // may run before this returns; a query goes before documents and fails at `deadline` (steady clock), a document
    // batch is tried again with backoff.
    void embed(const embedder_config& c, std::vector<std::string> texts, bool query,
               std::chrono::steady_clock::time_point deadline, done_fn done);
    // The vector the cache holds for `text` under the embedder, null where it holds none.
    const std::vector<float>* cached(const embedder_config& c, std::string_view text);

    bool owns(const io_request* r) const { return r == &m_timer_req; }
    void on_timer();
    void stop();

    struct figures
    {
        uint64_t requests{0}, failures{0}, retries{0}, refused{0};
        uint64_t texts{0}, cache_hits{0}, cache_misses{0};
        uint64_t queries_late{0};
    };
    const figures& fig() const { return m_fig; }
    size_t cache_size() const { return m_cache_bytes; }

private:
    struct job
    {
        std::vector<std::string> texts;
        bool query{false};
        std::chrono::steady_clock::time_point deadline{};
        int tries{0};
        // Shared with the exchange, so a query answered at its deadline is not answered again when the service is.
        std::shared_ptr<bool> answered{std::make_shared<bool>(false)};
        done_fn done;
    };
    struct client
    {
        embedder_config c;
        http_target target;
        std::vector<std::unique_ptr<http_peer>> peers;
        std::deque<std::shared_ptr<job>> queue;
        std::vector<std::shared_ptr<job>> flying;
        std::chrono::steady_clock::time_point backoff_until{};
        int failures_in_row{0};
        std::string refusal;   // a URL that cannot be sent to
    };

    client& client_of(const embedder_config& c);
    void dispatch(client& cl);
    void send(client& cl, http_peer& peer, std::shared_ptr<job> j);
    void answered(client& cl, std::shared_ptr<job> j, http_answer a);
    void give(job& j, bool ok, std::vector<std::vector<float>> v, std::string why);
    void remember(const embedder_config& c, const std::string& text, const std::vector<float>& v);
    void arm_timer();

    event_loop& m_loop;
    file_io& m_io;
    io_handler* m_owner;
    std::string m_what;
    hash_pool m_resolver{1};
    bool m_resolver_attached{false};
    bool m_stopped{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::map<std::string, std::unique_ptr<client>> m_clients;
    // The cache, newest first, by embed_tag() of the fingerprint and the text.
    std::list<std::pair<std::string, std::vector<float>>> m_lru;
    std::unordered_map<std::string, std::list<std::pair<std::string, std::vector<float>>>::iterator> m_cache;
    size_t m_cache_bytes{0};
    io_request m_timer_req{};
    struct __kernel_timespec m_timer_ts{};
    bool m_timer_armed{false};
    figures m_fig;
};

}   // namespace socketley::search
