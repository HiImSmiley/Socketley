#pragma once
// The S3 bucket a search runtime keeps its indexes' files in (--archive, --archive-credentials, a metrics runtime's
// names and form): files put and got one at a time on one connection, each signed with the credentials file read
// again at every exchange.
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "../../shared/http/outbound_http.h"

namespace socketley::search
{

class archive_bucket
{
public:
    struct figures
    {
        uint64_t put{0}, put_bytes{0}, got{0}, failures{0};
    };
    using put_done = std::function<void(bool ok, std::string why)>;
    using get_done = std::function<void(bool ok, std::string body, std::string why)>;

    archive_bucket(event_loop& loop, file_io& io, hash_pool& resolver, std::string owner);
    ~archive_bucket();

    // `url` http[s]://host[:port]/bucket[/prefix]; false with `why` when it names no bucket.
    bool configure(std::string_view url, std::string credentials, std::string& why);
    // The file at `path` put as `key` (under the prefix); `done` told once.
    void put(std::string key, std::string path, put_done done);
    // The object `key` got whole, at most `max` bytes.
    void get(std::string key, size_t max, get_done done);
    void tick();
    void stop();
    bool busy() const { return m_running || !m_jobs.empty(); }
    const figures& fig() const { return m_f; }

private:
    struct job
    {
        bool put{true};
        std::string key, path;
        size_t max{0};
        put_done on_put;
        get_done on_get;
    };
    void next();
    std::string head_for(const std::string& method, const std::string& key, uint64_t len, std::string& why) const;

    event_loop& m_loop;
    file_io& m_io;
    hash_pool& m_resolver;
    std::string m_owner;
    std::unique_ptr<socketley::http_peer> m_peer;
    std::string m_bucket, m_prefix, m_credentials;
    std::deque<job> m_jobs;
    bool m_running{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    figures m_f;
};

}   // namespace socketley::search
