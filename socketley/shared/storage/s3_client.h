#pragma once
// S3 as a client speaks it (H11): one signed request head (SigV4 over UNSIGNED-PAYLOAD, x-amz-security-token where the
// credentials carry one) for every runtime that writes to a storage — sync, a storage's replication, metrics
// archives, the stream's tiered storage — and a client on an http_peer that puts, gets, heads, deletes, copies and
// lists objects, a file past `part_size` put by multipart upload (so an object is not held to one PUT's 5 GiB).
//
// A copy with `move` asks with `x-socketley-move: 1`, the storage runtime's extension that moves the object instead of
// copying it (8.4.2 of the share plan); another S3 ignores the header and copies, and the client then deletes the
// source.
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "storage_target.h"
#include "../http/outbound_http.h"

namespace socketley::storage
{

// The request line and headers of one signed request, ending with the blank line: `headers` beside host, x-amz-date,
// x-amz-content-sha256 (UNSIGNED-PAYLOAD), content-length when `length` is 0 or more, the session token, and the
// authorization; `path` and `query` as they go on the wire.
std::string signed_head(const socketley::http_target& t, const storage_credentials& c, std::string_view method,
                        const std::string& path, const std::string& query,
                        std::vector<std::pair<std::string, std::string>> headers, int64_t length, std::string_view agent);

// "/bucket/key" with the key encoded as S3 signs it (its slashes kept), below the target's own path.
std::string object_path(const socketley::http_target& t, std::string_view bucket, std::string_view key);

std::string amz_date_now();

class s3_client
{
public:
    // A multipart upload's part, and the most parts S3 takes (so objects up to 640 GiB).
    static constexpr uint64_t part_size = 64ull << 20;
    static constexpr uint32_t max_parts = 10000;

    struct result
    {
        bool ok{false};
        int status{0};
        std::string why;
        std::string etag;
        std::string body;
        std::string head;
    };
    using done_fn = std::function<void(result)>;

    // `lanes` connections, each one request at a time: reads (GET, HEAD, a listing) taken before the rest, and with
    // more than one lane one always left to them, so a part of a large upload does not hold a read back.
    s3_client(event_loop& loop, file_io& io, hash_pool& resolver, socketley::http_target target,
              storage_credentials cred, std::string agent, std::string what, unsigned lanes = 1);
    ~s3_client();
    s3_client(const s3_client&) = delete;
    s3_client& operator=(const s3_client&) = delete;

    const socketley::http_target& target() const { return m_target; }
    void set_credentials(storage_credentials c) { m_cred = std::move(c); }

    void put(std::string_view bucket, std::string_view key, std::string body, done_fn done,
             std::vector<std::pair<std::string, std::string>> headers = {});
    // [off, off + len) of the file `fd` (kept open by the caller's shared pointer until `done`): one PUT up to
    // part_size, else a multipart upload, aborted when a part fails.
    void put_file(std::string_view bucket, std::string_view key, std::shared_ptr<int> fd, uint64_t off, uint64_t len,
                  done_fn done, std::vector<std::pair<std::string, std::string>> headers = {});
    // The object, or `len` bytes of it from `from` (len < 0: to its end), into result.body, at most `max_bytes`.
    void get(std::string_view bucket, std::string_view key, int64_t from, int64_t len, size_t max_bytes, done_fn done);
    void head(std::string_view bucket, std::string_view key, done_fn done);
    void remove(std::string_view bucket, std::string_view key, done_fn done);
    void copy(std::string_view bucket, std::string_view from_key, std::string_view to_key, bool move, done_fn done);
    // ListObjectsV2 under `prefix`, its XML in result.body; `token` continues a listing.
    void list(std::string_view bucket, std::string_view prefix, std::string_view token, done_fn done);

    void tick(std::chrono::steady_clock::time_point now);
    void stop();
    bool idle() const;

private:
    struct job
    {
        socketley::http_request rq;
        std::function<void(socketley::http_answer)> then;
        bool read{false};
    };
    struct lane
    {
        std::unique_ptr<socketley::http_peer> peer;
        bool busy{false};
        bool write{false};
    };
    void send(std::string method, const std::string& path, const std::string& query,
              std::vector<std::pair<std::string, std::string>> headers, std::string body, int answer_secs,
              size_t max_answer, std::function<void(socketley::http_answer)> then);
    void enqueue(job j);
    void next();
    void file_body(socketley::http_request& rq, std::shared_ptr<int> fd, uint64_t off, uint64_t len);
    void upload_parts(std::string path, std::string upload, std::shared_ptr<int> fd, uint64_t off, uint64_t len,
                      std::shared_ptr<std::vector<std::string>> etags, uint32_t part, done_fn done);
    static result of(const socketley::http_answer& a);

    event_loop& m_loop;
    socketley::http_target m_target;
    storage_credentials m_cred;
    std::string m_agent;
    std::vector<lane> m_lanes;
    // Reads, and everything else, each in the order asked.
    std::deque<job> m_reads, m_queue;
    bool m_stopped{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::storage
