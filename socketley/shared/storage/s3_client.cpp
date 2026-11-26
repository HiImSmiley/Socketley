#include "s3_client.h"

#include <algorithm>

#include <ctime>

#include <unistd.h>

#include "s3_sigv4.h"
#include "../http/http_framing.h"
#include "../http/url.h"

namespace socketley::storage
{

namespace
{

// The piece a body read from a file is handed out in, over TLS.
constexpr uint64_t body_piece = 1u << 20;

// The text of the first <name> element of a small answer, empty for none.
std::string element_text(std::string_view xml, std::string_view name)
{
    const std::string open = "<" + std::string(name) + ">", close = "</" + std::string(name) + ">";
    const size_t a = xml.find(open);
    if (a == std::string_view::npos)
        return {};
    const size_t b = xml.find(close, a + open.size());
    return b == std::string_view::npos ? std::string() : std::string(xml.substr(a + open.size(), b - a - open.size()));
}

}   // namespace

s3_client::s3_client(event_loop& loop, file_io& io, hash_pool& resolver, socketley::http_target target,
                     storage_credentials cred, std::string agent, std::string what, unsigned lanes)
    : m_loop(loop), m_target(target), m_cred(std::move(cred)), m_agent(std::move(agent))
{
    m_lanes.resize(std::max(1u, lanes));
    for (auto& l : m_lanes)
        l.peer = std::make_unique<socketley::http_peer>(loop, io, resolver, target, std::string{}, what);
}

bool s3_client::idle() const
{
    for (const auto& l : m_lanes)
        if (l.busy)
            return false;
    return m_reads.empty() && m_queue.empty();
}

s3_client::~s3_client()
{
    *m_alive = false;
}

void s3_client::stop()
{
    m_stopped = true;
    *m_alive = false;
    m_reads.clear();
    m_queue.clear();
    for (auto& l : m_lanes)
        l.peer->stop();
}

void s3_client::tick(std::chrono::steady_clock::time_point now)
{
    for (auto& l : m_lanes)
        l.peer->tick(now);
}

s3_client::result s3_client::of(const socketley::http_answer& a)
{
    result r;
    r.status = a.status;
    r.ok = a.failure.empty() && a.status >= 200 && a.status < 300;
    r.etag = std::string(a.header("etag"));
    r.body = a.body;
    r.head = a.head;
    if (!a.failure.empty())
        r.why = a.failure;
    else if (!r.ok)
    {
        // S3's <Code> and <Message>, where the answer has them.
        const auto tag = [&](std::string_view name) {
            const std::string open = "<" + std::string(name) + ">", close = "</" + std::string(name) + ">";
            const size_t i = a.body.find(open), j = a.body.find(close);
            return i == std::string::npos || j == std::string::npos || j < i
                       ? std::string()
                       : a.body.substr(i + open.size(), j - i - open.size());
        };
        r.why = "status " + std::to_string(a.status);
        if (const std::string code = tag("Code"); !code.empty())
            r.why += " " + code;
        if (const std::string msg = tag("Message"); !msg.empty())
            r.why += ": " + msg;
    }
    return r;
}

void s3_client::enqueue(job j)
{
    if (m_stopped)
        return;
    (j.read ? m_reads : m_queue).push_back(std::move(j));
    next();
}

void s3_client::next()
{
    while (!m_stopped)
    {
        size_t writing = 0;
        lane* free = nullptr;
        for (auto& l : m_lanes)
        {
            writing += l.busy && l.write;
            if (!l.busy && !free)
                free = &l;
        }
        if (!free)
            return;
        const bool write = m_reads.empty();
        if (write && (m_queue.empty() || (m_lanes.size() > 1 && writing + 1 >= m_lanes.size())))
            return;
        std::deque<job>& from = write ? m_queue : m_reads;
        job j = std::move(from.front());
        from.pop_front();
        free->busy = true;
        free->write = write;
        free->peer->exchange(std::move(j.rq), [this, alive = m_alive, free, then = std::move(j.then)](socketley::http_answer a) {
            if (!*alive)
                return;
            free->busy = false;
            then(std::move(a));
            if (*alive)
                next();
        });
    }
}

void s3_client::send(std::string method, const std::string& path, const std::string& query,
                     std::vector<std::pair<std::string, std::string>> headers, std::string body, int answer_secs,
                     size_t max_answer, std::function<void(socketley::http_answer)> then)
{
    job j;
    const bool sized = method == "PUT" || method == "POST" || !body.empty();
    j.rq.head = signed_head(m_target, m_cred, method, path, query, std::move(headers),
                            sized ? static_cast<int64_t>(body.size()) : -1, m_agent);
    j.rq.body = std::move(body);
    j.rq.answer_secs = answer_secs;
    j.rq.max_answer = max_answer;
    j.then = std::move(then);
    j.read = method == "GET" || method == "HEAD";
    enqueue(std::move(j));
}

void s3_client::file_body(socketley::http_request& rq, std::shared_ptr<int> fd, uint64_t off, uint64_t len)
{
    body_from_file(rq, fd, off, len, m_target.tls);
}

void s3_client::put(std::string_view bucket, std::string_view key, std::string body, done_fn done,
                    std::vector<std::pair<std::string, std::string>> headers)
{
    send("PUT", object_path(m_target, bucket, key), {}, std::move(headers), std::move(body), 60, 0,
         [done](socketley::http_answer a) { done(of(a)); });
}

void s3_client::put_file(std::string_view bucket, std::string_view key, std::shared_ptr<int> fd, uint64_t off,
                         uint64_t len, done_fn done, std::vector<std::pair<std::string, std::string>> headers)
{
    const std::string path = object_path(m_target, bucket, key);
    if (len <= part_size)
    {
        job j;
        j.rq.head = signed_head(m_target, m_cred, "PUT", path, {}, std::move(headers), static_cast<int64_t>(len), m_agent);
        file_body(j.rq, fd, off, len);
        j.rq.answer_secs = 120;
        j.then = [done, fd](socketley::http_answer a) { done(of(a)); };
        return enqueue(std::move(j));
    }
    if ((len + part_size - 1) / part_size > max_parts)
    {
        result r;
        r.why = "an object of " + std::to_string(len) + " bytes is past what " + std::to_string(max_parts) +
                " parts of 64 MiB hold";
        return done(r);
    }
    // CreateMultipartUpload, then each part, then CompleteMultipartUpload.
    send("POST", path, "uploads=", std::move(headers), {}, 60, 0,
         [this, alive = m_alive, path, fd, off, len, done](socketley::http_answer a) {
             if (!*alive)
                 return;
             result r = of(a);
             const size_t i = a.body.find("<UploadId>"), j = a.body.find("</UploadId>");
             if (!r.ok || i == std::string::npos || j == std::string::npos || j < i)
             {
                 if (r.ok)
                     r.ok = false, r.why = "the answer to CreateMultipartUpload holds no UploadId";
                 return done(r);
             }
             const std::string upload = a.body.substr(i + 10, j - i - 10);
             upload_parts(path, upload, fd, off, len, std::make_shared<std::vector<std::string>>(), 1, done);
         });
}

void s3_client::upload_parts(std::string path, std::string upload, std::shared_ptr<int> fd, uint64_t off, uint64_t len,
                             std::shared_ptr<std::vector<std::string>> etags, uint32_t part, done_fn done)
{
    std::string id;
    socketley::http::url_encode_to(id, upload, false);
    const uint64_t at = static_cast<uint64_t>(part - 1) * part_size;
    if (at >= len)
    {
        std::string xml = "<CompleteMultipartUpload>";
        for (size_t n = 0; n < etags->size(); ++n)
            xml += "<Part><PartNumber>" + std::to_string(n + 1) + "</PartNumber><ETag>" + (*etags)[n] + "</ETag></Part>";
        xml += "</CompleteMultipartUpload>";
        return send("POST", path, "uploadId=" + id, {{"content-type", "application/xml"}}, std::move(xml), 300, 0,
                    [done](socketley::http_answer a) {
                        result r = of(a);
                        // A 200 may still carry an <Error>, as S3 says of CompleteMultipartUpload.
                        if (r.ok && a.body.find("<Error>") != std::string::npos)
                        {
                            r.ok = false;
                            r.why = "CompleteMultipartUpload answered an error";
                        }
                        done(r);
                    });
    }
    const uint64_t n = std::min(part_size, len - at);
    job j;
    j.rq.head = signed_head(m_target, m_cred, "PUT", path, "partNumber=" + std::to_string(part) + "&uploadId=" + id, {},
                            static_cast<int64_t>(n), m_agent);
    file_body(j.rq, fd, off + at, n);
    j.rq.answer_secs = 120;
    j.then = [this, alive = m_alive, path, upload, fd, off, len, etags, part, done, id](socketley::http_answer a) {
        if (!*alive)
            return;
        result r = of(a);
        if (!r.ok || r.etag.empty())
        {
            if (r.ok)
                r.ok = false, r.why = "a part's answer holds no ETag";
            // The upload let go, so its parts are not kept.
            send("DELETE", path, "uploadId=" + id, {}, {}, 30, 0, [](socketley::http_answer) {});
            return done(r);
        }
        etags->push_back(r.etag);
        upload_parts(path, upload, fd, off, len, etags, part + 1, done);
    };
    enqueue(std::move(j));
}

void s3_client::get(std::string_view bucket, std::string_view key, int64_t from, int64_t len, size_t max_bytes,
                    done_fn done)
{
    std::vector<std::pair<std::string, std::string>> headers;
    if (from > 0 || len >= 0)
        headers.emplace_back("range", "bytes=" + std::to_string(std::max<int64_t>(0, from)) + "-" +
                                          (len >= 0 ? std::to_string(std::max<int64_t>(0, from) + len - 1) : std::string()));
    send("GET", object_path(m_target, bucket, key), {}, std::move(headers), {}, 120, max_bytes + 64 * 1024,
         [done](socketley::http_answer a) { done(of(a)); });
}

void s3_client::head(std::string_view bucket, std::string_view key, done_fn done)
{
    job j;
    j.rq.head = signed_head(m_target, m_cred, "HEAD", object_path(m_target, bucket, key), {}, {}, -1, m_agent);
    j.rq.head_only = true;
    j.rq.answer_secs = 30;
    j.then = [done](socketley::http_answer a) { done(of(a)); };
    enqueue(std::move(j));
}

void s3_client::remove(std::string_view bucket, std::string_view key, done_fn done)
{
    send("DELETE", object_path(m_target, bucket, key), {}, {}, {}, 30, 0,
         [done](socketley::http_answer a) { done(of(a)); });
}

void s3_client::copy(std::string_view bucket, std::string_view from_key, std::string_view to_key, bool move, done_fn done)
{
    std::string source = "/" + std::string(bucket) + "/";
    socketley::http::url_encode_to(source, from_key, true);
    std::vector<std::pair<std::string, std::string>> headers = {{"x-amz-copy-source", source}};
    if (move)
        headers.emplace_back(std::string(move_header), "true");
    const std::string b(bucket), from(from_key);
    send("PUT", object_path(m_target, bucket, to_key), {}, std::move(headers), {}, 300, 0,
         [this, alive = m_alive, b, from, move, done](socketley::http_answer a) {
             if (!*alive)
                 return;
             result r = of(a);
             // A store without the move extension copied: the source goes now.
             if (r.ok && move && !http_token_equals(http_trim_ows(a.header(moved_header)), "true", 4))
                 return remove(b, from, [r, done](result) { done(r); });
             done(r);
         });
}

void s3_client::list(std::string_view bucket, std::string_view prefix, std::string_view token, done_fn done)
{
    std::string q = "list-type=2";
    if (!token.empty())
    {
        q += "&continuation-token=";
        socketley::http::url_encode_to(q, token, false);
    }
    if (!prefix.empty())
    {
        q += "&prefix=";
        socketley::http::url_encode_to(q, prefix, false);
    }
    send("GET", object_path(m_target, bucket, {}), q, {}, {}, 60, 8u << 20,
         [done](socketley::http_answer a) { done(of(a)); });
}

void body_from_file(socketley::http_request& rq, const std::shared_ptr<int>& fd, uint64_t off, uint64_t len, bool tls)
{
    // Without TLS the bytes go from the file to the socket by splice and never pass through this process.
    if (!tls)
    {
        rq.file_fd = *fd;
        rq.file_off = off;
        rq.file_len = len;
        return;
    }
    auto left = std::make_shared<uint64_t>(len);
    auto at = std::make_shared<uint64_t>(off);
    rq.source = [left, at, fd](socketley::http_body_give give)
    {
        if (*left == 0)
        {
            give(true, {});
            return;
        }
        static thread_local std::string piece;
        piece.resize(std::min<uint64_t>(*left, body_piece));
        const ssize_t n = ::pread(*fd, piece.data(), piece.size(), static_cast<off_t>(*at));
        if (n <= 0)
        {
            give(false, {});
            return;
        }
        *at += static_cast<uint64_t>(n);
        *left -= static_cast<uint64_t>(n);
        give(true, std::string_view(piece.data(), static_cast<size_t>(n)));
    };
}

// ─── put_file ───────────────────────────────────────────────────────────────

std::shared_ptr<put_file_op> put_file(socketley::http_peer& peer, put_file_spec spec, std::function<void(put_file_result)> done)
{
    auto op = std::make_shared<put_file_op>(peer, std::move(spec), std::move(done));
    op->start();
    return op;
}

put_file_op::put_file_op(socketley::http_peer& peer, put_file_spec spec, std::function<void(put_file_result)> done)
    : m_peer(peer), m_spec(std::move(spec)), m_done(std::move(done))
{
    // S3 takes at most 10,000 parts of at least 5 MiB, the last excepted.
    m_part = std::max<uint64_t>({m_spec.part_size, 5ull << 20, (m_spec.size + 9999) / 10000});
}

std::string put_file_op::head(std::string_view method, const std::string& query,
                              std::vector<std::pair<std::string, std::string>> headers, int64_t length) const
{
    return signed_head(m_spec.target, m_spec.cred, method, m_spec.path, query, std::move(headers), length, m_spec.agent);
}

void put_file_op::start()
{
    if (m_spec.size > m_spec.multipart_above)
        begin();
    else
        whole();
}

void put_file_op::finish(put_file_result r)
{
    if (m_cancelled)
        return;
    auto done = std::move(m_done);
    m_done = {};
    if (done)
        done(std::move(r));
}

void put_file_op::whole()
{
    auto headers = m_spec.headers;
    headers.insert(headers.end(), m_spec.condition.begin(), m_spec.condition.end());
    socketley::http_request rq;
    rq.head = head("PUT", {}, std::move(headers), static_cast<int64_t>(m_spec.size));
    rq.answer_secs = m_spec.answer_secs;
    body_from_file(rq, m_spec.fd, 0, m_spec.size, m_spec.target.tls);
    auto self = shared_from_this();
    m_peer.exchange(std::move(rq), [self](socketley::http_answer a)
    {
        put_file_result r;
        r.ok = a.status / 100 == 2;
        r.etag = std::string(a.header("etag"));
        r.last = std::move(a);
        self->finish(std::move(r));
    });
}

void put_file_op::begin()
{
    socketley::http_request rq;
    rq.head = head("POST", "uploads=", m_spec.headers, 0);
    rq.answer_secs = m_spec.answer_secs;
    auto self = shared_from_this();
    m_peer.exchange(std::move(rq), [self](socketley::http_answer a)
    {
        if (self->m_cancelled)
            return;
        self->m_upload_id = element_text(a.body, "UploadId");
        if (a.status / 100 != 2 || self->m_upload_id.empty())
        {
            put_file_result r;
            r.last = std::move(a);
            self->finish(std::move(r));
            return;
        }
        self->part();
    });
}

void put_file_op::part()
{
    // A file that changed under the upload would be assembled from two versions of itself.
    if (m_spec.unchanged && !m_spec.unchanged())
    {
        abort_upload();
        put_file_result r;
        r.why = "changed while it was carried";
        finish(std::move(r));
        return;
    }
    const uint64_t n = m_etags.size() + 1;
    const uint64_t off = (n - 1) * m_part;
    const uint64_t len = std::min(m_part, m_spec.size - off);
    std::string query = "partNumber=" + std::to_string(n) + "&uploadId=";
    socketley::http::url_encode_to(query, m_upload_id, false);
    socketley::http_request rq;
    rq.head = head("PUT", query, {}, static_cast<int64_t>(len));
    rq.answer_secs = m_spec.answer_secs;
    body_from_file(rq, m_spec.fd, off, len, m_spec.target.tls);
    auto self = shared_from_this();
    m_peer.exchange(std::move(rq), [self](socketley::http_answer a)
    {
        if (self->m_cancelled)
            return;
        const std::string etag(a.header("etag"));
        if (a.status / 100 != 2 || etag.empty())
        {
            self->abort_upload();
            put_file_result r;
            r.last = std::move(a);
            self->finish(std::move(r));
            return;
        }
        self->m_etags.push_back(etag);
        if (self->m_etags.size() * self->m_part >= self->m_spec.size)
            self->complete();
        else
            self->part();
    });
}

void put_file_op::complete()
{
    std::string xml = "<CompleteMultipartUpload>";
    for (size_t i = 0; i < m_etags.size(); ++i)
        xml += "<Part><PartNumber>" + std::to_string(i + 1) + "</PartNumber><ETag>" + m_etags[i] + "</ETag></Part>";
    xml += "</CompleteMultipartUpload>";
    std::string query = "uploadId=";
    socketley::http::url_encode_to(query, m_upload_id, false);
    auto headers = m_spec.condition;
    headers.emplace_back("content-type", "application/xml");
    socketley::http_request rq;
    rq.head = head("POST", query, std::move(headers), static_cast<int64_t>(xml.size()));
    rq.body = std::move(xml);
    rq.answer_secs = m_spec.answer_secs;
    auto self = shared_from_this();
    m_peer.exchange(std::move(rq), [self](socketley::http_answer a)
    {
        if (self->m_cancelled)
            return;
        put_file_result r;
        // S3 may answer 200 and still say in the body that the upload failed.
        r.ok = a.status / 100 == 2 && a.body.find("<Error>") == std::string::npos;
        if (!r.ok)
            self->abort_upload();
        r.etag = element_text(a.body, "ETag");
        // The XML writes the quotes an ETag has as entities.
        for (size_t q; (q = r.etag.find("&quot;")) != std::string::npos;)
            r.etag.replace(q, 6, "\"");
        r.last = std::move(a);
        self->finish(std::move(r));
    });
}

void put_file_op::abort_upload()
{
    // The parts sent are taken away rather than left to hold space until the endpoint expires them.
    if (m_upload_id.empty() || m_peer.busy())
        return;
    std::string query = "uploadId=";
    socketley::http::url_encode_to(query, m_upload_id, false);
    socketley::http_request rq;
    rq.head = head("DELETE", query, {}, -1);
    m_upload_id.clear();
    m_peer.exchange(std::move(rq), [](socketley::http_answer) {});
}

}   // namespace socketley::storage
