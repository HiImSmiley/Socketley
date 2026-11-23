#include "s3_client.h"

#include <ctime>

#include <unistd.h>

#include "s3_sigv4.h"
#include "../http/url.h"

namespace socketley::storage
{

std::string amz_date_now()
{
    const std::time_t now = std::time(nullptr);
    struct tm tm{};
    ::gmtime_r(&now, &tm);
    char buf[17];
    std::strftime(buf, sizeof(buf), "%Y%m%dT%H%M%SZ", &tm);
    return buf;
}

std::string signed_head(const socketley::http_target& t, const storage_credentials& c, std::string_view method,
                        const std::string& path, const std::string& query,
                        std::vector<std::pair<std::string, std::string>> headers, int64_t length, std::string_view agent)
{
    const std::string date = amz_date_now();
    headers.emplace_back("host", t.authority());
    headers.emplace_back("x-amz-date", date);
    headers.emplace_back("x-amz-content-sha256", "UNSIGNED-PAYLOAD");
    if (length >= 0)
        headers.emplace_back("content-length", std::to_string(length));
    if (!c.session_token.empty())
        headers.emplace_back("x-amz-security-token", c.session_token);
    std::vector<s3::header_field> fields;
    fields.reserve(headers.size());
    for (const auto& [n, v] : headers)
        fields.push_back({n, v});
    s3::sign_input in;
    in.method = method;
    in.raw_path = path;
    in.raw_query = query;
    in.headers = fields;
    in.payload_hash = "UNSIGNED-PAYLOAD";
    in.access_key = c.access_key;
    in.secret = c.secret;
    in.region = c.region;
    in.amz_date = date;
    std::string head(method);
    head += " " + path + (query.empty() ? "" : "?" + query) + " HTTP/1.1\r\n";
    for (const auto& [n, v] : headers)
        head += n + ": " + v + "\r\n";
    head += "authorization: " + s3::sign(in) + "\r\nconnection: keep-alive\r\nuser-agent: ";
    head += agent;
    head += "\r\n\r\n";
    return head;
}

std::string object_path(const socketley::http_target& t, std::string_view bucket, std::string_view key)
{
    std::string p = t.path;
    while (!p.empty() && p.back() == '/')
        p.pop_back();
    p += "/";
    p += bucket;
    if (!key.empty())
    {
        p += "/";
        socketley::http::url_encode_to(p, key, true);
    }
    return p;
}

s3_client::s3_client(event_loop& loop, file_io& io, hash_pool& resolver, socketley::http_target target,
                     storage_credentials cred, std::string agent, std::string what)
    : m_loop(loop), m_target(target), m_cred(std::move(cred)), m_agent(std::move(agent)),
      m_peer(std::make_unique<socketley::http_peer>(loop, io, resolver, std::move(target), std::string{}, std::move(what)))
{
}

s3_client::~s3_client()
{
    *m_alive = false;
}

void s3_client::stop()
{
    m_stopped = true;
    *m_alive = false;
    m_queue.clear();
    if (m_peer)
        m_peer->stop();
}

void s3_client::tick(std::chrono::steady_clock::time_point now)
{
    if (m_peer)
        m_peer->tick(now);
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
    m_queue.push_back(std::move(j));
    next();
}

void s3_client::next()
{
    if (m_busy || m_queue.empty() || m_stopped)
        return;
    m_busy = true;
    job j = std::move(m_queue.front());
    m_queue.pop_front();
    m_peer->exchange(std::move(j.rq), [this, alive = m_alive, then = std::move(j.then)](socketley::http_answer a) {
        if (!*alive)
            return;
        m_busy = false;
        then(std::move(a));
        if (*alive)
            next();
    });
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
    enqueue(std::move(j));
}

void s3_client::file_body(socketley::http_request& rq, std::shared_ptr<int> fd, uint64_t off, uint64_t len)
{
    // Without TLS the bytes go from the file to the socket by sendfile; over TLS a piece at a time.
    if (!m_target.tls)
    {
        rq.file_fd = *fd;
        rq.file_off = off;
        rq.file_len = len;
        return;
    }
    auto at = std::make_shared<uint64_t>(0);
    rq.source = [fd, at, off, len](socketley::http_body_give give) {
        if (*at >= len)
            return give(true, {});
        static thread_local std::string piece;
        piece.resize(std::min<uint64_t>(len - *at, 1u << 20));
        const ssize_t n = ::pread(*fd, piece.data(), piece.size(), static_cast<off_t>(off + *at));
        if (n <= 0)
            return give(false, {});
        *at += static_cast<uint64_t>(n);
        give(true, std::string_view(piece.data(), static_cast<size_t>(n)));
    };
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
        headers.emplace_back("x-socketley-move", "1");
    const std::string b(bucket), from(from_key);
    send("PUT", object_path(m_target, bucket, to_key), {}, std::move(headers), {}, 300, 0,
         [this, alive = m_alive, b, from, move, done](socketley::http_answer a) {
             if (!*alive)
                 return;
             result r = of(a);
             // A store without the move extension copied: the source goes now.
             if (r.ok && move && a.header("x-socketley-moved") != "1")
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

}   // namespace socketley::storage
