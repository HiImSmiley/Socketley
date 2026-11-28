#include "search_archive.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <ctime>
#include <vector>

#include "../sync/sync_run.h"
#include "../../shared/http/http_url.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/storage/s3_sigv4.h"
#include "../../shared/util/logging.h"

namespace socketley::search
{

namespace
{

constexpr size_t body_piece = 256u << 10;

std::string amz_date_now()
{
    char buf[32];
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&t, &tm);
    std::strftime(buf, sizeof buf, "%Y%m%dT%H%M%SZ", &tm);
    return buf;
}

}   // namespace

archive_bucket::archive_bucket(event_loop& loop, file_io& io, hash_pool& resolver, std::string owner)
    : m_loop(loop), m_io(io), m_resolver(resolver), m_owner(std::move(owner))
{
}

archive_bucket::~archive_bucket() { stop(); }

bool archive_bucket::configure(std::string_view url, std::string credentials, std::string& why)
{
    socketley::http_target t;
    if (!socketley::parse_http_url(url, t, why))
        return false;
    std::string_view path = t.path;
    while (path.starts_with('/'))
        path.remove_prefix(1);
    while (path.ends_with('/'))
        path.remove_suffix(1);
    const size_t slash = path.find('/');
    m_bucket.assign(path.substr(0, slash));
    m_prefix = slash == std::string_view::npos ? std::string() : std::string(path.substr(slash + 1)) + "/";
    if (m_bucket.empty())
        return why = std::string(url) + " names no bucket: http[s]://host/bucket[/prefix]", false;
    m_credentials = std::move(credentials);
    m_peer = std::make_unique<socketley::http_peer>(m_loop, m_io, m_resolver, t, std::string{},
                                                    "search " + m_owner + ": the archive");
    return true;
}

void archive_bucket::stop()
{
    *m_alive = false;
    if (m_peer)
        m_peer->stop();
    m_running = false;
    m_jobs.clear();
}

void archive_bucket::tick()
{
    if (m_peer && m_running)
        m_peer->tick(std::chrono::steady_clock::now());
}

void archive_bucket::put(std::string key, std::string path, put_done done)
{
    job j;
    j.put = true;
    j.key = std::move(key);
    j.path = std::move(path);
    j.on_put = std::move(done);
    m_jobs.push_back(std::move(j));
    next();
}

void archive_bucket::get(std::string key, size_t max, get_done done)
{
    job j;
    j.put = false;
    j.key = std::move(key);
    j.max = max;
    j.on_get = std::move(done);
    m_jobs.push_back(std::move(j));
    next();
}

std::string archive_bucket::head_for(const std::string& method, const std::string& key, uint64_t len,
                                     std::string& why) const
{
    socketley::sync::sync_credentials cred;
    if (!socketley::sync::read_sync_credentials(m_credentials, cred, why))
        return {};
    const std::string path = "/" + m_bucket + "/" + m_prefix + key;
    const std::string date = amz_date_now();
    std::vector<std::pair<std::string, std::string>> headers = {
        {"host", m_peer->target().authority()}, {"x-amz-date", date}, {"x-amz-content-sha256", "UNSIGNED-PAYLOAD"}};
    if (method == "PUT")
        headers.push_back({"content-length", std::to_string(len)});
    std::vector<socketley::s3::header_field> fields;
    for (const auto& [n, v] : headers)
        fields.push_back({n, v});
    if (!cred.session_token.empty())
        fields.push_back({"x-amz-security-token", cred.session_token});
    socketley::s3::sign_input in;
    in.method = method;
    in.raw_path = path;
    in.headers = fields;
    in.payload_hash = "UNSIGNED-PAYLOAD";
    in.access_key = cred.access_key;
    in.secret = cred.secret;
    in.region = cred.region;
    in.amz_date = date;
    std::string head = method + " " + path + " HTTP/1.1\r\n";
    for (const auto& [n, v] : headers)
        head += n + ": " + v + "\r\n";
    if (!cred.session_token.empty())
        head += "x-amz-security-token: " + cred.session_token + "\r\n";
    return head + "authorization: " + socketley::s3::sign(in) + "\r\nuser-agent: socketley-search\r\n\r\n";
}

void archive_bucket::next()
{
    if (m_running || m_jobs.empty() || !m_peer)
        return;
    job j = std::move(m_jobs.front());
    m_jobs.pop_front();
    std::string why;
    socketley::http_request rq;
    rq.answer_secs = 120;
    std::shared_ptr<int> file;
    uint64_t len = 0;
    if (j.put)
    {
        const int fd = ::open(j.path.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat st{};
        if (fd < 0 || ::fstat(fd, &st) != 0)
        {
            if (fd >= 0)
                ::close(fd);
            ++m_f.failures;
            j.on_put(false, j.path + " cannot be read");
            return next();
        }
        event_loop* loop = &m_loop;
        file = std::shared_ptr<int>(new int(fd), [loop](int* p) {
            loop->close_fd(*p);
            delete p;
        });
        len = static_cast<uint64_t>(st.st_size);
        rq.head = head_for("PUT", j.key, len, why);
        if (!m_peer->target().tls)
        {
            rq.file_fd = *file;
            rq.file_off = 0;
            rq.file_len = len;
        }
        else
        {
            auto at = std::make_shared<uint64_t>(0);
            // Each piece read through the ring, so a segment file gone cold does not hold the loop.
            rq.source = [io = &m_io, alive = m_alive, file, at, len](socketley::http_body_give give) {
                if (*at >= len)
                    return give(true, {});
                auto piece = std::make_shared<std::string>(std::min<uint64_t>(len - *at, body_piece), '\0');
                if (!io->pread(*file, piece->data(), static_cast<uint32_t>(piece->size()), *at,
                               [alive, file, at, piece, give](int64_t n) {
                                   if (!*alive)
                                       return;
                                   if (n <= 0)
                                       return give(false, {});
                                   *at += static_cast<uint64_t>(n);
                                   give(true, std::string_view(piece->data(), static_cast<size_t>(n)));
                               }))
                    give(false, {});
            };
        }
    }
    else
    {
        rq.head = head_for("GET", j.key, 0, why);
        rq.max_answer = j.max + 64 * 1024;
    }
    if (rq.head.empty())
    {
        ++m_f.failures;
        why = "the archive's credentials do not read: " + why;
        if (j.put)
            j.on_put(false, why);
        else
            j.on_get(false, {}, why);
        return next();
    }
    m_running = true;
    std::weak_ptr<bool> alive = m_alive;
    m_peer->exchange(std::move(rq), [this, alive, file, len, j = std::move(j)](socketley::http_answer a) mutable {
        const auto held = alive.lock();
        if (!held || !*held)
            return;
        m_running = false;
        const bool ok = a.failure.empty() && a.status >= 200 && a.status < 300;
        const std::string why = ok ? std::string() : a.failure.empty() ? "HTTP " + std::to_string(a.status) : a.failure;
        if (!ok)
            ++m_f.failures;
        else if (j.put)
        {
            ++m_f.put;
            m_f.put_bytes += len;
        }
        else
            ++m_f.got;
        if (j.put)
            j.on_put(ok, why);
        else
            j.on_get(ok, ok ? std::move(a.body) : std::string(), why);
        next();
    });
}

}   // namespace socketley::search
