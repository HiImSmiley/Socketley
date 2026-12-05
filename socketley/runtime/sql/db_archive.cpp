#include "db_archive.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iterator>

#include "db_checkpoint.h"
#include "db_storage.h"
#include "db_wal.h"
#include "../../shared/http/http_url.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/logging.h"

namespace socketley::sql::db
{

namespace
{

// The open segment's durable part is uploaded again at most this often while it grows.
constexpr int64_t partial_every_ms = 10'000;
// A failed upload is tried again after this long.
constexpr int64_t retry_ms = 5'000;
// A restore reads a page file this much at a time.
constexpr uint64_t restore_piece = 32ull << 20;

int64_t now_ms()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

uint64_t wall_us()
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<microseconds>(system_clock::now().time_since_epoch()).count());
}

// A base's label: its wall clock in microseconds, twenty digits, so names sort as times do.
std::string label_of(uint64_t us)
{
    char b[24];
    std::snprintf(b, sizeof b, "%020llu", static_cast<unsigned long long>(us));
    return b;
}

bool number(std::string_view s, uint64_t& v)
{
    const auto r = std::from_chars(s.data(), s.data() + s.size(), v);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size() && !s.empty();
}

// What a refused request says: the client's reason, else the HTTP status.
std::string failure(const socketley::storage::s3_client::result& r)
{
    return r.why.empty() ? "HTTP " + std::to_string(r.status) : r.why;
}

// The descriptor closed through the loop, which holds it while a splice the ring has not reported still names it.
std::shared_ptr<int> held_fd(event_loop& loop, int fd)
{
    event_loop* l = &loop;
    return std::shared_ptr<int>(new int(fd), [l](int* p) {
        l->close_fd(*p);
        delete p;
    });
}

bool write_all(int fd, const char* p, size_t n, uint64_t at)
{
    while (n)
    {
        const ssize_t w = ::pwrite(fd, p, n, static_cast<off_t>(at));
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return false;
        p += w;
        n -= static_cast<size_t>(w);
        at += static_cast<uint64_t>(w);
    }
    return true;
}

// ListObjectsV2's keys with their sizes (0 where it gives none) and its continuation token.
void parse_listing(std::string_view xml, std::vector<std::pair<std::string, uint64_t>>& keys, std::string& token)
{
    token.clear();
    for (size_t at = 0;;)
    {
        const size_t i = xml.find("<Key>", at);
        if (i == std::string_view::npos)
            break;
        const size_t j = xml.find("</Key>", i);
        if (j == std::string_view::npos)
            break;
        uint64_t size = 0;
        const size_t end = std::min(xml.find("</Contents>", j), xml.find("<Key>", j));
        if (const size_t z = xml.find("<Size>", j); z < end)
            if (const size_t y = xml.find("</Size>", z); y < end)
                if (std::from_chars(xml.data() + z + 6, xml.data() + y, size).ec != std::errc{})
                    size = 0;
        keys.emplace_back(xml.substr(i + 5, j - i - 5), size);
        at = j;
    }
    if (const size_t i = xml.find("<NextContinuationToken>"); i != std::string_view::npos)
        if (const size_t j = xml.find("</NextContinuationToken>", i); j != std::string_view::npos)
            token.assign(xml.substr(i + 23, j - i - 23));
}

bool read_credentials(const std::string& path, socketley::storage::storage_credentials& out, std::string& why)
{
    out = {};
    return path.empty() || socketley::storage::read_storage_credentials(path, out, why);
}

}   // namespace

std::string encode_base_done(const base_done& d)
{
    return "socketley sql base 1\nlsn " + std::to_string(d.lsn) + "\nwall_us " + std::to_string(d.wall_us) +
           "\ndata_bytes " + std::to_string(d.data_bytes) + "\ncontrol " + socketley::hex_encode(d.control) + "\n";
}

bool decode_base_done(std::string_view text, base_done& out)
{
    out = {};
    bool head = false, lsn = false, wall = false, bytes = false, ctl = false;
    for (size_t at = 0; at < text.size();)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        const std::string_view line = text.substr(at, nl - at);
        at = nl + 1;
        const size_t sp = line.find(' ');
        const std::string_view k = line.substr(0, sp);
        const std::string_view v = sp == std::string_view::npos ? std::string_view{} : line.substr(sp + 1);
        if (line == "socketley sql base 1")
            head = true;
        else if (k == "lsn")
            lsn = number(v, out.lsn);
        else if (k == "wall_us")
            wall = number(v, out.wall_us);
        else if (k == "data_bytes")
            bytes = number(v, out.data_bytes);
        else if (k == "control")
            ctl = socketley::hex_decode(v, out.control);
    }
    control c;
    std::string why;
    return head && lsn && wall && bytes && ctl && decode_control(out.control, c, why) && c.at.lsn == out.lsn;
}

bool parse_archive_url(std::string_view url, archive_place& out, std::string& why)
{
    out = {};
    if (!socketley::parse_http_url(url, out.target, why))
        return false;
    std::string_view path = out.target.path;
    while (path.starts_with('/'))
        path.remove_prefix(1);
    while (path.ends_with('/'))
        path.remove_suffix(1);
    const size_t slash = path.find('/');
    out.bucket.assign(path.substr(0, slash));
    if (slash != std::string_view::npos)
        out.prefix = std::string(path.substr(slash + 1)) + "/";
    out.target.path.clear();
    if (out.bucket.empty())
        return why = std::string(url) + " names no bucket: http[s]://host/bucket[/prefix]", false;
    return true;
}

// ── archive ─────────────────────────────────────────────────────────────────

archive::archive(event_loop& loop, socketley::file_io& io, socketley::hash_pool& resolver, std::string owner)
    : m_loop(loop), m_io(io), m_resolver(resolver), m_owner(std::move(owner))
{
}

archive::~archive() { stop(); }

bool archive::configure(std::string_view url, std::string credentials, std::string& why)
{
    if (!parse_archive_url(url, m_place, why))
        return false;
    m_credentials = std::move(credentials);
    socketley::storage::storage_credentials cred;
    if (!read_credentials(m_credentials, cred, why))
        return false;
    m_client = std::make_unique<socketley::storage::s3_client>(m_loop, m_io, m_resolver, m_place.target, cred,
                                                               "socketley-sql", "sql " + m_owner + ": the archive");
    return true;
}

void archive::stop()
{
    *m_alive = false;
    if (m_client)
        m_client->stop();
}

bool archive::credentials()
{
    socketley::storage::storage_credentials cred;
    std::string why;
    if (!read_credentials(m_credentials, cred, why))
    {
        if (!m_said)
            LOG_WARN(("sql " + m_owner + ": the archive's credentials do not read: " + why).c_str());
        m_said = true;
        return false;
    }
    m_client->set_credentials(std::move(cred));
    return true;
}

bool archive::busy() const
{
    return std::ranges::any_of(m_engines, [](const auto& e) { return e.second.uploading || e.second.base_running; });
}

void archive::load(engine& e, disk_store& st)
{
    e.loaded = true;
    std::string text;
    bool any = false;
    if (socketley::read_file(st.dir() + "/archive", text, {.missing_ok = true}))
        for (size_t at = 0; at < text.size();)
        {
            const size_t nl = std::min(text.find('\n', at), text.size());
            const std::string_view line = std::string_view(text).substr(at, nl - at);
            at = nl + 1;
            if (line.starts_with("archived_end ") && number(line.substr(13), e.archived_end))
                any = true;
            else if (line.starts_with("base "))
                e.base = std::string(line.substr(5));
        }
    // A first start of the archive goes on from the oldest segment there; the base taken first covers what went before.
    if (!any)
    {
        const std::vector<uint64_t> segs = wal::segments(st.log().dir());
        e.archived_end = segs.empty() ? st.log().open_start() : segs.front();
    }
}

void archive::save(const std::string& dir, const engine& e) const
{
    std::string why;
    if (!socketley::replace_file(dir + "/archive",
                                 "archived_end " + std::to_string(e.archived_end) + "\nbase " + e.base + "\n",
                                 socketley::durability::data, &why))
        LOG_WARN(("sql " + m_owner + ": " + dir + "/archive could not be written: " + why).c_str());
}

void archive::ask_base(const std::string& key)
{
    m_engines[key].base_asked = true;
}

void archive::keep_only(const std::set<std::string>& live)
{
    std::erase_if(m_engines, [&](const auto& e) { return !live.count(e.first); });
    std::erase_if(m_dirs, [&](const auto& d) { return !live.count(d.first); });
}

void archive::tick(const std::string& key, disk_store& st)
{
    if (!m_client)
        return;
    m_client->tick(std::chrono::steady_clock::now());
    engine& e = m_engines[key];
    m_dirs[key] = st.dir();
    if (!e.loaded)
        load(e, st);
    if (e.release)
    {
        e.release = false;
        st.release_checkpoints();
    }
    // The log keeps what the bucket does not hold yet.
    st.log().keep_from(e.archived_end);
    if (!st.broken().empty())
        return;
    const int64_t now = now_ms();
    if (now < e.retry_at_ms)
        return;
    if (!e.base_running && (e.base.empty() || e.base_asked))
    {
        if (!credentials())
            return;
        start_base(key, e, st);
    }
    if (e.uploading)
        return;
    const std::vector<uint64_t> segs = wal::segments(st.log().dir());
    const uint64_t open = st.log().open_start();
    for (size_t i = 0; i < segs.size(); ++i)
    {
        if (segs[i] < e.archived_end || segs[i] >= open)
            continue;
        // Whole: from its header to where the next one begins.
        const uint64_t next = i + 1 < segs.size() ? segs[i + 1] : open;
        if (!credentials())
            return;
        upload_segment(key, e, st, segs[i], wal::header_bytes + (next - segs[i]), next, true);
        return;
    }
    // The open one's durable part, once it grew and no more often than every ten seconds.
    const uint64_t durable = st.log().durable();
    if (durable > open && durable > e.partial_sent && e.archived_end >= open && now >= e.partial_at_ms)
    {
        if (!credentials())
            return;
        upload_segment(key, e, st, open, wal::header_bytes + (durable - open), durable, false);
    }
}

void archive::upload_segment(const std::string& key, engine& e, disk_store& st, uint64_t start, uint64_t length,
                             uint64_t upto, bool whole)
{
    const std::string name = wal::segment_name(start);
    const int fd = ::open((st.log().dir() + "/" + name).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        e.error = st.log().dir() + "/" + name + ": " + std::strerror(errno);
        e.retry_at_ms = now_ms() + retry_ms;
        return;
    }
    e.uploading = true;
    m_client->put_file(m_place.bucket, object(key, "wal/" + name), held_fd(m_loop, fd), 0, length,
                       [this, alive = m_alive, key, upto, whole, name](socketley::storage::s3_client::result r) {
                           if (!*alive)
                               return;
                           const auto it = m_engines.find(key);
                           if (it == m_engines.end())
                               return;
                           engine& e = it->second;
                           e.uploading = false;
                           if (!r.ok)
                           {
                               if (e.error.empty())
                                   LOG_WARN(("sql " + m_owner + ": the archive did not take " + key + "/wal/" + name +
                                             ": " + failure(r) +
                                             "; tried again")
                                                .c_str());
                               e.error = failure(r);
                               e.retry_at_ms = now_ms() + retry_ms;
                               return;
                           }
                           e.error.clear();
                           if (whole)
                           {
                               e.archived_end = upto;
                               if (const auto d = m_dirs.find(key); d != m_dirs.end())
                                   save(d->second, e);
                           }
                           else
                           {
                               e.partial_sent = upto;
                               e.partial_at_ms = now_ms() + partial_every_ms;
                           }
                       });
}

void archive::start_base(const std::string& key, engine& e, disk_store& st)
{
    e.base_asked = false;
    e.base_running = true;
    const std::string dir = st.dir();
    // The store runs this itself, so it is there to be held; its pages stay as the checkpoint left them until released.
    st.checkpoint_after([this, alive = m_alive, key, dir, s = &st](bool ok) {
        if (!*alive)
            return;
        const auto it = m_engines.find(key);
        if (it == m_engines.end())
            return;
        engine& e = it->second;
        const auto failed = [&](std::string why, bool held) {
            e.base_running = false;
            e.base_failed = true;
            e.release = held;
            e.error = std::move(why);
            e.retry_at_ms = now_ms() + retry_ms;
            LOG_WARN(("sql " + m_owner + ": a base backup of " + key + " failed: " + e.error).c_str());
        };
        if (!ok)
            return failed("the checkpoint before it failed", false);
        s->hold_checkpoints();
        base_done d;
        std::string why;
        control c;
        if (!socketley::read_file(dir + "/control", d.control, {}, &why) || !decode_control(d.control, c, why))
            return failed(dir + "/control: " + why, true);
        d.lsn = c.at.lsn;
        d.wall_us = wall_us();
        const int fd = ::open((dir + "/data").c_str(), O_RDONLY | O_CLOEXEC);
        struct stat stt{};
        if (fd < 0 || ::fstat(fd, &stt) != 0)
        {
            const std::string why = std::strerror(errno);
            if (fd >= 0)
                ::close(fd);
            return failed(dir + "/data: " + why, true);
        }
        // The pages the checkpoint's file holds; free ones at its end may never have been written.
        d.data_bytes = std::min<uint64_t>(static_cast<uint64_t>(stt.st_size), uint64_t(c.file_pages) * page_size);
        const std::string label = label_of(d.wall_us);
        m_client->put_file(
            m_place.bucket, object(key, "base/" + label + "/data"), held_fd(m_loop, fd), 0, d.data_bytes,
            [this, alive, key, label, d](socketley::storage::s3_client::result r) {
                if (!*alive)
                    return;
                const auto it = m_engines.find(key);
                if (it == m_engines.end())
                    return;
                if (!r.ok)
                {
                    engine& e = it->second;
                    e.base_running = false;
                    e.base_failed = true;
                    e.release = true;
                    e.error = "its page file: " + failure(r);
                    e.retry_at_ms = now_ms() + retry_ms;
                    LOG_WARN(("sql " + m_owner + ": a base backup of " + key + " failed: " + e.error).c_str());
                    return;
                }
                // `done` last: a base cut short before it is none.
                m_client->put(m_place.bucket, object(key, "base/" + label + "/done"), encode_base_done(d),
                              [this, alive, key, label](socketley::storage::s3_client::result r) {
                                  if (!*alive)
                                      return;
                                  const auto it = m_engines.find(key);
                                  if (it == m_engines.end())
                                      return;
                                  engine& e = it->second;
                                  e.base_running = false;
                                  e.release = true;
                                  if (!r.ok)
                                  {
                                      e.base_failed = true;
                                      e.error = "its done: " + failure(r);
                                      e.retry_at_ms = now_ms() + retry_ms;
                                      return;
                                  }
                                  e.error.clear();
                                  e.base_failed = false;
                                  e.base = label;
                                  ++e.bases;
                                  if (const auto dd = m_dirs.find(key); dd != m_dirs.end())
                                      save(dd->second, e);
                              });
            });
    });
}

std::string archive::row(const std::string& key, disk_store& st) const
{
    const uint64_t durable = st.log().durable();
    const auto it = m_engines.find(key);
    if (it == m_engines.end())
        return key + "\t-\tnone\t0\t" + std::to_string(durable) + "\t-\n";
    const engine& e = it->second;
    const uint64_t open = st.log().open_start();
    // Archived to: the complete segments, and the open one's part once those are all there.
    const uint64_t to = e.archived_end >= open ? std::max({e.archived_end, e.partial_sent, open}) : e.archived_end;
    const char* state = e.base_running ? "running" : e.base_failed ? "failed" : e.base.empty() ? "none" : "done";
    return key + "\t" + (e.base.empty() ? "-" : e.base) + "\t" + state + "\t" + std::to_string(to) + "\t" +
           std::to_string(durable) + "\t" + (e.error.empty() ? "-" : e.error) + "\n";
}

// ── restore ─────────────────────────────────────────────────────────────────

restore::restore(event_loop& loop, socketley::file_io& io, socketley::hash_pool& resolver, std::string owner)
    : m_loop(loop), m_io(io), m_resolver(resolver), m_owner(std::move(owner))
{
}

restore::~restore()
{
    *m_alive = false;
    if (m_client)
        m_client->stop();
}

void restore::start(std::string_view url, const std::string& credentials, uint64_t at_us, std::string dir,
                    std::function<void(bool, std::string)> done)
{
    m_done = std::move(done);
    m_at = at_us;
    m_dir = std::move(dir);
    std::string why;
    socketley::storage::storage_credentials cred;
    if (!parse_archive_url(url, m_place, why) || !read_credentials(credentials, cred, why))
        return finish(false, why);
    m_client = std::make_unique<socketley::storage::s3_client>(m_loop, m_io, m_resolver, m_place.target, cred,
                                                               "socketley-sql", "sql " + m_owner + ": the restore");
    m_step = "listing the archive";
    auto keys = std::make_shared<std::vector<std::pair<std::string, uint64_t>>>();
    auto page = std::make_shared<std::function<void(std::string)>>();
    *page = [this, alive = m_alive, keys, page](std::string token) {
        using result = socketley::storage::s3_client::result;
        m_client->list(m_place.bucket, m_place.prefix, token, [this, alive, keys, page](result r) {
            if (!*alive)
            {
                *page = nullptr;
                return;
            }
            if (!r.ok)
            {
                *page = nullptr;
                return finish(false, "the archive could not be listed: " +
                                         failure(r));
            }
            std::string next;
            parse_listing(r.body, *keys, next);
            if (!next.empty())
                return (*page)(next);
            *page = nullptr;
            listed(*keys);
        });
    };
    (*page)("");
}

void restore::listed(const std::vector<std::pair<std::string, uint64_t>>& keys)
{
    // Each database's whole bases (their labels are wall clocks) and segments.
    std::map<std::string, std::vector<uint64_t>> bases, segs;
    std::map<std::string, std::map<uint64_t, uint64_t>> seg_bytes;
    for (const auto& [key, size] : keys)
    {
        std::string_view k = key;
        if (!k.starts_with(m_place.prefix))
            continue;
        k.remove_prefix(m_place.prefix.size());
        if (const size_t b = k.find("/base/"); b != std::string_view::npos && k.ends_with("/done"))
        {
            uint64_t label = 0;
            if (number(k.substr(b + 6, k.size() - b - 6 - 5), label))
                bases[std::string(k.substr(0, b))].push_back(label);
        }
        else if (const size_t w = k.find("/wal/"); w != std::string_view::npos && k.ends_with(".seg") &&
                                                   k.size() - w - 5 == 20)
        {
            uint64_t start = 0;
            const std::string_view hex = k.substr(w + 5, 16);
            if (std::from_chars(hex.data(), hex.data() + hex.size(), start, 16).ec == std::errc{})
            {
                segs[std::string(k.substr(0, w))].push_back(start);
                seg_bytes[std::string(k.substr(0, w))][start] = size;
            }
        }
    }
    if (!bases.count("global"))
        return finish(false, "the archive holds no whole base backup of the runtime's databases (global)");
    for (auto& [key, labels] : bases)
    {
        std::sort(labels.begin(), labels.end());
        const auto at = m_at ? std::upper_bound(labels.begin(), labels.end(), m_at) : labels.end();
        if (at == labels.begin())
        {
            // A database made after the time asked for is no database there; global must have one.
            if (key == "global")
                return finish(false, "the archive's oldest base backup of global is newer than the time asked for");
            continue;
        }
        one o;
        o.key = key;
        o.label = label_of(*std::prev(at));
        o.segments = segs[key];
        o.segment_bytes = std::move(seg_bytes[key]);
        std::sort(o.segments.begin(), o.segments.end());
        if (key == "global")
            m_todo.insert(m_todo.begin(), std::move(o));
        else
            m_todo.push_back(std::move(o));
    }
    next();
}

void restore::next()
{
    if (m_todo.empty())
        return finish(true, {});
    one o = std::move(m_todo.front());
    m_todo.erase(m_todo.begin());
    fetch_done(std::move(o));
}

void restore::fetch_done(one o)
{
    m_step = "reading " + o.key + "'s base " + o.label;
    m_client->get(m_place.bucket, m_place.prefix + o.key + "/base/" + o.label + "/done", 0, -1, 1u << 20,
                  [this, alive = m_alive, o](socketley::storage::s3_client::result r) mutable {
                      if (!*alive)
                          return;
                      base_done d;
                      if (!r.ok || !decode_base_done(r.body, d))
                          return finish(false, o.key + "'s base " + o.label + " has no done that reads" +
                                                   (r.ok ? std::string() : ": " + failure(r)));
                      const std::string dir = m_dir + "/" + o.key;
                      std::error_code ec;
                      std::filesystem::create_directories(dir + "/wal", ec);
                      const int fd =
                          ec ? -1 : ::open((dir + "/data").c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                      if (fd < 0)
                          return finish(false, dir + ": " + (ec ? ec.message() : std::string(std::strerror(errno))));
                      fetch_data(std::move(o), std::move(d), 0, fd);
                  });
}

void restore::fetch_data(one o, base_done d, uint64_t at, int fd)
{
    const std::string dir = m_dir + "/" + o.key;
    if (at >= d.data_bytes)
    {
        control c;
        std::string why;
        decode_control(d.control, c, why);
        const off_t bytes = static_cast<off_t>(uint64_t(c.file_pages) * page_size);
        const bool ok = ::ftruncate(fd, bytes) == 0 && ::fsync(fd) == 0;
        const std::string failed_why = ok ? std::string() : std::strerror(errno);
        ::close(fd);
        if (!ok)
            return finish(false, dir + "/data: " + failed_why);
        if (!socketley::replace_file(dir + "/control", d.control, socketley::durability::data_and_dir, &why))
            return finish(false, dir + "/control: " + why);
        // The log from the base's checkpoint on, which may begin inside a segment.
        const size_t first = wal::first_needed(o.segments, d.lsn);
        o.segments.erase(o.segments.begin(), o.segments.begin() + static_cast<std::ptrdiff_t>(first));
        return fetch_segments(std::move(o), 0);
    }
    const uint64_t n = std::min(restore_piece, d.data_bytes - at);
    m_step = "reading " + o.key + "'s pages, " + std::to_string(at >> 20) + " of " +
             std::to_string(d.data_bytes >> 20) + " MiB";
    m_client->get(m_place.bucket, m_place.prefix + o.key + "/base/" + o.label + "/data", static_cast<int64_t>(at),
                  static_cast<int64_t>(n), n,
                  [this, alive = m_alive, o, d, at, n, fd](socketley::storage::s3_client::result r) mutable {
                      if (!*alive)
                      {
                          ::close(fd);
                          return;
                      }
                      if (!r.ok || r.body.size() != n || !write_all(fd, r.body.data(), r.body.size(), at))
                      {
                          // The reason taken before the close, which may set errno again.
                          const std::string why = !r.ok              ? failure(r)
                                                  : r.body.size() != n ? std::string("a short answer")
                                                                       : std::string(std::strerror(errno));
                          ::close(fd);
                          return finish(false, o.key + "'s pages could not be read from the archive: " + why);
                      }
                      fetch_data(std::move(o), std::move(d), at + n, fd);
                  });
}

void restore::fetch_segments(one o, size_t i)
{
    const std::string wal_dir = m_dir + "/" + o.key + "/wal";
    if (i == o.segments.size())
    {
        std::string why;
        // To a point in time: the log ends before the first bundle logged after it.
        if (m_at && !wal::cut_at(wal_dir,
                                 [at = m_at](std::string_view bundle) {
                                     uint64_t w = 0;
                                     return bundle_wall_us(bundle, w) && w <= at;
                                 },
                                 why))
            return finish(false, why);
        m_restored.push_back(o.key);
        return next();
    }
    const std::string name = wal::segment_name(o.segments[i]);
    m_step = "reading " + o.key + "'s log " + name;
    const std::string object_key = m_place.prefix + o.key + "/wal/" + name;
    // A record past a segment's size makes its segment longer, as long as the listing says.
    const auto listed_bytes = o.segment_bytes.find(o.segments[i]);
    const uint64_t most = std::max<uint64_t>(wal::segment_bytes + wal::header_bytes,
                                             listed_bytes == o.segment_bytes.end() ? 0 : listed_bytes->second);
    m_client->get(m_place.bucket, object_key, 0, -1, static_cast<size_t>(most),
                  [this, alive = m_alive, o, i, wal_dir, name](socketley::storage::s3_client::result r) mutable {
                      if (!*alive)
                          return;
                      std::string why;
                      if (!r.ok)
                          return finish(false, o.key + "/wal/" + name + " could not be read from the archive: " +
                                                   failure(r));
                      const std::string path = wal_dir + "/" + name;
                      if (!socketley::replace_file(path, r.body, socketley::durability::data_and_dir, &why))
                          return finish(false, path + ": " + why);
                      fetch_segments(std::move(o), i + 1);
                  });
}

void restore::finish(bool ok, std::string why)
{
    m_step = ok ? "done" : "failed: " + why;
    if (auto d = std::exchange(m_done, nullptr))
        d(ok, std::move(why));
}

}   // namespace socketley::sql::db
