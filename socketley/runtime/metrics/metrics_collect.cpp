#include "metrics_collect.h"

#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <glob.h>
#include <grp.h>
#include <pwd.h>
#include <arpa/inet.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <set>
#include <unordered_map>

#include "metrics_journal.h"
#include "metrics_logs.h"
#include "metrics_syslog.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/net/rate_bucket.h"
#include "../../shared/net/udp_port.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/runtime/runtime_instance.h"
#include "../../shared/util/crc.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::metrics
{

namespace
{

// A journal source's first start reaches back this far, as promtail and Alloy do (their max_age); a later start goes
// on from where the last left off.
constexpr int64_t first_reach_us = 7ll * 3600 * 1'000'000;
// Entries a file hands on in one turn of the loop before the others have theirs.
constexpr size_t journal_budget = 4096;
// A read of a journal file's bytes, as much as a window holds.
constexpr size_t window_bytes = 256u << 10;
constexpr size_t max_windows = 4;
// A log file's read.
constexpr size_t tail_read = 256u << 10;
// The bytes of a file's beginning that tell it from another that got its inode.
constexpr uint32_t fingerprint_bytes = 256;
// The most files a glob takes.
constexpr size_t max_tailed = 1024;
// How often the files are looked at though inotify said nothing.
constexpr int64_t look_ms = 1000;
// A syslog datagram's largest, and a TCP frame's.
constexpr size_t syslog_datagram = 65536;
constexpr size_t syslog_frame = log_max_text + 1024;
// The senders whose rates are kept, and their connections.
constexpr size_t syslog_senders = 4096;
constexpr size_t syslog_conns = 256;
constexpr int64_t syslog_idle_secs = 3600;
// A label's value from a log file's path or a journal field, at most.
constexpr size_t max_label_value = 256;

// The user the daemon runs as, and the groups that read the journal and /var/log, for a refusal to name.
std::string me()
{
    if (const passwd* pw = ::getpwuid(::geteuid()))
        return pw->pw_name;
    return std::to_string(::geteuid());
}

std::string group_name(gid_t g)
{
    if (const group* gr = ::getgrgid(g))
        return gr->gr_name;
    return std::to_string(g);
}

bool parse_u32(std::string_view s, uint32_t& v)
{
    return !s.empty() && std::from_chars(s.data(), s.data() + s.size(), v).ptr == s.data() + s.size();
}

// A position's fields, space-separated numbers.
std::vector<uint64_t> numbers(std::string_view s)
{
    std::vector<uint64_t> out;
    while (!s.empty())
    {
        const size_t sp = s.find(' ');
        uint64_t v = 0;
        const std::string_view f = s.substr(0, sp);
        if (std::from_chars(f.data(), f.data() + f.size(), v).ptr != f.data() + f.size())
            return {};
        out.push_back(v);
        s = sp == std::string_view::npos ? std::string_view() : s.substr(sp + 1);
    }
    return out;
}

// The address `host` names for a datagram socket, any of both families when it is empty.
bool udp_address(const std::string& host, uint16_t port, sockaddr_storage& out, socklen_t& len)
{
    out = {};
    if (host.empty() || host == "::")
    {
        auto& a = reinterpret_cast<sockaddr_in6&>(out);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(port);
        a.sin6_addr = in6addr_any;
        len = sizeof a;
        return true;
    }
    auto& a4 = reinterpret_cast<sockaddr_in&>(out);
    if (::inet_pton(AF_INET, host.c_str(), &a4.sin_addr) == 1)
    {
        a4.sin_family = AF_INET;
        a4.sin_port = htons(port);
        len = sizeof a4;
        return true;
    }
    auto& a6 = reinterpret_cast<sockaddr_in6&>(out);
    if (::inet_pton(AF_INET6, host.c_str(), &a6.sin6_addr) == 1)
    {
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons(port);
        len = sizeof a6;
        return true;
    }
    return false;
}

}   // namespace

// ─── The lines of a --scrape file ───────────────────────────────────────────

bool is_log_url(std::string_view url)
{
    return url.starts_with("journal:") || url.starts_with("file:") || url.starts_with("syslog://") ||
           url.starts_with("syslog+udp://") || url.starts_with("syslog+tcp://");
}

bool parse_log_source(std::string_view name, std::string_view url, const std::vector<std::string_view>& options,
                      log_source_config& out, std::string& why)
{
    out = {};
    out.name.assign(name);
    // The labels each kind sets itself, which a line may not set as well.
    std::vector<std::string_view> own;
    if (url.starts_with("journal:"))
    {
        out.k = log_source_config::kind::journal;
        out.where.assign(url.substr(8));
        if (!out.where.empty() && out.where[0] != '/')
            return why = std::string(url) + ": a journal is journal: or journal:/directory", false;
        while (out.where.size() > 1 && out.where.back() == '/')
            out.where.pop_back();
        own = {"unit", "priority", "level", "hostname", "comm", "syslog_identifier", "container_name"};
    }
    else if (url.starts_with("file:"))
    {
        out.k = log_source_config::kind::file;
        std::string_view g = url.substr(5);
        if (g.starts_with("//"))
            g = g.substr(2);
        if (g.empty() || g[0] != '/')
            return why = std::string(url) + ": a file is file:/absolute/path, which may hold * ? and [...]", false;
        out.where.assign(g);
        own = {"filename"};
    }
    else
    {
        out.k = log_source_config::kind::syslog;
        const size_t s = url.find("://");
        const std::string_view scheme = url.substr(0, s);
        out.udp = scheme != "syslog+tcp";
        out.tcp = scheme != "syslog+udp";
        std::string_view hp = url.substr(s + 3);
        std::string_view host;
        size_t colon;
        if (hp.starts_with("["))
        {
            const size_t close = hp.find(']');
            if (close == std::string_view::npos || close + 1 >= hp.size() || hp[close + 1] != ':')
                return why = std::string(url) + ": a syslog address is syslog://[addr]:port", false;
            host = hp.substr(1, close - 1);
            colon = close + 1;
        }
        else
        {
            colon = hp.rfind(':');
            if (colon == std::string_view::npos)
                return why = std::string(url) + ": a syslog address is syslog://[addr]:port", false;
            host = hp.substr(0, colon);
        }
        uint32_t port = 0;
        if (!parse_u32(hp.substr(colon + 1), port) || port == 0 || port > 65535)
            return why = std::string(url) + ": a syslog address is syslog://[addr]:port", false;
        out.where.assign(host);
        if (sockaddr_storage a; !host.empty())
        {
            socklen_t len = 0;
            if (!udp_address(out.where, 1, a, len))
                return why = std::string(url) + ": " + std::string(host) + " is no IP address", false;
        }
        out.port = static_cast<uint16_t>(port);
        out.rate_limit = 1000;
        own = {"hostname", "syslog_identifier", "priority", "facility", "level"};
    }
    for (const std::string_view f : options)
    {
        const size_t eq = f.find('=');
        if (eq == std::string_view::npos || eq == 0)
            return why = std::string(f) + " is no name=value", false;
        const std::string_view k = f.substr(0, eq), v = f.substr(eq + 1);
        if (k == "unit" && out.k == log_source_config::kind::journal)
        {
            for (std::string_view rest = v; !rest.empty();)
            {
                const size_t c = rest.find(',');
                std::string u(rest.substr(0, c));
                rest = c == std::string_view::npos ? std::string_view() : rest.substr(c + 1);
                if (u.empty())
                    continue;
                // A unit named without its type is a service, as journalctl -u takes it.
                if (u.find('.') == std::string::npos)
                    u += ".service";
                out.units.push_back(std::move(u));
            }
            std::sort(out.units.begin(), out.units.end());
            continue;
        }
        if (k == "priority" && out.k == log_source_config::kind::journal)
        {
            out.max_priority = parse_severity(v);
            if (out.max_priority < 0)
                return why = "priority= is one of emerg alert crit err warning notice info debug, or 0-7", false;
            continue;
        }
        if (k == "rate-limit" && out.k == log_source_config::kind::syslog)
        {
            if (!parse_u32(v, out.rate_limit) || out.rate_limit == 0)
                return why = "rate-limit= is the lines a second one sender may send, at least 1", false;
            continue;
        }
        if (k == "every" || k == "timeout" || k == "bearer" || k == "credentials" || k == "query" || k == "unit" ||
            k == "priority" || k == "rate-limit")
            return why = std::string(k) + "= does not belong to a " + std::string(url.substr(0, url.find(':'))) +
                         " line",
                   false;
        if (k == "job" || k == "instance" || std::find(own.begin(), own.end(), k) != own.end())
            return why = std::string(k) + " is no label this line may set: its lines bring their own", false;
        bool ok = !k.empty() && !(k[0] >= '0' && k[0] <= '9');
        for (const char c : k)
            ok = ok && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_');
        if (!ok || k.starts_with("__"))
            return why = std::string(k) + " is no label name", false;
        out.labels.push_back({std::string(k), std::string(v)});
    }
    std::sort(out.labels.begin(), out.labels.end(), [](const label& a, const label& b) { return a.name < b.name; });
    for (size_t i = 1; i < out.labels.size(); ++i)
        if (out.labels[i].name == out.labels[i - 1].name)
            return why = "the label " + out.labels[i].name + " is given twice", false;
    return true;
}

// ─── A source ───────────────────────────────────────────────────────────────

struct log_collector::source
{
    log_collector& c;
    log_source_config cfg;
    // Whether the source still is, for a completion that comes after it was let go.
    std::shared_ptr<bool> alive{std::make_shared<bool>(true)};
    std::string problem;
    uint64_t lines{0};
    int64_t looked{0};

    source(log_collector& col, log_source_config conf) : c(col), cfg(std::move(conf)) {}
    virtual ~source() { *alive = false; }
    virtual bool start(std::string& why) = 0;
    virtual void tick(int64_t) {}
    virtual bool on_cqe(io_request*, struct io_uring_cqe*) { return false; }
    virtual void on_loop_turn() {}
    virtual void stop() {}
    virtual bool drained() const { return true; }
    virtual std::string_view kind() const = 0;

    // The labels of a stream of this source: its job, its line's own labels, and those its lines bring.
    std::string labels_with(std::vector<std::pair<std::string_view, std::string_view>> pairs) const
    {
        pairs.emplace_back("job", cfg.name);
        for (const auto& l : cfg.labels)
            pairs.emplace_back(l.name, l.value);
        return log_stream_labels(std::move(pairs));
    }

    void emit(int64_t t, uint32_t stream, uint8_t level, std::string_view text)
    {
        if (text.size() > log_max_text)
        {
            text = text.substr(0, log_max_text);
            ++c.m_fig.cut;
        }
        c.m_logs.append_line(t, stream, level, text);
        ++lines;
        ++c.m_fig.lines;
        c.m_fig.bytes += text.size();
    }

    // The store written once enough waits, at the end of a batch whose positions are set.
    void batch_done()
    {
        if (c.m_logs.flush_due())
            c.m_logs.flush();
    }

    void say(const std::string& what, bool error = false)
    {
        const std::string line = "metrics " + std::string(c.m_rt.get_name()) + ": " + cfg.name + ": " + what;
        if (error)
            LOG_ERROR(line.c_str());
        else
            LOG_WARN(line.c_str());
    }

    std::string key(std::string_view id) const { return cfg.name + "\x1f" + std::string(id); }
};

namespace
{

// inotify on the ring: a read standing on the descriptor, each event handed to `got` by its watch and name.
struct watcher
{
    int fd{-1};
    bool armed{false};
    std::shared_ptr<std::vector<char>> buf;
    std::unordered_map<int, std::string> dirs;

    bool open()
    {
        fd = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        buf = std::make_shared<std::vector<char>>(16384);
        return fd >= 0;
    }
    void watch(const std::string& dir, uint32_t mask)
    {
        if (fd < 0)
            return;
        for (const auto& [wd, d] : dirs)
            if (d == dir)
                return;
        const int wd = ::inotify_add_watch(fd, dir.c_str(), mask);
        if (wd >= 0)
            dirs[wd] = dir;
    }
    template <class F>
    void arm(file_io& io, const std::shared_ptr<bool>& alive, F&& got)
    {
        if (fd < 0 || armed)
            return;
        auto b = buf;
        armed = io.pread(fd, b->data(), static_cast<uint32_t>(b->size()), file_io::at_stream,
                         [this, alive, b, got](int64_t res) mutable {
                             if (!*alive)
                                 return;
                             armed = false;
                             if (res == -ECANCELED)
                                 return;
                             const char* p = b->data();
                             const char* end = p + (res > 0 ? res : 0);
                             while (p + sizeof(inotify_event) <= end)
                             {
                                 inotify_event ev;
                                 std::memcpy(&ev, p, sizeof ev);
                                 const char* name = p + sizeof(inotify_event);
                                 p += sizeof(inotify_event) + ev.len;
                                 if (p > end)
                                     break;
                                 const auto d = dirs.find(ev.wd);
                                 got(ev.mask, d == dirs.end() ? std::string() : d->second,
                                     ev.len ? std::string_view(name, ::strnlen(name, ev.len)) : std::string_view());
                             }
                             got(0u, std::string(), std::string_view());
                         });
    }
    void close(event_loop& loop)
    {
        if (fd >= 0)
            loop.close_fd(fd);
        fd = -1;
    }
};

// ─── The journal ────────────────────────────────────────────────────────────

struct journal_source final : log_collector::source, journal::bytes_source
{
    struct window
    {
        uint64_t off{0};
        std::vector<char> data;
        uint64_t n_at_read{0};
    };
    struct jfile
    {
        std::string path;
        int fd{-1};
        dev_t dev{0};
        ino_t ino{0};
        journal::file_reader r;
        bool have_header{false};
        bool dirty{true};
        bool reading{false};
        bool gone{false};
        bool failed{false};
        bool more{false};
        bool dead{false};
        std::string key;
        uint64_t saved{UINT64_MAX};
        uint64_t skip_before_us{0};
        std::vector<window> windows;
        // A stream by the objects its label fields lie in, which are this file's alone.
        struct skey
        {
            uint64_t o[journal::f_count];
            bool operator==(const skey&) const = default;
        };
        struct skey_hash
        {
            size_t operator()(const skey& k) const noexcept
            {
                uint64_t h = 0x9e3779b97f4a7c15ULL;
                for (const uint64_t x : k.o)
                    h = (h ^ x) * 0x100000001b3ULL;
                return static_cast<size_t>(h ^ (h >> 29));
            }
        };
        std::unordered_map<skey, uint32_t, skey_hash> streams;
        uint64_t epoch{UINT64_MAX};
    };

    std::vector<std::string> dirs;
    std::vector<std::unique_ptr<jfile>> files;
    watcher w;
    bool first_start{false};
    std::set<std::string> denied;
    jfile* cur{nullptr};
    std::string want_note;

    using source::source;
    std::string_view kind() const override { return "journal"; }

    // bytes_source: a window of the file being stepped that was read after the entry it is asked for was written.
    const char* get(uint64_t off, size_t len, uint64_t entry_index) override
    {
        for (const auto& win : cur->windows)
            if (off >= win.off && off + len <= win.off + win.data.size() && win.n_at_read > entry_index)
                return win.data.data() + (off - win.off);
        return nullptr;
    }

    bool start(std::string& why) override
    {
        if (cfg.where.empty())
        {
            std::string id;
            if (!socketley::read_file("/etc/machine-id", id) || id.size() < 32)
                return why = "this machine has no /etc/machine-id, so no journal of its own; name one as journal:/dir",
                       false;
            id = id.substr(0, 32);
            for (const char* root : {"/var/log/journal/", "/run/log/journal/"})
                if (struct stat st{}; ::stat((root + id).c_str(), &st) == 0 && S_ISDIR(st.st_mode))
                    dirs.push_back(root + id);
            if (dirs.empty())
                return why = "no journal at /var/log/journal/" + id + " or /run/log/journal/" + id, false;
        }
        else
        {
            dirs.push_back(cfg.where);
            // A copy of a machine's /var/log/journal holds its journal one directory down, by the machine's id.
            if (DIR* d = ::opendir(cfg.where.c_str()))
            {
                while (const dirent* e = ::readdir(d))
                    if (::strlen(e->d_name) == 32 && std::all_of(e->d_name, e->d_name + 32, [](char ch) {
                            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                        }))
                        dirs.push_back(cfg.where + "/" + e->d_name);
                ::closedir(d);
            }
            else
                return why = cfg.where + ": " + std::strerror(errno), false;
        }
        first_start = !c.m_logs.positions().contains(cfg.name);
        if (w.open())
            for (const auto& d : dirs)
                w.watch(d, IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_MODIFY);
        rescan();
        if (files.empty())
        {
            if (!denied.empty())
                return why = no_access(), false;
            return why = "no journal files in " + dirs.front(), false;
        }
        if (!denied.empty())
            say(no_access() + "; only the files it may read are collected");
        // From here on, a file without a position is one made since: it is read from its first entry.
        c.m_logs.set_position(cfg.name, "journal");
        arm_watch();
        for (size_t i = 0; i < files.size(); ++i)
            pump(*files[i]);
        return true;
    }

    std::string no_access() const
    {
        struct stat st{};
        const std::string g = ::stat(denied.begin()->c_str(), &st) == 0 ? group_name(st.st_gid) : "systemd-journal";
        return std::to_string(denied.size()) + " journal file(s) such as " + *denied.begin() +
               " may not be read by the daemon's user " + me() + ": the journal is read by the groups " + g +
               " and adm, which " + me() + " is to be added to";
    }

    void arm_watch()
    {
        w.arm(c.m_io, alive, [this](uint32_t mask, const std::string& dir, std::string_view name) {
            if (mask == 0 && dir.empty())
            {
                arm_watch();
                return;
            }
            if (mask & (IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_Q_OVERFLOW))
            {
                rescan();
                for (size_t i = 0; i < files.size(); ++i)
                    files[i]->dirty = true, pump(*files[i]);
                return;
            }
            if ((mask & IN_MODIFY) && name.ends_with(".journal"))
            {
                const std::string path = dir + "/" + std::string(name);
                for (size_t i = 0; i < files.size(); ++i)
                    if (files[i]->path == path)
                    {
                        files[i]->dirty = true;
                        pump(*files[i]);
                    }
            }
        });
    }

    void rescan()
    {
        std::vector<std::pair<std::string, struct stat>> seen;
        for (const auto& d : dirs)
            if (DIR* dp = ::opendir(d.c_str()))
            {
                while (const dirent* e = ::readdir(dp))
                {
                    const std::string_view n = e->d_name;
                    // `.journal~` is a file journald found unclean and set aside.
                    if (!n.ends_with(".journal"))
                        continue;
                    std::string path = d + "/" + std::string(n);
                    struct stat st{};
                    if (::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode))
                        seen.emplace_back(std::move(path), st);
                }
                ::closedir(dp);
            }
        for (auto& f : files)
            f->gone = std::none_of(seen.begin(), seen.end(), [&](const auto& x) {
                return x.second.st_dev == f->dev && x.second.st_ino == f->ino;
            });
        for (const auto& [path, st] : seen)
        {
            const auto it = std::find_if(files.begin(), files.end(), [&](const auto& f) {
                return !f->dead && f->dev == st.st_dev && f->ino == st.st_ino;
            });
            if (it != files.end())
            {
                // journald archives a file by renaming it: the same file, read on where it was.
                (*it)->path = path;
                continue;
            }
            const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0)
            {
                if (errno == EACCES || errno == EPERM)
                {
                    if (denied.insert(path).second)
                        ++c.m_fig.denied;
                }
                continue;
            }
            auto f = std::make_unique<jfile>();
            f->path = path;
            f->fd = fd;
            f->dev = st.st_dev;
            f->ino = st.st_ino;
            files.push_back(std::move(f));
        }
    }

    void read_header(jfile& f)
    {
        auto b = std::make_shared<std::vector<char>>(journal::header_bytes);
        f.reading = true;
        jfile* fp = &f;
        if (!c.m_io.pread(f.fd, b->data(), static_cast<uint32_t>(b->size()), 0,
                          [this, fp, b, a = alive](int64_t res) {
                              if (!*a)
                                  return;
                              fp->reading = false;
                              header_read(*fp, res > 0 ? std::string_view(b->data(), static_cast<size_t>(res))
                                                       : std::string_view());
                          }))
            f.reading = false;
    }

    void header_read(jfile& f, std::string_view bytes)
    {
        journal::header h;
        std::string why;
        if (!journal::read_header(bytes, h, why))
        {
            // A file journald has only just made may not have its header yet.
            if (bytes.size() < 208 && !f.have_header)
                return;
            fail(f, why);
            return;
        }
        f.dirty = false;
        f.r.set_header(h);
        if (!f.have_header)
        {
            f.have_header = true;
            f.key = key(journal::file_id_hex(h));
            const auto& pos = c.m_logs.positions();
            const auto it = pos.find(f.key);
            uint64_t at = 0;
            if (it != pos.end())
            {
                const auto n = numbers(it->second);
                at = n.empty() ? 0 : std::min(n[0], h.n_entries);
            }
            else if (first_start)
            {
                // A first start takes the last hours, not every entry the journal has kept.
                const uint64_t cutoff = static_cast<uint64_t>(wall::now_ms() * 1000 - first_reach_us);
                if (h.n_entries && h.tail_realtime < cutoff)
                    at = h.n_entries;
                else
                    f.skip_before_us = cutoff;
            }
            f.r.seek(at);
            save(f);
        }
        pump(f);
    }

    void save(jfile& f)
    {
        if (f.key.empty() || f.saved == f.r.next())
            return;
        f.saved = f.r.next();
        c.m_logs.set_position(f.key, std::to_string(f.saved));
    }

    void fail(jfile& f, const std::string& why)
    {
        if (!f.failed)
            say(f.path + ": " + why + "; the file is not read");
        f.failed = true;
        problem = f.path + ": " + why;
        f.windows.clear();
        f.r.release();
    }

    void got(jfile& f, const journal::entry& e)
    {
        using namespace journal;
        if (e.realtime < f.skip_before_us)
            return;
        int prio = 6;
        if (const auto p = e.f[f_priority].text; p.size() == 1 && p[0] >= '0' && p[0] <= '7')
            prio = p[0] - '0';
        if (prio > cfg.max_priority)
            return;
        if (!cfg.units.empty() && !std::binary_search(cfg.units.begin(), cfg.units.end(), e.f[f_unit].text))
            return;
        if (f.epoch != c.m_logs.stream_epoch() || f.streams.size() > 4096)
        {
            f.streams.clear();
            f.epoch = c.m_logs.stream_epoch();
        }
        jfile::skey k{};
        for (size_t i = 0; i < f_count; ++i)
            k.o[i] = i == f_message ? 0 : e.f[i].object;
        // The priority is a stream's whether or not the entry named it.
        k.o[f_message] = static_cast<uint64_t>(prio);
        auto it = f.streams.find(k);
        if (it == f.streams.end())
        {
            const auto cut = [](std::string_view v) { return v.substr(0, max_label_value); };
            const std::string blob = labels_with({{"unit", cut(e.f[f_unit].text)},
                                                  {"priority", severity_name(prio)},
                                                  {"level", log_level_name(severity_level(prio))},
                                                  {"hostname", cut(e.f[f_hostname].text)},
                                                  {"comm", cut(e.f[f_comm].text)},
                                                  {"syslog_identifier", cut(e.f[f_identifier].text)},
                                                  {"container_name", cut(e.f[f_container].text)}});
            it = f.streams.emplace(k, c.m_logs.stream(blob)).first;
        }
        // A clock that ran ahead of this one puts no line in a day still to come.
        const int64_t now = wall::now_ms_coarse();
        const int64_t t = std::min(static_cast<int64_t>(e.realtime / 1000), now + 60'000);
        emit(t, it->second, severity_level(prio), e.f[f_message].text);
    }

    void pump(jfile& f)
    {
        if (f.reading || f.failed || c.m_stopped)
            return;
        if (f.dirty || !f.have_header)
        {
            read_header(f);
            return;
        }
        cur = &f;
        const uint64_t before = f.r.next();
        const auto st = f.r.step(*this, [&](const journal::entry& e) { got(f, e); }, journal_budget);
        c.m_fig.corrupt += f.r.corrupt;
        c.m_fig.unopened += f.r.unopened;
        f.r.corrupt = f.r.unopened = 0;
        if (f.r.next() != before)
            save(f);
        batch_done();
        switch (st)
        {
        case journal::file_reader::status::need:
            read_window(f, f.r.need_off, f.r.need_len);
            return;
        case journal::file_reader::status::budget:
            f.more = true;
            return;
        case journal::file_reader::status::failed:
            fail(f, f.r.error);
            return;
        case journal::file_reader::status::caught_up:
            // Its next entries are written after these windows were read: read again, then.
            f.windows.clear();
            if (f.r.head().state == 2 || f.gone)
                f.r.release();
            if (f.gone)
                drop(f);
            return;
        }
    }

    void read_window(jfile& f, uint64_t off, size_t len)
    {
        // A window whose bytes were read too early to hold the entry asked for is read again.
        std::erase_if(f.windows, [&](const window& w) { return off >= w.off && off < w.off + w.data.size(); });
        if (f.windows.size() >= max_windows)
            f.windows.erase(f.windows.begin());
        const uint64_t start = off & ~uint64_t{4095};
        const size_t n = std::max(window_bytes, static_cast<size_t>((off + len - start + 4095) & ~uint64_t{4095}));
        auto b = std::make_shared<std::vector<char>>(n);
        jfile* fp = &f;
        const uint64_t n_at = f.r.head().n_entries;
        f.reading = true;
        if (!c.m_io.pread(f.fd, b->data(), static_cast<uint32_t>(n), start,
                          [this, fp, b, start, n_at, off, len, a = alive](int64_t res) {
                              if (!*a)
                                  return;
                              fp->reading = false;
                              if (res < 0 || static_cast<uint64_t>(res) + start < off + len)
                              {
                                  fail(*fp, res < 0 ? std::string(std::strerror(static_cast<int>(-res)))
                                                    : "it ends inside an object its entries name");
                                  return;
                              }
                              b->resize(static_cast<size_t>(res));
                              fp->windows.push_back({start, std::move(*b), n_at});
                              pump(*fp);
                          }))
            f.reading = false;
    }

    void drop(jfile& f)
    {
        c.m_logs.set_position(f.key, {});
        if (f.fd >= 0)
            c.m_loop.close_fd(f.fd);
        f.fd = -1;
        f.failed = true;
        f.dead = true;
        f.windows.clear();
        f.r.release();
    }

    void on_loop_turn() override
    {
        for (size_t i = 0; i < files.size(); ++i)
            if (files[i]->more)
            {
                files[i]->more = false;
                pump(*files[i]);
            }
    }

    void tick(int64_t now) override
    {
        std::erase_if(files, [](const auto& f) { return f->dead && !f->reading; });
        if (now - looked < look_ms)
            return;
        looked = now;
        // journald tells a change by a truncate it may hold back; an open file is looked at each second besides.
        for (size_t i = 0; i < files.size(); ++i)
        {
            jfile& f = *files[i];
            if (!f.have_header || f.r.head().state != 2 || !f.r.caught_up())
            {
                f.dirty = true;
                pump(f);
            }
        }
    }

    void stop() override
    {
        w.close(c.m_loop);
        for (auto& f : files)
            if (f->fd >= 0)
                c.m_loop.close_fd(f->fd), f->fd = -1;
    }
};

// ─── Log files ──────────────────────────────────────────────────────────────

struct file_source final : log_collector::source
{
    struct tfile
    {
        std::string path;
        int fd{-1};
        dev_t dev{0};
        ino_t ino{0};
        // Where the line being read begins (every line before it is collected), the bytes of it read so far, and
        // as much of them as a line keeps; skipping once it outgrew that, until its newline.
        uint64_t offset{0};
        uint64_t pending{0};
        std::string partial;
        bool skipping{false};
        bool reading{false};
        bool dirty{true};
        bool gone{false};
        bool dead{false};
        uint32_t fp_len{0}, fp_crc{0};
        std::string key;
        std::string saved;
        uint32_t stream{0};
        uint64_t epoch{UINT64_MAX};
    };
    std::vector<std::unique_ptr<tfile>> files;
    watcher w;
    std::string dir;
    std::set<std::string> denied;

    using source::source;
    std::string_view kind() const override { return "file"; }

    bool start(std::string& why) override
    {
        // The glob's directory, watched for files that come, when no wildcard is in it.
        const size_t slash = cfg.where.rfind('/');
        dir = cfg.where.substr(0, slash == 0 ? 1 : slash);
        if (w.open() && dir.find_first_of("*?[") == std::string::npos)
            w.watch(dir, IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_MODIFY);
        rescan();
        if (files.empty() && !denied.empty())
            return why = no_access(*denied.begin()), false;
        if (!denied.empty())
            say(no_access(*denied.begin()) + "; the files it may read are collected");
        arm_watch();
        for (size_t i = 0; i < files.size(); ++i)
            pump(*files[i]);
        return true;
    }

    std::string no_access(const std::string& path) const
    {
        struct stat st{};
        const std::string g = ::stat(path.c_str(), &st) == 0 ? group_name(st.st_gid) : "adm";
        return path + " may not be read by the daemon's user " + me() + ": it is read by the group " + g +
               ", which " + me() + " is to be added to";
    }

    void arm_watch()
    {
        w.arm(c.m_io, alive, [this](uint32_t mask, const std::string& d, std::string_view name) {
            if (mask == 0 && d.empty())
            {
                arm_watch();
                return;
            }
            const std::string path = d + "/" + std::string(name);
            if (mask & (IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_Q_OVERFLOW))
            {
                rescan();
                for (size_t i = 0; i < files.size(); ++i)
                    files[i]->dirty = true, pump(*files[i]);
                return;
            }
            if (mask & IN_MODIFY)
                for (size_t i = 0; i < files.size(); ++i)
                    if (files[i]->path == path)
                    {
                        files[i]->dirty = true;
                        pump(*files[i]);
                    }
        });
    }

    void rescan()
    {
        glob_t g{};
        std::vector<std::pair<std::string, struct stat>> seen;
        if (::glob(cfg.where.c_str(), GLOB_NOSORT, nullptr, &g) == 0)
            for (size_t i = 0; i < g.gl_pathc && seen.size() < max_tailed; ++i)
            {
                struct stat st{};
                if (::stat(g.gl_pathv[i], &st) == 0 && S_ISREG(st.st_mode))
                    seen.emplace_back(g.gl_pathv[i], st);
            }
        ::globfree(&g);
        for (auto& f : files)
        {
            if (f->dead)
                continue;
            // A file renamed out of the glob or deleted is read to its end through its descriptor, then let go.
            const bool here = std::any_of(seen.begin(), seen.end(), [&](const auto& s) {
                return s.second.st_dev == f->dev && s.second.st_ino == f->ino;
            });
            if (!here && !f->gone)
            {
                f->gone = true;
                f->dirty = true;
                ++c.m_fig.rotations;
            }
        }
        for (const auto& [path, st] : seen)
        {
            const auto it = std::find_if(files.begin(), files.end(), [&](const auto& f) {
                return !f->dead && f->dev == st.st_dev && f->ino == st.st_ino;
            });
            if (it != files.end())
            {
                (*it)->path = path;
                continue;
            }
            const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0)
            {
                if ((errno == EACCES || errno == EPERM) && denied.insert(path).second)
                {
                    ++c.m_fig.denied;
                    if (!files.empty() || looked)
                        say(no_access(path));
                }
                continue;
            }
            denied.erase(path);
            auto f = std::make_unique<tfile>();
            f->path = path;
            f->fd = fd;
            f->dev = st.st_dev;
            f->ino = st.st_ino;
            f->key = key(std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino));
            // Where the last run stood, if this is the file it read there and not another that took its inode.
            const auto& pos = c.m_logs.positions();
            if (const auto p = pos.find(f->key); p != pos.end())
            {
                const auto n = numbers(p->second);
                if (n.size() == 3 && n[1] <= fingerprint_bytes)
                {
                    std::string head(n[1], '\0');
                    if (::pread(fd, head.data(), head.size(), 0) == static_cast<ssize_t>(head.size()) &&
                        crc::crc32c(head) == n[2])
                    {
                        f->offset = n[0] <= static_cast<uint64_t>(st.st_size) ? n[0] : 0;
                        f->fp_len = static_cast<uint32_t>(n[1]);
                        f->fp_crc = static_cast<uint32_t>(n[2]);
                    }
                }
            }
            files.push_back(std::move(f));
        }
    }

    void save(tfile& f)
    {
        if (f.fp_len == 0)
            return;
        std::string v = std::to_string(f.offset) + " " + std::to_string(f.fp_len) + " " + std::to_string(f.fp_crc);
        if (v != f.saved)
        {
            c.m_logs.set_position(f.key, v);
            f.saved = std::move(v);
        }
    }

    uint32_t stream_of(tfile& f)
    {
        if (f.epoch != c.m_logs.stream_epoch())
        {
            f.stream = c.m_logs.stream(labels_with({{"filename", std::string_view(f.path).substr(0, 4096)}}));
            f.epoch = c.m_logs.stream_epoch();
        }
        return f.stream;
    }

    void line(tfile& f, int64_t t, std::string_view l)
    {
        if (!l.empty() && l.back() == '\r')
            l.remove_suffix(1);
        if (!l.empty())
            emit(t, stream_of(f), log_no_level, l);
    }

    void pump(tfile& f)
    {
        if (f.reading || c.m_stopped || f.fd < 0 || !f.dirty)
            return;
        f.dirty = false;
        auto b = std::make_shared<std::vector<char>>(tail_read);
        tfile* fp = &f;
        f.reading = true;
        if (!c.m_io.pread(f.fd, b->data(), static_cast<uint32_t>(b->size()), f.offset + f.pending,
                          [this, fp, b, a = alive](int64_t res) {
                              if (!*a)
                                  return;
                              fp->reading = false;
                              read_done(*fp, *b, res);
                          }))
            f.reading = false;
    }

    void read_done(tfile& f, const std::vector<char>& b, int64_t res)
    {
        if (res < 0)
        {
            problem = f.path + ": " + std::strerror(static_cast<int>(-res));
            drop(f);
            return;
        }
        if (res == 0)
        {
            struct stat st{};
            if (f.gone)
            {
                // A file rotated away is over: its last line, even without its newline, is whole.
                if (!f.skipping)
                    line(f, wall::now_ms_coarse(), f.partial);
                drop(f);
                batch_done();
                return;
            }
            if (::fstat(f.fd, &st) == 0 && static_cast<uint64_t>(st.st_size) < f.offset + f.pending)
            {
                // copytruncate: the file was cut back under its reader, which begins again at its start.
                f.offset = f.pending = 0;
                f.partial.clear();
                f.skipping = false;
                // Its head is new too: the next read takes it, or a restart would find the old one and start over.
                f.fp_len = f.fp_crc = 0;
                ++c.m_fig.truncations;
                f.dirty = true;
                pump(f);
            }
            return;
        }
        const std::string_view data(b.data(), static_cast<size_t>(res));
        if (f.fp_len == 0 && f.offset == 0 && f.pending == 0)
        {
            f.fp_len = static_cast<uint32_t>(std::min<size_t>(data.size(), fingerprint_bytes));
            f.fp_crc = crc::crc32c(data.substr(0, f.fp_len));
        }
        const int64_t t = wall::now_ms_coarse();
        size_t at = 0;
        for (size_t nl; (nl = data.find('\n', at)) != std::string_view::npos; at = nl + 1)
        {
            const std::string_view piece = data.substr(at, nl - at);
            if (!f.skipping)
            {
                if (f.partial.empty())
                    line(f, t, piece);
                else
                {
                    f.partial.append(piece.substr(0, log_max_text - std::min(log_max_text, f.partial.size())));
                    line(f, t, f.partial);
                }
            }
            f.offset += f.pending + piece.size() + 1;
            f.pending = 0;
            f.partial.clear();
            f.skipping = false;
        }
        const std::string_view rest = data.substr(at);
        f.pending += rest.size();
        if (!f.skipping && !rest.empty())
        {
            const size_t room = log_max_text - std::min(log_max_text, f.partial.size());
            if (rest.size() > room)
            {
                // A line longer than a line may be: its first part kept, the rest dropped up to its newline.
                f.partial.append(rest.substr(0, room));
                line(f, t, f.partial);
                ++c.m_fig.cut;
                f.partial.clear();
                f.skipping = true;
            }
            else
                f.partial.append(rest);
        }
        save(f);
        batch_done();
        f.dirty = static_cast<size_t>(res) == b.size() || f.dirty;
        pump(f);
    }

    // Let go: its position forgotten, its descriptor closed, and the file taken out of the list at the next tick, so a
    // loop over the list is never cut under it.
    void drop(tfile& f)
    {
        c.m_logs.set_position(f.key, {});
        if (f.fd >= 0)
            c.m_loop.close_fd(f.fd);
        f.fd = -1;
        f.dead = true;
    }

    void tick(int64_t now) override
    {
        std::erase_if(files, [](const auto& f) { return f->dead && !f->reading; });
        if (now - looked < look_ms)
            return;
        looked = now;
        rescan();
        for (size_t i = 0; i < files.size(); ++i)
        {
            files[i]->dirty = true;
            pump(*files[i]);
        }
    }

    void stop() override
    {
        w.close(c.m_loop);
        for (auto& f : files)
            if (f->fd >= 0)
                c.m_loop.close_fd(f->fd), f->fd = -1;
    }
};

// ─── syslog ─────────────────────────────────────────────────────────────────

struct syslog_source final : log_collector::source, http::conn_hooks
{
    http::conn_server tcp;
    std::vector<net::udp_port*> ports;
    net::udp_ports& udp;
    rate_table rates{syslog_senders};
    std::unordered_map<std::string, uint32_t, string_hash, string_equal> streams;
    uint64_t epoch{UINT64_MAX};
    std::string key_buf;

    syslog_source(log_collector& col, log_source_config conf, net::udp_ports& u)
        : source(col, std::move(conf)), tcp(col.m_loop, &col.m_owner, col.m_rt, *this, syslog_conns), udp(u)
    {
    }
    std::string_view kind() const override { return "syslog"; }

    bool start(std::string& why) override
    {
        if (cfg.udp)
        {
            sockaddr_storage a{};
            socklen_t len = 0;
            udp_address(cfg.where, cfg.port, a, len);
            std::string bad;
            auto p = net::open_udp(a, len, false, syslog_datagram, bad);
            // A machine without IPv6 takes datagrams of IPv4 alone.
            if (!p && cfg.where.empty() && udp_address("0.0.0.0", cfg.port, a, len))
                p = net::open_udp(a, len, false, syslog_datagram, bad);
            if (!p)
                return why = "syslog on udp port " + std::to_string(cfg.port) + ": " + bad + hint(bad), false;
            p->got = [this](net::udp_port& port, std::string_view d) { take(port.from, d); };
            if (!udp.arm(*p))
                return why = "syslog on udp port " + std::to_string(cfg.port) + ": the ring took no receive", false;
            ports.push_back(p.release());
        }
        if (cfg.tcp && !tcp.listen_tcp(cfg.where, cfg.port, false, false, why))
        {
            why = "syslog on tcp port " + std::to_string(cfg.port) + ": " + why + hint(why);
            return false;
        }
        if (cfg.tcp)
            tcp.start_accepting();
        return true;
    }

    std::string hint(const std::string& why) const
    {
        return why.find("ermission") != std::string::npos && cfg.port < 1024
                   ? " (a port under 1024 needs root or CAP_NET_BIND_SERVICE; 1514 is the usual one for a user)"
                   : std::string();
    }

    // One message from `from`, as far as its sender's rate lets it.
    void take(const sockaddr_storage& from, std::string_view msg)
    {
        if (!rates.take(client_key::of(from), cfg.rate_limit, 2.0 * cfg.rate_limit, rate_clock_ms()))
        {
            ++c.m_fig.refused;
            return;
        }
        syslog_message m;
        parse_syslog(msg, m);
        const int sev = m.severity;
        const int fac = m.facility < 0 ? 1 : m.facility;
        key_buf.clear();
        key_buf += m.hostname;
        key_buf += '\0';
        key_buf += m.app;
        key_buf += '\0';
        key_buf += static_cast<char>(sev);
        key_buf += static_cast<char>(fac);
        if (epoch != c.m_logs.stream_epoch() || streams.size() > 4096)
        {
            streams.clear();
            epoch = c.m_logs.stream_epoch();
        }
        auto it = streams.find(key_buf);
        if (it == streams.end())
        {
            const std::string blob = labels_with({{"hostname", m.hostname},
                                                  {"syslog_identifier", m.app},
                                                  {"priority", severity_name(sev)},
                                                  {"facility", facility_name(fac)},
                                                  {"level", log_level_name(severity_level(sev))}});
            it = streams.emplace(key_buf, c.m_logs.stream(blob)).first;
        }
        const int64_t t = wall::now_ms_coarse();
        std::string text;
        if (!m.structured.empty())
            syslog_kept_structured(m.structured, text);
        if (!text.empty())
        {
            text.append(m.text.empty() ? "" : " ").append(m.text);
            emit(t, it->second, severity_level(sev), text);
        }
        else
            emit(t, it->second, severity_level(sev), m.text);
        batch_done();
    }

    // conn_hooks: the frames a connection brought, octet-counted (RFC 6587's `LEN SP MSG`) or one a line.
    std::shared_ptr<http::server_conn> make_conn() override { return std::make_shared<http::server_conn>(); }
    bool keeps_open(const http::server_conn&) const override { return true; }
    bool closes_idle(const http::server_conn&) const override { return true; }

    void serve(const std::shared_ptr<http::server_conn>& conn) override
    {
        http::server_conn& k = *conn;
        for (;;)
        {
            const std::string_view in = k.in.view();
            if (in.empty())
                return;
            if (in[0] >= '1' && in[0] <= '9')
            {
                size_t i = 0;
                uint64_t n = 0;
                while (i < in.size() && i < 8 && in[i] >= '0' && in[i] <= '9')
                    n = n * 10 + static_cast<uint64_t>(in[i++] - '0');
                if (i < in.size() && in[i] == ' ')
                {
                    if (n > syslog_frame)
                        return refuse(conn);
                    if (in.size() < i + 1 + n)
                        return;
                    take(k.peer, in.substr(i + 1, n));
                    k.in.consume(i + 1 + n);
                    continue;
                }
                if (i == in.size() && i < 8)
                    return;
            }
            const size_t nl = in.find_first_of(std::string_view("\n\0", 2));
            if (nl == std::string_view::npos)
            {
                if (in.size() > syslog_frame)
                    refuse(conn);
                return;
            }
            take(k.peer, in.substr(0, nl));
            k.in.consume(nl + 1);
        }
    }

    void refuse(const std::shared_ptr<http::server_conn>& conn)
    {
        // A frame past the bound ends its connection: there is no line end to find the next frame by.
        ++c.m_fig.cut;
        tcp.close_conn(conn);
    }

    bool on_cqe(io_request* req, struct io_uring_cqe* cqe) override { return tcp.on_cqe(req, cqe); }
    void on_loop_turn() override { tcp.on_loop_turn(); }
    void tick(int64_t now) override { tcp.sweep(now / 1000, syslog_idle_secs); }

    void stop() override
    {
        tcp.stop();
        for (net::udp_port* p : ports)
            udp.retire(std::unique_ptr<net::udp_port>(p));
        ports.clear();
    }
    bool drained() const override { return tcp.quiet(); }
};

}   // namespace

// ─── The collector ──────────────────────────────────────────────────────────

log_collector::log_collector(event_loop& loop, file_io& io, io_handler& owner, runtime_instance& rt, log_store& logs,
                             net::udp_ports& udp)
    : m_loop(loop), m_io(io), m_owner(owner), m_rt(rt), m_logs(logs), m_udp(udp)
{
}

log_collector::~log_collector()
{
    stop();
}

bool log_collector::configure(const std::vector<log_source_config>& sources, std::string& why)
{
    std::vector<std::unique_ptr<source>> next;
    for (const auto& cfg : sources)
    {
        const auto it = std::find_if(m_sources.begin(), m_sources.end(),
                                     [&](const auto& s) { return s && s->cfg == cfg; });
        if (it != m_sources.end())
        {
            next.push_back(std::move(*it));
            continue;
        }
        std::unique_ptr<source> s;
        switch (cfg.k)
        {
        case log_source_config::kind::journal:
            s = std::make_unique<journal_source>(*this, cfg);
            break;
        case log_source_config::kind::file:
            s = std::make_unique<file_source>(*this, cfg);
            break;
        case log_source_config::kind::syslog:
            // A port a source being replaced still holds is let go first, so its successor can bind it.
            for (auto& old : m_sources)
                if (old && old->cfg.k == log_source_config::kind::syslog && old->cfg.port == cfg.port)
                {
                    old->stop();
                    m_retired.push_back(std::move(old));
                }
            s = std::make_unique<syslog_source>(*this, cfg, m_udp);
            break;
        }
        std::string bad;
        if (!s->start(bad))
        {
            why = cfg.name + ": " + bad;
            s->stop();
            m_retired.push_back(std::move(s));
            // The sources kept and those not yet replaced go on; the places moved from are no source.
            for (auto& n : next)
                m_sources.push_back(std::move(n));
            std::erase_if(m_sources, [](const auto& p) { return !p; });
            return false;
        }
        next.push_back(std::move(s));
    }
    for (auto& old : m_sources)
        if (old)
        {
            old->stop();
            m_retired.push_back(std::move(old));
        }
    m_sources = std::move(next);
    return true;
}

void log_collector::tick(int64_t now)
{
    for (auto& s : m_sources)
        s->tick(now);
    std::erase_if(m_retired, [](const auto& s) { return s->drained(); });
    if (m_logs.flush_due())
        m_logs.flush();
}

bool log_collector::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    for (const auto* list : {&m_sources, &m_retired})
        for (const auto& s : *list)
            if (s->on_cqe(req, cqe))
                return true;
    return false;
}

void log_collector::on_loop_turn()
{
    for (auto& s : m_sources)
        s->on_loop_turn();
}

void log_collector::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    for (auto& s : m_sources)
        s->stop();
}

bool log_collector::drained() const
{
    return std::all_of(m_sources.begin(), m_sources.end(), [](const auto& s) { return s->drained(); }) &&
           std::all_of(m_retired.begin(), m_retired.end(), [](const auto& s) { return s->drained(); });
}

void log_collector::stats_lines(std::string& out) const
{
    for (const auto& s : m_sources)
    {
        out += "\nlog_source:" + s->cfg.name + " " + std::string(s->kind()) + " lines=" + std::to_string(s->lines);
        if (!s->problem.empty())
            out += " problem=" + s->problem;
    }
}

}   // namespace socketley::metrics
