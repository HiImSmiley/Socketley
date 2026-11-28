#include "scp.h"

#include <charconv>
#include <cstdio>
#include <utility>

namespace socketley::storage::sftp
{

namespace
{

// A command line split as a shell splits it: words between blanks, '...' and "..." quoting, a backslash escaping.
std::vector<std::string> words_of(std::string_view s)
{
    std::vector<std::string> out;
    std::string cur;
    bool in_word = false;
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i)
    {
        const char c = s[i];
        if (quote)
        {
            if (c == quote)
                quote = 0;
            else if (c == '\\' && quote == '"' && i + 1 < s.size())
                cur += s[++i];
            else
                cur += c;
            continue;
        }
        if (c == ' ' || c == '\t')
        {
            if (in_word)
                out.push_back(std::move(cur));
            cur.clear();
            in_word = false;
            continue;
        }
        in_word = true;
        if (c == '\'' || c == '"')
            quote = c;
        else if (c == '\\' && i + 1 < s.size())
            cur += s[++i];
        else
            cur += c;
    }
    if (in_word)
        out.push_back(std::move(cur));
    return out;
}

std::string last_name(std::string_view path)
{
    const size_t slash = path.rfind('/');
    return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

constexpr size_t chunk = 256u << 10;
constexpr size_t send_ahead = 1u << 20;

}   // namespace

struct source_file
{
    target t;
    uint64_t size{0}, off{0};
    std::function<void(bool)> done;
    std::string buf;
};

std::unique_ptr<scp> scp::make(fs::backing& store, fs::who who, std::string_view command, ssh::channel_out& out,
                               std::function<void()> kick)
{
    const std::vector<std::string> w = words_of(command);
    if (w.empty() || (w[0] != "scp" && !w[0].ends_with("/scp")))
        return nullptr;
    auto s = std::make_unique<scp>(store, std::move(who), out, std::move(kick));
    bool to = false, from = false, options = true;
    std::vector<std::string> paths;
    for (size_t i = 1; i < w.size(); ++i)
    {
        const std::string& a = w[i];
        if (options && a == "--")
        {
            options = false;
            continue;
        }
        if (options && a.size() > 1 && a[0] == '-')
        {
            for (size_t k = 1; k < a.size(); ++k)
                switch (a[k])
                {
                    case 't': to = true; break;
                    case 'f': from = true; break;
                    case 'r': s->m_recursive = true; break;
                    case 'p': s->m_preserve = true; break;
                    case 'd': s->m_target_dir_flag = true; break;
                    case 'v':
                    case 'q':
                    case 'E': break;
                    default: return nullptr;
                }
            continue;
        }
        paths.push_back(a);
    }
    if (to == from || paths.size() != 1)
        return nullptr;
    s->m_sink = to;
    s->m_path = paths[0];
    if (s->m_sink)
        s->sink_start();
    else
        s->source_start();
    return s;
}

scp::scp(fs::backing& store, fs::who who, ssh::channel_out& out, std::function<void()> kick)
    : m_store(store), m_who(std::move(who)), m_out(out), m_kick(std::move(kick)), m_alive(std::make_shared<bool>(true))
{
}

scp::~scp()
{
    *m_alive = false;
}

void scp::kick()
{
    if (m_kick)
        m_kick();
}

void scp::ok_byte()
{
    m_out.send(std::string_view("\0", 1));
}

void scp::finish(bool ok)
{
    if (m_done)
        return;
    m_done = true;
    m_out.exit(ok && !m_failed ? 0 : 1);
}

void scp::data(std::string_view bytes)
{
    // Nothing comes after the end (finish, channel_out::exit): connection_layer drops it, and this is the belt.
    if (m_done)
        return;
    m_in.append(bytes);
    if (m_sink)
        sink_run();
    else
        take_acks();
}

void scp::eof()
{
    // The client sent all it had: a sink that is between files is done.
    if (m_sink && m_state == sink_state::line && !m_busy)
        finish(true);
}

void scp::drained()
{
    if (auto more = std::exchange(m_more, {}))
        more();
}

// ─── Sink: scp -t ───────────────────────────────────────────────────────────

void scp::sink_start()
{
    target t;
    if (!resolve_path(m_store, m_who, m_path, t))
    {
        sink_fail(m_path + ": No such file or directory", true);
        return;
    }
    const auto ready = [this](bool is_dir)
    {
        m_target_is_dir = is_dir;
        if (m_target_dir_flag && !is_dir)
        {
            sink_fail(m_path + ": Not a directory", true);
            return;
        }
        m_ready = true;
        ok_byte();
        sink_run();
    };
    if (t.root || t.share_root)
    {
        ready(true);
        return;
    }
    auto alive = m_alive;
    m_busy = true;
    m_store.stat(m_who, t.share, t.key, [this, alive, ready](fs::node n)
    {
        if (!*alive)
            return;
        m_busy = false;
        ready(n.err == fs::fs_err::ok && n.directory);
        kick();
    });
}

void scp::sink_fail(std::string_view why, bool fatal)
{
    std::string line(1, fatal ? '\2' : '\1');
    line += "scp: ";
    line += why;
    line += '\n';
    m_out.send(line);
    m_failed = true;
    if (fatal)
        finish(false);
}

void scp::sink_run()
{
    while (m_ready && !m_busy && !m_done)
    {
        if (m_state == sink_state::line)
        {
            if (m_in.empty())
                return;
            const size_t nl = m_in.find('\n');
            if (nl == std::string::npos)
            {
                if (m_in.size() > 4096)
                    sink_fail("protocol error: a line too long", true);
                return;
            }
            const std::string line = m_in.substr(0, nl);
            m_in.erase(0, nl + 1);
            // The client's own warnings (\1) and fatal errors (\2).
            if (line[0] == '\1')
            {
                m_failed = true;
                continue;
            }
            if (line[0] == '\2')
            {
                finish(false);
                return;
            }
            sink_line(line);
            continue;
        }
        if (m_state == sink_state::body)
        {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(m_file_left, m_in.size()));
            if (n == 0)
                return;
            auto bytes = std::make_shared<std::string>(m_in, 0, n);
            m_in.erase(0, n);
            m_busy = true;
            auto alive = m_alive;
            const uint64_t off = m_file_off;
            m_file->write_kept(off, *bytes, bytes, [this, alive, n](fs::fs_err e)
            {
                if (!*alive)
                    return;
                m_busy = false;
                if (e != fs::fs_err::ok)
                {
                    sink_fail("write failed", true);
                    kick();
                    return;
                }
                m_file_off += n;
                m_file_left -= n;
                if (m_file_left == 0)
                    m_state = sink_state::body_ack;
                sink_run();
                kick();
            });
            return;
        }
        // body_ack: the client's zero after the bytes, then the file committed and answered.
        if (m_in.empty())
            return;
        const char b = m_in[0];
        m_in.erase(0, 1);
        if (b != '\0')
        {
            sink_fail("the client did not end the file", true);
            return;
        }
        m_busy = true;
        auto alive = m_alive;
        auto file = std::exchange(m_file, {});
        file->commit([this, alive, file](fs::fs_err e)
        {
            if (!*alive)
                return;
            const auto answered = [this](fs::fs_err e2)
            {
                m_busy = false;
                m_state = sink_state::line;
                if (e2 != fs::fs_err::ok)
                    sink_fail("the file could not be written");
                else
                    ok_byte();
                sink_run();
                kick();
            };
            // -p: the file's modify time as the T record before it gave it.
            if (e == fs::fs_err::ok && m_file_mtime >= 0)
            {
                m_store.set_written(m_who, m_file_share, m_file_key, fs::filetime_of_seconds(m_file_mtime), 0,
                                  [this, alive, answered](fs::fs_err e2)
                {
                    if (*alive)
                        answered(e2 == fs::fs_err::not_supported ? fs::fs_err::ok : e2);
                });
                return;
            }
            answered(e);
        });
        return;
    }
}

void scp::sink_line(std::string_view line)
{
    const char kind = line[0];
    // "T<mtime> 0 <atime> 0" (-p): the times of the C or D record that follows; the modify time is the file's.
    if (kind == 'T')
    {
        long long mt = -1;
        m_next_mtime = std::sscanf(std::string(line.substr(1)).c_str(), "%lld", &mt) == 1 && mt >= 0 ? mt : -1;
        ok_byte();
        return;
    }
    if (kind == 'E')
    {
        if (m_dirs.empty())
        {
            sink_fail("protocol error: E without D", true);
            return;
        }
        m_dirs.pop_back();
        ok_byte();
        return;
    }
    if (kind != 'C' && kind != 'D')
    {
        sink_fail("protocol error: unknown record", true);
        return;
    }
    // "Cmmmm <size> <name>" / "Dmmmm 0 <name>".
    const size_t sp1 = line.find(' ');
    const size_t sp2 = sp1 == std::string_view::npos ? sp1 : line.find(' ', sp1 + 1);
    uint64_t size = 0;
    if (sp1 != 5 || sp2 == std::string_view::npos ||
        std::from_chars(line.data() + sp1 + 1, line.data() + sp2, size).ptr != line.data() + sp2)
    {
        sink_fail("protocol error: malformed record", true);
        return;
    }
    const std::string name(line.substr(sp2 + 1));
    if (name.empty() || name == "." || name == ".." || name.find('/') != std::string::npos)
    {
        sink_fail("protocol error: bad name", true);
        return;
    }
    const std::string dest = !m_dirs.empty()  ? m_dirs.back() + "/" + name
                             : m_target_is_dir ? m_path + "/" + name
                                               : m_path;
    target t;
    const int64_t mtime = std::exchange(m_next_mtime, -1);
    if (kind == 'D')
    {
        if (!m_recursive)
        {
            sink_fail("received a directory without -r", true);
            return;
        }
        if (!resolve_path(m_store, m_who, dest, t, true))
        {
            sink_fail(dest + ": No such file or directory", true);
            return;
        }
        if (t.root || t.share_root)
        {
            m_dirs.push_back(t.path);
            ok_byte();
            return;
        }
        if (t.share.read_only)
        {
            sink_fail(dest + ": Permission denied", true);
            return;
        }
        m_busy = true;
        auto alive = m_alive;
        m_store.make_folder(m_who, t.share, t.key, [this, alive, t](fs::fs_err e)
        {
            if (!*alive)
                return;
            m_busy = false;
            if (e != fs::fs_err::ok && e != fs::fs_err::exists)
            {
                sink_fail(t.path + ": cannot make the directory", true);
                kick();
                return;
            }
            m_dirs.push_back(t.path);
            ok_byte();
            sink_run();
            kick();
        });
        return;
    }
    if (!resolve_path(m_store, m_who, dest, t) || t.root || t.share_root)
    {
        // The client sends no bytes after a refusal, and goes on with its next file.
        sink_fail(dest + ": No such file or directory");
        return;
    }
    if (t.share.read_only)
    {
        sink_fail(dest + ": Permission denied");
        return;
    }
    m_busy = true;
    auto alive = m_alive;
    m_file_mtime = mtime;
    m_file_share = t.share;
    m_file_key = t.key;
    m_store.stage(m_who, t.share, t.key, false, [this, alive, size, dest](fs::fs_err e, std::shared_ptr<fs::staging> st)
    {
        if (!*alive)
            return;
        m_busy = false;
        if (e != fs::fs_err::ok || !st)
        {
            sink_fail(dest + ": cannot be written");
            sink_run();
            kick();
            return;
        }
        m_file = std::move(st);
        m_file_off = 0;
        m_file_left = size;
        m_state = size == 0 ? sink_state::body_ack : sink_state::body;
        ok_byte();
        sink_run();
        kick();
    });
}

// ─── Source: scp -f ─────────────────────────────────────────────────────────

void scp::source_start()
{
    m_ready = true;
    // The client says it is ready with a zero byte first.
    wait_ack([this](bool ok)
    {
        if (!ok)
        {
            finish(false);
            return;
        }
        send_path(m_path, [this](bool) { finish(true); });
    });
}

void scp::wait_ack(std::function<void(bool)> cb)
{
    m_ack = std::move(cb);
    take_acks();
}

void scp::take_acks()
{
    while (m_ack && !m_in.empty())
    {
        const char b = m_in[0];
        if (b == '\0')
        {
            m_in.erase(0, 1);
            auto cb = std::exchange(m_ack, {});
            cb(true);
            continue;
        }
        const size_t nl = m_in.find('\n');
        if (nl == std::string::npos && m_in.size() < 4096)
            return;
        m_in.erase(0, nl == std::string::npos ? m_in.size() : nl + 1);
        m_failed = true;
        auto cb = std::exchange(m_ack, {});
        cb(b == '\1');
    }
}

void scp::send_path(const std::string& path, std::function<void(bool)> done)
{
    target t;
    if (!resolve_path(m_store, m_who, path, t))
    {
        m_out.send("\1scp: " + path + ": No such file or directory\n");
        m_failed = true;
        done(false);
        return;
    }
    if (t.root || t.share_root)
    {
        send_dir(t, t.root ? std::string("drive") : t.share.name, std::move(done));
        return;
    }
    auto alive = m_alive;
    m_store.stat(m_who, t.share, t.key, [this, alive, t, done](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            m_out.send("\1scp: " + t.path + ": No such file or directory\n");
            m_failed = true;
            done(false);
        }
        else if (n.directory)
            send_dir(t, last_name(t.path), done);
        else
            send_file(t, n, last_name(t.path), done);
        kick();
    });
}

void scp::send_file(const target& t, const fs::node& n, std::string name, std::function<void(bool)> done)
{
    auto f = std::make_shared<source_file>();
    f->t = t;
    f->size = n.size;
    f->done = std::move(done);
    const auto header = [this, f, name, ro = t.share.read_only]()
    {
        m_out.send(std::string(ro ? "C0444 " : "C0644 ") + std::to_string(f->size) + " " + name + "\n");
        wait_ack([this, f](bool ok)
        {
            if (!ok)
            {
                f->done(false);
                return;
            }
            send_bytes(f);
        });
    };
    if (!m_preserve)
    {
        header();
        return;
    }
    const int64_t m = n.mtime_ms / 1000;
    m_out.send("T" + std::to_string(m) + " 0 " + std::to_string((n.times_set & fs::time_accessed) ? fs::seconds_of_filetime(n.accessed_ft) : m) + " 0\n");
    wait_ack([header, f](bool ok)
    {
        if (!ok)
            f->done(false);
        else
            header();
    });
}

void scp::send_bytes(std::shared_ptr<source_file> f)
{
    if (f->off >= f->size)
    {
        // The file's end, then the client's zero.
        ok_byte();
        wait_ack(f->done);
        return;
    }
    // No more than a MiB waits for the client's window; the rest is read when it has taken it.
    if (m_out.pending() >= send_ahead)
    {
        m_more = [this, f]() { send_bytes(f); };
        return;
    }
    const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(f->size - f->off, chunk));
    f->buf.resize(n);
    auto alive = m_alive;
    m_store.read_into(m_who, f->t.share, f->t.key, f->off, n, f->buf.data(), [this, alive, f, n](fs::fs_err e, uint32_t got)
    {
        if (!*alive)
            return;
        // A file that shrank since its header: what is missing goes as zeros, and the transfer counts as failed,
        // since the client must be given the bytes the header promised.
        if (e != fs::fs_err::ok || got < n)
        {
            std::fill(f->buf.begin() + (e == fs::fs_err::ok ? got : 0), f->buf.end(), '\0');
            m_failed = true;
        }
        m_out.send(f->buf);
        f->off += n;
        send_bytes(f);
        kick();
    });
}

void scp::send_dir(const target& t, std::string name, std::function<void(bool)> done)
{
    if (!m_recursive)
    {
        m_out.send("\1scp: " + t.path + ": not a regular file\n");
        m_failed = true;
        done(false);
        return;
    }
    struct walk
    {
        target t;
        std::vector<std::string> children;
        std::string cursor;
        size_t next{0};
        std::function<void(bool)> done;
        // Called once; what it held (the walk's own steps) let go with it, so nothing keeps the walk alive after.
        void end(bool ok)
        {
            auto d = std::move(done);
            done = nullptr;
            if (d)
                d(ok);
        }
    };
    auto w = std::make_shared<walk>();
    w->t = t;
    w->done = std::move(done);
    auto alive = m_alive;
    // Every child sent in turn, then the folder's end.
    auto step = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak = step;
    *step = [this, alive, w, weak]()
    {
        auto self = weak.lock();
        if (!*alive || !self)
            return;
        if (w->next < w->children.size())
        {
            const std::string child = w->children[w->next++];
            send_path(child, [self](bool) { (*self)(); });
            return;
        }
        m_out.send(std::string_view("E\n"));
        wait_ack([w](bool ok) { w->end(ok); });
    };
    const auto listed = [this, alive, w, step]()
    {
        m_out.send("D0755 0 " + (w->t.root ? std::string("drive") : last_name(w->t.path)) + "\n");
        wait_ack([w, step](bool ok)
        {
            if (!ok)
                w->end(false);
            else
                (*step)();
        });
    };
    (void)name;
    if (t.root)
    {
        for (const fs::share& s : m_store.shares(m_who))
            w->children.push_back("/" + s.name);
        listed();
        return;
    }
    const std::string folder = t.share_root ? t.key : t.key + "/";
    auto page = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> wpage = page;
    *page = [this, alive, w, folder, wpage, listed]()
    {
        auto self = wpage.lock();
        if (!self)
            return;
        m_store.list(m_who, w->t.share, folder, w->cursor, 1000,
                     [this, alive, w, self, listed](fs::fs_err e, std::vector<fs::entry> entries, std::string next)
        {
            if (!*alive)
                return;
            if (e == fs::fs_err::ok)
                for (const fs::entry& x : entries)
                    if (!x.name.empty())
                        w->children.push_back(w->t.path + "/" + x.name);
            w->cursor = std::move(next);
            if (e == fs::fs_err::ok && !w->cursor.empty() && w->children.size() < 100000)
                (*self)();
            else
                listed();
            kick();
        });
    };
    // The pages keep their function alive while they are asked; the walk keeps the step.
    w->done = [d = std::move(w->done), page, step](bool ok) { d(ok); };
    (*page)();
}

}   // namespace socketley::storage::sftp
