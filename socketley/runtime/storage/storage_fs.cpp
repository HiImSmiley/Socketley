// The file layer's boundary answered by the storage runtime: fs::backing over the object store, its users and its
// policies, and the SMB port the file layer serves through.
//
// A file protocol's user is judged as S3 judges the same request: a share is a bucket the user may list, a stat or a
// read is a GetObject with the object's own grants, a listing is a ListBucket of the folder, a write a PutObject,
// a removal a DeleteObject. The user an SMB client names is an access key, and its secret is the password, as the
// WebDAV drive signs in.
#include "storage_fs.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "storage_instance.h"
#include "storage_run.h"
#include "smb/smb_listener.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/ntlm.h"
#include "../../shared/storage/fs_locks.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/logging.h"

namespace socketley::storage
{

namespace
{

// What a staging copies and a commit streams at a time.
constexpr uint32_t chunk = 1u << 20;

fs::fs_err err_of(st s)
{
    switch (s)
    {
        case st::ok:                  return fs::fs_err::ok;
        case st::no_such_key:
        case st::no_such_bucket:
        case st::no_such_version:
        case st::delete_marker:       return fs::fs_err::not_found;
        case st::precondition_failed: return fs::fs_err::exists;
        case st::storage_full:        return fs::fs_err::no_space;
        case st::quota_exceeded:      return fs::fs_err::quota;
        case st::key_too_long:        return fs::fs_err::too_long;
        case st::invalid_key_name:    return fs::fs_err::name_invalid;
        case st::locked:              return fs::fs_err::access;
        case st::busy:
        case st::unavailable:         return fs::fs_err::busy;
        case st::not_supported:       return fs::fs_err::not_supported;
        default:                      return fs::fs_err::io;
    }
}

// The client's address as a policy compares it, from the "a.b.c.d:port" or "[v6]:port" a connection names it by.
bool ip_of(const std::string& text, client_ip& out)
{
    sockaddr_storage ss{};
    if (!text.empty() && text.front() == '[')
    {
        const size_t end = text.find(']');
        auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6;
        if (end == std::string::npos || ::inet_pton(AF_INET6, text.substr(1, end - 1).c_str(), &a->sin6_addr) != 1)
            return false;
    }
    else
    {
        auto* a = reinterpret_cast<sockaddr_in*>(&ss);
        a->sin_family = AF_INET;
        if (::inet_pton(AF_INET, text.substr(0, text.find(':')).c_str(), &a->sin_addr) != 1)
            return false;
    }
    out = client_ip_from(reinterpret_cast<const sockaddr*>(&ss));
    return true;
}

uint64_t id_of(std::string_view bucket, std::string_view key)
{
    return std::hash<std::string>{}(std::string(bucket) + '\n' + std::string(key)) | 1;
}

fs::node file_node(std::string_view bucket, std::string_view key, const object_meta& m)
{
    fs::node n;
    n.err      = fs::fs_err::ok;
    n.size     = m.size;
    n.mtime_ms = m.mtime_ms;
    n.etag     = m.etag();
    n.file_id  = id_of(bucket, key);
    return n;
}

}   // namespace

// ─── Staging ────────────────────────────────────────────────────────────────

class storage_staging final : public fs::staging, public std::enable_shared_from_this<storage_staging>
{
public:
    storage_staging(storage_run& run, std::string bucket, std::string key, int fd, std::string tmp)
        : m_run(run), m_bucket(std::move(bucket)), m_key(std::move(key)), m_fd(fd), m_tmp(std::move(tmp))
    {
    }
    ~storage_staging() override
    {
        *m_alive = false;
        if (m_fd >= 0)
            m_run.m_loop.close_fd(m_fd);
        m_run.m_store.drop_tmp(m_bucket, m_tmp);
        if (const auto it = m_run.m_live_stagings.find(m_bucket + '\0' + m_key);
            it != m_run.m_live_stagings.end() && it->second.expired())
            m_run.m_live_stagings.erase(it);
    }

    uint64_t size() const override { return m_size; }

    void write(uint64_t off, std::string_view data, std::function<void(fs::fs_err)> cb) override
    {
        auto buf = std::make_shared<std::string>(data);
        // Each I/O holds the staging until it completes: another open reads through a staging it does not own, and
        // its owner may close meanwhile.
        auto self = shared_from_this();
        const uint64_t end = off + data.size();
        if (!m_run.m_io.pwrite(m_fd, buf->data(), static_cast<uint32_t>(buf->size()), off,
            [this, self, buf, end, cb](int64_t r)
            {
                if (!*m_alive)
                    return;
                if (r != static_cast<int64_t>(buf->size()))
                {
                    cb(r == -ENOSPC || r == -EDQUOT ? fs::fs_err::no_space : fs::fs_err::io);
                    return;
                }
                m_size = std::max(m_size, end);
                cb(fs::fs_err::ok);
            }))
            cb(fs::fs_err::io);
    }

    void truncate(uint64_t n, std::function<void(fs::fs_err)> cb) override
    {
        // A metadata change of a file of the bucket's tmp/, which no client's bytes wait behind.
        if (::ftruncate(m_fd, static_cast<off_t>(n)) < 0)
        {
            cb(errno == ENOSPC ? fs::fs_err::no_space : fs::fs_err::io);
            return;
        }
        m_size = n;
        cb(fs::fs_err::ok);
    }

    void read(uint64_t off, uint32_t len, std::function<void(fs::fs_err, std::string)> cb) override
    {
        if (off >= m_size)
        {
            cb(fs::fs_err::ok, {});
            return;
        }
        auto buf = std::make_shared<std::string>(static_cast<size_t>(std::min<uint64_t>(len, m_size - off)), '\0');
        auto self = shared_from_this();
        if (!m_run.m_io.pread(m_fd, buf->data(), static_cast<uint32_t>(buf->size()), off, [self, buf, cb](int64_t r)
            {
                if (!*self->m_alive)
                    return;
                if (r < 0)
                {
                    cb(fs::fs_err::io, {});
                    return;
                }
                buf->resize(static_cast<size_t>(r));
                cb(fs::fs_err::ok, std::move(*buf));
            }))
            cb(fs::fs_err::io, {});
    }

    // The staged bytes streamed into a put of the key, as a client's PUT of the same bytes would be stored.
    void commit(std::function<void(fs::fs_err)> cb) override
    {
        // A commit asked for while one runs goes when it is over, with the bytes as they are then.
        if (m_pump || m_announcing)
        {
            m_queued.push_back(std::move(cb));
            return;
        }
        // Shard 0 hears of it first, so the change it makes ends no client's lease: the writer's breaks went with
        // each WRITE, and the key's owner, which tells shard 0 of every change, cannot tell this one from another's.
        m_announcing = true;
        auto self = shared_from_this();
        m_run.fs_own_put(m_bucket + '\0' + m_key, true, [this, self, cb = std::move(cb)]() mutable
        {
            m_announcing = false;
            start(std::move(cb));
        });
    }

    // The commit itself, once shard 0 knows it is the drive's.
    void start(std::function<void(fs::fs_err)> cb)
    {
        s3_error err;
        auto op = m_run.begin_own_put(m_bucket, m_key, object_meta{}, m_size, err, false);
        if (!op)
        {
            m_run.fs_own_put(m_bucket + '\0' + m_key, false, []() {});
            cb(fs::fs_err::io);
            return;
        }
        auto pm = std::make_shared<pump>();
        pm->op = std::move(op);
        pm->buf.resize(chunk);
        pm->cb = std::move(cb);
        // The staging lives until its commit is over, whoever lets go of it meanwhile (a connection that closes).
        pm->self = shared_from_this();
        m_pump = pm;
        // The put's callbacks hold the pump weakly, or the pump that owns the put would keep both forever.
        std::weak_ptr<pump> weak = pm;
        auto alive = m_alive;
        pm->op->on_ready([this, alive, weak]()
        {
            if (auto p = weak.lock(); p && *alive)
                step(p);
        });
        pm->op->on_failed([this, alive, weak](st why)
        {
            if (auto p = weak.lock(); p && *alive && !p->done)
                end(p, err_of(why));
        });
        step(pm);
    }

    // A staging made of the object's bytes as they are now, before the first write lands on them, when `may_read` lets
    // them be read, since the handle reads them back.
    void fill(std::function<bool(const object_meta&)> may_read, std::function<void(fs::fs_err)> cb)
    {
        auto alive = m_alive;
        m_run.m_store.open_object(m_bucket, m_key, 0, [this, alive, may_read, cb](open_result o)
        {
            if (!*alive)
            {
                if (o.fd >= 0)
                    ::close(o.fd);
                return;
            }
            if (o.status == st::no_such_key)
            {
                cb(fs::fs_err::ok);
                return;
            }
            if (o.status == st::ok && !may_read(o.meta))
            {
                if (o.fd >= 0)
                    m_run.m_loop.close_fd(o.fd);
                cb(fs::fs_err::access);
                return;
            }
            if (o.status != st::ok || is_encrypted(o.meta) || is_compressed(o.meta) || is_tiered(o.meta))
            {
                if (o.fd >= 0)
                    m_run.m_loop.close_fd(o.fd);
                cb(o.status != st::ok ? err_of(o.status) : fs::fs_err::not_supported);
                return;
            }
            auto c = std::make_shared<copy>();
            c->src = o.fd;
            c->base = o.data_off;
            c->size = o.meta.size;
            c->buf.resize(chunk);
            c->cb = cb;
            copy_step(c);
        });
    }

private:
    struct pump
    {
        std::shared_ptr<put_op> op;
        std::string buf;
        uint64_t read{0};
        size_t   fill{0}, at{0};
        bool     reading{false}, finishing{false}, done{false};
        std::function<void(fs::fs_err)> cb;
        std::shared_ptr<storage_staging> self;
    };
    struct copy
    {
        int src{-1};
        uint64_t base{0}, size{0}, at{0};
        std::string buf;
        std::function<void(fs::fs_err)> cb;
    };

    // The commit's answer, once: the pump and the staging's hold on itself let go of before it is given.
    void end(const std::shared_ptr<pump>& p, fs::fs_err e)
    {
        p->done = true;
        m_run.fs_own_put(m_bucket + '\0' + m_key, false, []() {});
        auto cb = std::move(p->cb);
        p->cb = nullptr;
        auto self = std::move(p->self);
        m_pump.reset();
        auto queued = std::move(m_queued);
        m_queued.clear();
        // The key's handles on this shard pin what the commit made before it is answered, so a client that renames
        // or removes the key next has its other opens read these bytes and not the ones they were opened on.
        if (e == fs::fs_err::ok)
        {
            m_run.repin(m_bucket + '\0' + m_key, [this, self, cb, e, queued = std::move(queued)]() mutable
            {
                answered(std::move(cb), e, std::move(queued));
            });
            return;
        }
        answered(std::move(cb), e, std::move(queued));
    }

    void answered(std::function<void(fs::fs_err)> cb, fs::fs_err e, std::vector<std::function<void(fs::fs_err)>> queued)
    {
        cb(e);
        if (!queued.empty())
            commit([queued = std::move(queued)](fs::fs_err e2)
            {
                for (const auto& q : queued)
                    q(e2);
            });
    }

    void step(const std::shared_ptr<pump>& p)
    {
        if (p->done || p->reading || p->finishing)
            return;
        if (p->op->failed())
        {
            end(p, err_of(p->op->status()));
            return;
        }
        // What was read goes to the put first, as far as it takes it.
        while (p->at < p->fill)
        {
            const size_t took = p->op->append(p->buf.data() + p->at, p->fill - p->at);
            p->at += took;
            if (took == 0)
                return;
        }
        if (p->read == m_size)
        {
            p->finishing = true;
            auto alive = m_alive;
            std::weak_ptr<pump> weak = p;
            p->op->finish(nullptr, [this, alive, weak](put_result pr)
            {
                auto q = weak.lock();
                if (!q || !*alive || q->done)
                    return;
                if (pr.status == st::ok)
                    m_run.notify_put(m_bucket, m_key, pr.meta);
                end(q, err_of(pr.status));
            });
            return;
        }
        p->reading = true;
        p->fill = p->at = 0;
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(chunk, m_size - p->read));
        auto alive = m_alive;
        if (!m_run.m_io.pread(m_fd, p->buf.data(), n, p->read, [this, alive, p](int64_t r)
            {
                if (!*alive || p->done)
                    return;
                p->reading = false;
                if (r <= 0)
                {
                    p->op->abort();
                    end(p, fs::fs_err::io);
                    return;
                }
                p->read += static_cast<uint64_t>(r);
                p->fill = static_cast<size_t>(r);
                step(p);
            }))
        {
            p->op->abort();
            end(p, fs::fs_err::io);
        }
    }

    void copy_step(const std::shared_ptr<copy>& c)
    {
        if (c->at == c->size)
        {
            m_run.m_loop.close_fd(c->src);
            m_size = c->size;
            c->cb(fs::fs_err::ok);
            return;
        }
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(chunk, c->size - c->at));
        auto alive = m_alive;
        const auto fail = [this, c]()
        {
            m_run.m_loop.close_fd(c->src);
            c->cb(fs::fs_err::io);
        };
        if (!m_run.m_io.pread(c->src, c->buf.data(), n, c->base + c->at, [this, alive, c, fail](int64_t r)
            {
                if (!*alive)
                    return;
                if (r <= 0)
                {
                    fail();
                    return;
                }
                const uint32_t got = static_cast<uint32_t>(r);
                if (!m_run.m_io.pwrite(m_fd, c->buf.data(), got, c->at, [this, alive, c, got, fail](int64_t w)
                    {
                        if (!*alive)
                            return;
                        if (w != static_cast<int64_t>(got))
                        {
                            fail();
                            return;
                        }
                        c->at += got;
                        copy_step(c);
                    }))
                    fail();
            }))
            fail();
    }

    storage_run& m_run;
    std::string  m_bucket, m_key;
    int          m_fd{-1};
    std::string  m_tmp;
    uint64_t     m_size{0};
    // The commit under way, held here so the put waiting for room has an owner, and those asked for meanwhile.
    std::shared_ptr<pump> m_pump;
    // Shard 0 is being told of a commit, which those asked meanwhile wait behind.
    bool m_announcing{false};
    std::vector<std::function<void(fs::fs_err)>> m_queued;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

// ─── Handles ────────────────────────────────────────────────────────────────

// An open's share modes and lease in shard 0's table, and the object file it was opened on: read while the key holds
// that version or none, and the key's newer version once another client has written one.
class storage_handle final : public fs::handle
{
public:
    storage_handle(storage_run& run, std::shared_ptr<conn> c, std::string bucket, std::string key, uint64_t id,
                   std::string lease)
        : m_run(run), m_store_alive(run.m_store.alive_token()), m_c(std::move(c)), m_bucket(std::move(bucket)),
          m_key(std::move(key)), m_id(id), m_lease(std::move(lease))
    {
        // A break that comes before the protocol has said where breaks go (its file is still being pinned) waits.
        *m_sink = [this](const fs::lease_break& b)
        {
            if (m_on_break)
                m_on_break(b);
            else
                m_early.push_back(b);
        };
        m_run.m_break_sinks[m_id] = m_sink;
        m_run.m_flush_sinks[m_id] = m_flush;
        // A staging of the key committed: the handle reads the object it made, even once the key is renamed.
        *m_repin = [this](std::function<void()> done)
        {
            auto alive = m_alive;
            m_run.m_store.open_object(m_bucket, m_key, 0, [this, alive, done](open_result o)
            {
                if (!*alive)
                {
                    if (o.fd >= 0)
                        ::close(o.fd);
                    done();
                    return;
                }
                pin(std::move(o));
                done();
            });
        };
        m_run.m_pin_sinks.emplace(m_bucket + '\0' + m_key, m_repin);
    }
    ~storage_handle() override
    {
        *m_alive = false;
        if (m_store_alive.expired() || !*m_store_alive.lock())
        {
            if (m_fd >= 0)
                ::close(m_fd);
            return;
        }
        m_run.m_break_sinks.erase(m_id);
        m_run.m_flush_sinks.erase(m_id);
        if (m_fd >= 0)
            m_run.m_loop.close_fd(m_fd);
        bytes::writer w;
        w.u64(m_id);
        m_run.handle_op("G" + w.take(), [](fs::fs_err) {});
    }

    // The object file as it was opened, when it is one the drive reads as it lies.
    void pin(open_result o)
    {
        if (o.status != st::ok || is_encrypted(o.meta) || is_compressed(o.meta) || is_tiered(o.meta) ||
            !m_run.app_allowed(m_c, "GET", m_bucket, m_key, {}, &o.meta))
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            return;
        }
        if (m_fd >= 0)
            m_run.m_loop.close_fd(m_fd);
        m_fd   = o.fd;
        m_off  = o.data_off;
        m_meta = std::move(o.meta);
    }

    void read(uint64_t off, uint32_t len, std::function<void(fs::fs_err, std::string)> cb) override
    {
        // Another open of the key on this shard is writing it: its bytes are the file's, committed or not.
        if (const auto live = m_run.live_staging(m_bucket, m_key))
        {
            live->read(off, len, std::move(cb));
            return;
        }
        auto alive = m_alive;
        m_run.m_store.stat_object(m_bucket, m_key, [this, alive, off, len, cb](st r, const object_meta& m)
        {
            if (!*alive)
                return;
            const bool there = r == st::ok && !is_delete_marker(m);
            if (!there || (m_fd >= 0 && same_version(m, m_meta)))
            {
                read_pinned(off, len, cb);
                return;
            }
            // Another client wrote the key since: its bytes are the file's now.
            m_run.m_store.open_object(m_bucket, m_key, 0, [this, alive, off, len, cb](open_result o)
            {
                if (!*alive)
                {
                    if (o.fd >= 0)
                        ::close(o.fd);
                    return;
                }
                pin(std::move(o));
                read_pinned(off, len, cb);
            });
        });
    }

    void renamed(std::string key) override
    {
        m_key = std::move(key);
        m_repin = std::make_shared<std::function<void(std::function<void()>)>>(*m_repin);
        m_run.m_pin_sinks.emplace(m_bucket + '\0' + m_key, m_repin);
        bytes::writer w;
        w.u64(m_id);
        w.bytes(m_bucket + '\0' + m_key);
        m_run.handle_op("N" + w.take(), [](fs::fs_err) {});
    }

    void lock(std::vector<fs::range_req> ranges, bool unlock, std::function<void(fs::fs_err)> cb) override
    {
        bytes::writer w;
        w.u64(m_id);
        w.flag(unlock);
        w.u32(static_cast<uint32_t>(ranges.size()));
        for (const fs::range_req& r : ranges)
        {
            w.u64(r.off);
            w.u64(r.len);
            w.flag(r.exclusive);
        }
        auto alive = m_alive;
        m_run.handle_op("B" + w.take(), [alive, cb](fs::fs_err e)
        {
            if (*alive)
                cb(e);
        });
    }

    bool staged_size(uint64_t& size) const override
    {
        const auto live = m_run.live_staging(m_bucket, m_key);
        if (live)
            size = live->size();
        return live != nullptr;
    }

    bool blocked(uint64_t off, uint64_t len, bool write) const override
    {
        return m_run.ranges_blocked(m_bucket + '\0' + m_key, m_id, off, len, write);
    }

    void on_break(std::function<void(const fs::lease_break&)> fn) override
    {
        m_on_break = std::move(fn);
        auto early = std::move(m_early);
        m_early.clear();
        for (const fs::lease_break& b : early)
            m_on_break(b);
    }

    void ack(uint32_t state, std::function<void(fs::fs_err)> cb) override
    {
        bytes::writer w;
        w.u64(m_id);
        w.bytes(m_lease);
        w.u32(state);
        auto alive = m_alive;
        m_run.handle_op("k" + w.take(), [alive, cb](fs::fs_err e)
        {
            if (*alive)
                cb(e);
        });
    }

    void on_flush(std::function<void(std::function<void()>)> fn) override { *m_flush = std::move(fn); }

    void written() override
    {
        // Only when this shard knows of another client's cache to break, so a write costs no round trip otherwise.
        const std::string k = m_bucket + '\0' + m_key;
        if (!m_run.leases_stale_on_write(k, m_lease))
            return;
        bytes::writer w;
        w.bytes(k);
        w.bytes(m_lease);
        m_run.handle_op("Y" + w.take(), [](fs::fs_err) {});
    }

private:
    void read_pinned(uint64_t off, uint32_t len, const std::function<void(fs::fs_err, std::string)>& cb)
    {
        if (m_fd < 0 || off >= m_meta.size)
        {
            cb(fs::fs_err::ok, {});
            return;
        }
        auto buf = std::make_shared<std::string>(static_cast<size_t>(std::min<uint64_t>(len, m_meta.size - off)), '\0');
        auto alive = m_alive;
        if (!m_run.m_io.pread(m_fd, buf->data(), static_cast<uint32_t>(buf->size()), m_off + off,
            [alive, buf, cb](int64_t n)
            {
                if (!*alive)
                    return;
                if (n < 0)
                {
                    cb(fs::fs_err::io, {});
                    return;
                }
                buf->resize(static_cast<size_t>(n));
                cb(fs::fs_err::ok, std::move(*buf));
            }))
            cb(fs::fs_err::io, {});
    }

    storage_run&          m_run;
    std::weak_ptr<bool>   m_store_alive;
    std::shared_ptr<conn> m_c;
    std::string           m_bucket, m_key;
    uint64_t              m_id{0};
    std::string           m_lease;
    std::shared_ptr<std::function<void(const fs::lease_break&)>> m_sink{
        std::make_shared<std::function<void(const fs::lease_break&)>>()};
    std::function<void(const fs::lease_break&)> m_on_break;
    std::shared_ptr<std::function<void(std::function<void()>)>> m_repin{
        std::make_shared<std::function<void(std::function<void()>)>>()};
    std::shared_ptr<std::function<void(std::function<void()>)>> m_flush{
        std::make_shared<std::function<void(std::function<void()>)>>()};
    std::vector<fs::lease_break> m_early;
    int                   m_fd{-1};
    size_t                m_off{0};
    object_meta           m_meta;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

// ─── The backing ────────────────────────────────────────────────────────────

storage_backing::storage_backing(storage_run& run) : m_run(run) {}

std::shared_ptr<conn> storage_backing::judge(const fs::who& w)
{
    auto c = std::make_shared<conn>();
    c->run = &m_run;
    // A policy's aws:SourceIp sees the drive's client, as it sees an HTTP one.
    c->peer = w.address;
    c->ip_known = ip_of(w.address, c->ip);
    if (w.guest || !m_run.m_auth)
    {
        c->anonymous = true;
        return c;
    }
    const auth_verdict v = m_run.m_auth->authorize_key(w.user);
    if (!v.allowed && !v.anonymous)
    {
        c->anonymous = true;
        return c;
    }
    c->user      = v.user;
    c->principal = v.principal;
    c->anonymous = v.anonymous;
    return c;
}

std::vector<fs::share> storage_backing::shares(const fs::who& w)
{
    std::vector<fs::share> out;
    const auto c = judge(w);
    for (const bucket_info& b : m_run.m_store.buckets())
        if (m_run.lists_bucket(c, b))
        {
            fs::share s;
            s.name     = b.name;
            s.bucket   = b.name;
            s.guest_ok = m_run.m_owner.get_anonymous();
            out.push_back(std::move(s));
        }
    return out;
}

std::string storage_backing::nt_hash(std::string_view user)
{
    if (!m_run.m_auth)
        return {};
    const std::string secret = m_run.m_auth->smb_secret(user);
    // A short secret is a password NTLM's proof gives away to anyone who records one sign-in.
    if (!secret.empty() && secret.size() < 20)
    {
        if (m_short_said.insert(std::string(user)).second)
            LOG_WARN(("storage: the secret of " + std::string(user) +
                      " is shorter than 20 characters, which SMB does not sign in with").c_str());
        return {};
    }
    return secret.empty() ? std::string{} : ntlm::nt_hash(secret);
}

void storage_backing::stat(const fs::who& w, const fs::share& s, std::string key, std::function<void(fs::node)> cb)
{
    if (!key.empty() && key.back() == '/')
        key.pop_back();
    if (key.empty() || key + "/" == s.prefix)
    {
        fs::node n;
        n.err = fs::fs_err::ok;
        n.directory = true;
        cb(n);
        return;
    }
    auto c = judge(w);
    m_run.m_store.stat_object(s.bucket, key, [this, c, s, key, cb](st r, const object_meta& m)
    {
        if (r == st::ok && !is_delete_marker(m))
        {
            fs::node n = file_node(s.bucket, key, m);
            if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &m))
                n.err = fs::fs_err::access;
            cb(n);
            return;
        }
        // A folder is its marker or anything under it.
        if (!m_run.app_lists(c, s.bucket, key + "/", true))
        {
            cb(fs::node{});
            return;
        }
        list_query q;
        q.prefix   = key + "/";
        q.max_keys = 1;
        m_run.m_node.list(s.bucket, q, [s, key, cb](st r2, list_page p)
        {
            fs::node n;
            if (r2 == st::ok && (!p.objects.empty() || !p.prefixes.empty()))
            {
                n.err = fs::fs_err::ok;
                n.directory = true;
                n.file_id = id_of(s.bucket, key + "/");
                if (!p.objects.empty() && p.objects.front().key == key + "/")
                    n.mtime_ms = p.objects.front().meta.mtime_ms;
            }
            cb(n);
        });
    });
}

void storage_backing::list(const fs::who& w, const fs::share& s, std::string folder, std::string cursor, size_t max,
                           std::function<void(fs::fs_err, std::vector<fs::entry>, std::string)> cb)
{
    auto c = judge(w);
    if (!m_run.app_lists(c, s.bucket, folder, true))
    {
        cb(fs::fs_err::access, {}, {});
        return;
    }
    list_query q;
    q.prefix    = folder;
    q.delimiter = "/";
    q.max_keys  = max;
    if (!cursor.empty())
    {
        q.resume_at  = cursor;
        q.has_resume = true;
    }
    m_run.m_node.list(s.bucket, q, [s, folder, cb](st r, list_page p)
    {
        if (r != st::ok)
        {
            cb(err_of(r), {}, {});
            return;
        }
        // Files and folders in one order, as the store lists their keys.
        std::vector<fs::entry> out;
        out.reserve(p.objects.size() + p.prefixes.size());
        size_t i = 0, j = 0;
        while (i < p.objects.size() || j < p.prefixes.size())
        {
            const bool file = j == p.prefixes.size() || (i < p.objects.size() && p.objects[i].key < p.prefixes[j]);
            fs::entry e;
            if (file)
            {
                const list_entry& o = p.objects[i++];
                if (o.key == folder)
                    continue;
                e.name = o.key.substr(folder.size());
                e.n = file_node(s.bucket, o.key, o.meta);
            }
            else
            {
                const std::string& sub = p.prefixes[j++];
                e.name = sub.substr(folder.size(), sub.size() - folder.size() - 1);
                e.n.err = fs::fs_err::ok;
                e.n.directory = true;
                e.n.file_id = id_of(s.bucket, sub);
            }
            out.push_back(std::move(e));
        }
        cb(fs::fs_err::ok, std::move(out), p.truncated ? p.resume_at : std::string{});
    });
}

void storage_backing::read(const fs::who& w, const fs::share& s, std::string key, uint64_t off, uint32_t len,
                           std::function<void(fs::fs_err, std::string)> cb)
{
    auto c = judge(w);
    m_run.m_store.open_object(s.bucket, key, 0, [this, c, s, key, off, len, cb](open_result o)
    {
        const auto done = [this, &o](fs::fs_err e, std::string data, const std::function<void(fs::fs_err, std::string)>& f)
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            f(e, std::move(data));
        };
        if (o.status != st::ok)
        {
            done(err_of(o.status), {}, cb);
            return;
        }
        if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &o.meta))
        {
            done(fs::fs_err::access, {}, cb);
            return;
        }
        // Bytes stored sealed, packed or in a tier are read through S3 or WebDAV until the drive opens them too.
        if (is_encrypted(o.meta) || is_compressed(o.meta) || is_tiered(o.meta))
        {
            done(fs::fs_err::not_supported, {}, cb);
            return;
        }
        if (off >= o.meta.size)
        {
            done(fs::fs_err::ok, {}, cb);
            return;
        }
        auto buf = std::make_shared<std::string>(static_cast<size_t>(std::min<uint64_t>(len, o.meta.size - off)), '\0');
        const int fd = o.fd;
        o.fd = -1;
        if (!m_run.m_io.pread(fd, buf->data(), static_cast<uint32_t>(buf->size()), o.data_off + off,
            [this, fd, buf, cb](int64_t r)
            {
                m_run.m_loop.close_fd(fd);
                if (r < 0)
                {
                    cb(fs::fs_err::io, {});
                    return;
                }
                buf->resize(static_cast<size_t>(r));
                cb(fs::fs_err::ok, std::move(*buf));
            }))
        {
            m_run.m_loop.close_fd(fd);
            cb(fs::fs_err::io, {});
        }
    });
}

void storage_backing::open(const fs::who& w, const fs::share& s, std::string key, fs::open_ask ask,
                           std::function<void(fs::fs_err, std::shared_ptr<fs::handle>, fs::open_got)> cb)
{
    auto c = judge(w);
    const uint64_t id = static_cast<uint64_t>(m_run.m_store.shard()) << 48 |
                        static_cast<uint64_t>(m_run.m_handle_epoch & 0xFFFF) << 32 | (m_run.m_next_handle++ & 0xFFFFFFFF);
    bytes::writer bw;
    bw.bytes(s.bucket + '\0' + key);
    bw.u64(id);
    bw.u32(ask.uses);
    bw.u32(ask.shares);
    bw.bytes(ask.lease.key);
    bw.u32(ask.lease.want);
    bw.u32(ask.lease.epoch);
    bw.flag(ask.lease.level_only);
    bw.flag(ask.overwrite);
    bw.flag(ask.directory);
    bw.flag(ask.may_wait);
    std::weak_ptr<bool> alive = m_run.m_store.alive_token();
    m_run.handle_call("H" + bw.take(), [this, alive, c, s, key, id, ask, cb](fs::fs_err e, std::string_view more)
    {
        if (alive.expired() || !*alive.lock())
            return;
        fs::open_got got;
        bytes::reader r(more);
        uint32_t epoch = 0;
        if (e == fs::fs_err::ok &&
            (!r.u32(got.lease_state) || !r.u32(epoch) || !r.flag(got.breaking) || !r.flag(got.flushed)))
            e = fs::fs_err::io;
        got.epoch = static_cast<uint16_t>(epoch);
        if (e != fs::fs_err::ok)
        {
            cb(e, nullptr, {});
            return;
        }
        auto h = std::make_shared<storage_handle>(m_run, c, s.bucket, key, id,
                                                  got.lease_state || got.breaking ? ask.lease.key : std::string{});
        // The file as it is now, after what other shards' opens wrote was committed for this one.
        const auto found = [](fs::open_got& g, const object_meta& m)
        {
            g.sized = true;
            g.size = m.size;
            g.mtime_ms = m.mtime_ms;
        };
        if (key.empty() || key.back() == '/')
        {
            cb(fs::fs_err::ok, h, got);
            return;
        }
        if (!(ask.uses & fs::use_read))
        {
            if (!got.flushed)
            {
                cb(fs::fs_err::ok, h, got);
                return;
            }
            m_run.m_store.stat_object(s.bucket, key, [h, cb, got, found](st r, const object_meta& m) mutable
            {
                if (r == st::ok && !is_delete_marker(m))
                    found(got, m);
                cb(fs::fs_err::ok, h, got);
            });
            return;
        }
        m_run.m_store.open_object(s.bucket, key, 0, [h, cb, got, found](open_result o) mutable
        {
            if (o.status == st::ok && !is_delete_marker(o.meta))
                found(got, o.meta);
            h->pin(std::move(o));
            cb(fs::fs_err::ok, h, got);
        });
    });
}

std::shared_ptr<fs::staging> storage_run::live_staging(const std::string& bucket, const std::string& key) const
{
    const auto it = m_live_stagings.find(bucket + '\0' + key);
    return it == m_live_stagings.end() ? nullptr : it->second.lock();
}

void storage_backing::watch_locks(std::weak_ptr<std::function<void()>> fn)
{
    m_run.m_state_watchers.push_back(std::move(fn));
}

void storage_backing::stage(const fs::who& w, const fs::share& s, std::string key, bool keep,
                            std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb)
{
    auto c = judge(w);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access, nullptr);
        return;
    }
    // Every open of a key on this shard writes one staging, so each reads what the others wrote before it is
    // committed, as opens of one file on a disk do; one that empties the file empties it for all of them.
    const auto shared = [this, s, key, keep, cb](const std::shared_ptr<fs::staging>& live)
    {
        if (keep)
        {
            cb(fs::fs_err::ok, live);
            return;
        }
        live->truncate(0, [live, cb](fs::fs_err e) { cb(e, e == fs::fs_err::ok ? live : nullptr); });
    };
    if (const auto live = m_run.live_staging(s.bucket, key))
    {
        shared(live);
        return;
    }
    std::weak_ptr<bool> alive = m_run.m_store.alive_token();
    m_run.m_store.open_tmp(s.bucket, [this, alive, c, s, key, keep, cb, shared](int fd, std::string name)
    {
        if (fd < 0)
        {
            cb(fs::fs_err::io, nullptr);
            return;
        }
        auto stg = std::make_shared<storage_staging>(m_run, s.bucket, key, fd, std::move(name));
        // One made meanwhile by another open is the one, and this one goes unused.
        const auto made = [this, s, key, stg, cb, shared]()
        {
            if (const auto live = m_run.live_staging(s.bucket, key))
            {
                shared(live);
                return;
            }
            m_run.m_live_stagings[s.bucket + '\0' + key] = stg;
            cb(fs::fs_err::ok, stg);
        };
        if (!keep)
        {
            made();
            return;
        }
        const auto may_read = [this, c, s, key](const object_meta& m)
        {
            return m_run.app_allowed(c, "GET", s.bucket, key, {}, &m);
        };
        stg->fill(may_read, [alive, stg, cb, made](fs::fs_err e)
        {
            if (alive.expired() || !*alive.lock())
                return;
            if (e != fs::fs_err::ok)
                cb(e, nullptr);
            else
                made();
        });
    });
}

void storage_backing::make_folder(const fs::who& w, const fs::share& s, std::string key, std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    object_meta meta;
    meta.content_type = "application/x-directory";
    s3_error err;
    auto put = m_run.put_whole(s.bucket, key, std::move(meta), std::string{}, [cb](st r, const put_result*)
    {
        cb(err_of(r));
    }, err);
    if (!put)
        cb(fs::fs_err::io);
}

void storage_backing::remove(const fs::who& w, const fs::share& s, std::string key, bool tree,
                             std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w);
    if (!m_run.app_allowed(c, "DELETE", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    const auto gone = [this, s, key, cb]()
    {
        m_run.m_store.remove_version(s.bucket, key, {}, [this, s, key, cb](remove_result rr)
        {
            if (rr.status == st::ok && rr.existed)
                m_run.notify_delete(s.bucket, key);
            cb(rr.status == st::ok ? fs::fs_err::ok : err_of(rr.status));
        });
    };
    if (key.empty() || key.back() != '/')
    {
        gone();
        return;
    }
    // A folder goes empty and alone: its marker, once nothing lies under it.
    if (tree)
    {
        cb(fs::fs_err::not_supported);
        return;
    }
    list_query q;
    q.prefix   = key;
    q.max_keys = 2;
    m_run.m_node.list(s.bucket, q, [key, cb, gone](st r, list_page p)
    {
        if (r != st::ok)
        {
            cb(err_of(r));
            return;
        }
        for (const list_entry& e : p.objects)
            if (e.key != key)
            {
                cb(fs::fs_err::not_empty);
                return;
            }
        if (!p.prefixes.empty())
        {
            cb(fs::fs_err::not_empty);
            return;
        }
        gone();
    });
}

// A folder's rename: every key under it, its marker too, renamed in the store, sixteen at a time.
struct tree_move
{
    std::shared_ptr<conn>   c;
    fs::share               s;
    std::string             from, to;
    std::vector<list_entry> keys;
    size_t                  at{0}, inflight{0};
    fs::fs_err              err{fs::fs_err::ok};
    bool                    done{false};
    std::function<void(fs::fs_err)> cb;
};

void storage_backing::list_tree(std::shared_ptr<tree_move> t, std::string resume)
{
    list_query q;
    q.prefix = t->from;
    q.max_keys = 1000;
    if (!resume.empty())
    {
        q.resume_at  = resume;
        q.has_resume = true;
    }
    m_run.m_node.list(t->s.bucket, q, [this, t](st r, list_page p)
    {
        if (r != st::ok)
        {
            t->cb(err_of(r));
            return;
        }
        for (list_entry& e : p.objects)
            t->keys.push_back(std::move(e));
        if (p.truncated)
        {
            list_tree(t, p.resume_at);
            return;
        }
        if (t->keys.empty())
        {
            t->cb(fs::fs_err::not_found);
            return;
        }
        move_tree(t);
    });
}

void storage_backing::move_tree(std::shared_ptr<tree_move> t)
{
    while (t->inflight < 16 && t->at < t->keys.size() && t->err == fs::fs_err::ok)
    {
        const list_entry e = t->keys[t->at++];
        const std::string dst = t->to + e.key.substr(t->from.size());
        if (!m_run.app_allowed(t->c, "DELETE", t->s.bucket, e.key) || !m_run.app_allowed(t->c, "PUT", t->s.bucket, dst) ||
            !m_run.app_allowed(t->c, "GET", t->s.bucket, e.key, {}, &e.meta))
        {
            t->err = fs::fs_err::access;
            break;
        }
        ++t->inflight;
        m_run.m_store.move(t->s.bucket, e.key, dst, false, m_run.origin_of(*t->c), [this, t, e, dst](st r)
        {
            --t->inflight;
            if (r == st::ok)
            {
                m_run.notify_delete(t->s.bucket, e.key);
                m_run.notify_put(t->s.bucket, dst, e.meta);
            }
            else if (t->err == fs::fs_err::ok)
                t->err = err_of(r);
            move_tree(t);
        });
    }
    if (t->inflight == 0 && !t->done && (t->at == t->keys.size() || t->err != fs::fs_err::ok))
    {
        t->done = true;
        t->cb(t->err);
    }
}

void storage_backing::move(const fs::who& w, const fs::share& s, std::string from, std::string to, bool replace,
                           std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w);
    if (!from.empty() && from.back() == '/')
    {
        if (to.empty() || to.back() != '/')
            to += '/';
        if (from == to || to.starts_with(from) || m_run.m_store.bucket_versioning(s.bucket) != versioning::off)
        {
            // Into itself, or a bucket that keeps versions, whose rename would be a copy of every key.
            cb(from == to ? fs::fs_err::ok : to.starts_with(from) ? fs::fs_err::name_invalid : fs::fs_err::not_supported);
            return;
        }
        auto t = std::make_shared<tree_move>();
        t->c = c;
        t->s = s;
        t->from = from;
        t->to = to;
        t->cb = std::move(cb);
        // The handles clients cache under it are given back first, and no open under it is moved from under its
        // client (shard 0's 'T'); then a folder that is there already, empty or not, is not written over: Windows
        // refuses that too.
        bytes::writer w;
        w.bytes(s.bucket + '\0' + from);
        std::weak_ptr<bool> alive = m_run.m_store.alive_token();
        m_run.handle_op("T" + w.take(), [this, alive, t](fs::fs_err e)
        {
            if (alive.expired() || !*alive.lock())
                return;
            if (e != fs::fs_err::ok)
            {
                t->cb(e);
                return;
            }
            list_query probe;
            probe.prefix = t->to;
            probe.max_keys = 1;
            m_run.m_node.list(t->s.bucket, probe, [this, t](st r, list_page p)
            {
                if (r != st::ok || !p.objects.empty() || !p.prefixes.empty())
                {
                    t->cb(r != st::ok ? err_of(r) : fs::fs_err::exists);
                    return;
                }
                list_tree(t, {});
            });
        });
        return;
    }
    if (!m_run.app_allowed(c, "DELETE", s.bucket, from) || !m_run.app_allowed(c, "PUT", s.bucket, to))
    {
        cb(fs::fs_err::access);
        return;
    }
    m_run.m_store.stat_object(s.bucket, from, [this, c, s, from, to, replace, cb](st r, const object_meta& m)
    {
        if (r != st::ok)
        {
            cb(err_of(r));
            return;
        }
        if (!m_run.app_allowed(c, "GET", s.bucket, from, {}, &m))
        {
            cb(fs::fs_err::access);
            return;
        }
        m_run.m_store.move(s.bucket, from, to, replace, m_run.origin_of(*c), [this, s, from, to, m, cb](st r2)
        {
            if (r2 == st::ok)
            {
                m_run.notify_delete(s.bucket, from);
                m_run.notify_put(s.bucket, to, m);
            }
            // A bucket that keeps versions is renamed by the drive's copy, which comes with fs_move.
            cb(err_of(r2));
        });
    });
}

void storage_backing::space(const fs::who&, const fs::share&, std::function<void(uint64_t, uint64_t)> cb)
{
    // The disk under --dir; a bucket's quota, which is counted per shard, is not told yet.
    struct statvfs v{};
    if (::statvfs(m_run.m_store.options().dir.c_str(), &v) == 0)
        cb(static_cast<uint64_t>(v.f_blocks) * v.f_frsize, static_cast<uint64_t>(v.f_bavail) * v.f_frsize);
    else
        cb(0, 0);
}

// ─── The port ───────────────────────────────────────────────────────────────

bool storage_run::fs_start(std::string& err)
{
    const uint16_t port = m_owner.smb_port();
    if (!port)
        return true;
    m_fs_backing = std::make_shared<storage_backing>(*this);
    smb::server_config cfg;
    std::string name(m_owner.get_name());
    for (char& ch : name)
        ch = static_cast<char>(ch >= 'a' && ch <= 'z' ? ch - 32 : ch);
    cfg.netbios_name = name.substr(0, 15);
    const std::string domains(m_owner.get_domain());
    cfg.dns_name = domains.substr(0, domains.find(','));
    // The same on every shard and at every start, as a client that meets the name again expects.
    const std::string g = crypto::hmac_sha256("socketley smb server guid", std::string(m_owner.get_name()) + '\0' +
                                                                            m_store.options().dir);
    for (size_t i = 0; i < cfg.guid.size(); ++i)
        cfg.guid[i] = g.size() > i ? static_cast<uint8_t>(g[i]) : 0x5c;
    cfg.guests = m_owner.get_anonymous();
    cfg.start_time = 116444736000000000ull + static_cast<uint64_t>(m_store.now_ms()) * 10000;
    // --max-connections bounds it when given; otherwise a thousand drives per shard, far past a household or an office.
    const size_t max_conns = m_owner.get_max_connections() ? m_owner.get_max_connections() : 1024;
    m_smb = std::make_shared<smb::listener>(m_loop, m_owner, *m_fs_backing, cfg, max_conns);
    m_smb->set_on_accept([this] { arm_sweep(); });
    std::string why;
    if (!m_smb->listen(m_owner.smb_address(), port, why))
    {
        err = "storage: --smb " + std::to_string(port) + ": " + why +
              (port < 1024 ? " (a port below 1024 needs root or CAP_NET_BIND_SERVICE)" : "");
        m_smb.reset();
        return false;
    }
    return true;
}

}   // namespace socketley::storage
