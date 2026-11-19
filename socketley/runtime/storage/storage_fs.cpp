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
    }

    uint64_t size() const override { return m_size; }

    void write(uint64_t off, std::string_view data, std::function<void(fs::fs_err)> cb) override
    {
        auto buf = std::make_shared<std::string>(data);
        auto alive = m_alive;
        const uint64_t end = off + data.size();
        if (!m_run.m_io.pwrite(m_fd, buf->data(), static_cast<uint32_t>(buf->size()), off,
            [this, alive, buf, end, cb](int64_t r)
            {
                if (!*alive)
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
        auto alive = m_alive;
        if (!m_run.m_io.pread(m_fd, buf->data(), static_cast<uint32_t>(buf->size()), off, [alive, buf, cb](int64_t r)
            {
                if (!*alive)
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
        s3_error err;
        auto op = m_run.begin_own_put(m_bucket, m_key, object_meta{}, m_size, err, false);
        if (!op)
        {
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
        auto cb = std::move(p->cb);
        p->cb = nullptr;
        auto self = std::move(p->self);
        m_pump.reset();
        cb(e);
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
    // The commit under way, held here so the put waiting for room has an owner.
    std::shared_ptr<pump> m_pump;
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

void storage_backing::stage(const fs::who& w, const fs::share& s, std::string key, bool keep,
                            std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb)
{
    auto c = judge(w);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access, nullptr);
        return;
    }
    m_run.m_store.open_tmp(s.bucket, [this, c, s, key, keep, cb](int fd, std::string name)
    {
        if (fd < 0)
        {
            cb(fs::fs_err::io, nullptr);
            return;
        }
        auto stg = std::make_shared<storage_staging>(m_run, s.bucket, key, fd, std::move(name));
        if (!keep)
        {
            cb(fs::fs_err::ok, stg);
            return;
        }
        const auto may_read = [this, c, s, key](const object_meta& m)
        {
            return m_run.app_allowed(c, "GET", s.bucket, key, {}, &m);
        };
        stg->fill(may_read, [stg, cb](fs::fs_err e)
        {
            if (e != fs::fs_err::ok)
                cb(e, nullptr);
            else
                cb(fs::fs_err::ok, stg);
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

void storage_backing::move(const fs::who& w, const fs::share& s, std::string from, std::string to, bool replace,
                           std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w);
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
