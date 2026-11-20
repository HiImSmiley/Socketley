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
    // `hdr` the room an object header takes at the file's front, the bytes behind it, so the commit makes this file
    // the object; 0 for a bucket that encrypts, whose object is written anew from these bytes.
    storage_staging(storage_run& run, std::string bucket, std::string key, int fd, std::string tmp, uint64_t hdr,
                    object_meta base)
        : m_run(run), m_bucket(std::move(bucket)), m_key(std::move(key)), m_fd(fd), m_tmp(std::move(tmp)), m_hdr(hdr),
          m_base(std::move(base)), m_lane(run.m_hash.next_lane())
    {
        if (m_hdr && ::ftruncate(m_fd, static_cast<off_t>(m_hdr)) < 0)
            m_hash_ok = false;
    }
    ~storage_staging() override
    {
        *m_alive = false;
        if (m_fd >= 0)
            m_run.m_loop.close_fd(m_fd);
        if (m_under >= 0)
            m_run.m_loop.close_fd(m_under);
        if (!m_dropped)
            m_run.m_store.drop_tmp(m_bucket, m_tmp);
        if (const auto it = m_run.m_live_stagings.find(m_bucket + '\0' + m_key);
            it != m_run.m_live_stagings.end() && it->second.expired())
            m_run.m_live_stagings.erase(it);
    }

    uint64_t size() const override { return m_size; }
    // The key's object as it was committed, which a reader of the key reads from the object itself.
    bool settled() const override { return m_consumed; }

    void write(uint64_t off, std::string_view data, std::function<void(fs::fs_err)> cb) override
    {
        if (m_failing)
        {
            cb(fs::fs_err::io);
            return;
        }
        // The file being committed, or the object now, takes no write: it waits, for a staging made anew after.
        if (held())
        {
            m_held.push_back([this, off, d = std::string(data), cb = std::move(cb)]() mutable { write(off, d, cb); });
            renew_if_consumed();
            return;
        }
        auto buf = std::make_shared<std::string>(data);
        // Each I/O holds the staging until it completes: another open reads through a staging it does not own, and
        // its owner may close meanwhile.
        auto self = shared_from_this();
        const uint64_t end = off + data.size();
        // A write that carries on where the digests are goes into them; any other leaves them to the commit's pass.
        if (m_under >= 0)
            m_hash_ok = false;
        written_range(off, end);
        if (m_hdr && m_hash_ok && off == m_hashed)
        {
            feed(buf);
            m_hashed = end;
        }
        else if (off != m_hashed)
            m_hash_ok = false;
        ++m_writes_out;
        if (!m_run.m_io.pwrite(m_fd, buf->data(), static_cast<uint32_t>(buf->size()), m_hdr + off,
            [this, self, buf, end, cb](int64_t r)
            {
                if (!*m_alive)
                    return;
                written_one();
                if (r != static_cast<int64_t>(buf->size()))
                {
                    m_hash_ok = false;
                    cb(r == -ENOSPC || r == -EDQUOT ? fs::fs_err::no_space : fs::fs_err::io);
                    return;
                }
                m_size = std::max(m_size, end);
                cb(fs::fs_err::ok);
            }))
        {
            written_one();
            m_hash_ok = false;
            cb(fs::fs_err::io);
        }
    }

    void truncate(uint64_t n, std::function<void(fs::fs_err)> cb) override
    {
        if (m_failing)
        {
            cb(fs::fs_err::io);
            return;
        }
        if (held())
        {
            // A staging made anew for a truncation needs no bytes past it.
            if (m_consumed && !m_renewing && n < m_size)
                m_size = n;
            m_held.push_back([this, n, cb = std::move(cb)]() mutable { truncate(n, cb); });
            renew_if_consumed();
            return;
        }
        // A metadata change of a file of the bucket's tmp/, which no client's bytes wait behind.
        if (::ftruncate(m_fd, static_cast<off_t>(m_hdr + n)) < 0)
        {
            cb(errno == ENOSPC ? fs::fs_err::no_space : fs::fs_err::io);
            return;
        }
        if (n != m_hashed)
            m_hash_ok = false;
        m_size = n;
        // What lies past the new end is no longer the object's to give, nor what was written there.
        m_under_size = std::min(m_under_size, n);
        for (auto it = m_written.lower_bound(n); it != m_written.end();)
            it = m_written.erase(it);
        if (auto it = m_written.lower_bound(n); it != m_written.begin() && std::prev(it)->second > n)
            std::prev(it)->second = n;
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
        if (m_under < 0)
        {
            if (!m_run.m_io.pread(m_fd, buf->data(), static_cast<uint32_t>(buf->size()), m_hdr + off,
                [self, buf, cb](int64_t r)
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
            return;
        }
        // Over the object it was made from: what was written comes from this file, the rest from the object, and
        // past both, zeros. The pieces do not overlap, so they land in the buffer in any order.
        const uint64_t end = off + buf->size();
        struct piece { int fd; uint64_t at; uint64_t from; uint64_t len; };
        std::vector<piece> pieces;
        uint64_t at = off;
        for (auto it = m_written.upper_bound(off); at < end;)
        {
            if (it != m_written.begin() && std::prev(it)->second > at)
            {
                const uint64_t to = std::min(end, std::prev(it)->second);
                pieces.push_back({m_fd, at, m_hdr + at, to - at});
                at = to;
                continue;
            }
            const uint64_t next = it == m_written.end() ? end : std::min(end, it->first);
            if (at < m_under_size)
            {
                const uint64_t to = std::min(next, m_under_size);
                pieces.push_back({m_under, at, m_under_off + at, to - at});
            }
            at = next;
            if (it != m_written.end() && at == it->first)
                ++it;
        }
        if (pieces.empty())
        {
            cb(fs::fs_err::ok, std::move(*buf));
            return;
        }
        auto left = std::make_shared<size_t>(pieces.size());
        auto failed = std::make_shared<bool>(false);
        for (const piece& pc : pieces)
            if (!m_run.m_io.pread(pc.fd, buf->data() + (pc.at - off), static_cast<uint32_t>(pc.len), pc.from,
                [self, buf, cb, left, failed](int64_t r)
                {
                    if (!*self->m_alive)
                        return;
                    *failed = *failed || r < 0;
                    if (--*left == 0)
                    {
                        if (*failed)
                            cb(fs::fs_err::io, {});
                        else
                            cb(fs::fs_err::ok, std::move(*buf));
                    }
                }))
            {
                *failed = true;
                if (--*left == 0)
                    cb(fs::fs_err::io, {});
            }
    }

    // The staged bytes made the key's object: this file itself, its header written into the room before them, or for
    // a bucket that encrypts a put streamed from them, as a client's PUT of the same bytes would be stored.
    void commit(std::function<void(fs::fs_err)> cb) override
    {
        // A commit asked for while one runs goes when it is over, with the bytes as they are then; one of a staging
        // that is the object already, with nothing written since, has nothing to do.
        if (m_pump || m_announcing || m_committing || m_renewing)
        {
            m_queued.push_back(std::move(cb));
            return;
        }
        if (m_consumed)
        {
            cb(fs::fs_err::ok);
            return;
        }
        // Shard 0 hears of it first, so the change it makes ends no client's lease: the writer's breaks went with
        // each WRITE, and the key's owner, which tells shard 0 of every change, cannot tell this one from another's.
        m_announcing = true;
        auto self = shared_from_this();
        m_run.fs_own_put(m_bucket + '\0' + m_key, true, [this, self, cb = std::move(cb)]() mutable
        {
            m_announcing = false;
            if (m_hdr)
                commit_in_place(std::move(cb));
            else
                start(std::move(cb));
        });
    }

    // The commit by streaming the bytes into a put, for a bucket that encrypts its objects or keeps versions, once
    // they are all in this file.
    void start(std::function<void(fs::fs_err)> cb)
    {
        auto self = shared_from_this();
        materialize([this, self, cb](fs::fs_err e) mutable
        {
            if (e != fs::fs_err::ok)
            {
                m_run.fs_own_put(m_bucket + '\0' + m_key, false, []() {});
                cb(e);
                return;
            }
            stream(std::move(cb));
        });
    }

    void stream(std::function<void(fs::fs_err)> cb)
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
            // Nothing is copied: the object is what this staging is read over until its commit.
            m_under = o.fd;
            m_under_off = o.data_off;
            m_under_size = o.meta.size;
            m_size = o.meta.size;
            m_hash_ok = false;
            if (::ftruncate(m_fd, static_cast<off_t>(m_hdr + m_size)) < 0)
            {
                cb(fs::fs_err::io);
                return;
            }
            cb(fs::fs_err::ok);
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
    // The digests of the body, fed in order on one lane of the hash pool.
    struct digests
    {
        md5_stream      md5;
        checksum_stream ck{default_checksum_algo};
    };

    bool held() const { return m_committing || m_consumed || m_renewing; }

    void feed(const std::shared_ptr<std::string>& buf)
    {
        ++m_hash_out;
        auto d = m_digests;
        auto self = shared_from_this();
        m_run.m_hash.submit(m_lane, [d, buf]()
        {
            d->md5.update(buf->data(), buf->size());
            d->ck.update(buf->data(), buf->size());
        }, [this, self]()
        {
            if (--m_hash_out == 0 && m_writes_out == 0 && !m_hashed_then.empty())
            {
                auto then = std::move(m_hashed_then);
                m_hashed_then.clear();
                for (auto& t : then)
                    t();
            }
        });
    }

    // `then` once every piece fed is in the digests and every write begun is on the file: a sync does not wait for
    // writes submitted before it.
    void hashed(std::function<void()> then)
    {
        if (m_hash_out == 0 && m_writes_out == 0)
        {
            then();
            return;
        }
        m_hashed_then.push_back(std::move(then));
    }

    void written_one()
    {
        if (--m_writes_out == 0 && m_hash_out == 0 && !m_hashed_then.empty())
        {
            auto then = std::move(m_hashed_then);
            m_hashed_then.clear();
            for (auto& t : then)
                t();
        }
    }

    // The digests taken anew over the bytes as they are, for writes that did not come in order.
    void rehash(std::function<void(fs::fs_err)> then)
    {
        m_digests = std::make_shared<digests>();
        m_hashed = 0;
        auto self = shared_from_this();
        const auto next = std::make_shared<std::function<void()>>();
        *next = [this, self, then, next]()
        {
            if (m_hashed == m_size)
            {
                m_hash_ok = true;
                hashed([then]() { then(fs::fs_err::ok); });
                return;
            }
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(4u * chunk, m_size - m_hashed));
            auto buf = std::make_shared<std::string>(n, '\0');
            if (!m_run.m_io.pread(m_fd, buf->data(), n, m_hdr + m_hashed, [this, self, buf, then, next, n](int64_t r)
                {
                    if (!*m_alive)
                        return;
                    if (r != static_cast<int64_t>(n))
                    {
                        then(fs::fs_err::io);
                        return;
                    }
                    feed(buf);
                    m_hashed += n;
                    (*next)();
                }))
                then(fs::fs_err::io);
        };
        (*next)();
    }

    // The commit that copies nothing: the header into the room before the bytes, the file synced, and the store's
    // commit, which renames it into the bucket and journals it as any put's body, so a crash leaves the old object or
    // this one.
    void commit_in_place(std::function<void(fs::fs_err)> cb)
    {
        m_committing = true;
        auto self = shared_from_this();
        const auto give = [this, self, cb](fs::fs_err e) { end_in_place(cb, e); };
        hashed([this, self, give, cb]()
        {
            materialize([this, self, give, cb](fs::fs_err me)
            {
            if (me != fs::fs_err::ok)
            {
                give(me);
                return;
            }
            if (!m_hash_ok)
            {
                rehash([this, self, give, cb](fs::fs_err e)
                {
                    if (e != fs::fs_err::ok)
                    {
                        give(e);
                        return;
                    }
                    seal_in_place(cb);
                });
                return;
            }
            seal_in_place(cb);
            });
        });
    }

    void seal_in_place(std::function<void(fs::fs_err)> cb)
    {
        auto self = shared_from_this();
        object_meta meta = m_base;
        meta.size = m_size;
        meta.md5 = m_digests->md5.peek();
        set_checksum(meta, default_checksum_algo, m_digests->ck.peek_raw());
        meta.mtime_ms = static_cast<int64_t>(m_run.m_store.now_ms());
        auto header = std::make_shared<std::string>(encode_object_header(m_key, meta, m_hdr));
        // A header that outgrew its room (a bucket versioned since) is the copying commit's to make.
        if (header->size() != m_hdr)
        {
            m_committing = false;
            start(std::move(cb));
            return;
        }
        const auto give = [this, self, cb](fs::fs_err e) { end_in_place(cb, e); };
        if (!m_run.m_io.pwrite(m_fd, header->data(), static_cast<uint32_t>(header->size()), 0,
            [this, self, header, meta, give](int64_t w)
            {
                if (!*m_alive)
                    return;
                if (w != static_cast<int64_t>(header->size()) ||
                    !m_run.m_io.sync(m_fd, true, [this, self, meta, give](int64_t r)
                    {
                        if (!*m_alive)
                            return;
                        if (r < 0)
                        {
                            give(fs::fs_err::io);
                            return;
                        }
                        commit_request req;
                        req.bucket   = m_bucket;
                        req.key      = m_key;
                        req.tmp_name = m_tmp;
                        req.meta     = meta;
                        // The name is the store's from here, whether the commit is made or not; this descriptor
                        // reads the bytes on.
                        m_run.m_store.drop_tmp(m_bucket, {});
                        m_dropped = true;
                        m_consumed = true;
                        m_run.m_store.commit(std::move(req), [this, self, give](put_result pr)
                        {
                            if (!*m_alive)
                                return;
                            if (pr.status == st::ok)
                                m_run.notify_put(m_bucket, m_key, pr.meta);
                            give(err_of(pr.status));
                        });
                    }))
                    give(fs::fs_err::io);
            }))
            give(fs::fs_err::io);
    }

    // A commit in place answered: as the streamed one is, then whatever waited for it.
    void end_in_place(const std::function<void(fs::fs_err)>& cb, fs::fs_err e)
    {
        m_committing = false;
        m_run.fs_own_put(m_bucket + '\0' + m_key, false, []() {});
        auto queued = std::move(m_queued);
        m_queued.clear();
        auto self = shared_from_this();
        auto after = [this, self, cb, e, queued = std::move(queued)]() mutable
        {
            // Writes that waited go to a staging made anew, which the commits asked meanwhile then wait for.
            renew_if_consumed();
            answered(cb, e, std::move(queued));
        };
        if (e == fs::fs_err::ok)
            m_run.repin(m_bucket + '\0' + m_key, std::move(after));
        else
            after();
    }

    // A staging that is the object now, or lost its name in a failed commit, made anew once a write comes: a new file
    // of the bucket's tmp/ holding the same bytes, behind the same room, which the writes that waited then go to.
    void renew_if_consumed()
    {
        if (!m_consumed || m_renewing || m_committing || m_held.empty())
            return;
        m_renewing = true;
        auto self = shared_from_this();
        m_run.m_store.open_tmp(m_bucket, [this, self](int fd, std::string name)
        {
            if (!*m_alive)
                return;
            if (fd < 0 || ::ftruncate(fd, static_cast<off_t>(m_hdr + m_size)) < 0)
            {
                if (fd >= 0)
                {
                    m_run.m_loop.close_fd(fd);
                    m_run.m_store.drop_tmp(m_bucket, name);
                }
                m_renewing = false;
                fail_held();
                return;
            }
            // The committed file is what the new one is read over, nothing of it copied; it is the object's, never
            // written again.
            if (m_under >= 0)
                m_run.m_loop.close_fd(m_under);
            m_under = m_fd;
            m_under_off = m_hdr;
            m_under_size = m_size;
            m_written.clear();
            m_digests = std::make_shared<digests>();
            m_hashed = 0;
            m_hash_ok = false;
            m_fd = fd;
            m_tmp = std::move(name);
            m_dropped = false;
            m_consumed = false;
            m_renewing = false;
            auto held = std::move(m_held);
            m_held.clear();
            for (auto& h : held)
                h();
            auto queued = std::move(m_queued);
            m_queued.clear();
            if (!queued.empty())
                commit([queued = std::move(queued)](fs::fs_err e2)
                {
                    for (const auto& q : queued)
                        q(e2);
                });
        });
    }

    // The writes that waited for a staging made anew, when none could be.
    void fail_held()
    {
        auto held = std::move(m_held);
        m_held.clear();
        // Each one, run against a staging still held, would wait again; they are answered with the error instead.
        m_failing = true;
        for (auto& h : held)
            h();
        m_failing = false;
    }

    // A range written through this staging, kept merged with the ones beside it.
    void written_range(uint64_t a, uint64_t b)
    {
        if (a >= b)
            return;
        auto it = m_written.upper_bound(a);
        if (it != m_written.begin() && std::prev(it)->second >= a)
        {
            --it;
            a = it->first;
            b = std::max(b, it->second);
            it = m_written.erase(it);
        }
        while (it != m_written.end() && it->first <= b)
        {
            b = std::max(b, it->second);
            it = m_written.erase(it);
        }
        m_written.emplace(a, b);
    }

    // The ranges of the object it was made over that were not written through it, copied into this file before its
    // commit, on a thread of the hash pool: copy_file_range, which clones them on a file system that shares extents
    // (xfs, btrfs) and copies them in the kernel elsewhere (ext4). Then it is a file of its own.
    void materialize(std::function<void(fs::fs_err)> then)
    {
        if (m_under < 0)
        {
            then(fs::fs_err::ok);
            return;
        }
        std::vector<std::pair<uint64_t, uint64_t>> gaps;
        const uint64_t limit = std::min(m_size, m_under_size);
        uint64_t at = 0;
        for (const auto& [a, b] : m_written)
        {
            if (a >= limit)
                break;
            if (a > at)
                gaps.emplace_back(at, a);
            at = std::max(at, b);
        }
        if (at < limit)
            gaps.emplace_back(at, limit);
        auto failed = std::make_shared<bool>(false);
        auto self = shared_from_this();
        const int src = m_under, dst = m_fd;
        const uint64_t src_off = m_under_off, dst_off = m_hdr;
        m_run.m_hash.submit(m_lane, [gaps, failed, src, dst, src_off, dst_off]()
        {
            for (const auto& [a, b] : gaps)
            {
                loff_t in = static_cast<loff_t>(src_off + a), out = static_cast<loff_t>(dst_off + a);
                uint64_t left = b - a;
                while (left > 0)
                {
                    const ssize_t n = ::copy_file_range(src, &in, dst, &out, static_cast<size_t>(left), 0);
                    if (n > 0)
                    {
                        left -= static_cast<uint64_t>(n);
                        continue;
                    }
                    // A file system without it, or across mounts: the bytes through this thread.
                    std::string bounce(std::min<uint64_t>(left, 1u << 20), '\0');
                    const ssize_t r = ::pread(src, bounce.data(), bounce.size(), in);
                    if (r <= 0 || ::pwrite(dst, bounce.data(), static_cast<size_t>(r), out) != r)
                    {
                        *failed = true;
                        return;
                    }
                    in += r;
                    out += r;
                    left -= static_cast<uint64_t>(r);
                }
            }
        }, [this, self, failed, then]()
        {
            if (*failed)
            {
                then(fs::fs_err::io);
                return;
            }
            m_run.m_loop.close_fd(m_under);
            m_under = -1;
            m_under_size = 0;
            m_written.clear();
            then(fs::fs_err::ok);
        });
    }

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
        if (!m_run.m_io.pread(m_fd, p->buf.data(), n, m_hdr + p->read, [this, alive, p](int64_t r)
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

    storage_run& m_run;
    std::string  m_bucket, m_key;
    int          m_fd{-1};
    std::string  m_tmp;
    uint64_t     m_size{0};
    // The room before the bytes, and the meta the commit writes into it.
    uint64_t     m_hdr{0};
    object_meta  m_base;
    // The digests of the bytes from 0 to m_hashed, good while every write so far carried them on (m_hash_ok).
    std::shared_ptr<digests> m_digests{std::make_shared<digests>()};
    uint32_t     m_lane{0};
    uint64_t     m_hashed{0};
    bool         m_hash_ok{true};
    uint32_t     m_hash_out{0};
    uint32_t     m_writes_out{0};
    std::vector<std::function<void()>> m_hashed_then;
    // A commit in place under way; the file the object since, its name the store's; one made anew for writes after.
    bool         m_committing{false};
    bool         m_consumed{false};
    bool         m_renewing{false};
    bool         m_dropped{false};
    bool         m_failing{false};
    // The object it is read over (its descriptor, where its bytes begin, how many), and the ranges written through it.
    int          m_under{-1};
    uint64_t     m_under_off{0}, m_under_size{0};
    std::map<uint64_t, uint64_t> m_written;
    std::vector<std::function<void()>> m_held;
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
        // Another open of the key on this shard is writing it: its bytes are the file's until they are committed,
        // and then the object's, which a change after the commit (an S3 PUT) replaces.
        if (const auto live = m_run.live_staging(m_bucket, m_key); live && !live->settled())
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
        if (live && !live->settled())
            size = live->size();
        return live && !live->settled();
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

    void renaming(std::function<void(fs::fs_err)> cb) override
    {
        bytes::writer w;
        w.bytes(m_bucket + '\0' + m_key);
        w.flag(false);
        w.bytes(m_lease);
        auto alive = m_alive;
        m_run.handle_op("T" + w.take(), [alive, cb](fs::fs_err e)
        {
            if (*alive)
                cb(e);
        });
    }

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
        // The bytes go behind room for the object's header, so the commit makes this file the object; a bucket that
        // encrypts or keeps versions writes its object anew from them instead.
        object_meta base;
        m_run.replication_mark(s.bucket, key, base, false, false);
        reserve_checksum(base, default_checksum_algo);
        const bool in_place = !m_run.m_store.bucket_encrypts(s.bucket) &&
                              m_run.m_store.bucket_versioning(s.bucket) == versioning::off;
        const uint64_t hdr = in_place ? object_header_len(key, base) : 0;
        auto stg = std::make_shared<storage_staging>(m_run, s.bucket, key, fd, std::move(name), hdr, std::move(base));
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
        // No folder is renamed while a file under it is open (shard 0's 'T', MS-FSA 2.1.5.15.12), and none onto a
        // folder that is there already, empty or not: Windows refuses both.
        bytes::writer w;
        w.bytes(s.bucket + '\0' + from);
        w.flag(true);
        w.bytes({});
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
