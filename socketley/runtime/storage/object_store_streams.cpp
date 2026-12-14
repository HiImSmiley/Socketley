// The stream area (share_P76 8.2.5): what a file has beyond its bytes that is too large for the fs part of its
// header's slot -- alternate data streams, resource forks, WebDAV dead properties, extended attributes -- each in a
// file of its own with an object header, under the file's id, so a rename never moves them:
//   <dir>/<bucket>/streams/<ab>/<file id, 16 hex>.<sha256(name), first 16 hex>    header (key "<file id>:<name>") + bytes
// A stream is written whole to tmp/ and renamed into place, so a reader sees the old bytes or the new; the calls run on
// the thread for blocking file calls (they are small files and few), and on the loop's ring never.
#include "object_store.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/sha.h>

#include "../../shared/util/logging.h"

namespace socketley::storage
{

namespace
{

std::string hex16(uint64_t v)
{
    char b[17];
    std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(v));
    return std::string(b, 16);
}

std::string name_hash16(std::string_view name)
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    ::SHA256(reinterpret_cast<const unsigned char*>(name.data()), name.size(), md);
    static constexpr char digits[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 0; i < 8; ++i)
    {
        out[2 * i]     = digits[md[i] >> 4];
        out[2 * i + 1] = digits[md[i] & 15];
    }
    return out;
}

std::string stream_dir(uint64_t fid)
{
    return "streams/" + hex16(fid).substr(0, 2);
}

std::string stream_key(uint64_t fid, std::string_view name)
{
    return hex16(fid) + ":" + std::string(name);
}

// Whole file in, or false.
bool slurp_fd(int fd, std::string& out)
{
    out.clear();
    char buf[64 * 1024];
    for (;;)
    {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return false;
        if (n == 0)
            return true;
        out.append(buf, static_cast<size_t>(n));
        if (out.size() > object_store::stream_max_bytes + 64 * 1024)
            return false;
    }
}

bool write_all(int fd, std::string_view s)
{
    while (!s.empty())
    {
        const ssize_t n = ::write(fd, s.data(), s.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        s.remove_prefix(static_cast<size_t>(n));
    }
    return true;
}

}   // namespace

std::string object_store::stream_rel_path(uint64_t fid, std::string_view name)
{
    return stream_dir(fid) + "/" + hex16(fid) + "." + name_hash16(name);
}

void object_store::stream_job(std::string_view bucket_name, std::function<st(int bucket_dir)> work,
                              std::function<void(st)> cb)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb(st::no_such_bucket);
        return;
    }
    const int dir = b->dir_fd;
    hash_pool* pool = m_blocking ? m_blocking() : nullptr;
    if (!pool)
        pool = m_hash;
    if (!pool || !pool->enabled())
    {
        cb(work(dir));
        return;
    }
    ++b->active_ops;
    ++m_inflight;
    auto result = std::make_shared<st>(st::io_error);
    auto alive  = m_alive;
    pool->submit(0, [work = std::move(work), dir, result]() { *result = work(dir); },
                 [this, alive, result, bname = std::string(bucket_name), cb = std::move(cb)]()
    {
        if (!*alive)
            return;
        if (bucket* bp = find_bucket(bname))
            --bp->active_ops;
        --m_inflight;
        cb(*result);
    });
}

void object_store::stream_write(std::string_view bucket_name, uint64_t fid, std::string name, std::string data,
                                std::function<void(st)> cb)
{
    if (!fid || name.empty() || name.size() > max_key_bytes)
    {
        cb(st::invalid_key_name);
        return;
    }
    if (data.size() > stream_max_bytes)
    {
        cb(st::too_large);
        return;
    }
    object_meta m;
    m.size     = data.size();
    m.mtime_ms = static_cast<int64_t>(now_ms());
    m.md5      = md5_of(data);
    auto header = std::make_shared<std::string>(encode_object_header(stream_key(fid, name), m));
    auto body   = std::make_shared<std::string>(std::move(data));
    const std::string rel = stream_rel_path(fid, name);
    const std::string dir = stream_dir(fid);
    const std::string tmp = "tmp/" + tmp_name();
    stream_job(bucket_name, [header, body, rel, dir, tmp](int bdir) -> st
    {
        if (::mkdirat(bdir, "streams", 0700) != 0 && errno != EEXIST)
            return st::io_error;
        if (::mkdirat(bdir, dir.c_str(), 0700) != 0 && errno != EEXIST)
            return st::io_error;
        const int fd = ::openat(bdir, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0)
            return errno == ENOSPC || errno == EDQUOT ? st::storage_full : st::io_error;
        const bool ok = write_all(fd, *header) && write_all(fd, *body) && ::fdatasync(fd) == 0;
        ::close(fd);
        if (!ok || ::renameat(bdir, tmp.c_str(), bdir, rel.c_str()) != 0)
        {
            const int e = errno;
            ::unlinkat(bdir, tmp.c_str(), 0);
            return e == ENOSPC || e == EDQUOT ? st::storage_full : st::io_error;
        }
        const int dfd = ::openat(bdir, dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0)
        {
            if (::fsync(dfd) != 0) {}
            ::close(dfd);
        }
        return st::ok;
    }, std::move(cb));
}

void object_store::stream_read(std::string_view bucket_name, uint64_t fid, std::string name,
                               std::function<void(st, std::string)> cb)
{
    auto out = std::make_shared<std::string>();
    const std::string rel = stream_rel_path(fid, name);
    const std::string want = stream_key(fid, name);
    stream_job(bucket_name, [out, rel, want](int bdir) -> st
    {
        const int fd = ::openat(bdir, rel.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return errno == ENOENT ? st::no_such_key : st::io_error;
        std::string all;
        const bool ok = slurp_fd(fd, all);
        ::close(fd);
        if (!ok)
            return st::io_error;
        const decoded_header d = decode_object_header(all);
        // Two names of one hash are told apart by the key in the header, as the objects' are.
        if (d.status != header_status::ok || d.key != want)
            return d.status == header_status::ok ? st::no_such_key : st::io_error;
        if (all.size() != d.header_len + d.meta.size)
            return st::io_error;
        *out = all.substr(d.header_len);
        return st::ok;
    }, [out, cb = std::move(cb)](st s) { cb(s, s == st::ok ? std::move(*out) : std::string()); });
}

void object_store::stream_remove(std::string_view bucket_name, uint64_t fid, std::string name,
                                 std::function<void(st)> cb)
{
    const std::string rel = stream_rel_path(fid, name);
    stream_job(bucket_name, [rel](int bdir) -> st
    {
        if (::unlinkat(bdir, rel.c_str(), 0) != 0)
            return errno == ENOENT ? st::no_such_key : st::io_error;
        return st::ok;
    }, std::move(cb));
}

void object_store::stream_names(std::string_view bucket_name, uint64_t fid,
                                std::function<void(st, std::vector<std::string>)> cb)
{
    auto names = std::make_shared<std::vector<std::string>>();
    const std::string dir = stream_dir(fid);
    const std::string prefix = hex16(fid) + ".";
    const std::string key_prefix = hex16(fid) + ":";
    stream_job(bucket_name, [names, dir, prefix, key_prefix](int bdir) -> st
    {
        const int dfd = ::openat(bdir, dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0)
            return errno == ENOENT ? st::ok : st::io_error;
        DIR* d = ::fdopendir(dfd);
        if (!d)
        {
            ::close(dfd);
            return st::io_error;
        }
        while (const dirent* e = ::readdir(d))
        {
            if (std::strncmp(e->d_name, prefix.c_str(), prefix.size()) != 0)
                continue;
            const int fd = ::openat(::dirfd(d), e->d_name, O_RDONLY | O_CLOEXEC);
            if (fd < 0)
                continue;
            std::string head(object_header_align, '\0');
            const ssize_t n = ::pread(fd, head.data(), head.size(), 0);
            ::close(fd);
            if (n <= 0)
                continue;
            head.resize(static_cast<size_t>(n));
            const decoded_header h = decode_object_header(head);
            if (h.status == header_status::ok && h.key.starts_with(key_prefix))
                names->push_back(h.key.substr(key_prefix.size()));
        }
        ::closedir(d);
        return st::ok;
    }, [names, cb = std::move(cb)](st s) { cb(s, s == st::ok ? std::move(*names) : std::vector<std::string>()); });
}

void object_store::stream_fids(std::string_view bucket_name, int64_t before_ms,
                               std::function<void(st, std::vector<uint64_t>)> cb)
{
    auto fids = std::make_shared<std::vector<uint64_t>>();
    stream_job(bucket_name, [fids, before_ms](int bdir) -> st
    {
        const int sdir = ::openat(bdir, "streams", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (sdir < 0)
            return errno == ENOENT ? st::ok : st::io_error;
        DIR* top = ::fdopendir(sdir);
        if (!top)
        {
            ::close(sdir);
            return st::io_error;
        }
        while (const dirent* sub = ::readdir(top))
        {
            if (sub->d_name[0] == '.')
                continue;
            const int dfd = ::openat(::dirfd(top), sub->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd < 0)
                continue;
            DIR* d = ::fdopendir(dfd);
            if (!d)
            {
                ::close(dfd);
                continue;
            }
            while (const dirent* e = ::readdir(d))
            {
                // <16 hex>.<16 hex>
                if (std::strlen(e->d_name) != 33 || e->d_name[16] != '.')
                    continue;
                struct stat sb{};
                if (::fstatat(::dirfd(d), e->d_name, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
                    static_cast<int64_t>(sb.st_mtim.tv_sec) * 1000 >= before_ms)
                    continue;
                uint64_t fid = 0;
                bool ok = true;
                for (int i = 0; i < 16 && ok; ++i)
                {
                    const char c = e->d_name[i];
                    const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
                    ok = v >= 0;
                    fid = fid << 4 | static_cast<uint64_t>(v < 0 ? 0 : v);
                }
                if (ok && fid && (fids->empty() || fids->back() != fid))
                    fids->push_back(fid);
            }
            ::closedir(d);
        }
        ::closedir(top);
        return st::ok;
    }, [fids, cb = std::move(cb)](st s) { cb(s, s == st::ok ? std::move(*fids) : std::vector<uint64_t>()); });
}

void object_store::streams_drop(std::string_view bucket_name, uint64_t fid)
{
    bucket* b = find_bucket(bucket_name);
    if (!fid || !b || b->closing)
        return;
    const std::string dir = stream_dir(fid);
    const std::string prefix = hex16(fid) + ".";
    // The removal it follows has been answered, so a drop of the emptied bucket waits for it instead of refusing.
    ++b->settling;
    stream_job(bucket_name, [dir, prefix](int bdir) -> st
    {
        const int dfd = ::openat(bdir, dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0)
            return st::ok;
        DIR* d = ::fdopendir(dfd);
        if (!d)
        {
            ::close(dfd);
            return st::io_error;
        }
        std::vector<std::string> gone;
        while (const dirent* e = ::readdir(d))
            if (std::strncmp(e->d_name, prefix.c_str(), prefix.size()) == 0)
                gone.emplace_back(e->d_name);
        for (const std::string& g : gone)
            if (::unlinkat(::dirfd(d), g.c_str(), 0) != 0) {}
        ::closedir(d);
        return st::ok;
    }, [this, alive = m_alive, bname = std::string(bucket_name)](st)
    {
        if (*alive)
            settle_end(bname);
    });
}

}   // namespace socketley::storage
