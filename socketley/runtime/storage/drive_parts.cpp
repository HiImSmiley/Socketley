#include "drive_parts.h"

#include <algorithm>
#include <cerrno>
#include <csignal>

#include <fcntl.h>
#include <linux/falloc.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../shared/util/byte_codec.h"
#include "../../shared/util/crc.h"

namespace socketley::storage
{

namespace
{

constexpr std::string_view parts_magic = std::string_view("SKLPRT\x01\x00", 8);
constexpr size_t           part_entry  = 16 + 8;
constexpr size_t           record_cap  = 64 * 1024;

std::string be64(uint64_t v)
{
    std::string out(8, '\0');
    for (int i = 7; i >= 0; --i, v >>= 8)
        out[static_cast<size_t>(i)] = static_cast<char>(v & 0xff);
    return out;
}

md5_t etag_md5(const std::vector<part_digest>& parts)
{
    md5_stream s;
    for (const part_digest& p : parts)
        s.update(p.md5.data(), p.md5.size());
    return s.finish();
}

bool same_bytes(const object_meta& a, const object_meta& b)
{
    return a.size == b.size && a.mtime_ms == b.mtime_ms && a.md5 == b.md5 && a.parts == b.parts;
}

bool meta_of(std::string_view rec, std::string_view key, object_meta& out)
{
    decoded_record d = decode_journal_record(rec);
    if (d.status != record_status::ok || d.rec.type != record_type::put || d.consumed != rec.size() || d.rec.key != key)
        return false;
    out = std::move(d.rec.meta);
    return true;
}

}   // namespace

uint64_t drive_part_size(uint64_t size)
{
    uint64_t part = drive_part_bytes;
    while (drive_part_count(size, part) > drive_max_parts)
        part *= 2;
    return part;
}

void set_drive_meta(object_meta& m, uint64_t size, uint64_t part, const std::vector<part_digest>& parts)
{
    clear_part_layout(m);
    m.size = size;
    if (size == 0 || parts.empty())
    {
        m.md5   = md5_of({});
        m.parts = 0;
        set_checksum(m, checksum_algo::crc64nvme, be64(0));
        return;
    }
    m.md5   = etag_md5(parts);
    m.parts = static_cast<uint32_t>(parts.size());
    // Every part but the last has the one size, which is all a read of a part by number needs.
    if (parts.size() > 1)
        m.extra.emplace_back(std::string(part_sizes_extra), std::to_string(part));
    uint64_t crc = parts.front().crc;
    for (size_t i = 1; i < parts.size(); ++i)
    {
        const uint64_t len = i + 1 == parts.size() ? size - part * i : part;
        crc = crc::crc64nvme_combine(crc, parts[i].crc, len);
    }
    set_checksum(m, checksum_algo::crc64nvme, be64(crc));
}

std::string encode_part_digests(const object_meta& m, uint64_t part, const std::vector<part_digest>& parts)
{
    bytes::writer w(parts_magic);
    w.u64(m.size);
    w.u64(static_cast<uint64_t>(m.mtime_ms));
    w.bytes(std::string_view(reinterpret_cast<const char*>(m.md5.data()), m.md5.size()));
    w.u64(part);
    w.u32(static_cast<uint32_t>(parts.size()));
    std::string out = w.take();
    out.reserve(out.size() + parts.size() * part_entry + 8);
    for (const part_digest& p : parts)
    {
        out.append(reinterpret_cast<const char*>(p.md5.data()), p.md5.size());
        out += be64(p.crc);
    }
    out += be64(crc::crc64nvme(out.data(), out.size()));
    return out;
}

bool decode_part_digests(std::string_view bytes, const object_meta& m, uint64_t& part, std::vector<part_digest>& out)
{
    if (bytes.size() < parts_magic.size() + 8)
        return false;
    const std::string_view body = bytes.substr(0, bytes.size() - 8);
    if (be64(crc::crc64nvme(body.data(), body.size())) != bytes.substr(body.size()))
        return false;
    bytes::reader r(body);
    uint64_t size = 0, mtime = 0;
    uint32_t count = 0;
    std::string_view md5;
    if (!r.marker(parts_magic) || !r.u64(size) || !r.u64(mtime) || !r.view(md5, 16) || !r.u64(part) || !r.u32(count))
        return false;
    if (size != m.size || static_cast<int64_t>(mtime) != m.mtime_ms || md5.size() != 16 ||
        !std::equal(md5.begin(), md5.end(), reinterpret_cast<const char*>(m.md5.data())) ||
        part < drive_part_bytes || count != m.parts || count != drive_part_count(size, part) ||
        r.left() != static_cast<size_t>(count) * part_entry)
        return false;
    const std::string_view rest = body.substr(body.size() - r.left());
    out.assign(count, {});
    for (uint32_t i = 0; i < count; ++i)
    {
        const std::string_view e = rest.substr(static_cast<size_t>(i) * part_entry, part_entry);
        std::copy(e.begin(), e.begin() + 16, reinterpret_cast<char*>(out[i].md5.data()));
        uint64_t crc = 0;
        for (size_t k = 16; k < part_entry; ++k)
            crc = (crc << 8) | static_cast<unsigned char>(e[k]);
        out[i].crc = crc;
    }
    // The digests are the version's only if they make its ETag.
    return count > 0 && etag_md5(out) == m.md5;
}

std::string part_digests_rel_path(std::string_view key)
{
    return std::string(part_digests_dir) + "/" + key_hash(key);
}

std::string encode_apply_head(const apply_plan& p)
{
    bytes::writer w(apply_magic);
    w.bytes(p.key);
    w.u64(p.ino);
    w.u64(p.dev);
    std::string from, to;
    encode_put_record(from, p.key, p.from);
    encode_put_record(to, p.key, p.to);
    w.bytes(from);
    w.bytes(to);
    w.u64(p.file_len);
    w.u32(static_cast<uint32_t>(p.ranges.size()));
    for (const apply_range& r : p.ranges)
    {
        w.u64(r.off);
        w.u64(r.len);
    }
    return w.take();
}

std::string encode_apply_trailer(uint64_t crc)
{
    return be64(crc) + std::string(apply_end_magic);
}

bool decode_apply_head(std::string_view prefix, uint64_t total, apply_plan& out, uint64_t& data_at)
{
    if (total < apply_magic.size() + apply_trailer_len)
        return false;
    const uint64_t body_len = total - apply_trailer_len;
    const std::string_view head = prefix.substr(0, static_cast<size_t>(std::min<uint64_t>(prefix.size(), body_len)));
    bytes::reader r(head);
    std::string_view from, to;
    uint32_t n = 0;
    if (!r.marker(apply_magic) || !r.bytes(out.key, max_key_bytes) || !r.u64(out.ino) || !r.u64(out.dev) ||
        !r.view(from, record_cap) || !r.view(to, record_cap) || !r.u64(out.file_len) || !r.u32(n) ||
        n > apply_max_ranges || r.left() / 16 < n)
        return false;
    if (!meta_of(from, out.key, out.from) || !meta_of(to, out.key, out.to))
        return false;
    out.ranges.clear();
    out.ranges.reserve(n);
    uint64_t sum = 0;
    for (uint32_t i = 0; i < n; ++i)
    {
        apply_range a;
        if (!r.u64(a.off) || !r.u64(a.len) || a.len == 0 || a.off > out.file_len || a.len > out.file_len - a.off ||
            a.len > body_len - sum)
            return false;
        sum += a.len;
        out.ranges.push_back(a);
    }
    data_at = head.size() - r.left();
    return data_at <= body_len && body_len - data_at == sum;
}

bool decode_apply(std::string_view whole, apply_plan& out, uint64_t& data_at)
{
    if (whole.size() < apply_magic.size() + apply_trailer_len ||
        whole.substr(whole.size() - apply_end_magic.size()) != apply_end_magic)
        return false;
    const std::string_view body = whole.substr(0, whole.size() - apply_trailer_len);
    if (be64(crc::crc64nvme(body.data(), body.size())) != whole.substr(body.size(), 8))
        return false;
    return decode_apply_head(body, whole.size(), out, data_at);
}

bool read_apply_journal(int fd, apply_plan& out, uint64_t& data_at)
{
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(apply_magic.size() + apply_trailer_len))
        return false;
    const uint64_t total = static_cast<uint64_t>(st.st_size), body_len = total - apply_trailer_len;
    // The head is within its bound of ranges; the CRC is taken over the whole body as it is read.
    const uint64_t head_cap = std::min<uint64_t>(body_len, 64 * 1024 * 3 + 64 + 16ull * apply_max_ranges);
    std::string head, buf(1u << 20, '\0');
    uint64_t crc = 0, at = 0;
    while (at < body_len)
    {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(buf.size(), body_len - at));
        const ssize_t r = ::pread(fd, buf.data(), n, static_cast<off_t>(at));
        if (r <= 0)
            return false;
        crc = crc::crc64nvme(buf.data(), static_cast<size_t>(r), crc);
        if (head.size() < head_cap)
            head.append(buf.data(), static_cast<size_t>(std::min<uint64_t>(static_cast<uint64_t>(r), head_cap - head.size())));
        at += static_cast<uint64_t>(r);
    }
    std::string trailer(apply_trailer_len, '\0');
    if (::pread(fd, trailer.data(), trailer.size(), static_cast<off_t>(body_len)) != static_cast<ssize_t>(trailer.size()) ||
        trailer != encode_apply_trailer(crc))
        return false;
    return decode_apply_head(head, total, out, data_at);
}

int64_t apply_journal(int jfd, uint64_t data_at, int ffd, const apply_plan& p, bool die_after_first, bool sync)
{
    uint64_t from = data_at;
    for (size_t i = 0; i < p.ranges.size(); ++i)
    {
        const apply_range& a = p.ranges[i];
        loff_t in = static_cast<loff_t>(from), out = static_cast<loff_t>(a.off);
        uint64_t left = a.len;
        while (left > 0)
        {
            const ssize_t n = ::copy_file_range(jfd, &in, ffd, &out, static_cast<size_t>(left), 0);
            if (n > 0)
            {
                left -= static_cast<uint64_t>(n);
                continue;
            }
            // A file system without it: the bytes through this thread.
            std::string bounce(static_cast<size_t>(std::min<uint64_t>(left, 1u << 20)), '\0');
            const ssize_t r = ::pread(jfd, bounce.data(), bounce.size(), in);
            if (r <= 0)
                return r < 0 ? -errno : -EIO;
            if (::pwrite(ffd, bounce.data(), static_cast<size_t>(r), out) != r)
                return -errno;
            in += r;
            out += r;
            left -= static_cast<uint64_t>(r);
        }
        from += a.len;
        if (die_after_first && i == 0)
            ::raise(SIGKILL);
    }
    struct stat st{};
    if (::fstat(ffd, &st) != 0)
        return -errno;
    if (static_cast<uint64_t>(st.st_size) < p.file_len && ::ftruncate(ffd, static_cast<off_t>(p.file_len)) != 0)
        return -errno;
    // Unsynced where the journal stays until a later sync of the file (a drive's commits in place in turn).
    return !sync || ::fdatasync(ffd) == 0 ? 0 : -errno;
}

namespace
{

constexpr std::string_view durable_magic = std::string_view("SKLDUR\x01\x00", 8);
constexpr size_t           durable_head_cap = 64 * 1024 * 2 + 4096;

uint32_t le32_at(const char* p)
{
    return uint32_t(uint8_t(p[0])) | uint32_t(uint8_t(p[1])) << 8 | uint32_t(uint8_t(p[2])) << 16 |
           uint32_t(uint8_t(p[3])) << 24;
}

uint64_t le64_at(const char* p)
{
    return uint64_t(le32_at(p)) | uint64_t(le32_at(p + 4)) << 32;
}

}   // namespace

std::string encode_durable_head(std::string_view key, uint64_t ino, uint64_t dev, uint64_t data_off, const object_meta& base)
{
    bytes::writer w;
    w.bytes(key);
    w.u64(ino);
    w.u64(dev);
    std::string rec;
    encode_put_record(rec, key, base);
    w.bytes(rec);
    w.u64(data_off);
    const std::string payload = w.take();
    std::string out(durable_magic);
    bytes::append32(out, static_cast<uint32_t>(payload.size()));
    out += payload;
    bytes::append32(out, crc::crc32c(payload));
    return out;
}

std::string encode_durable_record(char kind, uint64_t off, std::string_view bytes)
{
    std::string out(1, kind);
    bytes::append64(out, off);
    bytes::append32(out, static_cast<uint32_t>(bytes.size()));
    out.append(bytes);
    bytes::append32(out, crc::crc32c(out));
    return out;
}

bool read_durable_journal(int fd, durable_journal& out)
{
    struct stat st{};
    if (::fstat(fd, &st) != 0)
        return false;
    const uint64_t total = static_cast<uint64_t>(st.st_size);
    std::string head(static_cast<size_t>(std::min<uint64_t>(total, durable_head_cap)), '\0');
    const ssize_t n = head.empty() ? 0 : ::pread(fd, head.data(), head.size(), 0);
    if (n < static_cast<ssize_t>(durable_magic.size() + 8) || std::string_view(head).substr(0, durable_magic.size()) != durable_magic)
        return false;
    head.resize(static_cast<size_t>(n));
    const uint32_t len = le32_at(head.data() + durable_magic.size());
    const size_t at = durable_magic.size() + 4;
    if (len > head.size() - at - 4)
        return false;
    const std::string_view payload(head.data() + at, len);
    if (le32_at(head.data() + at + len) != crc::crc32c(payload))
        return false;
    bytes::reader r(payload);
    std::string_view rec;
    if (!r.bytes(out.key, max_key_bytes) || !r.u64(out.ino) || !r.u64(out.dev) || !r.view(rec, record_cap) ||
        !r.u64(out.data_off) || r.left() != 0 || !meta_of(rec, out.key, out.base))
        return false;
    // Each record whole and checked; the first that is not ends the journal.
    out.records.clear();
    uint64_t pos = at + len + 4;
    std::string buf;
    for (;;)
    {
        char rh[13];
        if (total - pos < sizeof rh + 4 || ::pread(fd, rh, sizeof rh, static_cast<off_t>(pos)) != static_cast<ssize_t>(sizeof rh))
            break;
        durable_record d;
        d.kind = rh[0];
        d.off = le64_at(rh + 1);
        d.len = le32_at(rh + 9);
        if ((d.kind != 'W' && d.kind != 'S') || (d.kind == 'S' && d.len != 0) || d.len > total - pos - sizeof rh - 4)
            break;
        buf.assign(rh, sizeof rh);
        buf.resize(sizeof rh + d.len + 4);
        if (::pread(fd, buf.data() + sizeof rh, d.len + 4, static_cast<off_t>(pos + sizeof rh)) != static_cast<ssize_t>(d.len + 4))
            break;
        if (le32_at(buf.data() + sizeof rh + d.len) != crc::crc32c(buf.data(), sizeof rh + d.len))
            break;
        d.at = pos + sizeof rh;
        out.records.push_back(d);
        pos += sizeof rh + d.len + 4;
    }
    out.end = pos;
    return true;
}

bool apply_matches(const apply_plan& p, const object_meta& now)
{
    return same_bytes(now, p.from) || same_bytes(now, p.to);
}

bool apply_reaches(const apply_plan& p, const object_meta& now)
{
    return same_bytes(now, p.to);
}

bool data_ranges(int fd, uint64_t base, uint64_t start, uint64_t stop, std::vector<std::pair<uint64_t, uint64_t>>& out)
{
    uint64_t pos = start;
    while (pos < stop)
    {
        const off_t d = ::lseek(fd, static_cast<off_t>(pos), SEEK_DATA);
        if (d < 0)
        {
            if (errno == ENXIO)
                break;
            return false;
        }
        if (static_cast<uint64_t>(d) >= stop)
            break;
        off_t h = ::lseek(fd, d, SEEK_HOLE);
        if (h < 0)
            return false;
        const uint64_t e = std::min<uint64_t>(static_cast<uint64_t>(h), stop);
        out.emplace_back(static_cast<uint64_t>(d) - base, e - static_cast<uint64_t>(d));
        pos = e;
    }
    return true;
}

int zero_keeping_holes(int dst, uint64_t out, uint64_t len)
{
    if (len == 0)
        return 0;
    const off_t at = static_cast<off_t>(out), n = static_cast<off_t>(len);
    if (::fallocate(dst, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, at, n) == 0)
    {
        // A punch keeps the size: a hole at the end is the file's length still to be made.
        struct stat st{};
        if (::fstat(dst, &st) != 0)
            return errno;
        if (static_cast<uint64_t>(st.st_size) < out + len && ::ftruncate(dst, at + n) != 0)
            return errno;
        return 0;
    }
    if (::fallocate(dst, FALLOC_FL_ZERO_RANGE, at, n) == 0)
        return 0;
    const std::string zeros(static_cast<size_t>(std::min<uint64_t>(len, 1u << 20)), '\0');
    for (uint64_t left = len; left > 0;)
    {
        const size_t k = static_cast<size_t>(std::min<uint64_t>(left, zeros.size()));
        if (::pwrite(dst, zeros.data(), k, static_cast<off_t>(out)) != static_cast<ssize_t>(k))
            return errno ? errno : EIO;
        out += k;
        left -= k;
    }
    return 0;
}

int copy_keeping_holes(int src, uint64_t in, int dst, uint64_t out, uint64_t len)
{
    if (len == 0)
        return 0;
    struct stat st{};
    if (::fstat(src, &st) != 0)
        return errno;
    if (in > static_cast<uint64_t>(st.st_size) || len > static_cast<uint64_t>(st.st_size) - in)
        return EIO;
    std::vector<std::pair<uint64_t, uint64_t>> data;
    if (!data_ranges(src, 0, in, in + len, data))
        data.assign(1, {in, len});
    const auto bytes = [src, dst](uint64_t from, uint64_t to, uint64_t n) -> int
    {
        loff_t i = static_cast<loff_t>(from), o = static_cast<loff_t>(to);
        while (n > 0)
        {
            const ssize_t c = ::copy_file_range(src, &i, dst, &o, static_cast<size_t>(std::min<uint64_t>(n, 1u << 30)), 0);
            if (c > 0)
            {
                n -= static_cast<uint64_t>(c);
                continue;
            }
            if (c < 0 && (errno == ENOSPC || errno == EDQUOT))
                return errno;
            // A file system without it, or across mounts: the bytes through this thread.
            std::string bounce(static_cast<size_t>(std::min<uint64_t>(n, 1u << 20)), '\0');
            const ssize_t r = ::pread(src, bounce.data(), bounce.size(), i);
            if (r <= 0)
                return r < 0 && errno ? errno : EIO;
            if (::pwrite(dst, bounce.data(), static_cast<size_t>(r), o) != r)
                return errno ? errno : EIO;
            i += r;
            o += r;
            n -= static_cast<uint64_t>(r);
        }
        return 0;
    };
    uint64_t at = in;
    for (const auto& [a, n] : data)
    {
        if (const int e = a > at ? zero_keeping_holes(dst, out + (at - in), a - at) : 0)
            return e;
        if (const int e = bytes(a, out + (a - in), n))
            return e;
        at = a + n;
    }
    return at < in + len ? zero_keeping_holes(dst, out + (at - in), in + len - at) : 0;
}

}   // namespace socketley::storage
