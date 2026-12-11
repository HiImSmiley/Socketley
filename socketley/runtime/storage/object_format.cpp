#include "object_format.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <cstdio>
#include <mutex>
#include <unordered_map>

#include "compression.h"
#include "../../shared/storage/fs_names.h"
#include "../../shared/storage/mtime_text.h"
#include "../../shared/util/crc.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/number_parse.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/text_list.h"

namespace socketley::storage
{

namespace
{

constexpr std::string_view object_magic = std::string_view("SKLOBJ\x01\x00", 8);
constexpr uint32_t         object_version = 1;
// magic, version, header_len, meta length, crc.
constexpr size_t           prelude_len = 24;
// The sanity bound on one journal record: a key, its metadata and slack.
constexpr size_t           max_record_bytes = 64 * 1024;

constexpr std::string_view slot_magic = std::string_view("SKLTAG\x01\x00", 8);
// A slot whose payload is the tags, the retention and the legal hold, each a length and its bytes.
constexpr std::string_view lock_slot_magic = std::string_view("SKLTAG\x02\x00", 8);
// The same with the replication status after them.
constexpr std::string_view repl_slot_magic = std::string_view("SKLTAG\x03\x00", 8);
// SKLTAG\x04 and every later kind: the replication slot's payload, then fields an older reader carries unread.
constexpr uint8_t          fields_slot_kind = 4;
// The kind of a slot that carries the user metadata (slot_field::user_meta).
constexpr uint8_t          meta_slot_kind = 5;
constexpr std::string_view part_list_magic = std::string_view("SKLPRT\x01\x00", 8);
// A part list that carries each part's checksum after its number and size.
constexpr std::string_view part_list_sums_magic = std::string_view("SKLPRT\x02\x00", 8);
// magic, sequence, payload length, crc.
constexpr size_t           slot_head  = 24;
constexpr size_t           sector     = 512;

// Where an object's two tag slots begin and how long each is, room 0 when its padding has no two sectors for them.
struct slot_layout
{
    size_t off[2]{};
    size_t room{0};
};

size_t align_up(size_t n)
{
    return (n + object_header_align - 1) / object_header_align * object_header_align;
}

// Where wide slots begin: past the first 4 KiB, and past the header's own fields where those are longer.
size_t wide_begin(size_t meta_end)
{
    return std::max(object_header_align, (meta_end + sector - 1) / sector * sector);
}

size_t wide_len_of(size_t meta_end)
{
    return align_up(wide_begin(meta_end) + 2 * wide_slot_room);
}

// The marker of a header with wide slots, in its own fields.
constexpr std::string_view wide_extra = "x-socketley-slots";

slot_layout layout_of(size_t meta_end, size_t header_len, bool wide = false)
{
    slot_layout l;
    if (wide)
    {
        const size_t begin = wide_begin(meta_end);
        if (header_len < begin + 2 * sector)
            return l;
        l.room   = (header_len - begin) / 2 / sector * sector;
        l.off[0] = begin;
        l.off[1] = begin + l.room;
        return l;
    }
    const size_t begin = (meta_end + sector - 1) / sector * sector;
    const size_t end   = std::min(header_len, object_header_align);
    if (end < begin + 2 * sector)
        return l;
    l.room   = (end - begin) / 2 / sector * sector;
    l.off[0] = begin;
    l.off[1] = begin + l.room;
    return l;
}

void put_str(std::string& out, std::string_view s)
{
    bytes::append32(out, static_cast<uint32_t>(s.size()));
    out.append(s);
}

// encode_meta with one entry more after the object's own extras when `more_n` is given (the wide marker).
void encode_meta_more(std::string& out, std::string_view key, const object_meta& m, std::string_view more_n,
                      std::string_view more_v)
{
    bytes::append64(out, m.size);
    bytes::append64(out, static_cast<uint64_t>(m.mtime_ms));
    out.append(reinterpret_cast<const char*>(m.md5.data()), 16);
    bytes::append32(out, m.parts);
    put_str(out, key);
    put_str(out, m.content_type.str());
    bytes::append32(out, static_cast<uint32_t>(m.extra.size() + (more_n.empty() ? 0 : 1) + (m.checksum ? 1 : 0)));
    for (const auto& [n, v] : m.extra)
    {
        put_str(out, n);
        put_str(out, v);
    }
    if (!more_n.empty())
    {
        put_str(out, more_n);
        put_str(out, more_v);
    }
    if (m.checksum)
    {
        put_str(out, checksum_header(m.checksum.algo));
        put_str(out, m.checksum.b64());
    }
}

struct reader
{
    std::string_view in;
    bool             ok{true};

    uint32_t u32()
    {
        if (in.size() < 4) { ok = false; return 0; }
        uint32_t v;
        std::memcpy(&v, in.data(), 4);
        in.remove_prefix(4);
        return v;
    }
    uint64_t u64()
    {
        if (in.size() < 8) { ok = false; return 0; }
        uint64_t v;
        std::memcpy(&v, in.data(), 8);
        in.remove_prefix(8);
        return v;
    }
    std::string_view str()
    {
        return raw(u32());
    }
    std::string_view raw(size_t n)
    {
        if (!ok || in.size() < n) { ok = false; return {}; }
        std::string_view s = in.substr(0, n);
        in.remove_prefix(n);
        return s;
    }
};

// The checksum `v` is in `a`, false unless b64() renders it back byte for byte.
bool parse_checksum(checksum_algo a, std::string_view v, object_checksum& out)
{
    const size_t width = checksum_raw_len(a);
    const size_t chars = checksum_b64_len(a);
    if (width == 0 || v.size() < chars)
        return false;
    uint16_t composite = 0;
    if (const std::string_view n = v.substr(chars); !n.empty())
    {
        uint64_t parts = 0;
        if (n.size() < 2 || n[0] != '-' || n[1] == '0' || !socketley::parse_whole(n.substr(1), parts) || parts > UINT16_MAX)
            return false;
        composite = static_cast<uint16_t>(parts);
    }
    std::string raw;
    if (!base64::decode(v.substr(0, chars), raw) || raw.size() != width)
        return false;
    out.set(a, raw, composite);
    return true;
}

// Takes an extra entry that is the object's checksum into `m.checksum`, false for any other entry.
bool lift_checksum(object_meta& m, std::string_view name, std::string_view value)
{
    if (m.checksum || !name.starts_with("x-amz-checksum-"))
        return false;
    const checksum_algo a = checksum_from_header(name);
    return a != checksum_algo::none && parse_checksum(a, value, m.checksum);
}

bool decode_meta(std::string_view body, std::string& key, object_meta& m)
{
    reader r{body};
    m.size     = r.u64();
    m.mtime_ms = static_cast<int64_t>(r.u64());
    if (r.in.size() < 16)
        return false;
    std::memcpy(m.md5.data(), r.in.data(), 16);
    r.in.remove_prefix(16);
    m.parts = r.u32();
    key     = std::string(r.str());
    m.content_type = r.str();
    const uint32_t n = r.u32();
    if (!r.ok || n > 4096)
        return false;
    m.extra.clear();
    m.checksum = {};
    for (uint32_t i = 0; i < n; ++i)
    {
        const std::string_view name = r.str();
        const std::string_view val  = r.str();
        if (!r.ok)
            return false;
        if (lift_checksum(m, name, val))
            continue;
        // Room for every entry left, taken at the first one, so a meta whose only entry is its checksum holds none.
        if (m.extra.empty())
            m.extra.reserve(n - i);
        m.extra.emplace_back(std::string(name), std::string(val));
    }
    return r.ok && r.in.empty() && key.size() <= max_key_bytes;
}

// How many content types are shared and how long one may be, so a client cannot grow what is never freed.
constexpr size_t shared_types    = 512;
constexpr size_t shared_type_len = 128;

}   // namespace

content_type_ref& content_type_ref::operator=(std::string_view v)
{
    using pool_t = std::unordered_map<std::string_view, const std::string*>;
    // Leaked on purpose, so an assignment made while statics are torn down never meets a destroyed pool.
    static std::mutex& mu   = *new std::mutex;
    static pool_t&     pool = *new pool_t;
    // A view into the string this holds is copied first, since release() frees it.
    std::string held;
    if (owned())
    {
        const std::string* own = ptr();
        if (v.data() >= own->data() && v.data() <= own->data() + own->size())
        {
            held.assign(v);
            v = held;
        }
    }
    release();
    if (v.empty())
        return *this;
    if (v.size() <= shared_type_len)
    {
        std::lock_guard<std::mutex> g(mu);
        if (const auto it = pool.find(v); it != pool.end())
        {
            m_p = reinterpret_cast<uintptr_t>(it->second);
            return *this;
        }
        if (pool.size() < shared_types)
        {
            const std::string* s = new std::string(v);
            pool.emplace(*s, s);
            m_p = reinterpret_cast<uintptr_t>(s);
            return *this;
        }
    }
    m_p = reinterpret_cast<uintptr_t>(new std::string(v)) | 1;
    return *this;
}

const std::string& content_type_ref::str() const
{
    static const std::string none;
    return m_p ? *ptr() : none;
}

void object_checksum::set(checksum_algo a, std::string_view raw, uint16_t composite_count)
{
    // The bytes may be this checksum's own, so they are kept before its storage is let go.
    uint8_t keep[32]{};
    if (!raw.empty())
        std::memcpy(keep, raw.data(), std::min(raw.size(), sizeof keep));
    release();
    algo      = a;
    composite = composite_count;
    uint8_t* to = m_small;
    if (big())
        to = m_big = new uint8_t[32]{};
    else
        std::memset(m_small, 0, sizeof m_small);
    std::memcpy(to, keep, std::min<size_t>(checksum_raw_len(a), sizeof keep));
}

std::string object_checksum::b64() const
{
    if (algo == checksum_algo::none)
        return {};
    std::string v = base64::encode(raw_bytes());
    if (composite)
        v += "-" + std::to_string(composite);
    return v;
}

std::string_view tags_of(const object_meta& m)
{
    for (const auto& [n, v] : m.extra)
        if (n == tags_extra)
            return v;
    return {};
}

void set_tags_extra(object_meta& m, std::string_view tags)
{
    std::string kept(tags);
    erase_if(m.extra, [](const auto& e) { return e.first == tags_extra; });
    if (!kept.empty())
        m.extra.emplace_back(std::string(tags_extra), std::move(kept));
}

bool tier_of(const object_meta& m, tier_record& out)
{
    for (const auto& [n, v] : m.extra)
        if (n == tier_extra)
        {
            const size_t semi = v.find(';');
            if (semi == std::string::npos || semi == 0 || semi + 1 == v.size())
                return false;
            out.tier       = v.substr(0, semi);
            out.remote_key = v.substr(semi + 1);
            return true;
        }
    return false;
}

void set_tier_record(object_meta& m, const tier_record* r)
{
    erase_if(m.extra, [](const auto& e) { return e.first == tier_extra; });
    if (r)
        m.extra.emplace_back(std::string(tier_extra), r->tier + ";" + r->remote_key);
}

std::string_view storage_class_of(const object_meta& m)
{
    std::string_view kept;
    for (const auto& [n, v] : m.extra)
    {
        if (n == tier_extra)
            return std::string_view(v).substr(0, v.find(';'));
        if (n == class_extra)
            kept = v;
    }
    return kept.empty() ? std::string_view("STANDARD") : kept;
}

std::string_view kept_class(std::string_view asked)
{
    static constexpr std::string_view kept[] = {
        "REDUCED_REDUNDANCY", "STANDARD_IA", "ONEZONE_IA", "INTELLIGENT_TIERING", "GLACIER_IR", "EXPRESS_ONEZONE",
    };
    for (std::string_view k : kept)
        if (asked == k)
            return k;
    return {};
}

void set_class_extra(object_meta& m, std::string_view cls)
{
    erase_if(m.extra, [](const auto& e) { return e.first == class_extra; });
    if (!cls.empty())
        m.extra.emplace_back(std::string(class_extra), std::string(cls));
}

void encode_meta(std::string& out, std::string_view key, const object_meta& m)
{
    encode_meta_more(out, key, m, {}, {});
}

std::string encode_part_sizes(const std::vector<uint64_t>& sizes, size_t max)
{
    if (sizes.empty())
        return {};
    bool uniform = true;
    for (size_t i = 1; i + 1 < sizes.size(); ++i)
        uniform = uniform && sizes[i] == sizes[0];
    if (uniform)
        return std::to_string(sizes[0]);
    std::string out;
    for (uint64_t s : sizes)
    {
        if (!out.empty())
            out += ',';
        out += std::to_string(s);
        if (out.size() > max)
            return {};
    }
    return out;
}

namespace
{

// Sixteen hex digits of order, 'm' or 'v', then the id.
constexpr size_t version_seq_digits = 16;

const std::string* version_value(const object_meta& m)
{
    for (const auto& [n, v] : m.extra)
        if (n == version_extra)
            return &v;
    return nullptr;
}

}   // namespace

bool valid_version_id(std::string_view id)
{
    if (id == "null")
        return true;
    if (id.size() != 32)
        return false;
    for (char c : id)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    return true;
}

bool version_of_id(std::string_view id, bool marker, version_tag& out)
{
    if (id == "null" || !valid_version_id(id))
        return false;
    uint64_t seq = 0;
    for (char c : id.substr(0, 16))
        seq = seq << 4 | static_cast<uint64_t>(c <= '9' ? c - '0' : c - 'a' + 10);
    out.seq    = seq;
    out.id     = std::string(id);
    out.marker = marker;
    return seq != 0;
}

std::string_view replica_source_of(const object_meta& m)
{
    for (const auto& [n, v] : m.extra)
        if (n == replica_version_extra)
            return v;
    return {};
}

std::string_view moved_to_of(const object_meta& m)
{
    for (const auto& [n, v] : m.extra)
        if (n == moved_to_extra)
            return v;
    return {};
}

std::string_view moved_from_of(const object_meta& m)
{
    for (const auto& [n, v] : m.extra)
        if (n == moved_from_extra)
            return v;
    return {};
}

namespace
{

// The order and id the version entry of `m` holds, false for an object with none or one that does not parse.
bool parse_version(const object_meta& m, uint64_t& seq, std::string_view& id, bool& marker)
{
    const std::string* v = version_value(m);
    if (!v || v->size() <= version_seq_digits + 1 || ((*v)[version_seq_digits] != 'm' && (*v)[version_seq_digits] != 'v'))
        return false;
    const auto r = std::from_chars(v->data(), v->data() + version_seq_digits, seq, 16);
    id = std::string_view(*v).substr(version_seq_digits + 1);
    marker = (*v)[version_seq_digits] == 'm';
    return r.ec == std::errc{} && r.ptr == v->data() + version_seq_digits && valid_version_id(id);
}

// The order of the null version an object written without versioning is.
uint64_t null_seq(const object_meta& m)
{
    return m.mtime_ms > 0 ? static_cast<uint64_t>(m.mtime_ms) * 1000 : 0;
}

}   // namespace

version_tag version_of(const object_meta& m)
{
    version_tag t;
    std::string_view id;
    if (parse_version(m, t.seq, id, t.marker))
    {
        t.id = std::string(id);
        return t;
    }
    t.seq    = null_seq(m);
    t.id     = "null";
    t.marker = false;
    return t;
}

std::string_view version_id_of(const object_meta& m)
{
    uint64_t seq = 0;
    std::string_view id;
    bool marker = false;
    return parse_version(m, seq, id, marker) ? id : std::string_view("null");
}

uint64_t version_seq_of(const object_meta& m)
{
    uint64_t seq = 0;
    std::string_view id;
    bool marker = false;
    return parse_version(m, seq, id, marker) ? seq : null_seq(m);
}

bool has_version(const object_meta& m)
{
    return version_value(m) != nullptr;
}

bool is_delete_marker(const object_meta& m)
{
    const std::string* v = version_value(m);
    return v && v->size() > version_seq_digits && (*v)[version_seq_digits] == 'm';
}

void set_version_extra(object_meta& m, const version_tag& v)
{
    char seq[version_seq_digits + 1];
    std::snprintf(seq, sizeof seq, "%016llx", static_cast<unsigned long long>(v.seq));
    std::string value(seq, version_seq_digits);
    value.push_back(v.marker ? 'm' : 'v');
    value += v.id;
    clear_version_extra(m);
    m.extra.emplace_back(std::string(version_extra), std::move(value));
}

void clear_version_extra(object_meta& m)
{
    erase_if(m.extra, [](const auto& e) { return e.first == version_extra; });
}

std::string cluster_stamp_text(const cluster_stamp& s)
{
    char seq[version_seq_digits + 1];
    std::snprintf(seq, sizeof seq, "%016llx", static_cast<unsigned long long>(s.tag.seq));
    std::string value(seq, version_seq_digits);
    value.push_back(s.tag.marker ? 'm' : 'v');
    value += s.tag.id;
    value.push_back(' ');
    value += std::to_string(s.mtime_ms);
    return value;
}

bool parse_cluster_stamp(std::string_view text, cluster_stamp& out)
{
    const size_t sp = text.find(' ');
    if (sp == std::string_view::npos || sp <= version_seq_digits + 1 ||
        (text[version_seq_digits] != 'm' && text[version_seq_digits] != 'v'))
        return false;
    uint64_t seq = 0;
    const auto r = std::from_chars(text.data(), text.data() + version_seq_digits, seq, 16);
    const std::string_view id = text.substr(version_seq_digits + 1, sp - version_seq_digits - 1);
    int64_t mtime = 0;
    const std::string_view ms = text.substr(sp + 1);
    const auto m = std::from_chars(ms.data(), ms.data() + ms.size(), mtime);
    if (r.ec != std::errc{} || r.ptr != text.data() + version_seq_digits || !valid_version_id(id) || seq == 0 ||
        m.ec != std::errc{} || m.ptr != ms.data() + ms.size() || mtime <= 0)
        return false;
    out.tag.seq    = seq;
    out.tag.id     = std::string(id);
    out.tag.marker = text[version_seq_digits] == 'm';
    out.mtime_ms   = mtime;
    return true;
}

bool cluster_stamp_of(const object_meta& m, cluster_stamp& out)
{
    for (const auto& [n, v] : m.extra)
        if (n == cluster_extra)
            return parse_cluster_stamp(v, out);
    return false;
}

void set_cluster_extra(object_meta& m, const cluster_stamp& s)
{
    clear_cluster_extra(m);
    m.extra.emplace_back(std::string(cluster_extra), cluster_stamp_text(s));
}

void clear_cluster_extra(object_meta& m)
{
    erase_if(m.extra, [](const auto& e) { return e.first == cluster_extra; });
}

std::string retention_value(const retention& r)
{
    if (r.mode == lock_mode::none)
        return {};
    return (r.mode == lock_mode::governance ? "G" : "C") + std::to_string(r.until_ms);
}

bool retention_from_value(std::string_view v, retention& out)
{
    out = retention{};
    if (v.size() < 2 || (v[0] != 'G' && v[0] != 'C'))
        return false;
    int64_t until = 0;
    const auto p = std::from_chars(v.data() + 1, v.data() + v.size(), until);
    if (p.ec != std::errc{} || p.ptr != v.data() + v.size())
        return false;
    out.mode     = v[0] == 'G' ? lock_mode::governance : lock_mode::compliance;
    out.until_ms = until;
    return true;
}

retention retention_of(const object_meta& m)
{
    retention r;
    for (const auto& [n, v] : m.extra)
        if (n == retention_extra && retention_from_value(v, r))
            return r;
    return {};
}

void set_retention_extra(object_meta& m, const retention& r)
{
    erase_if(m.extra, [](const auto& e) { return e.first == retention_extra; });
    if (r.mode != lock_mode::none)
        m.extra.emplace_back(std::string(retention_extra), retention_value(r));
}

std::string_view legal_hold_of(const object_meta& m)
{
    for (const auto& [n, v] : m.extra)
        if (n == legal_hold_extra)
            return v;
    return {};
}

void set_legal_hold_extra(object_meta& m, std::string_view status)
{
    std::string kept(status);
    erase_if(m.extra, [](const auto& e) { return e.first == legal_hold_extra; });
    if (!kept.empty())
        m.extra.emplace_back(std::string(legal_hold_extra), std::move(kept));
}

std::string_view replication_status_of(const object_meta& m)
{
    for (const auto& [n, v] : m.extra)
        if (n == replication_status_extra)
            return v;
    return {};
}

void set_replication_status(object_meta& m, std::string_view status)
{
    std::string kept(status);
    erase_if(m.extra, [](const auto& e) { return e.first == replication_status_extra; });
    if (!kept.empty())
        m.extra.emplace_back(std::string(replication_status_extra), std::move(kept));
}

bool has_lock_extra(const object_meta& m)
{
    for (const auto& [n, v] : m.extra)
        if (n == retention_extra || n == legal_hold_extra)
            return true;
    return false;
}

void clear_lock_extras(object_meta& m)
{
    erase_if(m.extra, [](const auto& e) { return e.first == retention_extra || e.first == legal_hold_extra; });
}

bool lock_holds(const object_meta& m, int64_t now_ms, bool bypass)
{
    if (!has_lock_extra(m))
        return false;
    if (legal_hold_of(m) == "ON")
        return true;
    const retention r = retention_of(m);
    if (r.mode == lock_mode::none || r.until_ms <= now_ms)
        return false;
    return r.mode == lock_mode::compliance || !bypass;
}

bool retention_change_allowed(const retention& cur, const retention& want, int64_t now_ms, bool bypass)
{
    if (cur.mode == lock_mode::none || cur.until_ms <= now_ms)
        return true;
    if (cur.mode == lock_mode::compliance)
        return want.mode == lock_mode::compliance && want.until_ms >= cur.until_ms;
    return (want.mode == lock_mode::governance && want.until_ms >= cur.until_ms) || bypass;
}

std::string version_rel_path(std::string_view key, std::string_view id)
{
    const std::string h = key_hash(key);
    std::string p = "versions/";
    p.append(h, 0, 2);
    p.push_back('/');
    p.append(h);
    p.push_back('.');
    p.append(id);
    return p;
}

namespace
{

const std::string* extra_of(const object_meta& m, std::string_view name)
{
    for (const auto& [n, v] : m.extra)
        if (n == name)
            return &v;
    return nullptr;
}

}   // namespace

uint64_t default_file_id(std::string_view bucket, std::string_view key)
{
    return fs::default_file_id(bucket, key);
}

bool recorded_file_id(const object_meta& m, uint64_t& id)
{
    const std::string* v = extra_of(m, file_id_extra);
    if (!v || v->size() != 16)
        return false;
    uint64_t x = 0;
    const auto [end, ec] = std::from_chars(v->data(), v->data() + v->size(), x, 16);
    if (ec != std::errc{} || end != v->data() + v->size() || x == 0)
        return false;
    id = x;
    return true;
}

std::string mtime_meta_value(int64_t ns)
{
    return fs::mtime_text(ns);
}

bool parse_mtime_meta(std::string_view text, int64_t& ns)
{
    return fs::parse_mtime_text(text, ns);
}

std::string mtime_meta_value_of_filetime(int64_t ft, uint8_t sub)
{
    return fs::mtime_text_of_filetime(ft, sub);
}

int64_t shown_mtime_ft(const object_meta& m, uint8_t* sub)
{
    if (sub)
        *sub = 0;
    if (const std::string* v = extra_of(m, mtime_extra))
        if (int64_t ft = 0; fs::parse_mtime_text_ft(*v, ft, sub))
            return ft;
    return fs::filetime_of_ms_sub(m.mtime_ms);
}

int64_t shown_mtime_ns(const object_meta& m)
{
    uint8_t sub = 0;
    const int64_t ns = fs::ns_of_filetime_held(shown_mtime_ft(m, &sub));
    return ns > INT64_MAX - sub ? ns : ns + sub;
}

uint64_t file_id_of(const object_meta& m, std::string_view bucket, std::string_view key)
{
    uint64_t id = 0;
    return recorded_file_id(m, id) ? id : default_file_id(bucket, key);
}

uint32_t file_generation(const object_meta& m)
{
    if (const std::string* v = extra_of(m, file_gen_extra); v && v->size() == 8)
        if (uint32_t g = 0; std::from_chars(v->data(), v->data() + 8, g, 16).ptr == v->data() + 8 && g)
            return g;
    // splitmix64's finalizer over the commit's moment: two puts a millisecond apart are two generations.
    uint64_t z = static_cast<uint64_t>(m.mtime_ms) + 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    z ^= z >> 31;
    const uint32_t g = static_cast<uint32_t>(z ^ (z >> 32));
    return g ? g : 1;
}

void set_file_id(object_meta& m, uint64_t id, uint32_t gen)
{
    char hex[17];
    std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(id));
    char ghex[9];
    std::snprintf(ghex, sizeof ghex, "%08x", gen ? gen : 1u);
    bool has_id = false, has_gen = false;
    for (auto& [n, v] : m.extra.edit())
        if (n == file_id_extra)
        {
            v.assign(hex, 16);
            has_id = true;
        }
        else if (n == file_gen_extra)
        {
            v.assign(ghex, 8);
            has_gen = true;
        }
    if (!has_id || !has_gen)
        m.extra.reserve(m.extra.size() + !has_id + !has_gen);
    if (!has_id)
        m.extra.emplace_back(std::string(file_id_extra), std::string(hex, 16));
    if (!has_gen)
        m.extra.emplace_back(std::string(file_gen_extra), std::string(ghex, 8));
}

void set_file_id(object_meta& m, uint64_t id)
{
    set_file_id(m, id, file_generation(m));
}

namespace
{

// Hands each item of a comma-separated list to `take`, false when one is refused.
template <typename F>
bool each_item(std::string_view v, F take)
{
    for (;;)
    {
        const size_t comma = v.find(',');
        if (!take(v.substr(0, comma)))
            return false;
        if (comma == std::string_view::npos)
            return true;
        v.remove_prefix(comma + 1);
    }
}

// The width of the list's checksums, 0 unless every part has one and all are as wide.
uint32_t checksum_width(const part_list& l)
{
    if (l.checksums.empty() || l.checksums.size() != l.sizes.size())
        return 0;
    for (const std::string& c : l.checksums)
        if (c.empty() || c.size() != l.checksums.front().size())
            return 0;
    return static_cast<uint32_t>(l.checksums.front().size());
}

// The checksums the header of `m` keeps of its `count` parts, a single-part object's being its own.
void header_checksums(const object_meta& m, uint32_t count, std::vector<std::string>& out)
{
    const checksum_algo a = checksum_algo_of(m);
    if (a == checksum_algo::none)
        return;
    const size_t width = checksum_raw_len(a);
    if (!m.parts)
    {
        // A composite value is of parts a copy no longer has, so it is no part's checksum.
        if (!m.checksum.composite && count == 1)
            out.emplace_back(m.checksum.raw_bytes());
        return;
    }
    const std::string* v = extra_of(m, part_checksums_extra);
    std::string raw;
    if (!v || !base64::decode(*v, raw) || raw.size() != width * count)
        return;
    for (uint32_t i = 0; i < count; ++i)
        out.push_back(raw.substr(i * width, width));
}

}   // namespace

checksum_algo checksum_algo_of(const object_meta& m)
{
    return m.checksum.algo;
}

std::string encode_part_numbers(const std::vector<uint32_t>& numbers, size_t max)
{
    bool plain = true;
    for (size_t i = 0; i < numbers.size(); ++i)
        plain = plain && numbers[i] == i + 1;
    if (plain)
        return {};
    std::string out;
    for (size_t i = 0; i < numbers.size();)
    {
        size_t j = i;
        while (j + 1 < numbers.size() && numbers[j + 1] == numbers[j] + 1)
            ++j;
        if (!out.empty())
            out += ',';
        out += std::to_string(numbers[i]);
        if (j > i)
            out += '-' + std::to_string(numbers[j]);
        if (out.size() > max)
            return {};
        i = j + 1;
    }
    return out;
}

bool part_list_of(const object_meta& m, part_list& out)
{
    out.numbers.clear();
    out.sizes.clear();
    out.checksums.clear();
    const uint32_t count = m.parts ? m.parts : 1;
    if (count == 1)
        out.sizes.push_back(m.size);
    else
    {
        const std::string* v = extra_of(m, part_sizes_extra);
        if (!v || v->empty())
            return false;
        if (v->find(',') == std::string::npos)
        {
            uint64_t each = 0;
            if (!socketley::parse_whole(*v, each) || each == 0 || each > m.size / (count - 1))
                return false;
            out.sizes.assign(count - 1, each);
            out.sizes.push_back(m.size - each * (count - 1));
        }
        else
        {
            // A list that does not add up to the object is trusted for no part of it.
            uint64_t total = 0;
            const bool ok = each_item(*v, [&](std::string_view item)
            {
                uint64_t s = 0;
                if (!socketley::parse_whole(item, s) || s > m.size - total || out.sizes.size() == count)
                    return false;
                total += s;
                out.sizes.push_back(s);
                return true;
            });
            if (!ok || out.sizes.size() != count || total != m.size)
                return false;
        }
    }
    const std::string* nv = extra_of(m, part_numbers_extra);
    if (!nv)
    {
        for (uint32_t i = 1; i <= count; ++i)
            out.numbers.push_back(i);
    }
    else
    {
        // Ascending and within S3's bounds, which is all a completion can have recorded.
        const bool ok = each_item(*nv, [&](std::string_view item)
        {
            const size_t dash = item.find('-');
            uint64_t lo = 0, hi = 0;
            if (!socketley::parse_whole(item.substr(0, dash), lo))
                return false;
            if (dash == std::string_view::npos)
                hi = lo;
            else if (!socketley::parse_whole(item.substr(dash + 1), hi))
                return false;
            if (lo < 1 || hi < lo || hi > 10000 || (!out.numbers.empty() && lo <= out.numbers.back()) ||
                out.numbers.size() + (hi - lo + 1) > count)
                return false;
            for (uint64_t n = lo; n <= hi; ++n)
                out.numbers.push_back(static_cast<uint32_t>(n));
            return true;
        });
        if (!ok || out.numbers.size() != count)
            return false;
    }
    header_checksums(m, count, out.checksums);
    return true;
}

void clear_part_layout(object_meta& m)
{
    erase_if(m.extra, [](const auto& e)
                  {
                      return e.first == part_sizes_extra || e.first == part_numbers_extra ||
                             e.first == part_checksums_extra || e.first == part_layout_extra ||
                             e.first == sse_parts_extra || e.first == upload_id_extra || e.first == lz4_extra ||
                             e.first == tier_extra;
                  });
}

bool copy_checksum(object_meta& copy, const object_meta& src, checksum_algo algo)
{
    erase_if(copy.extra, [](const auto& e) { return is_checksum_header(e.first); });
    copy.checksum = {};
    if (algo == checksum_algo::none)
        return false;
    // A composite value, with its -N, is of the source's parts and not of the bytes the copy holds.
    const bool whole = src.checksum.algo == algo && !src.checksum.composite;
    if (whole)
        copy.checksum = src.checksum;
    else
        reserve_checksum(copy, algo);
    return !whole;
}

void set_checksum(object_meta& m, checksum_algo algo, std::string_view raw)
{
    m.checksum.set(algo, raw);
}

void set_checksum_b64(object_meta& m, checksum_algo algo, std::string b64)
{
    if (parse_checksum(algo, b64, m.checksum))
        return;
    m.checksum = {};
    m.extra.emplace_back(std::string(checksum_header(algo)), std::move(b64));
}

size_t checksum_meta_bytes(const object_meta& m)
{
    return m.checksum ? checksum_header(m.checksum.algo).size() + m.checksum.b64().size() : 0;
}

void reserve_checksum(object_meta& m, checksum_algo algo, uint16_t composite)
{
    m.checksum.set(algo, {}, composite);
}

bool part_trailer_of(const object_meta& m, part_trailer& out)
{
    const std::string* v = extra_of(m, part_layout_extra);
    // No upload has more parts than S3's 10000, so a count past it is a meta not to size a read by.
    if (!v || m.parts == 0 || m.parts > 10000)
        return false;
    const std::string_view s(*v);
    const size_t semi  = s.find(';');
    const size_t semi2 = semi == std::string_view::npos ? semi : s.find(';', semi + 1);
    const std::string_view hexd = semi == std::string_view::npos ? std::string_view{}
                                                                  : s.substr(semi + 1, semi2 - semi - 1);
    uint64_t width = 0;
    if (!socketley::parse_whole(s.substr(0, semi), out.at) || hexd.size() != 2 * out.digest.size() ||
        (semi2 != std::string_view::npos && (!socketley::parse_whole(s.substr(semi2 + 1), width) || width == 0 || width > 64)))
        return false;
    for (size_t i = 0; i < out.digest.size(); ++i)
    {
        uint64_t b = 0;
        const auto r = std::from_chars(hexd.data() + 2 * i, hexd.data() + 2 * i + 2, b, 16);
        if (r.ec != std::errc{} || r.ptr != hexd.data() + 2 * i + 2)
            return false;
        out.digest[i] = static_cast<uint8_t>(b);
    }
    out.width = static_cast<uint32_t>(width);
    out.len   = width ? part_list_sums_magic.size() + 16 + (12 + width) * m.parts
                      : part_list_magic.size() + 12 + 12ull * m.parts;
    return true;
}

bool decode_part_trailer(std::string_view bytes, const object_meta& m, const part_trailer& t, part_list& out)
{
    const std::string_view magic = t.width ? part_list_sums_magic : part_list_magic;
    if (bytes.size() != t.len || bytes.substr(0, magic.size()) != magic)
        return false;
    digest_stream d(fetched_sha256());
    d.update(bytes.data(), bytes.size());
    if (d.finish<32>() != t.digest)
        return false;
    reader r{bytes.substr(magic.size())};
    const uint64_t total = r.u64();
    const uint32_t count = r.u32();
    const uint32_t width = t.width ? r.u32() : 0;
    if (!r.ok || total != m.size || count != m.parts || width != t.width)
        return false;
    out.numbers.clear();
    out.sizes.clear();
    out.checksums.clear();
    uint64_t sum = 0;
    for (uint32_t i = 0; i < count; ++i)
    {
        const uint32_t n = r.u32();
        const uint64_t s = r.u64();
        const std::string_view sum_of_part = r.raw(width);
        if (!r.ok || n < 1 || n > 10000 || (!out.numbers.empty() && n <= out.numbers.back()) || s > total - sum)
            return false;
        sum += s;
        out.numbers.push_back(n);
        out.sizes.push_back(s);
        if (width)
            out.checksums.emplace_back(sum_of_part);
    }
    return r.in.empty() && sum == total;
}

std::string record_part_list(object_meta& m, const part_list& l, uint64_t body_stored, bool numbers, size_t max)
{
    clear_part_layout(m);
    bool one_to_n = true;
    for (size_t i = 0; i < l.numbers.size(); ++i)
        one_to_n = one_to_n && l.numbers[i] == i + 1;
    std::string sizes = encode_part_sizes(l.sizes, max);
    std::string nums  = numbers && !one_to_n ? encode_part_numbers(l.numbers, max) : std::string{};
    const uint32_t width = checksum_width(l);
    std::string sums;
    for (size_t i = 0; width && i < l.checksums.size(); ++i)
        sums += l.checksums[i];
    sums = sums.empty() ? std::string{} : base64::encode(sums);
    if (!sizes.empty() && (!numbers || one_to_n || !nums.empty()) && sums.size() <= max)
    {
        m.extra.emplace_back(std::string(part_sizes_extra), std::move(sizes));
        if (!nums.empty())
            m.extra.emplace_back(std::string(part_numbers_extra), std::move(nums));
        if (!sums.empty())
            m.extra.emplace_back(std::string(part_checksums_extra), std::move(sums));
        return {};
    }
    std::string bytes = encode_part_list(l, m.size);
    digest_stream d(fetched_sha256());
    d.update(bytes.data(), bytes.size());
    const auto h = d.finish<32>();
    std::string layout = std::to_string(body_stored) + ";" + hex(h.data(), h.size());
    if (width)
        layout += ";" + std::to_string(width);
    m.extra.emplace_back(std::string(part_layout_extra), std::move(layout));
    return bytes;
}

std::string encode_part_list(const part_list& l, uint64_t total)
{
    const uint32_t width = checksum_width(l);
    std::string out(width ? part_list_sums_magic : part_list_magic);
    bytes::append64(out, total);
    bytes::append32(out, static_cast<uint32_t>(l.sizes.size()));
    if (width)
        bytes::append32(out, width);
    for (size_t i = 0; i < l.sizes.size(); ++i)
    {
        bytes::append32(out, i < l.numbers.size() ? l.numbers[i] : 0);
        bytes::append64(out, l.sizes[i]);
        if (width)
            out += l.checksums[i];
    }
    return out;
}

part_status part_range(const object_meta& m, uint32_t n, uint64_t& first, uint64_t& len, part_list* list)
{
    const uint32_t count = m.parts ? m.parts : 1;
    if (n < 1 || n > count)
        return part_status::out_of_range;
    part_trailer t;
    if (part_trailer_of(m, t))
        return part_status::in_trailer;
    part_list own;
    part_list& l = list ? *list : own;
    if (!part_list_of(m, l))
        return part_status::unknown;
    return part_range_in(l, n, first, len);
}

part_status part_range_in(const part_list& l, uint32_t n, uint64_t& first, uint64_t& len)
{
    if (n < 1 || n > l.sizes.size())
        return part_status::out_of_range;
    first = 0;
    for (uint32_t i = 0; i + 1 < n; ++i)
        first += l.sizes[i];
    len = l.sizes[n - 1];
    return part_status::ok;
}

size_t encoded_meta_len(std::string_view key, const object_meta& m)
{
    size_t n = 8 + 8 + 16 + 4 + 4 + key.size() + 4 + m.content_type.size() + 4;
    for (const auto& [k, v] : m.extra)
        n += 4 + k.size() + 4 + v.size();
    if (m.checksum)
        n += 4 + checksum_header(m.checksum.algo).size() + 4 + m.checksum.b64().size();
    return n;
}

size_t object_header_len(std::string_view key, const object_meta& m)
{
    const size_t used = prelude_len + encoded_meta_len(key, m);
    return (used + object_header_align - 1) / object_header_align * object_header_align;
}

size_t wide_header_len(std::string_view key, const object_meta& m)
{
    // meta_body's wide marker is one entry more.
    return wide_len_of(prelude_len + encoded_meta_len(key, m) + 4 + wide_extra.size() + 4 + std::string_view("wide").size());
}

size_t user_meta_bytes(const object_meta& m)
{
    size_t n = 0;
    for (const auto& [k, v] : m.extra)
        if (k.starts_with("x-amz-meta-"))
            n += k.size() - 11 + v.size();
    return n;
}

namespace
{

// The header, written in one string: its fields counted first, then encoded in place after the prelude.
std::string encode_header(std::string_view key, const object_meta& m, size_t min_len, bool& wide, size_t& meta_end)
{
    // Wide slots where the writer reserved their room, for an object large enough that writing it again costs.
    const size_t plain = encoded_meta_len(key, m);
    const size_t marked = plain + 4 + wide_extra.size() + 4 + 4;
    wide = m.size >= wide_slots_from_bytes && min_len && align_up(min_len) >= wide_len_of(prelude_len + marked);
    const size_t body_len = wide ? marked : plain;
    size_t len = align_up(prelude_len + body_len);
    if (len < min_len)
        len = align_up(min_len);

    std::string h;
    h.reserve(len);
    h.append(object_magic);
    bytes::append32(h, object_version);
    bytes::append32(h, static_cast<uint32_t>(len));
    bytes::append32(h, static_cast<uint32_t>(body_len));
    bytes::append32(h, 0);
    encode_meta_more(h, key, m, wide ? wide_extra : std::string_view{}, "wide");
    // Over the prelude before the checksum and then the body, so a flipped bit
    // anywhere in what the header says is caught.
    uint32_t crc = crc::crc32c(h.data(), prelude_len - 4);
    crc          = crc::crc32c(h.data() + prelude_len, body_len, crc);
    bytes::store32(h.data() + prelude_len - 4, crc);
    meta_end = prelude_len + body_len;
    h.resize(len, '\0');
    return h;
}

}   // namespace

std::string encode_object_header(std::string_view key, const object_meta& m, size_t min_len)
{
    bool wide = false;
    size_t meta_end = 0;
    return encode_header(key, m, min_len, wide, meta_end);
}

namespace
{

// One field of the fs part into `fs`, a field of the wrong length left out as a writer that knows it would not write it.
void read_fs_field(decoded_header::fs_fields& fs, uint8_t tag, std::string_view v)
{
    switch (static_cast<slot_field>(tag))
    {
        case slot_field::file_id:
            if (v.size() == 8)
                fs.file_id = bytes::load64(v.data());
            break;
        case slot_field::attrs:
            if (v.size() == 4)
            {
                fs.has_attrs = true;
                fs.attrs = bytes::load32(v.data());
            }
            break;
        case slot_field::times:
            // As written before filetimes: ns since 1970, 0 for none. A filetimes field, where there is one, says the
            // same times in full and is taken instead.
            if (v.size() == 24 && fs.times_set == 0)
            {
                const int64_t ns[3] = {static_cast<int64_t>(bytes::load64(v.data())),
                                       static_cast<int64_t>(bytes::load64(v.data() + 8)),
                                       static_cast<int64_t>(bytes::load64(v.data() + 16))};
                int64_t* ft[3] = {&fs.created_ft, &fs.accessed_ft, &fs.changed_ft};
                const uint8_t bit[3] = {time_created, time_accessed, time_changed};
                fs.times_set = 0;
                for (int i = 0; i < 3; ++i)
                    if (ns[i] != 0)
                    {
                        *ft[i] = filetime_of_ns(ns[i]);
                        fs.times_set |= bit[i];
                    }
            }
            break;
        case slot_field::filetimes:
            if (v.size() == 25)
            {
                fs.created_ft  = static_cast<int64_t>(bytes::load64(v.data()));
                fs.accessed_ft = static_cast<int64_t>(bytes::load64(v.data() + 8));
                fs.changed_ft  = static_cast<int64_t>(bytes::load64(v.data() + 16));
                fs.times_set   = static_cast<uint8_t>(v[24]) & (time_created | time_accessed | time_changed);
            }
            break;
        case slot_field::written:
            // A client's write time as it was once kept: it is the object's x-amz-meta-mtime now.
            break;
        case slot_field::posix:
            if (v.size() == 12)
            {
                fs.has_posix = true;
                fs.mode = bytes::load32(v.data());
                fs.uid  = bytes::load32(v.data() + 4);
                fs.gid  = bytes::load32(v.data() + 8);
            }
            break;
        case slot_field::link:
            fs.link.assign(v);
            break;
        case slot_field::stream:
            if (v.size() >= 2)
            {
                const size_t n = bytes::load16(v.data());
                if (n && 2 + n <= v.size())
                    fs.streams.emplace_back(std::string(v.substr(2, n)), std::string(v.substr(2 + n)));
            }
            break;
        default:
            break;
    }
}

}   // namespace

size_t object_header_meta_end(std::string_view encoded)
{
    if (encoded.size() < prelude_len)
        return 0;
    uint32_t body_len = 0;
    std::memcpy(&body_len, encoded.data() + 16, 4);
    return prelude_len + body_len;
}

decoded_header decode_object_header(std::string_view bytes, bool wide_slots)
{
    decoded_header d;
    if (bytes.size() < prelude_len)
    {
        d.status = header_status::need_more;
        d.need   = prelude_len;
        return d;
    }
    if (bytes.substr(0, 8) != object_magic)
        return d;

    uint32_t version, header_len, body_len, crc;
    std::memcpy(&version, bytes.data() + 8, 4);
    std::memcpy(&header_len, bytes.data() + 12, 4);
    std::memcpy(&body_len, bytes.data() + 16, 4);
    std::memcpy(&crc, bytes.data() + 20, 4);
    if (version != object_version || header_len < prelude_len + body_len ||
        header_len % object_header_align != 0 || header_len > 64 * 1024)
        return d;

    if (bytes.size() < prelude_len + body_len)
    {
        d.status = header_status::need_more;
        d.need   = prelude_len + body_len;
        return d;
    }
    const std::string_view body = bytes.substr(prelude_len, body_len);
    uint32_t want = crc::crc32c(bytes.data(), 20);
    want          = crc::crc32c(body.data(), body.size(), want);
    if (want != crc)
        return d;
    if (!decode_meta(body, d.key, d.meta))
        return d;

    d.header_len = header_len;
    d.meta_end   = prelude_len + body_len;
    d.status     = header_status::ok;
    // The marker of wide slots is the format's alone.
    if (wide_slots)
        for (auto it = d.meta.extra.begin(); it != d.meta.extra.end(); ++it)
            if (it->first == wide_extra)
            {
                d.wide = true;
                d.meta.extra.erase(it);
                break;
            }

    // Wide slots lie past the first 4 KiB: a reader of fewer bytes than the header is told to read it whole, never
    // given the header as it was written while a slot past what it read says otherwise.
    if (d.wide && bytes.size() < header_len)
    {
        d.status = header_status::need_more;
        d.need   = header_len;
        return d;
    }

    // The newest whole slot within the bytes given wins over the tags the header was written with.
    const slot_layout l = layout_of(d.meta_end, header_len, d.wide);
    std::string_view tags;
    for (int i = 0; i < 2 && l.room; ++i)
    {
        const size_t off = l.off[i];
        if (bytes.size() < off + slot_head)
            continue;
        const std::string_view magic = bytes.substr(off, 8);
        const uint8_t kind = magic.substr(0, 6) == slot_magic.substr(0, 6) && magic[7] == '\0'
                                 ? static_cast<uint8_t>(magic[6]) : 0;
        if (kind < 1)
            continue;
        uint64_t seq;
        uint32_t len, scrc;
        std::memcpy(&seq, bytes.data() + off + 8, 8);
        std::memcpy(&len, bytes.data() + off + 16, 4);
        std::memcpy(&scrc, bytes.data() + off + 20, 4);
        if (slot_head + len > l.room || bytes.size() < off + slot_head + len || seq <= d.tag_seq)
            continue;
        const std::string_view payload = bytes.substr(off + slot_head, len);
        uint32_t c = crc::crc32c(bytes.data() + off, 20);
        c          = crc::crc32c(payload.data(), payload.size(), c);
        if (c != scrc)
            continue;
        const bool repl = kind >= 3;
        std::string_view fields;
        if (kind >= 2)
        {
            reader r{payload};
            r.str();
            r.str();
            r.str();
            if (repl)
                r.str();
            if (!r.ok || (kind < fields_slot_kind && !r.in.empty()))
                continue;
            // A field list that does not parse is a slot no writer made, as a bad checksum would be.
            fields = r.in;
            for (reader f{fields}; f.ok && !f.in.empty();)
            {
                f.raw(1);
                f.str();
                if (!f.ok)
                    fields = {};
            }
            if (fields.size() != r.in.size())
                continue;
        }
        d.tag_slot    = static_cast<int8_t>(i);
        d.tag_seq     = seq;
        d.repl_slot   = repl;
        d.lock_slot   = kind >= 2;
        d.slot_kind   = kind >= fields_slot_kind ? kind : 0;
        d.slot_fields = std::string(fields);
        tags          = kind >= 2 ? payload.substr(0, payload.size() - fields.size()) : payload;
    }
    if (d.tag_slot < 0)
        return d;
    bool user_meta = false;
    std::vector<std::pair<std::string, std::string>> user;
    for (reader f{d.slot_fields}; !f.in.empty();)
    {
        const uint8_t tag = static_cast<uint8_t>(f.raw(1)[0]);
        const std::string_view v = f.str();
        if (tag == static_cast<uint8_t>(slot_field::key) && !v.empty())
            d.key.assign(v);
        else if (tag == static_cast<uint8_t>(slot_field::moved_from))
            d.moved_from.assign(v);
        else if (tag == static_cast<uint8_t>(slot_field::user_meta))
        {
            // Whole or not at all: a list that does not parse leaves the header's own entries.
            std::vector<std::pair<std::string, std::string>> got;
            reader u{v};
            while (u.ok && !u.in.empty())
            {
                const std::string_view n = u.str();
                const std::string_view val = u.str();
                if (u.ok && n.starts_with("x-amz-meta-"))
                    got.emplace_back(std::string(n), std::string(val));
                else
                    u.ok = false;
            }
            if (u.ok)
            {
                user_meta = true;
                user = std::move(got);
            }
        }
        else
            read_fs_field(d.fs, tag, v);
    }
    // The slot's user metadata is the object's: the header's own entries give way to it.
    if (user_meta)
    {
        erase_if(d.meta.extra, [](const auto& e) { return e.first.starts_with("x-amz-meta-"); });
        for (auto& e : user)
            d.meta.extra.push_back(std::move(e));
    }
    // A rename writes the id into the slot alone, the header's own fields staying the old key's: the index takes it
    // from there, so a start that reads the headers keeps it.
    if (uint64_t recorded = 0; d.fs.file_id && !recorded_file_id(d.meta, recorded))
        set_file_id(d.meta, d.fs.file_id);
    // So are the fs fields, which the index lists a folder with.
    if (!d.fs.empty())
        set_fs_extra(d.meta, d.fs);
    if (!d.lock_slot)
    {
        set_tags_extra(d.meta, tags);
        return d;
    }
    reader r{tags};
    const std::string_view t    = r.str();
    const std::string_view ret  = r.str();
    const std::string_view hold = r.str();
    set_tags_extra(d.meta, t);
    erase_if(d.meta.extra, [](const auto& e) { return e.first == retention_extra; });
    if (!ret.empty())
        d.meta.extra.emplace_back(std::string(retention_extra), std::string(ret));
    set_legal_hold_extra(d.meta, hold);
    if (d.repl_slot)
        set_replication_status(d.meta, r.str());
    return d;
}

namespace
{

std::string slot_with(const decoded_header& d, const object_meta& want, uint8_t kind, std::string_view fields,
                      uint64_t& at)
{
    const slot_layout l = layout_of(d.meta_end, d.header_len, d.wide);
    // A slot whose sequence is the last there is has no successor the decoder would take over it.
    if (d.status != header_status::ok || l.room == 0 || d.tag_seq == UINT64_MAX)
        return {};
    // The tags alone while no lock was ever recorded, so a header no version of the lock touched reads as it did.
    const bool repl = kind >= fields_slot_kind || d.repl_slot || !replication_status_of(d.meta).empty() ||
                      !replication_status_of(want).empty();
    const bool lock = repl || d.lock_slot || has_lock_extra(d.meta) || has_lock_extra(want);
    std::string payload;
    if (lock)
    {
        std::string ret;
        for (const auto& [n, v] : want.extra)
            if (n == retention_extra)
                ret = v;
        put_str(payload, tags_of(want));
        put_str(payload, ret);
        put_str(payload, legal_hold_of(want));
        if (repl)
            put_str(payload, replication_status_of(want));
    }
    else
        payload = std::string(tags_of(want));
    payload.append(fields);
    if (slot_head + payload.size() > l.room)
        return {};
    std::string s(repl ? repl_slot_magic : lock ? lock_slot_magic : slot_magic);
    if (kind >= fields_slot_kind)
        s[6] = static_cast<char>(kind);
    bytes::append64(s, d.tag_seq + 1);
    bytes::append32(s, static_cast<uint32_t>(payload.size()));
    uint32_t c = crc::crc32c(s.data(), s.size());
    c          = crc::crc32c(payload.data(), payload.size(), c);
    bytes::append32(s, c);
    s.append(payload);
    at = l.off[d.tag_slot == 0 ? 1 : 0];
    return s;
}

void put_field(std::string& out, uint8_t tag, std::string_view v)
{
    out.push_back(static_cast<char>(tag));
    put_str(out, v);
}

}   // namespace

std::string encode_tag_slot(const decoded_header& d, const object_meta& want, uint64_t& at)
{
    // A slot of fields stays one, of its own kind, with its fields as they were.
    return slot_with(d, want, d.slot_kind, d.slot_fields, at);
}

std::string encode_rename_slot(const decoded_header& d, std::string_view key, std::string_view from, uint64_t& at,
                               uint64_t file_id)
{
    std::string fields;
    put_field(fields, static_cast<uint8_t>(slot_field::key), key);
    if (!from.empty())
        put_field(fields, static_cast<uint8_t>(slot_field::moved_from), from);
    bool has_id = false;
    for (reader f{d.slot_fields}; !f.in.empty();)
    {
        const uint8_t tag = static_cast<uint8_t>(f.raw(1)[0]);
        const std::string_view v = f.str();
        has_id = has_id || tag == static_cast<uint8_t>(slot_field::file_id);
        if (tag != static_cast<uint8_t>(slot_field::key) && tag != static_cast<uint8_t>(slot_field::moved_from))
            put_field(fields, tag, v);
    }
    // The id the file had under its old key, which it keeps under the new one (8.2.1).
    if (file_id && !has_id)
    {
        char b[8];
        bytes::store64(b, file_id);
        put_field(fields, static_cast<uint8_t>(slot_field::file_id), std::string_view(b, 8));
    }
    return slot_with(d, d.meta, std::max(d.slot_kind, fields_slot_kind), fields, at);
}

std::string slot_fields_to_carry(const decoded_header& d)
{
    std::string fields;
    for (reader f{d.slot_fields}; !f.in.empty();)
    {
        const uint8_t tag = static_cast<uint8_t>(f.raw(1)[0]);
        const std::string_view v = f.str();
        // The user metadata is in the new header's own fields.
        if (tag != static_cast<uint8_t>(slot_field::key) && tag != static_cast<uint8_t>(slot_field::moved_from) &&
            tag != static_cast<uint8_t>(slot_field::user_meta))
            put_field(fields, tag, v);
    }
    return fields;
}

std::string encode_object_header_carrying(std::string_view key, const object_meta& m, std::string_view fields,
                                          bool& carried, size_t min_len)
{
    decoded_header d;
    std::string h = encode_header(key, m, min_len, d.wide, d.meta_end);
    carried = true;
    if (fields.empty())
        return h;
    // What decoding the header just written would give slot_with: no slot yet, the meta as written.
    d.status = header_status::ok;
    d.header_len = h.size();
    d.meta = m;
    uint64_t at = 0;
    const std::string slot = slot_with(d, d.meta, fields_slot_kind, fields, at);
    if (slot.empty() || at + slot.size() > h.size())
    {
        carried = false;
        return h;
    }
    h.replace(static_cast<size_t>(at), slot.size(), slot);
    return h;
}

std::string encode_fs_part(const decoded_header::fs_fields& fs)
{
    std::string fields;
    char b[25];
    if (fs.file_id)
    {
        bytes::store64(b, fs.file_id);
        put_field(fields, static_cast<uint8_t>(slot_field::file_id), std::string_view(b, 8));
    }
    if (fs.has_attrs)
    {
        bytes::store32(b, fs.attrs);
        put_field(fields, static_cast<uint8_t>(slot_field::attrs), std::string_view(b, 4));
    }
    if (fs.times_set)
    {
        bytes::store64(b, static_cast<uint64_t>(fs.created_ft));
        bytes::store64(b + 8, static_cast<uint64_t>(fs.accessed_ft));
        bytes::store64(b + 16, static_cast<uint64_t>(fs.changed_ft));
        b[24] = static_cast<char>(fs.times_set);
        put_field(fields, static_cast<uint8_t>(slot_field::filetimes), std::string_view(b, 25));
        // Beside it the old field, for a reader that knows only that one, where every time set fits it (ns since
        // 1970 in 64 bits, and not 1970 itself, which it takes for none); one that does not is left to filetimes.
        int64_t ns[3] = {0, 0, 0};
        const int64_t ft[3] = {fs.created_ft, fs.accessed_ft, fs.changed_ft};
        const uint8_t bit[3] = {time_created, time_accessed, time_changed};
        bool fits = true;
        for (int i = 0; i < 3 && fits; ++i)
            if (fs.times_set & bit[i])
                fits = ns_of_filetime(ft[i], ns[i]) && ns[i] != 0;
        if (fits)
        {
            bytes::store64(b, static_cast<uint64_t>(ns[0]));
            bytes::store64(b + 8, static_cast<uint64_t>(ns[1]));
            bytes::store64(b + 16, static_cast<uint64_t>(ns[2]));
            put_field(fields, static_cast<uint8_t>(slot_field::times), std::string_view(b, 24));
        }
    }
    if (fs.has_posix)
    {
        bytes::store32(b, fs.mode);
        bytes::store32(b + 4, fs.uid);
        bytes::store32(b + 8, fs.gid);
        put_field(fields, static_cast<uint8_t>(slot_field::posix), std::string_view(b, 12));
    }
    if (!fs.link.empty())
        put_field(fields, static_cast<uint8_t>(slot_field::link), fs.link);
    for (const auto& [name, data] : fs.streams)
    {
        // A nameless stream is the file's own bytes, never one of these.
        if (name.empty() || name.size() > 0xffff)
            continue;
        std::string v;
        bytes::append16(v, static_cast<uint16_t>(name.size()));
        v += name;
        v += data;
        put_field(fields, static_cast<uint8_t>(slot_field::stream), v);
    }
    return fields;
}

// In hex, as every other meta value is text: the journal, replication and a cluster's records carry it as they are.
bool fs_fields_of(const object_meta& m, decoded_header::fs_fields& fs)
{
    const std::string* v = extra_of(m, fs_extra);
    if (!v || v->size() % 2)
        return false;
    std::string raw;
    raw.reserve(v->size() / 2);
    for (size_t i = 0; i < v->size(); i += 2)
    {
        unsigned x = 0;
        const auto [end, ec] = std::from_chars(v->data() + i, v->data() + i + 2, x, 16);
        if (ec != std::errc{} || end != v->data() + i + 2)
            return false;
        raw.push_back(static_cast<char>(x));
    }
    return decode_fs_part(raw, fs);
}

void set_fs_extra(object_meta& m, const decoded_header::fs_fields& fs)
{
    decoded_header::fs_fields bare = fs;
    // Only the streams kept in the header ride along: AFP_AfpInfo, the Finder's 60 bytes (colors, tags, types), which
    // a Mac's listing carries per entry (AAPL READ_DIR_ATTR), and a small Zone.Identifier.
    erase_if(bare.streams, [](const auto& st) { return !header_stream(st.first, st.second.size()); });
    bare.file_id = 0;
    erase_if(m.extra, [](const auto& e) { return e.first == fs_extra; });
    if (bare.empty())
        return;
    static constexpr char digits[] = "0123456789abcdef";
    const std::string raw = encode_fs_part(bare);
    std::string hex;
    hex.reserve(raw.size() * 2);
    for (const char ch : raw)
    {
        hex += digits[static_cast<unsigned char>(ch) >> 4];
        hex += digits[static_cast<unsigned char>(ch) & 15];
    }
    m.extra.emplace_back(std::string(fs_extra), std::move(hex));
}

bool decode_fs_part(std::string_view bytes, decoded_header::fs_fields& fs)
{
    fs = {};
    for (reader f{bytes}; !f.in.empty();)
    {
        const std::string_view t = f.raw(1);
        const std::string_view v = f.str();
        if (!f.ok || t.empty())
            return false;
        read_fs_field(fs, static_cast<uint8_t>(t[0]), v);
    }
    return true;
}

std::string encode_fs_slot(const decoded_header& d, const decoded_header::fs_fields& fs, uint64_t& at)
{
    const auto is_fs = [](uint8_t t) { return (t >= static_cast<uint8_t>(slot_field::file_id) &&
                                               t <= static_cast<uint8_t>(slot_field::written)) ||
                                              t == static_cast<uint8_t>(slot_field::filetimes); };
    std::string fields;
    // The key and a rename in flight first, as encode_rename_slot writes them, and what this version cannot read.
    for (reader f{d.slot_fields}; !f.in.empty();)
    {
        const uint8_t tag = static_cast<uint8_t>(f.raw(1)[0]);
        const std::string_view v = f.str();
        if (!is_fs(tag))
            put_field(fields, tag, v);
    }
    fields += encode_fs_part(fs);
    return slot_with(d, d.meta, std::max(d.slot_kind, fields_slot_kind), fields, at);
}

namespace
{

void put_user_meta(std::string& fields, const object_meta& want)
{
    std::string user;
    for (const auto& [n, v] : want.extra)
        if (n.starts_with("x-amz-meta-"))
        {
            put_str(user, n);
            put_str(user, v);
        }
    put_field(fields, static_cast<uint8_t>(slot_field::user_meta), user);
}

bool is_fs_field(uint8_t t)
{
    return (t >= static_cast<uint8_t>(slot_field::file_id) && t <= static_cast<uint8_t>(slot_field::written)) ||
           t == static_cast<uint8_t>(slot_field::filetimes);
}

}   // namespace

std::string encode_meta_slot(const decoded_header& d, const object_meta& want, uint64_t& at)
{
    std::string fields;
    for (reader f{d.slot_fields}; !f.in.empty();)
    {
        const uint8_t tag = static_cast<uint8_t>(f.raw(1)[0]);
        const std::string_view v = f.str();
        if (tag != static_cast<uint8_t>(slot_field::user_meta))
            put_field(fields, tag, v);
    }
    put_user_meta(fields, want);
    return slot_with(d, want, std::max(d.slot_kind, meta_slot_kind), fields, at);
}

std::string encode_fs_meta_slot(const decoded_header& d, const decoded_header::fs_fields& fs, const object_meta& want,
                                bool with_meta, uint64_t& at)
{
    std::string fields;
    bool had_meta = false;
    for (reader f{d.slot_fields}; !f.in.empty();)
    {
        const uint8_t tag = static_cast<uint8_t>(f.raw(1)[0]);
        const std::string_view v = f.str();
        if (tag == static_cast<uint8_t>(slot_field::user_meta))
            had_meta = true;
        else if (!is_fs_field(tag))
            put_field(fields, tag, v);
    }
    fields += encode_fs_part(fs);
    // The user metadata as `want` has it when it changes or the slot held it already (a header's own entries stay
    // where no slot named them).
    const bool meta = with_meta || had_meta;
    if (meta)
        put_user_meta(fields, want);
    return slot_with(d, want, std::max(d.slot_kind, meta ? meta_slot_kind : fields_slot_kind), fields, at);
}

std::string encode_tag_slot(const decoded_header& d, std::string_view tags, uint64_t& at)
{
    object_meta want = d.meta;
    set_tags_extra(want, tags);
    return encode_tag_slot(d, want, at);
}

std::string encode_journal_header(uint32_t shard, uint32_t nshards)
{
    std::string h(journal_magic);
    bytes::append32(h, journal_format);
    bytes::append32(h, shard);
    bytes::append32(h, nshards);
    bytes::append32(h, 0);
    return h;
}

journal_header_status journal_header_check(std::string_view bytes, uint32_t shard, uint32_t nshards,
                                           uint32_t* format)
{
    if (bytes.size() < journal_header_len || bytes.substr(0, 8) != journal_magic)
        return journal_header_status::bad;
    uint32_t version, sh, n;
    std::memcpy(&version, bytes.data() + 8, 4);
    std::memcpy(&sh, bytes.data() + 12, 4);
    std::memcpy(&n, bytes.data() + 16, 4);
    if ((version != 2 && version != journal_format) || n == 0)
        return journal_header_status::bad;
    if (format)
        *format = version;
    if (sh != shard || n != nshards)
        return journal_header_status::other_layout;
    return journal_header_status::ok;
}

namespace
{

void frame_record(std::string& out, std::string_view payload)
{
    bytes::append32(out, static_cast<uint32_t>(payload.size()));
    bytes::append32(out, crc::crc32c(payload.data(), payload.size()));
    out.append(payload);
}

// A record of a meta framed where it lands in `out`: its payload is never a string of its own.
void meta_record(std::string& out, record_type type, std::string_view key, const object_meta& m)
{
    const size_t at = out.size();
    out.reserve(at + 8 + 1 + encoded_meta_len(key, m));
    out.append(8, '\0');
    out.push_back(static_cast<char>(type));
    encode_meta(out, key, m);
    const size_t n = out.size() - at - 8;
    bytes::store32(out.data() + at, static_cast<uint32_t>(n));
    bytes::store32(out.data() + at + 4, crc::crc32c(out.data() + at + 8, n));
}

}   // namespace

void encode_put_record(std::string& out, std::string_view key, const object_meta& m)
{
    meta_record(out, record_type::put, key, m);
}

void encode_seg_put_record(std::string& out, std::string_view key, const object_meta& m, int64_t seg_off)
{
    std::string p;
    p.push_back(static_cast<char>(record_type::sput));
    bytes::append64(p, static_cast<uint64_t>(seg_off));
    encode_meta(p, key, m);
    frame_record(out, p);
}

void encode_delete_record(std::string& out, std::string_view key, int64_t mtime_ms)
{
    std::string p;
    p.push_back(static_cast<char>(record_type::del));
    bytes::append64(p, static_cast<uint64_t>(mtime_ms));
    put_str(p, key);
    frame_record(out, p);
}

void encode_version_record(std::string& out, std::string_view key, const object_meta& m)
{
    meta_record(out, record_type::vput, key, m);
}

void encode_version_drop_record(std::string& out, std::string_view key, std::string_view version_id)
{
    std::string p;
    p.push_back(static_cast<char>(record_type::vdel));
    put_str(p, key);
    put_str(p, version_id);
    frame_record(out, p);
}

decoded_record decode_journal_record(std::string_view bytes)
{
    decoded_record d;
    if (bytes.size() < 8)
        return d;

    uint32_t len, crc;
    std::memcpy(&len, bytes.data(), 4);
    std::memcpy(&crc, bytes.data() + 4, 4);
    if (len == 0 || len > max_record_bytes)
    {
        d.status = record_status::corrupt;
        return d;
    }
    if (bytes.size() < 8u + len)
        return d;

    const std::string_view payload = bytes.substr(8, len);
    if (crc::crc32c(payload.data(), payload.size()) != crc)
    {
        d.status = record_status::corrupt;
        return d;
    }

    const auto type = static_cast<record_type>(static_cast<uint8_t>(payload[0]));
    const std::string_view rest = payload.substr(1);
    d.rec.type = type;
    if (type == record_type::put || type == record_type::vput)
    {
        if (!decode_meta(rest, d.rec.key, d.rec.meta))
        {
            d.status = record_status::corrupt;
            return d;
        }
    }
    else if (type == record_type::sput)
    {
        reader r{rest};
        d.rec.type    = record_type::put;
        d.rec.seg_off = static_cast<int64_t>(r.u64());
        if (!r.ok || d.rec.seg_off < 0 || !decode_meta(r.in, d.rec.key, d.rec.meta))
        {
            d.status = record_status::corrupt;
            return d;
        }
    }
    else if (type == record_type::vdel)
    {
        reader r{rest};
        d.rec.key        = std::string(r.str());
        d.rec.version_id = std::string(r.str());
        if (!r.ok || !r.in.empty() || !valid_version_id(d.rec.version_id))
        {
            d.status = record_status::corrupt;
            return d;
        }
    }
    else if (type == record_type::del)
    {
        reader r{rest};
        d.rec.mtime_ms = static_cast<int64_t>(r.u64());
        d.rec.key      = std::string(r.str());
        if (!r.ok || !r.in.empty())
        {
            d.status = record_status::corrupt;
            return d;
        }
    }
    else
    {
        d.status = record_status::corrupt;
        return d;
    }

    d.consumed = 8u + len;
    d.status   = record_status::ok;
    return d;
}

std::string key_hash(std::string_view key)
{
    return sha256_hex(key);
}

std::string object_rel_path(std::string_view key)
{
    // The hash written once, and its first two digits put before it as the folder.
    std::string p;
    p.reserve(3 + 64);
    p.append("ab/");
    sha256_hex_to(p, key);
    p[0] = p[3];
    p[1] = p[4];
    return p;
}

}   // namespace socketley::storage
