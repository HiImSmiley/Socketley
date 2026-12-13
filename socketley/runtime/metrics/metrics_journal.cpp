#include "metrics_journal.h"

#include <dlfcn.h>

#include <algorithm>
#include <cstring>

namespace socketley::metrics::journal
{

namespace
{

// The incompatible flags this reader takes: compressed with xz, lz4 or zstd, a keyed hash (which it never computes)
// and compact items.
constexpr uint32_t flag_xz = 1, flag_lz4 = 2, flag_keyed_hash = 4, flag_zstd = 8, flag_compact = 16;
constexpr uint32_t known_flags = flag_xz | flag_lz4 | flag_keyed_hash | flag_zstd | flag_compact;
// An object's own flags: how its payload is compressed.
constexpr uint8_t obj_xz = 1, obj_lz4 = 2, obj_zstd = 4;
constexpr uint8_t type_data = 1, type_entry = 3, type_entry_array = 6;

// The most of a message kept, as the store keeps a line; a label's value; a field name looked at.
constexpr size_t max_message = 64u << 10;
constexpr size_t max_label = 256;
constexpr size_t look = 64;
// An entry of more items than this, or a compressed field larger, is no entry this reader takes.
constexpr uint64_t max_entry_bytes = 1u << 20;
constexpr uint64_t max_compressed = 4u << 20;

// The cache's slots, a power of two, emptied at the start of an entry once it holds three quarters as many or its
// values outgrow the arena, which is reserved so a view into it holds for the whole of an entry.
constexpr size_t cache_slots = 1u << 13;
constexpr size_t arena_max = 256u << 10;

uint64_t u64(const char* p)
{
    uint64_t v;
    std::memcpy(&v, p, 8);
    return v;
}

uint32_t u32(const char* p)
{
    uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

struct prefix
{
    std::string_view name;
    field f;
};
// The fields kept, by the name each payload begins with.
constexpr prefix prefixes[] = {
    {"MESSAGE=", f_message},   {"PRIORITY=", f_priority},           {"_SYSTEMD_UNIT=", f_unit},
    {"_HOSTNAME=", f_hostname}, {"_COMM=", f_comm},                  {"SYSLOG_IDENTIFIER=", f_identifier},
    {"CONTAINER_NAME=", f_container},
};

// The field `p` begins with, and its name's length with the '='.
field classify(std::string_view p, size_t& name_len)
{
    name_len = 0;
    if (p.empty())
        return f_other;
    // The first byte tells the few candidates apart, as most fields are none of these.
    switch (p[0])
    {
    case 'M':
    case 'P':
    case '_':
    case 'S':
    case 'C':
        break;
    default:
        return f_other;
    }
    for (const auto& x : prefixes)
        if (p.starts_with(x.name))
        {
            name_len = x.name.size();
            return x.f;
        }
    return f_other;
}

uint64_t mix(uint64_t x)
{
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return x;
}

// The libraries journald compresses with, opened once, on the first field that needs one.
struct zstd_in
{
    const void* src;
    size_t size, pos;
};
struct zstd_out
{
    void* dst;
    size_t size, pos;
};
struct libs
{
    bool tried_zstd{false}, tried_lz4{false}, tried_xz{false};
    void* zctx{nullptr};
    size_t (*zstd_stream)(void*, zstd_out*, zstd_in*){nullptr};
    size_t (*zstd_reset)(void*, int){nullptr};
    unsigned (*zstd_is_error)(size_t){nullptr};
    int (*lz4_partial)(const char*, char*, int, int, int){nullptr};
    int (*xz_buffer)(uint64_t*, uint32_t, const void*, const uint8_t*, size_t*, size_t, uint8_t*, size_t*, size_t){nullptr};
};

libs& lib()
{
    static libs l;
    return l;
}

template <class F>
void bind(void* h, const char* name, F& out)
{
    out = reinterpret_cast<F>(::dlsym(h, name));
}

}   // namespace

bool decompress(uint8_t flags, std::string_view in, size_t most, std::string& out, std::string& why)
{
    libs& L = lib();
    out.clear();
    if (flags & obj_zstd)
    {
        if (!L.tried_zstd)
        {
            L.tried_zstd = true;
            if (void* h = ::dlopen("libzstd.so.1", RTLD_NOW | RTLD_LOCAL))
            {
                void* (*create)() = nullptr;
                bind(h, "ZSTD_createDCtx", create);
                bind(h, "ZSTD_decompressStream", L.zstd_stream);
                bind(h, "ZSTD_DCtx_reset", L.zstd_reset);
                bind(h, "ZSTD_isError", L.zstd_is_error);
                if (create && L.zstd_stream && L.zstd_reset && L.zstd_is_error)
                    L.zctx = create();
            }
        }
        if (!L.zctx)
            return why = "a field compressed with zstd, and libzstd.so.1 is not on this machine", false;
        if (L.zstd_reset(L.zctx, 1) != 0) {}
        out.resize(most);
        zstd_in ib{in.data(), in.size(), 0};
        zstd_out ob{out.data(), most, 0};
        // A stream rather than the whole frame, so a field larger than wanted is opened only as far as it is kept.
        while (ob.pos < ob.size)
        {
            const size_t before_in = ib.pos, before_out = ob.pos;
            const size_t r = L.zstd_stream(L.zctx, &ob, &ib);
            if (L.zstd_is_error(r))
                return out.clear(), why = "a zstd field that does not open", false;
            if (r == 0 || (ib.pos == before_in && ob.pos == before_out))
                break;
        }
        out.resize(ob.pos);
        return true;
    }
    if (flags & obj_lz4)
    {
        if (!L.tried_lz4)
        {
            L.tried_lz4 = true;
            if (void* h = ::dlopen("liblz4.so.1", RTLD_NOW | RTLD_LOCAL))
                bind(h, "LZ4_decompress_safe_partial", L.lz4_partial);
        }
        if (!L.lz4_partial)
            return why = "a field compressed with lz4, and liblz4.so.1 is not on this machine", false;
        // journald's lz4: the size the field opens to, then one block.
        if (in.size() < 9 || in.size() - 8 > INT32_MAX)
            return why = "an lz4 field that does not open", false;
        const uint64_t size = u64(in.data());
        const size_t n = static_cast<size_t>(std::min<uint64_t>(size, most));
        out.resize(n);
        const int r = L.lz4_partial(in.data() + 8, out.data(), static_cast<int>(in.size() - 8), static_cast<int>(n),
                                    static_cast<int>(n));
        if (r < 0)
            return out.clear(), why = "an lz4 field that does not open", false;
        out.resize(static_cast<size_t>(r));
        return true;
    }
    if (flags & obj_xz)
    {
        if (!L.tried_xz)
        {
            L.tried_xz = true;
            if (void* h = ::dlopen("liblzma.so.5", RTLD_NOW | RTLD_LOCAL))
                bind(h, "lzma_stream_buffer_decode", L.xz_buffer);
        }
        if (!L.xz_buffer)
            return why = "a field compressed with xz, and liblzma.so.5 is not on this machine", false;
        // xz opens whole or not at all: a field opening to more than its bound is not read.
        std::string whole(max_compressed, '\0');
        uint64_t memlimit = 64u << 20;
        size_t in_pos = 0, out_pos = 0;
        if (L.xz_buffer(&memlimit, 0, nullptr, reinterpret_cast<const uint8_t*>(in.data()), &in_pos, in.size(),
                        reinterpret_cast<uint8_t*>(whole.data()), &out_pos, whole.size()) != 0)
            return why = "an xz field that does not open", false;
        out.assign(whole.data(), std::min(out_pos, most));
        return true;
    }
    return why = "a field compressed in a way this reader does not know", false;
}

bool read_header(std::string_view h, header& out, std::string& why)
{
    if (h.size() < 208 || std::memcmp(h.data(), "LPKSHHRH", 8) != 0)
        return why = "no journal file", false;
    out = {};
    out.incompatible = u32(h.data() + 12);
    if (out.incompatible & ~known_flags)
    {
        char hex[16];
        std::snprintf(hex, sizeof hex, "0x%x", out.incompatible & ~known_flags);
        return why = std::string("a journal format newer than this reader (incompatible flags ") + hex + ")", false;
    }
    out.state = static_cast<uint8_t>(h[16]);
    std::memcpy(out.file_id, h.data() + 24, 16);
    out.header_size = u64(h.data() + 88);
    const uint64_t arena = u64(h.data() + 96);
    if (out.header_size < 208 || out.header_size > (1u << 20) || arena > (uint64_t{1} << 48))
        return why = "a journal header out of bounds", false;
    out.arena_end = out.header_size + arena;
    out.n_entries = u64(h.data() + 152);
    out.entry_array = u64(h.data() + 176);
    out.head_realtime = u64(h.data() + 184);
    out.tail_realtime = u64(h.data() + 192);
    out.compact = (out.incompatible & flag_compact) != 0;
    // A file with entries and nowhere to find them is no file to read.
    if (out.n_entries && (out.entry_array < out.header_size || out.entry_array >= out.arena_end))
        return why = "a journal header out of bounds", false;
    return true;
}

std::string file_id_hex(const header& h)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string s(32, '0');
    for (size_t i = 0; i < 16; ++i)
    {
        s[2 * i] = digits[h.file_id[i] >> 4];
        s[2 * i + 1] = digits[h.file_id[i] & 15];
    }
    return s;
}

void file_reader::set_header(const header& h)
{
    m_h = h;
}

void file_reader::release()
{
    std::vector<slot>().swap(m_cache);
    std::string().swap(m_arena);
    std::string().swap(m_msg);
    std::string().swap(m_scratch);
    m_cached = 0;
    m_entry_off = 0;
}

void file_reader::seek(uint64_t index)
{
    m_next = index;
    m_entry_off = 0;
}

void file_reader::clear_cache()
{
    std::fill(m_cache.begin(), m_cache.end(), slot{});
    m_cached = 0;
    m_arena.clear();
}

const char* file_reader::want(bytes_source& b, uint64_t off, size_t len)
{
    if (const char* p = b.get(off, len, m_next))
        return p;
    need_off = off;
    need_len = len;
    return nullptr;
}

uint64_t file_reader::locate(bytes_source& b, uint64_t index, bool& stop)
{
    const size_t isz = m_h.compact ? 4 : 8;
    if (m_arr == 0 || index < m_arr_base)
    {
        m_arr = m_h.entry_array;
        m_arr_base = 0;
    }
    for (;;)
    {
        if (m_arr < m_h.header_size || m_arr + 24 > m_h.arena_end || (m_arr & 7))
        {
            error = "its entry array leaves the file";
            stop = true;
            return 0;
        }
        const char* p = want(b, m_arr, 24);
        if (!p)
            return stop = true, 0;
        const uint64_t size = u64(p + 8);
        if (static_cast<uint8_t>(p[0]) != type_entry_array || size < 24 + isz || m_arr + size > m_h.arena_end)
        {
            error = "its entry array is no entry array";
            stop = true;
            return 0;
        }
        m_arr_cap = (size - 24) / isz;
        if (index < m_arr_base + m_arr_cap)
        {
            const char* q = want(b, m_arr + 24 + (index - m_arr_base) * isz, isz);
            if (!q)
                return stop = true, 0;
            return m_h.compact ? u32(q) : u64(q);
        }
        const uint64_t next = u64(p + 16);
        if (next == 0)
        {
            error = "its entry array ends before the header's last entry";
            stop = true;
            return 0;
        }
        m_arr_base += m_arr_cap;
        m_arr = next;
    }
}

bool file_reader::resolve(bytes_source& b, uint64_t off, bool& stop)
{
    const size_t payload_at = m_h.compact ? 72 : 64;
    if (off < m_h.header_size || off + payload_at > m_h.arena_end || (off & 7))
        return true;
    // The cache first: a field every entry names is read from the file once.
    const size_t mask = m_cache.size() - 1;
    size_t i = static_cast<size_t>(mix(off)) & mask;
    for (; m_cache[i].off; i = (i + 1) & mask)
        if (m_cache[i].off == off)
        {
            const slot& s = m_cache[i];
            if (s.f != f_other)
                m_e.f[s.f] = {std::string_view(m_arena.data() + s.at, s.len), off};
            return true;
        }
    const auto keep = [&](field f, std::string_view v) {
        // The arena never grows past what it reserved, so the views an entry holds into it stay where they are.
        if (m_arena.size() + v.size() > m_arena.capacity())
            return;
        // Slot i is the empty one the probe ended on.
        slot& s = m_cache[i];
        s.off = off;
        s.f = static_cast<uint8_t>(f);
        s.at = static_cast<uint32_t>(m_arena.size());
        s.len = static_cast<uint16_t>(v.size());
        m_arena.append(v);
        ++m_cached;
        if (f != f_other && f != f_message)
            m_e.f[f] = {std::string_view(m_arena.data() + s.at, s.len), off};
    };
    const char* p = want(b, off, 16);
    if (!p)
        return stop = true, false;
    const uint64_t size = u64(p + 8);
    if (static_cast<uint8_t>(p[0]) != type_data || size < payload_at || off + size > m_h.arena_end)
        return true;
    const uint8_t flags = static_cast<uint8_t>(p[1]) & (obj_xz | obj_lz4 | obj_zstd);
    const uint64_t plen = size - payload_at;
    size_t name_len = 0;
    if (flags)
    {
        if (size > max_compressed)
        {
            ++unopened;
            return true;
        }
        p = want(b, off, static_cast<size_t>(size));
        if (!p)
            return stop = true, false;
        std::string why;
        if (!decompress(flags, std::string_view(p + payload_at, plen), look, m_scratch, why))
            return ++unopened, true;
        const field f = classify(m_scratch, name_len);
        if (f == f_message)
        {
            m_msg_off = off;
            return true;
        }
        if (f == f_other)
        {
            if (u64(p + 56) > 1)
                keep(f_other, {});
            return true;
        }
        if (!decompress(flags, std::string_view(p + payload_at, plen), name_len + max_label, m_scratch, why))
            return ++unopened, true;
        keep(f, std::string_view(m_scratch).substr(name_len));
        return true;
    }
    const size_t head = static_cast<size_t>(std::min<uint64_t>(plen, look));
    p = want(b, off, payload_at + head);
    if (!p)
        return stop = true, false;
    const field f = classify(std::string_view(p + payload_at, head), name_len);
    if (f == f_message)
    {
        // A message is an entry's own, and is not cached: it would push out the objects every entry shares.
        m_msg_off = off;
        return true;
    }
    if (f == f_other)
    {
        // An object only this entry names (its pid, its own time) would only fill the cache.
        if (u64(p + 56) > 1)
            keep(f_other, {});
        return true;
    }
    const size_t vlen = static_cast<size_t>(std::min<uint64_t>(plen - name_len, max_label));
    p = want(b, off, payload_at + name_len + vlen);
    if (!p)
        return stop = true, false;
    keep(f, std::string_view(p + payload_at + name_len, vlen));
    return true;
}

file_reader::status file_reader::step(bytes_source& b, const std::function<void(const entry&)>& got, size_t budget)
{
    if (!error.empty())
        return status::failed;
    if (m_cache.empty())
    {
        m_cache.resize(cache_slots);
        m_arena.reserve(arena_max + 16 * max_label * f_count);
    }
    const size_t isz = m_h.compact ? 4 : 16;
    const size_t payload_at = m_h.compact ? 72 : 64;
    for (size_t done = 0; m_next < m_h.n_entries;)
    {
        bool stop = false;
        if (m_entry_off == 0)
        {
            if (done >= budget)
                return status::budget;
            if (m_cached * 4 > m_cache.size() * 3 || m_arena.size() > arena_max)
                clear_cache();
            const uint64_t eo = locate(b, m_next, stop);
            if (stop)
                return error.empty() ? status::need : status::failed;
            const bool inside = eo >= m_h.header_size && eo + 64 <= m_h.arena_end && !(eo & 7);
            const char* p = inside ? want(b, eo, 64) : nullptr;
            if (inside && !p)
                return status::need;
            const uint64_t size = p ? u64(p + 8) : 0;
            if (!p || static_cast<uint8_t>(p[0]) != type_entry || size < 64 || size > max_entry_bytes ||
                eo + size > m_h.arena_end || (size - 64) % isz)
            {
                // Not an entry where the array says one is: skipped, as a reader of a damaged file goes on.
                ++corrupt;
                ++m_next;
                ++done;
                continue;
            }
            m_entry_off = eo;
            m_items = static_cast<size_t>((size - 64) / isz);
            m_item = 0;
            m_e = {};
            m_e.seqnum = u64(p + 16);
            m_e.realtime = u64(p + 24);
            m_msg_off = 0;
            m_msg_ready = false;
        }
        while (m_item < m_items)
        {
            const char* items = want(b, m_entry_off + 64, m_items * isz);
            if (!items)
                return status::need;
            const char* it = items + m_item * isz;
            if (!resolve(b, m_h.compact ? u32(it) : u64(it), stop))
                return status::need;
            ++m_item;
        }
        if (m_msg_off && !m_msg_ready)
        {
            const char* p = want(b, m_msg_off, 16);
            if (!p)
                return status::need;
            const uint64_t size = u64(p + 8);
            const uint8_t flags = static_cast<uint8_t>(p[1]) & (obj_xz | obj_lz4 | obj_zstd);
            const uint64_t plen = size - payload_at;
            constexpr size_t name = 8;   // "MESSAGE="
            if (flags)
            {
                p = want(b, m_msg_off, static_cast<size_t>(size));
                if (!p)
                    return status::need;
                std::string why;
                if (decompress(flags, std::string_view(p + payload_at, plen), name + max_message, m_msg, why) &&
                    m_msg.size() >= name)
                    m_e.f[f_message] = {std::string_view(m_msg).substr(name), m_msg_off};
                else
                    ++unopened;
                m_msg_ready = true;
            }
            else
            {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(plen, name + max_message));
                p = want(b, m_msg_off, payload_at + n);
                if (!p)
                    return status::need;
                if (n >= name)
                    m_e.f[f_message] = {std::string_view(p + payload_at + name, n - name), m_msg_off};
            }
        }
        got(m_e);
        ++m_next;
        ++done;
        m_entry_off = 0;
    }
    return status::caught_up;
}

}   // namespace socketley::metrics::journal
