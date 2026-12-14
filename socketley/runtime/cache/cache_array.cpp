// Redis 8.8's array (ARSET, ARGET, ARMSET, ARMGET, ARDEL, ARDELRANGE, ARLEN, ARCOUNT, ARGETRANGE, ARSCAN, ARGREP, AROP,
// ARINSERT, ARRING, ARNEXT, ARSEEK, ARLASTITEMS, ARINFO): a sparse sequence of strings indexed by 64-bit positions.
// It is kept in the shape Redis documents, so ARINFO's figures are Redis's: positions grouped into slices of
// array-slice-size, each a sorted list of (offset, value) while it holds at most array-sparse-kmax values and a dense
// window of slots past that, a dense slice going back to the sorted form when it falls to array-sparse-kmin, and past
// 2048 slices the directory split into blocks of 2048 that exist only where slices do.  Written from the behaviour
// Redis documents and answers with.
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "cache_store.h"
#include "../../shared/util/glob_match.h"
#include "../../shared/util/regex.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <vector>

namespace
{

// A runtime's three settings, as its CONFIG SET leaves them; a new array takes the slice size it is made with.
struct ar_settings
{
    uint32_t slice{4096}, kmax{10}, kmin{5};
};

ar_settings& settings(ext_state& x)
{
    if (!x.ar_cfg) x.ar_cfg = std::make_shared<ar_settings>();
    return *static_cast<ar_settings*>(x.ar_cfg.get());
}

constexpr uint64_t no_insert = UINT64_MAX;
constexpr uint32_t block_slots = 2048;
constexpr uint32_t min_window = 8;
constexpr uint64_t reply_cap = 1000000;
// The bytes Redis counts a slice's header as, which its rule for going back to the sorted form weighs.
constexpr size_t slice_head = 32;
constexpr std::string_view e_oom = "OOM command not allowed when used memory > 'maxmemory'.";

// ─── a value ────────────────────────────────────────────────────────────────
// One word per slot: 0 for none, else its low two bits say what the rest holds (a heap string's address, an integer
// of 62 bits, a double with its two lowest bits clear, or a string of up to 7 bytes in the word itself).
using cell = uint64_t;
enum : uint64_t { tag_heap = 0, tag_int = 1, tag_float = 2, tag_short = 3 };
constexpr int64_t int_lo = -(int64_t{1} << 61), int_hi = (int64_t{1} << 61) - 1;

inline uint64_t tag(cell v) { return v & 3; }
inline bool on_heap(cell v) { return v && tag(v) == tag_heap; }
inline size_t heap_len(cell v)
{
    size_t n;
    std::memcpy(&n, reinterpret_cast<const void*>(v), sizeof n);
    return n;
}
inline const char* heap_data(cell v) { return reinterpret_cast<const char*>(v) + sizeof(size_t); }
inline size_t heap_size(cell v) { return on_heap(v) ? sizeof(size_t) + heap_len(v) : 0; }

cell heap_cell(const char* s, size_t n)
{
    auto* p = static_cast<char*>(std::malloc(sizeof(size_t) + n));
    if (!p) throw std::bad_alloc();
    std::memcpy(p, &n, sizeof n);
    if (n) std::memcpy(p + sizeof n, s, n);
    return reinterpret_cast<cell>(p);
}
inline void drop(cell v)
{
    if (on_heap(v)) std::free(reinterpret_cast<void*>(v));
}
inline cell copy_cell(cell v) { return on_heap(v) ? heap_cell(heap_data(v), heap_len(v)) : v; }
inline cell int_cell(int64_t i) { return (static_cast<uint64_t>(i) << 2) | tag_int; }
inline int64_t cell_int(cell v) { return static_cast<int64_t>(v) >> 2; }
inline cell float_bits_cell(uint64_t bits) { return (bits & ~uint64_t{3}) | tag_float; }
inline double cell_float(cell v)
{
    const uint64_t b = v & ~uint64_t{3};
    double d;
    std::memcpy(&d, &b, sizeof d);
    return d;
}
inline cell short_cell(const char* s, size_t n)
{
    uint64_t v = tag_short | (static_cast<uint64_t>(n) << 2);
    for (size_t i = 0; i < n; ++i) v |= static_cast<uint64_t>(static_cast<uint8_t>(s[i])) << (8 * (i + 1));
    return v;
}
inline size_t short_len(cell v) { return static_cast<size_t>((v >> 2) & 7); }

// A whole int64 as Redis's string2ll reads it: no sign but '-', no leading zero, no "-0", at most 20 characters.
bool str2ll(std::string_view s, int64_t& out)
{
    if (s.empty() || s.size() >= 21) return false;
    if (s.size() == 1 && s[0] == '0')
    {
        out = 0;
        return true;
    }
    size_t i = 0;
    const bool neg = s[0] == '-';
    if (neg && ++i == s.size()) return false;
    if (s[i] < '1' || s[i] > '9') return false;
    uint64_t v = static_cast<uint64_t>(s[i++] - '0');
    for (; i < s.size(); ++i)
    {
        if (s[i] < '0' || s[i] > '9') return false;
        const unsigned d = static_cast<unsigned>(s[i] - '0');
        if (v > UINT64_MAX / 10 || v * 10 > UINT64_MAX - d) return false;
        v = v * 10 + d;
    }
    if (neg)
    {
        if (v > static_cast<uint64_t>(INT64_MAX) + 1) return false;
        out = static_cast<int64_t>(~v + 1);
    }
    else
    {
        if (v > static_cast<uint64_t>(INT64_MAX)) return false;
        out = static_cast<int64_t>(v);
    }
    return true;
}

// A double as Redis's d2string writes it: an integral value within half of long long's range as that integer,
// otherwise its shortest digits, plain while the exponent is small and as d.ddde±x past it.
size_t d2s(double v, char* out)
{
    std::string t;
    if (std::isnan(v)) t = "nan";
    else if (std::isinf(v)) t = v > 0 ? "inf" : "-inf";
    else if (v == 0) t = std::signbit(v) ? "-0" : "0";
    else if (v >= -4611686018427387904.0 && v <= 4611686018427387904.0 &&
             v == static_cast<double>(static_cast<long long>(v)))
        t = std::to_string(static_cast<long long>(v));
    else
    {
        char buf[64];
        const auto r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
        const std::string_view sci(buf, static_cast<size_t>(r.ptr - buf));
        const size_t e_at = sci.find('e');
        const bool neg = sci[0] == '-';
        std::string digits;
        for (size_t i = neg ? 1 : 0; i < e_at; ++i)
            if (sci[i] != '.') digits.push_back(sci[i]);
        int e = 0;
        std::from_chars(sci.data() + e_at + (sci[e_at + 1] == '+' ? 2 : 1), sci.data() + sci.size(), e);
        const int nd = static_cast<int>(digits.size());
        const int k = e - (nd - 1);
        const int ae = e < 0 ? -e : e;
        if (neg) t.push_back('-');
        if (k >= 0 && ae < nd + 7)
        {
            t += digits;
            t.append(static_cast<size_t>(k), '0');
        }
        else if (k < 0 && (k > -7 || ae < 4))
        {
            if (e >= 0)
            {
                t.append(digits, 0, static_cast<size_t>(e + 1));
                t.push_back('.');
                t.append(digits, static_cast<size_t>(e + 1), std::string::npos);
            }
            else
            {
                t += "0.";
                t.append(static_cast<size_t>(-e - 1), '0');
                t += digits;
            }
        }
        else
        {
            t.push_back(digits[0]);
            if (nd > 1)
            {
                t.push_back('.');
                t.append(digits, 1, std::string::npos);
            }
            t.push_back('e');
            t.push_back(e < 0 ? '-' : '+');
            t += std::to_string(ae);
        }
    }
    std::memcpy(out, t.data(), t.size());
    return t.size();
}

// A stored double as the array spells it: d2string's text, with ".0" after an integral finite one.
size_t float_text(double d, char* out)
{
    size_t n = d2s(d, out);
    if (std::isfinite(d) && !std::memchr(out, '.', n) && !std::memchr(out, 'e', n) && !std::memchr(out, 'E', n))
    {
        out[n++] = '.';
        out[n++] = '0';
    }
    return n;
}

// A value kept as a double: digits with one dot that read back to exactly the same text from a double whose two
// lowest bits are clear.
bool float_cell_of(std::string_view s, cell& out)
{
    if (s.empty()) return false;
    size_t i = 0;
    if (s[0] == '-')
    {
        if (s.size() == 1) return false;
        i = 1;
    }
    bool dot = false;
    for (; i < s.size(); ++i)
    {
        if (s[i] == '.')
        {
            if (dot) return false;
            dot = true;
        }
        else if (s[i] < '0' || s[i] > '9')
            return false;
    }
    if (!dot) return false;
    const std::string z(s);
    char* end = nullptr;
    errno = 0;
    const double d = std::strtod(z.c_str(), &end);
    if (end != z.c_str() + z.size() || !std::isfinite(d) || (errno == ERANGE && d == 0)) return false;
    uint64_t bits;
    std::memcpy(&bits, &d, sizeof bits);
    if (bits & 3) return false;
    char t[80];
    const size_t n = d2s(d, t);
    const bool same = (n == s.size() && std::memcmp(t, s.data(), n) == 0) ||
                      (n + 2 == s.size() && std::memcmp(t, s.data(), n) == 0 && s[n] == '.' && s[n + 1] == '0');
    if (!same) return false;
    out = float_bits_cell(bits);
    return true;
}

// A string as the array keeps it, in the smallest form that gives the same bytes back.
cell encode(std::string_view s)
{
    int64_t i = 0;
    if (str2ll(s, i) && i >= int_lo && i <= int_hi) return int_cell(i);
    cell f = 0;
    if (float_cell_of(s, f)) return f;
    if (s.size() <= 7) return short_cell(s.data(), s.size());
    return heap_cell(s.data(), s.size());
}

// The bytes of a value, written into `buf` (64 bytes) unless it lives on the heap.
std::string_view text_of(cell v, char* buf)
{
    switch (tag(v))
    {
        case tag_int:
        {
            const auto r = std::to_chars(buf, buf + 32, cell_int(v));
            return { buf, static_cast<size_t>(r.ptr - buf) };
        }
        case tag_float: return { buf, float_text(cell_float(v), buf) };
        case tag_short:
        {
            const size_t n = short_len(v);
            for (size_t i = 0; i < n; ++i) buf[i] = static_cast<char>((v >> (8 * (i + 1))) & 0xff);
            return { buf, n };
        }
        default: return { heap_data(v), heap_len(v) };
    }
}

uint32_t pow2_at_least(uint32_t n)
{
    uint32_t p = 1;
    while (p < n) p <<= 1;
    return p;
}

inline size_t dense_bytes(uint32_t win) { return slice_head + static_cast<size_t>(win) * 8; }
inline size_t sparse_bytes(uint32_t cap)
{
    const size_t offs = static_cast<size_t>(cap) * 2;
    return slice_head + offs + (8 - offs % 8) % 8 + static_cast<size_t>(cap) * 8;
}

// ─── a slice ────────────────────────────────────────────────────────────────

struct slice
{
    bool dense{false};
    uint32_t count{0};
    uint32_t off{0}, win{0}, top{0};   // a dense slice's window: its first offset, its size, the highest offset used
    uint32_t cap{0};                   // a sorted slice's room
    cell* v{nullptr};                  // the window's slots, or the sorted slice's values
    uint16_t* at{nullptr};             // the sorted slice's offsets, ascending
};

// ─── the array ──────────────────────────────────────────────────────────────

class array_value final : public ext_object
{
public:
    struct block
    {
        uint64_t id;
        uint32_t n;
        slice** slot;
    };

    uint64_t count{0}, ins{no_insert}, dir_n{0}, high{0}, slices{0};
    uint32_t S, bits;
    // The runtime's array-sparse-kmax and array-sparse-kmin, set by each command before it runs.
    uint32_t kmax{10}, kmin{5};
    bool super{false};
    uint32_t sdir_cap{0};
    slice** dir{nullptr};
    std::vector<block> sdir;
    size_t bytes{0};
    // A loaded array's saved form, built into slices by the first command that touches it, with that runtime's
    // settings as Redis builds a loaded one with its own.
    std::string pending;

    explicit array_value(uint32_t slice_size) : S(slice_size), bits(static_cast<uint32_t>(__builtin_ctz(slice_size))) {}
    explicit array_value(const ar_settings& s) : array_value(s.slice) { tune(s); }
    void tune(const ar_settings& s)
    {
        kmax = s.kmax;
        kmin = s.kmin;
    }
    ~array_value() override { clear(); }
    array_value(const array_value&) = delete;
    array_value& operator=(const array_value&) = delete;

    ext_kind kind() const override { return ext_kind::array; }
    std::unique_ptr<ext_object> clone() const override;
    size_t heap_bytes() const override { return sizeof(*this) + bytes + pending.capacity(); }
    void serialize(std::string& out) const override;
    size_t size() const override { return static_cast<size_t>(count); }

    // Everything this one holds let go, and `o`'s taken in its place.
    void take(array_value& o)
    {
        clear();
        count = o.count; ins = o.ins; dir_n = o.dir_n; high = o.high; slices = o.slices; kmax = o.kmax; kmin = o.kmin;
        S = o.S; bits = o.bits; super = o.super; sdir_cap = o.sdir_cap; dir = o.dir; bytes = o.bytes;
        sdir.swap(o.sdir);
        pending.clear();
        o.dir = nullptr; o.dir_n = 0; o.sdir.clear(); o.super = false; o.count = 0; o.bytes = 0; o.slices = 0;
    }

    void clear()
    {
        if (super)
        {
            for (block& b : sdir)
            {
                for (uint32_t i = 0; i < block_slots; ++i)
                    if (b.slot[i]) free_slice(b.slot[i]);
                std::free(b.slot);
            }
            sdir.clear();
        }
        else if (dir)
        {
            for (uint64_t i = 0; i < dir_n; ++i)
                if (dir[i]) free_slice(dir[i]);
        }
        std::free(dir);
        dir = nullptr;
        dir_n = 0;
    }

    // ── the directory ──

    size_t block_pos(uint64_t id, bool& found) const
    {
        size_t lo = 0, hi = sdir.size();
        while (lo < hi)
        {
            const size_t mid = lo + (hi - lo) / 2;
            if (sdir[mid].id < id) lo = mid + 1;
            else hi = mid;
        }
        found = lo < sdir.size() && sdir[lo].id == id;
        return lo;
    }

    slice* get_slice(uint64_t id) const
    {
        if (super)
        {
            bool found = false;
            const size_t p = block_pos(id / block_slots, found);
            return found ? sdir[p].slot[id % block_slots] : nullptr;
        }
        return id < dir_n ? dir[id] : nullptr;
    }

    size_t add_block(size_t pos, uint64_t id)
    {
        if (sdir.size() >= sdir_cap)
        {
            const uint32_t cap = sdir_cap ? sdir_cap * 2 : 4;
            bytes += static_cast<size_t>(cap - sdir_cap) * 24;
            sdir_cap = cap;
        }
        auto** slots = static_cast<slice**>(std::calloc(block_slots, sizeof(slice*)));
        if (!slots) throw std::bad_alloc();
        bytes += block_slots * sizeof(slice*);
        sdir.insert(sdir.begin() + static_cast<std::ptrdiff_t>(pos), block{ id, 0, slots });
        return pos;
    }

    void remove_block(size_t pos)
    {
        std::free(sdir[pos].slot);
        bytes -= block_slots * sizeof(slice*);
        sdir.erase(sdir.begin() + static_cast<std::ptrdiff_t>(pos));
    }

    // A slice put at `id` (null to empty the place), the counts of slices and of a block's slices kept.
    void put_slice(uint64_t id, slice* s)
    {
        if (super)
        {
            const uint32_t k = static_cast<uint32_t>(id % block_slots);
            bool found = false;
            size_t p = block_pos(id / block_slots, found);
            if (!s)
            {
                if (!found) return;
                block& b = sdir[p];
                if (b.slot[k])
                {
                    b.slot[k] = nullptr;
                    --b.n;
                    --slices;
                    if (b.n == 0) remove_block(p);
                }
                return;
            }
            if (!found) p = add_block(p, id / block_slots);
            block& b = sdir[p];
            if (!b.slot[k])
            {
                ++b.n;
                ++slices;
            }
            b.slot[k] = s;
            return;
        }
        if (!s && dir[id]) --slices;
        else if (s && !dir[id]) ++slices;
        dir[id] = s;
    }

    void promote_super()
    {
        sdir_cap = 4;
        bytes += 4 * 24;
        if (dir_n > 0)
        {
            auto** slots = static_cast<slice**>(std::calloc(block_slots, sizeof(slice*)));
            if (!slots) throw std::bad_alloc();
            bytes += block_slots * sizeof(slice*);
            uint32_t n = 0;
            for (uint64_t i = 0; i < dir_n; ++i)
            {
                slots[i] = dir[i];
                if (dir[i]) ++n;
            }
            sdir.push_back(block{ 0, n, slots });
        }
        bytes -= static_cast<size_t>(dir_n) * sizeof(slice*);
        std::free(dir);
        dir = nullptr;
        dir_n = 0;
        super = true;
    }

    // Room in the directory for slice `id`: a flat one doubled to the first power of two past it, split into blocks
    // once a slice past the first 2048 is asked for.
    void dir_grow(uint64_t id)
    {
        if (!super && id >= block_slots) promote_super();
        if (super || id < dir_n) return;
        uint64_t n = dir_n ? dir_n : 1;
        while (n <= id) n <<= 1;
        auto** d = static_cast<slice**>(std::realloc(dir, n * sizeof(slice*)));
        if (!d) throw std::bad_alloc();
        std::memset(d + dir_n, 0, (n - dir_n) * sizeof(slice*));
        bytes += (n - dir_n) * sizeof(slice*);
        dir = d;
        dir_n = n;
    }

    void maybe_shrink()
    {
        if (super || count == 0 || high >= dir_n * 9 / 10) return;
        uint64_t n = 1;
        while (n <= high) n <<= 1;
        if (n >= dir_n) return;
        auto** d = static_cast<slice**>(std::realloc(dir, n * sizeof(slice*)));
        if (d) dir = d;
        bytes -= (dir_n - n) * sizeof(slice*);
        dir_n = n;
    }

    // The highest slice in use found again, the one at `freed` having gone.
    void update_high(uint64_t freed)
    {
        if (count == 0 || freed < high) return;
        if (super)
        {
            for (size_t bi = sdir.size(); bi-- > 0;)
            {
                const block& b = sdir[bi];
                if (b.n == 0) continue;
                for (uint32_t si = block_slots; si-- > 0;)
                    if (b.slot[si])
                    {
                        high = b.id * block_slots + si;
                        return;
                    }
            }
            high = 0;
            return;
        }
        for (uint64_t i = freed; i-- > 0;)
            if (dir[i])
            {
                high = i;
                return;
            }
        high = 0;
    }

    void rescan_high()
    {
        high = 0;
        if (super)
        {
            for (size_t bi = sdir.size(); bi-- > 0;)
            {
                const block& b = sdir[bi];
                if (b.n == 0) continue;
                for (uint32_t si = block_slots; si-- > 0;)
                    if (b.slot[si])
                    {
                        high = b.id * block_slots + si;
                        return;
                    }
            }
            return;
        }
        for (uint64_t i = dir_n; i-- > 0;)
            if (dir[i])
            {
                high = i;
                return;
            }
    }

    // ── slices ──

    slice* dense_new(uint32_t rel)
    {
        auto* s = new slice{};
        s->dense = true;
        s->win = min_window;
        s->off = rel + min_window > S ? S - min_window : rel;
        s->v = static_cast<cell*>(std::calloc(min_window, sizeof(cell)));
        if (!s->v) throw std::bad_alloc();
        bytes += dense_bytes(min_window);
        return s;
    }

    slice* sparse_new(uint32_t cap)
    {
        auto* s = new slice{};
        s->cap = cap;
        s->v = static_cast<cell*>(std::malloc(cap * sizeof(cell)));
        s->at = static_cast<uint16_t*>(std::malloc(cap * sizeof(uint16_t)));
        if (!s->v || !s->at) throw std::bad_alloc();
        bytes += sparse_bytes(cap);
        return s;
    }

    // A slice's own memory let go, its values kept (they have moved elsewhere).
    void free_shell(slice* s)
    {
        bytes -= s->dense ? dense_bytes(s->win) : sparse_bytes(s->cap);
        std::free(s->v);
        std::free(s->at);
        delete s;
    }

    void free_slice(slice* s)
    {
        if (s->dense)
        {
            for (uint32_t i = 0; i < s->win; ++i)
                if (s->v[i])
                {
                    bytes -= heap_size(s->v[i]);
                    drop(s->v[i]);
                }
        }
        else
            for (uint32_t i = 0; i < s->count; ++i)
            {
                bytes -= heap_size(s->v[i]);
                drop(s->v[i]);
            }
        free_shell(s);
    }

    // A dense window moved to [off, off + win), which holds the old one.
    void rewindow(slice* s, uint32_t off, uint32_t win)
    {
        if (off == s->off)
        {
            auto* v = static_cast<cell*>(std::realloc(s->v, win * sizeof(cell)));
            if (!v) throw std::bad_alloc();
            std::memset(v + s->win, 0, (win - s->win) * sizeof(cell));
            s->v = v;
        }
        else
        {
            auto* v = static_cast<cell*>(std::calloc(win, sizeof(cell)));
            if (!v) throw std::bad_alloc();
            std::memcpy(v + (s->off - off), s->v, s->win * sizeof(cell));
            std::free(s->v);
            s->v = v;
        }
        bytes += dense_bytes(win) - dense_bytes(s->win);
        s->off = off;
        s->win = win;
    }

    // The window grown to take offset `rel`: doubled rightwards, or leftwards to the power of two that reaches it.
    void grow_for(slice* s, uint32_t rel)
    {
        if (rel >= s->off + s->win)
        {
            uint32_t w = s->win;
            while (rel >= s->off + w && w < S) w <<= 1;
            uint32_t o = s->off;
            if (w >= S)
            {
                w = S;
                o = 0;
            }
            else if (o + w > S)
                o = S - w;
            rewindow(s, o, w);
        }
        else if (rel < s->off)
        {
            const uint32_t end = s->off + s->win;
            uint32_t w = std::max(pow2_at_least(end - rel), min_window);
            if (w > S) w = S;
            int64_t o = static_cast<int64_t>(end) - static_cast<int64_t>(w);
            if (o < 0 || w == S) o = 0;
            rewindow(s, static_cast<uint32_t>(o), w);
        }
    }

    static uint32_t find_pos(const slice* s, uint32_t rel, bool& found)
    {
        uint32_t lo = 0, hi = s->count;
        while (lo < hi)
        {
            const uint32_t mid = lo + (hi - lo) / 2;
            if (s->at[mid] < rel) lo = mid + 1;
            else hi = mid;
        }
        found = lo < s->count && s->at[lo] == rel;
        return lo;
    }

    // A sorted slice turned dense, over the smallest power-of-two window that spans its values.
    slice* promote(slice* s)
    {
        if (s->count == 0)
        {
            free_shell(s);
            return dense_new(0);
        }
        const uint32_t lo = s->at[0], hi = s->at[s->count - 1];
        uint32_t w = std::max(pow2_at_least(hi - lo + 1), min_window);
        uint32_t o = lo;
        if (w >= S)
        {
            w = S;
            o = 0;
        }
        else if (o + w > S)
            o = S - w;
        auto* d = new slice{};
        d->dense = true;
        d->count = s->count;
        d->off = o;
        d->win = w;
        d->top = hi;
        d->v = static_cast<cell*>(std::calloc(w, sizeof(cell)));
        if (!d->v) throw std::bad_alloc();
        bytes += dense_bytes(w);
        for (uint32_t i = 0; i < s->count; ++i) d->v[s->at[i] - o] = s->v[i];
        free_shell(s);
        return d;
    }

    // A dense slice turned sorted again when it holds no more than array-sparse-kmin values and the sorted form is
    // worth it; the slice in use either way.
    slice* maybe_demote(slice* d)
    {
        if (kmax == 0 || d->count > kmin || d->count > kmax || d->win == min_window) return d;
        if (d->win < 4 * kmin || dense_bytes(d->win) < sparse_bytes(kmin) * 5 / 4) return d;
        slice* s = sparse_new(kmin);
        for (uint32_t i = 0; i < d->win && s->count < d->count; ++i)
            if (d->v[i])
            {
                s->at[s->count] = static_cast<uint16_t>(d->off + i);
                s->v[s->count++] = d->v[i];
            }
        free_shell(d);
        return s;
    }

    // ── elements ──

    cell get(uint64_t idx) const
    {
        const slice* s = get_slice(idx >> bits);
        if (!s) return 0;
        const uint32_t rel = static_cast<uint32_t>(idx & (S - 1));
        if (s->dense) return rel < s->off || rel >= s->off + s->win ? 0 : s->v[rel - s->off];
        bool found = false;
        const uint32_t p = find_pos(s, rel, found);
        return found ? s->v[p] : 0;
    }

    // The value at `idx` replaced or added, the array owning `v` from here on.
    void set(uint64_t idx, cell v)
    {
        const uint64_t id = idx >> bits;
        const uint32_t rel = static_cast<uint32_t>(idx & (S - 1));
        dir_grow(id);
        slice* s = get_slice(id);
        if (!s)
        {
            s = kmax > 0 ? sparse_new(std::min<uint32_t>(kmax, 4)) : dense_new(rel);
            put_slice(id, s);
        }
        bytes += heap_size(v);
        if (s->dense)
        {
            grow_for(s, rel);
            cell& slot = s->v[rel - s->off];
            if (!slot)
            {
                ++s->count;
                ++count;
            }
            else
            {
                bytes -= heap_size(slot);
                drop(slot);
            }
            slot = v;
            if (rel > s->top) s->top = rel;
        }
        else
        {
            bool found = false;
            const uint32_t p = find_pos(s, rel, found);
            if (found)
            {
                bytes -= heap_size(s->v[p]);
                drop(s->v[p]);
                s->v[p] = v;
            }
            else if (s->count >= kmax)
            {
                slice* d = promote(s);
                grow_for(d, rel);
                put_slice(id, d);
                d->v[rel - d->off] = v;
                ++d->count;
                ++count;
                if (rel > d->top) d->top = rel;
            }
            else
            {
                if (s->count >= s->cap)
                {
                    const uint32_t cap = std::min(s->cap * 2, kmax);
                    auto* nv = static_cast<cell*>(std::realloc(s->v, cap * sizeof(cell)));
                    if (!nv) throw std::bad_alloc();
                    s->v = nv;
                    auto* na = static_cast<uint16_t*>(std::realloc(s->at, cap * sizeof(uint16_t)));
                    if (!na) throw std::bad_alloc();
                    s->at = na;
                    bytes += sparse_bytes(cap) - sparse_bytes(s->cap);
                    s->cap = cap;
                }
                std::memmove(s->at + p + 1, s->at + p, (s->count - p) * sizeof(uint16_t));
                std::memmove(s->v + p + 1, s->v + p, (s->count - p) * sizeof(cell));
                s->at[p] = static_cast<uint16_t>(rel);
                s->v[p] = v;
                ++s->count;
                ++count;
            }
        }
        if (id > high || count == 1) high = id;
    }

    bool del(uint64_t idx)
    {
        const uint64_t id = idx >> bits;
        const uint32_t rel = static_cast<uint32_t>(idx & (S - 1));
        slice* s = get_slice(id);
        if (!s) return false;
        if (s->dense)
        {
            if (rel < s->off || rel >= s->off + s->win) return false;
            cell& slot = s->v[rel - s->off];
            if (!slot) return false;
            bytes -= heap_size(slot);
            drop(slot);
            slot = 0;
            --s->count;
            --count;
            if (s->count != 0)
            {
                if (rel >= s->top)
                    for (int64_t p = static_cast<int64_t>(s->top) - s->off; p >= 0; --p)
                        if (s->v[p])
                        {
                            s->top = s->off + static_cast<uint32_t>(p);
                            break;
                        }
                slice* d = maybe_demote(s);
                if (d != s) put_slice(id, d);
                return true;
            }
        }
        else
        {
            bool found = false;
            const uint32_t p = find_pos(s, rel, found);
            if (!found) return false;
            bytes -= heap_size(s->v[p]);
            drop(s->v[p]);
            std::memmove(s->at + p, s->at + p + 1, (s->count - p - 1) * sizeof(uint16_t));
            std::memmove(s->v + p, s->v + p + 1, (s->count - p - 1) * sizeof(cell));
            --s->count;
            --count;
        }
        if (s->count == 0)
        {
            free_slice(s);
            put_slice(id, nullptr);
            update_high(id);
            maybe_shrink();
        }
        return true;
    }

    // The values at offsets [lo, hi] of slice `id` deleted, the slice let go when emptied.
    uint64_t del_in_slice(uint64_t id, uint32_t lo, uint32_t hi)
    {
        slice* s = get_slice(id);
        if (!s) return 0;
        uint64_t n = 0;
        if (s->dense)
        {
            const uint32_t wl = s->off, wh = s->off + s->win - 1;
            const uint32_t el = std::max(lo, wl), eh = std::min(hi, wh);
            if (el <= eh)
            {
                for (uint32_t o = el; o <= eh; ++o)
                {
                    cell& c = s->v[o - s->off];
                    if (!c) continue;
                    bytes -= heap_size(c);
                    drop(c);
                    c = 0;
                    --s->count;
                    --count;
                    ++n;
                }
                if (s->count > 0 && s->top >= el)
                {
                    s->top = s->off;
                    for (int64_t i = wh; i >= static_cast<int64_t>(wl); --i)
                        if (s->v[i - s->off])
                        {
                            s->top = static_cast<uint32_t>(i);
                            break;
                        }
                }
            }
            if (s->count == 0)
            {
                free_slice(s);
                put_slice(id, nullptr);
            }
            else if (slice* d = maybe_demote(s); d != s)
                put_slice(id, d);
            return n;
        }
        bool found = false;
        const uint32_t first = find_pos(s, lo, found);
        uint32_t last = find_pos(s, hi, found);
        if (found) ++last;
        if (first < last)
        {
            for (uint32_t i = first; i < last; ++i)
            {
                bytes -= heap_size(s->v[i]);
                drop(s->v[i]);
            }
            const uint32_t tail = s->count - last;
            std::memmove(s->at + first, s->at + last, tail * sizeof(uint16_t));
            std::memmove(s->v + first, s->v + last, tail * sizeof(cell));
            n = last - first;
            s->count -= static_cast<uint32_t>(n);
            count -= n;
        }
        if (s->count == 0)
        {
            free_slice(s);
            put_slice(id, nullptr);
        }
        return n;
    }

    // Every value in [lo, hi] deleted, at a cost of the slices touched and not of the span.
    uint64_t del_range(uint64_t lo, uint64_t hi)
    {
        if (count == 0 || lo > hi) return 0;
        const uint64_t lid = lo >> bits, hid = hi >> bits;
        const uint32_t loff = static_cast<uint32_t>(lo & (S - 1)), hoff = static_cast<uint32_t>(hi & (S - 1));
        uint64_t n = 0;
        bool touched = false;
        if (lid == hid)
        {
            n = del_in_slice(lid, loff, hoff);
            if (lid >= high) touched = true;
        }
        else
        {
            n += del_in_slice(lid, loff, S - 1);
            n += del_in_slice(hid, 0, hoff);
            if (hid >= high) touched = true;
            if (lid + 1 <= hid - 1)
            {
                const uint64_t mlo = lid + 1, mhi = hid - 1;
                if (super)
                {
                    bool found = false;
                    const size_t start = block_pos(mlo / block_slots, found);
                    size_t end = block_pos(mhi / block_slots, found);
                    if (found) ++end;
                    for (size_t bi = end; bi-- > start;)
                    {
                        block& b = sdir[bi];
                        const uint64_t base = b.id * block_slots, bend = base + block_slots - 1;
                        const uint32_t first = mlo > base ? static_cast<uint32_t>(mlo - base) : 0;
                        const uint32_t last = mhi < bend ? static_cast<uint32_t>(mhi - base) : block_slots - 1;
                        for (uint32_t si = first; si <= last; ++si)
                        {
                            slice* s = b.slot[si];
                            if (!s) continue;
                            n += s->count;
                            count -= s->count;
                            free_slice(s);
                            b.slot[si] = nullptr;
                            --b.n;
                            --slices;
                            if (base + si >= high) touched = true;
                        }
                        if (b.n == 0) remove_block(bi);
                    }
                }
                else
                {
                    const uint64_t end = std::min(mhi, dir_n - 1);
                    for (uint64_t sid = mlo; sid <= end; ++sid)
                    {
                        slice* s = dir[sid];
                        if (!s) continue;
                        n += s->count;
                        count -= s->count;
                        free_slice(s);
                        dir[sid] = nullptr;
                        --slices;
                        if (sid >= high) touched = true;
                    }
                }
            }
        }
        if (touched && count > 0) rescan_high();
        if (count == 0) high = 0;
        maybe_shrink();
        return n;
    }

    uint64_t len() const
    {
        if (count == 0) return 0;
        const slice* s = get_slice(high);
        if (!s) return 0;
        const uint32_t m = s->dense ? s->top : s->at[s->count - 1];
        return ((high << bits) | m) + 1;
    }

    // Slices a write of [lo, hi] would fill past array-sparse-kmax made dense first, so it never fills a sorted
    // slice only to turn it dense half way.
    void pre_promote(uint64_t lo, uint64_t hi)
    {
        if (kmax == 0) return;
        const uint64_t sl = lo >> bits, sh = hi >> bits;
        dir_grow(sh);
        for (uint64_t sid = sl; sid <= sh; ++sid)
        {
            const uint64_t rs = sid == sl ? lo : sid << bits;
            const uint64_t re = sid == sh ? hi : ((sid + 1) << bits) - 1;
            const uint32_t so = static_cast<uint32_t>(rs & (S - 1)), eo = static_cast<uint32_t>(re & (S - 1));
            const uint32_t span = eo - so + 1;
            slice* s = get_slice(sid);
            if (!s)
            {
                if (span > kmax) put_slice(sid, dense_new(so));
                continue;
            }
            if (s->dense) continue;
            if (span > kmax)
            {
                put_slice(sid, promote(s));
                continue;
            }
            uint32_t have = 0;
            for (uint32_t i = 0; i < s->count; ++i)
                if (s->at[i] >= so && s->at[i] <= eo) ++have;
            if (s->count + span - have > kmax) put_slice(sid, promote(s));
        }
    }

    // ── walking ──

    // `f(idx, value)` for each value in the slice's offsets [ol, oh], in order or backwards; false when f stopped.
    template <class F>
    static bool walk_slice(const slice* s, uint64_t base, uint32_t ol, uint32_t oh, bool rev, F& f)
    {
        if (s->dense)
        {
            const uint32_t wl = s->off, wh = s->off + s->win - 1;
            if (ol < wl) ol = wl;
            if (oh > wh) oh = wh;
            if (ol > oh) return true;
            if (rev)
            {
                for (int64_t o = oh; o >= static_cast<int64_t>(ol); --o)
                    if (const cell c = s->v[o - s->off]; c && !f(base + static_cast<uint64_t>(o), c)) return false;
            }
            else
                for (uint32_t o = ol; o <= oh; ++o)
                    if (const cell c = s->v[o - s->off]; c && !f(base + o, c)) return false;
            return true;
        }
        bool found = false;
        if (rev)
        {
            const uint32_t p = find_pos(s, oh, found);
            for (int64_t i = found ? static_cast<int64_t>(p) : static_cast<int64_t>(p) - 1; i >= 0 && s->at[i] >= ol; --i)
                if (!f(base + s->at[i], s->v[i])) return false;
        }
        else
            for (uint32_t i = find_pos(s, ol, found); i < s->count && s->at[i] <= oh; ++i)
                if (!f(base + s->at[i], s->v[i])) return false;
        return true;
    }

    // `f(idx, value)` for each value between `start` and `end`, backwards when start > end, until f returns false.
    template <class F>
    void walk(uint64_t start, uint64_t end, F&& f) const
    {
        if (count == 0) return;
        const bool rev = start > end;
        const uint64_t lo = rev ? end : start, hi = rev ? start : end;
        const uint64_t lid = lo >> bits;
        uint64_t hid = hi >> bits;
        if (lid > high) return;
        const bool clipped = hid > high;
        if (clipped) hid = high;
        const auto local = [&](uint64_t id, uint32_t& ol, uint32_t& oh) {
            ol = id == lid ? static_cast<uint32_t>(lo & (S - 1)) : 0;
            oh = id == hid && !clipped ? static_cast<uint32_t>(hi & (S - 1)) : S - 1;
        };
        uint32_t ol = 0, oh = 0;
        if (!super)
        {
            for (uint64_t k = 0; k <= hid - lid; ++k)
            {
                const uint64_t id = rev ? hid - k : lid + k;
                const slice* s = dir[id];
                if (!s) continue;
                local(id, ol, oh);
                if (!walk_slice(s, id << bits, ol, oh, rev, f)) return;
            }
            return;
        }
        bool found = false;
        if (!rev)
        {
            for (size_t p = block_pos(lid / block_slots, found); p < sdir.size(); ++p)
            {
                const block& b = sdir[p];
                const uint64_t base = b.id * block_slots;
                if (base > hid) return;
                const uint32_t a = lid > base ? static_cast<uint32_t>(lid - base) : 0;
                const uint32_t z = base + block_slots - 1 > hid ? static_cast<uint32_t>(hid - base) : block_slots - 1;
                for (uint32_t si = a; si <= z; ++si)
                    if (const slice* s = b.slot[si])
                    {
                        local(base + si, ol, oh);
                        if (!walk_slice(s, (base + si) << bits, ol, oh, rev, f)) return;
                    }
            }
            return;
        }
        const size_t p0 = block_pos(hid / block_slots, found);
        for (int64_t p = found ? static_cast<int64_t>(p0) : static_cast<int64_t>(p0) - 1; p >= 0; --p)
        {
            const block& b = sdir[static_cast<size_t>(p)];
            const uint64_t base = b.id * block_slots;
            if (base + block_slots - 1 < lid) return;
            const uint32_t a = lid > base ? static_cast<uint32_t>(lid - base) : 0;
            const uint32_t z = base + block_slots - 1 > hid ? static_cast<uint32_t>(hid - base) : block_slots - 1;
            for (int64_t si = z; si >= static_cast<int64_t>(a); --si)
                if (const slice* s = b.slot[si])
                {
                    const uint64_t id = base + static_cast<uint64_t>(si);
                    local(id, ol, oh);
                    if (!walk_slice(s, id << bits, ol, oh, rev, f)) return;
                }
        }
    }

    // `f(slice)` for every slice.
    template <class F>
    void each_slice(F&& f) const
    {
        if (super)
        {
            for (const block& b : sdir)
                for (uint32_t i = 0; i < block_slots; ++i)
                    if (b.slot[i]) f(*b.slot[i]);
        }
        else
            for (uint64_t i = 0; i < dir_n; ++i)
                if (dir[i]) f(*dir[i]);
    }

    slice* copy_slice(const slice& s)
    {
        auto* n = new slice(s);
        if (s.dense)
        {
            n->v = static_cast<cell*>(std::malloc(s.win * sizeof(cell)));
            if (!n->v) throw std::bad_alloc();
            for (uint32_t i = 0; i < s.win; ++i) n->v[i] = copy_cell(s.v[i]);
        }
        else
        {
            n->v = static_cast<cell*>(std::malloc(s.cap * sizeof(cell)));
            n->at = static_cast<uint16_t*>(std::malloc(s.cap * sizeof(uint16_t)));
            if (!n->v || !n->at) throw std::bad_alloc();
            std::memcpy(n->at, s.at, s.count * sizeof(uint16_t));
            for (uint32_t i = 0; i < s.count; ++i) n->v[i] = copy_cell(s.v[i]);
        }
        return n;
    }
};

std::unique_ptr<ext_object> array_value::clone() const
{
    auto c = std::make_unique<array_value>(S);
    c->count = count; c->ins = ins; c->high = high; c->slices = slices; c->super = super;
    c->sdir_cap = sdir_cap; c->bytes = bytes; c->kmax = kmax; c->kmin = kmin; c->pending = pending;
    if (super)
    {
        c->sdir.reserve(sdir.size());
        for (const block& b : sdir)
        {
            auto** slots = static_cast<slice**>(std::calloc(block_slots, sizeof(slice*)));
            if (!slots) throw std::bad_alloc();
            c->sdir.push_back(block{ b.id, b.n, slots });
            for (uint32_t i = 0; i < block_slots; ++i)
                if (b.slot[i]) slots[i] = c->copy_slice(*b.slot[i]);
        }
    }
    else if (dir_n)
    {
        c->dir = static_cast<slice**>(std::calloc(dir_n, sizeof(slice*)));
        if (!c->dir) throw std::bad_alloc();
        c->dir_n = dir_n;
        for (uint64_t i = 0; i < dir_n; ++i)
            if (dir[i]) c->dir[i] = c->copy_slice(*dir[i]);
    }
    return c;
}

// ─── the saved form ─────────────────────────────────────────────────────────
// A version byte, the count, the insert cursor, then each value by its index in order: the index, its kind (0 a
// string, 1 an integer, 2 a double, 3 a short string) and its body.  It is read back as Redis reads its own: every
// value set again in order into an array of the current settings.

constexpr uint8_t save_version = 1;

void put_u64(std::string& o, uint64_t v) { o.append(reinterpret_cast<const char*>(&v), 8); }

void array_value::serialize(std::string& out) const
{
    if (!pending.empty())
    {
        out.append(pending);
        return;
    }
    out.push_back(static_cast<char>(save_version));
    put_u64(out, count);
    put_u64(out, ins);
    walk(0, UINT64_MAX - 1, [&](uint64_t idx, cell v) {
        put_u64(out, idx);
        switch (tag(v))
        {
            case tag_int:
                out.push_back(1);
                put_u64(out, static_cast<uint64_t>(cell_int(v)));
                break;
            case tag_float:
                out.push_back(2);
                put_u64(out, v & ~uint64_t{3});
                break;
            default:
            {
                char buf[64];
                const std::string_view t = text_of(v, buf);
                out.push_back(tag(v) == tag_short ? 3 : 0);
                put_u64(out, t.size());
                out.append(t);
            }
        }
        return true;
    });
}

// Each value of a saved form, `f(idx, value)`, with its count and cursor; false when the bytes are not one.
template <class F>
bool read_saved(std::string_view blob, uint64_t& n, uint64_t& ins, F&& f)
{
    size_t at = 1;
    const auto u64 = [&](uint64_t& v) {
        if (blob.size() - at < 8) return false;
        std::memcpy(&v, blob.data() + at, 8);
        at += 8;
        return true;
    };
    if (blob.empty() || static_cast<uint8_t>(blob[0]) != save_version || !u64(n) || !u64(ins) || n == 0) return false;
    for (uint64_t i = 0; i < n; ++i)
    {
        uint64_t idx = 0, w = 0;
        if (!u64(idx) || idx == UINT64_MAX || at >= blob.size()) return false;
        const uint8_t kind = static_cast<uint8_t>(blob[at++]);
        if (!u64(w)) return false;
        std::string_view body;
        if (kind == 0 || kind == 3)
        {
            if (blob.size() - at < w || (kind == 3 && w > 7)) return false;
            body = blob.substr(at, static_cast<size_t>(w));
            at += static_cast<size_t>(w);
        }
        else if (kind != 1 && kind != 2)
            return false;
        f(idx, kind, w, body);
    }
    return at == blob.size();
}

// The saved form built into slices, every value set again in order as Redis loads one.
void build(array_value& a, const ar_settings& s)
{
    array_value fresh(s);
    uint64_t n = 0, ins = 0;
    read_saved(a.pending, n, ins, [&](uint64_t idx, uint8_t kind, uint64_t w, std::string_view body) {
        cell v = 0;
        if (kind == 1)
        {
            const auto iv = static_cast<int64_t>(w);
            if (iv >= int_lo && iv <= int_hi) v = int_cell(iv);
            else
            {
                const std::string t = std::to_string(iv);
                v = heap_cell(t.data(), t.size());
            }
        }
        else if (kind == 2)
            v = float_bits_cell(w);
        else
            v = kind == 3 ? short_cell(body.data(), body.size()) : encode(body);
        fresh.set(idx, v);
    });
    fresh.ins = ins;
    a.take(fresh);
}

}   // namespace

std::unique_ptr<ext_object> ext_load_array(std::string_view blob)
{
    uint64_t n = 0, ins = 0;
    if (!read_saved(blob, n, ins, [](uint64_t, uint8_t, uint64_t, std::string_view) {})) return nullptr;
    auto a = std::make_unique<array_value>(4096);
    a->count = n;
    a->ins = ins;
    a->pending.assign(blob);
    return a;
}

namespace
{

// ─── arguments and replies ──────────────────────────────────────────────────

// An index as Redis reads one: its integer reader first, then strtoull's, which takes spaces, a sign and leading
// zeros; the text ends at a NUL byte as C reads it.
bool parse_index(std::string_view s, uint64_t& out, bool allow_max)
{
    if (const size_t z = s.find('\0'); z != std::string_view::npos) s = s.substr(0, z);
    int64_t ll = 0;
    if (str2ll(s, ll))
    {
        if (ll < 0) return false;
        out = static_cast<uint64_t>(ll);
    }
    else
    {
        if (s.empty()) return false;
        const std::string z(s);
        char* end = nullptr;
        errno = 0;
        const unsigned long long v = std::strtoull(z.c_str(), &end, 10);
        if (errno == EINVAL || errno == ERANGE || *end != '\0') return false;
        out = v;
    }
    return allow_max || out != UINT64_MAX;
}

bool index_arg(ext_ctx& c, std::string_view s, uint64_t& out)
{
    if (parse_index(s, out, false)) return true;
    c.out.err("ERR invalid array index");
    return false;
}

// A whole number argument, refused with `why` (Redis's own message when empty).
bool ll_arg(ext_ctx& c, std::string_view s, int64_t& out, std::string_view why = {})
{
    if (str2ll(s, out)) return true;
    if (why.empty()) c.out.not_int();
    else c.out.err("ERR " + std::string(why));
    return false;
}

void unsigned_reply(rw& o, uint64_t v)
{
    if (v <= static_cast<uint64_t>(INT64_MAX)) return o.integer(static_cast<int64_t>(v));
    const std::string d = std::to_string(v);
    if (!o.r3) return o.bulk(d);
    o.b += '(';
    o.b += d;
    o.b.append("\r\n", 2);
}

void value_reply(rw& o, cell v)
{
    if (!v) return o.null();
    char buf[64];
    o.bulk(text_of(v, buf));
}

// The array at the command's key, built when it was loaded and not yet touched, and set to the runtime's settings.
array_value* lookup(ext_ctx& c, bool& wrong)
{
    auto* a = static_cast<array_value*>(c.st.ext_find(c.a[1], ext_kind::array, wrong));
    if (!a) return nullptr;
    const ar_settings& s = settings(c.xs());
    if (!a->pending.empty()) c.st.ext_change(c.a[1], *a, [&](ext_object&) { build(*a, s); });
    a->tune(s);
    return a;
}

// The array a write goes to, made when missing; null when the key holds another type or the memory limit refuses
// the write (answered).
array_value* for_write(ext_ctx& c, size_t growth)
{
    bool wrong = false;
    array_value* a = lookup(c, wrong);
    if (wrong)
    {
        c.out.wrongtype();
        return nullptr;
    }
    if (a)
    {
        if (c.st.ext_admit(c.a[1], growth)) return a;
        c.out.err(e_oom);
        return nullptr;
    }
    ext_object* made = c.st.ext_make(c.a[1], std::make_unique<array_value>(settings(c.xs())));
    if (!made) c.out.err(e_oom);
    return static_cast<array_value*>(made);
}

size_t growth_of(const ext_ctx& c, int from, int step)
{
    size_t g = 0;
    for (int i = from; i < c.n; i += step) g += c.a[i].size() + 24;
    return g;
}

// A reply whose length is known once written: the elements go to a side buffer, then the header and they.
struct deferred
{
    std::string body;
    rw out;
    uint64_t n{0};
    explicit deferred(bool r3) : out{ body, r3 } {}
    void finish(rw& o)
    {
        o.arr(static_cast<size_t>(n));
        o.b.append(body);
    }
};

// ─── the commands ───────────────────────────────────────────────────────────

void cmd_arget(ext_ctx& c)
{
    bool wrong = false;
    array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    uint64_t idx = 0;
    if (!index_arg(c, c.a[2], idx)) return;
    value_reply(c.out, a ? a->get(idx) : 0);
}

void cmd_armget(ext_ctx& c)
{
    bool wrong = false;
    array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    uint64_t idx = 0;
    for (int i = 2; i < c.n; ++i)
        if (!index_arg(c, c.a[i], idx)) return;
    c.out.arr(static_cast<size_t>(c.n - 2));
    for (int i = 2; i < c.n; ++i)
    {
        parse_index(c.a[i], idx, false);
        value_reply(c.out, a ? a->get(idx) : 0);
    }
}

void cmd_arset(ext_ctx& c)
{
    uint64_t start = 0;
    if (!index_arg(c, c.a[2], start)) return;
    const auto nv = static_cast<uint64_t>(c.n - 3);
    const uint64_t last = start + nv - 1;
    if (last < start || last == UINT64_MAX) return c.out.err("ERR array index overflow");
    array_value* a = for_write(c, growth_of(c, 3, 1));
    if (!a) return;
    const uint64_t before = a->count;
    c.st.ext_change(c.a[1], *a, [&](ext_object&) {
        if (nv > 1) a->pre_promote(start, last);
        for (int i = 3; i < c.n; ++i) a->set(start + static_cast<uint64_t>(i - 3), encode(c.a[i]));
    });
    c.notify('a', "arset", c.a[1]);
    c.repl();
    c.out.integer(static_cast<int64_t>(a->count - before));
}

void cmd_armset(ext_ctx& c)
{
    if ((c.n - 2) % 2) return c.out.arity("armset");
    uint64_t idx = 0;
    for (int i = 2; i < c.n; i += 2)
        if (!index_arg(c, c.a[i], idx)) return;
    array_value* a = for_write(c, growth_of(c, 3, 2));
    if (!a) return;
    const uint64_t before = a->count;
    c.st.ext_change(c.a[1], *a, [&](ext_object&) {
        for (int i = 2; i < c.n; i += 2)
        {
            parse_index(c.a[i], idx, false);
            a->set(idx, encode(c.a[i + 1]));
        }
    });
    c.notify('a', "armset", c.a[1]);
    c.repl();
    c.out.integer(static_cast<int64_t>(a->count - before));
}

// After a deletion: the events, the key gone when the array emptied, and the command to the followers.
void after_delete(ext_ctx& c, array_value* a, uint64_t deleted, std::string_view event)
{
    if (deleted == 0) return;
    const bool gone = a->count == 0;
    if (gone) c.st.del(c.a[1]);
    c.notify('a', event, c.a[1]);
    if (gone) c.notify('g', "del", c.a[1]);
    c.repl();
}

void cmd_ardel(ext_ctx& c)
{
    uint64_t idx = 0;
    for (int i = 2; i < c.n; ++i)
        if (!index_arg(c, c.a[i], idx)) return;
    bool wrong = false;
    array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    if (!a) return c.out.integer(0);
    uint64_t deleted = 0;
    c.st.ext_change(c.a[1], *a, [&](ext_object&) {
        for (int i = 2; i < c.n; ++i)
        {
            parse_index(c.a[i], idx, false);
            deleted += a->del(idx) ? 1 : 0;
        }
    });
    after_delete(c, a, deleted, "ardel");
    c.out.integer(static_cast<int64_t>(deleted));
}

void cmd_ardelrange(ext_ctx& c)
{
    if ((c.n - 2) % 2) return c.out.arity("ardelrange");
    uint64_t lo = 0, hi = 0;
    for (int i = 2; i < c.n; ++i)
        if (!index_arg(c, c.a[i], lo)) return;
    bool wrong = false;
    array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    if (!a) return c.out.integer(0);
    uint64_t deleted = 0;
    c.st.ext_change(c.a[1], *a, [&](ext_object&) {
        for (int i = 2; i < c.n; i += 2)
        {
            parse_index(c.a[i], lo, false);
            parse_index(c.a[i + 1], hi, false);
            deleted += lo <= hi ? a->del_range(lo, hi) : a->del_range(hi, lo);
        }
    });
    after_delete(c, a, deleted, "ardelrange");
    unsigned_reply(c.out, deleted);
}

void cmd_arlen(ext_ctx& c)
{
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    unsigned_reply(c.out, a ? a->len() : 0);
}

void cmd_arcount(ext_ctx& c)
{
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    unsigned_reply(c.out, a ? a->count : 0);
}

void cmd_argetrange(ext_ctx& c)
{
    uint64_t start = 0, end = 0;
    if (!index_arg(c, c.a[2], start) || !index_arg(c, c.a[3], end)) return;
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    const bool rev = start > end;
    const uint64_t lo = rev ? end : start, hi = rev ? start : end;
    const uint64_t n = hi - lo + 1;
    if (n > reply_cap) return c.out.err("ERR range exceeds maximum of 1000000 items");
    c.out.arr(static_cast<size_t>(n));
    for (uint64_t k = 0; k < n; ++k)
    {
        if (!a)
        {
            c.out.null();
            continue;
        }
        value_reply(c.out, a->get(rev ? hi - k : lo + k));
    }
}

void cmd_arscan(ext_ctx& c)
{
    uint64_t start = 0, end = 0;
    if (!index_arg(c, c.a[2], start) || !index_arg(c, c.a[3], end)) return;
    uint64_t left = UINT64_MAX;
    if (c.n == 6)
    {
        if (!ieq(c.a[4], "limit")) return c.out.syntax();
        int64_t ll = 0;
        if (!ll_arg(c, c.a[5], ll)) return;
        if (ll <= 0) return c.out.err("ERR LIMIT must be positive");
        left = static_cast<uint64_t>(ll);
    }
    else if (c.n != 4)
        return c.out.arity("arscan");
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    deferred d(c.out.r3);
    if (a)
        a->walk(start, end, [&](uint64_t idx, cell v) {
            d.out.arr(2);
            unsigned_reply(d.out, idx);
            value_reply(d.out, v);
            ++d.n;
            return --left > 0;
        });
    d.finish(c.out);
}

// ─── ARGREP ──────────────────────────────────────────────────────────────────

enum class pred_kind : uint8_t { exact, match, glob, re };

struct predicate
{
    pred_kind kind;
    std::string_view pattern;
    std::string folded;   // the pattern in lower case, for NOCASE
    socketley::regex rx;
    bool never{false};    // a pattern that can match nothing (an unbalanced ')')
};

// TRE's extended syntax read into the regex engine's own, with TRE's answers to what it refuses: `why` is TRE's
// message when the pattern is not one, `refs` the highest back reference seen (-1 for none), `groups` the groups.
bool tre_translate(std::string_view p, std::string& out, std::string& why, int& refs, int& groups, bool& never)
{
    refs = -1;
    groups = 0;
    never = false;
    std::vector<size_t> opens;
    bool atom = false, after_rep = false, lazy = false;
    size_t atom_at = 0;
    const auto hex2 = [](char ch) {
        static const char* h = "0123456789abcdef";
        std::string s = "\\x";
        s += h[(static_cast<unsigned char>(ch) >> 4) & 15];
        s += h[static_cast<unsigned char>(ch) & 15];
        return s;
    };
    const auto lit = [&](unsigned char ch) {
        atom_at = out.size();
        if (std::isalnum(ch) || ch >= 0x80) out += static_cast<char>(ch);
        else out += hex2(static_cast<char>(ch));
        atom = true;
        after_rep = false;
    };
    const auto put_atom = [&](std::string_view s) {
        atom_at = out.size();
        out += s;
        atom = true;
        after_rep = false;
    };
    size_t i = 0;
    const size_t n = p.size();
    while (i < n)
    {
        const char ch = p[i];
        if (ch == '\\')
        {
            if (i + 1 >= n)
            {
                why = "Trailing backslash";
                return false;
            }
            const char e = p[i + 1];
            i += 2;
            switch (e)
            {
                case 't': lit('\t'); continue;
                case 'n': lit('\n'); continue;
                case 'r': lit('\r'); continue;
                case 'f': lit('\f'); continue;
                case 'a': lit('\a'); continue;
                case 'e': lit(27); continue;
                case 'w': put_atom("[0-9A-Za-z_]"); continue;
                case 'W': put_atom("[^0-9A-Za-z_]"); continue;
                case 's': put_atom("[\\t\\n\\x0b\\f\\r ]"); continue;
                case 'S': put_atom("[^\\t\\n\\x0b\\f\\r ]"); continue;
                case 'd': put_atom("[0-9]"); continue;
                case 'D': put_atom("[^0-9]"); continue;
                case 'b': case '<': case '>': put_atom("\\b"); atom = false; continue;
                case 'B': put_atom("\\B"); atom = false; continue;
                case 'Q':
                {
                    const size_t stop = p.find("\\E", i);
                    const size_t z = stop == std::string_view::npos ? n : stop;
                    for (; i < z; ++i) lit(static_cast<unsigned char>(p[i]));
                    if (stop != std::string_view::npos) i += 2;
                    continue;
                }
                case 'x':
                {
                    uint32_t v = 0;
                    if (i < n && p[i] == '{')
                    {
                        ++i;
                        size_t digits = 0;
                        while (i < n && p[i] != '}')
                        {
                            if (!std::isxdigit(static_cast<unsigned char>(p[i])) || digits >= 8)
                            {
                                why = "Missing '}'";
                                return false;
                            }
                            v = v * 16 + static_cast<uint32_t>(std::isdigit(static_cast<unsigned char>(p[i]))
                                                                   ? p[i] - '0'
                                                                   : (p[i] | 0x20) - 'a' + 10);
                            ++digits;
                            ++i;
                        }
                        if (i >= n)
                        {
                            why = "Missing '}'";
                            return false;
                        }
                        ++i;
                    }
                    else
                        for (int k = 0; k < 2 && i < n && std::isxdigit(static_cast<unsigned char>(p[i])); ++k, ++i)
                            v = v * 16 + static_cast<uint32_t>(std::isdigit(static_cast<unsigned char>(p[i]))
                                                                   ? p[i] - '0'
                                                                   : (p[i] | 0x20) - 'a' + 10);
                    if (v < 0x100) lit(static_cast<unsigned char>(v));
                    else
                    {
                        char wide[24];
                        std::snprintf(wide, sizeof wide, "\\x{%x}", v);
                        put_atom(wide);
                    }
                    continue;
                }
                default:
                    if (e >= '0' && e <= '9')
                    {
                        refs = std::max(refs, e - '0');
                        put_atom("()");
                        continue;
                    }
                    lit(static_cast<unsigned char>(e));
                    continue;
            }
        }
        if (ch == '[')
        {
            size_t j = i + 1;
            std::string cls = "[";
            if (j < n && p[j] == '^')
            {
                cls += '^';
                ++j;
            }
            bool first = true;
            int prev = -1;   // the last single character, which a '-' may start a range from
            while (true)
            {
                if (j >= n)
                {
                    why = "Missing ']'";
                    return false;
                }
                unsigned char c = static_cast<unsigned char>(p[j]);
                if (c == ']' && !first) break;
                first = false;
                if (c == '[' && j + 1 < n && (p[j + 1] == ':' || p[j + 1] == '=' || p[j + 1] == '.'))
                {
                    const char kindc = p[j + 1];
                    const size_t close = p.find(std::string{ kindc, ']' }, j + 2);
                    if (close == std::string_view::npos)
                    {
                        why = "Missing ']'";
                        return false;
                    }
                    const std::string_view name = p.substr(j + 2, close - j - 2);
                    if (kindc == ':')
                    {
                        static constexpr std::string_view names[] = { "alnum", "alpha", "blank", "cntrl", "digit",
                                                                       "graph", "lower", "print", "punct", "space",
                                                                       "upper", "xdigit" };
                        if (std::find(std::begin(names), std::end(names), name) == std::end(names))
                        {
                            why = "Unknown character class name";
                            return false;
                        }
                        cls += "[:" + std::string(name) + ":]";
                        prev = -1;
                    }
                    else
                    {
                        if (name.size() != 1)
                        {
                            why = "Unknown collating element";
                            return false;
                        }
                        cls += hex2(name[0]);
                        prev = static_cast<unsigned char>(name[0]);
                    }
                    j = close + 2;
                    continue;
                }
                if (c == '-' && prev >= 0 && j + 1 < n && p[j + 1] != ']')
                {
                    const unsigned char hi = static_cast<unsigned char>(p[j + 1]);
                    if (hi < prev)
                    {
                        why = "Invalid character range";
                        return false;
                    }
                    cls += '-';
                    cls += hex2(static_cast<char>(hi));
                    prev = -1;
                    j += 2;
                    continue;
                }
                cls += c >= 0x80 ? std::string(1, static_cast<char>(c)) : hex2(static_cast<char>(c));
                prev = c;
                ++j;
            }
            cls += ']';
            put_atom(cls);
            i = j + 1;
            continue;
        }
        if (ch == '(')
        {
            opens.push_back(out.size());
            out += '(';
            ++groups;
            atom = false;
            after_rep = false;
            ++i;
            continue;
        }
        if (ch == ')')
        {
            ++i;
            if (opens.empty())
            {
                never = true;
                continue;
            }
            atom_at = opens.back();
            opens.pop_back();
            out += ')';
            atom = true;
            after_rep = false;
            continue;
        }
        if (ch == '|')
        {
            out += '|';
            atom = false;
            after_rep = false;
            ++i;
            continue;
        }
        if (ch == '^' || ch == '$')
        {
            out += ch;
            atom = false;
            after_rep = false;
            ++i;
            continue;
        }
        if (ch == '.')
        {
            put_atom(".");
            ++i;
            continue;
        }
        if (ch == '*' || ch == '+' || ch == '?')
        {
            ++i;
            if (!atom) continue;
            if (after_rep)
            {
                if (ch == '?' && !lazy)
                {
                    out += '?';
                    lazy = true;
                    continue;
                }
                why = "Invalid use of repetition operators";
                return false;
            }
            out += ch;
            after_rep = true;
            lazy = false;
            continue;
        }
        if (ch == '{')
        {
            size_t j = i + 1;
            int64_t lo = -1, hi = -1;
            bool comma = false;
            const auto num = [&](int64_t& v) {
                while (j < n && p[j] >= '0' && p[j] <= '9')
                {
                    v = (v < 0 ? 0 : v) * 10 + (p[j] - '0');
                    if (v > 100000) v = 100000;
                    ++j;
                }
            };
            num(lo);
            if (j < n && p[j] == ',')
            {
                comma = true;
                ++j;
                num(hi);
            }
            if (j >= n || p[j] != '}')
            {
                why = j >= n ? "Missing '}'" : "Invalid contents of {}";
                return false;
            }
            if (lo < 0 && !comma)
            {
                why = "Invalid contents of {}";
                return false;
            }
            if (lo > 255 || hi > 255)
            {
                why = "Maximum repetition in {} larger than 255";
                return false;
            }
            if (lo >= 0 && hi >= 0 && lo > hi)
            {
                why = "Invalid contents of {}";
                return false;
            }
            i = j + 1;
            if (!atom) continue;
            if (after_rep)
            {
                out.insert(atom_at, "(?:");
                out += ')';
            }
            out += '{';
            out += std::to_string(lo < 0 ? 0 : lo);
            if (comma)
            {
                out += ',';
                if (hi >= 0) out += std::to_string(hi);
            }
            out += '}';
            after_rep = true;
            lazy = false;
            continue;
        }
        lit(static_cast<unsigned char>(ch));
        ++i;
    }
    if (!opens.empty())
    {
        why = "Missing ')'";
        return false;
    }
    return true;
}

bool contains(std::string_view hay, std::string_view needle)
{
    return needle.empty() || hay.find(needle) != std::string_view::npos;
}

void fold_into(std::string& out, std::string_view s)
{
    out.assign(s);
    for (char& ch : out)
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + 32);
}

void cmd_argrep(ext_ctx& c)
{
    // The bounds: an index, or "-" and "+" for the array's first and last position.
    struct bound
    {
        int kind;   // 0 an index, 1 the start, 2 the end
        uint64_t idx;
    } b[2]{};
    for (int k = 0; k < 2; ++k)
    {
        const std::string_view s = c.a[2 + k];
        if (s == "-") b[k] = { 1, 0 };
        else if (s == "+") b[k] = { 2, 0 };
        else if (!index_arg(c, s, b[k].idx)) return;
    }
    std::vector<predicate> preds;
    preds.reserve(static_cast<size_t>(c.n - 4));
    bool all = false, withvalues = false, nocase = false;
    uint64_t left = UINT64_MAX;
    for (int i = 4; i < c.n;)
    {
        const std::string_view t = c.a[i];
        pred_kind k{};
        const bool is_pred = (ieq(t, "exact") && ((k = pred_kind::exact), true)) ||
                             (ieq(t, "match") && ((k = pred_kind::match), true)) ||
                             (ieq(t, "glob") && ((k = pred_kind::glob), true)) || (ieq(t, "re") && ((k = pred_kind::re), true));
        if (is_pred)
        {
            if (i + 1 >= c.n) return c.out.syntax();
            if (preds.size() >= 250) return c.out.err("ERR too many predicates, maximum is 250");
            if (k == pred_kind::re && c.a[i + 1].size() > 2048)
                return c.out.err("ERR regular expression is too long, maximum is 2048 bytes");
            preds.emplace_back();
            preds.back().kind = k;
            preds.back().pattern = c.a[i + 1];
            i += 2;
            continue;
        }
        if (ieq(t, "limit"))
        {
            if (i + 1 >= c.n) return c.out.syntax();
            int64_t ll = 0;
            if (!ll_arg(c, c.a[i + 1], ll)) return;
            if (ll <= 0) return c.out.err("ERR LIMIT must be positive");
            left = static_cast<uint64_t>(ll);
            i += 2;
            continue;
        }
        if (ieq(t, "withvalues")) withvalues = true;
        else if (ieq(t, "nocase")) nocase = true;
        else if (ieq(t, "and")) all = true;
        else if (ieq(t, "or")) all = false;
        else return c.out.syntax();
        ++i;
    }
    if (preds.empty()) return c.out.syntax();
    for (predicate& pr : preds)
    {
        if (nocase && pr.kind != pred_kind::re) fold_into(pr.folded, pr.pattern);
        if (pr.kind != pred_kind::re) continue;
        if (pr.pattern.empty()) return c.out.err("ERR regular expression is empty");
        std::string re, why;
        int refs = -1, groups = 0;
        if (!tre_translate(pr.pattern, re, why, refs, groups, pr.never))
            return c.out.err("ERR invalid regular expression: " + why);
        if (refs > groups) return c.out.err("ERR invalid regular expression: Invalid back reference");
        if (!pr.rx.compile(re, why, socketley::regex::syntax::re2, true, nocase))
            return c.out.err("ERR invalid regular expression: Invalid regexp");
        if (refs >= 0) return c.out.err("ERR regular expression backreferences are not supported");
    }
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    if (!a || a->count == 0) return c.out.arr(0);
    const uint64_t last = a->len() - 1;
    const auto at = [&](const bound& x) { return x.kind == 1 ? 0 : x.kind == 2 ? last : x.idx; };
    std::string folded;
    const auto test = [&](const predicate& pr, std::string_view v) {
        switch (pr.kind)
        {
            case pred_kind::exact: return nocase ? folded == pr.folded : v == pr.pattern;
            case pred_kind::match: return nocase ? contains(folded, pr.folded) : contains(v, pr.pattern);
            case pred_kind::glob: return nocase ? socketley::glob_match(pr.folded, folded) : socketley::glob_match(pr.pattern, v);
            case pred_kind::re: return !pr.never && pr.rx.matches(v);
        }
        return false;
    };
    deferred d(c.out.r3);
    a->walk(at(b[0]), at(b[1]), [&](uint64_t idx, cell v) {
        char buf[64];
        const std::string_view t = text_of(v, buf);
        if (nocase) fold_into(folded, t);
        bool hit = all;
        for (const predicate& pr : preds)
            if (test(pr, t) != all)
            {
                hit = !all;
                break;
            }
        if (!hit) return true;
        if (withvalues) d.out.arr(2);
        unsigned_reply(d.out, idx);
        if (withvalues) value_reply(d.out, v);
        ++d.n;
        return --left > 0;
    });
    d.finish(c.out);
}

// ─── AROP ───────────────────────────────────────────────────────────────────

// A long double as Redis's strtold-based reader takes one: no leading space, all of it read, no overflow, no NaN.
bool str2ld(std::string_view s, long double& out)
{
    if (s.empty() || s.size() >= 5 * 1024) return false;
    const std::string z(s);
    if (std::isspace(static_cast<unsigned char>(z[0]))) return false;
    char* end = nullptr;
    errno = 0;
    const long double v = std::strtold(z.c_str(), &end);
    if (*end != '\0' || static_cast<size_t>(end - z.c_str()) != s.size()) return false;
    if (errno == ERANGE && (std::isinf(v) || v == 0)) return false;
    if (errno == EINVAL || std::isnan(v)) return false;
    out = v;
    return true;
}

void cmd_arop(ext_ctx& c)
{
    uint64_t start = 0, end = 0;
    if (!index_arg(c, c.a[2], start) || !index_arg(c, c.a[3], end)) return;
    enum op_t { sum, mn, mx, band, bor, bxor, match, used };
    const std::string_view o = c.a[4];
    op_t op;
    if (ieq(o, "sum")) op = sum;
    else if (ieq(o, "min")) op = mn;
    else if (ieq(o, "max")) op = mx;
    else if (ieq(o, "and")) op = band;
    else if (ieq(o, "or")) op = bor;
    else if (ieq(o, "xor")) op = bxor;
    else if (ieq(o, "match")) op = match;
    else if (ieq(o, "used")) op = used;
    else return c.out.err("ERR unknown operation");
    if (op == match && c.n != 6) return c.out.err("ERR MATCH requires a value argument");
    if (op != match && c.n != 5) return c.out.arity("arop");
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (!a && !wrong) return op == match || op == used ? c.out.integer(0) : c.out.null();
    if (wrong) return c.out.wrongtype();
    const std::string_view target = op == match ? c.a[5] : std::string_view{};
    long double acc = 0;
    int64_t bits = 0;
    int64_t hits = 0;
    bool seen = false;
    a->walk(start, end, [&](uint64_t, cell v) {
        if (op == used)
        {
            ++hits;
            return true;
        }
        char buf[64];
        if (op == match)
        {
            if (text_of(v, buf) == target) ++hits;
            return true;
        }
        long double num = 0;
        bool is_int = false;
        int64_t iv = 0;
        if (tag(v) == tag_int)
        {
            iv = cell_int(v);
            num = static_cast<long double>(iv);
            is_int = true;
        }
        else if (tag(v) == tag_float)
            num = static_cast<long double>(cell_float(v));
        else
        {
            const std::string_view t = text_of(v, buf);
            if (str2ll(t, iv))
            {
                num = static_cast<long double>(iv);
                is_int = true;
            }
            else if (!str2ld(t, num))
                return true;
        }
        if (op == band || op == bor || op == bxor)
        {
            if (!is_int)
            {
                if (std::isnan(num) || num < static_cast<long double>(INT64_MIN) ||
                    num > static_cast<long double>(INT64_MAX))
                    return true;
                iv = static_cast<int64_t>(num);
            }
            if (!seen) bits = iv;
            else if (op == band) bits &= iv;
            else if (op == bor) bits |= iv;
            else bits ^= iv;
            seen = true;
            return true;
        }
        if (!seen) acc = num;
        else if (op == sum) acc += num;
        else if (op == mn && num < acc) acc = num;
        else if (op == mx && num > acc) acc = num;
        seen = true;
        return true;
    });
    if (op == match || op == used) return c.out.integer(hits);
    if (!seen) return c.out.null();
    if (op == band || op == bor || op == bxor) return c.out.integer(bits);
    char buf[128];
    int n = 0;
    if (std::isinf(acc)) n = std::snprintf(buf, sizeof buf, "%s", acc > 0 ? "inf" : "-inf");
    else if (std::isnan(acc)) n = std::snprintf(buf, sizeof buf, "nan");
    else n = std::snprintf(buf, sizeof buf, "%.17Lg", acc);
    c.out.bulk({ buf, static_cast<size_t>(n) });
}

// ─── the insert cursor and rings ────────────────────────────────────────────

void cmd_arinsert(ext_ctx& c)
{
    array_value* a = for_write(c, growth_of(c, 2, 1));
    if (!a) return;
    const auto nv = static_cast<uint64_t>(c.n - 2);
    uint64_t first = 0;
    if (a->ins != no_insert)
    {
        if (a->ins >= UINT64_MAX - 1) return c.out.err("ERR insert index overflow");
        first = a->ins + 1;
    }
    const uint64_t last = first + nv - 1;
    if (last < first || last == UINT64_MAX) return c.out.err("ERR insert index overflow");
    c.st.ext_change(c.a[1], *a, [&](ext_object&) {
        if (nv > 1) a->pre_promote(first, last);
        for (int i = 2; i < c.n; ++i) a->set(first + static_cast<uint64_t>(i - 2), encode(c.a[i]));
        a->ins = last;
    });
    c.notify('a', "arinsert", c.a[1]);
    c.repl();
    unsigned_reply(c.out, a->ins);
}

inline uint64_t next_cursor(const array_value& a) { return a.ins == no_insert ? 0 : a.ins + 1; }

void cmd_arring(ext_ctx& c)
{
    int64_t ll = 0;
    if (!ll_arg(c, c.a[2], ll, "invalid size")) return;
    if (ll <= 0) return c.out.err("ERR size must be positive");
    const auto size = static_cast<uint64_t>(ll);
    array_value* a = for_write(c, growth_of(c, 3, 1));
    if (!a) return;
    uint64_t cursor = 0;
    c.st.ext_change(c.a[1], *a, [&](ext_object&) {
        // A ring whose size changed, or that grows after it wrapped, rebuilt first from its newest unbroken run of
        // values, oldest at index 0.
        const uint64_t span = a->len();
        uint64_t keep = 0;
        if (span > 0)
        {
            if (size < span) keep = size;
            else if (size > span && a->ins != no_insert && next_cursor(*a) < span) keep = span;
        }
        if (keep > 0)
        {
            array_value fresh(settings(c.xs()));
            const uint64_t anchor = a->ins == no_insert ? span - 1 : a->ins % span;
            uint64_t kept = 0, src = anchor;
            while (kept < keep && a->get(src))
            {
                ++kept;
                src = src == 0 ? span - 1 : src - 1;
            }
            if (++src == span) src = 0;
            for (uint64_t dst = 0; dst < kept; ++dst)
            {
                fresh.set(dst, copy_cell(a->get(src)));
                if (++src == span) src = 0;
            }
            if (kept) fresh.ins = kept - 1;
            a->take(fresh);
        }
        for (int i = 3; i < c.n; ++i)
        {
            cursor = next_cursor(*a);
            if (cursor >= size) cursor %= size;
            a->set(cursor, encode(c.a[i]));
            a->ins = cursor;
        }
    });
    c.notify('a', "arring", c.a[1]);
    c.repl();
    unsigned_reply(c.out, cursor);
}

void cmd_arnext(ext_ctx& c)
{
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    if (!a || a->ins == no_insert) return c.out.integer(0);
    if (a->ins == UINT64_MAX - 1) return c.out.null();
    unsigned_reply(c.out, a->ins + 1);
}

void cmd_arseek(ext_ctx& c)
{
    uint64_t idx = 0;
    if (!parse_index(c.a[2], idx, true)) return c.out.err("ERR invalid array index");
    bool wrong = false;
    array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    if (!a) return c.out.integer(0);
    a->ins = idx == 0 ? no_insert : idx - 1;
    c.notify('a', "arseek", c.a[1]);
    c.repl();
    c.out.integer(1);
}

void cmd_arlastitems(ext_ctx& c)
{
    int64_t want = 0;
    if (!ll_arg(c, c.a[2], want, "invalid COUNT")) return;
    if (want <= 0) return c.out.arr(0);
    bool rev = false;
    if (c.n == 4)
    {
        if (!ieq(c.a[3], "rev")) return c.out.syntax();
        rev = true;
    }
    else if (c.n != 3)
        return c.out.arity("arlastitems");
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    if (!a) return c.out.arr(0);
    const uint64_t span = a->len();
    const uint64_t n = std::min(static_cast<uint64_t>(want), span);
    if (n > a->count && n > reply_cap) return c.out.err("ERR count exceeds maximum of 1000000 items");
    if (n == 0) return c.out.arr(0);
    const uint64_t anchor = a->ins == no_insert || a->ins >= span ? span - 1 : a->ins;
    std::vector<cell> got(static_cast<size_t>(n));
    uint64_t at = anchor;
    for (uint64_t k = 0; k < n; ++k)
    {
        got[static_cast<size_t>(k)] = a->get(at);
        at = at == 0 ? span - 1 : at - 1;
    }
    c.out.arr(static_cast<size_t>(n));
    if (rev)
        for (const cell v : got) value_reply(c.out, v);
    else
        for (size_t k = got.size(); k-- > 0;) value_reply(c.out, got[k]);
}

void cmd_arinfo(ext_ctx& c)
{
    bool full = false;
    if (c.n > 2)
    {
        if (c.n == 3 && ieq(c.a[2], "full")) full = true;
        else return c.out.syntax();
    }
    bool wrong = false;
    const array_value* a = lookup(c, wrong);
    if (wrong) return c.out.wrongtype();
    if (!a) return c.out.err("ERR no such key");
    uint64_t dense = 0, sparse = 0, wins = 0, filled = 0, caps = 0;
    if (full)
        a->each_slice([&](const slice& s) {
            if (s.dense)
            {
                ++dense;
                wins += s.win;
                filled += s.count;
            }
            else
            {
                ++sparse;
                caps += s.cap;
            }
        });
    c.out.map(full ? 12 : 7);
    c.out.bulk("count");
    unsigned_reply(c.out, a->count);
    c.out.bulk("len");
    unsigned_reply(c.out, a->len());
    c.out.bulk("next-insert-index");
    if (a->ins == no_insert || a->ins == UINT64_MAX - 1) c.out.integer(0);
    else unsigned_reply(c.out, a->ins + 1);
    c.out.bulk("slices");
    c.out.integer(static_cast<int64_t>(a->slices));
    c.out.bulk("directory-size");
    c.out.integer(a->super ? a->sdir_cap : static_cast<int64_t>(a->dir_n));
    c.out.bulk("super-dir-entries");
    c.out.integer(a->super ? static_cast<int64_t>(a->sdir.size()) : 0);
    c.out.bulk("slice-size");
    c.out.integer(a->S);
    if (!full) return;
    c.out.bulk("dense-slices");
    c.out.integer(static_cast<int64_t>(dense));
    c.out.bulk("sparse-slices");
    c.out.integer(static_cast<int64_t>(sparse));
    c.out.bulk("avg-dense-size");
    c.out.dbl(dense ? static_cast<double>(wins) / static_cast<double>(dense) : 0.0);
    c.out.bulk("avg-dense-fill");
    c.out.dbl(wins ? static_cast<double>(filled) / static_cast<double>(wins) : 0.0);
    c.out.bulk("avg-sparse-size");
    c.out.dbl(sparse ? static_cast<double>(caps) / static_cast<double>(sparse) : 0.0);
}

constexpr ext_cmd cmds[] = {
    {"arget", cmd_arget, 0},
    {"armget", cmd_armget, 0},
    {"arset", cmd_arset, xf_write},
    {"armset", cmd_armset, xf_write},
    {"ardel", cmd_ardel, xf_write},
    {"ardelrange", cmd_ardelrange, xf_write},
    {"arlen", cmd_arlen, 0},
    {"arcount", cmd_arcount, 0},
    {"argetrange", cmd_argetrange, 0},
    {"arscan", cmd_arscan, 0},
    {"argrep", cmd_argrep, 0},
    {"arop", cmd_arop, 0},
    {"arinsert", cmd_arinsert, xf_write},
    {"arring", cmd_arring, xf_write},
    {"arnext", cmd_arnext, 0},
    {"arseek", cmd_arseek, xf_write},
    {"arlastitems", cmd_arlastitems, 0},
    {"arinfo", cmd_arinfo, 0},
};

// The settings one CONFIG SET is checking, each as the parameters before it in the same command left it.
thread_local ar_settings staged;

}   // namespace

ext_family ext_family_array()
{
    return { cmds, std::size(cmds) };
}

void cache_array_config_begin(ext_state& x)
{
    staged = settings(x);
}

bool cache_array_config(ext_state& x, std::string_view name, std::string_view value, std::string& why, bool apply)
{
    const bool slice_p = name == "array-slice-size", kmax_p = name == "array-sparse-kmax",
               kmin_p = name == "array-sparse-kmin";
    if (!slice_p && !kmax_p && !kmin_p) return false;
    why.clear();
    int64_t v = 0;
    if (!str2ll(value, v))
    {
        why = "argument couldn't be parsed into an integer";
        return true;
    }
    const int64_t lo = slice_p ? 256 : 0, hi = slice_p ? 65536 : 256;
    if (v < lo || v > hi)
    {
        why = "argument must be between " + std::to_string(lo) + " and " + std::to_string(hi) + " inclusive";
        return true;
    }
    const auto u = static_cast<uint32_t>(v);
    ar_settings& target = apply ? settings(x) : staged;
    if (!apply)
    {
        if (slice_p && (u & (u - 1)) != 0) why = "array-slice-size must be a power of two";
        else if (kmax_p && u > 0 && u <= staged.kmin)
            why = "array-sparse-kmax must be greater than array-sparse-kmin when non-zero";
        else if (kmin_p && staged.kmax > 0 && u >= staged.kmax)
            why = "array-sparse-kmin must be less than array-sparse-kmax";
        if (!why.empty()) return true;
    }
    (slice_p ? target.slice : kmax_p ? target.kmax : target.kmin) = u;
    return true;
}
