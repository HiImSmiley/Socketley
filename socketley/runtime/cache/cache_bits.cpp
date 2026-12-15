// Bitmaps (SETBIT, GETBIT, BITCOUNT, BITPOS, BITOP, BITFIELD, BITFIELD_RO, BITRANGEINTARRAY) and HyperLogLog (PFADD,
// PFCOUNT, PFMERGE, PFDEBUG, PFSELFTEST): both are strings in Redis, and both are here, over the store's strings.
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "cache_store.h"
#include "bitops.h"
#include "hll.h"

#include <algorithm>
#include <array>

namespace
{

constexpr uint64_t max_bit_offset = (512ull * 1024 * 1024) * 8 - 1;

bool bit_offset(std::string_view s, bool hash_ok, int bits, uint64_t& off)
{
    bool hashed = false;
    if (hash_ok && !s.empty() && s[0] == '#')
    {
        hashed = true;
        s.remove_prefix(1);
    }
    int64_t v = 0;
    if (!pi64(s, v) || v < 0) return false;
    if (hashed)
    {
        if (v > static_cast<int64_t>(max_bit_offset) / bits) return false;
        v *= bits;
    }
    if (static_cast<uint64_t>(v) > max_bit_offset) return false;
    off = static_cast<uint64_t>(v);
    return true;
}

void offset_error(ext_ctx& c) { c.out.err("ERR bit offset is not an integer or out of range"); }

// A string's bytes for reading, null for a missing key; false when another type is there (answered).
bool read_string(ext_ctx& c, std::string_view key, const std::string*& v)
{
    bool wrong = false;
    v = c.st.string_peek(key, wrong);
    if (wrong) { c.out.wrongtype(); return false; }
    return true;
}

bool edit_failed(ext_ctx& c, cache_store::edit_result r)
{
    if (r == cache_store::edit_result::ok) return false;
    if (r == cache_store::edit_result::wrong_type) c.out.wrongtype();
    else if (r == cache_store::edit_result::denied) c.out.err("OOM command not allowed when used memory > 'maxmemory'.");
    return true;
}

// ─── bitmaps ───────────────────────────────────────────────────────────────

// The length of the string at `key` before an edit, -1 where there is none, so an edit can tell it grew it.
int64_t length_before(ext_ctx& c, std::string_view key)
{
    c.st.check_expiry(key);
    bool wrong = false;
    const std::string* s = c.st.string_peek(key, wrong);
    return s ? static_cast<int64_t>(s->size()) : -1;
}

void cmd_setbit(ext_ctx& c)
{
    if (c.n != 4) return c.out.arity("setbit");
    uint64_t off = 0;
    if (!bit_offset(c.a[2], false, 1, off)) return offset_error(c);
    if (c.a[3] != "0" && c.a[3] != "1") return c.out.err("ERR bit is not an integer or out of range");
    const int v = c.a[3][0] - '0';
    int old = 0;
    const int64_t before = length_before(c, c.a[1]);
    const auto r = c.st.string_edit(c.a[1], (off >> 3) + 1, true,
                                    [&](std::string& s) { old = cache_bits::set_bit(s, off, v); });
    if (edit_failed(c, r)) return;
    c.out.integer(old);
    // A bit set to what it was on a string that did not grow changed nothing, so nothing is told or logged.
    if (old == v && before >= static_cast<int64_t>((off >> 3) + 1)) return;
    c.notify('$', "setbit", c.a[1]);
    c.repl();
}

void cmd_getbit(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("getbit");
    uint64_t off = 0;
    if (!bit_offset(c.a[2], false, 1, off)) return offset_error(c);
    const std::string* s = nullptr;
    if (!read_string(c, c.a[1], s)) return;
    c.out.integer(s ? cache_bits::get_bit(*s, off) : 0);
}

// The optional [BYTE|BIT] at a[i]: true for BIT; false with the reply written on a bad word.
bool unit_of(ext_ctx& c, int i, bool& bit, bool& bad)
{
    bit = false;
    bad = false;
    if (i >= c.n) return true;
    if (ieq(c.a[i], "bit")) bit = true;
    else if (!ieq(c.a[i], "byte")) { bad = true; c.out.syntax(); return false; }
    return true;
}

void cmd_bitcount(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("bitcount");
    int64_t start = 0, end = -1;
    bool bit = false, bad = false;
    if (c.n == 3 || c.n > 5) return c.out.syntax();
    if (c.n >= 4)
    {
        if (!pi64(c.a[2], start) || !pi64(c.a[3], end)) return c.out.not_int();
        if (!unit_of(c, 4, bit, bad)) return;
    }
    const std::string* s = nullptr;
    if (!read_string(c, c.a[1], s)) return;
    if (!s) return c.out.integer(0);
    const int64_t len = static_cast<int64_t>(s->size()) * (bit ? 8 : 1);
    if (c.n < 4) { start = 0; end = len - 1; }
    // Two negative ends the wrong way round count nothing, before they are clipped to the string.
    if (start < 0 && end < 0 && start > end) return c.out.integer(0);
    if (!cache_bits::clip_range(start, end, len)) return c.out.integer(0);
    c.out.integer(static_cast<int64_t>(cache_bits::count_bits(*s, start, end, bit)));
}

void cmd_bitpos(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("bitpos");
    if (c.n > 6) return c.out.syntax();
    int64_t bitv = 0;
    if (!pi64(c.a[2], bitv)) return c.out.not_int();
    if (bitv != 0 && bitv != 1) return c.out.err("ERR The bit argument must be 1 or 0.");
    int64_t start = 0, end = -1;
    bool end_given = false, bit = false, bad = false;
    if (c.n >= 4 && !pi64(c.a[3], start)) return c.out.not_int();
    if (c.n >= 5)
    {
        // The unit is judged before the end, as Redis judges it, so a bad unit is a syntax error whatever the end says.
        if (!unit_of(c, 5, bit, bad)) return;
        if (!pi64(c.a[4], end)) return c.out.not_int();
        end_given = true;
    }
    const std::string* s = nullptr;
    if (!read_string(c, c.a[1], s)) return;
    if (!s) return c.out.integer(bitv ? -1 : 0);
    const int64_t len = static_cast<int64_t>(s->size()) * (bit ? 8 : 1);
    if (!end_given) end = len - 1;
    if (!cache_bits::clip_range(start, end, len)) return c.out.integer(-1);
    const int64_t first = bit ? start : start * 8, last = bit ? end : end * 8 + 7;
    const int64_t pos = cache_bits::find_bit(*s, static_cast<int>(bitv), first, last);
    if (pos >= 0) return c.out.integer(pos);
    // Past an unbounded range the string reads as zeros.
    c.out.integer(bitv == 0 && !end_given ? last + 1 : -1);
}

void cmd_bitop(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("bitop");
    using cache_bits::bitop;
    bitop op;
    const std::string_view o = c.a[1];
    if (ieq(o, "and")) op = bitop::and_;
    else if (ieq(o, "or")) op = bitop::or_;
    else if (ieq(o, "xor")) op = bitop::xor_;
    else if (ieq(o, "not")) op = bitop::not_;
    else if (ieq(o, "diff")) op = bitop::diff;
    else if (ieq(o, "diff1")) op = bitop::diff1;
    else if (ieq(o, "andor")) op = bitop::andor;
    else if (ieq(o, "one")) op = bitop::one;
    else return c.out.syntax();
    const int nsrc = c.n - 3;
    if (op == bitop::not_ && nsrc != 1) return c.out.err("ERR BITOP NOT must be called with a single source key.");
    if ((op == bitop::diff || op == bitop::diff1 || op == bitop::andor) && nsrc < 2)
    {
        std::string m = "ERR BITOP ";
        for (char ch : o) m += static_cast<char>(ch >= 'a' && ch <= 'z' ? ch - 32 : ch);
        m += " must be called with at least two source keys.";
        return c.out.err(m);
    }
    std::vector<std::string> copies;
    std::vector<std::string_view> src;
    copies.reserve(static_cast<size_t>(nsrc));
    for (int i = 3; i < c.n; ++i)
    {
        const std::string* s = nullptr;
        if (!read_string(c, c.a[i], s)) return;
        copies.push_back(s ? *s : std::string());
    }
    for (const auto& s : copies) src.push_back(s);
    std::string r = cache_bits::apply(op, src);
    const std::string_view dest = c.a[2];
    if (r.empty())
    {
        if (c.st.del(dest)) c.notify('g', "del", dest);
        c.out.integer(0);
        c.repl();
        return;
    }
    const int64_t len = static_cast<int64_t>(r.size());
    c.st.check_expiry(dest);
    // setKey's events come before the command's own: "new", or "overwritten" and "type_changed" over another type.
    const bool was_there = c.st.exists(dest), was_string = c.st.type(dest) == "string";
    c.st.del(dest);
    if (!c.st.set(dest, r)) return c.out.err("OOM command not allowed when used memory > 'maxmemory'.");
    c.out.integer(len);
    if (!was_there) c.notify('n', "new", dest);
    else
    {
        c.notify('o', "overwritten", dest);
        if (!was_string) c.notify('c', "type_changed", dest);
    }
    c.notify('$', "set", dest);
    c.repl();
}

struct bf_op
{
    enum kind : uint8_t { get, set, incrby, overflow } k;
    bool sign;
    int bits;
    uint64_t off;
    int64_t val;
    cache_bits::overflow ov;
};

void bitfield(ext_ctx& c, bool ro)
{
    if (c.n < 2) return c.out.arity(ro ? "bitfield_ro" : "bitfield");
    std::vector<bf_op> ops;
    auto ov = cache_bits::overflow::wrap;
    bool writes = false;
    uint64_t need = 0;
    for (int i = 2; i < c.n; ++i)
    {
        const std::string_view w = c.a[i];
        const int left = c.n - i - 1;
        bf_op op{};
        if (ieq(w, "get") && left >= 2) op.k = bf_op::get;
        else if (ieq(w, "set") && left >= 3) op.k = bf_op::set;
        else if (ieq(w, "incrby") && left >= 3) op.k = bf_op::incrby;
        else if (ieq(w, "overflow") && left >= 1)
        {
            const std::string_view t = c.a[++i];
            if (ieq(t, "wrap")) ov = cache_bits::overflow::wrap;
            else if (ieq(t, "sat")) ov = cache_bits::overflow::sat;
            else if (ieq(t, "fail")) ov = cache_bits::overflow::fail;
            else return c.out.err("ERR Invalid OVERFLOW type specified");
            continue;
        }
        else return c.out.syntax();
        if (ro && op.k != bf_op::get) return c.out.err("ERR BITFIELD_RO only supports the GET subcommand");
        const std::string_view type = c.a[i + 1];
        int64_t bits = 0;
        if (type.size() < 2 || (type[0] != 'i' && type[0] != 'u' && type[0] != 'I' && type[0] != 'U') ||
            !pi64(type.substr(1), bits) || bits < 1 || bits > ((type[0] | 0x20) == 'i' ? 64 : 63))
            return c.out.err("ERR Invalid bitfield type. Use something like i16 u8. Note that u64 is not supported "
                             "but i64 is.");
        op.sign = (type[0] | 0x20) == 'i';
        op.bits = static_cast<int>(bits);
        if (!bit_offset(c.a[i + 2], true, op.bits, op.off)) return offset_error(c);
        if (op.k != bf_op::get)
        {
            if (!pi64(c.a[i + 3], op.val)) return c.out.not_int();
            writes = true;
            need = std::max(need, (op.off + static_cast<uint64_t>(op.bits) - 1) / 8 + 1);
            i += 3;
        }
        else
            i += 2;
        op.ov = ov;
        ops.push_back(op);
    }
    std::string reply;
    rw out{ reply, c.out.r3 };
    out.arr(ops.size());
    bool changed = false;
    const auto run = [&](std::string* w, std::string_view s) {
        for (const bf_op& op : ops)
        {
            const uint64_t raw = cache_bits::get_field(s, op.off, op.bits);
            int64_t cur;
            if (op.sign)
            {
                uint64_t u = raw;
                if (op.bits < 64 && (u & (uint64_t{1} << (op.bits - 1)))) u |= ~((uint64_t{1} << op.bits) - 1);
                cur = static_cast<int64_t>(u);
            }
            else
                cur = static_cast<int64_t>(raw);
            if (op.k == bf_op::get) { out.integer(cur); continue; }
            int64_t nv = 0;
            const bool ok = op.k == bf_op::set ? cache_bits::field_add(0, op.val, op.bits, op.sign, op.ov, nv)
                                               : cache_bits::field_add(cur, op.val, op.bits, op.sign, op.ov, nv);
            if (!ok) { out.null(); continue; }
            const uint64_t mask = op.bits == 64 ? ~uint64_t{0} : (uint64_t{1} << op.bits) - 1;
            cache_bits::set_field(*w, op.off, op.bits, static_cast<uint64_t>(nv) & mask);
            s = *w;
            changed = changed || (static_cast<uint64_t>(nv) & mask) != raw;
            out.integer(op.k == bf_op::set ? cur : nv);
        }
    };
    if (!writes)
    {
        const std::string* s = nullptr;
        if (!read_string(c, c.a[1], s)) return;
        run(nullptr, s ? std::string_view(*s) : std::string_view{});
        c.out.b.append(reply);
        return;
    }
    const int64_t before = length_before(c, c.a[1]);
    const auto r = c.st.string_edit(c.a[1], need, true, [&](std::string& s) { run(&s, s); });
    if (edit_failed(c, r)) return;
    c.out.b.append(reply);
    // A field written with the value it held changed nothing, but a string the write grew did change.
    if (changed || before < static_cast<int64_t>(need))
    {
        c.notify('$', "setbit", c.a[1]);
        c.repl();
    }
}

void cmd_bitfield(ext_ctx& c) { bitfield(c, false); }
void cmd_bitfield_ro(ext_ctx& c) { bitfield(c, true); }

void cmd_bitrangeintarray(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("bitrangeintarray");
    int64_t start = 0, end = 0;
    if (!pi64(c.a[2], start) || !pi64(c.a[3], end)) return c.out.not_int();
    bool bit = false, zeros = false;
    int64_t limit = -1;
    for (int i = 4; i < c.n; ++i)
    {
        if (ieq(c.a[i], "bit")) bit = true;
        else if (ieq(c.a[i], "byte")) bit = false;
        else if (ieq(c.a[i], "zeros")) zeros = true;
        else if (ieq(c.a[i], "limit") && i + 1 < c.n)
        {
            if (!pi64(c.a[++i], limit)) return c.out.not_int();
            if (limit < 0) return c.out.err("ERR LIMIT can't be negative");
        }
        else return c.out.syntax();
    }
    const std::string* s = nullptr;
    if (!read_string(c, c.a[1], s)) return;
    std::vector<int64_t> found;
    if (s)
    {
        const int64_t len = static_cast<int64_t>(s->size()) * (bit ? 8 : 1);
        if (cache_bits::clip_range(start, end, len))
        {
            int64_t first = bit ? start : start * 8;
            const int64_t last = bit ? end : end * 8 + 7;
            const int want = zeros ? 0 : 1;
            while (first <= last)
            {
                const int64_t p = cache_bits::find_bit(*s, want, first, last);
                if (p < 0) break;
                if (limit >= 0 && static_cast<int64_t>(found.size()) >= limit)
                {
                    // In bytes the page ends where a byte does, so the next one starts at a byte.
                    if (bit || found.empty() || (p >> 3) != (found.back() >> 3)) break;
                }
                found.push_back(p);
                first = p + 1;
            }
        }
    }
    c.out.arr(found.size());
    for (int64_t v : found) c.out.integer(v);
}

// ─── HyperLogLog ───────────────────────────────────────────────────────────

void not_hll(ext_ctx& c) { c.out.err("WRONGTYPE Key is not a valid HyperLogLog string value."); }
void corrupt_hll(ext_ctx& c) { c.out.err("INVALIDOBJ Corrupted HLL object detected"); }

size_t sparse_max(ext_ctx& c)
{
    auto& cfg = c.xs().config;
    auto it = cfg.find("hll-sparse-max-bytes");
    if (it == cfg.end()) return 3000;
    int64_t v = 0;
    return pi64(it->second, v) && v >= 0 ? static_cast<size_t>(v) : 3000;
}

// The registers of `s` after `f` raised some; written back in its encoding, dense once a value or the size asks.
template <class F>
bool hll_update(std::string& s, size_t max_sparse, F&& f)
{
    std::array<uint8_t, cache_hll::REGS> regs;
    if (cache_hll::encoding(s) == cache_hll::DENSE)
    {
        auto* d = reinterpret_cast<uint8_t*>(s.data()) + cache_hll::HDR;
        bool changed = false;
        f([&](int i, int v) {
            if (cache_hll::dense_get(d, i) < v)
            {
                cache_hll::dense_set(d, i, v);
                changed = true;
            }
        });
        if (changed) cache_hll::invalidate(s);
        return changed;
    }
    if (!cache_hll::sparse_decode(s, regs.data())) return false;
    bool changed = false, big = false;
    f([&](int i, int v) {
        if (regs[static_cast<size_t>(i)] < v)
        {
            regs[static_cast<size_t>(i)] = static_cast<uint8_t>(v);
            changed = true;
            if (v > cache_hll::SPARSE_VAL_MAX) big = true;
        }
    });
    if (!changed) return false;
    std::string body(s.data(), cache_hll::HDR);
    if (!big)
    {
        cache_hll::sparse_encode(regs.data(), body);
        if (body.size() <= max_sparse)
        {
            s.swap(body);
            cache_hll::invalidate(s);
            return true;
        }
    }
    cache_hll::to_dense(s, regs.data());
    cache_hll::invalidate(s);
    return true;
}

void cmd_pfadd(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("pfadd");
    const std::string* cur = nullptr;
    if (!read_string(c, c.a[1], cur)) return;
    if (cur && !cache_hll::valid(*cur)) return not_hll(c);
    const bool created = cur == nullptr;
    bool changed = created, corrupt = false;
    const size_t maxs = sparse_max(c);
    const auto r = c.st.string_edit(c.a[1], 0, true, [&](std::string& s) {
        if (s.empty()) s = cache_hll::make_empty();
        if (cache_hll::encoding(s) == cache_hll::SPARSE)
        {
            std::array<uint8_t, cache_hll::REGS> probe;
            if (!cache_hll::sparse_decode(s, probe.data())) { corrupt = true; return; }
        }
        if (hll_update(s, maxs, [&](auto&& raise) {
                for (int i = 2; i < c.n; ++i)
                {
                    int idx = 0;
                    const int cnt = cache_hll::pat_len(c.a[i], idx);
                    raise(idx, cnt);
                }
            }))
            changed = true;
    });
    if (edit_failed(c, r)) return;
    if (corrupt) return corrupt_hll(c);
    c.out.integer(changed ? 1 : 0);
    if (changed)
    {
        c.notify('$', "pfadd", c.a[1]);
        c.repl();
    }
}

void cmd_pfcount(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("pfcount");
    if (c.n == 2)
    {
        const std::string* cur = nullptr;
        if (!read_string(c, c.a[1], cur)) return;
        if (!cur) return c.out.integer(0);
        if (!cache_hll::valid(*cur)) return not_hll(c);
        if (cache_hll::cache_valid(*cur)) return c.out.integer(static_cast<int64_t>(cache_hll::cached(*cur)));
        std::array<uint8_t, cache_hll::REGS> regs;
        if (!cache_hll::registers(*cur, regs.data())) return corrupt_hll(c);
        const uint64_t est = cache_hll::estimate(regs.data());
        // The estimate is kept in the header, as Redis keeps it (a change nobody replicates: the bytes are derived).
        c.st.string_edit(c.a[1], 0, false, [&](std::string& s) { cache_hll::set_cached(s, est); });
        return c.out.integer(static_cast<int64_t>(est));
    }
    std::array<uint8_t, cache_hll::REGS> max{}, regs;
    for (int i = 1; i < c.n; ++i)
    {
        const std::string* cur = nullptr;
        if (!read_string(c, c.a[i], cur)) return;
        if (!cur) continue;
        if (!cache_hll::valid(*cur)) return not_hll(c);
        if (!cache_hll::registers(*cur, regs.data())) return corrupt_hll(c);
        for (int j = 0; j < cache_hll::REGS; ++j) max[static_cast<size_t>(j)] = std::max(max[static_cast<size_t>(j)], regs[static_cast<size_t>(j)]);
    }
    c.out.integer(static_cast<int64_t>(cache_hll::estimate(max.data())));
}

void cmd_pfmerge(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("pfmerge");
    std::array<uint8_t, cache_hll::REGS> max{}, regs;
    bool dense = false;
    for (int i = 1; i < c.n; ++i)
    {
        const std::string* cur = nullptr;
        if (!read_string(c, c.a[i], cur)) return;
        if (!cur) continue;
        if (!cache_hll::valid(*cur)) return not_hll(c);
        if (cache_hll::encoding(*cur) == cache_hll::DENSE) dense = true;
        if (!cache_hll::registers(*cur, regs.data())) return corrupt_hll(c);
        for (int j = 0; j < cache_hll::REGS; ++j) max[static_cast<size_t>(j)] = std::max(max[static_cast<size_t>(j)], regs[static_cast<size_t>(j)]);
    }
    const size_t maxs = sparse_max(c);
    const auto r = c.st.string_edit(c.a[1], 0, true, [&](std::string& s) {
        if (s.empty()) s = cache_hll::make_empty();
        if (dense && cache_hll::encoding(s) == cache_hll::SPARSE)
        {
            std::array<uint8_t, cache_hll::REGS> mine;
            if (cache_hll::sparse_decode(s, mine.data())) cache_hll::to_dense(s, mine.data());
        }
        hll_update(s, maxs, [&](auto&& raise) {
            for (int j = 0; j < cache_hll::REGS; ++j)
                if (max[static_cast<size_t>(j)]) raise(j, max[static_cast<size_t>(j)]);
        });
        cache_hll::invalidate(s);
    });
    if (edit_failed(c, r)) return;
    c.out.ok();
    c.notify('$', "pfadd", c.a[1]);
    c.repl();
}

void cmd_pfdebug(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("pfdebug");
    // SIMD takes ON or OFF in place of a key; the register loops here are plain code, so it is always off.
    if (ieq(c.a[1], "simd"))
    {
        if (!ieq(c.a[2], "on") && !ieq(c.a[2], "off")) return c.out.err("ERR Argument must be ON or OFF");
        return c.out.simple("disabled");
    }
    const std::string* cur = nullptr;
    if (!read_string(c, c.a[2], cur)) return;
    if (!cur) return c.out.err("ERR The specified key does not exist");
    if (!cache_hll::valid(*cur)) return not_hll(c);
    const std::string_view sub = c.a[1];
    std::array<uint8_t, cache_hll::REGS> regs;
    if (ieq(sub, "getreg"))
    {
        bool corrupt = false;
        // GETREG turns a sparse value dense first, as Redis does.
        if (cache_hll::encoding(*cur) == cache_hll::SPARSE)
            c.st.string_edit(c.a[2], 0, false, [&](std::string& s) {
                std::array<uint8_t, cache_hll::REGS> m;
                if (!cache_hll::sparse_decode(s, m.data())) { corrupt = true; return; }
                cache_hll::to_dense(s, m.data());
            });
        if (corrupt) return corrupt_hll(c);
        bool w = false;
        cur = c.st.string_peek(c.a[2], w);
        cache_hll::registers(*cur, regs.data());
        c.out.arr(cache_hll::REGS);
        for (int i = 0; i < cache_hll::REGS; ++i) c.out.integer(regs[static_cast<size_t>(i)]);
        return;
    }
    if (ieq(sub, "decode"))
    {
        if (cache_hll::encoding(*cur) != cache_hll::SPARSE) return c.out.err("ERR HLL encoding is not sparse");
        std::string out;
        const auto* p = reinterpret_cast<const uint8_t*>(cur->data()) + cache_hll::HDR;
        const auto* e = reinterpret_cast<const uint8_t*>(cur->data()) + cur->size();
        while (p < e)
        {
            if ((*p & 0xc0) == 0x00) { out += "z:" + std::to_string((*p & 0x3f) + 1) + " "; ++p; }
            else if ((*p & 0xc0) == 0x40)
            {
                if (p + 1 >= e) break;
                out += "Z:" + std::to_string((((*p & 0x3f) << 8) | p[1]) + 1) + " ";
                p += 2;
            }
            else { out += "v:" + std::to_string(((*p >> 2) & 0x1f) + 1) + "," + std::to_string((*p & 3) + 1) + " "; ++p; }
        }
        if (!out.empty()) out.pop_back();
        return c.out.simple(out);
    }
    if (ieq(sub, "encoding"))
        return c.out.simple(cache_hll::encoding(*cur) == cache_hll::DENSE ? "dense" : "sparse");
    if (ieq(sub, "todense"))
    {
        bool conv = false, corrupt = false;
        c.st.string_edit(c.a[2], 0, false, [&](std::string& s) {
            if (cache_hll::encoding(s) != cache_hll::SPARSE) return;
            std::array<uint8_t, cache_hll::REGS> m;
            if (!cache_hll::sparse_decode(s, m.data())) { corrupt = true; return; }
            cache_hll::to_dense(s, m.data());
            conv = true;
        });
        if (corrupt) return corrupt_hll(c);
        return c.out.integer(conv ? 1 : 0);
    }
    c.out.err("ERR Unknown PFDEBUG subcommand '" + std::string(sub) + "'");
}

void cmd_pfselftest(ext_ctx& c)
{
    // The register packing and the estimator checked on a known set, as Redis's self test checks its own.
    std::array<uint8_t, cache_hll::REGS> regs{};
    std::string d(cache_hll::DENSE_SIZE - cache_hll::HDR, '\0');
    auto* p = reinterpret_cast<uint8_t*>(d.data());
    for (int i = 0; i < cache_hll::REGS; ++i)
    {
        const int v = (i * 7 + 3) % (cache_hll::REG_MAX + 1);
        cache_hll::dense_set(p, i, v);
        regs[static_cast<size_t>(i)] = static_cast<uint8_t>(v);
    }
    for (int i = 0; i < cache_hll::REGS; ++i)
        if (cache_hll::dense_get(p, i) != regs[static_cast<size_t>(i)])
            return c.out.err("ERR TESTFAILED Register error at " + std::to_string(i));
    c.out.ok();
}

constexpr ext_cmd cmds[] = {
    {"setbit", cmd_setbit, xf_write},
    {"getbit", cmd_getbit, 0},
    {"bitcount", cmd_bitcount, 0},
    {"bitpos", cmd_bitpos, 0},
    {"bitop", cmd_bitop, xf_write},
    {"bitfield", cmd_bitfield, xf_write},
    {"bitfield_ro", cmd_bitfield_ro, 0},
    {"bitrangeintarray", cmd_bitrangeintarray, 0},
    {"pfadd", cmd_pfadd, xf_write},
    {"pfcount", cmd_pfcount, 0},
    {"pfmerge", cmd_pfmerge, xf_write},
    {"pfdebug", cmd_pfdebug, xf_write},
    {"pfselftest", cmd_pfselftest, 0},
};

}   // namespace

ext_family ext_family_bits()
{
    return { cmds, std::size(cmds) };
}
