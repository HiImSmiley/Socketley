#include "fst.h"

#include <algorithm>
#include <cstring>

namespace socketley::search
{

namespace
{

constexpr std::string_view magic = "SKLFST01";
constexpr size_t footer = 16 + magic.size();
// The longest key a reader follows, which damaged bytes looping back cannot pass.
constexpr size_t max_key = 1u << 16;
// Descents a walk may make beyond the bytes of the keys it gave: a transducer's paths lead to keys, so more than this
// is damage -- a graph of shared nodes whose paths, exponential in its depth, end in no key.
constexpr uint64_t spare_descents = 16 * max_key;

void put_varint(std::string& out, uint64_t v)
{
    while (v >= 0x80)
    {
        out += static_cast<char>(v | 0x80);
        v >>= 7;
    }
    out += static_cast<char>(v);
}

bool get_varint(std::string_view b, size_t& at, uint64_t& v)
{
    v = 0;
    for (int shift = 0; shift < 64; shift += 7)
    {
        if (at >= b.size())
            return false;
        const auto c = static_cast<uint8_t>(b[at++]);
        v |= static_cast<uint64_t>(c & 0x7f) << shift;
        if (!(c & 0x80))
            return true;
    }
    return false;
}

void put_u64(std::string& out, uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        out += static_cast<char>(v >> (8 * i));
}

uint64_t get_u64(std::string_view b, size_t at)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v |= static_cast<uint64_t>(static_cast<uint8_t>(b[at + static_cast<size_t>(i)])) << (8 * i);
    return v;
}

}   // namespace

fst_builder::fst_builder()
{
    m_open.emplace_back();
}

fst_builder::~fst_builder() = default;

uint64_t fst_builder::freeze(const node& n)
{
    std::string s;
    s += static_cast<char>(n.final ? 1 : 0);
    if (n.final)
        put_varint(s, n.final_out);
    put_varint(s, n.next.size());
    for (const transition& t : n.next)
    {
        s += static_cast<char>(t.byte);
        put_varint(s, t.out);
        put_varint(s, t.target);
    }
    if (const auto it = m_written.find(s); it != m_written.end())
        return it->second;
    const uint64_t at = m_bytes.size();
    m_bytes += s;
    m_written.emplace(std::move(s), at);
    return at;
}

void fst_builder::freeze_down_to(size_t depth)
{
    while (m_open.size() > depth + 1)
    {
        const uint64_t at = freeze(m_open.back());
        m_open.pop_back();
        m_open.back().next.back().target = at;
    }
}

bool fst_builder::add(std::string_view key, uint64_t value)
{
    if (m_done || (m_count && key <= m_last) || key.size() > max_key)
        return false;
    size_t prefix = 0;
    while (prefix < key.size() && prefix < m_last.size() && key[prefix] == m_last[prefix])
        ++prefix;
    freeze_down_to(prefix);
    // The shared path keeps the least of the outputs on it; what was over is pushed one node further down.
    for (size_t i = 0; i < prefix; ++i)
    {
        transition& t = m_open[i].next.back();
        const uint64_t common = std::min(t.out, value);
        const uint64_t rest = t.out - common;
        t.out = common;
        value -= common;
        if (rest)
        {
            node& below = m_open[i + 1];
            for (transition& x : below.next)
                x.out += rest;
            if (below.final)
                below.final_out += rest;
        }
    }
    if (prefix == key.size())
    {
        m_open[prefix].final = true;
        m_open[prefix].final_out = value;
    }
    else
    {
        for (size_t i = prefix; i < key.size(); ++i)
        {
            m_open[i].next.push_back({static_cast<uint8_t>(key[i]), i == prefix ? value : 0, 0});
            m_open.emplace_back();
        }
        m_open.back().final = true;
    }
    m_last.assign(key);
    ++m_count;
    return true;
}

std::string fst_builder::finish()
{
    if (m_done)
        return {};
    freeze_down_to(0);
    const uint64_t root = freeze(m_open.front());
    m_done = true;
    m_written.clear();
    m_open.clear();
    std::string out = std::move(m_bytes);
    put_u64(out, root);
    put_u64(out, m_count);
    out.append(magic);
    return out;
}

bool fst_reader::open(std::string_view bytes)
{
    m_b = {};
    if (bytes.size() < footer || bytes.substr(bytes.size() - magic.size()) != magic)
        return false;
    const size_t f = bytes.size() - footer;
    m_root = get_u64(bytes, f);
    m_count = get_u64(bytes, f + 8);
    if (m_root >= f)
        return false;
    m_b = bytes.substr(0, f);
    return true;
}

bool fst_reader::read_node(uint64_t at, node& n) const
{
    if (at >= m_b.size())
        return false;
    size_t p = static_cast<size_t>(at);
    n.start = at;
    const auto flags = static_cast<uint8_t>(m_b[p++]);
    n.final = flags & 1;
    n.final_out = 0;
    uint64_t count = 0;
    if ((n.final && !get_varint(m_b, p, n.final_out)) || !get_varint(m_b, p, count) || count > 256)
        return false;
    n.count = static_cast<uint32_t>(count);
    n.trans = p;
    return true;
}

bool fst_reader::read_transition(const node& n, uint32_t, uint8_t& b, uint64_t& out, uint64_t& target, size_t& at) const
{
    if (at >= m_b.size())
        return false;
    b = static_cast<uint8_t>(m_b[at++]);
    // A node is written after every node it leads to, so a target lies before it: damaged bytes cannot make a cycle.
    return get_varint(m_b, at, out) && get_varint(m_b, at, target) && target < n.start;
}

std::optional<uint64_t> fst_reader::get(std::string_view key) const
{
    if (m_b.empty())
        return std::nullopt;
    uint64_t at = m_root, sum = 0;
    node n;
    for (const char c : key)
    {
        if (!read_node(at, n))
            return std::nullopt;
        size_t p = n.trans;
        bool found = false;
        for (uint32_t i = 0; i < n.count; ++i)
        {
            uint8_t b = 0;
            uint64_t out = 0, target = 0;
            if (!read_transition(n, i, b, out, target, p))
                return std::nullopt;
            if (b == static_cast<uint8_t>(c))
            {
                sum += out;
                at = target;
                found = true;
                break;
            }
            if (b > static_cast<uint8_t>(c))
                break;
        }
        if (!found)
            return std::nullopt;
    }
    if (!read_node(at, n) || !n.final)
        return std::nullopt;
    return sum + n.final_out;
}

template <class Visit>
void fst_reader::walk(uint64_t at, std::string& key, uint64_t sum, int depth, const Visit& visit, bool& go) const
{
    node n;
    if (!go || key.size() > max_key || !read_node(at, n))
        return;
    // visit(key, final?, value, child byte or -1) -> 0 skip, 1 descend, 2 stop
    if (n.final && visit(key, sum + n.final_out, -1, depth) == 2)
    {
        go = false;
        return;
    }
    size_t p = n.trans;
    for (uint32_t i = 0; i < n.count && go; ++i)
    {
        uint8_t b = 0;
        uint64_t out = 0, target = 0;
        if (!read_transition(n, i, b, out, target, p))
            return;
        const int what = visit(key, 0, b, depth);
        if (what == 2)
        {
            go = false;
            return;
        }
        if (what == 0)
            continue;
        key.push_back(static_cast<char>(b));
        walk(target, key, sum + out, what >= 3 ? what - 3 : depth, visit, go);
        key.pop_back();
    }
}

void fst_reader::range(std::string_view lo, std::string_view hi,
                       const std::function<bool(std::string_view, uint64_t)>& fn) const
{
    if (m_b.empty())
        return;
    std::string key;
    bool go = true;
    uint64_t descents = 0, given = 0;
    walk(m_root, key, 0, 0, [&](const std::string& k, uint64_t value, int b, int) -> int {
        if (b < 0)
        {
            if (k >= lo && (hi.empty() || k < hi))
            {
                given += k.size() + 1;
                return fn(k, value) ? 1 : 2;
            }
            return 1;
        }
        if (++descents > given + spare_descents)
            return 2;
        // The prefix with this byte: past `hi` where every key under it is, so every later sibling too; below `lo`
        // where every key under it is.
        std::string p = k;
        p.push_back(static_cast<char>(b));
        if (!hi.empty())
        {
            const int c = std::string_view(p).compare(hi.substr(0, p.size()));
            if (c > 0 || (c == 0 && p.size() >= hi.size()))
                return 2;
        }
        if (std::string_view(p).compare(lo.substr(0, p.size())) < 0)
            return 0;
        return 1;
    }, go);
}

void fst_reader::search(const fst_automaton& a, const std::function<bool(std::string_view, uint64_t)>& fn) const
{
    if (m_b.empty())
        return;
    // The automaton's state at each depth of the walk.
    std::vector<int> states{a.start()};
    std::string key;
    bool go = true;
    uint64_t descents = 0, given = 0;
    walk(m_root, key, 0, 0, [&](const std::string& k, uint64_t value, int b, int) -> int {
        states.resize(k.size() + 1);
        if (b < 0)
        {
            if (!a.accepts(states[k.size()]))
                return 1;
            given += k.size() + 1;
            return fn(k, value) ? 1 : 2;
        }
        if (++descents > given + spare_descents)
            return 2;
        const int next = a.step(states[k.size()], static_cast<uint8_t>(b));
        if (next < 0)
            return 0;
        states.resize(k.size() + 2);
        states[k.size() + 1] = next;
        return 1;
    }, go);
}

}   // namespace socketley::search
