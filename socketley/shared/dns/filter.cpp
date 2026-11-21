#include "filter.h"
#include "wire.h"
#include "../util/keyed_hash.h"
#include "../util/random_id.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>

namespace socketley::dns
{

namespace
{

constexpr uint32_t magic_value = 0x534b4c46u;   // 'SKLF'
constexpr uint32_t format_version = 1;

struct image_head
{
    uint32_t magic;
    uint32_t version;
    uint64_t k0, k1;
    uint64_t rules;
    uint32_t bits;
    uint32_t reserved[7];
};
static_assert(sizeof(image_head) == 64);

struct slot
{
    uint64_t h;
    uint16_t list;
    uint8_t  kind;
    uint8_t  scope;
    uint32_t line;
};
static_assert(sizeof(slot) == 16);

// A slot of the table at `table`, read and written as bytes: the image is the caller's, whatever its alignment.
inline slot slot_at(const uint8_t* table, uint64_t i)
{
    slot s;
    std::memcpy(&s, table + i * sizeof(slot), sizeof s);
    return s;
}

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

std::string_view first_word(std::string_view s, std::string_view& rest)
{
    s = trim(s);
    size_t end = 0;
    while (end < s.size() && s[end] != ' ' && s[end] != '\t')
        ++end;
    rest = s.substr(end);
    return s.substr(0, end);
}

bool is_address(std::string_view w)
{
    if (w.empty() || w.size() >= 64)
        return false;
    char buf[64];
    std::memcpy(buf, w.data(), w.size());
    buf[w.size()] = 0;
    in6_addr a6{};
    in_addr a4{};
    return ::inet_pton(AF_INET, buf, &a4) == 1 || ::inet_pton(AF_INET6, buf, &a6) == 1;
}

// The names a hosts file maps to itself, which are no rule.
bool hosts_own_name(std::string_view n)
{
    for (std::string_view own : {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
                                 "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
                                 "ip6-allhosts", "0.0.0.0"})
        if (n == own)
            return true;
    return false;
}

uint64_t key_hash(uint64_t k0, uint64_t k1, std::string_view wire)
{
    return siphash24(sip_key{k0, k1}, wire) | 1u;
}

}   // namespace

bool filter_builder::add_list(uint16_t list, std::string_view text, bool allowing, counts& out)
{
    const size_t before = m_rules.size();
    uint32_t line_no = 0;
    std::string wire;
    const auto take = [&](std::string_view name, uint8_t kind, uint8_t scope) {
        while (!name.empty() && name.back() == '.')
            name.remove_suffix(1);
        if (name.empty() || !host_to_wire(name, wire))
        {
            ++out.invalid;
            return;
        }
        m_rules.push_back(rule{wire, list, kind, scope, line_no});
        ++out.rules;
    };
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = trim(text.substr(0, nl));
        text = nl == std::string_view::npos ? std::string_view() : text.substr(nl + 1);
        ++line_no;
        if (line.empty() || line.front() == '#' || line.front() == '!' || line.front() == '[')
        {
            ++out.skipped;
            continue;
        }
        if (m_rules.size() >= max_rules || m_rules.size() * sizeof(slot) * 2 > max_image)
        {
            m_rules.resize(before);
            return false;
        }
        // Adblock and AdGuard: a domain rule, allowing with @@; anything with a modifier, a path or a pattern is
        // another phase's.
        const bool exception = line.starts_with("@@");
        std::string_view r = exception ? line.substr(2) : line;
        if (r.starts_with("||"))
        {
            r.remove_prefix(2);
            if (!r.empty() && r.back() == '^')
                r.remove_suffix(1);
            if (r.empty() || r.find_first_of("^$/*|") != std::string_view::npos)
            {
                ++out.unsupported;
                continue;
            }
            take(r, exception || allowing ? filter_rule::allow : filter_rule::block, filter_rule::name_and_below);
            continue;
        }
        if (exception || line.front() == '/' || line.find('$') != std::string_view::npos ||
            line.find("##") != std::string_view::npos || line.front() == '|')
        {
            ++out.unsupported;
            continue;
        }
        // A comment after the rule.
        if (const size_t hash = line.find(" #"); hash != std::string_view::npos)
            line = trim(line.substr(0, hash));
        const uint8_t kind = allowing ? filter_rule::allow : filter_rule::block;
        std::string_view rest;
        const std::string_view first = first_word(line, rest);
        if (is_address(first))
        {
            // hosts: every name after the address, each the name itself.
            while (true)
            {
                const std::string_view n = first_word(rest, rest);
                if (n.empty() || n.front() == '#')
                    break;
                if (hosts_own_name(n))
                {
                    ++out.skipped;
                    continue;
                }
                take(n, kind, filter_rule::exact);
            }
            continue;
        }
        if (!trim(rest).empty())
        {
            ++out.invalid;
            continue;
        }
        if (first.starts_with("*."))
            take(first.substr(2), kind, filter_rule::below);
        else
            take(first, kind, filter_rule::exact);
    }
    return true;
}

std::string filter_builder::build() const
{
    // One entry per name, kind and scope, the first list's line kept.
    std::vector<const rule*> order;
    order.reserve(m_rules.size());
    for (const rule& r : m_rules)
        order.push_back(&r);
    std::stable_sort(order.begin(), order.end(), [](const rule* a, const rule* b) {
        return a->name != b->name ? a->name < b->name : a->kind != b->kind ? a->kind < b->kind : a->scope < b->scope;
    });
    order.erase(std::unique(order.begin(), order.end(),
                            [](const rule* a, const rule* b) {
                                return a->name == b->name && a->kind == b->kind && a->scope == b->scope;
                            }),
                order.end());

    uint32_t bits = 4;
    while ((uint64_t(1) << bits) * 3 < order.size() * 4)
        ++bits;
    image_head h{};
    h.magic = magic_value;
    h.version = format_version;
    uint64_t key[2];
    if (!random_bytes(key, sizeof key))
        return {};
    h.k0 = key[0];
    h.k1 = key[1];
    h.rules = order.size();
    h.bits = bits;
    std::string out(sizeof h + (size_t(1) << bits) * sizeof(slot), '\0');
    std::memcpy(out.data(), &h, sizeof h);
    auto* table = reinterpret_cast<uint8_t*>(out.data() + sizeof h);
    const uint64_t mask = (uint64_t(1) << bits) - 1;
    for (const rule* r : order)
    {
        const uint64_t hv = key_hash(h.k0, h.k1, r->name);
        uint64_t i = hv & mask;
        while (slot_at(table, i).h != 0)
            i = (i + 1) & mask;
        const slot s{hv, r->list, r->kind, r->scope, r->line};
        std::memcpy(table + i * sizeof(slot), &s, sizeof s);
    }
    return out;
}

bool filter_view::attach(std::string_view bytes)
{
    m_table = nullptr;
    if (bytes.size() < sizeof(image_head))
        return false;
    image_head h;
    std::memcpy(&h, bytes.data(), sizeof h);
    if (h.magic != magic_value || h.version != format_version || h.bits > 40 ||
        bytes.size() != sizeof h + (size_t(1) << h.bits) * sizeof(slot) || h.rules > (uint64_t(1) << h.bits))
        return false;
    m_table = reinterpret_cast<const uint8_t*>(bytes.data()) + sizeof h;
    m_mask = (uint64_t(1) << h.bits) - 1;
    m_rules = h.rules;
    m_k0 = h.k0;
    m_k1 = h.k1;
    return true;
}

filter_view::verdict filter_view::check(std::string_view wire) const
{
    verdict blocked;
    if (!m_table)
        return blocked;
    // Every suffix of the name, from the name itself up to its top label.
    for (size_t at = 0; at < wire.size() && wire[at];)
    {
        const std::string_view suffix = wire.substr(at);
        const bool whole = at == 0;
        const uint64_t hv = key_hash(m_k0, m_k1, suffix);
        // A table at most three quarters full ends every probe at an empty slot.
        for (uint64_t i = hv & m_mask, probes = 0; probes <= m_mask; i = (i + 1) & m_mask, ++probes)
        {
            const slot s = slot_at(m_table, i);
            if (s.h == 0)
                break;
            if (s.h != hv)
                continue;
            const bool applies = whole ? s.scope == filter_rule::exact || s.scope == filter_rule::name_and_below
                                       : s.scope == filter_rule::below || s.scope == filter_rule::name_and_below;
            if (!applies)
                continue;
            if (s.kind == filter_rule::allow)
                return verdict{verdict_kind::allowed, s.list, s.line};
            if (blocked.what == verdict_kind::none)
                blocked = verdict{verdict_kind::blocked, s.list, s.line};
        }
        at += 1 + static_cast<uint8_t>(wire[at]);
    }
    return blocked;
}

}   // namespace socketley::dns
