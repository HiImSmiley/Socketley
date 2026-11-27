#include "filter.h"
#include "wire.h"
#include "../net/ip_block.h"
#include "../util/keyed_hash.h"
#include "../util/random_id.h"
#include "../util/regex.h"

#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <cstring>
#include <strings.h>
#include <unordered_set>

namespace socketley::dns
{

// What a rule's text is: its pattern (a name with its scope, a '*' pattern or an expression) and its modifiers.
struct filter_parsed
{
    bool regex{false};       // /.../, searched
    bool wildcard{false};    // a pattern with '*', matched whole
    std::string name;        // the wire form of a plain name
    uint8_t scope{0};
    std::string expression;  // what the regex engine compiles
    std::string pattern;     // the pattern as written, for $badfilter's comparison
    // Modifiers.
    bool important{false}, badfilter{false};
    std::vector<uint16_t> types, not_types;
    std::vector<ip_block> blocks, not_blocks;
    std::vector<std::string> names, not_names;     // $client's device names
    std::vector<std::string> tags, not_tags;       // $ctag
    std::vector<std::string> denyallow;            // wire forms
    std::string rewrite;                           // as parse_block_answer reads it
    // What the rule is matched against: the question's name (0), an address in the answer (1, an answer-IP rule or
    // RPZ's rpz-ip), the client's address (2, rpz-client-ip), a name server's name (3, rpz-nsdname) or address (4,
    // rpz-nsip). 1, 2 and 4 hold their block in `block`, 3 its name in `name` and `scope`.
    uint8_t trigger{0};
    ip_block block;
    std::string mods;                              // the modifiers as written, without badfilter, for $badfilter
};

namespace
{

constexpr uint32_t magic_value = 0x534b4c46u;   // 'SKLF'
constexpr uint32_t format_version = 2;

struct image_head
{
    uint32_t magic;
    uint32_t version;
    uint64_t k0, k1;
    uint64_t rules;
    uint32_t bits;
    uint32_t ext_count;    // rules in the extension after the table
    uint32_t ext_bytes;    // its length
    uint32_t reserved[5];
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

// The types $dnstype names, by mnemonic or TYPE<n>; 0 for one this does not know.
uint16_t type_of(std::string_view t)
{
    static constexpr std::pair<std::string_view, uint16_t> known[] = {
        {"A", 1},      {"NS", 2},      {"CNAME", 5},  {"SOA", 6},     {"PTR", 12},     {"MX", 15},   {"TXT", 16},
        {"AAAA", 28},  {"SRV", 33},    {"NAPTR", 35}, {"DS", 43},     {"RRSIG", 46},   {"DNSKEY", 48},
        {"SVCB", 64},  {"HTTPS", 65},  {"ANY", 255},  {"CAA", 257}};
    for (const auto& [n, v] : known)
        if (t.size() == n.size() && ::strncasecmp(t.data(), n.data(), n.size()) == 0)
            return v;
    if (t.size() > 4 && ::strncasecmp(t.data(), "TYPE", 4) == 0)
    {
        uint32_t v = 0;
        const auto r = std::from_chars(t.data() + 4, t.data() + t.size(), v);
        if (r.ec == std::errc{} && r.ptr == t.data() + t.size() && v > 0 && v < 65536)
            return static_cast<uint16_t>(v);
    }
    return 0;
}

std::vector<std::string_view> split(std::string_view s, char sep)
{
    std::vector<std::string_view> out;
    while (true)
    {
        const size_t at = s.find(sep);
        out.push_back(s.substr(0, at));
        if (at == std::string_view::npos)
            break;
        s.remove_prefix(at + 1);
    }
    return out;
}

enum class verdict_of_text : uint8_t { ok, unsupported, invalid };

// A '*' pattern of a name as an anchored expression: '*' any run, '.' itself, the rest literal.
std::string wildcard_expression(std::string_view p, bool and_below)
{
    std::string e = and_below ? "(?:.*\\.)?" : "";
    for (const char c : p)
        if (c == '*')
            e += ".*";
        else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')
            e += c;
        else
        {
            e += '\\';
            e += c;
        }
    return e;
}

// $dnsrewrite's value as the block answer it means: an address, or an rcode alone (NOERROR without data is NODATA),
// or NOERROR;A;address and NOERROR;AAAA;address. Empty for a form this does not take (a CNAME, other types).
std::string rewrite_of(std::string_view v)
{
    const auto addr = [](std::string_view a, int fam) {
        char buf[64];
        if (a.empty() || a.size() >= sizeof buf)
            return false;
        std::memcpy(buf, a.data(), a.size());
        buf[a.size()] = 0;
        uint8_t out[16];
        return (fam != AF_INET6 && ::inet_pton(AF_INET, buf, out) == 1) ||
               (fam != AF_INET && ::inet_pton(AF_INET6, buf, out) == 1);
    };
    const auto is = [&](std::string_view a, std::string_view b) {
        return a.size() == b.size() && ::strncasecmp(a.data(), b.data(), a.size()) == 0;
    };
    if (addr(v, 0))
        return std::string(v);
    if (is(v, "NXDOMAIN"))
        return "nxdomain";
    if (is(v, "REFUSED"))
        return "refused";
    if (is(v, "NOERROR"))
        return "nodata";
    // An RPZ feed's actions (rpz.h): no answer, and an answer that sends the client to TCP.
    if (is(v, "DROP"))
        return "drop";
    if (is(v, "TCP-ONLY"))
        return "tcp-only";
    const auto parts = split(v, ';');
    if (parts.size() == 3 && is(parts[0], "NOERROR") &&
        ((is(parts[1], "A") && addr(parts[2], AF_INET)) || (is(parts[1], "AAAA") && addr(parts[2], AF_INET6))))
        return std::string(parts[2]);
    if (parts.size() == 3 && is(parts[0], "NOERROR") && parts[1].empty() && parts[2].empty())
        return "nodata";
    return {};
}

bool names_list(std::string_view v, std::vector<std::string>& yes, std::vector<std::string>& no)
{
    for (std::string_view x : split(v, '|'))
    {
        const bool neg = !x.empty() && x.front() == '~';
        if (neg)
            x.remove_prefix(1);
        if (x.size() >= 2 && (x.front() == '\'' || x.front() == '"') && x.back() == x.front())
            x = x.substr(1, x.size() - 2);
        if (x.empty())
            return false;
        (neg ? no : yes).emplace_back(x);
    }
    return true;
}

// The modifiers after '$'; unsupported for one of a browser's or one this does not know, invalid for a value that
// does not read.
verdict_of_text parse_mods(std::string_view text, filter_parsed& p)
{
    std::string kept;
    for (std::string_view m : split(text, ','))
    {
        m = trim(m);
        const size_t eq = m.find('=');
        const std::string_view k = m.substr(0, eq);
        const std::string_view v = eq == std::string_view::npos ? std::string_view{} : m.substr(eq + 1);
        if (k == "badfilter" && eq == std::string_view::npos)
        {
            p.badfilter = true;
            continue;
        }
        if (!kept.empty())
            kept += ',';
        kept += m;
        if (k == "important" && eq == std::string_view::npos)
            p.important = true;
        else if (k == "dnstype" && !v.empty())
        {
            for (std::string_view t : split(v, '|'))
            {
                const bool neg = !t.empty() && t.front() == '~';
                const uint16_t code = type_of(neg ? t.substr(1) : t);
                if (code == 0)
                    return verdict_of_text::invalid;
                (neg ? p.not_types : p.types).push_back(code);
            }
        }
        else if (k == "client" && !v.empty())
        {
            std::vector<std::string> yes, no;
            if (!names_list(v, yes, no))
                return verdict_of_text::invalid;
            for (int side = 0; side < 2; ++side)
                for (const std::string& x : side ? no : yes)
                {
                    if (ip_block b; ip_block::parse(x, b))
                        (side ? p.not_blocks : p.blocks).push_back(b);
                    else
                        (side ? p.not_names : p.names).push_back(x);
                }
        }
        else if (k == "ctag" && !v.empty())
        {
            if (!names_list(v, p.tags, p.not_tags))
                return verdict_of_text::invalid;
        }
        else if (k == "denyallow" && !v.empty())
        {
            for (std::string_view d : split(v, '|'))
            {
                std::string w;
                if (d.empty() || !host_to_wire(d, w))
                    return verdict_of_text::invalid;
                p.denyallow.push_back(std::move(w));
            }
        }
        else if (k == "dnsrewrite" && !v.empty())
        {
            p.rewrite = rewrite_of(v);
            if (p.rewrite.empty())
                return verdict_of_text::unsupported;
        }
        else
            return verdict_of_text::unsupported;
    }
    p.mods = kept;
    return verdict_of_text::ok;
}

// A rule's text after "@@": its pattern and modifiers.
verdict_of_text parse_rule(std::string_view r, filter_parsed& p)
{
    // An RPZ feed's other triggers, as rpz.cpp writes them.
    static constexpr std::pair<std::string_view, uint8_t> triggers[] = {
        {"@ip ", 1}, {"@client ", 2}, {"@nsdname ", 3}, {"@nsip ", 4}};
    for (const auto& [prefix, t] : triggers)
        if (r.starts_with(prefix))
        {
            p.trigger = t;
            r.remove_prefix(prefix.size());
            break;
        }
    std::string_view pattern = r, mods;
    if (r.size() >= 2 && r.front() == '/')
    {
        const size_t end = r.rfind('/');
        if (end == 0)
            return verdict_of_text::invalid;
        pattern = r.substr(0, end + 1);
        const std::string_view after = r.substr(end + 1);
        if (!after.empty())
        {
            if (after.front() != '$')
                return verdict_of_text::unsupported;
            mods = after.substr(1);
        }
        p.regex = true;
        p.expression.assign(r.substr(1, end - 1));
    }
    else
    {
        if (const size_t dollar = r.rfind('$'); dollar != std::string_view::npos)
        {
            pattern = r.substr(0, dollar);
            mods = r.substr(dollar + 1);
        }
        std::string_view n = pattern;
        bool and_below = false;
        if (n.starts_with("||"))
        {
            n.remove_prefix(2);
            and_below = true;
        }
        else if (n.starts_with("|"))
            n.remove_prefix(1);
        if (!n.empty() && n.back() == '^')
            n.remove_suffix(1);
        else if (!n.empty() && n.back() == '|')
            n.remove_suffix(1);
        while (!n.empty() && n.back() == '.')
            n.remove_suffix(1);
        // An address or a block: answers that hold one (AdGuard's ||1.2.3.4^), or an RPZ address trigger.
        if (p.trigger != 3 && (p.trigger != 0 || n.find_first_of("/:") != std::string_view::npos ||
                               (!n.empty() && n.find_first_not_of("0123456789.") == std::string_view::npos)))
        {
            if (!ip_block::parse(n, p.block))
                return p.trigger ? verdict_of_text::invalid : verdict_of_text::unsupported;
            if (p.trigger == 0)
                p.trigger = 1;
            p.pattern.assign(pattern);
            if (!mods.empty())
                if (const verdict_of_text v = parse_mods(mods, p); v != verdict_of_text::ok)
                    return v;
            return verdict_of_text::ok;
        }
        if (n.empty() || n.find_first_of("^$/|") != std::string_view::npos)
            return verdict_of_text::unsupported;
        // `*.name` (and `||*.name^`) is every name below the name, as a plain line says it.
        if (n.starts_with("*.") && n.find('*', 1) == std::string_view::npos)
        {
            if (!host_to_wire(n.substr(2), p.name))
                return verdict_of_text::invalid;
            p.scope = filter_rule::below;
        }
        else if (n.find('*') != std::string_view::npos)
        {
            std::string lower;
            for (const char c : n)
                lower += static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
            p.wildcard = true;
            p.expression = wildcard_expression(lower, and_below);
        }
        else
        {
            if (!host_to_wire(n, p.name))
                return verdict_of_text::invalid;
            p.scope = and_below ? filter_rule::name_and_below : filter_rule::exact;
        }
    }
    p.pattern.assign(pattern);
    if (!mods.empty())
        if (const verdict_of_text v = parse_mods(mods, p); v != verdict_of_text::ok)
            return v;
    if (p.regex || p.wildcard)
    {
        socketley::regex re;
        std::string why;
        if (!re.compile(p.expression, why, socketley::regex::syntax::re2, /*search=*/p.regex, /*fold=*/true))
            return verdict_of_text::invalid;
    }
    return verdict_of_text::ok;
}

// Whether a rule's answer is none of its own or an rcode alone, which any list may give; an address is a redirect.
bool rcode_only(std::string_view rewrite)
{
    return rewrite.empty() || rewrite == "nxdomain" || rewrite == "refused" || rewrite == "nodata" || rewrite == "drop" ||
           rewrite == "tcp-only";
}

// The pattern of a plain rule as $badfilter compares it.
std::string badfilter_key(bool allow, std::string_view pattern, std::string_view mods)
{
    std::string k = allow ? "@@" : "";
    std::string_view pt = pattern;
    if (!pt.empty() && pt.back() == '^')
        pt.remove_suffix(1);
    k += pt;
    if (!mods.empty())
    {
        k += '$';
        k += mods;
    }
    return k;
}

}   // namespace

// The text $badfilter compares a rule by: its own for one with text, else made again from its name and scope.
std::string filter_builder::badfilter_key_of(const rule& r)
{
    const bool allow = (r.kind & filter_rule::kind_mask) == filter_rule::allow;
    if (!r.ext.empty())
    {
        filter_parsed p;
        if (parse_rule(r.ext, p) != verdict_of_text::ok)
            return {};
        return badfilter_key(allow, p.pattern, p.mods);
    }
    std::string pattern = r.scope == filter_rule::name_and_below ? "||" : r.scope == filter_rule::below ? "*." : "";
    for (size_t at = 0; at < r.name.size() && r.name[at];)
    {
        const uint8_t l = static_cast<uint8_t>(r.name[at]);
        if (at)
            pattern += '.';
        pattern.append(r.name, at + 1, l);
        at += 1 + l;
    }
    return badfilter_key(allow, pattern, (r.kind & filter_rule::important) ? "important" : "");
}

struct filter_view::ext_rule
{
    uint16_t list{0};
    uint32_t line{0};
    uint8_t kind{0};
    bool scan{false};
    socketley::regex re;
    filter_parsed p;
};

bool filter_builder::add_list(uint16_t list, std::string_view text, bool allowing, counts& out, bool trusted)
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
        m_rules.push_back(rule{wire, list, kind, scope, line_no, {}});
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
        // A rule's text is kept with a 16-bit length: a longer line would be cut, read back as another rule or as none,
        // and one that does not read back refuses the whole image and every list in it.
        if (line.size() > max_line)
        {
            ++out.invalid;
            continue;
        }
        // Adblock and AdGuard: a rule of a name, a '*' pattern or an expression, allowing with @@, with DNS modifiers;
        // a path, element hiding or a browser's modifier is not DNS's.
        const bool exception = line.starts_with("@@");
        const std::string_view r = exception ? line.substr(2) : line;
        const bool adblock = exception || r.starts_with("|") || r.front() == '/' || r.front() == '@' ||
                             r.find('$') != std::string_view::npos;
        if (line.find("##") != std::string_view::npos || line.find("#@#") != std::string_view::npos ||
            line.find("#$#") != std::string_view::npos)
        {
            ++out.unsupported;
            continue;
        }
        if (adblock)
        {
            filter_parsed p;
            std::string rule_text;
            const verdict_of_text v = parse_rule(r, p);
            if (v != verdict_of_text::ok)
            {
                ++(v == verdict_of_text::invalid ? out.invalid : out.unsupported);
                continue;
            }
            const bool allow = exception || allowing;
            // An address is a redirect; an rcode only blocks.
            if (!trusted && !rcode_only(p.rewrite))
            {
                const size_t mod = r.rfind("dnsrewrite=");
                ++out.untrusted_rewrites;
                // The rule as written without its $dnsrewrite, so the extension reads back the same.
                std::string kept(r.substr(0, mod));
                const size_t end = r.find(',', mod);
                if (end != std::string_view::npos)
                    kept += r.substr(end + 1);
                while (!kept.empty() && (kept.back() == ',' || kept.back() == '$'))
                    kept.pop_back();
                filter_parsed again;
                // What is left may redirect no more than the whole did: a second $dnsrewrite behind the first is one.
                if (parse_rule(kept, again) != verdict_of_text::ok || !rcode_only(again.rewrite))
                {
                    ++out.unsupported;
                    continue;
                }
                p = std::move(again);
                rule_text = std::move(kept);
            }
            if (p.badfilter)
            {
                m_badfilters.insert(badfilter_key(allow, p.pattern, p.mods));
                ++out.skipped;
                continue;
            }
            uint8_t kind = allow ? filter_rule::allow : filter_rule::block;
            if (p.important)
                kind |= filter_rule::important;
            // A name's rule with nothing but $important needs no text: the table says it all.
            const bool plain = p.trigger == 0 && !p.regex && !p.wildcard && p.types.empty() && p.not_types.empty() && p.blocks.empty() &&
                               p.not_blocks.empty() && p.names.empty() && p.not_names.empty() && p.tags.empty() &&
                               p.not_tags.empty() && p.denyallow.empty() && p.rewrite.empty();
            // A trigger other than the question's name is found by a walk of its own, never through the name table.
            rule nr{p.trigger ? std::string() : p.name, list, kind, p.scope, line_no, {}};
            if (!plain)
            {
                nr.ext = rule_text.empty() ? std::string(r) : std::move(rule_text);
                ++out.extended;
            }
            m_rules.push_back(std::move(nr));
            ++out.rules;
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
        if (m_badfilters.empty() || !m_badfilters.contains(badfilter_key_of(r)))
            order.push_back(&r);
    std::stable_sort(order.begin(), order.end(), [](const rule* a, const rule* b) {
        return a->name != b->name ? a->name < b->name
               : a->kind != b->kind ? a->kind < b->kind
               : a->scope != b->scope ? a->scope < b->scope
                                      : a->ext < b->ext;
    });
    order.erase(std::unique(order.begin(), order.end(),
                            [](const rule* a, const rule* b) {
                                return a->name == b->name && a->kind == b->kind && a->scope == b->scope &&
                                       a->ext == b->ext;
                            }),
                order.end());
    // The extension: each rule with text, in order; one of a name is in the table too, pointing at it.
    std::string ext;
    uint32_t ext_count = 0;
    size_t in_table = 0;
    for (const rule* r : order)
    {
        if (!r->name.empty())
            ++in_table;
        if (r->ext.empty())
            continue;
        uint8_t head[10];
        std::memcpy(head, &r->list, 2);
        std::memcpy(head + 2, &r->line, 4);
        head[6] = r->kind;
        head[7] = r->scope;
        const uint16_t len = static_cast<uint16_t>(std::min<size_t>(r->ext.size(), 0xFFFF));
        std::memcpy(head + 8, &len, 2);
        ext.append(reinterpret_cast<const char*>(head), sizeof head);
        ext.append(r->ext, 0, len);
        ++ext_count;
    }

    uint32_t bits = 4;
    while ((uint64_t(1) << bits) * 3 < in_table * 4)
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
    h.ext_count = ext_count;
    h.ext_bytes = static_cast<uint32_t>(ext.size());
    std::string out(sizeof h + (size_t(1) << bits) * sizeof(slot), '\0');
    std::memcpy(out.data(), &h, sizeof h);
    auto* table = reinterpret_cast<uint8_t*>(out.data() + sizeof h);
    const uint64_t mask = (uint64_t(1) << bits) - 1;
    uint32_t ext_index = 0;
    for (const rule* r : order)
    {
        const bool has_ext = !r->ext.empty();
        const uint32_t at_ext = has_ext ? ext_index++ : 0;
        if (r->name.empty())
            continue;
        const uint64_t hv = key_hash(h.k0, h.k1, r->name);
        uint64_t i = hv & mask;
        while (slot_at(table, i).h != 0)
            i = (i + 1) & mask;
        const slot s{hv, r->list, static_cast<uint8_t>(r->kind | (has_ext ? filter_rule::extended : 0)), r->scope,
                     has_ext ? at_ext : r->line};
        std::memcpy(table + i * sizeof(slot), &s, sizeof s);
    }
    out += ext;
    return out;
}

bool filter_view::attach(std::string_view bytes)
{
    m_table = nullptr;
    if (bytes.size() < sizeof(image_head))
        return false;
    image_head h;
    std::memcpy(&h, bytes.data(), sizeof h);
    // An extension rule is ten bytes at least: a count its bytes cannot hold is refused before anything is reserved.
    if (h.magic != magic_value || h.version != format_version || h.bits > 40 ||
        bytes.size() != sizeof h + (size_t(1) << h.bits) * sizeof(slot) + h.ext_bytes ||
        h.rules > (uint64_t(1) << h.bits) + h.ext_count || h.ext_count > h.ext_bytes / 10)
        return false;
    // The extension read whole before the view takes the image: a rule that does not read refuses all of it.
    auto ext = std::make_shared<std::vector<ext_rule>>();
    std::vector<uint32_t> scan, answer_ip, client_ip, nsdname, nsip;
    std::string_view e = bytes.substr(sizeof h + (size_t(1) << h.bits) * sizeof(slot));
    ext->reserve(h.ext_count);
    for (uint32_t i = 0; i < h.ext_count; ++i)
    {
        if (e.size() < 10)
            return false;
        ext_rule x;
        uint16_t len = 0;
        std::memcpy(&x.list, e.data(), 2);
        std::memcpy(&x.line, e.data() + 2, 4);
        x.kind = static_cast<uint8_t>(e[6]);
        std::memcpy(&len, e.data() + 8, 2);
        if (e.size() - 10 < len)
            return false;
        const std::string_view text = e.substr(10, len);
        e.remove_prefix(10 + len);
        if (parse_rule(text, x.p) != verdict_of_text::ok)
            return false;
        if (x.p.trigger)
        {
            (x.p.trigger == 1 ? answer_ip : x.p.trigger == 2 ? client_ip : x.p.trigger == 3 ? nsdname : nsip).push_back(i);
            ext->push_back(std::move(x));
            continue;
        }
        x.scan = x.p.regex || x.p.wildcard;
        if (x.scan)
        {
            std::string why;
            if (!x.re.compile(x.p.expression, why, socketley::regex::syntax::re2, x.p.regex, true))
                return false;
            scan.push_back(i);
        }
        ext->push_back(std::move(x));
    }
    if (!e.empty())
        return false;
    m_table = reinterpret_cast<const uint8_t*>(bytes.data()) + sizeof h;
    m_mask = (uint64_t(1) << h.bits) - 1;
    m_rules = h.rules;
    m_k0 = h.k0;
    m_k1 = h.k1;
    m_ext = std::move(ext);
    m_scan = std::move(scan);
    m_answer_ip = std::move(answer_ip);
    m_client_ip = std::move(client_ip);
    m_nsdname = std::move(nsdname);
    m_nsip = std::move(nsip);
    return true;
}

namespace
{

bool below_or_is(std::string_view wire, std::string_view zone)
{
    if (wire.size() < zone.size() || wire.substr(wire.size() - zone.size()) != zone)
        return false;
    if (wire.size() == zone.size())
        return true;
    // The cut falls on a label's start: walk the labels.
    for (size_t at = 0; at < wire.size() && wire[at];)
    {
        if (wire.size() - at == zone.size())
            return true;
        at += 1 + static_cast<uint8_t>(wire[at]);
    }
    return false;
}

// Whether a rule's modifiers let it apply to this question and client.
bool applies(const filter_parsed& p, std::string_view wire, const filter_context* ctx)
{
    for (const auto& d : p.denyallow)
        if (below_or_is(wire, d))
            return false;
    if (!p.types.empty() || !p.not_types.empty())
    {
        if (!ctx)
            return false;
        if (std::find(p.not_types.begin(), p.not_types.end(), ctx->qtype) != p.not_types.end())
            return false;
        if (!p.types.empty() && std::find(p.types.begin(), p.types.end(), ctx->qtype) == p.types.end())
            return false;
    }
    const bool has_client = !p.blocks.empty() || !p.not_blocks.empty() || !p.names.empty() || !p.not_names.empty();
    if (has_client)
    {
        if (!ctx)
            return false;
        const auto* sa = reinterpret_cast<const sockaddr*>(ctx->client);
        const auto in = [&](const std::vector<ip_block>& bs, const std::vector<std::string>& ns) {
            for (const auto& b : bs)
                if (sa && b.contains(sa))
                    return true;
            for (const auto& n : ns)
                if (!ctx->device.empty() && n == ctx->device)
                    return true;
            return false;
        };
        if (in(p.not_blocks, p.not_names))
            return false;
        if ((!p.blocks.empty() || !p.names.empty()) && !in(p.blocks, p.names))
            return false;
    }
    if (!p.tags.empty() || !p.not_tags.empty())
    {
        if (!ctx)
            return false;
        if (std::find(p.not_tags.begin(), p.not_tags.end(), ctx->group) != p.not_tags.end())
            return false;
        if (!p.tags.empty() && std::find(p.tags.begin(), p.tags.end(), ctx->group) == p.tags.end())
            return false;
    }
    return true;
}

// The order rules win in: an important allowing one, an important blocking one, an allowing one, a blocking one.
int rank_of(uint8_t kind)
{
    const bool allow = (kind & filter_rule::kind_mask) == filter_rule::allow;
    return (allow ? 2 : 1) + ((kind & filter_rule::important) ? 2 : 0);
}

}   // namespace

filter_view::verdict filter_view::check(std::string_view wire, const filter_context* ctx) const
{
    verdict best;
    int best_rank = 0;
    if (!m_table)
        return best;
    const auto consider = [&](uint8_t kind, uint16_t list, uint32_t line, std::string_view rewrite) {
        const int rank = rank_of(kind);
        if (rank <= best_rank)
            return;
        best_rank = rank;
        const bool allow = (kind & filter_rule::kind_mask) == filter_rule::allow;
        best = verdict{allow ? verdict_kind::allowed : verdict_kind::blocked, list, line,
                       (kind & filter_rule::important) != 0, allow ? std::string_view{} : rewrite};
    };
    // Every suffix of the name, from the name itself up to its top label.
    for (size_t at = 0; at < wire.size() && wire[at] && best_rank < 4;)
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
            const bool applies_here = whole ? s.scope == filter_rule::exact || s.scope == filter_rule::name_and_below
                                            : s.scope == filter_rule::below || s.scope == filter_rule::name_and_below;
            if (!applies_here)
                continue;
            if (s.kind & filter_rule::extended)
            {
                if (!m_ext || s.line >= m_ext->size())
                    continue;
                const ext_rule& x = (*m_ext)[s.line];
                if (!applies(x.p, wire, ctx))
                    continue;
                consider(s.kind, x.list, x.line, x.p.rewrite);
            }
            else
                consider(s.kind, s.list, s.line, {});
        }
        at += 1 + static_cast<uint8_t>(wire[at]);
    }
    // The patterns and expressions, against the name as text without its trailing dot.
    if (best_rank < 4 && !m_scan.empty())
    {
        std::string text;
        for (size_t at = 0; at < wire.size() && wire[at];)
        {
            const uint8_t l = static_cast<uint8_t>(wire[at]);
            if (!text.empty())
                text += '.';
            text.append(wire.substr(at + 1, l));
            at += 1 + l;
        }
        for (const uint32_t i : m_scan)
        {
            const ext_rule& x = (*m_ext)[i];
            if (rank_of(x.kind) <= best_rank || !applies(x.p, wire, ctx) || !x.re.matches(text))
                continue;
            consider(x.kind, x.list, x.line, x.p.rewrite);
            if (best_rank == 4)
                break;
        }
    }
    return best;
}

filter_view::verdict filter_view::check_trigger(const std::vector<uint32_t>& rules, const sockaddr* addr,
                                                 std::string_view name, const filter_context* ctx) const
{
    verdict best;
    int best_rank = 0;
    if (!m_ext)
        return best;
    for (const uint32_t i : rules)
    {
        const ext_rule& x = (*m_ext)[i];
        const int rank = rank_of(x.kind);
        if (rank <= best_rank)
            continue;
        bool hit = false;
        if (addr)
            hit = x.p.block.contains(addr);
        else if (!name.empty())
        {
            // A name server's name, by the rule's scope, the cut on a label's start.
            const bool is = name == x.p.name;
            const bool under = !is && below_or_is(name, x.p.name);
            hit = x.p.scope == filter_rule::exact ? is
                  : x.p.scope == filter_rule::below ? under
                                                    : (is || under);
        }
        if (!hit || !applies(x.p, name, ctx))
            continue;
        best_rank = rank;
        const bool allow = (x.kind & filter_rule::kind_mask) == filter_rule::allow;
        best = verdict{allow ? verdict_kind::allowed : verdict_kind::blocked, x.list, x.line,
                       (x.kind & filter_rule::important) != 0, allow ? std::string_view{} : std::string_view(x.p.rewrite)};
        if (best_rank == 4)
            break;
    }
    return best;
}

}   // namespace socketley::dns
