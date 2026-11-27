#pragma once
// Block and allow lists, compiled into one image every shard maps and asks without a lock or an allocation.
//
// The formats of the lists people publish (hosts files, one domain a line, the domain part of Adblock and AdGuard
// syntax), each line a rule:
//
//   0.0.0.0 ads.example     the name itself (hosts syntax, any address before it)
//   ads.example             the name itself
//   *.ads.example           every name below it, not the name
//   ||ads.example^          the name and every name below it
//   @@||ok.example^         the same, allowed: an allowing rule wins over any blocking one
//   ||ad*.example^          a pattern: '*' stands for any run of characters, the rule for the names it matches
//   /^ads?[0-9]*\./         a regular expression (RE2 syntax, linear time), searched in the name without its dot
//   # comment, ! comment    skipped, as are element hiding and rules of a browser's modifiers
//
// AdGuard's DNS modifiers, after '$', comma-separated: $important (wins over an allowing rule that has not it),
// $badfilter (takes away the rule written the same without it), $dnstype=A|~AAAA, $client=192.168.1.0/24|~phone (an
// address, a block, or a device's name), $ctag=kids|~adults (the client's policy group), $denyallow=ok.example|other
// (not for these names and those below them), $dnsrewrite=1.2.3.4 | NXDOMAIN | REFUSED | NOERROR;A;1.2.3.4 (the answer
// a matched name gets instead of the block answer).
//
// The image is position-free bytes: a header with its own SipHash key, then an open-addressed table of 16-byte entries
// {hash of the name's wire form, list, kind, scope, line}. A name is asked by hashing each of its suffixes (at most
// one lookup per label) and comparing hashes; a collision of 64-bit keyed hashes is about n/2^64 a lookup and cannot
// be chosen without the key. No plain rule's text is kept: a verdict names the list and the line. A rule with
// modifiers, a pattern or a regular expression is carried as its text after the table (the extension), read and its
// expression compiled by each shard as it attaches the image; one of a name's own is still found through the table,
// whose entry then points into the extension, and only patterns and expressions are tried one by one.
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace socketley::dns
{

class filter_builder
{
public:
    struct counts
    {
        uint64_t rules{0};       // taken
        uint64_t duplicates{0};  // the same rule again, in this list or another
        uint64_t skipped{0};     // comments and blank lines
        uint64_t unsupported{0}; // a browser's modifiers, element hiding, a $dnsrewrite of another form
        uint64_t extended{0};    // of the rules, those with modifiers, a pattern or an expression
        uint64_t badfiltered{0}; // rules a $badfilter took away
        uint64_t untrusted_rewrites{0}; // $dnsrewrite addresses of a list the policy does not trust, dropped
        uint64_t invalid{0};     // not a host name
    };

    // The rules of list `list` (its index in the order given), read from `text`; `allowing` makes every rule of a
    // plain or hosts line an allowing one, as an allowlist's are. A list not `trusted` only blocks and allows: its
    // $dnsrewrite to an address is dropped (the rule blocks with the block answer), so a list taken over cannot send
    // a name elsewhere. False when the image would pass its limits.
    bool add_list(uint16_t list, std::string_view text, bool allowing, counts& out, bool trusted = false);

    // The image of every rule added, with a key drawn for it; empty when the generator failed.
    std::string build() const;

    size_t size() const { return m_rules.size(); }

    // Past either, a list is refused rather than taken in part.
    static constexpr size_t max_rules = 4u << 20;
    // A line longer than this is no rule.
    static constexpr size_t max_line = 4096;
    static constexpr size_t max_image = 64u << 20;

    struct rule
    {
        std::string name;   // lower case wire form; empty for a pattern or an expression
        uint16_t list;
        uint8_t  kind;
        uint8_t  scope;
        uint32_t line;
        // The rule's text for the extension (its pattern and modifiers, without @@), empty for a plain one.
        std::string ext;
    };

private:
    std::vector<rule> m_rules;
    // The rules $badfilter takes away, by the text they are written in; applied by build(), across every list.
    std::unordered_set<std::string> m_badfilters;
    static std::string badfilter_key_of(const rule& r);
};

// Who asks, for the modifiers that depend on it.
struct filter_context
{
    uint16_t qtype{0};
    const ::sockaddr_storage* client{nullptr};
    std::string_view group;    // the client's policy group
    std::string_view device;   // the device the client named, if any
};

class filter_view
{
public:
    enum class verdict_kind : uint8_t
    {
        none,
        blocked,
        allowed,
    };
    struct verdict
    {
        verdict_kind what{verdict_kind::none};
        uint16_t list{0};
        uint32_t line{0};
        bool important{false};
        // A blocking rule's $dnsrewrite value, what the name is answered with; empty for the block answer.
        std::string_view rewrite;
    };

    // The image in `bytes`, which must outlive the view; false when it is not one.
    bool attach(std::string_view bytes);
    bool attached() const { return m_table != nullptr; }
    uint64_t rules() const { return m_rules; }

    // What the lists say of `wire` (lower case wire form), for the client `ctx` names; without one, a rule with a
    // $dnstype, $client or $ctag does not apply.
    verdict check(std::string_view wire, const filter_context* ctx = nullptr) const;

    // The triggers other than the question's name: an address in the answer (answer-IP rules, rpz-ip), the client's
    // (rpz-client-ip), a name server's name (rpz-nsdname, lower case wire) or address (rpz-nsip).
    verdict check_answer_ip(const sockaddr* a, const filter_context* ctx = nullptr) const
    {
        return check_trigger(m_answer_ip, a, {}, ctx);
    }
    verdict check_client(const sockaddr* a, const filter_context* ctx = nullptr) const
    {
        return check_trigger(m_client_ip, a, {}, ctx);
    }
    verdict check_nsdname(std::string_view ns, const filter_context* ctx = nullptr) const
    {
        return check_trigger(m_nsdname, nullptr, ns, ctx);
    }
    verdict check_nsip(const sockaddr* a, const filter_context* ctx = nullptr) const
    {
        return check_trigger(m_nsip, a, {}, ctx);
    }
    bool has_answer_ip() const { return !m_answer_ip.empty(); }
    bool has_client_ip() const { return !m_client_ip.empty(); }
    bool has_ns_triggers() const { return !m_nsdname.empty() || !m_nsip.empty(); }

    struct ext_rule;

private:
    verdict check_trigger(const std::vector<uint32_t>& rules, const sockaddr* addr, std::string_view name,
                          const filter_context* ctx) const;
    const uint8_t* m_table{nullptr};
    uint64_t m_mask{0};
    uint64_t m_rules{0};
    uint64_t m_k0{0}, m_k1{0};
    // The extension's rules, read at attach; shared by a copy of the view, which is the same shard's.
    std::shared_ptr<const std::vector<ext_rule>> m_ext;
    // Of them, the patterns and expressions, tried in turn.
    std::vector<uint32_t> m_scan;
    std::vector<uint32_t> m_answer_ip, m_client_ip, m_nsdname, m_nsip;
};

// The kinds and scopes a rule has in the image.
namespace filter_rule
{
inline constexpr uint8_t block = 1, allow = 2;
// Flags beside the kind: the rule is $important; the entry's line is the index of its rule in the extension.
inline constexpr uint8_t important = 0x10, extended = 0x20, kind_mask = 0x03;
inline constexpr uint8_t exact = 1, below = 2, name_and_below = 3;
}

}   // namespace socketley::dns
