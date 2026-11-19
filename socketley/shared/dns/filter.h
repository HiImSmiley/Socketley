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
//   # comment, ! comment    skipped, as are rules with $modifiers or /regex/ (their meaning is a later phase's)
//
// The image is position-free bytes: a header with its own SipHash key, then an open-addressed table of 16-byte entries
// {hash of the name's wire form, list, kind, scope, line}. A name is asked by hashing each of its suffixes (at most
// one lookup per label) and comparing hashes; a collision of 64-bit keyed hashes is about n/2^64 a lookup and cannot
// be chosen without the key. No rule's text is kept: a verdict names the list and the line.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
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
        uint64_t unsupported{0}; // modifiers, regular expressions, element hiding
        uint64_t invalid{0};     // not a host name
    };

    // The rules of list `list` (its index in the order given), read from `text`; `allowing` makes every rule of a
    // plain or hosts line an allowing one, as an allowlist's are. False when the image would pass its limits.
    bool add_list(uint16_t list, std::string_view text, bool allowing, counts& out);

    // The image of every rule added, with a key drawn for it; empty when the generator failed.
    std::string build() const;

    size_t size() const { return m_rules.size(); }

    // Past either, a list is refused rather than taken in part.
    static constexpr size_t max_rules = 4u << 20;
    static constexpr size_t max_image = 64u << 20;

    struct rule
    {
        std::string name;   // lower case wire form
        uint16_t list;
        uint8_t  kind;
        uint8_t  scope;
        uint32_t line;
    };

private:
    std::vector<rule> m_rules;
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
    };

    // The image in `bytes`, which must outlive the view; false when it is not one.
    bool attach(std::string_view bytes);
    bool attached() const { return m_table != nullptr; }
    uint64_t rules() const { return m_rules; }

    // What the lists say of `wire` (lower case wire form).
    verdict check(std::string_view wire) const;

private:
    const uint8_t* m_table{nullptr};
    uint64_t m_mask{0};
    uint64_t m_rules{0};
    uint64_t m_k0{0}, m_k1{0};
};

// The kinds and scopes a rule has in the image.
namespace filter_rule
{
inline constexpr uint8_t block = 1, allow = 2;
inline constexpr uint8_t exact = 1, below = 2, name_and_below = 3;
}

}   // namespace socketley::dns
