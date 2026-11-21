#pragma once
// The registrable domain of a name by the Public Suffix List: the suffix under which anyone may register a name, and
// the one label more that someone did.  DMARC aligns by it (RFC 7489 3.2), so example.co.uk and mail.example.co.uk
// are one organization and two names under co.uk are two.  The list is the one the publicsuffix package keeps at
// /usr/share/publicsuffix when it is newer than the one built in (public_suffix_list.inc, which
// scripts/update-public-suffix.sh refreshes), and the built-in one otherwise; read once, its rules past ASCII compared
// as A-labels.
#include <string>
#include <string_view>
#include <unordered_set>
#include "../util/transparent_string.h"

namespace socketley::public_suffix
{

class list
{
public:
    // The rules of a list in the format publicsuffix.org writes: one a line, "*." a wildcard, "!" an exception.
    void load(std::string_view text);
    bool empty() const { return m_rules.empty() && m_wild.empty(); }
    // `name`'s public suffix and one label more, in lower case; the name itself where it is a suffix or one label.
    std::string registrable(std::string_view name) const;
    // Whether two host names are one registrable domain's, never for an address and never by an empty list.
    bool same_owner(std::string_view a, std::string_view b) const;

private:
    std::unordered_set<std::string, string_hash, string_equal> m_rules, m_wild, m_except;
};

// The list in force, read the first time it is asked for: the system's when newer than the built-in one, else that.
const list& list_in_force();

// registrable() by the list in force.
std::string registrable(std::string_view name);

}   // namespace socketley::public_suffix
