#pragma once
// Collations as PostgreSQL 18 has them: the bytewise ones (default, C, POSIX, ucs_basic, pg_c_utf8, pg_unicode_fast),
// ICU's predefined <locale>-x-icu and "unicode", and those CREATE COLLATION makes, each a collator that compares,
// orders by a key and tells equal strings apart as its provider and its determinism say.

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace socketley::sql::db
{
using collation_oid = uint32_t;

namespace collations
{
inline constexpr collation_oid none = 0;   // a type that has no collation, or the default's where one is collatable
inline constexpr collation_oid default_ = 100, c = 950, posix = 951, ucs_basic = 962, unicode = 963,
                               pg_c_utf8 = 811, pg_unicode_fast = 6411;
// Two implicit collations met and neither won: an operator that needs one fails with 42P22 when it runs.
inline constexpr collation_oid conflict = 0xFFFFFFFFu;
}   // namespace collations

// Whether `c` compares as bytes, the default's order here: no collator is needed for it.
inline bool bytewise_collation(collation_oid c)
{
    return c == collations::none || c == collations::default_ || c == collations::c || c == collations::posix ||
           c == collations::ucs_basic || c == collations::pg_c_utf8 || c == collations::pg_unicode_fast;
}

struct collator
{
    collation_oid id{0};
    std::string name;
    char provider{'c'};        // pg_collation.collprovider: c libc, i icu, b builtin, d default
    bool deterministic{true};
    std::string locale;        // ICU's BCP 47 name as given (colllocale), or the libc/builtin locale
    std::string rules;         // ICU tailoring rules (collicurules)
    std::shared_ptr<void> icu; // the UCollator, null for a bytewise one

    bool bytewise() const { return !icu; }
    // <0, 0, >0 as PostgreSQL's varstr_cmp: a deterministic collation breaks a tie by the bytes.
    int compare(std::string_view a, std::string_view b) const;
    // Equal as this collation says: the bytes for a deterministic one.
    bool equal(std::string_view a, std::string_view b) const;
    // A key whose byte order is this collation's order and whose equality is its equality: ICU's sort key, followed
    // for a deterministic collation by the bytes.  `out` is replaced.
    void key(std::string_view s, std::string& out) const;
    // ICU's version of this collation's rules, as pg_collation.collversion writes it; empty for a bytewise one.
    std::string version() const;
};

// The collator of a predefined collation or one registered by register_collator; null for an oid not known.
const collator* collator_of(collation_oid id);

// Opens an ICU collator for a BCP 47 locale and optional rules; false with the reason for a locale ICU does not know or
// rules it does not read.  `out` is complete but unregistered.
bool make_icu_collator(std::string_view locale, std::string_view rules, bool deterministic, collator& out,
                       std::string& why);

// Registers a collation CREATE COLLATION made or a catalog holds, under its oid; one of another definition replaces it,
// as a DROP and a CREATE may give the oid again (the old collator stays alive for whoever holds it).
const collator* register_collator(collator c);

// Whether this build has ICU's collations.
bool icu_available();

struct predefined_collation
{
    collation_oid id;
    const char* name;
    char provider;
    const char* locale;   // colllocale; empty for a libc or the default
    const char* version;  // collversion as PostgreSQL 18 with ICU 78 has it; empty for none
};

// pg_collation's rows at initdb, in oid order.
std::span<const predefined_collation> predefined_collations();
// A predefined collation by its name, case as written; null for none.
const predefined_collation* predefined_collation_named(std::string_view name);

// The canonical BCP 47 form of an ICU locale (de_DE -> de-DE), or empty with `why` for one ICU cannot read.
std::string icu_language_tag(std::string_view locale, std::string& why);

// upper(), lower() and initcap() by an ICU collation's locale (tr: i -> İ); false where the collation is bytewise and
// the caller's own mapping holds.
bool icu_case_map(const collator& c, std::string_view s, int how /* 0 lower, 1 upper, 2 title */, std::string& out);

}   // namespace socketley::sql::db
