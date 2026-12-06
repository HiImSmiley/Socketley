#include "db_collation.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <utility>
#include <vector>

#if SOCKETLEY_ICU
#include <unicode/ucol.h>
#include <unicode/uiter.h>
#include <unicode/uloc.h>
#include <unicode/ustring.h>
#endif

namespace socketley::sql::db
{
namespace
{
constexpr predefined_collation builtin_rows[] = {
    {collations::default_, "default", 'd', "", ""},
    {collations::pg_c_utf8, "pg_c_utf8", 'b', "C.UTF-8", "1"},
    {collations::c, "C", 'c', "", ""},
    {collations::posix, "POSIX", 'c', "", ""},
    {collations::ucs_basic, "ucs_basic", 'b', "C", "1"},
    {collations::unicode, "unicode", 'i', "und", "153.136"},
    {collations::pg_unicode_fast, "pg_unicode_fast", 'b', "PG_UNICODE_FAST", "1"},
};

#if SOCKETLEY_ICU
constexpr predefined_collation icu_rows[] = {
#include "db_collation_icu.inc"
};

UCollator* ucol(const collator& c) { return static_cast<UCollator*>(c.icu.get()); }

// UTF-8 as UTF-16, invalid bytes as U+FFFD, into `out`.
void to_utf16(std::string_view s, std::vector<UChar>& out)
{
    out.resize(s.size() + 1);
    int32_t n = 0;
    UErrorCode st = U_ZERO_ERROR;
    u_strFromUTF8WithSub(out.data(), static_cast<int32_t>(out.size()), &n, s.data(), static_cast<int32_t>(s.size()),
                         0xFFFD, nullptr, &st);
    out.resize(static_cast<size_t>(std::max(n, 0)));
}
#endif

std::vector<predefined_collation> all_rows()
{
    std::vector<predefined_collation> v(std::begin(builtin_rows), std::end(builtin_rows));
#if SOCKETLEY_ICU
    v.insert(v.end(), std::begin(icu_rows), std::end(icu_rows));
#else
    v.erase(std::remove_if(v.begin(), v.end(), [](const predefined_collation& p) { return p.provider == 'i'; }), v.end());
#endif
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.id < b.id; });
    return v;
}

const std::vector<predefined_collation>& rows()
{
    static const std::vector<predefined_collation> r = all_rows();
    return r;
}

struct registry
{
    std::mutex m;
    std::unordered_map<collation_oid, std::unique_ptr<collator>> by_oid;
    // Collators a later collation of their oid replaced: a sort may still hold one.
    std::vector<std::unique_ptr<collator>> retired;
};

// Bumped when a collator is replaced, so a thread's last lookup is not taken for the new one.
std::atomic<uint64_t> generation{0};

registry& reg()
{
    static registry r;
    return r;
}

// The predefined collation `id` as a collator, or null.
std::unique_ptr<collator> predefined(collation_oid id)
{
    const auto& r = rows();
    const auto it = std::lower_bound(r.begin(), r.end(), id, [](const auto& p, collation_oid x) { return p.id < x; });
    if (it == r.end() || it->id != id)
        return nullptr;
    auto c = std::make_unique<collator>();
    if (it->provider == 'i')
    {
        std::string why;
        if (!make_icu_collator(it->locale, {}, true, *c, why))
            return nullptr;
    }
    c->id = id;
    c->name = it->name;
    c->provider = it->provider;
    c->locale = it->locale;
    return c;
}
}   // namespace

bool icu_available()
{
#if SOCKETLEY_ICU
    return true;
#else
    return false;
#endif
}

std::span<const predefined_collation> predefined_collations() { return rows(); }

const predefined_collation* predefined_collation_named(std::string_view name)
{
    for (const auto& p : rows())
        if (name == p.name)
            return &p;
    return nullptr;
}

const collator* collator_of(collation_oid id)
{
    // The last collator this thread looked up: a sort asks for the same one on every comparison.
    thread_local collation_oid last_id = 0;
    thread_local const collator* last = nullptr;
    thread_local uint64_t last_gen = 0;
    const uint64_t gen = generation.load(std::memory_order_acquire);
    if (last && id == last_id && gen == last_gen)
        return last;
    registry& r = reg();
    std::lock_guard<std::mutex> g(r.m);
    auto it = r.by_oid.find(id);
    if (it == r.by_oid.end())
    {
        auto c = predefined(id);
        if (!c)
            return nullptr;
        it = r.by_oid.emplace(id, std::move(c)).first;
    }
    last_id = id;
    last_gen = gen;
    last = it->second.get();
    return last;
}

const collator* register_collator(collator c)
{
    registry& r = reg();
    std::lock_guard<std::mutex> g(r.m);
    const collation_oid id = c.id;
    auto it = r.by_oid.find(id);
    if (it == r.by_oid.end())
        return r.by_oid.emplace(id, std::make_unique<collator>(std::move(c))).first->second.get();
    const collator& o = *it->second;
    if (o.name == c.name && o.locale == c.locale && o.rules == c.rules && o.deterministic == c.deterministic)
        return it->second.get();
    r.retired.push_back(std::exchange(it->second, std::make_unique<collator>(std::move(c))));
    generation.fetch_add(1, std::memory_order_release);
    return it->second.get();
}

std::string icu_language_tag(std::string_view locale, std::string& why)
{
#if SOCKETLEY_ICU
    // A POSIX-style name (de_DE, de_DE@collation=phonebook) and a language tag alike, as PostgreSQL's
    // icu_language_tag reads them.
    const std::string in(locale);
    char id[ULOC_FULLNAME_CAPACITY];
    UErrorCode st = U_ZERO_ERROR;
    uloc_forLanguageTag(in.c_str(), id, sizeof id, nullptr, &st);
    if (U_FAILURE(st) || !*id)
    {
        st = U_ZERO_ERROR;
        uloc_canonicalize(in.c_str(), id, sizeof id, &st);
    }
    char tag[ULOC_FULLNAME_CAPACITY];
    UErrorCode st2 = U_ZERO_ERROR;
    uloc_toLanguageTag(id, tag, sizeof tag, true, &st2);
    if (U_FAILURE(st) || U_FAILURE(st2))
    {
        why = "could not convert locale name \"" + in + "\" to language tag: " + u_errorName(U_FAILURE(st) ? st : st2);
        return {};
    }
    return tag;
#else
    why = "ICU is not supported in this build";
    (void)locale;
    return {};
#endif
}

bool make_icu_collator(std::string_view locale, std::string_view rules, bool deterministic, collator& out,
                       std::string& why)
{
#if SOCKETLEY_ICU
    const std::string tag(locale);
    char id[ULOC_FULLNAME_CAPACITY];
    UErrorCode st = U_ZERO_ERROR;
    // The root locale under each of its names; any other is read as a language tag, as PostgreSQL 16 on does.
    if (tag.empty() || tag == "und" || tag == "root")
        id[0] = '\0';
    else
        uloc_forLanguageTag(tag.c_str(), id, sizeof id, nullptr, &st);
    if (U_FAILURE(st))
    {
        why = "could not convert locale name \"" + tag + "\" to ICU locale: " + u_errorName(st);
        return false;
    }
    st = U_ZERO_ERROR;
    UCollator* c = ucol_open(id, &st);
    if (U_FAILURE(st) || !c)
    {
        why = "could not open collator for locale \"" + tag + "\": " + u_errorName(st);
        return false;
    }
    if (!rules.empty())
    {
        // The locale's own rules with the given ones after them, its attributes kept, as PostgreSQL's
        // make_icu_collator does.
        int32_t n = 0;
        const UChar* base = ucol_getRules(c, &n);
        std::vector<UChar> all(base, base + n), extra;
        to_utf16(rules, extra);
        all.insert(all.end(), extra.begin(), extra.end());
        UParseError pe;
        st = U_ZERO_ERROR;
        UCollator* t = ucol_openRules(all.data(), static_cast<int32_t>(all.size()), UCOL_DEFAULT, UCOL_DEFAULT_STRENGTH,
                                      &pe, &st);
        if (U_FAILURE(st) || !t)
        {
            ucol_close(c);
            why = "could not open collator for locale \"" + tag + "\" with rules \"" + std::string(rules) +
                  "\": " + u_errorName(st);
            return false;
        }
        for (int a = 0; a < UCOL_ATTRIBUTE_COUNT; ++a)
        {
            UErrorCode s2 = U_ZERO_ERROR;
            const UColAttributeValue v = ucol_getAttribute(c, static_cast<UColAttribute>(a), &s2);
            if (U_SUCCESS(s2))
                ucol_setAttribute(t, static_cast<UColAttribute>(a), v, &s2);
        }
        ucol_close(c);
        c = t;
    }
    out.icu = std::shared_ptr<void>(c, [](void* p) { ucol_close(static_cast<UCollator*>(p)); });
    out.provider = 'i';
    out.deterministic = deterministic;
    out.locale = tag;
    out.rules = std::string(rules);
    return true;
#else
    (void)locale, (void)rules, (void)deterministic, (void)out;
    why = "ICU is not supported in this build";
    return false;
#endif
}

int collator::compare(std::string_view a, std::string_view b) const
{
#if SOCKETLEY_ICU
    if (icu)
    {
        UErrorCode st = U_ZERO_ERROR;
        const UCollationResult r = ucol_strcollUTF8(ucol(*this), a.data(), static_cast<int32_t>(a.size()), b.data(),
                                                    static_cast<int32_t>(b.size()), &st);
        if (r != UCOL_EQUAL || !deterministic)
            return r == UCOL_LESS ? -1 : r == UCOL_GREATER ? 1 : 0;
    }
#endif
    const int c = a.compare(b);
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

bool collator::equal(std::string_view a, std::string_view b) const
{
    if (deterministic)
        return a == b;
    return compare(a, b) == 0;
}

void collator::key(std::string_view s, std::string& out) const
{
    out.clear();
#if SOCKETLEY_ICU
    if (icu)
    {
        // The sort key in parts straight from the UTF-8, which needs no UTF-16 copy of it.
        UCharIterator it;
        uiter_setUTF8(&it, s.data(), static_cast<int32_t>(s.size()));
        uint32_t state[2] = {0, 0};
        for (;;)
        {
            constexpr int32_t part = 256;
            const size_t at = out.size();
            out.resize(at + part);
            UErrorCode st = U_ZERO_ERROR;
            const int32_t n = ucol_nextSortKeyPart(ucol(*this), &it, state, reinterpret_cast<uint8_t*>(&out[at]), part,
                                                   &st);
            out.resize(at + static_cast<size_t>(U_SUCCESS(st) ? n : 0));
            if (U_FAILURE(st) || n < part)
                break;
        }
        if (deterministic)
        {
            // A sort key holds no zero byte: the bytes after one break the ties the collation leaves.
            out.push_back('\0');
            out.append(s);
        }
        return;
    }
#endif
    out.assign(s);
}

std::string collator::version() const
{
#if SOCKETLEY_ICU
    if (icu)
    {
        UVersionInfo v;
        ucol_getVersion(ucol(*this), v);
        char buf[U_MAX_VERSION_STRING_LENGTH];
        u_versionToString(v, buf);
        return buf;
    }
#endif
    return provider == 'b' ? "1" : "";
}

bool icu_case_map(const collator& c, std::string_view s, int how, std::string& out)
{
#if SOCKETLEY_ICU
    // Title case needs ICU's word breaks, whose data this build leaves out: the caller's own initcap stands.
    if (!c.icu || how == 2)
        return false;
    std::vector<UChar> src, dst;
    to_utf16(s, src);
    char id[ULOC_FULLNAME_CAPACITY];
    UErrorCode st = U_ZERO_ERROR;
    uloc_forLanguageTag(c.locale.c_str(), id, sizeof id, nullptr, &st);
    if (U_FAILURE(st))
        id[0] = '\0';
    dst.resize(src.size() + 16);
    for (int round = 0; round < 2; ++round)
    {
        st = U_ZERO_ERROR;
        const int32_t n = how == 1 ? u_strToUpper(dst.data(), static_cast<int32_t>(dst.size()), src.data(),
                                                  static_cast<int32_t>(src.size()), id, &st)
                                   : u_strToLower(dst.data(), static_cast<int32_t>(dst.size()), src.data(),
                                                  static_cast<int32_t>(src.size()), id, &st);
        if (st == U_BUFFER_OVERFLOW_ERROR)
        {
            dst.resize(static_cast<size_t>(n));
            continue;
        }
        if (U_FAILURE(st))
            return false;
        dst.resize(static_cast<size_t>(n));
        break;
    }
    out.resize(dst.size() * 3 + 1);
    int32_t m = 0;
    st = U_ZERO_ERROR;
    u_strToUTF8(out.data(), static_cast<int32_t>(out.size()), &m, dst.data(), static_cast<int32_t>(dst.size()), &st);
    if (U_FAILURE(st))
        return false;
    out.resize(static_cast<size_t>(m));
    return true;
#else
    (void)c, (void)s, (void)how, (void)out;
    return false;
#endif
}

}   // namespace socketley::sql::db
