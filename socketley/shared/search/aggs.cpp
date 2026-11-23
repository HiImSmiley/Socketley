#include "aggs.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <limits>
#include <map>
#include <set>

#include "../json/json_escape.h"
#include "segment.h"

namespace socketley::search
{

std::string java_double(double d)
{
    if (std::isnan(d))
        return "NaN";
    if (std::isinf(d))
        return d < 0 ? "-Infinity" : "Infinity";
    const double a = std::fabs(d);
    char b[64];
    if (a == 0 || (a >= 1e-3 && a < 1e7))
    {
        auto r = std::to_chars(b, b + sizeof b, d);
        std::string s(b, r.ptr);
        if (s.find('.') == std::string::npos && s.find('e') == std::string::npos)
            s += ".0";
        return s;
    }
    // Java's scientific form: one digit before the point, at least one after, `E` and the exponent.
    auto r = std::to_chars(b, b + sizeof b, d, std::chars_format::scientific);
    std::string s(b, r.ptr);
    const size_t e = s.find('e');
    std::string mant = s.substr(0, e), exp = s.substr(e + 1);
    if (mant.find('.') == std::string::npos)
        mant += ".0";
    if (exp[0] == '+')
        exp.erase(0, 1);
    while (exp.size() > 1 && (exp[0] == '0' || (exp[0] == '-' && exp[1] == '0')))
        exp.erase(exp[0] == '-' ? 1 : 0, 1);
    return mant + "E" + exp;
}

namespace
{

std::string quoted(std::string_view s)
{
    std::string out;
    json::quote_into(out, s);
    return out;
}

// A number as a key: an integer as one (a long field's), else as Java writes a double.
std::string number_key(double d)
{
    if (std::floor(d) == d && std::fabs(d) < 9e15)
        return std::to_string(static_cast<int64_t>(d));
    return java_double(d);
}

struct runner
{
    const std::vector<agg_part>& all;
    const top_hits_fn& top_hits;
    std::map<std::pair<const view*, std::string>, view::field_values> cache;
    // Buckets of the whole request, nested ones too, at most ES's search.max_buckets; past it the answer is refused.
    static constexpr size_t most_buckets = 65536;
    size_t made{0};
    bool over{false};

    const view::field_values& values(const view* v, const std::string& field)
    {
        auto key = std::make_pair(v, field);
        auto it = cache.find(key);
        if (it == cache.end())
            it = cache.emplace(key, v->values_of(field, false)).first;
        return it->second;
    }

    bool strings_mode(const std::vector<agg_part>& parts, const std::string& field)
    {
        for (const agg_part& p : parts)
            if (!values(p.v, field).strings.empty())
                return true;
        return false;
    }

    // The documents of each part whose numbers in `field` lie in [lo, hi).
    std::vector<bitmap> in_range(const std::vector<agg_part>& parts, const std::string& field, double lo, double hi)
    {
        std::vector<bitmap> out;
        for (const agg_part& p : parts)
        {
            const auto& fv = values(p.v, field);
            bitmap b;
            const auto from = std::lower_bound(fv.numbers.begin(), fv.numbers.end(), lo);
            for (auto it = from; it != fv.numbers.end() && *it < hi; ++it)
                b |= fv.number_docs[static_cast<size_t>(it - fv.numbers.begin())];
            out.push_back(b & p.docs);
        }
        return out;
    }

    static std::vector<agg_part> narrowed(const std::vector<agg_part>& parts, const std::vector<bitmap>& by)
    {
        std::vector<agg_part> out;
        for (size_t i = 0; i < parts.size(); ++i)
            out.push_back({parts[i].v, i < by.size() ? by[i] : bitmap{}});
        return out;
    }

    static uint64_t count(const std::vector<agg_part>& parts)
    {
        uint64_t n = 0;
        for (const agg_part& p : parts)
            n += p.docs.size();
        return n;
    }

    std::string subs(const std::vector<agg_part>& parts, const agg_request& r)
    {
        std::string out;
        for (const agg_request& s : r.subs)
            out += "," + quoted(s.name) + ":" + one(parts, s);
        return out;
    }

    std::string bucket_body(const std::vector<agg_part>& parts, const agg_request& r)
    {
        if (over || ++made > most_buckets)
        {
            over = true;
            return "\"doc_count\":0";
        }
        return "\"doc_count\":" + std::to_string(count(parts)) + subs(parts, r);
    }

    struct metric
    {
        uint64_t n{0};
        double sum{0}, lo{std::numeric_limits<double>::infinity()}, hi{-std::numeric_limits<double>::infinity()};
    };

    metric numbers_of(const std::vector<agg_part>& parts, const std::string& field)
    {
        metric m;
        for (const agg_part& p : parts)
        {
            const auto& fv = values(p.v, field);
            for (size_t i = 0; i < fv.numbers.size(); ++i)
            {
                const uint64_t c = fv.number_docs[i].and_size(p.docs);
                if (!c)
                    continue;
                m.n += c;
                m.sum += fv.numbers[i] * static_cast<double>(c);
                m.lo = std::min(m.lo, fv.numbers[i]);
                m.hi = std::max(m.hi, fv.numbers[i]);
            }
        }
        return m;
    }

    std::string terms(const std::vector<agg_part>& parts, const agg_request& r)
    {
        struct entry
        {
            std::string key;   // as shown
            double number{0};
            uint64_t n{0};
            std::vector<bitmap> docs;
        };
        std::map<std::string, entry> strings;
        std::map<double, entry> numbers;
        const bool by_string = strings_mode(parts, r.field);
        const auto listed = [&](const std::string& key) {
            const std::string norm = facet_norm(key);
            if (!r.include.empty() &&
                std::none_of(r.include.begin(), r.include.end(), [&](const std::string& x) { return x == key || facet_norm(x) == norm; }))
                return false;
            return std::none_of(r.exclude.begin(), r.exclude.end(),
                                [&](const std::string& x) { return x == key || facet_norm(x) == norm; });
        };
        for (size_t pi = 0; pi < parts.size(); ++pi)
        {
            const agg_part& p = parts[pi];
            const auto& fv = values(p.v, r.field);
            if (by_string)
                for (size_t i = 0; i < fv.strings.size(); ++i)
                {
                    bitmap b = fv.string_docs[i] & p.docs;
                    if (b.empty() || !listed(fv.originals[i]))
                        continue;
                    entry& e = strings[fv.strings[i]];
                    if (e.key.empty())
                        e.key = fv.originals[i];
                    e.docs.resize(parts.size());
                    e.n += b.size();
                    e.docs[pi] = std::move(b);
                }
            else
                for (size_t i = 0; i < fv.numbers.size(); ++i)
                {
                    bitmap b = fv.number_docs[i] & p.docs;
                    if (b.empty() || !listed(number_key(fv.numbers[i])))
                        continue;
                    entry& e = numbers[fv.numbers[i]];
                    e.number = fv.numbers[i];
                    e.docs.resize(parts.size());
                    e.n += b.size();
                    e.docs[pi] = std::move(b);
                }
            if (r.missing)
            {
                bitmap b = p.docs - (fv.exists - fv.nulls);
                if (!b.empty())
                {
                    entry& e = strings["\x01missing"];
                    e.key = *r.missing;
                    e.docs.resize(parts.size());
                    e.n += b.size();
                    e.docs[pi] = std::move(b);
                }
            }
        }
        std::vector<entry*> all_entries;
        for (auto& [k, e] : strings)
            all_entries.push_back(&e);
        for (auto& [k, e] : numbers)
            all_entries.push_back(&e);
        std::erase_if(all_entries, [&](const entry* e) { return e->n < r.min_doc_count; });
        std::stable_sort(all_entries.begin(), all_entries.end(), [&](const entry* a, const entry* b) {
            if (!r.order_by_key && a->n != b->n)
                return r.order_desc ? a->n > b->n : a->n < b->n;
            const bool less = by_string ? a->key < b->key : a->number < b->number;
            const bool more = by_string ? b->key < a->key : b->number < a->number;
            if (r.order_by_key)
                return r.order_desc ? more : less;
            return less;
        });
        uint64_t other = 0;
        for (size_t i = r.size; i < all_entries.size(); ++i)
            other += all_entries[i]->n;
        if (all_entries.size() > r.size)
            all_entries.resize(r.size);
        std::string out = "{\"doc_count_error_upper_bound\":0,\"sum_other_doc_count\":" + std::to_string(other) +
                          ",\"buckets\":[";
        for (size_t i = 0; i < all_entries.size(); ++i)
        {
            const entry& e = *all_entries[i];
            out += i ? ",{" : "{";
            out += "\"key\":" + (by_string || e.key == r.missing.value_or("\x02") ? quoted(e.key) : number_key(e.number));
            out += "," + bucket_body(narrowed(parts, e.docs), r) + "}";
        }
        return out + "]}";
    }

    std::string histogram(const std::vector<agg_part>& parts, const agg_request& r, bool dated)
    {
        // Each distinct value's bucket key, and the documents of each bucket per part.
        std::map<double, std::vector<bitmap>> buckets;
        const auto key_of = [&](double v) -> double {
            if (!dated)
                return std::floor((v - r.offset) / r.interval) * r.interval + r.offset;
            const auto ms = static_cast<int64_t>(v);
            if (r.fixed_ms)
            {
                const int64_t off = static_cast<int64_t>(r.offset) - static_cast<int64_t>(r.tz_minutes) * 60'000;
                const int64_t k = (ms - off) / r.fixed_ms - ((ms - off) % r.fixed_ms < 0);
                return static_cast<double>(k * r.fixed_ms + off);
            }
            return static_cast<double>(round_down(ms, r.calendar, r.tz_minutes) + static_cast<int64_t>(r.offset));
        };
        for (size_t pi = 0; pi < parts.size(); ++pi)
        {
            const agg_part& p = parts[pi];
            const auto& fv = values(p.v, r.field);
            for (size_t i = 0; i < fv.numbers.size(); ++i)
            {
                bitmap b = fv.number_docs[i] & p.docs;
                if (b.empty())
                    continue;
                auto& slot = buckets[key_of(fv.numbers[i])];
                slot.resize(parts.size());
                slot[pi] |= b;
            }
        }
        // Empty buckets between the first and the last (and out to the extended bounds) where min_doc_count is 0.
        if (r.min_doc_count == 0 && (!buckets.empty() || (r.ext_min && r.ext_max)))
        {
            double lo = buckets.empty() ? key_of(*r.ext_min) : buckets.begin()->first;
            double hi = buckets.empty() ? key_of(*r.ext_max) : buckets.rbegin()->first;
            if (r.ext_min)
                lo = std::min(lo, key_of(*r.ext_min));
            if (r.ext_max)
                hi = std::max(hi, key_of(*r.ext_max));
            size_t guard = 0;
            for (double k = lo; k <= hi && guard < 100000; ++guard)
            {
                // Empty buckets count toward the request's bound too: a wide field and a small interval are refused.
                if (made + buckets.size() > most_buckets)
                {
                    over = true;
                    break;
                }
                buckets.try_emplace(k, std::vector<bitmap>(parts.size()));
                if (!dated)
                    k += r.interval;
                else if (r.fixed_ms)
                    k += static_cast<double>(r.fixed_ms);
                else
                    k = static_cast<double>(add_units(static_cast<int64_t>(k), 1, r.calendar, r.tz_minutes));
            }
        }
        std::string out = "{\"buckets\":[";
        bool first = true;
        for (auto& [k, docs] : buckets)
        {
            docs.resize(parts.size());
            const auto bp = narrowed(parts, docs);
            if (count(bp) < r.min_doc_count)
                continue;
            out += first ? "{" : ",{";
            first = false;
            if (dated)
                out += "\"key_as_string\":" + quoted(format_iso_date(static_cast<int64_t>(k), r.tz_minutes)) +
                       ",\"key\":" + std::to_string(static_cast<int64_t>(k));
            else
                out += "\"key\":" + java_double(k);
            out += "," + bucket_body(bp, r) + "}";
        }
        return out + "]}";
    }

    std::string ranges(const std::vector<agg_part>& parts, const agg_request& r, bool dated)
    {
        std::string out = "{\"buckets\":[";
        for (size_t i = 0; i < r.ranges.size(); ++i)
        {
            const auto& b = r.ranges[i];
            const double lo = b.from.value_or(-std::numeric_limits<double>::infinity());
            const double hi = b.to.value_or(std::numeric_limits<double>::infinity());
            const auto show = [&](double d) {
                return dated ? format_iso_date(static_cast<int64_t>(d), r.tz_minutes) : java_double(d);
            };
            const std::string key = b.key ? *b.key
                                           : (b.from ? show(*b.from) : std::string("*")) + "-" +
                                                 (b.to ? show(*b.to) : std::string("*"));
            out += i ? ",{" : "{";
            out += "\"key\":" + quoted(key);
            if (b.from)
            {
                out += ",\"from\":" + (dated ? java_double(*b.from) : java_double(*b.from));
                if (dated)
                    out += ",\"from_as_string\":" + quoted(show(*b.from));
            }
            if (b.to)
            {
                out += ",\"to\":" + java_double(*b.to);
                if (dated)
                    out += ",\"to_as_string\":" + quoted(show(*b.to));
            }
            out += "," + bucket_body(narrowed(parts, in_range(parts, r.field, lo, hi)), r) + "}";
        }
        return out + "]}";
    }

    std::string one(const std::vector<agg_part>& parts, const agg_request& r)
    {
        using K = agg_request::kind;
        switch (r.k)
        {
        case K::terms: return terms(parts, r);
        case K::histogram: return histogram(parts, r, false);
        case K::date_histogram: return histogram(parts, r, true);
        case K::range: return ranges(parts, r, false);
        case K::date_range: return ranges(parts, r, true);
        case K::filter:
        {
            std::vector<bitmap> by;
            for (const agg_part& p : parts)
                by.push_back(p.docs & p.v->filtered(r.filter));
            return "{" + bucket_body(narrowed(parts, by), r) + "}";
        }
        case K::filters:
        {
            std::string out = r.anonymous ? "{\"buckets\":[" : "{\"buckets\":{";
            for (size_t i = 0; i < r.named.size(); ++i)
            {
                std::vector<bitmap> by;
                for (const agg_part& p : parts)
                    by.push_back(p.docs & p.v->filtered(r.named[i].second));
                out += i ? "," : "";
                if (!r.anonymous)
                    out += quoted(r.named[i].first) + ":";
                out += "{" + bucket_body(narrowed(parts, by), r) + "}";
            }
            return out + (r.anonymous ? "]}" : "}}");
        }
        case K::global:
            return "{" + bucket_body(all, r) + "}";
        case K::missing:
        {
            std::vector<bitmap> by;
            for (const agg_part& p : parts)
            {
                const auto& fv = values(p.v, r.field);
                by.push_back(p.docs - (fv.exists - fv.nulls));
            }
            return "{" + bucket_body(narrowed(parts, by), r) + "}";
        }
        case K::cardinality:
        {
            std::set<std::string> distinct;
            std::set<double> numbers;
            const bool by_string = strings_mode(parts, r.field);
            for (const agg_part& p : parts)
            {
                const auto& fv = values(p.v, r.field);
                if (by_string)
                {
                    for (size_t i = 0; i < fv.strings.size(); ++i)
                        if (fv.string_docs[i].intersects(p.docs))
                            distinct.insert(fv.strings[i]);
                }
                else
                    for (size_t i = 0; i < fv.numbers.size(); ++i)
                        if (fv.number_docs[i].intersects(p.docs))
                            numbers.insert(fv.numbers[i]);
            }
            return "{\"value\":" + std::to_string(distinct.size() + numbers.size()) + "}";
        }
        case K::value_count:
        {
            uint64_t n = 0;
            const bool by_string = strings_mode(parts, r.field);
            for (const agg_part& p : parts)
            {
                const auto& fv = values(p.v, r.field);
                if (by_string)
                    for (const bitmap& b : fv.string_docs)
                        n += b.and_size(p.docs);
                else
                    for (const bitmap& b : fv.number_docs)
                        n += b.and_size(p.docs);
            }
            return "{\"value\":" + std::to_string(n) + "}";
        }
        case K::min:
        case K::max:
        case K::avg:
        case K::sum:
        case K::stats:
        {
            const metric m = numbers_of(parts, r.field);
            const auto or_null = [&](double d) { return m.n ? java_double(d) : std::string("null"); };
            if (r.k == K::min)
                return "{\"value\":" + or_null(m.lo) + "}";
            if (r.k == K::max)
                return "{\"value\":" + or_null(m.hi) + "}";
            if (r.k == K::avg)
                return "{\"value\":" + or_null(m.n ? m.sum / static_cast<double>(m.n) : 0) + "}";
            if (r.k == K::sum)
                return "{\"value\":" + java_double(m.sum) + "}";
            return "{\"count\":" + std::to_string(m.n) + ",\"min\":" + or_null(m.lo) + ",\"max\":" + or_null(m.hi) +
                   ",\"avg\":" + or_null(m.n ? m.sum / static_cast<double>(m.n) : 0) + ",\"sum\":" + java_double(m.sum) + "}";
        }
        case K::top_hits:
            return top_hits ? top_hits(parts, r) : std::string("{\"hits\":{\"total\":{\"value\":0,\"relation\":\"eq\"},\"max_score\":null,\"hits\":[]}}");
        }
        return "{}";
    }
};

}   // namespace

std::string run_aggs(const std::vector<agg_part>& parts, const std::vector<agg_part>& all_docs,
                     const std::vector<agg_request>& reqs, const top_hits_fn& top_hits, size_t* too_many)
{
    runner r{all_docs, top_hits, {}};
    std::string out;
    for (size_t i = 0; i < reqs.size() && !r.over; ++i)
        out += (i ? "," : "") + quoted(reqs[i].name) + ":" + r.one(parts, reqs[i]);
    // The bound can be passed while empty buckets are made, before any is counted: what was asked is more than it.
    if (too_many)
        *too_many = r.over ? std::max(r.made, runner::most_buckets + 1) : 0;
    return out;
}

}   // namespace socketley::search
