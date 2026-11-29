// Elasticsearch's Query DSL, aggregations, sort and Lucene query syntax read into the library's query tree and
// aggregation requests, against one partition's view (its words for fuzzy, prefix and wildcard terms).
#include "search_es.h"

#include <algorithm>
#include <charconv>
#include <cmath>

#include "../../shared/json/json_escape.h"
#include "../../shared/search/dates.h"
#include "../../shared/search/regex_terms.h"
#include "../../shared/search/segment.h"
#include "../../shared/search/stem.h"
#include "../../shared/search/text.h"
#include "../../shared/util/nesting.h"

namespace socketley::search
{

std::string es_error::json() const
{
    std::string t, r;
    json::quote_into(t, type);
    json::quote_into(r, reason);
    return "{\"error\":{\"root_cause\":[{\"type\":" + t + ",\"reason\":" + r + "}],\"type\":" + t + ",\"reason\":" + r +
           "},\"status\":" + std::to_string(status) + "}";
}

std::string es_key(std::string_view id)
{
    bool plain = !id.empty() && id.size() <= 511 && !id.starts_with("__");
    for (const char c : id)
        plain = plain && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-');
    if (plain)
        return std::string(id);
    static constexpr char hex[] = "0123456789abcdef";
    std::string out = "__";
    for (const char c : id)
    {
        out += hex[static_cast<unsigned char>(c) >> 4];
        out += hex[static_cast<unsigned char>(c) & 15];
    }
    return out;
}

std::string es_id(std::string_view key)
{
    if (!key.starts_with("__") || key.size() % 2 != 0)
        return std::string(key);
    std::string out;
    const auto nib = [](char c) { return c >= 'a' ? c - 'a' + 10 : c - '0'; };
    for (size_t i = 2; i + 1 < key.size(); i += 2)
        out += static_cast<char>(nib(key[i]) << 4 | nib(key[i + 1]));
    return out;
}

bool es_index_name(std::string_view name, std::string& why)
{
    static constexpr std::string_view meili[] = {"indexes", "multi-search", "keys",      "tasks",        "batches",
                                                  "health",  "version",      "stats",     "dumps",        "snapshots",
                                                  "swap-indexes", "experimental-features", "metrics", "webhooks",
                                                  "collections", "multi_search", "aliases"};
    if (name.empty() || name.size() > 255)
        why = "must not be empty or longer than 255 bytes";
    else if (name == "." || name == "..")
        why = "must not be '.' or '..'";
    else if (name[0] == '_' || name[0] == '-' || name[0] == '+')
        why = "must not start with '_', '-', or '+'";
    else if (name.find_first_of("\\/*?\"<>| ,#:") != std::string_view::npos ||
             std::any_of(name.begin(), name.end(), [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; }))
        why = "must not contain the following characters [ , \", *, \\, <, |, ,, >, /, ?]";
    else if (std::any_of(name.begin(), name.end(), [](char c) { return c >= 'A' && c <= 'Z'; }))
        why = "must be lowercase";
    else if (std::find(std::begin(meili), std::end(meili), name) != std::end(meili))
        why = "is a path of the Meilisearch or Typesense API on this port";
    else
        return true;
    return false;
}

std::string es_field(const es_context& c, std::string_view name)
{
    if (name.ends_with(".keyword") && c.v && c.v->fields->find(name) < 0)
        return std::string(name.substr(0, name.size() - 8));
    return std::string(name);
}

namespace
{

using json::jvalue;

query_node kind_node(query_node::kind k)
{
    query_node q;
    q.k = k;
    return q;
}

const jvalue* key_of(const jvalue& o, std::string_view k)
{
    if (o.k != jvalue::kind::object)
        return nullptr;
    for (const auto& [n, v] : o.members)
        if (n == k)
            return &v;
    return nullptr;
}

std::string text_of(const jvalue& v)
{
    switch (v.k)
    {
    case jvalue::kind::string:
    case jvalue::kind::number: return v.s;
    case jvalue::kind::boolean: return v.b ? "true" : "false";
    default: return {};
    }
}

double number_of(const jvalue* v, double fallback)
{
    if (!v)
        return fallback;
    double d = fallback;
    const std::string s = text_of(*v);
    std::from_chars(s.data(), s.data() + s.size(), d);
    return d;
}

// A count a request names, held to [0, most]: a negative, NaN or huge one made an integer would be undefined.
size_t count_of(const jvalue* v, size_t fallback, size_t most)
{
    const double d = number_of(v, static_cast<double>(fallback));
    if (!(d > 0))
        return 0;
    return d >= static_cast<double>(most) ? most : static_cast<size_t>(d);
}

// How deep queries nest, bool in bool and a query_string's groups among them: Elasticsearch's
// indices.query.bool.max_nested_depth as plan 9.3 sets it, held on the shared nesting_guard (util/nesting.h).
constexpr int es_nested_depth = 20;

es_error fail(std::string reason, std::string type = "parsing_exception", int status = 400)
{
    es_error e;
    e.status = status;
    e.type = std::move(type);
    e.reason = std::move(reason);
    return e;
}

bool is_text(const es_context& c, const std::string& field)
{
    const auto it = c.types.find(field);
    return it != c.types.end() && (it->second == "text" || it->second == "match_only_text");
}

bool is_date(const es_context& c, const std::string& field)
{
    const auto it = c.types.find(field);
    return it != c.types.end() && (it->second == "date" || it->second == "date_nanos");
}

// The words of `text` as the index cut them.
std::vector<std::string> analyze(const es_context& c, std::string_view text)
{
    std::vector<piece> ps;
    c.v->cutter->cut_into(text, ps);
    std::vector<std::string> out;
    for (const piece& p : ps)
        if (p.kind == piece_kind::word && !p.lemma.empty())
            out.push_back(p.lemma);
    return out;
}

// `fuzziness` as ES reads it for a word of `len` code points: AUTO (0 to 2, 1 to 5, 2 beyond), AUTO:low,high, or 0-2.
uint32_t edits(const jvalue* f, size_t len)
{
    if (!f)
        return 0;
    std::string s = text_of(*f);
    if (s.starts_with("AUTO") || s.starts_with("auto"))
    {
        size_t lo = 3, hi = 6;
        if (const size_t colon = s.find(':'); colon != std::string::npos)
        {
            const size_t comma = s.find(',', colon);
            std::from_chars(s.data() + colon + 1, s.data() + (comma == std::string::npos ? s.size() : comma), lo);
            if (comma != std::string::npos)
                std::from_chars(s.data() + comma + 1, s.data() + s.size(), hi);
        }
        return len < lo ? 0 : len < hi ? 1 : 2;
    }
    uint32_t n = 0;
    std::from_chars(s.data(), s.data() + s.size(), n);
    return std::min<uint32_t>(n, 2);
}

size_t code_points(std::string_view s)
{
    size_t n = 0;
    for (const char ch : s)
        n += (static_cast<unsigned char>(ch) & 0xC0) != 0x80;
    return n;
}

query_node::term word_term(const es_context& c, const std::string& w, const jvalue* fuzziness, uint32_t prefix_length,
                           size_t max_expansions, bool prefix)
{
    query_node::term t;
    if (prefix)
        t.words = prefix_words(*c.v, w, max_expansions);
    const uint32_t d = edits(fuzziness, code_points(w));
    if (d)
        for (auto& x : fuzzy_words(*c.v, w, d, prefix_length, max_expansions))
            if (std::none_of(t.words.begin(), t.words.end(), [&](const auto& y) { return y.first == x.first; }))
                t.words.push_back(std::move(x));
    if (std::none_of(t.words.begin(), t.words.end(), [&](const auto& y) { return y.first == w; }))
        t.words.insert(t.words.begin(), {w, 1.0});
    // The word's stem and its synonyms where the index has them, as an analysis gives a query the documents' tokens.
    if (!c.v || !c.v->settings)
        return t;
    const index_settings& s = *c.v->settings;
    const auto add = [&](std::string x) {
        if (!x.empty() && std::none_of(t.words.begin(), t.words.end(), [&](const auto& y) { return y.first == x; }))
            t.words.emplace_back(std::move(x), 1.0);
    };
    if (!s.roles.stem.empty())
    {
        if (!c.stems)
            c.stems = stemmer_for(s.roles.stem);
        if (c.stems->active())
            if (const std::string st = c.stems->stem(w); !st.empty())
            {
                // A word that is its own stem is indexed as the word alone, another word's stem after "\x01".
                if (st != w)
                    add(st);
                add("\x01" + st);
            }
    }
    if (const auto it = s.synonyms.find(w); it != s.synonyms.end())
        for (const std::string& syn : it->second)
            if (const auto ws = analyze(c, syn); ws.size() == 1)
                add(ws[0]);
    return t;
}

// minimum_should_match against `n` clauses: `2`, `-1`, `75%`, `-25%`.
size_t should_match(const jvalue* m, size_t n)
{
    if (!m)
        return 0;
    std::string s = text_of(*m);
    if (s.empty())
        return 0;
    const bool pct = s.back() == '%';
    if (pct)
        s.pop_back();
    long v = 0;
    std::from_chars(s.data(), s.data() + s.size(), v);
    long need = pct ? static_cast<long>(std::floor(static_cast<double>(n) * static_cast<double>(std::labs(v)) / 100.0)) : std::labs(v);
    if (v < 0)
        need = static_cast<long>(n) - need;
    return static_cast<size_t>(std::clamp<long>(need, 0, static_cast<long>(n)));
}

filter_node leaf(filter_node::kind k, std::string field, std::vector<std::string> values)
{
    filter_node f;
    f.k = k;
    f.field = std::move(field);
    f.values = std::move(values);
    return f;
}

query_node filter_query(filter_node f, double boost = 1.0)
{
    query_node q;
    q.k = query_node::kind::filter;
    q.filter = std::move(f);
    q.boost = boost;
    return q;
}

// A field's object form `{"field": {...}}` or short form `{"field": value}`: the field and its options.
bool field_body(const jvalue& v, std::string& field, const jvalue*& body, es_error& err, std::string_view what)
{
    for (const auto& [n, x] : v.members)
        if (n != "boost" && n != "_name")
        {
            field = n;
            body = &x;
            return true;
        }
    err = fail("[" + std::string(what) + "] query malformed, no field");
    return false;
}

bool bound(const es_context& c, const std::string& field, const jvalue& x, bool up, int tz, double& out)
{
    const std::string s = text_of(x);
    if (x.k == jvalue::kind::number && !is_date(c, field))
    {
        std::from_chars(s.data(), s.data() + s.size(), out);
        return true;
    }
    int64_t ms = 0;
    if ((is_date(c, field) || x.k == jvalue::kind::string) && date_math(s, c.now_ms, up, tz, ms))
    {
        // A number given to a date field is milliseconds, as ES reads one.
        out = static_cast<double>(ms);
        return true;
    }
    const auto r = std::from_chars(s.data(), s.data() + s.size(), out);
    return r.ec == std::errc{};
}

std::string num(double d)
{
    char b[40];
    const auto r = std::to_chars(b, b + sizeof b, d);
    return std::string(b, r.ptr);
}

// The words of the view a pattern matches whole, at most `max`.
std::vector<std::pair<std::string, double>> pattern_words(const es_context& c, const regex& r, size_t max)
{
    const std::string start = literal_prefix(r);
    std::vector<std::pair<std::string, double>> out;
    std::vector<std::string> seen;
    for (const auto& seg : c.v->segs)
        for (size_t i = seg->first_word_at_or_after(start); i < seg->words.size() && seg->words[i].starts_with(start); ++i)
        {
            const std::string& w = seg->words[i];
            if (w.empty() || w[0] == '\x01' || !r.matches(w))
                continue;
            if (std::find(seen.begin(), seen.end(), w) == seen.end())
            {
                seen.push_back(w);
                out.push_back({w, 1.0});
                if (out.size() >= max)
                    return out;
            }
        }
    return out;
}

// The facet values of `field` a pattern matches, for a keyword field's wildcard or regexp.
std::vector<std::string> pattern_values(const es_context& c, const std::string& field, const regex& r)
{
    std::vector<std::string> out;
    const view::field_values fv = c.v->values_of(field, false);
    for (size_t i = 0; i < fv.strings.size(); ++i)
        if (r.matches(fv.originals[i]) || r.matches(fv.strings[i]))
            out.push_back(fv.originals[i]);
    return out;
}

bool pattern_query(const es_context& c, const std::string& field, const std::string& pattern, bool wildcard,
                   bool fold, double boost, query_node& out, es_error& err)
{
    regex r;
    std::string why;
    std::string text = wildcard ? wildcard_to_regex(fold ? pattern : pattern) : pattern;
    if (!r.compile(text, why, regex::syntax::re2, false, fold || is_text(c, field)))
    {
        err = fail("failed to parse " + std::string(wildcard ? "wildcard" : "regexp") + " [" + pattern + "]: " + why,
                   "query_shard_exception");
        return false;
    }
    if (is_text(c, field))
    {
        out.k = query_node::kind::words;
        out.fields = {{field, 1.0}};
        out.terms = {query_node::term{pattern_words(c, r, 1024)}};
        out.boost = boost;
        if (out.terms[0].words.empty())
            out.k = query_node::kind::none;
        return true;
    }
    const auto values = pattern_values(c, field, r);
    if (values.empty())
    {
        out.k = query_node::kind::none;
        return true;
    }
    out = filter_query(leaf(filter_node::kind::in, field, values), boost);
    return true;
}

bool match_query(const es_context& c, const std::string& field, const jvalue& body, bool bool_prefix, query_node& out,
                 es_error& err)
{
    const jvalue* text = body.k == jvalue::kind::object ? key_of(body, "query") : &body;
    if (!text)
    {
        err = fail("[match] requires query value");
        return false;
    }
    const jvalue* op = key_of(body, "operator");
    const bool all = op && (text_of(*op) == "and" || text_of(*op) == "AND");
    const jvalue* fz = key_of(body, "fuzziness");
    const uint32_t pl = static_cast<uint32_t>(count_of(key_of(body, "prefix_length"), 0, 1000));
    const size_t me = count_of(key_of(body, "max_expansions"), 50, 10000);
    const auto words = analyze(c, text_of(*text));
    out.k = query_node::kind::words;
    out.fields = {{field, 1.0}};
    out.boost = number_of(key_of(body, "boost"), 1.0);
    for (size_t i = 0; i < words.size(); ++i)
        out.terms.push_back(word_term(c, words[i], fz, pl, me, bool_prefix && i + 1 == words.size()));
    out.need = all ? out.terms.size() : std::max<size_t>(1, should_match(key_of(body, "minimum_should_match"), words.size()));
    if (words.empty())
    {
        const jvalue* z = key_of(body, "zero_terms_query");
        out = query_node{};
        out.k = z && text_of(*z) == "all" ? query_node::kind::all : query_node::kind::none;
    }
    (void)err;
    return true;
}

bool phrase_query(const es_context& c, const std::vector<std::pair<std::string, double>>& fields, const jvalue& body,
                  bool prefix, query_node& out, es_error& err)
{
    const jvalue* text = body.k == jvalue::kind::object ? key_of(body, "query") : &body;
    if (!text)
    {
        err = fail("[match_phrase] requires query value");
        return false;
    }
    const auto words = analyze(c, text_of(*text));
    out.k = query_node::kind::phrase;
    out.fields = fields;
    out.slop = static_cast<uint32_t>(count_of(key_of(body, "slop"), 0, 100000));
    out.boost = number_of(key_of(body, "boost"), 1.0);
    const size_t me = count_of(key_of(body, "max_expansions"), 50, 10000);
    for (size_t i = 0; i < words.size(); ++i)
        out.terms.push_back(word_term(c, words[i], nullptr, 0, me, prefix && i + 1 == words.size()));
    if (words.empty())
        out.k = query_node::kind::none;
    return true;
}

// `title^3` into the field and its boost; `*` and `name*` into every field of the view they match.
std::vector<std::pair<std::string, double>> boosted_fields(const es_context& c, const jvalue* list)
{
    std::vector<std::pair<std::string, double>> out;
    const auto add = [&](const std::string& spec) {
        const size_t caret = spec.find('^');
        double boost = 1.0;
        if (caret != std::string::npos)
            std::from_chars(spec.data() + caret + 1, spec.data() + spec.size(), boost);
        const std::string name = spec.substr(0, caret);
        if (name.find('*') != std::string::npos)
        {
            for (const std::string& f : c.v->fields->names())
                if (!f.starts_with('_') && pattern_matches(name, f) && (c.types.empty() || !c.types.count(f) || is_text(c, f)))
                    out.push_back({f, boost});
            return;
        }
        out.push_back({es_field(c, name), boost});
    };
    if (list && list->k == jvalue::kind::array)
        for (const jvalue& x : list->items)
            add(text_of(x));
    else if (list && list->k == jvalue::kind::string)
        add(list->s);
    else
        add("*");
    return out;
}

// A geo point as Elasticsearch writes one: {lat, lon}, [lon, lat] or "lat,lon".
bool geo_point_of(const jvalue& x, double& lat, double& lng)
{
    lat = lng = 1e9;
    if (x.k == jvalue::kind::object)
    {
        lat = number_of(key_of(x, "lat"), 1e9);
        lng = number_of(key_of(x, "lon") ? key_of(x, "lon") : key_of(x, "lng"), 1e9);
    }
    else if (x.k == jvalue::kind::array && x.items.size() >= 2)
    {
        lng = number_of(&x.items[0], 1e9);
        lat = number_of(&x.items[1], 1e9);
    }
    else if (x.k == jvalue::kind::string)
    {
        const size_t comma = x.s.find(',');
        lat = std::strtod(x.s.substr(0, comma).c_str(), nullptr);
        lng = comma == std::string::npos ? 1e9 : std::strtod(x.s.substr(comma + 1).c_str(), nullptr);
    }
    return lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180;
}

// A distance as Elasticsearch writes one ("500km", "10mi", a number of metres), in metres.
bool metres_of(const jvalue& x, double& out)
{
    if (x.k == jvalue::kind::number)
    {
        out = number_of(&x, 0);
        return true;
    }
    const std::string text = text_of(x);
    double n = 0;
    const auto r = std::from_chars(text.data(), text.data() + text.size(), n);
    std::string unit(r.ptr, static_cast<size_t>(text.data() + text.size() - r.ptr));
    while (!unit.empty() && unit.front() == ' ')
        unit.erase(0, 1);
    static const std::pair<std::string_view, double> units[] = {
        {"km", 1000}, {"kilometers", 1000}, {"m", 1}, {"meters", 1}, {"", 1}, {"cm", 0.01}, {"mm", 0.001},
        {"mi", 1609.344}, {"miles", 1609.344}, {"yd", 0.9144}, {"ft", 0.3048}, {"in", 0.0254}, {"nmi", 1852},
        {"NM", 1852}};
    for (const auto& [u, m] : units)
        if (unit == u && r.ec == std::errc{})
        {
            out = n * m;
            return true;
        }
    return false;
}

bool decay_function(const es_context& c, const jvalue& spec, query_node::function& f, es_error& err)
{
    for (const auto& [field, o] : spec.members)
    {
        if (field == "multi_value_mode")
            continue;
        f.field = es_field(c, field);
        const jvalue* origin = key_of(o, "origin");
        const jvalue* scale = key_of(o, "scale");
        if (!scale)
        {
            err = fail("[" + field + "] must have a scale");
            return false;
        }
        // A geo_point field decays over the distance from its origin.
        if (const auto t = c.types.find(f.field); t != c.types.end() && t->second == "geo_point")
        {
            f.geo = true;
            f.origin = 0;
            if (!origin || !geo_point_of(*origin, f.lat, f.lng))
            {
                err = fail("[" + field + "] must have an origin such as \"52.37, 4.89\" or {\"lat\": 52.37, \"lon\": 4.89}");
                return false;
            }
            const jvalue* off = key_of(o, "offset");
            if (!metres_of(*scale, f.scale) || (off && !metres_of(*off, f.offset)))
            {
                err = fail("unable to parse scale [" + text_of(*scale) + "] of [" + field + "] as a distance");
                return false;
            }
            f.decay = number_of(key_of(o, "decay"), 0.5);
            if (f.scale <= 0 || f.decay <= 0 || f.decay >= 1)
            {
                err = fail("[" + field + "] decay must be in (0, 1) and scale positive");
                return false;
            }
            return true;
        }
        const bool dated = is_date(c, f.field) || (origin && origin->k == jvalue::kind::string) ||
                           (scale->k == jvalue::kind::string);
        if (dated)
        {
            int64_t ms = c.now_ms;
            if (origin && !date_math(text_of(*origin), c.now_ms, false, 0, ms))
            {
                err = fail("unable to parse origin [" + text_of(*origin) + "]");
                return false;
            }
            f.origin = static_cast<double>(ms);
            const auto span = [&](const jvalue* x, double& into) {
                if (!x)
                    return true;
                int64_t d = 0;
                if (x->k == jvalue::kind::number)
                    into = number_of(x, 0);
                else if (parse_fixed_interval(text_of(*x), d))
                    into = static_cast<double>(d);
                else
                    return false;
                return true;
            };
            if (!span(scale, f.scale) || !span(key_of(o, "offset"), f.offset))
            {
                err = fail("unable to parse scale [" + text_of(*scale) + "]");
                return false;
            }
        }
        else
        {
            f.origin = number_of(origin, 0);
            f.scale = number_of(scale, 1);
            f.offset = number_of(key_of(o, "offset"), 0);
        }
        f.decay = number_of(key_of(o, "decay"), 0.5);
        if (f.scale <= 0 || f.decay <= 0 || f.decay >= 1)
        {
            err = fail("[" + field + "] decay must be in (0, 1) and scale positive");
            return false;
        }
        return true;
    }
    err = fail("decay function needs a field");
    return false;
}

bool score_function(const es_context& c, const jvalue& fn, query_node::function& f, es_error& err)
{
    if (const jvalue* flt = key_of(fn, "filter"))
    {
        query_node q;
        if (!es_query(*flt, c, q, err))
            return false;
        if (q.k != query_node::kind::filter)
        {
            // A filter that is not a plain filter is evaluated as a query; its documents become the filter.
            err = fail("a function's filter must be a term, terms, range, exists, ids or bool of them");
            return false;
        }
        f.filter = q.filter;
    }
    f.weight = number_of(key_of(fn, "weight"), 1.0);
    if (const jvalue* fv = key_of(fn, "field_value_factor"))
    {
        f.k = query_node::function::kind::field_value_factor;
        f.field = es_field(c, text_of(key_of(*fv, "field") ? *key_of(*fv, "field") : jvalue{}));
        f.factor = number_of(key_of(*fv, "factor"), 1.0);
        if (const jvalue* m = key_of(*fv, "missing"))
        {
            f.missing = number_of(m, 1.0);
            f.has_missing = true;
        }
        if (const jvalue* m = key_of(*fv, "modifier"))
            f.modifier = text_of(*m);
        return true;
    }
    for (const char* d : {"gauss", "exp", "linear"})
        if (const jvalue* spec = key_of(fn, d))
        {
            f.k = std::string_view(d) == "gauss" ? query_node::function::kind::gauss
                  : std::string_view(d) == "exp" ? query_node::function::kind::exp
                                                 : query_node::function::kind::linear;
            return decay_function(c, *spec, f, err);
        }
    if (const jvalue* rs = key_of(fn, "random_score"))
    {
        f.k = query_node::function::kind::random;
        f.seed = static_cast<uint64_t>(count_of(key_of(*rs, "seed"), static_cast<size_t>(c.now_ms), size_t{1} << 53));
        return true;
    }
    if (key_of(fn, "script_score"))
    {
        err = fail("[script_score] is not supported: socketley runs no scripts in queries", "illegal_argument_exception");
        return false;
    }
    f.k = query_node::function::kind::weight;
    return true;
}

}   // namespace

bool es_query(const jvalue& q, const es_context& c, query_node& out, es_error& err)
{
    out = query_node{};
    // Queries nest at most 20 deep (plan 9.3), as Elasticsearch bounds bool's nesting, on the shared guard.
    const nesting_guard deeper(c.depth, es_nested_depth);
    if (!deeper)
    {
        err = fail("The nested depth of the query exceeds the maximum nested depth for queries set in "
                   "[indices.query.bool.max_nested_depth]");
        return false;
    }
    if (q.k != jvalue::kind::object || q.members.size() != 1)
    {
        err = fail(q.k == jvalue::kind::object && q.members.empty() ? "query malformed, empty clause found"
                                                                      : "[_na] query malformed, must start with start_object");
        return false;
    }
    const std::string& type = q.members[0].first;
    const jvalue& b = q.members[0].second;
    const double boost = number_of(key_of(b, "boost"), 1.0);
    if (type == "match_all")
    {
        out.k = query_node::kind::all;
        out.boost = boost;
        return true;
    }
    if (type == "match_none")
    {
        out.k = query_node::kind::none;
        return true;
    }
    if (type == "match" || type == "match_bool_prefix")
    {
        std::string field;
        const jvalue* body = nullptr;
        if (!field_body(b, field, body, err, type))
            return false;
        return match_query(c, es_field(c, field), *body, type == "match_bool_prefix", out, err);
    }
    if (type == "match_phrase" || type == "match_phrase_prefix")
    {
        std::string field;
        const jvalue* body = nullptr;
        if (!field_body(b, field, body, err, type))
            return false;
        return phrase_query(c, {{es_field(c, field), 1.0}}, *body, type == "match_phrase_prefix", out, err);
    }
    if (type == "multi_match")
    {
        const jvalue* text = key_of(b, "query");
        if (!text)
        {
            err = fail("[multi_match] requires query value");
            return false;
        }
        const auto fields = boosted_fields(c, key_of(b, "fields"));
        const std::string mode = key_of(b, "type") ? text_of(*key_of(b, "type")) : "best_fields";
        if (mode == "phrase" || mode == "phrase_prefix")
            return phrase_query(c, fields, b, mode == "phrase_prefix", out, err);
        if (!match_query(c, "", b, mode == "bool_prefix", out, err))
            return false;
        if (out.k == query_node::kind::words)
        {
            out.fields = fields;
            out.sum_fields = mode == "most_fields" || mode == "cross_fields";
        }
        return true;
    }
    if (type == "query_string" || type == "simple_query_string")
    {
        const jvalue* text = key_of(b, "query");
        if (!text)
        {
            err = fail("[" + type + "] must be provided with a [query]");
            return false;
        }
        std::vector<std::pair<std::string, double>> fields;
        if (const jvalue* df = key_of(b, "default_field"))
            fields = boosted_fields(c, df);
        else
            fields = boosted_fields(c, key_of(b, "fields"));
        const jvalue* op = key_of(b, "default_operator");
        const bool all = op && (text_of(*op) == "AND" || text_of(*op) == "and");
        if (!es_query_string(text_of(*text), fields, all, type == "simple_query_string", c, out, err))
            return false;
        out.boost *= boost;
        return true;
    }
    if (type == "bool")
    {
        out.k = query_node::kind::boolean;
        out.boost = boost;
        for (const auto& [occur, list] : b.members)
        {
            std::vector<query_node>* into = occur == "must"       ? &out.must
                                            : occur == "should"   ? &out.should
                                            : occur == "filter"   ? &out.filters
                                            : occur == "must_not" ? &out.must_not
                                                                  : nullptr;
            if (!into)
            {
                if (occur == "minimum_should_match" || occur == "boost" || occur == "_name" ||
                    occur == "adjust_pure_negative")
                    continue;
                err = fail("[bool] query does not support [" + occur + "]");
                return false;
            }
            const auto add = [&](const jvalue& x) {
                query_node k;
                if (!es_query(x, c, k, err))
                    return false;
                into->push_back(std::move(k));
                return true;
            };
            if (list.k == jvalue::kind::array)
            {
                for (const jvalue& x : list.items)
                    if (!add(x))
                        return false;
            }
            else if (!add(list))
                return false;
        }
        out.should_need = should_match(key_of(b, "minimum_should_match"), out.should.size());
        return true;
    }
    if (type == "term" || type == "terms")
    {
        std::string field;
        const jvalue* body = nullptr;
        if (!field_body(b, field, body, err, type))
            return false;
        field = es_field(c, field);
        std::vector<std::string> values;
        if (type == "terms")
        {
            if (body->k != jvalue::kind::array)
            {
                err = fail("[terms] query does not support lookup; give the values as an array");
                return false;
            }
            for (const jvalue& x : body->items)
                values.push_back(text_of(x));
        }
        else
        {
            const jvalue* v = body->k == jvalue::kind::object ? key_of(*body, "value") : body;
            if (!v)
            {
                err = fail("[term] query requires a value");
                return false;
            }
            values.push_back(text_of(*v));
        }
        if (field == "_id")
            for (auto& x : values)
                x = es_key(x);
        // A text field holds its words: a term there is a word as the index cut it.
        if (is_text(c, field))
        {
            out.k = query_node::kind::words;
            out.fields = {{field, 1.0}};
            out.boost = boost;
            for (const auto& x : values)
            {
                std::string norm = c.v->cutter->normalize(x);
                out.terms.push_back(query_node::term{{{norm.empty() ? x : norm, 1.0}}});
            }
            out.need = 1;
            return true;
        }
        out = filter_query(values.size() == 1 ? leaf(filter_node::kind::equal, field, values)
                                              : leaf(filter_node::kind::in, field, values),
                           boost);
        return true;
    }
    if (type == "ids")
    {
        std::vector<std::string> ids;
        if (const jvalue* v = key_of(b, "values"); v && v->k == jvalue::kind::array)
            for (const jvalue& x : v->items)
                ids.push_back(es_key(text_of(x)));
        out = ids.empty() ? kind_node(query_node::kind::none) : filter_query(leaf(filter_node::kind::in, "_id", ids), boost);
        return true;
    }
    if (type == "exists")
    {
        const jvalue* f = key_of(b, "field");
        if (!f)
        {
            err = fail("[exists] must be provided with a [field]");
            return false;
        }
        filter_node all;
        all.k = filter_node::kind::all_of;
        all.kids.push_back(leaf(filter_node::kind::exists, es_field(c, text_of(*f)), {}));
        filter_node notnull;
        notnull.k = filter_node::kind::negate;
        notnull.kids.push_back(leaf(filter_node::kind::is_null, es_field(c, text_of(*f)), {}));
        all.kids.push_back(std::move(notnull));
        out = filter_query(std::move(all), boost);
        return true;
    }
    if (type == "range")
    {
        std::string field;
        const jvalue* body = nullptr;
        if (!field_body(b, field, body, err, type))
            return false;
        field = es_field(c, field);
        int tz = 0;
        if (const jvalue* z = key_of(*body, "time_zone"); z && !parse_offset(text_of(*z), tz))
        {
            err = fail("time_zone [" + text_of(*z) + "] is not an offset: socketley reads offsets such as +01:00",
                       "illegal_argument_exception");
            return false;
        }
        filter_node all;
        all.k = filter_node::kind::all_of;
        for (const auto& [k, x] : body->members)
        {
            filter_node::kind fk;
            bool up = false;
            if (k == "gte" || k == "from")
                fk = filter_node::kind::greater_eq;
            else if (k == "gt")
            {
                fk = filter_node::kind::greater;
                up = true;
            }
            else if (k == "lte" || k == "to")
            {
                fk = filter_node::kind::less_eq;
                up = true;
            }
            else if (k == "lt")
                fk = filter_node::kind::less;
            else
                continue;
            if (x.k == jvalue::kind::null)
                continue;
            double d = 0;
            if (!bound(c, field, x, up, tz, d))
            {
                err = fail("failed to parse date field [" + text_of(x) + "]", "parse_exception");
                return false;
            }
            all.kids.push_back(leaf(fk, field, {num(d)}));
        }
        if (all.kids.empty())
        {
            out.k = query_node::kind::all;
            return true;
        }
        out = filter_query(std::move(all), boost);
        return true;
    }
    if (type == "prefix" || type == "wildcard" || type == "regexp" || type == "fuzzy")
    {
        std::string field;
        const jvalue* body = nullptr;
        if (!field_body(b, field, body, err, type))
            return false;
        field = es_field(c, field);
        const jvalue* v = body->k == jvalue::kind::object
                              ? (key_of(*body, "value") ? key_of(*body, "value") : key_of(*body, type == "wildcard" ? "wildcard" : "value"))
                              : body;
        if (!v)
        {
            err = fail("[" + type + "] query requires a value");
            return false;
        }
        const std::string value = text_of(*v);
        const jvalue* ci = key_of(*body, "case_insensitive");
        const bool fold = ci && ci->k == jvalue::kind::boolean && ci->b;
        if (type == "fuzzy")
        {
            out.k = query_node::kind::words;
            out.fields = {{field, 1.0}};
            const std::string norm = c.v->cutter->normalize(value);
            const jvalue* fz = key_of(*body, "fuzziness");
            jvalue autofz;
            autofz.k = jvalue::kind::string;
            autofz.s = "AUTO";
            out.terms = {word_term(c, norm.empty() ? value : norm, fz ? fz : &autofz,
                                   static_cast<uint32_t>(count_of(key_of(*body, "prefix_length"), 0, 1000)),
                                   count_of(key_of(*body, "max_expansions"), 50, 10000), false)};
            out.boost = number_of(key_of(*body, "boost"), boost);
            return true;
        }
        if (type == "prefix")
        {
            if (is_text(c, field))
            {
                out.k = query_node::kind::words;
                out.fields = {{field, 1.0}};
                const std::string norm = c.v->cutter->normalize(value);
                out.terms = {query_node::term{prefix_words(*c.v, norm.empty() ? value : norm, 1024)}};
                out.boost = number_of(key_of(*body, "boost"), boost);
                if (out.terms[0].words.empty())
                    out.k = query_node::kind::none;
                return true;
            }
            out = filter_query(leaf(filter_node::kind::starts_with, field, {value}), number_of(key_of(*body, "boost"), boost));
            return true;
        }
        return pattern_query(c, field, value, type == "wildcard", fold, number_of(key_of(*body, "boost"), boost), out, err);
    }
    if (type == "constant_score")
    {
        const jvalue* f = key_of(b, "filter");
        if (!f)
        {
            err = fail("[constant_score] requires a 'filter' element");
            return false;
        }
        query_node k;
        if (!es_query(*f, c, k, err))
            return false;
        out.k = query_node::kind::constant;
        out.filters.push_back(std::move(k));
        out.boost = boost;
        return true;
    }
    if (type == "dis_max")
    {
        out.k = query_node::kind::dis_max;
        out.tie = number_of(key_of(b, "tie_breaker"), 0);
        out.boost = boost;
        if (const jvalue* qs = key_of(b, "queries"); qs && qs->k == jvalue::kind::array)
            for (const jvalue& x : qs->items)
            {
                query_node k;
                if (!es_query(x, c, k, err))
                    return false;
                out.should.push_back(std::move(k));
            }
        return true;
    }
    if (type == "boosting")
    {
        const jvalue* pos = key_of(b, "positive");
        const jvalue* neg = key_of(b, "negative");
        if (!pos || !neg)
        {
            err = fail("[boosting] query requires 'positive' and 'negative'");
            return false;
        }
        out.k = query_node::kind::boosting;
        out.must.emplace_back();
        out.must_not.emplace_back();
        out.negative_boost = number_of(key_of(b, "negative_boost"), 0);
        out.boost = boost;
        return es_query(*pos, c, out.must[0], err) && es_query(*neg, c, out.must_not[0], err);
    }
    if (type == "function_score")
    {
        out.k = query_node::kind::function_score;
        if (const jvalue* inner = key_of(b, "query"))
        {
            out.must.emplace_back();
            if (!es_query(*inner, c, out.must[0], err))
                return false;
        }
        if (const jvalue* fs = key_of(b, "functions"); fs && fs->k == jvalue::kind::array)
            for (const jvalue& fn : fs->items)
            {
                query_node::function f;
                if (!score_function(c, fn, f, err))
                    return false;
                out.functions.push_back(std::move(f));
            }
        else if (key_of(b, "field_value_factor") || key_of(b, "gauss") || key_of(b, "exp") || key_of(b, "linear") ||
                 key_of(b, "random_score") || key_of(b, "weight") || key_of(b, "script_score"))
        {
            query_node::function f;
            if (!score_function(c, b, f, err))
                return false;
            out.functions.push_back(std::move(f));
        }
        if (const jvalue* m = key_of(b, "score_mode"))
            out.score_mode = text_of(*m);
        if (const jvalue* m = key_of(b, "boost_mode"))
            out.boost_mode = text_of(*m);
        out.max_boost = number_of(key_of(b, "max_boost"), out.max_boost);
        out.boost = boost;
        return true;
    }
    if (type == "nested")
    {
        // Nested objects are kept flattened (`path.field`): the inner query reads them so.
        const jvalue* inner = key_of(b, "query");
        if (!inner)
        {
            err = fail("[nested] requires 'query' field");
            return false;
        }
        return es_query(*inner, c, out, err);
    }
    if (type == "knn")
    {
        const jvalue* field = key_of(b, "field");
        const jvalue* vec = key_of(b, "query_vector");
        if (!field || !vec || vec->k != jvalue::kind::array)
        {
            err = fail("[knn] requires a field and a query_vector");
            return false;
        }
        out.k = query_node::kind::knn;
        out.embedder = text_of(*field);
        for (const jvalue& x : vec->items)
            out.vector.push_back(static_cast<float>(number_of(&x, 0)));
        out.num_candidates = count_of(key_of(b, "num_candidates"), 100, 10000);
        out.knn_k = count_of(key_of(b, "k"), out.num_candidates, 10000);
        out.boost = boost;
        if (const jvalue* f = key_of(b, "filter"))
        {
            const auto add = [&](const jvalue& x) {
                query_node k;
                if (!es_query(x, c, k, err))
                    return false;
                out.filters.push_back(std::move(k));
                return true;
            };
            if (f->k == jvalue::kind::array)
            {
                for (const jvalue& x : f->items)
                    if (!add(x))
                        return false;
            }
            else if (!add(*f))
                return false;
        }
        return true;
    }
    if (type == "script" || type == "script_score" || type == "percolate" || type == "more_like_this" ||
        type == "terms_set")
    {
        err = fail("[" + type + "] is not supported by socketley", "illegal_argument_exception");
        return false;
    }
    if (type == "geo_distance" || type == "geo_bounding_box" || type == "geo_polygon")
    {
        // The mapping's geo_point is the one field a document's point is kept in.
        std::string field;
        const jvalue* spec = nullptr;
        for (const auto& [n, x] : b.members)
            if (n != "distance" && n != "boost" && n != "_name" && n != "validation_method" && n != "distance_type" &&
                n != "ignore_unmapped")
            {
                field = n;
                spec = &x;
            }
        const auto it = c.types.find(field);
        if (!spec || it == c.types.end() || it->second != "geo_point")
        {
            err = fail("failed to find geo_point field [" + field + "]", "query_shard_exception");
            return false;
        }
        double lat = 0, lng = 0;
        const auto point = [&](const jvalue& x, double& la, double& lo) {
            if (x.k == jvalue::kind::object)
            {
                la = number_of(key_of(x, "lat"), 1e9);
                lo = number_of(key_of(x, "lon") ? key_of(x, "lon") : key_of(x, "lng"), 1e9);
            }
            else if (x.k == jvalue::kind::array && x.items.size() >= 2)
            {
                lo = number_of(&x.items[0], 1e9);
                la = number_of(&x.items[1], 1e9);
            }
            else if (x.k == jvalue::kind::string)
            {
                const size_t comma = x.s.find(',');
                la = std::strtod(x.s.substr(0, comma).c_str(), nullptr);
                lo = comma == std::string::npos ? 1e9 : std::strtod(x.s.substr(comma + 1).c_str(), nullptr);
            }
            return la >= -90 && la <= 90 && lo >= -180 && lo <= 180;
        };
        filter_node f;
        f.field = "_geo";
        if (type == "geo_distance")
        {
            const jvalue* d = key_of(b, "distance");
            std::string text = d ? text_of(*d) : std::string();
            double metres = 0;
            const auto r = std::from_chars(text.data(), text.data() + text.size(), metres);
            std::string unit(r.ptr, static_cast<size_t>(text.data() + text.size() - r.ptr));
            while (!unit.empty() && unit.front() == ' ')
                unit.erase(0, 1);
            static const std::pair<std::string_view, double> units[] = {
                {"km", 1000}, {"kilometers", 1000}, {"m", 1}, {"meters", 1}, {"", 1}, {"cm", 0.01}, {"mm", 0.001},
                {"mi", 1609.344}, {"miles", 1609.344}, {"yd", 0.9144}, {"ft", 0.3048}, {"in", 0.0254},
                {"nmi", 1852}, {"NM", 1852}};
            bool known = false;
            for (const auto& [u, f2] : units)
                if (unit == u)
                {
                    metres *= f2;
                    known = true;
                }
            if (!d || r.ec != std::errc{} || !known || !point(*spec, lat, lng))
            {
                err = fail("[geo_distance] requires a point and a distance such as 12km");
                return false;
            }
            f.k = filter_node::kind::geo_radius;
            f.geo = {lat, lng, metres};
        }
        else if (type == "geo_bounding_box")
        {
            double tl_lat = 0, tl_lng = 0, br_lat = 0, br_lng = 0;
            const jvalue* tl = key_of(*spec, "top_left");
            const jvalue* br = key_of(*spec, "bottom_right");
            if (!tl || !br || !point(*tl, tl_lat, tl_lng) || !point(*br, br_lat, br_lng))
            {
                err = fail("[geo_bounding_box] requires top_left and bottom_right");
                return false;
            }
            // Meilisearch's order: the top right corner, then the bottom left.
            f.k = filter_node::kind::geo_box;
            f.geo = {tl_lat, br_lng, br_lat, tl_lng};
        }
        else
        {
            const jvalue* pts = key_of(*spec, "points");
            if (!pts || pts->k != jvalue::kind::array || pts->items.size() < 3)
            {
                err = fail("[geo_polygon] requires at least three points");
                return false;
            }
            f.k = filter_node::kind::geo_polygon;
            for (const jvalue& x : pts->items)
            {
                if (!point(x, lat, lng))
                {
                    err = fail("[geo_polygon] has a point that is not one");
                    return false;
                }
                f.geo.push_back(lat);
                f.geo.push_back(lng);
            }
        }
        out = filter_query(std::move(f), boost);
        return true;
    }
    err = fail("unknown query [" + type + "]", "parsing_exception");
    return false;
}

// ---- Lucene query syntax ----

namespace
{

struct qs_parser
{
    std::string_view s;
    size_t at{0};
    const std::vector<std::pair<std::string, double>>& fields;
    bool default_and;
    bool simple;
    const es_context& c;
    es_error& err;

    void ws()
    {
        while (at < s.size() && (s[at] == ' ' || s[at] == '\t' || s[at] == '\n' || s[at] == '\r'))
            ++at;
    }

    // A group nests as a bool query does: at most 20 deep with the queries around it (es_query's bound), so the
    // recursion ends long before the stack does (a query_string of thousands of `(` overflowed it; fuzz_search_es_dsl).
    bool refused_too_deep()
    {
        err = fail("The nested depth of the query exceeds the maximum nested depth for queries set in "
                   "[indices.query.bool.max_nested_depth]");
        return false;
    }

    bool word_char(char ch) const
    {
        return !(ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '(' || ch == ')' || ch == '"' ||
                 (!simple && (ch == ':' || ch == '^' || ch == '[' || ch == ']' || ch == '{' || ch == '}')) ||
                 ch == '~' || ch == '|');
    }

    std::string bare()
    {
        std::string out;
        while (at < s.size() && word_char(s[at]))
        {
            if (s[at] == '\\' && at + 1 < s.size())
                ++at;
            out += s[at++];
        }
        return out;
    }

    // A value for `fs`: words, a phrase, a range, a pattern, a fuzzy word.
    bool value(const std::vector<std::pair<std::string, double>>& fs, query_node& out)
    {
        ws();
        if (at < s.size() && s[at] == '"')
        {
            const size_t end = s.find('"', at + 1);
            const std::string_view text = s.substr(at + 1, end == std::string_view::npos ? std::string_view::npos : end - at - 1);
            at = end == std::string_view::npos ? s.size() : end + 1;
            jvalue body;
            body.k = jvalue::kind::object;
            jvalue t;
            t.k = jvalue::kind::string;
            t.s = std::string(text);
            body.members.emplace_back("query", t);
            if (at < s.size() && s[at] == '~')
            {
                ++at;
                jvalue slop;
                slop.k = jvalue::kind::number;
                slop.s = bare();
                if (slop.s.empty())
                    slop.s = "2";
                body.members.emplace_back("slop", slop);
            }
            return phrase_query(c, fs, body, false, out, err);
        }
        if (!simple && at < s.size() && (s[at] == '[' || s[at] == '{'))
        {
            const bool lo_in = s[at] == '[';
            const size_t close = s.find_first_of("]}", at);
            if (close == std::string_view::npos)
            {
                err = fail("Cannot parse '" + std::string(s) + "': a range is not closed", "query_shard_exception");
                return false;
            }
            const bool hi_in = s[close] == ']';
            const std::string_view inside = s.substr(at + 1, close - at - 1);
            at = close + 1;
            const size_t to = inside.find(" TO ");
            if (to == std::string_view::npos)
            {
                err = fail("Cannot parse '" + std::string(s) + "': a range is written [a TO b]", "query_shard_exception");
                return false;
            }
            const auto trim = [](std::string_view x) {
                while (!x.empty() && x.front() == ' ')
                    x.remove_prefix(1);
                while (!x.empty() && x.back() == ' ')
                    x.remove_suffix(1);
                return std::string(x);
            };
            const std::string lo = trim(inside.substr(0, to)), hi = trim(inside.substr(to + 4));
            query_node any;
            any.k = query_node::kind::dis_max;
            for (const auto& [f, boost] : fs)
            {
                filter_node all;
                all.k = filter_node::kind::all_of;
                const auto add = [&](const std::string& x, bool lower, bool inclusive) {
                    if (x == "*")
                        return true;
                    jvalue v;
                    v.k = jvalue::kind::string;
                    v.s = x;
                    double d = 0;
                    if (!bound(c, f, v, !lower == inclusive, 0, d))
                        return false;
                    all.kids.push_back(leaf(lower ? (inclusive ? filter_node::kind::greater_eq : filter_node::kind::greater)
                                                  : (inclusive ? filter_node::kind::less_eq : filter_node::kind::less),
                                            f, {num(d)}));
                    return true;
                };
                if (!add(lo, true, lo_in) || !add(hi, false, hi_in))
                {
                    err = fail("Cannot parse '" + std::string(s) + "': a bound is not a number or date", "query_shard_exception");
                    return false;
                }
                any.should.push_back(all.kids.empty() ? kind_node(query_node::kind::all) : filter_query(all, boost));
            }
            out = any.should.size() == 1 ? any.should[0] : any;
            return true;
        }
        std::string w = bare();
        if (w.empty())
        {
            err = fail("Cannot parse '" + std::string(s) + "': a term is missing", "query_shard_exception");
            return false;
        }
        query_node any;
        any.k = query_node::kind::dis_max;
        const bool pattern = w.find_first_of("*?") != std::string::npos;
        jvalue fz;
        bool fuzzy = false;
        if (at < s.size() && s[at] == '~')
        {
            ++at;
            fz.k = jvalue::kind::string;
            fz.s = bare();
            if (fz.s.empty())
                fz.s = "AUTO";
            fuzzy = true;
        }
        for (const auto& [f, boost] : fs)
        {
            query_node one;
            if (pattern)
            {
                std::string lower = w;
                if (is_text(c, f) || c.types.empty() || !c.types.count(f))
                    for (char& ch : lower)
                        if (ch >= 'A' && ch <= 'Z')
                            ch = static_cast<char>(ch + 32);
                if (!pattern_query(c, f, lower, true, false, boost, one, err))
                    return false;
            }
            else
            {
                const auto words = analyze(c, w);
                if (words.empty())
                    continue;
                one.k = query_node::kind::words;
                one.fields = {{f, boost}};
                for (const auto& x : words)
                    one.terms.push_back(word_term(c, x, fuzzy ? &fz : nullptr, 0, 50, false));
                one.need = one.terms.size();
                if (words.size() > 1)
                {
                    // `foo-bar` is the phrase its words make, as Lucene's parser reads it.
                    one.k = query_node::kind::phrase;
                }
            }
            any.should.push_back(std::move(one));
        }
        if (any.should.empty())
            out = kind_node(query_node::kind::none);
        else
            out = any.should.size() == 1 ? std::move(any.should[0]) : std::move(any);
        return true;
    }

    // One clause: an optional field, a group or a value, a boost.
    bool clause(query_node& out)
    {
        ws();
        if (at < s.size() && s[at] == '(')
        {
            const nesting_guard deeper(c.depth, es_nested_depth);
            if (!deeper)
                return refused_too_deep();
            ++at;
            if (!expression(out))
                return false;
            ws();
            if (at < s.size() && s[at] == ')')
                ++at;
        }
        else
        {
            std::vector<std::pair<std::string, double>> fs = fields;
            const size_t save = at;
            if (!simple)
            {
                std::string name;
                while (at < s.size() && s[at] != ':' && word_char(s[at]) && s[at] != '*')
                    name += s[at++];
                if (at < s.size() && s[at] == ':' && !name.empty())
                {
                    ++at;
                    if (name == "_exists_")
                    {
                        const std::string f = bare();
                        filter_node e = leaf(filter_node::kind::exists, es_field(c, f), {});
                        out = filter_query(std::move(e));
                        return true;
                    }
                    fs = {{es_field(c, name), 1.0}};
                    if (at < s.size() && s[at] == '(')
                    {
                        const nesting_guard deeper(c.depth, es_nested_depth);
                        if (!deeper)
                            return refused_too_deep();
                        ++at;
                        const auto keep = fields;
                        qs_parser inner{s, at, fs, default_and, simple, c, err};
                        if (!inner.expression(out))
                            return false;
                        at = inner.at;
                        ws();
                        if (at < s.size() && s[at] == ')')
                            ++at;
                        goto boosted;
                    }
                }
                else
                    at = save;
            }
            if (!value(fs, out))
                return false;
        }
    boosted:
        if (!simple && at < s.size() && s[at] == '^')
        {
            ++at;
            const std::string b = bare();
            double d = 1;
            std::from_chars(b.data(), b.data() + b.size(), d);
            out.boost *= d;
        }
        return true;
    }

    bool expression(query_node& out)
    {
        struct part
        {
            query_node q;
            int sign{0};        // +1 required, -1 prohibited
            bool and_before{false}, or_before{false};
        };
        std::vector<part> parts;
        bool pending_and = false, pending_or = false;
        for (;;)
        {
            ws();
            if (at >= s.size() || s[at] == ')')
                break;
            const auto keyword = [&](std::string_view k) {
                if (s.substr(at, k.size()) == k &&
                    (at + k.size() >= s.size() || s[at + k.size()] == ' ' || s[at + k.size()] == '('))
                {
                    at += k.size();
                    return true;
                }
                return false;
            };
            if ((!simple && keyword("AND")) || s.substr(at, 2) == "&&" || (simple && s[at] == '+' && !parts.empty() && (at + 1 >= s.size() || s[at + 1] == ' ')))
            {
                if (s.substr(at, 2) == "&&")
                    at += 2;
                else if (simple && s[at] == '+')
                    ++at;
                pending_and = true;
                continue;
            }
            if ((!simple && keyword("OR")) || s.substr(at, 2) == "||" || (simple && s[at] == '|'))
            {
                at += s.substr(at, 2) == "||" ? 2 : (simple && s[at] == '|') ? 1 : 0;
                pending_or = true;
                continue;
            }
            part p;
            // NOT may end the string, so what follows it is not looked at; `!` and `-` stand where `at` still is.
            const bool not_word = !simple && keyword("NOT");
            if (not_word || s[at] == '!' || s[at] == '-')
            {
                if (!not_word)
                    ++at;
                p.sign = -1;
            }
            else if (s[at] == '+')
            {
                ++at;
                p.sign = 1;
            }
            p.and_before = pending_and;
            p.or_before = pending_or;
            pending_and = pending_or = false;
            if (!clause(p.q))
                return false;
            parts.push_back(std::move(p));
        }
        // AND makes both its sides required, OR both optional; the default operator the rest.
        std::vector<int> occur(parts.size(), 0);
        for (size_t i = 0; i < parts.size(); ++i)
        {
            occur[i] = parts[i].sign != 0 ? parts[i].sign : (default_and ? 1 : 0);
            if (parts[i].and_before && i > 0)
            {
                if (parts[i - 1].sign == 0)
                    occur[i - 1] = 1;
                if (parts[i].sign == 0)
                    occur[i] = 1;
            }
            if (parts[i].or_before && i > 0)
            {
                if (parts[i - 1].sign == 0 && !(i > 1 && parts[i - 1].and_before))
                    occur[i - 1] = 0;
                if (parts[i].sign == 0)
                    occur[i] = 0;
            }
        }
        if (parts.size() == 1 && occur[0] >= 0)
        {
            out = std::move(parts[0].q);
            return true;
        }
        out = query_node{};
        out.k = query_node::kind::boolean;
        for (size_t i = 0; i < parts.size(); ++i)
            (occur[i] > 0 ? out.must : occur[i] < 0 ? out.must_not : out.should).push_back(std::move(parts[i].q));
        if (out.must.empty() && out.should.empty())
            out.must.push_back(kind_node(query_node::kind::all));
        return true;
    }
};

}   // namespace

bool es_query_string(std::string_view text, const std::vector<std::pair<std::string, double>>& fields,
                     bool default_and, bool simple, const es_context& c, query_node& out, es_error& err)
{
    // `*` and `*:*` alone are every document, as Kibana and Grafana send them when nothing is typed.
    std::string_view whole = text;
    while (!whole.empty() && (whole.front() == ' ' || whole.front() == '\t'))
        whole.remove_prefix(1);
    while (!whole.empty() && (whole.back() == ' ' || whole.back() == '\t'))
        whole.remove_suffix(1);
    if (whole == "*" || whole == "*:*")
    {
        out = kind_node(query_node::kind::all);
        return true;
    }
    qs_parser p{text, 0, fields, default_and, simple, c, err};
    if (!p.expression(out))
        return false;
    if (p.at < text.size())
    {
        err = fail("Cannot parse '" + std::string(text) + "': Encountered \")\" at column " + std::to_string(p.at + 1),
                   "query_shard_exception");
        return false;
    }
    return true;
}

// ---- aggregations ----

bool es_aggs(const jvalue& aggs, const es_context& c, std::vector<agg_request>& out, es_error& err, int depth)
{
    if (depth >= 4)
    {
        err = fail("aggregations nest at most four deep here", "illegal_argument_exception");
        return false;
    }
    if (aggs.k != jvalue::kind::object)
    {
        err = fail("Expected [START_OBJECT] under [aggregations]");
        return false;
    }
    for (const auto& [name, spec] : aggs.members)
    {
        agg_request r;
        r.name = name;
        bool typed = false;
        for (const auto& [type, b] : spec.members)
        {
            if (type == "aggs" || type == "aggregations")
            {
                if (!es_aggs(b, c, r.subs, err, depth + 1))
                    return false;
                continue;
            }
            if (type == "meta")
                continue;
            if (typed)
            {
                err = fail("Found two aggregation type definitions in [" + name + "]: [" + type + "]");
                return false;
            }
            typed = true;
            using K = agg_request::kind;
            if (const jvalue* f = key_of(b, "field"))
                r.field = es_field(c, text_of(*f));
            if (type == "terms")
            {
                r.k = K::terms;
                r.size = count_of(key_of(b, "size"), 10, 65536);
                r.min_doc_count = static_cast<uint64_t>(count_of(key_of(b, "min_doc_count"), 1, size_t{1} << 31));
                if (const jvalue* m = key_of(b, "missing"))
                    r.missing = text_of(*m);
                for (const char* list : {"include", "exclude"})
                    if (const jvalue* x = key_of(b, list))
                    {
                        auto& into = std::string_view(list) == "include" ? r.include : r.exclude;
                        if (x->k == jvalue::kind::array)
                            for (const jvalue& v : x->items)
                                into.push_back(text_of(v));
                        else
                        {
                            err = fail("[" + std::string(list) + "] takes a list of values here, not a pattern",
                                       "illegal_argument_exception");
                            return false;
                        }
                    }
                if (const jvalue* o = key_of(b, "order"))
                {
                    const jvalue* one = o->k == jvalue::kind::array && !o->items.empty() ? &o->items[0] : o;
                    if (one->k == jvalue::kind::object && !one->members.empty())
                    {
                        const auto& [key, dir] = one->members[0];
                        if (key != "_count" && key != "_key" && key != "_term")
                        {
                            err = fail("ordering terms by [" + key + "] is not served; order by _count or _key",
                                       "illegal_argument_exception");
                            return false;
                        }
                        r.order_by_key = key != "_count";
                        r.order_desc = text_of(dir) == "desc";
                    }
                }
            }
            else if (type == "filter")
            {
                r.k = K::filter;
                query_node q;
                if (!es_query(b, c, q, err))
                    return false;
                if (q.k == query_node::kind::all)
                    r.filter.k = filter_node::kind::all_of;
                else if (q.k != query_node::kind::filter)
                {
                    err = fail("an aggregation's filter must be a term, terms, range, exists, ids or match_all",
                               "illegal_argument_exception");
                    return false;
                }
                else
                    r.filter = q.filter;
            }
            else if (type == "filters")
            {
                r.k = K::filters;
                const jvalue* fs = key_of(b, "filters");
                if (!fs)
                {
                    err = fail("[filters] cannot be null");
                    return false;
                }
                r.anonymous = fs->k == jvalue::kind::array;
                const auto add = [&](const std::string& key, const jvalue& x) {
                    query_node q;
                    if (!es_query(x, c, q, err))
                        return false;
                    filter_node f;
                    f.k = filter_node::kind::all_of;
                    if (q.k == query_node::kind::filter)
                        f = q.filter;
                    else if (q.k != query_node::kind::all)
                    {
                        err = fail("a filters aggregation's filter must be a term, terms, range, exists or ids",
                                   "illegal_argument_exception");
                        return false;
                    }
                    r.named.push_back({key, f});
                    return true;
                };
                if (r.anonymous)
                {
                    for (size_t i = 0; i < fs->items.size(); ++i)
                        if (!add(std::to_string(i), fs->items[i]))
                            return false;
                }
                else
                    for (const auto& [key, x] : fs->members)
                        if (!add(key, x))
                            return false;
            }
            else if (type == "range" || type == "date_range")
            {
                r.k = type == "range" ? K::range : K::date_range;
                int tz = 0;
                if (const jvalue* z = key_of(b, "time_zone"))
                    parse_offset(text_of(*z), tz);
                r.tz_minutes = tz;
                if (const jvalue* rs = key_of(b, "ranges"); rs && rs->k == jvalue::kind::array)
                    for (const jvalue& x : rs->items)
                    {
                        agg_request::bound bd;
                        if (const jvalue* k = key_of(x, "key"))
                            bd.key = text_of(*k);
                        for (const char* side : {"from", "to"})
                            if (const jvalue* v = key_of(x, side); v && v->k != jvalue::kind::null)
                            {
                                double d = 0;
                                if (r.k == K::date_range)
                                {
                                    int64_t ms = 0;
                                    if (!date_math(text_of(*v), c.now_ms, false, tz, ms))
                                    {
                                        err = fail("failed to parse date [" + text_of(*v) + "]", "parse_exception");
                                        return false;
                                    }
                                    d = static_cast<double>(ms);
                                }
                                else
                                    d = number_of(v, 0);
                                (std::string_view(side) == "from" ? bd.from : bd.to) = d;
                            }
                        r.ranges.push_back(std::move(bd));
                    }
            }
            else if (type == "histogram")
            {
                r.k = K::histogram;
                r.interval = number_of(key_of(b, "interval"), 0);
                r.offset = number_of(key_of(b, "offset"), 0);
                r.min_doc_count = static_cast<uint64_t>(count_of(key_of(b, "min_doc_count"), 0, size_t{1} << 31));
                if (const jvalue* eb = key_of(b, "extended_bounds"))
                {
                    r.ext_min = number_of(key_of(*eb, "min"), 0);
                    r.ext_max = number_of(key_of(*eb, "max"), 0);
                }
                if (r.interval <= 0)
                {
                    err = fail("[interval] must be >0 for histogram aggregation [" + name + "]",
                               "illegal_argument_exception");
                    return false;
                }
            }
            else if (type == "date_histogram")
            {
                r.k = K::date_histogram;
                r.min_doc_count = static_cast<uint64_t>(count_of(key_of(b, "min_doc_count"), 0, size_t{1} << 31));
                if (const jvalue* z = key_of(b, "time_zone"); z && !parse_offset(text_of(*z), r.tz_minutes))
                {
                    err = fail("time_zone [" + text_of(*z) + "] is not an offset: socketley reads offsets such as +01:00",
                               "illegal_argument_exception");
                    return false;
                }
                if (const jvalue* ci = key_of(b, "calendar_interval"))
                    r.calendar = parse_calendar_unit(text_of(*ci));
                else if (const jvalue* fi = key_of(b, "fixed_interval"))
                    parse_fixed_interval(text_of(*fi), r.fixed_ms);
                else if (const jvalue* iv = key_of(b, "interval"))
                {
                    r.calendar = parse_calendar_unit(text_of(*iv));
                    if (r.calendar == date_unit::none)
                        parse_fixed_interval(text_of(*iv), r.fixed_ms);
                }
                if (r.calendar == date_unit::none && !r.fixed_ms)
                {
                    err = fail("Required one of fields [fixed_interval, calendar_interval], but none were specified.",
                               "illegal_argument_exception");
                    return false;
                }
                if (const jvalue* off = key_of(b, "offset"))
                {
                    int64_t ms = 0;
                    std::string o = text_of(*off);
                    const bool neg = o.starts_with('-');
                    if (neg || o.starts_with('+'))
                        o.erase(0, 1);
                    if (parse_fixed_interval(o, ms))
                        r.offset = static_cast<double>(neg ? -ms : ms);
                }
                if (const jvalue* eb = key_of(b, "extended_bounds"))
                {
                    int64_t lo = 0, hi = 0;
                    if (const jvalue* x = key_of(*eb, "min"); x && date_math(text_of(*x), c.now_ms, false, r.tz_minutes, lo))
                        r.ext_min = static_cast<double>(lo);
                    if (const jvalue* x = key_of(*eb, "max"); x && date_math(text_of(*x), c.now_ms, false, r.tz_minutes, hi))
                        r.ext_max = static_cast<double>(hi);
                }
            }
            else if (type == "min" || type == "max" || type == "avg" || type == "sum" || type == "value_count" ||
                     type == "stats" || type == "cardinality" || type == "missing")
                r.k = type == "min"           ? K::min
                      : type == "max"         ? K::max
                      : type == "avg"         ? K::avg
                      : type == "sum"         ? K::sum
                      : type == "value_count" ? K::value_count
                      : type == "stats"       ? K::stats
                      : type == "cardinality" ? K::cardinality
                                              : K::missing;
            else if (type == "global")
                r.k = K::global;
            else if (type == "top_hits")
            {
                r.k = K::top_hits;
                r.top_size = count_of(key_of(b, "size"), 3, 100);
                r.top_from = count_of(key_of(b, "from"), 0, 10000);
                std::string spec;
                write_json(spec, b);
                r.top_spec = spec;
            }
            else
            {
                err = fail("Unknown aggregation type [" + type + "] did you mean [terms]?", "parsing_exception");
                return false;
            }
        }
        if (!typed)
        {
            err = fail("Missing definition for aggregation [" + name + "]");
            return false;
        }
        out.push_back(std::move(r));
    }
    return true;
}

bool es_sorts(const jvalue& s, std::vector<es_sort>& out, es_error& err)
{
    // _geo_distance's point (the one member that is no option: {lat, lon}, [lon, lat], "lat,lon", or a list of them,
    // whose first is taken) and its unit.
    const auto geo_sort = [&](const jvalue& spec, es_sort& k) {
        k.geo = true;
        bool found = false;
        for (const auto& [n, x] : spec.members)
        {
            if (n == "order" || n == "unit" || n == "mode" || n == "distance_type" || n == "ignore_unmapped" ||
                n == "nested")
                continue;
            const jvalue* p = &x;
            if (p->k == jvalue::kind::array && !p->items.empty() && p->items[0].k != jvalue::kind::number)
                p = &p->items[0];
            double la = 1e9, lo = 1e9;
            if (p->k == jvalue::kind::object)
            {
                la = number_of(key_of(*p, "lat"), 1e9);
                lo = number_of(key_of(*p, "lon") ? key_of(*p, "lon") : key_of(*p, "lng"), 1e9);
            }
            else if (p->k == jvalue::kind::array && p->items.size() >= 2)
            {
                lo = number_of(&p->items[0], 1e9);
                la = number_of(&p->items[1], 1e9);
            }
            else if (p->k == jvalue::kind::string)
            {
                const size_t comma = p->s.find(',');
                la = std::strtod(p->s.substr(0, comma).c_str(), nullptr);
                lo = comma == std::string::npos ? 1e9 : std::strtod(p->s.substr(comma + 1).c_str(), nullptr);
            }
            found = la >= -90 && la <= 90 && lo >= -180 && lo <= 180;
            k.lat = la;
            k.lng = lo;
        }
        static const std::pair<std::string_view, double> units[] = {
            {"m", 1}, {"meters", 1}, {"km", 1000}, {"kilometers", 1000}, {"cm", 0.01}, {"mm", 0.001},
            {"mi", 1609.344}, {"miles", 1609.344}, {"yd", 0.9144}, {"ft", 0.3048}, {"in", 0.0254}, {"nmi", 1852},
            {"NM", 1852}};
        if (const jvalue* u = key_of(spec, "unit"))
        {
            const std::string unit = text_of(*u);
            const auto it = std::find_if(std::begin(units), std::end(units), [&](const auto& x) { return x.first == unit; });
            if (it == std::end(units))
            {
                err = fail("[_geo_distance] has no unit [" + unit + "]");
                return false;
            }
            k.unit_m = it->second;
        }
        if (!found)
            err = fail("[_geo_distance] requires a geo point such as {\"lat\": 52.5, \"lon\": 13.4}");
        return found;
    };
    const auto one = [&](const jvalue& x) {
        es_sort k;
        if (x.k == jvalue::kind::string)
        {
            k.field = x.s;
            k.desc = x.s == "_score";
            out.push_back(k);
            return true;
        }
        if (x.k != jvalue::kind::object || x.members.empty())
        {
            err = fail("[sort] takes a field name or an object");
            return false;
        }
        for (const auto& [field, spec] : x.members)
        {
            k = es_sort{};
            k.field = field;
            if (spec.k == jvalue::kind::string)
                k.desc = spec.s == "desc";
            else
            {
                k.desc = field == "_score";
                if (const jvalue* o = key_of(spec, "order"))
                    k.desc = text_of(*o) == "desc";
                if (const jvalue* m = key_of(spec, "missing"))
                    k.missing_first = text_of(*m) == "_first";
                if (const jvalue* m = key_of(spec, "mode"))
                    k.mode = text_of(*m);
            }
            if (field == "_script")
            {
                err = fail("sorting by [" + field + "] is not served by socketley", "illegal_argument_exception");
                return false;
            }
            if (field == "_geo_distance" && !geo_sort(spec, k))
                return false;
            out.push_back(k);
        }
        return true;
    };
    if (s.k == jvalue::kind::array)
    {
        for (const jvalue& x : s.items)
            if (!one(x))
                return false;
        return true;
    }
    return one(s);
}

bool es_bulk_lines(std::string_view body, const std::string& default_index, std::vector<es_bulk_line>& out, es_error& err)
{
    out.clear();
    std::string_view rest = body;
    while (!rest.empty())
    {
        const size_t nl = rest.find('\n');
        const std::string_view line = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view() : rest.substr(nl + 1);
        if (line.find_first_not_of(" \t\r") == std::string_view::npos)
            continue;
        jvalue action;
        if (!json::json_reader(line, json::json_policy{16, true, false, true}).document(action) || action.members.size() != 1)
        {
            err.status = 400;
            err.type = "illegal_argument_exception";
            err.reason = "Malformed action/metadata line [" + std::to_string(out.size() + 1) + "], expected a simple value";
            return false;
        }
        es_bulk_line b;
        b.op = action.members[0].first;
        b.meta = std::move(action.members[0].second);
        b.index = key_of(b.meta, "_index") ? text_of(*key_of(b.meta, "_index")) : default_index;
        b.id = key_of(b.meta, "_id") ? text_of(*key_of(b.meta, "_id")) : std::string();
        if (b.op != "index" && b.op != "create" && b.op != "update" && b.op != "delete")
        {
            err.status = 400;
            err.type = "illegal_argument_exception";
            err.reason = "Malformed action/metadata line [" + std::to_string(out.size() + 1) +
                         "], expected one of [create, delete, index, update] but found [" + b.op + "]";
            return false;
        }
        if (b.op != "delete")
        {
            const size_t nl2 = rest.find('\n');
            b.source = rest.substr(0, nl2);
            rest = nl2 == std::string_view::npos ? std::string_view() : rest.substr(nl2 + 1);
        }
        out.push_back(std::move(b));
    }
    return true;
}

}   // namespace socketley::search
