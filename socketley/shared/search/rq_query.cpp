#include "rq_query.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "phonetic.h"
#include "rq_text.h"
#include "stem.h"
#include "text.h"
#include "../util/nesting.h"

namespace socketley::search::rq
{

const std::vector<std::string>& default_stopwords()
{
    static const std::vector<std::string> w = {
        "a",    "is",   "the",   "an",   "and",  "are",   "as",    "at",   "be",   "but",  "by",
        "for",  "if",   "in",    "into", "it",   "no",    "not",   "of",   "on",   "or",   "such",
        "that", "their", "then", "there", "these", "they", "this", "to",   "was",  "will", "with"};
    return w;
}

uint32_t vec_def::elem_bytes() const
{
    if (type == "FLOAT64")
        return 8;
    if (type == "FLOAT16" || type == "BFLOAT16")
        return 2;
    if (type == "INT8" || type == "UINT8")
        return 1;
    return 4;
}

std::string fold(std::string_view s)
{
    bool ascii = true;
    for (const char c : s)
        if (static_cast<unsigned char>(c) >= 0x80)
            ascii = false;
    if (!ascii)
        return text::lower(s);
    std::string o(s);
    for (char& c : o)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + 32);
    return o;
}

std::string fixed(double d, int places)
{
    if (std::isinf(d))
        return d < 0 ? "-inf" : "inf";
    char b[64];
    std::snprintf(b, sizeof b, "%.*f", places, d);
    return b;
}

namespace
{

// The tokenizer's separators: a term ends at any of them.
bool is_sep(unsigned char c)
{
    static const bool* t = [] {
        static bool m[256] = {};
        for (const char c : std::string_view(" \t\n\r\v\f,.<>{}[]\"':;!@#$%^&*()-+=~/\\|?`"))
            m[static_cast<unsigned char>(c)] = true;
        return m;
    }();
    return t[c];
}

bool is_digit(char c) { return c >= '0' && c <= '9'; }

struct parser
{
    parser(std::string_view q_, const schema& s_, const parse_options& o_) : q(q_), s(s_), o(o_) {}
    std::string_view q;
    const schema& s;
    const parse_options& o;
    std::string err;
    size_t at{0};
    std::string near;        // the text of the last token that carried one
    size_t last_tok{0};      // where the last token began
    int depth{0};
    fmask stem_mask = fmask::none();
    fmask phonetic_mask = fmask::none();

    bool syntax(size_t off)
    {
        if (err.empty())
            err = "SEARCH_SYNTAX Syntax error at offset " + std::to_string(off) + " near " + near;
        return false;
    }
    bool fail(std::string m)
    {
        if (err.empty())
            err = std::move(m);
        return false;
    }
    void ws()
    {
        while (at < q.size())
        {
            const unsigned char c = static_cast<unsigned char>(q[at]);
            // Whitespace and the separators that are no operator of the language are passed over.
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' || c == ',' || c == '.' ||
                c == '#' || c == '^' || c == '&' || c == '/' || c == '?' || c == '`' || c == '\'' ||
                (c == '+' && !(at + 1 < q.size() && (is_digit(q[at + 1]) || q[at + 1] == '.'))) ||
                (c == '!' && !(at + 1 < q.size() && q[at + 1] == '=')) ||
                (c == '<' && false))
            {
                // A `w'` begins a wildcard pattern; any other quote is a separator.
                ++at;
                continue;
            }
            break;
        }
    }
    bool end() { ws(); return at >= q.size(); }
    char peek() { ws(); return at < q.size() ? q[at] : '\0'; }
    bool arrow_bracket()
    {
        ws();
        if (q.substr(at, 2) != "=>")
            return false;
        size_t j = at + 2;
        while (j < q.size() && q[j] == ' ')
            ++j;
        return j < q.size() && q[j] == '[';
    }

    // A term's characters from `at`: escapes taken off into `out`, the raw length returned.
    size_t term_run(size_t from, std::string& out) const
    {
        size_t i = from;
        while (i < q.size())
        {
            const unsigned char c = static_cast<unsigned char>(q[i]);
            if (c == '\\' && i + 1 < q.size())
            {
                out += q[i + 1];
                i += 2;
                continue;
            }
            if (c < 0x80 && is_sep(c) && c != '_')
                break;
            out += static_cast<char>(c);
            ++i;
        }
        return i - from;
    }
    size_t number_run(size_t from) const
    {
        size_t i = from;
        if (i < q.size() && (q[i] == '+' || q[i] == '-'))
            ++i;
        const size_t digits = i;
        while (i < q.size() && is_digit(q[i]))
            ++i;
        bool any = i > digits;
        if (i < q.size() && q[i] == '.')
        {
            size_t j = i + 1;
            while (j < q.size() && is_digit(q[j]))
                ++j;
            if (j > i + 1)
            {
                any = true;
                i = j;
            }
        }
        if (!any)
        {
            // inf, as a number.
            std::string w;
            size_t j = digits;
            while (j < q.size() && std::isalpha(static_cast<unsigned char>(q[j])))
                w += static_cast<char>(std::tolower(static_cast<unsigned char>(q[j++])));
            return w == "inf" ? j - from : 0;
        }
        if (i < q.size() && (q[i] == 'e' || q[i] == 'E'))
        {
            size_t j = i + 1;
            if (j < q.size() && (q[j] == '+' || q[j] == '-'))
                ++j;
            const size_t e = j;
            while (j < q.size() && is_digit(q[j]))
                ++j;
            if (j > e)
                i = j;
        }
        return i - from;
    }

    const std::string* param(std::string_view name)
    {
        if (o.params)
            if (const auto it = o.params->find(std::string(name)); it != o.params->end())
                return &it->second;
        fail("SEARCH_PARAM_NOT_FOUND Parameter not found `" + std::string(name) + "`");
        return nullptr;
    }
    // `$name` at `at` as a term: a parameter missing is reported once the whole query has parsed, as Redis does.
    bool term_param(std::string& v)
    {
        const size_t from = at;
        std::string name;
        term_run(at + 1, name);
        if (!name.empty() && o.params && !o.params->count(name))
        {
            if (missing.empty())
                missing = "SEARCH_PARAM_NOT_FOUND Parameter not found `" + name + "`";
            last_tok = from;
            near = name;
            at = from + 1 + name.size();
            v.clear();
            return true;
        }
        return param_at(v);
    }
    // `$name` at `at`: its value.
    bool param_at(std::string& v)
    {
        size_t j = at + 1;
        std::string name;
        j += term_run(j, name);
        last_tok = at;
        near = name;
        at = j;
        if (name.empty())
            return syntax(last_tok);
        const std::string* p = param(name);
        if (!p)
            return false;
        v = *p;
        return true;
    }

    // A term as the expander gives it: the word, its synonym groups, its stems.
    qnode term_node(std::string w, bool number, fmask mask, bool expand)
    {
        qnode t;
        t.k = qnode::kind::term;
        t.text = std::move(w);
        t.number = number;
        t.mask = mask;
        if (number)
            return t;
        // Chinese written without spaces: the word itself, or all of its characters, as they were indexed.
        if (o.chinese)
            if (std::vector<std::string> parts = han_pieces(t.text); parts.size() > 1)
            {
                qnode all;
                all.k = qnode::kind::inter;
                all.mask = mask;
                for (std::string& p : parts)
                {
                    qnode a;
                    a.k = qnode::kind::term;
                    a.expanded = true;
                    a.mask = mask;
                    a.text = std::move(p);
                    all.kids.push_back(std::move(a));
                }
                qnode u;
                u.k = qnode::kind::uni;
                u.mask = mask;
                u.kids.push_back(std::move(t));
                u.kids.push_back(std::move(all));
                return u;
            }
        if (!expand || o.verbatim)
            return t;
        std::vector<qnode> alts;
        if (o.synonyms)
            if (const auto it = o.synonyms->find(t.text); it != o.synonyms->end())
                for (const std::string& g : it->second)
                {
                    qnode a;
                    a.k = qnode::kind::term;
                    a.expanded = true;
                    a.mask = mask;
                    a.text = "~" + g;
                    alts.push_back(a);
                }
        // The word's sound, for the PHONETIC fields the term may match.
        if (!phonetic_mask.empty() && (mask.all() || !(mask & phonetic_mask).empty()))
            if (const std::string code = metaphone_primary(t.text); !code.empty())
            {
                qnode a;
                a.k = qnode::kind::term;
                a.expanded = true;
                a.mask = mask.all() ? fmask{} : mask & phonetic_mask;
                a.text = "<" + code;
                alts.push_back(a);
            }
        if (o.stem)
        {
            // A query over every field is expanded whatever its fields say, as Redis does.
            const fmask m = mask.all() ? fmask{} : mask & stem_mask;
            if (mask.all() || !(mask & stem_mask).empty())
            {
                const std::string st = o.stem->stem(t.text);
                qnode a;
                a.k = qnode::kind::term;
                a.expanded = true;
                a.mask = m;
                a.text = "+" + st;
                alts.push_back(a);
                if (st != t.text)
                {
                    a.text = st;
                    alts.push_back(a);
                }
            }
        }
        if (alts.empty())
            return t;
        qnode u;
        u.k = qnode::kind::uni;
        u.mask = mask;
        u.kids.push_back(std::move(t));
        for (auto& a : alts)
            u.kids.push_back(std::move(a));
        return u;
    }

    bool is_null(const qnode& n) const { return n.k == qnode::kind::empty && n.text == "\x01"; }
    static qnode null_node()
    {
        qnode n;
        n.k = qnode::kind::empty;
        n.text = "\x01";
        return n;
    }

    // `@a|b|c`: the fields named, at `at` (on the '@').
    bool modifier(std::vector<std::string>& names, size_t& pos)
    {
        pos = at;
        ++at;
        name_pos.clear();
        for (;;)
        {
            std::string name;
            const size_t len = term_run(at, name);
            last_tok = at;
            if (len == 0)
                return syntax(at);
            near = name;
            name_pos.push_back(names.empty() ? pos : at);
            at += len;
            names.push_back(name);
            if (at < q.size() && q[at] == '|')
            {
                // The separators and lone '$' after the bar are passed over to the next name.
                ++at;
                for (size_t was = SIZE_MAX; was != at;)
                {
                    was = at;
                    ws();
                    if (at < q.size() && q[at] == '$')
                        ++at;
                }
                std::string more;
                if (term_run(at, more) > 0)
                    continue;
                return syntax(at);
            }
            return true;
        }
    }

    // Dialect 1: a field modifier's scope ends at the next modifier.
    bool stop_at_mod{false};
    std::string missing;   // the first parameter a term names and PARAMS lacks
    std::vector<size_t> name_pos;   // where each name of the last modifier is reported, the first at its '@'
    int in_mod{0};   // the field-modifier groups open, inside which dialect 2 takes no other modifier
    bool split{false};   // dialect 1: a modifier took a stopword alone, which ends the intersection it stands in

    bool atom(fmask mask, qnode& out);
    bool unary(fmask mask, qnode& out);
    bool inter(fmask mask, qnode& out);
    bool uni(fmask mask, qnode& out);
    bool d1(fmask mask, qnode& out);
    bool group(fmask mask, qnode& out) { return o.dialect == 1 ? d1(mask, out) : uni(mask, out); }
    // Dialect 2's grammar holds back an intersection while a prefix, suffix, infix, pattern, fuzzy term or parameter
    // follows, so those join the parts on their right first: whether one is next, and two parts joined as it joins
    // them.
    // Dialect 1: whether a stopword is next, which closes what stands before it; and it passed over.
    bool stop_next();
    void skip_stop();
    bool high_next();
    qnode join(qnode l, qnode r, fmask mask) const;
    // The parts held back, joined from the right; and `first` with the held-back parts that follow it.
    qnode join_all(std::vector<qnode>& held, fmask mask) const;
    bool held_run(fmask mask, qnode& first);
    // A '-' or '~' that negates or makes optional, not a negative number's sign.
    bool at_prefix_op() const
    {
        return at < q.size() && (q[at] == '~' || (q[at] == '-' && !(at + 1 < q.size() && (is_digit(q[at + 1]) || q[at + 1] == '.'))));
    }
    bool attributes(qnode& n);
    bool bracket(const field_def& f, int fi, size_t mod_pos, qnode& out);
    bool tagset(const field_def& f, int fi, qnode& out);
    bool phrase(fmask mask, qnode& out);
    bool empty_value(fmask mask, qnode& out);
    bool number_value(double& v, bool& incl, bool allow_paren);
};

bool parser::number_value(double& v, bool& incl, bool allow_paren)
{
    ws();
    incl = true;
    if (allow_paren && at < q.size() && q[at] == '(')
    {
        incl = false;
        ++at;
        ws();
    }
    if (at < q.size() && q[at] == '$')
    {
        std::string pv;
        if (!param_at(pv))
            return false;
        std::string_view x = pv;
        if (allow_paren && !x.empty() && x[0] == '(')
        {
            incl = false;
            x.remove_prefix(1);
        }
        char* e = nullptr;
        const std::string xs(x);
        v = std::strtod(xs.c_str(), &e);
        if (xs.empty() || *e)
            return fail("SEARCH_SYNTAX Invalid numeric value (" + pv + ") for parameter `" + near + "`");
        return true;
    }
    const size_t n = number_run(at);
    std::string t;
    const size_t tl = term_run(at, t);
    if (n == 0 || tl > n)
    {
        last_tok = at;
        if (tl)
            near = t;
        return syntax(at);
    }
    const std::string txt(q.substr(at, n));
    last_tok = at;
    near = txt;
    at += n;
    std::string low = fold(txt);
    if (low == "inf" || low == "+inf")
        v = HUGE_VAL;
    else if (low == "-inf")
        v = -HUGE_VAL;
    else
        v = std::strtod(txt.c_str(), nullptr);
    return true;
}

bool parser::bracket(const field_def& f, int fi, size_t mod_pos, qnode& out)
{
    // At '[': a numeric range or value, a geo radius, a vector range, a geo shape predicate.
    ++at;
    ws();
    std::string word;
    const size_t wl = term_run(at, word);
    const std::string up = [&] {
        std::string u = word;
        for (char& c : u)
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return u;
    }();
    if (wl && number_run(at) < wl && (up == "VECTOR_RANGE"))
    {
        last_tok = at;
        near = word;
        at += wl;
        if (f.type != ftype::vector)
            return fail("SEARCH_SYNTAX Expected a VECTOR field at offset " + std::to_string(mod_pos) + " near " + f.name);
        out.k = qnode::kind::vrange;
        out.field = fi;
        ws();
        if (at < q.size() && q[at] == '$')
        {
            std::string pv;
            if (!param_at(pv))
                return false;
            char* e = nullptr;
            out.vradius = std::strtod(pv.c_str(), &e);
        }
        else
        {
            bool incl = true;
            if (!number_value(out.vradius, incl, false))
                return false;
        }
        ws();
        if (at >= q.size() || q[at] != '$')
            return syntax(at < q.size() ? at : last_tok);
        size_t j = at + 1;
        std::string name;
        term_run(j, name);
        if (!param_at(out.blob))
            return false;
        out.blob_name = name;
        ws();
        if (at >= q.size() || q[at] != ']')
            return syntax(at < q.size() ? at : last_tok);
        ++at;
        return true;
    }
    if (wl && number_run(at) < wl &&
        (up == "WITHIN" || up == "CONTAINS" || up == "INTERSECTS" || up == "DISJOINT"))
    {
        last_tok = at;
        near = word;
        at += wl;
        if (f.type != ftype::geoshape)
            return fail("SEARCH_SYNTAX Expected a GEOSHAPE field at offset " + std::to_string(mod_pos) + " near " + f.name);
        out.k = qnode::kind::geoshape;
        out.field = fi;
        out.shape_op = up == "CONTAINS" ? 1 : up == "WITHIN" ? 2 : up == "DISJOINT" ? 3 : 4;
        ws();
        if (at >= q.size() || q[at] != '$')
            return syntax(at < q.size() ? at : last_tok);
        if (!param_at(out.shape))
            return false;
        ws();
        if (at >= q.size() || q[at] != ']')
            return syntax(at < q.size() ? at : last_tok);
        ++at;
        return true;
    }
    // Dialect 2 reads a word first as the start of a keyword's form (`[WITHIN $shape]`): the error is where that
    // form breaks, after the word and a number.
    if (o.dialect >= 2 && wl && number_run(at) < wl && !(at < q.size() && (q[at] == '(' || q[at] == '$')))
    {
        last_tok = at;
        near = word;
        at += wl;
        ws();
        if (const size_t nl = number_run(at); nl && at < q.size() && q[at] != ']')
        {
            std::string t;
            if (term_run(at, t) <= nl)
            {
                last_tok = at;
                near = std::string(q.substr(at, nl));
                at += nl;
                ws();
                return syntax(at < q.size() ? at : last_tok);
            }
        }
        if (std::string t; at < q.size() && term_run(at, t))
            near = t;
        return syntax(at < q.size() ? at : last_tok);
    }
    // Up to four values: [v], [lo hi], [lon lat radius unit].
    double vals[3];
    bool incl[3];
    int n = 0;
    while (n < 3)
    {
        ws();
        if (at < q.size() && q[at] == ']')
            break;
        if (at >= q.size())
            return syntax(last_tok);
        if (!number_value(vals[n], incl[n], true))
            return false;
        ++n;
    }
    ws();
    if (n == 3)
    {
        // A geo radius: the unit.
        std::string unit;
        if (at < q.size() && q[at] == '$')
        {
            if (!param_at(unit))
                return false;
        }
        else
        {
            const size_t ul = term_run(at, unit);
            if (!ul)
                return syntax(at < q.size() ? at : last_tok);
            last_tok = at;
            near = unit;
            at += ul;
        }
        ws();
        if (at >= q.size() || q[at] != ']')
            return syntax(at < q.size() ? at : last_tok);
        ++at;
        // The filter is checked whole before the field it names, as Redis builds it first.
        const std::string u = fold(unit);
        if (u != "m" && u != "km" && u != "mi" && u != "ft")
            return fail("SEARCH_SYNTAX Invalid GeoFilter unit");
        if (!(std::fabs(vals[0]) <= 180) || !(std::fabs(vals[1]) <= 85.05112878))
            return fail("SEARCH_SYNTAX Invalid GeoFilter lat/lon");
        if (f.type != ftype::geo && o.dialect == 1)
        {
            out = qnode{};
            return true;
        }
        if (f.type != ftype::geo)
            return fail("SEARCH_SYNTAX Expected a GEO field at offset " + std::to_string(mod_pos) + " near " + f.name);
        out.k = qnode::kind::geo;
        out.field = fi;
        out.lon = vals[0];
        out.lat = vals[1];
        out.radius = vals[2];
        out.unit = u;
        return true;
    }
    if (n == 0 || at >= q.size() || q[at] != ']')
        return syntax(at < q.size() ? at : last_tok);
    ++at;
    // Dialect 1 reads a range on a field of another type as matching nothing.
    if (f.type != ftype::numeric && o.dialect == 1)
    {
        out = qnode{};
        return true;
    }
    if (f.type != ftype::numeric)
        return fail("SEARCH_SYNTAX Expected a NUMERIC field at offset " + std::to_string(mod_pos) + " near " + f.name);
    out.k = qnode::kind::numeric;
    out.field = fi;
    if (n == 1)
    {
        out.lo = out.hi = vals[0];
        out.lo_incl = out.hi_incl = true;
        return true;
    }
    out.lo = vals[0];
    out.hi = vals[1];
    out.lo_incl = incl[0];
    out.hi_incl = incl[1];
    if (out.lo > out.hi)
        return fail("SEARCH_SYNTAX Invalid numeric range (min > max): @" + f.name + ":[" + fixed(out.lo, 6) + " " +
                    fixed(out.hi, 6) + "]");
    return true;
}

bool parser::tagset(const field_def& f, int fi, qnode& out)
{
    // At '{': items up to '}', separated by '|'.
    const size_t open = at;
    ++at;
    out.k = qnode::kind::tag;
    out.field = fi;
    size_t bar = open;   // the last '|' read
    std::string late;    // the error of a parameter the query lacks
    for (;;)
    {
        while (at < q.size() && (q[at] == ' ' || q[at] == '\t'))
            ++at;
        if (at >= q.size())
            return syntax(out.tags.empty() ? open : bar);
        tag_item it;
        if (q[at] == '}' || q[at] == '|')
        {
            if (out.tags.empty() && q[at] == '}')
                return syntax(at);
            return syntax(at);
        }
        if (q[at] == '$')
        {
            // Dialect 1 has no parameters.
            if (o.dialect == 1)
            {
                near.clear();
                term_run(at + 1, near);
                return syntax(at);
            }
            // A parameter the query lacks is refused once the braces close, as a syntax error comes first.
            const size_t dollar = at;
            if (!param_at(it.text))
            {
                if (last_tok != dollar || near.empty() || !late.empty())
                    return false;
                late = std::move(err);
                err.clear();
            }
            it.shown = it.text;
        }
        else if (q[at] == '"')
        {
            const size_t e = q.find('"', at + 1);
            if (e == std::string_view::npos)
                return syntax(at);
            it.text = std::string(q.substr(at + 1, e - at - 1));
            it.shown = it.text.empty() ? "\"\"" : it.text;
            last_tok = at;
            near = it.text;
            at = e + 1;
            if (it.text.empty())
            {
                if (!f.indexempty)
                    return fail("SEARCH_SYNTAX Use `INDEXEMPTY` in field creation in order to index and query for empty strings");
                out.k = qnode::kind::isempty;
            }
        }
        else if (q.substr(at, 2) == "w'")
        {
            const size_t e = q.find('\'', at + 2);
            if (e == std::string_view::npos)
                return syntax(at);
            it.k = tag_item::kind::wildcard;
            it.text = std::string(q.substr(at + 2, e - at - 2));
            it.shown = "WILDCARD{" + it.text + "}";
            last_tok = at;
            near = it.text;
            at = e + 1;
        }
        else
        {
            // Raw up to '|' or '}', escapes kept for the printer and taken off for the match.
            std::string raw, val;
            last_tok = at;
            while (at < q.size() && q[at] != '|' && q[at] != '}')
            {
                // A backslash that ends the query escapes nothing and is no part of the item.
                if (q[at] == '\\' && at + 1 == q.size())
                {
                    ++at;
                    break;
                }
                if (q[at] == '\\' && at + 1 < q.size())
                {
                    raw += q[at];
                    raw += q[at + 1];
                    val += q[at + 1];
                    at += 2;
                    continue;
                }
                raw += q[at];
                val += q[at];
                ++at;
            }
            while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t'))
            {
                raw.pop_back();
                if (!val.empty())
                    val.pop_back();
            }
            // The words of the item, split at the blanks no backslash escapes, and where each begins.
            std::vector<std::pair<size_t, std::string>> words;
            for (size_t k = 0; k < raw.size();)
            {
                if (raw[k] == ' ' || raw[k] == '\t')
                {
                    ++k;
                    continue;
                }
                const size_t b = k;
                while (k < raw.size() && raw[k] != ' ' && raw[k] != '\t')
                    k += raw[k] == '\\' && k + 1 < raw.size() ? 2 : 1;
                words.emplace_back(last_tok + b, raw.substr(b, k - b));
            }
            const bool eof = at >= q.size();
            if (eof && o.dialect != 1)
            {
                // Dialect 2 wants the closing brace: the error is at the item's last word.
                if (!words.empty())
                    near = words.back().second;
                return syntax(words.empty() ? last_tok : words.back().first);
            }
            if (o.dialect == 1 && words.size() > 1)
            {
                // Dialect 1 reads an item word by word: a stopword among them fails at what ends it, or is left out
                // where the query ends there; the words are one tag, a blank between each.
                const auto stop = [&](const std::string& w) { return !o.nostopwords && s.is_stopword(fold(w)); };
                if (eof)
                    while (words.size() > 1 && stop(words.back().second))
                        words.pop_back();
                if (std::any_of(words.begin(), words.end(), [&](const auto& w) { return stop(w.second); }))
                {
                    near = words.back().second;
                    return syntax(at);
                }
                raw.clear();
                for (const auto& w : words)
                    raw += (raw.empty() ? "" : " ") + w.second;
                val.clear();
                for (size_t k = 0; k < raw.size(); ++k)
                    if (!(raw[k] == '\\' && k + 1 < raw.size()))
                        val += raw[k];
                    else
                        val += raw[++k];
            }
            near = raw;
            const bool lead = !val.empty() && val.front() == '*', trail = val.size() > 1 && val.back() == '*' &&
                                                                         raw.size() >= 2 && raw[raw.size() - 2] != '\\';
            if (lead && trail && val.size() > 2)
            {
                it.k = tag_item::kind::infix;
                it.text = val.substr(1, val.size() - 2);
                it.shown = "INFIX{" + raw + "}";
            }
            else if (lead && val.size() > 1)
            {
                it.k = tag_item::kind::suffix;
                it.text = val.substr(1);
                it.shown = "SUFFIX{" + raw + "}";
            }
            else if (trail)
            {
                it.k = tag_item::kind::prefix;
                it.text = val.substr(0, val.size() - 1);
                it.shown = "PREFIX{" + raw + "}";
            }
            else
            {
                it.text = val;
                it.shown = raw;
            }
        }
        out.tags.push_back(std::move(it));
        while (at < q.size() && (q[at] == ' ' || q[at] == '\t'))
            ++at;
        // Dialect 1 takes a query that ends inside the braces as if they were closed.
        if (at >= q.size() && o.dialect == 1)
            break;
        if (at >= q.size())
            return syntax(last_tok);
        if (q[at] == '|')
        {
            bar = at++;
            continue;
        }
        if (q[at] == '}')
        {
            ++at;
            break;
        }
        return syntax(at);
    }
    (void)open;
    if (!late.empty())
        return fail(std::move(late));
    if (out.k == qnode::kind::isempty && out.tags.size() > 1)
        out.k = qnode::kind::tag;
    return true;
}

bool parser::phrase(fmask mask, qnode& out)
{
    // At '"': the words up to the closing quote, each verbatim.
    const size_t open = at;
    const size_t e = q.find('"', at + 1);
    if (e == std::string_view::npos)
    {
        near = "\"";
        return syntax(open);
    }
    out.k = qnode::kind::phrase;
    out.mask = mask;
    size_t i = at + 1;
    while (i < e)
    {
        const unsigned char c = static_cast<unsigned char>(q[i]);
        if (c < 0x80 && is_sep(c) && c != '\\' && c != '_')
        {
            ++i;
            continue;
        }
        std::string w;
        const size_t len = term_run(i, w);
        if (!len)
        {
            ++i;
            continue;
        }
        // Dialect 1's grammar takes no stopword inside quotes.
        if (o.dialect == 1 && !o.nostopwords && s.is_stopword(fold(w)))
        {
            near = w;
            return syntax(i);
        }
        i += len;
        qnode t;
        t.k = qnode::kind::term;
        t.text = fold(w);
        t.mask = mask;
        if (i < e && q[i] == '*')
        {
            t.k = qnode::kind::prefix;
            ++i;
        }
        near = w;
        out.kids.push_back(std::move(t));
    }
    at = e + 1;
    last_tok = open;
    if (out.kids.empty())
    {
        if (e == open + 1)
        {
            if (mask.all())
                return fail("SEARCH_SYNTAX Use `INDEXEMPTY` in field creation in order to index and query for empty strings");
            return empty_value(mask, out);
        }
        out = null_node();
    }
    return true;
}

bool parser::empty_value(fmask mask, qnode& out)
{
    // The empty value of the TEXT fields named, which one of them has to index.
    for (size_t i = 0; i < s.fields.size(); ++i)
    {
        const field_def& f = s.fields[i];
        if (f.type == ftype::text && mask.has(f.text_bit) && f.indexempty)
        {
            out = qnode{};
            out.k = qnode::kind::isempty;
            out.field = static_cast<int>(i);
            out.mask = mask;
            return true;
        }
    }
    return fail("SEARCH_SYNTAX Use `INDEXEMPTY` in field creation in order to index and query for empty strings");
}

bool parser::attributes(qnode& n)
{
    // At "=>": `{ $name: value; ... }`.
    ws();
    at += 2;
    ws();
    if (at >= q.size() || q[at] != '{')
    {
        near = std::string(q.substr(at - 1, 2));
        return syntax(at);
    }
    ++at;
    for (;;)
    {
        ws();
        if (at < q.size() && q[at] == '}')
        {
            ++at;
            return true;
        }
        if (at >= q.size() || q[at] != '$')
            return syntax(at < q.size() ? at : last_tok);
        std::string name;
        const size_t nl = term_run(at + 1, name);
        last_tok = at;
        near = name;
        at += 1 + nl;
        ws();
        if (at >= q.size() || q[at] != ':')
            return syntax(at < q.size() ? at : last_tok);
        ++at;
        ws();
        std::string val;
        if (at < q.size() && q[at] == '$')
        {
            if (!param_at(val))
                return false;
        }
        else
        {
            const size_t num = number_run(at);
            std::string t;
            const size_t tl = term_run(at, t);
            if (num >= tl && num)
            {
                val = std::string(q.substr(at, num));
                at += num;
            }
            else if (tl)
            {
                val = t;
                at += tl;
            }
            else
                return syntax(at < q.size() ? at : last_tok);
            near = val;
        }
        const std::string key = fold(name);
        if (key == "weight")
        {
            char* e = nullptr;
            const double w = std::strtod(val.c_str(), &e);
            if (*e || w < 0)
                return fail("SEARCH_SYNTAX Invalid value (" + val + ") for `weight`");
            n.weight = w;
        }
        else if (key == "slop")
        {
            char* e = nullptr;
            const long v = std::strtol(val.c_str(), &e, 10);
            if (*e || v < -1)
                return fail("SEARCH_SYNTAX Invalid value (" + val + ") for `slop`");
            n.slop = static_cast<int>(v);
        }
        else if (key == "inorder" || key == "phonetic")
        {
            const std::string v = fold(val);
            bool b;
            if (v == "true" || v == "1")
                b = true;
            else if (v == "false" || v == "0")
                b = false;
            else
                return fail("SEARCH_SYNTAX Invalid value (" + val + ") for `" + key + "`");
            if (key == "inorder")
                n.inorder = b;
            else
                n.phonetic = b ? 1 : 0;
        }
        else if (key == "yield_distance_as")
            n.yield = val;
        else if (key == "epsilon")
            n.epsilon = std::strtod(val.c_str(), nullptr);
        else
            return fail("SEARCH_OPTION_INVALID Invalid attribute " + name);
        ws();
        if (at < q.size() && q[at] == ';')
            ++at;
    }
}

bool parser::atom(fmask mask, qnode& out)
{
    ws();
    if (at >= q.size())
        return syntax(last_tok);
    const nesting_guard level(depth);
    if (!level)
        return syntax(at);
    const char c = q[at];
    if (c == '(')
    {
        last_tok = at;
        ++at;
        ws();
        if (at < q.size() && q[at] == ')')
            return syntax(at);
        if (!group(mask, out))
            return false;
        ws();
        if (at >= q.size() || q[at] != ')')
            return syntax(at < q.size() ? at : last_tok);
        last_tok = at;
        ++at;
        return true;
    }
    if (c == '"')
        return phrase(mask, out);
    if (c == '@')
    {
        // An '@' no name follows is passed over as a separator.
        if (std::string w; term_run(at + 1, w) == 0)
        {
            ++at;
            if (end())
            {
                out = null_node();
                return true;
            }
            return unary(mask, out);
        }
        std::vector<std::string> names;
        size_t pos = 0;
        if (!modifier(names, pos))
            return false;
        if (o.dialect >= 2 && in_mod > 0)
            return syntax(pos);
        // One field and a comparison, or fields and ':'.
        ws();
        const std::string_view rest = q.substr(at, 2);
        const bool cmp = rest == "==" || rest == "!=" || rest == ">=" || rest == "<=" ||
                         (!rest.empty() && (rest[0] == '>' || rest[0] == '<'));
        const std::vector<size_t> at_name = name_pos;
        const auto field_named = [&](const std::string& nm, const field_def*& f, int& fi) {
            fi = s.index_of(nm);
            size_t off = pos;
            for (size_t k = 0; k < names.size() && k < at_name.size(); ++k)
                if (names[k] == nm)
                {
                    off = at_name[k];
                    break;
                }
            if (fi < 0)
                return fail("SEARCH_SYNTAX Unknown field at offset " + std::to_string(off) + " near " + nm);
            f = &s.fields[fi];
            return true;
        };
        if (cmp)
        {
            const field_def* f = nullptr;
            int fi = -1;
            if (!field_named(names[0], f, fi))
                return false;
            std::string op(rest);
            if (op != "==" && op != "!=" && op != ">=" && op != "<=")
                op = op.substr(0, 1);
            last_tok = at;
            at += op.size();
            double v = 0;
            bool incl = true;
            if (!number_value(v, incl, false))
                return false;
            if (f->type != ftype::numeric)
                return fail("SEARCH_SYNTAX Expected a NUMERIC field at offset " + std::to_string(pos) + " near " + f->name);
            qnode n;
            n.k = qnode::kind::numeric;
            n.field = fi;
            n.lo = -HUGE_VAL;
            n.hi = HUGE_VAL;
            if (op == "==" || op == "!=")
                n.lo = n.hi = v;
            else if (op == ">=")
                n.lo = v;
            else if (op == ">")
            {
                n.lo = v;
                n.lo_incl = false;
            }
            else if (op == "<=")
                n.hi = v;
            else
            {
                n.hi = v;
                n.hi_incl = false;
            }
            if (op == "!=")
            {
                out.k = qnode::kind::neg;
                out.kids.push_back(std::move(n));
            }
            else
                out = std::move(n);
            return true;
        }
        if (at >= q.size() || q[at] != ':')
        {
            // Dialect 2 names a field the schema lacks first; then the error is at what follows the names, or at the
            // modifier where nothing does.
            if (o.dialect >= 2)
                for (size_t k = 0; k < names.size(); ++k)
                    if (s.index_of(names[k]) < 0)
                        return fail("SEARCH_SYNTAX Unknown field at offset " +
                                    std::to_string(k < at_name.size() ? at_name[k] : pos) + " near " + names[k]);
            if (at >= q.size())
            {
                near = names.back();
                return syntax(pos);
            }
            if (std::string w; term_run(at, w))
                near = w;
            return syntax(at);
        }
        last_tok = at;
        ++at;
        // From dialect 2 on, `''` right after the colon is the empty value, not two separators.
        if (o.dialect == 1 || q.substr(at, 2) != "''")
            ws();
        if (at >= q.size())
            return syntax(last_tok);
        // Dialect 1 reads a field the schema lacks as matching nothing.
        const bool lenient = o.dialect == 1;
        if (q[at] == '[' || q[at] == '{')
        {
            const field_def* f = nullptr;
            int fi = -1;
            if (lenient && s.index_of(names[0]) < 0)
            {
                field_def dummy;
                dummy.name = names[0];
                dummy.type = q[at] == '{' ? ftype::tag : ftype::numeric;
                qnode skipped;
                if (!(q[at] == '{' ? tagset(dummy, -1, skipped) : bracket(dummy, -1, pos, skipped)))
                    return false;
                out = qnode{};
                return true;
            }
            if (!field_named(names[0], f, fi))
                return false;
            if (q[at] == '{')
            {
                if (f->type == ftype::tag)
                    return tagset(*f, fi, out);
                // A tag set on another field is read whole first: dialect 1 then matches nothing, dialect 2 refuses it.
                field_def as_tag;
                as_tag.name = f->name;
                as_tag.type = ftype::tag;
                qnode skipped;
                if (!tagset(as_tag, -1, skipped))
                    return false;
                if (lenient)
                {
                    out = qnode{};
                    return true;
                }
                return fail("SEARCH_SYNTAX Expected a TAG field at offset " + std::to_string(pos) + " near " + f->name);
            }
            if (!bracket(*f, fi, pos, out))
                return false;
            // Under a modifier of no TEXT field, dialect 1 shows the range as of no field.
            if (mask.empty())
                out.mask = mask;
            return true;
        }
        // Words in the TEXT fields named.
        fmask m = fmask::none();
        bool unknown = false;
        for (const std::string& nm : names)
        {
            const field_def* f = nullptr;
            int fi = -1;
            if (lenient && s.index_of(nm) < 0)
            {
                unknown = true;
                continue;
            }
            if (!field_named(nm, f, fi))
                return false;
            if (f->type != ftype::text)
            {
                // An empty value of a field that indexes it.
                if ((q.substr(at, 2) == "\"\"" || q.substr(at, 2) == "''") && f->indexempty)
                {
                    out.k = qnode::kind::isempty;
                    out.field = fi;
                    at += 2;
                    return true;
                }
                // Dialect 1 restricts the words to no field at all.
                if (lenient)
                    continue;
                // A group is read first, so its syntax errors come before this one.
                if (q[at] == '(')
                {
                    ++in_mod;
                    qnode skipped;
                    const bool ok = unary(fmask::none(), skipped);
                    --in_mod;
                    if (!ok)
                        return false;
                }
                return fail("SEARCH_SYNTAX Expected a TEXT field at offset " + std::to_string(pos) + " near " + f->name);
            }
            m.set(f->text_bit);
        }
        if (unknown && m.empty())
        {
            qnode skipped;
            if (!unary(m, skipped))
                return false;
            out = qnode{};
            return true;
        }
        if (q.substr(at, 2) == "\"\"" || q.substr(at, 2) == "''")
        {
            at += 2;
            return empty_value(m, out);
        }
        const fmask nm = mask.all() ? m : (mask & m);
        // Dialect 1 binds the fields to the rest of the group, up to the next field modifier, unless a group follows;
        // a stopword right after them, no '|' after it, is all they get, and ends what stands before as one does.
        if (o.dialect == 1 && stop_next())
        {
            const size_t back = at;
            skip_stop();
            ws();
            if (at >= q.size() || q[at] != '|')
            {
                split = true;
                out = null_node();
                return true;
            }
            at = back;
        }
        if (o.dialect == 1 && !(at < q.size() && q[at] == '('))
        {
            const bool was = stop_at_mod;
            stop_at_mod = true;
            const bool ok = uni(nm, out);
            stop_at_mod = was;
            return ok;
        }
        const bool group = q[at] == '(';
        in_mod += group;
        const bool ok = unary(nm, out);
        in_mod -= group;
        return ok && (group || held_run(nm, out));
    }
    if (c == '%')
    {
        size_t lead = 0;
        while (at + lead < q.size() && q[at + lead] == '%')
            ++lead;
        if (lead > 3)
            return syntax(at + 3);
        std::string w;
        const size_t len = term_run(at + lead, w);
        last_tok = at;
        if (!len)
            return syntax(at + lead);
        size_t j = at + lead + len, trail = 0;
        while (j + trail < q.size() && q[j + trail] == '%' && trail < lead)
            ++trail;
        if (trail != lead)
            return syntax(j + trail);
        near = w;
        at = j + trail;
        out.k = qnode::kind::fuzzy;
        out.text = fold(w);
        out.fuzz = static_cast<int>(lead);
        out.mask = mask;
        return true;
    }
    // A `w'` no quote closes is the word `w`, the quote a separator.
    if (c == 'w' && q.substr(at, 2) == "w'" && q.find('\'', at + 2) != std::string_view::npos)
    {
        const size_t e = q.find('\'', at + 2);
        out.k = qnode::kind::pattern;
        out.text = fold(q.substr(at + 2, e - at - 2));
        out.mask = mask;
        last_tok = at;
        near = out.text;
        at = e + 1;
        return true;
    }
    if (c == '$')
    {
        std::string v;
        // A '$' no name follows is passed over as a separator.
        if (std::string w; term_run(at + 1, w) == 0)
        {
            ++at;
            return unary(mask, out);
        }
        // Dialect 1 has no parameters.
        if (o.dialect == 1)
        {
            term_run(at + 1, near);
            return syntax(at);
        }
        if (!term_param(v))
            return false;
        // A parameter is one term, whatever it holds.
        out = term_node(fold(v), false, mask, true);
        return true;
    }
    if (c == '*')
    {
        std::string w;
        const size_t len = term_run(at + 1, w);
        last_tok = at;
        if (!len)
        {
            // Dialect 1 takes a star only at the top.
            if (o.dialect == 1 && depth > 1)
            {
                near.clear();
                return syntax(at);
            }
            ++at;
            // A lone star is the whole index, and only where the query is nothing else.
            out.k = qnode::kind::wildcard;
            return true;
        }
        near = w;
        at += 1 + len;
        if (at < q.size() && q[at] == '*')
        {
            ++at;
            out.k = qnode::kind::infix;
        }
        else
            out.k = qnode::kind::suffix;
        out.text = fold(w);
        out.mask = mask;
        return true;
    }
    if (q.substr(at, 10) == "ismissing(" || (at + 10 <= q.size() && fold(q.substr(at, 10)) == "ismissing("))
    {
        const size_t start = at;
        at += 10;
        ws();
        if (at >= q.size() || q[at] != '@')
            return syntax(at < q.size() ? at : start);
        std::vector<std::string> names;
        size_t pos = 0;
        if (!modifier(names, pos))
            return false;
        const int fi = s.index_of(names[0]);
        if (fi < 0)
            return fail("SEARCH_SYNTAX Unknown field at offset " + std::to_string(pos) + " near " + names[0]);
        if (!s.fields[fi].indexmissing)
            return fail("SEARCH_SYNTAX 'ismissing' requires defining the field with 'INDEXMISSING' at offset " +
                        std::to_string(pos) + " near " + names[0]);
        ws();
        if (at >= q.size() || q[at] != ')')
            return syntax(at < q.size() ? at : last_tok);
        ++at;
        out.k = qnode::kind::missing;
        out.field = fi;
        return true;
    }
    // A number or a term, whichever is longer, a term perhaps a prefix.
    const size_t num = number_run(at);
    std::string w;
    const size_t tl = term_run(at, w);
    if (num > 0 && num >= tl)
    {
        const std::string txt(q.substr(at, num));
        last_tok = at;
        near = txt;
        at += num;
        out = term_node(txt, true, mask, false);
        return true;
    }
    if (!tl)
        return syntax(at);
    last_tok = at;
    near = w;
    at += tl;
    if (at < q.size() && q[at] == '*')
    {
        ++at;
        out.k = qnode::kind::prefix;
        out.text = fold(w);
        out.mask = mask;
        return true;
    }
    const std::string f = fold(w);
    if (!o.nostopwords && s.is_stopword(f))
    {
        out = null_node();
        return true;
    }
    out = term_node(f, false, mask, true);
    return true;
}

bool parser::unary(fmask mask, qnode& out)
{
    ws();
    if (at >= q.size())
        return syntax(last_tok);
    const char c = q[at];
    if (c == '-' && !(at + 1 < q.size() && (is_digit(q[at + 1]) || q[at + 1] == '.')))
    {
        last_tok = at;
        ++at;
        qnode k;
        if (o.dialect == 1)
        {
            // Dialect 1 negates (or makes optional) the rest of the group.
            const bool was = stop_at_mod;
            stop_at_mod = false;
            const bool ok = d1(mask, k);
            stop_at_mod = was;
            if (!ok)
                return false;
        }
        else if (!unary(mask, k) || !held_run(mask, k))
            return false;
        if (is_null(k))
        {
            out = std::move(k);
            return true;
        }
        out.k = qnode::kind::neg;
        out.mask = mask;
        out.kids.push_back(std::move(k));
        return true;
    }
    if (c == '~')
    {
        last_tok = at;
        ++at;
        qnode k;
        if (o.dialect == 1)
        {
            // Dialect 1 negates (or makes optional) the rest of the group.
            const bool was = stop_at_mod;
            stop_at_mod = false;
            const bool ok = d1(mask, k);
            stop_at_mod = was;
            if (!ok)
                return false;
        }
        else if (!unary(mask, k) || !held_run(mask, k))
            return false;
        if (is_null(k))
        {
            out = std::move(k);
            return true;
        }
        out.k = qnode::kind::opt;
        out.mask = mask;
        out.kids.push_back(std::move(k));
        return true;
    }
    if (!atom(mask, out))
        return false;
    ws();
    if (q.substr(at, 2) == "=>" && !arrow_bracket())
    {
        if (out.k == qnode::kind::wildcard)
        {
            near = std::string(q.substr(at + 1, 2));
            return syntax(at + 1);
        }
        qnode attrs;
        if (!attributes(attrs))
            return false;
        // `$phonetic: false` takes back the sound the term was expanded by.
        if (attrs.phonetic == 0 && out.k == qnode::kind::uni)
        {
            std::erase_if(out.kids, [](const qnode& k) { return k.expanded && !k.text.empty() && k.text[0] == '<'; });
            if (out.kids.size() == 1)
            {
                qnode one = std::move(out.kids[0]);
                out = std::move(one);
            }
        }
        // Onto the term itself where the node is a term's expansion.
        qnode* target = &out;
        if (out.k == qnode::kind::uni && !out.kids.empty() && out.kids.size() >= 2 && out.kids[1].expanded)
            target = &out.kids[0];
        target->weight = attrs.weight;
        target->slop = attrs.slop;
        target->inorder = attrs.inorder;
        if (attrs.phonetic >= 0)
        {
            bool any = false;
            for (const field_def& f : s.fields)
                if (f.type == ftype::text && !f.phonetic.empty() && (target->mask.all() || target->mask.has(f.text_bit)))
                    any = true;
            if (!any)
                return fail("SEARCH_QUERY_BAD field does not support phonetics");
            target->phonetic = attrs.phonetic;
        }
        if (!attrs.yield.empty())
            target->yield = attrs.yield;
        if (attrs.epsilon >= 0)
            target->epsilon = attrs.epsilon;
    }
    return true;
}

bool parser::stop_next()
{
    if (o.dialect != 1 || o.nostopwords)
        return false;
    ws();
    std::string w;
    const size_t n = term_run(at, w);
    return n > 0 && !(at + n < q.size() && q[at + n] == '*') && s.is_stopword(fold(w));
}

void parser::skip_stop()
{
    std::string w;
    const size_t n = term_run(at, w);
    last_tok = at;
    near = w;
    at += n;
}

bool parser::high_next()
{
    if (o.dialect == 1)
        return false;
    ws();
    if (at >= q.size())
        return false;
    const char c = q[at];
    std::string w;
    if (c == '%')
        return true;
    if (c == '$' || c == '*')
        return term_run(at + 1, w) > 0;
    if (q.substr(at, 2) == "w'")
        return q.find('\'', at + 2) != std::string_view::npos;
    const size_t n = term_run(at, w);
    return n > 0 && at + n < q.size() && q[at + n] == '*';
}

qnode parser::join(qnode l, qnode r, fmask mask) const
{
    // Onto an intersection on the left, else into one on the right (its parts first), else a new one; one with a
    // field or attributes of its own counts as any other part.
    const auto open_inter = [&](const qnode& n) {
        return n.k == qnode::kind::inter && n.mask == mask && n.weight == 1.0 && n.slop < 0 && !n.inorder &&
               n.phonetic < 0;
    };
    if (open_inter(l))
    {
        l.kids.push_back(std::move(r));
        return l;
    }
    if (open_inter(r))
    {
        r.kids.push_back(std::move(l));
        return r;
    }
    qnode n;
    n.k = qnode::kind::inter;
    n.mask = mask;
    n.kids.push_back(std::move(l));
    n.kids.push_back(std::move(r));
    return n;
}

qnode parser::join_all(std::vector<qnode>& held, fmask mask) const
{
    while (held.size() > 1)
    {
        qnode r = std::move(held.back());
        held.pop_back();
        held.back() = join(std::move(held.back()), std::move(r), mask);
    }
    qnode n = std::move(held.back());
    held.clear();
    return n;
}

bool parser::held_run(fmask mask, qnode& first)
{
    if (!high_next())
        return true;
    std::vector<qnode> held;
    if (!is_null(first))
        held.push_back(std::move(first));
    while (high_next())
    {
        qnode k;
        if (!unary(mask, k))
            return false;
        if (!is_null(k))
            held.push_back(std::move(k));
    }
    first = held.empty() ? null_node() : join_all(held, mask);
    return true;
}

bool parser::inter(fmask mask, qnode& out)
{
    std::vector<qnode> kids;
    // Dialect 2: the parts not yet joined, which a part of no held-back kind joins first.
    std::vector<qnode> held;
    bool any = false, star = false;
    size_t parts = 0;
    for (;;)
    {
        ws();
        if (at >= q.size() || q[at] == ')' || q[at] == '|' || arrow_bracket())
            break;
        if (stop_at_mod && any && q[at] == '@')
            break;
        // Dialect 1 closes what stands before a '-' or '~' first: the operator takes the rest.
        if (o.dialect == 1 && any && at_prefix_op())
            break;
        // Dialect 1 closes what stands before a stopword too; one that begins a part is that part, and nothing.
        if (stop_next())
        {
            if (!any)
            {
                skip_stop();
                any = true;
            }
            break;
        }
        // And a field modifier's words end at a group.
        if (o.dialect == 1 && stop_at_mod && any && q[at] == '(')
            break;
        if (o.dialect >= 2 && !high_next() && held.size() > 1)
        {
            qnode j = join_all(held, mask);
            held.push_back(std::move(j));
        }
        qnode k;
        if (!unary(mask, k))
            return false;
        any = true;
        if (split)
        {
            split = false;
            if (!is_null(k))
                kids.push_back(std::move(k));
            break;
        }
        if (k.k == qnode::kind::wildcard && (!kids.empty() || !held.empty()))
            return syntax(last_tok);
        if (is_null(k))
            continue;
        star = star || k.k == qnode::kind::wildcard;
        ++parts;
        if (o.dialect >= 2)
            held.push_back(std::move(k));
        else
            kids.push_back(std::move(k));
    }
    if (!any)
        return syntax(at < q.size() ? at : last_tok);
    if (parts == 0)
    {
        out = null_node();
        return true;
    }
    // A star is a query of its own.
    if (parts > 1 && star)
        return syntax(last_tok);
    if (o.dialect >= 2)
    {
        out = join_all(held, mask);
        return true;
    }
    if (kids.size() == 1)
    {
        out = std::move(kids[0]);
        return true;
    }
    out = qnode{};
    out.k = qnode::kind::inter;
    out.mask = mask;
    out.kids = std::move(kids);
    return true;
}

bool parser::uni(fmask mask, qnode& out)
{
    std::vector<qnode> kids;
    for (;;)
    {
        qnode k;
        if (!inter(mask, k))
            return false;
        if (!is_null(k))
            kids.push_back(std::move(k));
        ws();
        if (at < q.size() && q[at] == '|')
        {
            last_tok = at;
            ++at;
            ws();
            if (at >= q.size())
                return syntax(last_tok);
            continue;
        }
        break;
    }
    if (kids.empty())
    {
        out = null_node();
        return true;
    }
    if (kids.size() == 1)
    {
        out = std::move(kids[0]);
        return true;
    }
    out = qnode{};
    out.k = qnode::kind::uni;
    out.mask = mask;
    out.kids = std::move(kids);
    return true;
}

// Dialect 1's group: the words and their unions up to a '-' or '~', and that operator over the rest, both kept.
bool parser::d1(fmask mask, qnode& out)
{
    ws();
    if (at_prefix_op())
        return unary(mask, out);
    qnode l;
    if (!uni(mask, l))
        return false;
    ws();
    // What a stopword stopped (before it, or as the operand of a '|') is intersected with the rest of the group, read
    // on its own; a '|' right after the stopword joins it, which is nothing, to what follows.
    if (!at_prefix_op() && at < q.size() && q[at] != ')' && !arrow_bracket())
    {
        if (stop_next())
        {
            skip_stop();
            ws();
            if (at < q.size() && q[at] == '|')
            {
                last_tok = at++;
                ws();
                if (at >= q.size())
                    return syntax(last_tok);
            }
        }
        qnode r = null_node();
        if (at < q.size() && q[at] != ')' && !d1(mask, r))
            return false;
        const bool open_l = l.k == qnode::kind::inter && l.mask == mask && l.weight == 1.0 && l.slop < 0 && !l.inorder;
        if (is_null(l) || is_null(r))
            out = is_null(l) ? std::move(r) : std::move(l);
        else if (open_l)
        {
            out = std::move(l);
            out.kids.push_back(std::move(r));
        }
        else
        {
            out = qnode{};
            out.k = qnode::kind::inter;
            out.mask = mask;
            out.kids.push_back(std::move(l));
            out.kids.push_back(std::move(r));
        }
        return true;
    }
    if (!at_prefix_op())
    {
        out = std::move(l);
        return true;
    }
    qnode r;
    if (!unary(mask, r))
        return false;
    if (is_null(l) || is_null(r))
    {
        out = is_null(l) ? std::move(r) : std::move(l);
        return true;
    }
    out = qnode{};
    out.k = qnode::kind::inter;
    out.mask = mask;
    out.kids.push_back(std::move(l));
    out.kids.push_back(std::move(r));
    return true;
}

void attrs_text(const qnode& n, bool leaf, std::string& o)
{
    std::string a;
    char b[64];
    if (n.weight != 1.0)
    {
        std::snprintf(b, sizeof b, "$weight: %g;", n.weight);
        a += (a.empty() ? "" : " ") + std::string(b);
    }
    if (!leaf)
    {
        if (n.slop >= 0)
            a += (a.empty() ? "" : " ") + std::string("$slop: ") + std::to_string(n.slop) + ";";
        if (n.inorder)
            a += (a.empty() ? "" : " ") + std::string("$inorder: true;");
    }
    if (a.empty())
        return;
    o += leaf ? " => {" + a + "}" : " => { " + a + " }";
}

std::string mask_prefix(const qnode& n, const schema& s)
{
    if (n.mask.all())
        return {};
    if (n.mask.empty())
        return "@NULL:";
    std::string o = "@";
    bool first = true;
    for (const field_def& f : s.fields)
        if (f.type == ftype::text && n.mask.has(f.text_bit))
        {
            if (!first)
                o += '|';
            o += f.name;
            first = false;
        }
    return o + ":";
}

void show(const qnode& n, const schema& s, int depth, std::string& o)
{
    const std::string pad(static_cast<size_t>(depth) * 2, ' ');
    const std::string pre = mask_prefix(n, s);
    const auto block = [&](const std::string& head) {
        o += pad + pre + head + " {\n";
        for (const qnode& k : n.kids)
            show(k, s, depth + 1, o);
        o += pad + "}";
        attrs_text(n, false, o);
        o += "\n";
    };
    switch (n.k)
    {
        case qnode::kind::empty: o += pad + "<empty>\n"; break;
        case qnode::kind::wildcard: o += pad + "<WILDCARD>\n"; break;
        case qnode::kind::term:
            o += pad + pre + n.text + (n.expanded ? "(expanded)" : "");
            attrs_text(n, true, o);
            o += "\n";
            break;
        case qnode::kind::phrase: block("EXACT"); break;
        case qnode::kind::inter: block("INTERSECT"); break;
        case qnode::kind::uni: block("UNION"); break;
        case qnode::kind::neg:
            o += pad + pre + "NOT{\n";
            for (const qnode& k : n.kids)
                show(k, s, depth + 1, o);
            o += pad + "}\n";
            break;
        case qnode::kind::opt:
            o += pad + pre + "OPTIONAL{\n";
            for (const qnode& k : n.kids)
                show(k, s, depth + 1, o);
            o += pad + "}\n";
            break;
        case qnode::kind::prefix:
            o += pad + pre + "PREFIX{" + n.text + "*}";
            attrs_text(n, false, o);
            o += "\n";
            break;
        case qnode::kind::suffix:
            o += pad + pre + "SUFFIX{*" + n.text + "}";
            attrs_text(n, false, o);
            o += "\n";
            break;
        case qnode::kind::infix:
            o += pad + pre + "INFIX{*" + n.text + "*}";
            attrs_text(n, false, o);
            o += "\n";
            break;
        case qnode::kind::pattern:
            o += pad + pre + "WILDCARD{" + n.text + "}";
            attrs_text(n, false, o);
            o += "\n";
            break;
        case qnode::kind::fuzzy:
            o += pad + pre + "FUZZY{" + n.text + "}";
            attrs_text(n, false, o);
            o += "\n";
            break;
        case qnode::kind::numeric:
        {
            const std::string& f = s.fields[n.field].name;
            o += pad + (n.mask.empty() ? "@NULL:" : "") + "NUMERIC {" + fixed(n.lo, 6) + (n.lo_incl ? " <= @" : " < @") + f + (n.hi_incl ? " <= " : " < ") +
                 fixed(n.hi, 6) + "}";
            attrs_text(n, false, o);
            o += "\n";
            break;
        }
        case qnode::kind::tag:
            o += pad + "TAG:@" + s.fields[n.field].name + " {\n";
            for (const tag_item& t : n.tags)
                o += pad + "  " + t.shown + "\n";
            o += pad + "}";
            attrs_text(n, false, o);
            o += "\n";
            break;
        case qnode::kind::geo:
            o += pad + "GEO " + s.fields[n.field].name + ":{" + fixed(n.lon, 6) + "," + fixed(n.lat, 6) + " --> " +
                 fixed(n.radius, 6) + " " + n.unit + "}";
            attrs_text(n, false, o);
            o += "\n";
            break;
        case qnode::kind::geoshape:
            o += pad + "GEOSHAPE{" + std::to_string(n.shape_op) + " " + n.shape + "}\n";
            break;
        case qnode::kind::vrange:
        {
            char b[64];
            std::snprintf(b, sizeof b, "%g", n.vradius);
            o += pad + "VECTOR {Vectors that are within " + b + " distance radius from `$" + n.blob_name +
                 "` in vector index associated with field @" + s.fields[n.field].name +
                 (n.yield.empty() ? "" : ", yields distance as `" + n.yield + "`") + "}\n";
            break;
        }
        case qnode::kind::knn:
        {
            const std::string desc = "K=" + std::to_string(n.knn_k) + " nearest vectors to `$" + n.blob_name +
                                     "` in vector index associated with field @" + s.fields[n.field].name +
                                     ", yields distance as `" + n.yield + "`";
            if (n.kids.empty() || n.kids[0].k == qnode::kind::wildcard)
                o += pad + "VECTOR {" + desc + "}\n";
            else
            {
                o += pad + "VECTOR {\n";
                show(n.kids[0], s, depth + 1, o);
                o += pad + "} => {" + desc + "}\n";
            }
            break;
        }
        case qnode::kind::missing: o += pad + "ISMISSING{" + s.fields[n.field].name + "}\n"; break;
        case qnode::kind::isempty:
            if (s.fields[n.field].type == ftype::tag)
                o += pad + "TAG:@" + s.fields[n.field].name + " {\n" + pad + "  \"\"\n" + pad + "}\n";
            else
                o += pad + "@" + s.fields[n.field].name + ":\"\"\n";
            break;
    }
}

}   // namespace

namespace
{

bool parse_query_in(parser& p, std::string_view q, const schema& s, qnode& out, std::string& err)
{
    for (const field_def& f : s.fields)
    {
        if (f.type == ftype::text && !f.nostem)
            p.stem_mask.set(f.text_bit);
        if (f.type == ftype::text && !f.phonetic.empty())
            p.phonetic_mask.set(f.text_bit);
    }
    out = qnode{};
    p.ws();
    if (p.at >= q.size())
    {
        err = "SEARCH_SYNTAX Syntax error at offset 0 near ";
        return false;
    }
    qnode root;
    if (!p.group(fmask{}, root))
    {
        err = p.err;
        return false;
    }
    p.ws();
    if (p.arrow_bracket())
    {
        // `=>[KNN k @field $blob [AS name] [EF_RUNTIME n] [EPSILON e]]`.
        p.at += 2;
        p.ws();
        ++p.at;
        qnode knn;
        knn.k = qnode::kind::knn;
        const auto word = [&](std::string& w) {
            p.ws();
            w.clear();
            const size_t l = p.term_run(p.at, w);
            p.last_tok = p.at;
            p.near = w;
            p.at += l;
            return l > 0;
        };
        std::string w;
        if (!word(w) || fold(w) != "knn")
        {
            p.syntax(p.last_tok);
            err = p.err;
            return false;
        }
        p.ws();
        if (p.at < q.size() && q[p.at] == '$')
        {
            std::string v;
            if (!p.param_at(v))
            {
                err = p.err;
                return false;
            }
            char* e = nullptr;
            const long long k = std::strtoll(v.c_str(), &e, 10);
            if (*e || k < 0)
            {
                err = "SEARCH_SYNTAX Invalid K value";
                return false;
            }
            knn.knn_k = static_cast<size_t>(k);
        }
        else
        {
            const size_t nl = p.number_run(p.at);
            if (!nl)
            {
                p.syntax(p.at);
                err = p.err;
                return false;
            }
            knn.knn_k = static_cast<size_t>(std::strtoll(std::string(q.substr(p.at, nl)).c_str(), nullptr, 10));
            p.near = std::string(q.substr(p.at, nl));
            p.at += nl;
        }
        p.ws();
        if (p.at >= q.size() || q[p.at] != '@')
        {
            p.syntax(p.at < q.size() ? p.at : p.last_tok);
            err = p.err;
            return false;
        }
        std::vector<std::string> names;
        size_t pos = 0;
        if (!p.modifier(names, pos))
        {
            err = p.err;
            return false;
        }
        knn.field = s.index_of(names[0]);
        if (knn.field < 0)
        {
            err = "SEARCH_SYNTAX Unknown field at offset " + std::to_string(pos) + " near " + names[0];
            return false;
        }
        if (s.fields[knn.field].type != ftype::vector)
        {
            err = "SEARCH_SYNTAX Expected a VECTOR field at offset " + std::to_string(pos) + " near " + names[0];
            return false;
        }
        p.ws();
        if (p.at >= q.size() || q[p.at] != '$')
        {
            p.syntax(p.at < q.size() ? p.at : p.last_tok);
            err = p.err;
            return false;
        }
        {
            std::string name;
            p.term_run(p.at + 1, name);
            if (!p.param_at(knn.blob))
            {
                err = p.err;
                return false;
            }
            knn.blob_name = name;
        }
        for (;;)
        {
            p.ws();
            if (p.at < q.size() && q[p.at] == ']')
            {
                ++p.at;
                break;
            }
            if (!word(w))
            {
                p.syntax(p.at < q.size() ? p.at : p.last_tok);
                err = p.err;
                return false;
            }
            const std::string up = fold(w);
            std::string v;
            if (up == "as")
            {
                p.ws();
                if (p.at < q.size() && q[p.at] == '$')
                {
                    if (!p.param_at(v))
                    {
                        err = p.err;
                        return false;
                    }
                }
                else if (!word(v))
                {
                    p.syntax(p.at < q.size() ? p.at : p.last_tok);
                    err = p.err;
                    return false;
                }
                knn.yield = v;
            }
            else if (up == "ef_runtime" || up == "epsilon" || up == "shard_k_ratio")
            {
                p.ws();
                if (p.at < q.size() && q[p.at] == '$')
                {
                    if (!p.param_at(v))
                    {
                        err = p.err;
                        return false;
                    }
                }
                else
                {
                    const size_t nl = p.number_run(p.at);
                    if (!nl)
                    {
                        p.syntax(p.at);
                        err = p.err;
                        return false;
                    }
                    v = std::string(q.substr(p.at, nl));
                    p.at += nl;
                }
                if (up == "ef_runtime")
                    knn.ef_runtime = std::strtoll(v.c_str(), nullptr, 10);
                else if (up == "epsilon")
                    knn.epsilon = std::strtod(v.c_str(), nullptr);
            }
            else
            {
                p.syntax(p.last_tok);
                err = p.err;
                return false;
            }
        }
        if (knn.yield.empty())
            knn.yield = "__" + names[0] + "_score";
        if (p.is_null(root))
            root.text.clear();
        knn.kids.push_back(std::move(root));
        root = std::move(knn);
    }
    p.ws();
    if (p.at < q.size())
    {
        p.syntax(p.at);
        err = p.err;
        return false;
    }
    if (p.is_null(root))
        root.text.clear();
    out = std::move(root);
    return true;
}

}   // namespace

bool parse_query(std::string_view q, const schema& s, const parse_options& o, qnode& out, std::string& err)
{
    parser p(q, s, o);
    if (!parse_query_in(p, q, s, out, err))
        return false;
    if (p.missing.empty())
        return true;
    err = p.missing;
    return false;
}

std::string explain(const qnode& n, const schema& s)
{
    std::string o;
    show(n, s, 0, o);
    return o;
}

}   // namespace socketley::search::rq
