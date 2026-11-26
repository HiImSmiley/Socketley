#include "cache_ft.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>
#include <fstream>
#include <sstream>
#include <functional>
#include <optional>
#include <unordered_map>

#include "cache_store.h"
#include "resp_parser.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/search/index.h"
#include "../../shared/search/query.h"
#include "../../shared/search/segment.h"
#include "../../shared/search/text.h"
#include "../../cli/command_hashing.h"

namespace
{

namespace s = socketley::search;
using socketley::json::jvalue;

std::string lower(std::string_view v)
{
    std::string o(v);
    for (char& c : o)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return o;
}

// A hash key as the index keeps it (Redis keys hold ':' and more): as written where Meilisearch's key alphabet takes
// it and it does not begin with `__`, else `__` and its bytes in hex.
std::string key_in(std::string_view k)
{
    bool plain = !k.empty() && k.size() <= 511 && !k.starts_with("__");
    for (const char c : k)
        plain = plain && (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-');
    if (plain)
        return std::string(k);
    static constexpr char hex[] = "0123456789abcdef";
    std::string out = "__";
    for (const char c : k)
    {
        out += hex[static_cast<unsigned char>(c) >> 4];
        out += hex[static_cast<unsigned char>(c) & 15];
    }
    return out;
}

std::string key_out(std::string_view k)
{
    if (!k.starts_with("__"))
        return std::string(k);
    std::string out;
    const auto nib = [](char c) { return c >= 'a' ? c - 'a' + 10 : c - '0'; };
    for (size_t i = 2; i + 1 < k.size(); i += 2)
        out += static_cast<char>(nib(k[i]) << 4 | nib(k[i + 1]));
    return out;
}

jvalue str(std::string v)
{
    jvalue j;
    j.k = jvalue::kind::string;
    j.s = std::move(v);
    return j;
}

std::string num_text(double d)
{
    char b[40];
    const auto r = std::to_chars(b, b + sizeof b, d);
    return std::string(b, r.ptr);
}

void error(std::string& rb, std::string_view m)
{
    resp::encode_error_into(rb, m);
}

}   // namespace

cache_ft::cache_ft(cache_store& store, std::string defs_path) : m_store(store), m_defs_path(std::move(defs_path)) {}
cache_ft::~cache_ft() = default;

const cache_ft::field* cache_ft::field_of(const ft_index& f, std::string_view name) const
{
    for (const field& x : f.fields)
        if (x.alias == name)
            return &x;
    return nullptr;
}

std::vector<std::string> cache_ft::values_of(std::string_view key, const field& fd, bool& listed) const
{
    listed = false;
    std::vector<std::string> out;
    const auto v = m_store.hget(key, fd.path.empty() ? fd.name : fd.hash_field);
    if (!v)
        return out;
    if (fd.path.empty())
    {
        out.emplace_back(*v);
        return out;
    }
    // A value that is no JSON document, or has nothing at the path, gives the field nothing, as a missing hash field.
    jvalue doc;
    if (!socketley::json::json_reader(*v, socketley::json::json_policy{64, false, false, true}).document(doc))
        return out;
    const jvalue* at = &doc;
    for (const std::string& step : fd.path)
    {
        if (at->k != jvalue::kind::object)
            return out;
        const jvalue* next = nullptr;
        for (const auto& [name, member] : at->members)
            if (name == step)
                next = &member;   // the last of a name written twice, as JSON readers take it
        if (!next)
            return out;
        at = next;
    }
    const auto scalar = [&](const jvalue& x) {
        switch (x.k)
        {
            case jvalue::kind::string: case jvalue::kind::number: out.push_back(x.s); break;
            case jvalue::kind::boolean: out.emplace_back(x.b ? "true" : "false"); break;
            default: break;   // null, and an object or array inside the array: nothing to index
        }
    };
    if (at->k == jvalue::kind::array)
    {
        listed = true;
        for (const jvalue& x : at->items)
            scalar(x);
    }
    else
        scalar(*at);
    return out;
}

std::optional<std::string> cache_ft::value_of(std::string_view key, const field* fd, std::string_view name) const
{
    if (!fd || fd->path.empty())
    {
        if (auto v = m_store.hget(key, fd ? std::string_view(fd->name) : name))
            return std::string(*v);
        return std::nullopt;
    }
    bool listed = false;
    const std::vector<std::string> vs = values_of(key, *fd, listed);
    if (vs.empty() && !listed)
        return std::nullopt;
    if (!listed)
        return vs[0];
    std::string all;
    for (const std::string& x : vs)
        all += (all.empty() ? "" : ",") + x;
    return all;
}

bool cache_ft::matches(const ft_index& f, std::string_view key) const
{
    if (f.prefixes.empty())
        return true;
    for (const std::string& p : f.prefixes)
        if (key.starts_with(p))
            return true;
    return false;
}

void cache_ft::noted(uint32_t h, const std::string_view* args, int argc)
{
    if (m_indexes.empty() || argc < 1)
        return;
    // A write of one key, or of several named in its arguments, notes those; anything else reads every index again.
    switch (h)
    {
        case fnv1a("hset"): case fnv1a("hmset"): case fnv1a("hsetnx"): case fnv1a("hdel"):
        case fnv1a("hincrby"): case fnv1a("hincrbyfloat"): case fnv1a("expire"): case fnv1a("pexpire"):
        case fnv1a("expireat"): case fnv1a("pexpireat"): case fnv1a("persist"): case fnv1a("set"):
        case fnv1a("getdel"): case fnv1a("hgetdel"): case fnv1a("hsetex"): case fnv1a("hgetex"):
            if (argc >= 2)
                for (auto& [name, f] : m_indexes)
                    if (matches(*f, args[1]))
                        f->dirty.emplace(args[1]);
            return;
        case fnv1a("del"): case fnv1a("unlink"):
            for (int i = 1; i < argc; ++i)
                for (auto& [name, f] : m_indexes)
                    if (matches(*f, args[i]))
                        f->dirty.emplace(args[i]);
            return;
        case fnv1a("rename"): case fnv1a("renamenx"): case fnv1a("copy"): case fnv1a("move"):
            for (int i = 1; i < std::min(argc, 3); ++i)
                for (auto& [name, f] : m_indexes)
                    if (matches(*f, args[i]))
                        f->dirty.emplace(args[i]);
            return;
        default:
            break;
    }
    // Reads and the commands of other types change no hash; the rest may change any.
    static constexpr uint32_t whole[] = {fnv1a("eval"), fnv1a("evalsha"), fnv1a("fcall"), fnv1a("flushall"),
                                         fnv1a("flushdb"), fnv1a("restore"), fnv1a("load"), fnv1a("flush"),
                                         fnv1a("exec"), fnv1a("swapdb")};
    if (std::find(std::begin(whole), std::end(whole), h) != std::end(whole))
        for (auto& [name, f] : m_indexes)
            f->full = true;
}

void cache_ft::save() const
{
    if (m_defs_path.empty())
        return;
    std::string out;
    for (const auto& [name, f] : m_indexes)
    {
        std::string line = "I";
        for (const std::string& a : f->definition)
            line += '\x1f' + a;
        out += line + "\n";
        for (const auto& [group, terms] : f->synonyms)
        {
            std::string sl = "S\x1f" + name + "\x1f" + group;
            for (const std::string& t : terms)
                sl += '\x1f' + t;
            out += sl + "\n";
        }
    }
    for (const auto& [d, terms] : m_dicts)
    {
        std::string dl = "D\x1f" + d;
        for (const std::string& t : terms)
            dl += '\x1f' + t;
        out += dl + "\n";
    }
    const std::string tmp = m_defs_path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::trunc | std::ios::binary);
        f << out;
    }
    std::rename(tmp.c_str(), m_defs_path.c_str());
}

void cache_ft::load()
{
    m_loaded = true;
    if (m_defs_path.empty())
        return;
    std::ifstream in(m_defs_path, std::ios::binary);
    std::string line;
    while (std::getline(in, line))
    {
        std::vector<std::string> parts;
        size_t at = 0;
        while (at <= line.size())
        {
            const size_t e = std::min(line.find('\x1f', at), line.size());
            parts.emplace_back(line.substr(at, e - at));
            if (e >= line.size())
                break;
            at = e + 1;
        }
        if (parts.empty())
            continue;
        std::string why;
        if (parts[0] == "I")
            create(std::vector<std::string>(parts.begin() + 1, parts.end()), why);
        else if (parts[0] == "S" && parts.size() >= 3)
        {
            if (auto it = m_indexes.find(parts[1]); it != m_indexes.end())
                it->second->synonyms[parts[2]] = std::vector<std::string>(parts.begin() + 3, parts.end());
        }
        else if (parts[0] == "D" && parts.size() >= 2)
            m_dicts[parts[1]].insert(parts.begin() + 2, parts.end());
    }
}

bool cache_ft::create(const std::vector<std::string>& a, std::string& why)
{
    // FT.CREATE's arguments after its name: ON HASH, PREFIX n p..., STOPWORDS n w..., and SCHEMA's fields.
    if (a.empty())
        return why = "wrong number of arguments for 'FT.CREATE' command", false;
    auto f = std::make_unique<ft_index>();
    f->name = a[0];
    f->definition = a;
    size_t i = 1;
    bool schema = false;
    while (i < a.size() && !schema)
    {
        const std::string w = lower(a[i]);
        if (w == "on")
        {
            if (i + 1 >= a.size() || lower(a[i + 1]) != "hash")
                return why = "only ON HASH is served", false;
            i += 2;
        }
        else if (w == "prefix" || w == "stopwords")
        {
            if (i + 1 >= a.size())
                return why = "Bad arguments for " + a[i], false;
            const size_t n = static_cast<size_t>(std::atol(a[i + 1].c_str()));
            if (i + 2 + n > a.size())
                return why = "Bad arguments for " + a[i], false;
            if (w == "prefix")
                for (size_t k = 0; k < n; ++k)
                    f->prefixes.push_back(a[i + 2 + k]);
            i += 2 + n;
        }
        else if (w == "schema")
        {
            schema = true;
            ++i;
        }
        else if (w == "language" || w == "language_field" || w == "score" || w == "score_field" ||
                 w == "payload_field" || w == "temporary" || w == "filter")
            i += 2;
        else
            ++i;   // NOOFFSETS, NOHL, NOFIELDS, NOFREQS, SKIPINITIALSCAN, MAXTEXTFIELDS
    }
    if (!schema)
        return why = "Fields arguments are missing", false;
    while (i < a.size())
    {
        field fd;
        fd.name = fd.alias = a[i++];
        if (i < a.size() && lower(a[i]) == "as" && i + 1 < a.size())
        {
            fd.alias = a[i + 1];
            i += 2;
        }
        if (fd.name.starts_with("$."))
        {
            std::string_view rest = std::string_view(fd.name).substr(2);
            while (true)
            {
                const size_t dot = rest.find('.');
                const std::string_view step = rest.substr(0, dot);
                if (step.empty() || step.find_first_of("[]*?@'\" ") != std::string_view::npos)
                    return why = "Field `" + fd.name + "`: a path is $.field.member..., of plain names", false;
                if (fd.hash_field.empty())
                    fd.hash_field = std::string(step);
                else
                    fd.path.emplace_back(step);
                if (dot == std::string_view::npos)
                    break;
                rest.remove_prefix(dot + 1);
            }
            // `$.f` alone is the hash field `f` itself.
            if (fd.path.empty())
                fd.name = fd.hash_field;
        }
        if (i >= a.size())
            return why = "Field `" + fd.name + "` has no type", false;
        const std::string type = lower(a[i++]);
        if (type == "text")
            fd.k = field::kind::text;
        else if (type == "numeric")
            fd.k = field::kind::numeric;
        else if (type == "tag")
            fd.k = field::kind::tag;
        else if (type == "vector")
        {
            fd.k = field::kind::vector;
            if (i + 1 >= a.size())
                return why = "Bad arguments for vector field `" + fd.name + "`", false;
            ++i;   // the algorithm, FLAT or HNSW: both are the graph here
            const size_t n = static_cast<size_t>(std::atol(a[i++].c_str()));
            for (size_t k = 0; k + 1 < n && i + 1 < a.size(); k += 2, i += 2)
            {
                const std::string attr = lower(a[i]);
                if (attr == "dim")
                    fd.dim = static_cast<uint32_t>(std::atol(a[i + 1].c_str()));
                else if (attr == "distance_metric")
                    fd.metric = a[i + 1];
                else if (attr == "type" && lower(a[i + 1]) != "float32")
                    return why = "only TYPE FLOAT32 vectors are served", false;
            }
            if (!fd.dim)
                return why = "Missing mandatory parameter: cannot create vector field `" + fd.name + "` without DIM", false;
        }
        else
            return why = "Field type " + a[i - 1] + " of `" + fd.name + "` is not served (TEXT, NUMERIC, TAG, VECTOR)", false;
        // The field's options, up to the next field.
        while (i < a.size())
        {
            const std::string o = lower(a[i]);
            if (o == "sortable")
                fd.sortable = true;
            else if (o == "weight" && i + 1 < a.size())
                fd.weight = std::atof(a[++i].c_str());
            else if (o == "separator" && i + 1 < a.size())
                fd.separator = a[++i].empty() ? ',' : a[i][0];
            else if (o == "casesensitive")
                fd.case_sensitive = true;
            else if (o == "phonetic" && i + 1 < a.size())
                ++i;
            else if (o != "nostem" && o != "noindex" && o != "unf" && o != "withsuffixtrie" && o != "indexmissing" &&
                     o != "indexempty")
                break;
            ++i;
        }
        f->fields.push_back(std::move(fd));
    }
    if (f->fields.empty())
        return why = "Fields arguments are missing", false;
    m_indexes[f->name] = std::move(f);
    return true;
}

void cache_ft::apply(ft_index& f, std::vector<std::string> keys, std::string& why)
{
    std::vector<s::write_op> ops;
    std::vector<std::pair<std::string_view, std::string_view>> page;
    for (const std::string& key : keys)
    {
        s::write_op op;
        if (!matches(f, key) || m_store.hlen(key) <= 0)
        {
            op.k = s::write_op::kind::remove;
            op.key = key_in(key);
            ops.push_back(std::move(op));
            continue;
        }
        jvalue doc;
        doc.k = jvalue::kind::object;
        doc.members.emplace_back("__key", str(key_in(key)));
        jvalue vectors;
        vectors.k = jvalue::kind::object;
        for (const field& fd : f.fields)
        {
            bool listed = false;
            const std::vector<std::string> vs = values_of(key, fd, listed);
            if (vs.empty())
                continue;
            switch (fd.k)
            {
                case field::kind::text:
                {
                    if (!listed)
                    {
                        doc.members.emplace_back(fd.alias, str(vs[0]));
                        break;
                    }
                    jvalue texts;
                    texts.k = jvalue::kind::array;
                    for (const std::string& x : vs)
                        texts.items.push_back(str(x));
                    doc.members.emplace_back(fd.alias, texts);
                    break;
                }
                case field::kind::numeric:
                {
                    jvalue nums;
                    nums.k = jvalue::kind::array;
                    for (const std::string& x : vs)
                    {
                        double d = 0;
                        const auto r = std::from_chars(x.data(), x.data() + x.size(), d);
                        if (r.ec == std::errc{} && std::isfinite(d))
                        {
                            jvalue n;
                            n.k = jvalue::kind::number;
                            n.s = num_text(d);
                            nums.items.push_back(n);
                        }
                    }
                    if (nums.items.size() == 1 && !listed)
                        doc.members.emplace_back(fd.alias, nums.items[0]);
                    else if (!nums.items.empty())
                        doc.members.emplace_back(fd.alias, nums);
                    break;
                }
                case field::kind::tag:
                {
                    jvalue tags;
                    tags.k = jvalue::kind::array;
                    const auto tag = [&](std::string t) {
                        while (!t.empty() && t.front() == ' ')
                            t.erase(0, 1);
                        while (!t.empty() && t.back() == ' ')
                            t.pop_back();
                        if (!t.empty())
                            tags.items.push_back(str(fd.case_sensitive ? t : lower(t)));
                    };
                    for (const std::string& x : vs)
                    {
                        // An array's items are a tag each, as Redis reads a JSON array; a string is split.
                        if (listed)
                        {
                            tag(x);
                            continue;
                        }
                        size_t at = 0;
                        while (at <= x.size())
                        {
                            const size_t e = std::min(x.find(fd.separator, at), x.size());
                            tag(x.substr(at, e - at));
                            if (e >= x.size())
                                break;
                            at = e + 1;
                        }
                    }
                    doc.members.emplace_back(fd.alias, tags);
                    break;
                }
                case field::kind::vector:
                {
                    jvalue arr;
                    arr.k = jvalue::kind::array;
                    if (fd.path.empty())
                    {
                        // FLOAT32 little-endian, DIM of them.
                        const std::string& v = vs[0];
                        if (v.size() != static_cast<size_t>(fd.dim) * 4)
                            break;
                        for (uint32_t k = 0; k < fd.dim; ++k)
                        {
                            float x = 0;
                            std::memcpy(&x, v.data() + k * 4, 4);
                            jvalue n;
                            n.k = jvalue::kind::number;
                            n.s = num_text(x);
                            arr.items.push_back(n);
                        }
                    }
                    else
                    {
                        // A JSON array of DIM numbers.
                        if (!listed || vs.size() != fd.dim)
                            break;
                        for (const std::string& x : vs)
                        {
                            double d = 0;
                            const auto r = std::from_chars(x.data(), x.data() + x.size(), d);
                            if (r.ec != std::errc{} || !std::isfinite(d))
                                break;
                            jvalue n;
                            n.k = jvalue::kind::number;
                            n.s = num_text(static_cast<float>(d));
                            arr.items.push_back(n);
                        }
                        if (arr.items.size() != fd.dim)
                            break;
                    }
                    vectors.members.emplace_back(fd.alias, arr);
                    break;
                }
            }
        }
        if (!vectors.members.empty())
            doc.members.emplace_back("_vectors", vectors);
        op.k = s::write_op::kind::replace;
        op.doc = std::move(doc);
        ops.push_back(std::move(op));
    }
    if (ops.empty())
        return;
    s::staged_batch staged = f.ix->stage(ops, std::string("__key"));
    if (!staged.error.empty())
    {
        why = staged.error;
        return;
    }
    s::built_batch built = f.ix->build(staged);
    if (!built.ok)
    {
        why = built.error;
        return;
    }
    f.ix->publish(staged, built);
    if (auto merge = f.ix->plan_merge(); merge && merge->ok)
        f.ix->publish_merge(*merge);
}

bool cache_ft::refresh(ft_index& f, std::string& why)
{
    if (f.full || !f.ix)
    {
        // The index made again from every hash under its prefixes.
        s::index::options o;
        f.ix = s::index::create(o, std::string("__key"), why);
        if (!f.ix)
            return false;
        auto st = std::make_shared<s::index_settings>();
        st->searchable.clear();
        std::vector<const field*> texts;
        for (const field& fd : f.fields)
        {
            if (fd.k == field::kind::text)
                texts.push_back(&fd);
            if (fd.k == field::kind::vector)
            {
                s::embedder_role r;
                r.name = fd.alias;
                r.dims = fd.dim;
                st->roles.embedders.push_back(std::move(r));
            }
        }
        std::stable_sort(texts.begin(), texts.end(), [](const field* a, const field* b) { return a->weight > b->weight; });
        for (const field* t : texts)
            st->searchable.push_back(t->alias);
        if (st->searchable.empty())
            st->searchable.push_back("__none");
        for (const auto& [group, terms] : f.synonyms)
            for (const std::string& a : terms)
                for (const std::string& b : terms)
                    if (a != b)
                        st->synonyms[lower(a)].push_back(lower(b));
        f.ix->adopt_settings(st);
        f.full = false;
        f.dirty.clear();
        std::vector<std::string> keys;
        for (const std::string& p : f.prefixes.empty() ? std::vector<std::string>{""} : f.prefixes)
        {
            uint64_t cursor = 0;
            const auto filter = cache_store::scan_filter::one(nullptr, cache_store::scan_map_of_type("hash"));
            do
            {
                std::vector<std::string_view> page;
                cursor = m_store.scan(cursor, p + "*", 1000, page, filter);
                for (const auto& k : page)
                    keys.emplace_back(k);
            } while (cursor != 0);
        }
        std::sort(keys.begin(), keys.end());
        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
        apply(f, std::move(keys), why);
        return why.empty();
    }
    if (f.dirty.empty())
        return true;
    std::vector<std::string> keys(f.dirty.begin(), f.dirty.end());
    f.dirty.clear();
    apply(f, std::move(keys), why);
    return why.empty();
}

// ---- the query language ----

namespace
{

struct qparser
{
    std::string_view s;
    size_t at{0};
    const s::view& v;
    std::vector<std::pair<std::string, double>> text_fields;
    std::function<bool(std::string_view, std::string&)> numeric_field;   // whether a field is NUMERIC
    std::map<std::string, std::vector<float>> params;
    const std::map<std::string, std::vector<std::string>>* synonyms;
    std::string why;

    void ws()
    {
        while (at < s.size() && (s[at] == ' ' || s[at] == '\t'))
            ++at;
    }
    bool more() const { return at < s.size(); }

    std::string word()
    {
        ws();
        std::string out;
        while (at < s.size())
        {
            const char c = s[at];
            if (c == '\\' && at + 1 < s.size())
            {
                out += s[at + 1];
                at += 2;
                continue;
            }
            if (c == ' ' || c == '\t' || c == '|' || c == '(' || c == ')' || c == '{' || c == '}' || c == '[' ||
                c == ']' || c == '"' || c == '@' || c == '=' || c == '~')
                break;
            out += c;
            ++at;
        }
        return out;
    }

    s::query_node words_node(const std::vector<std::pair<std::string, double>>& fields, std::string w)
    {
        s::query_node n;
        n.k = s::query_node::kind::words;
        n.fields = fields;
        bool prefix = false;
        uint32_t fuzz = 0;
        if (w.size() > 4 && w.starts_with("%%") && w.ends_with("%%"))
        {
            fuzz = 2;
            w = w.substr(2, w.size() - 4);
        }
        else if (w.size() > 2 && w.front() == '%' && w.back() == '%')
        {
            fuzz = 1;
            w = w.substr(1, w.size() - 2);
        }
        if (!w.empty() && w.back() == '*')
        {
            prefix = true;
            w.pop_back();
        }
        std::vector<s::piece> ps;
        v.cutter->cut_into(w, ps);
        for (const s::piece& p : ps)
        {
            if (p.kind != s::piece_kind::word)
                continue;
            s::query_node::term t;
            if (prefix)
                t.words = s::prefix_words(v, p.lemma, 200);
            else if (fuzz)
                t.words = s::fuzzy_words(v, p.lemma, fuzz, 0, 50);
            if (std::none_of(t.words.begin(), t.words.end(), [&](const auto& x) { return x.first == p.lemma; }))
                t.words.insert(t.words.begin(), {p.lemma, 1.0});
            if (synonyms)
                if (const auto it = synonyms->find(p.lemma); it != synonyms->end())
                    for (const std::string& syn : it->second)
                        t.words.push_back({syn, 1.0});
            n.terms.push_back(std::move(t));
        }
        n.need = n.terms.size();
        if (n.terms.empty())
            n.k = s::query_node::kind::all;
        return n;
    }

    bool atom(const std::vector<std::pair<std::string, double>>& fields, s::query_node& out)
    {
        ws();
        if (!more())
            return why = "Syntax error: the query ends too early", false;
        const char c = s[at];
        if (c == '(')
        {
            ++at;
            if (!unite(fields, out))
                return false;
            ws();
            if (at < s.size() && s[at] == ')')
                ++at;
            return true;
        }
        if (c == '*' && (at + 1 >= s.size() || s[at + 1] == ' ' || s[at + 1] == ')' || s[at + 1] == '='))
        {
            ++at;
            out = s::query_node{};
            out.k = s::query_node::kind::all;
            return true;
        }
        if (c == '"')
        {
            const size_t e = s.find('"', at + 1);
            const std::string phrase(s.substr(at + 1, e == std::string_view::npos ? std::string_view::npos : e - at - 1));
            at = e == std::string_view::npos ? s.size() : e + 1;
            s::query_node n = words_node(fields, phrase);
            if (n.k == s::query_node::kind::words && n.terms.size() > 1)
                n.k = s::query_node::kind::phrase;
            out = std::move(n);
            return true;
        }
        if (c == '@')
        {
            ++at;
            std::string name;
            while (at < s.size() && s[at] != ':')
                name += s[at++];
            if (at >= s.size())
                return why = "Syntax error: `@" + name + "` takes `:`", false;
            ++at;
            ws();
            // A numeric range, a tag set, or words in that field.
            if (at < s.size() && s[at] == '[')
            {
                ++at;
                // A bound may open with `(`, which leaves the value itself out, as Redis reads `[(2 7]`.
                const auto bound_word = [&] {
                    ws();
                    std::string b;
                    if (at < s.size() && s[at] == '(')
                    {
                        b = "(";
                        ++at;
                    }
                    return b + word();
                };
                const std::string lo = bound_word(), hi = bound_word();
                ws();
                if (at < s.size() && s[at] == ']')
                    ++at;
                s::filter_node all;
                all.k = s::filter_node::kind::all_of;
                const auto bound = [&](std::string b, bool lower_side) {
                    const bool open = !b.empty() && b[0] == '(';
                    if (open)
                        b.erase(0, 1);
                    if (b == "-inf" || b == "+inf" || b == "inf")
                        return;
                    s::filter_node f;
                    f.field = name;
                    f.k = lower_side ? (open ? s::filter_node::kind::greater : s::filter_node::kind::greater_eq)
                                     : (open ? s::filter_node::kind::less : s::filter_node::kind::less_eq);
                    f.values = {b};
                    all.kids.push_back(std::move(f));
                };
                bound(lo, true);
                bound(hi, false);
                out = s::query_node{};
                if (all.kids.empty())
                    out.k = s::query_node::kind::all;
                else
                {
                    out.k = s::query_node::kind::filter;
                    out.filter = std::move(all);
                }
                return true;
            }
            if (at < s.size() && s[at] == '{')
            {
                ++at;
                std::vector<std::string> tags;
                std::string cur;
                while (at < s.size() && s[at] != '}')
                {
                    if (s[at] == '|')
                    {
                        tags.push_back(cur);
                        cur.clear();
                    }
                    else if (s[at] == '\\' && at + 1 < s.size())
                        cur += s[++at];
                    else
                        cur += s[at];
                    ++at;
                }
                tags.push_back(cur);
                if (at < s.size())
                    ++at;
                for (auto& t : tags)
                {
                    while (!t.empty() && t.front() == ' ')
                        t.erase(0, 1);
                    while (!t.empty() && t.back() == ' ')
                        t.pop_back();
                }
                std::erase_if(tags, [](const std::string& t) { return t.empty(); });
                s::filter_node f;
                f.k = s::filter_node::kind::in;
                f.field = name;
                f.values = tags;
                out = s::query_node{};
                out.k = s::query_node::kind::filter;
                out.filter = std::move(f);
                return true;
            }
            return atom({{name, 1.0}}, out);
        }
        const std::string w = word();
        if (w.empty())
            return why = "Syntax error at offset " + std::to_string(at) + " near " + std::string(s.substr(at, 8)), false;
        out = words_node(fields, w);
        return true;
    }

    bool intersect(const std::vector<std::pair<std::string, double>>& fields, s::query_node& out)
    {
        s::query_node b;
        b.k = s::query_node::kind::boolean;
        for (;;)
        {
            ws();
            if (!more() || s[at] == '|' || s[at] == ')' || s.substr(at, 2) == "=>")
                break;
            bool neg = false, optional = false;
            if (s[at] == '-')
            {
                neg = true;
                ++at;
            }
            else if (s[at] == '~')
            {
                optional = true;
                ++at;
            }
            s::query_node one;
            if (!atom(fields, one))
                return false;
            (neg ? b.must_not : optional ? b.should : b.must).push_back(std::move(one));
        }
        if (b.must.size() == 1 && b.must_not.empty() && b.should.empty())
            out = std::move(b.must[0]);
        else
        {
            if (b.must.empty())
            {
                s::query_node all;
                all.k = s::query_node::kind::all;
                b.must.push_back(all);
            }
            out = std::move(b);
        }
        return true;
    }

    bool unite(const std::vector<std::pair<std::string, double>>& fields, s::query_node& out)
    {
        s::query_node u;
        u.k = s::query_node::kind::boolean;
        u.should_need = 1;
        for (;;)
        {
            s::query_node one;
            if (!intersect(fields, one))
                return false;
            u.should.push_back(std::move(one));
            ws();
            if (more() && s[at] == '|')
            {
                ++at;
                continue;
            }
            break;
        }
        out = u.should.size() == 1 ? std::move(u.should[0]) : std::move(u);
        return true;
    }
};

}   // namespace

void cache_ft::search(ft_index& f, const std::string_view* args, int argc, std::string& rb)
{
    // FT.SEARCH idx query [NOCONTENT] [WITHSCORES] [FILTER f lo hi] [RETURN n f...] [SORTBY f [ASC|DESC]]
    // [LIMIT off num] [PARAMS n name value...] [DIALECT d]
    bool nocontent = false, withscores = false;
    std::vector<std::string> ret;
    std::string sortby;
    bool desc = false;
    size_t offset = 0, num = 10;
    std::map<std::string, std::string> params;
    std::vector<s::filter_node> filters;
    for (int i = 3; i < argc; ++i)
    {
        const std::string w = lower(args[i]);
        if (w == "nocontent")
            nocontent = true;
        else if (w == "withscores")
            withscores = true;
        else if (w == "return" && i + 1 < argc)
        {
            const int n = std::atoi(std::string(args[i + 1]).c_str());
            for (int k = 0; k < n && i + 2 + k < argc; ++k)
                ret.emplace_back(args[i + 2 + k]);
            i += 1 + n;
        }
        else if (w == "sortby" && i + 1 < argc)
        {
            sortby = std::string(args[++i]);
            if (sortby.starts_with('@'))
                sortby.erase(0, 1);
            if (i + 1 < argc && (lower(args[i + 1]) == "asc" || lower(args[i + 1]) == "desc"))
                desc = lower(args[++i]) == "desc";
        }
        else if (w == "limit" && i + 2 < argc)
        {
            offset = static_cast<size_t>(std::atol(std::string(args[i + 1]).c_str()));
            num = static_cast<size_t>(std::atol(std::string(args[i + 2]).c_str()));
            i += 2;
        }
        else if (w == "params" && i + 1 < argc)
        {
            const int n = std::atoi(std::string(args[i + 1]).c_str());
            for (int k = 0; k + 1 < n && i + 3 + k < argc; k += 2)
                params[std::string(args[i + 2 + k])] = std::string(args[i + 3 + k]);
            i += 1 + n;
        }
        else if (w == "filter" && i + 3 < argc)
        {
            s::filter_node all;
            all.k = s::filter_node::kind::all_of;
            std::string field(args[i + 1]);
            for (int k = 0; k < 2; ++k)
            {
                std::string b(args[i + 2 + k]);
                const bool open = !b.empty() && b[0] == '(';
                if (open)
                    b.erase(0, 1);
                if (b == "-inf" || b == "+inf" || b == "inf")
                    continue;
                s::filter_node fn;
                fn.field = field;
                fn.k = k == 0 ? (open ? s::filter_node::kind::greater : s::filter_node::kind::greater_eq)
                              : (open ? s::filter_node::kind::less : s::filter_node::kind::less_eq);
                fn.values = {b};
                all.kids.push_back(fn);
            }
            filters.push_back(all);
            i += 3;
        }
        else if (w == "dialect" || w == "timeout" || w == "language" || w == "slop" || w == "expander" || w == "scorer")
            ++i;
    }
    const auto v = f.ix->current();
    std::vector<std::pair<std::string, double>> text_fields;
    for (const field& fd : f.fields)
        if (fd.k == field::kind::text)
            text_fields.push_back({fd.alias, fd.weight});
    std::string query(args[2]);
    // A KNN clause: `<filter>=>[KNN k @field $param [AS name]]`.
    std::string knn_field, knn_param, knn_as;
    size_t knn_k = 0;
    if (const size_t arrow = query.find("=>"); arrow != std::string::npos)
    {
        std::string tail = query.substr(arrow + 2);
        query = query.substr(0, arrow);
        std::istringstream ts(tail);
        std::vector<std::string> t;
        for (std::string x; ts >> x;)
        {
            std::erase(x, '[');
            std::erase(x, ']');
            if (!x.empty())
                t.push_back(x);
        }
        for (size_t i = 0; i < t.size(); ++i)
        {
            if (lower(t[i]) == "knn" && i + 3 < t.size() + 1 && i + 2 < t.size())
            {
                knn_k = static_cast<size_t>(std::atol(t[i + 1].c_str()));
                knn_field = t[i + 2].starts_with('@') ? t[i + 2].substr(1) : t[i + 2];
                if (i + 3 < t.size())
                    knn_param = t[i + 3].starts_with('$') ? t[i + 3].substr(1) : t[i + 3];
            }
            if (lower(t[i]) == "as" && i + 1 < t.size())
                knn_as = t[i + 1];
        }
        while (!query.empty() && (query.back() == ' ' || query.back() == '('))
            query.pop_back();
        while (!query.empty() && (query.front() == ' ' || query.front() == '('))
            query.erase(0, 1);
        if (query.empty())
            query = "*";
    }
    qparser p{query, 0, *v, text_fields, {}, {}, &v->settings->synonyms, {}};
    s::query_node root;
    if (!p.unite(text_fields, root))
        return error(rb, p.why);
    if (!filters.empty())
    {
        s::query_node b;
        b.k = s::query_node::kind::boolean;
        b.must.push_back(std::move(root));
        for (auto& fn : filters)
        {
            s::query_node q;
            q.k = s::query_node::kind::filter;
            q.filter = fn;
            b.filters.push_back(q);
        }
        root = std::move(b);
    }
    std::string score_name;
    if (knn_k)
    {
        const field* vf = field_of(f, knn_field);
        if (!vf || vf->k != field::kind::vector)
            return error(rb, "Unknown vector field `" + knn_field + "`");
        const auto pv = params.find(knn_param);
        if (pv == params.end() || pv->second.size() != static_cast<size_t>(vf->dim) * 4)
            return error(rb, "Error parsing vector similarity query: query vector blob size does not match the field's DIM");
        s::query_node k;
        k.k = s::query_node::kind::knn;
        k.embedder = vf->alias;
        k.knn_k = knn_k;
        k.num_candidates = std::max<size_t>(knn_k * 10, 100);
        for (uint32_t i = 0; i < vf->dim; ++i)
        {
            float x = 0;
            std::memcpy(&x, pv->second.data() + i * 4, 4);
            k.vector.push_back(x);
        }
        if (root.k != s::query_node::kind::all)
            k.filters.push_back(std::move(root));
        root = std::move(k);
        score_name = knn_as.empty() ? "__" + vf->alias + "_score" : knn_as;
    }
    std::vector<std::string> names;
    s::query_fields(root, names);
    const s::field_stats stats = s::collect_field_stats(*v, names);
    const s::scored_docs hits = s::run_query(*v, root, stats);
    // Order: SORTBY's field, else the score (a KNN by nearness), then the key.
    struct hit
    {
        s::ordinal o;
        double score;
        std::string key;
        std::optional<double> n;
        std::optional<std::string> t;
    };
    std::vector<hit> all;
    std::unordered_map<s::ordinal, double> nums;
    std::unordered_map<s::ordinal, std::string> strs;
    if (!sortby.empty())
    {
        const auto fv = v->values_of(sortby, false);
        for (size_t i = 0; i < fv.numbers.size(); ++i)
            fv.number_docs[i].each([&](uint32_t o) {
                nums.emplace(o, fv.numbers[i]);
                return true;
            });
        for (size_t i = 0; i < fv.strings.size(); ++i)
            fv.string_docs[i].each([&](uint32_t o) {
                strs.emplace(o, fv.strings[i]);
                return true;
            });
    }
    hits.docs.each([&](uint32_t o) {
        hit h{o, 0, {}, {}, {}};
        if (const auto it = hits.score.find(o); it != hits.score.end())
            h.score = it->second;
        if (const auto it = nums.find(o); it != nums.end())
            h.n = it->second;
        if (const auto it = strs.find(o); it != strs.end())
            h.t = it->second;
        all.push_back(std::move(h));
        return true;
    });
    std::stable_sort(all.begin(), all.end(), [&](const hit& a, const hit& b) {
        if (!sortby.empty())
        {
            if (a.n && b.n && *a.n != *b.n)
                return desc ? *a.n > *b.n : *a.n < *b.n;
            if (a.t && b.t && *a.t != *b.t)
                return desc ? *a.t > *b.t : *a.t < *b.t;
            if (a.n.has_value() != b.n.has_value())
                return a.n.has_value();
        }
        else if (a.score != b.score)
            return a.score > b.score;
        return a.o < b.o;
    });
    const size_t end = std::min(all.size(), offset + num);
    const size_t shown = offset < end ? end - offset : 0;
    const int per = 1 + (withscores ? 1 : 0) + (nocontent ? 0 : 1);
    resp::encode_array_header_into(rb, 1 + static_cast<int>(shown) * per);
    resp::encode_integer_into(rb, static_cast<int64_t>(all.size()));
    for (size_t i = offset; i < end; ++i)
    {
        const auto d = v->doc(all[i].o);
        jvalue doc;
        socketley::json::json_reader(d.text, socketley::json::json_policy{16, true, false, false}).document(doc);
        std::string key;
        if (const jvalue* k = s::value_at(doc, "__key"))
            key = key_out(k->s);
        resp::encode_bulk_into(rb, key);
        if (withscores)
            resp::encode_bulk_into(rb, num_text(all[i].score));
        if (nocontent)
            continue;
        // The hash's fields as the cache holds them now, or those RETURN names; a KNN its distance.
        std::vector<std::pair<std::string, std::string>> fields;
        if (ret.empty())
        {
            uint64_t cursor = 0;
            do
            {
                std::vector<std::pair<std::string_view, std::string_view>> page;
                cursor = m_store.hscan(key, cursor, "*", 1000, page);
                for (const auto& [k, val] : page)
                    fields.emplace_back(std::string(k), std::string(val));
            } while (cursor != 0);
        }
        else
            for (const std::string& r : ret)
            {
                if (r == score_name)
                    continue;
                if (auto val = value_of(key, field_of(f, r), r))
                    fields.emplace_back(r, std::move(*val));
            }
        if (!score_name.empty())
        {
            // Redis's distances: COSINE 1 - cos, the graph's score (1 + cos) / 2.
            const double cosine = 2 * all[i].score - 1;
            fields.emplace_back(score_name, num_text(1 - cosine));
        }
        resp::encode_array_header_into(rb, static_cast<int>(fields.size() * 2));
        for (const auto& [k, val] : fields)
        {
            resp::encode_bulk_into(rb, k);
            resp::encode_bulk_into(rb, val);
        }
    }
}

void cache_ft::aggregate(ft_index& f, const std::string_view* args, int argc, std::string& rb)
{
    // FT.AGGREGATE idx query GROUPBY 1 @field REDUCE COUNT|SUM|AVG|MIN|MAX n [@f] AS name ... [SORTBY 2 @x ASC|DESC]
    // [LIMIT off num]
    const auto v = f.ix->current();
    std::vector<std::pair<std::string, double>> text_fields;
    for (const field& fd : f.fields)
        if (fd.k == field::kind::text)
            text_fields.push_back({fd.alias, fd.weight});
    qparser p{args[2], 0, *v, text_fields, {}, {}, &v->settings->synonyms, {}};
    s::query_node root;
    if (!p.unite(text_fields, root))
        return error(rb, p.why);
    std::vector<std::string> names;
    s::query_fields(root, names);
    const s::scored_docs hits = s::run_query(*v, root, s::collect_field_stats(*v, names));
    std::string group;
    struct reducer
    {
        std::string fn, field, as;
    };
    std::vector<reducer> reducers;
    std::string sort_by;
    bool desc = false;
    size_t offset = 0, num = 10;
    for (int i = 3; i < argc; ++i)
    {
        const std::string w = lower(args[i]);
        if (w == "groupby" && i + 2 < argc)
        {
            group = std::string(args[i + 2]);
            if (group.starts_with('@'))
                group.erase(0, 1);
            i += 1 + std::atoi(std::string(args[i + 1]).c_str());
        }
        else if (w == "reduce" && i + 2 < argc)
        {
            reducer r{lower(args[i + 1]), {}, {}};
            const int n = std::atoi(std::string(args[i + 2]).c_str());
            if (n > 0 && i + 3 < argc)
                r.field = std::string(args[i + 3]).substr(args[i + 3].starts_with('@') ? 1 : 0);
            i += 2 + n;
            if (i + 2 < argc && lower(args[i + 1]) == "as")
            {
                r.as = std::string(args[i + 2]);
                i += 2;
            }
            if (r.as.empty())
                r.as = "__generated_alias" + r.fn + r.field;
            reducers.push_back(std::move(r));
        }
        else if (w == "sortby" && i + 2 < argc)
        {
            const int n = std::atoi(std::string(args[i + 1]).c_str());
            sort_by = std::string(args[i + 2]);
            if (sort_by.starts_with('@'))
                sort_by.erase(0, 1);
            if (n > 1 && i + 3 < argc)
                desc = lower(args[i + 3]) == "desc";
            i += 1 + n;
        }
        else if (w == "limit" && i + 2 < argc)
        {
            offset = static_cast<size_t>(std::atol(std::string(args[i + 1]).c_str()));
            num = static_cast<size_t>(std::atol(std::string(args[i + 2]).c_str()));
            i += 2;
        }
    }
    if (group.empty())
        return error(rb, "FT.AGGREGATE here takes GROUPBY 1 @field with REDUCE");
    // Each matched document's group value and reduced fields, read from the hashes as they are.
    struct acc
    {
        uint64_t count{0};
        std::map<std::string, std::vector<double>> values;
    };
    std::map<std::string, acc> groups;
    const field* gf = field_of(f, group);
    hits.docs.each([&](uint32_t o) {
        jvalue doc;
        socketley::json::json_reader(v->doc(o).text, socketley::json::json_policy{16, true, false, false}).document(doc);
        const jvalue* k = s::value_at(doc, "__key");
        if (!k)
            return true;
        const std::string key = key_out(k->s);
        const auto gv = value_of(key, gf, group);
        // The group is the field's value as the hash holds it, a TAG field's whole too, as Redis 8 groups it.
        std::vector<std::string> keys_of_doc{gv ? *gv : std::string()};
        for (const std::string& gk : keys_of_doc)
        {
            acc& a = groups[gk];
            ++a.count;
            for (const reducer& r : reducers)
                if (!r.field.empty())
                {
                    const field* rf = field_of(f, r.field);
                    if (const auto x = value_of(key, rf, r.field))
                        a.values[r.field].push_back(std::atof(x->c_str()));
                }
        }
        return true;
    });
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> rows;
    for (const auto& [g, a] : groups)
    {
        std::vector<std::pair<std::string, std::string>> row{{group, g}};
        for (const reducer& r : reducers)
        {
            const auto& vals = a.values.count(r.field) ? a.values.at(r.field) : std::vector<double>{};
            double out = 0;
            if (r.fn == "count")
                out = static_cast<double>(a.count);
            else if (r.fn == "sum" || r.fn == "avg")
            {
                for (const double x : vals)
                    out += x;
                if (r.fn == "avg" && !vals.empty())
                    out /= static_cast<double>(vals.size());
            }
            else if (r.fn == "min" && !vals.empty())
                out = *std::min_element(vals.begin(), vals.end());
            else if (r.fn == "max" && !vals.empty())
                out = *std::max_element(vals.begin(), vals.end());
            row.push_back({r.as, num_text(out)});
        }
        rows.push_back({g, std::move(row)});
    }
    if (!sort_by.empty())
        std::stable_sort(rows.begin(), rows.end(), [&](const auto& a, const auto& b) {
            const auto get = [&](const auto& r) {
                for (const auto& [k, val] : r.second)
                    if (k == sort_by)
                        return std::atof(val.c_str());
                return 0.0;
            };
            return desc ? get(a) > get(b) : get(a) < get(b);
        });
    const size_t end = std::min(rows.size(), offset + num);
    resp::encode_array_header_into(rb, 1 + static_cast<int>(end > offset ? end - offset : 0));
    resp::encode_integer_into(rb, static_cast<int64_t>(rows.size()));
    for (size_t i = offset; i < end; ++i)
    {
        resp::encode_array_header_into(rb, static_cast<int>(rows[i].second.size() * 2));
        for (const auto& [k, val] : rows[i].second)
        {
            resp::encode_bulk_into(rb, k);
            resp::encode_bulk_into(rb, val);
        }
    }
}

void cache_ft::info(const ft_index& f, std::string& rb) const
{
    const auto v = f.ix->current();
    resp::encode_array_header_into(rb, 10);
    resp::encode_bulk_into(rb, "index_name");
    resp::encode_bulk_into(rb, f.name);
    resp::encode_bulk_into(rb, "index_definition");
    resp::encode_array_header_into(rb, 4);
    resp::encode_bulk_into(rb, "key_type");
    resp::encode_bulk_into(rb, "HASH");
    resp::encode_bulk_into(rb, "prefixes");
    resp::encode_array_header_into(rb, static_cast<int>(f.prefixes.size()));
    for (const std::string& p : f.prefixes)
        resp::encode_bulk_into(rb, p);
    resp::encode_bulk_into(rb, "attributes");
    resp::encode_array_header_into(rb, static_cast<int>(f.fields.size()));
    for (const field& fd : f.fields)
    {
        static constexpr const char* types[] = {"TEXT", "NUMERIC", "TAG", "VECTOR"};
        resp::encode_array_header_into(rb, fd.sortable ? 7 : 6);
        resp::encode_bulk_into(rb, "identifier");
        resp::encode_bulk_into(rb, fd.name);
        resp::encode_bulk_into(rb, "attribute");
        resp::encode_bulk_into(rb, fd.alias);
        resp::encode_bulk_into(rb, "type");
        resp::encode_bulk_into(rb, types[static_cast<int>(fd.k)]);
        if (fd.sortable)
            resp::encode_bulk_into(rb, "SORTABLE");
    }
    resp::encode_bulk_into(rb, "num_docs");
    resp::encode_integer_into(rb, static_cast<int64_t>(v->size()));
    resp::encode_bulk_into(rb, "indexing");
    resp::encode_integer_into(rb, 0);
}

void cache_ft::command(const std::string_view* args, int argc, std::string& rb)
{
    if (!m_loaded)
        load();
    const std::string cmd = lower(args[0]);
    std::string why;
    if (cmd == "ft._list")
    {
        resp::encode_array_header_into(rb, static_cast<int>(m_indexes.size()));
        for (const auto& [name, f] : m_indexes)
            resp::encode_bulk_into(rb, name);
        return;
    }
    if (cmd == "ft.dictadd" || cmd == "ft.dictdel" || cmd == "ft.dictdump")
    {
        if (argc < 2)
            return error(rb, "wrong number of arguments for '" + std::string(args[0]) + "' command");
        auto& d = m_dicts[std::string(args[1])];
        if (cmd == "ft.dictdump")
        {
            resp::encode_array_header_into(rb, static_cast<int>(d.size()));
            for (const std::string& t : d)
                resp::encode_bulk_into(rb, t);
            return;
        }
        int64_t n = 0;
        for (int i = 2; i < argc; ++i)
            n += cmd == "ft.dictadd" ? d.insert(std::string(args[i])).second : static_cast<int64_t>(d.erase(std::string(args[i])));
        save();
        return resp::encode_integer_into(rb, n);
    }
    if (argc < 2)
        return error(rb, "wrong number of arguments for '" + std::string(args[0]) + "' command");
    const std::string name(args[1]);
    if (cmd == "ft.create")
    {
        if (m_indexes.count(name))
            return error(rb, "Index already exists");
        std::vector<std::string> a;
        for (int i = 1; i < argc; ++i)
            a.emplace_back(args[i]);
        if (!create(a, why))
            return error(rb, why);
        save();
        return resp::encode_ok_into(rb);
    }
    const auto it = m_indexes.find(name);
    if (it == m_indexes.end())
        return error(rb, name + ": no such index");
    ft_index& f = *it->second;
    if (cmd == "ft.dropindex")
    {
        const bool dd = argc > 2 && lower(args[2]) == "dd";
        std::vector<std::string> keys;
        if (dd && refresh(f, why))
            f.ix->current()->live.each([&](uint32_t o) {
                jvalue doc;
                socketley::json::json_reader(f.ix->current()->doc(o).text, socketley::json::json_policy{16, true, false, false})
                    .document(doc);
                if (const jvalue* k = s::value_at(doc, "__key"))
                    keys.push_back(key_out(k->s));
                return true;
            });
        for (const std::string& k : keys)
            m_store.del(k);
        m_indexes.erase(it);
        save();
        return resp::encode_ok_into(rb);
    }
    if (cmd == "ft.alter")
    {
        // FT.ALTER idx SCHEMA ADD field type...: the definition grows, the index is made again.
        if (argc < 5 || lower(args[2]) != "schema" || lower(args[3]) != "add")
            return error(rb, "FT.ALTER takes SCHEMA ADD field type");
        std::vector<std::string> a = f.definition;
        for (int i = 4; i < argc; ++i)
            a.emplace_back(args[i]);
        auto keep = std::move(f.synonyms);
        m_indexes.erase(it);
        if (!create(a, why))
            return error(rb, why);
        m_indexes[name]->synonyms = std::move(keep);
        save();
        return resp::encode_ok_into(rb);
    }
    if (cmd == "ft.synupdate")
    {
        if (argc < 4)
            return error(rb, "wrong number of arguments for 'FT.SYNUPDATE' command");
        std::vector<std::string> terms;
        for (int i = 3; i < argc; ++i)
            if (lower(args[i]) != "skipinitialscan")
                terms.emplace_back(lower(args[i]));
        f.synonyms[std::string(args[2])] = terms;
        f.full = true;
        save();
        return resp::encode_ok_into(rb);
    }
    if (cmd == "ft.syndump")
    {
        std::map<std::string, std::vector<std::string>> by_term;
        for (const auto& [g, terms] : f.synonyms)
            for (const std::string& t : terms)
                by_term[t].push_back(g);
        resp::encode_array_header_into(rb, static_cast<int>(by_term.size() * 2));
        for (const auto& [t, gs] : by_term)
        {
            resp::encode_bulk_into(rb, t);
            resp::encode_array_header_into(rb, static_cast<int>(gs.size()));
            for (const std::string& g : gs)
                resp::encode_bulk_into(rb, g);
        }
        return;
    }
    if (!refresh(f, why))
        return error(rb, "the index could not be brought up to the hashes: " + why);
    if (cmd == "ft.search")
    {
        if (argc < 3)
            return error(rb, "wrong number of arguments for 'FT.SEARCH' command");
        return search(f, args, argc, rb);
    }
    if (cmd == "ft.aggregate")
    {
        if (argc < 3)
            return error(rb, "wrong number of arguments for 'FT.AGGREGATE' command");
        return aggregate(f, args, argc, rb);
    }
    if (cmd == "ft.info")
        return info(f, rb);
    if (cmd == "ft.explain" || cmd == "ft.explaincli")
    {
        if (argc < 3)
            return error(rb, "wrong number of arguments for 'FT.EXPLAIN' command");
        const auto v = f.ix->current();
        std::vector<std::pair<std::string, double>> text_fields;
        for (const field& fd : f.fields)
            if (fd.k == field::kind::text)
                text_fields.push_back({fd.alias, fd.weight});
        qparser p{args[2], 0, *v, text_fields, {}, {}, &v->settings->synonyms, {}};
        s::query_node root;
        if (!p.unite(text_fields, root))
            return error(rb, p.why);
        std::function<void(const s::query_node&, int, std::string&)> show = [&](const s::query_node& n, int depth,
                                                                                 std::string& o) {
            const std::string pad(static_cast<size_t>(depth) * 2, ' ');
            switch (n.k)
            {
                case s::query_node::kind::all: o += pad + "<WILDCARD>\n"; break;
                case s::query_node::kind::filter:
                    o += pad + "FILTER {" + n.filter.field + "}\n";
                    break;
                case s::query_node::kind::words:
                case s::query_node::kind::phrase:
                    o += pad + (n.k == s::query_node::kind::phrase ? "EXACT {" : "INTERSECT {");
                    for (const auto& t : n.terms)
                        for (const auto& [w, weight] : t.words)
                            o += " " + w;
                    o += " }\n";
                    break;
                default:
                    o += pad + (n.k == s::query_node::kind::boolean && n.should_need ? "UNION {\n" : "INTERSECT {\n");
                    for (const auto* list : {&n.must, &n.should, &n.filters})
                        for (const auto& k : *list)
                            show(k, depth + 1, o);
                    for (const auto& k : n.must_not)
                    {
                        o += pad + "  NOT{\n";
                        show(k, depth + 2, o);
                        o += pad + "  }\n";
                    }
                    o += pad + "}\n";
            }
        };
        std::string text;
        show(root, 0, text);
        return resp::encode_bulk_into(rb, text);
    }
    return error(rb, "unknown command '" + std::string(args[0]) + "'");
}
