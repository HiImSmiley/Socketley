#include "cache_ft.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstring>
#include <iostream>
#include <sstream>
#include <functional>
#include <optional>
#include <unordered_map>

#include <fcntl.h>
#include <unistd.h>

#include "cache_store.h"
#include "resp_parser.h"
#include "../../shared/ipc/cache_command.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/search/index.h"
#include "../../shared/search/query.h"
#include "../../shared/search/segment.h"
#include "../../shared/search/text.h"
#include "../../shared/util/nesting.h"
#include "../../shared/util/number_parse.h"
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

// How many of the `left` arguments after it a count takes, read whole: anything else is refused.
bool count_of(std::string_view word, size_t left, size_t& n)
{
    return socketley::parse_whole(word, n) && n <= left;
}

bool finite_of(std::string_view word, double& d)
{
    const auto r = std::from_chars(word.data(), word.data() + word.size(), d);
    return r.ec == std::errc{} && r.ptr == word.data() + word.size() && std::isfinite(d);
}

int64_t steady_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

// The most dimensions a VECTOR field takes (Redis's bound), neighbours a KNN asks for, and rows LIMIT pages over.
constexpr uint32_t max_dim = 32768;
constexpr size_t max_knn = 10000;
constexpr size_t max_limit = 1'000'000;

// What opens the definitions file: one written another way is left unread.
constexpr std::string_view defs_magic = "socketley-ft 1";

}   // namespace

cache_ft::cache_ft(cache_store& store, std::string defs_path) : m_store(store), m_defs_path(std::move(defs_path)) {}
cache_ft::~cache_ft()
{
    // The lane ends, the batch it runs finished, before the indexes that batch reads do.
    m_lane.reset();
    m_job.reset();
}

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

void cache_ft::touched(std::string_view key)
{
    for (auto& [name, f] : m_indexes)
        if (!f->full && matches(*f, key))
            f->dirty.emplace(key);
}

void cache_ft::touched_all()
{
    for (auto& [name, f] : m_indexes)
        f->full = true;
}

bool cache_ft::writes(std::string_view verb)
{
    switch (fnv1a_lower(verb))
    {
        case fnv1a("ft.create"): case fnv1a("ft.alter"): case fnv1a("ft.dropindex"): case fnv1a("ft.synupdate"):
        case fnv1a("ft.dictadd"): case fnv1a("ft.dictdel"):
            return true;
        default:
            return false;
    }
}

void cache_ft::commands(std::vector<std::vector<std::string>>& out)
{
    if (!m_loaded)
        load();
    for (const auto& [name, f] : m_indexes)
    {
        std::vector<std::string> c{"FT.CREATE"};
        c.insert(c.end(), f->definition.begin(), f->definition.end());
        out.push_back(std::move(c));
        for (const auto& [group, terms] : f->synonyms)
        {
            std::vector<std::string> s{"FT.SYNUPDATE", name, group};
            s.insert(s.end(), terms.begin(), terms.end());
            out.push_back(std::move(s));
        }
    }
    // A dictionary a thousand terms a command, so no one line is the whole of a large one.
    for (const auto& [d, terms] : m_dicts)
    {
        std::vector<std::string> c{"FT.DICTADD", d};
        for (const std::string& t : terms)
        {
            c.push_back(t);
            if (c.size() >= 1002)
            {
                out.push_back(std::move(c));
                c = {"FT.DICTADD", d};
            }
        }
        if (c.size() > 2)
            out.push_back(std::move(c));
    }
}

void cache_ft::reset()
{
    if (!m_loaded)
        load();
    for (auto& [name, f] : m_indexes)
        m_trash.push_back(std::shared_ptr<ft_index>(f.release()));
    m_indexes.clear();
    m_dicts.clear();
    account();
    save();
}

bool cache_ft::grows(std::string_view verb)
{
    switch (fnv1a_lower(verb))
    {
        case fnv1a("ft.create"): case fnv1a("ft.alter"): case fnv1a("ft.synupdate"): case fnv1a("ft.dictadd"):
            return true;
        default:
            return false;
    }
}

void cache_ft::mortal_set(ft_index& f, const std::string& key, int64_t deadline)
{
    if (const auto it = f.mortal_of.find(key); it != f.mortal_of.end())
    {
        if (it->second == deadline)
            return;
        f.mortal.erase({it->second, key});
        f.mortal_of.erase(it);
    }
    if (deadline < 0)
        return;
    f.mortal.emplace(deadline, key);
    f.mortal_of.emplace(key, deadline);
}

void cache_ft::catch_up(ft_index& f)
{
    const int64_t now = steady_ms();
    while (!f.mortal.empty() && f.mortal.begin()->first <= now)
    {
        std::string key = f.mortal.begin()->second;
        f.mortal.erase(f.mortal.begin());
        f.mortal_of.erase(key);
        f.dirty.insert(std::move(key));
    }
}

namespace
{

// One record of the definitions file: its parts as <length>:<bytes>, and those as one <length>:<bytes>.
void put_record(std::string& out, const std::vector<std::string_view>& parts)
{
    std::string one;
    socketley::stream_args_encode(one, parts.data(), parts.size());
    const std::string_view whole(one);
    socketley::stream_args_encode(out, &whole, 1);
}

}   // namespace

void cache_ft::save()
{
    if (m_defs_path.empty())
        return;
    std::string out;
    put_record(out, {defs_magic});
    for (const auto& [name, f] : m_indexes)
    {
        std::vector<std::string_view> parts{"I"};
        parts.insert(parts.end(), f->definition.begin(), f->definition.end());
        put_record(out, parts);
        for (const auto& [group, terms] : f->synonyms)
        {
            parts.assign({"S", name, group});
            parts.insert(parts.end(), terms.begin(), terms.end());
            put_record(out, parts);
        }
    }
    for (const auto& [d, terms] : m_dicts)
    {
        std::vector<std::string_view> parts{"D", d};
        parts.insert(parts.end(), terms.begin(), terms.end());
        put_record(out, parts);
    }
    std::string why;
    if (!socketley::replace_file(m_defs_path, out, socketley::durability::none, &why))
    {
        std::cerr << "[cache] the FT.* definitions were not written: " << why << "\n";
        return;
    }
    m_defs_whole = out.size();
    m_defs_added = 0;
}

void cache_ft::append(const std::vector<std::string_view>& parts)
{
    if (m_defs_path.empty())
        return;
    std::string out;
    put_record(out, parts);
    // The file written whole where there is none yet, and again once what was added outweighs it, so it stays
    // within twice what it says.
    if (m_defs_whole == 0 || m_defs_added + out.size() > std::max<size_t>(m_defs_whole, 64 * 1024))
        return save();
    const int fd = ::open(m_defs_path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
    const bool put = fd >= 0 && ::write(fd, out.data(), out.size()) == static_cast<ssize_t>(out.size());
    if (fd >= 0)
        ::close(fd);
    // Half a record at the end would hide every one after it: the file is written whole instead.
    if (!put)
        return save();
    m_defs_added += out.size();
}

void cache_ft::load()
{
    m_loaded = true;
    if (m_defs_path.empty())
        return;
    std::string in, why;
    if (!socketley::read_file(m_defs_path, in, {.missing_ok = true, .max_bytes = size_t{1} << 30}, &why))
    {
        std::cerr << "[cache] the FT.* definitions were not read: " << why << "\n";
        return;
    }
    if (in.empty())
        return;
    // Record by record, so one cut short at the end (the process died in its write) costs that record alone.
    std::vector<std::string_view> records;
    bool cut = false;
    for (std::string_view rest = in; !rest.empty();)
    {
        size_t len = 0;
        const auto r = std::from_chars(rest.data(), rest.data() + rest.size(), len);
        const size_t head = static_cast<size_t>(r.ptr - rest.data()) + 1;
        if (r.ec != std::errc{} || r.ptr == rest.data() || head > rest.size() || *r.ptr != ':' || rest.size() - head < len)
        {
            cut = true;
            break;
        }
        records.push_back(rest.substr(head, len));
        rest.remove_prefix(head + len);
    }
    std::vector<std::string_view> head;
    if (records.empty() || !socketley::stream_args_decode(records[0], head) || head.size() != 1 || head[0] != defs_magic)
    {
        std::cerr << "[cache] " << m_defs_path << " is no FT.* definitions file of this version, left unread\n";
        return;
    }
    for (size_t r = 1; r < records.size(); ++r)
    {
        std::vector<std::string_view> parts;
        if (!socketley::stream_args_decode(records[r], parts) || parts.empty())
            continue;
        if (parts[0] == "I")
        {
            if (auto f = parse(std::vector<std::string>(parts.begin() + 1, parts.end()), why))
                m_indexes[f->name] = std::move(f);
        }
        else if (parts[0] == "S" && parts.size() >= 3)
        {
            if (auto it = m_indexes.find(std::string(parts[1])); it != m_indexes.end())
                it->second->synonyms[std::string(parts[2])] = std::vector<std::string>(parts.begin() + 3, parts.end());
        }
        else if (parts[0] == "D" && parts.size() >= 2)
            m_dicts[std::string(parts[1])].insert(parts.begin() + 2, parts.end());
        // A dictionary's terms added, or taken away, since the file was last written whole.
        else if (parts[0] == "A" && parts.size() >= 2)
            m_dicts[std::string(parts[1])].insert(parts.begin() + 2, parts.end());
        else if (parts[0] == "R" && parts.size() >= 2)
            for (size_t i = 2; i < parts.size(); ++i)
                m_dicts[std::string(parts[1])].erase(std::string(parts[i]));
    }
    // What it holds counts as written whole, so the next change is put at its end -- unless that end is half a
    // record, behind which nothing would be read: then the next change writes the file again.
    m_defs_whole = cut ? 0 : in.size();
}

std::unique_ptr<cache_ft::ft_index> cache_ft::parse(const std::vector<std::string>& a, std::string& why) const
{
    // FT.CREATE's arguments after its name: ON HASH, PREFIX n p..., STOPWORDS n w..., and SCHEMA's fields.
    const auto refused = [&](std::string m) {
        why = std::move(m);
        return std::unique_ptr<ft_index>();
    };
    if (a.empty())
        return refused("wrong number of arguments for 'FT.CREATE' command");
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
                return refused("only ON HASH is served");
            i += 2;
        }
        else if (w == "prefix" || w == "stopwords")
        {
            size_t n = 0;
            if (i + 1 >= a.size() || !count_of(a[i + 1], a.size() - i - 2, n))
                return refused("Bad arguments for " + a[i]);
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
        return refused("Fields arguments are missing");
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
                    return refused("Field `" + fd.name + "`: a path is $.field.member..., of plain names");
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
            return refused("Field `" + fd.name + "` has no type");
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
                return refused("Bad arguments for vector field `" + fd.name + "`");
            ++i;   // the algorithm, FLAT or HNSW: both are the graph here
            size_t n = 0;
            if (!count_of(a[i], a.size() - i - 1, n) || n % 2 != 0)
                return refused("Bad arguments for vector field `" + fd.name + "`: its number of attributes");
            ++i;
            for (size_t k = 0; k < n; k += 2, i += 2)
            {
                const std::string attr = lower(a[i]);
                if (attr == "dim")
                {
                    if (!socketley::parse_whole(a[i + 1], fd.dim) || fd.dim == 0 || fd.dim > max_dim)
                        return refused("Bad arguments for vector field `" + fd.name + "`: DIM is 1 to " +
                                       std::to_string(max_dim));
                }
                else if (attr == "distance_metric")
                    fd.metric = a[i + 1];
                else if (attr == "type" && lower(a[i + 1]) != "float32")
                    return refused("only TYPE FLOAT32 vectors are served");
            }
            if (!fd.dim)
                return refused("Missing mandatory parameter: cannot create vector field `" + fd.name + "` without DIM");
        }
        else
            return refused("Field type " + a[i - 1] + " of `" + fd.name + "` is not served (TEXT, NUMERIC, TAG, VECTOR)");
        // The field's options, up to the next field.
        while (i < a.size())
        {
            const std::string o = lower(a[i]);
            if (o == "sortable")
                fd.sortable = true;
            else if (o == "weight" && i + 1 < a.size())
            {
                if (!finite_of(a[++i], fd.weight))
                    return refused("Bad arguments for WEIGHT of `" + fd.name + "`: a number");
            }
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
        return refused("Fields arguments are missing");
    return f;
}

// ---- building ----

// One batch's documents by key: a key read again takes its place, and they go to the index in key order, so a few
// documents written together rank among equals as their keys do.
struct cache_ft::batch
{
    std::map<std::string, s::write_op> ops;
    std::vector<s::write_op> take()
    {
        std::vector<s::write_op> out;
        out.reserve(ops.size());
        for (auto& [key, op] : ops)
            out.push_back(std::move(op));
        ops.clear();
        return out;
    }
};

// A batch to stage and build, or a merge to plan, on the worker; `done` once it has, when the loop takes it back.
struct cache_ft::job
{
    std::string name;
    std::shared_ptr<s::index> ix;
    // A merge of the smallest neighbours, or with `whole` of every segment into one.
    bool merge{false}, whole{false};
    std::vector<s::write_op> ops;
    s::staged_batch staged;
    s::built_batch built;
    std::optional<s::built_batch> merged;
    size_t grew{0}, shrank{0};
    std::string error;
    // What the loop is done with -- indexes made again or dropped, batches published -- freed on the worker, as an
    // index of a hundred thousand documents takes tens of milliseconds to free.
    std::vector<std::shared_ptr<void>> trash;
    // Set by its completion, on the loop.
    bool done{false};

    // What the worker does with it, touching nothing the loop writes: the index's own view, which stays as it is
    // while a job of that index is out.
    void run()
    {
        trash.clear();
        if (!ix)
            return;
        if (merge)
        {
            merged = ix->plan_merge(true, whole);
            if (merged && merged->ok)
            {
                grew = merged->seg ? merged->seg->memory() : 0;
                for (const auto& src : merged->sources)
                    shrank += src->memory();
            }
            return;
        }
        staged = ix->stage(ops, std::string("__key"));
        if (!staged.error.empty())
        {
            error = staged.error;
            return;
        }
        built = ix->build(staged);
        if (!built.ok)
            error = built.error;
        else
            grew = built.seg ? built.seg->memory() : 0;
    }
};

cache_ft::ft_index::ft_index() = default;
cache_ft::ft_index::~ft_index() = default;

namespace
{

int64_t steady_us()
{
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

// What a command spends at its index before it answers, the documents it publishes at once, and the size up to
// which an index merges its segments on the loop; a batch the worker builds, and a page of the keyspace's walk.
constexpr int64_t inline_us = 2000;
constexpr size_t inline_docs = 64;
constexpr size_t inline_merge_docs = 4096;
constexpr size_t batch_docs = 2048;
constexpr size_t scan_page = 64;

// A prefix as the glob that matches the keys beginning with it and no others.
std::string prefix_glob(std::string_view prefix)
{
    std::string out;
    for (const char c : prefix)
    {
        if (c == '*' || c == '?' || c == '[' || c == ']' || c == '\\')
            out += '\\';
        out += c;
    }
    return out + '*';
}

}   // namespace

void cache_ft::add_doc(ft_index& f, const std::string& key, int64_t now_ms, batch& into)
{
    s::write_op op;
    m_store.check_expiry(key);
    if (!matches(f, key) || m_store.hlen(key) <= 0)
    {
        mortal_set(f, key, -1);
        op.k = s::write_op::kind::remove;
        op.key = key_in(key);
        into.ops.insert_or_assign(key, std::move(op));
        return;
    }
    // A hash with a TTL is looked at again a millisecond past its end, when the store has dropped it.
    const int64_t left = m_store.get_pttl(key);
    mortal_set(f, key, left < 0 ? -1 : now_ms + left + 1);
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
    into.ops.insert_or_assign(key, std::move(op));
}

bool cache_ft::begin_build(ft_index& f, std::string& why)
{
    s::index::options o;
    if (f.ix)
        m_trash.push_back(std::move(f.ix));
    f.ix = std::shared_ptr<s::index>(s::index::create(o, std::string("__key"), why));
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
    f.mortal.clear();
    f.mortal_of.clear();
    f.next.reset();
    f.merge_due = false;
    f.whole_due = false;
    f.churned = 0;
    f.memory = 0;
    f.scanning = true;
    f.scan_prefix = 0;
    f.scan_cursor = 0;
    account();
    return true;
}

bool cache_ft::gather(ft_index& f, int64_t until_us, size_t want)
{
    if (!f.next)
        f.next = std::make_unique<batch>();
    batch& b = *f.next;
    const int64_t now_ms = steady_ms();
    for (size_t read = 0; b.ops.size() < want && !f.dirty.empty();)
    {
        auto node = f.dirty.extract(f.dirty.begin());
        add_doc(f, node.value(), now_ms, b);
        if ((++read & 31) == 0 && steady_us() >= until_us)
            return true;
    }
    const auto filter = cache_store::scan_filter::one(nullptr, cache_store::scan_map_of_type("hash"));
    std::vector<std::string> keys;
    while (b.ops.size() < want && f.scanning)
    {
        const size_t prefixes = std::max<size_t>(1, f.prefixes.size());
        const std::string glob = prefix_glob(f.prefixes.empty() ? std::string_view() : std::string_view(f.prefixes[f.scan_prefix]));
        {
            // Copied out before any is read: reading one may drop an expired key and move the others' names.
            std::vector<std::string_view> page;
            f.scan_cursor = m_store.scan(f.scan_cursor, glob, scan_page, page, filter);
            keys.assign(page.begin(), page.end());
        }
        for (const std::string& key : keys)
            add_doc(f, key, now_ms, b);
        if (f.scan_cursor == 0 && ++f.scan_prefix >= prefixes)
        {
            f.scanning = false;
            f.whole_due = true;
        }
        if (steady_us() >= until_us)
            break;
    }
    return f.scanning || !f.dirty.empty();
}

void cache_ft::account()
{
    size_t all = 0;
    for (const auto& [name, f] : m_indexes)
        all += f->memory;
    m_store.set_external_memory(all);
}

bool cache_ft::publish_now(ft_index& f, std::string& why)
{
    if (!f.next || f.next->ops.empty())
        return true;
    std::vector<s::write_op> ops = f.next->take();
    s::staged_batch staged = f.ix->stage(ops, std::string("__key"));
    if (!staged.error.empty())
        return why = staged.error, false;
    s::built_batch built = f.ix->build(staged);
    if (!built.ok)
        return why = built.error, false;
    f.ix->publish(staged, built);
    f.memory += built.seg ? built.seg->memory() : 0;
    wrote(f, ops.size());
    if (const auto v = f.ix->current(); v->segs.size() > f.ix->opts().max_segments)
    {
        // A small index merges here and stays exact; a large one's merge is the worker's.
        if (v->size() > inline_merge_docs)
            f.merge_due = true;
        else if (auto merge = f.ix->plan_merge(); merge && merge->ok)
        {
            size_t gone = 0;
            for (const auto& src : merge->sources)
                gone += src->memory();
            const size_t came = merge->seg ? merge->seg->memory() : 0;
            if (f.ix->publish_merge(*merge))
                f.memory = f.memory + came > gone ? f.memory + came - gone : 0;
        }
    }
    account();
    return true;
}

void cache_ft::wrote(ft_index& f, size_t documents)
{
    f.churned += documents;
    // A walk's own documents are new, not rewritten; its end asks for the one segment itself.
    if (f.scanning)
        f.churned = 0;
    else if (f.churned > std::max<size_t>(inline_merge_docs, f.ix->current()->size() / 2))
        f.whole_due = true;
}

void cache_ft::submit(ft_index* f, bool merge, bool whole)
{
    m_job = std::make_shared<job>();
    m_job->trash = std::move(m_trash);
    m_trash.clear();
    if (f)
    {
        m_job->name = f->name;
        m_job->ix = f->ix;
        m_job->merge = merge;
        m_job->whole = whole;
        if (!merge)
            m_job->ops = f->next->take();
    }
    // The shared pool's one lane (shared/loop/hash_pool.h), as search and storage build their indexes; the cache has
    // no file_io on its loop to read the pool's eventfd with, so its tick and its commands drain the pool.
    if (!m_lane)
    {
        m_lane = std::make_unique<socketley::hash_pool>(1);
        m_lane->name("ft-index");
    }
    const std::shared_ptr<job> j = m_job;
    m_lane->submit(0, [j] { j->run(); }, [j] { j->done = true; });
}

void cache_ft::finish_job()
{
    const std::shared_ptr<job> j = std::move(m_job);
    m_job.reset();
    // One that only freed things holds nothing now; one that built is, with its documents, the next one's to free.
    if (!j->ix)
        return;
    m_trash.push_back(j);
    const auto it = m_indexes.find(j->name);
    // An index dropped or made again while its batch was out is another index: the batch is let go.
    if (it == m_indexes.end() || it->second->ix != j->ix)
        return;
    ft_index& f = *it->second;
    if (j->merge)
    {
        if (j->merged && j->merged->ok && f.ix->publish_merge(*j->merged))
            f.memory = f.memory + j->grew > j->shrank ? f.memory + j->grew - j->shrank : 0;
    }
    else if (!j->error.empty())
        std::cerr << "[cache] FT index " << f.name << ": a batch of " << j->ops.size() << " documents was not indexed: "
                  << j->error << "\n";
    else
    {
        f.ix->publish(j->staged, j->built);
        f.memory += j->grew;
        wrote(f, j->ops.size());
    }
    f.merge_due = f.ix->current()->segs.size() > f.ix->opts().max_segments;
    account();
}

void cache_ft::start_job()
{
    if (m_job)
        return;
    for (auto& [name, fp] : m_indexes)
    {
        ft_index& f = *fp;
        if (!f.ix || f.full)
            continue;
        // Its segments brought back under their bound before another is added to them.
        if (f.merge_due)
        {
            f.merge_due = false;
            return submit(&f, true);
        }
        // A full batch, and the last one of a build or of the noted keys, however small.
        if (f.next && !f.next->ops.empty() &&
            (f.next->ops.size() >= batch_docs || (!f.scanning && f.dirty.size() <= inline_docs)))
            return submit(&f, false);
        // A build done and published, or as many documents rewritten as it holds: its segments made one, so a search
        // walks one and the dead copies' bytes are given back -- when nothing waits, or at once where twice as many
        // were rewritten, so a cache that is never quiet is bounded too.
        if (f.whole_due && !f.scanning && ((!f.next || f.next->ops.empty()) || f.churned > 2 * f.ix->current()->size()))
        {
            f.whole_due = false;
            f.churned = 0;
            if (f.ix->current()->segs.size() > 1 && f.ix->current()->size() > inline_merge_docs)
                return submit(&f, true, true);
        }
    }
    // Nothing to build but something to free: a job that carries only that.
    if (!m_trash.empty())
        submit(nullptr, false);
}

bool cache_ft::settle(ft_index& f, std::string& why)
{
    if (m_job)
        m_lane->drain();
    if (m_job && m_job->done)
    {
        finish_job();
        start_job();
    }
    if ((f.full || !f.ix) && !begin_build(f, why))
        return false;
    // Nothing noted, no build under way, no hash with a TTL: the index is what the hashes are.
    if (!f.scanning && f.dirty.empty() && f.mortal.empty() && (!f.next || f.next->ops.empty()))
        return true;
    catch_up(f);
    // A batch or a merge of this index is with the worker, or its segments wait for one: its view stays as it is
    // until that is published, and what is noted goes into the worker's next batch.
    if ((m_job && m_job->ix == f.ix) || f.merge_due)
        return true;
    const int64_t until = steady_us() + inline_us;
    for (;;)
    {
        const bool more = gather(f, until, inline_docs + 1);
        // More than a command publishes at once is a batch the worker builds.
        if (f.next->ops.size() > inline_docs)
            break;
        if (!publish_now(f, why))
            return false;
        if (!more || f.merge_due || steady_us() >= until)
            break;
    }
    start_job();
    return true;
}

bool cache_ft::indexing(const ft_index& f) const
{
    // Whatever may leave its view behind its hashes: a walk, keys noted, a batch read, segments to merge, or any of
    // those with the worker.
    return f.full || f.scanning || !f.dirty.empty() || (f.next && !f.next->ops.empty()) || f.merge_due || f.whole_due ||
           (m_job && m_job->ix == f.ix);
}

bool cache_ft::busy() const
{
    if (m_job || !m_trash.empty())
        return true;
    for (const auto& [name, f] : m_indexes)
        // A few noted keys are their next command's to apply, which then answers exactly.
        if (f->ix && !f->full &&
            (f->scanning || f->merge_due || f->whole_due || (f->next && !f->next->ops.empty()) ||
             f->dirty.size() > inline_docs))
            return true;
    return false;
}

bool cache_ft::work(int64_t budget_us)
{
    if (m_job)
        m_lane->drain();
    if (m_job && m_job->done)
        finish_job();
    start_job();
    const int64_t until = steady_us() + budget_us;
    for (auto& [name, fp] : m_indexes)
    {
        ft_index& f = *fp;
        // An index marked to be read again whole is begun by its next command, which answers for it.
        if (!f.ix || f.full)
            continue;
        const size_t held = f.next ? f.next->ops.size() : 0;
        if (held >= batch_docs || (!f.scanning && held == 0 && f.dirty.size() <= inline_docs))
            continue;
        catch_up(f);
        gather(f, until, batch_docs);
        if (steady_us() >= until)
            break;
    }
    start_job();
    return busy();
}

std::vector<std::string> cache_ft::keys_under(const ft_index& f) const
{
    std::vector<std::string> keys;
    const auto filter = cache_store::scan_filter::one(nullptr, cache_store::scan_map_of_type("hash"));
    for (size_t i = 0; i < std::max<size_t>(1, f.prefixes.size()); ++i)
    {
        const std::string glob = prefix_glob(f.prefixes.empty() ? std::string_view() : std::string_view(f.prefixes[i]));
        uint64_t cursor = 0;
        do
        {
            std::vector<std::string_view> page;
            cursor = m_store.scan(cursor, glob, 1000, page, filter);
            keys.insert(keys.end(), page.begin(), page.end());
        } while (cursor != 0);
    }
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    return keys;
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
    int depth{0};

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
        // A group and a field's atom each descend once more, as deep as any request's grammar may (nesting.h).
        const socketley::nesting_guard level(depth);
        if (!level)
            return why = "Syntax error: nested deeper than " + std::to_string(socketley::max_nesting), false;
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
    // A count is at most the arguments left after it, so `i` only ever moves on.
    const auto left = [&](int i) { return static_cast<size_t>(argc - i - 2); };
    for (int i = 3; i < argc; ++i)
    {
        const std::string w = lower(args[i]);
        if (w == "nocontent")
            nocontent = true;
        else if (w == "withscores")
            withscores = true;
        else if (w == "return" && i + 1 < argc)
        {
            size_t n = 0;
            if (!count_of(args[i + 1], left(i), n))
                return error(rb, "Bad arguments for RETURN: its number of fields");
            for (size_t k = 0; k < n; ++k)
                ret.emplace_back(args[i + 2 + k]);
            i += 1 + static_cast<int>(n);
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
            if (!count_of(args[i + 1], max_limit, offset) || !count_of(args[i + 2], max_limit, num))
                return error(rb, "LIMIT takes an offset and a number of 0 to " + std::to_string(max_limit));
            i += 2;
        }
        else if (w == "params" && i + 1 < argc)
        {
            size_t n = 0;
            if (!count_of(args[i + 1], left(i), n) || n % 2 != 0)
                return error(rb, "Bad arguments for PARAMS: its number of names and values");
            for (size_t k = 0; k < n; k += 2)
                params[std::string(args[i + 2 + k])] = std::string(args[i + 3 + k]);
            i += 1 + static_cast<int>(n);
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
                if (!count_of(t[i + 1], max_knn, knn_k) || knn_k == 0)
                    return error(rb, "Syntax error: KNN takes a number of neighbours of 1 to " + std::to_string(max_knn));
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
    // SORTBY the KNN's own distance is the order by nearness, turned by DESC; it is no field of the index.
    const bool by_distance = !sortby.empty() && sortby == score_name;
    std::stable_sort(all.begin(), all.end(), [&](const hit& a, const hit& b) {
        if (by_distance)
        {
            if (a.score != b.score)
                return desc ? a.score < b.score : a.score > b.score;
        }
        else if (!sortby.empty())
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
    // A count is at most the arguments left after it, so `i` only ever moves on.
    const auto left = [&](int i) { return static_cast<size_t>(argc - i - 1); };
    for (int i = 3; i < argc; ++i)
    {
        const std::string w = lower(args[i]);
        if (w == "groupby" && i + 2 < argc)
        {
            size_t n = 0;
            if (!count_of(args[i + 1], left(i + 1), n) || n == 0)
                return error(rb, "Bad arguments for GROUPBY: its number of fields");
            group = std::string(args[i + 2]);
            if (group.starts_with('@'))
                group.erase(0, 1);
            i += 1 + static_cast<int>(n);
        }
        else if (w == "reduce" && i + 2 < argc)
        {
            reducer r{lower(args[i + 1]), {}, {}};
            size_t n = 0;
            if (!count_of(args[i + 2], left(i + 2), n))
                return error(rb, "Bad arguments for REDUCE: its number of arguments");
            if (n > 0)
                r.field = std::string(args[i + 3]).substr(args[i + 3].starts_with('@') ? 1 : 0);
            i += 2 + static_cast<int>(n);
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
            size_t n = 0;
            if (!count_of(args[i + 1], left(i + 1), n) || n == 0)
                return error(rb, "Bad arguments for SORTBY: its number of arguments");
            sort_by = std::string(args[i + 2]);
            if (sort_by.starts_with('@'))
                sort_by.erase(0, 1);
            if (n > 1)
                desc = lower(args[i + 3]) == "desc";
            i += 1 + static_cast<int>(n);
        }
        else if (w == "limit" && i + 2 < argc)
        {
            if (!count_of(args[i + 1], max_limit, offset) || !count_of(args[i + 2], max_limit, num))
                return error(rb, "LIMIT takes an offset and a number of 0 to " + std::to_string(max_limit));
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
                    // A value that is no finite number is left out of the sums, as a missing one is.
                    double d = 0;
                    if (const auto x = value_of(key, rf, r.field); x && finite_of(*x, d))
                        a.values[r.field].push_back(d);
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
                    if (double d = 0; k == sort_by)
                        return finite_of(val, d) ? d : 0.0;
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
    resp::encode_array_header_into(rb, 12);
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
    // As Redis says a background build: that one is under way, and how far its walk of the keyspace has come.
    const bool behind = indexing(f);
    resp::encode_bulk_into(rb, "indexing");
    resp::encode_integer_into(rb, behind ? 1 : 0);
    double part = 1;
    if (f.scanning)
    {
        // The cursor names its bucket and, in 23 bits, how many there are.
        const double buckets = static_cast<double>((f.scan_cursor >> 32) & 0x7FFFFFu);
        const double at = static_cast<double>(f.scan_cursor & 0xFFFFFFFFu);
        const double inside = buckets > 0 ? std::min(at / buckets, 1.0) : 0.0;
        part = std::min(0.99, (static_cast<double>(f.scan_prefix) + inside) /
                                  static_cast<double>(std::max<size_t>(1, f.prefixes.size())));
    }
    else if (behind)
        part = 0.99;
    resp::encode_bulk_into(rb, "percent_indexed");
    resp::encode_bulk_into(rb, num_text(part));
}

void cache_ft::command(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed)
{
    if (!m_loaded)
        load();
    // The keys the memory limit took since the last answer, each noted as a write of it is; a count ahead of the
    // names (the log full, or begun after them) has every index read again.
    if (const uint64_t ev = m_store.evicted(); ev != m_evicted_seen)
    {
        if (ev - m_evicted_seen != m_evicted.size())
            touched_all();
        else
            for (const std::string& k : m_evicted)
                touched(k);
        m_evicted.clear();
        m_evicted_seen = ev;
    }
    const struct evictions_logged
    {
        cache_ft& ft;
        ~evictions_logged() { ft.m_store.log_evictions(ft.any() ? &ft.m_evicted : nullptr); }
    } logged{*this};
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
        // The change as one record at the file's end, not the file again for every term a dictionary gains.
        std::vector<std::string_view> parts{cmd == "ft.dictadd" ? "A" : "R", args[1]};
        parts.insert(parts.end(), args + 2, args + argc);
        append(parts);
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
        auto made = parse(a, why);
        if (!made)
            return error(rb, why);
        ft_index& born = *(m_indexes[name] = std::move(made));
        save();
        // Its build begins with it, as Redis's does, and a small one is done before the answer.
        if (!settle(born, why))
            std::cerr << "[cache] FT index " << name << " could not be built: " << why << "\n";
        return resp::encode_ok_into(rb);
    }
    const auto it = m_indexes.find(name);
    if (it == m_indexes.end())
        return error(rb, name + ": no such index");
    ft_index& f = *it->second;
    if (cmd == "ft.dropindex")
    {
        // DD's hashes are those under the prefixes now, read from the store: an index still being built names fewer.
        if (argc > 2 && lower(args[2]) == "dd")
            doomed = keys_under(f);
        m_trash.push_back(std::shared_ptr<ft_index>(it->second.release()));
        m_indexes.erase(it);
        account();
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
        // The index as it was until the longer definition is read whole.
        auto made = parse(a, why);
        if (!made)
            return error(rb, why);
        made->synonyms = std::move(f.synonyms);
        m_trash.push_back(std::shared_ptr<ft_index>(it->second.release()));
        ft_index& born = *(it->second = std::move(made));
        save();
        if (!settle(born, why))
            std::cerr << "[cache] FT index " << name << " could not be built: " << why << "\n";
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
        if (!settle(f, why))
            std::cerr << "[cache] FT index " << name << " could not be built: " << why << "\n";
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
    if (!settle(f, why))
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
