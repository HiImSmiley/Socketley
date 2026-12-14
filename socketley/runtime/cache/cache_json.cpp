// Redis 8's JSON type (RedisJSON): a document per key, held as a jtree (shared/json) and addressed by RedisJSON's path
// language (jpath), its commands answering as RedisJSON 8.12 answers them in RESP2 and RESP3 -- the legacy path's
// single value and error where JSONPath answers a list, serde_json's numbers and errors, the json.* events of class d.
#include "cache_ext_impl.h"
#include "cache_store.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "../../shared/json/jpath.h"
#include "../../shared/json/jtree.h"

namespace
{

using socketley::json::jfloat;
using socketley::json::jhit;
using socketley::json::jnode;
using socketley::json::jpath;
using socketley::json::jtype;
namespace sj = socketley::json;

using chain_t = std::vector<std::pair<std::string, int64_t>>;

class json_value final : public ext_object
{
public:
    jnode root;
    size_t bytes{0};

    explicit json_value(jnode r) : root(std::move(r)) { recount(); }
    ext_kind kind() const override { return ext_kind::json; }
    std::unique_ptr<ext_object> clone() const override { return std::make_unique<json_value>(root); }
    size_t heap_bytes() const override { return bytes; }
    void serialize(std::string& out) const override
    {
        out.push_back(1);
        sj::encode(out, root);
    }
    void recount() { bytes = sizeof(json_value) + sj::heap_bytes(root); }
};

constexpr std::string_view e_wrong_type = "Existing key has wrong Redis type";
constexpr std::string_view e_no_key = "ERR could not perform this operation on a key that doesn't exist";
constexpr std::string_view e_no_path = "ERR Path does not exist";
constexpr std::string_view e_not_array = "ERR Path does not exist or not an array";
constexpr std::string_view e_root = "ERR new objects must be created at the root";
constexpr std::string_view e_resp2 = "ERR FORMAT argument is not supported on RESP2";
constexpr std::string_view e_oom = "OOM command not allowed when used memory > 'maxmemory'.";

// The document at `key`: null when there is none; false (answered) when the key holds another type.
bool doc_at(ext_ctx& c, std::string_view key, json_value*& d)
{
    bool wrong = false;
    d = static_cast<json_value*>(c.st.ext_find(key, ext_kind::json, wrong));
    if (wrong)
    {
        c.out.err(e_wrong_type);
        return false;
    }
    return true;
}

// Room for a document to grow by `growth` bytes, eviction making it where the policy lets it; false answered.
bool admit(ext_ctx& c, std::string_view key, size_t growth)
{
    if (c.st.ext_admit(key, growth)) return true;
    c.out.err(e_oom);
    return false;
}

bool compile(ext_ctx& c, std::string_view text, jpath& p, bool computed_ok = false)
{
    std::string err;
    if (!p.compile(text, err))
    {
        c.out.err(err);
        return false;
    }
    if (p.computed() && !computed_ok)
    {
        c.out.err("ERR computed/projection expressions are only supported by JSON.GET/JSON.MGET/JSON.RESP");
        return false;
    }
    return true;
}

// A JSON argument read as RedisJSON reads one, its error answered with "ERR " before it where `prefixed`.
bool read_json(ext_ctx& c, std::string_view text, jnode& v, bool prefixed, jfloat fp = jfloat::none)
{
    if (!sj::valid_utf8(text))
    {
        c.out.err("Couldn't parse as UTF-8 string");
        return false;
    }
    std::string err;
    if (sj::parse(text, v, err, fp)) return true;
    c.out.err(prefixed ? "ERR " + err : err);
    return false;
}

// ─── BSON, for FORMAT BSON ─────────────────────────────────────────────────

struct bson_reader
{
    std::string_view in;
    size_t i{0};
    std::string err;

    bool need(size_t n)
    {
        if (in.size() - i >= n) return true;
        if (err.empty()) err = "failed to fill whole buffer";
        return false;
    }
    bool i32(int32_t& v)
    {
        if (!need(4)) return false;
        std::memcpy(&v, in.data() + i, 4);
        i += 4;
        return true;
    }
    bool cstring(std::string& s)
    {
        const size_t z = in.find('\0', i);
        if (z == std::string_view::npos) return need(in.size() - i + 1);
        s.assign(in.substr(i, z - i));
        i = z + 1;
        return true;
    }
    bool document(jnode& out, bool as_array, int depth)
    {
        const size_t start = i;
        int32_t len = 0;
        if (!i32(len)) return false;
        if (len < 5 || static_cast<size_t>(len) > in.size() - start || depth > 100)
        {
            err = "malformed value: \"document length incorrect\"";
            return false;
        }
        const size_t end = start + static_cast<size_t>(len);
        out = as_array ? jnode::array() : jnode::object();
        while (i < end - 1)
        {
            const auto t = static_cast<uint8_t>(in[i++]);
            std::string name;
            if (!cstring(name)) return false;
            jnode v;
            switch (t)
            {
                case 0x01:
                {
                    if (!need(8)) return false;
                    double d = 0;
                    std::memcpy(&d, in.data() + i, 8);
                    i += 8;
                    v = jnode::real(d);
                    break;
                }
                case 0x02:
                {
                    int32_t n = 0;
                    if (!i32(n)) return false;
                    if (n < 1 || !need(static_cast<size_t>(n)))
                    {
                        if (err.empty()) err = "malformed value: \"string length incorrect\"";
                        return false;
                    }
                    v = jnode::string(in.substr(i, static_cast<size_t>(n) - 1));
                    i += static_cast<size_t>(n);
                    break;
                }
                case 0x03:
                    if (!document(v, false, depth + 1)) return false;
                    break;
                case 0x04:
                    if (!document(v, true, depth + 1)) return false;
                    break;
                case 0x08:
                    if (!need(1)) return false;
                    v = jnode::boolean(in[i++] != 0);
                    break;
                case 0x0A: break;
                case 0x10:
                {
                    int32_t n = 0;
                    if (!i32(n)) return false;
                    v = jnode::integer(n);
                    break;
                }
                case 0x12:
                {
                    if (!need(8)) return false;
                    int64_t n = 0;
                    std::memcpy(&n, in.data() + i, 8);
                    i += 8;
                    v = jnode::integer(n);
                    break;
                }
                default:
                    err = "malformed value: \"unsupported element type\"";
                    return false;
            }
            if (as_array) out.a().items.push_back(std::move(v));
            else out.o().put(name, std::move(v));
        }
        if (i != end - 1 || in[i] != '\0')
        {
            err = "malformed value: \"document length incorrect\"";
            return false;
        }
        i = end;
        return true;
    }
};

bool read_bson(ext_ctx& c, std::string_view text, jnode& v)
{
    bson_reader r;
    r.in = text;
    if (r.document(v, false, 0)) return true;
    c.out.err(r.err);
    return false;
}

// ─── places ────────────────────────────────────────────────────────────────

// The value a chain of keys and indexes reaches from the root, its parent and place there; null when it is gone.
jnode* resolve(jnode& root, const chain_t& chain, jnode** parent = nullptr, size_t* at = nullptr)
{
    jnode* cur = &root;
    jnode* par = nullptr;
    size_t pos = 0;
    for (const auto& [k, ix] : chain)
    {
        if (ix >= 0)
        {
            if (!cur->is_array() || static_cast<size_t>(ix) >= cur->a().items.size()) return nullptr;
            par = cur;
            pos = static_cast<size_t>(ix);
            cur = &cur->a().items[pos];
        }
        else
        {
            if (!cur->is_object()) return nullptr;
            const size_t m = cur->o().find(k);
            if (m == sj::jobject::npos) return nullptr;
            par = cur;
            pos = m;
            cur = &cur->o().at(m).second;
        }
    }
    if (parent) *parent = par;
    if (at) *at = pos;
    return cur;
}

// The value at a chain, for changing: an array it sits in or is keeps its precision no more.
jnode* resolve_edit(jnode& root, const chain_t& chain)
{
    jnode* par = nullptr;
    jnode* v = resolve(root, chain, &par);
    if (!v) return nullptr;
    if (par) sj::unpin(*par);
    sj::unpin(*v);
    return v;
}

// What a path names: the places, or the values it computes.
struct matches
{
    std::vector<jhit> hits;
    std::vector<jnode> made;
    std::vector<const jnode*> v;
};

void collect(const jpath& p, jnode& root, matches& m, bool chains = false)
{
    m.v.clear();
    if (p.computed())
    {
        p.values(root, m.made);
        for (const auto& x : m.made) m.v.push_back(&x);
    }
    else
    {
        p.find(root, m.hits, chains);
        for (const auto& h : m.hits) m.v.push_back(h.v);
    }
}

// A path answered as legacy: one value, an error where it names none.
bool single(const jpath& p)
{
    return p.legacy() && !p.computed();
}

size_t member_bytes(std::string_view key)
{
    return sizeof(sj::jobject::member) + (key.size() > 15 ? key.size() + 1 : 0);
}

// ─── writing values ────────────────────────────────────────────────────────

void indent_to(std::string& out, const sj::write_style& st, int level)
{
    for (int j = 0; j < level; ++j) out.append(st.indent);
}

void write_list(std::string& out, const std::vector<const jnode*>& v, const sj::write_style& st, int level)
{
    out.push_back('[');
    for (size_t j = 0; j < v.size(); ++j)
    {
        if (j) out.push_back(',');
        out.append(st.newline);
        indent_to(out, st, level + 1);
        sj::write_at(out, *v[j], st, level + 1);
    }
    if (!v.empty())
    {
        out.append(st.newline);
        indent_to(out, st, level);
    }
    out.push_back(']');
}

// A value as RESP3 has it natively (FORMAT EXPAND), or with strings and containers as JSON text (EXPAND1).
void expand(rw& o, const jnode& v, bool one)
{
    switch (v.type())
    {
        case jtype::null: o.null(); return;
        case jtype::boolean: o.boolean(v.b()); return;
        case jtype::integer: o.integer(v.i()); return;
        case jtype::uinteger: o.dbl(static_cast<double>(v.u())); return;
        case jtype::real: o.dbl(v.d()); return;
        default: break;
    }
    if (one)
    {
        std::string t;
        sj::write(t, v);
        o.bulk(t);
        return;
    }
    if (v.is_string()) o.bulk(v.s());
    else if (v.is_array())
    {
        o.arr(v.a().items.size());
        for (const auto& x : v.a().items) expand(o, x, false);
    }
    else
    {
        o.map(v.o().size());
        for (const auto& [k, x] : v.o())
        {
            o.bulk(k);
            expand(o, x, false);
        }
    }
}

// A value as JSON.RESP gives it.
void resp_of(rw& o, const jnode& v)
{
    switch (v.type())
    {
        case jtype::null: o.null(); return;
        case jtype::boolean: o.simple(v.b() ? "true" : "false"); return;
        case jtype::integer: o.integer(v.i()); return;
        case jtype::uinteger: o.dbl(static_cast<double>(v.u())); return;
        case jtype::real: o.dbl(v.d()); return;
        case jtype::string: o.bulk(v.s()); return;
        case jtype::array:
            o.arr(v.a().items.size() + 1);
            o.simple("[");
            for (const auto& x : v.a().items) resp_of(o, x);
            return;
        case jtype::object:
            o.arr(2 * v.o().size() + 1);
            o.simple("{");
            for (const auto& [k, x] : v.o())
            {
                o.bulk(k);
                resp_of(o, x);
            }
            return;
    }
}

void changed(ext_ctx& c, std::string_view event, std::string_view key)
{
    c.notify('d', event, key);
    c.repl();
}

// ─── JSON.SET, JSON.MSET ───────────────────────────────────────────────────

// One change of a document: values replaced where the path names them, or members added where it does not.
struct plan
{
    std::vector<chain_t> replace;
    std::vector<std::pair<chain_t, std::string>> add;   // a parent object's chain and the key
    bool index_error{false};
    bool not_static{false};   // the path names nothing and is no plain chain of names to add one at
};

// What setting `p` in `root` would change; false when the path names nothing and nothing can be added.
bool plan_set(const jpath& p, jnode& root, plan& out)
{
    std::vector<jhit> hits;
    p.find(root, hits, true);
    if (!hits.empty())
    {
        for (auto& h : hits) out.replace.push_back(std::move(h.chain));
        return true;
    }
    if (!p.is_static())
    {
        out.not_static = true;
        return false;
    }
    std::vector<std::string> keys;
    int64_t idx = 0;
    if (p.last_step_keys(keys))
    {
        std::vector<jhit> parents;
        p.find_parents(root, parents, true);
        for (auto& par : parents)
        {
            if (!par.v->is_object()) continue;
            for (const auto& k : keys)
                if (par.v->o().find(k) == sj::jobject::npos) out.add.emplace_back(par.chain, k);
        }
        return !out.add.empty();
    }
    if (p.last_index(idx))
    {
        std::vector<jhit> parents;
        p.find_parents(root, parents, false);
        for (const auto& par : parents)
            if (par.v->is_array()) out.index_error = true;
    }
    return false;
}

// The plan carried out; false when an addition found its key there already.
bool apply_set(json_value& d, const plan& pl, const jnode& v)
{
    bool all = true;
    for (const auto& ch : pl.replace)
    {
        jnode* par = nullptr;
        jnode* x = resolve(d.root, ch, &par);
        if (!x) continue;
        if (par) sj::unpin(*par);
        const size_t before = sj::heap_bytes(*x);
        *x = v;
        d.bytes += sj::heap_bytes(*x);
        d.bytes -= std::min(d.bytes, before);
    }
    for (const auto& [ch, k] : pl.add)
    {
        jnode* par = resolve(d.root, ch);
        if (!par || !par->is_object() || par->o().find(k) != sj::jobject::npos)
        {
            all = false;
            continue;
        }
        const jnode& x = par->o().append(k, v);
        d.bytes += member_bytes(k) + sj::heap_bytes(x);
    }
    return all;
}

void cmd_set(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("json.set");
    bool nx = false, xx = false;
    jfloat fp = jfloat::none;
    int format = 0;   // 0 JSON, 2 BSON
    for (int k = 4; k < c.n; ++k)
    {
        if (ieq(c.a[k], "nx") && !nx && !xx) nx = true;
        else if (ieq(c.a[k], "xx") && !nx && !xx) xx = true;
        else if (ieq(c.a[k], "fpha"))
        {
            if (k + 1 >= c.n) return c.out.arity("json.set");
            const std::string_view t = c.a[++k];
            if (ieq(t, "bf16")) fp = jfloat::bf16;
            else if (ieq(t, "fp16")) fp = jfloat::f16;
            else if (ieq(t, "fp32")) fp = jfloat::f32;
            else if (ieq(t, "fp64")) fp = jfloat::f64;
            else return c.out.err("ERR invalid FPHA type");
        }
        else if (ieq(c.a[k], "format"))
        {
            if (k + 1 >= c.n) return c.out.arity("json.set");
            const std::string_view t = c.a[++k];
            if (ieq(t, "string") || ieq(t, "json")) format = 0;
            else if (ieq(t, "bson")) format = 2;
            else return c.out.err("ERR wrong format");
        }
        else
            return c.out.syntax();
    }
    jpath p;
    if (!compile(c, c.a[2], p)) return;
    jnode v;
    if (format == 2 ? !read_bson(c, c.a[3], v) : !read_json(c, c.a[3], v, false, fp)) return;
    json_value* d = nullptr;
    if (!doc_at(c, c.a[1], d)) return;
    if (!d)
    {
        if (!p.is_root()) return c.out.err(e_root);
        if (xx) return c.out.null();
        if (!c.st.ext_make(c.a[1], std::make_unique<json_value>(std::move(v))))
            return c.out.err(e_oom);
        c.out.ok();
        return changed(c, "json.set", c.a[1]);
    }
    plan pl;
    const bool found = plan_set(p, d->root, pl);
    if (pl.not_static) return c.out.err("ERR wrong static path");
    if (pl.index_error && !found) return c.out.err("ERR array index out of range");
    if (!found || (nx && !pl.replace.empty()) || (xx && pl.replace.empty())) return c.out.null();
    if (!admit(c, c.a[1], (pl.replace.size() + pl.add.size()) * (sizeof(jnode) + sj::heap_bytes(v)))) return;
    c.st.ext_change(c.a[1], *d, [&](ext_object&) { apply_set(*d, pl, v); });
    c.out.ok();
    changed(c, "json.set", c.a[1]);
}

void cmd_mset(ext_ctx& c)
{
    if (c.n < 4 || (c.n - 1) % 3 != 0) return c.out.arity("json.mset");
    const size_t triplets = static_cast<size_t>((c.n - 1) / 3);
    std::vector<jpath> paths(triplets);
    std::vector<jnode> vals(triplets);
    std::vector<json_value*> docs(triplets);
    std::vector<plan> plans(triplets);
    for (size_t t = 0; t < triplets; ++t)
    {
        const int at = 1 + static_cast<int>(t) * 3;
        if (!compile(c, c.a[at + 1], paths[t])) return;
        if (!read_json(c, c.a[at + 2], vals[t], false)) return;
        if (!doc_at(c, c.a[at], docs[t])) return;
        if (!docs[t] && !paths[t].is_root()) return c.out.err(e_root);
    }
    // Every change is planned against the documents as they are before any is made.
    for (size_t t = 0; t < triplets; ++t)
    {
        if (!docs[t]) continue;
        plan_set(paths[t], docs[t]->root, plans[t]);
        if (plans[t].not_static) return c.out.err("ERR wrong static path");
    }
    for (size_t t = 0; t < triplets; ++t)
        if (!admit(c, c.a[1 + static_cast<int>(t) * 3], sizeof(jnode) + sj::heap_bytes(vals[t]))) return;
    bool all = true;
    for (size_t t = 0; t < triplets; ++t)
    {
        const std::string_view key = c.a[1 + static_cast<int>(t) * 3];
        json_value* d = docs[t];
        if (!d)
        {
            // A key made by an earlier triplet is set in place.
            bool wrong = false;
            d = static_cast<json_value*>(c.st.ext_find(key, ext_kind::json, wrong));
            if (d)
            {
                c.st.ext_change(key, *d, [&](ext_object&) {
                    d->root = vals[t];
                    d->recount();
                });
            }
            else if (!c.st.ext_make(key, std::make_unique<json_value>(vals[t])))
                return c.out.err(e_oom);
        }
        else if (!plans[t].replace.empty() || !plans[t].add.empty())
            c.st.ext_change(key, *d, [&](ext_object&) { all = apply_set(*d, plans[t], vals[t]) && all; });
        else
            all = false;
        c.notify('d', "json.mset", key);
    }
    if (all) c.out.ok();
    else c.out.null();
    c.repl();
}

// ─── JSON.GET, JSON.MGET ───────────────────────────────────────────────────

void cmd_get(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("json.get");
    sj::write_style st;
    int format = 0;   // 0 string, 1 expand1, 2 expand
    bool format_given = false;
    std::vector<std::string_view> texts;
    for (int k = 2; k < c.n; ++k)
    {
        const std::string_view t = c.a[k];
        if (ieq(t, "indent") || ieq(t, "newline") || ieq(t, "space"))
        {
            if (k + 1 >= c.n) return c.out.arity("json.get");
            (ieq(t, "indent") ? st.indent : ieq(t, "newline") ? st.newline : st.space) = c.a[++k];
        }
        else if (ieq(t, "noescape"))
            continue;
        else if (ieq(t, "format"))
        {
            if (!c.out.r3) return c.out.err(e_resp2);
            if (k + 1 >= c.n) return c.out.arity("json.get");
            const std::string_view f = c.a[++k];
            if (ieq(f, "string")) format = 0;
            else if (ieq(f, "expand1")) format = 1;
            else if (ieq(f, "expand")) format = 2;
            else return c.out.err("ERR wrong reply format");
            format_given = true;
        }
        else
            texts.push_back(t);
    }
    (void)format_given;
    json_value* d = nullptr;
    if (!doc_at(c, c.a[1], d)) return;
    if (!d) return c.out.null();
    if (texts.empty()) texts.push_back(format ? "$" : ".");
    std::vector<jpath> paths(texts.size());
    for (size_t k = 0; k < texts.size(); ++k)
        if (!compile(c, texts[k], paths[k], true)) return;
    std::vector<matches> ms(texts.size());
    bool legacy = true;
    for (size_t k = 0; k < texts.size(); ++k)
    {
        collect(paths[k], d->root, ms[k]);
        if (!single(paths[k])) legacy = false;
    }
    if (format)
    {
        c.out.arr(texts.size());
        for (const auto& m : ms)
        {
            c.out.arr(m.v.size());
            for (const jnode* v : m.v) expand(c.out, *v, format == 1);
        }
        return;
    }
    std::string out;
    if (texts.size() == 1)
    {
        if (legacy)
        {
            if (ms[0].v.empty()) return c.out.err(e_no_path);
            sj::write(out, *ms[0].v[0], st);
        }
        else
            write_list(out, ms[0].v, st, 0);
        return c.out.bulk(out);
    }
    // Several paths: an object of each path's answer, a path given twice answered once.
    if (legacy)
        for (const auto& m : ms)
            if (m.v.empty()) return c.out.err(e_no_path);
    out.push_back('{');
    bool first = true;
    for (size_t k = 0; k < texts.size(); ++k)
    {
        if (std::find(texts.begin(), texts.begin() + static_cast<long>(k), texts[k]) != texts.begin() + static_cast<long>(k))
            continue;
        if (!first) out.push_back(',');
        first = false;
        out.append(st.newline);
        indent_to(out, st, 1);
        sj::quote(out, texts[k]);
        out.push_back(':');
        out.append(st.space);
        if (legacy) sj::write_at(out, *ms[k].v[0], st, 1);
        else write_list(out, ms[k].v, st, 1);
    }
    out.append(st.newline);
    out.push_back('}');
    c.out.bulk(out);
}

void cmd_mget(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("json.mget");
    // A path that does not compile answers nothing for every key.
    jpath p;
    std::string perr;
    const bool valid = p.compile(c.a[c.n - 1], perr);
    c.out.arr(static_cast<size_t>(c.n - 2));
    std::string out;
    for (int k = 1; k < c.n - 1; ++k)
    {
        bool wrong = false;
        auto* d = static_cast<json_value*>(c.st.ext_find(c.a[k], ext_kind::json, wrong));
        if (!d || !valid)
        {
            c.out.null();
            continue;
        }
        matches m;
        collect(p, d->root, m);
        out.clear();
        if (single(p))
        {
            if (m.v.empty())
            {
                c.out.null();
                continue;
            }
            sj::write(out, *m.v[0]);
        }
        else
            write_list(out, m.v, sj::write_style{}, 0);
        c.out.bulk(out);
    }
}

// ─── JSON.DEL, JSON.FORGET ─────────────────────────────────────────────────

// Chains in document order, a value before what it holds.
bool chain_less(const chain_t& x, const chain_t& y)
{
    const size_t n = std::min(x.size(), y.size());
    for (size_t k = 0; k < n; ++k)
    {
        const bool xi = x[k].second >= 0, yi = y[k].second >= 0;
        if (xi != yi) return xi;
        if (xi)
        {
            if (x[k].second != y[k].second) return x[k].second < y[k].second;
        }
        else if (x[k].first != y[k].first)
            return x[k].first < y[k].first;
    }
    return x.size() < y.size();
}

bool chain_within(const chain_t& outer, const chain_t& inner)
{
    return outer.size() <= inner.size() && std::equal(outer.begin(), outer.end(), inner.begin());
}

// A document left an empty object or array by a deletion goes with its key, as RedisJSON's does.
bool emptied(const jnode& root)
{
    return (root.is_object() && root.o().empty()) || (root.is_array() && root.a().items.empty());
}

void cmd_del_as(ext_ctx& c, std::string_view name)
{
    if (c.n < 2) return c.out.arity(name);
    jpath p;
    if (!compile(c, c.n > 2 ? c.a[2] : std::string_view("."), p)) return;
    json_value* d = nullptr;
    if (!doc_at(c, c.a[1], d)) return;
    if (!d) return c.out.integer(0);
    if (p.is_root())
    {
        c.st.del(c.a[1]);
        c.out.integer(1);
        return changed(c, "json.del", c.a[1]);
    }
    std::vector<jhit> hits;
    p.find(d->root, hits, true);
    if (hits.empty()) return c.out.integer(0);
    // A value named twice, or within another named value, goes once with the outer one.
    std::vector<chain_t> chains;
    chains.reserve(hits.size());
    for (auto& h : hits) chains.push_back(std::move(h.chain));
    std::sort(chains.begin(), chains.end(), chain_less);
    std::vector<chain_t> kept;
    for (auto& ch : chains)
        if (kept.empty() || kept.back().size() == ch.size() || !chain_within(kept.back(), ch))
            kept.push_back(std::move(ch));
    if (kept.front().empty())
    {
        c.st.del(c.a[1]);
        c.out.integer(1);
        return changed(c, "json.del", c.a[1]);
    }
    // The last first, so an array's earlier items keep their places.
    c.st.ext_change(c.a[1], *d, [&](ext_object&) {
        for (auto it = kept.rbegin(); it != kept.rend(); ++it)
        {
            jnode* par = nullptr;
            size_t at = 0;
            jnode* x = resolve(d->root, *it, &par, &at);
            if (!x || !par) continue;
            size_t gone = sj::heap_bytes(*x);
            if (par->is_array())
            {
                gone += sizeof(jnode);
                par->a().items.erase(par->a().items.begin() + static_cast<long>(at));
            }
            else
            {
                gone += member_bytes(par->o().at(at).first);
                par->o().erase_at(at);
            }
            d->bytes -= std::min(d->bytes, gone);
        }
    });
    if (emptied(d->root)) c.st.del(c.a[1]);
    c.out.integer(static_cast<int64_t>(kept.size()));
    changed(c, "json.del", c.a[1]);
}

void cmd_del(ext_ctx& c) { cmd_del_as(c, "json.del"); }
void cmd_forget(ext_ctx& c) { cmd_del_as(c, "json.forget"); }

// ─── JSON.TYPE, JSON.STRLEN, JSON.OBJLEN, JSON.OBJKEYS, JSON.ARRLEN, JSON.RESP ─

void cmd_type(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("json.type");
    jpath p;
    if (!compile(c, c.n > 2 ? c.a[2] : std::string_view("."), p)) return;
    json_value* d = nullptr;
    if (!doc_at(c, c.a[1], d)) return;
    if (c.out.r3) c.out.arr(1);
    if (!d) return c.out.null();
    matches m;
    collect(p, d->root, m);
    if (single(p))
    {
        if (m.v.empty()) return c.out.null();
        return c.out.bulk(m.v[0]->type_name());
    }
    c.out.arr(m.v.size());
    for (const jnode* v : m.v) c.out.bulk(v->type_name());
}

// A read whose JSONPath form answers per value and whose legacy form answers the first: `each` writes one value's
// answer (false when it does not apply), `legacy_wrong` the legacy error for a value it does not apply to.
template <class F>
void per_value(ext_ctx& c, const char* name, std::string_view missing_jsonpath, std::string_view no_match_legacy,
               std::string_view legacy_wrong, F&& each, bool legacy_missing_nil = true)
{
    if (c.n < 2) return c.out.arity(name);
    jpath p;
    if (!compile(c, c.n > 2 ? c.a[2] : std::string_view("."), p)) return;
    json_value* d = nullptr;
    if (!doc_at(c, c.a[1], d)) return;
    if (!d)
    {
        if (single(p) && legacy_missing_nil) return c.out.null();
        return c.out.err(missing_jsonpath);
    }
    matches m;
    collect(p, d->root, m);
    if (single(p))
    {
        if (m.v.empty())
        {
            if (no_match_legacy.empty()) return c.out.null();
            return c.out.err(no_match_legacy);
        }
        std::string scratch;
        rw probe{ scratch, c.out.r3 };
        if (!each(probe, *m.v[0])) return c.out.err(legacy_wrong);
        c.out.b.append(scratch);
        return;
    }
    c.out.arr(m.v.size());
    for (const jnode* v : m.v)
        if (!each(c.out, *v)) c.out.null();
}

void cmd_strlen(ext_ctx& c)
{
    per_value(c, "json.strlen", e_no_key, e_no_path, "WRONGTYPE wrong type of path value - expected string",
              [](rw& o, const jnode& v) {
                  if (!v.is_string()) return false;
                  o.integer(static_cast<int64_t>(v.s().size()));
                  return true;
              });
}

void cmd_objlen(ext_ctx& c)
{
    per_value(c, "json.objlen", "ERR Path does not exist or not an object", "",
              "WRONGTYPE wrong type of path value - expected object", [](rw& o, const jnode& v) {
                  if (!v.is_object()) return false;
                  o.integer(static_cast<int64_t>(v.o().size()));
                  return true;
              });
}

void cmd_objkeys(ext_ctx& c)
{
    per_value(c, "json.objkeys", e_no_key, "", "ERR Path does not exist or not an object", [](rw& o, const jnode& v) {
        if (!v.is_object()) return false;
        o.arr(v.o().size());
        for (const auto& [k, x] : v.o()) o.bulk(k);
        return true;
    });
}

void cmd_arrlen(ext_ctx& c)
{
    per_value(c, "json.arrlen", e_no_key, e_no_path, e_not_array, [](rw& o, const jnode& v) {
        if (!v.is_array()) return false;
        o.integer(static_cast<int64_t>(v.a().items.size()));
        return true;
    });
}

void cmd_resp(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("json.resp");
    jpath p;
    if (!compile(c, c.n > 2 ? c.a[2] : std::string_view("."), p, true)) return;
    json_value* d = nullptr;
    if (!doc_at(c, c.a[1], d)) return;
    if (!d) return c.out.null();
    matches m;
    collect(p, d->root, m);
    if (single(p))
    {
        if (m.v.empty()) return c.out.err(e_no_path);
        return resp_of(c.out, *m.v[0]);
    }
    c.out.arr(m.v.size());
    for (const jnode* v : m.v) resp_of(c.out, *v);
}

// ─── JSON.ARRINDEX ─────────────────────────────────────────────────────────

void cmd_arrindex(ext_ctx& c)
{
    if (c.n < 4 || c.n > 6) return c.out.arity("json.arrindex");
    jpath p;
    if (!compile(c, c.a[2], p)) return;
    jnode needle;
    if (!read_json(c, c.a[3], needle, true)) return;
    int64_t start = 0, stop = 0;
    if ((c.n > 4 && !pi64(c.a[4], start)) || (c.n > 5 && !pi64(c.a[5], stop)))
        return c.out.err("Couldn't parse as integer");
    json_value* d = nullptr;
    if (!doc_at(c, c.a[1], d)) return;
    if (!d) return c.out.err(e_no_path);
    const auto index_of = [&](const jnode& v) -> int64_t {
        const auto& items = v.a().items;
        const int64_t len = static_cast<int64_t>(items.size());
        if (len == 0) return -1;
        int64_t from = start < 0 ? start + len : start;
        from = std::clamp<int64_t>(from, 0, len - 1);
        int64_t to = stop == 0 ? len : stop < 0 ? stop + len : stop;
        to = std::clamp<int64_t>(to, 0, len);
        for (int64_t k = from; k < to; ++k)
            if (sj::equal(items[static_cast<size_t>(k)], needle)) return k;
        return -1;
    };
    matches m;
    collect(p, d->root, m);
    if (single(p))
    {
        if (m.v.empty()) return c.out.err(e_no_path);
        if (!m.v[0]->is_array()) return c.out.err("WRONGTYPE wrong type of path value - expected array");
        return c.out.integer(index_of(*m.v[0]));
    }
    c.out.arr(m.v.size());
    for (const jnode* v : m.v)
    {
        if (v->is_array()) c.out.integer(index_of(*v));
        else c.out.null();
    }
}

// ─── edits answered per value ──────────────────────────────────────────────

// An edit of every value a path names, in order: `fn(value)` returns the value's answer written to `o`, false where
// it does not apply; the legacy form answers with the last value's answer, `legacy_err` where none applied.
template <class F>
void edit_each(ext_ctx& c, json_value& d, const jpath& p, std::string_view event, std::string_view legacy_err,
               F&& fn)
{
    std::vector<jhit> hits;
    p.find(d.root, hits, true);
    std::string scratch;
    std::vector<std::string> answers;
    std::vector<bool> applied;
    bool any = false;
    c.st.ext_change(c.a[1], d, [&](ext_object&) {
        for (auto& h : hits)
        {
            jnode* x = resolve(d.root, h.chain);
            scratch.clear();
            rw o{ scratch, c.out.r3 };
            bool ok = false;
            if (x)
            {
                jnode* par = nullptr;
                resolve(d.root, h.chain, &par);
                ok = fn(o, *x, par);
            }
            any = any || ok;
            applied.push_back(ok);
            answers.push_back(scratch);
        }
    });
    if (single(p))
    {
        size_t last = answers.size();
        for (size_t k = 0; k < answers.size(); ++k)
            if (applied[k]) last = k;
        if (last == answers.size()) return c.out.err(legacy_err);
        c.out.b.append(answers[last]);
    }
    else
    {
        c.out.arr(answers.size());
        for (size_t k = 0; k < answers.size(); ++k)
        {
            if (applied[k]) c.out.b.append(answers[k]);
            else c.out.null();
        }
    }
    if (any) changed(c, event, c.a[1]);
}

bool doc_for_edit(ext_ctx& c, json_value*& d)
{
    if (!doc_at(c, c.a[1], d)) return false;
    if (!d)
    {
        c.out.err(e_no_key);
        return false;
    }
    return true;
}

void cmd_arrappend(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("json.arrappend");
    jpath p;
    if (!compile(c, c.a[2], p)) return;
    std::vector<jnode> vals(static_cast<size_t>(c.n - 3));
    for (int k = 3; k < c.n; ++k)
        if (!read_json(c, c.a[k], vals[static_cast<size_t>(k - 3)], false)) return;
    json_value* d = nullptr;
    if (!doc_for_edit(c, d)) return;
    size_t growth = 0;
    for (const auto& v : vals) growth += sizeof(jnode) + sj::heap_bytes(v);
    if (!admit(c, c.a[1], growth)) return;
    edit_each(c, *d, p, "json.arrappend", e_not_array, [&](rw& o, jnode& x, jnode*) {
        if (!x.is_array()) return false;
        sj::unpin(x);
        for (const auto& v : vals)
        {
            x.a().items.push_back(v);
            d->bytes += sizeof(jnode) + sj::heap_bytes(v);
        }
        o.integer(static_cast<int64_t>(x.a().items.size()));
        return true;
    });
}

void cmd_arrinsert(ext_ctx& c)
{
    if (c.n < 5) return c.out.arity("json.arrinsert");
    jpath p;
    if (!compile(c, c.a[2], p)) return;
    int64_t index = 0;
    if (!pi64(c.a[3], index)) return c.out.err("Couldn't parse as integer");
    std::vector<jnode> vals(static_cast<size_t>(c.n - 4));
    for (int k = 4; k < c.n; ++k)
        if (!read_json(c, c.a[k], vals[static_cast<size_t>(k - 4)], false)) return;
    json_value* d = nullptr;
    if (!doc_for_edit(c, d)) return;
    // An index past either end refuses the whole command before anything changes.
    std::vector<jhit> hits;
    p.find(d->root, hits);
    for (const auto& h : hits)
    {
        if (!h.v->is_array()) continue;
        const int64_t len = static_cast<int64_t>(h.v->a().items.size());
        const int64_t at = index < 0 ? index + len : index;
        if (at < 0 || at > len) return c.out.err("ERR index out of bounds");
    }
    size_t growth = 0;
    for (const auto& v : vals) growth += sizeof(jnode) + sj::heap_bytes(v);
    if (!admit(c, c.a[1], growth)) return;
    edit_each(c, *d, p, "json.arrinsert", e_not_array, [&](rw& o, jnode& x, jnode*) {
        if (!x.is_array()) return false;
        sj::unpin(x);
        auto& items = x.a().items;
        const int64_t len = static_cast<int64_t>(items.size());
        const int64_t at = index < 0 ? index + len : index;
        items.insert(items.begin() + at, vals.begin(), vals.end());
        for (const auto& v : vals) d->bytes += sizeof(jnode) + sj::heap_bytes(v);
        o.integer(static_cast<int64_t>(items.size()));
        return true;
    });
}

void cmd_arrpop(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("json.arrpop");
    int at = 2;
    int format = 0;   // 0 strings, 1 expand1, 2 expand
    bool format_given = false;
    if (c.n >= 4 && ieq(c.a[2], "format"))
    {
        const std::string_view f = c.a[3];
        if (ieq(f, "strings")) format = 0;
        else if (ieq(f, "expand1")) format = 1;
        else if (ieq(f, "expand")) format = 2;
        else return c.out.err("ERR wrong reply format");
        if (!c.out.r3) return c.out.err(e_resp2);
        format_given = true;
        at = 4;
    }
    (void)format_given;
    jpath p;
    if (!compile(c, at < c.n ? c.a[at] : std::string_view("."), p)) return;
    if (format && single(p)) return c.out.err("Legacy paths are supported only with FORMAT STRINGS");
    int64_t index = -1;
    if (at + 1 < c.n && !pi64(c.a[at + 1], index)) index = -1;
    json_value* d = nullptr;
    if (!doc_for_edit(c, d)) return;
    std::vector<jhit> hits;
    p.find(d->root, hits, true);
    std::vector<int> kind;   // 0 not an array, 1 empty, 2 popped
    std::vector<jnode> popped;
    bool any = false;
    c.st.ext_change(c.a[1], *d, [&](ext_object&) {
        for (auto& h : hits)
        {
            jnode* x = resolve(d->root, h.chain);
            if (!x || !x->is_array())
            {
                kind.push_back(0);
                popped.emplace_back();
                continue;
            }
            auto& items = x->a().items;
            if (items.empty())
            {
                kind.push_back(1);
                popped.emplace_back();
                continue;
            }
            const int64_t len = static_cast<int64_t>(items.size());
            int64_t k = index < 0 ? index + len : index;
            k = std::clamp<int64_t>(k, 0, len - 1);
            popped.push_back(std::move(items[static_cast<size_t>(k)]));
            items.erase(items.begin() + k);
            d->bytes -= std::min(d->bytes, sizeof(jnode) + sj::heap_bytes(popped.back()));
            kind.push_back(2);
            any = true;
        }
    });
    std::string t;
    if (single(p))
    {
        size_t last = kind.size();
        for (size_t k = 0; k < kind.size(); ++k)
            if (kind[k] != 0) last = k;
        if (last == kind.size()) return c.out.err(e_not_array);
        if (kind[last] == 1) c.out.null();
        else
        {
            sj::write(t, popped[last]);
            c.out.bulk(t);
        }
    }
    else
    {
        c.out.arr(kind.size());
        for (size_t k = 0; k < kind.size(); ++k)
        {
            if (kind[k] != 2) c.out.null();
            else if (format) expand(c.out, popped[k], format == 1);
            else
            {
                t.clear();
                sj::write(t, popped[k]);
                c.out.bulk(t);
            }
        }
    }
    if (any) changed(c, "json.arrpop", c.a[1]);
}

void cmd_arrtrim(ext_ctx& c)
{
    if (c.n != 5) return c.out.arity("json.arrtrim");
    jpath p;
    if (!compile(c, c.a[2], p)) return;
    int64_t start = 0, stop = 0;
    if (!pi64(c.a[3], start) || !pi64(c.a[4], stop)) return c.out.err("Couldn't parse as integer");
    json_value* d = nullptr;
    if (!doc_for_edit(c, d)) return;
    edit_each(c, *d, p, "json.arrtrim", e_not_array, [&](rw& o, jnode& x, jnode*) {
        if (!x.is_array()) return false;
        auto& items = x.a().items;
        const int64_t len = static_cast<int64_t>(items.size());
        int64_t from = start < 0 ? std::max<int64_t>(start + len, 0) : start;
        int64_t to = stop < 0 ? std::max<int64_t>(stop + len, 0) : std::min(stop, len - 1);
        size_t gone = 0;
        if (from >= len || from > to)
        {
            for (const auto& v : items) gone += sizeof(jnode) + sj::heap_bytes(v);
            items.clear();
        }
        else
        {
            for (int64_t k = 0; k < len; ++k)
                if (k < from || k > to) gone += sizeof(jnode) + sj::heap_bytes(items[static_cast<size_t>(k)]);
            items.erase(items.begin() + to + 1, items.end());
            items.erase(items.begin(), items.begin() + from);
        }
        d->bytes -= std::min(d->bytes, gone);
        o.integer(static_cast<int64_t>(items.size()));
        return true;
    });
}

// ─── JSON.CLEAR, JSON.TOGGLE, JSON.STRAPPEND ───────────────────────────────

bool in_typed_array(const jnode* par)
{
    return par && par->is_array() && par->a().fp != jfloat::none;
}

// Containers emptied and numbers zeroed, one after another: a value an earlier one took with it, or a number of an
// array kept in a precision, stops the command there with what it did kept.
void cmd_clear(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("json.clear");
    jpath p;
    if (!compile(c, c.n > 2 ? c.a[2] : std::string_view("."), p)) return;
    json_value* d = nullptr;
    if (!doc_for_edit(c, d)) return;
    std::vector<jhit> hits;
    p.find(d->root, hits, true);
    int64_t count = 0;
    std::string_view err;
    c.st.ext_change(c.a[1], *d, [&](ext_object&) {
        for (auto& h : hits)
        {
            jnode* par = nullptr;
            jnode* x = resolve(d->root, h.chain, &par);
            if (!x)
            {
                err = e_no_path;
                return;
            }
            if (x->is_container() && (x->is_array() ? !x->a().items.empty() : !x->o().empty()))
            {
                d->bytes -= std::min(d->bytes, sj::heap_bytes(*x));
                if (x->is_array())
                {
                    x->a().items.clear();
                    x->a().fp = jfloat::none;
                }
                else
                    x->o().clear();
                d->bytes += sj::heap_bytes(*x);
                ++count;
            }
            else if (x->is_number())
            {
                if (in_typed_array(par))
                {
                    err = "ERR bad object type";
                    return;
                }
                if (x->num() == 0) continue;
                x->set_int(0);
                ++count;
            }
        }
    });
    if (!err.empty()) c.out.err(err);
    else c.out.integer(count);
    if (count) changed(c, "json.clear", c.a[1]);
}

void cmd_toggle(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("json.toggle");
    jpath p;
    if (!compile(c, c.a[2], p)) return;
    json_value* d = nullptr;
    if (!doc_for_edit(c, d)) return;
    edit_each(c, *d, p, "json.toggle", "ERR Path does not exist or not a bool", [&](rw& o, jnode& x, jnode*) {
        if (!x.is_bool()) return false;
        x.set_bool(!x.b());
        if (single(p)) o.bulk(x.b() ? "true" : "false");
        else o.integer(x.b() ? 1 : 0);
        return true;
    });
}

void cmd_strappend(ext_ctx& c)
{
    if (c.n < 3) return c.out.arity("json.strappend");
    // With one argument it is the value at the root; with more, the path and the value (the rest unread).
    const std::string_view text = c.n >= 4 ? c.a[2] : std::string_view(".");
    jpath p;
    if (!compile(c, text, p)) return;
    jnode v;
    if (!read_json(c, c.a[c.n >= 4 ? 3 : 2], v, true)) return;
    if (!v.is_string()) return c.out.err("WRONGTYPE wrong type of path value - expected string");
    json_value* d = nullptr;
    if (!doc_for_edit(c, d)) return;
    if (!admit(c, c.a[1], v.s().size())) return;
    edit_each(c, *d, p, "json.strappend", "ERR Path does not exist or not a string", [&](rw& o, jnode& x, jnode*) {
        if (!x.is_string()) return false;
        x.s().append(v.s());
        d->bytes += v.s().size();
        o.integer(static_cast<int64_t>(x.s().size()));
        return true;
    });
}

// ─── JSON.NUMINCRBY, JSON.NUMMULTBY, JSON.NUMPOWBY ─────────────────────────

enum class numop { incr, mult, pow };

// The result of `op` on a value and the argument; false with `err` when it overflows or is no number.
bool number_op(numop op, const jnode& x, const jnode& by, jnode& out, std::string_view& err)
{
    if (x.type() == jtype::integer && by.type() == jtype::integer)
    {
        const int64_t a = x.i(), b = by.i();
        int64_t r = 0;
        bool over = false;
        if (op == numop::incr) over = __builtin_add_overflow(a, b, &r);
        else if (op == numop::mult) over = __builtin_mul_overflow(a, b, &r);
        else if (b >= 0)
        {
            r = 1;
            int64_t base = a;
            uint64_t e = static_cast<uint64_t>(b);
            while (e && !over)
            {
                if (e & 1) over = __builtin_mul_overflow(r, base, &r);
                e >>= 1;
                if (e && !over) over = __builtin_mul_overflow(base, base, &base);
            }
        }
        else
            over = true;   // an integer to a negative power has no integer result
        if (over)
        {
            err = "ERR numeric overflow";
            return false;
        }
        out = jnode::integer(r);
        return true;
    }
    const double a = x.num(), b = by.num();
    const double f = op == numop::incr ? a + b : op == numop::mult ? a * b : std::pow(a, b);
    if (!std::isfinite(f))
    {
        err = "ERR result is not a number";
        return false;
    }
    out = jnode::real(f);
    return true;
}

// Each number changed in turn, an overflow stopping the command there with what it did kept, and a number of an array
// kept in a precision is held to it while it fits, the array made plain when it does not.
void num_command(ext_ctx& c, numop op, const char* name, std::string_view event)
{
    if (c.n != 4) return c.out.arity(name);
    jpath p;
    if (!compile(c, c.a[2], p)) return;
    jnode by;
    if (!read_json(c, c.a[3], by, true)) return;
    if (!by.is_number()) return c.out.err("bad input number");
    json_value* d = nullptr;
    if (!doc_for_edit(c, d)) return;
    std::vector<jhit> hits;
    p.find(d->root, hits, true);
    std::vector<jnode> results(hits.size());
    std::vector<bool> applies(hits.size(), false);
    std::string_view err;
    bool any = false;
    c.st.ext_change(c.a[1], *d, [&](ext_object&) {
        for (size_t k = 0; k < hits.size(); ++k)
        {
            jnode* par = nullptr;
            jnode* x = resolve(d->root, hits[k].chain, &par);
            if (!x || !x->is_number()) continue;
            jnode r;
            if (!number_op(op, *x, by, r, err)) return;
            if (in_typed_array(par))
            {
                double held = 0;
                if (sj::narrow(r.num(), par->a().fp, held)) r = jnode::real(held);
                else sj::unpin(*par);
            }
            *x = r;
            results[k] = std::move(r);
            applies[k] = true;
            any = true;
        }
    });
    if (!err.empty())
    {
        c.out.err(err);
        if (any) changed(c, event, c.a[1]);
        return;
    }
    const auto number_reply = [&](const jnode& v) {
        if (v.type() == jtype::integer) c.out.integer(v.i());
        else c.out.dbl(v.num());
    };
    // RESP3 answers every value whatever the path; RESP2's legacy path the last number.
    if (single(p) && !c.out.r3)
    {
        size_t last = hits.size();
        for (size_t k = 0; k < hits.size(); ++k)
            if (applies[k]) last = k;
        if (last == hits.size()) return c.out.err("ERR Path does not exist or does not contains a number");
        std::string t;
        sj::write(t, results[last]);
        c.out.bulk(t);
    }
    else if (c.out.r3)
    {
        c.out.arr(hits.size());
        for (size_t k = 0; k < hits.size(); ++k)
        {
            if (!applies[k]) c.out.null();
            else number_reply(results[k]);
        }
    }
    else
    {
        std::string t = "[";
        for (size_t k = 0; k < hits.size(); ++k)
        {
            if (k) t.push_back(',');
            if (!applies[k]) t.append("null");
            else sj::write(t, results[k]);
        }
        t.push_back(']');
        c.out.bulk(t);
    }
    if (any) changed(c, event, c.a[1]);
}

void cmd_numincrby(ext_ctx& c) { num_command(c, numop::incr, "json.numincrby", "json.numincrby"); }
void cmd_nummultby(ext_ctx& c) { num_command(c, numop::mult, "json.nummultby", "json.nummultby"); }
void cmd_numpowby(ext_ctx& c) { num_command(c, numop::pow, "json.numpowby", "json.numpowby"); }

// ─── JSON.MERGE ────────────────────────────────────────────────────────────

// RFC 7396: an object merged member by member, a null member removing its key, anything else replacing.
void merge_patch(jnode& target, const jnode& patch)
{
    if (!patch.is_object())
    {
        target = patch;
        return;
    }
    if (!target.is_object()) target = jnode::object();
    for (const auto& [k, v] : patch.o())
    {
        if (v.is_null())
        {
            target.o().erase(k);
            continue;
        }
        jnode* m = target.o().get(k);
        if (!m) m = &target.o().append(k, jnode());
        merge_patch(*m, v);
    }
}

void cmd_merge(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity("json.merge");
    int format = 0;
    for (int k = 4; k < c.n; ++k)
    {
        if (ieq(c.a[k], "format"))
        {
            if (k + 1 >= c.n) return c.out.arity("json.merge");
            const std::string_view t = c.a[++k];
            if (ieq(t, "string") || ieq(t, "json")) format = 0;
            else if (ieq(t, "bson")) format = 2;
            else return c.out.err("ERR wrong format");
        }
        else
            return c.out.syntax();
    }
    jpath p;
    if (!compile(c, c.a[2], p)) return;
    jnode v;
    if (format == 2 ? !read_bson(c, c.a[3], v) : !read_json(c, c.a[3], v, false)) return;
    json_value* d = nullptr;
    if (!doc_at(c, c.a[1], d)) return;
    if (!d)
    {
        if (!p.is_root()) return c.out.err(e_root);
        if (!c.st.ext_make(c.a[1], std::make_unique<json_value>(std::move(v))))
            return c.out.err(e_oom);
        c.out.ok();
        return changed(c, "json.merge", c.a[1]);
    }
    if (!admit(c, c.a[1], sj::heap_bytes(v))) return;
    std::vector<jhit> hits;
    p.find(d->root, hits, true);
    // A number of an array kept in a precision takes no patch.
    for (const auto& h : hits)
    {
        jnode* par = nullptr;
        resolve(d->root, h.chain, &par);
        if (in_typed_array(par)) return c.out.err("ERR bad object type");
    }
    if (hits.empty())
    {
        if (!p.is_static()) return c.out.err("ERR wrong static path");
        plan pl;
        if (!plan_set(p, d->root, pl)) return c.out.null();
        jnode stripped;
        merge_patch(stripped, v);
        c.st.ext_change(c.a[1], *d, [&](ext_object&) { apply_set(*d, pl, stripped); });
    }
    else
        c.st.ext_change(c.a[1], *d, [&](ext_object&) {
            for (const auto& h : hits)
            {
                jnode* x = resolve_edit(d->root, h.chain);
                if (x) merge_patch(*x, v);
            }
            d->recount();
        });
    c.out.ok();
    changed(c, "json.merge", c.a[1]);
}

// ─── JSON.DEBUG ────────────────────────────────────────────────────────────

// The bytes RedisJSON reports a value takes: an 8-byte slot, and on the heap what a value does not fit in it -- a
// string past 7 bytes, an integer past 61 bits or any float, an array's items (numbers alone packed as the narrowest
// type holding them all), an object's members (with a hash table from 9 on).
size_t round8(size_t n)
{
    return (n + 7) & ~static_cast<size_t>(7);
}

size_t string_heap(size_t len)
{
    return len <= 7 ? 0 : 8 + round8(len);
}

// The width of an array's packed numbers, 0 when they are not packed.
size_t packed_width(const sj::jarray& a)
{
    switch (a.fp)
    {
        case jfloat::bf16: case jfloat::f16: return 2;
        case jfloat::f32: return 4;
        case jfloat::f64: return 8;
        default: break;
    }
    bool ints = false, uints = false, reals = false;
    int64_t lo = 0, hi = 0;
    size_t fw = 2;
    for (const auto& x : a.items)
    {
        if (x.type() == jtype::integer)
        {
            if (!ints) lo = hi = x.i();
            ints = true;
            lo = std::min(lo, x.i());
            hi = std::max(hi, x.i());
        }
        else if (x.type() == jtype::uinteger)
            uints = true;
        else if (x.type() == jtype::real)
        {
            reals = true;
            double h = 0;
            if (fw == 2 && !(sj::narrow(x.d(), jfloat::f16, h) && h == x.d())) fw = 4;
            if (fw == 4 && !(sj::narrow(x.d(), jfloat::f32, h) && h == x.d())) fw = 8;
        }
        else
            return 0;
    }
    if (reals) return ints || uints ? 0 : fw;
    if (uints) return ints ? 0 : 8;
    if (lo >= INT8_MIN && hi <= INT8_MAX) return 1;
    if (lo >= INT16_MIN && hi <= INT16_MAX) return 2;
    if (lo >= INT32_MIN && hi <= INT32_MAX) return 4;
    return 8;
}

size_t heap_of(const jnode& v)
{
    switch (v.type())
    {
        case jtype::integer: return v.i() >= -(int64_t{1} << 60) && v.i() < (int64_t{1} << 60) ? 0 : 8;
        case jtype::uinteger:
        case jtype::real: return 8;
        case jtype::string: return string_heap(v.s().size());
        case jtype::array:
        {
            const auto& items = v.a().items;
            if (items.empty()) return 0;
            const size_t w = packed_width(v.a());
            const size_t width = w ? w : 8;
            size_t cap = width == 1 ? 8 : 4;
            while (cap < items.size()) cap *= 2;
            size_t n = 8 + round8(cap * width);
            if (!w)
                for (const auto& x : items) n += heap_of(x);
            return n;
        }
        case jtype::object:
        {
            const size_t count = v.o().size();
            if (count == 0) return 0;
            size_t n = 8 + 16 * count;
            if (count >= 9) n += round8((count + count / 4) * 4);
            for (const auto& [k, x] : v.o()) n += string_heap(k.size()) + heap_of(x);
            return n;
        }
        default: return 0;
    }
}

size_t memory_of(const jnode& v)
{
    return 8 + heap_of(v);
}

void cmd_debug(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("json.debug");
    if (ieq(c.a[1], "help"))
    {
        c.out.arr(2);
        c.out.bulk("MEMORY <key> [path] - reports memory usage");
        c.out.bulk("HELP                - this message");
        return;
    }
    if (!ieq(c.a[1], "memory")) return c.out.err("ERR unknown subcommand - try `JSON.DEBUG HELP`");
    if (c.n < 3) return c.out.arity("json.debug");
    jpath p;
    if (!compile(c, c.n > 3 ? c.a[3] : std::string_view("."), p)) return;
    bool wrong = false;
    auto* d = static_cast<json_value*>(c.st.ext_find(c.a[2], ext_kind::json, wrong));
    if (wrong) return c.out.err(e_wrong_type);
    if (!d)
    {
        if (single(p)) return c.out.integer(0);
        return c.out.arr(0);
    }
    matches m;
    collect(p, d->root, m);
    if (single(p))
    {
        if (m.v.empty()) return c.out.err(e_no_path);
        return c.out.integer(static_cast<int64_t>(memory_of(*m.v[0])));
    }
    c.out.arr(m.v.size());
    for (const jnode* v : m.v) c.out.integer(static_cast<int64_t>(memory_of(*v)));
}

const ext_cmd cmds[] = {
    {"json.arrappend", cmd_arrappend, xf_write},
    {"json.arrindex", cmd_arrindex, 0},
    {"json.arrinsert", cmd_arrinsert, xf_write},
    {"json.arrlen", cmd_arrlen, 0},
    {"json.arrpop", cmd_arrpop, xf_write},
    {"json.arrtrim", cmd_arrtrim, xf_write},
    {"json.clear", cmd_clear, xf_write},
    {"json.debug", cmd_debug, 0},
    {"json.del", cmd_del, xf_write},
    {"json.forget", cmd_forget, xf_write},
    {"json.get", cmd_get, 0},
    {"json.merge", cmd_merge, xf_write},
    {"json.mget", cmd_mget, 0},
    {"json.mset", cmd_mset, xf_write},
    {"json.numincrby", cmd_numincrby, xf_write},
    {"json.nummultby", cmd_nummultby, xf_write},
    {"json.numpowby", cmd_numpowby, xf_write},
    {"json.objkeys", cmd_objkeys, 0},
    {"json.objlen", cmd_objlen, 0},
    {"json.resp", cmd_resp, 0},
    {"json.set", cmd_set, xf_write},
    {"json.strappend", cmd_strappend, xf_write},
    {"json.strlen", cmd_strlen, 0},
    {"json.toggle", cmd_toggle, xf_write},
    {"json.type", cmd_type, 0},
};

}   // namespace

ext_family ext_family_json()
{
    return { cmds, std::size(cmds) };
}

std::unique_ptr<ext_object> ext_load_json(std::string_view blob)
{
    if (blob.empty() || blob[0] != 1) return nullptr;
    blob.remove_prefix(1);
    jnode root;
    if (!socketley::json::decode(blob, root) || !blob.empty()) return nullptr;
    return std::make_unique<json_value>(std::move(root));
}

// The document of a JSON key as C++ reads it (FT.* ON JSON): null when the key holds none.
const socketley::json::jnode* cache_json_document(const ext_object* o)
{
    if (!o || o->kind() != ext_kind::json) return nullptr;
    return &static_cast<const json_value*>(o)->root;
}
