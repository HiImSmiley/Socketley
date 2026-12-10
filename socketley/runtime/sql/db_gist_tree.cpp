#include "db_gist_tree.h"

#include <algorithm>
#include <limits>
#include <random>

#include "db_txn.h"

namespace socketley::sql::db::gist_tree
{

namespace
{

constexpr char tree_mark = 0x06;
constexpr char entry_mark = 'E', lock_mark = 'K', wide_mark = 'W';
constexpr size_t head_size = 9;
constexpr size_t max_entries = 32, max_bytes = 4000;

void put_varint(std::string& out, uint64_t n)
{
    while (n >= 0x80)
    {
        out += static_cast<char>((n & 0x7f) | 0x80);
        n >>= 7;
    }
    out += static_cast<char>(n);
}

bool get_varint(std::string_view in, size_t& at, uint64_t& n)
{
    n = 0;
    for (int shift = 0; shift < 64; shift += 7)
    {
        if (at >= in.size())
            return false;
        const auto b = static_cast<uint8_t>(in[at++]);
        n |= uint64_t{static_cast<uint8_t>(b & 0x7f)} << shift;
        if (!(b & 0x80))
            return true;
    }
    return false;
}

std::string id_bytes(uint64_t id)
{
    std::string s;
    for (int i = 7; i >= 0; --i)
        s += static_cast<char>(id >> (i * 8));
    return s;
}

std::string lock_of(uint64_t id)
{
    std::string k = node_key(id);
    k += lock_mark;
    return k;
}

std::string entry_key(uint64_t id, std::string_view table_key)
{
    std::string k = node_key(id);
    k += entry_mark;
    k += table_key;
    return k;
}

std::string wide_key(uint64_t id, uint64_t child, std::string_view table_key)
{
    std::string k = node_key(id);
    k += wide_mark;
    k += id_bytes(child);
    k += table_key;
    return k;
}

uint64_t wide_child(std::string_view key) { return child_of(key.substr(head_size + 1, 8)); }

// A new node's number, drawn at random so that writers share no counter.
uint64_t new_id()
{
    thread_local std::mt19937_64 g{std::random_device{}()};
    for (;;)
        if (const uint64_t v = g(); v > root_id && v != std::numeric_limits<uint64_t>::max())
            return v;
}

// A node's range as the tree's writer reads it: the newest state, its own changes in it.
struct reader : std::enable_shared_from_this<reader>
{
    std::shared_ptr<txn> t;
    std::unique_ptr<txn_cursor> cur;
    uint64_t id{0};
    std::string from, stop;   // the cursor keeps views of both; scan_newest reads past its bound, so the reader stops itself
    std::shared_ptr<node_view> v;
    std::function<void(db_error, std::shared_ptr<node_view>)> then;
    void go()
    {
        for (;;)
        {
            std::string_view k, row;
            const step st = cur->next(k, row);
            if (st == step::wait)
            {
                auto self = shared_from_this();
                cur->when_ready([self] { self->go(); });
                return;
            }
            if (st == step::error)
            {
                const db_error& re = t->read_error();
                return then(re.sqlstate.empty() ? db_error{"XX000", "a read failed"} : re, nullptr);
            }
            if (st != step::row || k >= std::string_view(stop))
                return then({}, std::move(v));
            if (!v->add(id, k, row))
                return then(db_error{"XX001", "a GiST node that does not decode"}, nullptr);
        }
    }
};

// `own`: a writer's descent, which counts a leaf's entries (node_view::count_only) and looks for its table key.
void read_node(const std::shared_ptr<txn>& t, tree_id index, uint64_t id,
               std::function<void(db_error, std::shared_ptr<node_view>)> then, const std::string* own = nullptr)
{
    auto r = std::make_shared<reader>();
    r->from = node_key(id);
    r->stop = node_stop(id);
    r->cur = t->scan_newest(index, r->from, r->stop);
    r->t = t;
    r->id = id;
    r->v = std::make_shared<node_view>();
    if (own)
    {
        r->v->count_only = true;
        r->v->own = *own;
    }
    r->then = std::move(then);
    r->go();
}

struct writer_state
{
    std::shared_ptr<txn> t;
    tree_id index{0};
    std::shared_ptr<const lua_class> c;
    std::string value, table_key;
    std::function<void(db_error)> done;
    // insert: the path from the root and each node of it as read; remove: the nodes still to look in.
    std::vector<uint64_t> ids;
    std::vector<std::shared_ptr<node_view>> views;
    bool fresh{false};   // the path's last node as read is the newest, nothing having run since (one shard writes it)
};

bool unite(const lua_class& c, const std::string& a, const std::string& b, std::string& out, db_error& err)
{
    arena ar;
    datum r{};
    if (!c.union_(value_of(a), value_of(b), ar, r, err))
        return false;
    out.assign(r.s.view());
    return true;
}

bool fold_union(const lua_class& c, const std::vector<std::string>& keys, std::string& out, db_error& err)
{
    out = keys.empty() ? std::string() : keys[0];
    for (size_t i = 1; i < keys.size(); ++i)
        if (!unite(c, out, keys[i], out, err))
            return false;
    return true;
}

// Whether `key` holds `value`: their union (`u`) is the key itself.
bool holds(const lua_class& c, const std::string& key, const std::string& value, bool& out, db_error& err,
           std::string& u)
{
    return unite(c, key, value, u, err) && c.same(value_of(key), value_of(u), out, err);
}

bool holds(const lua_class& c, const std::string& key, const std::string& value, bool& out, db_error& err)
{
    std::string u;
    return holds(c, key, value, out, err, u);
}

// Per key whether it goes right, by the class's picksplit; a side left empty is cut in halves, as gistSplitHalf does.
bool sides(const lua_class& c, const std::vector<std::string>& keys, std::vector<bool>& side, db_error& err)
{
    std::vector<datum> ks;
    ks.reserve(keys.size());
    for (const std::string& k : keys)
        ks.push_back(value_of(k));
    if (!c.picksplit(ks, side, err))
        return false;
    side.resize(keys.size());
    const size_t right = static_cast<size_t>(std::count(side.begin(), side.end(), true));
    if (right == 0 || right == side.size())
        for (size_t i = 0; i < side.size(); ++i)
            side[i] = i >= side.size() / 2;
    return true;
}

bool full(size_t count, size_t bytes) { return count > max_entries || (count > 2 && bytes > max_bytes); }

size_t inner_bytes(const node& n)
{
    size_t b = 0;
    for (const std::string& k : n.keys)
        b += k.size() + 12;
    return b;
}

// An inner node's row as a view holds it, with the node's own key for each child.
node row_of(const node_view& v)
{
    node n;
    n.leaf = false;
    for (const node_view::child& ch : v.children)
        if (ch.member)
        {
            n.keys.push_back(ch.keys.front());
            n.refs.push_back(id_bytes(ch.id));
        }
    return n;
}

db_error put_node(writer_state& s, uint64_t id, const node& n)
{
    std::string row;
    encode(n, row);
    return s.t->put(s.index, node_key(id), std::move(row));
}

void enter(std::shared_ptr<writer_state> s, uint64_t id);
void split_at(std::shared_ptr<writer_state> s, size_t level);

// A full node cut in two: a leaf's entries or an inner node's member children (their widenings folded into their
// keys) go half to a new node, and the root's both halves below it.  Held alone, the node's key in its parent narrows
// to what stays; beside inserts it stays as it was, as do the edges and entries they made, which this does not see.
void cut(std::shared_ptr<writer_state> s, size_t level, const node_view& v, const node_view* pv, bool alone)
{
    const lua_class& c = *s->c;
    db_error err;
    const uint64_t id = s->ids[level];
    std::vector<std::string> keys;
    std::vector<size_t> at;   // each key's entry or child in the view
    if (v.leaf)
        for (size_t i = 0; i < v.entries.size(); ++i)
        {
            keys.push_back(v.entries[i].second);
            at.push_back(i);
        }
    else
        for (size_t i = 0; i < v.children.size(); ++i)
            if (v.children[i].member)
            {
                keys.emplace_back();
                at.push_back(i);
                if (!fold_union(c, v.children[i].keys, keys.back(), err))
                    return s->done(err);
            }
    if (keys.size() < 2)
        return s->done({});
    std::vector<bool> side;
    if (!sides(c, keys, side, err))
        return s->done(err);
    // The widenings of member children are in their keys now; an edge to a child the row moved before stays.
    for (const std::string& k : v.widenings)
    {
        const uint64_t ch = wide_child(k);
        const auto it = std::find_if(v.children.begin(), v.children.end(),
                                     [ch](const node_view::child& x) { return x.id == ch; });
        if (it != v.children.end() && it->member)
            if (db_error e = s->t->erase(s->index, k); !e.sqlstate.empty())
                return s->done(e);
    }
    // One half into node `to`, its key the union of what it holds.
    auto half = [&](uint64_t to, bool right, std::string& key) -> bool {
        node n;
        n.leaf = v.leaf;
        std::vector<std::string> mine;
        for (size_t j = 0; j < keys.size(); ++j)
        {
            if (side[j] != right)
                continue;
            mine.push_back(keys[j]);
            const size_t i = at[j];
            if (!v.leaf)
            {
                n.keys.push_back(keys[j]);
                n.refs.push_back(id_bytes(v.children[i].id));
                continue;
            }
            const auto& [tk, value] = v.entries[i];
            if (to != id && i >= v.inline_count)
                err = s->t->erase(s->index, entry_key(id, tk));
            if (err.sqlstate.empty() && (to != id || i < v.inline_count))
                err = s->t->put(s->index, entry_key(to, tk), value);
            if (!err.sqlstate.empty())
                return false;
        }
        if (!fold_union(c, mine, key, err))
            return false;
        err = put_node(*s, to, n);
        return err.sqlstate.empty();
    };
    if (level == 0)
    {
        const uint64_t a = new_id(), b = new_id();
        std::string ka, kb;
        if (!half(a, false, ka) || !half(b, true, kb))
            return s->done(err);
        node root;
        root.leaf = false;
        root.keys = {ka, kb};
        root.refs = {id_bytes(a), id_bytes(b)};
        return s->done(put_node(*s, root_id, root));
    }
    const uint64_t q = new_id();
    std::string kl, kr;
    if (!half(id, false, kl) || !half(q, true, kr))
        return s->done(err);
    // What stays under the node narrows its key: the half kept and the edges to children moved before.
    if (alone)
        for (const node_view::child& ch : v.children)
            if (!ch.member)
                for (const std::string& k : ch.keys)
                    if (!unite(c, kl, k, kl, err))
                        return s->done(err);
    node p;
    p.leaf = false;
    bool found = false;
    for (const node_view::child& ch : pv->children)
    {
        if (!ch.member)
            continue;
        p.keys.push_back(ch.id == id && alone ? kl : ch.keys.front());
        p.refs.push_back(id_bytes(ch.id));
        if (ch.id != id)
            continue;
        found = true;
        p.keys.push_back(kr);
        p.refs.push_back(id_bytes(q));
    }
    if (!found)
        return s->done(db_error{"XX001", "a GiST node its parent does not hold"});
    const uint64_t parent = s->ids[level - 1];
    if (alone)
        for (const std::string& k : pv->widenings)
            if (wide_child(k) == id)
                if (db_error e = s->t->erase(s->index, k); !e.sqlstate.empty())
                    return s->done(e);
    if (db_error e = put_node(*s, parent, p); !e.sqlstate.empty())
        return s->done(e);
    if (full(p.keys.size(), inner_bytes(p)))
        return split_at(s, level - 1);
    s->done({});
}

// A split of the path's node at `level`, where nobody else writes its row or its parent's and no remove or other
// split goes through it.
void split_at(std::shared_ptr<writer_state> s, size_t level)
{
    const uint64_t id = s->ids[level];
    if ((level > 0 && !s->t->try_lock_key(s->index, node_key(s->ids[level - 1]), row_mode::update)) ||
        !s->t->try_lock_key(s->index, node_key(id), row_mode::update))
        return s->done({});
    const bool alone = s->t->try_lock_key(s->index, lock_of(id), row_mode::update);
    if (!alone && !s->t->try_lock_key(s->index, lock_of(id), row_mode::no_key_update))
        return s->done({});
    read_node(s->t, s->index, id, [s, level, alone](db_error e, std::shared_ptr<node_view> v) {
        if (!e.sqlstate.empty())
            return s->done(e);
        if (level == 0)
            return cut(s, level, *v, nullptr, alone);
        read_node(s->t, s->index, s->ids[level - 1], [s, level, v, alone](db_error e, std::shared_ptr<node_view> pv) {
            if (!e.sqlstate.empty())
                return s->done(e);
            cut(s, level, *v, pv.get(), alone);
        });
    });
}

void at_leaf(std::shared_ptr<writer_state> s)
{
    const node_view& v = *s->views.back();
    if (db_error e = s->t->put(s->index, entry_key(s->ids.back(), s->table_key), s->value); !e.sqlstate.empty())
        return s->done(e);
    size_t count = v.entry_count, bytes = v.entry_bytes;
    if (!v.has_own)
    {
        ++count;
        bytes += s->table_key.size() + s->value.size() + 4;
    }
    if (full(count, bytes))
        return split_at(s, s->ids.size() - 1);
    s->done({});
}

// The path goes on to child `i` of its last node, held in key share mode: where no key of an edge to it holds the
// value, its key widened to it in the node's row where nobody else writes it, else by an edge of this entry's own.
void widen(std::shared_ptr<writer_state> s, size_t i)
{
    const lua_class& c = *s->c;
    db_error err;
    const uint64_t parent = s->ids.back(), child = s->views.back()->children[i].id;
    std::string widened;   // the member key's union with the value
    for (const std::string& k : s->views.back()->children[i].keys)
    {
        bool in = false;
        std::string u;
        if (!holds(c, k, s->value, in, err, u))
            return s->done(err);
        if (in)
            return enter(s, child);
        if (widened.empty())
            widened = std::move(u);
    }
    if (!s->t->try_lock_key(s->index, node_key(parent), row_mode::update))
    {
        if (db_error e = s->t->put(s->index, wide_key(parent, child, s->table_key), s->value); !e.sqlstate.empty())
            return s->done(e);
        return enter(s, child);
    }
    // Read in this same turn, the row is what nobody else can have changed since.
    if (s->fresh)
    {
        node n = row_of(*s->views.back());
        n.keys[static_cast<size_t>(std::find(n.refs.begin(), n.refs.end(), id_bytes(child)) - n.refs.begin())] =
            std::move(widened);
        if (db_error pe = put_node(*s, parent, n); !pe.sqlstate.empty())
            return s->done(pe);
        return enter(s, child);
    }
    // The row as it is now, which nobody else writes from here on.
    read_node(s->t, s->index, parent, [s, parent, child](db_error e, std::shared_ptr<node_view> v) {
        if (!e.sqlstate.empty())
            return s->done(e);
        node n = row_of(*v);
        const auto at = std::find(n.refs.begin(), n.refs.end(), id_bytes(child));
        // A split moved the child meanwhile: an edge of this entry's own leads to it.
        if (at == n.refs.end())
        {
            if (db_error pe = s->t->put(s->index, wide_key(parent, child, s->table_key), s->value); !pe.sqlstate.empty())
                return s->done(pe);
            return enter(s, child);
        }
        std::string& k = n.keys[static_cast<size_t>(at - n.refs.begin())];
        if (!unite(*s->c, k, s->value, k, e))
            return s->done(e);
        if (db_error pe = put_node(*s, parent, n); !pe.sqlstate.empty())
            return s->done(pe);
        enter(s, child);
    });
}

// The child of the least penalty whose node nobody splits now; the best one, waited for, when every one is split.
void choose(std::shared_ptr<writer_state> s)
{
    const lua_class& c = *s->c;
    const node_view& v = *s->views.back();
    db_error err;
    std::vector<std::pair<double, size_t>> order;
    order.reserve(v.children.size());
    for (size_t i = 0; i < v.children.size(); ++i)
    {
        if (!v.children[i].member)
            continue;
        double p = 0;
        if (!c.penalty(value_of(v.children[i].keys.front()), value_of(s->value), p, err))
            return s->done(err);
        order.emplace_back(p, i);
    }
    if (order.empty())
        return s->done(db_error{"XX001", "a GiST inner node without children"});
    std::stable_sort(order.begin(), order.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    for (const auto& [p, i] : order)
        if (s->t->try_lock_key(s->index, lock_of(v.children[i].id), row_mode::key_share))
            return widen(s, i);
    const size_t best = order.front().second;
    s->t->lock_key(s->index, lock_of(v.children[best].id), row_mode::key_share, [s, best](db_error e) {
        if (!e.sqlstate.empty())
            return s->done(e);
        s->fresh = false;
        widen(s, best);
    });
}

// A node of the path, held in key share mode, read and gone into.
void enter(std::shared_ptr<writer_state> s, uint64_t id)
{
    auto now = std::make_shared<bool>(true);
    read_node(s->t, s->index, id, [s, id, now](db_error e, std::shared_ptr<node_view> v) {
        if (!e.sqlstate.empty())
            return s->done(e);
        s->fresh = *now;
        s->ids.push_back(id);
        s->views.push_back(std::move(v));
        if (s->views.back()->leaf)
            return at_leaf(s);
        choose(s);
    }, &s->table_key);
    *now = false;
}

// A leaf's entry its row holds itself (as rows before entries of their own kept them) taken out of the row.
void drop_inline(std::shared_ptr<writer_state> s, uint64_t id)
{
    s->t->lock_key(s->index, node_key(id), row_mode::update, [s, id](db_error e) {
        if (!e.sqlstate.empty())
            return s->done(e);
        read_node(s->t, s->index, id, [s, id](db_error e, std::shared_ptr<node_view> v) {
            if (!e.sqlstate.empty())
                return s->done(e);
            node n;
            for (size_t i = 0; i < v->inline_count; ++i)
                if (v->entries[i].first != s->table_key)
                {
                    n.keys.push_back(v->entries[i].second);
                    n.refs.push_back(v->entries[i].first);
                }
            s->done(put_node(*s, id, n));
        });
    });
}

// A delete: the nodes an edge whose key holds the value leads to, each held in share mode before it is read, until the
// row's entry is found.
void search_entry(std::shared_ptr<writer_state> s, std::shared_ptr<std::vector<uint64_t>> seen)
{
    if (s->ids.empty())
        return s->done({});
    const uint64_t id = s->ids.back();
    s->ids.pop_back();
    if (std::find(seen->begin(), seen->end(), id) != seen->end())
        return search_entry(s, std::move(seen));
    seen->push_back(id);
    s->t->lock_key(s->index, lock_of(id), row_mode::share, [s, id, seen](db_error e) {
        if (!e.sqlstate.empty())
            return s->done(e);
        read_node(s->t, s->index, id, [s, id, seen](db_error e, std::shared_ptr<node_view> v) {
            if (!e.sqlstate.empty())
                return s->done(e);
            for (size_t i = 0; i < v->entries.size(); ++i)
                if (v->entries[i].first == s->table_key)
                {
                    if (i < v->inline_count)
                        return drop_inline(s, id);
                    return s->done(s->t->erase(s->index, entry_key(id, s->table_key)));
                }
            for (size_t i = v->children.size(); i-- > 0;)
                for (const std::string& k : v->children[i].keys)
                {
                    bool in = false;
                    db_error err;
                    if (!holds(*s->c, k, s->value, in, err))
                        return s->done(err);
                    if (in)
                    {
                        s->ids.push_back(v->children[i].id);
                        break;
                    }
                }
            search_entry(s, seen);
        });
    });
}

std::shared_ptr<writer_state> writer(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c,
                                     std::string value, std::string table_key, std::function<void(db_error)> done)
{
    auto s = std::make_shared<writer_state>();
    s->t = std::move(t);
    s->index = index;
    s->c = std::move(c);
    s->value = std::move(value);
    s->table_key = std::move(table_key);
    s->done = std::move(done);
    return s;
}

}   // namespace

std::string node_key(uint64_t id) { return std::string(1, tree_mark) + id_bytes(id); }

std::string node_stop(uint64_t id) { return id == std::numeric_limits<uint64_t>::max() ? std::string(1, tree_mark + 1) : node_key(id + 1); }

uint64_t child_of(std::string_view ref)
{
    uint64_t id = 0;
    for (size_t i = 0; i < 8 && i < ref.size(); ++i)
        id = id << 8 | static_cast<uint8_t>(ref[i]);
    return id;
}

bool node_view::add(uint64_t, std::string_view key, std::string_view row)
{
    if (key.size() == head_size)
    {
        node n;
        if (!decode(row, n))
            return false;
        exists = true;
        leaf = n.leaf;
        if (leaf)
        {
            for (size_t i = 0; i < n.keys.size(); ++i)
                tally(n.refs[i], n.keys[i]);
            if (!count_only)
                for (size_t i = 0; i < n.keys.size(); ++i)
                    entries.emplace_back(std::move(n.refs[i]), std::move(n.keys[i]));
            inline_count = n.keys.size();
        }
        else
            for (size_t i = 0; i < n.keys.size(); ++i)
                children.push_back({child_of(n.refs[i]), {std::move(n.keys[i])}});
        return true;
    }
    if (key.size() > head_size && key[head_size] == entry_mark)
    {
        tally(key.substr(head_size + 1), row);
        if (!count_only)
            entries.emplace_back(key.substr(head_size + 1), row);
        return true;
    }
    if (key.size() >= head_size + 9 && key[head_size] == wide_mark)
    {
        widenings.emplace_back(key);
        const uint64_t c = wide_child(key);
        const auto at = std::find_if(children.rbegin(), children.rend(), [c](const child& ch) { return ch.id == c; });
        if (at != children.rend())
            at->keys.emplace_back(row);
        else
            children.push_back({c, {std::string(row)}, false});
    }
    return true;
}

bool decode(std::string_view row, node& out)
{
    out = node{};
    if (row.empty())
        return false;
    out.leaf = row[0] != 0;
    size_t at = 1;
    uint64_t n = 0;
    if (!get_varint(row, at, n) || n > row.size())
        return false;
    out.keys.reserve(n);
    out.refs.reserve(n);
    for (uint64_t i = 0; i < n; ++i)
    {
        uint64_t kl = 0, rl = 0;
        if (!get_varint(row, at, kl) || at + kl > row.size())
            return false;
        out.keys.emplace_back(row.substr(at, kl));
        at += kl;
        if (!get_varint(row, at, rl) || at + rl > row.size())
            return false;
        out.refs.emplace_back(row.substr(at, rl));
        at += rl;
    }
    return at == row.size();
}

void encode(const node& n, std::string& out)
{
    out.clear();
    out += static_cast<char>(n.leaf ? 1 : 0);
    put_varint(out, n.keys.size());
    for (size_t i = 0; i < n.keys.size(); ++i)
    {
        put_varint(out, n.keys[i].size());
        out += n.keys[i];
        put_varint(out, n.refs[i].size());
        out += n.refs[i];
    }
}

std::shared_ptr<const lua_class> class_of(type_oid t)
{
    const auto h = base_type_of(t);
    return h ? h->gist : nullptr;
}

namespace
{

struct walk_state
{
    std::shared_ptr<txn> t;
    tree_id index{0};
    std::function<bool(const std::string&, db_error&)> follow;
    std::function<bool(std::string_view, std::string_view, db_error&)> visit;
    std::function<void(db_error)> done;
    std::vector<uint64_t> todo{root_id}, seen;
    bool finished{false}, in_call{false}, came{false};
    // One node read: its entries visited, the children to go on to kept; false once the walk ended.
    bool take(const node_view& v)
    {
        db_error e;
        for (const auto& [tk, value] : v.entries)
            if (!visit(tk, value, e))
                return end(e);
        for (const node_view::child& ch : v.children)
            for (const std::string& k : ch.keys)
            {
                const bool keep = follow(k, e);
                if (!e.sqlstate.empty())
                    return end(e);
                if (keep)
                {
                    todo.push_back(ch.id);
                    break;
                }
            }
        return true;
    }
    bool end(db_error e)
    {
        finished = true;
        done(std::move(e));
        return false;
    }
};

// Node after node, in this loop while the reads answer at once, so a wide walk takes no stack.
void walk_on(std::shared_ptr<walk_state> w)
{
    while (!w->todo.empty())
    {
        const uint64_t id = w->todo.back();
        w->todo.pop_back();
        if (std::find(w->seen.begin(), w->seen.end(), id) != w->seen.end())
            continue;
        w->seen.push_back(id);
        w->in_call = true;
        w->came = false;
        read_node(w->t, w->index, id, [w](db_error e, std::shared_ptr<node_view> v) {
            if (w->finished)
                return;
            if (!e.sqlstate.empty())
            {
                w->end(e);
                return;
            }
            if (!w->take(*v))
                return;
            if (w->in_call)
            {
                w->came = true;
                return;
            }
            walk_on(w);
        });
        w->in_call = false;
        if (w->finished || !w->came)
            return;
    }
    w->end({});
}

}   // namespace

void walk(std::shared_ptr<txn> t, tree_id index, std::function<bool(const std::string& key, db_error& err)> follow,
          std::function<bool(std::string_view table_key, std::string_view value, db_error& err)> visit,
          std::function<void(db_error)> done)
{
    auto w = std::make_shared<walk_state>();
    w->t = std::move(t);
    w->index = index;
    w->follow = std::move(follow);
    w->visit = std::move(visit);
    w->done = std::move(done);
    walk_on(w);
}

void insert(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c, std::string value,
            std::string table_key, std::function<void(db_error)> done)
{
    auto s = writer(std::move(t), index, std::move(c), std::move(value), std::move(table_key), std::move(done));
    s->t->lock_key(index, lock_of(root_id), row_mode::key_share, [s](db_error e) {
        if (!e.sqlstate.empty())
            return s->done(e);
        enter(s, root_id);
    });
}

void remove(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c, std::string value,
            std::string table_key, std::function<void(db_error)> done)
{
    auto s = writer(std::move(t), index, std::move(c), std::move(value), std::move(table_key), std::move(done));
    s->ids = {root_id};
    search_entry(s, std::make_shared<std::vector<uint64_t>>());
}

}   // namespace socketley::sql::db::gist_tree
