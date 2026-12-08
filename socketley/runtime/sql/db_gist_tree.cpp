#include "db_gist_tree.h"

#include <optional>

#include "db_txn.h"

namespace socketley::sql::db::gist_tree
{

namespace
{

constexpr char tree_mark = 0x06;
constexpr size_t max_entries = 32, max_bytes = 4000;
// The lock every writer of the tree takes, past every node's key.
const std::string tree_lock = std::string(1, static_cast<char>(0xFE)) + tree_mark;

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

size_t node_bytes(const node& n)
{
    size_t b = 0;
    for (size_t i = 0; i < n.keys.size(); ++i)
        b += n.keys[i].size() + n.refs[i].size() + 4;
    return b;
}

// One row of the newest state, as the tree's writer reads it under its lock.
struct reader : std::enable_shared_from_this<reader>
{
    std::shared_ptr<txn> t;
    std::unique_ptr<txn_cursor> cur;
    std::string key;
    std::function<void(db_error, std::optional<std::string>)> then;
    void go()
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
            return then(re.sqlstate.empty() ? db_error{"XX000", "a read failed"} : re, std::nullopt);
        }
        if (st == step::row && k == key)
            return then({}, std::string(row));
        then({}, std::nullopt);
    }
};

void read_row(std::shared_ptr<txn> t, tree_id index, std::string key,
              std::function<void(db_error, std::optional<std::string>)> then)
{
    auto r = std::make_shared<reader>();
    r->cur = t->scan_newest(index, key, key + '\0');
    r->t = std::move(t);
    r->key = std::move(key);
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
    // insert: the path from the root, each node's entry taken down; remove: the nodes still to look in.
    std::vector<uint64_t> ids;
    std::vector<node> nodes;
    std::vector<size_t> taken;
    std::vector<bool> dirty;
    uint64_t next_id{0};
};

bool fold_union(const lua_class& c, const std::vector<std::string>& keys, std::string& out, db_error& err)
{
    out = keys.empty() ? std::string() : keys[0];
    for (size_t i = 1; i < keys.size(); ++i)
    {
        arena a;
        datum r{};
        if (!c.union_(value_of(out), value_of(keys[i]), a, r, err))
            return false;
        out.assign(r.s.view());
    }
    return true;
}

// A full node cut in two by the class's picksplit: its own entries stay in `n`, the others go to `right`.
bool split(const lua_class& c, node& n, node& right, db_error& err)
{
    std::vector<datum> ks;
    for (const std::string& k : n.keys)
        ks.push_back(value_of(k));
    std::vector<bool> side;
    if (!c.picksplit(ks, side, err))
        return false;
    size_t on_right = 0;
    for (const bool b : side)
        on_right += b;
    // A split that leaves a side empty is cut in halves, as gistSplitHalf does.
    if (on_right == 0 || on_right == side.size())
        for (size_t i = 0; i < side.size(); ++i)
            side[i] = i >= side.size() / 2;
    node left;
    left.leaf = right.leaf = n.leaf;
    for (size_t i = 0; i < n.keys.size(); ++i)
    {
        node& to = side[i] ? right : left;
        to.keys.push_back(std::move(n.keys[i]));
        to.refs.push_back(std::move(n.refs[i]));
    }
    n = std::move(left);
    return true;
}

bool full(const node& n) { return n.keys.size() > max_entries || (n.keys.size() > 2 && node_bytes(n) > max_bytes); }

void write_all(std::shared_ptr<writer_state> s)
{
    for (size_t i = 0; i < s->ids.size(); ++i)
        if (s->dirty[i])
        {
            std::string row;
            encode(s->nodes[i], row);
            if (db_error e = s->t->put(s->index, node_key(s->ids[i]), std::move(row)); !e.sqlstate.empty())
                return s->done(e);
        }
    s->done({});
}

void finish_insert(std::shared_ptr<writer_state> s)
{
    const lua_class& c = *s->c;
    db_error err;
    s->nodes.back().keys.push_back(s->value);
    s->nodes.back().refs.push_back(s->table_key);
    s->dirty.back() = true;
    bool meta = false;
    // Up the path while a node is full: its right half a new node, its parent's entry for it narrowed.
    for (size_t level = s->nodes.size(); level-- > 0;)
    {
        if (!full(s->nodes[level]))
            break;
        node right;
        if (!split(c, s->nodes[level], right, err))
            return s->done(err);
        std::string lu, ru;
        if (!fold_union(c, s->nodes[level].keys, lu, err) || !fold_union(c, right.keys, ru, err))
            return s->done(err);
        const uint64_t rid = s->next_id++;
        meta = true;
        if (level == 0)
        {
            // The root keeps its number: its two halves move below it.
            const uint64_t lid = s->next_id++;
            node root;
            root.leaf = false;
            root.keys = {lu, ru};
            root.refs = {id_bytes(lid), id_bytes(rid)};
            s->ids.push_back(lid);
            node old = std::move(s->nodes[0]);
            s->nodes.push_back(std::move(old));
            s->dirty.push_back(true);
            s->nodes[0] = std::move(root);
            s->dirty[0] = true;
        }
        else
        {
            node& parent = s->nodes[level - 1];
            const size_t at = s->taken[level - 1];
            parent.keys[at] = lu;
            parent.keys.insert(parent.keys.begin() + static_cast<std::ptrdiff_t>(at + 1), ru);
            parent.refs.insert(parent.refs.begin() + static_cast<std::ptrdiff_t>(at + 1), id_bytes(rid));
            s->dirty[level - 1] = true;
        }
        s->ids.push_back(rid);
        s->nodes.push_back(std::move(right));
        s->dirty.push_back(true);
    }
    if (meta)
        if (db_error e = s->t->put(s->index, node_key(0), id_bytes(s->next_id)); !e.sqlstate.empty())
            return s->done(e);
    write_all(s);
}

// The path down from the last node read: the entry whose key the value widens least, widened.
void descend(std::shared_ptr<writer_state> s)
{
    const lua_class& c = *s->c;
    node& n = s->nodes.back();
    if (n.leaf || n.keys.empty())
        return finish_insert(s);
    db_error err;
    size_t best = 0;
    double least = 0;
    for (size_t i = 0; i < n.keys.size(); ++i)
    {
        double p = 0;
        if (!c.penalty(value_of(n.keys[i]), value_of(s->value), p, err))
            return s->done(err);
        if (i == 0 || p < least)
            best = i, least = p;
    }
    arena a;
    datum u{};
    bool same = false;
    if (!c.union_(value_of(n.keys[best]), value_of(s->value), a, u, err) ||
        !c.same(value_of(n.keys[best]), u, same, err))
        return s->done(err);
    if (!same)
    {
        n.keys[best].assign(u.s.view());
        s->dirty.back() = true;
    }
    s->taken.back() = best;
    const uint64_t child = child_of(n.refs[best]);
    read_row(s->t, s->index, node_key(child), [s, child](db_error e, std::optional<std::string> row) {
        if (!e.sqlstate.empty())
            return s->done(e);
        node m;
        if (!row || !decode(*row, m))
            return s->done(db_error{"XX001", "a GiST node that does not decode"});
        s->ids.push_back(child);
        s->nodes.push_back(std::move(m));
        s->taken.push_back(0);
        s->dirty.push_back(false);
        descend(s);
    });
}

// A delete: the nodes whose key holds the value (its union with it is the same key), until the row's entry is found.
void search_entry(std::shared_ptr<writer_state> s)
{
    if (s->ids.empty())
        return s->done({});
    const uint64_t id = s->ids.back();
    s->ids.pop_back();
    read_row(s->t, s->index, node_key(id), [s, id](db_error e, std::optional<std::string> row) {
        if (!e.sqlstate.empty())
            return s->done(e);
        node n;
        if (!row)
            return search_entry(s);
        if (!decode(*row, n))
            return s->done(db_error{"XX001", "a GiST node that does not decode"});
        const lua_class& c = *s->c;
        db_error err;
        if (n.leaf)
        {
            for (size_t i = 0; i < n.keys.size(); ++i)
                if (n.refs[i] == s->table_key)
                {
                    n.keys.erase(n.keys.begin() + static_cast<std::ptrdiff_t>(i));
                    n.refs.erase(n.refs.begin() + static_cast<std::ptrdiff_t>(i));
                    std::string out;
                    encode(n, out);
                    return s->done(s->t->put(s->index, node_key(id), std::move(out)));
                }
            return search_entry(s);
        }
        for (size_t i = n.keys.size(); i-- > 0;)
        {
            arena a;
            datum u{};
            bool same = false;
            if (!c.union_(value_of(n.keys[i]), value_of(s->value), a, u, err) ||
                !c.same(value_of(n.keys[i]), u, same, err))
                return s->done(err);
            if (same)
                s->ids.push_back(child_of(n.refs[i]));
        }
        search_entry(s);
    });
}

}   // namespace

std::string node_key(uint64_t id) { return std::string(1, tree_mark) + id_bytes(id); }

uint64_t child_of(std::string_view ref)
{
    uint64_t id = 0;
    for (size_t i = 0; i < 8 && i < ref.size(); ++i)
        id = id << 8 | static_cast<uint8_t>(ref[i]);
    return id;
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

void insert(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c, std::string value,
            std::string table_key, std::function<void(db_error)> done)
{
    auto s = std::make_shared<writer_state>();
    s->t = t;
    s->index = index;
    s->c = std::move(c);
    s->value = std::move(value);
    s->table_key = std::move(table_key);
    s->done = std::move(done);
    t->lock_key(index, tree_lock, row_mode::update, [s](db_error e) {
        if (!e.sqlstate.empty())
            return s->done(e);
        read_row(s->t, s->index, node_key(0), [s](db_error e, std::optional<std::string> meta) {
            if (!e.sqlstate.empty())
                return s->done(e);
            s->next_id = meta ? child_of(*meta) : root_id + 1;
            read_row(s->t, s->index, node_key(root_id), [s](db_error e, std::optional<std::string> row) {
                if (!e.sqlstate.empty())
                    return s->done(e);
                node root;
                if (row && !decode(*row, root))
                    return s->done(db_error{"XX001", "a GiST node that does not decode"});
                s->ids = {root_id};
                s->nodes.push_back(std::move(root));
                s->taken = {0};
                s->dirty = {!row};
                descend(s);
            });
        });
    });
}

void remove(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c, std::string value,
            std::string table_key, std::function<void(db_error)> done)
{
    auto s = std::make_shared<writer_state>();
    s->t = t;
    s->index = index;
    s->c = std::move(c);
    s->value = std::move(value);
    s->table_key = std::move(table_key);
    s->done = std::move(done);
    t->lock_key(index, tree_lock, row_mode::update, [s](db_error e) {
        if (!e.sqlstate.empty())
            return s->done(e);
        s->ids = {root_id};
        search_entry(s);
    });
}

}   // namespace socketley::sql::db::gist_tree
