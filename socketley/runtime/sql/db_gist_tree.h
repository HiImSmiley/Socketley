#pragma once
// A GiST tree for an operator class in Lua (plan sqlext_P58 6.4): nodes as rows of the index's B+-tree under 0x06 and
// their number, an inner node's row holding its children's keys (values of the type) and numbers.  Beside a node's
// row, under its number: each entry as a row of its own (E, the table key; the value), and each widening of a child's
// key that a writer could not write into the row (W, the child, the table key; the value), an edge to the child of its
// own, so writers of one index change no row together.  Each value is held, on every level, by one key of an edge to
// the node below.  Writers hold the nodes they go through (K) to their end: an insert in key share mode, a remove in
// share mode; a split takes its node in update mode where nobody else holds it and narrows its key then, else in no
// key update mode beside inserts (whose entries it does not see and leaves in place) and keeps the key; where neither
// is free the split is left to a later insert.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "db_store.h"
#include "db_types.h"

namespace socketley::sql::db
{
class txn;
}

namespace socketley::sql::db::gist_tree
{

using lua_class = base_type_hooks::gist_class;

constexpr uint64_t root_id = 1;

struct node
{
    bool leaf{true};
    std::vector<std::string> keys;
    std::vector<std::string> refs;   // a leaf's table keys, an inner node's children's numbers (8 bytes)
};

std::string node_key(uint64_t id);
bool decode(std::string_view row, node& out);
void encode(const node& n, std::string& out);
uint64_t child_of(std::string_view ref);
inline datum value_of(std::string_view bytes)
{
    datum d{};
    d.s = bytes_view{bytes.data(), static_cast<uint32_t>(bytes.size())};
    return d;
}

// A node's keys, from node_key(id) to node_stop(id): its row, its entries and the widenings of its children's keys.
std::string node_stop(uint64_t id);
struct node_view
{
    bool exists{false};   // the node's row was read; a root without one is an empty leaf
    bool leaf{true};
    struct child
    {
        uint64_t id{0};
        std::vector<std::string> keys;   // the row's key for it (a member), then each widening beside it
        bool member{true};               // false: only widenings lead to it, the row moved it to a node of its own
    };
    std::vector<child> children;
    std::vector<std::pair<std::string, std::string>> entries;   // its table keys and values (an inner node's: of
                                                                 // inserts its leaf's split did not see)
    size_t inline_count{0};                                      // of them, those a leaf's row holds itself
    std::vector<std::string> widenings;                          // the keys of the widening rows
    // A writer's descent counts a leaf's entries instead of keeping them: their number, their bytes as full() weighs
    // them, and whether `own` is among them.
    bool count_only{false};
    std::string_view own;
    size_t entry_count{0}, entry_bytes{0};
    bool has_own{false};
    void tally(std::string_view table_key, std::string_view value)
    {
        ++entry_count;
        entry_bytes += table_key.size() + value.size() + 4;
        has_own = has_own || (count_only && table_key == own);
    }
    // One row of the range, in key order; false for one that does not decode.
    bool add(uint64_t id, std::string_view key, std::string_view row);
};

// The class of a type's default GiST class in Lua; null for none.
std::shared_ptr<const lua_class> class_of(type_oid t);

// The newest state's entries, from the root down the edges whose key `follow` keeps, each node once: `visit` per entry
// (false stops the walk), then `done`; an error of either ends it.
void walk(std::shared_ptr<txn> t, tree_id index, std::function<bool(const std::string& key, db_error& err)> follow,
          std::function<bool(std::string_view table_key, std::string_view value, db_error& err)> visit,
          std::function<void(db_error)> done);

void insert(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c, std::string value,
            std::string table_key, std::function<void(db_error)> done);
void remove(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c, std::string value,
            std::string table_key, std::function<void(db_error)> done);

}   // namespace socketley::sql::db::gist_tree
