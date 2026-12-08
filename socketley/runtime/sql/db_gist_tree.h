#pragma once
// A GiST tree for an operator class in Lua (plan sqlext_P58 6.4): nodes as rows of the index's B+-tree under 0x06 and
// their number, each holding its entries' keys (values of the type) and their children's numbers or, in a leaf, the
// rows' table keys.  An insert goes down the least penalty and widens the keys by union on its way, a full node is
// cut by picksplit; a delete finds its entry under the keys whose union with the value is the same key.  Writers of
// one index take its lock in turn; readers read the tree their snapshot holds.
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

// The class of a type's default GiST class in Lua; null for none.
std::shared_ptr<const lua_class> class_of(type_oid t);

void insert(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c, std::string value,
            std::string table_key, std::function<void(db_error)> done);
void remove(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const lua_class> c, std::string value,
            std::string table_key, std::function<void(db_error)> done);

}   // namespace socketley::sql::db::gist_tree
