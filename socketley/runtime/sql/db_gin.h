#pragma once
// GIN indexes (plan sqldb_P61 6.2): a B+-tree holding, per row, one key for each item of its value -- an array's
// elements, a jsonb's keys and values (jsonb_ops) or the hashes of its paths to each value (jsonb_path_ops) -- with the
// table key after it, so the rows of one item are a prefix of the tree, in table key order.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "db_types.h"

namespace socketley::sql::db::gin
{

// GIN's classes, then GiST's (db_gist.h), which keep their keys the same way.
enum class opclass : uint8_t { array_ops, jsonb_ops, jsonb_path_ops, range_ops, multirange_ops, point_ops, box_ops, scalar_ops,
                               lua_ops };

// The class of an index part of type `t`: the one `named`, else the type's default.  False with Postgres' refusal
// (42704 for no class or no default, 42804 for a class of another type) in `sqlstate`/`message`.
bool class_for(const std::string& named, type_oid t, const std::string& type_name, opclass& out, std::string& sqlstate,
               std::string& message);
// pg_opclass's row of a class: its OID, its name, and whether it is its type's default.
uint32_t class_oid(opclass c);
const char* class_name(opclass c);
bool class_default(opclass c);

// Every key of one indexed value, without the table key: the part's byte, a category byte, the item's bytes;
// appended to `out` (the caller sorts and dedups across parts).  A NULL value has none.
void value_items(opclass c, uint8_t part, type_oid t, const datum& v, std::vector<std::string>& out);

// What a condition `column op value` reads of the index.
struct search
{
    enum class kind : uint8_t { all_of, any_of, everything, nothing, tree } k{kind::all_of};
    std::vector<std::string> keys;      // the item prefixes, sorted and unique
    std::vector<std::string> ends;      // GiST's: beside each key the end of its key range, which then is no prefix
    // kind::tree (a jsonpath's): ANDs and ORs over the items, a leaf naming its item's place in `keys`.
    struct node
    {
        bool or_{false};
        int key{-1};
        std::vector<int> args;
    };
    std::vector<node> nodes;
    int root{-1};
    // GiST's ranges (&&, @>, <@, =, -|-): the value's span of positions, which every matching row's span meets.
    bool span{false};
    uint64_t lo{0}, hi{0};
};
// The search of operator `op` with `value` (of type `t`) on a part of class `c`; false for an operator the class does
// not serve.
bool operator_serves(opclass c, std::string_view op);
void query(opclass c, uint8_t part, std::string_view op, type_oid t, const datum& value, search& out);

}   // namespace socketley::sql::db::gin
