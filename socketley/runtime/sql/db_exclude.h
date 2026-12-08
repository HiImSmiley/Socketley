#pragma once
// EXCLUDE constraints (plan sqlext_P58 6.4): a GiST index whose entries carry the parts' values, a check of each new
// row against the newest state under locks on the grid cells its value reaches, and the key its `=` parts make with the
// grid part's cell, so a check reads the cells of its own `=` values alone.
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "db_gin.h"
#include "db_store.h"
#include "db_types.h"

namespace socketley::sql::db
{

class txn;

struct exclusion_spec
{
    std::string name;
    std::vector<gin::opclass> cls;                 // per part of the index
    std::vector<type_ref> types;
    std::vector<std::string> ops;
    std::vector<const func_info*> fns;             // each operator's function, called (existing, new)
    std::vector<std::array<type_oid, 2>> args;
    int grid{-1};                                  // the first part of a range, point or box class; -1 for none
    std::vector<uint8_t> equal;                    // the parts of a scalar class, all of them `=`
};

// The first byte of the composite keys, past every part's.
constexpr char exclusion_composite = static_cast<char>(0xFD);

// The composite key of a row's parts (its table key not yet after it); empty where the constraint has no `=` part.
void exclusion_item(const exclusion_spec& x, std::span<const datum> parts, std::string& out);
// The parts' values as an entry carries them after its table key.
void exclusion_values(const exclusion_spec& x, std::span<const datum> parts, std::span<const bool> nulls, std::string& out);
// Whether the row whose parts are `values` (as an entry carries them) conflicts with another row of the newest state:
// the locks first, then the candidates of its grid part (or its `=` parts) read and each operator called; `self` the
// table keys that are the row itself.  done(err, other): 23P01 with the other row's values on a conflict.  A deferred
// check names the row's entry (`at`, `entry`): one the row no longer has is checked by the change that moved it.
void exclusion_check(std::shared_ptr<txn> t, tree_id index, std::shared_ptr<const exclusion_spec> x, std::string values,
                     std::vector<std::string> self, const zone* tz, uint64_t session,
                     std::function<void(db_error, std::string)> done, std::string at = {}, std::string entry = {});
// "(room, during)=(1, [4,6))"'s right half of a part list's values, for the DETAIL.
std::string exclusion_text(const exclusion_spec& x, std::string_view values, const zone* tz);

}   // namespace socketley::sql::db
