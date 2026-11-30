#pragma once
// jsonb's values as Postgres orders, compares, searches and builds them (plan sqldb_P61 6.3): a jsonb datum is its
// canonical text (keys shorter first, the last duplicate kept, numbers as numeric writes them), read back into a
// json::jvalue for each operation.
#include <string>
#include <string_view>

#include "../../shared/json/json_doc.h"
#include "db_types.h"

namespace socketley::sql::db::jsonb
{

// The text of a json or jsonb value read back; false for text that is not JSON.
bool read(std::string_view text, json::jvalue& out);
// The canonical jsonb text of a value.
void write(const json::jvalue& v, std::string& out);
// The same with each number written without trailing zeros, which equal values share (for hashing).
void write_normal(const json::jvalue& v, std::string& out);
// to_json's text: no blanks, `[1,2]` and `{"a":1}`, as array_to_json and row_to_json write them.
void write_json(const json::jvalue& v, std::string& out);
// jsonb's order, Postgres' compareJsonbContainers: Null < String < Number < Boolean < Array < Object, containers by
// their size first, a top-level scalar before any array.
int compare(const json::jvalue& a, const json::jvalue& b);
// a @> b, Postgres' JsonbDeepContains.
bool contains(const json::jvalue& a, const json::jvalue& b);
// The JSON of a SQL value of type `t`, as to_jsonb (and to_json, `json` true) make it.
void from_datum(type_oid t, const datum& d, const zone* tz, json::jvalue& out, bool json = false);

}   // namespace socketley::sql::db::jsonb
