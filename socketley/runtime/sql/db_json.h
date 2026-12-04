#pragma once
// jsonb's values as Postgres orders, compares, searches and builds them (plan sqldb_P61 6.3): a jsonb datum is its
// canonical text (keys shorter first, the last duplicate kept, numbers as numeric writes them), read back into a
// json::jvalue for each operation.
#include <functional>
#include <string>
#include <string_view>

#include "../../shared/json/json_doc.h"
#include "db_types.h"

namespace socketley::sql::db::jsonb
{

// The text of a json or jsonb value read back; false for text that is not JSON.
bool read(std::string_view text, json::jvalue& out);
// What Postgres' JSON parser makes of text: valid, a syntax error (22P02), \u0000 for jsonb (22P05), or nesting
// past max_json_depth.
enum class json_check { valid, invalid, untranslatable, too_deep };
inline constexpr int max_json_depth = 6400;
// The check as json_in (`binary` false: escapes kept as written) or jsonb_in runs it, with the DETAIL and CONTEXT
// ("JSON data, line 1: ...") of a refusal.
json_check check(std::string_view text, bool binary, std::string& detail, std::string& context);
// A string as jsonb and json write one, quotes included.
void quote(std::string_view s, std::string& out);
// The canonical jsonb text of a value.
void write(const json::jvalue& v, std::string& out);
// The same for jsonb_in, false for a number past numeric's range, which jsonb converts and Postgres refuses.
bool write_input(const json::jvalue& v, std::string& out);
// The same with each number written without trailing zeros, which equal values share (for hashing).
void write_normal(const json::jvalue& v, std::string& out);
// to_json's text: no blanks, `[1,2]` and `{"a":1}`, as array_to_json and row_to_json write them.
void write_json(const json::jvalue& v, std::string& out);
// jsonb's order, Postgres' compareJsonbContainers: Null < String < Number < Boolean < Array < Object, containers by
// their size first, a top-level scalar before any array.
int compare(const json::jvalue& a, const json::jvalue& b);
// Bytes whose memcmp order is compare()'s, equal for equal values (25 and 25.0): what a key holds of a jsonb column.
void key_bytes(const json::jvalue& v, std::string& out);
// a @> b, Postgres' JsonbDeepContains.
bool contains(const json::jvalue& a, const json::jvalue& b);
// A reg type's name as the session writes it (regclassout ...), for what to_json makes of one; false for none.
using reg_namer = std::function<bool(type_oid, const datum&, std::string&)>;
// The JSON of a SQL value of type `t`, as to_jsonb (and to_json, `json` true) make it.
void from_datum(type_oid t, const datum& d, const zone* tz, json::jvalue& out, bool json = false,
                const reg_namer* names = nullptr);

}   // namespace socketley::sql::db::jsonb
