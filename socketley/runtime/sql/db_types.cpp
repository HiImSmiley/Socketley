#include "db_types.h"
#include "db_catalog.h"
#include "db_collation.h"
#include "db_uca900.h"

#include <array>
#include <atomic>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <map>
#include <mutex>
#include <optional>

#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/sql/pg_format.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/unicode.h"
#include "../../shared/util/utf8.h"
#include "db_datetime.h"
#include "db_vector.h"
#include "db_geo.h"
#include "db_range.h"
#include "db_json.h"
#include "db_keys.h"
#include "db_txn.h"

namespace socketley::sql::db
{

namespace
{

db_error err(std::string state, std::string msg) { return db_error{std::move(state), std::move(msg)}; }

using C = category;

// Postgres' pg_type rows for the built-in types the engine knows: OID, name, category, preferred, the datum's
// member, element, array, typlen.
const type_info builtin[] = {
    {types::bool_, "bool", C::boolean, true, phys::boolean, 0, types::bool_array, 1},
    {types::bytea, "bytea", C::user, false, phys::bytes, 0, types::bytea_array, -1},
    {types::char_, "char", C::string, false, phys::bytes, 0, 1002, 1},
    {types::name, "name", C::string, false, phys::bytes, 0, types::name_array, 64},
    {types::int8, "int8", C::numeric, false, phys::int64, 0, types::int8_array, 8},
    {types::int2, "int2", C::numeric, false, phys::int16, 0, types::int2_array, 2},
    {types::int4, "int4", C::numeric, false, phys::int32, 0, types::int4_array, 4},
    {types::regproc, "regproc", C::numeric, false, phys::int32, 0, 1008, 4},
    {types::text, "text", C::string, true, phys::bytes, 0, types::text_array, -1},
    {types::oid, "oid", C::numeric, true, phys::int32, 0, types::oid_array, 4},
    // A row's place: the block in the high bits, the item in the low 16, as one int64 that sorts as Postgres' tid.
    {types::tid, "tid", C::user, false, phys::int64, 0, types::tid_array, 6},
    {types::json, "json", C::user, false, phys::bytes, 0, types::json_array, -1},
    {types::float4, "float4", C::numeric, false, phys::float32, 0, types::float4_array, 4},
    {types::float8, "float8", C::numeric, true, phys::float64, 0, types::float8_array, 8},
    {types::unknown, "unknown", C::unknown, false, phys::bytes, 0, 0, -2},
    {types::bpchar, "bpchar", C::string, false, phys::bytes, 0, types::bpchar_array, -1},
    {types::varchar, "varchar", C::string, false, phys::bytes, 0, types::varchar_array, -1},
    {types::citext, "citext", C::string, false, phys::bytes, 0, types::citext_array, -1},
    {types::text_ai_ci, "text_ai_ci", C::string, false, phys::bytes, 0, types::text_ai_ci_array, -1},
    {types::vector, "vector", C::user, false, phys::bytes, 0, types::vector_array, -1},
    {types::halfvec, "halfvec", C::user, false, phys::bytes, 0, types::halfvec_array, -1},
    {types::sparsevec, "sparsevec", C::user, false, phys::bytes, 0, types::sparsevec_array, -1},
    {types::date, "date", C::datetime, false, phys::int32, 0, types::date_array, 4},
    {types::time, "time", C::datetime, false, phys::int64, 0, types::time_array, 8},
    {types::timestamp, "timestamp", C::datetime, false, phys::int64, 0, types::timestamp_array, 8},
    {types::timestamptz, "timestamptz", C::datetime, true, phys::int64, 0, types::timestamptz_array, 8},
    {types::interval, "interval", C::timespan, true, phys::interval, 0, types::interval_array, 16},
    {types::numeric, "numeric", C::numeric, false, phys::numeric, 0, types::numeric_array, -1},
    {types::regclass, "regclass", C::numeric, false, phys::int32, 0, 2210, 4},
    {types::regtype, "regtype", C::numeric, false, phys::int32, 0, 2211, 4},
    {types::regprocedure, "regprocedure", C::numeric, false, phys::int32, 0, 2207, 4},
    {types::regnamespace, "regnamespace", C::numeric, false, phys::int32, 0, 4090, 4},
    {types::regrole, "regrole", C::numeric, false, phys::int32, 0, 4097, 4},
    {types::regdatabase, "regdatabase", C::numeric, false, phys::int32, 0, 6491, 4},
    {types::uuid, "uuid", C::user, false, phys::uuid, 0, types::uuid_array, 16},
    {types::jsonb, "jsonb", C::user, false, phys::bytes, 0, types::jsonb_array, -1},
    {types::inet, "inet", C::network, true, phys::bytes, 0, types::inet_array, -1},
    {types::cidr, "cidr", C::network, false, phys::bytes, 0, types::cidr_array, -1},
    {types::money, "money", C::numeric, false, phys::int64, 0, types::money_array, 8},
    {types::pg_lsn, "pg_lsn", C::user, false, phys::int64, 0, types::pg_lsn_array, 8},
    {types::aclitem, "aclitem", C::user, false, phys::bytes, 0, types::aclitem_array, 16},
    // An unsigned 64-bit object identifier, its bits in an int64.
    {types::oid8, "oid8", C::numeric, false, phys::int64, 0, types::oid8_array, 8},
    {types::jsonpath, "jsonpath", C::user, false, phys::bytes, 0, types::jsonpath_array, -1},
    {types::macaddr, "macaddr", C::user, false, phys::bytes, 0, types::macaddr_array, 6},
    {types::macaddr8, "macaddr8", C::user, false, phys::bytes, 0, types::macaddr8_array, 8},
    {types::bit, "bit", C::bitstring, false, phys::bytes, 0, types::bit_array, -1},
    {types::varbit, "varbit", C::bitstring, true, phys::bytes, 0, types::varbit_array, -1},
    {types::timetz, "timetz", C::datetime, false, phys::bytes, 0, types::timetz_array, 12},
    {types::record, "record", C::pseudo, false, phys::bytes, 0, 2287, -1},
    {types::cstring, "cstring", C::pseudo, false, phys::bytes, 0, 1263, -2},
    {types::any, "any", C::pseudo, false, phys::bytes, 0, 0, 4},
    {types::anyarray, "anyarray", C::pseudo, false, phys::bytes, 0, 0, -1},
    {types::void_, "void", C::pseudo, false, phys::bytes, 0, 0, 4},
    {2279, "trigger", C::pseudo, false, phys::bytes, 0, 0, 4},
    {types::internal, "internal", C::pseudo, false, phys::bytes, 0, 0, 8},
    {types::anyelement, "anyelement", C::pseudo, false, phys::bytes, 0, 0, 4},
    {types::anyenum, "anyenum", C::pseudo, false, phys::int32, 0, 0, 4},
    {types::anynonarray, "anynonarray", C::pseudo, false, phys::bytes, 0, 0, 4},
    {types::anycompatible, "anycompatible", C::pseudo, false, phys::bytes, 0, 0, 4},
    {types::anycompatiblearray, "anycompatiblearray", C::pseudo, false, phys::bytes, 0, 0, -1},
    {types::anycompatiblenonarray, "anycompatiblenonarray", C::pseudo, false, phys::bytes, 0, 0, 4},
    {types::anyrange, "anyrange", C::pseudo, false, phys::bytes, 0, 0, -1},
    {types::anymultirange, "anymultirange", C::pseudo, false, phys::bytes, 0, 0, -1},
    {types::anycompatiblerange, "anycompatiblerange", C::pseudo, false, phys::bytes, 0, 0, -1},
    {types::anycompatiblemultirange, "anycompatiblemultirange", C::pseudo, false, phys::bytes, 0, 0, -1},
    // the range types and their multiranges
    {types::point, "point", C::geometric, false, phys::bytes, 0, types::point_array, 16},
    {types::box, "box", C::geometric, false, phys::bytes, 0, types::box_array, 32},
    {types::int4range, "int4range", C::range, false, phys::bytes, 0, types::int4range_array, -1},
    {types::numrange, "numrange", C::range, false, phys::bytes, 0, types::numrange_array, -1},
    {types::tsrange, "tsrange", C::range, false, phys::bytes, 0, types::tsrange_array, -1},
    {types::tstzrange, "tstzrange", C::range, false, phys::bytes, 0, types::tstzrange_array, -1},
    {types::daterange, "daterange", C::range, false, phys::bytes, 0, types::daterange_array, -1},
    {types::int8range, "int8range", C::range, false, phys::bytes, 0, types::int8range_array, -1},
    {types::int4multirange, "int4multirange", C::range, false, phys::bytes, 0, types::int4multirange_array, -1},
    {types::nummultirange, "nummultirange", C::range, false, phys::bytes, 0, types::nummultirange_array, -1},
    {types::tsmultirange, "tsmultirange", C::range, false, phys::bytes, 0, types::tsmultirange_array, -1},
    {types::tstzmultirange, "tstzmultirange", C::range, false, phys::bytes, 0, types::tstzmultirange_array, -1},
    {types::datemultirange, "datemultirange", C::range, false, phys::bytes, 0, types::datemultirange_array, -1},
    {types::int8multirange, "int8multirange", C::range, false, phys::bytes, 0, types::int8multirange_array, -1},
    // their arrays
    {types::bool_array, "_bool", C::array, false, phys::bytes, types::bool_, 0, -1},
    {types::bytea_array, "_bytea", C::array, false, phys::bytes, types::bytea, 0, -1},
    {1002, "_char", C::array, false, phys::bytes, types::char_, 0, -1},
    {types::name_array, "_name", C::array, false, phys::bytes, types::name, 0, -1},
    {types::int2_array, "_int2", C::array, false, phys::bytes, types::int2, 0, -1},
    // pg_index's indkey and pg_proc's proargtypes: arrays from 0, written as numbers apart by blanks.
    {types::int2vector, "int2vector", C::array, false, phys::bytes, types::int2, 0, -1},
    {types::oidvector, "oidvector", C::array, false, phys::bytes, types::oid, 0, -1},
    {types::int4_array, "_int4", C::array, false, phys::bytes, types::int4, 0, -1},
    {1008, "_regproc", C::array, false, phys::bytes, types::regproc, 0, -1},
    {types::text_array, "_text", C::array, false, phys::bytes, types::text, 0, -1},
    {types::bpchar_array, "_bpchar", C::array, false, phys::bytes, types::bpchar, 0, -1},
    {types::varchar_array, "_varchar", C::array, false, phys::bytes, types::varchar, 0, -1},
    {types::citext_array, "_citext", C::array, false, phys::bytes, types::citext, 0, -1},
    {types::text_ai_ci_array, "_text_ai_ci", C::array, false, phys::bytes, types::text_ai_ci, 0, -1},
    {types::vector_array, "_vector", C::array, false, phys::bytes, types::vector, 0, -1},
    {types::halfvec_array, "_halfvec", C::array, false, phys::bytes, types::halfvec, 0, -1},
    {types::sparsevec_array, "_sparsevec", C::array, false, phys::bytes, types::sparsevec, 0, -1},
    {types::int8_array, "_int8", C::array, false, phys::bytes, types::int8, 0, -1},
    {types::float4_array, "_float4", C::array, false, phys::bytes, types::float4, 0, -1},
    {types::float8_array, "_float8", C::array, false, phys::bytes, types::float8, 0, -1},
    {types::oid_array, "_oid", C::array, false, phys::bytes, types::oid, 0, -1},
    {types::tid_array, "_tid", C::array, false, phys::bytes, types::tid, 0, -1},
    {types::timestamp_array, "_timestamp", C::array, false, phys::bytes, types::timestamp, 0, -1},
    {types::date_array, "_date", C::array, false, phys::bytes, types::date, 0, -1},
    {types::time_array, "_time", C::array, false, phys::bytes, types::time, 0, -1},
    {types::timestamptz_array, "_timestamptz", C::array, false, phys::bytes, types::timestamptz, 0, -1},
    {types::interval_array, "_interval", C::array, false, phys::bytes, types::interval, 0, -1},
    {types::numeric_array, "_numeric", C::array, false, phys::bytes, types::numeric, 0, -1},
    {2210, "_regclass", C::array, false, phys::bytes, types::regclass, 0, -1},
    {2211, "_regtype", C::array, false, phys::bytes, types::regtype, 0, -1},
    {2207, "_regprocedure", C::array, false, phys::bytes, types::regprocedure, 0, -1},
    {4090, "_regnamespace", C::array, false, phys::bytes, types::regnamespace, 0, -1},
    {4097, "_regrole", C::array, false, phys::bytes, types::regrole, 0, -1},
    {6491, "_regdatabase", C::array, false, phys::bytes, types::regdatabase, 0, -1},
    {types::uuid_array, "_uuid", C::array, false, phys::bytes, types::uuid, 0, -1},
    {types::json_array, "_json", C::array, false, phys::bytes, types::json, 0, -1},
    {types::jsonb_array, "_jsonb", C::array, false, phys::bytes, types::jsonb, 0, -1},
    {types::inet_array, "_inet", C::array, false, phys::bytes, types::inet, 0, -1},
    {types::cidr_array, "_cidr", C::array, false, phys::bytes, types::cidr, 0, -1},
    {types::money_array, "_money", C::array, false, phys::bytes, types::money, 0, -1},
    {types::pg_lsn_array, "_pg_lsn", C::array, false, phys::bytes, types::pg_lsn, 0, -1},
    {types::aclitem_array, "_aclitem", C::array, false, phys::bytes, types::aclitem, 0, -1},
    {types::oid8_array, "_oid8", C::array, false, phys::bytes, types::oid8, 0, -1},
    {types::jsonpath_array, "_jsonpath", C::array, false, phys::bytes, types::jsonpath, 0, -1},
    {types::macaddr_array, "_macaddr", C::array, false, phys::bytes, types::macaddr, 0, -1},
    {types::macaddr8_array, "_macaddr8", C::array, false, phys::bytes, types::macaddr8, 0, -1},
    {types::bit_array, "_bit", C::array, false, phys::bytes, types::bit, 0, -1},
    {types::varbit_array, "_varbit", C::array, false, phys::bytes, types::varbit, 0, -1},
    {types::point_array, "_point", C::array, false, phys::bytes, types::point, 0, -1},
    {types::box_array, "_box", C::array, false, phys::bytes, types::box, 0, -1},
    {types::int4range_array, "_int4range", C::array, false, phys::bytes, types::int4range, 0, -1},
    {types::numrange_array, "_numrange", C::array, false, phys::bytes, types::numrange, 0, -1},
    {types::tsrange_array, "_tsrange", C::array, false, phys::bytes, types::tsrange, 0, -1},
    {types::tstzrange_array, "_tstzrange", C::array, false, phys::bytes, types::tstzrange, 0, -1},
    {types::daterange_array, "_daterange", C::array, false, phys::bytes, types::daterange, 0, -1},
    {types::int8range_array, "_int8range", C::array, false, phys::bytes, types::int8range, 0, -1},
    {types::int4multirange_array, "_int4multirange", C::array, false, phys::bytes, types::int4multirange, 0, -1},
    {types::nummultirange_array, "_nummultirange", C::array, false, phys::bytes, types::nummultirange, 0, -1},
    {types::tsmultirange_array, "_tsmultirange", C::array, false, phys::bytes, types::tsmultirange, 0, -1},
    {types::tstzmultirange_array, "_tstzmultirange", C::array, false, phys::bytes, types::tstzmultirange, 0, -1},
    {types::datemultirange_array, "_datemultirange", C::array, false, phys::bytes, types::datemultirange, 0, -1},
    {types::int8multirange_array, "_int8multirange", C::array, false, phys::bytes, types::int8multirange, 0, -1},
    {types::timetz_array, "_timetz", C::array, false, phys::bytes, types::timetz, 0, -1},
    // An array of records (array_agg over rows) is an array here; pg_type lists it as the pseudo-type it is.
    {2287, "_record", C::array, false, phys::bytes, types::record, 0, -1},
    {1263, "_cstring", C::array, false, phys::bytes, types::cstring, 0, -1},
};

struct user_types
{
    std::mutex m;
    std::map<type_oid, type_info> infos;
    std::map<type_oid, std::string> names;
    std::map<type_oid, enum_values> labels;
    std::map<type_oid, std::shared_ptr<const composite_shape>> shapes;
    std::atomic<size_t> shape_count{0};   // read without the lock: no composite type, no record to stamp
    std::map<type_oid, std::vector<std::pair<std::string, const void*>>> pending;
    std::atomic<size_t> pending_count{0};
    std::map<type_oid, std::shared_ptr<const base_type_hooks>> bases;
    std::atomic<size_t> base_count{0};   // read without the lock: no base type, no lookup of one
    std::atomic<uint64_t> base_gen{1};   // moved on each change of `bases`: is_base_type's answers older than it are stale
    std::atomic<uint64_t> type_gen{1};   // moved on each change of `infos`: type_of's answers older than it are stale
};

user_types& users()
{
    static user_types u;
    return u;
}

const char* int_name(type_oid t) { return t == types::int2 ? "smallint" : t == types::int8 ? "bigint" : "integer"; }

// Leading and trailing blanks, which the numeric input functions allow.
std::string_view strip(std::string_view s)
{
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    return s;
}

// int2in, int4in, int8in as of Postgres 16: a sign, decimal digits with single underscores, or 0x, 0o, 0b.
bool parse_int(std::string_view in, type_oid t, int64_t& out, db_error& e)
{
    const auto q = [&] { return "\"" + std::string(in) + "\""; };
    const auto syntax = [&] {
        e = err("22P02", std::string("invalid input syntax for type ") + int_name(t) + ": " + q());
        return false;
    };
    const auto range = [&] {
        e = err("22003", "value " + q() + " is out of range for type " + int_name(t));
        return false;
    };
    std::string_view s = strip(in);
    bool neg = false;
    if (!s.empty() && (s[0] == '+' || s[0] == '-'))
    {
        neg = s[0] == '-';
        s.remove_prefix(1);
    }
    int base = 10;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X' || s[1] == 'o' || s[1] == 'O' || s[1] == 'b' || s[1] == 'B'))
    {
        base = (s[1] | 0x20) == 'x' ? 16 : (s[1] | 0x20) == 'o' ? 8 : 2;
        s.remove_prefix(2);
    }
    if (s.empty())
        return syntax();
    unsigned __int128 v = 0;
    bool digit = false, over = false;
    for (size_t i = 0; i < s.size(); ++i)
    {
        const char c = s[i];
        int d = -1;
        if (c >= '0' && c <= '9')
            d = c - '0';
        else if (base == 16 && (c | 0x20) >= 'a' && (c | 0x20) <= 'f')
            d = (c | 0x20) - 'a' + 10;
        // An underscore between digits, or right after a base prefix (0b_101), as pg_strtoint reads them.
        if (c == '_' && (digit || base != 10) && i + 1 < s.size() && s[i + 1] != '_')
            continue;
        if (d < 0 || d >= base)
            return syntax();
        digit = true;
        v = v * base + static_cast<unsigned>(d);
        if (v > (unsigned __int128)(std::numeric_limits<uint64_t>::max()))
            over = true;
    }
    if (!digit)
        return syntax();
    const unsigned __int128 lim_pos = t == types::int2 ? 32767 : t == types::int4 ? 2147483647 : 9223372036854775807ULL;
    if (over || v > lim_pos + (neg ? 1 : 0))
        return range();
    out = neg ? static_cast<int64_t>(-static_cast<__int128>(v)) : static_cast<int64_t>(v);
    return true;
}

bool parse_float(std::string_view in, bool single, double& out, db_error& e)
{
    // float8in and float4in: strtod's syntax (hex floats and inf among it), no underscores; out of range only where
    // the value overflows or underflows to zero, denormals taken.
    const auto q = [&] { return "\"" + std::string(in) + "\""; };
    const char* tname = single ? "real" : "double precision";
    const std::string_view sv = strip(in);
    // strtod reads a terminated string: a short value's from the stack, a long one's from the heap.
    char small[64];
    std::string big;
    const char* s = small;
    if (sv.size() < sizeof small)
    {
        std::memcpy(small, sv.data(), sv.size());
        small[sv.size()] = '\0';
    }
    else
        s = (big = sv).c_str();
    char* end = nullptr;
    errno = 0;
    const double v = single ? static_cast<double>(std::strtof(s, &end)) : std::strtod(s, &end);
    if (sv.empty() || end != s + sv.size())
    {
        e = err("22P02", std::string("invalid input syntax for type ") + tname + ": " + q());
        return false;
    }
    if (errno == ERANGE && (v == 0 || std::isinf(v)))
    {
        e = err("22003", q() + " is out of range for type " + tname);
        return false;
    }
    out = v;
    return true;
}

bool parse_bool(std::string_view in, bool& out)
{
    std::string s(strip(in));
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    // Postgres takes any unique prefix of true, false, yes, no; on and off need two letters.
    const auto prefix = [&](std::string_view word, size_t min) { return s.size() >= min && word.starts_with(s); };
    if (prefix("true", 1) || prefix("yes", 1) || s == "on" || s == "1")
        return out = true, true;
    if (prefix("false", 1) || prefix("no", 1) || s == "off" || s == "of" || s == "0")
        return out = false, true;
    return false;
}

size_t char_count(std::string_view s)
{
    size_t n = 0;
    for (const char c : s)
        if ((static_cast<unsigned char>(c) & 0xc0) != 0x80)
            ++n;
    return n;
}

// The byte length of the first `n` characters.
size_t char_prefix(std::string_view s, size_t n)
{
    size_t chars = 0;
    for (size_t i = 0; i < s.size(); ++i)
        if ((static_cast<unsigned char>(s[i]) & 0xc0) != 0x80 && chars++ == n)
            return i;
    return s.size();
}

int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f')
        return (c | 0x20) - 'a' + 10;
    return -1;
}

bool parse_bytea(std::string_view s, std::string& out, db_error& e)
{
    if (s.size() >= 2 && s[0] == '\\' && s[1] == 'x')
    {
        for (size_t i = 2; i < s.size();)
        {
            if (std::isspace(static_cast<unsigned char>(s[i])))
            {
                ++i;
                continue;
            }
            // hex_decode: each digit checked as read, a missing second one is an odd count.
            const int a = hexval(s[i]);
            if (a < 0)
            {
                e = err("22023", "invalid hexadecimal digit: \"" + std::string(1, s[i]) + "\"");
                return false;
            }
            if (i + 1 >= s.size())
            {
                e = err("22023", "invalid hexadecimal data: odd number of digits");
                return false;
            }
            const int b = hexval(s[i + 1]);
            if (b < 0)
            {
                e = err("22023", "invalid hexadecimal digit: \"" + std::string(1, s[i + 1]) + "\"");
                return false;
            }
            out += static_cast<char>(a * 16 + b);
            i += 2;
        }
        return true;
    }
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] != '\\')
        {
            out += s[i];
            continue;
        }
        if (i + 1 < s.size() && s[i + 1] == '\\')
        {
            out += '\\';
            ++i;
        }
        else if (i + 3 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '3' && s[i + 2] >= '0' && s[i + 2] <= '7' &&
                 s[i + 3] >= '0' && s[i + 3] <= '7')
        {
            out += static_cast<char>((s[i + 1] - '0') * 64 + (s[i + 2] - '0') * 8 + (s[i + 3] - '0'));
            i += 3;
        }
        else
        {
            e = err("22P02", "invalid input syntax for type bytea");
            return false;
        }
    }
    return true;
}

bool parse_uuid(std::string_view in, uint8_t (&out)[16], db_error& e)
{
    std::string_view s = in;
    const bool braces = !s.empty() && s.front() == '{';
    if (braces)
    {
        if (s.back() != '}')
            goto bad;
        s = s.substr(1, s.size() - 2);
    }
    {
        size_t n = 0, i = 0;
        while (i < s.size() && n < 32)
        {
            // A hyphen may follow any group of four digits.
            if (s[i] == '-' && n > 0 && n % 4 == 0 && i + 1 < s.size() && s[i + 1] != '-')
            {
                ++i;
                continue;
            }
            const int h = hexval(s[i]);
            if (h < 0)
                goto bad;
            if (n % 2 == 0)
                out[n / 2] = static_cast<uint8_t>(h << 4);
            else
                out[n / 2] |= static_cast<uint8_t>(h);
            ++n;
            ++i;
        }
        if (n == 32 && i == s.size())
            return true;
    }
bad:
    e = err("22P02", "invalid input syntax for type uuid: \"" + std::string(in) + "\"");
    return false;
}

// ── jsonb: kept as Postgres writes it ───────────────────────────────────────

bool parse_json(std::string_view s, bool binary, std::string& out, db_error& e)
{
    // Postgres' refusal, jsonb's too, says json; json is checked by its rules alone, jsonb also where an escape
    // could be one its reader keeps.
    const auto refused = [&] {
        std::string detail, context;
        switch (jsonb::check(s, binary, detail, context))
        {
        case jsonb::json_check::valid: e = err("22P02", "invalid input syntax for type json"); break;
        case jsonb::json_check::invalid: e = db_error{"22P02", "invalid input syntax for type json", detail}; break;
        case jsonb::json_check::untranslatable: e = db_error{"22P05", "unsupported Unicode escape sequence", detail}; break;
        case jsonb::json_check::too_deep:
            e = err("54001", "stack depth limit exceeded");
            e.hint = "Increase the configuration parameter \"max_stack_depth\" (currently 2048kB), after ensuring the "
                     "platform's stack depth limit is adequate.";
            return false;
        }
        e.context = context;
        return false;
    };
    if (!binary)
    {
        std::string detail, context;
        if (jsonb::check(s, false, detail, context) != jsonb::json_check::valid)
            return refused();
        out.assign(s);
        return true;
    }
    if (s.find("\\u") != std::string_view::npos)
    {
        std::string detail, context;
        if (jsonb::check(s, true, detail, context) != jsonb::json_check::valid)
            return refused();
    }
    json::jvalue v;
    if (!jsonb::read(s, v))
        return refused();
    if (!jsonb::write_input(v, out))
    {
        e = err("22003", "value overflows numeric format");
        return false;
    }
    return true;
}

// ── arrays ──────────────────────────────────────────────────────────────────
// An array's bytes: the element type, the dimensions with their lengths and lower bounds, a null map, then each
// element as a row's column is written.

void put_varint(std::string& out, uint64_t v)
{
    while (v >= 0x80)
    {
        out += static_cast<char>((v & 0x7f) | 0x80);
        v >>= 7;
    }
    out += static_cast<char>(v);
}

bool get_varint(std::string_view s, size_t& at, uint64_t& v)
{
    v = 0;
    for (int shift = 0; shift < 64; shift += 7)
    {
        if (at >= s.size())
            return false;
        const auto b = static_cast<uint8_t>(s[at++]);
        v |= uint64_t{static_cast<uint8_t>(b & 0x7f)} << shift;
        if (!(b & 0x80))
            return true;
    }
    return false;
}

void put_le(std::string& out, const void* p, size_t n) { out.append(static_cast<const char*>(p), n); }

}   // namespace

// ── types ───────────────────────────────────────────────────────────────────

const type_info* type_of(type_oid t)
{
    // The built-in OIDs are all below 8192: one table, built once, answers them without a search.
    static const std::array<const type_info*, 8192> by_oid = [] {
        std::array<const type_info*, 8192> m{};
        for (const type_info& i : builtin)
            if (i.oid < m.size())
                m[i.oid] = &i;
        return m;
    }();
    if (t < by_oid.size())
        return by_oid[t];
    // The case-insensitive texts and pgvector's types sit above the table, where Postgres hands out no OID of its own.
    if (t - types::citext < 10u)
    {
        static const std::array<const type_info*, 10> ci = [] {
            std::array<const type_info*, 10> m{};
            for (const type_info& i : builtin)
                if (i.oid - types::citext < 10u)
                    m[i.oid - types::citext] = &i;
            return m;
        }();
        return ci[t - types::citext];
    }
    user_types& u = users();
    // The thread's last answers, good while no type was registered since (an entry is never erased, so its address
    // stays): a column of a user type asks per value.
    struct seen
    {
        type_oid t;
        uint64_t gen;
        const type_info* info;
    };
    thread_local seen cache[4]{};
    seen& c = cache[t & 3];
    if (const uint64_t g = u.type_gen.load(std::memory_order_acquire); c.t == t && c.gen == g)
        return c.info;
    std::lock_guard<std::mutex> g(u.m);
    const auto it = u.infos.find(t);
    c = {t, u.type_gen.load(std::memory_order_relaxed), it == u.infos.end() ? nullptr : &it->second};
    return c.info;
}

const type_info* type_by_name(std::string_view typname)
{
    for (const type_info& i : builtin)
        if (i.name == typname)
            return &i;
    return nullptr;
}

int32_t typmod_of(type_oid t, std::span<const int64_t> mods, std::string_view interval_fields, db_error& e)
{
    const auto bad = [&](std::string state, std::string msg) {
        e = db_error{std::move(state), std::move(msg)};
        return INT32_MIN;
    };
    // BIT alone is bit(1), as the grammar makes it.
    if (mods.empty() && t == types::bit)
        return 1;
    if (mods.empty() && (t != types::interval || interval_fields.empty()))
        return -1;
    switch (t)
    {
    case types::varchar:
    case types::bpchar:
    {
        const char* what = t == types::varchar ? "varchar" : "char";
        if (mods.size() != 1)
            return bad("22023", "invalid type modifier");
        if (mods[0] < 1)
            return bad("22023", std::string("length for type ") + what + " must be at least 1");
        if (mods[0] > 10485760)
            return bad("22023", std::string("length for type ") + what + " cannot exceed 10485760");
        return static_cast<int32_t>(mods[0]) + 4;
    }
    case types::numeric:
    {
        if (mods.size() > 2)
            return bad("22023", "invalid NUMERIC type modifier");
        const int64_t p = mods[0], sc = mods.size() > 1 ? mods[1] : 0;
        if (p < 1 || p > 1000)
            return bad("22023", "NUMERIC precision " + std::to_string(p) + " must be between 1 and 1000");
        if (sc < -1000 || sc > 1000)
            return bad("22023", "NUMERIC scale " + std::to_string(sc) + " must be between -1000 and 1000");
        return static_cast<int32_t>(((p << 16) | (sc & 0x7ff)) + 4);
    }
    case types::vector:
    case types::halfvec:
    case types::sparsevec:
        if (mods.size() != 1)
            return bad("22023", "invalid type modifier");
        return vec::typmod_of(t, mods[0], e);
    case types::bit:
    case types::varbit:
    {
        const char* what = t == types::bit ? "bit" : "varbit";
        if (mods.size() != 1)
            return bad("22023", "invalid type modifier");
        if (mods[0] < 1)
            return bad("22023", std::string("length for type ") + what + " must be at least 1");
        if (mods[0] > 83886080)
            return bad("22023", std::string("length for type ") + what + " cannot exceed 83886080");
        return static_cast<int32_t>(mods[0]);
    }
    case types::time:
    case types::timetz:
    case types::timestamp:
    case types::timestamptz:
    {
        const char* what = t == types::time ? "TIME(" : t == types::timetz ? "TIME(" : "TIMESTAMP(";
        const char* tz = t == types::timetz || t == types::timestamptz ? " WITH TIME ZONE" : "";
        if (mods.size() != 1)
            return bad("22023", "invalid type modifier");
        if (mods[0] < 0)
            return bad("22023", std::string(what) + std::to_string(mods[0]) + ")" + tz + " precision must not be negative");
        // Past 6 Postgres warns and takes 6.
        return static_cast<int32_t>(std::min<int64_t>(mods[0], 6));
    }
    case types::interval:
    {
        if (mods.size() > 1)
            return bad("22023", "invalid INTERVAL type modifier");
        int32_t precision = -1;
        if (!mods.empty())
        {
            if (mods[0] < 0)
                return bad("22023", "INTERVAL(" + std::to_string(mods[0]) + ") precision must not be negative");
            precision = static_cast<int32_t>(std::min<int64_t>(mods[0], 6));
        }
        return dt::interval_typmod(interval_fields, precision);
    }
    default:
    {
        const type_info* i = type_of(t);
        return bad("42601", std::string("type modifier is not allowed for type \"") + (i ? std::string(i->name) : "?") + "\"");
    }
    }
}

bool session_host::system_rows(uint32_t, std::vector<std::vector<std::optional<std::string>>>&, db_error& err)
{
    err = db_error{"0A000", "the system catalogs are not kept by this session"};
    return false;
}

bool session_host::publication_tables(const std::vector<std::string>&, std::vector<std::vector<std::optional<std::string>>>&,
                                      db_error& err)
{
    err = db_error{"0A000", "pg_get_publication_tables() needs a session"};
    return false;
}

bool session_host::catalog_rows(std::string_view name, std::span<const std::optional<std::string>>,
                                std::vector<std::vector<std::optional<std::string>>>&, db_error& err)
{
    err = db_error{"0A000", std::string(name) + "() needs a session"};
    return false;
}

bool session_host::catalog_call(std::string_view name, std::span<const std::optional<std::string>>,
                                std::optional<std::string>&, db_error& err)
{
    err = db_error{"0A000", std::string(name) + "() needs a session"};
    return false;
}

bool session_host::call_routine(const function_desc&, eval_context&, std::span<const datum>, std::span<const bool>,
                                datum&, bool&, db_error& err)
{
    err = db_error{"0A000", "a function CREATE FUNCTION made needs a session to run"};
    return false;
}

bool session_host::call_routine_batch(const function_desc& f, eval_context& cx, std::span<const datum* const> args,
                                      std::span<const uint64_t* const> nulls, std::span<const uint16_t> at, datum* out,
                                      uint64_t* out_nulls, size_t& done, db_error& err)
{
    datum av[8];
    bool an[8];
    if (args.size() > 8)
        return err = db_error{"54023", "a batch call takes at most 8 arguments"}, false;
    for (done = 0; done < at.size(); ++done)
    {
        const uint16_t r = at[done];
        for (size_t k = 0; k < args.size(); ++k)
        {
            av[k] = args[k][r];
            an[k] = (nulls[k][r >> 6] >> (r & 63)) & 1;
        }
        datum o{};
        bool on = false;
        if (!call_routine(f, cx, std::span<const datum>(av, args.size()), std::span<const bool>(an, args.size()), o, on,
                          err))
            return false;
        out[r] = o;
        if (on)
            out_nulls[r >> 6] |= uint64_t{1} << (r & 63);
    }
    return true;
}

bool session_host::call_trigger(const function_desc&, eval_context&, const trigger_args&, std::vector<datum>&,
                                std::vector<bool>&, bool&, db_error& err)
{
    err = db_error{"0A000", "a function CREATE FUNCTION made needs a session to run"};
    return false;
}

bool session_host::call_routine_rows(const function_desc&, eval_context&, std::span<const datum>, std::span<const bool>,
                                     std::span<const std::string>, std::span<const type_ref>, std::vector<datum>&,
                                     std::vector<bool>&, db_error& err)
{
    err = db_error{"0A000", "a function CREATE FUNCTION made needs a session to run"};
    return false;
}

// session_host's first virtual defined out of line: its vtable and typeinfo go where every user of the class links.
void session_host::part_call(uint32_t, std::string, std::string, bool, std::function<void(db_error, routine_answer)> done)
{
    done({"0A000", "a partition on another shard is reached from a session of the runtime"}, {});
}

void session_host::part_statement(std::span<const uint32_t>, std::function<void(db_error)> go)
{
    go({});
}

bool session_host::set_setting(std::string_view, std::optional<std::string_view>, bool, std::string&, db_error& err)
{
    err = db_error{"0A000", "set_config is not available here"};
    return false;
}

session_host::answer session_host::advisory_lock(uint32_t, std::string_view, bool, bool, bool, bool&, db_error& err,
                                                  std::function<void()>, uint64_t)
{
    err = db_error{"0A000", "advisory locks need a session"};
    return answer::error;
}

bool session_host::advisory_unlock(uint32_t, std::string_view, bool, bool, bool&, db_error& err)
{
    err = db_error{"0A000", "advisory locks need a session"};
    return false;
}

namespace
{

// Each built-in type's typinput, typoutput, typreceive and typsend, as Postgres 18's pg_type has them.
struct type_io
{
    type_oid type;
    uint32_t procs[4];
};
constexpr type_io type_ios[] = {
    {790, 886, 887, 2492, 2493}, {791, 750, 751, 2400, 2401}, {829, 436, 437, 2494, 2495}, {1040, 750, 751, 2400, 2401},
    {774, 4110, 4111, 3446, 3447}, {775, 750, 751, 2400, 2401}, {1560, 1564, 1565, 2456, 2457},
    {1561, 750, 751, 2400, 2401}, {1562, 1579, 1580, 2458, 2459}, {1563, 750, 751, 2400, 2401},
    {1266, 1350, 1351, 2472, 2473}, {1270, 750, 751, 2400, 2401},
    {22, 40, 41, 2410, 2411}, {30, 54, 55, 2420, 2421},
    {2202, 2212, 2213, 2446, 2447}, {2207, 750, 751, 2400, 2401}, {4089, 4084, 4085, 4087, 4088},
    {4090, 750, 751, 2400, 2401}, {4096, 4098, 4092, 4094, 4095}, {4097, 750, 751, 2400, 2401},
    {6490, 6485, 6486, 6488, 6489}, {6491, 750, 751, 2400, 2401},
    {6437, 6438, 6439, 6440, 6441}, {6442, 750, 751, 2400, 2401},
    {16, 1242, 1243, 2436, 2437}, {17, 1244, 31, 2412, 2413}, {18, 1245, 33, 2434, 2435}, {19, 34, 35, 2422, 2423},
    {20, 460, 461, 2408, 2409}, {21, 38, 39, 2404, 2405}, {23, 42, 43, 2406, 2407}, {24, 44, 45, 2444, 2445},
    {25, 46, 47, 2414, 2415}, {26, 1798, 1799, 2418, 2419}, {27, 48, 49, 2438, 2439}, {114, 321, 322, 323, 324},
    {199, 750, 751, 2400, 2401}, {650, 1267, 1427, 2498, 2499}, {651, 750, 751, 2400, 2401},
    {700, 200, 201, 2424, 2425}, {701, 214, 215, 2426, 2427}, {705, 109, 110, 2416, 2417},
    {869, 910, 911, 2496, 2497}, {1000, 750, 751, 2400, 2401}, {1001, 750, 751, 2400, 2401},
    {1002, 750, 751, 2400, 2401}, {1003, 750, 751, 2400, 2401}, {1005, 750, 751, 2400, 2401},
    {1007, 750, 751, 2400, 2401}, {1008, 750, 751, 2400, 2401}, {1009, 750, 751, 2400, 2401},
    {1010, 750, 751, 2400, 2401}, {1014, 750, 751, 2400, 2401}, {1015, 750, 751, 2400, 2401},
    {1016, 750, 751, 2400, 2401}, {1021, 750, 751, 2400, 2401}, {1022, 750, 751, 2400, 2401},
    {1028, 750, 751, 2400, 2401}, {1041, 750, 751, 2400, 2401}, {1042, 1044, 1045, 2430, 2431},
    {1043, 1046, 1047, 2432, 2433}, {1082, 1084, 1085, 2468, 2469}, {1083, 1143, 1144, 2470, 2471},
    {1114, 1312, 1313, 2474, 2475}, {1115, 750, 751, 2400, 2401}, {1182, 750, 751, 2400, 2401},
    {1183, 750, 751, 2400, 2401}, {1184, 1150, 1151, 2476, 2477}, {1185, 750, 751, 2400, 2401},
    {1186, 1160, 1161, 2478, 2479}, {1187, 750, 751, 2400, 2401}, {1231, 750, 751, 2400, 2401},
    {1263, 750, 751, 2400, 2401}, {1700, 1701, 1702, 2460, 2461}, {2205, 2218, 2219, 2452, 2453},
    {2206, 2220, 2221, 2454, 2455}, {2210, 750, 751, 2400, 2401}, {2211, 750, 751, 2400, 2401},
    {2249, 2290, 2291, 2402, 2403}, {2275, 2292, 2293, 2500, 2501}, {2276, 2294, 2295, 0, 0},
    {2277, 2296, 2297, 2502, 2503}, {2278, 2298, 2299, 3120, 3121}, {2283, 2312, 2313, 0, 0},
    {2287, 750, 751, 2400, 2401}, {2776, 2777, 2778, 0, 0}, {2950, 2952, 2953, 2961, 2962},
    {2951, 750, 751, 2400, 2401}, {3500, 3504, 3505, 0, 0}, {3802, 3806, 3804, 3805, 3803},
    {3807, 750, 751, 2400, 2401}, {3905, 750, 751, 2400, 2401}, {3907, 750, 751, 2400, 2401},
    {3909, 750, 751, 2400, 2401}, {3911, 750, 751, 2400, 2401}, {3913, 750, 751, 2400, 2401},
    {3927, 750, 751, 2400, 2401}, {6150, 750, 751, 2400, 2401}, {6151, 750, 751, 2400, 2401},
    {6152, 750, 751, 2400, 2401}, {6153, 750, 751, 2400, 2401}, {6155, 750, 751, 2400, 2401},
    {6157, 750, 751, 2400, 2401}, {600, 117, 118, 2428, 2429}, {603, 123, 124, 2484, 2485},
    {1017, 750, 751, 2400, 2401}, {1020, 750, 751, 2400, 2401},
};

// Those functions' pg_proc OIDs and their signatures as regprocedure prints them, by OID.
constexpr std::pair<uint32_t, std::string_view> io_procs[] = {
    {31, "byteaout(bytea)"}, {33, "charout(\"char\")"}, {34, "namein(cstring)"}, {35, "nameout(name)"},
    {38, "int2in(cstring)"}, {39, "int2out(smallint)"}, {40, "int2vectorin(cstring)"},
    {41, "int2vectorout(int2vector)"}, {42, "int4in(cstring)"}, {43, "int4out(integer)"}, {44, "regprocin(cstring)"},
    {45, "regprocout(regproc)"}, {46, "textin(cstring)"}, {47, "textout(text)"}, {48, "tidin(cstring)"},
    {49, "tidout(tid)"}, {54, "oidvectorin(cstring)"}, {55, "oidvectorout(oidvector)"}, {109, "unknownin(cstring)"},
    {110, "unknownout(unknown)"}, {117, "point_in(cstring)"}, {118, "point_out(point)"},
    {123, "box_in(cstring)"}, {124, "box_out(box)"}, {200, "float4in(cstring)"}, {201, "float4out(real)"}, {214, "float8in(cstring)"},
    {215, "float8out(double precision)"}, {321, "json_in(cstring)"}, {322, "json_out(json)"},
    {323, "json_recv(internal)"},
    {324, "json_send(json)"}, {436, "macaddr_in(cstring)"}, {437, "macaddr_out(macaddr)"}, {460, "int8in(cstring)"},
    {461, "int8out(bigint)"}, {750, "array_in(cstring,oid,integer)"}, {751, "array_out(anyarray)"},
    {886, "cash_in(cstring)"}, {887, "cash_out(money)"}, {910, "inet_in(cstring)"}, {911, "inet_out(inet)"},
    {1044, "bpcharin(cstring,oid,integer)"}, {1045, "bpcharout(character)"}, {1046, "varcharin(cstring,oid,integer)"},
    {1047, "varcharout(character varying)"}, {1084, "date_in(cstring)"}, {1085, "date_out(date)"},
    {1143, "time_in(cstring,oid,integer)"}, {1144, "time_out(time without time zone)"}, {1150, "timestamptz_in(cstring,oid,integer)"},
    {1151, "timestamptz_out(timestamp with time zone)"}, {1160, "interval_in(cstring,oid,integer)"}, {1161, "interval_out(interval)"},
    {1242, "boolin(cstring)"}, {1243, "boolout(boolean)"}, {1244, "byteain(cstring)"}, {1245, "charin(cstring)"},
    {1267, "cidr_in(cstring)"}, {1312, "timestamp_in(cstring,oid,integer)"}, {1313, "timestamp_out(timestamp without time zone)"},
    {1350, "timetz_in(cstring,oid,integer)"}, {1351, "timetz_out(time with time zone)"}, {1427, "cidr_out(cidr)"},
    {1564, "bit_in(cstring,oid,integer)"}, {1565, "bit_out(bit)"}, {1579, "varbit_in(cstring,oid,integer)"},
    {1580, "varbit_out(bit varying)"}, {1701, "numeric_in(cstring,oid,integer)"}, {1702, "numeric_out(numeric)"},
    {1798, "oidin(cstring)"}, {1799, "oidout(oid)"}, {2212, "regprocedurein(cstring)"},
    {2213, "regprocedureout(regprocedure)"}, {2218, "regclassin(cstring)"}, {2219, "regclassout(regclass)"},
    {2220, "regtypein(cstring)"}, {2221, "regtypeout(regtype)"}, {2290, "record_in(cstring,oid,integer)"},
    {2291, "record_out(record)"}, {2292, "cstring_in(cstring)"}, {2293, "cstring_out(cstring)"},
    {2294, "any_in(cstring)"}, {2295, "any_out(\"any\")"}, {2296, "anyarray_in(cstring)"},
    {2297, "anyarray_out(anyarray)"}, {2298, "void_in(cstring)"}, {2299, "void_out(void)"},
    {2312, "anyelement_in(cstring)"}, {2313, "anyelement_out(anyelement)"},
    {2400, "array_recv(internal,oid,integer)"}, {2401, "array_send(anyarray)"},
    {2402, "record_recv(internal,oid,integer)"}, {2403, "record_send(record)"}, {2404, "int2recv(internal)"},
    {2405, "int2send(smallint)"}, {2406, "int4recv(internal)"}, {2407, "int4send(integer)"},
    {2408, "int8recv(internal)"}, {2409, "int8send(bigint)"}, {2410, "int2vectorrecv(internal)"},
    {2411, "int2vectorsend(int2vector)"}, {2412, "bytearecv(internal)"}, {2413, "byteasend(bytea)"},
    {2414, "textrecv(internal)"}, {2415, "textsend(text)"}, {2416, "unknownrecv(internal)"},
    {2417, "unknownsend(unknown)"}, {2418, "oidrecv(internal)"}, {2419, "oidsend(oid)"},
    {2420, "oidvectorrecv(internal)"}, {2421, "oidvectorsend(oidvector)"}, {2422, "namerecv(internal)"},
    {2423, "namesend(name)"}, {2424, "float4recv(internal)"}, {2425, "float4send(real)"}, {2426, "float8recv(internal)"},
    {2427, "float8send(double precision)"}, {2428, "point_recv(internal)"},
    {2429, "point_send(point)"}, {2430, "bpcharrecv(internal,oid,integer)"}, {2431, "bpcharsend(character)"},
    {2432, "varcharrecv(internal,oid,integer)"}, {2433, "varcharsend(character varying)"}, {2434, "charrecv(internal)"},
    {2435, "charsend(\"char\")"}, {2436, "boolrecv(internal)"}, {2437, "boolsend(boolean)"},
    {2438, "tidrecv(internal)"}, {2439, "tidsend(tid)"}, {2444, "regprocrecv(internal)"},
    {2445, "regprocsend(regproc)"}, {2446, "regprocedurerecv(internal)"}, {2447, "regproceduresend(regprocedure)"},
    {2452, "regclassrecv(internal)"}, {2453, "regclasssend(regclass)"}, {2454, "regtyperecv(internal)"},
    {2455, "regtypesend(regtype)"}, {2456, "bit_recv(internal,oid,integer)"}, {2457, "bit_send(bit)"},
    {2458, "varbit_recv(internal,oid,integer)"}, {2459, "varbit_send(bit varying)"},
    {2460, "numeric_recv(internal,oid,integer)"}, {2461, "numeric_send(numeric)"}, {2468, "date_recv(internal)"},
    {2469, "date_send(date)"}, {2470, "time_recv(internal,oid,integer)"}, {2471, "time_send(time without time zone)"}, {2472, "timetz_recv(internal,oid,integer)"},
    {2473, "timetz_send(time with time zone)"}, {2474, "timestamp_recv(internal,oid,integer)"}, {2475, "timestamp_send(timestamp without time zone)"}, {2476, "timestamptz_recv(internal,oid,integer)"}, {2477, "timestamptz_send(timestamp with time zone)"},
    {2478, "interval_recv(internal,oid,integer)"}, {2479, "interval_send(interval)"}, {2484, "box_recv(internal)"}, {2485, "box_send(box)"}, {2492, "cash_recv(internal)"},
    {2493, "cash_send(money)"}, {2494, "macaddr_recv(internal)"}, {2495, "macaddr_send(macaddr)"},
    {2496, "inet_recv(internal)"}, {2497, "inet_send(inet)"}, {2498, "cidr_recv(internal)"},
    {2499, "cidr_send(cidr)"}, {2500, "cstring_recv(internal)"}, {2501, "cstring_send(cstring)"},
    {2502, "anyarray_recv(internal)"}, {2503, "anyarray_send(anyarray)"}, {2777, "anynonarray_in(cstring)"},
    {2778, "anynonarray_out(anynonarray)"}, {2952, "uuid_in(cstring)"}, {2953, "uuid_out(uuid)"},
    {2961, "uuid_recv(internal)"}, {2962, "uuid_send(uuid)"}, {3120, "void_recv(internal)"},
    {3121, "void_send(void)"}, {3446, "macaddr8_recv(internal)"}, {3447, "macaddr8_send(macaddr8)"},
    {3506, "enum_in(cstring,oid)"}, {3507, "enum_out(anyenum)"}, {3532, "enum_recv(internal,oid)"},
    {3533, "enum_send(anyenum)"}, {3803, "jsonb_send(jsonb)"}, {3804, "jsonb_out(jsonb)"},
    {3805, "jsonb_recv(internal)"}, {3806, "jsonb_in(cstring)"}, {3834, "range_in(cstring,oid,integer)"},
    {3835, "range_out(anyrange)"}, {3836, "range_recv(internal,oid,integer)"}, {3837, "range_send(anyrange)"},
    {4084, "regnamespacein(cstring)"}, {4085, "regnamespaceout(regnamespace)"},
    {4087, "regnamespacerecv(internal)"}, {4088, "regnamespacesend(regnamespace)"}, {4092, "regroleout(regrole)"},
    {4094, "regrolerecv(internal)"}, {4095, "regrolesend(regrole)"}, {4098, "regrolein(cstring)"},
    {4110, "macaddr8_in(cstring)"}, {4111, "macaddr8_out(macaddr8)"}, {4229, "multirange_in(cstring,oid,integer)"},
    {4230, "multirange_out(anymultirange)"}, {4231, "multirange_recv(internal,oid,integer)"},
    {4232, "multirange_send(anymultirange)"}, {6438, "oid8in(cstring)"},
    {6439, "oid8out(oid8)"}, {6440, "oid8recv(internal)"}, {6441, "oid8send(oid8)"}, {6485, "regdatabasein(cstring)"},
    {6486, "regdatabaseout(regdatabase)"}, {6488, "regdatabaserecv(internal)"}, {6489, "regdatabasesend(regdatabase)"},
};

}   // namespace

std::array<uint32_t, 4> type_io_procs(type_oid t, bool is_enum)
{
    if (is_enum)
        return {3506, 3507, 3532, 3533};
    if (const range_shape* r = range_of(t))
        return t == r->oid ? std::array<uint32_t, 4>{3834, 3835, 3836, 3837} : std::array<uint32_t, 4>{4229, 4230, 4231, 4232};
    for (const type_io& x : type_ios)
        if (x.type == t)
            return {x.procs[0], x.procs[1], x.procs[2], x.procs[3]};
    return {};
}

std::string_view io_proc_signature(uint32_t proc)
{
    const auto* it = std::lower_bound(std::begin(io_procs), std::end(io_procs), proc,
                                      [](const auto& p, uint32_t v) { return p.first < v; });
    return it != std::end(io_procs) && it->first == proc ? it->second : std::string_view();
}

uint32_t io_proc_named(std::string_view text)
{
    // A signature matches whole; a bare name matches the one function of that name.
    for (const auto& [oid, sig] : io_procs)
        if (sig == text || (text.find('(') == std::string_view::npos && sig.substr(0, sig.find('(')) == text))
            return oid;
    return 0;
}

bool session_host::notify(std::string_view, std::string_view, db_error& err)
{
    err = db_error{"0A000", "NOTIFY is not supported by this session"};
    return false;
}

void register_type(const type_info& t, std::vector<std::string> enum_labels, std::vector<int32_t> positions)
{
    user_types& u = users();
    std::lock_guard<std::mutex> g(u.m);
    auto& name = u.names[t.oid];
    name.assign(t.name);
    type_info copy = t;
    copy.name = name;
    u.infos[t.oid] = copy;
    u.type_gen.fetch_add(1, std::memory_order_release);
    if (t.cat == category::enumeration)
    {
        // Labels given without their datums sit where CREATE TYPE puts them.
        for (size_t k = positions.size(); k < enum_labels.size(); ++k)
            positions.push_back(static_cast<int32_t>((k + 1) * 65536));
        positions.resize(enum_labels.size());
        u.labels[t.oid] = enum_values{std::move(enum_labels), std::move(positions)};
    }
}

void register_composite(std::shared_ptr<const composite_shape> s, type_oid array)
{
    // An OID a dropped base type had is no base type now, as for an enum, a domain and a range.
    unregister_base_type(s->oid);
    type_info t{};
    t.oid = s->oid;
    t.name = s->name;
    t.cat = category::composite;
    t.preferred = false;
    t.rep = phys::bytes;
    t.element = 0;
    t.array = array;
    t.length = -1;
    register_type(t);
    type_info a{};
    a.oid = array;
    const std::string array_name = "_" + s->name;
    a.name = array_name;
    a.cat = category::array;
    a.preferred = false;
    a.rep = phys::bytes;
    a.element = s->oid;
    a.array = 0;
    a.length = -1;
    if (array)
        register_type(a);
    user_types& u = users();
    std::lock_guard<std::mutex> g(u.m);
    u.shapes[s->oid] = std::move(s);
    u.shape_count.store(u.shapes.size(), std::memory_order_relaxed);
}

std::shared_ptr<const composite_shape> composite_of(type_oid t)
{
    if (t < 4096)
        return nullptr;
    user_types& u = users();
    std::lock_guard<std::mutex> g(u.m);
    const auto it = u.shapes.find(t);
    return it == u.shapes.end() ? nullptr : it->second;
}

void register_base_type(std::shared_ptr<const base_type_hooks> h)
{
    user_types& u = users();
    std::lock_guard<std::mutex> g(u.m);
    u.bases[h->oid] = std::move(h);
    u.base_count.store(u.bases.size(), std::memory_order_relaxed);
    u.base_gen.fetch_add(1, std::memory_order_release);
}

void unregister_base_type(type_oid t)
{
    user_types& u = users();
    std::lock_guard<std::mutex> g(u.m);
    u.bases.erase(t);
    u.base_count.store(u.bases.size(), std::memory_order_relaxed);
    u.base_gen.fetch_add(1, std::memory_order_release);
}

std::shared_ptr<const base_type_hooks> base_type_of(type_oid t)
{
    user_types& u = users();
    if (t < 8192 || u.base_count.load(std::memory_order_relaxed) == 0)
        return nullptr;
    std::lock_guard<std::mutex> g(u.m);
    const auto it = u.bases.find(t);
    return it == u.bases.end() ? nullptr : it->second;
}

bool is_base_type(type_oid t)
{
    user_types& u = users();
    if (t < 8192 || u.base_count.load(std::memory_order_relaxed) == 0)
        return false;
    // The thread's last answers, good while `bases` has not changed since: a Lua call asks per argument.
    struct seen
    {
        type_oid t;
        uint64_t gen;
        bool yes;
    };
    thread_local seen cache[4]{};
    seen& c = cache[t & 3];
    if (const uint64_t g = u.base_gen.load(std::memory_order_acquire); c.t == t && c.gen == g)
        return c.yes;
    std::lock_guard<std::mutex> g(u.m);
    c = {t, u.base_gen.load(std::memory_order_relaxed), u.bases.contains(t)};
    return c.yes;
}

namespace
{

thread_local db_error base_type_error;

void note_base_type_error(db_error e)
{
    if (base_type_error.sqlstate.empty())
        base_type_error = std::move(e);
}

int base_compare(const base_type_hooks& h, const datum& a, const datum& b)
{
    db_error e;
    if (h.cmp)
    {
        int c = 0;
        if (!h.cmp(a, b, c, e))
            note_base_type_error(std::move(e));
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    if (h.sortkey)
    {
        std::string x, y;
        if (!h.sortkey(a, x, e) || !h.sortkey(b, y, e))
            note_base_type_error(std::move(e));
        const int c = x.compare(y);
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    // Without a btree class only equality has a meaning: that of the stored bytes.
    const int c = a.s.view().compare(b.s.view());
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

// The bytes a base type's value keys and hashes by: its sort key where its class has one, else its stored bytes.
std::string_view base_key(const base_type_hooks& h, const datum& d, std::string& k)
{
    if (!h.sortkey)
        return d.s.view();
    db_error e;
    if (!h.sortkey(d, k, e))
        note_base_type_error(std::move(e));
    return k;
}

}   // namespace

bool take_base_type_error(db_error& out)
{
    if (base_type_error.sqlstate.empty())
        return false;
    if (out.sqlstate.empty())
        out = std::move(base_type_error);
    base_type_error = db_error{};
    return true;
}

void clear_base_type_error() { base_type_error = db_error{}; }

bool is_row_type(type_oid t)
{
    if (t == types::record)
        return true;
    const type_info* i = t < 4096 ? nullptr : type_of(t);
    return i && i->cat == category::composite;
}

const enum_values* enum_labels(type_oid t)
{
    user_types& u = users();
    std::lock_guard<std::mutex> g(u.m);
    const auto it = u.labels.find(t);
    return it == u.labels.end() ? nullptr : &it->second;
}

void enum_label_pending(type_oid t, const std::string& label, const void* owner, bool pending)
{
    user_types& u = users();
    std::lock_guard<std::mutex> g(u.m);
    auto& v = u.pending[t];
    const auto it = std::find(v.begin(), v.end(), std::pair<std::string, const void*>{label, owner});
    if (pending && it == v.end())
        v.emplace_back(label, owner), ++u.pending_count;
    else if (!pending && it != v.end())
        v.erase(it), --u.pending_count;
    if (v.empty())
        u.pending.erase(t);
}

std::optional<std::string> enum_pending(type_oid t, std::string_view label)
{
    user_types& u = users();
    if (u.pending_count.load(std::memory_order_relaxed) == 0)
        return std::nullopt;
    std::lock_guard<std::mutex> g(u.m);
    const auto it = u.pending.find(t);
    if (it == u.pending.end())
        return std::nullopt;
    for (const auto& [l, owner] : it->second)
        if (label.empty() || l == label)
            return l;
    return std::nullopt;
}

bool zone_of(std::string_view name, zone& out) { return dt::load_zone(name, out); }

// ── text ────────────────────────────────────────────────────────────────────

namespace
{

void array_to_text(type_oid elem, std::string_view bytes, std::string& out, const zone* tz);
bool array_from_text(type_ref t, std::string_view text, arena& a, datum& out, db_error& e, const zone* tz,
                     bool explicit_cast);

const zone& utc()
{
    static const zone z = [] {
        zone x;
        dt::load_zone("UTC", x);
        return x;
    }();
    return z;
}

}   // namespace

std::string encode_inet(const pg::inet_value& v)
{
    std::string out;
    out += static_cast<char>(v.family == 4 ? 0 : 1);
    for (int i = 0; i < v.size(); ++i)
    {
        const int from = i * 8;
        const uint8_t mask = v.bits >= from + 8 ? 0xff : v.bits <= from ? 0 : static_cast<uint8_t>(0xff << (8 - (v.bits - from)));
        out += static_cast<char>(v.addr[i] & mask);
    }
    out += static_cast<char>(v.bits);
    out.append(reinterpret_cast<const char*>(v.addr), static_cast<size_t>(v.size()));
    return out;
}

bool decode_inet(std::string_view s, pg::inet_value& v)
{
    if (s.empty() || (s[0] != 0 && s[0] != 1))
        return false;
    v = pg::inet_value{};
    v.family = s[0] == 0 ? 4 : 6;
    const size_t n = static_cast<size_t>(v.size());
    if (s.size() != 2 + 2 * n)
        return false;
    v.bits = static_cast<uint8_t>(s[1 + n]);
    std::memcpy(v.addr, s.data() + 2 + n, n);
    return true;
}

std::string encode_bits(std::string_view packed, uint32_t bits)
{
    std::string out;
    out.reserve(packed.size() + 6);
    for (const char c : packed)
    {
        out += c;
        if (c == 0)
            out += static_cast<char>(0xff);
    }
    out += '\0';
    out += '\0';
    for (int sh = 24; sh >= 0; sh -= 8)
        out += static_cast<char>((bits >> sh) & 0xff);
    return out;
}

bool decode_bits(std::string_view s, std::string& packed, uint32_t& bits)
{
    packed.clear();
    size_t i = 0;
    for (;;)
    {
        if (i + 1 >= s.size())
            return false;
        if (s[i] != 0)
            packed += s[i++];
        else if (static_cast<uint8_t>(s[i + 1]) == 0xff)
        {
            packed += '\0';
            i += 2;
        }
        else
            break;
    }
    i += 2;
    if (s.size() != i + 4)
        return false;
    bits = 0;
    for (int k = 0; k < 4; ++k)
        bits = (bits << 8) | static_cast<uint8_t>(s[i + static_cast<size_t>(k)]);
    return packed.size() == (bits + 7) / 8;
}

std::string encode_timetz(int64_t us, int32_t west)
{
    std::string out(12, '\0');
    const uint64_t utc = static_cast<uint64_t>(us + static_cast<int64_t>(west) * 1000000) ^ (uint64_t{1} << 63);
    const uint32_t z = static_cast<uint32_t>(west) ^ (uint32_t{1} << 31);
    for (int k = 0; k < 8; ++k)
        out[static_cast<size_t>(k)] = static_cast<char>(utc >> (56 - 8 * k));
    for (int k = 0; k < 4; ++k)
        out[static_cast<size_t>(8 + k)] = static_cast<char>(z >> (24 - 8 * k));
    return out;
}

void decode_timetz(std::string_view s, int64_t& us, int32_t& west)
{
    uint64_t utc = 0;
    uint32_t z = 0;
    for (size_t k = 0; k < 8 && k < s.size(); ++k)
        utc = (utc << 8) | static_cast<uint8_t>(s[k]);
    for (size_t k = 8; k < 12 && k < s.size(); ++k)
        z = (z << 8) | static_cast<uint8_t>(s[k]);
    west = static_cast<int32_t>(z ^ (uint32_t{1} << 31));
    us = static_cast<int64_t>(utc ^ (uint64_t{1} << 63)) - static_cast<int64_t>(west) * 1000000;
}

namespace
{

// cash_out as Postgres writes money under lc_monetary en_US or C: $, a comma per thousand, two decimals.
std::string money_text(int64_t v)
{
    const bool neg = v < 0;
    const uint64_t a = neg ? 0 - static_cast<uint64_t>(v) : static_cast<uint64_t>(v);
    std::string digits = std::to_string(a / 100);
    std::string grouped;
    for (size_t i = 0; i < digits.size(); ++i)
    {
        if (i && (digits.size() - i) % 3 == 0)
            grouped += ',';
        grouped += digits[i];
    }
    const unsigned cents = static_cast<unsigned>(a % 100);
    return std::string(neg ? "-$" : "$") + grouped + "." + static_cast<char>('0' + cents / 10) +
           static_cast<char>('0' + cents % 10);
}

// cash_in: blanks, $, a sign or an opening parenthesis, digits with commas, two decimals rounded half away from zero
// on the third, and a closing parenthesis, sign, $ or blanks after.
bool money_from_text(std::string_view text, int64_t& out, db_error& e)
{
    const auto q = [&] { return "\"" + std::string(text) + "\""; };
    const auto bad = [&] {
        e = err("22P02", "invalid input syntax for type money: " + q());
        return false;
    };
    const auto range = [&] {
        e = err("22003", "value " + q() + " is out of range for type money");
        return false;
    };
    size_t i = 0;
    const auto blanks = [&] {
        while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])))
            ++i;
    };
    int sgn = 1;
    blanks();
    if (i < text.size() && text[i] == '$')
        ++i;
    blanks();
    if (i < text.size() && text[i] == '-')
        sgn = -1, ++i;
    else if (i < text.size() && text[i] == '(')
        sgn = -1, ++i;
    else if (i < text.size() && text[i] == '+')
        ++i;
    blanks();
    if (i < text.size() && text[i] == '$')
        ++i;
    blanks();
    // Accumulated negative, as cash_in does, so INT64_MIN is reachable.
    int64_t value = 0;
    int dec = 0;
    bool seen_dot = false;
    for (; i < text.size(); ++i)
    {
        const char c = text[i];
        if (c >= '0' && c <= '9' && (!seen_dot || dec < 2))
        {
            if (__builtin_mul_overflow(value, 10, &value) || __builtin_sub_overflow(value, c - '0', &value))
                return range();
            if (seen_dot)
                ++dec;
        }
        else if (c == '.' && !seen_dot)
            seen_dot = true;
        else if (c != ',')
            break;
    }
    if (i < text.size() && text[i] >= '5' && text[i] <= '9' && __builtin_sub_overflow(value, 1, &value))
        return range();
    for (; dec < 2; ++dec)
        if (__builtin_mul_overflow(value, 10, &value))
            return range();
    while (i < text.size() && text[i] >= '0' && text[i] <= '9')
        ++i;
    for (; i < text.size(); ++i)
    {
        const char c = text[i];
        if (std::isspace(static_cast<unsigned char>(c)) || c == ')' || c == '$' || c == '+')
            continue;
        if (c == '-')
        {
            sgn = -1;
            continue;
        }
        return bad();
    }
    if (sgn > 0)
    {
        if (value == std::numeric_limits<int64_t>::min())
            return range();
        value = -value;
    }
    out = value;
    return true;
}

// macaddr_in's spellings: six bytes apart by : or -, two groups of three, three groups of two (with . or -), or none.
bool macaddr_from_text(std::string_view text, std::string& out)
{
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())))
        text.remove_prefix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())))
        text.remove_suffix(1);
    const auto hex = [](char c) {
        return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    };
    // Each pattern as the bytes of each group and the separator between them.
    struct pattern
    {
        int groups, per;
        char sep;
    };
    static constexpr pattern patterns[] = {{6, 1, ':'}, {6, 1, '-'}, {2, 3, ':'}, {2, 3, '-'}, {3, 2, '.'}, {3, 2, '-'},
                                           {1, 6, 0}};
    for (const pattern& p : patterns)
    {
        std::string bytes;
        size_t i = 0;
        bool ok = true;
        for (int g = 0; g < p.groups && ok; ++g)
        {
            if (g && (i >= text.size() || text[i++] != p.sep))
                ok = false;
            for (int b = 0; b < p.per && ok; ++b)
            {
                // A byte alone in its group may have one digit, as %2x reads it.
                int v = i < text.size() ? hex(text[i]) : -1;
                if (v < 0)
                {
                    ok = false;
                    break;
                }
                ++i;
                if (i < text.size() && hex(text[i]) >= 0)
                    v = v * 16 + hex(text[i++]);
                else if (p.per != 1)
                    ok = false;
                bytes += static_cast<char>(v);
            }
        }
        if (ok && i == text.size())
        {
            out = std::move(bytes);
            return true;
        }
    }
    return false;
}

// macaddr8_in: pairs of hex digits, one separator (:, - or .) used throughout between pairs; six bytes take ff:fe in
// their middle.
bool macaddr8_from_text(std::string_view text, std::string& out)
{
    const auto hex = [](char c) {
        return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    };
    size_t i = 0;
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])))
        ++i;
    std::string bytes;
    char spacer = 0;
    while (i < text.size() && !std::isspace(static_cast<unsigned char>(text[i])))
    {
        if (bytes.size() && (text[i] == ':' || text[i] == '-' || text[i] == '.'))
        {
            if (spacer && spacer != text[i])
                return false;
            spacer = text[i++];
            if (i >= text.size() || hex(text[i]) < 0)
                return false;
        }
        if (i + 1 >= text.size() || hex(text[i]) < 0 || hex(text[i + 1]) < 0 || bytes.size() == 8)
            return false;
        bytes += static_cast<char>(hex(text[i]) * 16 + hex(text[i + 1]));
        i += 2;
    }
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])))
        ++i;
    if (i != text.size() || (bytes.size() != 6 && bytes.size() != 8))
        return false;
    if (bytes.size() == 6)
        bytes.insert(3, "\xff\xfe", 2);
    out = std::move(bytes);
    return true;
}

// bit_in and varbit_in: B or no prefix for binary digits, X for hexadecimal ones.
bool bits_from_text(std::string_view text, std::string& packed, uint32_t& bits, db_error& e)
{
    bool hexd = false;
    if (!text.empty() && (text[0] == 'b' || text[0] == 'B'))
        text.remove_prefix(1);
    else if (!text.empty() && (text[0] == 'x' || text[0] == 'X'))
    {
        hexd = true;
        text.remove_prefix(1);
    }
    packed.clear();
    bits = 0;
    for (const char c : text)
    {
        int v = -1;
        if (hexd)
            v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        else
            v = c == '0' ? 0 : c == '1' ? 1 : -1;
        if (v < 0)
        {
            e = err("22P02", "\"" + std::string(1, c) + "\" is not a valid " + (hexd ? "hexadecimal" : "binary") + " digit");
            return false;
        }
        for (int k = hexd ? 3 : 0; k >= 0; --k)
        {
            if (bits % 8 == 0)
                packed += '\0';
            if ((v >> k) & 1)
                packed.back() = static_cast<char>(packed.back() | (0x80 >> (bits % 8)));
            ++bits;
        }
    }
    return true;
}

}   // namespace

bool hold_bits(type_ref t, std::string& datum_bytes, bool explicit_cast, db_error& e)
{
    if (t.typmod <= 0 || (t.oid != types::bit && t.oid != types::varbit))
        return true;
    std::string packed;
    uint32_t bits = 0;
    if (!decode_bits(datum_bytes, packed, bits))
        return true;
    const uint32_t n = static_cast<uint32_t>(t.typmod);
    if (bits == n || (t.oid == types::varbit && bits < n))
        return true;
    if (!explicit_cast)
    {
        e = t.oid == types::bit ? err("22026", "bit string length " + std::to_string(bits) + " does not match type bit(" +
                                                   std::to_string(n) + ")")
                                : err("22001", "bit string too long for type bit varying(" + std::to_string(n) + ")");
        return false;
    }
    // An explicit cast cuts on the right, and to bit(n) pads with zeros there.
    packed.resize((n + 7) / 8, '\0');
    if (n % 8)
        packed.back() = static_cast<char>(packed.back() & (0xff << (8 - n % 8)));
    datum_bytes = encode_bits(packed, n);
    return true;
}

void to_text(type_ref t, const datum& d, std::string& out, const zone* tz)
{
    const type_info* info = type_of(t.oid);
    if (t.oid == types::int2vector || t.oid == types::oidvector)
    {
        // int2vectorout: the elements apart by blanks, without braces or bounds.
        std::string a;
        array_to_text(info->element, d.s.view(), a, tz);
        const size_t eq = a.empty() || a[0] != '[' ? std::string::npos : a.find('=');
        std::string_view v = std::string_view(a).substr(eq == std::string::npos ? 0 : eq + 1);
        if (v.size() >= 2 && v.front() == '{' && v.back() == '}')
            v = v.substr(1, v.size() - 2);
        for (const char c : v)
            out += c == ',' ? ' ' : c;
        return;
    }
    if (info && info->cat == category::array)
        return array_to_text(info->element, d.s.view(), out, tz);
    if (info && info->cat == category::range)
        return range_to_text(t.oid, d, out, tz);
    if (info && info->cat == category::geometric)
        return geo_to_text(t.oid, d, out, tz);
    if (const auto h = base_type_of(t.oid))
    {
        db_error e;
        if (!h->out)
            note_base_type_error(db_error{"42809", "type \"" + std::string(info ? info->name : "?") + "\" is only a shell"});
        else if (!h->out(d, out, e))
            note_base_type_error(std::move(e));
        return;
    }
    if (is_row_type(t.oid))
    {
        // record_out: (a,b,) with a NULL left empty, a value quoted where it is empty or holds a blank or one of "\(),.
        arena a;
        record_value r;
        record_read(d.s, a, r);
        out += '(';
        for (size_t i = 0; i < r.values.size(); ++i)
        {
            if (i)
                out += ',';
            if (r.nulls[i])
                continue;
            std::string v;
            to_text(r.types[i], r.values[i], v, tz);
            const bool quote = v.empty() || v.find_first_of("\"\\(), \t\n\r\v\f") != std::string::npos;
            if (!quote)
            {
                out += v;
                continue;
            }
            out += '"';
            for (const char c : v)
            {
                if (c == '"' || c == '\\')
                    out += c;
                out += c;
            }
            out += '"';
        }
        // A column added to the type since the value was stored reads NULL.
        if (const auto sh = t.oid != types::record ? composite_of(t.oid) : nullptr)
            for (size_t i = r.values.size(); i < sh->names.size(); ++i)
                if (i)
                    out += ',';
        out += ')';
        return;
    }
    if (info && info->cat == category::enumeration)
    {
        if (const enum_values* l = enum_labels(t.oid))
        {
            const auto it = std::lower_bound(l->positions.begin(), l->positions.end(), d.i32);
            if (it != l->positions.end() && *it == d.i32)
                out += l->labels[static_cast<size_t>(it - l->positions.begin())];
        }
        return;
    }
    switch (t.oid)
    {
    case types::bool_: out += d.b ? 't' : 'f'; return;
    case types::int2: out += std::to_string(d.i16); return;
    case types::int4:
    case types::regclass:
    case types::regtype:
    case types::regprocedure:
    case types::regnamespace:
    case types::regrole:
    case types::regdatabase:
    case types::regproc: out += std::to_string(d.i32); return;
    case types::oid: out += std::to_string(static_cast<uint32_t>(d.i32)); return;
    case types::tid:
        out += "(" + std::to_string(static_cast<uint64_t>(d.i64) >> 16) + "," + std::to_string(d.i64 & 0xffff) + ")";
        return;
    case types::int8: out += std::to_string(d.i64); return;
    case types::money: out += money_text(d.i64); return;
    case types::pg_lsn: out += pg::pg_lsn_text(static_cast<uint64_t>(d.i64)); return;
    case types::oid8: out += std::to_string(static_cast<uint64_t>(d.i64)); return;
    case types::vector:
    case types::halfvec:
    case types::sparsevec: vec::to_text(t.oid, d.s.view(), out); return;
    case types::macaddr:
    case types::macaddr8:
    {
        static constexpr char hexc[] = "0123456789abcdef";
        for (size_t i = 0; i < d.s.n; ++i)
        {
            const auto c = static_cast<uint8_t>(d.s.p[i]);
            if (i)
                out += ':';
            out += hexc[c >> 4];
            out += hexc[c & 15];
        }
        return;
    }
    case types::bit:
    case types::varbit:
    {
        std::string packed;
        uint32_t bits = 0;
        if (decode_bits(d.s.view(), packed, bits))
            for (uint32_t i = 0; i < bits; ++i)
                out += (static_cast<uint8_t>(packed[i / 8]) >> (7 - i % 8)) & 1 ? '1' : '0';
        return;
    }
    case types::timetz:
    {
        int64_t us = 0;
        int32_t west = 0;
        decode_timetz(d.s.view(), us, west);
        out += dt::timetz_text(us, west);
        return;
    }
    case types::inet:
    case types::cidr:
    {
        pg::inet_value v;
        if (decode_inet(d.s.view(), v))
            out += pg::format_inet(v, t.oid == types::cidr);
        return;
    }
    case types::float4:
        out += tz && tz->mysql_floats ? mysql_float_text(d.f32, true) : float4_text(d.f32, tz ? tz->extra_float_digits : 1);
        return;
    case types::float8:
        out += tz && tz->mysql_floats ? mysql_float_text(d.f64, false) : float8_text(d.f64, tz ? tz->extra_float_digits : 1);
        return;
    case types::numeric: out += d.num->text(); return;
    case types::date: out += dt::date_text(d.i32, tz); return;
    case types::time: out += dt::time_text(d.i64); return;
    case types::timestamp: out += dt::timestamp_text(d.i64, tz); return;
    case types::timestamptz: out += dt::timestamptz_text(d.i64, tz ? *tz : utc()); return;
    case types::interval: out += dt::interval_text(d.iv, tz); return;
    case types::bytea:
    {
        if (tz && tz->bytea_escape)
        {
            // byteaout's escape form: printable ASCII as itself, the backslash doubled, the rest as \ooo.
            for (size_t i = 0; i < d.s.n; ++i)
            {
                const auto c = static_cast<uint8_t>(d.s.p[i]);
                if (c == '\\')
                    out += "\\\\";
                else if (c < 0x20 || c > 0x7e)
                {
                    out += '\\';
                    out += static_cast<char>('0' + (c >> 6));
                    out += static_cast<char>('0' + ((c >> 3) & 7));
                    out += static_cast<char>('0' + (c & 7));
                }
                else
                    out += static_cast<char>(c);
            }
            return;
        }
        static constexpr char hex[] = "0123456789abcdef";
        out += "\\x";
        for (size_t i = 0; i < d.s.n; ++i)
        {
            const auto c = static_cast<uint8_t>(d.s.p[i]);
            out += hex[c >> 4];
            out += hex[c & 15];
        }
        return;
    }
    case types::uuid:
    {
        static constexpr char hex[] = "0123456789abcdef";
        for (int i = 0; i < 16; ++i)
        {
            if (i == 4 || i == 6 || i == 8 || i == 10)
                out += '-';
            out += hex[d.uuid[i] >> 4];
            out += hex[d.uuid[i] & 15];
        }
        return;
    }
    default: out.append(d.s.p, d.s.n); return;
    }
}

// varchar(n) and bpchar(n) as their input functions hold a value: too long is 22001 unless the rest is blanks, which
// go; bpchar pads with blanks to n.
bool hold_string(type_ref t, std::string& s, db_error& e, bool explicit_cast)
{
    if (t.typmod < 4 || (t.oid != types::varchar && t.oid != types::bpchar))
        return true;
    const size_t n = static_cast<size_t>(t.typmod - 4);
    const size_t len = char_count(s);
    if (len > n)
    {
        const size_t cut = char_prefix(s, n);
        if (!explicit_cast && s.find_first_not_of(' ', cut) != std::string::npos)
        {
            e = err("22001", std::string("value too long for type ") +
                                 (t.oid == types::varchar ? "character varying(" : "character(") + std::to_string(n) + ")");
            return false;
        }
        s.resize(cut);
    }
    else if (t.oid == types::bpchar && len < n)
        s.append(n - len, ' ');
    return true;
}

// What 'now', 'today' and the like read: the open transaction's start, else the clock.
static int64_t input_now(const zone* tz)
{
    if (tz && tz->xact_ts)
        return tz->xact_ts;
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return us - 946684800LL * 1000000;
}

// record_in: (a,b,) with an empty field NULL, a field quoted in "" ("" for a quote inside), \ escaping the next
// character, blanks kept as written, each field read by its type's input.
static bool record_from_text(const composite_shape& sh, std::string_view text, arena& a, datum& out, db_error& e,
                             const zone* tz)
{
    const auto bad = [&](const char* detail) {
        e = err("22P02", "malformed record literal: \"" + std::string(text) + "\"");
        e.detail = detail;
        return false;
    };
    size_t i = 0;
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])))
        ++i;
    if (i >= text.size() || text[i++] != '(')
        return bad("Missing left parenthesis.");
    record_value v;
    v.names = sh.names;
    v.types = sh.types;
    std::string field;
    for (size_t c = 0; c < sh.types.size(); ++c)
    {
        if (c > 0)
        {
            if (i < text.size() && text[i] == ',')
                ++i;
            else
                return bad(i >= text.size() ? "Unexpected end of input." : "Too few columns.");
        }
        if (i >= text.size())
            return bad("Unexpected end of input.");
        datum d{};
        if (text[i] == ',' || text[i] == ')')
        {
            v.values.push_back(d);
            v.nulls.push_back(true);
            continue;
        }
        field.clear();
        bool quoted = false;
        while (quoted || (i < text.size() && text[i] != ',' && text[i] != ')'))
        {
            if (i >= text.size())
                return bad("Unexpected end of input.");
            const char ch = text[i++];
            if (ch == '\\')
            {
                if (i >= text.size())
                    return bad("Unexpected end of input.");
                field += text[i++];
            }
            else if (ch == '"')
            {
                if (!quoted)
                    quoted = true;
                else if (i < text.size() && text[i] == '"')
                    field += text[i++];
                else
                    quoted = false;
            }
            else
                field += ch;
        }
        if (!from_text(sh.types[c], field, a, d, e, tz, false))
            return false;
        v.values.push_back(d);
        v.nulls.push_back(false);
    }
    if (i >= text.size() || text[i++] != ')')
        return bad(i > text.size() ? "Unexpected end of input." : "Too many columns.");
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])))
        ++i;
    if (i < text.size())
        return bad("Junk after right parenthesis.");
    out.s = record_write(v, a);
    return true;
}

namespace
{
text_input g_jsonpath_input = nullptr;
}

void set_jsonpath_input(text_input f) { g_jsonpath_input = f; }

bool from_text(type_ref t, std::string_view text, arena& a, datum& out, db_error& e, const zone* tz)
{
    return from_text(t, text, a, out, e, tz, false);
}

namespace
{

// A name of an aclitem: plain, or quoted with "" for a quote; `at` past it.
bool acl_name_at(std::string_view s, size_t& at)
{
    if (at < s.size() && s[at] == '"')
    {
        for (++at; at < s.size(); ++at)
            if (s[at] == '"')
            {
                if (at + 1 < s.size() && s[at + 1] == '"')
                    ++at;
                else
                    return ++at, true;
            }
        return false;
    }
    const size_t from = at;
    while (at < s.size() && (std::isalnum(static_cast<unsigned char>(s[at])) || s[at] == '_' || s[at] == '-' ||
                             static_cast<unsigned char>(s[at]) >= 0x80))
        ++at;
    return at > from;
}

}   // namespace

std::string aclitem_refusal(std::string_view s, std::string& hint)
{
    size_t at = 0;
    const auto blanks = [&] {
        while (at < s.size() && std::isspace(static_cast<unsigned char>(s[at])))
            ++at;
    };
    blanks();
    const size_t from = at;
    if (at < s.size() && s[at] != '=' && !acl_name_at(s, at))
        return "unterminated name";
    const std::string_view word = s.substr(from, at - from);
    blanks();
    if (at < s.size() && s[at] != '=' && !word.empty())
    {
        // A name before anything but '=' is a key word, "group" or "user", and the grantee follows it.
        if (word != "group" && word != "user")
        {
            hint = "ACL key word must be \"group\" or \"user\".";
            return "unrecognized key word: \"" + std::string(word) + "\"";
        }
        if (!acl_name_at(s, at))
        {
            hint = "A name must follow the \"group\" or \"user\" key word.";
            return "missing name";
        }
        blanks();
    }
    if (at >= s.size() || s[at] != '=')
        return "missing \"=\" sign";
    for (++at; at < s.size() && s[at] != '/' && !std::isspace(static_cast<unsigned char>(s[at])); ++at)
        if (s[at] != '*' && std::string_view("arwdDxtXUCTcsAm").find(s[at]) == std::string_view::npos)
            return "invalid mode character: must be one of \"arwdDxtXUCTcsAm\"";
    if (at < s.size() && s[at] == '/')
    {
        ++at;
        if (at >= s.size() || !acl_name_at(s, at))
            return "a name must follow the \"/\" sign";
    }
    blanks();
    return at < s.size() ? "extra garbage at the end of the ACL specification" : std::string();
}

bool from_text(type_ref t, std::string_view text, arena& a, datum& out, db_error& e, const zone* tz, bool explicit_cast)
{
    const type_info* info = type_of(t.oid);
    if (!info)
    {
        e = err("42704", "type with OID " + std::to_string(t.oid) + " does not exist");
        return false;
    }
    if (t.oid == types::int2vector || t.oid == types::oidvector)
    {
        // int2vectorin: numbers apart by blanks (or an array's braces), held as an array from 0.
        std::string_view v = text;
        if (v.size() >= 2 && v.front() == '{' && v.back() == '}')
            v = v.substr(1, v.size() - 2);
        std::string items;
        size_t n = 0;
        for (size_t i = 0; i < v.size();)
        {
            while (i < v.size() && (v[i] == ' ' || v[i] == ','))
                ++i;
            const size_t from = i;
            while (i < v.size() && v[i] != ' ' && v[i] != ',')
                ++i;
            if (i > from)
            {
                items += (n++ ? "," : "") + std::string(v.substr(from, i - from));
            }
        }
        const std::string as_array = n ? "[0:" + std::to_string(n - 1) + "]={" + items + "}" : "{}";
        return array_from_text(t, as_array, a, out, e, tz, explicit_cast);
    }
    if (info->cat == category::array)
        return array_from_text(t, text, a, out, e, tz, explicit_cast);
    if (t.oid == types::record)
    {
        e = err("0A000", "input of anonymous composite types is not implemented");
        return false;
    }
    if (info->cat == category::composite)
    {
        const std::shared_ptr<const composite_shape> sh = composite_of(t.oid);
        if (!sh)
        {
            e = err("42704", "type with OID " + std::to_string(t.oid) + " does not exist");
            return false;
        }
        return record_from_text(*sh, text, a, out, e, tz);
    }
    if (info->cat == category::range)
        return range_from_text(t.oid, text, a, out, e, tz);
    if (info->cat == category::geometric)
        return geo_from_text(t.oid, text, a, out, e);
    if (const auto h = base_type_of(t.oid))
    {
        if (!h->in)
        {
            e = err("42809", "type \"" + std::string(info->name) + "\" is only a shell");
            return false;
        }
        return h->in(text, a, out, e);
    }
    if (info->cat == category::enumeration)
    {
        const enum_values* l = enum_labels(t.oid);
        for (size_t i = 0; l && i < l->labels.size(); ++i)
            if (l->labels[i] == text)
            {
                if (enum_pending(t.oid, text))
                {
                    e = err("55P04", "unsafe use of new value \"" + std::string(text) + "\" of enum type " +
                                         std::string(info->name));
                    e.hint = "New enum values must be committed before they can be used.";
                    return false;
                }
                out.i32 = l->positions[i];
                return true;
            }
        e = err("22P02", "invalid input value for enum " + std::string(info->name) + ": \"" + std::string(text) + "\"");
        return false;
    }
    switch (t.oid)
    {
    case types::tid:
    {
        // Postgres' tidin: "(block,item)", each read by strtoul, a block that wraps from a negative int32 taken.
        const std::string str(text);
        const auto bad = [&] {
            e = err("22P02", "invalid input syntax for type tid: \"" + str + "\"");
            return false;
        };
        const char* coord[2] = {nullptr, nullptr};
        int n = 0;
        for (const char* p = str.c_str(); *p && n < 2 && *p != ')'; ++p)
            if (*p == ',' || (*p == '(' && n == 0))
                coord[n++] = p + 1;
        if (n < 2)
            return bad();
        char* end = nullptr;
        errno = 0;
        const unsigned long blk = std::strtoul(coord[0], &end, 10);
        if (errno || *end != ',')
            return bad();
        const auto block = static_cast<uint32_t>(blk);
        if (blk != static_cast<unsigned long>(block) &&
            blk != static_cast<unsigned long>(static_cast<long>(static_cast<int32_t>(block))))
            return bad();
        errno = 0;
        const unsigned long item = std::strtoul(coord[1], &end, 10);
        if (errno || *end != ')' || item > 0xffff)
            return bad();
        out.i64 = static_cast<int64_t>((static_cast<uint64_t>(block) << 16) | item);
        return true;
    }
    case types::bool_:
        if (!parse_bool(text, out.b))
        {
            e = err("22P02", "invalid input syntax for type boolean: \"" + std::string(text) + "\"");
            return false;
        }
        return true;
    case types::int2:
    case types::int4:
    case types::int8:
    case types::oid:
    case types::regproc:
    case types::regprocedure:
    case types::regclass:
    case types::regtype:
    case types::regnamespace:
    case types::regrole:
    case types::regdatabase:
    {
        int64_t v = 0;
        const type_oid as = t.oid == types::oid || t.oid == types::regclass || t.oid == types::regtype || t.oid == types::regproc ||
                                    t.oid == types::regprocedure || t.oid == types::regnamespace || t.oid == types::regrole ||
                                    t.oid == types::regdatabase
                                ? types::int8 : t.oid;
        if (!parse_int(text, as, v, e))
            return false;
        if (t.oid == types::int2)
            out.i16 = static_cast<int16_t>(v);
        else if (t.oid == types::int8)
            out.i64 = v;
        else if (t.oid == types::int4)
            out.i32 = static_cast<int32_t>(v);
        else
        {
            if (v < 0 || v > 0xffffffffLL)
            {
                e = err("22003", "value \"" + std::string(text) + "\" is out of range for type oid");
                return false;
            }
            out.i32 = static_cast<int32_t>(static_cast<uint32_t>(v));
        }
        return true;
    }
    case types::float4:
    case types::float8:
    {
        double v = 0;
        if (!parse_float(text, t.oid == types::float4, v, e))
            return false;
        if (t.oid == types::float4)
            out.f32 = static_cast<float>(v);
        else
            out.f64 = v;
        return true;
    }
    case types::numeric:
    {
        numeric n;
        bool over = false;
        if (!numeric::parse(text, n, &over))
        {
            e = over ? err("22003", "value overflows numeric format")
                     : err("22P02", "invalid input syntax for type numeric: \"" + std::string(text) + "\"");
            return false;
        }
        if (t.typmod >= 4)
        {
            const int32_t m = t.typmod - 4;
            std::string why;
            // The scale in eleven bits with its sign, as make_numeric_typmod packs it (numeric(3,-6)).
            if (!n.apply_typmod(m >> 16, ((m & 0x7ff) ^ 1024) - 1024, why))
            {
                e = db_error{"22003", "numeric field overflow", why};
                return false;
            }
        }
        out.num = a.own(std::move(n));
        return true;
    }
    case types::date:
    case types::time:
    case types::timestamp:
    case types::timestamptz:
    {
        const dt::what w = t.oid == types::date ? dt::what::date : t.oid == types::time ? dt::what::time
                         : t.oid == types::timestamp ? dt::what::timestamp : dt::what::timestamptz;
        int64_t v = 0;
        if (!dt::parse(text, w, tz ? tz : &utc(), input_now(tz), t.oid == types::date ? -1 : t.typmod, v, e))
            return false;
        if (t.oid == types::date)
            out.i32 = static_cast<int32_t>(v);
        else
            out.i64 = v;
        return true;
    }
    case types::interval: return dt::parse_interval(text, t.typmod, out.iv, e, tz);
    case types::bytea:
    {
        std::string b;
        if (!parse_bytea(text, b, e))
            return false;
        out.s = a.own(std::move(b));
        return true;
    }
    case types::uuid: return parse_uuid(text, out.uuid, e);   // string_to_uuid takes no blanks around it
    case types::money: return money_from_text(text, out.i64, e);
    case types::oid8:
    {
        // strtoull's reading, as Postgres' uint64in_subr: a base by its prefix, a sign that wraps, blanks around.
        const std::string s(text);
        errno = 0;
        char* end = nullptr;
        const unsigned long long v = std::strtoull(s.c_str(), &end, 0);
        const bool none = end == s.c_str() || (errno && errno != ERANGE);
        while (!none && *end && std::isspace(static_cast<unsigned char>(*end)))
            ++end;
        if (none || *end)
        {
            e = err("22P02", "invalid input syntax for type oid8: \"" + s + "\"");
            return false;
        }
        if (errno == ERANGE)
        {
            e = err("22003", "value \"" + s + "\" is out of range for type oid8");
            return false;
        }
        out.i64 = static_cast<int64_t>(v);
        return true;
    }
    case types::pg_lsn:
    {
        uint64_t v = 0;
        if (!pg::parse_pg_lsn(text, v))
        {
            e = err("22P02", "invalid input syntax for type pg_lsn: \"" + std::string(text) + "\"");
            return false;
        }
        out.i64 = static_cast<int64_t>(v);
        return true;
    }
    case types::vector:
    case types::halfvec:
    case types::sparsevec:
    {
        std::string bytes;
        if (!vec::from_text(t.oid, text, t.typmod, bytes, e))
            return false;
        out.s = a.own(std::move(bytes));
        return true;
    }
    case types::macaddr:
    case types::macaddr8:
    {
        std::string bytes;
        if (!(t.oid == types::macaddr ? macaddr_from_text(text, bytes) : macaddr8_from_text(text, bytes)))
        {
            e = err("22P02", std::string("invalid input syntax for type ") + std::string(info->name) + ": \"" +
                                 std::string(text) + "\"");
            return false;
        }
        out.s = a.own(std::move(bytes));
        return true;
    }
    case types::bit:
    case types::varbit:
    {
        std::string packed;
        uint32_t bits = 0;
        if (!bits_from_text(text, packed, bits, e))
            return false;
        std::string enc = encode_bits(packed, bits);
        if (!hold_bits(t, enc, explicit_cast, e))
            return false;
        out.s = a.own(std::move(enc));
        return true;
    }
    case types::timetz:
    {
        int64_t us = 0;
        int32_t west = 0;
        if (!dt::parse_timetz(text, tz ? tz : &utc(), input_now(tz), t.typmod, us, west, e))
            return false;
        out.s = a.own(encode_timetz(us, west));
        return true;
    }
    case types::inet:
    case types::cidr:
    {
        pg::inet_value v;
        const bool cidr = t.oid == types::cidr;
        const pg::inet_parse r = pg::parse_inet(text, cidr, v);
        if (r == pg::inet_parse::bits_right_of_mask)
        {
            e = err("22P02", "invalid cidr value: \"" + std::string(text) + "\"");
            e.detail = "Value has bits set to right of mask.";
            return false;
        }
        if (r != pg::inet_parse::ok)
        {
            e = err("22P02", std::string("invalid input syntax for type ") + (cidr ? "cidr" : "inet") + ": \"" +
                                 std::string(text) + "\"");
            return false;
        }
        out.s = a.own(encode_inet(v));
        return true;
    }
    case types::jsonpath:
    {
        std::string p;
        if (!g_jsonpath_input)
        {
            e = err("0A000", "jsonpath is not available here");
            return false;
        }
        if (!g_jsonpath_input(text, p, e))
            return false;
        out.s = a.own(std::move(p));
        return true;
    }
    case types::json:
    case types::jsonb:
    {
        std::string j;
        if (!parse_json(text, t.oid == types::jsonb, j, e))
            return false;
        out.s = a.own(std::move(j));
        return true;
    }
    case types::aclitem:
    {
        // aclitemin: grantee (empty for PUBLIC), '=', rights with '*' for the grant option, '/', grantor.
        std::string hint;
        if (std::string why = aclitem_refusal(text, hint); !why.empty())
        {
            e = err("22P02", std::move(why));
            e.hint = std::move(hint);
            return false;
        }
        out.s = a.own(std::string(text));
        return true;
    }
    case types::name:
    {
        std::string s(text);
        if (s.size() > 63)
            s.resize(char_prefix(s, char_count(s.substr(0, 63))));
        out.s = a.own(std::move(s));
        return true;
    }
    default:
    {
        std::string s(text);
        if (!utf8::valid(s))
        {
            e = err("22021", "invalid byte sequence for encoding \"UTF8\"");
            return false;
        }
        if (!hold_string(t, s, e, explicit_cast))
            return false;
        out.s = a.own(std::move(s));
        return true;
    }
    }
}

// ── arrays ──────────────────────────────────────────────────────────────────

namespace
{

// One element written as a row writes a column.
void put_value(type_oid t, const datum& d, std::string& out);
bool get_value(type_oid t, std::string_view s, size_t& at, arena& a, datum& out);

// Whether an array element's text needs quotes: empty, NULL, blanks, or one of {}," \.
bool needs_quotes(std::string_view s, char delim = ',')
{
    if (s.empty())
        return true;
    std::string l(s);
    for (char& c : l)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (l == "null")
        return true;
    for (const char c : s)
        if (c == '{' || c == '}' || c == delim || c == '"' || c == '\\' || std::isspace(static_cast<unsigned char>(c)))
            return true;
    return false;
}

struct array_head
{
    type_oid elem{0};
    std::vector<int32_t> dims, lbounds;
    std::vector<bool> nulls;
    size_t count() const
    {
        size_t n = dims.empty() ? 0 : 1;
        for (const int32_t d : dims)
            n *= static_cast<size_t>(d);
        return n;
    }
};

bool read_head(std::string_view s, array_head& h, size_t& at)
{
    at = 0;
    if (s.size() < 5)
        return s.empty();
    std::memcpy(&h.elem, s.data(), 4);
    at = 4;
    const auto nd = static_cast<uint8_t>(s[at++]);
    for (int i = 0; i < nd; ++i)
    {
        uint64_t d = 0, lb = 0;
        if (!get_varint(s, at, d) || !get_varint(s, at, lb))
            return false;
        h.dims.push_back(static_cast<int32_t>(d));
        h.lbounds.push_back(static_cast<int32_t>(static_cast<int64_t>(lb) - 0x40000000));
    }
    const size_t n = h.count();
    h.nulls.assign(n, false);
    if ((n + 7) / 8 > s.size() - at)
        return false;
    for (size_t i = 0; i < n; ++i)
        h.nulls[i] = (static_cast<uint8_t>(s[at + i / 8]) >> (i % 8)) & 1;
    at += (n + 7) / 8;
    return true;
}

void write_head(const array_head& h, std::string& out)
{
    put_le(out, &h.elem, 4);
    out += static_cast<char>(h.dims.size());
    for (size_t i = 0; i < h.dims.size(); ++i)
    {
        put_varint(out, static_cast<uint64_t>(h.dims[i]));
        put_varint(out, static_cast<uint64_t>(static_cast<int64_t>(h.lbounds[i]) + 0x40000000));
    }
    std::string bits((h.nulls.size() + 7) / 8, '\0');
    for (size_t i = 0; i < h.nulls.size(); ++i)
        if (h.nulls[i])
            bits[i / 8] = static_cast<char>(bits[i / 8] | (1 << (i % 8)));
    out += bits;
}

void array_to_text(type_oid elem, std::string_view bytes, std::string& out, const zone* tz)
{
    array_head h;
    size_t at = 0;
    if (!read_head(bytes, h, at) || h.dims.empty())
    {
        out += "{}";
        return;
    }
    if (std::any_of(h.lbounds.begin(), h.lbounds.end(), [](int32_t b) { return b != 1; }))
    {
        for (size_t i = 0; i < h.dims.size(); ++i)
            out += "[" + std::to_string(h.lbounds[i]) + ":" + std::to_string(h.lbounds[i] + h.dims[i] - 1) + "]";
        out += "=";
    }
    arena a;
    const size_t n = h.count();
    // box's typdelim is ';', every other type's ','.
    const char delim = elem == types::box ? ';' : ',';
    // The braces of each dimension open and close where the element's index wraps.
    std::vector<size_t> idx(h.dims.size(), 0);
    for (size_t d = 0; d < h.dims.size(); ++d)
        out += '{';
    for (size_t i = 0; i < n; ++i)
    {
        if (i > 0)
        {
            // Close the dimensions that wrapped, then reopen them.
            size_t closed = 0;
            for (size_t d = h.dims.size(); d-- > 1;)
            {
                if (idx[d] == 0)
                    ++closed;
                else
                    break;
            }
            for (size_t k = 0; k < closed; ++k)
                out += '}';
            out += delim;
            for (size_t k = 0; k < closed; ++k)
                out += '{';
        }
        if (h.nulls[i])
            out += "NULL";
        else
        {
            datum d{};
            get_value(elem, bytes, at, a, d);
            std::string s;
            to_text(type_ref{elem, -1}, d, s, tz);
            if (needs_quotes(s, delim))
            {
                out += '"';
                for (const char c : s)
                {
                    if (c == '"' || c == '\\')
                        out += '\\';
                    out += c;
                }
                out += '"';
            }
            else
                out += s;
        }
        for (size_t d = h.dims.size(); d-- > 0;)
        {
            if (++idx[d] < static_cast<size_t>(h.dims[d]))
                break;
            idx[d] = 0;
        }
    }
    for (size_t d = 0; d < h.dims.size(); ++d)
        out += '}';
}

bool array_from_text(type_ref t, std::string_view text, arena& a, datum& out, db_error& e, const zone* tz,
                     bool explicit_cast)
{
    const type_info* info = type_of(t.oid);
    const type_oid elem = info->element;
    const auto q = [&] { return "\"" + std::string(text) + "\""; };
    const auto bad = [&](const char* detail) {
        e = err("22P02", "malformed array literal: " + q());
        e.message += std::string("\n") + detail;
        return false;
    };
    std::string_view s = strip(text);
    array_head h;
    h.elem = elem;
    const char delim = elem == types::box ? ';' : ',';
    std::vector<int32_t> given_lb;
    // [1:3]={...}: the bounds first.
    if (!s.empty() && s[0] == '[')
    {
        while (!s.empty() && s[0] == '[')
        {
            const size_t close = s.find(']');
            if (close == std::string_view::npos)
                return bad("Missing \"]\" after array dimensions.");
            const std::string_view b = s.substr(1, close - 1);
            const size_t colon = b.find(':');
            given_lb.push_back(colon == std::string_view::npos ? 1 : std::atoi(std::string(b.substr(0, colon)).c_str()));
            s.remove_prefix(close + 1);
        }
        if (s.empty() || s[0] != '=')
            return bad("Missing \"=\" after array dimensions.");
        s.remove_prefix(1);
        s = strip(s);
    }
    if (s.empty() || s[0] != '{')
        return bad("Array value must start with \"{\" or dimension information.");
    // Elements and the shape they come in.
    std::vector<std::optional<std::string>> items;
    std::vector<int32_t> counts;   // elements per level seen in the current group
    std::vector<int32_t> dims;
    int depth = 0, max_depth = 0;
    size_t i = 0;
    bool expect_item = true;
    std::vector<int32_t> level_count;
    while (i < s.size())
    {
        const char c = s[i];
        if (std::isspace(static_cast<unsigned char>(c)))
        {
            ++i;
            continue;
        }
        if (c == '{')
        {
            ++depth;
            max_depth = std::max(max_depth, depth);
            if (level_count.size() < static_cast<size_t>(depth))
                level_count.push_back(0);
            level_count[static_cast<size_t>(depth - 1)] = 0;
            ++i;
            expect_item = true;
            continue;
        }
        if (c == '}')
        {
            if (depth == 0)
                return bad("Unexpected \"}\" character.");
            const int32_t n = level_count[static_cast<size_t>(depth - 1)];
            if (dims.size() < static_cast<size_t>(depth))
                dims.resize(static_cast<size_t>(depth), -1);
            if (dims[static_cast<size_t>(depth - 1)] == -1)
                dims[static_cast<size_t>(depth - 1)] = n;
            else if (dims[static_cast<size_t>(depth - 1)] != n)
                return bad("Multidimensional arrays must have sub-arrays with matching dimensions.");
            --depth;
            if (depth > 0)
                ++level_count[static_cast<size_t>(depth - 1)];
            ++i;
            expect_item = false;
            if (depth == 0)
                break;
            continue;
        }
        if (c == delim)
        {
            ++i;
            expect_item = true;
            continue;
        }
        if (depth == 0 || !expect_item)
            return bad("Unexpected array element.");
        std::string v;
        bool quoted = false;
        if (c == '"')
        {
            quoted = true;
            ++i;
            while (i < s.size() && s[i] != '"')
            {
                if (s[i] == '\\' && i + 1 < s.size())
                    ++i;
                v += s[i++];
            }
            if (i >= s.size())
                return bad("Unexpected end of input.");
            ++i;
        }
        else
        {
            while (i < s.size() && s[i] != delim && s[i] != '}' && s[i] != '{')
            {
                if (s[i] == '\\' && i + 1 < s.size())
                    ++i;
                v += s[i++];
            }
            while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back())))
                v.pop_back();
        }
        std::string lv = v;
        for (char& ch : lv)
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        items.push_back(!quoted && lv == "null" ? std::nullopt : std::optional<std::string>(v));
        ++level_count[static_cast<size_t>(depth - 1)];
        expect_item = false;
    }
    if (depth != 0)
        return bad("Unexpected end of input.");
    if (i < s.size() && !strip(s.substr(i)).empty())
        return bad("Junk after closing right brace.");
    if (items.empty())
        dims.clear();
    h.dims = dims;
    h.lbounds.assign(dims.size(), 1);
    for (size_t k = 0; k < given_lb.size() && k < h.lbounds.size(); ++k)
        h.lbounds[k] = given_lb[k];
    if (h.count() != items.size())
        return bad("Multidimensional arrays must have sub-arrays with matching dimensions.");
    h.nulls.assign(items.size(), false);
    std::string body;
    for (size_t k = 0; k < items.size(); ++k)
    {
        if (!items[k])
        {
            h.nulls[k] = true;
            continue;
        }
        datum d{};
        if (!from_text(type_ref{elem, t.typmod}, *items[k], a, d, e, tz, explicit_cast))
            return false;
        put_value(elem, d, body);
    }
    std::string enc;
    write_head(h, enc);
    enc += body;
    out.s = a.own(std::move(enc));
    return true;
}

phys phys_of(type_oid t)
{
    const type_info* i = type_of(t);
    return i ? i->rep : phys::bytes;
}

// A stored numeric's first byte when it is kept as its digits without the point and its scale.
constexpr char num_unscaled = 1;

void put_value(type_oid t, const datum& d, std::string& out)
{
    switch (phys_of(t))
    {
    case phys::boolean: out += static_cast<char>(d.b ? 1 : 0); break;
    case phys::int16: put_le(out, &d.i16, 2); break;
    case phys::int32: put_le(out, &d.i32, 4); break;
    case phys::int64: put_le(out, &d.i64, 8); break;
    case phys::float32: put_le(out, &d.f32, 4); break;
    case phys::float64: put_le(out, &d.f64, 8); break;
    case phys::interval: put_le(out, &d.iv, 16); break;
    case phys::uuid: put_le(out, d.uuid, 16); break;
    case phys::numeric:
    {
        // Up to 18 digits as a marker byte, the digits without the point and the scale; text never starts below 0x20.
        if (int64_t u = 0; d.num->scale() >= 0 && d.num->unscaled(u))
        {
            char buf[24];
            buf[0] = num_unscaled;
            char* end = socketley::bytes::store_uvarint(buf + 1, socketley::bytes::zigzag(u));
            end = socketley::bytes::store_uvarint(end, static_cast<uint64_t>(d.num->scale()));
            put_varint(out, static_cast<uint64_t>(end - buf));
            out.append(buf, static_cast<size_t>(end - buf));
            break;
        }
        const std::string s = d.num->text();
        put_varint(out, s.size());
        out += s;
        break;
    }
    case phys::bytes:
        put_varint(out, d.s.n);
        out.append(d.s.p, d.s.n);
        break;
    }
}

bool get_phys(phys rep, std::string_view s, size_t& at, arena& a, datum& out)
{
    const auto fixed = [&](void* dst, size_t n) {
        if (at + n > s.size())
            return false;
        std::memcpy(dst, s.data() + at, n);
        at += n;
        return true;
    };
    switch (rep)
    {
    case phys::boolean:
    {
        uint8_t b = 0;
        if (!fixed(&b, 1))
            return false;
        out.b = b != 0;
        return true;
    }
    case phys::int16: return fixed(&out.i16, 2);
    case phys::int32: return fixed(&out.i32, 4);
    case phys::int64: return fixed(&out.i64, 8);
    case phys::float32: return fixed(&out.f32, 4);
    case phys::float64: return fixed(&out.f64, 8);
    case phys::interval: return fixed(&out.iv, 16);
    case phys::uuid: return fixed(out.uuid, 16);
    case phys::numeric:
    {
        uint64_t n = 0;
        if (!get_varint(s, at, n) || at + n > s.size())
            return false;
        numeric v;
        if (n && s[at] == num_unscaled)
        {
            size_t p = at + 1;
            uint64_t u = 0, scale = 0;
            if (!get_varint(s, p, u) || !get_varint(s, p, scale) || p != at + n || scale > 16383)
                return false;
            v = numeric::from_unscaled(socketley::bytes::unzigzag(u), static_cast<int32_t>(scale));
        }
        else if (!numeric::parse(s.substr(at, n), v))
            return false;
        at += n;
        out.num = a.own(std::move(v));
        return true;
    }
    case phys::bytes:
    {
        uint64_t n = 0;
        if (!get_varint(s, at, n) || at + n > s.size())
            return false;
        out.s = a.copy(s.substr(at, n));
        at += n;
        return true;
    }
    }
    return false;
}

bool get_value(type_oid t, std::string_view s, size_t& at, arena& a, datum& out)
{
    return get_phys(phys_of(t), s, at, a, out);
}

}   // namespace

void value_write(type_oid t, const datum& d, std::string& out) { put_value(t, d, out); }

bool value_read(type_oid t, std::string_view s, size_t& at, arena& a, datum& out)
{
    return get_value(t, s, at, a, out);
}

bool array_read(bytes_view bytes, arena& a, array_value& out)
{
    array_head h;
    size_t at = 0;
    out = array_value{};
    if (!read_head(bytes.view(), h, at))
        return false;
    out.elem = h.elem;
    out.dims = h.dims;
    out.lbounds = h.lbounds;
    out.nulls = h.nulls;
    out.items.assign(h.count(), datum{});
    for (size_t i = 0; i < out.items.size(); ++i)
        if (!h.nulls[i] && !get_value(h.elem, bytes.view(), at, a, out.items[i]))
            return false;
    return true;
}

namespace
{
constexpr char attnum_mark = '\xA7';   // after a stored record's fields: their attribute numbers
}

bytes_view record_write(const record_value& v, arena& a)
{
    std::string out;
    put_varint(out, v.values.size());
    for (size_t i = 0; i < v.values.size(); ++i)
    {
        const std::string& n = i < v.names.size() ? v.names[i] : std::string();
        put_varint(out, n.size());
        out += n;
        put_varint(out, v.types[i].oid);
        put_varint(out, static_cast<uint32_t>(v.types[i].typmod));
        const bool null = i < v.nulls.size() && v.nulls[i];
        out += static_cast<char>(null);
        if (!null)
            put_value(v.types[i].oid, v.values[i], out);
    }
    if (!v.attnums.empty())
    {
        out += attnum_mark;
        for (const int16_t n : v.attnums)
            put_varint(out, static_cast<uint16_t>(n));
    }
    return a.own(std::move(out));
}

bool record_read(bytes_view bytes, arena& a, record_value& out)
{
    const std::string_view s = bytes.view();
    size_t at = 0;
    uint64_t n = 0;
    out = record_value{};
    if (!get_varint(s, at, n) || n > s.size())
        return false;
    for (uint64_t i = 0; i < n; ++i)
    {
        uint64_t len = 0, oid = 0, mod = 0;
        if (!get_varint(s, at, len) || at + len > s.size())
            return false;
        out.names.emplace_back(s.substr(at, len));
        at += len;
        if (!get_varint(s, at, oid) || !get_varint(s, at, mod) || at >= s.size())
            return false;
        out.types.push_back({static_cast<type_oid>(oid), static_cast<int32_t>(static_cast<uint32_t>(mod))});
        const bool null = s[at++] != 0;
        out.nulls.push_back(null);
        out.values.emplace_back();
        if (!null && !get_value(out.types.back().oid, s, at, a, out.values.back()))
            return false;
    }
    if (at < s.size() && s[at] == attnum_mark)
    {
        ++at;
        for (uint64_t i = 0; i < n; ++i)
        {
            uint64_t v = 0;
            if (!get_varint(s, at, v))
                return false;
            out.attnums.push_back(static_cast<int16_t>(v));
        }
    }
    return true;
}

bool holds_named_records(type_oid t)
{
    if (t < 4096 || users().shape_count.load(std::memory_order_relaxed) == 0)
        return false;
    const type_info* ti = type_of(t);
    if (!ti)
        return false;
    if (ti->cat == category::array)
        return ti->element >= 4096 && composite_of(ti->element) != nullptr;
    return ti->cat == category::composite;
}

namespace
{

// stamp_records (`stamp`) or current_records over one value; arrays element by element, records field by field.
datum restamp(type_ref t, const datum& v, arena& a, bool stamp)
{
    const type_info* ti = type_of(t.oid);
    if (!ti)
        return v;
    if (ti->cat == category::array)
    {
        array_value av;
        if (!composite_of(ti->element) || !array_read(v.s, a, av))
            return v;
        for (size_t k = 0; k < av.items.size(); ++k)
            if (!av.nulls[k])
                av.items[k] = restamp({ti->element, -1}, av.items[k], a, stamp);
        datum d{};
        d.s = array_write(av, a);
        return d;
    }
    const std::shared_ptr<const composite_shape> sh = composite_of(t.oid);
    record_value r;
    if (!sh || !record_read(v.s, a, r))
        return v;
    if (!stamp && !r.attnums.empty() && r.attnums != sh->attnums)
    {
        // By attribute number: what the type dropped is left out, what it added reads NULL.
        record_value now;
        now.names = sh->names;
        now.types = sh->types;
        for (size_t i = 0; i < sh->names.size(); ++i)
        {
            size_t j = 0;
            while (j < r.attnums.size() && (i >= sh->attnums.size() || r.attnums[j] != sh->attnums[i]))
                ++j;
            const bool has = j < r.values.size();
            now.values.push_back(has ? r.values[j] : datum{});
            now.nulls.push_back(!has || r.nulls[j]);
        }
        r = std::move(now);
    }
    else if (!stamp)
    {
        // Names follow the type's: RENAME ATTRIBUTE changes no stored record.
        for (size_t i = 0; i < r.names.size() && i < sh->names.size(); ++i)
            r.names[i] = sh->names[i];
    }
    r.attnums = stamp && r.values.size() == sh->attnums.size() ? sh->attnums : std::vector<int16_t>{};
    for (size_t i = 0; i < r.values.size(); ++i)
        if (!r.nulls[i] && holds_named_records(r.types[i].oid))
            r.values[i] = restamp(r.types[i], r.values[i], a, stamp);
    datum d{};
    d.s = record_write(r, a);
    return d;
}

}   // namespace

datum stamp_records(type_ref t, const datum& v, arena& a) { return restamp(t, v, a, true); }

datum current_records(type_ref t, const datum& v, arena& a) { return restamp(t, v, a, false); }

bytes_view array_write(const array_value& v, arena& a)
{
    array_head h;
    h.elem = v.elem;
    h.dims = v.dims;
    h.lbounds = v.lbounds;
    h.nulls = v.nulls;
    h.nulls.resize(v.items.size(), false);
    std::string out;
    write_head(h, out);
    for (size_t i = 0; i < v.items.size(); ++i)
        if (!h.nulls[i])
            put_value(v.elem, v.items[i], out);
    return a.own(std::move(out));
}

namespace
{

// Skips one stored value without decoding it.
bool skip_value(type_oid t, std::string_view s, size_t& at)
{
    size_t n = 0;
    switch (phys_of(t))
    {
    case phys::boolean: n = 1; break;
    case phys::int16: n = 2; break;
    case phys::int32:
    case phys::float32: n = 4; break;
    case phys::int64:
    case phys::float64: n = 8; break;
    case phys::interval:
    case phys::uuid: n = 16; break;
    case phys::numeric:
    case phys::bytes:
    {
        uint64_t len = 0;
        if (!get_varint(s, at, len))
            return false;
        n = len;
        break;
    }
    }
    if (at + n > s.size())
        return false;
    at += n;
    return true;
}

}   // namespace

// ── rows ────────────────────────────────────────────────────────────────────

void encode_row(std::span<const type_ref> types, std::span<const datum> values, std::span<const bool> nulls,
                std::string& out)
{
    put_varint(out, types.size());
    std::string bits((types.size() + 7) / 8, '\0');
    for (size_t i = 0; i < types.size(); ++i)
        if (nulls[i])
            bits[i / 8] = static_cast<char>(bits[i / 8] | (1 << (i % 8)));
    out += bits;
    std::optional<arena> scratch;
    for (size_t i = 0; i < types.size(); ++i)
        if (!nulls[i])
        {
            if (!holds_named_records(types[i].oid))
            {
                put_value(types[i].oid, values[i], out);
                continue;
            }
            if (!scratch)
                scratch.emplace();
            put_value(types[i].oid, stamp_records(types[i], values[i], *scratch), out);
        }
}

bool decode_row(std::span<const type_ref> types, std::string_view row, std::span<const uint16_t> want, arena& a,
                std::span<datum> values, std::span<bool> nulls, const missing_values* missing)
{
    size_t at = 0;
    uint64_t n = 0;
    if (!get_varint(row, at, n) || (n + 7) / 8 > row.size() - at)
        return false;
    const size_t bits_at = at;
    at += (n + 7) / 8;
    const auto is_null = [&](size_t i) { return (static_cast<uint8_t>(row[bits_at + i / 8]) >> (i % 8)) & 1; };
    // The stored columns in order; a column added after the row was written reads as NULL here (its missing value is
    // the caller's).
    int inline_slot[64];
    std::vector<int> heap_slot;
    int* slot = inline_slot;
    if (types.size() > std::size(inline_slot))
    {
        heap_slot.resize(types.size());
        slot = heap_slot.data();
    }
    std::fill(slot, slot + types.size(), -1);
    for (size_t w = 0; w < want.size(); ++w)
        if (want[w] < types.size())
            slot[want[w]] = static_cast<int>(w);
    for (size_t w = 0; w < want.size(); ++w)
        nulls[w] = true;
    size_t last = 0;
    for (const uint16_t w : want)
        last = std::max<size_t>(last, w + 1u);
    for (size_t i = 0; i < std::min<size_t>(n, last); ++i)
    {
        const bool null = is_null(i);
        if (slot[i] < 0)
        {
            if (!null && i < types.size() && !skip_value(types[i].oid, row, at))
                return false;
            continue;
        }
        const auto w = static_cast<size_t>(slot[i]);
        nulls[w] = null;
        if (!null && !get_value(types[i].oid, row, at, a, values[w]))
            return false;
        if (!null && holds_named_records(types[i].oid))
            values[w] = current_records(types[i], values[w], a);
    }
    if (missing)
        for (size_t w = 0; w < want.size(); ++w)
            if (const size_t i = want[w]; i >= n && i < missing->has.size() && missing->has[i])
            {
                nulls[w] = false;
                values[w] = missing->v[i];
            }
    return true;
}

namespace
{
uint32_t fixed_width(phys r)
{
    switch (r)
    {
    case phys::boolean: return 1;
    case phys::int16: return 2;
    case phys::int32:
    case phys::float32: return 4;
    case phys::int64:
    case phys::float64: return 8;
    case phys::interval:
    case phys::uuid: return 16;
    case phys::numeric:
    case phys::bytes: return 0;
    }
    return 0;
}
}   // namespace

std::optional<fixed_field> fixed_field_of(std::span<const type_ref> types, size_t col)
{
    if (col >= types.size() || col >= 64)
        return std::nullopt;
    uint32_t offset = 0;
    for (size_t i = 0; i < col; ++i)
    {
        const uint32_t w = fixed_width(phys_of(types[i].oid));
        if (!w)
            return std::nullopt;
        offset += w;
    }
    const phys r = phys_of(types[col].oid);
    if (!fixed_width(r))
        return std::nullopt;
    return fixed_field{offset, r};
}

std::optional<uint32_t> fixed_start(std::span<const type_ref> types, size_t col)
{
    if (col >= types.size() || col >= 64)
        return std::nullopt;
    uint32_t offset = 0;
    for (size_t i = 0; i < col; ++i)
    {
        const uint32_t w = fixed_width(phys_of(types[i].oid));
        if (!w)
            return std::nullopt;
        offset += w;
    }
    return offset;
}

namespace
{
// The bitmap after the row's count: whether the row has field `col` and no NULL up to it; `at` then past the bitmap.
bool none_null_to(std::string_view row, size_t col, size_t& at)
{
    uint64_t n = 0;
    if (!get_varint(row, at, n) || n <= col || (n + 7) / 8 > row.size() - at)
        return false;
    const char* bits = row.data() + at;
    for (size_t k = 0; k <= col / 8; ++k)
    {
        const uint8_t mask = k < col / 8 ? 0xff : static_cast<uint8_t>((2u << (col % 8)) - 1);
        if (static_cast<uint8_t>(bits[k]) & mask)
            return false;
    }
    at += (n + 7) / 8;
    return true;
}
}   // namespace

bool read_bytes_at_slow(std::string_view row, size_t col, uint32_t start, std::string_view& out)
{
    size_t at = 0;
    if (!none_null_to(row, col, at) || start > row.size() - at)
        return false;
    at += start;
    uint64_t len = 0;
    if (!get_varint(row, at, len) || len > row.size() - at)
        return false;
    out = row.substr(at, len);
    return true;
}

bool read_fixed_slow(std::string_view row, size_t col, const fixed_field& f, datum& out)
{
    size_t at = 0;
    if (!none_null_to(row, col, at))
        return false;
    const uint32_t w = fixed_width(f.rep);
    if (f.offset + w > row.size() - at)
        return false;
    const char* p = row.data() + at + f.offset;
    switch (f.rep)
    {
    case phys::boolean: out.b = *p != 0; break;
    case phys::int16: std::memcpy(&out.i16, p, 2); break;
    case phys::int32: std::memcpy(&out.i32, p, 4); break;
    case phys::float32: std::memcpy(&out.f32, p, 4); break;
    case phys::int64: std::memcpy(&out.i64, p, 8); break;
    case phys::float64: std::memcpy(&out.f64, p, 8); break;
    default: return false;
    }
    return true;
}

row_decoder::row_decoder(std::span<const type_ref> types, std::span<const uint16_t> want, const missing_values* missing)
    : m_missing(missing)
{
    size_t last = 0;
    for (const uint16_t w : want)
        if (w < types.size())
            last = std::max<size_t>(last, w + 1u);
    m_fields.resize(last);
    for (size_t i = 0; i < last; ++i)
    {
        m_fields[i].rep = phys_of(types[i].oid);
        m_fields[i].type = types[i];
        m_fields[i].records = holds_named_records(types[i].oid);
    }
    for (size_t w = 0; w < want.size(); ++w)
        if (want[w] < types.size())
        {
            m_fields[want[w]].out = static_cast<int32_t>(w);
            m_outs.push_back(static_cast<uint16_t>(w));
            if (missing && want[w] < missing->has.size() && missing->has[want[w]])
                m_added.emplace_back(want[w], static_cast<uint16_t>(w));
        }
    m_all_fixed = last <= 64;
    uint32_t offset = 0;
    for (size_t i = 0; i < last && m_all_fixed; ++i)
    {
        uint16_t width = 0;
        switch (m_fields[i].rep)
        {
        case phys::boolean: width = 1; break;
        case phys::int16: width = 2; break;
        case phys::int32:
        case phys::float32: width = 4; break;
        case phys::int64:
        case phys::float64: width = 8; break;
        case phys::interval:
        case phys::uuid: width = 16; break;
        case phys::numeric:
        case phys::bytes: m_all_fixed = false; continue;
        }
        if (m_fields[i].out >= 0)
            m_fixed.push_back(fixed_out{static_cast<uint16_t>(m_fields[i].out),
                                        m_fields[i].rep == phys::boolean ? uint16_t{0} : width, offset});
        offset += width;
    }
    m_fixed_width = offset;
    m_null_mask = last == 64 ? ~uint64_t{0} : (uint64_t{1} << last) - 1;
    m_bits_bytes = static_cast<uint8_t>((last + 7) / 8);
    bool mixed = !m_all_fixed && last <= 64;
    for (size_t i = 0; i < last && mixed; ++i)
    {
        const field& f = m_fields[i];
        mixed_step st{0, 0, f.rep == phys::boolean, static_cast<uint16_t>(f.out < 0 ? 0 : f.out)};
        switch (f.rep)
        {
        case phys::boolean: st.width = 1; break;
        case phys::int16: st.width = 2; break;
        case phys::int32:
        case phys::float32: st.width = 4; break;
        case phys::int64:
        case phys::float64: st.width = 8; break;
        case phys::interval:
        case phys::uuid: st.width = 16; break;
        case phys::bytes: st.kind = 2; break;
        case phys::numeric: mixed = false; break;
        }
        if (f.records)
            mixed = false;
        st.kind = static_cast<uint8_t>(st.kind + (f.out >= 0 ? 1 : 0));
        m_mixed.push_back(st);
    }
    if (!mixed)
        m_mixed.clear();
}

bool row_decoder::decode(std::string_view row, arena& a, const decode_target* targets, uint16_t r) const
{
    size_t at = 0;
    uint64_t n = 0;
    if (!get_varint(row, at, n) || (n + 7) / 8 > row.size() - at)
        return false;
    const size_t bits_at = at;
    at += (n + 7) / 8;
    if (m_fields.empty())
        return true;
    const uint64_t bit = uint64_t{1} << (r & 63);
    const size_t word = r >> 6;
    if (m_all_fixed && n >= m_fields.size() && m_fixed_width <= row.size() - at)
    {
        // A byte loop, not memcpy: a length known only at run time is a call per row.
        uint64_t bits = 0;
        for (uint8_t k = 0; k < m_bits_bytes; ++k)
            bits |= uint64_t{static_cast<uint8_t>(row[bits_at + k])} << (8 * k);
        if (!(bits & m_null_mask))
        {
            const char* const base = row.data() + at;
            for (const fixed_out& f : m_fixed)
            {
                const decode_target& t = targets[f.out];
                datum& d = t.values[r];
                switch (f.width)
                {
                case 0: d.b = base[f.offset] != 0; break;
                case 2: std::memcpy(&d.i16, base + f.offset, 2); break;
                case 4: std::memcpy(&d.i32, base + f.offset, 4); break;
                case 8: std::memcpy(&d.i64, base + f.offset, 8); break;
                default: std::memcpy(static_cast<void*>(&d), base + f.offset, 16); break;   // interval, uuid
                }
                t.nulls[word] &= ~bit;
            }
            return true;
        }
    }
    if (!m_mixed.empty() && n >= m_fields.size())
    {
        uint64_t bits = 0;
        for (uint8_t k = 0; k < m_bits_bytes; ++k)
            bits |= uint64_t{static_cast<uint8_t>(row[bits_at + k])} << (8 * k);
        if (!(bits & m_null_mask))
        {
            const char* const p = row.data();
            const size_t end = row.size();
            for (const mixed_step& st : m_mixed)
            {
                if (st.kind < 2)
                {
                    if (st.width > end - at)
                        return false;
                    if (st.kind == 1)
                    {
                        datum& d = targets[st.out].values[r];
                        switch (st.width)
                        {
                        case 1: d.b = p[at] != 0; break;
                        case 2: std::memcpy(&d.i16, p + at, 2); break;
                        case 4: std::memcpy(&d.i32, p + at, 4); break;
                        case 8: std::memcpy(&d.i64, p + at, 8); break;
                        default: std::memcpy(static_cast<void*>(&d), p + at, 16); break;   // interval, uuid
                        }
                        targets[st.out].nulls[word] &= ~bit;
                    }
                    at += st.width;
                    continue;
                }
                uint64_t len = 0;
                if (at < end && !(static_cast<uint8_t>(p[at]) & 0x80))
                    len = static_cast<uint8_t>(p[at++]);
                else if (!get_varint(row, at, len))
                    return false;
                if (len > end - at)
                    return false;
                if (st.kind == 3)
                {
                    targets[st.out].values[r].s = a.copy(std::string_view(p + at, len));
                    targets[st.out].nulls[word] &= ~bit;
                }
                at += len;
            }
            return true;
        }
    }
    for (const uint16_t w : m_outs)
        targets[w].nulls[word] |= bit;
    const size_t stop = std::min<size_t>(n, m_fields.size());
    for (size_t i = 0; i < stop; ++i)
    {
        const field& f = m_fields[i];
        const bool null = (static_cast<uint8_t>(row[bits_at + i / 8]) >> (i % 8)) & 1;
        if (null)
            continue;
        size_t width = 0;
        switch (f.rep)
        {
        case phys::boolean: width = 1; break;
        case phys::int16: width = 2; break;
        case phys::int32:
        case phys::float32: width = 4; break;
        case phys::int64:
        case phys::float64: width = 8; break;
        case phys::interval:
        case phys::uuid: width = 16; break;
        case phys::numeric:
        case phys::bytes: break;
        }
        if (f.out < 0)
        {
            uint64_t len = width;
            if (width == 0 && !get_varint(row, at, len))
                return false;
            if (len > row.size() - at)
                return false;
            at += len;
            continue;
        }
        const decode_target& t = targets[f.out];
        datum& d = t.values[r];
        if (!get_phys(f.rep, row, at, a, d))
            return false;
        if (f.records)
            d = current_records(f.type, d, a);
        t.nulls[word] &= ~bit;
    }
    if (n < m_fields.size())
        for (const auto& [i, w] : m_added)
            if (i >= n)
            {
                targets[w].values[r] = m_missing->v[i];
                targets[w].nulls[word] &= ~bit;
            }
    return true;
}

// A row whose count takes one varint byte and whose fields up to the last one read are fixed and not NULL is written
// here with no call, its NULL bits cleared once per word of 64 rows; any other row goes through decode.
bool row_decoder::decode_run(const std::string_view* rows, size_t count, arena& a, const decode_target* targets,
                             uint16_t r) const
{
    if (!m_all_fixed || m_fields.empty())
    {
        for (size_t i = 0; i < count; ++i)
            if (!decode(rows[i], a, targets, static_cast<uint16_t>(r + i)))
                return false;
        return true;
    }
    const size_t need = m_fields.size();
    size_t word = r >> 6;
    uint64_t done = 0;
    const auto flush = [&] {
        if (done)
            for (const fixed_out& f : m_fixed)
                targets[f.out].nulls[word] &= ~done;
        done = 0;
    };
    for (size_t i = 0; i < count; ++i)
    {
        const auto ri = static_cast<uint16_t>(r + i);
        if (static_cast<size_t>(ri >> 6) != word)
        {
            flush();
            word = ri >> 6;
        }
        const std::string_view row = rows[i];
        const auto* p = reinterpret_cast<const uint8_t*>(row.data());
        const size_t n = row.empty() ? 0 : p[0];
        const size_t at = 1 + (n + 7) / 8;
        if (n >= 0x80 || n < need || row.size() < at + m_fixed_width)
        {
            if (!decode(row, a, targets, ri))
            {
                flush();
                return false;
            }
            continue;
        }
        uint64_t bits = 0;
        for (uint8_t k = 0; k < m_bits_bytes; ++k)
            bits |= uint64_t{p[1 + k]} << (8 * k);
        if (bits & m_null_mask)
        {
            if (!decode(row, a, targets, ri))
            {
                flush();
                return false;
            }
            continue;
        }
        const char* const base = row.data() + at;
        for (const fixed_out& f : m_fixed)
        {
            datum& d = targets[f.out].values[ri];
            switch (f.width)
            {
            case 0: d.b = base[f.offset] != 0; break;
            case 2: std::memcpy(&d.i16, base + f.offset, 2); break;
            case 4: std::memcpy(&d.i32, base + f.offset, 4); break;
            case 8: std::memcpy(&d.i64, base + f.offset, 8); break;
            default: std::memcpy(static_cast<void*>(&d), base + f.offset, 16); break;   // interval, uuid
            }
        }
        done |= uint64_t{1} << (ri & 63);
    }
    flush();
    return true;
}

namespace
{
// The collator a collatable value of `t` orders by: null for the bytes.
const collator* collator_for(type_ref t)
{
    return t.coll && !bytewise_collation(t.coll) && collatable(t.oid) ? collator_of(t.coll) : nullptr;
}

std::string_view unpadded(type_oid t, std::string_view s)
{
    if (t == types::bpchar)
        while (!s.empty() && s.back() == ' ')
            s.remove_suffix(1);
    return s;
}
}   // namespace

void encode_key(std::span<const type_ref> types, std::span<const datum> values, std::span<const bool> nulls,
                std::span<const bool> desc, std::string& out)
{
    for (size_t i = 0; i < types.size(); ++i)
    {
        const bool d = i < desc.size() && desc[i];
        if (nulls[i])
        {
            keys::put_null(out, d);
            continue;
        }
        const datum& v = values[i];
        switch (phys_of(types[i].oid))
        {
        case phys::boolean: keys::put_bool(out, v.b, d); break;
        case phys::int16: keys::put_int(out, v.i16, d); break;
        case phys::int32:
            keys::put_int(out, types[i].oid == types::oid ? static_cast<int64_t>(static_cast<uint32_t>(v.i32)) : v.i32, d);
            break;
        case phys::int64:
            // pg_lsn and oid8 are unsigned: the top bit flipped, they order as a signed key.
            keys::put_int(out, types[i].oid == types::pg_lsn || types[i].oid == types::oid8 ? static_cast<int64_t>(static_cast<uint64_t>(v.i64) ^ (uint64_t{1} << 63)) : v.i64, d);
            break;
        case phys::float32: keys::put_float(out, v.f32, d); break;
        case phys::float64: keys::put_float(out, v.f64, d); break;
        case phys::numeric: keys::put_numeric(out, v.num->text(), d); break;
        case phys::interval: keys::put_interval(out, v.iv.micros, v.iv.days, v.iv.months, d); break;
        case phys::uuid: keys::put_uuid(out, v.uuid, d); break;
        case phys::bytes:
            // A collation's sort key orders as it does (and holds the bytes after it where it is deterministic).
            if (const collator* c = collator_for(types[i]))
            {
                std::string k;
                c->key(unpadded(types[i].oid, v.s.view()), k);
                keys::put_bytes(out, k, d);
            }
            // bpchar compares without its trailing blanks.
            else if (types[i].oid == types::bpchar)
            {
                std::string_view s = v.s.view();
                while (!s.empty() && s.back() == ' ')
                    s.remove_suffix(1);
                keys::put_bytes(out, s, d);
            }
            else if (ci_text(types[i].oid))
            {
                std::string k;
                keys::put_bytes(out, ci_key(types[i].oid, v.s.view(), k), d);
            }
            else if (vec::is_vector_type(types[i].oid))
            {
                std::string k;
                vec::key_bytes(types[i].oid, v.s.view(), k);
                keys::put_bytes(out, k, d);
            }
            else if (range_of(types[i].oid))
            {
                std::string k;
                range_key(types[i].oid, v, k);
                keys::put_bytes(out, k, d);
            }
            else if (const auto h = base_type_of(types[i].oid))
            {
                std::string k;
                keys::put_bytes(out, base_key(*h, v, k), d);
            }
            else if (types[i].oid == types::jsonb)
            {
                // jsonb's order and equality, not its text's: 25 and 25.0 are one key.
                json::jvalue j;
                jsonb::read(v.s.view(), j);
                std::string k;
                jsonb::key_bytes(j, k);
                keys::put_bytes(out, k, d);
            }
            else
                keys::put_bytes(out, v.s.view(), d);
            break;
        }
    }
}

// ── order and hash ──────────────────────────────────────────────────────────

namespace
{

int cmp3(auto a, auto b) { return a < b ? -1 : a > b ? 1 : 0; }

// Postgres' float order: NaN after everything and equal to itself, -0 equal to 0.
int float_cmp(double a, double b)
{
    const bool na = std::isnan(a), nb = std::isnan(b);
    if (na || nb)
        return na && nb ? 0 : na ? 1 : -1;
    return cmp3(a, b);
}

uint64_t mix(uint64_t h)
{
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    return h;
}

uint64_t hash_bytes(std::string_view s)
{
    uint64_t h = 1469598103934665603ULL;
    for (const char c : s)
        h = (h ^ static_cast<uint8_t>(c)) * 1099511628211ULL;
    return mix(h);
}

std::string_view unpad(bytes_view v)
{
    std::string_view s = v.view();
    while (!s.empty() && s.back() == ' ')
        s.remove_suffix(1);
    return s;
}

}   // namespace

namespace
{

// The datum's bytes as Postgres' record_image_cmp sees a field: a fixed-length one little-endian at its length, a
// variable one its contents.
std::string field_image(type_ref t, const datum& d)
{
    const type_info* i = type_of(t.oid);
    if (!i || i->rep == phys::bytes || i->rep == phys::numeric)
    {
        if (i && i->rep == phys::numeric)
            return d.num->text();
        return std::string(d.s.view());
    }
    char buf[16];
    const size_t n = i->length > 0 ? std::min<size_t>(static_cast<size_t>(i->length), 16) : 16;
    std::memcpy(buf, &d, n);
    return std::string(buf, n);
}

bool record_cmp(bytes_view x, bytes_view y, bool image, int& out, db_error& e)
{
    arena ar;
    record_value a, b;
    record_read(x, ar, a);
    record_read(y, ar, b);
    out = 0;
    const size_t n = std::min(a.values.size(), b.values.size());
    for (size_t i = 0; i < n; ++i)
    {
        if (a.types[i].oid != b.types[i].oid)
        {
            e = err("42804", std::string("cannot compare dissimilar column types ") + message_type_name(a.types[i].oid) +
                                 " and " + message_type_name(b.types[i].oid) + " at record column " +
                                 std::to_string(i + 1));
            return false;
        }
        if (a.nulls[i] || b.nulls[i])
        {
            if (a.nulls[i] != b.nulls[i])
            {
                out = a.nulls[i] ? 1 : -1;
                return true;
            }
            continue;
        }
        if (image)
        {
            const std::string p = field_image(a.types[i], a.values[i]), q = field_image(b.types[i], b.values[i]);
            const int c = std::memcmp(p.data(), q.data(), std::min(p.size(), q.size()));
            out = c ? (c < 0 ? -1 : 1) : p.size() == q.size() ? 0 : p.size() < q.size() ? -1 : 1;
        }
        else
            out = compare(a.types[i].oid, a.values[i], b.values[i]);
        if (out)
            return true;
    }
    if (a.values.size() != b.values.size())
    {
        e = err("42804", "cannot compare record types with different numbers of columns");
        return false;
    }
    return true;
}

}   // namespace

bool record_compare(bytes_view a, bytes_view b, int& out, db_error& err) { return record_cmp(a, b, false, out, err); }
bool record_image_compare(bytes_view a, bytes_view b, int& out, db_error& err) { return record_cmp(a, b, true, out, err); }


type_ref equality_type(type_ref t)
{
    if (const collator* c = collator_for(t); c && c->deterministic)
        t.coll = 0;
    return t;
}

namespace
{

// The built-in fixed types compare by their field: no user, extension or collated type takes one of these OIDs.
inline bool compare_fixed(type_oid t, const datum& a, const datum& b, int& out)
{
    switch (t)
    {
    case types::int4: case types::date: out = cmp3(a.i32, b.i32); return true;
    case types::int8: case types::timestamp: case types::timestamptz: case types::time: out = cmp3(a.i64, b.i64); return true;
    case types::int2: out = cmp3(a.i16, b.i16); return true;
    case types::bool_: out = cmp3(a.b, b.b); return true;
    case types::float8: out = float_cmp(a.f64, b.f64); return true;
    case types::float4: out = float_cmp(a.f32, b.f32); return true;
    default: return false;
    }
}

}   // namespace

int compare(type_ref t, const datum& a, const datum& b)
{
    if (int r; compare_fixed(t.oid, a, b, r))
        return r;
    if (const collator* c = collator_for(t))
    {
        const int r = c->compare(unpadded(t.oid, a.s.view()), unpadded(t.oid, b.s.view()));
        return r < 0 ? -1 : r > 0 ? 1 : 0;
    }
    return compare(t.oid, a, b);
}

int compare(type_oid t, const datum& a, const datum& b)
{
    if (int r; compare_fixed(t, a, b, r))
        return r;
    if (is_row_type(t))
    {
        int c = 0;
        db_error e;
        if (!record_compare(a.s, b.s, c, e))
            return cmp3(a.s.view(), b.s.view());
        return c;
    }
    if (t == types::jsonb)
    {
        json::jvalue x, y;
        jsonb::read(a.s.view(), x);
        jsonb::read(b.s.view(), y);
        return jsonb::compare(x, y);
    }
    if (vec::is_vector_type(t))
        return vec::compare(t, a.s.view(), b.s.view());
    if (range_of(t))
        return range_compare(t, a, b);
    if (const auto h = base_type_of(t))
        return base_compare(*h, a, b);
    if (t == types::bpchar)
    {
        const int c = unpad(a.s).compare(unpad(b.s));
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    if (t == types::text_ai_ci)
        return uca900_compare(a.s.view(), b.s.view());
    if (ci_text(t))
        return ci_compare(t, a.s.view(), b.s.view());
    if (t == types::oid)
        return cmp3(static_cast<uint32_t>(a.i32), static_cast<uint32_t>(b.i32));
    if (t == types::pg_lsn || t == types::oid8)
        return cmp3(static_cast<uint64_t>(a.i64), static_cast<uint64_t>(b.i64));
    const type_info* info = type_of(t);
    if (info && info->cat == category::array)
    {
        // Element by element, then the shorter first, as Postgres' array_cmp.
        array_head ha, hb;
        size_t pa = 0, pb = 0;
        read_head(a.s.view(), ha, pa);
        read_head(b.s.view(), hb, pb);
        arena ar;
        const size_t na = ha.count(), nb = hb.count();
        for (size_t i = 0; i < std::min(na, nb); ++i)
        {
            if (ha.nulls[i] || hb.nulls[i])
            {
                if (ha.nulls[i] != hb.nulls[i])
                    return ha.nulls[i] ? 1 : -1;
                continue;
            }
            datum x{}, y{};
            get_value(info->element, a.s.view(), pa, ar, x);
            get_value(info->element, b.s.view(), pb, ar, y);
            if (const int c = compare(info->element, x, y))
                return c;
        }
        return cmp3(na, nb);
    }
    switch (phys_of(t))
    {
    case phys::boolean: return cmp3(a.b, b.b);
    case phys::int16: return cmp3(a.i16, b.i16);
    case phys::int32: return cmp3(a.i32, b.i32);
    case phys::int64: return cmp3(a.i64, b.i64);
    case phys::float32: return float_cmp(a.f32, b.f32);
    case phys::float64: return float_cmp(a.f64, b.f64);
    case phys::numeric: return a.num->compare(*b.num);
    case phys::interval: return dt::interval_compare(a.iv, b.iv);
    case phys::uuid: return cmp3(std::memcmp(a.uuid, b.uuid, 16), 0);
    case phys::bytes:
    {
        const int c = a.s.view().compare(b.s.view());
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    }
    return 0;
}

int ci_compare(type_oid t, std::string_view a, std::string_view b)
{
    if (t == types::text_ai_ci)
        return uca900_compare(a, b);
    // ci_key folds ASCII byte by byte and keeps it in place, so an ASCII prefix is compared as it is read.
    const size_t n = std::min(a.size(), b.size());
    size_t i = 0;
    for (; i < n; ++i)
    {
        auto x = static_cast<unsigned char>(a[i]), y = static_cast<unsigned char>(b[i]);
        if ((x | y) >= 0x80)
            break;
        x = static_cast<unsigned char>(x + (static_cast<unsigned char>(x - 'A') < 26 ? 32 : 0));
        y = static_cast<unsigned char>(y + (static_cast<unsigned char>(y - 'A') < 26 ? 32 : 0));
        if (x != y)
            return x < y ? -1 : 1;
    }
    const std::string_view ra = a.substr(i), rb = b.substr(i);
    const auto ascii = [](std::string_view r) {
        return std::all_of(r.begin(), r.end(), [](char c) { return static_cast<unsigned char>(c) < 0x80; });
    };
    // One side ended: the other's rest is greater unless it folds to nothing, which only a non-ASCII rest can.
    if (i == n && (ra.empty() ? ascii(rb) : ascii(ra)))
        return cmp3(a.size(), b.size());
    std::string x, y;
    const int c = ci_key(t, ra, x).compare(ci_key(t, rb, y));
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

std::string_view ci_key(type_oid t, std::string_view s, std::string& buf)
{
    if (t == types::text_ai_ci)
    {
        buf.clear();
        uca900_key(s, buf);
        return buf;
    }
    return ci_fold(t, s, buf);
}

std::string_view ci_fold(type_oid t, std::string_view s, std::string& buf)
{
    bool upper = false;
    size_t i = 0;
    for (; i < s.size(); ++i)
    {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c >= 0x80)
            break;
        upper |= static_cast<unsigned char>(c - 'A') < 26;
    }
    if (i == s.size())
    {
        if (!upper)
            return s;
        buf.assign(s);
        for (char& c : buf)
            if (static_cast<unsigned char>(c - 'A') < 26)
                c = static_cast<char>(c + 32);
        return buf;
    }
    if (t == types::citext)
        return unicode::fold(s, buf) ? std::string_view(buf) : s;
    // Compatibility-decomposed with the combining marks taken out, then folded: e, é and É alike, ß as ss.
    std::string d, bare;
    if (!unicode::nfkd(s, d))
        return s;
    bare.reserve(d.size());
    for (size_t p = 0; p < d.size();)
    {
        const size_t at = p;
        const uint32_t cp = unicode::decode(d, p);
        if (cp == unicode::invalid || unicode::combining_class(cp) == 0)
            bare.append(d, at, p - at);
    }
    return unicode::fold_full(bare, buf) ? std::string_view(buf) : s;
}

uint64_t hash(type_oid t, const datum& d)
{
    if (is_row_type(t))
    {
        // Each field's hash, as Postgres' hash_record: equal records hash alike though their numerics' scales differ.
        arena ar;
        record_value v;
        record_read(d.s, ar, v);
        uint64_t h = 0;
        for (size_t i = 0; i < v.values.size(); ++i)
            h = h * 31 + (v.nulls[i] ? 0 : hash(v.types[i].oid, v.values[i]));
        return mix(h);
    }
    if (t == types::jsonb)
    {
        // Equal jsonb values may differ in a number's trailing zeros: the hash is of the text without them.
        json::jvalue v;
        jsonb::read(d.s.view(), v);
        std::string n;
        jsonb::write_normal(v, n);
        return hash_bytes(n);
    }
    if (vec::is_vector_type(t))
        return vec::hash(t, d.s.view());
    if (range_of(t))
        return range_hash(t, d);
    if (const auto h = base_type_of(t))
    {
        std::string k;
        return hash_bytes(base_key(*h, d, k));
    }
    if (t == types::bpchar)
        return hash_bytes(unpad(d.s));
    if (ci_text(t))
    {
        thread_local std::string k;
        return hash_bytes(ci_key(t, d.s.view(), k));
    }
    switch (phys_of(t))
    {
    case phys::boolean: return mix(d.b ? 1 : 0);
    case phys::int16: return mix(static_cast<uint64_t>(static_cast<int64_t>(d.i16)));
    case phys::int32: return mix(static_cast<uint64_t>(static_cast<int64_t>(d.i32)));
    case phys::int64: return mix(static_cast<uint64_t>(d.i64));
    case phys::float32:
    case phys::float64:
    {
        double v = phys_of(t) == phys::float32 ? d.f32 : d.f64;
        if (v == 0)
            v = 0;   // -0 hashes as 0
        if (std::isnan(v))
            return mix(0x7ff8000000000000ULL);
        uint64_t bits = 0;
        std::memcpy(&bits, &v, 8);
        return mix(bits);
    }
    case phys::numeric: return hash_bytes(d.num->canonical().text());
    case phys::interval:
    {
        const __int128 span = static_cast<__int128>(d.iv.months) * 30 * dt::usecs_per_day +
                              static_cast<__int128>(d.iv.days) * dt::usecs_per_day + d.iv.micros;
        return mix(static_cast<uint64_t>(span) ^ static_cast<uint64_t>(span >> 64));
    }
    case phys::uuid: return hash_bytes(std::string_view(reinterpret_cast<const char*>(d.uuid), 16));
    case phys::bytes: return hash_bytes(d.s.view());
    }
    return 0;
}

// ── floats ──────────────────────────────────────────────────────────────────

namespace
{

// The shortest digits of a scientific to_chars form and its exponent, written as Postgres' Ryu output writes them.
std::string shortest(const char* first, const char* last, int fixed_below)
{
    std::string s(first, last);
    const size_t e = s.find('e');
    std::string mant = s.substr(0, e);
    const int exp = std::atoi(s.c_str() + e + 1);
    bool neg = false;
    if (!mant.empty() && mant[0] == '-')
    {
        neg = true;
        mant.erase(0, 1);
    }
    std::string digits;
    for (const char c : mant)
        if (c != '.')
            digits += c;
    std::string out = neg ? "-" : "";
    if (exp < -4 || exp >= fixed_below)
    {
        out += digits.substr(0, 1);
        if (digits.size() > 1)
            out += "." + digits.substr(1);
        char buf[16];
        std::snprintf(buf, sizeof buf, "e%c%02d", exp < 0 ? '-' : '+', exp < 0 ? -exp : exp);
        return out + buf;
    }
    if (exp < 0)
        return out + "0." + std::string(static_cast<size_t>(-exp - 1), '0') + digits;
    const size_t whole = static_cast<size_t>(exp) + 1;
    if (digits.size() <= whole)
        return out + digits + std::string(whole - digits.size(), '0');
    return out + digits.substr(0, whole) + "." + digits.substr(whole);
}

}   // namespace

std::string mysql_float_text(double v, bool single)
{
    if (!std::isfinite(v))
        return float8_text(v);
    if (v == 0)
        return std::signbit(v) ? "-0" : "0";
    char sci[64];
    const auto r = single ? std::to_chars(sci, sci + sizeof sci, static_cast<float>(v), std::chars_format::scientific)
                          : std::to_chars(sci, sci + sizeof sci, v, std::chars_format::scientific);
    const std::string_view t(sci, static_cast<size_t>(r.ptr - sci));
    const size_t e = t.find('e');
    const size_t neg = t.front() == '-';
    std::string digits;
    for (const char c : t.substr(neg, e - neg))
        if (c != '.')
            digits += c;
    int exp10 = 0;
    std::from_chars(t.data() + e + 1 + (t[e + 1] == '+'), t.data() + t.size(), exp10);
    const int p = exp10 + 1, n = static_cast<int>(digits.size());
    std::string out(neg ? "-" : "");
    if (p > -15 && (p <= 15 || n > p))
    {
        if (p <= 0)
            out.append("0.").append(static_cast<size_t>(-p), '0').append(digits);
        else if (n <= p)
            out.append(digits).append(static_cast<size_t>(p - n), '0');
        else
            out.append(digits, 0, static_cast<size_t>(p)).append(".").append(digits, static_cast<size_t>(p));
        return out;
    }
    out.append(digits, 0, 1);
    if (n > 1)
        out.append(".").append(digits, 1);
    return out.append("e").append(std::to_string(exp10));
}

std::string float8_text(double v, int extra_float_digits)
{
    if (std::isnan(v))
        return "NaN";
    if (std::isinf(v))
        return v > 0 ? "Infinity" : "-Infinity";
    if (extra_float_digits <= 0)
    {
        char g[64];
        std::snprintf(g, sizeof g, "%.*g", std::max(1, 15 + extra_float_digits), static_cast<double>(v));
        return g;
    }
    if (v == 0)
        return std::signbit(v) ? "-0" : "0";
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
    return shortest(buf, r.ptr, 15);
}

std::string float4_text(float v, int extra_float_digits)
{
    if (std::isnan(v))
        return "NaN";
    if (std::isinf(v))
        return v > 0 ? "Infinity" : "-Infinity";
    if (extra_float_digits <= 0)
    {
        char g[64];
        std::snprintf(g, sizeof g, "%.*g", std::max(1, 6 + extra_float_digits), static_cast<double>(v));
        return g;
    }
    if (v == 0)
        return std::signbit(v) ? "-0" : "0";
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::scientific);
    return shortest(buf, r.ptr, 6);
}

const char* message_type_name(type_oid t)
{
    const type_info* i = type_of(t);
    if (!i)
        return "unknown";
    switch (t)
    {
    case types::int2: return "smallint";
    case types::int4: return "integer";
    case types::int8: return "bigint";
    case types::float4: return "real";
    case types::float8: return "double precision";
    case types::bool_: return "boolean";
    case types::varchar: return "character varying";
    case types::bpchar: return "character";
    case types::timestamp: return "timestamp without time zone";
    case types::timestamptz: return "timestamp with time zone";
    case types::time: return "time without time zone";
    default: return i->name.data();
    }
}

}   // namespace socketley::sql::db
