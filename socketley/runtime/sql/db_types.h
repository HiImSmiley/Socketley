#pragma once
// The types of a sql database as the engine computes with them (plan sqldb_P61 8.8): type ids are Postgres' OIDs, a
// value in a batch is a 16-byte datum, and casts, operators and functions come from one table each, with Postgres'
// rules for which one a name and argument types resolve to.  The binder resolves through this file; the executor
// runs what it resolved.  numeric's arithmetic lives in db_numeric.h.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "db_numeric.h"
#include "../../shared/util/arena.h"
#include "../../shared/sql/pg_inet.h"

namespace socketley::sql::db
{

struct db_error;
struct function_desc;

// ── types ───────────────────────────────────────────────────────────────────

// A type id is its Postgres OID: the built-in ones below as pg_type numbers them, a user type (an enum, its array)
// from 16384 on, as db_catalog hands them out.
using type_oid = uint32_t;

namespace types
{
inline constexpr type_oid bool_ = 16, bytea = 17, char_ = 18, name = 19, int8 = 20, int2 = 21, int4 = 23,
                          regproc = 24, text = 25, oid = 26, json = 114, xml = 142, float4 = 700, float8 = 701,
                          unknown = 705, bpchar = 1042, varchar = 1043, date = 1082, time = 1083, timestamp = 1114,
                          timestamptz = 1184, interval = 1186, timetz = 1266, numeric = 1700, regclass = 2205,
                          regtype = 2206, regprocedure = 2202, regnamespace = 4089, regrole = 4096, regdatabase = 6490, record = 2249, cstring = 2275, any = 2276, anyarray = 2277, void_ = 2278,
                          anyelement = 2283, uuid = 2950, jsonb = 3802, anyenum = 3500, anynonarray = 2776,
                          anycompatible = 5077, anycompatiblearray = 5078, anycompatiblenonarray = 5079,
                          tid = 27, inet = 869, cidr = 650, int2vector = 22,
                          oidvector = 30, money = 790, macaddr = 829, macaddr8 = 774, bit = 1560, varbit = 1562,
                          pg_lsn = 3220, jsonpath = 4072, oid8 = 6437, internal = 2281,
                          aclitem = 1033, point = 600, box = 603;
// Text compared without regard to case: citext as the extension makes it, and text_ai_ci for MySQL's _ci columns, which
// also ignores accents; fixed OIDs in the range Postgres leaves unused, where an extension's would be handed out.
inline constexpr type_oid citext = 9810, text_ai_ci = 9812;
// pgvector's types (CREATE EXTENSION vector) beside them, each with its array after it.
inline constexpr type_oid vector = 9814, halfvec = 9816, sparsevec = 9818;
// The range and multirange types and their pseudo-types, as pg_type numbers them.
inline constexpr type_oid int4range = 3904, numrange = 3906, tsrange = 3908, tstzrange = 3910, daterange = 3912,
                          int8range = 3926, int4multirange = 4451, nummultirange = 4532, tsmultirange = 4533,
                          tstzmultirange = 4534, datemultirange = 4535, int8multirange = 4536, anyrange = 3831,
                          anymultirange = 4537, anycompatiblerange = 5080, anycompatiblemultirange = 4538;
// The array types of the built-in ones.
inline constexpr type_oid bool_array = 1000, bytea_array = 1001, int2_array = 1005, int4_array = 1007,
                          text_array = 1009, varchar_array = 1015, int8_array = 1016, float4_array = 1021,
                          float8_array = 1022, oid_array = 1028, bpchar_array = 1014, date_array = 1182,
                          time_array = 1183, timestamp_array = 1115, timestamptz_array = 1185,
                          interval_array = 1187, numeric_array = 1231, uuid_array = 2951, json_array = 199,
                          jsonb_array = 3807, name_array = 1003, tid_array = 1010, inet_array = 1041,
                          cidr_array = 651, money_array = 791, macaddr_array = 1040, macaddr8_array = 775,
                          bit_array = 1561, varbit_array = 1563, timetz_array = 1270, pg_lsn_array = 3221,
                          jsonpath_array = 4073, oid8_array = 6442, citext_array = 9811, text_ai_ci_array = 9813,
                          vector_array = 9815, halfvec_array = 9817, sparsevec_array = 9819, aclitem_array = 1034,
                          int4range_array = 3905, numrange_array = 3907, tsrange_array = 3909,
                          tstzrange_array = 3911, daterange_array = 3913, int8range_array = 3927,
                          int4multirange_array = 6150, nummultirange_array = 6151, tsmultirange_array = 6152,
                          tstzmultirange_array = 6153, datemultirange_array = 6155, int8multirange_array = 6157, point_array = 1017, box_array = 1020;
}   // namespace types

// A column's or an expression's type: its OID and typmod (-1 for none), as pg_attribute and the protocol carry them.
// varchar(n) and bpchar(n) hold n + 4, numeric(p,s) ((p << 16) | s) + 4, time/timestamp(p) p, interval
// (fields << 16) | p, as Postgres keeps them.
struct type_ref
{
    type_oid oid{types::unknown};
    int32_t typmod{-1};
    uint32_t coll{0};   // a collatable value's collation (collation_oid), 0 for the default; no part of the type's identity
    bool operator==(const type_ref& o) const { return oid == o.oid && typmod == o.typmod; }
};

// How a type's values sit in a datum.
enum class phys : uint8_t
{
    boolean,     // b
    int16,       // i16: int2
    int32,       // i32: int4, oid and the reg types, date (days since 2000-01-01), an enum's label position
    int64,       // i64: int8, time (µs), timestamp and timestamptz (µs since 2000-01-01 00:00 UTC), money (cents)
    float32,     // f32
    float64,     // f64
    bytes,       // s: text, varchar, bpchar, name, bytea, json, and the encoded forms of jsonb and arrays
    numeric,     // num
    interval,    // iv
    uuid,        // uuid
};

// Postgres' type categories (pg_type.typcategory), which the resolution of overloaded names goes by.
enum class category : char
{
    array = 'A', boolean = 'B', composite = 'C', datetime = 'D', enumeration = 'E', geometric = 'G', network = 'I',
    numeric = 'N', pseudo = 'P', range = 'R', string = 'S', timespan = 'T', user = 'U', bitstring = 'V', unknown = 'X',
};

struct type_info
{
    type_oid oid;
    std::string_view name;      // as pg_type.typname
    category cat;
    bool preferred;             // typispreferred: text, float8, timestamptz, interval, bool, oid ...
    phys rep;
    type_oid element{0};        // of an array type
    type_oid array{0};          // the array type of this one
    int16_t length;             // typlen: -1 for variable, else bytes on the wire
};

// The type of an OID: a built-in one, or (for enums and their arrays) one db_catalog registered; null for none.
const type_info* type_of(type_oid t);
// Why `s` is no aclitem (aclitemin's refusal, `hint` its hint where it gives one); empty for one.
std::string aclitem_refusal(std::string_view s, std::string& hint);
// A built-in type by pg_type.typname (int4, varchar, timestamptz, _int4 for int4[]); null for any other name.
const type_info* type_by_name(std::string_view typname);
// The typmod of a type name's modifiers, as Postgres' typmodin functions make it: varchar(n) and bpchar(n), numeric(p
// [, s]), time, timetz, timestamp and timestamptz (p), interval with its `interval_fields` ("day to second", empty
// for none) and an optional precision; -1 for no modifiers.  False with 22023 for a value out of bounds, 42601 for a
// type that takes none.
int32_t typmod_of(type_oid t, std::span<const int64_t> mods, std::string_view interval_fields, db_error& err);
// Registers a user type (an enum and its array) for this process; db_catalog calls it when it loads or makes one.
void register_type(const type_info& t, std::vector<std::string> enum_labels = {}, std::vector<int32_t> positions = {});
// An enum's labels in their order, with the datum of each.
struct enum_values
{
    std::vector<std::string> labels;
    std::vector<int32_t> positions;
};
// An enum's labels; null for a type that is not a registered enum.
const enum_values* enum_labels(type_oid t);
// A label ADD VALUE gave a type made before the open transaction of `owner`: refused as input (55P04) until it ends.
void enum_label_pending(type_oid t, const std::string& label, const void* owner, bool pending);
// The first label of t still pending, if any; with a label given, that label alone.
std::optional<std::string> enum_pending(type_oid t, std::string_view label = {});

// ── values ──────────────────────────────────────────────────────────────────

struct bytes_view
{
    const char* p;
    uint32_t n;
    std::string_view view() const { return {p, n}; }
};

struct interval_v
{
    int64_t micros;
    int32_t days;
    int32_t months;
};

// One value of a batch column; which member holds it is the column type's phys.  NULL is the column's null bitmap,
// never the datum.  A bytes or numeric datum points into the batch's arena or into a constant of its program.
union datum
{
    bool b;
    int16_t i16;
    int32_t i32;
    int64_t i64;
    float f32;
    double f64;
    bytes_view s;
    const numeric* num;
    interval_v iv;
    uint8_t uuid[16];
};
static_assert(sizeof(datum) == 16);

// What a batch's values point at while it lives: copied strings and the numerics computed for it, bumped into
// blocks that clear() keeps for the next batch.
class arena
{
public:
    // Not copied: what points into one would point into the original still.  Moved, its values stay where they are.
    arena() = default;
    arena(const arena&) = delete;
    arena& operator=(const arena&) = delete;
    arena(arena&& o) noexcept
        : m_mem(std::move(o.m_mem)), m_numerics(std::move(o.m_numerics)), m_bytes(std::exchange(o.m_bytes, 0))
    {
    }
    arena& operator=(arena&& o) noexcept
    {
        if (this != &o)
        {
            clear();
            m_mem = std::move(o.m_mem);
            m_numerics = std::move(o.m_numerics);
            m_bytes = std::exchange(o.m_bytes, 0);
        }
        return *this;
    }
    ~arena() { drop_numerics(); }

    bytes_view copy(std::string_view s)
    {
        m_bytes += s.size();
        if (s.empty())
            return bytes_view{"", 0};
        char* p = static_cast<char*>(m_mem.alloc(s.size(), 1));
        std::memcpy(p, s.data(), s.size());
        return bytes_view{p, static_cast<uint32_t>(s.size())};
    }
    bytes_view own(std::string&& s) { return copy(s); }
    // `n` bytes to write a value into, which then lives as a copied one does.
    char* reserve(size_t n)
    {
        m_bytes += n;
        return static_cast<char*>(m_mem.alloc(n ? n : 1, 1));
    }
    const numeric* own(numeric&& n)
    {
        m_bytes += 32;
        numeric* p = new (m_mem.alloc(sizeof(numeric), alignof(numeric))) numeric(std::move(n));
        m_numerics.push_back(p);
        return p;
    }
    void clear()
    {
        drop_numerics();
        m_mem.reset();
        m_bytes = 0;
    }
    size_t bytes() const { return m_bytes; }

private:
    void drop_numerics()
    {
        for (numeric* p : m_numerics)
            p->~numeric();
        m_numerics.clear();
    }

    socketley::arena m_mem{1u << 10, 64u << 10};
    std::vector<numeric*> m_numerics;   // run down at clear(), as a numeric holds its digits on the heap
    size_t m_bytes{0};
};

// The text form of a value as Postgres writes it (DateStyle ISO, IntervalStyle postgres, bytea hex, extra_float_digits
// 1); `zone` is the session's TimeZone, for timestamptz.
struct zone;
void to_text(type_ref t, const datum& d, std::string& out, const zone* tz = nullptr);
// jsonpath_in, which the jsonpath library sets when the functions are registered: the text jsonpath_out writes.
using text_input = bool (*)(std::string_view text, std::string& out, db_error& err);
void set_jsonpath_input(text_input f);
// A value from its text form, as the type's input function reads it, then held to the typmod: 22P02, 22003, 22007,
// 22008, 22001 (a varchar too long) as Postgres refuses it.
bool from_text(type_ref t, std::string_view text, arena& a, datum& out, db_error& err, const zone* tz = nullptr);
// The same as an explicit cast to `t` reads a literal: varchar(n) and char(n) cut past n instead of refusing.
bool from_text(type_ref t, std::string_view text, arena& a, datum& out, db_error& err, const zone* tz, bool explicit_cast);

// bit and varbit in a datum's bytes: the bits packed from the high one with each 0 byte written 0 0xff, then 0 0 and
// the bit count in four bytes, so a byte comparison is Postgres' bit_cmp order (the shorter first on an equal prefix).
std::string encode_bits(std::string_view packed, uint32_t bits);
bool decode_bits(std::string_view s, std::string& packed, uint32_t& bits);
// timetz in a datum's 12 bytes: the UTC time and the zone (seconds west), each sign-flipped big-endian, so a byte
// comparison is Postgres' timetz_cmp order.
std::string encode_timetz(int64_t us, int32_t west);
void decode_timetz(std::string_view s, int64_t& us, int32_t& west);

// inet and cidr in a datum's bytes, which sort as Postgres orders them: the family, the network part, the mask
// length, then the whole address.
std::string encode_inet(const pg::inet_value& v);
bool decode_inet(std::string_view s, pg::inet_value& v);

// pg_input_is_valid and pg_input_error_info: `text` read by the input of the type `type_text` names, typmod and array
// bounds included, as parseTypeString reads it; false with `err` for a name that is no type, else true with the
// input's refusal, if any, in `input_err`.
class session_host;
bool input_check(std::string_view text, std::string_view type_text, const zone* tz, db_error& input_err, db_error& err,
                 session_host* host = nullptr);

// varchar(n) and bpchar(n) holding a value: past n characters 22001, unless the rest is blanks or the cast is explicit
// (then cut); bpchar padded to n.
bool hold_string(type_ref t, std::string& s, db_error& err, bool explicit_cast);
// bit(n) and varbit(n) as their length coercions hold an encoded value: 22026 for a bit(n) of another length, 22001
// for a varbit too long, an explicit cast cutting or zero-padding on the right instead.
bool hold_bits(type_ref t, std::string& datum_bytes, bool explicit_cast, db_error& err);

// Sorting and hashing as Postgres' btree and hash opclasses do: -1, 0, 1 (text in byte order, the C collation;
// numeric 12.5 equal to 12.50 and hashed alike; NaN after everything).
int compare(type_oid t, const datum& a, const datum& b);
// As compare(t.oid), a collatable value by its collation where it has one other than the bytes.
int compare(type_ref t, const datum& a, const datum& b);
// `t` as hashing and equality need it: a deterministic collation calls equal only equal bytes, so it is dropped there.
type_ref equality_type(type_ref t);
// text, varchar, bpchar and name: the types a collation orders.
inline bool collatable(type_oid t)
{
    return t == types::text || t == types::varchar || t == types::bpchar || t == types::name;
}
uint64_t hash(type_oid t, const datum& d);
inline bool ci_text(type_oid t) { return t == types::citext || t == types::text_ai_ci; }
// What a value of ci_text type `t` compares, sorts and hashes by: citext lower()ed (`s` itself where that changes
// nothing, else `buf`), text_ai_ci its UCA 9.0.0 primary weights in `buf` (MySQL's utf8mb4_0900_ai_ci).
std::string_view ci_key(type_oid t, std::string_view s, std::string& buf);
// What LIKE matches a ci_text value by, its pattern alike: citext lower()ed, text_ai_ci without its accents and
// fully case-folded.
std::string_view ci_fold(type_oid t, std::string_view s, std::string& buf);
// -1, 0, 1 as the ci_keys of `a` and `b` compare, neither key built while both stay ASCII.
int ci_compare(type_oid t, std::string_view a, std::string_view b);

// DateStyle's output style and field order, and IntervalStyle, as Postgres names them.
enum class date_style : uint8_t { iso, sql, postgres, german };
enum class date_order : uint8_t { mdy, dmy, ymd };
enum class interval_style : uint8_t { postgres, postgres_verbose, sql_standard, iso_8601 };

// A time zone: UTC, a fixed offset, or one of the system's tzdata, loaded once; with the session's other settings for
// values' text, which travel with its TimeZone to every conversion (none given: ISO, MDY, postgres, shortest floats).
struct zone
{
    std::string name;
    int32_t fixed_offset{0};                      // seconds east of UTC, when `rules` is empty
    std::shared_ptr<const struct tz_rules> rules;   // tzdata transitions
    date_style dates{date_style::iso};
    date_order order{date_order::mdy};
    interval_style intervals{interval_style::postgres};
    int extra_float_digits{1};
    bool bytea_escape{false};   // bytea_output escape, else hex
    bool mysql_floats{false};   // a MySQL session's: doubles written as MySQL writes them (mysql_float_text)
    int64_t xact_ts{0};         // the open transaction's start, which 'now' and 'today' read (0: none, the clock)
};
// The zone a TimeZone setting names; false for one Postgres would refuse (22023).
bool zone_of(std::string_view name, zone& out);

// ── stored rows ─────────────────────────────────────────────────────────────

// A table's row as the store keeps it: a null bitmap, then each column in table order, fixed widths as they are and
// variable ones behind a varint length.  The trees' keys are db_keys' encoding of the key columns, apart from this.
void encode_row(std::span<const type_ref> types, std::span<const datum> values, std::span<const bool> nulls,
                std::string& out);
// What a row stored before ADD COLUMN reads for the columns it lacks (Postgres' attmissingval): per table column a
// value or none (NULL); the values' bytes live in `a`.
struct missing_values
{
    std::vector<bool> has;
    std::vector<datum> v;
    arena a;
};

// The columns `want` (indexes into `types`) of a stored row into `values`/`nulls`, bytes copied into `a`; false for
// bytes that are no such row.  A column the row was stored without reads its value from `missing` when given.
bool decode_row(std::span<const type_ref> types, std::string_view row, std::span<const uint16_t> want, arena& a,
                std::span<datum> values, std::span<bool> nulls, const missing_values* missing = nullptr);
// A column a row_decoder writes: row r's value at values[r], its NULL as bit r of nulls.
struct decode_target
{
    datum* values{nullptr};
    uint64_t* nulls{nullptr};
};
// A stored field every field before which has a fixed width: it sits at `offset` after the null bitmap.
struct fixed_field
{
    uint32_t offset{0};
    phys rep{phys::bytes};
};
// The fixed place of stored column `col` of `types`, when it has one and a fixed width itself.
std::optional<fixed_field> fixed_field_of(std::span<const type_ref> types, size_t col);
// Field `col` of a stored row at its fixed place, when the row has it and no NULL up to it; false: decode the row.
bool read_fixed_slow(std::string_view row, size_t col, const fixed_field& f, datum& out);
// The head of a row of one to eight fields whose bitmap holds no NULL up to `col`: one count byte, one bitmap byte.
[[gnu::always_inline]] inline bool short_head_clear(const uint8_t* p, size_t size, size_t col)
{
    return size >= 2 && p[0] - 1u < 8u && p[0] > col && !(p[1] & ((2u << col) - 1));
}
[[gnu::always_inline]] inline bool read_fixed(std::string_view row, size_t col, const fixed_field& f, datum& out)
{
    const auto* p = reinterpret_cast<const uint8_t*>(row.data());
    if (!short_head_clear(p, row.size(), col))
        return read_fixed_slow(row, col, f, out);
    const size_t room = row.size() - 2;
    const char* v = row.data() + 2;
    switch (f.rep)
    {
    case phys::int32: if (f.offset + 4 > room) return false; std::memcpy(&out.i32, v + f.offset, 4); return true;
    case phys::int64: if (f.offset + 8 > room) return false; std::memcpy(&out.i64, v + f.offset, 8); return true;
    case phys::int16: if (f.offset + 2 > room) return false; std::memcpy(&out.i16, v + f.offset, 2); return true;
    case phys::float64: if (f.offset + 8 > room) return false; std::memcpy(&out.f64, v + f.offset, 8); return true;
    case phys::float32: if (f.offset + 4 > room) return false; std::memcpy(&out.f32, v + f.offset, 4); return true;
    case phys::boolean: if (f.offset + 1 > room) return false; out.b = v[f.offset] != 0; return true;
    default: return false;
    }
}

// Where stored column `col` starts after the null bitmap, when every field before it has a fixed width.
std::optional<uint32_t> fixed_start(std::span<const type_ref> types, size_t col);
// A length-prefixed field `col` of a stored row starting at `start`, when the row has it and no NULL up to it.
bool read_bytes_at_slow(std::string_view row, size_t col, uint32_t start, std::string_view& out);
[[gnu::always_inline]] inline bool read_bytes_at(std::string_view row, size_t col, uint32_t start, std::string_view& out)
{
    const auto* p = reinterpret_cast<const uint8_t*>(row.data());
    const size_t at = size_t{2} + start;
    if (!short_head_clear(p, row.size(), col) || row.size() <= at || p[at] >= 0x80 || p[at] >= row.size() - at)
        return read_bytes_at_slow(row, col, start, out);
    out = std::string_view(row.data() + at + 1, p[at]);
    return true;
}

// decode_row's work for one set of columns, found once for every row of a scan: each stored column's width, where it
// goes and whether it is read at all.
class row_decoder
{
public:
    row_decoder() = default;
    // `want` as decode_row's; an entry that is no stored column (the hidden row id) is left to the caller.
    row_decoder(std::span<const type_ref> types, std::span<const uint16_t> want, const missing_values* missing);
    // The row's columns into targets[w] for want[w], row `r`; false for bytes that are no such row.
    bool decode(std::string_view row, arena& a, const decode_target* targets, uint16_t r) const;
    // rows[0..count) as rows r, r + 1, ...; false at the first one that is no such row.
    bool decode_run(const std::string_view* rows, size_t count, arena& a, const decode_target* targets, uint16_t r) const;
    // No stored column is read: a row's decoding writes nothing.
    bool reads_nothing() const { return m_fields.empty(); }

private:
    struct field
    {
        phys rep{phys::bytes};
        bool records{false};
        int32_t out{-1};
        type_ref type;
    };
    std::vector<field> m_fields;      // the stored columns up to the last one wanted
    std::vector<uint16_t> m_outs;     // every target this decoder writes
    std::vector<std::pair<uint16_t, uint16_t>> m_added;   // (table column, target) read from `missing` when absent
    const missing_values* m_missing{nullptr};
    // Every field up to the last one read has a fixed width: a row with no NULL among them has each at its offset.
    struct fixed_out
    {
        uint16_t out;
        uint16_t width;   // 0: a boolean's one byte
        uint32_t offset;
    };
    std::vector<fixed_out> m_fixed;
    // Fixed and bytes fields up to the last one read, none numeric or a record: a row with no NULL among them is read
    // by these steps.
    struct mixed_step
    {
        uint8_t kind;    // skip_fixed, take_fixed, skip_bytes, take_bytes
        uint8_t width;   // fixed: its bytes (a boolean 1)
        bool boolean;
        uint16_t out;
    };
    std::vector<mixed_step> m_mixed;
    bool m_all_fixed{false};
    uint64_t m_null_mask{0};   // the bitmap's bits of the fields up to the last one read
    uint32_t m_fixed_width{0};
    uint8_t m_bits_bytes{0};   // the bitmap's bytes that cover m_null_mask
};
// One value of `t` as a stored row, an array or a record holds it, appended to `out`; read back from `at`, its bytes
// copied into `a`.
void value_write(type_oid t, const datum& d, std::string& out);
bool value_read(type_oid t, std::string_view s, size_t& at, arena& a, datum& out);
// A key's columns as db_keys writes them, for a primary key or an index entry.
void encode_key(std::span<const type_ref> types, std::span<const datum> values, std::span<const bool> nulls,
                std::span<const bool> desc, std::string& out);

// ── arrays ──────────────────────────────────────────────────────────────────

// An array value taken apart: its element type, each dimension's length and lower bound, the elements in row-major
// order with their NULLs.  No dimensions is the empty array.
struct array_value
{
    type_oid elem{0};
    std::vector<int32_t> dims, lbounds;
    std::vector<datum> items;
    std::vector<bool> nulls;
};
// An array datum's parts; strings and numerics land in `a`.  False for bytes that are not an array.
bool array_read(bytes_view bytes, arena& a, array_value& out);
// An array datum from its parts, put in `a`.
bytes_view array_write(const array_value& v, arena& a);

// ── records ─────────────────────────────────────────────────────────────────

// An anonymous record (ROW(...), a whole-row reference): each field's name and type with its value, so the datum
// says itself what it holds, as Postgres' blessed record types do.
struct record_value
{
    std::vector<std::string> names;
    std::vector<type_ref> types;
    std::vector<datum> values;
    std::vector<bool> nulls;
    // A stored record of a named type: its fields' attribute numbers when it was written, which ALTER TYPE may have
    // dropped or moved since; empty for one of the type's shape now.
    std::vector<int16_t> attnums;
};
bytes_view record_write(const record_value& v, arena& a);
// A record datum's parts; strings and numerics land in `a`.  False for bytes that are not a record.
bool record_read(bytes_view bytes, arena& a, record_value& out);
// A named composite type (CREATE TYPE AS, a table's or a view's row type): its fields, which its input reads by and a
// row cast to it takes.  Its values are records written with these names and types.
struct composite_shape
{
    type_oid oid{0};
    std::string name;
    std::vector<std::string> names;
    std::vector<type_ref> types;
    std::vector<type_oid> domains;   // each field's declared domain (0 for none), whose base type `types` holds
    std::vector<int16_t> attnums;    // each field's attribute number, which a stored record is read back by
};
// Registers a composite type and its array for this process; db_catalog calls it as it loads one, as for enums.
void register_composite(std::shared_ptr<const composite_shape> s, type_oid array);
// A base type CREATE TYPE (INPUT = f, OUTPUT = f) made: its values are the bytes its input returns, its text its
// output's, its order its default btree class's.  Each hook is false with `err` to refuse.
struct base_type_hooks
{
    type_oid oid{0};
    bool shell{false};
    std::function<bool(std::string_view text, arena& a, datum& out, db_error& err)> in;
    std::function<bool(const datum& d, std::string& out, db_error& err)> out;
    std::function<bool(const datum& a, const datum& b, int& out, db_error& err)> cmp;   // FUNCTION 1, empty for none
    std::function<bool(const datum& d, std::string& out, db_error& err)> sortkey;      // FUNCTION 99, empty for none
    // Its default GiST class in Lua: the support functions over values of the type, and its operators by number.
    struct gist_class
    {
        uint32_t id{0};
        std::string name;
        std::function<bool(const datum& key, const datum& query, int16_t strategy, bool leaf, bool& out, db_error& err)>
            consistent;
        std::function<bool(const datum& a, const datum& b, arena& in, datum& out, db_error& err)> union_;
        std::function<bool(const datum& key, const datum& add, double& out, db_error& err)> penalty;
        // Per key whether it goes to the right of the split.
        std::function<bool(std::span<const datum> keys, std::vector<bool>& right, db_error& err)> picksplit;
        std::function<bool(const datum& a, const datum& b, bool& out, db_error& err)> same;
        std::function<bool(const datum& key, const datum& query, double& out, db_error& err)> distance;   // or none
        std::vector<std::pair<int16_t, std::string>> operators;
        std::vector<int16_t> ordering;   // the operators FOR ORDER BY
        // The function of each boolean operator, by name, as an EXCLUDE calls it on two values.
        std::vector<std::pair<std::string, std::function<bool(const datum& a, const datum& b, bool& out, db_error& err)>>>
            calls;
        bool holds(std::string_view op, const datum& a, const datum& b, bool& out, db_error& err) const;
        int16_t strategy(std::string_view op, bool order_by) const
        {
            for (const auto& [n, name] : operators)
                if (name == op && order_by == (std::find(ordering.begin(), ordering.end(), n) != ordering.end()))
                    return n;
            return 0;
        }
    };
    std::shared_ptr<const gist_class> gist;   // null for none
};
void register_base_type(std::shared_ptr<const base_type_hooks> h);
// The hooks of an OID that is no base type any more: a shell a range filled, a dropped type's OID taken again.
void unregister_base_type(type_oid t);
// The hooks of a base type or a shell; null for any other type.
std::shared_ptr<const base_type_hooks> base_type_of(type_oid t);
// Whether `t` is a base type or a shell, without taking its hooks.
bool is_base_type(type_oid t);
// The first error a base type's output or order met where its caller returns none (to_text, compare, hash, a key),
// taken: true with `out` set (where it holds none yet) when there was one.
bool take_base_type_error(db_error& out);
void clear_base_type_error();

// The fields of a composite type; null for any other type.
std::shared_ptr<const composite_shape> composite_of(type_oid t);
// Whether values of `t` are records: record itself or a named composite type.
bool is_row_type(type_oid t);
// Whether values of `t` are, or hold in their fields or elements, records of a named composite type, which a stored
// row keeps with their attribute numbers.
bool holds_named_records(type_oid t);
// A value of such a type as a row stores it: each record with the attribute numbers of its type's shape now.
datum stamp_records(type_ref t, const datum& v, arena& a);
// A stored value of such a type in its type's shape now: dropped attributes left out, added ones NULL.
datum current_records(type_ref t, const datum& v, arena& a);
// Postgres' record_cmp over two records' fields: false with 42804 for fields of dissimilar types or a different count.
bool record_compare(bytes_view a, bytes_view b, int& out, db_error& err);
// record_image_cmp (*=, *<): the fields' stored bytes compared, not their values.
bool record_image_compare(bytes_view a, bytes_view b, int& out, db_error& err);

// ── casts ───────────────────────────────────────────────────────────────────

// pg_cast's contexts: where a cast may be applied without being asked for.
enum class cast_context : uint8_t { implicit, assignment, explicit_ };

struct eval_context;
struct trigger_args;
// A cast or a function over one row's arguments: false with `err` set to refuse; `null` in and out where the
// function is not strict.
using row_fn = bool (*)(eval_context& cx, std::span<const datum> args, std::span<const bool> nulls, datum& out,
                        bool& out_null, db_error& err);

// A strict function over the rows `at[0..n)` of a batch whose arguments are none NULL: `args[k]` is argument k's column,
// the result of row r goes to out[r] and is never NULL.
using batch_fn = bool (*)(eval_context& cx, std::span<const datum* const> args, const uint16_t* at, size_t n, datum* out,
                          db_error& err);

struct cast_info
{
    type_oid from, to;
    cast_context context;
    enum class method : uint8_t { binary, function, io } how;   // binary-coercible, a function, through the text form
    row_fn fn;                                                    // for function
};

// The cast from one type to another, as pg_cast and Postgres' I/O-conversion rules give it; null for none.  A typmod
// alone (varchar(10) from varchar) is applied by the cast's target typmod, not looked up here.
const cast_info* find_cast(type_oid from, type_oid to);
// Whether `from` may become `to` in `context` (find_cast's context reaching it, or the same type).
bool can_coerce(type_oid from, type_oid to, cast_context context);
// The type COALESCE, CASE, UNION, VALUES, ARRAY[], GREATEST and LEAST give their inputs, Postgres' select_common_type:
// the first known type, moved to a later one of its category that it casts to implicitly and that does not cast
// back; text when all are unknown.  False with 42804 "<context> types x and y cannot be matched" for two categories,
// or 42846 for an input that does not cast to it.
bool common_type(std::span<const type_oid> inputs, std::string_view context, type_oid& out, db_error& err);

// ── operators and functions ─────────────────────────────────────────────────

enum class volatility : uint8_t { immutable, stable, volatile_ };

// An aggregate's steps over its state, which the plan's aggregate node keeps per group.
// A step the hash aggregate runs inline over a batch, exactly as its step function would; none calls the function.
enum class agg_fast : uint8_t
{
    none,
    count_star, count_any,
    sum_i16, sum_i32, sum_f32, sum_f64,
    min_i16, min_i32, min_i64, max_i16, max_i32, max_i64,
};

struct agg_info
{
    type_ref state;     // the transition state's type (internal states are bytes the functions own)
    row_fn step;        // state, args -> state
    row_fn final;       // state -> result; null where the state is the result
    row_fn combine;     // state, state -> state, for parallel and two-phase aggregation; may be null
    bool init_null;     // the state starts NULL (and takes the first value, as min and max)
    agg_fast fast{agg_fast::none};
};

struct func_info
{
    uint32_t oid;                      // pg_proc's OID for a built-in one
    std::string_view name;
    std::vector<type_oid> args;        // may name polymorphic types (anyelement, anyarray, anyenum, any)
    type_oid result;
    bool strict;                       // NULL in gives NULL out without calling it
    bool variadic;                     // the last argument is an array taken as many
    bool set_returning;                // generate_series, unnest, json_each ... in FROM
    volatility vol;
    row_fn fn;                         // a scalar function
    const agg_info* agg;               // an aggregate's steps, null for a scalar function
    bool window;                       // a window function (row_number, rank, lag ...)
    // A set-returning function of a record (json_each: key, value): its columns' names and types, as FROM names them.
    std::vector<std::pair<std::string_view, type_oid>> out_columns;
    std::string_view out_name;   // a single OUT argument's name, which names its column in FROM (value)
    const function_desc* routine;   // a function CREATE FUNCTION made, which the session's host runs (fn null)
    batch_fn batch{nullptr};          // fn over a batch's rows at once, where the function has that form
};

struct operator_info
{
    std::string_view name;             // "+", "=", "~~", "@>" ...
    type_oid left;                     // 0 for a prefix operator
    type_oid right;
    type_oid result;
    uint32_t func;                     // the function it calls (pg_operator.oprcode)
    std::string_view commutator, negator;
};

// What the resolution chose: the function, the casts its arguments need (null where none), the result type with
// polymorphic types made concrete.
struct resolved
{
    const func_info* func{nullptr};
    std::vector<const cast_info*> casts;
    std::vector<type_oid> args;        // the type each argument becomes, an unknown literal's too
    type_ref result;
};

// A function call by name and argument types, by Postgres' rules (exact match, then implicit casts, preferred types
// of the category, unknown literals as the other arguments' category): false with 42883 (no such function) or 42725
// (not unique), `err.message` as Postgres words it.
// An identifier as quote_ident writes it: bare when Postgres reads it back so, else in double quotes.
std::string quote_identifier(std::string_view s);
// The out function of a reg type, which writes an OID as the name it stands for; none for any other type.
inline const char* reg_out_function(type_oid t)
{
    switch (t)
    {
    case types::regclass: return "regclassout";
    case types::regtype: return "regtypeout";
    case types::regproc: return "regprocout";
    case types::regprocedure: return "regprocedureout";
    case types::regnamespace: return "regnamespaceout";
    case types::regrole: return "regroleout";
    case types::regdatabase: return "regdatabaseout";
    default: return nullptr;
    }
}
// A type as Postgres' messages name it: integer, double precision, text[] ...
const char* message_type_name(type_oid t);
bool resolve_function(std::string_view name, std::span<const type_oid> args, resolved& out, db_error& err);
// The same for an operator; `left` 0 for a prefix one.
bool resolve_operator(std::string_view name, type_oid left, type_oid right, resolved& out, db_error& err);
// A function by its OID (for a plan that stored it).
const func_info* function_of(uint32_t oid);
// pg_type's typinput, typoutput, typreceive and typsend of a built-in type, or of every enum (0 where none).
std::array<uint32_t, 4> type_io_procs(type_oid t, bool is_enum);
// A type I/O function's signature as regprocedure prints it ("array_in(cstring,oid,integer)"), empty for another.
std::string_view io_proc_signature(uint32_t proc);
// The type I/O function a regproc name or a regprocedure signature names, 0 for none.
uint32_t io_proc_named(std::string_view text);
// Every built-in function, operator and cast, for pg_proc, pg_operator and pg_cast.
std::span<const func_info> functions();
std::span<const operator_info> operators();
std::span<const cast_info> casts();

// Postgres 19's pg_operator row of a built-in operator, its function named as pg_proc names it.
struct pg_operator_row
{
    std::string_view name;
    type_oid left, right, result;
    uint32_t oid, commutator, negator;
    char kind;
    bool merges, hashes;
    uint32_t code;
    std::string_view code_name;
    uint32_t restrict_, join;
};
// The row of the operator `name` over `left` (0 for a prefix one) and `right`; null where Postgres 19 has none.
const pg_operator_row* pg_operator_of(std::string_view name, type_oid left, type_oid right);
// Postgres 19's pg_cast row of a built-in cast.
struct pg_cast_row
{
    type_oid source, target;
    uint32_t oid, func;
    char context, method;
};
const pg_cast_row* pg_cast_of(type_oid source, type_oid target);

class session_host;

struct routine_answer;
// What a function sees while it runs: the session's settings it may read and the arena its results go in.
// The domain rules a function holds the values it builds to (json_populate_record's fields), by the domain's oid:
// false with `err` set for a value the domain refuses.
class domain_checker
{
public:
    type_oid result{0};   // the domain the call's own result is declared as
    // `v` is of type `t`: an array of the domain's base type when a field is declared as the domain's array.
    virtual bool check(type_oid domain, type_ref t, const datum& v, bool null, db_error& err) const = 0;

protected:
    ~domain_checker() = default;
};

struct eval_context
{
    arena* out;                // where a bytes or numeric result is put
    const zone* tz;            // TimeZone
    int64_t xact_ts;           // now() and CURRENT_TIMESTAMP of this transaction, µs since 2000-01-01 UTC
    uint64_t session;          // for pg_backend_pid and the advisory locks' owner
    // The argument types of the call running (its resolved.args; an aggregate's arguments, not its state), which a
    // polymorphic or "any" function reads its values by.
    std::span<const type_oid> types{};
    uint32_t coll{0};   // the call's input collation (Postgres' fncollation), 0 for the default
    // The session, for sequences and settings; and what a function that has to wait (session_host answered `wait`)
    // hands it to be called once it may ask again, after which it fails with the SQLSTATE "!wait".
    session_host* host{nullptr};
    std::function<void()> ready{};
    // statement_timeout and its clock, for the numeric math whose one call can outlast it (0 and null: none).
    uint64_t deadline_us{0};
    const std::function<uint64_t()>* now_us{nullptr};
    int64_t statement_ts{0};   // statement_timestamp(): the statement's start
    // A MySQL session's: CURRENT_TIMESTAMP and its kin are the statement's start, cut to their precision.
    bool mysql{false};
    const domain_checker* domains{nullptr};   // the call running's, where it builds values of domains
    // An aggregate's own state bytes while its step runs, which a step that only appends grows in place.
    std::string* agg_state{nullptr};
};

// What a function asks of the session it runs in.  A step that waits (a sequence's block being reserved) answers
// `wait` and calls `ready` once it may be asked again.
class session_host
{
public:
    enum class answer : uint8_t { ok, wait, error };
    virtual ~session_host() = default;
    virtual answer nextval(uint32_t seq, int64_t& out, db_error& err, std::function<void()> ready) = 0;
    virtual answer setval(uint32_t seq, int64_t v, bool is_called, db_error& err, std::function<void()> ready) = 0;
    // --shards (plan P3): `sql` run in the transaction's participant at `slot` (begun there with its first one), with
    // `copy` the data of a COPY FROM STDIN it holds; `write` marks the participant changed, which its commit prepares.
    // `done` comes on a later turn.
    virtual void part_call(uint32_t slot, std::string sql, std::string copy, bool write,
                           std::function<void(db_error, routine_answer)> done);
    // Before a statement that reads participants `slots` takes its own snapshot: theirs taken at the same point, so no
    // transaction committed over several shards is seen on one and not on another.
    virtual void part_statement(std::span<const uint32_t> slots, std::function<void(db_error)> go);
    // A REPEATABLE READ transaction's first statement in a database with partitions elsewhere: every participant's
    // snapshot is taken with its own, whatever the statement reads.
    virtual bool part_pending() { return false; }
    // pg_relation_size (form 0), pg_total_relation_size (1), pg_table_size (2), pg_indexes_size (3) of `rel`, from the
    // pages its trees hold now.
    virtual answer relation_bytes(uint32_t rel, int form, uint64_t& bytes, db_error& err, std::function<void()> ready)
    {
        (void)rel, (void)form, (void)ready, (void)err;
        bytes = 0;
        return answer::ok;
    }
    // pg_get_sequence_data: the last value given and whether any was, read without taking one; none without the right.
    virtual answer sequence_data(uint32_t seq, std::optional<int64_t>& last, bool& called, db_error& err,
                                 std::function<void()> ready)
    {
        (void)seq, (void)last, (void)called, (void)err, (void)ready;
        return answer::error;
    }
    // 55000 when the session has not used the sequence (or any, for lastval).
    virtual bool currval(uint32_t seq, int64_t& out, db_error& err) = 0;
    virtual bool lastval(int64_t& out, db_error& err) = 0;
    // A table's next row id, from its rowid_state tree.
    virtual answer next_row_id(uint32_t rowid_state, int64_t& out, db_error& err, std::function<void()> ready) = 0;
    // current_setting(name): false (42704) for one that does not exist.
    virtual bool setting(std::string_view name, std::string& out) = 0;
    // The session's generator state for random() and setseed(); null for one of the process.
    virtual uint64_t* prng() { return nullptr; }
    // set_config(name, value, is_local): the setting changed as SET [LOCAL] changes it, its new value in `out`.
    virtual bool set_setting(std::string_view name, std::optional<std::string_view> value, bool local, std::string& out,
                             db_error& err);
    // pg_notify(channel, payload): held by the session's transaction until it commits (db_notify); 0A000 where the
    // session has none.
    virtual bool notify(std::string_view channel, std::string_view payload, db_error& err);
    // A NOTICE to the client while the statement runs (COPY's skipped rows); dropped where there is none.
    virtual void notice(const db_error& n) { (void)n; }
    // pg_listening_channels(): the channels the session listens on.
    virtual std::vector<std::string> listening_channels() { return {}; }
    // pg_sleep: `wait` until `seconds` have passed since the first ask (then `ready`), `ok` on the ask after; a host
    // without a timer answers `ok` at once.
    virtual answer sleep(double seconds, std::function<void()> ready)
    {
        (void)seconds, (void)ready;
        return answer::ok;
    }
    // pg_advisory_lock and its kin under key `form`/`key`, for the session or the transaction: with `wait` it waits
    // (`wait`, then `ready`), else answers at once in `got`; `wait_ms` bounds the wait (55P03 past it), 0 for
    // lock_timeout's bound.
    virtual answer advisory_lock(uint32_t form, std::string_view key, bool shared, bool session, bool wait, bool& got,
                                 db_error& err, std::function<void()> ready, uint64_t wait_ms = 0);
    // MySQL's GET_LOCK names this session holds and how often, which RELEASE_LOCK and IS_FREE_LOCK read; null where
    // the host keeps none.
    virtual std::map<std::string, int, std::less<>>* user_locks() { return nullptr; }
    // The connection whose session holds advisory lock `form`/`key`: false for none, 0 for a session of no client.
    virtual bool lock_holder(uint32_t form, std::string_view key, uint32_t& connection)
    {
        (void)form, (void)key, (void)connection;
        return false;
    }
    // pg_advisory_unlock[_shared]: one count of a session lock, `got` false when none was held; `all` drops every one.
    virtual bool advisory_unlock(uint32_t form, std::string_view key, bool shared, bool all, bool& got, db_error& err);
    // A system catalog's rows (pg_class, information_schema.columns ...) as the statement's catalog makes them, each
    // value in its text form, NULL as none; 0A000 where the session keeps none.
    virtual bool system_rows(uint32_t relation, std::vector<std::vector<std::optional<std::string>>>& out,
                             db_error& err);
    // A system catalog whose rows read state from pages (pg_sequences' last_value): `wait` until they are read.
    virtual answer system_ready(uint32_t relation, db_error& err, std::function<void()> ready)
    {
        (void)relation, (void)err, (void)ready;
        return answer::ok;
    }
    // pg_get_publication_tables: per publication named and table it publishes, its OID, the table's, the columns as
    // int2vector text and the row filter (db_pgcatalog's publication_tables).
    virtual bool publication_tables(const std::vector<std::string>& names,
                                    std::vector<std::vector<std::optional<std::string>>>& out, db_error& err);
    // A set-returning function that reads the catalog (pg_partition_tree, pg_partition_ancestors): its rows' values
    // in text form, NULL as none.
    virtual bool catalog_rows(std::string_view name, std::span<const std::optional<std::string>> args,
                              std::vector<std::vector<std::optional<std::string>>>& out, db_error& err);
    // A function that reads the catalog or the session (format_type, pg_get_indexdef, current_schemas ...): its
    // arguments and its answer in text form, NULL as none.
    virtual bool catalog_call(std::string_view name, std::span<const std::optional<std::string>> args,
                              std::optional<std::string>& out, db_error& err);
    // A function CREATE FUNCTION made in a language the runtime runs (LANGUAGE lua): 0A000 where there is none.
    virtual bool call_routine(const function_desc& f, eval_context& cx, std::span<const datum> args,
                              std::span<const bool> nulls, datum& out, bool& out_null, db_error& err);
    // Its calls over the rows at[0..n) of a batch, as call_routine one by one: args[k] and nulls[k] argument k's
    // values and NULL bits; row r's result to out[r], NULL in bit r of out_nulls; `done` the rows called before a refusal.
    virtual bool call_routine_batch(const function_desc& f, eval_context& cx, std::span<const datum* const> args,
                                    std::span<const uint64_t* const> nulls, std::span<const uint16_t> at, datum* out,
                                    uint64_t* out_nulls, size_t& done, db_error& err);
    // A trigger's function in such a language, as routine_runner::call_trigger.
    virtual bool call_trigger(const function_desc& f, eval_context& cx, const trigger_args& t, std::vector<datum>& row,
                              std::vector<bool>& nulls, bool& skip, db_error& err);
    // Its rows in FROM, as routine_runner::call_rows.
    virtual bool call_routine_rows(const function_desc& f, eval_context& cx, std::span<const datum> args,
                                   std::span<const bool> nulls, std::span<const std::string> names,
                                   std::span<const type_ref> cols, std::vector<datum>& values,
                                   std::vector<bool>& out_nulls, db_error& err);
};

// float8out and float4out with extra_float_digits 1 (Postgres' default): the shortest digits that read back to the
// same value, in fixed notation for a decimal exponent from -4 up to 15 (float4: 6) and in d.ddde+XX past it.
// float8out and float4out: the shortest exact digits, or with extra_float_digits 0 or less %.*g of 15 (6) plus it.
std::string float8_text(double v, int extra_float_digits = 1);
// A float as MySQL writes it from its shortest digits: fixed while the point sits within 15 places of the first digit
// (or digits follow it), else d.ddde<exp> without a plus (1e20, 1.5e-25, 0.0000001).
std::string mysql_float_text(double v, bool single);
std::string float4_text(float v, int extra_float_digits = 1);

}   // namespace socketley::sql::db
