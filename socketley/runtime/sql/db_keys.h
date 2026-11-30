#pragma once
// Keys as byte strings whose memcmp order is the order of the typed values (plan sqldb_P61 8.3): the trees and the
// write sets compare bytes alone.  Each column's encoding delimits itself, so a composite key is its columns one
// after the other, a secondary index's entry its columns and then the primary key.  NULL sorts after every value
// (Postgres' NULLS LAST for ascending), and a descending column is its ascending bytes inverted.
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::sql::db::keys
{

// The byte before every column: a value, or NULL after all of them.
inline constexpr uint8_t tag_value = 0x01;
inline constexpr uint8_t tag_null = 0x02;

// ── writing ─────────────────────────────────────────────────────────────────
// Each appends one column to `out`; `desc` inverts its bytes (and its tag) so the column sorts descending.
void put_null(std::string& out, bool desc = false);
void put_bool(std::string& out, bool v, bool desc = false);
// int2, int4, int8, oid, date (days), time and timestamp(tz) (microseconds): the signed value, eight bytes always,
// so a key of one width compares with another (an int4 column against an int8 parameter).
void put_int(std::string& out, int64_t v, bool desc = false);
// float4 and float8 as a double: -0 is 0, every NaN is one value after +Infinity, as Postgres orders them.
void put_float(std::string& out, double v, bool desc = false);
// text, varchar, bytea and the like in byte order (the C collation): 0x00 written 0x00 0xff, the end 0x00 0x01.
void put_bytes(std::string& out, std::string_view v, bool desc = false);
// numeric from its text form ("-12.50", "1e3" is not one; "NaN", "Infinity", "-Infinity" are): false for a text that
// is no numeric.  Equal values of another scale are equal keys (12.5 and 12.50).
bool put_numeric(std::string& out, std::string_view text, bool desc = false);
// uuid as its 16 bytes.
void put_uuid(std::string& out, const uint8_t (&v)[16], bool desc = false);
// interval as Postgres compares it: months as 30 days, days as 24 hours, all in microseconds (128 bits).
void put_interval(std::string& out, int64_t micros, int32_t days, int32_t months, bool desc = false);

// ── reading ─────────────────────────────────────────────────────────────────
// A cursor over one key's columns, in the order they were put; each take answers false for bytes that are not such a
// column (a damaged page, a key of another shape) and leaves the cursor where it was.
class reader
{
public:
    explicit reader(std::string_view key) : m_key(key) {}
    bool at_end() const { return m_at >= m_key.size(); }
    // Whether the next column is NULL; then skip() passes it.
    bool null_next(bool desc = false) const;
    bool skip_null(bool desc = false);
    bool take_bool(bool& v, bool desc = false);
    bool take_int(int64_t& v, bool desc = false);
    bool take_float(double& v, bool desc = false);
    bool take_bytes(std::string& v, bool desc = false);
    // numeric in its canonical text form: no trailing zeros after the point, no leading zeros, "0" for zero.
    bool take_numeric(std::string& text, bool desc = false);
    bool take_uuid(uint8_t (&v)[16], bool desc = false);
    // The interval's total in microseconds as two halves (high signed, low unsigned): the order is kept, the months
    // and days apart are not, so an index on an interval keeps the value itself in the row.
    bool take_interval_total(int64_t& high, uint64_t& low, bool desc = false);
    // The rest of the key from here (a secondary index entry's primary key).
    std::string_view rest() const { return m_key.substr(m_at); }
    size_t position() const { return m_at; }

private:
    bool tag(bool desc);
    std::string_view m_key;
    size_t m_at{0};
};

// ── ranges ──────────────────────────────────────────────────────────────────
// The smallest key greater than every key that starts with `prefix` (the end of a prefix scan); empty when there is
// none, i.e. the prefix is all 0xff.
std::string prefix_end(std::string_view prefix);

}   // namespace socketley::sql::db::keys
