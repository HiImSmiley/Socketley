#pragma once
// date, time, timestamp, timestamptz and interval as Postgres keeps, reads, writes and computes them (plan sqldb_P61
// 8.8, 6.3): days and microseconds since 2000-01-01, time zones from the system's tzdata (with the POSIX rule of
// its last line for the years after its transitions), DateStyle ISO with MDY and IntervalStyle postgres.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "db_types.h"

namespace socketley::sql::db
{

// A zone's offsets: its transitions, then the rule for the years after them.
struct tz_rules
{
    struct type
    {
        int32_t offset{0};   // seconds east of UTC
        bool dst{false};
        std::string abbr;
    };
    std::vector<int64_t> at;       // transition instants, UTC seconds, ascending
    std::vector<uint8_t> to;       // the type each one switches to
    std::vector<type> types;
    // The POSIX TZ rule after the last transition.
    struct posix
    {
        bool present{false};
        type std, dst;
        bool has_dst{false};
        struct rule
        {
            char kind;             // 'M' month.week.day, 'J' julian 1-365, 'D' day 0-365
            int month, week, day;  // for 'M'; day alone for 'J' and 'D'
            int32_t time;          // seconds after local midnight
        } start{}, end{};
    } tail;
};

namespace dt
{

inline constexpr int64_t usecs_per_day = 86400000000LL;
inline constexpr int64_t usecs_per_sec = 1000000LL;
inline constexpr int32_t date_neg_inf = INT32_MIN, date_pos_inf = INT32_MAX;
inline constexpr int64_t ts_neg_inf = INT64_MIN, ts_pos_inf = INT64_MAX;
// The first day past timestamp's range, 294277-01-01: a date from it on has no timestamp.
inline constexpr int32_t ts_end_days = 106751983;

// Postgres' infinite intervals (since 17): every field at its bound.
inline constexpr interval_v interval_pos_inf{INT64_MAX, INT32_MAX, INT32_MAX};
inline constexpr interval_v interval_neg_inf{INT64_MIN, INT32_MIN, INT32_MIN};
// 1 for infinity, -1 for -infinity, 0 for a finite interval.
inline int interval_infinite(const interval_v& iv)
{
    if (iv.micros == INT64_MAX && iv.days == INT32_MAX && iv.months == INT32_MAX)
        return 1;
    return iv.micros == INT64_MIN && iv.days == INT32_MIN && iv.months == INT32_MIN ? -1 : 0;
}

struct ymd
{
    int64_t y;   // astronomical: 0 is 1 BC
    int m, d;
};
// Days since 2000-01-01 of a date, and back.
int64_t days_of(int64_t y, int m, int d);
ymd ymd_of(int64_t days);
bool valid_date(int64_t y, int m, int d);

// UTC, a fixed offset, or a name of the system's tzdata; an offset as a TimeZone setting reads it (POSIX: west of UTC
// positive), or with `posix_sign` false as a value's suffix does (east positive).
bool load_zone(std::string_view name, zone& out);
bool load_zone(std::string_view name, zone& out, bool posix_sign);
// The offset in seconds east of UTC at a UTC instant (seconds since 1970), with its abbreviation.
int32_t utc_offset(const zone& z, int64_t utc_secs, std::string* abbr = nullptr, bool* dst = nullptr);
// The UTC instant of a local time in the zone: in a spring-forward gap as if before the jump, in a fall-back overlap
// the later instant (Postgres' rules).
int64_t local_to_utc(const zone& z, int64_t local_secs);

// ── text ────────────────────────────────────────────────────────────────────
enum class what : uint8_t { date, time, timestamp, timestamptz };
// The input functions: days for a date, else microseconds (since midnight for time, since 2000-01-01 for the
// timestamps, UTC for timestamptz).  `precision` -1 for none; `now_us` for now, today and the like.
bool parse(std::string_view s, what w, const zone* tz, int64_t now_us, int32_t precision, int64_t& out, db_error& err);
// timetz_in: the time and the zone in seconds west of UTC, the session's offset on the day of `now_us` for none.
bool parse_timetz(std::string_view s, const zone* tz, int64_t now_us, int32_t precision, int64_t& us, int32_t& west,
                  db_error& err);
// timetz_out: the time, then +hh[:mm[:ss]] east of UTC.
std::string timetz_text(int64_t us, int32_t west);
// DecodeTimezoneName, for timezone() and AT TIME ZONE: an abbreviation of the session's zone or of the Default
// table (a fixed one as its offset, a dynamic one as its zone), else a tzdata zone by name; 22023 for none.
bool zone_by_name(std::string_view name, const zone* session, zone& out, db_error& err, std::string* dyn_abbrev = nullptr);
// pg_interpret_timezone_abbrev: the offset east of UTC an abbreviation has in `z` at an instant (its latest use at
// or before it, else its first after); false when the zone never uses it.
bool abbrev_offset(const zone& z, std::string_view abbr, int64_t utc_secs, int32_t& east, bool* dst = nullptr);
// parse_sane_timezone, for make_timestamptz: +hh[:mm[:ss]] east of UTC, else an abbreviation or a zone name read
// at the local time `local_us`; `west` seconds west of UTC.
bool sane_zone_offset(std::string_view name, int64_t local_us, const zone* session, int& west, db_error& err);
// interval_in: IntervalStyle sql_standard (in the zone) reads a leading minus for every field.
bool parse_interval(std::string_view s, int32_t typmod, interval_v& out, db_error& err, const zone* z = nullptr);

// The output functions in the zone's DateStyle and IntervalStyle (none: ISO and postgres).
std::string date_text(int32_t days, const zone* z = nullptr);
std::string time_text(int64_t us);
std::string timestamp_text(int64_t us, const zone* z = nullptr);
std::string timestamptz_text(int64_t us, const zone& z);
std::string interval_text(const interval_v& iv, const zone* z = nullptr);

// A time or timestamp rounded to `precision` fractional digits, half away from zero.
int64_t round_precision(int64_t us, int32_t precision);
// An interval held to its typmod: the fields below the range zeroed, the seconds rounded.
interval_v apply_interval_typmod(interval_v iv, int32_t typmod, bool* overflow = nullptr);

// ── arithmetic ──────────────────────────────────────────────────────────────
// timestamp + interval: months by the calendar (the day held to the month's end), days by the calendar in `tz`
// (null: no zone, as for timestamp), then the microseconds; false past the range (22008).
bool add_interval(int64_t ts, const interval_v& iv, const zone* tz, int64_t& out);
// a - b as Postgres' timestamp_mi: days and time, the hours justified into days.
interval_v subtract(int64_t a, int64_t b);
// Interval comparison as Postgres: months as 30 days, days as 24 hours.
int interval_compare(const interval_v& a, const interval_v& b);
interval_v interval_add(const interval_v& a, const interval_v& b);
// interval_pl: false past the range or for infinity plus -infinity (22008).
bool interval_add(const interval_v& a, const interval_v& b, interval_v& out);
interval_v interval_neg(const interval_v& a);
bool interval_mul(const interval_v& a, double f, interval_v& out);
// justify_hours, justify_days, justify_interval.
interval_v justify_hours(interval_v iv, bool* overflow = nullptr);
interval_v justify_days(interval_v iv, bool* overflow = nullptr);
interval_v justify_interval(interval_v iv, bool* overflow = nullptr);
// interval_um and interval_mi: false for a result past the fields or on an infinity's sentinel (22008).
bool interval_negate(const interval_v& a, interval_v& out);
bool interval_sub(const interval_v& a, const interval_v& b, interval_v& out);
// INTERVAL's typmod from its fields as the parser writes them ("day to second") and a precision (-1 for none).
int32_t interval_typmod(std::string_view fields, int32_t precision);
// The typmod's fields and precision as format_type prints them after "interval": " day to second(3)".
std::string interval_typmod_text(int32_t typmod);
// age(a, b): years, months and days apart by the calendar, then the time.
interval_v age(int64_t a, int64_t b, const zone* tz);
// date_trunc(field, ts) in `tz` (null for timestamp); false for a field it does not know (22023).
bool trunc(std::string_view field, int64_t ts, const zone* tz, int64_t& out, db_error& err);
// date_trunc(field, interval): the fields below the unit cleared; false for a unit it does not know (22023) or one
// it does not truncate to (0A000).
bool trunc_interval(std::string_view field, const interval_v& iv, interval_v& out, db_error& err);
// extract(field from ts) as numeric's text; `w` says what the value is.
bool extract(std::string_view field, what w, int64_t v, const zone* tz, std::string& out, db_error& err);
bool extract_interval(std::string_view field, const interval_v& iv, std::string& out, db_error& err);

}   // namespace dt

}   // namespace socketley::sql::db
