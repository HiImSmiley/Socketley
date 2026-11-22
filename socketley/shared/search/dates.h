#pragma once
// Dates as Elasticsearch reads and writes them: ISO 8601 (strict_date_optional_time) and epoch milliseconds to one
// number, milliseconds since 1970 in UTC; that number back as ISO text; date math (`now-1d/d`, `2024-01-01||+1M`);
// and the calendar's units for rounding and histograms, in UTC or a fixed offset (`+01:00`).
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::search
{

// `2024-01-02`, `2024-01-02T03:04`, `...:05`, `...:05.123456`, with `Z`, `+01:00` or `+0100` (UTC where none), a space
// taken for the `T`; false for anything else.
bool parse_iso_date(std::string_view s, int64_t& ms);
// A date given as ES takes one: ISO text, or with `epoch` digits as milliseconds (`epoch_second` when `seconds`).
bool parse_date_value(std::string_view s, int64_t& ms, bool seconds = false);
// `2024-01-02T03:04:05.000Z`, or with `offset_minutes` its local time and that offset.
std::string format_iso_date(int64_t ms, int offset_minutes = 0);

// A time zone ES names: `Z`, `UTC`, `+01:00`, `-0530`; false for a name of the tz database, which is not read.
bool parse_offset(std::string_view tz, int& offset_minutes);

enum class date_unit : uint8_t { none, year, quarter, month, week, day, hour, minute, second };
// `y`/`year`/`1y`, `q`, `M`/`month`, `w`/`week`, `d`/`day`, `h`/`hour`, `m`/`minute`, `s`/`second`.
date_unit parse_calendar_unit(std::string_view s);
// The start of the unit holding `ms` in the zone (weeks begin on Monday, as ES's do).
int64_t round_down(int64_t ms, date_unit u, int offset_minutes = 0);
// `ms` moved by `n` units (months and years by the calendar, a day past the month's end clamped).
int64_t add_units(int64_t ms, int64_t n, date_unit u, int offset_minutes = 0);
// A fixed interval (`90s`, `1h`, `7d`, `500ms`) in milliseconds; false for anything else.
bool parse_fixed_interval(std::string_view s, int64_t& ms);

// Date math: `now`, a date, or `<date>||`, then `+N<unit>`/`-N<unit>` and `/unit` rounding, as ES's range reads it;
// `round_up` rounds a `/unit` to the unit's last millisecond (an `lte` or `gt` bound).
bool date_math(std::string_view s, int64_t now_ms, bool round_up, int offset_minutes, int64_t& ms);

}   // namespace socketley::search
