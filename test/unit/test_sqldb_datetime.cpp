#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdlib>
#include <filesystem>
#include <map>
#include <string>

#include "runtime/sql/db_datetime.h"
#include "runtime/sql/db_numeric.h"
#include "runtime/sql/db_txn.h"

using namespace socketley::sql::db;

#include "sqldb_datetime_cases.inc"

namespace
{

std::string error_of(const db_error& e) { return "ERROR " + e.sqlstate; }

// What the engine answers for one case, as Postgres' text.
std::string answer(const datetime_case& c)
{
    zone z;
    REQUIRE(dt::load_zone(c.zone, z));
    const std::string op = c.op;
    db_error e;
    int64_t a = 0, b = 0;
    interval_v iv{0, 0, 0}, iv2{0, 0, 0};
    const auto in = [&](const char* s, dt::what w, int64_t& v) { return dt::parse(s, w, &z, 0, -1, v, e); };
    if (op == "in_date")
        return in(c.a, dt::what::date, a) ? dt::date_text(static_cast<int32_t>(a)) : error_of(e);
    if (op == "in_time")
        return in(c.a, dt::what::time, a) ? dt::time_text(a) : error_of(e);
    if (op == "in_timestamp")
        return in(c.a, dt::what::timestamp, a) ? dt::timestamp_text(a) : error_of(e);
    if (op == "in_timestamptz")
        return in(c.a, dt::what::timestamptz, a) ? dt::timestamptz_text(a, z) : error_of(e);
    if (op == "in_styled")
    {
        // DateStyle|IntervalStyle as the session holds them, then the type's input and output under them.
        const std::string_view st = c.arg;
        const std::string_view ds = st.substr(0, st.find('|')), is = st.substr(st.find('|') + 1);
        z.dates = ds.starts_with("ISO") ? date_style::iso : ds.starts_with("SQL") ? date_style::sql
                  : ds.starts_with("German") ? date_style::german : date_style::postgres;
        z.order = ds.ends_with("DMY") ? date_order::dmy : ds.ends_with("YMD") ? date_order::ymd : date_order::mdy;
        z.intervals = is == "postgres_verbose" ? interval_style::postgres_verbose
                      : is == "sql_standard" ? interval_style::sql_standard
                      : is == "iso_8601" ? interval_style::iso_8601 : interval_style::postgres;
        const std::string_view t = c.b;
        if (t == "interval")
            return dt::parse_interval(c.a, -1, iv, e, &z) ? dt::interval_text(iv, &z) : error_of(e);
        const dt::what w = t == "date" ? dt::what::date : t == "time" ? dt::what::time
                           : t == "timestamp" ? dt::what::timestamp : dt::what::timestamptz;
        if (!in(c.a, w, a))
            return error_of(e);
        return w == dt::what::date ? dt::date_text(static_cast<int32_t>(a), &z) : w == dt::what::time ? dt::time_text(a)
               : w == dt::what::timestamp ? dt::timestamp_text(a, &z) : dt::timestamptz_text(a, z);
    }
    if (op == "in_interval")
        return dt::parse_interval(c.a, -1, iv, e) ? dt::interval_text(iv) : error_of(e);
    if (op == "in_interval_mod")
    {
        std::string f = c.arg;
        int32_t p = -1;
        const size_t paren = f.find('(');
        if (paren != std::string::npos)
        {
            p = std::atoi(f.c_str() + paren + 1);
            f = f.substr(0, paren);
        }
        return dt::parse_interval(c.a, dt::interval_typmod(f, p), iv, e) ? dt::interval_text(iv) : error_of(e);
    }
    if (op == "ts_add" || op == "tstz_add")
    {
        const bool tz = op == "tstz_add";
        if (!in(c.a, tz ? dt::what::timestamptz : dt::what::timestamp, a) || !dt::parse_interval(c.b, -1, iv, e))
            return error_of(e);
        int64_t r = 0;
        if (!dt::add_interval(a, iv, tz ? &z : nullptr, r))
            return "ERROR 22008";
        return tz ? dt::timestamptz_text(r, z) : dt::timestamp_text(r);
    }
    if (op == "ts_sub" || op == "age")
    {
        if (!in(c.a, dt::what::timestamp, a) || !in(c.b, dt::what::timestamp, b))
            return error_of(e);
        return dt::interval_text(op == "age" ? dt::age(a, b, nullptr) : dt::subtract(a, b));
    }
    if (op == "trunc_ts" || op == "trunc_tstz")
    {
        const bool tz = op == "trunc_tstz";
        if (!in(c.a, tz ? dt::what::timestamptz : dt::what::timestamp, a))
            return error_of(e);
        int64_t r = 0;
        if (!dt::trunc(c.arg, a, tz ? &z : nullptr, r, e))
            return error_of(e);
        return tz ? dt::timestamptz_text(r, z) : dt::timestamp_text(r);
    }
    if (op == "extract_ts" || op == "extract_tstz" || op == "extract_date")
    {
        const dt::what w = op == "extract_ts" ? dt::what::timestamp : op == "extract_tstz" ? dt::what::timestamptz : dt::what::date;
        if (!in(c.a, w, a))
            return error_of(e);
        std::string out;
        return dt::extract(c.arg, w, a, &z, out, e) ? out : error_of(e);
    }
    if (op == "extract_interval")
    {
        if (!dt::parse_interval(c.a, -1, iv, e))
            return error_of(e);
        std::string out;
        return dt::extract_interval(c.arg, iv, out, e) ? out : error_of(e);
    }
    if (op == "interval_cmp")
    {
        if (!dt::parse_interval(c.a, -1, iv, e) || !dt::parse_interval(c.b, -1, iv2, e))
            return error_of(e);
        return std::to_string(dt::interval_compare(iv, iv2));
    }
    if (op == "interval_mul")
    {
        if (!dt::parse_interval(c.a, -1, iv, e))
            return error_of(e);
        interval_v r;
        if (!dt::interval_mul(iv, std::strtod(c.arg, nullptr), r))
            return "ERROR 22008";
        return dt::interval_text(r);
    }
    if (op == "justify_interval")
    {
        if (!dt::parse_interval(c.a, -1, iv, e))
            return error_of(e);
        return dt::interval_text(dt::justify_interval(iv));
    }
    FAIL("unknown case " << op);
    return "";
}

// The cases were taken where PST8PDT was a zone of its own; tzdata 2024b made it a link to America/Los_Angeles, whose
// times before 1883 are local mean time, and a Postgres on such a host answers so too.
bool pst8pdt_linked()
{
    std::error_code ec;
    return std::filesystem::equivalent("/usr/share/zoneinfo/PST8PDT", "/usr/share/zoneinfo/America/Los_Angeles", ec) ||
           std::filesystem::canonical("/usr/share/zoneinfo/PST8PDT", ec).string().ends_with("America/Los_Angeles") ||
           !std::filesystem::exists("/usr/share/zoneinfo/PST8PDT", ec);
}

}   // namespace

TEST_CASE("date and time answer what Postgres answers")
{
    std::map<std::string, std::pair<int, int>> by;
    int shown = 0;
    const bool skip_pst = pst8pdt_linked();
    if (skip_pst)
        MESSAGE("PST8PDT is not the zone the cases were taken in here: its cases are left out");
    for (const datetime_case& c : datetime_cases)
    {
        if (skip_pst && std::string_view(c.zone) == "PST8PDT")
            continue;
        const std::string got = answer(c);
        auto& n = by[c.op];
        ++n.first;
        if (got != c.want)
        {
            ++n.second;
            if (++shown <= 60)
            {
                const std::string line = std::string(c.op) + " [" + c.zone + "] (" + c.a + " | " + c.b + " | " + c.arg +
                                         "): " + got + "   Postgres: " + c.want;
                MESSAGE(line);
            }
        }
    }
    for (const auto& [op, n] : by)
    {
        INFO(op << ": " << n.second << " of " << n.first << " differ");
        CHECK(n.second == 0);
    }
}

TEST_CASE("a local time in a gap reads with the offset before the jump, one in an overlap as the later instant")
{
    // Postgres 18.7's answers, read off a running server.
    const auto at = [](const char* zone_name, const char* text) {
        zone z;
        REQUIRE(dt::load_zone(zone_name, z));
        int64_t us = 0;
        db_error e;
        REQUIRE(dt::parse(text, dt::what::timestamptz, &z, 0, -1, us, e));
        return dt::timestamptz_text(us, z);
    };
    CHECK(at("Europe/Berlin", "2026-03-29 02:30") == "2026-03-29 03:30:00+02");
    CHECK(at("Europe/Berlin", "2026-10-25 02:30") == "2026-10-25 02:30:00+01");
    CHECK(at("America/New_York", "2018-11-04 01:30") == "2018-11-04 01:30:00-05");
    CHECK(at("America/New_York", "2018-03-11 02:30") == "2018-03-11 03:30:00-04");
    // After the file's last transition the POSIX rule of its last line decides.
    CHECK(at("America/New_York", "2060-07-01 12:00") == "2060-07-01 12:00:00-04");
    CHECK(at("America/New_York", "2060-12-01 12:00") == "2060-12-01 12:00:00-05");
    // As a TimeZone setting an offset is POSIX's, west of UTC positive; in a value it is east.
    CHECK(at("+05:30", "2020-01-22 23:14:23") == "2020-01-22 23:14:23-05:30");
    CHECK(at("UTC", "2020-01-01 10:00+05:30") == "2020-01-01 04:30:00+00");
    CHECK(at("UTC", "2020-01-01 10:00 Europe/Berlin") == "2020-01-01 09:00:00+00");
}
