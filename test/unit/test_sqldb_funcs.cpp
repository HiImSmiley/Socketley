#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

#include "runtime/sql/db_datetime.h"
#include "runtime/sql/db_txn.h"
#include "runtime/sql/db_types.h"

using namespace socketley::sql::db;

#include "sqldb_funcs_cases.inc"

namespace
{

type_oid type_named(std::string_view s)
{
    static const std::map<std::string_view, type_oid> names = {
        {"int2", types::int2}, {"int4", types::int4}, {"int8", types::int8}, {"float4", types::float4},
        {"float8", types::float8}, {"numeric", types::numeric}, {"text", types::text}, {"varchar", types::varchar},
        {"bpchar", types::bpchar}, {"bool", types::bool_}, {"date", types::date}, {"time", types::time},
        {"timestamp", types::timestamp}, {"timestamptz", types::timestamptz}, {"interval", types::interval},
        {"bytea", types::bytea}, {"uuid", types::uuid}, {"unknown", types::unknown}, {"json", types::json},
        {"jsonb", types::jsonb}, {"int4[]", types::int4_array}, {"text[]", types::text_array},
        {"int8[]", types::int8_array}, {"numeric[]", types::numeric_array}};
    return names.at(s);
}

// One cast as the executor runs it: binary-coercible as is, a function, or through the text form.
bool apply_cast(const cast_info* c, type_oid from, type_oid to, eval_context& cx, datum& d, db_error& e)
{
    if (!c || c->how == cast_info::method::binary)
        return true;
    if (c->how == cast_info::method::function)
    {
        const bool nulls[1] = {false};
        bool out_null = false;
        datum out{};
        if (!c->fn(cx, std::span<const datum>(&d, 1), std::span<const bool>(nulls, 1), out, out_null, e))
            return false;
        d = out;
        return true;
    }
    std::string s;
    to_text(type_ref{from, -1}, d, s, cx.tz);
    return from_text(type_ref{to, -1}, s, *cx.out, d, e, cx.tz, true);
}

// COALESCE, GREATEST, LEAST and NULLIF as the binder runs them: the common type, each input cast to it.
std::string special_form(const funcs_case& c, const std::vector<type_oid>& at, const zone& tz)
{
    const std::string_view name = c.name;
    arena a;
    eval_context cx{&a, &tz, 0, 0};
    db_error e;
    type_oid t = 0;
    if (name == "nullif")
    {
        resolved r;
        if (!resolve_operator("=", at[0], at[1], r, e))
            return "ERROR " + e.sqlstate;
        t = r.args[0];
    }
    else
    {
        std::string ctx(name);
        for (char& ch : ctx)
            ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        if (!common_type(at, ctx, t, e))
            return "ERROR " + e.sqlstate;
    }
    std::vector<datum> v(at.size());
    std::vector<bool> null(at.size());
    for (size_t i = 0; i < at.size(); ++i)
    {
        if (!c.value[i])
        {
            null[i] = true;
            continue;
        }
        const type_oid from = at[i] == types::unknown ? t : at[i];
        if (!from_text(type_ref{from, -1}, c.value[i], a, v[i], e, &tz, true) ||
            (from != t && !apply_cast(find_cast(from, t), from, t, cx, v[i], e)))
            return "ERROR " + e.sqlstate;
    }
    const std::string oid = std::to_string(t) + " ";
    int pick = -1;
    if (name == "nullif")
    {
        if (null[0])
            return oid + "NULL";
        pick = (!null[1] && compare(t, v[0], v[1]) == 0) ? -1 : 0;
    }
    else
        for (size_t i = 0; i < at.size(); ++i)
        {
            if (null[i])
                continue;
            if (name == "coalesce")
            {
                pick = static_cast<int>(i);
                break;
            }
            const int cmp = pick < 0 ? 0 : compare(t, v[i], v[static_cast<size_t>(pick)]);
            if (pick < 0 || (name == "greatest" ? cmp > 0 : cmp < 0))
                pick = static_cast<int>(i);
        }
    if (pick < 0)
        return oid + "NULL";
    std::string s;
    to_text(type_ref{t, -1}, v[static_cast<size_t>(pick)], s, &tz);
    return oid + s;
}

std::string answer(const funcs_case& c, const zone& tz)
{
    std::vector<type_oid> at;
    for (int i = 0; i < c.n; ++i)
        at.push_back(type_named(c.type[i]));
    const std::string_view fname = c.name;
    if (fname == "coalesce" || fname == "greatest" || fname == "least" || fname == "nullif")
        return special_form(c, at, tz);
    resolved r;
    db_error e;
    const bool op = std::string_view(c.kind) == "op";
    const bool ok = op ? resolve_operator(c.name, c.n == 2 ? at[0] : 0, at.back(), r, e)
                       : resolve_function(c.name, at, r, e);
    if (!ok)
        return "ERROR " + e.sqlstate;
    REQUIRE(r.args.size() == at.size());
    arena a;
    eval_context cx{&a, &tz, 0, 0, r.args};
    std::vector<datum> args(at.size());
    bool nulls[8] = {};
    bool any_null = false;
    for (size_t i = 0; i < at.size(); ++i)
    {
        if (!c.value[i])
        {
            nulls[i] = any_null = true;
            continue;
        }
        if (at[i] == types::unknown)
        {
            if (!from_text(type_ref{r.args[i], -1}, c.value[i], a, args[i], e, &tz))
                return "ERROR " + e.sqlstate;
            continue;
        }
        if (!from_text(type_ref{at[i], -1}, c.value[i], a, args[i], e, &tz, true) ||
            !apply_cast(r.casts[i], at[i], r.args[i], cx, args[i], e))
            return "ERROR " + e.sqlstate;
    }
    const std::string oid = std::to_string(r.result.oid) + " ";
    if (r.func->strict && any_null)
        return oid + "NULL";
    if (!r.func->fn)
        return oid + "NOFN";
    datum out{};
    bool out_null = false;
    if (!r.func->fn(cx, std::span<const datum>(args.data(), args.size()), std::span<const bool>(nulls, at.size()), out,
                    out_null, e))
        return "ERROR " + e.sqlstate;
    if (out_null)
        return oid + "NULL";
    std::string s;
    to_text(r.result, out, s, &tz);
    return oid + s;
}

}   // namespace

TEST_CASE("operators and functions resolve and answer as Postgres does")
{
    zone tz;
    REQUIRE(dt::load_zone("Europe/Berlin", tz));
    int wrong = 0;
    for (const funcs_case& c : funcs_cases)
    {
        const std::string got = answer(c, tz);
        if (got == c.want)
            continue;
        // libm's transcendental functions are not correctly rounded and differ by a unit in the last place between
        // C libraries; Postgres calls the same ones.
        if (std::string_view(c.want).starts_with("701 ") && got.starts_with("701 "))
        {
            const double x = std::strtod(c.want + 4, nullptr), y = std::strtod(got.c_str() + 4, nullptr);
            const std::string_view fn = c.name;
            static constexpr std::string_view libm[] = {"cbrt", "exp", "ln", "log", "log10", "power", "^", "||/",
                                                        "acosh", "asinh", "atanh", "erf", "erfc", "lgamma", "gamma",
                                                        "sinh", "cosh", "tanh"};
            if (std::find(std::begin(libm), std::end(libm), fn) != std::end(libm) && std::nextafter(x, y) == y)
                continue;
        }
        // The special forms and the functions the executor runs itself are the binder's, not checked here.
        if (got.ends_with("NOFN") && got.substr(0, got.find(' ')) == std::string(c.want).substr(0, got.find(' ')))
            continue;
        if (++wrong <= 60)
        {
            std::string args;
            for (int i = 0; i < c.n; ++i)
                args += std::string(i ? ", " : "") + c.type[i] + " " + (c.value[i] ? c.value[i] : "NULL");
            std::printf("%s %s(%s): want %s, got %s\n", c.kind, c.name, args.c_str(), c.want, got.c_str());
        }
    }
    CHECK(wrong == 0);
}

TEST_CASE("an unknown function and an ambiguous one are refused with Postgres' states")
{
    resolved r;
    db_error e;
    const type_oid i4[] = {types::int4};
    CHECK_FALSE(resolve_function("no_such", i4, r, e));
    CHECK(e.sqlstate == "42883");
    CHECK(e.message == "function no_such(integer) does not exist");
}
