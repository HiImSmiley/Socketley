#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "runtime/sql/db_numeric.h"
#include "runtime/sql/db_types.h"

using namespace socketley::sql::db;

#include "sqldb_numeric_cases.inc"

namespace
{

// What the engine answers for one case, as Postgres' text.
std::string answer(const numeric_case& c)
{
    numeric a, b;
    bool over = false;
    if (!numeric::parse(c.a, a, &over))
        return over ? "ERROR 22003" : "ERROR 22P02";
    if (!numeric::parse(c.b, b, &over))
        return over ? "ERROR 22003" : "ERROR 22P02";
    const std::string op = c.op;
    numeric r;
    if (op == "add")
        r = numeric::add(a, b);
    else if (op == "sub")
        r = numeric::sub(a, b);
    else if (op == "mul")
        r = numeric::mul(a, b);
    else if (op == "div")
    {
        if (!numeric::div(a, b, r))
            return "ERROR 22012";
    }
    else if (op == "mod")
    {
        if (!numeric::mod(a, b, r))
            return "ERROR 22012";
    }
    else if (op == "cmp")
        return std::to_string(a.compare(b));
    else if (op == "round")
        r = a.round(std::stoi(c.arg));
    else if (op == "trunc")
        r = a.trunc(std::stoi(c.arg));
    else if (op == "ceil")
        r = a.ceil();
    else if (op == "floor")
        r = a.floor();
    else if (op == "abs")
        r = a.abs();
    else if (op == "int8")
    {
        int64_t v = 0;
        if (!a.to_int64(v))
            return a.what() == numeric::kind::finite ? "ERROR 22003" : "ERROR 0A000";
        return std::to_string(v);
    }
    else if (op == "float8")
        return float8_text(a.to_double());
    else if (op == "typmod")
    {
        const std::string arg = c.arg;
        const size_t comma = arg.find(',');
        std::string why;
        r = a;
        if (!r.apply_typmod(std::stoi(arg.substr(0, comma)), std::stoi(arg.substr(comma + 1)), why))
            return "ERROR 22003";
    }
    else if (op == "fromfloat")
    {
        const double d = a.to_double();
        if (std::isinf(d) && a.what() == numeric::kind::finite)
            return "ERROR 22003";
        r = numeric::from_double(d);
    }
    else
        r = a;
    return r.text();
}

}   // namespace

TEST_CASE("numeric answers what Postgres answers")
{
    int wrong = 0;
    for (const numeric_case& c : numeric_cases)
    {
        const std::string got = answer(c);
        if (got != c.want && ++wrong <= 40)
            MESSAGE(c.op << "(" << c.a << ", " << c.b << ", " << c.arg << "): " << got << " where Postgres says " << c.want);
        CHECK(got == c.want);
    }
}

TEST_CASE("float text as Postgres writes it")
{
    CHECK(float8_text(1e15) == "1e+15");
    CHECK(float8_text(1e14) == "100000000000000");
    CHECK(float8_text(1.5e-5) == "1.5e-05");
    CHECK(float8_text(0.00015) == "0.00015");
    CHECK(float8_text(1.0 / 3) == "0.3333333333333333");
    CHECK(float4_text(1234567.0f) == "1.234567e+06");
    CHECK(float4_text(123456.0f) == "123456");
    CHECK(float4_text(1.0f / 3) == "0.33333334");
    CHECK(float8_text(-0.0) == "-0");
}
