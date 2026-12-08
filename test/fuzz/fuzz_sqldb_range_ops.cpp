// Fuzz target: the sql runtime's range and multirange types (socketley/runtime/sql/db_range.h), their text input and
// output, their order and key bytes, and their binary wire form (shared/sql/pg_format.h).
//
// The first byte picks the type (a built-in range or its multirange); the rest is two literals split at the first
// NUL.
//
// Properties checked, beyond "did it crash" (ASan, UBSan):
//   * every literal is read or refused with one of range_in's SQLSTATEs;
//   * a value read writes a text that reads back to an equal value with the same text;
//   * the key bytes of two values order as range_cmp (multirange_cmp) orders them, and equal values hash alike;
//   * the binary form of a value's text reads back to the same text.
//
// WHAT THIS TARGET DOES NOT COVER: the operators (test_sqldb_ranges.sh compares them against Postgres 19), user
// range types.

#include "fuzz_common.h"
#include "runtime/sql/db_range.h"
#include "runtime/sql/db_txn.h"
#include "shared/sql/pg_format.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

namespace db = socketley::sql::db;

namespace
{

constexpr db::type_oid kinds[] = {db::types::int4range,      db::types::int8range,      db::types::numrange,
                                  db::types::tsrange,        db::types::tstzrange,      db::types::daterange,
                                  db::types::int4multirange, db::types::int8multirange, db::types::nummultirange,
                                  db::types::tsmultirange,   db::types::tstzmultirange, db::types::datemultirange};

bool allowed(const std::string& state)
{
    return state == "22P02" || state == "22000" || state == "22003" || state == "22008" || state == "22007" ||
           state == "22009" || state == "22023" || state == "0A000" || state == "54000";
}

int sign(int v) { return v < 0 ? -1 : v > 0 ? 1 : 0; }

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2 || size > 2048)
        return 0;
    fuzz::set_current(data, size);
    const db::type_oid t = kinds[data[0] % std::size(kinds)];
    const std::string_view rest(reinterpret_cast<const char*>(data + 1), size - 1);
    const size_t nul = rest.find('\0');
    const std::string_view texts[2] = {rest.substr(0, nul), nul == std::string_view::npos ? rest : rest.substr(nul + 1)};
    db::arena a;
    db::datum v[2];
    bool ok[2] = {false, false};
    for (int k = 0; k < 2; ++k)
    {
        db::db_error e;
        ok[k] = db::range_from_text(t, texts[k], a, v[k], e, nullptr);
        if (!ok[k])
        {
            if (!allowed(e.sqlstate))
            {
                std::fprintf(stderr, "refused with %s: %s\n", e.sqlstate.c_str(), e.message.c_str());
                __builtin_trap();
            }
            continue;
        }
        std::string out;
        db::range_to_text(t, v[k], out, nullptr);
        db::datum again{};
        db::db_error e2;
        if (!db::range_from_text(t, out, a, again, e2, nullptr) || db::range_compare(t, v[k], again) != 0)
            __builtin_trap();
        std::string out2;
        db::range_to_text(t, again, out2, nullptr);
        if (out2 != out)
            __builtin_trap();
        std::string bin, back;
        if (socketley::sql::pg::text_to_binary(t, out, bin) &&
            (!socketley::sql::pg::binary_to_text(t, bin, back) || back != out))
            __builtin_trap();
    }
    if (ok[0] && ok[1])
    {
        std::string k0, k1;
        db::range_key(t, v[0], k0);
        db::range_key(t, v[1], k1);
        const int c = db::range_compare(t, v[0], v[1]);
        if (sign(c) != sign(k0.compare(k1)))
            __builtin_trap();
        if (c == 0 && db::range_hash(t, v[0]) != db::range_hash(t, v[1]))
            __builtin_trap();
    }
    return 0;
}
