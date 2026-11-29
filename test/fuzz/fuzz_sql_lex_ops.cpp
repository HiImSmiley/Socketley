// Fuzz target: the SQL lexer of socketley/shared/sql/sql_lex.h -- every statement text a client sends a sql runtime
// is analysed before the pooler decides where it goes, what it pins and how it is counted.
//
// The first byte picks the dialect (bit 0); the rest is the text.
//
// Properties checked, beyond "did it crash":
//   * every view analyze gives (table names, SET names and values, hint, sqlcommenter, LISTEN channel) points inside
//     the text, and the counts stay within their arrays;
//   * analyze's fingerprint is fingerprint() of the same text, and the hash of normalize()'s text;
//   * normalised text normalises to itself, so a statement's fingerprint does not depend on whether it was normalised;
//   * a read-only candidate is never a text holding FOR UPDATE, nor more than one statement.
//
// WHAT THIS TARGET DOES NOT COVER: what the pooler does with the answer (pinning, routing, the fingerprint cache).

#include "fuzz_common.h"
#include "shared/sql/sql_lex.h"
#include "shared/util/xxhash.h"

#include <string>
#include <string_view>

namespace sql = socketley::sql;

namespace
{

std::string_view g_in;

bool inside(std::string_view v)
{
    if (v.empty())
        return true;
    return v.data() >= g_in.data() && v.data() + v.size() <= g_in.data() + g_in.size();
}

bool literal_name(std::string_view v)
{
    // The names analyze writes itself rather than viewing the text.
    for (const std::string_view n : {"session_authorization", "timezone", "search_path", "client_encoding", "names",
                                     "character_set_client", "transaction"})
        if (v == n)
            return true;
    return false;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    data = fuzz::never_null(data);
    const sql::dialect d = (data[0] & 1) ? sql::dialect::mysql : sql::dialect::postgres;
    const std::string text(reinterpret_cast<const char*>(data + 1), size - 1);
    g_in = text;

    sql::statement_info i;
    if (!sql::analyze(text, d, i))
    {
        FUZZ_CHECK(d == sql::dialect::postgres && text.find('\0') != std::string::npos,
                   "analyze refused a text that holds no NUL");
        return 0;
    }
    FUZZ_CHECK(i.table_count <= sql::max_tables && i.set_count <= sql::max_sets, "a count past its array");
    for (size_t k = 0; k < i.table_count; ++k)
        FUZZ_CHECK(inside(i.tables[k].schema) && inside(i.tables[k].name) && !i.tables[k].name.empty(),
                   "a table's name points outside the text or is empty");
    for (size_t k = 0; k < i.set_count; ++k)
        FUZZ_CHECK((inside(i.sets[k].name) || literal_name(i.sets[k].name)) && inside(i.sets[k].value),
                   "a SET's name or value points outside the text");
    FUZZ_CHECK(inside(i.hint) && inside(i.sqlcommenter) && inside(i.listen_channel),
               "a hint, comment or channel points outside the text");
    if (i.read_only_candidate)
        FUZZ_CHECK(!i.for_update && i.statements == 1 && i.first == sql::kind::select,
                   "a read-only candidate that locks, or is not one SELECT");
    if (i.unanalysed)
        return 0;

    const std::string n = sql::normalize(text, d);
    FUZZ_CHECK(i.fingerprint == sql::fingerprint(text, d), "analyze's fingerprint is not fingerprint()'s");
    FUZZ_CHECK(i.fingerprint == socketley::xxhash::xxh64(n.data(), n.size()),
               "the fingerprint is not the hash of the normalised text");
    const std::string again = sql::normalize(n, d);
    if (again != n)
    {
        fuzz::dump("normalised", reinterpret_cast<const uint8_t*>(n.data()), n.size());
        fuzz::dump("again", reinterpret_cast<const uint8_t*>(again.data()), again.size());
    }
    FUZZ_CHECK(again == n, "normalised text does not normalise to itself");
    return 0;
}
