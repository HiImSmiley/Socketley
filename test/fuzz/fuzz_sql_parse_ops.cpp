// Fuzz target: the SQL parser of socketley/shared/sql/sql_parse.h -- every statement a client sends the sql database
// is parsed into a tree before anything plans from it, and the tree is written back as SQL for views and EXPLAIN.
//
// The input is the text.
//
// Properties checked, beyond "did it crash":
//   * a refusal carries a SQLSTATE of its kind, a message, and a position inside the text or just past its end;
//   * every statement parsed lies inside the text;
//   * what to_sql writes parses back to one statement, which to_sql writes the same way again, unless its added
//     parentheses take it past the depth limit.
//
// WHAT THIS TARGET DOES NOT COVER: whether a tree means what Postgres would make of the text; the corpus tests
// against a real Postgres stand for that.

#include "fuzz_common.h"
#include "shared/sql/sql_parse.h"

#include <string>
#include <string_view>
#include <vector>

namespace ast = socketley::sql::ast;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = fuzz::never_null(data);
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    std::vector<ast::statement_ptr> out;
    ast::parse_error err;
    if (!ast::parse(text, out, err))
    {
        FUZZ_CHECK(out.empty(), "a refused text left statements behind");
        FUZZ_CHECK(!err.message.empty(), "a refusal without a message");
        FUZZ_CHECK(err.sqlstate == "42601" || err.sqlstate == "22021" || err.sqlstate == "22025" ||
                       err.sqlstate == "22023" || err.sqlstate == "54001" || err.sqlstate == "0A000",
                   "a refusal of a SQLSTATE no parser gives");
        FUZZ_CHECK(err.position <= size + 1, "a refusal's position past the text");
        return 0;
    }
    for (const ast::statement_ptr& s : out)
    {
        FUZZ_CHECK(s->loc + s->len <= size, "a statement outside the text");
        const std::string once = ast::to_sql(*s);
        std::vector<ast::statement_ptr> again;
        ast::parse_error e2;
        // Its parentheses nest the text deeper, which the depth limit may then refuse.
        if (!ast::parse(once, again, e2) && e2.sqlstate == "54001")
            continue;
        FUZZ_CHECK(e2.message.empty(), "to_sql wrote what does not parse");
        FUZZ_CHECK(again.size() == 1, "to_sql wrote more or fewer than one statement");
        FUZZ_CHECK(ast::to_sql(*again[0]) == once, "to_sql of the parsed text is not the text");
    }
    return 0;
}
