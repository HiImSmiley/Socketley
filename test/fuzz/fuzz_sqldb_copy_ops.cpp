// Fuzz target: COPY FROM's reader (db_copy) over the bytes a client sends, text and CSV, with HEADER MATCH, DEFAULT
// and other delimiters, fed in pieces of every size as CopyData messages arrive.
//
// The first byte picks the options, the second the size of the pieces; the rest is the data.
//
// Properties checked, beyond "did it crash" (the target runs under ASan and UBSan):
//   * the rows, their fields, the DEFAULT markers, the line numbers and the error are the same whether the data comes
//     in one piece or in many: a row never depends on where a CopyData message ended;
//   * every error carries a SQLSTATE of COPY's (22P04) and a message;
//   * the reader ends: it asks for no more than one call per byte and row, and the line number only grows;
//   * a row's raw text is no longer than the data.
//
// WHAT THIS TARGET DOES NOT COVER: whether the rows are Postgres' rows; test_sql_pg_text.sh compares those with
// Postgres 18.

#include "fuzz_common.h"
#include "runtime/sql/db_copy.h"

#include <optional>
#include <string>
#include <vector>

namespace db = socketley::sql::db;

namespace
{

struct outcome
{
    std::vector<std::vector<std::optional<std::string>>> rows;
    std::vector<std::vector<bool>> defaulted;
    std::vector<uint64_t> lines;
    std::string error;
    bool ended{false};
};

outcome read_all(const db::copy_options& o, std::string_view data, size_t piece)
{
    outcome out;
    db::copy_reader rd(o, 3);
    if (o.header_match)
        rd.expect_header({"a", "b", "c"});
    size_t at = 0;
    uint64_t last_line = 0;
    std::vector<std::optional<std::string>> fields;
    std::vector<bool> quoted;
    const size_t bound = data.size() * 2 + 16;
    for (size_t calls = 0;; ++calls)
    {
        FUZZ_CHECK(calls <= bound, "the reader keeps asking");
        db::db_error err;
        const bool final = at >= data.size();
        const auto r = rd.next(fields, quoted, final, err);
        FUZZ_CHECK(rd.line() >= last_line, "the line number went back");
        last_line = rd.line();
        if (r == db::copy_reader::result::more)
        {
            FUZZ_CHECK(!final, "more asked after the end");
            const size_t n = std::min(piece, data.size() - at);
            rd.feed(data.substr(at, n));
            at += n;
            continue;
        }
        if (r == db::copy_reader::result::error)
        {
            FUZZ_CHECK(err.sqlstate == "22P04" && !err.message.empty(), "an error without COPY's SQLSTATE or a message");
            out.error = err.message + "|" + err.hint + "|" + err.context + "@" + std::to_string(rd.line());
            return out;
        }
        if (r == db::copy_reader::result::end)
        {
            out.ended = true;
            out.lines.push_back(rd.line());
            return out;
        }
        FUZZ_CHECK(rd.raw().size() <= data.size(), "a raw row longer than the data");
        out.rows.push_back(fields);
        std::vector<bool> d;
        for (size_t i = 0; i < fields.size(); ++i)
            d.push_back(rd.defaulted(i));
        out.defaulted.push_back(std::move(d));
        out.lines.push_back(rd.line());
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 2)
        return 0;
    const uint8_t pick = data[0];
    const size_t piece = 1 + data[1] % 17;
    const std::string_view body(reinterpret_cast<const char*>(data) + 2, size - 2);
    db::copy_options o;
    if (pick & 1)
    {
        o.fmt = db::copy_options::format::csv;
        o.delimiter = ',';
        o.null_string = "";
    }
    if (pick & 2)
    {
        o.header = true;
        o.header_match = (pick & 4) != 0;
    }
    if (pick & 8)
        o.default_string = (pick & 1) ? "D" : "\\D";
    if (pick & 16)
        o.delimiter = (pick & 1) ? ';' : '|';
    if ((pick & 32) && (pick & 1))
        o.escape = '\\';
    const outcome whole = read_all(o, body, body.size() + 1);
    const outcome pieces = read_all(o, body, piece);
    FUZZ_CHECK(whole.rows == pieces.rows, "rows differ by piece size");
    FUZZ_CHECK(whole.defaulted == pieces.defaulted, "DEFAULT markers differ by piece size");
    FUZZ_CHECK(whole.lines == pieces.lines, "line numbers differ by piece size");
    FUZZ_CHECK(whole.error == pieces.error, "the error differs by piece size");
    FUZZ_CHECK(whole.ended == pieces.ended, "the end differs by piece size");
    return 0;
}
