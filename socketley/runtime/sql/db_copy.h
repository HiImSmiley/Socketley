#pragma once
// COPY's formats (plan sqldb_P61 8.10, W9): the options as Postgres checks them, the reader of COPY FROM STDIN's
// text and CSV (fed the CopyData bytes as they come, giving whole rows of fields), and the writer of COPY TO's rows.
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/sql/sql_parse.h"
#include "db_txn.h"
#include "db_types.h"

namespace socketley::sql::db
{

struct copy_options
{
    enum class format : uint8_t { text, csv, binary, json } fmt{format::text};
    char delimiter{'\t'};
    std::string null_string{"\\N"};
    bool header{false};
    uint32_t header_lines{0};             // HEADER n: the lines COPY FROM skips; 1 for HEADER
    bool header_match{false};             // HEADER MATCH: the first line must name the columns
    char quote{'"'}, escape{'"'};
    bool force_quote_all{false};          // FORCE_QUOTE *
    std::vector<std::string> force_quote, force_not_null, force_null;   // by column name, as given
    std::optional<std::string> default_string;   // DEFAULT 'x': a field equal to it takes the column's default
    bool freeze{false};
    bool force_not_null_all{false}, force_null_all{false};   // FORCE_NOT_NULL *, FORCE_NULL *
    bool on_error_ignore{false};          // ON_ERROR IGNORE: a row a value of does not read is skipped
    bool on_error_set_null{false};        // ON_ERROR SET_NULL: a value that does not read is NULL
    bool force_array{false};              // FORCE_ARRAY: JSON's rows as the elements of one array
    enum class log_verbosity : uint8_t { silent, normal, verbose } verbosity{log_verbosity::normal};
    int64_t reject_limit{0};              // REJECT_LIMIT: past this many skipped rows the COPY fails; 0 for none
};

// A COPY statement's options (WITH (...) and the old words) checked as Postgres does: 42601 for one named twice or
// unknown, 22023 for a value that cannot be one, 0A000 for one the format or direction does not take.
bool copy_options_of(std::span<const ast::option> opts, bool from, copy_options& out, db_error& err);

// COPY FROM's text read as it comes: feed() the bytes of each CopyData, next() the rows whole so far.
class copy_reader
{
public:
    enum class result : uint8_t { row, more, end, error };

    copy_reader(const copy_options& o, size_t columns) : m_o(o), m_columns(columns) {}
    void feed(std::string_view bytes) { m_buf.append(bytes); }
    // Bytes fed and not yet read.
    size_t buffered() const { return m_buf.size() - m_at; }
    // The next row's fields (nullopt for NULL) and, per field, whether it was quoted (CSV); `more` when no whole row
    // is buffered yet, `end` at the end of the data (`final`: no more bytes will come; or a \. line).
    result next(std::vector<std::optional<std::string>>& fields, std::vector<bool>& quoted, bool final, db_error& err);
    // The line of the row just read, from 1, for the CONTEXT of an error.
    uint64_t line() const { return m_line; }
    // The row just read as it came, valid until the next feed() or next().
    std::string_view raw() const { return m_raw; }
    // Where that row starts in the text kept, which stays put while hold() keeps next() from dropping what it read.
    size_t raw_at() const { return static_cast<size_t>(m_raw.data() - m_buf.data()); }
    std::string_view kept(size_t at, size_t n) const { return std::string_view(m_buf).substr(at, n); }
    void hold(bool on) { m_hold = on; }
    // Whether field `i` of the row just read was DEFAULT's marker (read as NULL).
    bool defaulted(size_t i) const { return i < m_defaulted.size() && m_defaulted[i]; }
    // HEADER MATCH: the header line must give these names in this order.
    void expect_header(std::vector<std::string> names) { m_names = std::move(names); }

private:
    result text_row(std::vector<std::optional<std::string>>& fields, bool final, db_error& err);
    result csv_row(std::vector<std::optional<std::string>>& fields, std::vector<bool>& quoted, bool final, db_error& err);
    copy_options m_o;
    size_t m_columns;
    bool header_matches(const std::vector<std::optional<std::string>>& fields, db_error& err) const;
    std::string m_buf;
    size_t m_at{0};
    uint64_t m_line{0};
    std::string_view m_raw;
    std::vector<std::string> m_names;
    std::vector<bool> m_defaulted;
    // Text: the newline style the first line ends in, which every later line and the end marker must keep.
    enum class eol : uint8_t { unknown, nl, cr, crnl } m_eol{eol::unknown};
    uint32_t m_header_read{0};
    bool m_ended{false};
    bool m_hold{false};
};

// Postgres' limit_printout_length: a value in a CONTEXT line, cut to 100 bytes and "..." past that.
std::string copy_printout(std::string_view s);

// COPY TO's line of one row (its newline included): each value by its type's output, NULL as the NULL string,
// escaped (text) or quoted (CSV) as Postgres writes them.  `force_quote` per column (CSV).
void copy_row_text(std::span<const type_ref> types, std::span<const datum> values, std::span<const bool> nulls,
                   const copy_options& o, std::span<const bool> force_quote, const zone* tz, std::string& out,
                   const std::function<bool(type_oid, const datum&, std::string&)>* reg_names = nullptr);
// COPY TO ... FORMAT json's line of one row: an object of the columns by name, as row_to_json writes it.
void copy_row_json(std::span<const std::string> names, std::span<const type_ref> types, std::span<const datum> values,
                   std::span<const bool> nulls, const zone* tz,
                   const std::function<bool(type_oid, const datum&, std::string&)>* reg_names, std::string& out);
// The header line of COPY TO ... HEADER.
void copy_header(std::span<const std::string> names, const copy_options& o, std::string& out);

}   // namespace socketley::sql::db
