#include "db_copy.h"

#include <algorithm>
#include <cctype>

namespace socketley::sql::db
{

namespace
{

db_error syntax(std::string m) { return db_error{"42601", std::move(m)}; }

bool boolean_of(const ast::option& o, bool& v)
{
    if (o.k == ast::option::kind::none)
        return v = true, true;
    std::string s = o.value;
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (s == "true" || s == "on" || s == "1")
        return v = true, true;
    if (s == "false" || s == "off" || s == "0")
        return v = false, true;
    return false;
}

}   // namespace

bool copy_options_of(std::span<const ast::option> opts, bool from, copy_options& out, db_error& err)
{
    out = copy_options{};
    bool seen_format = false, seen_freeze = false, seen_header = false, seen_encoding = false, seen_fq = false,
         seen_fnn = false, seen_fn = false;
    std::optional<std::string> delimiter, null_string, quote, escape, default_string;
    const auto twice = [&] {
        err = syntax("conflicting or redundant options");
        return false;
    };
    for (const ast::option& o : opts)
    {
        const std::string& n = o.name;
        if (n == "format")
        {
            if (seen_format)
                return twice();
            seen_format = true;
            if (o.value == "text")
                out.fmt = copy_options::format::text;
            else if (o.value == "csv")
                out.fmt = copy_options::format::csv;
            else if (o.value == "binary")
                out.fmt = copy_options::format::binary;
            else
            {
                err = db_error{"22023", "COPY format \"" + o.value + "\" not recognized"};
                return false;
            }
        }
        else if (n == "freeze")
        {
            if (seen_freeze)
                return twice();
            seen_freeze = true;
            if (!boolean_of(o, out.freeze))
            {
                err = db_error{"22023", "freeze requires a Boolean value"};
                return false;
            }
        }
        else if (n == "delimiter" || n == "null" || n == "quote" || n == "escape" || n == "default")
        {
            auto& slot = n == "delimiter" ? delimiter : n == "null" ? null_string : n == "quote" ? quote
                       : n == "escape" ? escape : default_string;
            if (slot)
                return twice();
            slot = o.value;
        }
        else if (n == "header")
        {
            if (seen_header)
                return twice();
            seen_header = true;
            if (o.value == "match")
            {
                if (!from)
                {
                    err = db_error{"22023", "cannot use \"match\" with HEADER in COPY TO"};
                    return false;
                }
                out.header = out.header_match = true;
            }
            else if (!boolean_of(o, out.header))
            {
                err = db_error{"22023", "header requires a Boolean value or \"match\""};
                return false;
            }
        }
        else if (n == "force_quote")
        {
            if (seen_fq)
                return twice();
            seen_fq = true;
            if (o.k == ast::option::kind::star)
                out.force_quote_all = true;
            else
                out.force_quote = o.list;
        }
        else if (n == "force_not_null" || n == "force_null")
        {
            bool& seen = n == "force_null" ? seen_fn : seen_fnn;
            if (seen)
                return twice();
            seen = true;
            (n == "force_null" ? out.force_null : out.force_not_null) = o.list;
        }
        else if (n == "encoding")
        {
            if (seen_encoding)
                return twice();
            seen_encoding = true;
            std::string enc;
            for (const char c : o.value)
                if (c != '-' && c != '_')
                    enc += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (enc != "utf8" && enc != "unicode" && enc != "sqlascii")
            {
                err = db_error{"0A000", "COPY ENCODING other than UTF8 is not supported"};
                return false;
            }
        }
        else
        {
            err = syntax("option \"" + n + "\" not recognized");
            return false;
        }
    }
    const bool csv = out.fmt == copy_options::format::csv, binary = out.fmt == copy_options::format::binary;
    if (binary && delimiter)
        return err = syntax("cannot specify DELIMITER in BINARY mode"), false;
    if (binary && null_string)
        return err = syntax("cannot specify NULL in BINARY mode"), false;
    if (binary && default_string)
        return err = syntax("cannot specify DEFAULT in BINARY mode"), false;
    if (binary)
    {
        err = db_error{"0A000", "COPY BINARY is not supported yet"};
        return false;
    }
    if (delimiter)
    {
        if (delimiter->size() != 1)
            return err = db_error{"0A000", "COPY delimiter must be a single one-byte character"}, false;
        out.delimiter = (*delimiter)[0];
    }
    else
        out.delimiter = csv ? ',' : '\t';
    out.null_string = null_string ? *null_string : csv ? std::string() : std::string("\\N");
    if (out.delimiter == '\r' || out.delimiter == '\n')
        return err = db_error{"22023", "COPY delimiter cannot be newline or carriage return"}, false;
    if (out.null_string.find_first_of("\r\n") != std::string::npos)
        return err = db_error{"22023", "COPY null representation cannot use newline or carriage return"}, false;
    if (!csv && std::string_view("\\.abcdefghijklmnopqrstuvwxyz0123456789").find(out.delimiter) != std::string_view::npos)
        return err = db_error{"22023", std::string("COPY delimiter cannot be \"") + out.delimiter + "\""}, false;
    if (quote)
    {
        if (!csv)
            return err = db_error{"0A000", "COPY QUOTE requires CSV mode"}, false;
        if (quote->size() != 1)
            return err = db_error{"0A000", "COPY quote must be a single one-byte character"}, false;
        out.quote = (*quote)[0];
    }
    if (csv && out.delimiter == out.quote)
        return err = db_error{"22023", "COPY delimiter and quote must be different"}, false;
    if (escape)
    {
        if (!csv)
            return err = db_error{"0A000", "COPY ESCAPE requires CSV mode"}, false;
        if (escape->size() != 1)
            return err = db_error{"0A000", "COPY escape must be a single one-byte character"}, false;
        out.escape = (*escape)[0];
    }
    else
        out.escape = out.quote;
    if ((seen_fq) && !csv)
        return err = db_error{"0A000", "COPY FORCE_QUOTE requires CSV mode"}, false;
    if (seen_fq && from)
        return err = db_error{"0A000", "COPY FORCE_QUOTE cannot be used with COPY FROM"}, false;
    if (seen_fnn && !csv)
        return err = db_error{"0A000", "COPY FORCE_NOT_NULL requires CSV mode"}, false;
    if (seen_fnn && !from)
        return err = db_error{"0A000", "COPY FORCE_NOT_NULL cannot be used with COPY TO"}, false;
    if (seen_fn && !csv)
        return err = db_error{"0A000", "COPY FORCE_NULL requires CSV mode"}, false;
    if (seen_fn && !from)
        return err = db_error{"0A000", "COPY FORCE_NULL cannot be used with COPY TO"}, false;
    if (out.null_string.find(out.delimiter) != std::string::npos)
        return err = db_error{"22023", "COPY delimiter character must not appear in the NULL specification"}, false;
    if (csv && out.null_string.find(out.quote) != std::string::npos)
        return err = db_error{"22023", "CSV quote character must not appear in the NULL specification"}, false;
    if (default_string)
    {
        if (!from)
            return err = db_error{"0A000", "COPY DEFAULT cannot be used with COPY TO"}, false;
        if (default_string->find(out.delimiter) != std::string::npos)
            return err = db_error{"22023", "COPY delimiter character must not appear in the DEFAULT specification"}, false;
        if (*default_string == out.null_string)
            return err = db_error{"22023", "NULL specification and DEFAULT specification cannot be the same"}, false;
        out.default_string = default_string;
    }
    if (out.freeze && !from)
        return err = db_error{"0A000", "COPY FREEZE cannot be used with COPY TO"}, false;
    return true;
}

// ── reading ─────────────────────────────────────────────────────────────────

copy_reader::result copy_reader::next(std::vector<std::optional<std::string>>& fields, std::vector<bool>& quoted,
                                      bool final, db_error& err)
{
    for (;;)
    {
        if (m_ended)
            return result::end;
        fields.clear();
        quoted.clear();
        const result r = m_o.fmt == copy_options::format::csv ? csv_row(fields, quoted, final, err) : text_row(fields, final, err);
        if (r != result::row)
            return r;
        if (m_o.header && !m_header_done)
        {
            m_header_done = true;
            continue;   // the header line, which MATCH checks in the executor
        }
        if (m_at > (1u << 20))
        {
            // What was read goes, so the buffer holds the rows to come alone.
            m_buf.erase(0, m_at);
            m_at = 0;
        }
        return r;
    }
}

copy_reader::result copy_reader::text_row(std::vector<std::optional<std::string>>& fields, bool final, db_error& err)
{
    size_t end = m_buf.find('\n', m_at);
    if (end == std::string::npos)
    {
        if (!final || m_at >= m_buf.size())
            return final ? (m_ended = true, result::end) : result::more;
        end = m_buf.size();
    }
    std::string_view line(m_buf.data() + m_at, end - m_at);
    m_at = end + (end < m_buf.size() ? 1 : 0);
    ++m_line;
    if (!line.empty() && line.back() == '\r')
        line.remove_suffix(1);
    if (line == "\\.")
    {
        m_ended = true;
        return result::end;
    }
    // Fields split at unescaped delimiters; a field equal (as written) to the NULL string is NULL.
    size_t i = 0;
    for (;;)
    {
        const size_t start = i;
        std::string value;
        while (i < line.size() && line[i] != m_o.delimiter)
        {
            const char c = line[i++];
            if (c != '\\' || i >= line.size())
            {
                value += c;
                continue;
            }
            const char x = line[i++];
            switch (x)
            {
            case 'b': value += '\b'; break;
            case 'f': value += '\f'; break;
            case 'n': value += '\n'; break;
            case 'r': value += '\r'; break;
            case 't': value += '\t'; break;
            case 'v': value += '\v'; break;
            case 'x':
            {
                int v = 0, n = 0;
                while (n < 2 && i < line.size() && std::isxdigit(static_cast<unsigned char>(line[i])))
                {
                    const char h = line[i++];
                    v = v * 16 + (std::isdigit(static_cast<unsigned char>(h)) ? h - '0' : (std::tolower(h) - 'a' + 10));
                    ++n;
                }
                if (n)
                    value += static_cast<char>(v);
                else
                    value += 'x';
                break;
            }
            default:
                if (x >= '0' && x <= '7')
                {
                    int v = x - '0', n = 1;
                    while (n < 3 && i < line.size() && line[i] >= '0' && line[i] <= '7')
                    {
                        v = v * 8 + (line[i++] - '0');
                        ++n;
                    }
                    value += static_cast<char>(v & 0xff);
                }
                else
                    value += x;   // \\, \<delimiter> and any other: the character itself
                break;
            }
        }
        const std::string_view raw = line.substr(start, i - start);
        if (raw == m_o.null_string)
            fields.emplace_back(std::nullopt);
        else
            fields.emplace_back(std::move(value));
        if (i >= line.size())
            break;
        ++i;   // the delimiter
    }
    (void)err;
    return result::row;
}

copy_reader::result copy_reader::csv_row(std::vector<std::optional<std::string>>& fields, std::vector<bool>& quoted,
                                         bool final, db_error& err)
{
    if (m_at >= m_buf.size())
        return final ? (m_ended = true, result::end) : result::more;
    // The record's end: a newline outside quotes.
    size_t i = m_at;
    bool in_quote = false;
    size_t end = std::string::npos;
    for (; i < m_buf.size(); ++i)
    {
        const char c = m_buf[i];
        if (in_quote)
        {
            if (c == m_o.escape && i + 1 < m_buf.size() && (m_buf[i + 1] == m_o.quote || m_buf[i + 1] == m_o.escape) &&
                !(m_o.escape == m_o.quote && m_buf[i + 1] != m_o.quote))
                ++i;
            else if (c == m_o.quote)
                in_quote = false;
        }
        else if (c == m_o.quote)
            in_quote = true;
        else if (c == '\n')
        {
            end = i;
            break;
        }
    }
    if (end == std::string::npos)
    {
        if (!final)
            return result::more;
        if (in_quote)
        {
            err = db_error{"22P04", "unterminated CSV quoted field"};
            return result::error;
        }
        end = m_buf.size();
    }
    std::string_view rec(m_buf.data() + m_at, end - m_at);
    m_at = end + (end < m_buf.size() ? 1 : 0);
    ++m_line;
    if (!rec.empty() && rec.back() == '\r')
        rec.remove_suffix(1);
    if (rec == "\\.")
    {
        m_ended = true;
        return result::end;
    }
    size_t k = 0;
    for (;;)
    {
        std::string value, raw;
        bool was_quoted = false;
        while (k < rec.size() && rec[k] != m_o.delimiter)
        {
            if (rec[k] == m_o.quote)
            {
                was_quoted = true;
                ++k;
                while (k < rec.size())
                {
                    const char c = rec[k];
                    if (c == m_o.escape && k + 1 < rec.size() && (rec[k + 1] == m_o.quote || rec[k + 1] == m_o.escape) &&
                        !(m_o.escape == m_o.quote && rec[k + 1] != m_o.quote))
                    {
                        value += rec[k + 1];
                        k += 2;
                        continue;
                    }
                    if (c == m_o.quote)
                    {
                        ++k;
                        break;
                    }
                    value += c;
                    ++k;
                }
                continue;
            }
            value += rec[k];
            raw += rec[k];
            ++k;
        }
        // An unquoted field equal to the NULL string is NULL (the executor applies FORCE_NULL and FORCE_NOT_NULL).
        if (!was_quoted && raw == m_o.null_string)
            fields.emplace_back(std::nullopt);
        else
            fields.emplace_back(std::move(value));
        quoted.push_back(was_quoted);
        if (k >= rec.size())
            break;
        ++k;
    }
    return result::row;
}

// ── writing ─────────────────────────────────────────────────────────────────

namespace
{

void text_value(std::string_view v, char delim, std::string& out)
{
    for (const char c : v)
        switch (c)
        {
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        case '\v': out += "\\v"; break;
        default:
            if (c == delim)
                out += '\\';
            out += c;
        }
}

void csv_value(std::string_view v, const copy_options& o, bool force, std::string& out)
{
    bool quote = force || v == o.null_string || v == "\\.";
    if (!quote)
        for (const char c : v)
            if (c == o.delimiter || c == o.quote || c == '\n' || c == '\r')
            {
                quote = true;
                break;
            }
    if (!quote)
    {
        out.append(v);
        return;
    }
    out += o.quote;
    for (const char c : v)
    {
        if (c == o.quote || c == o.escape)
            out += o.escape;
        out += c;
    }
    out += o.quote;
}

}   // namespace

void copy_row_text(std::span<const type_ref> types, std::span<const datum> values, std::span<const bool> nulls,
                   const copy_options& o, std::span<const bool> force_quote, const zone* tz, std::string& out)
{
    const bool csv = o.fmt == copy_options::format::csv;
    for (size_t c = 0; c < types.size(); ++c)
    {
        if (c)
            out += o.delimiter;
        if (nulls[c])
        {
            out += o.null_string;
            continue;
        }
        std::string s;
        to_text(type_ref{types[c].oid, -1}, values[c], s, tz);
        if (csv)
            csv_value(s, o, o.force_quote_all || (c < force_quote.size() && force_quote[c]), out);
        else
            text_value(s, o.delimiter, out);
    }
    out += '\n';
}

void copy_header(std::span<const std::string> names, const copy_options& o, std::string& out)
{
    for (size_t c = 0; c < names.size(); ++c)
    {
        if (c)
            out += o.delimiter;
        if (o.fmt == copy_options::format::csv)
            csv_value(names[c], o, false, out);
        else
            text_value(names[c], o.delimiter, out);
    }
    out += '\n';
}

}   // namespace socketley::sql::db
