#include "db_copy.h"

#include "db_json.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>

namespace socketley::sql::db
{

namespace
{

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
    // Postgres' ProcessCopyOptions, its checks in its order.
    out = copy_options{};
    bool seen_format = false, seen_freeze = false, seen_header = false, seen_encoding = false, seen_fq = false,
         seen_fnn = false, seen_fn = false, seen_convert = false, seen_on_error = false, seen_verbosity = false,
         seen_reject = false, seen_force_array = false;
    std::optional<std::string> delimiter, null_string, quote, escape, default_string;
    const auto fail = [&](const char* state, std::string m, const ast::option* at = nullptr) {
        err = db_error{state, std::move(m)};
        if (at && at->loc)
            err.position = at->loc + 1;
        return false;
    };
    const auto lower = [](std::string v) {
        for (char& c : v)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return v;
    };
    for (const ast::option& o : opts)
    {
        const std::string& n = o.name;
        const auto twice = [&] { return fail("42601", "conflicting or redundant options", &o); };
        // defGetString: an option that takes a value refuses to go without one.
        const auto value = [&](std::string& v) {
            if (o.k == ast::option::kind::none || o.k == ast::option::kind::star || o.k == ast::option::kind::list)
                return fail("42601", n + " requires a parameter");
            v = o.value;
            return true;
        };
        std::string v;
        if (n == "format")
        {
            if (seen_format)
                return twice();
            seen_format = true;
            if (!value(v))
                return false;
            if (v == "text")
                out.fmt = copy_options::format::text;
            else if (v == "csv")
                out.fmt = copy_options::format::csv;
            else if (v == "binary")
                out.fmt = copy_options::format::binary;
            else if (v == "json")
                out.fmt = copy_options::format::json;
            else
                return fail("22023", "COPY format \"" + v + "\" not recognized", &o);
        }
        else if (n == "freeze")
        {
            if (seen_freeze)
                return twice();
            seen_freeze = true;
            if (!boolean_of(o, out.freeze))
                return fail("42601", "freeze requires a Boolean value");
        }
        else if (n == "delimiter" || n == "null" || n == "quote" || n == "escape" || n == "default")
        {
            auto& slot = n == "delimiter" ? delimiter : n == "null" ? null_string : n == "quote" ? quote
                       : n == "escape" ? escape : default_string;
            if (slot)
                return twice();
            if (!value(v))
                return false;
            slot = v;
        }
        else if (n == "header")
        {
            if (seen_header)
                return twice();
            seen_header = true;
            // A Boolean, "match", or the number of lines COPY FROM skips.
            int32_t lines = 1;
            const std::string w = o.k == ast::option::kind::number ? std::string() : lower(o.value);
            if (o.k == ast::option::kind::none || w == "true" || w == "on")
                lines = 1;
            else if (w == "false" || w == "off")
                lines = 0;
            else if (w == "match")
            {
                if (!from)
                    return fail("0A000", "cannot use \"" + o.value + "\" with HEADER in COPY TO");
                out.header_match = true;
            }
            else
            {
                arena a;
                datum d{};
                db_error ie;
                if (!from_text(type_ref{types::int4, -1}, o.value, a, d, ie))
                    return fail("42601", "header requires a Boolean value, an integer value greater than or equal to "
                                         "zero, or the string \"match\"");
                lines = d.i32;
            }
            if (lines < 0)
                return fail("22023", "a negative integer value cannot be specified for header");
            if (!from && lines > 1)
                return fail("0A000", "cannot use multi-line header in COPY TO");
            out.header = lines > 0;
            out.header_lines = static_cast<uint32_t>(lines);
        }
        else if (n == "force_quote" || n == "force_not_null" || n == "force_null")
        {
            bool& seen = n == "force_quote" ? seen_fq : n == "force_null" ? seen_fn : seen_fnn;
            if (seen)
                return twice();
            seen = true;
            const bool all = o.k == ast::option::kind::star;
            if (!all && o.k != ast::option::kind::list)
                return fail("22023", "argument to option \"" + n + "\" must be a list of column names", &o);
            bool& star = n == "force_quote" ? out.force_quote_all : n == "force_null" ? out.force_null_all
                                                                         : out.force_not_null_all;
            star = all;
            (n == "force_quote" ? out.force_quote : n == "force_null" ? out.force_null : out.force_not_null) = o.list;
        }
        else if (n == "convert_selectively")
        {
            // Postgres' file_fdw option: accepted and checked, every column converted all the same.
            if (seen_convert)
                return twice();
            seen_convert = true;
            if (o.k != ast::option::kind::none && o.k != ast::option::kind::list)
                return fail("22023", "argument to option \"" + n + "\" must be a list of column names", &o);
        }
        else if (n == "encoding")
        {
            if (seen_encoding)
                return twice();
            seen_encoding = true;
            if (!value(v))
                return false;
            std::string enc;
            for (const char c : v)
                if (c != '-' && c != '_')
                    enc += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            static constexpr std::string_view others[] = {
                "latin1", "latin2", "latin3", "latin4", "latin5", "latin6", "latin7", "latin8", "latin9", "latin10",
                "iso88591", "iso88592", "iso88593", "iso88594", "iso88595", "iso88596", "iso88597", "iso88598",
                "iso88599", "iso885910", "iso885913", "iso885914", "iso885915", "iso885916", "win866", "win874",
                "win1250", "win1251", "win1252", "win1253", "win1254", "win1255", "win1256", "win1257", "win1258",
                "koi8r", "koi8u", "eucjp", "euccn", "euckr", "euctw", "eucjis2004", "sjis", "shiftjis2004", "big5",
                "gbk", "gb18030", "uhc", "johab", "mulecinternal", "windows1252", "alt", "koi8", "tcvn", "tcvn5712",
                "vscii", "abc", "mskanji", "shiftjis", "win", "windows866", "windows874", "windows1250",
                "windows1251", "windows1253", "windows1254", "windows1255", "windows1256", "windows1257",
                "windows1258", "isoir144", "cyrillic", "iso885911"};
            if (enc == "utf8" || enc == "unicode" || enc == "sqlascii")
                continue;
            if (std::find(std::begin(others), std::end(others), enc) == std::end(others))
                return fail("22023", "argument to option \"encoding\" must be a valid encoding name", &o);
            return fail("0A000", "COPY ENCODING other than UTF8 is not supported");
        }
        else if (n == "force_array")
        {
            if (seen_force_array)
                return twice();
            seen_force_array = true;
            if (!boolean_of(o, out.force_array))
                return fail("42601", "force_array requires a Boolean value");
        }
        else if (n == "on_error")
        {
            if (seen_on_error)
                return twice();
            seen_on_error = true;
            if (!value(v))
                return false;
            if (!from)
                return fail("22023", "COPY ON_ERROR cannot be used with COPY TO", &o);
            if (lower(v) == "stop")
                out.on_error_ignore = false;
            else if (lower(v) == "ignore")
                out.on_error_ignore = true;
            else if (lower(v) == "set_null")
                out.on_error_set_null = true;
            else
                return fail("22023", "COPY ON_ERROR \"" + v + "\" not recognized", &o);
        }
        else if (n == "log_verbosity")
        {
            if (seen_verbosity)
                return twice();
            seen_verbosity = true;
            if (!value(v))
                return false;
            if (lower(v) == "silent")
                out.verbosity = copy_options::log_verbosity::silent;
            else if (lower(v) == "default")
                out.verbosity = copy_options::log_verbosity::normal;
            else if (lower(v) == "verbose")
                out.verbosity = copy_options::log_verbosity::verbose;
            else
                return fail("22023", "COPY LOG_VERBOSITY \"" + v + "\" not recognized", &o);
        }
        else if (n == "reject_limit")
        {
            if (seen_reject)
                return twice();
            seen_reject = true;
            if (o.k == ast::option::kind::none || o.k == ast::option::kind::star || o.k == ast::option::kind::list)
                return fail("42601", "reject_limit requires a numeric value");
            errno = 0;
            char* end = nullptr;
            const long long lim = std::strtoll(o.value.c_str(), &end, 10);
            if (o.value.empty() || *end || errno == ERANGE)
                return fail(o.k == ast::option::kind::number ? "42601" : "22P02",
                            o.k == ast::option::kind::number ? "reject_limit requires an integer value"
                                                             : "invalid input syntax for type bigint: \"" + o.value + "\"");
            if (lim <= 0)
                return fail("22023", "REJECT_LIMIT (" + std::to_string(lim) + ") must be greater than zero");
            out.reject_limit = lim;
        }
        else
            return fail("42601", "option \"" + n + "\" not recognized", &o);
    }
    const bool csv = out.fmt == copy_options::format::csv, binary = out.fmt == copy_options::format::binary,
               json = out.fmt == copy_options::format::json;
    const std::string mode = binary ? " in BINARY mode" : " in JSON mode";
    if ((binary || json) && delimiter)
        return fail("42601", "cannot specify DELIMITER" + mode);
    if ((binary || json) && null_string)
        return fail("42601", "cannot specify NULL" + mode);
    if ((binary || json) && default_string)
        return fail("42601", "cannot specify DEFAULT" + mode);
    const std::string delim = delimiter ? *delimiter : csv ? "," : "\t";
    out.null_string = null_string ? *null_string : csv ? std::string() : std::string("\\N");
    if (csv)
    {
        if (!quote)
            quote = "\"";
        if (!escape)
            escape = quote;
    }
    if (delim.size() != 1)
        return fail("0A000", "COPY delimiter must be a single one-byte character");
    out.delimiter = delim[0];
    if (out.delimiter == '\r' || out.delimiter == '\n')
        return fail("22023", "COPY delimiter cannot be newline or carriage return");
    if (out.null_string.find_first_of("\r\n") != std::string::npos)
        return fail("22023", "COPY null representation cannot use newline or carriage return");
    if (default_string && default_string->find_first_of("\r\n") != std::string::npos)
        return fail("22023", "COPY default representation cannot use newline or carriage return");
    if (!csv && std::string_view("\\.abcdefghijklmnopqrstuvwxyz0123456789").find(out.delimiter) != std::string_view::npos)
        return fail("22023", "COPY delimiter cannot be \"" + delim + "\"");
    if ((binary || json) && out.header)
        return fail("0A000", "cannot specify HEADER" + mode);
    if (!csv && quote)
        return fail("0A000", "COPY QUOTE requires CSV mode");
    if (csv && quote->size() != 1)
        return fail("0A000", "COPY quote must be a single one-byte character");
    if (csv && out.delimiter == (*quote)[0])
        return fail("22023", "COPY delimiter and quote must be different");
    if (!csv && escape)
        return fail("0A000", "COPY ESCAPE requires CSV mode");
    if (csv && escape->size() != 1)
        return fail("0A000", "COPY escape must be a single one-byte character");
    if (csv)
    {
        out.quote = (*quote)[0];
        out.escape = (*escape)[0];
    }
    if (!csv && seen_fq)
        return fail("0A000", "COPY FORCE_QUOTE requires CSV mode");
    if (seen_fq && from)
        return fail("0A000", "COPY FORCE_QUOTE cannot be used with COPY FROM");
    if (!csv && seen_fnn)
        return fail("0A000", "COPY FORCE_NOT_NULL requires CSV mode");
    if (seen_fnn && !from)
        return fail("22023", "COPY FORCE_NOT_NULL cannot be used with COPY TO");
    if (!csv && seen_fn)
        return fail("0A000", "COPY FORCE_NULL requires CSV mode");
    if (seen_fn && !from)
        return fail("22023", "COPY FORCE_NULL cannot be used with COPY TO");
    if (out.null_string.find(out.delimiter) != std::string::npos)
        return fail("22023", "COPY delimiter character must not appear in the NULL specification");
    if (csv && out.null_string.find(out.quote) != std::string::npos)
        return fail("22023", "CSV quote character must not appear in the NULL specification");
    if (out.freeze && !from)
        return fail("22023", "COPY FREEZE cannot be used with COPY TO");
    if (json && from)
        return fail("22023", "COPY FORMAT JSON is not supported for COPY FROM");
    if (!json && out.force_array)
        return fail("22023", "COPY FORCE_ARRAY can only be used with JSON mode");
    if (default_string)
    {
        if (!from)
            return fail("0A000", "COPY DEFAULT cannot be used with COPY TO");
        if (default_string->find(out.delimiter) != std::string::npos)
            return fail("0A000", "COPY delimiter character must not appear in the DEFAULT specification");
        if (csv && default_string->find(out.quote) != std::string::npos)
            return fail("0A000", "CSV quote character must not appear in the DEFAULT specification");
        if (*default_string == out.null_string)
            return fail("0A000", "NULL specification and DEFAULT specification cannot be the same");
        out.default_string = default_string;
    }
    if (binary && (out.on_error_ignore || out.on_error_set_null))
        return fail("42601", "only ON_ERROR STOP is allowed in BINARY mode");
    if (out.reject_limit && !out.on_error_ignore)
        return fail("22023", "COPY REJECT_LIMIT requires ON_ERROR to be set to IGNORE");
    if (binary)
        return fail("0A000", "COPY BINARY is not supported yet");
    return true;
}

// ── reading ─────────────────────────────────────────────────────────────────

copy_reader::result copy_reader::next(std::vector<std::optional<std::string>>& fields, std::vector<bool>& quoted,
                                      bool final, db_error& err)
{
    if (m_at > (1u << 20) && !m_hold)
    {
        // What was read goes, so the buffer holds the rows to come alone.
        m_buf.erase(0, m_at);
        m_at = 0;
    }
    for (;;)
    {
        if (m_ended)
            return result::end;
        // Text keeps the fields' strings from row to row and reuses their room; CSV builds them anew.
        if (m_o.fmt == copy_options::format::csv)
            fields.clear();
        quoted.clear();
        m_defaulted.clear();
        const result r = m_o.fmt == copy_options::format::csv ? csv_row(fields, quoted, final, err) : text_row(fields, final, err);
        if (r != result::row)
            return r;
        if (m_o.header && m_header_read < m_o.header_lines)
        {
            ++m_header_read;
            if (m_o.header_match && !header_matches(fields, err))
                return result::error;
            continue;
        }
        return r;
    }
}

bool copy_reader::header_matches(const std::vector<std::optional<std::string>>& fields, db_error& err) const
{
    // Postgres' messages, its CONTEXT giving the line itself.
    const auto bad = [&](std::string m) {
        err = db_error{"22P04", std::move(m)};
        err.context = ": \"" + copy_printout(m_raw) + "\"";
        return false;
    };
    if (fields.size() != m_names.size())
        return bad("wrong number of fields in header line: got " + std::to_string(fields.size()) + ", expected " +
                   std::to_string(m_names.size()));
    for (size_t i = 0; i < fields.size(); ++i)
    {
        if (!fields[i])
            return bad("column name mismatch in header line field " + std::to_string(i + 1) + ": got null value (\"" +
                       m_o.null_string + "\"), expected \"" + m_names[i] + "\"");
        if (*fields[i] != m_names[i])
            return bad("column name mismatch in header line field " + std::to_string(i + 1) + ": got \"" + *fields[i] +
                       "\", expected \"" + m_names[i] + "\"");
    }
    return true;
}

std::string copy_printout(std::string_view s)
{
    if (s.size() <= 100)
        return std::string(s);
    size_t n = 100;
    while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80)
        --n;
    return std::string(s.substr(0, n)) + "...";
}

copy_reader::result copy_reader::text_row(std::vector<std::optional<std::string>>& fields, bool final, db_error& err)
{
    if (m_at >= m_buf.size())
        return final ? (m_ended = true, result::end) : result::more;
    // Postgres' CopyReadLineText: the line ends in the first line's newline style, a backslash takes the byte after
    // it, and \. ends the data only alone on its line.
    const auto bad = [&](const char* m, const char* hint) {
        ++m_line;
        err = db_error{"22P04", m};
        if (hint)
            err.hint = hint;
        return result::error;
    };
    const char* const cr_found = "literal carriage return found in data";
    const char* const cr_hint = "Use \"\\r\" to represent carriage return.";
    const char* const nl_found = "literal newline found in data";
    const char* const nl_hint = "Use \"\\n\" to represent newline.";
    size_t end = std::string::npos, next = 0;
    size_t i = m_at;
    // Most lines hold no backslash and no CR: memchr finds their end at once.
    if (m_eol != eol::cr && m_eol != eol::crnl)
    {
        const char* const base = m_buf.data();
        const void* nl = std::memchr(base + m_at, '\n', m_buf.size() - m_at);
        const size_t stop = nl ? static_cast<size_t>(static_cast<const char*>(nl) - base) : m_buf.size();
        if (!std::memchr(base + m_at, '\\', stop - m_at) && !std::memchr(base + m_at, '\r', stop - m_at))
            i = stop;
    }
    for (; i < m_buf.size(); ++i)
    {
        const char c = m_buf[i];
        if (c == '\\')
        {
            if (i + 1 >= m_buf.size())
                break;
            if (m_buf[i + 1] != '.')
            {
                ++i;
                continue;
            }
            if (i != m_at)
                return bad("end-of-copy marker is not alone on its line", nullptr);
            const size_t j = i + 2;
            if (j >= m_buf.size())
            {
                if (!final)
                    return result::more;
            }
            else if (m_buf[j] == '\n')
            {
                if (m_eol == eol::cr || m_eol == eol::crnl)
                    return bad("end-of-copy marker does not match previous newline style", nullptr);
            }
            else if (m_buf[j] == '\r')
            {
                if (j + 1 >= m_buf.size() && !final)
                    return result::more;
                const bool crnl = j + 1 < m_buf.size() && m_buf[j + 1] == '\n';
                if (m_eol == eol::nl || (m_eol == eol::cr && crnl) || (m_eol == eol::crnl && !crnl))
                    return bad("end-of-copy marker does not match previous newline style", nullptr);
            }
            else
                return bad("end-of-copy marker is not alone on its line", nullptr);
            ++m_line;
            m_ended = true;
            return result::end;
        }
        if (c == '\r')
        {
            if (m_eol == eol::nl)
                return bad(cr_found, cr_hint);
            if (i + 1 >= m_buf.size() && !final)
                break;
            const bool crnl = i + 1 < m_buf.size() && m_buf[i + 1] == '\n';
            if (m_eol == eol::unknown)
                m_eol = crnl ? eol::crnl : eol::cr;
            if (m_eol == eol::crnl && !crnl)
                return bad(cr_found, cr_hint);
            if (m_eol == eol::cr && crnl)
                return bad(nl_found, nl_hint);
            end = i;
            next = i + (crnl ? 2 : 1);
            break;
        }
        if (c == '\n')
        {
            if (m_eol == eol::unknown)
                m_eol = eol::nl;
            if (m_eol != eol::nl)
                return bad(nl_found, nl_hint);
            end = i;
            next = i + 1;
            break;
        }
    }
    if (end == std::string::npos)
    {
        if (!final)
            return result::more;
        end = next = m_buf.size();
    }
    std::string_view line(m_buf.data() + m_at, end - m_at);
    m_raw = line;
    m_at = next;
    ++m_line;
    // Fields split at unescaped delimiters; a field equal (as written) to the NULL string is NULL.
    i = 0;
    size_t nf = 0;
    for (;;)
    {
        const size_t start = i;
        if (nf == fields.size())
            fields.emplace_back(std::string());
        else if (!fields[nf])
            fields[nf].emplace();
        std::string& value = *fields[nf];
        value.clear();
        ++nf;
        while (i < line.size() && line[i] != m_o.delimiter)
        {
            // The plain run up to the next backslash or delimiter at once.
            size_t j = i;
            while (j < line.size() && line[j] != m_o.delimiter && line[j] != '\\')
                ++j;
            value.append(line.data() + i, j - i);
            i = j;
            if (i >= line.size() || line[i] == m_o.delimiter)
                break;
            const char c = line[i++];
            if (i >= line.size())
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
        const bool marker = m_o.default_string && raw == *m_o.default_string;
        if (marker)
        {
            m_defaulted.resize(nf, false);
            m_defaulted.back() = true;
        }
        if (raw == m_o.null_string || marker)
            fields[nf - 1].reset();
        if (i >= line.size())
            break;
        ++i;   // the delimiter
    }
    fields.resize(nf);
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
            ++m_line;
            err = db_error{"22P04", "unterminated CSV quoted field"};
            err.context = ": \"" + copy_printout(std::string_view(m_buf).substr(m_at)) + "\"";
            return result::error;
        }
        end = m_buf.size();
    }
    std::string_view rec(m_buf.data() + m_at, end - m_at);
    m_at = end + (end < m_buf.size() ? 1 : 0);
    ++m_line;
    if (!rec.empty() && rec.back() == '\r')
        rec.remove_suffix(1);
    m_raw = rec;
    // A line \. is data in CSV, as in Postgres 18: only the text format ends at it.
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
        const bool marker = !was_quoted && m_o.default_string && raw == *m_o.default_string;
        if (marker)
        {
            m_defaulted.resize(fields.size() + 1, false);
            m_defaulted.back() = true;
        }
        if ((!was_quoted && raw == m_o.null_string) || marker)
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

// A type whose out function names a catalog object (regclass, regtype ...), or an array of one.
static bool named_by_catalog(type_oid t)
{
    if (const type_info* ti = type_of(t); ti && ti->cat == category::array)
        t = ti->element;
    return t == 24 || (t >= 2202 && t <= 2206) || t == 3734 || t == 3769 || t == 4089 || t == 4096 || t == 4191 ||
           t == types::regdatabase;
}

void copy_row_text(std::span<const type_ref> types, std::span<const datum> values, std::span<const bool> nulls,
                   const copy_options& o, std::span<const bool> force_quote, const zone* tz, std::string& out,
                   const std::function<bool(type_oid, const datum&, std::string&)>* reg_names)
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
        if (reg_names && named_by_catalog(types[c].oid))
            (*reg_names)(types[c].oid, values[c], s);
        else
            to_text(type_ref{types[c].oid, -1}, values[c], s, tz);
        if (csv)
            csv_value(s, o, o.force_quote_all || (c < force_quote.size() && force_quote[c]), out);
        else
            text_value(s, o.delimiter, out);
    }
    out += '\n';
}

void copy_row_json(std::span<const std::string> names, std::span<const type_ref> types, std::span<const datum> values,
                   std::span<const bool> nulls, const zone* tz,
                   const std::function<bool(type_oid, const datum&, std::string&)>* reg_names, std::string& out)
{
    json::jvalue row;
    row.k = json::jvalue::kind::object;
    row.members.reserve(names.size());
    for (size_t c = 0; c < names.size(); ++c)
    {
        json::jvalue f;
        const type_oid t = types[c].oid;
        if (!nulls[c] && (t == types::json || t == types::jsonb))
        {
            // json and jsonb keep their own text, which a number's text is written as.
            f.k = json::jvalue::kind::number;
            to_text(types[c], values[c], f.s, tz);
        }
        else if (!nulls[c])
            jsonb::from_datum(t, values[c], tz, f, true, reg_names);
        row.members.emplace_back(names[c], std::move(f));
    }
    jsonb::write_json(row, out);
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
