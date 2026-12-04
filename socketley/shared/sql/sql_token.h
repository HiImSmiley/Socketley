#pragma once
// The tokens of Postgres and MySQL text, one lexer for sql_lex's analysis and for sql_parse: words, quoted
// identifiers, string literals with their prefixes and dollar quotes, numbers, parameters, operators by each
// dialect's rules, punctuation; comments passed over and noted.  Linear in the text, without backtracking.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "sql_lex.h"

namespace socketley::sql::lex
{


enum class tk : uint8_t
{
    word,       // an unquoted identifier or keyword
    ident,      // a quoted identifier: "x" (postgres), `x` (mysql)
    string,     // any string literal, its prefix (E, U&, X, B, N, _charset) and dollar quotes with it
    number,
    param,      // $n (postgres), ? (mysql)
    uservar,    // @x, @'x' (mysql)
    sysvar,     // @@x, @@session.x (mysql)
    op,
    lparen,
    rparen,
    lbracket,
    rbracket,
    comma,
    semicolon,
    dot,
    cast,       // ::
};

struct tok
{
    tk k;
    uint32_t off;
    uint32_t len;
};

inline bool word_start(unsigned char c) { return static_cast<unsigned>((c | 0x20) - 'a') < 26u || c == '_' || c >= 0x80; }
inline bool word_char(unsigned char c) { return word_start(c) || static_cast<unsigned>(c - '0') < 10u || c == '$'; }
inline bool digit(unsigned char c) { return static_cast<unsigned>(c - '0') < 10u; }
inline bool space(unsigned char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }
inline char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c | 0x20) : c; }

inline bool op_char(unsigned char c, dialect d)
{
    switch (c)
    {
    case '+': case '-': case '*': case '/': case '<': case '>': case '=': case '~': case '!': case '%': case '^':
    case '&': case '|': case ':':
        return true;
    case '@': case '#': case '?': case '`':
        return d == dialect::postgres;
    default:
        return false;
    }
}

// Whether `t` spells `kw` (lower case) in any case.
inline bool is(std::string_view text, const tok& t, std::string_view kw)
{
    if (t.k != tk::word || t.len != kw.size())
        return false;
    for (size_t i = 0; i < kw.size(); ++i)
        if (lower(text[t.off + i]) != kw[i])
            return false;
    return true;
}

inline bool starts(std::string_view text, const tok& t, std::string_view prefix)
{
    if (t.k != tk::word || t.len < prefix.size())
        return false;
    for (size_t i = 0; i < prefix.size(); ++i)
        if (lower(text[t.off + i]) != prefix[i])
            return false;
    return true;
}

inline std::string_view trim(std::string_view s)
{
    while (!s.empty() && space(static_cast<unsigned char>(s.front())))
        s.remove_prefix(1);
    while (!s.empty() && space(static_cast<unsigned char>(s.back())))
        s.remove_suffix(1);
    return s;
}

// The tokens of one text, comments passed over and noted: a socketley hint, and the last comment for sqlcommenter.
class lexer
{
public:
    // `exec` starts inside MySQL's executable /*! ... */, as a lexer that stopped there had been.
    lexer(std::string_view text, dialect d, size_t from = 0, size_t to = std::string_view::npos, bool exec = false)
        : m_t(text.substr(0, to)), m_d(d), m_at(from), m_exec(exec)
    {
    }

    bool in_exec() const { return m_exec; }
    // standard_conforming_strings off: a backslash escapes in '' and N'' as in E''.
    void backslash_strings(bool on) { m_backslash = on; }

    bool next(tok& out)
    {
        skip();
        if (m_at >= m_t.size())
            return false;
        const size_t s = m_at;
        const auto c = static_cast<unsigned char>(m_t[s]);
        const auto at = [&](size_t i) -> unsigned char { return i < m_t.size() ? static_cast<unsigned char>(m_t[i]) : 0; };
        tk k = tk::op;
        if (c == '\'')
        {
            quoted(s + 1, '\'', m_d == dialect::mysql || m_backslash);
            k = tk::string;
        }
        else if (c == '"')
        {
            quoted(s + 1, '"', m_d == dialect::mysql);
            k = m_d == dialect::mysql ? tk::string : tk::ident;
        }
        else if (c == '`' && m_d == dialect::mysql)
        {
            quoted(s + 1, '`', false);
            k = tk::ident;
        }
        else if (c == '$' && m_d == dialect::postgres)
        {
            if (digit(at(s + 1)))
            {
                m_at = s + 1;
                while (digit(at(m_at)))
                    ++m_at;
                k = tk::param;
            }
            else if (dollar(s))
                k = tk::string;
            else
            {
                m_at = s + 1;
                k = tk::op;
            }
        }
        else if (word_start(c))
        {
            m_at = s + 1;
            while (word_char(at(m_at)))
                ++m_at;
            k = tk::word;
            const size_t n = m_at - s;
            const auto c1 = static_cast<unsigned char>(lower(static_cast<char>(c)));
            // A prefixed string: E'' U&'' B'' X'' N'' (postgres), X'' B'' N'' _charset'' (mysql).
            if (at(m_at) == '\'' && n == 1 && (c1 == 'x' || c1 == 'b' || c1 == 'n' || (c1 == 'e' && m_d == dialect::postgres)))
            {
                quoted(m_at + 1, '\'', m_d == dialect::mysql || c1 == 'e' || (c1 == 'n' && m_backslash));
                k = tk::string;
            }
            else if (at(m_at) == '\'' && c == '_' && m_d == dialect::mysql)
            {
                quoted(m_at + 1, '\'', true);
                k = tk::string;
            }
            else if (m_d == dialect::postgres && n == 1 && c1 == 'u' && at(m_at) == '&' &&
                     (at(m_at + 1) == '\'' || at(m_at + 1) == '"'))
            {
                const char q = static_cast<char>(at(m_at + 1));
                quoted(m_at + 2, q, false);
                k = q == '\'' ? tk::string : tk::ident;
            }
        }
        else if (digit(c) || (c == '.' && digit(at(s + 1))))
        {
            m_at = s;
            if (c == '0' && (at(s + 1) | 0x20) == 'x' && m_d == dialect::mysql)
                m_at = s + 2;
            for (;;)
            {
                const unsigned char x = at(m_at);
                if (word_char(x) && x != '$')
                {
                    // An exponent's sign belongs to the number.
                    if ((x | 0x20) == 'e' && (at(m_at + 1) == '+' || at(m_at + 1) == '-') && digit(at(m_at + 2)))
                        m_at += 2;
                    ++m_at;
                }
                else if (x == '.' && !(at(m_at + 1) == '.'))
                    ++m_at;
                else
                    break;
            }
            k = tk::number;
        }
        else if (c == '?' && m_d == dialect::mysql)
        {
            m_at = s + 1;
            k = tk::param;
        }
        else if (c == '@' && m_d == dialect::mysql)
        {
            m_at = s + 1;
            if (at(m_at) == '@')
            {
                ++m_at;
                while (word_char(at(m_at)) || (at(m_at) == '.' && word_char(at(m_at + 1))))
                    ++m_at;
                k = tk::sysvar;
            }
            else
            {
                const unsigned char q = at(m_at);
                if (q == '\'' || q == '"' || q == '`')
                    quoted(m_at + 1, static_cast<char>(q), q != '`');
                else
                    while (word_char(at(m_at)) || (at(m_at) == '.' && word_char(at(m_at + 1))))
                        ++m_at;
                k = tk::uservar;
            }
        }
        else
        {
            m_at = s + 1;
            switch (c)
            {
            case '(': k = tk::lparen; break;
            case ')': k = tk::rparen; break;
            case '[': k = tk::lbracket; break;
            case ']': k = tk::rbracket; break;
            case ',': k = tk::comma; break;
            case ';': k = tk::semicolon; break;
            case '.': k = tk::dot; break;
            default:
                if (c == ':' && at(s + 1) == ':' && m_d == dialect::postgres)
                {
                    m_at = s + 2;
                    k = tk::cast;
                }
                else if (op_char(c, m_d))
                {
                    // A run of operator characters, ended where a comment begins.
                    // A MySQL -- that begins no comment is two minus signs, so it never becomes one when respaced.
                    while (op_char(at(m_at), m_d) && !comment_at(m_at) && !(at(m_at) == ':' && at(m_at + 1) == ':') &&
                           !(m_d == dialect::mysql && at(m_at) == '-' && at(m_at - 1) == '-'))
                        ++m_at;
                    // Postgres: an operator of several characters ends in + or - only where it holds one of
                    // ~ ! @ # % ^ & | ` ?, so a=-1 is a = -1.
                    if (m_d == dialect::postgres && m_at - s > 1 &&
                        m_t.substr(s, m_at - s).find_first_of("~!@#%^&|`?") == std::string_view::npos)
                        while (m_at - s > 1 && (at(m_at - 1) == '+' || at(m_at - 1) == '-'))
                            --m_at;
                    k = tk::op;
                }
                else
                    k = tk::op;   // any other byte stands alone
            }
        }
        out = {k, static_cast<uint32_t>(s), static_cast<uint32_t>(m_at - s)};
        return true;
    }

    size_t at() const { return m_at; }
    bool too_deep() const { return m_too_deep; }
    std::string_view hint() const { return m_hint; }
    std::string_view last_comment() const { return m_last; }
    size_t last_comment_end() const { return m_last_end; }
    // Where a block comment that never closes begins, npos for none.
    size_t open_comment() const { return m_open; }

private:
    bool comment_at(size_t i) const
    {
        const auto at = [&](size_t j) -> unsigned char { return j < m_t.size() ? static_cast<unsigned char>(m_t[j]) : 0; };
        if (at(i) == '/' && at(i + 1) == '*')
            return true;
        if (at(i) == '-' && at(i + 1) == '-')
            return m_d == dialect::postgres || at(i + 2) == 0 || space(at(i + 2)) || at(i + 2) < 0x20;
        return at(i) == '#' && m_d == dialect::mysql;
    }

    void note(std::string_view inside, size_t end)
    {
        const std::string_view t = trim(inside);
        if (m_hint.empty() && t.starts_with("socketley:"))
            m_hint = trim(t.substr(10));
        m_last = t;
        m_last_end = end;
    }

    // Whitespace and comments; MySQL's executable /*! ... */ is read as code, its marker and version passed over.
    void skip()
    {
        const auto at = [&](size_t j) -> unsigned char { return j < m_t.size() ? static_cast<unsigned char>(m_t[j]) : 0; };
        for (;;)
        {
            while (m_at < m_t.size() && space(at(m_at)))
                ++m_at;
            if (m_at >= m_t.size())
                return;
            if (m_exec && at(m_at) == '*' && at(m_at + 1) == '/')
            {
                m_exec = false;
                m_at += 2;
                continue;
            }
            if (!comment_at(m_at))
                return;
            if (at(m_at) == '/')
            {
                if (m_d == dialect::mysql && at(m_at + 2) == '!' && !m_exec)
                {
                    m_at += 3;
                    while (digit(at(m_at)))
                        ++m_at;
                    m_exec = true;
                    continue;
                }
                const size_t from = m_at + 2;
                if (m_d == dialect::postgres)
                {
                    // Postgres nests block comments.
                    int depth = 1;
                    size_t i = from;
                    while (i < m_t.size() && depth > 0)
                    {
                        if (at(i) == '/' && at(i + 1) == '*')
                        {
                            if (++depth > max_comment_depth)
                                m_too_deep = true;
                            i += 2;
                        }
                        else if (at(i) == '*' && at(i + 1) == '/')
                        {
                            --depth;
                            i += 2;
                        }
                        else
                            ++i;
                    }
                    note(m_t.substr(from, (depth == 0 ? i - 2 : i) - from), i);
                    if (depth > 0 && m_open == std::string_view::npos)
                        m_open = m_at;
                    m_at = i;
                }
                else
                {
                    const size_t end = m_t.find("*/", from);
                    const size_t stop = end == std::string_view::npos ? m_t.size() : end;
                    if (end == std::string_view::npos && m_open == std::string_view::npos)
                        m_open = m_at;
                    note(m_t.substr(from, stop - from), std::min(m_t.size(), stop + 2));
                    m_at = std::min(m_t.size(), stop + 2);
                }
            }
            else
            {
                const size_t nl = m_t.find('\n', m_at);
                m_at = nl == std::string_view::npos ? m_t.size() : nl + 1;
            }
        }
    }

    // A quoted run from `i`, which is just past the opening quote: a doubled quote stays inside, as does a quote
    // after a backslash where `escapes`; an unterminated one runs to the end.
    void quoted(size_t i, char q, bool escapes)
    {
        while (i < m_t.size())
        {
            const char c = m_t[i];
            if (escapes && c == '\\')
            {
                i += 2;
                continue;
            }
            if (c == q)
            {
                if (i + 1 < m_t.size() && m_t[i + 1] == q)
                {
                    i += 2;
                    continue;
                }
                ++i;
                m_at = i;
                return;
            }
            ++i;
        }
        m_at = m_t.size();
    }

    // $tag$ ... $tag$ from `s`; false where the $ opens no tag.
    bool dollar(size_t s)
    {
        size_t i = s + 1;
        if (i < m_t.size() && word_start(static_cast<unsigned char>(m_t[i])))
            while (i < m_t.size() && word_char(static_cast<unsigned char>(m_t[i])) && m_t[i] != '$')
                ++i;
        if (i >= m_t.size() || m_t[i] != '$')
            return false;
        const std::string_view tag = m_t.substr(s, i + 1 - s);
        const size_t end = m_t.find(tag, i + 1);
        m_at = end == std::string_view::npos ? m_t.size() : end + tag.size();
        return true;
    }

    std::string_view m_t;
    dialect m_d;
    size_t m_at;
    bool m_exec = false;
    bool m_backslash = false;
    bool m_too_deep = false;
    std::string_view m_hint, m_last;
    size_t m_last_end = 0;
    size_t m_open = std::string_view::npos;
};

}   // namespace socketley::sql::lex
