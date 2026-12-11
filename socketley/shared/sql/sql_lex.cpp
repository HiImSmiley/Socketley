#include "sql_lex.h"

#include <cstring>
#include <utility>

#include "../util/xxhash.h"
#include "sql_token.h"

namespace socketley::sql
{

const char* kind_name(kind k)
{
    switch (k)
    {
    case kind::select: return "select";
    case kind::insert: return "insert";
    case kind::update: return "update";
    case kind::remove: return "delete";
    case kind::ddl: return "ddl";
    case kind::copy: return "copy";
    case kind::begin: return "begin";
    case kind::commit: return "commit";
    case kind::rollback: return "rollback";
    case kind::set: return "set";
    case kind::show: return "show";
    case kind::listen: return "listen";
    case kind::other: return "other";
    case kind::empty: return "empty";
    }
    return "other";
}

const char* pin_name(pin p)
{
    switch (p)
    {
    case pin::none: return "none";
    case pin::temp_table: return "temp_table";
    case pin::advisory_lock: return "advisory_lock";
    case pin::with_hold: return "with_hold";
    case pin::load: return "load";
    case pin::set_role: return "set_role";
    case pin::listen: return "listen";
    case pin::prepare_sql: return "prepare_sql";
    case pin::lock_tables: return "lock_tables";
    case pin::user_variable: return "user_variable";
    case pin::found_rows: return "found_rows";
    }
    return "none";
}

namespace
{

using namespace lex;

// ---- Normalising ----

struct string_sink
{
    std::string& out;
    void put(std::string_view s) { out.append(s); }
    void put(char c) { out += c; }
};

struct hash_sink
{
    xxhash::xxh64_state h;
    void put(std::string_view s) { h.update(s.data(), s.size()); }
    void put(char c) { h.update(&c, 1); }
};

// Words after which a parenthesis keeps its space, since they are no function's name.
bool spaced_before_paren(std::string_view text, const tok& t)
{
    static constexpr std::string_view paren_words[] = {"in", "values", "as", "exists", "any", "all", "from", "join",
                                                       "using", "over", "on", "and", "or", "not", "select", "where",
                                                       "into", "table", "with", "returning", "set", "then", "else",
                                                       "when", "union", "lateral", "by"};
    for (const std::string_view kw : paren_words)
        if (is(text, t, kw))
            return true;
    return false;
}

inline bool literal(tk k) { return k == tk::string || k == tk::number || k == tk::param; }

// Writes the normalised text of `text` into a sink: literals as placeholders, words lower-cased, one space between
// tokens where one belongs, comments dropped, a list of literals after IN one placeholder, and VALUES rows after the
// first that hold only literals dropped.
template <class Sink>
class normaliser
{
public:
    normaliser(std::string_view text, dialect d, Sink& sink) : m_t(text), m_d(d), m_s(sink)
    {
        // Placeholders for literals are numbered after the highest $n the text has, as pg_stat_statements numbers.
        if (d == dialect::postgres && text.find('$') != std::string_view::npos)
        {
            lexer l(text, d);
            tok t;
            while (l.next(t))
                if (t.k == tk::param)
                {
                    uint32_t n = 0;
                    for (uint32_t i = 1; i < t.len && n < 1000000; ++i)
                        n = n * 10 + static_cast<uint32_t>(m_t[t.off + i] - '0');
                    m_next = std::max(m_next, n + 1);
                }
        }
    }

    // `exec`: whether the lexer that gave `t` reads inside MySQL's /*! ... */ just after it.
    void feed(const tok& t, bool exec = false)
    {
        if (m_group)
        {
            if (literal(t.k) || t.k == tk::comma || (t.k == tk::op && m_t.substr(t.off, t.len) == "-") ||
                (t.k == tk::op && m_t.substr(t.off, t.len) == "+"))
            {
                if (literal(t.k))
                {
                    m_group_literals = true;
                    ++m_group_items;
                    m_group_only = t;
                }
                else if (t.k != tk::comma)
                    m_group_signed = true;
                return;
            }
            if (t.k == tk::rparen && m_group_literals)
            {
                if (m_group_row)
                {
                    // A further VALUES row of literals alone: dropped with its comma.
                    m_group = false;
                    m_after_row = true;
                    m_prev = tk::rparen;
                    m_have_prev = true;
                    return;
                }
                m_group = false;
                emit_raw(tk::lparen, "(");
                // One parameter alone stays itself, so normalised text normalises to itself.
                if (m_group_items == 1 && m_group_only.k == tk::param && !m_group_signed && m_d == dialect::postgres)
                    m_s.put(m_t.substr(m_group_only.off, m_group_only.len));
                else
                    placeholder();
                emit_raw(tk::rparen, ")");
                return;
            }
            fallback(t.off);
        }
        if (m_pending_comma)
        {
            m_pending_comma = false;
            if (t.k == tk::lparen)
            {
                open_group(t, true, exec);
                return;
            }
            emit_raw(tk::comma, ",");
            m_after_row = false;
        }
        if (t.k == tk::comma && m_after_row)
        {
            m_pending_comma = true;
            return;
        }
        if (t.k != tk::rparen)
            m_after_row = false;
        if (t.k == tk::lparen && m_have_prev && m_prev == tk::word && m_prev_in)
        {
            m_prev_in = false;
            open_group(t, false, exec);
            return;
        }
        if (t.k == tk::lparen && m_values_depth == m_depth && m_values_pending)
        {
            // The first VALUES row is written out; the rows after it are looked at.
            m_values_pending = false;
            m_row_depth = m_depth;
        }
        emit(t);
        if (t.k == tk::rparen && m_row_depth >= 0 && m_depth == m_row_depth)
        {
            m_after_row = true;
            m_row_depth = -1;
        }
    }

    void finish()
    {
        if (m_group)
            fallback(m_t.size());
        if (m_pending_comma)
            emit_raw(tk::comma, ",");
    }

private:
    void open_group(const tok& t, bool row, bool exec)
    {
        m_group = true;
        m_group_exec = exec;
        m_group_row = row;
        m_group_literals = false;
        m_group_items = 0;
        m_group_signed = false;
        m_group_from = t.off + t.len;
        m_group_open = t.off;
    }

    // The group was no list of literals: what was held back is written as it stands.
    void fallback(size_t upto)
    {
        m_group = false;
        if (m_group_row)
        {
            emit_raw(tk::comma, ",");
            m_after_row = false;
        }
        const tok lp{tk::lparen, static_cast<uint32_t>(m_group_open), 1};
        emit(lp);
        lexer l(m_t, m_d, m_group_from, upto, m_group_exec);
        tok t;
        while (l.next(t))
            emit(t);
    }

    void space_before(tk k, bool word_paren)
    {
        if (!m_have_prev)
            return;
        // A dot written against a MySQL variable would lengthen its name when the text is read again.
        if (k == tk::dot && (m_prev == tk::uservar || m_prev == tk::sysvar))
        {
            m_s.put(' ');
            return;
        }
        // An operator ending in : written against a :: would be read again as :: and a :.
        if (k == tk::cast && m_prev == tk::op && m_prev_colon)
        {
            m_s.put(' ');
            return;
        }
        if (k == tk::comma || k == tk::rparen || k == tk::dot || k == tk::rbracket || k == tk::semicolon || k == tk::cast)
            return;
        if (m_prev == tk::lparen || m_prev == tk::dot || m_prev == tk::cast || m_prev == tk::lbracket)
            return;
        if (k == tk::lparen && word_paren)
            return;
        if (k == tk::lbracket)
            return;
        if (m_prev_sign && (k == tk::string || k == tk::number || k == tk::param))
            return;
        m_s.put(' ');
    }

    void emit_raw(tk k, std::string_view s)
    {
        space_before(k, false);
        if (k == tk::lparen)
            ++m_depth;
        else if (k == tk::rparen && m_depth > 0)
            --m_depth;
        m_s.put(s);
        m_prev = k;
        m_have_prev = true;
        m_prev_sign = false;
    }

    void placeholder()
    {
        if (m_d == dialect::mysql)
        {
            m_s.put('?');
            return;
        }
        char b[16];
        int n = 0;
        uint32_t v = m_next++;
        char r[16];
        do
            r[n++] = static_cast<char>('0' + v % 10);
        while ((v /= 10) && n < 15);
        b[0] = '$';
        for (int i = 0; i < n; ++i)
            b[1 + i] = r[n - 1 - i];
        m_s.put(std::string_view(b, static_cast<size_t>(n + 1)));
    }

    void emit(const tok& t)
    {
        const std::string_view s = m_t.substr(t.off, t.len);
        if (t.k == tk::semicolon)
        {
            // A ; is written only once something follows it.
            m_semi = true;
            return;
        }
        if (m_semi)
        {
            m_semi = false;
            m_s.put(';');
            m_prev = tk::semicolon;
            m_values_depth = -1;
            m_values_pending = false;
        }
        const bool sign_ok = !m_have_prev || m_prev == tk::op || m_prev == tk::lparen || m_prev == tk::comma ||
                             m_prev == tk::semicolon || m_prev == tk::lbracket;
        if (t.k == tk::string || t.k == tk::number)
        {
            space_before(t.k, false);
            placeholder();
        }
        else if (t.k == tk::param && m_d == dialect::mysql)
        {
            space_before(t.k, false);
            m_s.put('?');
        }
        else if (t.k == tk::word)
        {
            space_before(t.k, false);
            for (const char c : s)
                m_s.put(lower(c));
        }
        else
        {
            space_before(t.k, t.k == tk::lparen && m_prev == tk::word && !m_prev_spaced);
            m_s.put(s);
        }
        const bool was_sign = t.k == tk::op && (s == "-" || s == "+") && sign_ok;
        if (t.k == tk::lparen)
            ++m_depth;
        else if (t.k == tk::rparen && m_depth > 0)
            --m_depth;
        if (t.k == tk::word)
        {
            m_prev_spaced = spaced_before_paren(m_t, t);
            m_prev_in = is(m_t, t, "in");
            if (is(m_t, t, "values"))
            {
                m_values_depth = m_depth;
                m_values_pending = true;
            }
        }
        else
            m_prev_in = false;
        m_prev = t.k;
        m_have_prev = true;
        m_prev_sign = was_sign;
        m_prev_colon = t.k == tk::op && !s.empty() && s.back() == ':';
    }

    std::string_view m_t;
    dialect m_d;
    Sink& m_s;
    uint32_t m_next = 1;
    tk m_prev = tk::op;
    bool m_have_prev = false;
    bool m_prev_spaced = false;
    bool m_prev_colon = false;
    bool m_group_exec = false;
    bool m_prev_in = false;
    bool m_prev_sign = false;
    bool m_semi = false;
    int m_depth = 0;
    int m_values_depth = -1;
    bool m_values_pending = false;
    int m_row_depth = -1;
    bool m_after_row = false;
    bool m_pending_comma = false;
    bool m_group = false;
    bool m_group_row = false;
    bool m_group_literals = false;
    bool m_group_signed = false;
    size_t m_group_items = 0;
    tok m_group_only{};
    size_t m_group_from = 0;
    size_t m_group_open = 0;
};

// ---- Analysing ----

// A function call that writes, locks, or answers differently each time it is called.
bool volatile_function(std::string_view text, const tok& t, dialect d)
{
    if (d == dialect::postgres)
    {
        static constexpr std::string_view volatile_prefixes[] = {"pg_advisory_", "pg_try_advisory_", "lo_",
                                                                 "uuid_generate", "pg_sleep"};
        for (const std::string_view p : volatile_prefixes)
            if (starts(text, t, p))
                return true;
        static constexpr std::string_view volatile_names[] = {"nextval", "setval", "currval", "lastval", "txid_current",
                                                              "txid_current_if_assigned", "pg_current_xact_id",
                                                              "pg_current_xact_id_if_assigned", "pg_notify", "random",
                                                              "random_normal", "setseed", "gen_random_uuid", "uuidv4",
                                                              "uuidv7", "now", "clock_timestamp", "statement_timestamp",
                                                              "transaction_timestamp", "timeofday", "set_config",
                                                              "pg_cancel_backend", "pg_terminate_backend",
                                                              "pg_reload_conf", "pg_switch_wal",
                                                              "pg_create_restore_point"};
        for (const std::string_view f : volatile_names)
            if (is(text, t, f))
                return true;
        return false;
    }
    static constexpr std::string_view mysql_volatile_names[] = {"get_lock", "release_lock", "release_all_locks",
                                                                "is_free_lock", "is_used_lock", "last_insert_id",
                                                                "rand", "uuid", "uuid_short", "now", "sysdate",
                                                                "curdate", "curtime", "current_timestamp",
                                                                "utc_timestamp", "unix_timestamp", "sleep",
                                                                "found_rows", "row_count", "connection_id", "nextval",
                                                                "lastval", "setval", "benchmark", "master_pos_wait",
                                                                "source_pos_wait", "wait_for_executed_gtid_set"};
    for (const std::string_view f : mysql_volatile_names)
        if (is(text, t, f))
            return true;
    return false;
}

bool session_advisory_lock(std::string_view text, const tok& t, dialect d)
{
    if (d == dialect::mysql)
        return is(text, t, "get_lock");
    return is(text, t, "pg_advisory_lock") || is(text, t, "pg_advisory_lock_shared") ||
           is(text, t, "pg_try_advisory_lock") || is(text, t, "pg_try_advisory_lock_shared");
}

// Words that end a FROM list's table and alias, so a comma after them lists no further table.
bool ends_from_list(std::string_view text, const tok& t)
{
    static constexpr std::string_view from_list_enders[] = {"where", "join", "inner", "left", "right", "full", "cross",
                                                            "natural", "on", "using", "group", "order", "limit",
                                                            "having", "window", "union", "intersect", "except",
                                                            "offset", "fetch", "for", "returning", "set", "values",
                                                            "select", "straight_join", "lock", "into", "procedure"};
    for (const std::string_view kw : from_list_enders)
        if (is(text, t, kw))
            return true;
    return false;
}

std::string_view unquote(std::string_view text, const tok& t)
{
    std::string_view s = text.substr(t.off, t.len);
    if (t.k == tk::ident)
    {
        if (s.starts_with("U&") || s.starts_with("u&"))
            s.remove_prefix(2);
        if (s.size() >= 2)
            s = s.substr(1, s.size() - 2);
        else
            s = {};
    }
    return s;
}

class analyser
{
public:
    analyser(std::string_view text, dialect d, statement_info& out) : m_t(text), m_d(d), m_o(out) { m_query[0] = true; }

    void feed(const tok& t)
    {
        if (t.k == tk::semicolon && m_depth == 0 && !m_body)
        {
            end_statement();
            return;
        }
        ++m_n;
        if (m_n == 1)
            ++m_o.statements;
        table_step(t);
        set_step(t);
        call_step(t);

        if (m_listen && m_n == 2)
        {
            m_o.listen_channel = unquote(m_t, t);
            m_listen = 0;
        }
        if (t.k == tk::lparen)
        {
            ++m_depth;
            if (m_depth < depth_cap)
                m_query[m_depth] = m_in_from[m_depth] = false;
            m_paren_first = true;
            shift(t);
            return;
        }
        if (t.k == tk::rparen)
        {
            if (m_depth > 0)
                --m_depth;
            m_paren_first = false;
            shift(t);
            return;
        }
        if (m_paren_first)
        {
            // A parenthesis holds a query when its first word begins one.
            m_paren_first = false;
            if (m_depth < depth_cap &&
                (is(m_t, t, "select") || is(m_t, t, "with") || is(m_t, t, "values") || is(m_t, t, "table")))
                m_query[m_depth] = true;
        }
        if (t.k == tk::word)
            word(t);
        else if (t.k == tk::uservar && (prev_is("into") || m_prev.k == tk::comma))
        {
            // SELECT ... INTO @a, @b assigns user variables.
            if (prev_is("into") || m_into_vars)
            {
                m_into_vars = true;
                pin_once(pin::user_variable);
            }
        }
        else if (t.k == tk::op && m_have_prev && m_prev.k == tk::uservar && m_t.substr(t.off, t.len) == ":=")
            pin_once(pin::user_variable);
        if (t.k != tk::uservar && t.k != tk::comma)
            m_into_vars = false;
        shift(t);
    }

    void finish(const lexer& l)
    {
        end_statement();
        if (m_o.first == kind::empty && m_o.statements > 0)
            m_o.first = kind::other;
        m_o.read_only_candidate = m_o.statements == 1 && m_o.first == kind::select && !m_o.for_update && !m_writes;
        m_o.hint = l.hint();
        // A comment of key='value' pairs at the very end, as sqlcommenter appends it.
        const std::string_view last = l.last_comment();
        if (!last.empty() && last.find("='") != std::string_view::npos)
        {
            std::string_view after = m_t.substr(std::min(m_t.size(), l.last_comment_end()));
            while (!after.empty() && (space(static_cast<unsigned char>(after.front())) || after.front() == ';'))
                after.remove_prefix(1);
            if (after.empty())
                m_o.sqlcommenter = last;
        }
    }

private:
    static constexpr int depth_cap = 256;

    enum class table_mode : uint8_t
    {
        none,
        one,         // JOIN, TRUNCATE, LOCK, TABLE: one table, a parenthesis after the name makes it a function
        list,        // FROM, UPDATE, LOCK TABLES: tables separated by commas
        into,        // INTO, COPY: one table, a parenthesis after it its columns
    };

    enum class set_state : uint8_t { none, start, name, value, reset, reset_name, discard, skip };

    void pin_once(pin p)
    {
        if (m_o.pins == pin::none)
            m_o.pins = p;
    }

    void shift(const tok& t)
    {
        m_prev2 = m_prev;
        m_prev = t;
        m_have_prev2 = m_have_prev;
        m_have_prev = true;
    }

    bool prev_is(std::string_view kw) const { return m_have_prev && is(m_t, m_prev, kw); }
    bool prev2_is(std::string_view kw) const { return m_have_prev2 && is(m_t, m_prev2, kw); }

    void end_statement()
    {
        if (m_ref_parts > 0)
            finish_ref(false);
        set_flush();
        m_set = set_state::none;
        m_table = table_mode::none;
        m_n = 0;
        m_word = 0;
        m_depth = 0;
        m_query[0] = true;
        m_in_from[0] = false;
        m_paren_first = false;
        m_have_prev = m_have_prev2 = false;
        m_first_word = {};
        m_create = m_declare = m_lock = m_prepare = m_begin = m_start = m_with = false;
        m_listen = 0;
        m_maybe_call = {};
        m_into_vars = false;
    }

    kind first_kind(const tok& t) const
    {
        static constexpr struct
        {
            std::string_view w;
            kind k;
        } map[] = {
            {"select", kind::select}, {"values", kind::select}, {"table", kind::select}, {"with", kind::select},
            {"insert", kind::insert}, {"replace", kind::insert}, {"update", kind::update}, {"merge", kind::update},
            {"delete", kind::remove}, {"create", kind::ddl}, {"alter", kind::ddl}, {"drop", kind::ddl},
            {"truncate", kind::ddl}, {"comment", kind::ddl}, {"grant", kind::ddl}, {"revoke", kind::ddl},
            {"rename", kind::ddl}, {"reindex", kind::ddl}, {"cluster", kind::ddl}, {"vacuum", kind::ddl},
            {"analyze", kind::ddl}, {"optimize", kind::ddl}, {"refresh", kind::ddl}, {"security", kind::ddl},
            {"import", kind::ddl}, {"copy", kind::copy}, {"begin", kind::begin}, {"start", kind::begin},
            {"commit", kind::commit}, {"end", kind::commit}, {"rollback", kind::rollback}, {"abort", kind::rollback},
            {"set", kind::set}, {"reset", kind::set}, {"use", kind::set}, {"show", kind::show},
            {"describe", kind::show}, {"desc", kind::show}, {"listen", kind::listen}, {"unlisten", kind::listen},
        };
        for (const auto& m : map)
            if (is(m_t, t, m.w))
                return m.k;
        return kind::other;
    }

    // The first statement's kind, changed by what its later words say.
    void set_first(kind k)
    {
        if (m_o.statements == 1)
            m_o.first = k;
    }

    void word(const tok& t)
    {
        ++m_word;
        if (m_word == 1)
            lead_word(t);
        else
            later_word(t);

        if (is(m_t, t, "current_timestamp") || is(m_t, t, "current_time") || is(m_t, t, "current_date") ||
            is(m_t, t, "localtime") || is(m_t, t, "localtimestamp"))
            m_o.has_volatile_call = true;
        else if (volatile_function(m_t, t, m_d))
            m_maybe_call = t;

        // DML anywhere, a modifying CTE among it; the words of FOR UPDATE, ON UPDATE and ON DELETE are not.
        if ((is(m_t, t, "insert") || is(m_t, t, "update") || is(m_t, t, "delete") || is(m_t, t, "merge")) &&
            !prev_is("for") && !prev_is("key") && !prev_is("on") && !prev_is("do") && !prev_is("before") &&
            !prev_is("after") && !prev_is("of") && !prev_is("instead") && !prev_is("or"))
            m_writes = true;

        if (prev_is("for") && (is(m_t, t, "update") || is(m_t, t, "share") || is(m_t, t, "no") || is(m_t, t, "key")))
            m_o.for_update = true;
        if (is(m_t, t, "share") && prev_is("in") && prev2_is("lock"))
            m_o.for_update = true;
        if (is(m_t, t, "sql_calc_found_rows"))
            pin_once(pin::found_rows);
        if (is(m_t, t, "hold") && prev_is("with") && m_declare)
            pin_once(pin::with_hold);
        if (m_create && (is(m_t, t, "temp") || is(m_t, t, "temporary")) &&
            (prev_is("create") || prev_is("global") || prev_is("local") || prev_is("replace")))
            pin_once(pin::temp_table);
        if ((is(m_t, t, "temp") || is(m_t, t, "temporary")) && prev_is("into"))
            pin_once(pin::temp_table);
        // A routine's body holds semicolons of its own: the rest of the text is one statement.
        if (is(m_t, t, "atomic") && prev_is("begin"))
            m_body = true;
        if (m_d == dialect::mysql && m_create && m_word <= 6 &&
            (is(m_t, t, "procedure") || is(m_t, t, "function") || is(m_t, t, "trigger") || is(m_t, t, "event")))
            m_body = true;
        // MariaDB's NEXT VALUE FOR seq.
        if (is(m_t, t, "for") && prev_is("value") && prev2_is("next"))
            m_o.has_volatile_call = true;
        if (is(m_t, t, "outfile") || is(m_t, t, "dumpfile"))
            m_writes = true;
    }

    void lead_word(const tok& t)
    {
        m_first_word = t;
        set_first(first_kind(t));
        m_create = is(m_t, t, "create");
        m_declare = is(m_t, t, "declare");
        m_with = is(m_t, t, "with");
        m_begin = is(m_t, t, "begin") || is(m_t, t, "start");
        m_start = is(m_t, t, "start");
        m_prepare = is(m_t, t, "prepare");
        m_lock = is(m_t, t, "lock");
        if (is(m_t, t, "replace"))
            m_writes = true;
        if (is(m_t, t, "load") && m_d == dialect::postgres)
            pin_once(pin::load);
        if (is(m_t, t, "listen"))
        {
            m_listen = 1;
            pin_once(pin::listen);
        }
        else if (is(m_t, t, "unlisten"))
            m_listen = 2;
        if (is(m_t, t, "set"))
            m_set = set_state::start;
        else if (is(m_t, t, "reset"))
            m_set = set_state::reset;
        else if (is(m_t, t, "discard") && m_d == dialect::postgres)
            m_set = set_state::discard;
        if (is(m_t, t, "update"))
        {
            m_table = table_mode::list;
            m_in_from[0] = true;
        }
        else if (is(m_t, t, "copy"))
            m_table = table_mode::into;
        else if (is(m_t, t, "truncate") || is(m_t, t, "table") || (m_lock && m_d == dialect::postgres))
            m_table = table_mode::one;
    }

    void later_word(const tok& t)
    {
        if (m_word == 2)
        {
            if (m_lock && m_d == dialect::mysql && (is(m_t, t, "tables") || is(m_t, t, "table")))
            {
                pin_once(pin::lock_tables);
                m_table = table_mode::list;
                m_in_from[0] = true;
            }
            if (m_prepare && !is(m_t, t, "transaction"))
                pin_once(pin::prepare_sql);
            // START names a transaction only as START TRANSACTION; ROLLBACK TO and COMMIT PREPARED end none.
            if (m_start && !is(m_t, t, "transaction"))
                set_first(kind::other);
            if (is(m_first_word, "rollback") && (is(m_t, t, "to") || is(m_t, t, "prepared")))
                set_first(kind::other);
            if (is(m_first_word, "commit") && is(m_t, t, "prepared"))
                set_first(kind::other);
            if (is(m_first_word, "begin") && is(m_t, t, "atomic"))
                m_begin = false;
        }
        if (m_begin && is(m_t, t, "only") && prev_is("read"))
            m_o.begin_read_only = true;
        // WITH ... is the kind of its statement at depth 0 after the common table expressions.
        if (m_with && m_depth == 0 &&
            (is(m_t, t, "select") || is(m_t, t, "insert") || is(m_t, t, "update") || is(m_t, t, "delete") ||
             is(m_t, t, "merge")))
        {
            set_first(first_kind(t));
            m_with = false;
        }
        // Tables after FROM and JOIN in a query (not IS DISTINCT FROM, not EXTRACT(x FROM y)), and after INTO.
        const bool in_query = m_depth < depth_cap && m_query[m_depth];
        if ((is(m_t, t, "from") || is(m_t, t, "join") || is(m_t, t, "straight_join")) && in_query &&
            !prev_is("distinct"))
        {
            m_table = is(m_t, t, "from") ? table_mode::list : table_mode::one;
            if (is(m_t, t, "from"))
                m_in_from[m_depth] = true;
        }
        else if (is(m_t, t, "into"))
        {
            m_table = table_mode::into;
            // Postgres' SELECT ... INTO makes a table.
            if (m_d == dialect::postgres && m_o.statements == 1 && m_o.first == kind::select && !m_with)
                m_writes = true;
        }
    }

    bool is(const tok& t, std::string_view kw) const { return t.len && socketley::sql::is(m_t, t, kw); }
    bool is(std::string_view, const tok& t, std::string_view kw) const { return socketley::sql::is(m_t, t, kw); }

    // ---- Calls ----

    // A volatile function's name followed by its parenthesis is a call.
    void call_step(const tok& t)
    {
        if (!m_maybe_call.len)
            return;
        if (t.k == tk::lparen)
        {
            m_o.has_volatile_call = true;
            if (session_advisory_lock(m_t, m_maybe_call, m_d))
                pin_once(pin::advisory_lock);
        }
        m_maybe_call = {};
    }

    // ---- Tables ----

    void add_table(std::string_view schema, std::string_view name)
    {
        if (name.empty())
            return;
        for (size_t i = 0; i < m_o.table_count; ++i)
            if (m_o.tables[i].schema == schema && m_o.tables[i].name == name)
                return;
        if (m_o.table_count < max_tables)
            m_o.tables[m_o.table_count++] = {schema, name};
    }

    void finish_ref(bool call)
    {
        if (!call)
            add_table(m_ref_parts >= 2 ? m_ref[m_ref_parts - 2] : std::string_view(), m_ref[m_ref_parts - 1]);
        m_ref_parts = 0;
        m_ref_dot = false;
        m_table = table_mode::none;
    }

    void table_step(const tok& t)
    {
        if (m_ref_parts > 0)
        {
            if (t.k == tk::dot && !m_ref_dot)
            {
                m_ref_dot = true;
                return;
            }
            if (m_ref_dot && (t.k == tk::word || t.k == tk::ident))
            {
                m_ref_dot = false;
                if (m_ref_parts == 3)
                {
                    m_ref[0] = m_ref[1];
                    m_ref[1] = m_ref[2];
                    m_ref_parts = 2;
                }
                m_ref[m_ref_parts++] = unquote(m_t, t);
                return;
            }
            finish_ref(t.k == tk::lparen && m_ref_mode != table_mode::into);
        }
        // In a FROM clause (or UPDATE's, LOCK TABLES') a comma at its depth brings the next table.
        if (m_depth < depth_cap && m_in_from[m_depth])
        {
            if (t.k == tk::comma)
            {
                m_table = table_mode::list;
                return;
            }
            if (t.k == tk::word && ends_from_list(m_t, t) && !is(t, "join") && !is(t, "on") && !is(t, "using") &&
                !is(t, "inner") && !is(t, "left") && !is(t, "right") && !is(t, "full") && !is(t, "cross") &&
                !is(t, "natural") && !is(t, "straight_join"))
                m_in_from[m_depth] = false;
        }
        if (m_table == table_mode::none)
            return;
        if (t.k == tk::word)
        {
            // Words between the keyword and the table: FROM ONLY t, JOIN LATERAL, TRUNCATE TABLE t, INTO TEMP t.
            static constexpr std::string_view before_table_words[] = {"only", "lateral", "table", "temp", "temporary",
                                                                      "unlogged", "low_priority", "ignore", "quick",
                                                                      "delayed", "high_priority", "tables", "if",
                                                                      "exists", "not"};
            for (const std::string_view skip : before_table_words)
                if (is(t, skip))
                    return;
            if (is(t, "outfile") || is(t, "dumpfile") || is(t, "select") || is(t, "with") || is(t, "values") ||
                is(t, "set") || is(t, "stdin") || is(t, "stdout"))
            {
                m_table = table_mode::none;
                return;
            }
        }
        if (t.k == tk::word || t.k == tk::ident)
        {
            m_ref_mode = m_table;
            m_ref[0] = unquote(m_t, t);
            m_ref_parts = 1;
            m_ref_dot = false;
            return;
        }
        // A subquery, a variable or anything else: no table here.
        m_table = table_mode::none;
    }

    // ---- SET and RESET ----

    void record(std::string_view name, std::string_view value, bool reset, bool all)
    {
        if (m_o.set_count < max_sets)
            m_o.sets[m_o.set_count++] = {name, value, reset, all};
    }

    std::string_view set_name() const
    {
        if (!m_set_alias.empty())
            return m_set_alias;
        return trim(m_t.substr(m_name_from, m_name_to - m_name_from));
    }

    void set_flush()
    {
        if (m_set == set_state::value && !m_user_assign)
            record(set_name(), trim(m_t.substr(m_value_from, m_value_to - m_value_from)), false, false);
        else if (m_set == set_state::reset_name)
            record(set_name(), {}, true, false);
        m_set_alias = {};
        m_user_assign = false;
        m_session_word = false;
        m_value_skip = {};
    }

    void begin_value(size_t from, std::string_view skip = {})
    {
        m_set = set_state::value;
        m_value_from = m_value_to = from;
        m_value_skip = skip;
    }

    void set_step(const tok& t)
    {
        switch (m_set)
        {
        case set_state::none:
        case set_state::skip:
            return;
        case set_state::discard:
            if (is(t, "all"))
                record({}, {}, true, true);
            m_set = set_state::skip;
            return;
        case set_state::reset:
            if (is(t, "all"))
            {
                record({}, {}, true, true);
                m_set = set_state::skip;
                return;
            }
            m_set_alias = is(t, "session") ? "session_authorization" : std::string_view();
            m_name_from = t.off;
            m_name_to = t.off + t.len;
            m_set = set_state::reset_name;
            return;
        case set_state::reset_name:
            if (m_set_alias.empty() && (t.k == tk::dot || t.k == tk::word || t.k == tk::ident))
                m_name_to = t.off + t.len;
            return;
        case set_state::start:
            set_scope(t);
            return;
        case set_state::name:
        {
            const std::string_view s = m_t.substr(t.off, t.len);
            if ((t.k == tk::op && (s == "=" || s == ":=")) || (m_d == dialect::postgres && is(t, "to")))
            {
                begin_value(t.off + t.len);
                return;
            }
            if (m_d == dialect::postgres && is(t, "from"))
            {
                m_set = set_state::skip;   // SET x FROM CURRENT
                return;
            }
            m_name_to = t.off + t.len;
            return;
        }
        case set_state::value:
            if (m_value_from == m_value_to && !m_value_skip.empty() && is(t, m_value_skip))
            {
                // SET TIME ZONE x, SET CHARACTER SET x: the second word belongs to the name.
                m_value_from = m_value_to = t.off + t.len;
                m_value_skip = {};
                return;
            }
            if (t.k == tk::comma && m_d == dialect::mysql && m_depth == 0)
            {
                // The next assignment of the same SET.
                set_flush();
                m_set = set_state::start;
                return;
            }
            if (m_value_from == m_value_to)
                m_value_from = t.off;
            m_value_to = t.off + t.len;
            return;
        }
    }

    void set_scope(const tok& t)
    {
        if (t.k == tk::word)
        {
            if (is(t, "session") || (is(t, "local") && m_d == dialect::mysql))
            {
                m_session_word = true;
                return;
            }
            if (is(t, "local") || is(t, "global") || is(t, "persist") || is(t, "persist_only") ||
                is(t, "constraints") || is(t, "password") || is(t, "default") || is(t, "statement") ||
                is(t, "characteristics") || is(t, "seed") || (is(t, "transaction") && !m_session_word))
            {
                m_set = set_state::skip;
                return;
            }
            if (is(t, "role") || is(t, "authorization"))
            {
                pin_once(pin::set_role);
                m_set = set_state::skip;
                return;
            }
            if (is(t, "transaction"))
            {
                m_set_alias = "transaction";
                begin_value(t.off + t.len);
                return;
            }
            if (m_d == dialect::postgres && (is(t, "time") || is(t, "schema") || is(t, "names")))
            {
                m_set_alias = is(t, "time") ? "timezone" : is(t, "schema") ? "search_path" : "client_encoding";
                begin_value(t.off + t.len, is(t, "time") ? "zone" : "");
                return;
            }
            if (m_d == dialect::mysql && (is(t, "names") || is(t, "character") || is(t, "charset")))
            {
                m_set_alias = is(t, "names") ? "names" : "character_set_client";
                begin_value(t.off + t.len, is(t, "character") ? "set" : "");
                return;
            }
        }
        if (t.k == tk::uservar)
        {
            // A user variable: the connection is pinned, and its value is passed over to the next assignment.
            pin_once(pin::user_variable);
            m_user_assign = true;
            m_name_from = m_name_to = t.off;
            m_set = set_state::name;
            return;
        }
        if (t.k == tk::sysvar)
        {
            // @@session.x, @@local.x and @@x are the session's; @@global.x and @@persist.x are not.
            std::string_view v = m_t.substr(t.off + 2, t.len - 2);
            const auto has = [&](std::string_view p) {
                if (v.size() <= p.size())
                    return false;
                for (size_t i = 0; i < p.size(); ++i)
                    if (lower(v[i]) != p[i])
                        return false;
                return true;
            };
            if (has("global.") || has("persist.") || has("persist_only."))
            {
                m_set = set_state::skip;
                return;
            }
            size_t skip = 2;
            if (has("session."))
                skip += 8;
            else if (has("local."))
                skip += 6;
            m_name_from = t.off + skip;
            m_name_to = t.off + t.len;
            m_set = set_state::name;
            return;
        }
        if (t.k == tk::word || t.k == tk::ident)
        {
            m_name_from = t.off;
            m_name_to = t.off + t.len;
            m_set = set_state::name;
            return;
        }
        m_set = set_state::skip;
    }

    std::string_view m_t;
    dialect m_d;
    statement_info& m_o;

    size_t m_n = 0;      // tokens of the statement
    size_t m_word = 0;   // words of the statement
    int m_depth = 0;
    bool m_query[depth_cap] = {};
    bool m_paren_first = false;
    bool m_body = false;
    tok m_prev{}, m_prev2{}, m_first_word{};
    bool m_have_prev = false, m_have_prev2 = false;
    bool m_writes = false;
    bool m_create = false, m_declare = false, m_lock = false, m_prepare = false, m_begin = false, m_start = false;
    bool m_with = false;
    int m_listen = 0;
    bool m_into_vars = false;
    tok m_maybe_call{};

    table_mode m_table = table_mode::none;
    table_mode m_ref_mode = table_mode::none;
    std::string_view m_ref[3];
    int m_ref_parts = 0;
    bool m_ref_dot = false;
    bool m_in_from[depth_cap] = {};

    set_state m_set = set_state::none;
    size_t m_name_from = 0, m_name_to = 0;
    std::string_view m_set_alias;
    size_t m_value_from = 0, m_value_to = 0;
    std::string_view m_value_skip;
    bool m_session_word = false;
    bool m_user_assign = false;
};


// ---- The plan key ----

// Writes plan_text for a Postgres statement, token by token (see sql_lex.h).
class plan_keyer
{
public:
    plan_keyer(std::string_view text, plan_text& out) : m_t(text), m_o(out)
    {
        m_o.key.clear();
        m_o.classes.clear();
        m_o.usable = true;
    }

    void feed(const tok& t)
    {
        if (!m_o.usable)
            return;
        if (m_ended || t.k == tk::param || t.k == tk::uservar || t.k == tk::sysvar || m_o.key.size() > plan_text::max_key)
        {
            m_o.usable = false;
            return;
        }
        if (t.k == tk::semicolon)
        {
            m_ended = true;
            return;
        }
        if (m_minus)
        {
            // A minus sign before a number is the number's, as Postgres' grammar folds it into the constant.
            m_minus = false;
            if (t.k == tk::number && lift(t, true))
                return;
            put_token(tk::op, "-");
            after(tk::op, "-");
        }
        if ((t.k == tk::number || t.k == tk::string) && m_value && liftable() && lift(t, false))
            return;
        const std::string_view s = m_t.substr(t.off, t.len);
        if (t.k == tk::op && s == "-" && m_value && liftable())
        {
            m_minus = true;
            return;
        }
        // Two strings in a row are one constant in Postgres (written on two lines): left to the parser.
        if (t.k == tk::string && m_prev == tk::string)
        {
            m_o.usable = false;
            return;
        }
        put_token(t.k, s);
        after(t.k, s);
    }

    void finish()
    {
        if (m_minus)
            put_token(tk::op, "-");
        if (m_o.key.empty())
            m_o.usable = false;
    }

private:
    // Inside a typmod, an ORDER BY / GROUP BY / PARTITION BY list or DISTINCT ON's parentheses: nothing is lifted.
    bool closed() const { return m_typmod >= 0 || m_zone >= 0; }
    // But a function's argument in an ORDER BY item is a value: the item is no bare constant, which would be a position.
    bool liftable() const
    {
        return !closed() || (m_typmod < 0 && m_order && !m_distinct && m_depth > m_zone && m_depth < 64 && (m_calls >> m_depth & 1u));
    }

    void put_token(tk k, std::string_view s)
    {
        if (!m_o.key.empty())
            m_o.key += ' ';
        if (k == tk::word)
            for (const char c : s)
                m_o.key += lower(c);
        else
            m_o.key.append(s);
    }

    bool lift(const tok& t, bool negative)
    {
        const std::string_view s = m_t.substr(t.off, t.len);
        char cls = 's';
        if (t.k == tk::number)
        {
            // Digits, at most one point, an exponent: Postgres' integer and numeric constants; 0x.., 1_000 stay.
            size_t i = 0, digits = 0;
            bool point = false, exp = false;
            for (; i < s.size(); ++i)
            {
                const char c = s[i];
                if (digit(static_cast<unsigned char>(c)))
                    ++digits;
                else if (c == '.' && !point && !exp)
                    point = true;
                else if ((c | 0x20) == 'e' && !exp && digits)
                {
                    exp = true;
                    if (i + 1 < s.size() && (s[i + 1] == '+' || s[i + 1] == '-'))
                        ++i;
                    if (i + 1 >= s.size())
                        return false;
                }
                else
                    return false;
            }
            if (!digits)
                return false;
            if (point || exp)
                cls = 'n';
            else
            {
                size_t z = 0;
                while (z + 1 < s.size() && s[z] == '0')
                    ++z;
                const std::string_view d = s.substr(z);
                uint64_t v = 0;
                if (d.size() > 19)
                    cls = 'n';
                else
                {
                    for (const char c : d)
                        v = v * 10 + static_cast<uint64_t>(c - '0');
                    if (v <= 2147483647ull + (negative ? 1 : 0))
                        cls = 'i';
                    else if (d.size() < 19 || v <= 9223372036854775807ull + (negative ? 1 : 0))
                        cls = 'l';
                    else
                        cls = 'n';
                }
            }
        }
        else
        {
            // A plain '...' alone: a prefix (E, U&, B, X, N) or dollar quotes stay, and so does any backslash, whose
            // meaning standard_conforming_strings decides.
            if (s.size() < 2 || s.front() != '\'' || s.back() != '\'' || s.find('\\') != std::string_view::npos)
                return false;
        }
        if (m_o.classes.size() >= plan_text::max_values)
            return false;
        const size_t n = m_o.classes.size();
        if (n == m_o.values.size())
            m_o.values.emplace_back();
        std::string& v = m_o.values[n];
        v.clear();
        if (t.k == tk::number)
        {
            if (negative)
                v += '-';
            v.append(s);
        }
        else
            for (size_t i = 1; i + 1 < s.size(); ++i)
            {
                v += s[i];
                if (s[i] == '\'')
                    ++i;   // '' is one quote
            }
        m_o.classes += cls;
        if (!m_o.key.empty())
            m_o.key += ' ';
        m_o.key += '$';
        m_o.key += std::to_string(n + 1);
        m_prev = t.k;
        m_value = false;
        m_type = 0;
        return true;
    }

    // The state after token `k` was written: whether a value may stand next, and the places nothing is lifted in.
    void after(tk k, std::string_view s)
    {
        m_prev = k;
        // A quoted name before a parenthesis is a function's; a word is, unless it is one of the grammar's.
        const bool fn = std::exchange(m_fn, k == tk::ident);
        const int type = m_type;
        m_type = 0;
        switch (k)
        {
        case tk::lparen:
            ++m_depth;
            if (m_depth < 64)
                m_calls = (m_calls & ~(uint64_t{1} << m_depth)) | (uint64_t{fn} << m_depth);
            if (type >= 2 && m_typmod < 0)   // a type's word before it; AS ( is a CTE's body
                m_typmod = m_depth;
            if (m_distinct_on && m_zone < 0)
            {
                m_zone = m_depth;
                m_order = false;
            }
            m_distinct_on = false;
            m_value = true;
            return;
        case tk::rparen:
            --m_depth;
            if (m_typmod > m_depth)
                m_typmod = -1;
            if (m_zone > m_depth)
                m_zone = -1;
            m_value = false;
            return;
        case tk::comma:
            m_value = true;
            return;
        case tk::cast:
            m_type = 1;
            m_value = false;
            return;
        case tk::op:
            m_value = true;
            return;
        case tk::ident:
        case tk::dot:
            // A type's name goes on over a schema and a quoted name.
            m_type = type ? type + 1 : 0;
            m_value = false;
            return;
        case tk::lbracket:
        case tk::rbracket:
            m_type = type;
            m_value = false;
            return;
        case tk::word:
            break;
        default:
            m_value = false;
            return;
        }
        const tok w{tk::word, static_cast<uint32_t>(s.data() - m_t.data()), static_cast<uint32_t>(s.size())};
        const auto kw = [&](std::string_view x) { return is(m_t, w, x); };
        m_value = kw("and") || kw("or") || kw("not") || kw("when") || kw("then") || kw("else") || kw("between") ||
                  kw("like") || kw("ilike") || kw("select") || kw("where");
        // A clause's word ends an ORDER BY or GROUP BY list at its own depth.
        if (m_zone >= 0 && m_zone == m_depth &&
            (kw("limit") || kw("offset") || kw("fetch") || kw("for") || kw("having") || kw("window") || kw("union") ||
             kw("intersect") || kw("except") || kw("returning") || kw("on") || kw("from") || kw("where") ||
             kw("into")))
            m_zone = -1;
        if (kw("by") && m_by_ok && m_zone < 0)
        {
            m_zone = m_depth;
            m_order = m_by_order;
        }
        m_by_order = kw("order");
        m_by_ok = m_by_order || kw("group") || kw("partition");
        // Only an ORDER BY list asks whether a parenthesis is a call's.
        if (m_order && m_zone >= 0 && !m_value)
            m_fn = !(kw("by") || kw("in") || kw("exists") || kw("any") || kw("some") || kw("all") || kw("array") ||
                     kw("values") || kw("over") || kw("filter") || kw("within") || kw("lateral") || kw("as") ||
                     kw("using") || kw("on") || kw("from") || kw("is") || kw("distinct") || kw("case"));
        m_distinct_on = m_after_distinct && kw("on");
        m_after_distinct = kw("distinct");
        m_distinct = m_distinct || m_after_distinct;
        // After AS (CAST's) or ::, the words of a type's name, up to the four of `timestamp(3) with time zone`.
        if (kw("as"))
            m_type = 1;
        else if (type && type < 5 && !m_value && !kw("from") && !kw("where") && !kw("join") && !kw("on") &&
                 !kw("group") && !kw("order") && !kw("having") && !kw("limit") && !kw("union") && !kw("end") &&
                 !kw("returning") && !kw("set") && !kw("values") && !kw("into") && !kw("using"))
            m_type = type + 1;
    }

    std::string_view m_t;
    plan_text& m_o;
    tk m_prev{tk::semicolon};
    int m_depth{0};
    int m_typmod{-1};      // the depth inside a typmod's parentheses
    int m_zone{-1};        // the depth of an ORDER BY / GROUP BY list, or inside DISTINCT ON's parentheses
    int m_type{0};         // the words of a type's name seen after :: or AS, plus one
    bool m_value{true};    // a literal here would be a value
    bool m_minus{false};
    bool m_ended{false};
    bool m_by_ok{false}, m_distinct_on{false}, m_after_distinct{false};
    bool m_by_order{false}, m_order{false};   // the word before BY was ORDER; the zone is an ORDER BY list
    bool m_distinct{false};                   // DISTINCT seen: its ORDER BY must match its expressions as written
    bool m_fn{false};                         // the token before a parenthesis names a function
    uint64_t m_calls{0};                      // per depth below 64: its parenthesis is a function call's
};

struct tee_sink
{
    hash_sink& h;
    std::string* s;
    void put(std::string_view v)
    {
        h.put(v);
        if (s)
            s->append(v);
    }
    void put(char c)
    {
        h.put(c);
        if (s)
            *s += c;
    }
};
}   // namespace

bool analyze(std::string_view text, dialect d, statement_info& out)
{
    return analyze(text, d, out, nullptr, nullptr);
}

bool analyze(std::string_view text, dialect d, statement_info& out, std::string* normalized, plan_text* plan)
{
    out = statement_info{};
    if (plan)
        plan->usable = false;
    if (normalized)
        normalized->clear();
    if (d == dialect::postgres && text.find('\0') != std::string_view::npos)
        return false;
    if (text.size() > max_lex_bytes)
    {
        out.unanalysed = true;
        out.first = kind::other;
        out.statements = 1;
        return true;
    }
    lexer l(text, d);
    analyser a(text, d, out);
    hash_sink h;
    tee_sink ts{h, normalized};
    normaliser<tee_sink> n(text, d, ts);
    if (normalized)
        normalized->reserve(text.size());
    if (plan && d == dialect::postgres)
    {
        plan_keyer k(text, *plan);
        tok t;
        while (l.next(t))
        {
            a.feed(t);
            n.feed(t, l.in_exec());
            k.feed(t);
        }
        k.finish();
    }
    else
    {
        tok t;
        while (l.next(t))
        {
            a.feed(t);
            n.feed(t, l.in_exec());
        }
    }
    n.finish();
    a.finish(l);
    if (l.too_deep())
    {
        out.unanalysed = true;
        out.fingerprint = 0;
        if (plan)
            plan->usable = false;
        return true;
    }
    out.fingerprint = h.h.digest();
    return true;
}

std::string normalize(std::string_view text, dialect d)
{
    std::string out;
    out.reserve(text.size());
    string_sink s{out};
    normaliser<string_sink> n(text, d, s);
    lexer l(text, d);
    tok t;
    while (l.next(t))
        n.feed(t, l.in_exec());
    n.finish();
    return out;
}

uint64_t fingerprint(std::string_view text, dialect d)
{
    hash_sink h;
    normaliser<hash_sink> n(text, d, h);
    lexer l(text, d);
    tok t;
    while (l.next(t))
        n.feed(t, l.in_exec());
    n.finish();
    return h.h.digest();
}

}   // namespace socketley::sql
