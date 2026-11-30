#include "sql_rules.h"

#include <cctype>
#include <cstdlib>

#include "../../shared/sql/sql_lex.h"
#include "../../shared/util/duration_parse.h"

namespace socketley::sql
{

namespace
{

std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return o;
}

// The next word of `line`, a quoted value kept whole with its quotes.
std::string_view next_word(std::string_view& line)
{
    size_t i = 0;
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t'))
        ++i;
    line.remove_prefix(i);
    if (line.empty())
        return {};
    size_t j = 0;
    bool quoted = false;
    while (j < line.size() && (quoted || (line[j] != ' ' && line[j] != '\t')))
    {
        if (line[j] == '"')
            quoted = !quoted;
        ++j;
    }
    const std::string_view w = line.substr(0, j);
    line.remove_prefix(j);
    return w;
}

bool kind_of(std::string_view w, uint8_t& out)
{
    static constexpr std::pair<std::string_view, kind> names[] = {
        {"select", kind::select}, {"insert", kind::insert}, {"update", kind::update}, {"delete", kind::remove},
        {"ddl", kind::ddl},       {"copy", kind::copy},     {"other", kind::other},
    };
    for (const auto& [n, k] : names)
        if (w == n)
        {
            out = static_cast<uint8_t>(k);
            return true;
        }
    return false;
}

bool action(std::string_view a, verdict& v, std::string& why)
{
    if (a == "refuse" || a.starts_with("refuse="))
    {
        v.refuse = true;
        if (a.size() > 7)
        {
            std::string_view t = a.substr(7);
            if (t.size() >= 2 && t.front() == '"' && t.back() == '"')
                t = t.substr(1, t.size() - 2);
            v.text.assign(t);
        }
        return true;
    }
    if (a.starts_with("route="))
    {
        const std::string_view r = a.substr(6);
        if (r == "primary")
            v.to = route::primary;
        else if (r == "replica")
            v.to = route::replica;
        else if (r.starts_with("shard:"))
        {
            char* end = nullptr;
            const std::string n(r.substr(6));
            v.shard = static_cast<uint32_t>(std::strtoul(n.c_str(), &end, 10));
            if (n.empty() || *end)
            {
                why = "route=shard:<n> takes a number";
                return false;
            }
            v.to = route::shard;
        }
        else
        {
            why = "route= takes primary, replica or shard:<n>";
            return false;
        }
        return true;
    }
    if (a.starts_with("timeout="))
    {
        uint64_t secs = 0;
        const std::string_view t = a.substr(8);
        if (t.size() > 2 && t.ends_with("ms"))
        {
            char* end = nullptr;
            const std::string n(t.substr(0, t.size() - 2));
            const unsigned long ms = std::strtoul(n.c_str(), &end, 10);
            if (*end || ms == 0 || ms > 86400000ul)
            {
                why = "timeout= takes a duration such as 500ms or 5m";
                return false;
            }
            v.timeout_ms = static_cast<uint32_t>(ms);
            return true;
        }
        if (parse_duration_seconds(t, 86400, secs) != duration_parse::ok || secs == 0)
        {
            why = "timeout= takes a duration such as 500ms or 5m";
            return false;
        }
        v.timeout_ms = static_cast<uint32_t>(secs * 1000);
        return true;
    }
    if (a.starts_with("log="))
    {
        const std::string_view l = a.substr(4);
        if (l == "slow")
            v.log = log_level::slow;
        else if (l == "all")
            v.log = log_level::all;
        else if (l == "none")
            v.log = log_level::none;
        else if (l == "full")
            v.log = log_level::full;
        else
        {
            why = "log= takes slow, all, full or none";
            return false;
        }
        return true;
    }
    why = "unknown action " + std::string(a) + " (refuse, route=, timeout=, log=)";
    return false;
}

}   // namespace

bool rules::parse(std::string_view text, std::string& why)
{
    m_rules.clear();
    m_strict = false;
    m_hook_refuse = false;
    int line_no = 0;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        ++line_no;
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        const std::string_view sel = next_word(line);
        if (sel.empty() || sel.front() == '#')
            continue;
        const auto bad = [&](std::string w) {
            why = "line " + std::to_string(line_no) + ": " + w;
            return false;
        };
        if (sel == "on_hook_error")
        {
            const std::string_view w = next_word(line);
            if (w != "pass" && w != "refuse")
                return bad("on_hook_error takes pass or refuse");
            m_hook_refuse = w == "refuse";
            continue;
        }
        if (sel == "profile")
        {
            const std::string_view p = next_word(line);
            if (p != "strict")
                return bad("profile takes strict");
            m_strict = true;
            continue;
        }
        rule r;
        r.line = line_no;
        const std::string_view arg = next_word(line);
        if (arg.empty())
            return bad(std::string(sel) + " needs what it selects");
        if (sel == "fingerprint")
        {
            char* end = nullptr;
            const std::string h(arg);
            r.fingerprint = std::strtoull(h.c_str(), &end, 16);
            if (*end)
                return bad("fingerprint takes the hexadecimal fingerprint `top` shows");
            r.by = select::fingerprint;
        }
        else if (sel == "statement")
        {
            // The normalized text whole, quoted: what `top` shows beside a fingerprint.
            std::string_view t = arg;
            if (t.size() >= 2 && t.front() == '"' && t.back() == '"')
                t = t.substr(1, t.size() - 2);
            r.by = select::statement;
            r.word.assign(t);
        }
        else if (sel == "regex")
        {
            r.by = select::regex;
            r.re = std::make_shared<socketley::regex>();
            std::string err;
            if (!r.re->compile(arg, err, socketley::regex::syntax::re2, true, true))
                return bad("regex: " + err);
        }
        else if (sel == "table")
        {
            r.by = select::table;
            r.word = lower(arg);
        }
        else if (sel == "kind")
        {
            r.by = select::kind;
            if (!kind_of(arg, r.kind))
                return bad("kind takes select, insert, update, delete, ddl, copy or other");
        }
        else if (sel == "user" || sel == "db" || sel == "app")
        {
            r.by = sel == "user" ? select::user : sel == "db" ? select::db : select::app;
            r.word.assign(arg);
        }
        else if (sel == "client")
        {
            r.by = select::client;
            if (!socketley::ip_block::parse(arg, r.block))
                return bad("client takes an address or a network, as 10.0.0.0/8");
        }
        else
            return bad("unknown selection " + std::string(sel) +
                       " (fingerprint, statement, regex, table, kind, user, db, app, client, profile)");
        bool any = false;
        for (std::string_view a = next_word(line); !a.empty(); a = next_word(line))
        {
            std::string err;
            if (!action(a, r.v, err))
                return bad(err);
            any = true;
        }
        if (!any)
            return bad("a rule needs an action");
        // A fingerprint is a hash anyone can make collide, so it may only change what is logged and how long a
        // statement may run; what is refused or where it goes is decided by the text (statement, regex).
        if (r.by == select::fingerprint && (r.v.refuse || r.v.to != route::any))
            return bad("a fingerprint rule takes only log= and timeout=; refuse or route by `statement \"<normalized "
                       "text>\"` or a regex");
        r.v.rule = line_no;
        m_rules.push_back(std::move(r));
    }
    return true;
}

bool rules::matches(const rule& r, const rule_input& in) const
{
    switch (r.by)
    {
        case select::fingerprint: return in.fingerprint == r.fingerprint;
        case select::statement:   return in.normalized == r.word;
        case select::regex:       return r.re->matches(in.text);
        case select::kind:        return in.kind == r.kind;
        case select::user:        return in.user == r.word;
        case select::db:          return in.database == r.word;
        case select::app:         return in.application == r.word;
        case select::client:      return in.client && socketley::ip_block::any_contains({r.block}, in.client);
        case select::table:
        {
            // tables is comma-separated as the lexer found them, schema-qualified or not.
            std::string_view t = in.tables;
            while (!t.empty())
            {
                const size_t c = t.find(',');
                std::string one = lower(t.substr(0, c));
                t.remove_prefix(c == std::string_view::npos ? t.size() : c + 1);
                const size_t dot = one.rfind('.');
                if (one == r.word || (dot != std::string::npos && one.substr(dot + 1) == r.word))
                    return true;
            }
            return false;
        }
    }
    return false;
}

verdict rules::judge(const rule_input& in) const
{
    if (m_strict)
        if (const std::string_view why = strict_refusal(in); !why.empty())
        {
            verdict v;
            v.refuse = true;
            v.text.assign(why);
            return v;
        }
    for (const rule& r : m_rules)
        if (matches(r, in))
            return r.v;
    return {};
}

std::string_view strict_refusal(const rule_input& in)
{
    if (in.statements > 1)
        return "more than one statement in one query is refused by the strict profile";
    const std::string t = lower(in.text);
    // Each found as a word, outside nothing finer than the text: the lexer's kind already said it is no literal-only.
    static constexpr std::pair<std::string_view, std::string_view> words[] = {
        {"pg_read_file", "pg_read_file is refused by the strict profile"},
        {"pg_read_binary_file", "pg_read_binary_file is refused by the strict profile"},
        {"lo_import", "lo_import is refused by the strict profile"},
        {"lo_export", "lo_export is refused by the strict profile"},
        {"alter system", "ALTER SYSTEM is refused by the strict profile"},
        {"create extension", "CREATE EXTENSION is refused by the strict profile"},
        {"into outfile", "INTO OUTFILE is refused by the strict profile"},
        {"into dumpfile", "INTO DUMPFILE is refused by the strict profile"},
        {"load data", "LOAD DATA is refused by the strict profile"},
        {"load_file", "LOAD_FILE is refused by the strict profile"},
    };
    for (const auto& [w, why] : words)
        if (t.find(w) != std::string::npos)
            return why;
    if (in.kind == static_cast<uint8_t>(kind::copy) && (t.find(" program ") != std::string::npos ||
                                                       t.find(" from '") != std::string::npos ||
                                                       t.find(" to '") != std::string::npos))
        return "COPY to or from a file or a program is refused by the strict profile";
    // DO blocks and LOAD, by the statement's first word.
    size_t i = 0;
    while (i < t.size() && std::isspace(static_cast<unsigned char>(t[i])))
        ++i;
    const std::string_view first = std::string_view(t).substr(i);
    if (first.starts_with("do ") || first.starts_with("do\n") || first.starts_with("do$") || first.starts_with("load "))
        return "DO and LOAD are refused by the strict profile";
    if (first.starts_with("create") && t.find(" function ") != std::string::npos &&
        (t.find("language plpythonu") != std::string::npos || t.find("language plperlu") != std::string::npos ||
         t.find("language pltclu") != std::string::npos || t.find("language c") != std::string::npos))
        return "CREATE FUNCTION in an untrusted language is refused by the strict profile";
    return {};
}

}   // namespace socketley::sql
