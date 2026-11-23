#include "path_filter.h"

#include <cctype>
#include <optional>

namespace socketley::path_filter
{

namespace
{

// A match's outcome: one that cannot succeed further along the text stops every '*' above it, and one a single '*'
// gave up at a '/' stops only up to the nearest "**".
constexpr int no = 0, yes = 1, abort_all = -1, abort_to_starstar = -2;

bool in_class(std::string_view name, unsigned char c)
{
    if (name == "alnum") return std::isalnum(c);
    if (name == "alpha") return std::isalpha(c);
    if (name == "blank") return c == ' ' || c == '\t';
    if (name == "cntrl") return std::iscntrl(c);
    if (name == "digit") return std::isdigit(c);
    if (name == "graph") return std::isgraph(c);
    if (name == "lower") return std::islower(c);
    if (name == "print") return std::isprint(c);
    if (name == "punct") return std::ispunct(c);
    if (name == "space") return std::isspace(c);
    if (name == "upper") return std::isupper(c);
    if (name == "xdigit") return std::isxdigit(c);
    return false;
}

bool known_class(std::string_view name)
{
    static constexpr std::string_view names[] = {"alnum", "alpha", "blank", "cntrl", "digit", "graph",
                                                 "lower", "print", "punct", "space", "upper", "xdigit"};
    for (const std::string_view n : names)
        if (n == name)
            return true;
    return false;
}

// Whether the class opened at `at` is closed: its first member (after '!' or '^') may be ']', a backslash quotes
// the next character, and "[:name:]" is one member.
bool class_closes(std::string_view p, size_t at)
{
    size_t i = at + 1;
    if (i < p.size() && (p[i] == '!' || p[i] == '^'))
        ++i;
    if (i < p.size() && p[i] == ']')
        ++i;
    for (; i < p.size(); ++i)
    {
        if (p[i] == '\\')
            ++i;
        else if (p[i] == '[' && i + 1 < p.size() && p[i + 1] == ':')
        {
            const size_t close = p.find(":]", i + 2);
            if (close != std::string_view::npos)
                i = close + 1;
        }
        else if (p[i] == ']')
            return true;
    }
    return false;
}

int wild(std::string_view p, size_t pi, std::string_view t, size_t ti, bool across_all)
{
    for (; pi < p.size(); ++pi, ++ti)
    {
        char pc = p[pi];
        if (ti >= t.size() && pc != '*')
            return abort_all;
        const auto tc = ti < t.size() ? static_cast<unsigned char>(t[ti]) : static_cast<unsigned char>(0);
        switch (pc)
        {
            case '\\':
                if (pi + 1 >= p.size())
                    return no;
                pc = p[++pi];
                if (tc != static_cast<unsigned char>(pc))
                    return no;
                continue;
            case '?':
                if (tc == '/' && !across_all)
                    return no;
                continue;
            case '*':
            {
                bool across = across_all;
                if (pi + 1 < p.size() && p[pi + 1] == '*')
                {
                    while (pi + 1 < p.size() && p[pi + 1] == '*')
                        ++pi;
                    across = true;
                }
                ++pi;
                if (pi >= p.size())
                    // A trailing "**" takes the rest; a trailing '*' only a rest with no '/'.
                    return across || t.find('/', ti) == std::string_view::npos ? yes : no;
                for (; ti < t.size(); ++ti)
                {
                    const int m = wild(p, pi, t, ti, across_all);
                    if (m != no)
                    {
                        if (!across || m != abort_to_starstar)
                            return m;
                    }
                    else if (!across && t[ti] == '/')
                        return abort_to_starstar;
                }
                return abort_all;
            }
            case '[':
            {
                // fnmatch takes a '[' with no ']' to close it as itself, which sync's patterns always had.
                if (across_all && !class_closes(p, pi))
                {
                    if (tc != '[')
                        return no;
                    continue;
                }
                if (++pi >= p.size())
                    return abort_all;
                bool negated = false;
                if (p[pi] == '!' || p[pi] == '^')
                {
                    negated = true;
                    if (++pi >= p.size())
                        return abort_all;
                }
                unsigned char prev = 0;
                bool matched = false;
                // The first member is one even where it is ']'.
                do
                {
                    auto c = static_cast<unsigned char>(p[pi]);
                    if (c == '\\')
                    {
                        if (++pi >= p.size())
                            return abort_all;
                        c = static_cast<unsigned char>(p[pi]);
                        if (tc == c)
                            matched = true;
                    }
                    else if (c == '-' && prev && pi + 1 < p.size() && p[pi + 1] != ']')
                    {
                        c = static_cast<unsigned char>(p[++pi]);
                        if (c == '\\')
                        {
                            if (++pi >= p.size())
                                return abort_all;
                            c = static_cast<unsigned char>(p[pi]);
                        }
                        if (tc <= c && tc >= prev)
                            matched = true;
                        c = 0;
                    }
                    else if (c == '[' && pi + 1 < p.size() && p[pi + 1] == ':')
                    {
                        const size_t close = p.find(']', pi + 2);
                        if (close == std::string_view::npos)
                            return abort_all;
                        if (close < pi + 3 || p[close - 1] != ':')
                        {
                            // No ":]": the '[' is one of the members.
                            if (tc == '[')
                                matched = true;
                        }
                        else
                        {
                            const std::string_view name = p.substr(pi + 2, close - 1 - (pi + 2));
                            if (!known_class(name))
                                return abort_all;
                            if (in_class(name, tc))
                                matched = true;
                            pi = close;
                            c = 0;
                        }
                    }
                    else if (tc == c)
                        matched = true;
                    prev = c;
                    ++pi;
                    if (pi >= p.size())
                        return abort_all;
                } while (p[pi] != ']');
                if (matched == negated || (tc == '/' && !across_all))
                    return no;
                continue;
            }
            default:
                if (tc != static_cast<unsigned char>(pc))
                    return no;
                continue;
        }
    }
    return ti >= t.size() ? yes : no;
}

// The last `count` parts of `t` (none where it has fewer).
std::optional<std::string_view> trailing(std::string_view t, int count)
{
    for (size_t i = t.size(); i-- > 0;)
        if (t[i] == '/' && --count == 0)
            return t.substr(i + 1);
    if (count == 1)
        return t;
    return std::nullopt;
}

// A pattern matched from the start of `t`, at its last `where` parts, or (where < 0) at its start or after any '/'.
bool wild_at(std::string_view p, std::string_view t, int where)
{
    if (where > 0)
    {
        const auto tail = trailing(t, where);
        return tail && wild(p, 0, *tail, 0, false) == yes;
    }
    int m = wild(p, 0, t, 0, false);
    if (m != yes && where < 0 && m != abort_all)
        for (size_t i = 0; i < t.size(); ++i)
            if (t[i] == '/' && (m = wild(p, 0, t, i + 1, false)) != no && m != abort_to_starstar)
                break;
    return m == yes;
}

bool literal_at(std::string_view p, std::string_view t, int where)
{
    if (where > 0)
    {
        const auto tail = trailing(t, where);
        return tail && *tail == p;
    }
    return t == p;
}

// The names rsync's --cvs-exclude leaves out by default (its manual page), each a perishable exclude.
constexpr std::string_view cvs_default =
    "RCS SCCS CVS CVS.adm RCSLOG cvslog.* tags TAGS .make.state .nse_depinfo *~ #* .#* ,* _$* *$ *.old *.bak *.BAK "
    "*.orig *.rej .del-* *.a *.olb *.o *.obj *.so *.exe *.Z *.elc *.ln core .svn/ .git/ .hg/ .bzr/";

}   // namespace

bool wildmatch(std::string_view pattern, std::string_view text)
{
    return wild(pattern, 0, text, 0, false) == yes;
}

bool wildmatch_across(std::string_view pattern, std::string_view text)
{
    return wild(pattern, 0, text, 0, true) == yes;
}

void rule_list::push(rule r, std::string_view pattern)
{
    if (pattern.size() > 1 && pattern.back() == '/')
    {
        pattern.remove_suffix(1);
        r.directory = true;
    }
    r.pattern = std::string(pattern);
    for (const char c : r.pattern)
        if (c == '/')
            ++r.slash_cnt;
    if (r.pattern.find_first_of("*[?") != std::string::npos)
    {
        r.wild = true;
        if (const size_t at = r.pattern.find("**"); at != std::string::npos)
        {
            r.wild2 = true;
            r.wild2_prefix = at == 0;
            r.wild3_suffix = r.pattern.size() >= 3 && r.pattern.ends_with("***");
        }
    }
    m_rules.push_back(std::move(r));
}

bool rule_list::add(std::string_view text, std::string& why)
{
    if (text.empty())
        return true;
    rule r;
    bool sender = false, receiver = false, xattr = false, cvs = false;
    const char kind = text[0];
    switch (kind)
    {
        case '+': r.include = true; break;
        case '-': break;
        case 'P': receiver = true; break;
        case 'R': r.include = receiver = true; break;
        case 'H': sender = true; break;
        case 'S': r.include = sender = true; break;
        case '!':
            m_rules.clear();
            return true;
        case ':':
        case '.':
            why = "a filter merge file (" + std::string(text) + ") is read on the receiving side, which a drive does not";
            return false;
        default:
            why = "a filter rule this server does not know: " + std::string(text);
            return false;
    }
    size_t i = 1;
    for (; i < text.size() && text[i] != ' ' && text[i] != '_'; ++i)
        switch (text[i])
        {
            case '/': r.abs_path = true; break;
            case '!': r.negate = true; break;
            case 'p': r.perishable = true; break;
            case 's': sender = true; break;
            case 'r': receiver = true; break;
            case 'x': xattr = true; break;
            case 'C': cvs = true; break;
            default:
                why = "a filter rule this server does not know: " + std::string(text);
                return false;
        }
    if (i < text.size())
        ++i;
    std::string_view pattern = text.substr(i);
    // A rule only for the sender (hide, show), or for extended attributes, which a drive keeps none of, is no rule for
    // what a delete keeps.
    if ((sender && !receiver) || xattr)
        return true;
    if (cvs)
    {
        for (size_t at = 0; at < cvs_default.size();)
        {
            const size_t sp = cvs_default.find(' ', at);
            const std::string_view one = cvs_default.substr(at, sp == std::string_view::npos ? std::string_view::npos : sp - at);
            rule c;
            c.perishable = true;
            push(c, one);
            at = sp == std::string_view::npos ? cvs_default.size() : sp + 1;
        }
        return true;
    }
    if (pattern.empty())
    {
        why = "a filter rule with no pattern: " + std::string(text);
        return false;
    }
    push(std::move(r), pattern);
    return true;
}

bool rule_list::matches(const rule& r, std::string_view name, bool dir, std::string_view abs) const
{
    const bool hit = !r.negate;
    if (name.empty())
        return false;
    std::string text;
    if (!r.slash_cnt && !r.wild2)
    {
        // No slash and no "**": the last part of the name alone.
        if (const size_t s = name.rfind('/'); s != std::string_view::npos)
            name.remove_prefix(s + 1);
    }
    else if (r.abs_path && !abs.empty())
    {
        text.append(abs);
        text += '/';
    }
    else if (r.wild2_prefix)
        text += '/';
    const bool joined = !text.empty();
    text.append(name);
    if (dir)
    {
        if (r.wild3_suffix)
            text += '/';
    }
    else if (r.directory)
        return !hit;
    std::string_view p = r.pattern;
    const bool anchored = !p.empty() && p.front() == '/';
    if (anchored)
        p.remove_prefix(1);
    int where = 0;
    if (!anchored && r.slash_cnt && !r.wild2)
        where = r.slash_cnt + 1;
    else if (!anchored && !r.wild2_prefix && r.wild2)
        where = -1;
    if (r.wild)
        return wild_at(p, text, where) ? hit : !hit;
    if (joined || (dir && r.wild3_suffix))
        return literal_at(p, text, where) ? hit : !hit;
    if (anchored)
        return name == p ? hit : !hit;
    // A pattern as the name's trailing parts, whole parts alone.
    if (p.size() <= name.size() && name.ends_with(p) &&
        (p.size() == name.size() || name[name.size() - p.size() - 1] == '/'))
        return hit;
    return !hit;
}

int rule_list::check(std::string_view name, bool dir, std::string_view abs, bool skip_perishable) const
{
    while (!name.empty() && name.front() == '/')
        name.remove_prefix(1);
    while (!abs.empty() && abs.front() == '/')
        abs.remove_prefix(1);
    while (!abs.empty() && abs.back() == '/')
        abs.remove_suffix(1);
    for (const rule& r : m_rules)
    {
        if (skip_perishable && r.perishable)
            continue;
        if (matches(r, name, dir, abs))
            return r.include ? 1 : -1;
    }
    return 0;
}

void exclude_list::add(std::string_view text)
{
    // A pattern of slashes alone names nothing (before, as now).
    if (text.find_first_not_of('/') == std::string_view::npos)
        return;
    pattern p;
    if (text.size() > 1 && text.front() == '/')
    {
        p.anchored = true;
        text.remove_prefix(1);
    }
    if (text.size() > 1 && text.back() == '/')
    {
        p.folder = true;
        text.remove_suffix(1);
    }
    if (text.empty())
        return;
    p.text = std::string(text);
    p.slash = p.text.find('/') != std::string::npos;
    m_patterns.push_back(std::move(p));
}

bool exclude_list::excluded(std::string_view rel, bool dir) const
{
    for (const pattern& p : m_patterns)
    {
        // Each leading part of the path -- every folder on the way, then the entry itself -- in turn.
        for (size_t from = 0;;)
        {
            const size_t slash = rel.find('/', from);
            const size_t end = slash == std::string_view::npos ? rel.size() : slash;
            const bool folder = slash != std::string_view::npos || dir;
            if (!p.folder || folder)
            {
                bool hit;
                if (p.anchored)
                    // From the top, rsync's way: '*' within one part, "**" across.
                    hit = wildmatch(p.text, rel.substr(0, end));
                else if (p.slash)
                    // As it always matched: the path from the top, its wildcards taking '/' too.
                    hit = wildmatch_across(p.text, rel.substr(0, end));
                else
                    // One part, at any depth.
                    hit = wildmatch_across(p.text, rel.substr(from, end - from));
                if (hit)
                    return true;
            }
            if (slash == std::string_view::npos)
                break;
            from = slash + 1;
        }
    }
    return false;
}

}   // namespace socketley::path_filter
