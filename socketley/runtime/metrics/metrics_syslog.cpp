#include "metrics_syslog.h"

namespace socketley::metrics
{

namespace
{

constexpr std::string_view severities[] = {"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"};
constexpr std::string_view facilities[] = {"kern",   "user",   "mail",   "daemon",   "auth",   "syslog",
                                           "lpr",    "news",   "uucp",   "cron",     "authpriv", "ftp",
                                           "ntp",    "security", "console", "solaris-cron", "local0", "local1",
                                           "local2", "local3", "local4", "local5",   "local6", "local7"};
constexpr std::string_view months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

bool digit(char c) { return c >= '0' && c <= '9'; }

// Printable ASCII without a space, as RFC 5424 has a header field.
bool printable(std::string_view s)
{
    for (const char c : s)
        if (c < 33 || c > 126)
            return false;
    return true;
}

// The token up to the next space, and `s` after it and that space.
std::string_view token(std::string_view& s)
{
    const size_t sp = s.find(' ');
    const std::string_view t = s.substr(0, sp);
    s = sp == std::string_view::npos ? std::string_view() : s.substr(sp + 1);
    return t;
}

// RFC 3164's `Mmm dd hh:mm:ss` (dd may begin with a space), its length or 0.
size_t bsd_time(std::string_view s)
{
    if (s.size() < 15)
        return 0;
    bool month = false;
    for (const auto m : months)
        month = month || s.starts_with(m);
    if (!month || s[3] != ' ' || !(s[4] == ' ' || digit(s[4])) || !digit(s[5]) || s[6] != ' ' || !digit(s[7]) ||
        !digit(s[8]) || s[9] != ':' || !digit(s[10]) || !digit(s[11]) || s[12] != ':' || !digit(s[13]) ||
        !digit(s[14]))
        return 0;
    size_t n = 15;
    // A fraction of a second or a year, as some devices add.
    if (n < s.size() && s[n] == '.')
        for (++n; n < s.size() && digit(s[n]); ++n) {}
    return n;
}

// An RFC 3339 time such as rsyslog forwards (`2024-01-02T03:04:05.678+01:00`), its length or 0.
size_t iso_time(std::string_view s)
{
    if (s.size() < 20 || !digit(s[0]) || !digit(s[1]) || !digit(s[2]) || !digit(s[3]) || s[4] != '-' || s[10] != 'T')
        return 0;
    size_t n = 0;
    while (n < s.size() && s[n] != ' ')
        ++n;
    return n;
}

// A 3164 TAG: `name[pid]:` or `name:`; false, nothing taken, when `s` does not begin with one.
bool bsd_tag(std::string_view& s, syslog_message& out)
{
    size_t n = 0;
    while (n < s.size() && n <= syslog_max_app && s[n] != '[' && s[n] != ':' && s[n] != ' ' && s[n] > 32 && s[n] < 127)
        ++n;
    if (n == 0 || n > syslog_max_app || n >= s.size())
        return false;
    std::string_view rest = s.substr(n);
    std::string_view pid;
    if (rest[0] == '[')
    {
        const size_t close = rest.find(']');
        if (close == std::string_view::npos || close > 32)
            return false;
        pid = rest.substr(1, close - 1);
        rest = rest.substr(close + 1);
    }
    if (rest.empty() || rest[0] != ':')
    {
        // `name[pid] text` without the colon, as some daemons write it; a bare word is no tag.
        if (pid.empty() || rest.empty() || rest[0] != ' ')
            return false;
    }
    else
        rest = rest.substr(1);
    if (!rest.empty() && rest[0] == ' ')
        rest = rest.substr(1);
    out.app = s.substr(0, n);
    out.procid = pid;
    s = rest;
    return true;
}

// RFC 5424's structured data at the front of `s`: `-`, or one `[...]` after another, a `]` inside a quoted value
// escaped; its length, 0 when it is not well formed.
size_t structured_data(std::string_view s)
{
    if (s.starts_with("-"))
        return 1;
    size_t n = 0;
    while (n < s.size() && s[n] == '[')
    {
        bool quoted = false;
        size_t i = n + 1;
        for (; i < s.size(); ++i)
        {
            const char c = s[i];
            if (quoted && c == '\\' && i + 1 < s.size())
                ++i;
            else if (c == '"')
                quoted = !quoted;
            else if (!quoted && c == ']')
                break;
        }
        if (i >= s.size())
            return 0;
        n = i + 1;
    }
    return n;
}

}   // namespace

void syslog_kept_structured(std::string_view structured, std::string& out)
{
    while (structured.starts_with("["))
    {
        // The first element alone, a `]` inside a quoted value escaped.
        size_t end = 1;
        for (bool quoted = false; end < structured.size(); ++end)
        {
            const char c = structured[end];
            if (quoted && c == '\\' && end + 1 < structured.size())
                ++end;
            else if (c == '"')
                quoted = !quoted;
            else if (!quoted && c == ']')
                break;
        }
        if (end >= structured.size())
            return;
        const std::string_view element = structured.substr(0, end + 1);
        const std::string_view id = element.substr(1, element.find_first_of(" ]") - 1);
        if (id != "timeQuality" && id != "origin" && id != "meta")
            out.append(element);
        structured = structured.substr(end + 1);
    }
}

std::string_view severity_name(int severity)
{
    return severity >= 0 && severity < 8 ? severities[severity] : std::string_view();
}

std::string_view facility_name(int facility)
{
    return facility >= 0 && facility < 24 ? facilities[facility] : std::string_view();
}

uint8_t severity_level(int severity)
{
    return severity <= 3 ? 3 : severity == 4 ? 2 : severity <= 6 ? 1 : 0;
}

int parse_severity(std::string_view s)
{
    if (s.size() == 1 && s[0] >= '0' && s[0] <= '7')
        return s[0] - '0';
    for (int i = 0; i < 8; ++i)
        if (s == severities[i])
            return i;
    // The spellings journalctl takes beside them.
    if (s == "error")
        return 3;
    if (s == "warn")
        return 4;
    if (s == "panic")
        return 0;
    return -1;
}

void parse_syslog(std::string_view in, syslog_message& out)
{
    out = {};
    // A frame's trailing line end is no part of the message.
    while (!in.empty() && (in.back() == '\n' || in.back() == '\r' || in.back() == '\0'))
        in.remove_suffix(1);
    std::string_view s = in;
    if (s.size() >= 3 && s[0] == '<')
    {
        int pri = 0;
        size_t i = 1;
        for (; i < s.size() && i <= 4 && digit(s[i]); ++i)
            pri = pri * 10 + (s[i] - '0');
        if (i > 1 && i < s.size() && s[i] == '>' && pri <= 191)
        {
            out.facility = pri / 8;
            out.severity = pri % 8;
            s = s.substr(i + 1);
        }
    }
    // RFC 5424: a version of one to three digits, then the header's five fields, each `-` when it is not given.
    if (s.size() >= 2 && s[0] >= '1' && s[0] <= '9')
    {
        size_t v = 1;
        while (v < s.size() && v < 3 && digit(s[v]))
            ++v;
        if (v < s.size() && s[v] == ' ')
        {
            std::string_view r = s.substr(v + 1);
            std::string_view f[5];
            bool whole = true;
            for (auto& x : f)
            {
                if (r.empty())
                {
                    whole = false;
                    break;
                }
                x = token(r);
                whole = whole && !x.empty() && printable(x);
            }
            const size_t sd = whole ? structured_data(r) : 0;
            if (whole && sd)
            {
                out.rfc5424 = true;
                const auto given = [](std::string_view x) { return x == "-" ? std::string_view() : x; };
                out.hostname = f[1].size() <= syslog_max_host ? given(f[1]) : std::string_view();
                out.app = f[2].size() <= syslog_max_app ? given(f[2]) : std::string_view();
                out.procid = given(f[3]);
                out.msgid = given(f[4]);
                out.structured = given(r.substr(0, sd));
                r = r.substr(sd);
                if (!r.empty() && r[0] == ' ')
                    r = r.substr(1);
                // A UTF-8 message may begin with its byte order mark.
                if (r.starts_with("\xEF\xBB\xBF"))
                    r = r.substr(3);
                out.text = r;
                return;
            }
        }
    }
    // RFC 3164: the time when there is one, then the host unless what follows is already the tag.
    size_t t = bsd_time(s);
    if (!t)
        t = iso_time(s);
    if (t)
    {
        s = s.substr(t);
        while (!s.empty() && s[0] == ' ')
            s = s.substr(1);
        std::string_view probe = s;
        if (!bsd_tag(probe, out))
        {
            std::string_view r = s;
            const std::string_view host = token(r);
            if (!host.empty() && !r.empty() && host.size() <= syslog_max_host && printable(host))
            {
                out.hostname = host;
                s = r;
            }
        }
        else
        {
            out.app = {};
            out.procid = {};
        }
    }
    std::string_view probe = s;
    if (bsd_tag(probe, out))
        s = probe;
    out.text = s;
}

}   // namespace socketley::metrics
