#pragma once
// The NATS client protocol's operations as --nats reads them off a connection (TCP or --web's WebSocket): a control
// line ended by CRLF, and for PUB/HPUB the payload after it. Read here and nowhere else, so a fuzzer drives the
// reading without a connection; what an operation does (sign-in, ACL, delivery) is nats_front's.
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::stream::nats_wire
{

inline std::vector<std::string_view> split_ws(std::string_view line)
{
    std::vector<std::string_view> out;
    size_t at = 0;
    while (at < line.size())
    {
        while (at < line.size() && (line[at] == ' ' || line[at] == '\t'))
            ++at;
        const size_t end = std::min(line.find_first_of(" \t", at), line.size());
        if (end > at)
            out.push_back(line.substr(at, end - at));
        at = end;
    }
    return out;
}

// A subject's tokens, split at each '.' (empty tokens kept, so "a..b" has three).
inline std::vector<std::string_view> tokens(std::string_view s)
{
    std::vector<std::string_view> out;
    for (size_t at = 0; at <= s.size();)
    {
        const size_t dot = std::min(s.find('.', at), s.size());
        out.push_back(s.substr(at, dot - at));
        at = dot + 1;
    }
    return out;
}

inline uint64_t to_u64(std::string_view s, bool& ok)
{
    uint64_t n = 0;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), n);
    ok = !s.empty() && ec == std::errc() && p == s.data() + s.size();
    return n;
}

// A subject of tokens none empty or holding white space, at most 1 KiB; with `wildcards`, * a whole token and > the
// last; without, neither.
inline bool valid_subject(std::string_view s, bool wildcards)
{
    if (s.empty() || s.size() > 1024)
        return false;
    const auto t = tokens(s);
    for (size_t i = 0; i < t.size(); ++i)
    {
        if (t[i].empty())
            return false;
        if (t[i].find_first_of(" \t\r\n") != std::string_view::npos)
            return false;
        if (!wildcards && (t[i] == "*" || t[i] == ">"))
            return false;
        if (t[i] == ">" && i + 1 != t.size())
            return false;
    }
    return true;
}

// `subject` against a pattern: * one token, > every token left (at least one).
inline bool matches(std::string_view pattern, std::string_view subject)
{
    const auto p = tokens(pattern), s = tokens(subject);
    for (size_t i = 0; i < p.size(); ++i)
    {
        if (p[i] == ">")
            return s.size() > i;
        if (i >= s.size())
            return false;
        if (p[i] != "*" && p[i] != s[i])
            return false;
    }
    return p.size() == s.size();
}

enum class kind
{
    need_more,          // nothing whole yet: read more
    line_too_long,      // no CRLF within the line's limit (fatal)
    empty,              // an empty line
    ping,
    pong,
    connect,            // json: the line from its first '{'
    pub,                // subject, reply, header (HPUB), payload
    sub,                // subject, queue, sid
    unsub,              // sid, max (0: none), max_ok
    bad_args,           // a known verb with the wrong number of fields (not fatal)
    payload_too_large,  // PUB/HPUB sizes past the limit or not numbers (fatal: the stream cannot be followed)
    unknown,            // any other verb (not fatal)
};

struct op
{
    kind k{kind::need_more};
    size_t used{0};   // bytes of the input this operation took (0 with need_more and the fatal kinds)
    std::string verb;   // upper-cased
    std::string_view subject, reply, queue, sid, json, header, payload;
    uint64_t max{0};
    bool max_ok{true};
};

// The first operation of `in`. A fatal kind takes nothing: the connection is closed.
inline op next(std::string_view in, size_t max_line, uint64_t max_payload)
{
    op o;
    const size_t nl = in.find("\r\n");
    if (nl == std::string_view::npos)
    {
        o.k = in.size() > max_line ? kind::line_too_long : kind::need_more;
        return o;
    }
    // Past the limit whether its CRLF has come or not: how the bytes arrived decides nothing (nats-server's
    // max_control_line).
    if (nl > max_line)
    {
        o.k = kind::line_too_long;
        return o;
    }
    const std::string_view line = in.substr(0, nl);
    const auto f = split_ws(line);
    o.used = nl + 2;
    if (f.empty())
    {
        o.k = kind::empty;
        return o;
    }
    o.verb.assign(f[0]);
    for (auto& ch : o.verb)
        if (ch >= 'a' && ch <= 'z')
            ch = static_cast<char>(ch - 'a' + 'A');
    if (o.verb == "PING" || o.verb == "PONG")
    {
        o.k = o.verb == "PING" ? kind::ping : kind::pong;
        return o;
    }
    if (o.verb == "CONNECT")
    {
        const size_t brace = line.find('{');
        o.json = brace == std::string_view::npos ? std::string_view() : line.substr(brace);
        o.k = kind::connect;
        return o;
    }
    if (o.verb == "PUB" || o.verb == "HPUB")
    {
        // PUB subject [reply] size; HPUB subject [reply] header_size total_size
        const bool h = o.verb == "HPUB";
        const size_t need = h ? 4 : 3;
        if (f.size() != need && f.size() != need + 1)
        {
            o.k = kind::bad_args;
            return o;
        }
        bool ok1 = true, ok2 = true;
        const uint64_t total = to_u64(f.back(), ok1);
        const uint64_t hsize = h ? to_u64(f[f.size() - 2], ok2) : 0;
        if (!ok1 || !ok2 || total > max_payload || hsize > total)
        {
            o.k = kind::payload_too_large;
            o.used = 0;
            return o;
        }
        if (in.size() < nl + 2 + total + 2)
        {
            o.k = kind::need_more;
            o.used = 0;
            return o;
        }
        o.subject = f[1];
        o.reply = f.size() == need + 1 ? f[2] : std::string_view();
        const std::string_view body = in.substr(nl + 2, total);
        o.header = body.substr(0, hsize);
        o.payload = body.substr(hsize);
        o.used = nl + 2 + total + 2;
        o.k = kind::pub;
        return o;
    }
    if (o.verb == "SUB")
    {
        if (f.size() != 3 && f.size() != 4)
        {
            o.k = kind::bad_args;
            return o;
        }
        o.subject = f[1];
        o.queue = f.size() == 4 ? f[2] : std::string_view();
        o.sid = f.back();
        o.k = kind::sub;
        return o;
    }
    if (o.verb == "UNSUB")
    {
        if (f.size() != 2 && f.size() != 3)
        {
            o.k = kind::bad_args;
            return o;
        }
        o.sid = f[1];
        if (f.size() == 3)
            o.max = to_u64(f[2], o.max_ok);
        o.k = kind::unsub;
        return o;
    }
    o.k = kind::unknown;
    return o;
}

}   // namespace socketley::stream::nats_wire
