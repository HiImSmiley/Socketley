#pragma once
// A syslog message as a router, a NAS or rsyslog sends one: RFC 5424 (`<PRI>1 TIMESTAMP HOST APP PROCID MSGID [SD] MSG`),
// RFC 3164 (`<PRI>Mmm dd hh:mm:ss HOST TAG[PID]: MSG`, with or without the time and the host, as devices write it), or a
// line that is neither, which is its own text. The message comes from anyone who can reach the port, so the parser takes
// whatever bytes come and only names what it is sure of; a value that would be a label is bounded and printable or
// left out.
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::metrics
{

struct syslog_message
{
    // -1 when the message gave no PRI; it then counts as user.notice, as RFC 3164 has a relay take it.
    int facility{-1};
    int severity{5};
    bool rfc5424{false};
    std::string_view hostname;
    std::string_view app;
    std::string_view procid;
    std::string_view msgid;
    // RFC 5424's structured data, `[id k="v"]...`, kept in front of the message's text.
    std::string_view structured;
    std::string_view text;
};

// The longest hostname and app name taken as a label, RFC 5424's bounds.
inline constexpr size_t syslog_max_host = 255, syslog_max_app = 48;

// `in` read; views into it. Never fails: what follows neither format is the text.
void parse_syslog(std::string_view in, syslog_message& out);

// The elements of `structured` a line keeps, appended to `out`: all but IANA's timeQuality, origin and meta, which
// say how the sender stamped and sent it rather than what happened.
void syslog_kept_structured(std::string_view structured, std::string& out);

// A syslog severity's keyword (0 emerg ... 7 debug), as journalctl -p names them; empty past 7.
std::string_view severity_name(int severity);
// A facility's keyword (0 kern ... 23 local7); empty past 23.
std::string_view facility_name(int facility);
// The store's level of a severity: error for 0-3, warn for 4, info for 5-6, debug for 7.
uint8_t severity_level(int severity);
// A severity named by its keyword or its digit, as journalctl -p takes it; -1 for neither.
int parse_severity(std::string_view s);

}   // namespace socketley::metrics
