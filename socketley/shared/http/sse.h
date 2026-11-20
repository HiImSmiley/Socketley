#pragma once
// Server-sent events (the WHATWG EventSource format) as the runtimes that stream them write and read them: the head of
// the answer, an event with its id and name, a comment that keeps a quiet stream from being taken for a dead one, and
// a reader of whole events from what has arrived; with the bounds the db's feed set for every stream of its kind.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley::http::sse
{

// A comment this often keeps a stream nothing happens on from being closed by a proxy or taken for dead by a reader.
inline constexpr int keepalive_secs = 15;
// The streams one address holds open at once: each holds a connection and a window for as long as it likes.
inline constexpr size_t max_per_client = 32;
// What a stream holds unsent before it takes no more until the reader has read some.
inline constexpr size_t window = 256u << 10;

// The head of a stream's answer, `extra` header lines (each ending in CRLF) among it; `cache` is the Cache-Control.
inline std::string head(std::string_view extra = {}, std::string_view cache = "no-store")
{
    std::string out = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: ";
    out.append(cache).append("\r\nX-Accel-Buffering: no\r\nX-Content-Type-Options: nosniff\r\n");
    out.append(extra);
    out += "Connection: close\r\n\r\n";
    return out;
}

// One event: an id and a name where given, and each line of `data` a data line of its own, as a reader joins them.
inline void event(std::string& out, std::string_view id, std::string_view name, std::string_view data)
{
    if (!id.empty())
        out.append("id: ").append(id).append("\n");
    if (!name.empty())
        out.append("event: ").append(name).append("\n");
    for (size_t at = 0;;)
    {
        const size_t nl = data.find('\n', at);
        std::string_view line = data.substr(at, nl == std::string_view::npos ? std::string_view::npos : nl - at);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        out.append("data: ").append(line).append("\n");
        if (nl == std::string_view::npos)
            break;
        at = nl + 1;
    }
    out += '\n';
}

inline void comment(std::string& out, std::string_view text = "ping") { out.append(": ").append(text).append("\n\n"); }

struct received
{
    std::string id, name, data;
};

// Every whole event at the front of `buf` given to `on_event`, and taken out of it; what is left is an event still
// arriving. A comment is passed over, a field without its space taken as well, and data lines joined by newlines.
template <class F>
void read(std::string& buf, F&& on_event)
{
    size_t taken = 0;
    while (true)
    {
        size_t end = buf.find("\n\n", taken);
        if (end == std::string::npos)
            break;
        received ev;
        bool any = false;
        for (std::string_view rest(buf.data() + taken, end - taken); !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            std::string_view line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            if (!line.empty() && line.back() == '\r')
                line.remove_suffix(1);
            if (line.empty() || line.front() == ':')
                continue;
            const size_t colon = line.find(':');
            const std::string_view field = line.substr(0, colon);
            std::string_view value = colon == std::string_view::npos ? std::string_view{} : line.substr(colon + 1);
            if (value.starts_with(' '))
                value.remove_prefix(1);
            if (field == "id")
                ev.id = std::string(value);
            else if (field == "event")
                ev.name = std::string(value);
            else if (field == "data")
            {
                if (any)
                    ev.data += '\n';
                ev.data.append(value);
                any = true;
            }
        }
        taken = end + 2;
        if (any || !ev.name.empty() || !ev.id.empty())
            on_event(ev);
    }
    buf.erase(0, taken);
}

}   // namespace socketley::http::sse
