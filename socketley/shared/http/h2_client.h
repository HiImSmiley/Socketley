#pragma once
// HTTP/2's client role (RFC 9113) on the session state h2_session.h keeps: the preface and SETTINGS, requests opened
// as streams, and their answers read with flow control, as bytes in and bytes out with no socket of its own. The
// dns runtime's DoH upstreams use it, many questions at once on one connection; the server role is h2_driver.h's.
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "h2_session.h"

namespace socketley::h2
{

// What a client keeps per stream: the session's own state of it, and the answer coming in.
struct client_stream
{
    stream st;
    int status{0};
    bool head_done{false};
    std::string body;
};

class client
{
public:
    // The answers a client may take for one stream, and how many it keeps open at once.
    static constexpr size_t body_max = 1u << 20;

    client();

    // A request on a stream of its own: its pseudo-headers, then `headers`, then `body` as DATA ending the stream;
    // the stream's id, or 0 when no stream may be opened (the server's limit, a GOAWAY, a dead connection).
    uint32_t request(std::string_view method, std::string_view authority, std::string_view path,
                     const std::vector<std::pair<std::string_view, std::string_view>>& headers, std::string_view body);
    // A stream no longer wanted: reset, and nothing more reported for it.
    void cancel(uint32_t sid);

    // Bytes the server sent; false when the connection cannot go on, every open stream then failed.
    bool feed(std::string_view in);
    // What is to be written to the server, taken; the session keeps no more of it.
    std::string take_out();

    struct done
    {
        uint32_t sid{0};
        int status{0};          // 0 when the stream failed: reset, refused, or the connection ended under it
        std::string body;
    };
    // The streams finished since the last call.
    std::vector<done> take_done();

    bool dead() const { return m_dead; }
    // Whether a further request may be opened.
    bool open_for_more() const;
    size_t open_streams() const { return m_s.streams.size(); }

private:
    bool frame(const frame_head& h, std::string_view payload);
    bool headers_done(uint32_t sid, std::string_view block, bool end_stream);
    void finish(uint32_t sid, bool ok);
    void fail_all();
    void pump();

    session<client_stream> m_s;
    std::string m_in;
    std::string m_out;
    std::vector<done> m_done;
    uint32_t m_next_sid{1};
    uint32_t m_peer_max_streams{100};
    bool m_dead{false};
    // A header block arriving over CONTINUATIONs.
    // Streams whose body waits for a window, tried again at the next WINDOW_UPDATE or SETTINGS.
    std::vector<uint32_t> m_blocked;
    uint32_t m_cont_sid{0};
    bool m_cont_end{false};
    std::string m_cont;
};

}   // namespace socketley::h2
