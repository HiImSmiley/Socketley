#pragma once
// SSH's connection protocol (RFC 4254) as a file server speaks it: session channels and nothing else, each running
// what its request starts -- `subsystem sftp`, or an `exec` the caller takes (legacy SCP) -- with both windows kept.
// No shell, terminal, X11, agent or port forwarding: a `shell` request is answered with a line on stderr saying this
// server offers file transfer only, and the rest are refused.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>

#include "../loop/in_buffer.h"
#include "ssh_transport.h"

namespace socketley::ssh
{

class connection_layer;

// What a channel's program writes to: its client's stdout and stderr, and its end with an exit status.
class channel_out
{
public:
    channel_out(connection_layer& c, uint32_t id) : m_c(c), m_id(id) {}
    void send(std::string_view data);
    void send_stderr(std::string_view data);
    // The exit status, EOF and CLOSE, once what was sent before has gone; the program's end: what its client sends
    // after on the channel never reaches it (connection_layer drops it).
    void exit(uint32_t status);
    // Bytes sent and not yet in the client's window.
    size_t pending() const;

private:
    connection_layer& m_c;
    uint32_t m_id;
};

// The program a channel runs: the bytes its client sends, and its client's EOF.
class channel_app
{
public:
    virtual ~channel_app() = default;
    virtual void data(std::string_view bytes) = 0;
    virtual void eof() {}
    // While true the channel's window is not given back, so the client waits.
    virtual bool busy() const { return false; }
    // The client's window took what was waiting, down below a MiB: a program that sends a lot sends more now.
    virtual void drained() {}
    // Whether a request the client sent is still to be answered (an SFTP request at work): a runtime that stops
    // lets the channel answer it before the connection closes.
    virtual bool owes() const { return false; }
};

class connection_layer
{
public:
    // A program for `kind` ("subsystem" or "exec") and its name or command line; null refuses the request.
    using app_maker = std::function<std::unique_ptr<channel_app>(std::string_view kind, std::string_view arg,
                                                                  channel_out& out)>;
    connection_layer(transport& t, app_maker make);
    ~connection_layer();

    // A message of 80 and up; false when the connection is to end.
    bool take(std::string_view payload);
    // Windows given back where a program has caught up; called when a busy program has done some work.
    void pump();
    size_t channels() const { return m_channels.size(); }
    // CHANNEL_DATA that came for a channel whose program had ended (channel_out::exit), dropped here: a program
    // that ended on a length or a line it could not take would read the rest from the middle of what the client sent
    // (fuzz_sftp, SCP, rsync), so none of them is handed anything after its end.
    uint64_t data_after_end() const { return m_data_after_end; }
    // Whether a channel's program owes its client an answer (channel_app::owes), or has bytes waiting to go.
    bool owes() const
    {
        for (const auto& [id, ch] : m_channels)
            if ((ch.app && ch.app->owes()) || !ch.waiting.empty() || !ch.waiting_err.empty())
                return true;
        return false;
    }

private:
    friend class channel_out;
    struct channel
    {
        uint32_t remote{0};
        uint32_t remote_window{0};
        uint32_t remote_max{0};
        uint32_t local_window{0};
        // Data taken since the window was last given back.
        uint32_t consumed{0};
        std::unique_ptr<channel_out> out;
        std::unique_ptr<channel_app> app;
        // Bytes (stdout, or stderr with the flag) waiting for the client's window.
        socketley::in_buffer waiting;
        socketley::in_buffer waiting_err;
        bool exit_pending{false};
        // The program ended (channel_out::exit): nothing more of the client's is handed to it.
        bool ended{false};
        uint32_t exit_status{0};
        bool closed_sent{false};
        bool eof_sent{false};
    };
    void flush(uint32_t id, channel& ch);
    // As much of `data` as the client's window takes sent as CHANNEL_DATA (or EXTENDED_DATA for stderr); how much.
    size_t put(channel& ch, bool err, std::string_view data);
    void close(uint32_t id, channel& ch);
    bool request(uint32_t id, channel& ch, std::string_view rest);

    transport& m_t;
    app_maker m_make;
    std::map<uint32_t, channel> m_channels;
    uint64_t m_data_after_end{0};
    uint32_t m_next{0};
};

}   // namespace socketley::ssh
