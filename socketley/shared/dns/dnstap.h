#pragma once
// dnstap (dnstap.info): each client question and its answer as a protobuf Dnstap message in a Frame Streams data frame,
// to a file or to a unix socket a collector listens on (golang-dnstap's `dnstap -u`, BIND's dnstap-read on a file).
// A socket speaks the bidirectional handshake (READY, ACCEPT, START ... STOP, FINISH); a file is START, frames, STOP.
//
// The loop only encodes and queues; a thread of its own writes, reconnects to a socket that went away (every two
// seconds), and drops what does not fit a bounded queue rather than slow the answers down.
#include <sys/socket.h>

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>

namespace socketley::dns
{

class dnstap_writer
{
public:
    // dnstap's SocketProtocol.
    enum class proto : uint8_t { udp = 1, tcp = 2, dot = 3, doh = 4, doq = 7 };

    dnstap_writer() = default;
    ~dnstap_writer();
    dnstap_writer(const dnstap_writer&) = delete;
    dnstap_writer& operator=(const dnstap_writer&) = delete;

    // `target`: "unix:/path" for a collector's socket, else a file path; `identity` names the server in each message.
    // False with why for a target of neither form; a socket not there yet is retried.
    bool start(std::string target, std::string identity, std::string& why);
    void stop();
    bool running() const { return m_th.joinable(); }

    // A client's question (CLIENT_QUERY) or its answer (CLIENT_RESPONSE, with the question it answers), encoded and
    // queued; the times are the wall clock's.
    void client(bool response, const sockaddr_storage& client, proto p, std::string_view query,
                std::string_view answer, int64_t query_ns, int64_t response_ns);

    struct counters
    {
        std::atomic<uint64_t> frames{0}, dropped{0}, connects{0};
    };
    const counters& counted() const { return m_c; }

    // A message's bytes, for a test or a fuzzer to read back.
    static std::string encode(bool response, const sockaddr_storage& client, proto p, std::string_view query,
                              std::string_view answer, int64_t query_ns, int64_t response_ns, std::string_view identity);

private:
    void run();

    std::string m_target;
    std::string m_identity;
    std::thread m_th;
    std::mutex m_mu;
    std::condition_variable m_cv;
    std::deque<std::string> m_queue;
    // The bytes of m_queue.
    size_t m_queued{0};
    bool m_stop{false};
    counters m_c;
};

}   // namespace socketley::dns
