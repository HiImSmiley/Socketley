#pragma once
// A follower's fetcher (P2, 8.5): one Kafka connection from a shard to a leading broker of another node, over which the
// shard fetches every partition it follows there as a replica (Fetch with replica_id), appends the batches as they came
// (append_as_is) and reports how far its log is durable in the next fetch's offset, which the leader takes as this
// replica's end. A diverging epoch in an answer cuts the local log back (truncate_to) before it fetches again.
//
// It signs in with SASL PLAIN as `__node.<name>`, its password an HMAC of the cluster's key, which the leader checks
// and takes on a cleartext port too (a node link is never public without TLS); TLS when the client port has it.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "../../shared/crypto/tls_context.h"
#include "../../shared/loop/event_loop_definitions.h"

class event_loop;

namespace socketley::stream
{

class stream_run;

// The password a node signs in with to fetch: hex of HMAC-SHA256(key, "socketley-stream-replica|<name>").
std::string replica_password(std::string_view secret, std::string_view node);

class replica_fetcher : public io_handler
{
public:
    replica_fetcher(stream_run& run, event_loop& loop, int32_t leader, const sockaddr_storage& addr, socklen_t len,
                    tls_context* tls, std::string tls_name, std::string user, std::string password, int32_t self_broker);
    ~replica_fetcher() override;

    void start();
    void stop();
    bool dead() const { return m_phase == phase::dead; }
    bool idle_for_ring() const;
    int32_t leader() const { return m_leader; }
    // A fetch now, if none is out (a partition left out for its sync has synced).
    void kick() { fetch(); }
    // Each of the run's ticks: a fetch whose answer has not come in 30 seconds ends the connection.
    void tick(int64_t now_ms);

    void on_cqe(struct io_uring_cqe* cqe) override;

    uint64_t fetches{0}, bytes{0}, truncations{0};
    std::string last_error;

private:
    enum class phase : uint8_t { connecting, tls, sasl_handshake, sasl_auth, fetching, dead };

    void begin();
    void send_request(int16_t api, int16_t v, const std::string& body);
    void fetch();
    void on_bytes(const char* p, size_t n);
    void on_frame(std::string_view frame);
    void on_fetch(std::string_view body);
    void flush();
    void start_read();
    void fail(const std::string& why);

    stream_run& m_run;
    event_loop& m_loop;
    int32_t m_leader;
    sockaddr_storage m_addr{};
    socklen_t m_addr_len{0};
    tls_context* m_tls{nullptr};
    std::string m_tls_name, m_user, m_password;
    int32_t m_self_broker;
    SSL* m_ssl{nullptr};
    int m_fd{-1};
    uint32_t m_token{0};
    phase m_phase{phase::connecting};
    io_request m_conn_req{}, m_read_req{}, m_write_req{};
    bool m_read_pending{false}, m_write_pending{false};
    char m_rbuf[65536];
    std::string m_in, m_queue, m_wire;
    size_t m_wire_off{0};
    int32_t m_corr{0};
    int64_t m_asked_ms{0};
    bool m_waiting{false};
    // Since when a fetch waits for this node's own records to reach the disk (0: none waits).
    int64_t m_syncing_since_ms{0};
    bool m_stopped{false};
};

}   // namespace socketley::stream
