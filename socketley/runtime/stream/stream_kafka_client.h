#pragma once
// A Kafka client connection the stream itself makes (P3): to another Kafka-compatible cluster a mirror copies from
// (Kafka, Redpanda, Confluent Cloud, MSK, Event Hubs, another stream), over TLS when asked, signed in with SASL PLAIN or
// SCRAM-SHA-256/512, its requests pipelined and each answer handed to the request's callback with the response header
// taken off. Its loop and its owner's ticks are the run's.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "../../shared/crypto/sasl.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/loop/event_loop_definitions.h"

class event_loop;

namespace socketley::stream
{

struct kafka_client_auth
{
    // PLAIN, SCRAM-SHA-256, SCRAM-SHA-512; empty for no SASL.
    std::string mechanism;
    std::string user, password;
};

class kafka_client : public io_handler
{
public:
    // `tls` null for a cleartext connection; `server_name` the name its certificate must carry.
    kafka_client(event_loop& loop, const sockaddr_storage& addr, socklen_t len, tls_context* tls, std::string server_name,
                 kafka_client_auth auth, std::string client_id);
    ~kafka_client() override;
    kafka_client(const kafka_client&) = delete;
    kafka_client& operator=(const kafka_client&) = delete;

    void start();
    void stop();
    bool dead() const { return m_phase == phase::dead; }
    bool ready() const { return m_phase == phase::ready; }
    bool idle_for_ring() const;
    // Each of the owner's ticks: a request unanswered for 60 seconds ends the connection.
    void tick(int64_t now_ms);

    using answer_fn = std::function<void(bool ok, std::string_view body)>;
    // A request; queued until the connection is signed in. `done` hears the body after the response header, or false
    // when the connection ended first.
    void request(int16_t api, int16_t version, std::string body, answer_fn done);

    void on_cqe(struct io_uring_cqe* cqe) override;

    std::string last_error;

private:
    enum class phase : uint8_t { connecting, tls, handshake, auth, ready, dead };

    void begin();
    void send_raw(int16_t api, int16_t v, const std::string& body, answer_fn done);
    void sign_in();
    void sign_in_done();
    void scram_step(std::string_view server);
    void on_bytes(const char* p, size_t n);
    void on_frame(std::string_view frame);
    void flush();
    void start_read();
    void fail(const std::string& why);

    event_loop& m_loop;
    sockaddr_storage m_addr{};
    socklen_t m_addr_len{0};
    tls_context* m_tls{nullptr};
    std::string m_server_name;
    kafka_client_auth m_auth;
    std::string m_client_id;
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
    struct waiting
    {
        int16_t api, version;
        answer_fn done;
        int64_t asked_ms;
    };
    std::map<int32_t, waiting> m_waiting;
    // Requests made before the connection was signed in.
    struct later
    {
        int16_t api, version;
        std::string body;
        answer_fn done;
    };
    std::vector<later> m_later;
    // SCRAM's state between its rounds.
    std::unique_ptr<socketley::sasl::scram_client> m_scram;
    int m_scram_round{0};
};

}   // namespace socketley::stream
