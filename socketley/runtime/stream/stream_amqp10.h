#pragma once
// AMQP 1.0 on --amqp (P5): a connection that opens with AMQP 1.0's header (or its SASL header) speaks it to the same
// queues and exchanges AMQP 0-9-1 uses. Addresses as RabbitMQ 4 takes them: /queues/<q>, /exchanges/<x>[/<key>], the
// older /queue/<q>, /amq/queue/<q>, /exchange/<x>/<key> and /topic/<key>, and a bare name, a queue made on first use
// as Qpid's examples expect; a dynamic source is a queue of the connection's own. A message keeps its AMQP 1.0
// sections beside what AMQP 0-9-1 and Kafka read of it, so a 1.0 receiver gets it as it was sent.
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>

#include "amqp/amqp10_codec.h"

namespace socketley::stream
{

class amqp_front;
struct aconn;

class amqp10_session
{
public:
    amqp10_session(amqp_front& front, const std::shared_ptr<aconn>& c, bool sasl);
    ~amqp10_session();
    amqp10_session(const amqp10_session&) = delete;
    amqp10_session& operator=(const amqp10_session&) = delete;

    // The protocol header answered (and SASL's mechanisms offered).
    void start();
    // What the connection brought, read as far as it goes.
    void serve();
    void tick(int64_t now_ms);
    // The connection is gone: every link let go, what was out handed back.
    void closed();

private:
    struct link
    {
        uint32_t handle{0};
        std::string name;
        bool we_send{false};
        // Sending: the queue read from; receiving: where its messages go (an exchange and key, a queue by the
        // default exchange, or each message's `to` for an anonymous target).
        std::string queue;
        std::string exchange, rk;
        bool anonymous{false}, by_subject{false};
        uint32_t credit{0}, delivery_count{0};
        uint8_t snd_settle{0};
        std::string member;
        bool drain{false};
        // A transfer of several frames being gathered.
        bool gathering{false}, gather_settled{false};
        uint32_t gather_id{0};
        std::string gathered;
        uint32_t granted{0};
    };
    struct out_delivery
    {
        uint32_t handle;
        std::string queue;
        int64_t offset;
        std::string member;
    };
    struct session
    {
        uint16_t channel{0};
        uint32_t next_in{0}, next_out{0}, delivery_id{0};
        std::map<uint32_t, link> links;
        std::map<uint32_t, out_delivery> out;
    };

    void frame(uint8_t type, uint16_t channel, std::string_view body);
    void sasl(const amqp10::value& v);
    void performative(uint16_t channel, const amqp10::value& v, std::string_view payload);
    void attach(session& s, const amqp10::value& v);
    void flow(session& s, const amqp10::value& v);
    void transfer(session& s, const amqp10::value& v, std::string_view payload);
    void disposition(session& s, const amqp10::value& v);
    void detach(session& s, uint32_t handle, bool tell, const std::string& condition = {}, const std::string& why = {});
    void received(session& s, link& l, uint32_t delivery_id, bool settled, std::string message);
    void pump(session& s, link& l);
    void send(uint16_t channel, const amqp10::value& performative, std::string_view payload = {});
    void close(const std::string& condition, const std::string& why);
    // A node address of a link: a queue's key, or an exchange and key; false with an AMQP error condition.
    bool resolve_source(const amqp10::value& source, std::string& queue, std::string& condition, std::string& why);
    bool resolve_target(std::string_view address, link& l, std::string& condition, std::string& why);
    bool queue_named(const std::string& name, bool make, std::string& key, std::string& condition, std::string& why);

    amqp_front& m_front;
    std::weak_ptr<aconn> m_conn;
    enum class phase : uint8_t { sasl_header, sasl, amqp_header, open, closed } m_phase;
    bool m_sasl;
    std::string m_vhost{"/"};
    uint32_t m_max_frame{131072};
    int64_t m_peer_idle_ms{0}, m_last_out_ms{0}, m_last_in_ms{0};
    std::map<uint16_t, session> m_sessions;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::stream
