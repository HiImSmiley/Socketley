#pragma once
// WS-Discovery (share_P76 6.14): how Windows 10 and 11 find a file server in "Network" without the SMB1 browser.
// UDP 3702 multicast (239.255.255.250) for Hello and Bye, answered Probe and Resolve; and the DPWS metadata a Windows
// client then fetches with a SOAP Get over HTTP on port 5357, which says the device is a computer of a workgroup.
// IPv4 only, on interfaces with a private address.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>

#include "../http/conn_server.h"
#include "../loop/event_loop.h"

class runtime_instance;

namespace socketley::wsd
{

// The messages, for the tests and the fuzzer: what a datagram asks (its action, its MessageID, whether it probes for
// a computer or names this endpoint) and the answers made to it.
struct asked
{
    std::string action;        // "Probe", "Resolve", ... (the action URI's last part)
    std::string message_id;
    std::string address;       // a Resolve's EndpointReference address
    std::string types;         // a Probe's Types, empty for any
};
bool parse(std::string_view soap, asked& out);
std::string hello(std::string_view endpoint, uint64_t instance, uint64_t number);
std::string bye(std::string_view endpoint, uint64_t instance, uint64_t number);
std::string probe_matches(std::string_view endpoint, std::string_view relates_to, uint64_t instance, uint64_t number);
std::string resolve_matches(std::string_view endpoint, std::string_view relates_to, std::string_view xaddr,
                            uint64_t instance, uint64_t number);
std::string get_response(std::string_view endpoint, std::string_view relates_to, std::string_view computer,
                         std::string_view workgroup);

class responder final : public socketley::http::conn_hooks
{
public:
    responder(event_loop& loop, io_handler* owner, runtime_instance& rt);
    ~responder() override;

    // On the link: `computer` the name Windows shows, `workgroup` its workgroup; `uuid` the endpoint's id (stable,
    // made of the server's GUID). False with `why` when the ports cannot be had.
    bool start(std::string computer, std::string workgroup, std::string uuid, std::string& why);
    void stop();
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void on_loop_turn() { m_http.on_loop_turn(); }

    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;

private:
    void arm_read();
    void send_to(const std::string& msg, const sockaddr_in& to);
    void multicast(const std::string& msg);
    std::vector<uint32_t> addresses() const;

    event_loop& m_loop;
    io_handler* m_owner;
    socketley::http::conn_server m_http;
    int m_fd{-1};
    std::string m_computer, m_workgroup, m_uuid;
    uint64_t m_instance{0}, m_number{0};
    io_request m_rd{};
    bool m_rd_pending{false};
    msghdr m_msg{};
    iovec m_iov{};
    sockaddr_in m_src{};
    char m_buf[16384];
    bool m_stopped{false};
};

}   // namespace socketley::wsd
