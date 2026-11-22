#pragma once
// Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) for a resolver of the LAN (--mdns):
//
//   - one_shot(): a .local question of a unicast client asked on the link (5.1, a one-shot query from a port of its
//     own), its first answer given back with the TTLs cut to 10 s and the cache-flush bit cleared, as a unicast
//     client is answered;
//   - responder: on 224.0.0.251:5353 of each LAN interface, this machine's name (<host>.local) and the services its
//     runtimes offer (_webdav._tcp, _smb._tcp, _mqtt._tcp, _http._tcp ...) answered and announced, said goodbye to at
//     the end. A packet is taken only with an IP TTL of 255 from a link-local or private source (RFC 6762 11), and
//     nothing is carried from one interface to another.
//
// Blocking and on threads of their own (a one-shot waits up to a second; the responder lives as long as the runtime):
// what the rest of a dns runtime does stays on its loop. IPv4 alone for now.
#include <netinet/in.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace socketley::mdns
{

inline constexpr uint16_t port = 5353;

// A DNS-SD service instance: "<instance>.<type>.local", its port on this machine, and its TXT strings.
struct service
{
    std::string instance;   // a label, "files on nas"
    std::string type;       // "_webdav._tcp"
    uint16_t port{0};
    std::vector<std::string> txt;
};

// One record an answer on the link held: its owner (lower case wire), type, TTL and data (names in it uncompressed).
struct record
{
    std::string owner;
    uint16_t type{0};
    uint32_t ttl{0};
    std::string rdata;
};

// `name` (lower case wire, ending in .local) of `qtype` asked on the link: the records of the first answer that has
// any of the name, true when one came within `timeout_ms`; the TTLs already cut to 10 s (RFC 6762 5.1).
bool one_shot(std::string_view name, uint16_t qtype, int timeout_ms, std::vector<record>& out);
// One answer's records of `name` of `qtype` (ANY for all) taken into `out`, as one_shot() takes them: the answer section
// alone, data with its names expanded, TTLs cut to 10 s. For a fuzzer, and one_shot itself.
void take_answer(const uint8_t* buf, size_t n, std::string_view name, uint16_t qtype, std::vector<record>& out);

class responder
{
public:
    responder() = default;
    ~responder();
    responder(const responder&) = delete;
    responder& operator=(const responder&) = delete;

    // Its socket joined to the group on each LAN interface and its thread started; false with why.
    bool start(std::string host_label, std::string& why);
    // The services to answer and announce, replacing those before (the gone ones said goodbye to).
    void set_services(std::vector<service> s);
    void stop();

    // The answer to question `q` of `n` bytes, empty for none; `legacy` for a querier on a port other than 5353,
    // answered under its ID with its question; `unicast` says it goes back to the querier. No socket is touched:
    // answer() sends what this makes, and a fuzzer asks it with set_identity() in place of start().
    std::string reply(const uint8_t* q, size_t n, bool legacy, bool& unicast);
    void set_identity(std::string host_label, std::vector<std::pair<int, uint32_t>> ifaces);

    struct counters
    {
        std::atomic<uint64_t> questions{0}, answers{0}, announcements{0}, refused_ttl{0};
    };
    const counters& counted() const { return m_c; }

private:
    void run();
    void answer(const uint8_t* q, size_t n, const ::sockaddr_in& from, int ifindex);
    void announce(const std::vector<service>& s, uint32_t ttl);
    // The records of `name` of `qtype` (ANY for all) into a writer's buffer; how many.
    std::string records_for(std::string_view name, uint16_t qtype, uint32_t ttl, uint16_t& count) const;

    int m_fd{-1};
    std::string m_host;   // the label
    std::vector<std::pair<int, uint32_t>> m_ifaces;   // index, address (network order)
    std::thread m_th;
    std::atomic<bool> m_stop{false};
    mutable std::mutex m_mu;
    std::vector<service> m_services;
    std::vector<service> m_announce;   // waiting for the thread to announce
    std::vector<service> m_goodbye;
    counters m_c;
};

}   // namespace socketley::mdns
