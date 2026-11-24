#pragma once
// Host names answered on the loop's own thread without waiting on it: /etc/hosts first, then a question over UDP to
// the nameservers /etc/resolv.conf names, each sent on a socket that never blocks and read when the caller asks
// again, the poll a resolving caller already makes.
//
// What it cannot say it hands back as `unsure` rather than as a failure: a name no nameserver knows, which only an
// NSS module may (mDNS, LDAP, a container's own), an answer cut short, no nameserver at all.  The caller then asks
// the system's resolver, on a thread as before, so a name resolves here exactly when getaddrinfo would have.
//
// A question goes on a socket of its own, from a port the kernel picks, under an identifier drawn at random, and an
// answer counts only when it comes from the server asked, names the question asked and carries its identifier.
//
// With daemon.resolver set, the daemon names the mailbox of that dns runtime in SOCKETLEY_DNS_RESOLVER, and every
// question goes there instead, over a unix datagram socket nobody else can write to; its AD bit is then the
// resolver's own validation, so `secure` means what it says.
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "endpoint.h"
#include "../util/transparent_string.h"

namespace socketley
{

// The directory of the mailbox of dns runtime `runtime` of the daemon on `daemon_socket`, a socket a shard in it
// (resolve-<shard>.sock): beside the daemon's own socket, in the directory its companion sockets use, since a unix
// socket's path holds 107 bytes and a state directory may be deeper than that leaves room for.
inline std::string resolver_mailbox_dir(std::string_view daemon_socket, std::string_view runtime)
{
    std::string d(daemon_socket);
    d += ".rt/";
    d += runtime;
    d += ".resolver";
    return d;
}

class dns_client
{
public:
    enum class state : uint8_t { pending, ready, unsure };

    // The one of the calling thread, since a loop and its resolver live on one.
    static dns_client& here();

    // What is known of `host` for `family` (AF_INET, AF_INET6 or AF_UNSPEC): a question is sent when none is out,
    // and `out` holds its addresses, the port left 0, once the state is ready; `ttl`, when given, how many seconds
    // the shortest-lived record of the answer may be kept (a name from /etc/hosts or a literal says UINT32_MAX).
    state ask(const std::string& host, int family, std::vector<endpoint>& out, uint32_t* ttl = nullptr);
    // What is known of `host` without a question: a literal, /etc/hosts, or for a name given whole (with its trailing
    // dot) daemon.resolver's cache read in place -- ready with `out` as ask() gives it, else pending, and nothing is
    // sent or kept. A caller that would wait for ask() on another thread answers from this on its own, at once.
    state known(const std::string& host, int family, std::vector<endpoint>& out, uint32_t* ttl = nullptr);

    // A record set, for an absolute name: MX with its preference and exchange, TXT with the strings of a record joined,
    // TLSA with its record data as it came, PTR its target, A and AAAA the address as text (each the answer's TTL).  Ready with none for a name with none of the
    // type, and `no_domain` for one that does not exist; unsure for an answer cut short or no nameserver answering,
    // which the system's resolver then asks.  `secure`, when given, says the answer was validated by DNSSEC: the
    // nameserver set its AD bit and is on this machine, the only place its say-so is not an attacker's to forge.
    struct record
    {
        uint16_t    pref{0};
        std::string text;
        uint32_t    ttl{0};
    };
    state ask_records(const std::string& name, uint16_t type, std::vector<record>& out, bool& no_domain,
                      bool* secure = nullptr);

    // How often each way out was taken, for a test and a benchmark to read.
    struct counters
    {
        uint64_t from_hosts{0}, answered{0}, unsure{0}, sent{0}, timeouts{0};
        // Questions answered from daemon.resolver's cache, read in place, before its mailbox would have been asked.
        uint64_t from_cache{0};
    };

    // What reads daemon.resolver's cache in place (the worker installs one when it was handed the region read-only):
    // the answer's sections for `wire` of `qtype` after `question_end` bytes of `out`, its length (0 for none), its
    // rcode and AD. Set once, for every dns_client of the process.
    using cache_reader = size_t (*)(std::string_view wire, uint16_t qtype, uint8_t* out, size_t question_end,
                                    size_t cap, uint8_t& rcode, bool& ad);
    static void use_cache_reader(cache_reader r);
    // The runtime this process serves, named to daemon.resolver's mailbox with each question (opt_runtime), which its
    // query log gives as the client. A worker says it once, before its first lookup.
    static void name_runtime(std::string_view name);
    const counters& counted() const { return m_c; }

    dns_client() = default;
    ~dns_client();
    dns_client(const dns_client&)            = delete;
    dns_client& operator=(const dns_client&) = delete;

private:
    using clock = std::chrono::steady_clock;

    struct config
    {
        std::vector<endpoint>    servers;
        std::vector<std::string> search;
        int                      ndots{1};
        std::chrono::milliseconds timeout{5000};
        int                      attempts{2};
    };
    // One question for one type of one candidate name.
    struct question
    {
        uint16_t    type{0};
        uint16_t    id{0};
        int         fd{-1};
        bool        done{false};
        bool        none{false};      // answered, with no address of the type
        std::vector<endpoint> addrs;
        std::vector<record>   records;
        bool        nxdomain{false};
        bool        authentic{false};
        uint32_t    ttl{UINT32_MAX};  // the shortest-lived record the answer holds
    };
    struct job
    {
        std::vector<std::string> names;   // the candidates, in the order resolv.conf says
        size_t                   at{0};   // the one being asked
        int                      family{AF_UNSPEC};
        size_t                   server{0};
        int                      tries{0};
        clock::time_point        sent{};
        std::vector<question>    qs;
        bool                     over{false};
        state                    result{state::pending};
        std::vector<endpoint>    addrs;
        uint32_t                 ttl{UINT32_MAX};
    };

    // /etc/resolv.conf and /etc/hosts read again when either changed, looked at once a second.
    void refresh();
    bool from_hosts(const std::string& host, int family, std::vector<endpoint>& out) const;
    // The current candidate's questions sent to the current server; false when no socket could be made.
    bool send(job& j);
    // Question `q` of `j` (its name `wire`) answered from daemon.resolver's cache read in place; whether it was.
    bool from_resolver_cache(job& j, question& q, const std::string& wire);
    // Every answer waiting on the job's sockets taken, and the deadline of the server asked looked at.
    void pump(job& j);
    void take(job& j, question& q, const uint8_t* msg, size_t len);
    // A record question's answer taken, or its deadline looked at.
    void pump_records(job& j);
    void close_all(job& j);
    // The job's next step once each of its questions has an answer: done, or the next candidate.
    void settle(job& j);

    config                                      m_cfg;
    // The resolver's mailbox this process asks when daemon.resolver names one and it is there; len 0 for none.
    endpoint                                    m_mailbox{};
    std::unordered_map<std::string, std::vector<endpoint>, string_hash, string_equal> m_hosts;
    clock::time_point                           m_checked{};
    int64_t                                     m_conf_mtime{-1}, m_hosts_mtime{-1};
    std::unordered_map<std::string, job, string_hash, string_equal>        m_jobs;
    clock::time_point                           m_swept{};
    counters                                    m_c;
};

}  // namespace socketley
