#pragma once
// The resolver's own records of what it is doing, shared by the two files that implement it.
#include <optional>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "resolver.h"

namespace socketley::dns
{

struct resolver::rr
{
    std::string owner;
    uint16_t type{0};
    uint32_t ttl{0};
    std::string rdata;
    // The zone of the server that gave it, which may sign it; empty from a forwarder, which speaks for every zone.
    std::string zone;
};

struct resolver::budget
{
    int queries{0};
    int ns_lookups{0};
    int64_t deadline{0};
    // Signatures checked for this question, its sub-questions' included.
    validation_budget checks;
};

struct resolver::waiter
{
    done_fn done;
    uint64_t parent{0};
    std::string ns_name;
    // A step of finding a zone's trust: its DS (1) or its DNSKEY set (2).
    std::string trust_zone;
    uint8_t trust_stage{0};
};

struct resolver::job
{
    uint64_t id{0};
    uint64_t parent{0};
    std::string key;
    std::string qname;
    uint16_t qtype{0};
    std::string target;
    std::vector<waiter> waiters;
    std::shared_ptr<budget> b;

    struct ns
    {
        std::string name;
        std::vector<server> addrs;
        std::vector<int> tries;
        bool looking{false};
        bool looked{false};
    };
    std::string zone;
    bool recursive{false};
    std::vector<ns> servers;
    // The forwarder a script sent this question to, which alone is asked.
    std::optional<server> via;
    // The EDNS Client Subnet option's data it is asked with (RFC 7871), empty for none.
    std::string ecs;
    int depth{0};
    int cnames{0};
    int minimise_labels{1};
    bool no_minimise{false};
    std::vector<rr> chain;
    int pending_ns{0};
    // The server names without glue this zone's servers have been looked up by, at most max_ns_lookups (NXNS: a
    // referral to a hundred such names in a victim's zone is not a hundred lookups there).
    int ns_tried{0};
    // Answers that did not validate and were asked again of another of the zone's servers (RFC 4035 4.3: a bogus
    // answer may be one server's, the zone's others may hold the good data).
    int bogus_retries{0};
    // Settled from what a referral gave (its DS, or proof of none) rather than asked: asked when that is bogus.
    bool from_referral{false};
    // For a server name's lookup: the address of that server that answered it (its parent-side glue).
    std::optional<server> reached;

    uint64_t ticket{0};
    int64_t ticket_deadline{0};
    size_t srv{0}, addr{0};
    bool tcp{false};
    uint16_t qid{0};
    std::string sent_name;   // in the case it went out with
    uint16_t sent_type{0};
    bool sent_full{true};
    // When the question went, and whether it carried an OPT (with this side's cookie) and a name in mixed case.
    int64_t sent_ms{0};
    bool sent_edns{true};
    bool sent_case{true};
    // Sent over DoT, or DoQ with sent_quic, on port 853 to an authoritative server (RFC 9539), unauthenticated.
    bool sent_dot{false};
    bool sent_quic{false};
    // A BADCOOKIE was answered by asking the same server again once with its new cookie.
    bool badcookie_retried{false};
    // The server and address asked again over TCP because its UDP answer gave the name back in other case.
    size_t case_srv{SIZE_MAX}, case_addr{SIZE_MAX};
    // Waiting for a slot of its zone (resolver_options::max_per_zone), with no question out.
    bool slot_waiting{false};

    // Validation: a DNSKEY set is judged by its zone's trust, never through it; a finished answer waits for the
    // trust of the zones that sign it.
    bool unvalidated{false};
    bool settling{false};
    int awaiting{0};
    uint8_t final_rc{0};
    std::vector<rr> final_answer, final_auth;
};

struct resolver::trust
{
    security state{security::indeterminate};
    uint16_t ede{0xFFFF};
    // The zone that signs for this name, itself unless the name is no zone cut.
    std::string signer;
    std::vector<std::string> keys;
    std::vector<std::string> ds;
    int64_t expires_ms{0};
    bool fetching{false};
    std::vector<uint64_t> waiting;
};


}   // namespace socketley::dns
