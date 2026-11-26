#pragma once
// The DNS runtime: an authoritative name server for the zones in its files, over UDP and TCP on one port, and with
// --recursion or --forward a resolver for the clients that list names.
//
// Without them it answers for its zones and for nothing else -- no recursion, no cache, nothing asked of another
// server -- so it can be no open resolver and nobody's cache can be poisoned through it. A zone file it is given is checked whole
// and taken only when it is a zone; edited while the runtime runs, it is read again within a second and the new one
// served if it is sound, the old one kept if it is not. Secondaries named by --notify are told of a new serial and
// may copy the zone by AXFR from the addresses --transfer allows.
//
// As every runtime, it may run as several shards, each a process with its own sockets on the shared port, so the
// kernel spreads queries over the cores.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/ipc/memfd_region.h"
#include "../../shared/runtime/runtime_instance.h"
#include "shared/runtime/retired_runs.h"

// A removed resolver's cache snapshots (cache.snap, a shard's cache-<n>.snap of an older build, and a write a crash left
// as .tmp), which its last worker writes as it stops: a runtime made again under the name starts with an empty cache, as
// a new one does, and is not answered from what another runtime of that name kept.
void dns_forget_cache(std::string_view runtime_name);

namespace socketley::dns
{
class dns_run;
}

// Port 53, which only a privileged process, or one given CAP_NET_BIND_SERVICE, may bind.
inline constexpr uint16_t dns_default_port = 53;
// Responses a second to one client block before the rest are dropped or sent truncated (--rrl), 0 for no limit.
inline constexpr uint32_t dns_default_rrl = 100;
// The resolver's cache when --maxmemory does not say.
inline constexpr size_t dns_default_max_memory = 64u << 20;

// Where a runtime's DNSSEC keys are kept, one file a zone, the same for every shard.
std::string dns_dnssec_dir(std::string_view runtime_name);

class dns_instance : public runtime_instance
{
public:
    explicit dns_instance(std::string_view name);
    ~dns_instance() override;

    // The zone files served, comma-separated (--zone, which may be given more than once).
    void set_zones(std::string_view csv)
    {
        const auto held = config_lock();
        m_zones = std::string(csv);
    }
    void add_zone(std::string_view path)
    {
        const auto held = config_lock();
        if (!m_zones.empty())
            m_zones += ',';
        m_zones += path;
    }
    std::string_view get_zones() const { return m_zones; }
    std::vector<std::string> zone_paths() const;
    // The DS record each zone's parent is given, and its DNSKEY, a line each; the keys made where they are not yet.
    std::string ds_records(std::string& why) const;
    // Where the file of a zone given by name (--zone example.com) is kept: the state directory's zones/.
    static std::string managed_zone_path(std::string_view zone);
    // Each zone file that does not exist yet written, for a zone given by name or a missing <zone>.zone: its SOA,
    // ns1 and ns2 as its servers, with --publish's addresses or this machine's public ones. False with the reason.
    bool ensure_zone_files(std::string& why) const;

    // Who may copy a whole zone (--transfer): addresses and blocks, comma-separated; empty is nobody.
    void set_transfer(std::string_view csv) { m_transfer = std::string(csv); }
    std::string_view get_transfer() const { return m_transfer; }

    // The secondaries told when a zone's serial changes (--notify): host[:port], comma-separated.
    void set_notify(std::string_view csv) { m_notify = std::string(csv); }
    std::string_view get_notify() const { return m_notify; }

    // The addresses the names runtimes are reached by are given (--publish): IPv4 and IPv6, comma-separated. Empty
    // publishes none of them.
    void set_publish(std::string_view csv) { m_publish = std::string(csv); }
    std::string_view get_publish() const { return m_publish; }

    // The entrance runtimes' names are reached through (--proxy): a proxy without --backend. With it, every runtime's
    // name in a zone is answered, with --publish's addresses or, without them, this machine's public ones.
    void set_proxy(std::string_view name)
    {
        const auto held = config_lock();
        m_proxy = std::string(name);
    }
    std::string_view get_proxy() const { return m_proxy; }
    // The port the entrance `create` makes for it listens on (--proxy-port), 443 when not given; read at create only.
    void set_proxy_port(uint16_t port) { m_proxy_port = port; }
    uint16_t get_proxy_port() const { return m_proxy_port; }

    // Response rate limiting (--rrl), per second for one client's /24 or /56.
    void set_rrl(uint32_t per_sec) { m_rrl = per_sec; }
    uint32_t get_rrl() const { return m_rrl; }

    // DNSSEC (--dnssec): every zone signed as it is loaded, with a key of its own under the runtime's state.
    void set_dnssec(bool on) { m_dnssec = on; }
    bool get_dnssec() const { return m_dnssec; }

    // Who may ask it to resolve a name outside its zones (--recursion): local, lan, addresses and blocks. Empty, as
    // by default, it asks no other server and caches nothing.
    void set_recursion(std::string_view v)
    {
        const auto held = config_lock();
        m_recursion = std::string(v);
    }
    std::string_view get_recursion() const { return m_recursion; }
    // Where questions go instead of down from the root (--forward): [zone=]target, comma-separated.
    void set_forward(std::string_view v)
    {
        const auto held = config_lock();
        m_forward = std::string(v);
    }
    std::string_view get_forward() const { return m_forward; }
    // The lists of names it blocks and allows for its resolving clients (--blocklist, --allowlist): files.
    void set_blocklist(std::string_view v)
    {
        const auto held = config_lock();
        m_blocklist = std::string(v);
    }
    std::string_view get_blocklist() const { return m_blocklist; }
    void set_allowlist(std::string_view v)
    {
        const auto held = config_lock();
        m_allowlist = std::string(v);
    }
    std::string_view get_allowlist() const { return m_allowlist; }
    // What a blocked name is answered with (--block-answer): null, nxdomain, nodata, refused or an address.
    void set_block_answer(std::string_view v)
    {
        const auto held = config_lock();
        m_block_answer = std::string(v);
    }
    std::string_view get_block_answer() const { return m_block_answer; }
    // The resolver's cache (--maxmemory), for all shards together.
    void set_max_memory(size_t bytes) { m_max_memory = bytes; }
    size_t get_max_memory() const { return m_max_memory; }
    size_t data_memory_bound() const override { return m_max_memory; }
    // The query log of a resolver (--logs, on unless --no-logs), and how long its days are kept (--logs-keep).
    void set_logs(bool on) { m_logs = on; }
    bool get_logs() const { return m_logs; }
    void set_logs_keep(uint64_t secs) { m_logs_keep = secs; }
    // DNS over TLS (RFC 7858) on this port, under --tls's certificate; 0 for none.
    // The policy file (groups, clients, local records); empty for <state>/dns/<name>.resolver/policy.
    void set_policy(std::string_view path)
    {
        const auto held = config_lock();
        m_policy = std::string(path);
    }
    std::string get_policy() const
    {
        const auto held = config_lock();
        return m_policy;
    }
    // TSIG keys (--keys): `name secret [admin]` a line, the secret's bytes the HMAC key; an rpz:// feed names one.
    void set_keys_path(std::string_view path)
    {
        const auto held = config_lock();
        m_keys_path = std::string(path);
    }
    std::string get_keys_path() const
    {
        const auto held = config_lock();
        return m_keys_path;
    }
    // Trust anchors of its own (--trust-anchor): DS or DNSKEY lines, the root's added to the built-in KSKs, another
    // zone's making it an island of trust; read at start.
    void set_trust_anchor(std::string_view path)
    {
        const auto held = config_lock();
        m_trust_anchor = std::string(path);
    }
    std::string get_trust_anchor() const
    {
        const auto held = config_lock();
        return m_trust_anchor;
    }
    // DNS64 (--dns64, RFC 6147): the prefix AAAA answers are made under, as text; empty for none.
    void set_dns64(std::string_view prefix)
    {
        const auto held = config_lock();
        m_dns64 = std::string(prefix);
    }
    std::string get_dns64() const
    {
        const auto held = config_lock();
        return m_dns64;
    }
    // dnstap (--dnstap): every client question and answer to a file or unix:<socket> a collector listens on.
    void set_dnstap(std::string_view t)
    {
        const auto held = config_lock();
        m_dnstap = std::string(t);
    }
    std::string get_dnstap() const
    {
        const auto held = config_lock();
        return m_dnstap;
    }
    // mDNS and DNS-SD (--mdns, RFC 6762/6763): .local answered from the link, the machine's services announced.
    void set_mdns(bool on) { m_mdns = on; }
    bool get_mdns() const { return m_mdns; }
    // A copy of the root zone of its own (--local-root, RFC 8806), so the root's servers are not asked.
    void set_local_root(bool on) { m_local_root = on; }
    bool get_local_root() const { return m_local_root; }
    // Authoritative servers probed on port 853 and asked over TLS where that answers (--dot-probe, RFC 9539).
    void set_dot_probe(bool on) { m_dot_probe = on; }
    bool get_dot_probe() const { return m_dot_probe; }
    // Its health for anycast checked and written (--health): a question to the root every ten seconds.
    void set_health(bool on) { m_health = on; }
    bool get_health() const { return m_health; }
    void set_dot_port(uint16_t port) { m_dot_port = port; }
    uint16_t get_dot_port() const { return m_dot_port; }
    // DNS over QUIC (RFC 9250) on this UDP port, under --tls's certificate as --dot; 0 for none.
    void set_doq_port(uint16_t port) { m_doq_port = port; }
    uint16_t get_doq_port() const { return m_doq_port; }
    // DNS over HTTPS (RFC 8484): an HTTP/1.1 listener on 127.0.0.1 at this port, which the entrance reaches by
    // --domain; 0 for none.
    void set_doh_port(uint16_t port) { m_doh_port = port; }
    uint16_t get_doh_port() const { return m_doh_port; }
    // DoH on a unix socket beside the daemon's instead (--doh unix), shard 0's alone, which the entrance reaches.
    void set_doh_unix(bool on) { m_doh_unix = on; }
    bool get_doh_unix() const { return m_doh_unix; }
    bool serves_doh() const { return m_doh_port != 0 || m_doh_unix; }
    // DoH answered with this runtime's own TLS on --doh's port, no entrance in front: a port, --tls with a certificate
    // and no --proxy. The port then listens on --bind's addresses, not on loopback for an entrance.
    bool doh_own_tls() const
    {
        return m_doh_port != 0 && !m_doh_unix && get_proxy().empty() && get_tls() && !get_cert_path().empty();
    }
    // That socket's path, empty when the daemon's socket leaves no room for one.
    static std::string doh_socket(std::string_view runtime_name);
    uint64_t get_logs_keep() const { return m_logs_keep; }
    // Whether it resolves at all: --recursion or --forward given.
    bool resolves() const { return !m_recursion.empty() || !m_forward.empty(); }

    void on_cqe(struct io_uring_cqe* cqe) override;
    bool setup(event_loop& loop) override;
    void teardown(event_loop& loop) override;
    void on_loop_turn() override;
    bool runs_drained() override;
    // lookup, flush, top, lists, log, block, allow, pause, group, client, record, device (dns_verbs.cpp).
    bool run_verb(uint64_t ticket, const worker_proto::verb_call& call) override;

    size_t get_connection_count() const override;
    std::string stats_lines() const override;
    std::string config_refusal() const override;
    void listen_addresses(std::vector<std::string>& out) const override;
    uint16_t effective_port() const override;

    // A resolver's cache is one region every shard maps (shared/dns/cache.h), the whole of --maxmemory.
    size_t shared_region_size() const override;
    const char* shared_region_name() const override { return "socketley-dns-cache"; }
    bool format_shared_region(void* base, size_t len) const override;
    bool adopt_shared_region(void* base, size_t len) override;
    // That region in a worker, null where the daemon handed none and each shard keeps a cache of its own.
    void* shared_cache(size_t& len) const
    {
        len = m_shared_cache.size();
        return m_shared_cache.base();
    }

private:
    std::string m_zones;
    std::string m_transfer;
    std::string m_notify;
    std::string m_publish;
    std::string m_proxy;
    uint16_t m_proxy_port{443};
    uint32_t    m_rrl{dns_default_rrl};
    bool        m_dnssec{false};
    std::string m_recursion;
    std::string m_forward;
    std::string m_blocklist;
    std::string m_allowlist;
    std::string m_block_answer{"null"};
    size_t      m_max_memory{dns_default_max_memory};
    bool        m_logs{true};
    uint64_t    m_logs_keep{7ull * 86400};
    uint16_t    m_dot_port{0};
    uint16_t    m_doq_port{0};
    std::string m_policy;
    std::string m_keys_path;
    std::string m_trust_anchor;
    bool m_local_root{false};
    bool m_dot_probe{false};
    bool m_health{false};
    bool m_mdns{false};
    std::string m_dnstap;
    std::string m_dns64;
    uint16_t    m_doh_port{0};
    bool        m_doh_unix{false};

    // Before the run, so it is unmapped after the run that reads it has gone.
    memfd_region::mapping m_shared_cache;
    std::unique_ptr<socketley::dns::dns_run> m_run;
    // Runs the ring still owes completions to, freed once it owes them none.
    socketley::retired_runs<socketley::dns::dns_run> m_graveyard;
};
