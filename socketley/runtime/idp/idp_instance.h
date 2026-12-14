#pragma once
// The idp runtime: an OpenID Connect provider that keeps its own accounts, so one sign-in reaches every
// application that asks it, and a proxy, a storage or the dashboard can put a sign-in in front of what they serve.
//
// It serves plain HTTP and is reached through the entrance proxy, which terminates TLS for it as it does for every
// other name; the issuer is the https address the entrance answers on.
#include <memory>
#include <string>
#include <unordered_map>
#include <string_view>
#include <vector>

#include "../../shared/ipc/memfd_region.h"
#include "../../shared/ipc/request_channel.h"
#include "../../shared/ipc/shard_batch.h"
#include "../../shared/ipc/shard_slots.h"
#include "../../shared/ipc/shard_tally.h"
#include "../../shared/runtime/runtime_instance.h"
#include "shared/runtime/retired_runs.h"

namespace socketley::idp
{
class idp_run;
}

// <state>/idp/<name>.key, the provider's signing key, made at its first start and kept across restarts.
std::string idp_key_path(std::string_view runtime_name);


// <state>/idp/<name>.accounts/, the accounts' snapshot and journal.
std::string idp_accounts_dir(std::string_view runtime_name);

// <state>/idp/<name>.ssh-ca, the Ed25519 key it signs SSH certificates with under --ssh-ca.
std::string idp_ssh_ca_path(std::string_view runtime_name);

// <state>/idp/<name>.providers, the providers it signs in through with their client secrets (0600), which
// `socketley <idp> provider` writes and the runtime reads again when it changes.
std::string idp_providers_path(std::string_view runtime_name);

class idp_instance : public runtime_instance, public deferred_request_sink
{
public:
    explicit idp_instance(std::string_view name);
    ~idp_instance() override;

    // The file the relying parties are declared in (--clients), read again when it changes.
    void set_clients(std::string_view path) { m_clients = std::string(path); }
    std::string_view get_clients() const { return m_clients; }

    // The https address this provider is reached at (--issuer); https://<first --domain> when not given.
    void set_issuer(std::string_view url) { m_issuer = std::string(url); }
    std::string_view get_issuer_flag() const { return m_issuer; }
    std::string issuer() const;

    // The domain the sign-in cookie is set for (--cookie-domain), so every name below it shares one sign-in.
    void set_cookie_domain(std::string_view d) { m_cookie_domain = std::string(d); }
    std::string_view get_cookie_domain() const { return m_cookie_domain; }

    // The resource servers (--resources), comma-separated addresses, an access token may be given for (RFC 8707); with
    // any, an application may also sign in by the https address of its metadata document.
    void set_resources(std::string_view list) { m_resources = std::string(list); }
    std::string_view get_resources() const { return m_resources; }

    // How many hours an SSH user certificate it signs holds (--ssh-ca), 0 when it signs none.
    void set_ssh_ca_hours(uint32_t h) { m_ssh_ca_hours = h; }
    uint32_t get_ssh_ca_hours() const { return m_ssh_ca_hours; }
    // The people directory (GET /users?q=) kept in the process (--search-builtin), and the search runtime given the
    // change stream (--search <runtime>), which rests while the built-in one is on.  Neither given: no people search.
    void set_search_builtin(bool on) { m_search_builtin = on; }
    bool get_search_builtin() const { return m_search_builtin; }
    void set_search_runtime(std::string_view rt) { m_search_runtime = std::string(rt); }
    std::string_view get_search_runtime() const { return m_search_runtime; }
    // Whether every passkey ceremony must verify the user -- a PIN, a fingerprint, a face -- rather than only see them
    // present (--user-verification); read at each ceremony, so an edit is in force at the next.
    void set_user_verification(bool on) { m_user_verification = on; }
    bool get_user_verification() const { return m_user_verification; }
    // The providers a person may sign in through (--providers google,github,email,...), each set up in the providers
    // file; read at each sign-in page, so an edit is in force at the next.
    void set_providers(std::string_view list) { m_providers = std::string(list); }
    std::string_view get_providers() const { return m_providers; }
    // The port its Kerberos KDC answers on (--kerberos), UDP and TCP, 0 for none.
    void set_kerberos_port(uint16_t p) { m_kerberos_port = p; }
    uint16_t get_kerberos_port() const { return m_kerberos_port; }

    // The --domain names of every runtime, by name, from the daemon's runtime map: what a host certificate another
    // runtime asks for may name (idp::foreign_host_refusal).
    bool wants_runtime_map() const override { return true; }
    void on_runtime_map(std::string_view payload) override;
    std::string domains_of(std::string_view runtime) const;

    std::string config_refusal() const override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool setup(event_loop& loop) override;
    void teardown(event_loop& loop) override;
    void on_loop_turn() override;
    bool runs_drained() override;
    size_t get_connection_count() const override;
    std::string stats_lines() const override;
    bool run_verb(uint64_t ticket, const worker_proto::verb_call& call) override;

    // `socketley idp-user` reaches the worker as a request on the channel, answered on a later turn.
    request_sink* as_request_sink() override { return sink_or(this); }
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload) override;
    void listen_addresses(std::vector<std::string>& out) const override;
    uint16_t effective_port() const override;

    // The hashing slots the shards share, so a shard's scrypt runs on another shard's idle core, the password checks
    // that wait for them, so one batch takes those of every shard, and the sign-ins each shard is checking; null on one
    // shard.
    struct hash_region
    {
        shard_slots::region slots;
        shard_batch::region checks;
        shard_tally::region attempts;
    };
    size_t shared_region_size() const override { return get_shards() > 1 ? sizeof(hash_region) : 0; }
    const char* shared_region_name() const override { return "socketley-idp-hash"; }
    bool format_shared_region(void*, size_t len) const override { return len >= sizeof(hash_region); }
    bool adopt_shared_region(void* base, size_t len) override;
    shard_slots::region* hash_slots() const { return shard_slots::adopt(m_hash_region.base(), m_hash_region.size()); }
    shard_batch::region* hash_checks() const
    {
        return m_hash_region.size() >= sizeof(hash_region) ? &static_cast<hash_region*>(m_hash_region.base())->checks
                                                           : nullptr;
    }
    shard_tally::region* attempts_in_flight() const
    {
        return m_hash_region.size() >= sizeof(hash_region) ? &static_cast<hash_region*>(m_hash_region.base())->attempts
                                                           : nullptr;
    }

private:
    memfd_region::mapping m_hash_region;
    std::string m_clients;
    std::string m_issuer;
    std::string m_cookie_domain;
    std::unordered_map<std::string, std::string> m_runtime_domains;
    std::string m_resources;
    uint32_t m_ssh_ca_hours{0};
    bool m_search_builtin{false};
    std::string m_search_runtime;
    uint16_t m_kerberos_port{0};
    bool m_user_verification{false};
    std::string m_providers;

    std::unique_ptr<socketley::idp::idp_run> m_run;
    // Runs stopped but still owed completions by the ring.
    socketley::retired_runs<socketley::idp::idp_run> m_graveyard;
};
