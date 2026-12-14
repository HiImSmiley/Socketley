#include "idp_instance.h"

#include "idp_run.h"
#include "../../shared/ipc/call_markers.h"
#include "../../shared/util/logging.h"
#include "../../shared/persist/paths.h"
#include "../../shared/ipc/worker_protocol.h"

std::string idp_key_path(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "idp" / (std::string(runtime_name) + ".key")).string();
}


std::string idp_accounts_dir(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "idp" / (std::string(runtime_name) + ".accounts")).string();
}

std::string idp_ssh_ca_path(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "idp" / (std::string(runtime_name) + ".ssh-ca")).string();
}

std::string idp_providers_path(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "idp" / (std::string(runtime_name) + ".providers")).string();
}

idp_instance::idp_instance(std::string_view name) : runtime_instance(runtime_idp, name) {}

idp_instance::~idp_instance() = default;

std::string idp_instance::issuer() const
{
    std::string i = m_issuer;
    if (i.empty())
    {
        const std::string_view domains = get_domains();
        const std::string_view first = domains.substr(0, domains.find(','));
        if (!first.empty())
            i = "https://" + std::string(first);
    }
    while (!i.empty() && i.back() == '/')
        i.pop_back();
    return i;
}

std::string idp_instance::config_refusal() const
{
    if (get_port() == 0)
        return "idp: -p is required: the port the entrance or a proxy reaches the provider on\n";
    const std::string i = issuer();
    if (i.empty())
        return "idp: --issuer is required, or a --domain to make it https://<domain> from\n";
    const std::string host = socketley::idp::url_host(i);
    if (host.empty() || i.find_first_of("?#") != std::string::npos ||
        (!i.starts_with("https://") && !socketley::idp::local_host(host)))
        return "idp: --issuer must be an https address without a query (http only for localhost): " + i + "\n";
    if (!get_listen_path().empty())
        return "idp: --listen unix: is not served; the provider listens on its port\n";
    return {};
}

void idp_instance::on_cqe(struct io_uring_cqe*)
{
    // Every completion belongs to the run, which is its own owner; nothing lands here.
}

bool idp_instance::adopt_shared_region(void* base, size_t len)
{
    shard_slots::region* r = shard_slots::adopt(base, len);
    if (!r || m_hash_region.base())
        return false;
    // What this shard held when its last process died is given back before it hashes again.
    shard_slots::reclaim(*r, get_shard_index());
    if (len >= sizeof(hash_region))
    {
        shard_batch::reclaim(static_cast<hash_region*>(base)->checks, get_shard_index());
        shard_tally::reclaim(static_cast<hash_region*>(base)->attempts, get_shard_index());
    }
    m_hash_region = memfd_region::mapping(base, len);
    return true;
}

bool idp_instance::setup(event_loop& loop)
{
    auto run = std::make_unique<socketley::idp::idp_run>(*this, loop);
    std::string why;
    if (!run->start(why))
    {
        LOG_ERROR(("idp " + std::string(get_name()) + ": " + why).c_str());
        m_graveyard.retire(std::move(run));
        return false;
    }
    m_run = std::move(run);
    return true;
}

void idp_instance::teardown(event_loop&)
{
    m_graveyard.retire(std::move(m_run));
}

bool idp_instance::runs_drained()
{
    return m_graveyard.drain();
}

void idp_instance::on_loop_turn()
{
    m_graveyard.reap();
    if (m_run)
        m_run->on_loop_turn();
}

bool idp_instance::serve_deferred(uint64_t ticket, std::string_view, std::string_view payload)
{
    // An account is written and a code taken at the word of this provider's own shards and the daemon, no one else's.
    if (!socketley::idp::channel_request_allowed(get_name(), request_channel::serving().from, payload))
        return false;
    // Another shard's question about a code it was handed, an account it changes, or a failed sign-in.
    if (m_run && payload.starts_with(socketley::idp::cross_marker))
    {
        m_run->shard_answer(ticket, payload);
        return true;
    }
    // A search runtime following the accounts (source=idp://), with the db's call, by the name it asks under.
    if (m_run && payload.starts_with(socketley::db::call_marker))
    {
        m_run->feed_call(ticket, request_channel::serving().from, payload.substr(socketley::db::call_marker.size()));
        return true;
    }
    // Only what `socketley idp-user` sends; any other runtime's request is no command this provider takes.
    if (!m_run || !payload.starts_with(socketley::idp::command_marker))
        return false;
    m_run->command(ticket, payload);
    return true;
}

void idp_instance::on_runtime_map(std::string_view payload)
{
    std::vector<worker_proto::runtime_wire> rts;
    if (!worker_proto::decode_runtime_map(payload, rts))
        return;
    m_runtime_domains.clear();
    for (auto& r : rts)
        if (!r.domains.empty())
            m_runtime_domains.emplace(std::move(r.name), std::move(r.domains));
}

std::string idp_instance::domains_of(std::string_view runtime) const
{
    const auto it = m_runtime_domains.find(std::string(runtime));
    return it == m_runtime_domains.end() ? std::string() : it->second;
}

size_t idp_instance::get_connection_count() const
{
    return m_run ? m_run->conn_count() : 0;
}

std::string idp_instance::stats_lines() const
{
    return m_run ? m_run->stats() : std::string();
}

bool idp_instance::run_verb(uint64_t ticket, const worker_proto::verb_call& call)
{
    if (call.words.front() != "kerberos")
        return false;
    // Shard 0 runs the KDC; the others say nothing, and the join keeps what it said.
    if (call.pass == worker_proto::verb_pass::join)
    {
        answer_verb(ticket, worker_proto::join_parts(call));
        return true;
    }
    std::string text = m_run ? m_run->kerberos_text() : std::string();
    if (text.empty() && call.pass == worker_proto::verb_pass::whole)
        text = m_kerberos_port ? "error: the KDC is not running\n" : "error: no --kerberos; give the idp --kerberos 88\n";
    answer_verb(ticket, text);
    return true;
}

void idp_instance::listen_addresses(std::vector<std::string>& out) const
{
    if (get_port())
        out.push_back("tcp:" + std::to_string(get_port()));
    if (m_kerberos_port)
    {
        out.push_back("tcp:" + std::to_string(m_kerberos_port));
        out.push_back("udp:" + std::to_string(m_kerberos_port));
    }
}

uint16_t idp_instance::effective_port() const
{
    return get_port();
}
