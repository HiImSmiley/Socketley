#include "stream_instance.h"

#include <algorithm>
#include "stream_principal_map.h"
#include "stream_nodes.h"
#include "stream_mirror.h"
#include "../../shared/storage/storage_target.h"
#include "../../shared/persist/sync_mode.h"

#include "../../shared/ipc/stream_command.h"
#include "stream_run.h"
#include "../../shared/persist/paths.h"
#include "../../shared/util/logging.h"

std::string stream_state_dir(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "stream" / std::string(runtime_name)).string();
}

stream_instance::stream_instance(std::string_view name) : runtime_instance(runtime_stream, name) {}

stream_instance::~stream_instance() = default;

std::string stream_instance::data_dir() const
{
    return data_dirs().front();
}

std::vector<std::string> stream_instance::data_dirs() const
{
    // JBOD (P3): --dir a comma list, the first holding what is the stream's own (offsets, the tier's cache).
    std::vector<std::string> out;
    for (std::string_view rest = m_dir; !rest.empty();)
    {
        const size_t comma = rest.find(',');
        std::string_view one = rest.substr(0, comma);
        while (!one.empty() && one.front() == ' ')
            one.remove_prefix(1);
        while (!one.empty() && (one.back() == ' ' || one.back() == '/'))
            one.remove_suffix(1);
        if (!one.empty() && std::find(out.begin(), out.end(), one) == out.end())
            out.emplace_back(one);
        if (comma == std::string_view::npos)
            break;
        rest.remove_prefix(comma + 1);
    }
    if (out.empty())
        out.push_back(stream_state_dir(get_name()) + "/data");
    return out;
}

std::string stream_instance::config_refusal() const
{
    if (!get_listen_path().empty())
        return "stream: --listen is refused: a Kafka client finds a broker by host and port in the metadata, and a Unix "
               "path is none\n";
    if (get_tls() && (get_cert_path().empty() || get_key_path().empty()))
        return m_dns.empty() ? "stream: --tls requires --cert and --key, the certificate the brokers present, or --dns, "
                               "whose entrance's certificate they then present\n"
                             : "stream: --dns " + m_dns + " has no entrance whose certificate --tls could present; "
                               "give --cert and --key\n";
    if (!get_ca_path().empty() && !get_tls())
        return "stream: --ca checks the certificates clients present, which needs --tls\n";
    if (!m_anonymous && m_users.empty() && m_keys.empty() && get_ca_path().empty() && m_idp.empty())
        return "stream: who may connect is not said: give --users with the accounts SASL signs in, --keys with the keys "
               "PLAIN signs in, --idp for the access "
               "tokens of an idp, --ca for clients with a certificate it signed, or --anonymous, which lets any client "
               "that reaches the port produce and consume\n";
    if (!m_idp.empty() && m_idp_audience.empty())
        return "stream: --idp signs clients in by their access tokens, so --idp-audience must name the idp's clients "
               "whose tokens are taken\n";
    if (m_idp.empty() && !m_idp_audience.empty())
        return "stream: --idp-audience names whose tokens an --idp gives; give --idp as well\n";
    if (!m_routes.empty() && m_routes.front() != '/')
        return "stream: --routes requires the absolute path of a file of topic rules, `filter -> target` a line\n";
    if (!m_acl.empty() && m_acl.front() != '/')
        return "stream: --acl requires the absolute path of a file of allow and deny rules\n";
    if (!m_keys.empty() && m_keys.front() != '/')
        return "stream: --keys requires the absolute path of a file with one key a line: name secret [admin]\n";
    if (!m_users.empty() && m_users.front() != '/')
        return "stream: --users requires the absolute path of a file socketley mqtt-passwd writes\n";
    const uint32_t port = effective_port();
    if (get_shards() > 1 && !m_no_cluster && port + get_shards() > 65535)
        return "stream: -p " + std::to_string(port) + " with --shards " + std::to_string(get_shards()) +
               " needs the ports up to " + std::to_string(port + get_shards()) + ", past 65535\n";
    if (!m_dir.empty())
        for (const auto& d : data_dirs())
            if (d.front() != '/')
                return "stream: --dir requires absolute paths of the directories the logs are kept in, comma-separated\n";
    if (socketley::persist::sync_mode m; !socketley::persist::parse_sync_mode(m_fsync, m))
        return "stream: --fsync requires always, interval or never\n";
    if (m_web != 0 && (m_web == port || (get_shards() > 1 && !m_no_cluster && m_web > port && m_web <= port + get_shards())))
        return "stream: --web " + std::to_string(m_web) + " is a Kafka port of this stream; give it a port of its own\n";
    size_t nodes = 1;
    if (!m_nodes.empty())
    {
        if (m_nodes.front() != '/')
            return "stream: --nodes requires the absolute path of a file of the cluster's nodes\n";
        socketley::stream::nodes_config cfg;
        if (std::string why; !socketley::stream::load_nodes(m_nodes, cfg, why))
            return "stream: --nodes " + why + "\n";
        nodes = cfg.nodes.size();
        // A follower fetches from the shard that leads, at its own port: one port for every shard has none.
        if (m_no_cluster && get_shards() > 1)
            return "stream: --nodes and --no-cluster do not go together with several shards: a cluster's followers "
                   "fetch from each leading shard at its own port\n";
    }
    if (m_replicas > nodes)
        return "stream: --replicas " + std::to_string(m_replicas) + " needs as many nodes, and this stream has " +
               std::to_string(nodes) + (m_nodes.empty() ? " (no --nodes)" : "") + "\n";
    if (!m_principal_rules.empty())
    {
        if (get_ca_path().empty())
            return "stream: --principal-rules maps the certificates --ca checks; give --ca as well\n";
        std::vector<socketley::stream::principal_rule> rules;
        if (std::string why; !socketley::stream::parse_principal_rules(m_principal_rules, rules, why))
            return "stream: --principal-rules: " + why + "\n";
    }
    if (!m_notify.empty() && m_notify.front() != '/')
        return "stream: --notify-targets requires the absolute path of a file of `name url` lines\n";
    if (!m_topics.empty() && m_topics.front() != '/')
        return "stream: --topics requires the absolute path of a file of declared topics, `topic <name> [setting=value …]` a line\n";
    if (m_partitions < 1 || m_partitions > 10000)
        return "stream: --partitions requires a count from 1 to 10000\n";
    if (!m_tier_storage.empty())
    {
        socketley::storage::storage_target t;
        if (std::string why; !socketley::storage::parse_storage_target(m_tier_storage, t, why, true, false))
            return "stream: --storage " + why + "\n";
        if (m_tier_credentials.empty())
            return "stream: --storage needs --credentials, the file the bucket's requests are signed with\n";
    }
    else if (!m_tier_credentials.empty())
        return "stream: --credentials signs for --storage; give it as well\n";
    if (!m_replicate.empty())
    {
        std::vector<socketley::stream::mirror_source> sources;
        if (std::string why; !socketley::stream::parse_mirror_sources(m_replicate, m_replicate_key, sources, why))
            return "stream: " + why + "\n";
    }
    else if (!m_replicate_key.empty())
        return "stream: --replicate-key signs for --replicate; give it as well\n";
    return {};
}

void stream_instance::on_cqe(struct io_uring_cqe*)
{
    // Every completion belongs to the run, which is its own owner; nothing lands here.
}

bool stream_instance::setup(event_loop& loop)
{
    return m_run.setup("stream", *this, loop);
}

void stream_instance::teardown(event_loop&)
{
    m_run.teardown();
}

bool stream_instance::runs_drained()
{
    return m_run.drained();
}

void stream_instance::on_loop_turn()
{
    m_run.on_loop_turn();
}

size_t stream_instance::get_connection_count() const
{
    return m_run ? m_run->conn_count() : 0;
}

std::string stream_instance::stats_lines() const
{
    return m_run ? m_run->stats() : std::string();
}

void stream_instance::listen_addresses(std::vector<std::string>& out) const
{
    const uint16_t p = effective_port();
    out.push_back("tcp:" + std::to_string(p));
    // Each shard is a broker of its own on the ports after the bootstrap one, unless all answer as one.
    if (get_shards() > 1 && !m_no_cluster)
        for (uint32_t s = 0; s < get_shards(); ++s)
            out.push_back("tcp:" + std::to_string(p + 1 + s));
}

uint16_t stream_instance::effective_port() const
{
    return get_port() ? get_port() : 9092;
}

bool stream_instance::serve_deferred(uint64_t ticket, std::string_view, std::string_view payload)
{
    if (!m_run || !payload.starts_with(socketley::stream::command_prefix))
        return false;
    m_run->command(ticket, payload);
    return true;
}
