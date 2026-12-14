#include "shield_instance.h"

#include <algorithm>

#include "shield_run.h"
#include "../../shared/net/list_fetch.h"
#include "../../shared/persist/paths.h"
#include "../../shared/ipc/worker_protocol.h"

shield_instance::shield_instance(std::string_view name) : runtime_instance(runtime_shield, name) {}

shield_instance::~shield_instance() = default;

std::string shield_instance::state_dir() const
{
    return (socketley_paths::resolve().state_dir / "shield" / std::string(get_name())).string();
}

std::string shield_instance::config_refusal() const
{
    for (const std::string& i : socketley::net::lists::split(m_interfaces))
        // IFNAMSIZ less its NUL, and the characters the kernel refuses in a name.
        if (i.size() > 15 || i == "." || i == ".." ||
            std::any_of(i.begin(), i.end(), [](char c) { return c == '/' || c == ':' || c <= ' '; }))
            return "shield: --interface takes interface names, such as eth0 or eth0,eth1: " + i + "\n";
    for (const bool allow : {false, true})
        for (const std::string& s : socketley::net::lists::split(allow ? m_allowlist : m_blocklist))
            if (!socketley::net::lists::fetched(s) && (s.empty() || s.front() != '/'))
                return std::string("shield: --") + (allow ? "allowlist" : "blocklist") +
                       " takes absolute paths and https:// addresses: " + s + "\n";
    if (socketley::net::lists::split(m_blocklist).size() > 64)
        return "shield: --blocklist takes at most 64 lists\n";
    return {};
}

void shield_instance::on_cqe(struct io_uring_cqe*)
{
    // Every completion belongs to the run, which is its own owner.
}

bool shield_instance::setup(event_loop& loop)
{
    if (!m_run.setup("shield", *this, loop))
        return false;
    m_run->daemon_ports(m_daemon_ports);
    return true;
}

void shield_instance::teardown(event_loop&)
{
    m_run.teardown();
}

bool shield_instance::runs_drained()
{
    return m_run.drained();
}

void shield_instance::on_loop_turn()
{
    m_run.on_loop_turn();
}

size_t shield_instance::get_connection_count() const
{
    return 0;
}

std::string shield_instance::stats_lines() const
{
    return m_run ? m_run->stats() : std::string();
}

bool shield_instance::run_verb(uint64_t ticket, const worker_proto::verb_call& call)
{
    if (call.words.empty())
        return false;
    const std::string_view v = call.words.front();
    if (v != "bans" && v != "ban" && v != "unban" && v != "why")
        return false;
    answer_verb(ticket, m_run ? m_run->verb(call.words) : std::string("error: the shield is not running\n"));
    return true;
}

void shield_instance::on_runtime_map(std::string_view payload)
{
    std::vector<worker_proto::runtime_wire> rts;
    if (!worker_proto::decode_runtime_map(payload, rts))
        return;
    m_daemon_ports.clear();
    for (const auto& r : rts)
        if (r.port)
            m_daemon_ports.push_back(r.port);
    std::sort(m_daemon_ports.begin(), m_daemon_ports.end());
    if (m_run)
        m_run->daemon_ports(m_daemon_ports);
}
