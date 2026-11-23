#include "search_instance.h"

#include <unistd.h>

#include <algorithm>
#include <fstream>
#include <string>
#include "../../shared/persist/sync_mode.h"

#include "search_run.h"
#include "../../shared/lua/search_call.h"
#include "../../shared/persist/paths.h"
#include "../../shared/util/logging.h"
#include "../../shared/search/doc_store.h"

search_instance::search_instance(std::string_view name) : runtime_instance(runtime_search, name) {}

search_instance::~search_instance() = default;

std::string search_instance::data_dir() const
{
    return m_dir.empty() ? (socketley_paths::resolve().state_dir / "search" / std::string(get_name())).string() : m_dir;
}

std::string search_instance::config_refusal() const
{
    if (!get_listen_path().empty())
        return "search: --listen unix: is not served; the runtime listens on its port\n";
    if (m_keys.empty() && m_idp.empty() && !m_anonymous)
        return "search: give --keys, the file of the keys that may ask (an admin key is the master key), --idp, "
               "whose accounts search, or --anonymous for a port only this machine reaches\n";
    if (m_anonymous && !m_keys.empty())
        return "search: --anonymous lets anyone ask, so it does not go with --keys\n";
    if (m_anonymous && !m_idp.empty())
        return "search: --anonymous lets anyone ask, so it does not go with --idp\n";
    if (m_apis.find("meilisearch") == std::string::npos)
        return "search: --apis must name meilisearch, with elasticsearch and typesense beside it or not\n";
    if (!m_notify_targets.empty() && m_notify_targets.front() != '/')
        return "search: --notify-targets requires the absolute path of a file with one target a line: name url\n";
    if (!m_schema.empty() && m_schema.front() != '/')
        return "search: --schema requires the absolute path of a file with one index a line: name access field...\n";
    if (!m_dir.empty() && m_dir.front() != '/')
        return "search: --dir requires the absolute path of the directory the indexes are kept in\n";
    if (socketley::persist::sync_mode m; !socketley::persist::parse_sync_mode(m_fsync, m))
        return "search: --fsync requires always, interval or never\n";
    if (get_shards() > 64)
        return "search: --shards takes at most 64, the most partitions an index has\n";
    return {};
}

bool search_instance::serve_deferred(uint64_t ticket, std::string_view, std::string_view payload)
{
    // A sibling shard's share of a task, its refresh, or a request it hands shard 0.
    if (m_run && payload.starts_with(socketley::search::shard_marker))
    {
        m_run->shard_call(ticket, payload);
        return true;
    }
    // Only what socketley.search sends; any other runtime's request is no call this runtime takes.
    if (!m_run || !payload.starts_with(socketley::search::call_marker))
        return false;
    m_run->call(ticket, payload.substr(socketley::search::call_marker.size()));
    return true;
}

void search_instance::on_cqe(struct io_uring_cqe*)
{
    // Every completion belongs to the run, which is its own owner; nothing lands here.
}

bool search_instance::setup(event_loop& loop)
{
    auto run = std::make_unique<socketley::search::search_run>(*this, loop);
    std::string why;
    if (!run->start(why))
    {
        LOG_ERROR(("search " + std::string(get_name()) + ": " + why).c_str());
        m_graveyard.retire(std::move(run));
        return false;
    }
    m_run = std::move(run);
    return true;
}

void search_instance::teardown(event_loop&)
{
    m_graveyard.retire(std::move(m_run));
}

bool search_instance::runs_drained()
{
    return m_graveyard.drain();
}

namespace
{

// The memory this process may use: the machine's, or less where its cgroup (v2) sets memory.max, as in a container.
uint64_t memory_limit()
{
    const long pages = ::sysconf(_SC_PHYS_PAGES), page = ::sysconf(_SC_PAGESIZE);
    uint64_t memory = pages > 0 && page > 0 ? static_cast<uint64_t>(pages) * static_cast<uint64_t>(page) : 0;
    std::ifstream self("/proc/self/cgroup");
    std::string line;
    while (std::getline(self, line))
        if (line.rfind("0::", 0) == 0)
        {
            std::ifstream max("/sys/fs/cgroup" + line.substr(3) + "/memory.max");
            uint64_t limit = 0;
            if (max >> limit && limit > 0)
                memory = memory ? std::min(memory, limit) : limit;
        }
    return memory;
}

}   // namespace

void search_instance::on_loop_turn()
{
    // --cache, applied when it changes, so an edit takes effect without a restart; unset, the machine's share.
    if (m_cache_applied != m_cache_bytes)
    {
        uint64_t bytes = m_cache_bytes;
        if (!bytes)
        {
            bytes = std::clamp<uint64_t>(memory_limit() / 8, 256ull << 20, 8ull << 30);
        }
        socketley::search::set_doc_cache_bytes(bytes);
        m_cache_applied = m_cache_bytes;
    }
    m_graveyard.reap();
    if (m_run)
        m_run->on_loop_turn();
}

size_t search_instance::get_connection_count() const
{
    return m_run ? m_run->conn_count() : 0;
}

std::string search_instance::stats_lines() const
{
    return m_run ? m_run->stats() : std::string();
}

void search_instance::listen_addresses(std::vector<std::string>& out) const
{
    out.push_back("tcp:" + std::to_string(effective_port()));
}

uint16_t search_instance::effective_port() const
{
    return get_port() ? get_port() : 7700;
}
