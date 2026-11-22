// A cluster's resolvers kept alike (resolver_P90 8.16): the policy file -- groups, clients, devices and their ids,
// records, rules -- and every list that is a file of this machine, through the cluster directory the daemon was given
// (SOCKETLEY_DNS_CLUSTER = <cluster>/dns). Each node's shard 0 writes a file it changed there, stamped with the time
// and the node, and takes a copy there that is newer than what it holds; the policy's reload and the lists' compile
// then follow as they follow any edit. A list fetched from a URL is fetched by each node itself.
#include "dns_resolve.h"
#include "dns_instance.h"

#include "../../shared/crypto/jws.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/keyed_hash.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/wall_clock.h"

#include <unistd.h>

#include <charconv>
#include <filesystem>

namespace socketley::dns
{

namespace
{

constexpr std::string_view sync_head = "socketley-sync ";

uint64_t hash_of(std::string_view s)
{
    return siphash24(sip_key{0x736f636b65746c65ull, 0x7920636c75737465ull}, s);
}

std::string node_name()
{
    char h[256] = {};
    if (::gethostname(h, sizeof h - 1) != 0)
        return "?";
    return h;
}

// A copy in the cluster directory read: its time, and its content after the head line.
bool read_shared(const std::string& path, int64_t& ms, std::string& content)
{
    std::string f;
    if (!socketley::read_file(path, f, socketley::read_options{true, size_t(256) << 20, false}) || !f.starts_with(sync_head))
        return false;
    const size_t nl = f.find('\n');
    if (nl == std::string::npos)
        return false;
    const std::string_view head = std::string_view(f).substr(sync_head.size(), nl - sync_head.size());
    const auto r = std::from_chars(head.data(), head.data() + head.size(), ms);
    if (r.ec != std::errc{})
        return false;
    content = f.substr(nl + 1);
    return true;
}

}   // namespace

void resolve_role::follow_cluster()
{
    const char* root = settings::text("SOCKETLEY_DNS_CLUSTER");
    if (!m_lists_leader || !root || !*root)
        return;
    const std::string dir = std::string(root) + "/" + std::string(m_owner.get_name());
    // What is kept alike: the policy, and the lists that are files here, each with its copy's name in the cluster.
    const std::string from = m_policy_path + '\n' + lists_flags();
    if (from != m_synced_from)
    {
        m_synced_from = from;
        std::vector<synced> next;
        const auto add = [&](const std::string& local, const std::string& kind) {
            synced s;
            s.local = local;
            const std::string h = jws::sha256(local);
            s.shared = dir + "/" + kind + "-" + hex_encode(h.data(), 6);
            for (const auto& old : m_synced)
                if (old.local == s.local)
                    s = old;
            next.push_back(std::move(s));
        };
        add(m_policy_path, "policy");
        for (const std::string& flags : {std::string(m_owner.get_blocklist()), std::string(m_owner.get_allowlist())})
            for (std::string_view rest = flags; !rest.empty();)
            {
                const size_t c = rest.find(',');
                std::string_view item = rest.substr(0, c);
                rest = c == std::string_view::npos ? std::string_view{} : rest.substr(c + 1);
                while (!item.empty() && item.front() == ' ')
                    item.remove_prefix(1);
                while (!item.empty() && item.back() == ' ')
                    item.remove_suffix(1);
                if (!item.empty() && item.front() == '/')
                    add(std::string(item), "list");
            }
        m_synced = std::move(next);
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
    }
    for (synced& s : m_synced)
    {
        const list_stamp ls = stamp_of(s.local), ss = stamp_of(s.shared);
        if (s.begun && ls == s.local_stamp && ss == s.shared_stamp)
            continue;
        std::string local, shared;
        const bool have_local = ls.size >= 0 &&
                                socketley::read_file(s.local, local, socketley::read_options{true, size_t(256) << 20, false});
        int64_t shared_ms = 0;
        const bool have_shared = ss.size >= 0 && read_shared(s.shared, shared_ms, shared);
        const uint64_t lh = have_local ? hash_of(local) : 0;
        if (!s.begun)
        {
            // At the start the newer of the two wins: the file here by its time, the copy by the time it carries.
            s.begun = true;
            s.hash = lh;
            s.ms = have_local ? ls.mtime_ns / 1000000 : 0;
        }
        if (have_local && lh != s.hash)
        {
            // Changed here since: told to the others.
            s.hash = lh;
            s.ms = wall::now_ms();
        }
        if (have_shared && hash_of(shared) != s.hash && shared_ms > s.ms)
        {
            // Newer there: taken, and the policy's reload or the lists' compile follows from the file's new stamp.
            std::string why;
            if (socketley::replace_file(s.local, shared, socketley::durability::data, &why))
            {
                s.hash = hash_of(shared);
                s.ms = shared_ms;
                LOG_INFO(("dns " + std::string(m_owner.get_name()) + ": " + s.local + " taken from the cluster").c_str());
            }
            else
                LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + s.local + " could not take the cluster's copy: " +
                          why).c_str());
        }
        else if (have_local && (!have_shared || hash_of(shared) != s.hash))
        {
            // Newer here, or the first to have it: written for the others.
            std::string why;
            if (!socketley::replace_file(s.shared,
                                         std::string(sync_head) + std::to_string(s.ms) + " " + node_name() + "\n" + local,
                                         socketley::durability::data, &why))
                LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": the cluster's copy of " + s.local +
                          " could not be written: " + why).c_str());
        }
        s.local_stamp = stamp_of(s.local);
        s.shared_stamp = stamp_of(s.shared);
    }
}

}   // namespace socketley::dns
