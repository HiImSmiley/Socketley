#pragma once
// Host names resolved without the event loop waiting: the loop's own resolver is asked first (dns_client), and only
// a name it cannot say about goes to the system's on a thread of its own, its answer taken up by the caller on a later
// turn, so a resolver that hangs costs the loop nothing either way.
//
// The caller asks again until the answer is there -- a timer or a retry it already has -- which is also what reads
// the loop resolver's answer off its socket.
//
// An answer is kept as long as its records say (at least a second, at most `most`, an hour unless the caller says), and
// one with no time to live of its own -- /etc/hosts, a literal, the system's resolver -- for `fresh`. At most eight threads of a process wait on
// the system's resolver at once; a name past them stays pending and is handed to one when one comes back.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <vector>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dns_client.h"
#include "endpoint.h"
#include "../util/transparent_string.h"

namespace socketley
{

class async_resolver
{
public:
    using address = endpoint;

    enum class state : uint8_t { pending, ready, failed };

    // The port written into an address the lookup gave, which asks for none.
    static void set_port(address& a, uint16_t port)
    {
        if (a.addr.ss_family == AF_INET)
            reinterpret_cast<sockaddr_in*>(&a.addr)->sin_port = htons(port);
        else if (a.addr.ss_family == AF_INET6)
            reinterpret_cast<sockaddr_in6*>(&a.addr)->sin6_port = htons(port);
    }

    // What is known of `host` for `family` (AF_INET, AF_INET6 or AF_UNSPEC): a lookup is started when there is
    // none or the last answer has outlived its time to live (`fresh` for one that has none), and `out` holds the
    // addresses when the state is ready.
    state lookup(const std::string& host, int family, std::vector<address>& out,
                 std::chrono::seconds fresh = std::chrono::seconds(30),
                 std::chrono::seconds most = std::chrono::seconds(3600))
    {
        const std::string key = host + '\n' + std::to_string(family);
        const auto now = std::chrono::steady_clock::now();
        // Bounded, since names come from configuration and a map of them is that small; pruned before the reference
        // below is taken, which a prune after it could erase.
        if (m_entries.size() >= max_entries && m_entries.find(key) == m_entries.end())
            prune(now);
        auto& e = m_entries[key];
        if (e && e->done.load(std::memory_order_acquire))
        {
            // A failure is held a second only, so a name that comes up is found by the next tick that asks.
            if (now - e->at < (e->addrs.empty() ? std::min(e->keep, std::chrono::seconds(1)) : e->keep))
            {
                if (e->addrs.empty())
                    return state::failed;
                out = e->addrs;
                return state::ready;
            }
            e.reset();
        }
        if (!e)
        {
            e = std::make_shared<entry>();
            e->at = now;
            e->keep = std::min(fresh, most);
            e->on_loop = true;
        }
        if (e->on_loop)
        {
            std::vector<address> got;
            uint32_t ttl = UINT32_MAX;
            switch (dns_client::here().ask(host, family, got, &ttl))
            {
                case dns_client::state::pending:
                    return state::pending;
                case dns_client::state::ready:
                    e->on_loop = false;
                    e->addrs   = got;
                    e->at      = now;
                    if (ttl != UINT32_MAX)
                        e->keep = std::chrono::seconds(
                            std::clamp<int64_t>(ttl, 1, std::max<int64_t>(1, most.count())));
                    e->done.store(true, std::memory_order_release);
                    out = std::move(got);
                    return state::ready;
                case dns_client::state::unsure:
                    e->on_loop = false;
                    break;
            }
        }
        if (!e->asked)
            start_thread(e, host, family);
        return state::pending;
    }

    // How many threads of this process wait on the system's resolver now, for a test to read.
    static int threads_waiting() { return waiting().load(std::memory_order_relaxed); }

    // The same question waited for, for a start path that waits for its dial anyway: the loop's resolver asked until
    // it answers, and a name it cannot say the system's on a thread, either one given up on after `within`.
    state lookup_now(const std::string& host, int family, std::vector<address>& out,
                     std::chrono::milliseconds within = std::chrono::milliseconds(2000))
    {
        const auto until = std::chrono::steady_clock::now() + within;
        state st;
        while ((st = lookup(host, family, out)) == state::pending && std::chrono::steady_clock::now() < until)
            ::usleep(500);
        return st == state::pending ? state::failed : st;
    }

    // Forgets what is known of `host`, so the next lookup asks again at once, as after a connect that failed.
    void forget(const std::string& host)
    {
        for (auto it = m_entries.begin(); it != m_entries.end();)
            it = it->first.compare(0, host.size() + 1, host + '\n') == 0 && it->second &&
                         it->second->done.load(std::memory_order_acquire)
                     ? m_entries.erase(it) : std::next(it);
    }

private:
    struct entry
    {
        std::atomic<bool>                     done{false};
        std::chrono::steady_clock::time_point at{};
        std::chrono::seconds                  keep{30};
        std::vector<address>                  addrs;
        // Still with the loop's resolver, which no thread touches.
        bool                                  on_loop{false};
        // Handed to a thread of its own; until then it waits for one of the eight to come back.
        bool                                  asked{false};
    };

    static constexpr size_t max_entries = 1024;
    static constexpr int    max_threads = 8;

    static std::atomic<int>& waiting()
    {
        static std::atomic<int> n{0};
        return n;
    }

    static void start_thread(const std::shared_ptr<entry>& e, const std::string& host, int family)
    {
        if (waiting().fetch_add(1, std::memory_order_relaxed) >= max_threads)
        {
            waiting().fetch_sub(1, std::memory_order_relaxed);
            return;
        }
        try
        {
            std::thread([job = e, host, family]() {
                answer(*job, host, family);
                waiting().fetch_sub(1, std::memory_order_relaxed);
            }).detach();
            e->asked = true;
        }
        catch (const std::system_error&)
        {
            waiting().fetch_sub(1, std::memory_order_relaxed);
        }
    }

    static void answer(entry& e, const std::string& host, int family)
    {
        e.addrs = resolve_all(host, nullptr, family);
        e.at = std::chrono::steady_clock::now();
        e.done.store(true, std::memory_order_release);
    }

    void prune(std::chrono::steady_clock::time_point now)
    {
        for (auto it = m_entries.begin(); it != m_entries.end();)
            it = !it->second || (it->second->done.load(std::memory_order_acquire) &&
                                 now - it->second->at >= it->second->keep)
                     ? m_entries.erase(it) : std::next(it);
    }

    std::unordered_map<std::string, std::shared_ptr<entry>, string_hash, string_equal> m_entries;
};

}  // namespace socketley
