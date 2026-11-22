// A node's health for anycast (resolver_P90 6.18): BGP is BIRD's or FRR's to speak, and they announce the anycast
// address only while this node answers. Shard 0 of a resolver asks the root's SOA through its own resolver every ten
// seconds -- the cache is not asked, so the question goes out as a client's that misses would (to the root's servers,
// the local root, or the forwarder) -- and says what it found:
//
//   <state>/dns/<name>.resolver/health   "up" or "down" on its first line, then `since`, `checked` (Unix seconds)
//                                        and `reason`; replaced whole, so a reader never sees half of it
//   the series socketley_dns_healthy     1 or 0, with socketley_dns_health_checks_total and _failed_total
//   daemon.events dns/<name>/health      each change
//
// Two answers in a row (NOERROR or NXDOMAIN) make a node up, three failures in a row down, so one lost packet does
// not withdraw a route. A stopping runtime writes down before it lets go of its sockets.
#include "dns_resolve.h"
#include "dns_instance.h"

#include "../../shared/dns/wire.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

#include <filesystem>

namespace socketley::dns
{

void resolve_role::follow_health()
{
    if (!m_lists_leader || m_stopped || !m_resolver || m_health_asked || !m_owner.get_health())
        return;
    const int64_t now = now_ms();
    if (now < m_health_next_ms)
        return;
    m_health_next_ms = now + health_every_ms;
    m_health_asked = true;
    ++m_c.health_checks;
    const int64_t asked = now;
    m_resolver->resolve(std::string_view("\0", 1), type::SOA,
                        [this, asked](const resolution& r) {
                            if (m_stopped)
                                return;
                            const int64_t ms = now_ms() - asked;
                            if (r.rcode == 0 || r.rcode == 3)
                                health_answer(true, "the root's SOA answered in " + std::to_string(ms) + " ms");
                            else
                                health_answer(false, "the root's SOA: " +
                                                          std::string(r.rcode == 2 ? "SERVFAIL" : "rcode " +
                                                                                     std::to_string(r.rcode)) +
                                                          (r.ede_text.empty() ? "" : " (" + r.ede_text + ")"));
                        },
                        now);
}

void resolve_role::health_answer(bool ok, std::string reason)
{
    m_health_asked = false;
    if (!ok)
        ++m_c.health_failed;
    m_health_good = ok ? m_health_good + 1 : 0;
    m_health_bad = ok ? 0 : m_health_bad + 1;
    const bool was = m_healthy;
    // Up at the first answer of a node that just began (nothing to flap from yet), else after two in a row.
    if (!m_healthy && ok && (m_health_good >= 2 || m_health_since_s == 0))
        m_healthy = true;
    else if (m_healthy && m_health_bad >= 3)
        m_healthy = false;
    m_health_reason = std::move(reason);
    if (was != m_healthy || m_health_since_s == 0)
    {
        m_health_since_s = wall::now_sec();
        LOG_INFO(("dns: " + std::string(m_owner.get_name()) + " is " + (m_healthy ? "up" : "down") + ": " +
                  m_health_reason)
                     .c_str());
        event("health", std::string("{\"healthy\":") + (m_healthy ? "true" : "false") + ",\"reason\":" +
                            json::quote(m_health_reason) + "}");
    }
    write_health();
}

void resolve_role::write_health() const
{
    if (!m_lists_leader)
        return;
    std::string text = m_healthy ? "up\n" : "down\n";
    text += "since " + std::to_string(m_health_since_s) + "\n";
    text += "checked " + std::to_string(wall::now_sec()) + "\n";
    text += "reason " + m_health_reason + "\n";
    std::error_code ec;
    std::filesystem::create_directories(resolver_dir(), ec);
    // Read by a script of the BGP daemon's, which may run as another user: the state of a node is no secret.
    if (!socketley::replace_file(health_path(), text, socketley::durability::none, nullptr, 0644))
        LOG_WARN(("dns: " + health_path() + " could not be written").c_str());
}

}   // namespace socketley::dns
