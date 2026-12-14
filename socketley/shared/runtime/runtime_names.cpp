#include "runtime_names.h"
#include "../net/bind_address.h"
#include "runtime_instance.h"
#include "../../runtime/mail/mail_instance.h"
#include "../../runtime/proxy/proxy_instance.h"
#include "../../runtime/storage/storage_instance.h"
#include "../../runtime/dns/dns_instance.h"
#include "../../runtime/tunnel/tunnel_instance.h"
#include "../../runtime/mesh/mesh_instance.h"
#include "../../runtime/sql/sql_instance.h"
#include "../../runtime/idp/idp_instance.h"
#include "../util/text_list.h"

#include <algorithm>

namespace runtime_names
{

namespace
{

void add_list(std::string_view csv, std::vector<std::string>& out, bool with_wildcard)
{
    while (!csv.empty())
    {
        std::string n = normal(socketley::take_item(csv));
        if (!n.empty())
        {
            if (with_wildcard && !n.starts_with("*."))
                out.push_back("*." + n);
            out.push_back(std::move(n));
        }
    }
}

}   // namespace

std::string normal(std::string_view name)
{
    std::string n;
    for (char c : name)
        if (c != ' ' && c != '\t')
            n += (c >= 'A' && c <= 'Z') ? static_cast<char>(c | 0x20) : c;
    while (!n.empty() && n.back() == '.')
        n.pop_back();
    return n;
}

namespace
{

// A tunnel edge's service is named beside the edge, `ollama` for an edge called `edge`, so it reads as any other; an
// edge named as a whole domain has no name beside it, and its services none.
std::string service_name(std::string_view edge_name, std::string_view service)
{
    const size_t dot = edge_name.find('.');
    if (dot == std::string_view::npos)
        return std::string(service);
    if (edge_name.find('.', dot + 1) == std::string_view::npos)
        return {};
    return std::string(service) + std::string(edge_name.substr(dot));
}

// The names of an edge's HTTP services with the socket each is served on.
std::vector<std::pair<std::string, std::string>> edge_services(const runtime_instance& rt)
{
    std::vector<std::pair<std::string, std::string>> out;
    if (rt.get_type() != runtime_tunnel)
        return out;
    const std::string_view domains = rt.get_domains();
    const std::string base = normal(domains.substr(0, domains.find(',')));
    if (base.empty())
        return out;
    for (auto& [svc, sock] : static_cast<const tunnel_instance&>(rt).http_services())
        if (std::string name = service_name(base, svc); !name.empty())
            out.emplace_back(std::move(name), std::move(sock));
    return out;
}

// The names `rt` itself is reached by, without the services of an edge.
std::vector<std::string> own(const runtime_instance& rt, bool with_buckets)
{
    std::vector<std::string> out;
    if (rt.get_type() == runtime_storage)
    {
        const auto& stg = static_cast<const storage_instance&>(rt);
        add_list(stg.get_domain(), out, with_buckets);
        add_list(stg.get_website_domain(), out, with_buckets);
    }
    add_list(rt.get_domains(), out, false);
    // A mail runtime's webmail answers mail clients too, under the names they ask for its zones' setup.
    if (rt.get_type() == runtime_mail && static_cast<const mail_instance&>(rt).get_web_port() && !rt.get_domains().empty())
    {
        out.emplace_back("autoconfig");
        out.emplace_back("autodiscover");
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

}   // namespace

std::vector<std::string> of(const runtime_instance& rt, bool with_buckets)
{
    std::vector<std::string> out = own(rt, with_buckets);
    for (auto& [name, sock] : edge_services(rt))
        out.push_back(std::move(name));
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

bool is_entrance(const runtime_instance& rt)
{
    if (rt.get_type() != runtime_proxy)
        return false;
    const auto& prx = static_cast<const proxy_instance&>(rt);
    return prx.get_protocol() == protocol_http && prx.get_backends().empty();
}

std::string issuer_host(const runtime_instance& rt)
{
    if (rt.get_type() != runtime_idp)
        return {};
    const std::string url = static_cast<const idp_instance&>(rt).issuer();
    std::string_view h(url);
    if (const size_t s = h.find("://"); s != std::string_view::npos)
        h.remove_prefix(s + 3);
    h = h.substr(0, h.find_first_of("/?#"));
    if (const size_t at = h.rfind('@'); at != std::string_view::npos)
        h.remove_prefix(at + 1);
    if (h.starts_with('['))
        h = h.substr(1, h.find(']') == std::string_view::npos ? h.size() - 1 : h.find(']') - 1);
    else if (const size_t colon = h.rfind(':'); colon != std::string_view::npos)
        h = h.substr(0, colon);
    return normal(h);
}

std::vector<std::string> mail_hosts(const runtime_instance& rt)
{
    std::vector<std::string> out;
    if (rt.get_type() != runtime_mail)
        return out;
    const auto& mail = static_cast<const mail_instance&>(rt);
    if (!mail.get_hostname().empty())
        out.push_back(normal(mail.get_hostname()));
    for (const std::string& d : mail.domains())
    {
        out.push_back(normal(d));
        out.push_back("*." + normal(d));
    }
    return out;
}

bool reached_by_address(const runtime_instance& rt)
{
    if (rt.get_type() == runtime_storage)
        return static_cast<const storage_instance&>(rt).get_domain().empty();
    const std::string host = issuer_host(rt);
    if (host.empty())
        return false;
    // An address is all digits and dots, or has a colon; a name has neither.
    return host.find(':') != std::string::npos ||
           std::all_of(host.begin(), host.end(), [](char c) { return (c >= '0' && c <= '9') || c == '.'; });
}

bool speaks_http(const runtime_instance& rt)
{
    if (rt.web_port() != 0)
        return true;
    switch (rt.get_type())
    {
        case runtime_server:
        case runtime_storage:
        case runtime_idp:
        case runtime_db:
        case runtime_metrics:
        case runtime_mcp:
        case runtime_web:
        case runtime_search:
            return true;
        case runtime_proxy:
            return static_cast<const proxy_instance&>(rt).get_protocol() == protocol_http && !is_entrance(rt);
        case runtime_dns:
            return static_cast<const dns_instance&>(rt).serves_doh();
        case runtime_tunnel:
            return static_cast<const tunnel_instance&>(rt).get_mode() == tunnel_instance::mode::edge;
        case runtime_mesh:
            return static_cast<const mesh_instance&>(rt).get_mode() != mesh_instance::mode::node;
        case runtime_client:
        case runtime_cache:
        case runtime_sync:
        case runtime_mqtt:
        case runtime_mail:
        case runtime_stream:
        case runtime_sql:
        case runtime_shield:
            return false;
    }
    // A registered type speaks what its manifest says, which is not HTTP behind the entrance.
    return false;
}

namespace
{

// Where the entrance reaches a runtime, empty for none: its web port (mail's webmail, a stream's REST), whose TLS is the
// entrance's while its own --tls is for its own protocol, and any other's own port where it does not terminate TLS.
std::string http_address(const runtime_instance& r)
{
    if (const uint16_t web = r.web_port())
        return "127.0.0.1:" + std::to_string(web);
    // A dns runtime's DoH listener, which is plain HTTP on loopback whatever --tls says of DoT.
    if (r.get_type() == runtime_dns)
    {
        const auto& d = static_cast<const dns_instance&>(r);
        // Its own TLS on a port of --bind's: no entrance reaches it, as no other runtime with --tls is reached.
        if (d.doh_own_tls())
            return {};
        if (d.get_doh_unix())
        {
            const std::string sock = dns_instance::doh_socket(d.get_name());
            return sock.empty() ? std::string() : "unix:" + sock;
        }
        return "127.0.0.1:" + std::to_string(d.get_doh_port());
    }
    if (r.get_tls())
        return {};
    if (!r.get_listen_path().empty())
        return "unix:" + std::string(r.get_listen_path());
    return socketley::net::bind_authority(r.get_bind_address(), r.effective_port());
}

// Where the entrance passes a runtime's connections through as they came, empty for none: a runtime that ends its own
// TLS on its own port, which its --tls says (a dns runtime's DoT and DoH are its own business).
std::string pass_address(const runtime_instance& r)
{
    if (!r.get_tls() || r.get_type() == runtime_dns || r.web_port() != 0 || !r.get_listen_path().empty())
        return {};
    const uint16_t port = r.effective_port() != 0 ? r.effective_port() : r.get_port();
    if (port == 0)
        return {};
    return socketley::net::bind_authority(r.get_bind_address(), port);
}

// Where the entrance passes a Postgres client's direct TLS (ALPN postgresql) for a sql runtime that ends its own TLS:
// its own port, also when its --web port takes the name's HTTP; MySQL's TLS starts after a greeting, so never.
std::string postgres_address(const runtime_instance& r)
{
    if (r.get_type() != runtime_sql || !r.get_tls() || !r.get_listen_path().empty() ||
        static_cast<const sql_instance&>(r).get_protocol() != sql_instance::protocol::postgres)
        return {};
    const uint16_t port = r.effective_port() != 0 ? r.effective_port() : r.get_port();
    if (port == 0)
        return {};
    return socketley::net::bind_authority(r.get_bind_address(), port);
}

}   // namespace

std::string refusal(const runtime_instance& rt, const std::vector<const runtime_instance*>& others)
{
    // Its own names against all of every other's, an edge's services among them.
    const auto mine = own(rt, false);
    if (mine.empty())
        return {};
    if (is_entrance(rt))
        return "--domain: a proxy without --backend is the entrance every name is reached through, and has no name "
               "of its own; give the names to the runtimes behind it\n";
    const std::string_view group = rt.get_group();
    for (const runtime_instance* o : others)
    {
        if (!o || o == &rt || o->get_name() == rt.get_name())
            continue;
        // The runtimes of one group share a name: a proxy spreads its requests over them.
        if (!group.empty() && o->get_group() == group)
            continue;
        for (const auto& n : of(*o))
            if (std::binary_search(mine.begin(), mine.end(), n))
                return "--domain: " + n + " is already the name of runtime '" + std::string(o->get_name()) +
                       "'; a name belongs to one runtime, or to the runtimes of one group (-g)\n";
    }
    return {};
}

std::string entrance_table(const runtime_instance& entrance, const std::vector<const runtime_instance*>& all,
                           const std::function<std::vector<std::string>(const runtime_instance&)>& origins_of)
{
    std::vector<std::string> zones;
    for (const runtime_instance* r : all)
        if (r && r->get_type() == runtime_dns &&
            static_cast<const dns_instance*>(r)->get_proxy() == entrance.get_name())
            for (auto& z : origins_of(*r))
                zones.push_back(normal(z));
    std::sort(zones.begin(), zones.end());
    zones.erase(std::unique(zones.begin(), zones.end()), zones.end());

    // Name -> the addresses of the runtimes that have it, ordered so the text is the same every time it is built.
    std::vector<std::pair<std::string, std::vector<std::string>>> routes;
    const auto add = [&](const std::string& name, const std::string& addr)
    {
        auto it = std::find_if(routes.begin(), routes.end(), [&](const auto& r) { return r.first == name; });
        if (it == routes.end())
            routes.push_back({name, {addr}});
        else if (std::find(it->second.begin(), it->second.end(), addr) == it->second.end())
            it->second.push_back(addr);
    };
    // A resolver's names also say where its DoH mailboxes are (`doh <name> <runtime>:<mailboxes>`), one a shard
    // serving DoH, which the entrance hands a request's DNS message to rather than relaying the request to the route.
    std::vector<std::pair<std::string, std::vector<std::string>>> dohs;
    const auto add_doh = [&](const std::string& name, const std::string& box)
    {
        auto it = std::find_if(dohs.begin(), dohs.end(), [&](const auto& r) { return r.first == name; });
        if (it == dohs.end())
            dohs.push_back({name, {box}});
        else if (std::find(it->second.begin(), it->second.end(), box) == it->second.end())
            it->second.push_back(box);
    };
    // Name -> where a runtime that ends its own TLS is passed through to.
    std::vector<std::pair<std::string, std::vector<std::string>>> passes;
    const auto add_pass = [&](const std::string& name, const std::string& addr)
    {
        auto it = std::find_if(passes.begin(), passes.end(), [&](const auto& r) { return r.first == name; });
        if (it == passes.end())
            passes.push_back({name, {addr}});
        else if (std::find(it->second.begin(), it->second.end(), addr) == it->second.end())
            it->second.push_back(addr);
    };
    for (const runtime_instance* r : all)
    {
        if (!r || r == &entrance || !speaks_http(*r))
            continue;
        if (const std::string pass = pass_address(*r); !pass.empty())
        {
            for (const auto& n : own(*r, /*with_buckets=*/false))
            {
                const bool relative = n.find('.') == std::string::npos ||
                                      (n.starts_with("*.") && n.find('.', 2) == std::string::npos);
                if (!relative)
                    add_pass(n, pass);
                else
                    for (const auto& z : zones)
                        add_pass(n + "." + z, pass);
            }
            continue;
        }
        const std::string addr = http_address(*r);
        if (addr.empty())
            continue;
        std::string box;
        if (r->get_type() == runtime_dns)
        {
            const auto& d = static_cast<const dns_instance&>(*r);
            // A unix listener is shard 0's alone, and so is the mailbox beside it.
            const uint32_t shards = d.get_doh_unix() ? 1 : std::max<uint32_t>(d.get_shards(), 1);
            box = std::string(d.get_name()) + ":" + std::to_string(shards);
        }
        for (const auto& n : own(*r, /*with_buckets=*/true))
        {
            const bool relative = n.find('.') == std::string::npos ||
                                  (n.starts_with("*.") && n.find('.', 2) == std::string::npos);
            if (!relative)
            {
                add(n, addr);
                if (!box.empty())
                    add_doh(n, box);
            }
            else
                for (const auto& z : zones)
                {
                    add(n + "." + z, addr);
                    if (!box.empty())
                        add_doh(n + "." + z, box);
                }
        }
    }
    // Each HTTP service of a tunnel edge goes to the socket the edge serves it on, unless a runtime or an edge before
    // it has that name, since one name spread over two machines would hand visitors to either.
    // A runtime's wildcard counts as having the name too, since an exact route would take it from under the wildcard.
    const auto routed = [&](const std::string& name)
    {
        return std::any_of(routes.begin(), routes.end(), [&](const auto& r) {
            return r.first == name || (r.first.starts_with("*.") && name.size() > r.first.size() - 1 &&
                                       name.ends_with(std::string_view(r.first).substr(1)));
        });
    };
    // Edges in the order of their names, so which keeps a name both have does not hang on the order runtimes are listed.
    std::vector<const runtime_instance*> edges;
    for (const runtime_instance* r : all)
        if (r && r->get_type() == runtime_tunnel && speaks_http(*r))
            edges.push_back(r);
    std::sort(edges.begin(), edges.end(), [](const auto* a, const auto* b) { return a->get_name() < b->get_name(); });
    for (const runtime_instance* r : edges)
    {
        for (const auto& [name, sock] : edge_services(*r))
        {
            if (name.find('.') != std::string::npos)
            {
                if (!routed(name))
                    add(name, "unix:" + sock);
            }
            else
                for (const auto& z : zones)
                    if (!routed(name + "." + z))
                        add(name + "." + z, "unix:" + sock);
        }
    }
    std::sort(routes.begin(), routes.end());
    // SMB over QUIC, for the storage runtimes without a QUIC endpoint of their own that serve it: the entrance relays
    // the one stream of a connection whose ALPN is smb to the node of the runtime the server name is.
    std::vector<std::pair<std::string, std::string>> smb;
    for (const runtime_instance* r : all)
    {
        if (!r || r->get_type() != runtime_storage || r->get_tls())
            continue;
        const auto& st = static_cast<const storage_instance&>(*r);
        if (!st.smb_quic())
            continue;
        const std::string node = storage_instance::smb_relay_socket(r->get_name());
        if (node.empty())
            continue;
        for (const auto& n : own(*r, /*with_buckets=*/false))
        {
            if (n.find('.') != std::string::npos)
                smb.emplace_back(n, node);
            else
                for (const auto& z : zones)
                    smb.emplace_back(n + "." + z, node);
        }
    }
    std::sort(smb.begin(), smb.end());
    // Postgres' direct TLS by ALPN, decided before the names' HTTP routes and passthroughs.
    std::vector<std::pair<std::string, std::vector<std::string>>> pgs;
    for (const runtime_instance* r : all)
    {
        if (!r || r == &entrance)
            continue;
        const std::string addr = postgres_address(*r);
        if (addr.empty())
            continue;
        for (const auto& n : own(*r, /*with_buckets=*/false))
        {
            const bool relative = n.find('.') == std::string::npos ||
                                  (n.starts_with("*.") && n.find('.', 2) == std::string::npos);
            std::vector<std::string> names;
            if (!relative)
                names.push_back(n);
            else
                for (const auto& z : zones)
                    names.push_back(n + "." + z);
            for (const auto& full : names)
            {
                auto it = std::find_if(pgs.begin(), pgs.end(), [&](const auto& e) { return e.first == full; });
                if (it == pgs.end())
                    pgs.push_back({full, {addr}});
                else if (std::find(it->second.begin(), it->second.end(), addr) == it->second.end())
                    it->second.push_back(addr);
            }
        }
    }
    std::sort(pgs.begin(), pgs.end());
    std::string out;
    for (const auto& z : zones)
        out += "zone " + z + "\n";
    for (const auto& [name, node] : smb)
        out += "smb " + name + " unix:" + node + "\n";
    for (auto& [name, addrs] : routes)
    {
        std::sort(addrs.begin(), addrs.end());
        out += "route " + name;
        for (const auto& a : addrs)
            out += " " + a;
        out += "\n";
    }
    // After the routes too: an entrance that does not know the line reaches none of these names, as before.
    std::sort(passes.begin(), passes.end());
    for (auto& [name, addrs] : passes)
    {
        std::sort(addrs.begin(), addrs.end());
        out += "passthrough " + name;
        for (const auto& a : addrs)
            out += " " + a;
        out += "\n";
    }
    // Last, so an entrance that does not know the line skips it.
    for (auto& [name, addrs] : pgs)
    {
        std::sort(addrs.begin(), addrs.end());
        out += "postgresql " + name;
        for (const auto& a : addrs)
            out += " " + a;
        out += "\n";
    }
    // After the routes, so an entrance that does not know the line skips it and relays as before.
    std::sort(dohs.begin(), dohs.end());
    for (auto& [name, boxes] : dohs)
    {
        std::sort(boxes.begin(), boxes.end());
        out += "doh " + name;
        for (const auto& b : boxes)
            out += " " + b;
        out += "\n";
    }
    return out;
}

}   // namespace runtime_names
