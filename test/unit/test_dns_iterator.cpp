// The resolver's iteration against a network in this process: its servers are the authoritative runtime's own
// answer() over zones parsed here, and a few written by hand to lie, stay silent, or cut their answers short.
#include "doctest.h"

#include <arpa/inet.h>
#include <algorithm>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <sys/mman.h>
#include <vector>

#include "runtime/dns/dns_answer.h"
#include "runtime/dns/dns_zone.h"
#include "shared/dns/cache.h"
#include "shared/dns/message.h"
#include "shared/dns/resolver.h"
#include "shared/dns/wire.h"

using namespace socketley::dns;

namespace
{

zone parse(const char* text)
{
    zone z;
    std::string why;
    REQUIRE_MESSAGE(parse_zone(text, {}, z, why), why);
    return z;
}

std::string text_of(const server& s)
{
    char buf[INET6_ADDRSTRLEN] = "?";
    if (s.addr.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(s.addr).sin_addr, buf, sizeof buf);
    else
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(s.addr).sin6_addr, buf, sizeof buf);
    return buf;
}

server at(const char* ip, uint16_t port = 53)
{
    server s;
    auto& a = reinterpret_cast<sockaddr_in&>(s.addr);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    REQUIRE(::inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    s.len = sizeof(sockaddr_in);
    return s;
}

// The question's name in a query, folded, as text.
std::string asked_name(const std::string& q)
{
    uint8_t n[max_name];
    size_t next = 0;
    const size_t len = read_name(reinterpret_cast<const uint8_t*>(q.data()), q.size(), header_len, n, next);
    return to_text(std::string_view(reinterpret_cast<char*>(n), len));
}

struct net : resolver_transport
{
    using handler = std::function<std::string(const std::string& query, bool tcp)>;
    struct pending
    {
        uint64_t ticket;
        server to;
        std::string query;
        bool tcp;
    };
    std::deque<pending> queue;
    std::map<std::string, handler> servers;
    std::vector<std::pair<std::string, std::string>> asked;   // server, name
    std::set<uint64_t> cancelled;
    int udp = 0, tcp = 0;
    // RFC 9539: the probes asked for, every question's transport, and encrypted questions made to fail.
    std::vector<server> probes;
    std::vector<server> sent_to;
    bool fail_encrypted = false;

    bool probe_dot(const server& to, const sockaddr_storage&, const uint8_t*, size_t) override
    {
        probes.push_back(to);
        return true;
    }

    bool send(uint64_t ticket, const server& to, const uint8_t* q, size_t len, bool over_tcp) override
    {
        sent_to.push_back(to);
        queue.push_back({ticket, to, std::string(reinterpret_cast<const char*>(q), len), over_tcp});
        asked.emplace_back(text_of(to), asked_name(queue.back().query));
        ++(over_tcp ? tcp : udp);
        return true;
    }
    void cancel(uint64_t ticket) override { cancelled.insert(ticket); }

    void serve(const char* ip, const zone& z)
    {
        auto zs = std::make_shared<zone_set>();
        zs->zones.push_back(std::make_shared<zone>(z));
        servers[ip] = [zs](const std::string& q, bool over_tcp) {
            std::vector<uint8_t> out(max_message);
            answer_meta meta;
            const size_t n = answer(*zs, reinterpret_cast<const uint8_t*>(q.data()), q.size(), out.data(),
                                    over_tcp ? out.size() : 1232, over_tcp, false, meta);
            return std::string(reinterpret_cast<char*>(out.data()), n);
        };
    }

    // Everything sent answered, and what that sends, until nothing is left; a server that says nothing stays silent.
    void run(resolver& r, int64_t now)
    {
        while (!queue.empty())
        {
            pending p = queue.front();
            queue.pop_front();
            if (cancelled.count(p.ticket))
                continue;
            if (fail_encrypted && p.to.kind != upstream_kind::plain)
            {
                r.failed(p.ticket, now);
                continue;
            }
            const auto it = servers.find(text_of(p.to));
            if (it == servers.end())
                continue;
            const std::string a = it->second(p.query, p.tcp);
            if (!a.empty())
                r.answer(p.ticket, reinterpret_cast<const uint8_t*>(a.data()), a.size(), now);
        }
    }

    int asked_of(const char* ip) const
    {
        int n = 0;
        for (const auto& [s, name] : asked)
            n += s == ip;
        return n;
    }
};

const char* root_zone = R"(
$ORIGIN .
$TTL 86400
@         IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )
          IN NS  a.root.lab.
lab.      IN NS  ns.lab.
ns.lab.   IN A   10.0.0.2
lab2.     IN NS  ns.lab2.
ns.lab2.  IN A   10.0.0.5
)";

const char* lab_zone = R"(
$ORIGIN lab.
$TTL 3600
@            IN SOA ns hostmaster ( 1 1800 900 604800 300 )
             IN NS  ns
ns           IN A   10.0.0.2
example      IN NS  ns1.example
ns1.example  IN A   10.0.0.3
other        IN NS  ns.elsewhere.lab2.
loop-a       IN NS  ns.loop-b
loop-b       IN NS  ns.loop-a
liar         IN NS  ns.liar
ns.liar      IN A   10.0.0.6
)";

const char* example_zone = R"(
$ORIGIN example.lab.
$TTL 600
@       IN SOA ns1 hostmaster ( 1 1800 900 604800 120 )
        IN NS  ns1
ns1     IN A   10.0.0.3
www     IN A   192.0.2.1
www     IN A   192.0.2.2
alias   IN CNAME www
far     IN CNAME www.other.lab.
a.b.c.d IN A   192.0.2.9
)";

const char* lab2_zone = R"(
$ORIGIN lab2.
$TTL 3600
@              IN SOA ns hostmaster ( 1 1800 900 604800 300 )
               IN NS  ns
ns             IN A   10.0.0.5
ns.elsewhere   IN A   10.0.0.4
)";

const char* other_zone = R"(
$ORIGIN other.lab.
$TTL 60
@     IN SOA ns.elsewhere.lab2. hostmaster.lab. ( 1 1800 900 604800 60 )
      IN NS  ns.elsewhere.lab2.
www   IN A   198.51.100.7
)";

struct lab
{
    net n;
    void* region{nullptr};
    size_t region_len{0};
    cache c;
    resolver_options o;

    lab()
    {
        n.serve("10.0.0.1", parse(root_zone));
        n.serve("10.0.0.2", parse(lab_zone));
        n.serve("10.0.0.3", parse(example_zone));
        n.serve("10.0.0.4", parse(other_zone));
        n.serve("10.0.0.5", parse(lab2_zone));
        region_len = cache::region_size(4 << 20);
        region = ::mmap(nullptr, region_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        REQUIRE(region != MAP_FAILED);
        REQUIRE(cache::format(region, region_len));
        REQUIRE(c.attach(region, region_len, 0));
        o.root = {at("10.0.0.1")};
        // The lab's zones are unsigned: validated, every answer would be bogus at the root.
        o.validate = false;
    }
    ~lab() { ::munmap(region, region_len); }

    // `name` of `qtype` resolved to the end, the network run until nothing is left.
    resolution ask(resolver& r, const char* name, uint16_t qtype, int64_t now = 1000)
    {
        std::string w;
        REQUIRE(name_from_text(name, std::string_view("\0", 1), w));
        bool done = false;
        resolution got;
        r.resolve(w, qtype, [&](const resolution& x) { got = x; done = true; }, now);
        n.run(r, now);
        REQUIRE(done);
        return got;
    }
};

// The addresses of an answer's A records, in the order given, read behind the question `name` they were written after.
std::vector<std::string> addresses(const resolution& r, const char* name)
{
    std::string m(header_len, '\0');
    m[5] = 1;
    socketley::bytes::store_be16(m.data() + 6, r.an);
    socketley::bytes::store_be16(m.data() + 8, r.ns);
    std::string w;
    REQUIRE(name_from_text(name, std::string_view("\0", 1), w));
    m += w;
    socketley::bytes::append_be16(m, type::A);
    socketley::bytes::append_be16(m, rclass::IN);
    m += r.sections;
    std::vector<std::string> out;
    record_reader rd(reinterpret_cast<const uint8_t*>(m.data()), m.size());
    record_view v;
    while (rd.next(v))
        if (v.type == type::A && v.rdlen == 4)
        {
            char buf[INET_ADDRSTRLEN];
            out.emplace_back(::inet_ntop(AF_INET, m.data() + v.rdata_at, buf, sizeof buf));
        }
    return out;
}

}   // namespace

TEST_CASE("resolver: from the root down, revealing one label at a time, to the records asked for")
{
    lab l;
    resolver r(l.n, &l.c, l.o);
    const resolution a = l.ask(r, "www.example.lab.", type::A);
    CHECK(a.rcode == rcode::NOERROR);
    CHECK(addresses(a, "www.example.lab.") == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
    CHECK(a.an == 2);
    CHECK(a.ttl == 600);
    // The root was asked about lab. alone, never the whole name (RFC 9156).
    for (const auto& [srv, name] : l.n.asked)
        if (srv == "10.0.0.1")
            CHECK(name == "lab.");
    CHECK(r.counted().referrals == 2);
    CHECK(r.busy() == 0);

    // Asked again for another name in the zone, the delegation comes from the cache: the root is not asked again.
    const int root_before = l.n.asked_of("10.0.0.1"), lab_before = l.n.asked_of("10.0.0.2");
    const resolution b = l.ask(r, "a.b.c.d.example.lab.", type::A);
    CHECK(addresses(b, "a.b.c.d.example.lab.") == std::vector<std::string>{"192.0.2.9"});
    CHECK(l.n.asked_of("10.0.0.1") == root_before);
    CHECK(l.n.asked_of("10.0.0.2") == lab_before);
}

TEST_CASE("resolver: aliases, names that do not exist, and names without the type asked")
{
    lab l;
    resolver r(l.n, &l.c, l.o);
    const resolution a = l.ask(r, "alias.example.lab.", type::A);
    CHECK(a.rcode == rcode::NOERROR);
    CHECK(a.an == 3);
    CHECK(addresses(a, "alias.example.lab.") == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
    REQUIRE(a.chain.size() == 1);

    // A chain that leaves the zone is followed from the closest delegation of its target, through an NS name
    // without glue resolved on the way (ns.elsewhere.lab2. under another top-level zone).
    const resolution far = l.ask(r, "far.example.lab.", type::A);
    CHECK(far.rcode == rcode::NOERROR);
    CHECK(addresses(far, "far.example.lab.") == std::vector<std::string>{"198.51.100.7"});
    CHECK(far.an == 2);
    CHECK(l.n.asked_of("10.0.0.5") > 0);

    const resolution nx = l.ask(r, "missing.example.lab.", type::A);
    CHECK(nx.rcode == rcode::NXDOMAIN);
    CHECK(nx.an == 0);
    CHECK(nx.ns == 1);
    // The lesser of the SOA's TTL (600) and its minimum (120).
    CHECK(nx.ttl == 120);

    const resolution nodata = l.ask(r, "www.example.lab.", type::AAAA);
    CHECK(nodata.rcode == rcode::NOERROR);
    CHECK(nodata.an == 0);
    CHECK(nodata.ns == 1);
}

TEST_CASE("resolver: delegations that point at each other fail, and do not wait for ever")
{
    lab l;
    resolver r(l.n, &l.c, l.o);
    const resolution a = l.ask(r, "www.loop-a.lab.", type::A);
    CHECK(a.rcode == rcode::SERVFAIL);
    CHECK(a.ede == ede::no_reachable_authority);
    CHECK(r.busy() == 0);
}

TEST_CASE("resolver: a server's records outside its bailiwick are not believed")
{
    lab l;
    // A record as an answer carries it: an owner's wire form, type, class IN, TTL 3600, data.
    const auto rec = [](const char* owner, uint16_t type, const std::string& data) {
        std::string w;
        REQUIRE(name_from_text(owner, {}, w));
        socketley::bytes::append_be16(w, type);
        socketley::bytes::append_be16(w, rclass::IN);
        socketley::bytes::append_be32(w, 3600);
        socketley::bytes::append_be16(w, static_cast<uint16_t>(data.size()));
        return w + data;
    };
    const auto wire = [](const char* name) {
        std::string w;
        REQUIRE(name_from_text(name, {}, w));
        return w;
    };
    // An answer to `q` with these sections, authoritative unless it is a referral.
    const auto reply = [](const std::string& q, bool aa, const std::vector<std::string>& an,
                          const std::vector<std::string>& ns, const std::vector<std::string>& ar) {
        std::string m = q.substr(0, header_len);
        m[2] = static_cast<char>(aa ? 0x84 : 0x80);
        m[3] = 0;
        socketley::bytes::store_be16(m.data() + 6, static_cast<uint16_t>(an.size()));
        socketley::bytes::store_be16(m.data() + 8, static_cast<uint16_t>(ns.size()));
        socketley::bytes::store_be16(m.data() + 10, static_cast<uint16_t>(ar.size()));
        size_t qend = header_len;
        while (q[qend])
            qend += 1 + static_cast<uint8_t>(q[qend]);
        m += q.substr(header_len, qend + 5 - header_len);
        for (const auto* part : {&an, &ns, &ar})
            for (const std::string& r : *part)
                m += r;
        return m;
    };
    const std::string forged = std::string("\x06\x06\x06\x06", 4);
    // ns.liar answers for liar.lab. and says what it has no say over: www.liar.lab. is a CNAME to www.example.lab.,
    // whose address it adds, and sub.liar.lab. is delegated to ns1.example.lab., whose address it gives as glue.
    l.n.servers["10.0.0.6"] = [&](const std::string& q, bool) {
        std::string lower = q;
        for (size_t i = header_len; i < lower.size(); ++i)
            lower[i] = static_cast<char>(socketley::dns::lower(static_cast<uint8_t>(lower[i])));
        if (lower.find(wire("sub.liar.lab.")) != std::string::npos)
            return reply(q, false, {}, {rec("sub.liar.lab.", type::NS, wire("ns1.example.lab."))},
                         {rec("ns1.example.lab.", type::A, std::string("\x0a\x00\x00\x07", 4))});
        return reply(q, true, {rec("www.liar.lab.", type::CNAME, wire("www.example.lab.")),
                               rec("www.example.lab.", type::A, forged)},
                     {}, {});
    };
    // 10.0.0.7, where the forged glue points, answers every question with the forged address.
    l.n.servers["10.0.0.7"] = [&](const std::string& q, bool) {
        size_t qend = header_len;
        while (q[qend])
            qend += 1 + static_cast<uint8_t>(q[qend]);
        std::string an = std::string("\xc0\x0c\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04", 12) + forged;
        return reply(q, true, {an}, {}, {});
    };
    resolver r(l.n, &l.c, l.o);

    // The chain's target is example.lab.'s to say: asked of its server, never taken from the liar.
    const resolution a = l.ask(r, "www.liar.lab.", type::A);
    CHECK(addresses(a, "www.liar.lab.") == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
    CHECK(l.n.asked_of("10.0.0.3") > 0);

    // Glue for a name outside the referring zone is not believed: the forger it names is never asked, and
    // ns1.example.lab. keeps its own address.
    const resolution b = l.ask(r, "www.sub.liar.lab.", type::A);
    CHECK(addresses(b, "www.sub.liar.lab.") != std::vector<std::string>{"6.6.6.6"});
    CHECK(l.n.asked_of("10.0.0.7") == 0);
    const resolution c = l.ask(r, "ns1.example.lab.", type::A);
    CHECK(addresses(c, "ns1.example.lab.") == std::vector<std::string>{"10.0.0.3"});
}

TEST_CASE("resolver: an answer with the question's case lost, a refusal and silence each move to the next server")
{
    // Servers never heard from are chosen among at random (infra.h), so each kind of failure is tried until a run
    // asks the failing server first; 2^-40 is the chance one never does.
    enum class kind { mismatched, refused, silent };
    for (const kind k : {kind::mismatched, kind::refused, kind::silent})
    {
        bool seen = false;
        for (int attempt = 0; attempt < 40 && !seen; ++attempt)
        {
            lab l;
            l.o.root = {at("10.0.0.9"), at("10.0.0.1")};
            if (k == kind::mismatched)
                // The question back with every letter's case turned, as a forger who guessed the ID and not the
                // letters would -- over UDP: a forger answers no TCP connection.
                l.n.servers["10.0.0.9"] = [&](const std::string& q, bool tcp) {
                    if (tcp)
                        return std::string();
                    std::string a = l.n.servers["10.0.0.1"](q, tcp);
                    for (size_t i = header_len; i < a.size() && a[i]; ++i)
                        if ((a[i] >= 'a' && a[i] <= 'z') || (a[i] >= 'A' && a[i] <= 'Z'))
                            a[i] = static_cast<char>(a[i] ^ 0x20);
                    return a;
                };
            else if (k == kind::refused)
                l.n.servers["10.0.0.9"] = [](const std::string& q, bool) {
                    std::string a = q;
                    a[2] = static_cast<char>(0x80);
                    a[3] = rcode::REFUSED;
                    return a;
                };
            else
                l.n.servers["10.0.0.9"] = [](const std::string&, bool) { return std::string(); };
            resolver r(l.n, &l.c, l.o);
            std::string w;
            REQUIRE(name_from_text("www.example.lab.", {}, w));
            bool done = false;
            resolution got;
            r.resolve(w, type::A, [&](const resolution& x) { got = x; done = true; }, 1000);
            const bool bad_first = !l.n.asked.empty() && l.n.asked.front().first == "10.0.0.9";
            int64_t now = 1000;
            for (int i = 0; i < 40 && !done; ++i)
            {
                l.n.run(r, now);
                now += 100;
                r.tick(now);
            }
            REQUIRE(done);
            CHECK(addresses(got, "www.example.lab.") == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
            if (!bad_first)
                continue;
            seen = true;
            // The good server was asked after the bad one, for that same question.
            CHECK(l.n.asked_of("10.0.0.1") >= 1);
            if (k == kind::mismatched)
                CHECK(r.counted().mismatched >= 1);
            else if (k == kind::refused)
                CHECK(r.counted().lame >= 1);
            else
                CHECK(r.counted().timeouts >= 1);
        }
        CHECK(seen);
    }
}

TEST_CASE("resolver: a truncated answer is asked again over TCP")
{
    lab l;
    l.n.servers["10.0.0.3"] = [inner = l.n.servers["10.0.0.3"]](const std::string& q, bool tcp) {
        std::string a = inner(q, tcp);
        if (!tcp && a.size() > header_len)
        {
            a[2] = static_cast<char>(a[2] | 0x02);
            socketley::bytes::store_be16(a.data() + 6, 0);
        }
        return a;
    };
    resolver r(l.n, &l.c, l.o);
    const resolution a = l.ask(r, "www.example.lab.", type::A);
    CHECK(addresses(a, "www.example.lab.") == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
    CHECK(l.n.tcp >= 1);
}

TEST_CASE("resolver: every server silent ends in SERVFAIL within the question's time, and the same question twice goes out once")
{
    lab l;
    l.n.servers.erase("10.0.0.1");
    resolver r(l.n, &l.c, l.o);
    std::string w;
    REQUIRE(name_from_text("www.example.lab.", {}, w));
    int calls = 0;
    resolution got;
    r.resolve(w, type::A, [&](const resolution& x) { got = x; ++calls; }, 0);
    r.resolve(w, type::A, [&](const resolution&) { ++calls; }, 0);
    CHECK(r.counted().joined == 1);
    CHECK(l.n.queue.size() == 1);
    for (int64_t now = 0; now <= 12000 && calls < 2; now += 250)
    {
        l.n.run(r, now);
        r.tick(now);
    }
    CHECK(calls == 2);
    CHECK(got.rcode == rcode::SERVFAIL);
    CHECK(got.ede == ede::no_reachable_authority);
    CHECK(r.busy() == 0);
    CHECK(r.next_deadline() == 0);
}

TEST_CASE("resolver: a forwarder is asked with RD and its answer taken as it stands")
{
    lab l;
    // A forwarder that resolves by itself: here, the example.lab. server answering everything it holds.
    l.o.forwards.push_back(forward_rule{std::string("\0", 1), {at("10.0.0.3", 5353)}, true});
    bool rd_seen = false;
    l.n.servers["10.0.0.3"] = [&, inner = l.n.servers["10.0.0.3"]](const std::string& q, bool tcp) {
        rd_seen = rd_seen || (q[2] & 0x01);
        return inner(q, tcp);
    };
    resolver r(l.n, &l.c, l.o);
    const resolution a = l.ask(r, "alias.example.lab.", type::A);
    CHECK(addresses(a, "alias.example.lab.") == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
    CHECK(rd_seen);
    CHECK(l.n.asked_of("10.0.0.1") == 0);
}

TEST_CASE("resolver: a server that answers each question in a little over the first try's wait is heard on a later try")
{
    lab l;
    // A forwarder that answers every question 900 ms after it went out, past the 800 ms the first try waits.
    l.o.forwards.push_back(forward_rule{std::string("\0", 1), {at("10.0.0.3", 5353)}, true});
    resolver r(l.n, &l.c, l.o);
    std::string w;
    REQUIRE(name_from_text("alias.example.lab.", {}, w));
    bool done = false;
    resolution got;
    r.resolve(w, type::A, [&](const resolution& x) { got = x; done = true; }, 0);
    std::map<uint64_t, int64_t> sent;
    for (int64_t now = 0; now <= 12000 && !done; now += 50)
    {
        for (const auto& p : l.n.queue)
            sent.emplace(p.ticket, now);
        std::deque<net::pending> later;
        while (!l.n.queue.empty())
        {
            net::pending p = l.n.queue.front();
            l.n.queue.pop_front();
            if (l.n.cancelled.count(p.ticket))
                continue;
            if (now - sent[p.ticket] < 900)
            {
                later.push_back(p);
                continue;
            }
            const std::string a = l.n.servers.at(text_of(p.to))(p.query, p.tcp);
            r.answer(p.ticket, reinterpret_cast<const uint8_t*>(a.data()), a.size(), now);
        }
        for (auto& p : later)
            l.n.queue.push_back(std::move(p));
        r.tick(now);
    }
    REQUIRE(done);
    CHECK(got.rcode == rcode::NOERROR);
    CHECK(addresses(got, "alias.example.lab.") == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
}

TEST_CASE("infra: RFC 9539's state of a server per transport -- probing, works, failed and damped for a day")
{
    infra in;
    const server s = at("10.0.0.3");
    CHECK(in.dot(s.addr, false, 0) == infra::dot_state::unknown);
    in.dot_probing(s.addr, false, 1000);
    CHECK(in.dot(s.addr, false, 1000 + infra::dot_probe_ms - 1) == infra::dot_state::probing);
    // A probe that never answered lets another go.
    CHECK(in.dot(s.addr, false, 1000 + infra::dot_probe_ms) == infra::dot_state::unknown);
    in.dot_result(s.addr, false, true, 2000);
    CHECK(in.dot(s.addr, false, 2000) == infra::dot_state::works);
    // Each transport on its own: DoQ was never tried.
    CHECK(in.dot(s.addr, true, 2000) == infra::dot_state::unknown);
    in.dot_result(s.addr, true, false, 3000);
    CHECK(in.dot(s.addr, true, 3000) == infra::dot_state::failed);
    CHECK(in.dot(s.addr, false, 3000) == infra::dot_state::works);
    // A failure over DoT ends what worked, and damps it.
    in.dot_result(s.addr, false, false, 4000);
    CHECK(in.dot(s.addr, false, 4000) == infra::dot_state::failed);
    // The damping outlives the entry, which is forgotten after keep_ms, and ends after a day.
    CHECK(in.dot(s.addr, false, 4000 + infra::keep_ms + 1) == infra::dot_state::failed);
    CHECK(in.dot(s.addr, false, 4000 + infra::dot_damping_ms) == infra::dot_state::unknown);
}

TEST_CASE("resolver: RFC 9539 -- authorities probed on 853, asked encrypted once a session answered, back on 53 after a failure")
{
    lab l;
    l.o.opportunistic_dot = true;
    resolver r(l.n, &l.c, l.o);
    const resolution a = l.ask(r, "www.example.lab.", type::A);
    CHECK(a.rcode == rcode::NOERROR);
    // Each authority asked was probed over QUIC and TLS on 853, unauthenticated, while its questions went over 53.
    REQUIRE(!l.n.probes.empty());
    int quic = 0, tls = 0;
    for (const server& p : l.n.probes)
    {
        CHECK(p.unauthenticated);
        CHECK(ntohs(reinterpret_cast<const sockaddr_in&>(p.addr).sin_port) == 853);
        quic += p.kind == upstream_kind::quic;
        tls += p.kind == upstream_kind::tls;
    }
    CHECK(quic == tls);
    CHECK(r.counted().dot_probes == l.n.probes.size());
    for (const server& s : l.n.sent_to)
        CHECK(s.kind == upstream_kind::plain);

    // The transport says example.lab's server answered its DoT probe and not its DoQ one.
    const server ns = at("10.0.0.3");
    r.dot_probed(ns.addr, false, true, 1000);
    r.dot_probed(ns.addr, true, false, 1000);
    CHECK(r.counted().dot_probe_ok == 1);
    l.n.sent_to.clear();
    const size_t probes_before = l.n.probes.size();
    const resolution b = l.ask(r, "a.b.c.d.example.lab.", type::A);
    CHECK(addresses(b, "a.b.c.d.example.lab.") == std::vector<std::string>{"192.0.2.9"});
    REQUIRE(!l.n.sent_to.empty());
    const server& asked = l.n.sent_to.back();
    CHECK(text_of(asked) == "10.0.0.3");
    CHECK(asked.kind == upstream_kind::tls);
    CHECK(asked.unauthenticated);
    CHECK(ntohs(reinterpret_cast<const sockaddr_in&>(asked.addr).sin_port) == 853);
    CHECK(r.counted().dot_queries >= 1);
    CHECK(r.counted().doq_queries == 0);
    // Neither transport of that server is probed again: one works, the other is damped.
    for (size_t i = probes_before; i < l.n.probes.size(); ++i)
        CHECK(text_of(l.n.probes[i]) != "10.0.0.3");

    // Its TLS session fails: the question is answered over 53 all the same, and the server is damped to 53.
    l.n.fail_encrypted = true;
    l.n.sent_to.clear();
    const resolution c = l.ask(r, "alias.example.lab.", type::A);
    CHECK(c.rcode == rcode::NOERROR);
    CHECK(r.counted().dot_failed == 1);
    CHECK(l.n.sent_to.back().kind == upstream_kind::plain);
    l.n.sent_to.clear();
    const size_t probes_then = l.n.probes.size();
    l.ask(r, "missing.example.lab.", type::A);
    for (const server& s : l.n.sent_to)
        if (text_of(s) == "10.0.0.3")
            CHECK(s.kind == upstream_kind::plain);
    for (size_t i = probes_then; i < l.n.probes.size(); ++i)
        CHECK(text_of(l.n.probes[i]) != "10.0.0.3");
}

TEST_CASE("resolver: without --dot-probe nothing is probed and every question goes over 53")
{
    lab l;
    resolver r(l.n, &l.c, l.o);
    l.ask(r, "www.example.lab.", type::A);
    CHECK(l.n.probes.empty());
    CHECK(r.counted().dot_probes == 0);
    for (const server& s : l.n.sent_to)
        CHECK(s.kind == upstream_kind::plain);
}

TEST_CASE("resolver: max_per_zone questions out to a zone that has not answered; the rest wait, others go on, answers earn room")
{
    lab l;
    resolver r(l.n, &l.c, l.o);
    REQUIRE(l.o.max_per_zone == 32);
    // The delegation to example.lab. learnt first, so every name below is a question to its server alone.
    CHECK(l.ask(r, "www.example.lab.", type::A).rcode == rcode::NOERROR);
    REQUIRE(l.ask(r, "www.other.lab.", type::A).rcode == rcode::NOERROR);
    l.n.asked.clear();
    const auto out_to = [&](const char* ip) {
        int n = 0;
        for (const auto& p : l.n.queue)
            n += text_of(p.to) == ip && !l.n.cancelled.count(p.ticket);
        return n;
    };
    // Forty names example.lab. does not have, asked at once: thirty-two go out, eight wait.
    int answered = 0;
    for (int i = 0; i < 40; ++i)
    {
        std::string w;
        REQUIRE(name_from_text("n" + std::to_string(i) + ".example.lab.", std::string_view("\0", 1), w));
        r.resolve(w, type::A, [&](const resolution& x) { answered += x.rcode == rcode::NXDOMAIN; }, 1000);
    }
    CHECK(out_to("10.0.0.3") == 32);
    CHECK(r.counted().zone_waits == 8);
    // Another zone's question goes out meanwhile, not behind them.
    std::string w;
    REQUIRE(name_from_text("nope.other.lab.", std::string_view("\0", 1), w));
    bool other = false;
    r.resolve(w, type::A, [&](const resolution&) { other = true; }, 1000);
    CHECK(out_to("10.0.0.4") == 1);
    // Answered one at a time: each answer hands its slot to a waiting question and earns the zone one more, so the
    // eight that waited go out within the first few answers rather than one an answer.
    std::string zone;
    REQUIRE(name_from_text("example.lab.", std::string_view("\0", 1), zone));
    int most = 0, room = 0;
    while (!l.n.queue.empty())
    {
        most = std::max(most, out_to("10.0.0.3"));
        room = std::max(room, r.room_of(zone));
        net::pending p = l.n.queue.front();
        l.n.queue.pop_front();
        if (l.n.cancelled.count(p.ticket))
            continue;
        const std::string a = l.n.servers[text_of(p.to)](p.query, p.tcp);
        r.answer(p.ticket, reinterpret_cast<const uint8_t*>(a.data()), a.size(), 1000);
    }
    CHECK(most > 32);
    CHECK(most <= 40);
    CHECK(room > 32);
    CHECK(answered == 40);
    CHECK(other);
    CHECK(r.busy() == 0);
    // Nothing out to it any more: what it earned is forgotten.
    CHECK(r.room_of(zone) == 32);
}

TEST_CASE("resolver: a zone's room earned by answers is halved by a question that timed out, never below max_per_zone")
{
    lab l;
    resolver r(l.n, &l.c, l.o);
    CHECK(l.ask(r, "www.example.lab.", type::A).rcode == rcode::NOERROR);
    l.n.asked.clear();
    std::string zone;
    REQUIRE(name_from_text("example.lab.", std::string_view("\0", 1), zone));
    for (int i = 0; i < 60; ++i)
    {
        std::string w;
        REQUIRE(name_from_text("t" + std::to_string(i) + ".example.lab.", std::string_view("\0", 1), w));
        r.resolve(w, type::A, [](const resolution&) {}, 1000);
    }
    // Twenty answered: the zone earns twenty more than it started with.
    for (int k = 0; k < 20 && !l.n.queue.empty();)
    {
        net::pending p = l.n.queue.front();
        l.n.queue.pop_front();
        if (l.n.cancelled.count(p.ticket))
            continue;
        const std::string a = l.n.servers[text_of(p.to)](p.query, p.tcp);
        r.answer(p.ticket, reinterpret_cast<const uint8_t*>(a.data()), a.size(), 1000);
        ++k;
    }
    CHECK(r.room_of(zone) == 52);
    // The rest unanswered past their wait: the first timeout halves it to 26, which is held at 32.
    l.n.queue.clear();
    r.tick(1000 + 900);
    CHECK(r.room_of(zone) == 32);
}

TEST_CASE("resolver: an NXNS referral -- a hundred server names without glue under a victim's zone -- is chased three names at most")
{
    // attack.lab. delegates sub.attack.lab. to a hundred names in victim.lab2., none with an address: each the
    // resolver looked up would be a question to victim.lab2.'s server (NXNS, 2020). It looks up max_ns_lookups of
    // them, and the question ends SERVFAIL, not in a hundred lookups.
    lab l;
    std::string z = "$ORIGIN attack.lab.\n$TTL 300\n@ IN SOA ns hostmaster ( 1 1800 900 604800 60 )\n  IN NS ns\n"
                    "ns IN A 10.0.0.7\n";
    for (int i = 0; i < 100; ++i)
        z += "sub IN NS n" + std::to_string(i) + ".victim.lab2.\n";
    l.n.serve("10.0.0.7", parse(z.c_str()));
    // lab. delegates attack.lab. to 10.0.0.7.
    std::string lz = lab_zone;
    lz += "attack IN NS ns.attack\nns.attack IN A 10.0.0.7\n";
    l.n.serve("10.0.0.2", parse(lz.c_str()));
    resolver r(l.n, &l.c, l.o);
    const resolution a = l.ask(r, "www.sub.attack.lab.", type::A);
    CHECK(a.rcode == rcode::SERVFAIL);
    std::set<std::string> chased;
    for (const auto& [server, name] : l.n.asked)
        if (name.find(".victim.lab2.") != std::string::npos && name[0] == 'n')
            chased.insert(name);
    CHECK(chased.size() <= static_cast<size_t>(l.o.max_ns_lookups));
    CHECK(chased.size() >= 1);
    CHECK(r.busy() == 0);
}

TEST_CASE("resolver: a name back in other case over UDP is asked over TCP before the server is taken for one that folds case")
{
    // What the root's server, which gives every name back in lower case over UDP, does over TCP.
    enum class tcp_side { keeps, folds, silent };
    for (const tcp_side side : {tcp_side::keeps, tcp_side::folds, tcp_side::silent})
    {
        // A question is in lower case throughout once in 2^letters: tried until one of the root's was not.
        bool seen = false;
        for (int attempt = 0; attempt < 40 && !seen; ++attempt)
        {
            lab l;
            l.o.root = {at("10.0.0.9")};
            bool mixed = false, mixed_tcp = false;
            const auto fold = [](std::string a) {
                for (size_t i = header_len; i < a.size() && a[i]; ++i)
                    if (a[i] >= 'A' && a[i] <= 'Z')
                        a[i] = static_cast<char>(a[i] | 0x20);
                return a;
            };
            l.n.servers["10.0.0.9"] = [&, side](const std::string& q, bool tcp) {
                if (fold(q) != q)
                    (tcp ? mixed_tcp : mixed) = true;
                if (tcp && side == tcp_side::silent)
                    return std::string();
                std::string a = l.n.servers["10.0.0.1"](q, tcp);
                return !tcp || side == tcp_side::folds ? fold(a) : a;
            };
            resolver r(l.n, &l.c, l.o);
            std::string w;
            REQUIRE(name_from_text("www.example.lab.", {}, w));
            bool done = false;
            resolution got;
            r.resolve(w, type::A, [&](const resolution& x) { got = x; done = true; }, 1000);
            int64_t now = 1000;
            for (int i = 0; i < 80 && !done; ++i)
            {
                l.n.run(r, now);
                now += 100;
                r.tick(now);
            }
            REQUIRE(done);
            CHECK(addresses(got, "www.example.lab.") == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
            // And one over TCP as well, where that side's answer is to differ from it.
            if (!mixed || (side == tcp_side::folds && !mixed_tcp))
                continue;
            seen = true;
            // The folded UDP answer was not the last word: the server was asked over TCP.
            CHECK(l.n.tcp >= 1);
            // Only a server that folds over TCP too, or has none, is noted as one that does not keep case.
            if (side == tcp_side::keeps)
                CHECK(r.counted().no_case == 0);
            else
                CHECK(r.counted().no_case >= 1);
        }
        CHECK(seen);
    }
}
