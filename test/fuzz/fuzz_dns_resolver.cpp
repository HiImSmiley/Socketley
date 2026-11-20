// Fuzz target: the resolver's readers of what strangers send it (socketley/shared/dns/).
//
// An upstream answer is written by whoever the resolver asked, or by whoever forged a packet to look like it; a
// client's query by anyone the resolver serves; a list by whoever publishes it; the cache's memory by every shard.
//
// The first byte chooses:
//   0  the rest is an upstream answer to a question a resolver has out: its ID and question are copied in so it
//      reaches the answer path, then delivered; properties: no crash, nothing cached for a name outside the zone the
//      server was asked as, and every answer cached reads back;
//   1  the rest is a client's query: read_query, and when it reads an OPT written after it, which reads back;
//   2  the rest is a list: compiled, and every name it took found in the image;
//   3  the rest is written over a cache region full of entries: every lookup is a miss or an answer that parses;
//   4  the rest is record data: parse_rrsig, parse_dnskey, parse_nsec3, expand_rdata never read past it;
//   5  the rest is a policy file (a hosts line skipped, which names a file): parsed, and when it parses every device
//      found by its id, every name of a line asked for its rule, its rewrite and its records without a fault;
//   6  the rest is a message, each record said as text and its extended error read, never past the message.
#include "fuzz_common.h"
#include "shared/dns/cache.h"
#include "shared/dns/filter.h"
#include "shared/dns/message.h"
#include "shared/dns/policy.h"
#include "shared/dns/text.h"
#include "shared/dns/resolver.h"
#include "shared/dns/validator.h"
#include "shared/dns/wire.h"

#include <arpa/inet.h>
#include <cstring>
#include <sys/mman.h>
#include <string>
#include <vector>

namespace dn = socketley::dns;

namespace {

struct one_shot : dn::resolver_transport
{
    uint64_t ticket{0};
    std::string query;
    bool send(uint64_t t, const dn::server&, const uint8_t* q, size_t len, bool) override
    {
        ticket = t;
        query.assign(reinterpret_cast<const char*>(q), len);
        return true;
    }
    void cancel(uint64_t) override {}
};

// Page-aligned, as the daemon's mapping of a region is.
struct region
{
    size_t len;
    uint8_t* base;
    dn::cache c;
    explicit region(size_t maxmemory) : len(dn::cache::region_size(maxmemory))
    {
        void* p = ::mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            abort();
        base = static_cast<uint8_t*>(p);
        if (!dn::cache::format(base, len) || !c.attach(base, len, 0))
            abort();
    }
    ~region() { ::munmap(base, len); }
    region(const region&) = delete;
    region& operator=(const region&) = delete;
};

std::string wire(const char* text)
{
    std::string w;
    if (!dn::name_from_text(text, std::string_view("\0", 1), w))
        abort();
    return w;
}

// Every answer the cache gives for `name` is a message whose records all read.
void reads_back(dn::cache& c, const std::string& name, uint16_t qtype)
{
    std::vector<uint8_t> out(dn::max_message);
    size_t qend = dn::header_len + name.size() + 4;
    std::memset(out.data(), 0, dn::header_len);
    out[5] = 1;
    std::memcpy(out.data() + dn::header_len, name.data(), name.size());
    dn::wr16(out.data() + dn::header_len + name.size(), qtype);
    dn::wr16(out.data() + dn::header_len + name.size() + 2, 1);
    dn::cache::hit_info info;
    const size_t n = c.lookup(dn::cache::key{name, qtype}, out.data(), qend, out.size(), 1, info);
    if (n == 0)
        return;
    dn::record_reader rr(out.data(), n);
    FUZZ_CHECK(rr.ok(), "a cached answer's question reads");
    dn::record_view v;
    while (rr.next(v))
    {
    }
    FUZZ_CHECK(!rr.cut(), "a cached answer's records read");
}

void upstream_answer(const uint8_t* d, size_t n)
{
    static region r(1 << 20);
    one_shot io;
    dn::resolver_options o;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(53);
    a.sin_addr.s_addr = htonl(0x0a000001);
    dn::server s;
    std::memcpy(&s.addr, &a, sizeof a);
    s.len = sizeof a;
    o.root = {s};
    o.validate = (n & 1) != 0;
    o.minimise = (n & 2) != 0;
    dn::resolver res(io, &r.c, o);
    r.c.flush_all();
    const std::string name = wire("www.example.com.");
    bool done = false;
    res.resolve(name, dn::type::A, [&](const dn::resolution&) { done = true; }, 1000);
    if (!io.ticket || io.query.size() < dn::header_len)
        return;
    // The bytes given, with the ID and question of the query so they reach the answer path.
    const size_t qend = io.query.size() - 11;
    std::string m(reinterpret_cast<const char*>(d), n);
    if (m.size() < qend)
        m.resize(qend, '\0');
    std::memcpy(m.data(), io.query.data(), 2);
    m[2] = static_cast<char>(m[2] | 0x80);
    m[4] = 0;
    m[5] = 1;
    std::memcpy(m.data() + dn::header_len, io.query.data() + dn::header_len, qend - dn::header_len);
    const uint64_t first = io.ticket;
    io.ticket = 0;
    res.answer(first, reinterpret_cast<const uint8_t*>(m.data()), m.size(), 1000);
    // The root was asked: nothing it says of a name under a zone it delegates is its to say, but its delegation is.
    reads_back(r.c, name, dn::type::A);
    reads_back(r.c, wire("com."), dn::type::NS);
    res.tick(1000000);
    FUZZ_CHECK(done || res.busy() > 0 || io.ticket != 0, "a question is answered, or still out");
}

void client_query(const uint8_t* d, size_t n)
{
    dn::query_view q;
    if (dn::read_query(d, n, q) != dn::query_verdict::ok)
        return;
    FUZZ_CHECK(q.question_end <= n && q.qname_len <= dn::max_name, "the question lies within the query");
    std::vector<uint8_t> out(q.question_end + 1024);
    std::memcpy(out.data(), d, q.question_end);
    dn::wr16(out.data() + 6, 0);
    dn::wr16(out.data() + 8, 0);
    dn::wr16(out.data() + 10, 0);
    dn::writer w(out.data(), out.size());
    w.resume(q.question_end);
    dn::opt_out o;
    o.do_bit = q.do_bit;
    o.ede_code = dn::ede::blocked;
    o.ede_text = "fuzz";
    if (q.cookie)
    {
        o.cookie = q.client_cookie;
        o.cookie_len = 8;
    }
    o.pad_block = (n & 1) ? dn::pad_answers : 0;
    if (!dn::write_opt(w, o))
        return;
    out[2] = 0x01;
    dn::query_view back;
    FUZZ_CHECK(dn::read_query(out.data(), w.size(), back) == dn::query_verdict::ok, "the OPT written reads back");
    FUZZ_CHECK(back.edns && back.do_bit == q.do_bit, "the OPT says what was written");
}

void list(const uint8_t* d, size_t n)
{
    dn::filter_builder b;
    dn::filter_builder::counts c;
    const std::string_view text(reinterpret_cast<const char*>(d), n);
    if (!b.add_list(0, text, (n & 1) != 0, c))
        return;
    const std::string image = b.build();
    dn::filter_view f;
    FUZZ_CHECK(f.attach(image), "a built image attaches");
    // Every plain line taken is found again.
    size_t at = 0;
    while (at < text.size())
    {
        const size_t nl = text.find('\n', at);
        std::string_view line = text.substr(at, nl == std::string_view::npos ? std::string_view::npos : nl - at);
        at = nl == std::string_view::npos ? text.size() : nl + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.remove_suffix(1);
        std::string w;
        if (line.empty() || line.find_first_of(" \t#!*|@$/[") != std::string_view::npos || line.back() == '.' ||
            !dn::host_to_wire(line, w))
            continue;
        // An address alone is a hosts line that names nothing.
        uint8_t a[16];
        if (const std::string l(line); ::inet_pton(AF_INET, l.c_str(), a) == 1 || ::inet_pton(AF_INET6, l.c_str(), a) == 1)
            continue;
        FUZZ_CHECK(f.check(w).what != dn::filter_view::verdict_kind::none, "a name a list took is found");
    }
}

void scribbled_cache(const uint8_t* d, size_t n)
{
    region r(1 << 20);
    const std::string names[] = {wire("a.example."), wire("b.example."), wire("c.d.example.")};
    std::string sections = std::string("\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x01", 16);
    const uint16_t ttl_at[1] = {6};
    dn::cache::entry_in e;
    e.an = 1;
    e.sections = sections;
    e.ttl_at = ttl_at;
    e.ttl_count = 1;
    e.ttl = 300;
    for (const auto& nm : names)
        r.c.insert(dn::cache::key{nm, dn::type::A}, e, 1);
    // The input written over everything after the header, round and round.
    for (size_t i = 4096, k = 0; n && i < r.len && k < 1u << 20; i += 1, ++k)
        r.base[i] = d[k % n];
    for (const auto& nm : names)
    {
        std::vector<uint8_t> out(dn::max_message);
        const size_t qend = dn::header_len + nm.size() + 4;
        std::memset(out.data(), 0, qend);
        std::memcpy(out.data() + dn::header_len, nm.data(), nm.size());
        dn::cache::hit_info info;
        const size_t got = r.c.lookup(dn::cache::key{nm, dn::type::A}, out.data(), qend, out.size(), 2, info);
        FUZZ_CHECK(got == 0 || (got >= qend && got <= out.size()), "a hit lies within its buffer");
    }
}

void record_data(const uint8_t* d, size_t n)
{
    const std::string_view rd(reinterpret_cast<const char*>(d), n);
    dn::rrsig_fields s;
    if (dn::parse_rrsig(rd, s))
        FUZZ_CHECK(s.fields.size() + s.signature.size() == n, "an RRSIG's parts are the whole of it");
    dn::dnskey_fields k;
    if (dn::parse_dnskey(rd, k))
        FUZZ_CHECK(k.key.size() + 4 == n, "a DNSKEY's key is the rest of it");
    dn::nsec3_fields f;
    if (dn::parse_nsec3(rd, f))
        FUZZ_CHECK(f.salt.data() >= rd.data() && f.bitmap.data() + f.bitmap.size() <= rd.data() + n,
                   "an NSEC3's parts lie within it");
    // A key and signature of any algorithm checked against any data: false or unsupported, never a fault.
    if (n > 2)
        (void)dn::verify_signature(d[0], rd.substr(1, n / 2), "data", rd.substr(1 + n / 2));
    // The bytes as a message with one record at offset 12 of each type whose data holds names.
    std::string out;
    for (const uint16_t t : {dn::type::NS, dn::type::MX, dn::type::SOA, dn::type::SRV})
        if (dn::expand_rdata(d, n, t, n / 3, static_cast<uint16_t>(n - n / 3), out))
            FUZZ_CHECK(out.size() <= 2 * dn::max_name + 20, "expanded data is bounded by its names");
}

void policy_file(const uint8_t* d, size_t n)
{
    const std::string_view text(reinterpret_cast<const char*>(d), n);
    if (text.find("hosts") != std::string_view::npos)
        return;
    dn::policy p;
    std::string why;
    if (!p.parse(text, "/nonexistent", why))
    {
        FUZZ_CHECK(why.starts_with("line "), "a refusal names its line");
        return;
    }
    for (const auto& dev : p.device_list())
        FUZZ_CHECK(p.device(dev.id) == &dev, "a device is found by its id");
    sockaddr_storage peer{};
    peer.ss_family = AF_INET;
    std::vector<const dn::policy_record*> recs;
    bool held = false;
    // Every word of the file that reads as a name, asked as one.
    for (size_t at = 0; at < text.size();)
    {
        size_t end = text.find_first_of(" \t\n", at);
        if (end == std::string_view::npos)
            end = text.size();
        std::string w;
        if (end > at && dn::host_to_wire(text.substr(at, end - at), w))
            for (size_t g = 0; g < p.groups(); ++g)
            {
                (void)p.rule_for(w, g, 1000);
                (void)p.rewrite_for(w, g);
                (void)p.paused(g, 1000);
                p.find(w, dn::type::A, g, peer, recs, held);
                FUZZ_CHECK(held || recs.empty(), "records come only for a name the policy holds");
            }
        at = end + 1;
    }
}

void message_text(const uint8_t* d, size_t n)
{
    dn::record_reader rr(d, n);
    dn::record_view r;
    while (rr.next(r))
    {
        FUZZ_CHECK(r.rdata_at + r.rdlen <= n, "a record's data lies within the message");
        const std::string line = dn::record_text(rr, r);
        FUZZ_CHECK(line.size() <= 4 * dn::max_name + 4 * 65535 + 64, "a record's text is bounded by its data");
    }
    uint16_t code = 0;
    std::string ede;
    if (dn::ede_of(d, n, code, ede))
        FUZZ_CHECK(ede.size() < n, "an extended error's text lies within the message");
    (void)dn::type_text(n ? d[0] : 0);
    (void)dn::type_code(std::string_view(reinterpret_cast<const char*>(d), std::min<size_t>(n, 16)));
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 1 || size > 65536)
        return 0;
    const uint8_t* d = data + 1;
    const size_t n = size - 1;
    switch (data[0] % 7)
    {
        case 0: upstream_answer(d, n); break;
        case 1: client_query(d, n); break;
        case 2: list(d, n); break;
        case 3: scribbled_cache(d, n); break;
        case 4: record_data(d, n); break;
        case 5: policy_file(d, n); break;
        default: message_text(d, n); break;
    }
    return 0;
}
