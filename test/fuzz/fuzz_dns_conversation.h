#pragma once
// A resolver's conversation with the servers it asks, replayed: the questions it was given, then what came back for
// each query it sent, in the order it sent them. fuzz_dns_iterator and fuzz_dns_validator share it.
//
// An input is
//
//   u8  flags          1 validate (with the anchor below), 2 minimise, 4 0x20 case
//   u32 fixed_time     the time signatures are judged at, seconds since 1970
//   u8  questions      then each: u8 length, the name's wire form, u16 type
//   u16 anchor length  then the root's DS record data (empty: validation off)
//   steps to the end   each: u8 kind, u16 length, bytes
//                        0  the bytes are the reply to the oldest query still out; its ID and question are made the
//                           query's, so it reaches the answer path whatever a mutation did to them
//                        1  the oldest query out failed (resolver::failed)
//                        2  the oldest query out goes unanswered, and the clock moves past its attempt
//
// Every query goes to the replay whichever server it was sent to, so a seed follows the resolver wherever it goes.
//
// Captured seeds come from capture(): with SOCKETLEY_FUZZ_CAPTURE=<dir>, an input of questions alone is asked of the
// servers SOCKETLEY_DNS_ROOT_HINTS names (a lab), each query sent over the network as the resolver asked it, and the
// whole conversation written to <dir> as a seed. test/fuzz/capture_dns_corpus.sh runs it in the integration lab.
#include "fuzz_common.h"
#include "shared/dns/cache.h"
#include "shared/dns/resolver.h"
#include "shared/dns/validator.h"
#include "shared/dns/wire.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace fuzz_dns
{

namespace dn = socketley::dns;

inline constexpr uint8_t flag_validate = 1, flag_minimise = 2, flag_case = 4;
inline constexpr uint8_t step_answer = 0, step_failed = 1, step_silent = 2;

struct question
{
    std::string name;
    uint16_t type{0};
};

struct step
{
    uint8_t kind{0};
    std::string bytes;
};

struct seed
{
    uint8_t flags{0};
    uint32_t fixed_time{0};
    std::vector<question> questions;
    std::string anchor;
    std::vector<step> steps;
};

inline bool parse(const uint8_t* d, size_t n, seed& s)
{
    size_t at = 0;
    auto need = [&](size_t k) { return at + k <= n; };
    if (!need(6))
        return false;
    s.flags = d[0];
    s.fixed_time = dn::rd32(d + 1);
    const uint8_t nq = d[5];
    at = 6;
    if (nq == 0 || nq > 8)
        return false;
    for (uint8_t i = 0; i < nq; ++i)
    {
        if (!need(1))
            return false;
        const size_t len = d[at++];
        if (len == 0 || len > dn::max_name || !need(len + 2))
            return false;
        question q;
        q.name.assign(reinterpret_cast<const char*>(d + at), len);
        // The resolver takes a lower case wire form; anything else is not a question it is ever given.
        size_t next = 0;
        uint8_t back[dn::max_name];
        const std::string probe = std::string(12, '\0') + q.name;
        if (dn::read_name(reinterpret_cast<const uint8_t*>(probe.data()), probe.size(), 12, back, next) != len ||
            next != probe.size())
            return false;
        for (char& c : q.name)
            c = static_cast<char>(dn::lower(static_cast<uint8_t>(c)));
        q.type = dn::rd16(d + at + len);
        at += len + 2;
        s.questions.push_back(std::move(q));
    }
    if (!need(2))
        return false;
    const size_t alen = dn::rd16(d + at);
    at += 2;
    if (!need(alen))
        return false;
    s.anchor.assign(reinterpret_cast<const char*>(d + at), alen);
    at += alen;
    while (need(3) && s.steps.size() < 256)
    {
        step st;
        st.kind = d[at];
        const size_t len = dn::rd16(d + at + 1);
        at += 3;
        // A step cut short by the end of the input is taken as far as it goes.
        const size_t take = std::min(len, n - at);
        st.bytes.assign(reinterpret_cast<const char*>(d + at), take);
        at += take;
        s.steps.push_back(std::move(st));
    }
    return true;
}

inline std::string encode(const seed& s)
{
    std::string o;
    o += static_cast<char>(s.flags);
    uint8_t t[4];
    dn::wr32(t, s.fixed_time);
    o.append(reinterpret_cast<const char*>(t), 4);
    o += static_cast<char>(s.questions.size());
    for (const auto& q : s.questions)
    {
        o += static_cast<char>(q.name.size());
        o += q.name;
        o += static_cast<char>(q.type >> 8);
        o += static_cast<char>(q.type & 0xff);
    }
    o += static_cast<char>(s.anchor.size() >> 8);
    o += static_cast<char>(s.anchor.size() & 0xff);
    o += s.anchor;
    for (const auto& st : s.steps)
    {
        o += static_cast<char>(st.kind);
        o += static_cast<char>(st.bytes.size() >> 8);
        o += static_cast<char>(st.bytes.size() & 0xff);
        o += st.bytes;
    }
    return o;
}

// The queries the resolver sent and has not had an answer to, oldest first.
struct fifo : dn::resolver_transport
{
    struct sent
    {
        uint64_t ticket;
        dn::server to;
        std::string query;
        bool tcp;
    };
    std::deque<sent> out;
    uint64_t sends{0};
    bool send(uint64_t t, const dn::server& to, const uint8_t* q, size_t len, bool tcp) override
    {
        ++sends;
        out.push_back(sent{t, to, std::string(reinterpret_cast<const char*>(q), len), tcp});
        return true;
    }
    void cancel(uint64_t t) override
    {
        for (auto it = out.begin(); it != out.end(); ++it)
            if (it->ticket == t)
            {
                out.erase(it);
                return;
            }
    }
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

// The query's ID and question over the reply's, the reply's records kept as they are.
inline std::string as_reply_to(const std::string& query, std::string reply)
{
    if (query.size() < dn::header_len)
        return reply;
    size_t qend = dn::header_len;
    {
        size_t next = 0;
        uint8_t name[dn::max_name];
        if (dn::read_name(reinterpret_cast<const uint8_t*>(query.data()), query.size(), qend, name, next) && next + 4 <= query.size())
            qend = next + 4;
    }
    if (reply.size() < dn::header_len)
        reply.resize(dn::header_len, '\0');
    size_t rend = dn::header_len;
    if (dn::rd16(reinterpret_cast<const uint8_t*>(reply.data()) + 4) > 0)
    {
        size_t next = 0;
        uint8_t name[dn::max_name];
        if (dn::read_name(reinterpret_cast<const uint8_t*>(reply.data()), reply.size(), rend, name, next) && next + 4 <= reply.size())
            rend = next + 4;
    }
    std::string m = reply.substr(0, dn::header_len) + query.substr(dn::header_len, qend - dn::header_len) + reply.substr(rend);
    std::memcpy(m.data(), query.data(), 2);
    m[2] = static_cast<char>(m[2] | 0x80);
    m[4] = 0;
    m[5] = 1;
    return m;
}

// One query asked of the network as the resolver asked it, for capture: the reply, or empty when none came.
inline std::string exchange(const fifo::sent& s)
{
    const int fd = ::socket(s.to.addr.ss_family, (s.tcp ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return {};
    std::string got;
    auto wait_in = [&](int ms) {
        pollfd p{fd, POLLIN, 0};
        return ::poll(&p, 1, ms) == 1;
    };
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&s.to.addr), s.to.len) == 0)
    {
        if (!s.tcp)
        {
            if (::send(fd, s.query.data(), s.query.size(), 0) == static_cast<ssize_t>(s.query.size()) && wait_in(1500))
            {
                got.resize(65535);
                const ssize_t r = ::recv(fd, got.data(), got.size(), 0);
                got.resize(r > 0 ? static_cast<size_t>(r) : 0);
            }
        }
        else
        {
            std::string framed{static_cast<char>(s.query.size() >> 8), static_cast<char>(s.query.size() & 0xff)};
            framed += s.query;
            if (::send(fd, framed.data(), framed.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(framed.size()))
            {
                std::string buf;
                while (wait_in(1500))
                {
                    char chunk[65536];
                    const ssize_t r = ::recv(fd, chunk, sizeof chunk, 0);
                    if (r <= 0)
                        break;
                    buf.append(chunk, static_cast<size_t>(r));
                    if (buf.size() >= 2 && buf.size() >= 2 + dn::rd16(reinterpret_cast<const uint8_t*>(buf.data())))
                    {
                        got = buf.substr(2, dn::rd16(reinterpret_cast<const uint8_t*>(buf.data())));
                        break;
                    }
                }
            }
        }
    }
    ::close(fd);
    return got;
}

inline const char* capture_dir() { return std::getenv("SOCKETLEY_FUZZ_CAPTURE"); }

// The root servers and the root's DS for a capture, from the environment a lab test sets.
inline std::vector<dn::server> capture_roots()
{
    std::vector<dn::server> v;
    const char* hints = std::getenv("SOCKETLEY_DNS_ROOT_HINTS");
    std::stringstream ss(hints ? hints : "");
    for (std::string one; std::getline(ss, one, ',');)
    {
        const size_t colon = one.rfind(':');
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(static_cast<uint16_t>(colon == std::string::npos ? 53 : std::stoi(one.substr(colon + 1))));
        if (::inet_pton(AF_INET, one.substr(0, colon).c_str(), &a.sin_addr) != 1)
            continue;
        dn::server s;
        std::memcpy(&s.addr, &a, sizeof a);
        s.len = sizeof a;
        v.push_back(s);
    }
    return v;
}

inline std::string capture_anchor()
{
    const char* path = std::getenv("SOCKETLEY_DNS_TRUST_ANCHOR");
    std::ifstream f(path ? path : "");
    for (std::string line; std::getline(f, line);)
    {
        std::istringstream w(line);
        std::string zone, cls, kind, hex;
        unsigned tag = 0, alg = 0, dt = 0;
        if (!(w >> zone >> cls >> kind >> tag >> alg >> dt >> hex) || kind != "DS" || zone != ".")
            continue;
        std::string ds{static_cast<char>(tag >> 8), static_cast<char>(tag & 0xff), static_cast<char>(alg), static_cast<char>(dt)};
        for (size_t i = 0; i + 1 < hex.size(); i += 2)
            ds += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
        return ds;
    }
    return {};
}

struct outcome
{
    std::vector<dn::resolution> results;   // in the order the questions were given
    std::vector<int> calls;                // how often each question's callback ran
    size_t busy_after{0};                  // jobs left once every deadline had passed
    uint64_t sends{0};
    dn::resolver::counters counted;
};

// The conversation of `s` played through a fresh resolver over `c`; with `record`, each query is asked of the network
// and what came back is added to it as a step.
inline outcome converse(const seed& s, dn::cache& c, seed* record = nullptr)
{
    fifo io;
    dn::resolver_options o;
    if (record)
        o.root = capture_roots();
    else
    {
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(53);
        a.sin_addr.s_addr = htonl(0x0a000001);
        dn::server sv;
        std::memcpy(&sv.addr, &a, sizeof a);
        sv.len = sizeof a;
        o.root = {sv};
    }
    o.validate = (s.flags & flag_validate) && !s.anchor.empty();
    if (o.validate)
        o.anchors = {s.anchor};
    o.minimise = (s.flags & flag_minimise) != 0;
    o.randomise_case = (s.flags & flag_case) != 0;
    o.fixed_time = s.fixed_time;
    dn::resolver res(io, &c, o);

    outcome out;
    out.results.resize(s.questions.size());
    out.calls.assign(s.questions.size(), 0);
    int64_t now = 1000;
    // One question after another, as clients ask them: the second may be answered from what the first left.
    size_t step_at = 0;
    for (size_t qi = 0; qi < s.questions.size(); ++qi)
    {
        res.resolve(s.questions[qi].name, s.questions[qi].type, [&out, qi](const dn::resolution& r) {
            ++out.calls[qi];
            out.results[qi] = r;
        }, now);
        while (out.calls[qi] == 0 && !io.out.empty())
        {
            fifo::sent head = io.out.front();
            io.out.pop_front();
            step st;
            if (record)
            {
                st.bytes = exchange(head);
                st.kind = st.bytes.empty() ? step_silent : step_answer;
                record->steps.push_back(st);
            }
            else if (step_at < s.steps.size())
                st = s.steps[step_at++];
            else
                break;
            if (st.kind % 3 == step_answer)
            {
                const std::string m = as_reply_to(head.query, st.bytes);
                res.answer(head.ticket, reinterpret_cast<const uint8_t*>(m.data()), m.size(), now);
            }
            else if (st.kind % 3 == step_failed)
                res.failed(head.ticket, now);
            else
            {
                // Still out as far as the resolver knows: put back for its own deadline to find.
                io.out.push_front(head);
                now += o.attempt_ms + 1;
                res.tick(now);
                io.cancel(head.ticket);
            }
            now += 1;
            res.tick(now);
        }
    }
    // Nothing more comes back: every deadline passes, and every question must end.
    for (int i = 0; i < 200 && res.busy() > 0; ++i)
    {
        now += o.attempt_ms + 1;
        res.tick(now);
        io.out.clear();
    }
    out.busy_after = res.busy();
    out.sends = io.sends;
    out.counted = res.counted();
    return out;
}

// A resolution's sections as the reply a client gets: they read as the records their counts say.
inline void reads_as_reply(const question& q, const std::string& sections, uint16_t an, uint16_t ns, uint16_t ar,
                           const std::vector<uint16_t>& ttl_at)
{
    std::string m(dn::header_len, '\0');
    m[5] = 1;
    auto put16 = [&](size_t at, uint16_t v) {
        m[at] = static_cast<char>(v >> 8);
        m[at + 1] = static_cast<char>(v & 0xff);
    };
    put16(6, an);
    put16(8, ns);
    put16(10, ar);
    m += q.name;
    m += static_cast<char>(q.type >> 8);
    m += static_cast<char>(q.type & 0xff);
    m += std::string("\x00\x01", 2);
    const size_t base = m.size();
    m += sections;
    dn::record_reader rr(reinterpret_cast<const uint8_t*>(m.data()), m.size());
    FUZZ_CHECK(rr.ok(), "a resolution's question reads");
    dn::record_view v;
    size_t records = 0;
    while (rr.next(v))
    {
        ++records;
        FUZZ_CHECK(v.rdata_at + v.rdlen <= m.size(), "a resolution's record lies within it");
    }
    FUZZ_CHECK(!rr.cut() && records == size_t(an) + ns + ar, "a resolution holds the records its counts say");
    for (const uint16_t t : ttl_at)
        FUZZ_CHECK(size_t(t) + 4 <= sections.size() && base + t + 4 <= m.size(), "a TTL's place lies within the sections");
}

// What every played conversation holds to.
inline void holds(const seed& s, const outcome& out)
{
    for (size_t qi = 0; qi < s.questions.size(); ++qi)
    {
        FUZZ_CHECK(out.calls[qi] == 1, "every question is answered once, given time");
        const auto& r = out.results[qi];
        reads_as_reply(s.questions[qi], r.sections, r.an, r.ns, r.ar, r.ttl_at);
        if (!r.sections_do.empty())
            reads_as_reply(s.questions[qi], r.sections_do, r.an_do, r.ns_do, r.ar, r.ttl_at_do);
        FUZZ_CHECK(!r.ad || r.sec == dn::security::secure, "AD only on an answer validated as secure");
        if (!(s.flags & flag_validate) || s.anchor.empty())
            FUZZ_CHECK(r.sec != dn::security::secure && !r.ad, "nothing is secure with validation off");
    }
    FUZZ_CHECK(out.busy_after == 0, "no job is left once every deadline has passed");
}

// For capture mode: the conversation recorded and written as a seed of its own.
inline bool captured(const seed& s)
{
    const char* dir = capture_dir();
    if (!dir || !s.steps.empty())
        return false;
    static region r(4 << 20);
    r.c.flush_all();
    seed rec = s;
    if (!rec.fixed_time)
        rec.fixed_time = static_cast<uint32_t>(::time(nullptr));
    if (rec.anchor.empty() && (rec.flags & flag_validate))
        rec.anchor = capture_anchor();
    (void)converse(rec, r.c, &rec);
    const std::string bytes = encode(rec);
    uint64_t h = 1469598103934665603ull;
    for (const char ch : bytes)
        h = (h ^ static_cast<uint8_t>(ch)) * 1099511628211ull;
    char name[64];
    std::snprintf(name, sizeof name, "/conv-%016llx", static_cast<unsigned long long>(h));
    std::ofstream(std::string(dir) + name, std::ios::binary) << bytes;
    return true;
}

}   // namespace fuzz_dns
