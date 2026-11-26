#include "xfr_client.h"

#include "wire.h"
#include "../util/random_id.h"

#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace socketley::dns::xfr
{

namespace
{

int64_t now_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

int64_t wall_s()
{
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

struct fd_guard
{
    int fd{-1};
    ~fd_guard()
    {
        if (fd >= 0)
            ::close(fd);
    }
};

// Until `deadline_ms`, the socket ready for `events`; false when the time ran out or it failed.
bool wait(int fd, short events, int64_t deadline_ms)
{
    for (;;)
    {
        const int64_t left = deadline_ms - now_ms();
        if (left <= 0)
            return false;
        pollfd p{fd, events, 0};
        const int r = ::poll(&p, 1, static_cast<int>(std::min<int64_t>(left, 1000)));
        if (r > 0)
            return true;
        if (r < 0 && errno != EINTR)
            return false;
    }
}

bool send_all(int fd, const std::string& data, int64_t deadline_ms)
{
    size_t sent = 0;
    while (sent < data.size())
    {
        const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n > 0)
        {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        {
            if (!wait(fd, POLLOUT, deadline_ms))
                return false;
            continue;
        }
        return false;
    }
    return true;
}

bool recv_exact(int fd, uint8_t* out, size_t n, int64_t deadline_ms)
{
    size_t got = 0;
    while (got < n)
    {
        const ssize_t r = ::recv(fd, out + got, n - got, 0);
        if (r > 0)
        {
            got += static_cast<size_t>(r);
            continue;
        }
        if (r == 0)
            return false;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
        {
            if (!wait(fd, POLLIN, deadline_ms))
                return false;
            continue;
        }
        return false;
    }
    return true;
}

}   // namespace

bool soa_numbers(const record& soa, uint32_t& serial, uint32_t& refresh)
{
    if (soa.type != type::SOA)
        return false;
    // Two names, then serial, refresh, retry, expire, minimum.
    size_t at = 0;
    for (int n = 0; n < 2; ++n)
    {
        while (at < soa.rdata.size() && soa.rdata[at])
            at += 1 + static_cast<uint8_t>(soa.rdata[at]);
        ++at;
    }
    if (at + 20 > soa.rdata.size())
        return false;
    const auto* p = reinterpret_cast<const uint8_t*>(soa.rdata.data()) + at;
    serial = rd32(p);
    refresh = rd32(p + 4);
    return true;
}

bool axfr(const sockaddr_storage& server, std::string_view zone, const tsig::key* key, const limits& lim,
          std::vector<record>& out, std::string& why)
{
    out.clear();
    const int64_t deadline = now_ms() + int64_t(lim.timeout_s) * 1000;
    fd_guard s;
    s.fd = ::socket(server.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s.fd < 0)
        return why = std::string("socket: ") + std::strerror(errno), false;
    const socklen_t alen = server.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    if (::connect(s.fd, reinterpret_cast<const sockaddr*>(&server), alen) != 0)
    {
        if (errno != EINPROGRESS || !wait(s.fd, POLLOUT, deadline))
            return why = "the primary could not be reached", false;
        int err = 0;
        socklen_t el = sizeof err;
        if (::getsockopt(s.fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0)
            return why = std::string("the primary could not be reached: ") + std::strerror(err ? err : errno), false;
    }
    // The question: QUERY, no recursion, AXFR of the zone in IN.
    uint16_t id = 0;
    if (!socketley::random_bytes(&id, sizeof id))
        return why = "no randomness for the question's ID", false;
    std::string q(header_len, '\0');
    auto* h = reinterpret_cast<uint8_t*>(q.data());
    wr16(h, id);
    wr16(h + 4, 1);
    q += zone;
    q.push_back(static_cast<char>(type::AXFR >> 8));
    q.push_back(static_cast<char>(type::AXFR & 0xFF));
    q.push_back(0);
    q.push_back(static_cast<char>(rclass::IN));
    std::string request_mac;
    if (key && !tsig::sign(q, *key, wall_s(), request_mac))
        return why = "the question could not be signed", false;
    std::string framed(2, '\0');
    wr16(reinterpret_cast<uint8_t*>(framed.data()), static_cast<uint16_t>(q.size()));
    framed += q;
    if (!send_all(s.fd, framed, deadline))
        return why = "the question could not be sent", false;

    taker t(zone, id, key, request_mac, lim, out);
    std::vector<uint8_t> msg;
    for (;;)
    {
        uint8_t lenb[2];
        if (!recv_exact(s.fd, lenb, 2, deadline))
            return why = now_ms() >= deadline ? "the transfer took longer than " + std::to_string(lim.timeout_s) + " s"
                                              : std::string("the primary closed the transfer before its end"),
                   false;
        const uint16_t n = rd16(lenb);
        msg.resize(n);
        if (n && !recv_exact(s.fd, msg.data(), n, deadline))
            return why = "a message cut short", false;
        switch (t.take(msg.data(), n, wall_s(), why))
        {
            case taker::state::more: continue;
            case taker::state::done: return true;
            case taker::state::failed: return false;
        }
    }
}

taker::taker(std::string_view zone, uint16_t id, const tsig::key* key, std::string request_mac, const limits& lim,
             std::vector<record>& out)
    : m_zone(zone), m_id(id), m_key(key), m_check(key ? *key : no_key(), std::move(request_mac)), m_lim(lim), m_out(out)
{
}

const tsig::key& taker::no_key()
{
    static const tsig::key k;
    return k;
}

taker::state taker::take(const uint8_t* msg, size_t n, int64_t now_s, std::string& why)
{
    const auto fail = [&](std::string w) {
        why = std::move(w);
        return state::failed;
    };
    if (n < header_len)
        return fail("a message shorter than its header");
    if ((m_bytes += n) > m_lim.max_bytes)
        return fail("the zone is larger than " + std::to_string(m_lim.max_bytes >> 20) + " MiB");
    if (rd16(msg) != m_id || !(msg[2] & 0x80))
        return fail("an answer to another question");
    if (const uint8_t rc = msg[3] & 0x0F; rc != rcode::NOERROR)
        return fail(rc == rcode::REFUSED  ? "the primary refused the transfer"
                    : rc == rcode::NOTIMP ? "the primary does not transfer zones"
                                          : "the primary answered rcode " + std::to_string(rc));
    if (m_key && !m_check.take(msg, n, now_s, why))
        return fail("TSIG: " + why);
    record_reader rr(msg, n);
    if (!rr.ok())
        return fail("a message that does not read");
    record_view r;
    while (rr.next(r))
    {
        if (r.section != 0)
            break;
        record x;
        x.owner.assign(r.owner_name());
        x.type = r.type;
        x.rclass = r.rclass;
        x.ttl = r.ttl;
        // A record whose data is not its type's ends the transfer: kept raw, its pointers meant another message.
        if (!expand_rdata(msg, n, r.type, r.rdata_at, r.rdlen, x.rdata))
            return fail("a record whose data does not read");
        if (r.type == type::SOA && x.owner == m_zone)
        {
            // The SOA opens the transfer and its second appearance closes it.
            if (++m_soas == 2)
            {
                if (m_key && !m_check.last_signed())
                    return fail("TSIG: the transfer's last message is not signed");
                return state::done;
            }
        }
        else if (m_soas == 0)
            return fail("the transfer does not begin with the zone's SOA");
        if (m_out.size() >= m_lim.max_records)
            return fail("the zone holds more than " + std::to_string(m_lim.max_records) + " records");
        m_out.push_back(std::move(x));
    }
    if (rr.cut())
        return fail("a record cut short");
    return state::more;
}

}   // namespace socketley::dns::xfr
