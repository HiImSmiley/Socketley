#pragma once
// The server name and the protocols a TLS ClientHello offers, read from a connection's first bytes before any TLS
// library has seen them: what a process that hands connections on by name needs to decide whose one is, with the
// bytes left exactly as they came for the process that answers it.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::tls_hello
{

struct hello
{
    std::string_view sni;   // the host_name the client asks for, as it sent it; empty for none
    bool h2{false};         // ALPN offers h2
    bool acme{false};       // ALPN offers acme-tls/1, a CA's TLS-ALPN-01 validation
    bool postgresql{false}; // ALPN offers postgresql, libpq's direct TLS (sslnegotiation=direct)
};

// False unless `d` begins with one whole ClientHello inside its first record: a hello cut over two records, or not
// all read yet, is not read, and neither is anything that is not a hello.
inline bool read(const uint8_t* d, size_t n, hello& out)
{
    out = {};
    if (n < 5 || d[0] != 22 || d[1] != 3)
        return false;
    const size_t rec = (size_t{d[3]} << 8) | d[4];
    if (rec < 4 || n - 5 < rec)
        return false;
    const uint8_t* p = d + 5;
    const uint8_t* end = p + rec;
    if (p[0] != 1)
        return false;
    const size_t len = (size_t{p[1]} << 16) | (size_t{p[2]} << 8) | p[3];
    p += 4;
    if (len > static_cast<size_t>(end - p))
        return false;
    end = p + len;
    const auto left = [&] { return static_cast<size_t>(end - p); };
    // client_version and random, then the session id, the cipher suites and the compression methods.
    if (left() < 2 + 32 + 1)
        return false;
    p += 2 + 32;
    const size_t sid = *p++;
    if (left() < sid + 2)
        return false;
    p += sid;
    const size_t suites = (size_t{p[0]} << 8) | p[1];
    p += 2;
    if (left() < suites + 1)
        return false;
    p += suites;
    const size_t comp = *p++;
    if (left() < comp)
        return false;
    p += comp;
    if (left() == 0)
        return true;
    if (left() < 2)
        return false;
    const size_t ext = (size_t{p[0]} << 8) | p[1];
    p += 2;
    if (left() < ext)
        return false;
    const uint8_t* const ext_end = p + ext;
    while (ext_end - p >= 4)
    {
        const unsigned type = (unsigned{p[0]} << 8) | p[1];
        const size_t l = (size_t{p[2]} << 8) | p[3];
        p += 4;
        if (static_cast<size_t>(ext_end - p) < l)
            return false;
        const uint8_t* x = p;
        p += l;
        if (type == 0)
        {
            // server_name: a list of one host_name (RFC 6066 3).
            if (l < 2)
                return false;
            const size_t list = (size_t{x[0]} << 8) | x[1];
            if (list + 2 > l)
                return false;
            if (list >= 3 && x[2] == 0)
            {
                const size_t nl = (size_t{x[3]} << 8) | x[4];
                if (5 + nl > 2 + list)
                    return false;
                out.sni = std::string_view(reinterpret_cast<const char*>(x + 5), nl);
            }
        }
        else if (type == 16)
        {
            // application_layer_protocol_negotiation: names each prefixed by its length (RFC 7301 3.1).
            if (l < 2)
                return false;
            const size_t list = (size_t{x[0]} << 8) | x[1];
            if (list + 2 > l)
                return false;
            for (size_t q = 2; q < 2 + list;)
            {
                const size_t pl = x[q];
                if (pl == 0 || q + 1 + pl > 2 + list)
                    return false;
                const std::string_view name(reinterpret_cast<const char*>(x + q + 1), pl);
                if (name == "h2")
                    out.h2 = true;
                else if (name == "acme-tls/1")
                    out.acme = true;
                else if (name == "postgresql")
                    out.postgresql = true;
                q += 1 + pl;
            }
        }
    }
    return p == ext_end;
}

// Where a connection's first bytes stand as a ClientHello that may be cut over several records or reads: `whole` puts
// the hello into `one` as the single record read() takes, `more` wants more bytes, and `no` is anything that is not a
// hello's records, or one past `cap` bytes of them. What follows the hello in its last record is left out of `one`.
enum class gathered : uint8_t { more, whole, no };
inline gathered gather(const uint8_t* d, size_t n, size_t cap, std::string& one)
{
    one.clear();
    std::string hs;
    size_t at = 0;
    for (;;)
    {
        if (hs.size() >= 4)
        {
            if (static_cast<uint8_t>(hs[0]) != 1)
                return gathered::no;
            const size_t len = (size_t{static_cast<uint8_t>(hs[1])} << 16) |
                               (size_t{static_cast<uint8_t>(hs[2])} << 8) | static_cast<uint8_t>(hs[3]);
            if (len + 4 > cap)
                return gathered::no;
            if (hs.size() >= len + 4)
            {
                hs.resize(len + 4);
                one.reserve(5 + hs.size());
                one += static_cast<char>(22);
                one += static_cast<char>(3);
                one += static_cast<char>(1);
                one += static_cast<char>(hs.size() >> 8);
                one += static_cast<char>(hs.size() & 0xff);
                one += hs;
                return gathered::whole;
            }
        }
        if (at > cap)
            return gathered::no;
        if (n - at < 5)
            return gathered::more;
        if (d[at] != 22 || d[at + 1] != 3)
            return gathered::no;
        const size_t rec = (size_t{d[at + 3]} << 8) | d[at + 4];
        // An empty handshake record is not allowed (RFC 8446 5.1), nor one past a record's largest.
        if (rec == 0 || rec > 16384)
            return gathered::no;
        if (n - at - 5 < rec)
            return at + 5 + rec > cap + 5 ? gathered::no : gathered::more;
        hs.append(reinterpret_cast<const char*>(d + at + 5), rec);
        at += 5 + rec;
    }
}

}   // namespace socketley::tls_hello
