// `socketley stream dump <segment>`: a stream's segment file read without a daemon, a batch a line as kafka-dump-log.sh
// prints it, and with --records each record of an uncompressed batch.
#include "cli.h"
#include "../shared/net/bind_address.h"

#include <cstdio>
#include <iostream>
#include <string>
#include <string_view>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <unistd.h>

#include "../daemon/ipc_client.h"
#include "../shared/json/json_doc.h"
#include "../shared/persist/read_file.h"
#include "../shared/persist/segment_log_codec.h"
#include "../shared/runtime/command_usage.h"
#include "../shared/net/endpoint.h"

namespace
{

std::string printable(std::string_view s)
{
    std::string out;
    for (const unsigned char c : s.substr(0, 200))
    {
        if (c >= 0x20 && c < 0x7f && c != '\\')
            out += static_cast<char>(c);
        else
        {
            char b[5];
            std::snprintf(b, sizeof b, "\\x%02x", c);
            out += b;
        }
    }
    return s.size() > 200 ? out + "..." : out;
}

const char* codec_name(socketley::seglog::codec c)
{
    switch (c)
    {
        case socketley::seglog::codec::none: return "none";
        case socketley::seglog::codec::gzip: return "gzip";
        case socketley::seglog::codec::snappy: return "snappy";
        case socketley::seglog::codec::lz4: return "lz4";
        case socketley::seglog::codec::zstd: return "zstd";
    }
    return "unknown";
}

}   // namespace

int cli_stream_dump(int argc, char** argv)
{
    namespace sl = socketley::seglog;
    if (argc < 4 || argc > 5 || (argc == 5 && std::string_view(argv[4]) != "--records"))
    {
        std::cout << "usage: " << command_usage::type_line("stream", "dump") << "\n";
        return 1;
    }
    const bool records = argc == 5;
    std::string data, why;
    if (!socketley::read_file(argv[3], data, {.max_bytes = 4ull << 30}, &why))
    {
        std::cout << why << "\n";
        return 1;
    }
    std::cout << "Dumping " << argv[3] << "\n";
    size_t at = 0;
    uint64_t bad_crc = 0;
    std::string opened;
    const char* bad_open = nullptr;
    while (at < data.size())
    {
        // The zeros a running stream writes ahead of its active segment's batches end what it has written.
        if (data.find_first_not_of('\0', at) == std::string::npos)
        {
            std::cout << "at position " << at << ": " << data.size() - at << " bytes of room, zeros written ahead\n";
            break;
        }
        sl::batch_view b;
        const char* reason = nullptr;
        if (!sl::batch_view::parse(data.data() + at, data.size() - at, b, reason))
        {
            std::cout << "at position " << at << ": " << reason << "; " << data.size() - at << " bytes left unread\n";
            return 2;
        }
        const bool crc = b.crc_ok(data.data() + at);
        bad_crc += crc ? 0 : 1;
        std::cout << "baseOffset: " << b.base_offset << " lastOffset: " << b.last_offset() << " count: " << b.record_count
                  << " baseSequence: " << b.base_sequence << " lastSequence: "
                  << (b.base_sequence < 0 ? -1 : b.base_sequence + b.last_offset_delta) << " producerId: " << b.producer_id
                  << " producerEpoch: " << b.producer_epoch << " partitionLeaderEpoch: " << b.leader_epoch
                  << " isTransactional: " << (b.transactional() ? "true" : "false")
                  << " isControl: " << (b.control() ? "true" : "false") << " position: " << at << " "
                  << ((b.attributes & sl::attr::log_append_time) ? "LogAppendTime" : "CreateTime") << ": " << b.max_ts
                  << " size: " << b.size() << " magic: 2 compresscodec: " << codec_name(b.compression())
                  << " crc: " << b.crc << " isvalid: " << (crc ? "true" : "false") << "\n";
        if (records && !sl::for_each_record_opened(data.data() + at, b, opened, [](const sl::record_view& r) {
                std::cout << "| offset: " << r.offset << " " << "timestamp: " << r.timestamp << " keySize: "
                          << (r.key_null ? -1 : static_cast<int64_t>(r.key.size())) << " valueSize: "
                          << (r.value_null ? -1 : static_cast<int64_t>(r.value.size())) << " headerKeys: [";
                for (size_t i = 0; i < r.headers.size(); ++i)
                    std::cout << (i ? "," : "") << printable(r.headers[i].key);
                std::cout << "] key: " << (r.key_null ? std::string("null") : printable(r.key))
                          << " payload: " << (r.value_null ? std::string("null") : printable(r.value)) << "\n";
            }, bad_open))
        {
            std::cout << "| the records do not read: " << bad_open << "\n";
            ++bad_crc;
        }
        at += b.size();
    }
    return bad_crc ? 2 : 0;
}

// `socketley <stream> check`: every broker address the metadata gives clients dialled from here, as a client would
// dial it, and asked for its API versions; Kafka's commonest mistake, an advertised address nobody reaches, is a line.
int cli_stream_check(int argc, char** argv)
{
    if (argc != 3)
    {
        std::cout << "usage: socketley <stream> check\n";
        return 1;
    }
    std::string shown;
    if (ipc_send(std::string("show ") + argv[2], shown) != 0)
    {
        std::cout << shown;
        return 1;
    }
    socketley::json::jvalue v;
    if (!socketley::json::json_reader(shown).document(v) || socketley::json::string_of(v, "type") != "stream")
    {
        std::cout << argv[2] << " is no stream runtime\n";
        return 1;
    }
    const int64_t port = socketley::json::int_of(v, "port", 9092) ? socketley::json::int_of(v, "port", 9092) : 9092;
    const int64_t shards = std::max<int64_t>(1, socketley::json::int_of(v, "shards", 1));
    std::string host(socketley::json::string_of(v, "domain"));
    host = host.substr(0, host.find(','));
    const std::string bind(socketley::json::string_of(v, "bind"));
    if (host.empty())
        host = socketley::net::bind_every(bind) ? "127.0.0.1" : bind;
    const bool tls = socketley::json::member(v, "tls") && socketley::json::member(v, "tls")->k == socketley::json::jvalue::kind::boolean
                         ? socketley::json::member(v, "tls")->b
                         : false;
    int failed = 0;
    const auto probe = [&](const std::string& what, int64_t p) {
        const std::vector<socketley::endpoint> res =
            socketley::resolve_now(host, std::to_string(p).c_str(), AF_UNSPEC, std::chrono::seconds(5));
        if (res.empty())
        {
            std::cout << what << " at " << host << ":" << p << ": the name does not resolve here\n";
            ++failed;
            return;
        }
        const int fd = ::socket(res.front().addr.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        timeval tv{3, 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        const bool connected =
            fd >= 0 && ::connect(fd, reinterpret_cast<const sockaddr*>(&res.front().addr), res.front().len) == 0;
        if (!connected)
        {
            std::cout << what << " at " << host << ":" << p << ": " << std::strerror(errno)
                      << "; a client given this address cannot reach it\n";
            ++failed;
            if (fd >= 0)
                ::close(fd);
            return;
        }
        // Over TLS the handshake first, as a client would make it: the name it dials checked against the certificate.
        SSL_CTX* ctx = nullptr;
        SSL* ssl = nullptr;
        const auto done = [&] {
            if (ssl)
                SSL_free(ssl);
            if (ctx)
                SSL_CTX_free(ctx);
            ::close(fd);
        };
        if (tls)
        {
            ctx = SSL_CTX_new(TLS_client_method());
            SSL_CTX_set_default_verify_paths(ctx);
            ssl = SSL_new(ctx);
            SSL_set_fd(ssl, fd);
            SSL_set_tlsext_host_name(ssl, host.c_str());
            if (SSL_connect(ssl) != 1)
            {
                std::cout << what << " at " << host << ":" << p << ": the TLS handshake failed\n";
                ++failed;
                return done();
            }
            X509* cert = SSL_get1_peer_certificate(ssl);
            // An address is checked against the certificate's IP names, a name against its DNS names.
            in6_addr probe_ip{};
            const bool is_ip = ::inet_pton(AF_INET, host.c_str(), &probe_ip) == 1 || ::inet_pton(AF_INET6, host.c_str(), &probe_ip) == 1;
            const bool named = cert && (is_ip ? X509_check_ip_asc(cert, host.c_str(), 0) == 1
                                              : X509_check_host(cert, host.data(), host.size(), 0, nullptr) == 1);
            const long verify = SSL_get_verify_result(ssl);
            std::cout << what << " at " << host << ":" << p << ": TLS "
                      << SSL_get_version(ssl) << ", the certificate " << (named ? "names " : "does not name ") << host
                      << (verify == X509_V_OK ? ", and this machine trusts its issuer"
                                              : std::string(", and this machine does not trust it: ") +
                                                    X509_verify_cert_error_string(verify))
                      << "\n";
            if (!named)
                ++failed;
            if (cert)
                X509_free(cert);
        }
        const auto send_all = [&](const unsigned char* d, size_t n) {
            return ssl ? SSL_write(ssl, d, static_cast<int>(n)) == static_cast<int>(n)
                       : ::send(fd, d, n, MSG_NOSIGNAL) == static_cast<ssize_t>(n);
        };
        const auto recv_all = [&](unsigned char* d, size_t n) {
            size_t got = 0;
            while (got < n)
            {
                const ssize_t r = ssl ? SSL_read(ssl, d + got, static_cast<int>(n - got))
                                      : ::recv(fd, d + got, n - got, 0);
                if (r <= 0)
                    return false;
                got += static_cast<size_t>(r);
            }
            return true;
        };
        // ApiVersions v0, correlation 7, client "check".
        const unsigned char req[] = {0, 0, 0, 15, 0, 18, 0, 0, 0, 0, 0, 7, 0, 5, 'c', 'h', 'e', 'c', 'k'};
        unsigned char head[8] = {};
        bool answered = send_all(req, sizeof req) && recv_all(head, sizeof head) && head[7] == 7;
        if (answered)
        {
            // The rest of the ApiVersions answer read off, then SaslHandshake v1 asking for nothing it takes, whose
            // answer lists the mechanisms this port signs in with.
            const uint32_t len = (uint32_t(head[0]) << 24) | (uint32_t(head[1]) << 16) | (uint32_t(head[2]) << 8) | head[3];
            answered = len >= 4 && len < (1u << 20);
            std::string rest(answered ? len - 4 : 0, '\0');
            answered = answered && recv_all(reinterpret_cast<unsigned char*>(rest.data()), rest.size());
            const unsigned char sasl[] = {0, 0, 0, 17, 0, 17, 0, 1, 0, 0, 0, 8, 0, 5, 'c', 'h', 'e', 'c', 'k', 0, 0};
            unsigned char sh[8] = {};
            std::string mechs;
            if (answered && send_all(sasl, sizeof sasl) && recv_all(sh, sizeof sh) && sh[7] == 8)
            {
                const uint32_t sl = (uint32_t(sh[0]) << 24) | (uint32_t(sh[1]) << 16) | (uint32_t(sh[2]) << 8) | sh[3];
                // The length judged before it is room made: a peer that says 4 GiB is given none.
                std::string body(sl >= 10 && sl < (1u << 16) ? sl - 4 : 0, '\0');
                if (!body.empty() && recv_all(reinterpret_cast<unsigned char*>(body.data()), body.size()))
                {
                    // error_code int16, then an array of strings.
                    const auto* b = reinterpret_cast<const unsigned char*>(body.data());
                    const int32_t n = static_cast<int32_t>((uint32_t(b[2]) << 24) | (uint32_t(b[3]) << 16) |
                                                           (uint32_t(b[4]) << 8) | b[5]);
                    size_t at = 6;
                    for (int32_t i = 0; i < n && at + 2 <= body.size(); ++i)
                    {
                        const size_t l = (size_t(b[at]) << 8) | b[at + 1];
                        at += 2;
                        if (at + l > body.size())
                            break;
                        mechs += (mechs.empty() ? "" : ", ") + body.substr(at, l);
                        at += l;
                    }
                }
            }
            std::cout << what << " at " << host << ":" << p << ": answers Kafka"
                      << (mechs.empty() ? std::string(", no SASL mechanism offered")
                                        : ", SASL " + mechs +
                                              (!tls && mechs.find("PLAIN") != std::string::npos
                                                   ? " (PLAIN on a cleartext port: only from this machine)"
                                                   : std::string()))
                      << "\n";
        }
        else
        {
            std::cout << what << " at " << host << ":" << p << ": reached but does not answer Kafka\n";
            ++failed;
        }
        done();
    };
    probe("bootstrap", port);
    const bool one_broker = socketley::json::member(v, "no_cluster") &&
                            socketley::json::member(v, "no_cluster")->k == socketley::json::jvalue::kind::boolean &&
                            socketley::json::member(v, "no_cluster")->b;
    if (shards > 1 && !one_broker)
        for (int64_t s = 0; s < shards; ++s)
            probe("broker " + std::to_string(s), port + 1 + s);
    return failed ? 1 : 0;
}
