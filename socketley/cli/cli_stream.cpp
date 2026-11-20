// `socketley stream dump <segment>`: a stream's segment file read without a daemon, a batch a line as kafka-dump-log.sh
// prints it, and with --records each record of an uncompressed batch.
#include "cli.h"

#include <cstdio>
#include <iostream>
#include <string>
#include <string_view>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <netdb.h>
#include <sys/socket.h>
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
        std::cout << "usage: socketley stream dump <segment file> [--records]\n";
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
    uint64_t batches = 0, bad_crc = 0;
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
        ++batches;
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
        host = bind.empty() || bind == "0.0.0.0" ? "127.0.0.1" : bind;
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
        if (tls)
        {
            std::cout << what << " at " << host << ":" << p << ": reached (TLS, not asked further)\n";
            ::close(fd);
            return;
        }
        // ApiVersions v0, correlation 7, client "check".
        const unsigned char req[] = {0, 0, 0, 15, 0, 18, 0, 0, 0, 0, 0, 7, 0, 5, 'c', 'h', 'e', 'c', 'k'};
        unsigned char head[8] = {};
        const bool answered = ::send(fd, req, sizeof req, MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof req) &&
                              ::recv(fd, head, sizeof head, MSG_WAITALL) == static_cast<ssize_t>(sizeof head) && head[7] == 7;
        ::close(fd);
        if (answered)
            std::cout << what << " at " << host << ":" << p << ": answers Kafka\n";
        else
        {
            std::cout << what << " at " << host << ":" << p << ": reached but does not answer Kafka\n";
            ++failed;
        }
    };
    probe("bootstrap", port);
    if (shards > 1)
        for (int64_t s = 0; s < shards; ++s)
            probe("broker " + std::to_string(s), port + 1 + s);
    return failed ? 1 : 0;
}
