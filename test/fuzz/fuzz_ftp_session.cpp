// Fuzz target: an FTP client's control connection as runtime/storage/ftp/ftp_listener meets one -- the command state
// machine behind the codec fuzz_ftp covers: sign-in (USER, PASS, guests), the working folder, renames (RNFR/RNTO), REST,
// PASV/EPSV/PORT/EPRT before a transfer, ABOR, QUIT, in any order and cut anywhere.
//
// Everything is real: one process-wide io_uring event_loop, one storage_instance with --ftp on loopback, its data in a
// folder of its own, and a TCP client of this process. Each input is one control connection: its bytes are sent in
// pieces the first byte sizes, the loop is pumped until the server is quiet, and the connection is closed.
//
// Properties checked, beyond "did it crash" (ASan, UBSan):
//   * the server greets first, with 220;
//   * every line it sends is a reply line: three digits, then a space or a hyphen (a multi-line reply's first and last
//     line), or a continuation line that begins with a space, each ended by CRLF.
//
// WHAT THIS TARGET DOES NOT COVER: TLS (AUTH TLS, --ftps), data connections (a PASV is answered and left), and more
// than one control connection at a time.
#include "fuzz_common.h"

#include "runtime/storage/storage_instance.h"
#include "shared/loop/event_loop.h"
#include "shared/util/logging.h"

#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

namespace
{

event_loop* g_loop = nullptr;
storage_instance* g_rt = nullptr;
uint16_t g_ftp_port = 0;

void pump(int rounds)
{
    for (int i = 0; i < rounds; ++i)
        g_loop->poll_completions(0);
}

uint16_t free_port()
{
    const int s = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t l = sizeof a;
    if (s < 0 || ::bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
        ::getsockname(s, reinterpret_cast<sockaddr*>(&a), &l) != 0)
        std::abort();
    const uint16_t p = ntohs(a.sin_port);
    ::close(s);
    return p;
}

int connect_ftp()
{
    const int s = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(g_ftp_port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (s < 0)
        return -1;
    if (::connect(s, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 && errno != EINPROGRESS)
    {
        ::close(s);
        return -1;
    }
    return s;
}

// What the server sent, read while the loop turns: `quiet` turns in a row with nothing new end it, or `cap` turns.
std::string drain(int s, int quiet, int cap)
{
    std::string got;
    char buf[4096];
    for (int still = 0, n = 0; still < quiet && n < cap; ++n)
    {
        g_loop->poll_completions(1);
        const ssize_t r = ::recv(s, buf, sizeof buf, MSG_DONTWAIT);
        if (r > 0)
        {
            got.append(buf, static_cast<size_t>(r));
            still = 0;
        }
        else
            ++still;
    }
    return got;
}

void init_once()
{
    if (g_loop)
        return;
    logger::g_level = log_error;
    signal(SIGPIPE, SIG_IGN);
    char tmpl[] = "/tmp/fuzz-ftp-XXXXXX";
    const char* root = ::mkdtemp(tmpl);
    if (!root)
        std::abort();
    const std::string r(root);
    // The runtime's state and the daemon's paths under this folder alone.
    ::setenv("HOME", (r + "/home").c_str(), 1);
    std::filesystem::create_directories(r + "/home");
    std::filesystem::create_directories(r + "/data");
    std::ofstream(r + "/creds") << "[ann]\nAKIAFUZZFTP000000001:fuzzftpsecretfuzzftpsecret0000000001\n";
    g_loop = new event_loop(1024);
    if (!g_loop->init())
    {
        std::fprintf(stderr, "fuzz_ftp_session: no io_uring here\n");
        std::abort();
    }
    g_ftp_port = free_port();
    g_rt = new storage_instance("fuzzftp");
    g_rt->set_port(free_port());
    g_rt->set_bind_address("127.0.0.1");
    g_rt->set_dir(r + "/data");
    g_rt->set_credentials_file(r + "/creds");
    g_rt->set_ftp("127.0.0.1:" + std::to_string(g_ftp_port));
    if (!g_rt->start(*g_loop))
    {
        std::fprintf(stderr, "fuzz_ftp_session: the storage runtime did not start\n");
        std::abort();
    }
    pump(200);
}

bool reply_lines(std::string_view got)
{
    while (!got.empty())
    {
        const size_t nl = got.find("\r\n");
        if (nl == std::string_view::npos)
            return false;
        const std::string_view line = got.substr(0, nl);
        got.remove_prefix(nl + 2);
        const bool coded = line.size() >= 4 && std::isdigit(static_cast<unsigned char>(line[0])) &&
                           std::isdigit(static_cast<unsigned char>(line[1])) &&
                           std::isdigit(static_cast<unsigned char>(line[2])) && (line[3] == ' ' || line[3] == '-');
        if (!coded && !(line.empty() || line[0] == ' '))
            return false;
    }
    return true;
}

}   // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    init_once();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    init_once();
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 16 * 1024)
        return 0;
    const int s = connect_ftp();
    if (s < 0)
        return 0;
    std::string got = drain(s, 20, 400);
    FUZZ_CHECK(got.starts_with("220"), "the server did not greet with 220");
    const size_t piece = 1 + data[0] % 256;
    for (size_t at = 1; at < size; at += piece)
    {
        const size_t n = std::min(piece, size - at);
        if (::send(s, data + at, n, MSG_NOSIGNAL | MSG_DONTWAIT) < 0)
            break;
        got += drain(s, 3, 50);
    }
    got += drain(s, 10, 300);
    ::close(s);
    pump(50);
    FUZZ_CHECK(reply_lines(got), "the server sent a line that is no FTP reply");
    return 0;
}
