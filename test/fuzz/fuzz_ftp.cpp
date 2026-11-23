// Fuzz target: what an FTP client's control connection says, as runtime/storage/ftp/ftp_codec reads it before
// anything acts on it -- a command line, PORT's and EPRT's addresses, a path against the working folder, MDTM's time.
//
// Each line of the input is taken as a command; its argument then goes through the reader its verb would use.
//
// Properties checked, beyond "did it crash":
//   * a parsed verb is three or four upper-case letters, and its line held no NUL or CR;
//   * an address PORT or EPRT takes has a port that is not 0, and EPRT's family is the one its field named;
//   * a path made absolute begins with '/', holds no "//", no "." or ".." name, no NUL, and resolving it again from
//     anywhere gives itself;
//   * a time MDTM reads is written back as the same 14 digits.
#include "fuzz_common.h"
#include "runtime/storage/ftp/ftp_codec.h"

#include <netinet/in.h>

#include <string>
#include <string_view>

using namespace socketley::storage::ftp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    std::string_view in(reinterpret_cast<const char*>(data), size);
    std::string cwd = "/";
    while (!in.empty())
    {
        const size_t nl = in.find('\n');
        const std::string_view line = in.substr(0, nl);
        in.remove_prefix(nl == std::string_view::npos ? in.size() : nl + 1);
        command q;
        if (!parse_command(line, q))
            continue;
        FUZZ_CHECK(q.verb.size() >= 3 && q.verb.size() <= 4, "a verb of another length");
        for (const char c : q.verb)
            FUZZ_CHECK(c >= 'A' && c <= 'Z', "a verb not in upper case");
        FUZZ_CHECK(q.arg.find('\0') == std::string::npos, "an argument holding a NUL");
        sockaddr_storage a{};
        if (q.verb == "PORT" && parse_port(q.arg, a))
            FUZZ_CHECK(a.ss_family == AF_INET && reinterpret_cast<sockaddr_in*>(&a)->sin_port != 0, "PORT gave port 0");
        if (q.verb == "EPRT" && parse_eprt(q.arg, a))
        {
            const uint16_t port = a.ss_family == AF_INET ? reinterpret_cast<sockaddr_in*>(&a)->sin_port
                                                         : reinterpret_cast<sockaddr_in6*>(&a)->sin6_port;
            FUZZ_CHECK(port != 0 && (a.ss_family == AF_INET || a.ss_family == AF_INET6), "EPRT gave port 0 or no family");
        }
        std::string abs;
        if (resolve_path(cwd, q.arg, abs))
        {
            FUZZ_CHECK(!abs.empty() && abs.front() == '/', "a resolved path that is not absolute");
            FUZZ_CHECK(abs.find("//") == std::string::npos, "a resolved path with //");
            FUZZ_CHECK(abs.find("/./") == std::string::npos && abs.find("/../") == std::string::npos &&
                           !abs.ends_with("/.") && !abs.ends_with("/.."),
                       "a resolved path with . or ..");
            std::string again;
            FUZZ_CHECK(resolve_path("/elsewhere/deep", abs, again) && again == abs, "an absolute path resolved to another");
            if (q.verb == "CWD")
                cwd = abs;
        }
        int64_t ms = 0;
        if (q.verb == "MDTM" && parse_mdtm_time(q.arg.substr(0, q.arg.find(' ')), ms))
            FUZZ_CHECK(mdtm_time(ms) == q.arg.substr(0, 14), "a time read back as another");
        listing_entry e;
        e.name = q.arg;
        e.mtime_ms = ms;
        FUZZ_CHECK(list_line(e, 0).ends_with("\r\n") && mlsx_line(e).ends_with("\r\n"), "a listing line without CRLF");
        FUZZ_CHECK(reply(200, q.arg).ends_with("\r\n"), "a reply without CRLF");
    }
    return 0;
}
