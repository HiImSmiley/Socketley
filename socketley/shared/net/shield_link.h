#pragma once
// A runtime's side of a shield (--shield <name>): what it reports goes as a datagram to the shield's socket, and whom
// the shield bans it reads from a file beside the shield's state, mapped and looked at again at most every 100 ms,
// never per request. A shield that does not run leaves the runtime serving everyone (fail-open), and says so.
//
// The ban file, written whole and renamed over by the shield, every number in this machine's order:
//   "SKLSHLD1" (8)  v4 count (u32)  v6 count (u32)  written at, ms (u64)
//   v4 ranges: first (u32) last (u32), sorted and apart
//   v6 ranges: the first 64 bits' first (u64) and last (u64), sorted and apart
// An address the shield lets through (--allowlist, a node, loopback) is cut out of the ranges before they are written.
//
// A report, one datagram:
//   'R' version(1)=1 reason(1) family(1) bits(1) address(16) length(1) runtime name(length)
#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "ip_block.h"
#include "../crypto/ja4.h"

namespace socketley::shield
{

// Why an address is banned or was reported; the numbers are on the wire, in the ban file's readers and in XDP's
// counters, so they only grow.
enum class reason : uint8_t
{
    none = 0,
    auth = 1,        // failed sign-ins past the runtime's own bar
    tls_name = 2,    // TLS handshakes naming none of the runtime's names
    trap = 3,        // a full TCP handshake on a trap port
    challenge = 4,   // proof-of-work pages fetched and never solved
    scan = 5,        // a path only scanners ask for (a script's report)
    manual = 6,      // `socketley <shield> ban`
    list = 7,        // --blocklist
    node = 8,        // another shield of --nodes
    rate = 9,        // past the packet rate of one source (counted, never banned)
    evicted = 10,    // a ban pushed out past the limit (counted)
    udp_trap = 11,   // a datagram to a trap port (dropped, never banned)
};
inline constexpr size_t reasons = 12;
const char* reason_name(reason r);
bool reason_of(std::string_view name, reason& out);

// <socket>.rt/<shield>.shield: beside the daemon's socket with the companion nodes, as a state directory's path
// leaves too few of the 108 bytes a unix socket's name may have.
std::string report_path(std::string_view shield);
// <state>/shield/<shield>/bans.
std::string bans_path(std::string_view shield);

// A ban file's ranges as they are written and read.
struct range4
{
    uint32_t first, last;
};
struct range6
{
    uint64_t first, last;
};

// The file's bytes of `v4` and `v6`, which must be sorted and apart.
std::string render_bans(const std::vector<range4>& v4, const std::vector<range6>& v6, uint64_t written_ms);
// A file's bytes as ranges; false for bytes that are no ban file (a wrong size, ranges out of order or overlapping).
bool parse_bans(std::string_view bytes, std::vector<range4>& v4, std::vector<range6>& v6);

// A prefix as the lists, the shield and a report name it: IPv6 narrower than /64 widened to it, an IPv4 address in
// IPv6 the IPv4 one, the bits past the prefix cleared.
ip_block normal_prefix(const ip_block& b, bool widen_v6 = true);
// An address of a socket as a prefix of the whole address, false for none (a unix socket).
bool prefix_of(const sockaddr_storage& a, ip_block& out);
// A failure_bar key as an address: text, an address with /64, or address_key's bytes (4, 8 or 16).
bool prefix_of_key(std::string_view key, ip_block& out);

struct report
{
    reason why{reason::none};
    ip_block who{};
    std::string runtime;
    // The JA4 fingerprint of the TLS hello behind the report, empty where there was none.
    std::string ja4;
};
std::string encode_report(const report& r);
// The text of a prefix: an address alone where it is whole (/32, /128), else address/bits.
std::string prefix_text(const ip_block& p);
bool decode_report(std::string_view bytes, report& out);

// What one runtime holds of its shield: the mapped ban file and the socket it reports on.
class link
{
public:
    explicit link(std::string runtime);
    ~link();
    link(const link&) = delete;
    link& operator=(const link&) = delete;

    // The shield it reads and reports to (--shield), none when empty; what the last one banned is let go.
    void retarget(std::string_view shield);
    const std::string& shield() const { return m_shield; }

    // Whether the peer of `fd` is banned; the file looked at again first when 100 ms have passed.
    bool banned_fd(int fd);
    bool banned(const sockaddr_storage& peer);
    bool banned(const ip_block& addr);
    // Told to the shield, dropped when it does not run.
    void report_to(reason r, const ip_block& who, std::string_view ja4 = {});
    void report_to(reason r, std::string_view address_text);
    // The same of the peer of `fd`, nothing for a socket with none.
    void report_peer(reason r, int fd, std::string_view ja4 = {});

    // Whether the ban file was there at the last look: the shield runs, or ran and left its last word.
    bool attached() const { return m_attached; }
    // The same after a look at the file, if 100 ms have passed since the last.
    bool attached_now()
    {
        refresh();
        return m_attached;
    }
    uint64_t refused() const { return m_refused; }
    uint64_t reported() const { return m_reported; }
    uint64_t lost() const { return m_lost; }

private:
    void refresh();
    void unmap();

    std::string m_shield, m_runtime;
    std::string m_bans_path, m_report_path;
    int m_sock{-1};
    // The mapping of the file last read and what it holds.
    const uint8_t* m_map{nullptr};
    size_t m_map_len{0};
    const range4* m_v4{nullptr};
    const range6* m_v6{nullptr};
    uint32_t m_v4_n{0}, m_v6_n{0};
    int64_t m_mtime_ns{0};
    uint64_t m_ino{0};
    int64_t m_looked_ms{-1000};
    bool m_attached{false};
    uint64_t m_refused{0}, m_reported{0}, m_lost{0};
};

}   // namespace socketley::shield
