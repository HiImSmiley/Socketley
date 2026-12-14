#include "shield_link.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstring>

#include "failure_bar.h"
#include "../persist/paths.h"
#include "../util/wall_clock.h"

namespace socketley::shield
{

namespace
{

constexpr char magic[8] = {'S', 'K', 'L', 'S', 'H', 'L', 'D', '1'};
constexpr size_t header_size = 24;
constexpr int64_t look_every_ms = 100;

struct name_row
{
    reason r;
    const char* name;
};
constexpr name_row names[] = {
    {reason::none, "none"},         {reason::auth, "auth"},       {reason::tls_name, "tls_name"},
    {reason::trap, "trap"},         {reason::challenge, "challenge"}, {reason::scan, "scan"},
    {reason::manual, "manual"},     {reason::list, "list"},       {reason::node, "node"},
    {reason::rate, "rate"},         {reason::evicted, "evicted"}, {reason::udp_trap, "udp_trap"},
};
static_assert(std::size(names) == reasons);

uint32_t v4_of(const ip_block& b)
{
    uint32_t v = 0;
    std::memcpy(&v, b.addr, 4);
    return ntohl(v);
}

uint64_t v6_high(const ip_block& b)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | b.addr[i];
    return v;
}

// The failure_bar keys that cross their bar, told to their runtime's shield.
void bar_crossed(link* to, std::string_view key)
{
    ip_block b;
    if (to && prefix_of_key(key, b))
        to->report_to(reason::auth, b);
}

// Installed before main, so every failure_bar that reports finds it.
[[maybe_unused]] const bool hook_installed = [] {
    failure_bar_hook() = &bar_crossed;
    return true;
}();

}   // namespace

const char* reason_name(reason r)
{
    const auto i = static_cast<size_t>(r);
    return i < reasons ? names[i].name : "unknown";
}

bool reason_of(std::string_view name, reason& out)
{
    for (const auto& n : names)
        if (name == n.name)
        {
            out = n.r;
            return true;
        }
    return false;
}

std::string report_path(std::string_view shield)
{
    return socketley_paths::resolve().socket_path.string() + ".rt/" + std::string(shield) + ".shield";
}

std::string bans_path(std::string_view shield)
{
    return (socketley_paths::resolve().state_dir / "shield" / std::string(shield) / "bans").string();
}

std::string render_bans(const std::vector<range4>& v4, const std::vector<range6>& v6, uint64_t written_ms)
{
    std::string out;
    out.resize(header_size + v4.size() * sizeof(range4) + v6.size() * sizeof(range6));
    char* p = out.data();
    std::memcpy(p, magic, 8);
    const auto n4 = static_cast<uint32_t>(v4.size());
    const auto n6 = static_cast<uint32_t>(v6.size());
    std::memcpy(p + 8, &n4, 4);
    std::memcpy(p + 12, &n6, 4);
    std::memcpy(p + 16, &written_ms, 8);
    if (!v4.empty())
        std::memcpy(p + header_size, v4.data(), v4.size() * sizeof(range4));
    if (!v6.empty())
        std::memcpy(p + header_size + v4.size() * sizeof(range4), v6.data(), v6.size() * sizeof(range6));
    return out;
}

namespace
{

// Whether the bytes are a ban file: the header, the size it says and every range in order and apart.
bool check_bans(std::string_view bytes, uint32_t& n4, uint32_t& n6)
{
    if (bytes.size() < header_size || std::memcmp(bytes.data(), magic, 8) != 0)
        return false;
    std::memcpy(&n4, bytes.data() + 8, 4);
    std::memcpy(&n6, bytes.data() + 12, 4);
    if (bytes.size() != header_size + uint64_t(n4) * sizeof(range4) + uint64_t(n6) * sizeof(range6))
        return false;
    const char* p = bytes.data() + header_size;
    uint64_t prev = 0;
    for (uint32_t i = 0; i < n4; ++i)
    {
        range4 r;
        std::memcpy(&r, p + i * sizeof(range4), sizeof r);
        if (r.first > r.last || (i && r.first <= prev))
            return false;
        prev = r.last;
    }
    p += n4 * sizeof(range4);
    uint64_t prev6 = 0;
    for (uint32_t i = 0; i < n6; ++i)
    {
        range6 r;
        std::memcpy(&r, p + i * sizeof(range6), sizeof r);
        if (r.first > r.last || (i && r.first <= prev6))
            return false;
        prev6 = r.last;
    }
    return true;
}

}   // namespace

bool parse_bans(std::string_view bytes, std::vector<range4>& v4, std::vector<range6>& v6)
{
    uint32_t n4 = 0, n6 = 0;
    v4.clear();
    v6.clear();
    if (!check_bans(bytes, n4, n6))
        return false;
    v4.resize(n4);
    v6.resize(n6);
    if (n4)
        std::memcpy(v4.data(), bytes.data() + header_size, n4 * sizeof(range4));
    if (n6)
        std::memcpy(v6.data(), bytes.data() + header_size + n4 * sizeof(range4), n6 * sizeof(range6));
    return true;
}

ip_block normal_prefix(const ip_block& in, bool widen_v6)
{
    ip_block b = in;
    if (b.family == AF_INET6 && widen_v6 && b.bits > 64)
        b.bits = 64;
    const int width = b.family == AF_INET ? 32 : 128;
    if (b.bits > width)
        b.bits = static_cast<uint8_t>(width);
    // The bits past the prefix cleared, so one network has one spelling.
    for (int i = 0; i < width / 8; ++i)
    {
        const int from = i * 8;
        if (from >= b.bits)
            b.addr[i] = 0;
        else if (from + 8 > b.bits)
            b.addr[i] &= static_cast<uint8_t>(0xff << (8 - (b.bits - from)));
    }
    for (int i = width / 8; i < 16; ++i)
        b.addr[i] = 0;
    return b;
}

bool prefix_of(const sockaddr_storage& a, ip_block& out)
{
    out = ip_block{};
    if (a.ss_family == AF_INET)
    {
        out.family = AF_INET;
        out.bits = 32;
        std::memcpy(out.addr, &reinterpret_cast<const sockaddr_in&>(a).sin_addr, 4);
        return true;
    }
    if (a.ss_family != AF_INET6)
        return false;
    const auto& v6 = reinterpret_cast<const sockaddr_in6&>(a).sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(&v6))
    {
        out.family = AF_INET;
        out.bits = 32;
        std::memcpy(out.addr, v6.s6_addr + 12, 4);
        return true;
    }
    out.family = AF_INET6;
    out.bits = 128;
    std::memcpy(out.addr, v6.s6_addr, 16);
    return true;
}

bool prefix_of_key(std::string_view key, ip_block& out)
{
    out = ip_block{};
    const bool text = !key.empty() && std::all_of(key.begin(), key.end(), [](char c) {
        return (c >= '0' && c <= '9') || c == '.' || c == ':' || c == '/' || (c >= 'a' && c <= 'f') ||
               (c >= 'A' && c <= 'F');
    });
    if (text && ip_block::parse(key, out))
        return true;
    // request_auth's form of an IPv6 client: its /64 (or ::1 whole) led by a byte no text has.
    if ((key.size() == 9 || key.size() == 17) && key[0] == '\x06')
        key.remove_prefix(1);
    // storage's: the family's number, then four bytes or the eight of a /64.
    else if (key.size() == 5 && key[0] == '\x04')
        key.remove_prefix(1);
    // address_key's bytes: four of IPv4, the eight of an IPv6 /64, sixteen of ::1.
    out = ip_block{};
    if (key.size() == 4)
    {
        out.family = AF_INET;
        out.bits = 32;
        std::memcpy(out.addr, key.data(), 4);
        return true;
    }
    if (key.size() == 8 || key.size() == 16)
    {
        out.family = AF_INET6;
        out.bits = key.size() == 8 ? 64 : 128;
        std::memcpy(out.addr, key.data(), key.size());
        return true;
    }
    return false;
}

std::string prefix_text(const ip_block& p)
{
    char buf[INET6_ADDRSTRLEN] = {};
    ::inet_ntop(p.family, p.addr, buf, sizeof buf);
    const int whole = p.family == AF_INET ? 32 : 128;
    return p.bits == whole ? std::string(buf) : std::string(buf) + "/" + std::to_string(p.bits);
}

std::string encode_report(const report& r)
{
    std::string out;
    const size_t n = std::min<size_t>(r.runtime.size(), 255);
    out.reserve(22 + n);
    out += 'R';
    out += char(1);
    out += char(r.why);
    out += char(r.who.family == AF_INET6 ? 6 : 4);
    out += char(r.who.bits);
    out.append(reinterpret_cast<const char*>(r.who.addr), 16);
    out += char(n);
    out.append(r.runtime, 0, n);
    // A fingerprint rides behind the name, its length first; a frame without one is the frame of before.
    if (socketley::tls::ja4_shaped(r.ja4))
    {
        out += char(r.ja4.size());
        out += r.ja4;
    }
    return out;
}

bool decode_report(std::string_view bytes, report& out)
{
    out = report{};
    if (bytes.size() < 22 || bytes[0] != 'R' || bytes[1] != 1)
        return false;
    const auto why = static_cast<uint8_t>(bytes[2]);
    const auto fam = static_cast<uint8_t>(bytes[3]);
    const auto bits = static_cast<uint8_t>(bytes[4]);
    const auto n = static_cast<uint8_t>(bytes[21]);
    if (why == 0 || why >= reasons || (fam != 4 && fam != 6) || bits > (fam == 4 ? 32 : 128) || bytes.size() < 22u + n)
        return false;
    if (const std::string_view rest = bytes.substr(22u + n); !rest.empty())
    {
        if (uint8_t(rest[0]) + 1u != rest.size() || !socketley::tls::ja4_shaped(rest.substr(1)))
            return false;
        out.ja4.assign(rest.substr(1));
    }
    out.why = static_cast<reason>(why);
    out.who.family = fam == 4 ? AF_INET : AF_INET6;
    out.who.bits = bits;
    std::memcpy(out.who.addr, bytes.data() + 5, 16);
    if (fam == 4 && std::any_of(out.who.addr + 4, out.who.addr + 16, [](uint8_t c) { return c != 0; }))
        return false;
    out.runtime.assign(bytes.substr(22, n));
    return true;
}

link::link(std::string runtime) : m_runtime(std::move(runtime)) {}

link::~link()
{
    unmap();
    if (m_sock >= 0)
        ::close(m_sock);
}

void link::unmap()
{
    if (m_map)
        ::munmap(const_cast<uint8_t*>(m_map), m_map_len);
    m_map = nullptr;
    m_map_len = 0;
    m_v4_n = m_v6_n = 0;
    m_attached = false;
    m_ino = 0;
}

void link::retarget(std::string_view shield)
{
    if (shield == m_shield)
        return;
    m_shield = std::string(shield);
    unmap();
    m_looked_ms = -1000;
    m_bans_path = m_shield.empty() ? std::string() : bans_path(m_shield);
    m_report_path = m_shield.empty() ? std::string() : report_path(m_shield);
}

void link::refresh()
{
    if (m_shield.empty())
        return;
    const int64_t now = wall::now_ms_coarse();
    if (now - m_looked_ms < look_every_ms)
        return;
    m_looked_ms = now;
    struct stat st{};
    if (::stat(m_bans_path.c_str(), &st) != 0)
    {
        // A shield that never ran, or whose file is gone: nothing is banned here, as fail-open says.
        unmap();
        return;
    }
    const int64_t mt = int64_t(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec;
    if (m_attached && st.st_ino == m_ino && mt == m_mtime_ns && size_t(st.st_size) == m_map_len)
        return;
    const int fd = ::open(m_bans_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    struct stat now_st{};
    const bool ok = ::fstat(fd, &now_st) == 0 && now_st.st_size >= int64_t(header_size);
    void* p = ok ? ::mmap(nullptr, size_t(now_st.st_size), PROT_READ, MAP_SHARED, fd, 0) : MAP_FAILED;
    ::close(fd);
    if (p == MAP_FAILED)
        return;
    uint32_t n4 = 0, n6 = 0;
    const std::string_view bytes(static_cast<const char*>(p), size_t(now_st.st_size));
    if (!check_bans(bytes, n4, n6))
    {
        ::munmap(p, size_t(now_st.st_size));
        return;
    }
    unmap();
    m_map = static_cast<const uint8_t*>(p);
    m_map_len = size_t(now_st.st_size);
    m_v4 = reinterpret_cast<const range4*>(m_map + header_size);
    m_v6 = reinterpret_cast<const range6*>(m_map + header_size + n4 * sizeof(range4));
    m_v4_n = n4;
    m_v6_n = n6;
    m_ino = now_st.st_ino;
    m_mtime_ns = int64_t(now_st.st_mtim.tv_sec) * 1000000000 + now_st.st_mtim.tv_nsec;
    m_attached = true;
}

bool link::banned(const ip_block& a)
{
    refresh();
    if (a.family == AF_INET)
    {
        if (!m_v4_n)
            return false;
        const uint32_t v = v4_of(a);
        const range4* end = m_v4 + m_v4_n;
        const range4* it = std::upper_bound(m_v4, end, v, [](uint32_t x, const range4& r) { return x < r.first; });
        if (it == m_v4 || (it - 1)->last < v)
            return false;
    }
    else if (a.family == AF_INET6)
    {
        if (!m_v6_n)
            return false;
        const uint64_t v = v6_high(a);
        const range6* end = m_v6 + m_v6_n;
        const range6* it = std::upper_bound(m_v6, end, v, [](uint64_t x, const range6& r) { return x < r.first; });
        if (it == m_v6 || (it - 1)->last < v)
            return false;
    }
    else
        return false;
    ++m_refused;
    return true;
}

bool link::banned(const sockaddr_storage& peer)
{
    ip_block b;
    return prefix_of(peer, b) && banned(b);
}

bool link::banned_fd(int fd)
{
    refresh();
    // Nothing banned is nothing to ask the kernel about.
    if (!m_v4_n && !m_v6_n)
        return false;
    sockaddr_storage peer{};
    socklen_t len = sizeof peer;
    if (::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len) != 0)
        return false;
    return banned(peer);
}

void link::report_peer(reason r, int fd, std::string_view ja4)
{
    sockaddr_storage peer{};
    socklen_t len = sizeof peer;
    ip_block who{};
    if (fd >= 0 && ::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len) == 0 && prefix_of(peer, who))
        report_to(r, who, ja4);
}

void link::report_to(reason r, const ip_block& who, std::string_view ja4)
{
    if (m_shield.empty() || (who.family != AF_INET && who.family != AF_INET6))
        return;
    // Opened at the first report, so a runtime that never reports holds no socket.
    if (m_sock < 0)
        m_sock = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_sock < 0)
    {
        ++m_lost;
        return;
    }
    sockaddr_un to{};
    to.sun_family = AF_UNIX;
    if (m_report_path.size() >= sizeof to.sun_path)
        return;
    std::memcpy(to.sun_path, m_report_path.c_str(), m_report_path.size() + 1);
    const std::string d = encode_report({r, who, m_runtime, std::string(ja4)});
    if (::sendto(m_sock, d.data(), d.size(), MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&to),
                 static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + m_report_path.size() + 1)) ==
        static_cast<ssize_t>(d.size()))
        ++m_reported;
    else
        ++m_lost;
}

void link::report_to(reason r, std::string_view address_text)
{
    ip_block b;
    if (ip_block::parse(address_text, b))
        report_to(r, b);
}

}   // namespace socketley::shield
