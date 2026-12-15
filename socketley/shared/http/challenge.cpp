#include "challenge.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <cstring>

#include <openssl/crypto.h>
#include <openssl/sha.h>

#include "http_framing.h"
#include "../crypto/mac.h"
#include "../net/dns_client.h"
#include "../dns/wire.h"
#include "../net/peer_address.h"
#include "../net/shield_link.h"
#include "../persist/paths.h"
#include "../persist/private_dir.h"
#include "../persist/read_file.h"
#include "../util/base64.h"
#include "../util/hex.h"
#include "../util/logging.h"
#include "../util/random_id.h"
#include "../util/wall_clock.h"

namespace socketley::http
{

namespace
{

constexpr int64_t week_s = 7 * 86400;
constexpr int64_t window_ms = 10000;
// Unsolved tasks from one network in ten seconds past which its tasks grow harder and the shield hears of it.
constexpr uint32_t net_unsolved = 20;
// The rise every visitor pays, to 16 bits (about a second of a phone's JavaScript), so whoever leaves tasks unsolved
// cannot make the site unusable to everyone; the networks that leave them pay up to 8 bits more of their own.
constexpr uint32_t most_level = 4;
// Lookups of crawlers begun for one network in a minute.
constexpr uint32_t looks_per_minute = 4;
constexpr size_t most_nets = 65536, most_looks = 65536, most_taken = 1u << 20;
// Unsolved tasks of one TLS fingerprint in ten seconds, more than half its tasks, past which its tasks grow harder; a
// fingerprint is shared by every client of one library, so it adds at most 4 bits and needs more than a network does.
constexpr uint32_t print_unsolved = 50, most_print_extra = 4;
constexpr size_t most_prints = 4096;

// The page's one script, whose hash the page's policy names: the task from the page, then SHA-256 by WebCrypto or,
// where a page over plain HTTP has none, by its own code, until a counter gives enough zero bits.
constexpr std::string_view script = R"JS((function(){
var m=document.getElementById('c'),t=m.getAttribute('data-t'),b=+m.getAttribute('data-b'),r=m.getAttribute('data-r'),
E=new TextEncoder(),S=window.crypto&&crypto.subtle;
var K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,
0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,
0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]),W=new Uint32Array(64);
function sha(s){var i,j,n=s.length,L=(n+72)>>6<<6,M=new Uint8Array(L);M.set(s);M[n]=128;M[L-2]=n*8>>>8;M[L-1]=n*8&255;
var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
for(j=0;j<L;j+=64){for(i=0;i<16;i++)W[i]=M[j+4*i]<<24|M[j+4*i+1]<<16|M[j+4*i+2]<<8|M[j+4*i+3];
for(i=16;i<64;i++){var x=W[i-15],y=W[i-2];W[i]=((x>>>7|x<<25)^(x>>>18|x<<14)^x>>>3)+((y>>>17|y<<15)^(y>>>19|y<<13)^y>>>10)+W[i-7]+W[i-16];}
var a=H[0],c=H[1],d=H[2],e=H[3],f=H[4],g=H[5],h=H[6],k=H[7];
for(i=0;i<64;i++){var t1=k+((f>>>6|f<<26)^(f>>>11|f<<21)^(f>>>25|f<<7))+(f&g^~f&h)+K[i]+W[i]|0,
t2=((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+(a&c^a&d^c&d)|0;k=h;h=g;g=f;f=e+t1|0;e=d;d=c;c=a;a=t1+t2|0;}
H=[H[0]+a|0,H[1]+c|0,H[2]+d|0,H[3]+e|0,H[4]+f|0,H[5]+g|0,H[6]+h|0,H[7]+k|0];}
return[H[0]>>>0,H[1]>>>0];}
function ok(x,y){return b<=32?Math.clz32(x)>=b:x===0&&Math.clz32(y)>=b-32;}
function done(n){location.replace('/.socketley/challenge?t='+t+'&n='+n+'&r='+encodeURIComponent(r));}
function js(){var n=0;(function run(){for(var i=0;i<20000;i++,n++){var h=sha(E.encode(t+':'+n));if(ok(h[0],h[1]))return done(n);}setTimeout(run,0);})();}
function wc(){var n=0;(function run(){var p=[],i;for(i=0;i<64;i++)p.push(S.digest('SHA-256',E.encode(t+':'+(n+i))));
Promise.all(p).then(function(h){for(var i=0;i<64;i++){var v=new DataView(h[i]);if(ok(v.getUint32(0),v.getUint32(4)))return done(n+i);}n+=64;run();},js);})();}
if(S&&window.isSecureContext)wc();else js();})();)JS";

constexpr std::string_view style =
    "body{font:16px system-ui,sans-serif;margin:0;display:flex;min-height:100vh;align-items:center;"
    "justify-content:center;background:#f6f6f4;color:#222}main{max-width:28em;padding:2em;text-align:center}"
    "@media(prefers-color-scheme:dark){body{background:#1b1b1d;color:#ddd}}";

std::string sha256_raw(std::string_view s)
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), md);
    return std::string(reinterpret_cast<const char*>(md), sizeof md);
}

const std::string& csp()
{
    static const std::string c = "default-src 'none'; script-src 'sha256-" + base64::encode(sha256_raw(script)) +
                                 "'; style-src 'sha256-" + base64::encode(sha256_raw(style)) +
                                 "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
    return c;
}

std::string html_escape(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (const char ch : s)
        switch (ch)
        {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += ch;
        }
    return out;
}

bool parse_i64(std::string_view s, int64_t& v)
{
    if (s.empty() || s.size() > 18)
        return false;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    return ec == std::errc{} && p == s.data() + s.size() && v >= 0;
}

bool parse_u32(std::string_view s, uint32_t& v)
{
    if (s.empty() || s.size() > 9)
        return false;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    return ec == std::errc{} && p == s.data() + s.size();
}

// The client's network a pass is bound to: an IPv4 /24, an IPv6 /64.
ip_block network_of(const ip_block& a)
{
    ip_block n = a;
    if (n.family == AF_INET)
    {
        n.bits = 24;
        n.addr[3] = 0;
    }
    else
    {
        n.bits = 64;
        std::fill(n.addr + 8, n.addr + 16, uint8_t{0});
    }
    return n;
}

std::string net_text(const ip_block& n)
{
    return shield::prefix_text(n);
}

// The value of query parameter `name`, as it came (the task and the counter need no decoding).
std::string_view query_value(std::string_view q, std::string_view name)
{
    while (!q.empty())
    {
        const size_t amp = q.find('&');
        const std::string_view kv = q.substr(0, amp);
        if (kv.size() > name.size() && kv.substr(0, name.size()) == name && kv[name.size()] == '=')
            return kv.substr(name.size() + 1);
        if (amp == std::string_view::npos)
            break;
        q.remove_prefix(amp + 1);
    }
    return {};
}

std::string percent_decode(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] == '%' && i + 2 < s.size())
        {
            uint8_t v = 0;
            const auto [p, ec] = std::from_chars(s.data() + i + 1, s.data() + i + 3, v, 16);
            if (ec == std::errc{} && p == s.data() + i + 3)
            {
                out += static_cast<char>(v);
                i += 2;
                continue;
            }
        }
        out += s[i] == '+' ? ' ' : s[i];
    }
    return out;
}

// A path of this origin to send the browser back to, or "/" for anything else (another origin, a scheme, a line).
std::string safe_back(std::string_view r)
{
    if (r.empty() || r.size() > 2048 || r[0] != '/' || (r.size() > 1 && (r[1] == '/' || r[1] == '\\')) ||
        std::any_of(r.begin(), r.end(), [](char c) { return static_cast<unsigned char>(c) < 0x21 || c == 0x7f; }))
        return "/";
    return std::string(r);
}

// The value of cookie `name` in a Cookie field.
std::string_view cookie_value(std::string_view field, std::string_view name)
{
    while (!field.empty())
    {
        const size_t semi = field.find(';');
        std::string_view kv = field.substr(0, semi);
        while (!kv.empty() && kv.front() == ' ')
            kv.remove_prefix(1);
        if (kv.size() > name.size() && kv.substr(0, name.size()) == name && kv[name.size()] == '=')
            return kv.substr(name.size() + 1);
        if (semi == std::string_view::npos)
            break;
        field.remove_prefix(semi + 1);
    }
    return {};
}

bool equal_mac(std::string_view a, std::string_view b)
{
    return a.size() == b.size() && !a.empty() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::string ptr_name(const ip_block& a)
{
    std::string out;
    if (a.family == AF_INET)
    {
        for (int i = 3; i >= 0; --i)
            out += std::to_string(a.addr[i]) + ".";
        return out + "in-addr.arpa";
    }
    static constexpr char hexd[] = "0123456789abcdef";
    for (int i = 15; i >= 0; --i)
    {
        out += hexd[a.addr[i] & 15];
        out += '.';
        out += hexd[a.addr[i] >> 4];
        out += '.';
    }
    return out + "ip6.arpa";
}

}   // namespace

bool challenge::valid_spec(std::string_view spec)
{
    return spec.empty() || spec == "no-crawlers";
}

bool challenge::configure(std::string_view runtime, std::string_view spec, std::string& why)
{
    m_runtime = std::string(runtime);
    m_crawlers = spec != "no-crawlers";
    const std::string dir = (socketley_paths::resolve().state_dir / "challenge").string();
    if (!private_dir(dir, true))
    {
        why = "--challenge: its directory " + dir + " could not be made, or is not this user's alone";
        return false;
    }
    const std::string path = dir + "/" + m_runtime + ".key";
    std::string key;
    if (!read_file(path, key, {.missing_ok = true, .max_bytes = 4096, .no_follow = true}, &why))
        return false;
    if (key.size() != 32)
    {
        // Made beside it and linked into place, so of shards starting together one key wins and every shard reads it.
        key.resize(32);
        if (!random_bytes(key.data(), key.size()))
        {
            why = "--challenge: no random bytes for its key";
            return false;
        }
        const std::string tmp = path + "." + std::to_string(::getpid());
        const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        bool ok = fd >= 0 && ::write(fd, key.data(), key.size()) == static_cast<ssize_t>(key.size()) && ::fsync(fd) == 0;
        if (fd >= 0)
            ::close(fd);
        ok = ok && (::link(tmp.c_str(), path.c_str()) == 0 || errno == EEXIST);
        ::unlink(tmp.c_str());
        if (!ok || !read_file(path, key, {.missing_ok = false, .max_bytes = 4096, .no_follow = true}, &why) ||
            key.size() != 32)
        {
            if (why.empty())
                why = "--challenge: its key " + path + " could not be written";
            return false;
        }
    }
    m_secret = std::move(key);
    forget_weeks();
    m_on = true;
    return true;
}

const crypto::hmac_sha256_key& challenge::key_of(int64_t epoch) const
{
    week& w = m_weeks[epoch & 1];
    if (w.epoch != epoch)
    {
        // A key OpenSSL could not make signs nothing, and an empty MAC matches no cookie or task.
        const std::string k = crypto::hmac_sha256(m_secret, "socketley-challenge-week-" + std::to_string(epoch));
        if (k.size() != crypto::sha256_bytes || !w.key.set(k))
            w.key.set_none();
        w.epoch = epoch;
    }
    return w.key;
}

std::string challenge::make_cookie(const ip_block& net, int64_t now_s, uint32_t bits) const
{
    const int64_t epoch = now_s / week_s, end = now_s + pass_s;
    const std::string body = "1." + std::to_string(epoch) + "." + std::to_string(end) + "." + std::to_string(bits);
    return body + "." + base64url::encode(key_of(epoch).sign(body + "|" + net_text(network_of(net))).substr(0, 18));
}

bool challenge::split_cookie(std::string_view v, int64_t& epoch, int64_t& end, uint32_t& bits, std::string_view& mac)
{
    std::string_view part[5];
    for (int i = 0; i < 5; ++i)
    {
        const size_t dot = i == 4 ? std::string_view::npos : v.find('.');
        if (i < 4 && dot == std::string_view::npos)
            return false;
        part[i] = v.substr(0, dot);
        v = dot == std::string_view::npos ? std::string_view{} : v.substr(dot + 1);
    }
    mac = part[4];
    return part[0] == "1" && parse_i64(part[1], epoch) && parse_i64(part[2], end) && parse_u32(part[3], bits) &&
           bits <= most_bits && mac.size() == 24;
}

bool challenge::cookie_ok(std::string_view value, const ip_block& net, int64_t now_s) const
{
    int64_t epoch = 0, end = 0;
    uint32_t bits = 0;
    std::string_view mac;
    if (!m_on || !split_cookie(value, epoch, end, bits, mac))
        return false;
    const int64_t this_week = now_s / week_s;
    if ((epoch != this_week && epoch != this_week - 1) || end < now_s || end > now_s + pass_s + 60)
        return false;
    const std::string_view body = value.substr(0, value.size() - mac.size() - 1);
    const std::string want =
        base64url::encode(key_of(epoch).sign(std::string(body) + "|" + net_text(network_of(net))).substr(0, 18));
    return equal_mac(want, mac);
}

std::string challenge::make_task(const ip_block& net, int64_t now_s, uint32_t bits) const
{
    const int64_t epoch = now_s / week_s, end = now_s + task_s;
    const std::string body = std::to_string(epoch) + "-" + std::to_string(end) + "-" + std::to_string(bits) + "-" +
                             random_hex(8);
    return body + "-" + hex_encode(key_of(epoch).sign("task|" + body + "|" + net_text(network_of(net))).substr(0, 12));
}

bool challenge::split_task(std::string_view v, int64_t& epoch, int64_t& end, uint32_t& bits, std::string_view& nonce,
                           std::string_view& mac)
{
    std::string_view part[5];
    for (int i = 0; i < 5; ++i)
    {
        const size_t dash = i == 4 ? std::string_view::npos : v.find('-');
        if (i < 4 && dash == std::string_view::npos)
            return false;
        part[i] = v.substr(0, dash);
        v = dash == std::string_view::npos ? std::string_view{} : v.substr(dash + 1);
    }
    nonce = part[3];
    mac = part[4];
    const auto hexy = [](std::string_view s) {
        return std::all_of(s.begin(), s.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
    };
    return parse_i64(part[0], epoch) && parse_i64(part[1], end) && parse_u32(part[2], bits) && bits <= most_bits &&
           nonce.size() == 16 && mac.size() == 24 && hexy(nonce) && hexy(mac);
}

bool challenge::task_ok(std::string_view task, const ip_block& net, int64_t now_s, uint32_t& bits,
                        bool* expired) const
{
    int64_t epoch = 0, end = 0;
    std::string_view nonce, mac;
    if (!m_on || !split_task(task, epoch, end, bits, nonce, mac))
        return false;
    const int64_t this_week = now_s / week_s;
    if ((epoch != this_week && epoch != this_week - 1) || end > now_s + task_s + 60)
        return false;
    const std::string_view body = task.substr(0, task.size() - mac.size() - 1);
    const std::string want =
        hex_encode(key_of(epoch).sign("task|" + std::string(body) + "|" + net_text(network_of(net))).substr(0, 12));
    if (!equal_mac(want, mac))
        return false;
    // Only a task whose MAC holds is called expired, so a forged end in the past is wrong like any other forgery.
    if (end < now_s)
    {
        if (expired)
            *expired = true;
        return false;
    }
    return true;
}

bool challenge::solves(std::string_view task, std::string_view counter, uint32_t bits)
{
    if (counter.empty() || counter.size() > 15 ||
        !std::all_of(counter.begin(), counter.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return false;
    std::string msg;
    msg.reserve(task.size() + 1 + counter.size());
    msg.append(task).append(1, ':').append(counter);
    const std::string h = sha256_raw(msg);
    for (uint32_t i = 0; i < bits; ++i)
        if (static_cast<uint8_t>(h[i / 8]) & (0x80 >> (i % 8)))
            return false;
    return true;
}

std::string_view challenge::crawler_of(std::string_view ua)
{
    static constexpr std::pair<std::string_view, std::string_view> names[] = {
        {"Googlebot", "google"}, {"Google-InspectionTool", "google"}, {"bingbot", "bing"},
        {"DuckDuckBot", "duckduckgo"}, {"Applebot", "apple"}, {"YandexBot", "yandex"}};
    for (const auto& [mark, who] : names)
        if (ua.find(mark) != std::string_view::npos)
            return who;
    return {};
}

bool challenge::crawler_host(std::string_view crawler, std::string_view host)
{
    if (!host.empty() && host.back() == '.')
        host.remove_suffix(1);
    // The reverse names each search engine documents for its crawlers.
    static constexpr std::pair<std::string_view, std::string_view> suffixes[] = {
        {"google", ".googlebot.com"},   {"google", ".google.com"},     {"google", ".googleusercontent.com"},
        {"bing", ".search.msn.com"},    {"duckduckgo", ".duckduckgo.com"}, {"apple", ".applebot.apple.com"},
        {"yandex", ".yandex.ru"},       {"yandex", ".yandex.net"},     {"yandex", ".yandex.com"}};
    for (const auto& [who, suffix] : suffixes)
        if (who == crawler && host.size() > suffix.size() && host.ends_with(suffix))
            return true;
    return false;
}

int challenge::crawler_state(std::string_view crawler, const ip_block& addr, int64_t now_ms)
{
    const std::string key = net_text(addr);
    auto it = m_looks.find(key);
    if (it != m_looks.end() && it->second.state >= 2 && it->second.until_ms > now_ms)
        return it->second.state;
    if (it == m_looks.end() || it->second.state >= 2)
    {
        // A lookup begun for this network within its budget, else the address is asked the task.
        if (now_ms / 60000 != m_look_minute)
        {
            m_look_minute = now_ms / 60000;
            m_look_budget.clear();
        }
        if (++m_look_budget[net_text(network_of(addr))] > looks_per_minute)
            return 3;
        if (m_looks.size() >= most_looks)
            std::erase_if(m_looks, [&](const auto& l) { return l.second.until_ms <= now_ms; });
        if (m_looks.size() >= most_looks)
            m_looks.clear();
        it = m_looks.insert_or_assign(key, crawler_look{1, now_ms + 30000, {}, 0}).first;
        ++m_c.crawler_lookups;
    }
    crawler_look& l = it->second;
    if (l.until_ms <= now_ms)
    {
        // Thirty seconds without an answer is no crawler.
        l = {3, now_ms + 3600000, {}, 0};
        return 3;
    }
    dns_client& dc = dns_client::here();
    std::vector<dns_client::record> recs;
    bool nx = false;
    if (l.stage == 0)
    {
        const dns_client::state st = dc.ask_records(ptr_name(addr), dns::type::PTR, recs, nx);
        if (st == dns_client::state::pending)
            return 1;
        std::string found;
        for (const auto& r : recs)
            if (crawler_host(crawler, r.text))
                found = r.text;
        if (st != dns_client::state::ready || found.empty())
        {
            l = {3, now_ms + 3600000, {}, 0};
            return 3;
        }
        l.name = std::move(found);
        l.stage = 1;
        recs.clear();
    }
    const dns_client::state st =
        dc.ask_records(l.name, addr.family == AF_INET ? dns::type::A : dns::type::AAAA, recs, nx);
    if (st == dns_client::state::pending)
        return 1;
    bool holds = false;
    for (const auto& r : recs)
        if (ip_block b; ip_block::parse(r.text, b) && b.family == addr.family &&
                        std::memcmp(b.addr, addr.addr, addr.family == AF_INET ? 4 : 16) == 0)
            holds = true;
    l = {holds ? 2 : 3, now_ms + (holds ? 6 * 3600000 : 3600000), {}, 0};
    return l.state;
}

void challenge::judge_window(int64_t now_ms)
{
    if (now_ms - m_window_ms < window_ms)
        return;
    // Harder while more than half the tasks of the last ten seconds went unsolved, easier again once they are solved.
    if (m_given >= 50 && m_solved * 2 < m_given)
        m_level = std::min<uint32_t>(m_level + 2, most_level);
    else if (m_level > 0)
        --m_level;
    m_given = m_solved = 0;
    m_window_ms = now_ms;
    for (auto it = m_nets.begin(); it != m_nets.end();)
    {
        net_count& n = it->second;
        if (n.given > n.solved + net_unsolved)
            n.extra = std::min<uint32_t>(n.extra + 2, 8);
        else if (n.extra > 0)
            --n.extra;
        n.given = n.solved = 0;
        n.told = false;
        it = n.extra == 0 ? m_nets.erase(it) : std::next(it);
    }
    for (auto it = m_prints.begin(); it != m_prints.end();)
    {
        net_count& n = it->second;
        if (n.given > n.solved + print_unsolved && n.solved * 2 < n.given)
        {
            if (n.extra == 0)
                ++m_c.prints_raised;
            n.extra = std::min<uint32_t>(n.extra + 2, most_print_extra);
        }
        else if (n.extra > 0)
            --n.extra;
        n.given = n.solved = 0;
        it = n.extra == 0 ? m_prints.erase(it) : std::next(it);
    }
}

uint32_t challenge::bits_for(const ip_block& net, std::string_view ja4)
{
    uint32_t bits = base_bits + m_level;
    if (const auto it = m_nets.find(net_text(network_of(net))); it != m_nets.end())
        bits += it->second.extra;
    if (!ja4.empty())
        if (const auto it = m_prints.find(std::string(ja4)); it != m_prints.end())
            bits += it->second.extra;
    return std::min(bits, most_bits);
}

std::string challenge::page(std::string_view task, uint32_t bits, std::string_view back) const
{
    std::string p;
    p.reserve(4096);
    p += "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
         "content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\"><title>One moment"
         "</title><style>";
    p += style;
    p += "</style></head><body><main id=\"c\" data-t=\"";
    p += task;
    p += "\" data-b=\"";
    p += std::to_string(bits);
    p += "\" data-r=\"";
    p += html_escape(back);
    p += "\"><p>One moment: your browser is showing it is one.</p><noscript><p>This site asks your browser for a "
         "moment of work before it shows the page, which needs JavaScript.</p></noscript></main><script>";
    p += script;
    p += "</script></body></html>";
    return p;
}

challenge::answer challenge::verify(std::string_view query, const ip_block& client, bool tls, int64_t now_s,
                                    std::string_view ja4)
{
    answer a;
    a.pass = false;
    const std::string_view task = query_value(query, "t"), counter = query_value(query, "n");
    const std::string back = safe_back(percent_decode(query_value(query, "r")));
    uint32_t bits = 0;
    const std::string net = net_text(network_of(client));
    bool expired = false;
    if (!task_ok(task, client, now_s, bits, &expired) || !solves(task, counter, bits) ||
        m_taken.contains(std::string(task)))
    {
        // An expired task is a slow browser's, kept on its connection for the fresh task it is sent back to fetch.
        if (expired)
            ++m_c.expired;
        else
        {
            ++m_c.wrong;
            a.close = true;
        }
        // Sent back to the page it came from, whose next load gives a fresh task.
        a.status = "303 See Other";
        a.headers = "Location: " + back + "\r\nCache-Control: no-store\r\n";
        return a;
    }
    // Taken once: kept until it would have ended anyway, the oldest gone first past the bound.
    if (now_s - m_taken_swept_s >= 60 || m_taken.size() >= most_taken)
    {
        m_taken_swept_s = now_s;
        std::erase_if(m_taken, [&](const auto& t) { return t.second < now_s; });
        if (m_taken.size() >= most_taken)
            m_taken.clear();
    }
    m_taken.emplace(std::string(task), now_s + task_s + 60);
    ++m_c.solved;
    ++m_solved;
    if (auto it = m_nets.find(net); it != m_nets.end())
        ++it->second.solved;
    if (!ja4.empty())
        if (auto it = m_prints.find(std::string(ja4)); it != m_prints.end())
            ++it->second.solved;
    a.status = "303 See Other";
    a.headers = "Location: " + back + "\r\nSet-Cookie: " + std::string(cookie_name) + "=" +
                make_cookie(client, now_s, bits) + "; Path=/; Max-Age=" + std::to_string(pass_s) +
                "; HttpOnly; SameSite=Lax" + (tls ? "; Secure" : "") + "\r\nCache-Control: no-store\r\n";
    return a;
}

challenge::answer challenge::decide(std::string_view head, std::string_view peer, bool tls, std::string_view method,
                                    std::string_view path, std::string_view ja4)
{
    answer a;
    if (!m_on)
        return a;
    // Behind the entrance, a hop on this machine, the client is who it says it heard from last.
    std::string client(peer);
    if (is_entrance_hop(client))
    {
        int n = 0;
        const std::string_view xff = http_last_forwarded_hop(http_request_field(head, "x-forwarded-for", n));
        if (n == 1 && !xff.empty())
            client.assign(xff);
        // The scheme the client used at the hop, which decides whether the pass is sent over TLS alone.
        int pn = 0;
        tls = tls || (http_request_field(head, "x-forwarded-proto", pn) == "https" && pn == 1);
    }
    ip_block addr;
    // A client of this machine, or one whose address is not known, is let through: it is no visitor from outside.
    if (!ip_block::parse(client, addr) || is_entrance_hop(client))
        return a;
    if (addr.family == AF_INET6 && addr.addr[0] == 0 && addr.addr[10] == 0xff && addr.addr[11] == 0xff)
    {
        ip_block v4;
        v4.family = AF_INET;
        v4.bits = 32;
        std::memcpy(v4.addr, addr.addr + 12, 4);
        addr = v4;
    }
    const int64_t now_ms = wall::now_ms_coarse(), now_s = now_ms / 1000;
    judge_window(now_ms);

    const size_t q = path.find('?');
    if (path.substr(0, q) == answer_path)
        return verify(q == std::string_view::npos ? std::string_view{} : path.substr(q + 1), addr, tls, now_s, ja4);

    if (method != "GET" && method != "HEAD")
        return a;
    int n = 0;
    const std::string_view mode = http_request_field(head, "sec-fetch-mode", n);
    int un = 0;
    const std::string_view ua = http_request_field(head, "user-agent", un);
    // A browser opening a page, or a client that says it is a browser and leaves out what every browser sends.
    if (n > 0 ? mode != "navigate" : ua.find("Mozilla/") == std::string_view::npos)
        return a;
    int cn = 0;
    const std::string_view cookies = http_request_field(head, "cookie", cn);
    if (cn > 0 && cookie_ok(cookie_value(cookies, cookie_name), addr, now_s))
    {
        ++m_c.passed;
        return a;
    }
    if (m_crawlers)
        if (const std::string_view who = crawler_of(ua); !who.empty())
        {
            const int st = crawler_state(who, addr, now_ms);
            if (st == 2)
            {
                ++m_c.crawlers;
                return a;
            }
            if (st == 1)
            {
                // Asked again in a few seconds, by when its names are known; a crawler takes a 503 as "later".
                a.pass = false;
                a.status = "503 Service Unavailable";
                a.headers = "Retry-After: 5\r\nCache-Control: no-store\r\n";
                a.body = "One moment.\n";
                return a;
            }
            ++m_c.crawlers_refused;
        }

    // The page and its task, counted against the client's network.
    const std::string net = net_text(network_of(addr));
    if (m_nets.size() >= most_nets && !m_nets.contains(net))
        m_nets.clear();
    net_count& nc = m_nets[net];
    ++nc.given;
    ++m_given;
    if (nc.given > nc.solved + net_unsolved && !nc.told)
    {
        nc.told = true;
        if (m_report)
            m_report->report_to(shield::reason::challenge, network_of(addr), ja4);
    }
    if (!ja4.empty())
    {
        if (m_prints.size() >= most_prints && !m_prints.contains(std::string(ja4)))
            m_prints.clear();
        ++m_prints[std::string(ja4)].given;
    }
    const uint32_t bits = bits_for(addr, ja4);
    ++m_c.pages;
    a.pass = false;
    a.status = "200 OK";
    a.headers = "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Robots-Tag: noindex\r\n"
                "Content-Security-Policy: " + csp() + "\r\n";
    a.body = page(make_task(addr, now_s, bits), bits, path);
    return a;
}

std::string challenge::stats() const
{
    if (!m_on)
        return {};
    const auto raised = [](const std::unordered_map<std::string, net_count>& m) {
        return std::to_string(std::count_if(m.begin(), m.end(), [](const auto& p) { return p.second.extra > 0; }));
    };
    return "challenge_pages:" + std::to_string(m_c.pages) + "\nchallenge_solved:" + std::to_string(m_c.solved) +
           "\nchallenge_wrong:" + std::to_string(m_c.wrong) + "\nchallenge_expired:" + std::to_string(m_c.expired) +
           "\nchallenge_passed:" + std::to_string(m_c.passed) +
           "\nchallenge_crawlers:" + std::to_string(m_c.crawlers) + "\nchallenge_crawler_lookups:" +
           std::to_string(m_c.crawler_lookups) + "\nchallenge_crawlers_refused:" + std::to_string(m_c.crawlers_refused) +
           "\nchallenge_bits:" + std::to_string(base_bits + m_level) + "\nchallenge_prints_raised:" +
           std::to_string(m_c.prints_raised) + "\nchallenge_prints_hard:" + raised(m_prints) +
           "\nchallenge_nets_hard:" + raised(m_nets) + "\n";
}

}   // namespace socketley::http
