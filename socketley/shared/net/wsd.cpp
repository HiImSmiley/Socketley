#include "wsd.h"

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <openssl/rand.h>
#include <unistd.h>

#include "../util/wall_clock.h"

namespace socketley::wsd
{

namespace
{

constexpr uint32_t group = 0xEFFFFFFA;   // 239.255.255.250
constexpr uint16_t udp_port = 3702, http_port = 5357;
constexpr std::string_view ns_discovery = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
constexpr std::string_view to_discovery = "urn:schemas-xmlsoap-org:ws:2005:04:discovery";
constexpr std::string_view anonymous = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";

std::string new_uuid()
{
    unsigned char b[16];
    if (RAND_bytes(b, sizeof b) != 1)
        std::memset(b, 0x5c, sizeof b);
    b[6] = static_cast<unsigned char>((b[6] & 0x0f) | 0x40);
    b[8] = static_cast<unsigned char>((b[8] & 0x3f) | 0x80);
    static constexpr char d[] = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 16; ++i)
    {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out += '-';
        out += d[b[i] >> 4];
        out += d[b[i] & 15];
    }
    return "urn:uuid:" + out;
}

std::string escape(std::string_view s)
{
    std::string o;
    for (const char c : s)
        switch (c)
        {
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '&': o += "&amp;"; break;
            case '"': o += "&quot;"; break;
            default:  o += c;
        }
    return o;
}

std::string envelope(std::string_view action, std::string_view to, std::string_view relates_to, uint64_t instance,
                     uint64_t number, std::string_view body, bool sequence)
{
    std::string s = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                    "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
                    " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
                    " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
                    " xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\""
                    " xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\""
                    " xmlns:pnpx=\"http://schemas.microsoft.com/windows/pnpx/2005/10\""
                    " xmlns:pub=\"http://schemas.microsoft.com/windows/pub/2005/07\"><soap:Header>";
    s += "<wsa:To>" + std::string(to) + "</wsa:To><wsa:Action>" + std::string(action) + "</wsa:Action>";
    s += "<wsa:MessageID>" + new_uuid() + "</wsa:MessageID>";
    if (!relates_to.empty())
        s += "<wsa:RelatesTo>" + escape(relates_to) + "</wsa:RelatesTo>";
    if (sequence)
        s += "<wsd:AppSequence InstanceId=\"" + std::to_string(instance) + "\" MessageNumber=\"" + std::to_string(number) +
             "\"/>";
    s += "</soap:Header><soap:Body>";
    s += body;
    s += "</soap:Body></soap:Envelope>";
    return s;
}

std::string endpoint_ref(std::string_view uuid)
{
    return "<wsa:EndpointReference><wsa:Address>" + std::string(uuid) + "</wsa:Address></wsa:EndpointReference>";
}

// The text of the first element whose local name is `name` (any prefix), empty for none.
std::string element(std::string_view xml, std::string_view name)
{
    for (size_t at = 0; (at = xml.find(name, at)) != std::string_view::npos; at += name.size())
    {
        // "<prefix:name" or "<name", then '>' or a space.
        if (at == 0)
            continue;
        const char before = xml[at - 1];
        const size_t after = at + name.size();
        if ((before != '<' && before != ':') || after >= xml.size() || (xml[after] != '>' && xml[after] != ' '))
            continue;
        if (before == ':')
        {
            const size_t lt = xml.rfind('<', at);
            if (lt == std::string_view::npos || xml[lt + 1] == '/')
                continue;
        }
        const size_t gt = xml.find('>', after);
        if (gt == std::string_view::npos || xml[gt - 1] == '/')
            return {};
        const size_t end = xml.find('<', gt + 1);
        if (end == std::string_view::npos)
            return {};
        std::string_view v = xml.substr(gt + 1, end - gt - 1);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\n' || v.front() == '\r' || v.front() == '\t'))
            v.remove_prefix(1);
        while (!v.empty() && (v.back() == ' ' || v.back() == '\n' || v.back() == '\r' || v.back() == '\t'))
            v.remove_suffix(1);
        return std::string(v);
    }
    return {};
}

}   // namespace

bool parse(std::string_view soap, asked& out)
{
    out = {};
    if (soap.size() > 65536)
        return false;
    const std::string action = element(soap, "Action");
    const size_t slash = action.rfind('/');
    if (action.empty() || slash == std::string::npos)
        return false;
    out.action = action.substr(slash + 1);
    out.message_id = element(soap, "MessageID");
    out.address = element(soap, "Address");
    out.types = element(soap, "Types");
    return !out.message_id.empty() && out.message_id.size() <= 256;
}

std::string hello(std::string_view endpoint, uint64_t instance, uint64_t number)
{
    return envelope(std::string(ns_discovery) + "/Hello", to_discovery, {}, instance, number,
                    "<wsd:Hello>" + endpoint_ref(endpoint) +
                        "<wsd:Types>wsdp:Device pub:Computer</wsd:Types><wsd:MetadataVersion>1</wsd:MetadataVersion>"
                        "</wsd:Hello>",
                    true);
}

std::string bye(std::string_view endpoint, uint64_t instance, uint64_t number)
{
    return envelope(std::string(ns_discovery) + "/Bye", to_discovery, {}, instance, number,
                    "<wsd:Bye>" + endpoint_ref(endpoint) + "</wsd:Bye>", true);
}

std::string probe_matches(std::string_view endpoint, std::string_view relates_to, uint64_t instance, uint64_t number)
{
    return envelope(std::string(ns_discovery) + "/ProbeMatches", anonymous, relates_to, instance, number,
                    "<wsd:ProbeMatches><wsd:ProbeMatch>" + endpoint_ref(endpoint) +
                        "<wsd:Types>wsdp:Device pub:Computer</wsd:Types><wsd:MetadataVersion>1</wsd:MetadataVersion>"
                        "</wsd:ProbeMatch></wsd:ProbeMatches>",
                    true);
}

std::string resolve_matches(std::string_view endpoint, std::string_view relates_to, std::string_view xaddr,
                            uint64_t instance, uint64_t number)
{
    return envelope(std::string(ns_discovery) + "/ResolveMatches", anonymous, relates_to, instance, number,
                    "<wsd:ResolveMatches><wsd:ResolveMatch>" + endpoint_ref(endpoint) +
                        "<wsd:Types>wsdp:Device pub:Computer</wsd:Types><wsd:XAddrs>" + escape(xaddr) +
                        "</wsd:XAddrs><wsd:MetadataVersion>1</wsd:MetadataVersion></wsd:ResolveMatch>"
                        "</wsd:ResolveMatches>",
                    true);
}

std::string get_response(std::string_view endpoint, std::string_view relates_to, std::string_view computer,
                         std::string_view workgroup)
{
    const std::string dp = "http://schemas.xmlsoap.org/ws/2006/02/devprof";
    std::string b = "<wsx:Metadata>";
    b += "<wsx:MetadataSection Dialect=\"" + dp + "/ThisDevice\"><wsdp:ThisDevice><wsdp:FriendlyName>" +
         escape(computer) + "</wsdp:FriendlyName><wsdp:FirmwareVersion>1.0</wsdp:FirmwareVersion>"
         "<wsdp:SerialNumber>1</wsdp:SerialNumber></wsdp:ThisDevice></wsx:MetadataSection>";
    b += "<wsx:MetadataSection Dialect=\"" + dp + "/ThisModel\"><wsdp:ThisModel><wsdp:Manufacturer>socketley"
         "</wsdp:Manufacturer><wsdp:ModelName>socketley</wsdp:ModelName><pnpx:DeviceCategory>Computers"
         "</pnpx:DeviceCategory></wsdp:ThisModel></wsx:MetadataSection>";
    b += "<wsx:MetadataSection Dialect=\"" + dp + "/Relationship\"><wsdp:Relationship Type=\"" + dp +
         "/host\"><wsdp:Host>" + endpoint_ref(endpoint) + "<wsdp:Types>pub:Computer</wsdp:Types><wsdp:ServiceId>" +
         std::string(endpoint) + "</wsdp:ServiceId><pub:Computer>" + escape(computer) + "/Workgroup:" +
         escape(workgroup) + "</pub:Computer></wsdp:Host></wsdp:Relationship></wsx:MetadataSection>";
    b += "</wsx:Metadata>";
    return envelope("http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse", anonymous, relates_to, 0, 0, b, false);
}

responder::responder(event_loop& loop, io_handler* owner, runtime_instance& rt)
    : m_loop(loop), m_owner(owner), m_http(loop, owner, rt, *this, 64)
{
}

responder::~responder()
{
    if (m_fd >= 0)
        ::close(m_fd);
}

std::vector<uint32_t> responder::addresses() const
{
    std::vector<uint32_t> out;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
        return out;
    for (ifaddrs* i = list; i; i = i->ifa_next)
    {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK))
            continue;
        const uint32_t a = reinterpret_cast<const sockaddr_in*>(i->ifa_addr)->sin_addr.s_addr;
        const uint32_t h = ntohl(a);
        const bool priv = (h >> 24) == 10 || (h >> 20) == 0xAC1 || (h >> 16) == 0xC0A8 || (h >> 22) == (100u << 2 | 1) ||
                          (h >> 16) == 0xA9FE;
        if (priv && std::find(out.begin(), out.end(), a) == out.end() && out.size() < 8)
            out.push_back(a);
    }
    ::freeifaddrs(list);
    return out;
}

bool responder::start(std::string computer, std::string workgroup, std::string uuid, std::string& why)
{
    m_computer = std::move(computer);
    m_workgroup = std::move(workgroup);
    m_uuid = std::move(uuid);
    m_instance = static_cast<uint64_t>(socketley::wall::now_sec());
    m_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_fd < 0)
    {
        why = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    const int one = 1, ttl = 1;
    ::setsockopt(m_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    ::setsockopt(m_fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    ::setsockopt(m_fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(udp_port);
    if (::bind(m_fd, reinterpret_cast<const sockaddr*>(&a), sizeof a) != 0)
    {
        why = "WS-Discovery port 3702 could not be bound: " + std::string(std::strerror(errno));
        ::close(m_fd);
        m_fd = -1;
        return false;
    }
    for (const uint32_t addr : addresses())
    {
        ip_mreq m{};
        m.imr_multiaddr.s_addr = htonl(group);
        m.imr_interface.s_addr = addr;
        ::setsockopt(m_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    }
    if (!m_http.listen_tcp(std::string_view{}, http_port, false, false, why))
    {
        why = "WS-Discovery's metadata port 5357: " + why;
        ::close(m_fd);
        m_fd = -1;
        return false;
    }
    m_http.start_accepting();
    arm_read();
    multicast(hello(m_uuid, m_instance, ++m_number));
    return true;
}

void responder::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    if (m_fd >= 0)
    {
        multicast(bye(m_uuid, m_instance, ++m_number));
        m_loop.close_fd(m_fd);
        m_fd = -1;
    }
    m_http.stop();
}

void responder::arm_read()
{
    if (m_rd_pending || m_fd < 0 || m_stopped)
        return;
    m_iov.iov_base = m_buf;
    m_iov.iov_len = sizeof m_buf;
    m_msg = msghdr{};
    m_msg.msg_name = &m_src;
    m_msg.msg_namelen = sizeof m_src;
    m_msg.msg_iov = &m_iov;
    m_msg.msg_iovlen = 1;
    m_rd = io_request{};
    m_rd.owner = m_owner;
    m_rd.type = op_recvmsg;
    m_rd.fd = m_fd;
    m_rd_pending = m_loop.submit_recvmsg(m_fd, &m_msg, &m_rd);
}

void responder::send_to(const std::string& msg, const sockaddr_in& to)
{
    if (m_fd >= 0 &&
        ::sendto(m_fd, msg.data(), msg.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&to), sizeof to) < 0) {}
}

void responder::multicast(const std::string& msg)
{
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(udp_port);
    to.sin_addr.s_addr = htonl(group);
    send_to(msg, to);
}

bool responder::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    if (req == &m_rd)
    {
        m_rd_pending = false;
        if (m_stopped)
            return true;
        asked q;
        if (cqe->res > 0 && parse(std::string_view(m_buf, static_cast<size_t>(cqe->res)), q))
        {
            // A Probe for a device or a computer (or for anything), and a Resolve of this endpoint, are answered to
            // their sender; a Resolve names where the metadata is, on the address the sender reached.
            if (q.action == "Probe" && (q.types.empty() || q.types.find("Device") != std::string::npos ||
                                        q.types.find("Computer") != std::string::npos))
                send_to(probe_matches(m_uuid, q.message_id, m_instance, ++m_number), m_src);
            else if (q.action == "Resolve" && q.address == m_uuid)
            {
                const std::vector<uint32_t> mine = addresses();
                uint32_t addr = mine.empty() ? 0 : mine.front();
                // The address of the interface on the sender's network, when one shares its /24.
                for (const uint32_t a : mine)
                    if ((ntohl(a) >> 8) == (ntohl(m_src.sin_addr.s_addr) >> 8))
                        addr = a;
                char ip[INET_ADDRSTRLEN] = {};
                in_addr ia{};
                ia.s_addr = addr;
                ::inet_ntop(AF_INET, &ia, ip, sizeof ip);
                const std::string xaddr = "http://" + std::string(ip) + ":" + std::to_string(http_port) + "/" +
                                          m_uuid.substr(9);
                send_to(resolve_matches(m_uuid, q.message_id, xaddr, m_instance, ++m_number), m_src);
            }
        }
        arm_read();
        return true;
    }
    return m_http.on_cqe(req, cqe);
}

std::shared_ptr<socketley::http::server_conn> responder::make_conn()
{
    return std::make_shared<socketley::http::server_conn>();
}

void responder::serve(const std::shared_ptr<socketley::http::server_conn>& c)
{
    // One SOAP POST: its head to the blank line, a Content-Length body, answered and closed.
    const std::string_view in = c->in.view();
    const size_t head_end = in.find("\r\n\r\n");
    if (head_end == std::string_view::npos)
    {
        if (in.size() > 16384)
        {
            c->keep_alive = false;
            c->in.consume(in.size());
            m_http.flush(c);
        }
        return;
    }
    size_t len = 0;
    const std::string head = std::string(in.substr(0, head_end));
    std::string lower = head;
    for (char& ch : lower)
        if (ch >= 'A' && ch <= 'Z')
            ch = static_cast<char>(ch + 32);
    if (const size_t cl = lower.find("content-length:"); cl != std::string::npos)
        len = static_cast<size_t>(std::strtoul(lower.c_str() + cl + 15, nullptr, 10));
    if (len > 65536)
    {
        c->keep_alive = false;
        c->in.consume(in.size());
        m_http.flush(c);
        return;
    }
    if (in.size() < head_end + 4 + len)
        return;
    const std::string_view body = in.substr(head_end + 4, len);
    asked q;
    std::string reply;
    if (parse(body, q) && q.action == "Get")
        reply = get_response(m_uuid, q.message_id, m_computer, m_workgroup);
    std::string out;
    if (reply.empty())
        out = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    else
        out = "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: " + std::to_string(reply.size()) +
              "\r\nConnection: close\r\n\r\n" + reply;
    c->in.consume(head_end + 4 + len);
    c->keep_alive = false;
    c->queue_out(std::move(out));
    m_http.flush(c);
}

}   // namespace socketley::wsd
