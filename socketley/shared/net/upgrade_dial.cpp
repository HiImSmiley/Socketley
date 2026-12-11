#include "upgrade_dial.h"

#include <charconv>
#include <cstring>

#include "endpoint.h"

namespace socketley::net
{

namespace
{

// The most a head the far side answers with may be before it is no head.
constexpr size_t max_head = 16 * 1024;

struct dial_conn : http::server_conn
{
    SSL* ssl{nullptr};
    bool handshaken{false};
    ~dial_conn() override
    {
        if (ssl)
            SSL_free(ssl);
    }
};

}   // namespace

upgrade_dial::upgrade_dial(event_loop& loop, io_handler* owner, runtime_instance& rt, events& ev)
    : m_ev(ev), m_srv(loop, owner, rt, *this, 2)
{
}

upgrade_dial::~upgrade_dial() = default;

bool upgrade_dial::target(std::string_view url, std::string& why)
{
    if (url.starts_with("https://"))
        m_scheme = "https";
    else if (url.starts_with("http://"))
        m_scheme = "http";
    else
    {
        why = "not an http:// or https:// address: " + std::string(url);
        return false;
    }
    std::string_view rest = url.substr(m_scheme.size() + 3);
    rest = rest.substr(0, rest.find('/'));
    m_path_host = std::string(rest);
    uint32_t port = m_scheme == "https" ? 443 : 80;
    // host[:port], or [IPv6][:port].
    std::string_view host = rest, port_text;
    if (rest.starts_with('['))
    {
        const size_t close = rest.find(']');
        if (close == std::string_view::npos || (close + 1 < rest.size() && rest[close + 1] != ':'))
        {
            why = "an IPv6 address is written in brackets, a port after them: " + std::string(url);
            return false;
        }
        host = rest.substr(1, close - 1);
        if (close + 1 < rest.size())
            port_text = rest.substr(close + 2);
    }
    else if (const size_t colon = rest.rfind(':'); colon != std::string_view::npos)
    {
        host = rest.substr(0, colon);
        port_text = rest.substr(colon + 1);
    }
    if (port_text.data() != nullptr)
    {
        if (std::from_chars(port_text.data(), port_text.data() + port_text.size(), port).ec != std::errc{} ||
            port == 0 || port > 65535)
        {
            why = "no port that is one: " + std::string(url);
            return false;
        }
    }
    m_host = std::string(host);
    if (m_host.empty())
    {
        why = "no host: " + std::string(url);
        return false;
    }
    m_port = static_cast<uint16_t>(port);
    if (m_scheme == "https" && !m_tls_ready)
    {
        if (!m_tls.init_client())
        {
            why = "no TLS client could be made";
            return false;
        }
        m_tls_ready = true;
    }
    return true;
}

void upgrade_dial::dial(std::string_view request)
{
    if (m_stopped || !m_srv.empty() || m_host.empty())
        return;
    endpoint ep;
    if (!literal_endpoint(m_host == "localhost" ? std::string("127.0.0.1") : m_host, m_port, ep))
    {
        std::vector<async_resolver::address> addrs;
        const auto st = m_resolver.lookup(m_host, AF_UNSPEC, addrs);
        if (st == async_resolver::state::pending)
            return;
        if (st == async_resolver::state::failed || addrs.empty())
        {
            m_ev.gone(m_host + " does not resolve");
            return;
        }
        ep = addrs.front();
        async_resolver::set_port(ep, m_port);
    }
    m_request = std::string(request) + "Host: " + m_path_host + "\r\n\r\n";
    m_head.clear();
    m_upgraded = false;
    m_why.clear();
    std::string why;
    if (!m_srv.dial(ep.addr, ep.len, why))
        m_ev.gone(why);
}

std::shared_ptr<http::server_conn> upgrade_dial::make_conn()
{
    return std::make_shared<dial_conn>();
}

std::shared_ptr<http::server_conn> upgrade_dial::conn() const
{
    std::shared_ptr<http::server_conn> c;
    m_srv.for_each([&](const std::shared_ptr<http::server_conn>& x) { c = x; });
    return c;
}

void upgrade_dial::connected(const std::shared_ptr<http::server_conn>& c, int res)
{
    if (res < 0)
    {
        m_why = m_host + " could not be reached: " + std::strerror(-res);
        return;
    }
    auto& d = static_cast<dial_conn&>(*c);
    if (m_scheme == "https")
    {
        d.ssl = m_tls.create_ssl_client(m_host);
        if (!d.ssl)
        {
            m_why = "no TLS session could be made";
            m_srv.close_conn(c);
            return;
        }
        tls_context::do_handshake(d.ssl);
        tls_context::take_out(d.ssl, d.out);
        m_srv.flush(c);
        return;
    }
    c->out += m_request;
    m_request.clear();
    m_srv.flush(c);
}

void upgrade_dial::serve(const std::shared_ptr<http::server_conn>& c)
{
    auto& d = static_cast<dial_conn&>(*c);
    if (!d.ssl)
    {
        const std::string plain = c->in.take();
        from_far(c, plain);
        return;
    }
    if (tls_context::bio_write_in(d.ssl, c->in.data(), static_cast<int>(c->in.size())) < 0)
    {
        c->in.clear();
        m_why = "the TLS records from " + m_host + " could not be read";
        m_srv.close_conn(c);
        return;
    }
    c->in.clear();
    if (!d.handshaken)
    {
        const int h = tls_context::do_handshake(d.ssl);
        if (h < 0)
        {
            m_why = "the TLS handshake with " + m_host + " failed";
            m_srv.close_conn(c);
            return;
        }
        if (h == 1)
        {
            d.handshaken = true;
            const std::string request = std::move(m_request);
            m_request.clear();
            if (tls_context::ssl_write(d.ssl, request.data(), static_cast<int>(request.size())) <= 0)
            {
                m_srv.close_conn(c);
                return;
            }
        }
    }
    std::string plain;
    char buf[16384];
    bool closed = false;
    while (d.handshaken)
    {
        const int n = tls_context::ssl_read(d.ssl, buf, sizeof buf);
        if (n > 0)
            plain.append(buf, static_cast<size_t>(n));
        else
        {
            closed = n < 0;
            break;
        }
    }
    tls_context::take_out(d.ssl, d.out);
    if (!plain.empty())
        from_far(c, plain);
    if (!c->dead)
    {
        if (closed)
            m_srv.close_conn(c);
        else
            m_srv.flush(c);
    }
}

void upgrade_dial::from_far(const std::shared_ptr<http::server_conn>& c, std::string_view plain)
{
    if (m_upgraded)
    {
        m_ev.data(plain);
        return;
    }
    m_head.append(plain);
    const size_t end = m_head.find("\r\n\r\n");
    if (end == std::string::npos)
    {
        if (m_head.size() > max_head)
        {
            m_why = m_host + " answered with a head past " + std::to_string(max_head) + " bytes";
            m_srv.close_conn(c);
        }
        return;
    }
    const std::string head = m_head.substr(0, end + 2);
    const std::string rest = m_head.substr(end + 4);
    m_head.clear();
    if (!head.starts_with("HTTP/1.1 101"))
    {
        m_ev.refused(std::string_view(head).substr(0, head.find("\r\n")), rest.substr(0, 512));
        m_why = "refused";
        m_srv.close_conn(c);
        return;
    }
    m_upgraded = true;
    m_ev.upgraded(head, rest);
}

void upgrade_dial::send(std::string_view plain)
{
    const auto c = conn();
    if (!c || c->dead || !m_upgraded)
        return;
    auto& d = static_cast<dial_conn&>(*c);
    if (d.ssl)
    {
        size_t at = 0;
        while (at < plain.size())
        {
            const int n = tls_context::ssl_write(d.ssl, plain.data() + at,
                                                 static_cast<int>(std::min<size_t>(plain.size() - at, 1 << 16)));
            if (n <= 0)
                break;
            at += static_cast<size_t>(n);
        }
        tls_context::take_out(d.ssl, d.out);
    }
    else
        c->out.append(plain);
    m_srv.flush(c);
}

std::string* upgrade_dial::plain_out()
{
    const auto c = conn();
    if (!c || c->dead || !m_upgraded || static_cast<dial_conn&>(*c).ssl)
        return nullptr;
    return &c->out;
}

void upgrade_dial::push()
{
    if (const auto c = conn(); c && !c->dead)
        m_srv.flush(c);
}

bool upgrade_dial::takes_reads(const http::server_conn& c) const
{
    return m_upgraded && !static_cast<const dial_conn&>(c).ssl;
}

void upgrade_dial::take_read(const std::shared_ptr<http::server_conn>& c, std::string_view bytes)
{
    from_far(c, bytes);
}

size_t upgrade_dial::backlog() const
{
    const auto c = conn();
    return c ? c->unsent() : 0;
}

bool upgrade_dial::written(const std::shared_ptr<http::server_conn>&)
{
    if (m_upgraded)
        m_ev.drained();
    return false;
}

void upgrade_dial::closing(const std::shared_ptr<http::server_conn>&)
{
    const std::string why = m_why.empty() ? std::string("the connection to ") + m_host + " ended" : m_why;
    m_upgraded = false;
    m_head.clear();
    m_request.clear();
    m_why.clear();
    if (!m_stopped)
        m_ev.gone(why);
}

bool upgrade_dial::far_address(sockaddr_storage& out) const
{
    const auto c = conn();
    socklen_t len = sizeof out;
    return c && c->fd >= 0 && ::getpeername(c->fd, reinterpret_cast<sockaddr*>(&out), &len) == 0;
}

void upgrade_dial::close()
{
    if (const auto c = conn())
        m_srv.close_conn(c);
}

void upgrade_dial::stop()
{
    m_stopped = true;
    m_srv.stop();
}

}   // namespace socketley::net
