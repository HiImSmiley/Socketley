#include "ssh_auth.h"

#include <algorithm>
#include <utility>

#include "ip_block.h"
#include "../crypto/ssh_cert.h"
#include "../crypto/ssh_verify.h"

namespace socketley::ssh
{

namespace
{

constexpr unsigned max_failures = 6;
constexpr std::string_view cert_suffix = "-cert-v01@openssh.com";

std::string key_type(std::string_view blob)
{
    wire_reader r(blob);
    const std::string_view t = r.string(128);
    return r.ok() ? std::string(t) : std::string();
}

}   // namespace

userauth::userauth(transport& t, auth_backing& b, const sockaddr_storage& peer)
    : m_t(t), m_b(b), m_peer(peer), m_alive(std::make_shared<bool>(true))
{
}

userauth::~userauth()
{
    *m_alive = false;
}

std::string userauth::methods() const
{
    return m_b.passwords() ? "publickey,password,keyboard-interactive" : "publickey";
}

void userauth::failure(bool partial)
{
    wire_writer w;
    w.byte(msg_userauth_failure);
    w.string(methods());
    w.boolean(partial);
    m_t.send(w.out());
}

void userauth::success(std::string_view user, std::string_view method)
{
    m_user.assign(user);
    m_method.assign(method);
    m_done = true;
    m_kbd_user.clear();
    const char ok = static_cast<char>(msg_userauth_success);
    m_t.send(std::string_view(&ok, 1));
    m_t.authenticated();
}

bool userauth::failed_once()
{
    if (++m_failures < max_failures)
        return true;
    m_t.disconnect(disconnect_no_more_auth_methods, "too many authentication failures");
    return false;
}

void userauth::answered(bool ok, std::string user, std::string method)
{
    m_busy = false;
    if (ok)
        success(user, method);
    else
    {
        failure();
        failed_once();
    }
    // A check that came back on a later turn: whoever waits on it takes up the connection again.
    if (!m_in_take && m_ready)
        m_ready();
}

bool userauth::take(std::string_view payload, int64_t now_sec)
{
    if (payload.empty())
        return false;
    // After success, further requests are ignored (RFC 4252 5.1); while a check runs the client has to wait.
    if (m_done)
        return true;
    if (m_busy)
    {
        m_t.disconnect(disconnect_protocol_error, "a request while another is checked");
        return false;
    }
    m_in_take = true;
    struct leave
    {
        bool& b;
        ~leave() { b = false; }
    } guard{m_in_take};
    const uint8_t type = static_cast<uint8_t>(payload[0]);
    wire_reader r(payload.substr(1));
    if (type == msg_userauth_info_response)
    {
        if (m_kbd_user.empty())
        {
            m_t.disconnect(disconnect_protocol_error, "an answer to no question");
            return false;
        }
        const uint32_t n = r.u32();
        const std::string password(n >= 1 ? r.string(1024) : std::string_view{});
        const std::string code(n >= 2 ? r.string(64) : std::string_view{});
        const std::string user = std::exchange(m_kbd_user, {});
        if (!r.done() || n != (m_kbd_code ? 2u : 1u))
        {
            failure();
            return failed_once();
        }
        m_busy = true;
        auto alive = m_alive;
        auto cb = [this, alive, user](bool ok)
        {
            if (*alive)
                answered(ok, user, "keyboard-interactive");
        };
        if (m_kbd_code)
            m_b.check_password_code(user, password, code, cb);
        else
            m_b.check_password(user, password, cb);
        return !m_t.closed();
    }
    if (type != msg_userauth_request)
    {
        m_t.disconnect(disconnect_protocol_error, "not an authentication request");
        return false;
    }
    const std::string user(r.string(256));
    const std::string_view service = r.string(64);
    const std::string_view method = r.string(64);
    if (!r.ok() || user.empty())
    {
        m_t.disconnect(disconnect_protocol_error, "malformed authentication request");
        return false;
    }
    if (service != "ssh-connection")
    {
        m_t.disconnect(disconnect_service_not_available, "no such service");
        return false;
    }
    m_kbd_user.clear();
    if (method == "publickey")
        return publickey(user, r.rest(), now_sec, false);
    if (method == "publickey-hostbound-v00@openssh.com")
        return publickey(user, r.rest(), now_sec, true);
    if (method == "password" && m_b.passwords())
    {
        const bool change = r.boolean();
        const std::string password(r.string(1024));
        if (!r.ok() || change)
        {
            failure();
            return failed_once();
        }
        m_busy = true;
        auto alive = m_alive;
        m_b.check_password(user, password, [this, alive, user](bool ok)
        {
            if (*alive)
                answered(ok, user, "password");
        });
        return !m_t.closed();
    }
    if (method == "keyboard-interactive" && m_b.passwords())
    {
        // The password, and a code for a user who has a second factor (RFC 4256 3.2).
        m_kbd_user = user;
        m_kbd_code = m_b.wants_code(user);
        wire_writer w;
        w.byte(msg_userauth_info_request);
        w.string("");
        w.string("");
        w.string("");
        w.u32(m_kbd_code ? 2 : 1);
        w.string("Password: ");
        w.boolean(false);
        if (m_kbd_code)
        {
            w.string("Verification code: ");
            w.boolean(false);
        }
        m_t.send(w.out());
        return true;
    }
    // "none", and what is not offered: the methods that are, uncounted.
    failure();
    return true;
}

bool userauth::publickey(std::string_view user, std::string_view rest, int64_t now_sec, bool hostbound)
{
    wire_reader r(rest);
    const bool signed_ = r.boolean();
    const std::string_view algo = r.string(128);
    const std::string_view blob = r.string(16384);
    // publickey-hostbound names the host key the exchange was signed with, which must be this server's.
    const std::string_view host = hostbound ? r.string(16384) : std::string_view{};
    const std::string_view sig = signed_ ? r.string(4096) : std::string_view{};
    if (hostbound && r.ok() && host != m_t.host_key_blob())
    {
        failure();
        return signed_ ? failed_once() : true;
    }
    if (!r.done())
    {
        m_t.disconnect(disconnect_protocol_error, "malformed publickey request");
        return false;
    }
    std::string sign_blob;
    bool certified = false;
    if (!key_allowed(user, algo, blob, now_sec, sign_blob, certified))
    {
        failure();
        return signed_ ? failed_once() : true;
    }
    if (!signed_)
    {
        // The key would do: the client signs with it next (RFC 4252 7).
        wire_writer w;
        w.byte(msg_userauth_pk_ok);
        w.string(algo);
        w.string(blob);
        m_t.send(w.out());
        return true;
    }
    wire_writer d;
    d.string(m_t.session_id());
    d.byte(msg_userauth_request);
    d.string(user);
    d.string("ssh-connection");
    d.string(hostbound ? "publickey-hostbound-v00@openssh.com" : "publickey");
    d.boolean(true);
    d.string(algo);
    d.string(blob);
    if (hostbound)
        d.string(host);
    const std::string base = signature_algo(algo, key_type(blob));
    if (base.empty() || !verify_signature(sign_blob, base, sig, d.out()))
    {
        failure();
        return failed_once();
    }
    success(user, certified ? "certificate" : "publickey");
    return true;
}

bool userauth::key_allowed(std::string_view user, std::string_view algo, std::string_view blob, int64_t now_sec,
                           std::string& sign_blob, bool& certified)
{
    const std::string type = key_type(blob);
    if (type.empty() || signature_algo(algo, type).empty())
        return false;
    const std::string krl = m_b.krl();
    const auto revoked = [&krl](std::string_view key, const cert* c)
    {
        if (krl.empty())
            return false;
        bool r = false;
        std::string err;
        // A list that cannot be read revokes everything, as sshd treats it.
        return !krl_revokes(krl, key, c, r, err) || r;
    };
    if (!type.ends_with(cert_suffix))
    {
        if (!m_b.user_key(user, blob) || revoked(blob, nullptr))
            return false;
        sign_blob.assign(blob);
        certified = false;
        return true;
    }
    cert c;
    std::string err;
    if (!parse_cert(blob, c, err) || c.kind != cert_kind::user || !verify_cert(c))
        return false;
    const std::vector<std::string> cas = m_b.user_cas();
    if (std::find(cas.begin(), cas.end(), c.signature_key) == cas.end())
        return false;
    // Its principal is the user (an empty list is no one's), its time now, and nothing it asks that is not kept.
    if (std::find(c.principals.begin(), c.principals.end(), user) == c.principals.end())
        return false;
    const uint64_t now = static_cast<uint64_t>(now_sec);
    if (now < c.valid_after || now >= c.valid_before)
        return false;
    for (const auto& [name, value] : c.critical_options)
    {
        if (name != "source-address")
            return false;
        // The value is an SSH string holding the comma list.
        wire_reader v(value);
        const std::string_view list = v.string(4096);
        std::vector<ip_block> blocks;
        std::string bad;
        if (!v.done() || !ip_block::parse_list(list, blocks, bad) ||
            !ip_block::any_contains(blocks, reinterpret_cast<const sockaddr*>(&m_peer)))
            return false;
    }
    if (revoked(c.subject_blob, &c) || revoked(c.signature_key, nullptr))
        return false;
    sign_blob = c.subject_blob;
    certified = true;
    return true;
}

}   // namespace socketley::ssh
