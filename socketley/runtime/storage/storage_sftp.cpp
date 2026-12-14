// SFTP and SCP on --sftp (share_P76 6.7): the host keys in <dir>/.ssh, the users the runtime knows as SSH users, and
// the port on every shard -- an SSH session keeps nothing another connection needs, so the kernel spreads them.
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <map>

#include <arpa/inet.h>
#include <sys/stat.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "storage_fs.h"
#include "storage_instance.h"
#include "storage_run.h"
#include "sftp/sftp_listener.h"
#include "../idp/idp_instance.h"
#include "../idp/idp_run.h"
#include "../idp/idp_ssh_certs.h"
#include "../../shared/crypto/ed25519.h"
#include "../../shared/crypto/key_file.h"
#include "../../shared/crypto/ssh_cert.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/logging.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::storage
{

namespace
{

EVP_PKEY* make_rsa()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(3072));
}

std::string bn_bytes(const BIGNUM* bn)
{
    std::string out(static_cast<size_t>(BN_num_bytes(bn)), '\0');
    BN_bn2bin(bn, reinterpret_cast<unsigned char*>(out.data()));
    return out;
}

// "ssh-rsa", e and n as mpints (RFC 4253 6.6).
std::string rsa_blob(EVP_PKEY* k)
{
    BIGNUM *n = nullptr, *e = nullptr;
    std::string out;
    if (EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_N, &n) == 1 && EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_E, &e) == 1)
    {
        ssh::wire_writer w;
        w.string("ssh-rsa");
        w.mpint(bn_bytes(e));
        w.mpint(bn_bytes(n));
        out = w.take();
    }
    BN_free(n);
    BN_free(e);
    return out;
}

// The idp's SSH authority's public key blob, read from its key file without making one.
std::string idp_ca_blob(const std::string& idp)
{
    FILE* f = std::fopen(::idp_ssh_ca_path(idp).c_str(), "re");
    if (!f)
        return {};
    EVP_PKEY* k = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    std::fclose(f);
    if (!k)
        return {};
    const std::string raw = ed25519::public_raw(k);
    EVP_PKEY_free(k);
    return raw.size() == 32 ? ssh::ed25519_blob(raw) : std::string();
}

}   // namespace

// The runtime's users as SSH sees them: their keys and ids from the credentials file, the idp's certificate
// authority and revocations, and passwords -- an access key's secret or a login profile's password, or with --idp a
// drive password, or the account's password and its code by keyboard-interactive.
class storage_ssh_users final : public sftp::users
{
public:
    explicit storage_ssh_users(storage_run& run) : m_run(run), m_alive(std::make_shared<bool>(true)) {}
    ~storage_ssh_users() override { *m_alive = false; }

    bool user_key(std::string_view user, std::string_view key_blob) override
    {
        const auto u = user_of(user);
        return u && !u->disabled && std::find(u->ssh_keys.begin(), u->ssh_keys.end(), key_blob) != u->ssh_keys.end();
    }
    std::vector<std::string> user_cas() override
    {
        refresh_idp();
        return m_ca.empty() ? std::vector<std::string>{} : std::vector<std::string>{m_ca};
    }
    std::string krl() override
    {
        refresh_idp();
        return m_krl;
    }
    bool passwords() override { return m_run.m_auth != nullptr; }

    void check_password(std::string_view user, std::string_view password, std::function<void(bool)> cb) override
    {
        if (!idp().empty())
        {
            ask_idp(user, password, {}, std::move(cb));
            return;
        }
        // An access key and its secret, or a user's name and its login profile's password, as WebDAV takes them.
        auto alive = m_alive;
        m_run.drive_login(std::string(user), std::string(password),
                          [this, alive, login = std::string(user), cb = std::move(cb)](auth_verdict v)
        {
            if (!*alive)
                return;
            if (v.allowed && v.user)
                remember(login, v.user->id, v.user->id, {}, 0);
            cb(v.allowed && v.user && !v.user->disabled);
        });
    }
    void password_refused(const sockaddr_storage& peer) override
    {
        // Counted where FTP, WebDAV and SMB count theirs (lock_decide's I on shard 0), whose bar tells the --shield.
        char buf[INET6_ADDRSTRLEN] = {};
        const bool v4 = peer.ss_family == AF_INET;
        const void* a = v4 ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(&peer)->sin_addr)
                           : static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(&peer)->sin6_addr);
        if ((!v4 && peer.ss_family != AF_INET6) || !::inet_ntop(peer.ss_family, a, buf, sizeof buf))
            return;
        fs::who w;
        w.address = v4 ? std::string(buf) + ":0" : "[" + std::string(buf) + "]:0";
        w.protocol = "sftp";
        m_run.m_fs_backing->may_sign_in(w, [](int64_t) {});
    }
    bool wants_code(std::string_view) override { return !idp().empty(); }
    void check_password_code(std::string_view user, std::string_view password, std::string_view code,
                             std::function<void(bool)> cb) override
    {
        // An empty code is a drive password, which keyboard-interactive clients send there as well.
        if (code.empty())
            check_password(user, password, std::move(cb));
        else
            ask_idp(user, password, code, std::move(cb));
    }

    fs::who who_of(std::string_view user, std::string_view address) override
    {
        fs::who w;
        w.address = std::string(address);
        w.protocol = "sftp";
        if (const auto it = m_ids.find(user); it != m_ids.end())
        {
            w.user = it->second.user;
            w.account = it->second.account;
            w.sid = it->second.sid;
            w.issued_ms = it->second.issued_ms;
        }
        else
        {
            // A key or a certificate names the user by its id.
            w.user = std::string(user);
            w.account = std::string(user);
        }
        w.principal = w.user;
        return w;
    }
    void ids_of(std::string_view user, uint32_t& uid, uint32_t& gid) override
    {
        const auto it = m_ids.find(user);
        const auto u = user_of(it != m_ids.end() ? std::string_view(it->second.user) : user);
        uid = u ? u->uid : 1000;
        gid = u ? u->gid : 1000;
    }

private:
    struct identity
    {
        std::string user, account, sid;
        int64_t issued_ms{0};
    };

    std::string idp() const { return std::string(m_run.m_owner.get_idp()); }

    std::shared_ptr<const user_identity> user_of(std::string_view id) const
    {
        if (!m_run.m_auth)
            return nullptr;
        for (const auto& u : m_run.m_auth->users())
            if (u && u->id == id)
                return u;
        return nullptr;
    }

    void remember(std::string_view login, std::string user, std::string account, std::string sid, int64_t issued)
    {
        if (m_ids.size() > 4096)
            m_ids.clear();
        m_ids[std::string(login)] = identity{std::move(user), std::move(account), std::move(sid), issued};
    }

    // The idp's authority and KRL, read again at most once a minute.
    void refresh_idp()
    {
        const std::string name = idp();
        const int64_t now = wall::now_sec();
        if (name.empty() || now - m_idp_read < 60)
            return;
        m_idp_read = now;
        m_ca = idp_ca_blob(name);
        std::string krl;
        if (read_file(socketley::idp::ssh_krl_path(name), krl, {}, nullptr))
            m_krl = std::move(krl);
    }

    void ask_idp(std::string_view user, std::string_view password, std::string_view code, std::function<void(bool)> cb)
    {
        const auto bad = [](std::string_view s) { return s.find('\n') != std::string_view::npos; };
        if (user.empty() || bad(user) || bad(code) || code.size() > 16)
        {
            cb(false);
            return;
        }
        std::string payload(socketley::idp::command_marker);
        payload += "ssh\n" + std::string(user) + "\n" + hex_encode(password);
        if (!code.empty())
            payload += "\n" + std::string(code);
        auto alive = m_alive;
        const std::string login(user);
        m_run.m_transport.ask(idp(), std::move(payload), [this, alive, login, cb](bool ok, std::string_view reply)
        {
            if (!*alive)
                return;
            // ok <account id> TAB <ms> TAB <device id> TAB TAB <username>
            if (!ok || !reply.starts_with("ok "))
            {
                cb(false);
                return;
            }
            std::vector<std::string_view> f;
            for (std::string_view rest = reply.substr(3);;)
            {
                const size_t tab = rest.find('\t');
                f.push_back(rest.substr(0, tab));
                if (tab == std::string_view::npos)
                    break;
                rest.remove_prefix(tab + 1);
            }
            // The idp says whose password it is, this storage whether that account is a user here (audit K1).
            if (f.size() < 5 || f[0].empty() || !m_run.m_auth || !m_run.m_auth->authorize_identity(f[4]).allowed)
            {
                cb(false);
                return;
            }
            int64_t ms = 0;
            std::from_chars(f[1].data(), f[1].data() + f[1].size(), ms);
            remember(login, std::string(f[4]), std::string(f[0]), std::string(f[2]), ms);
            cb(true);
        });
    }

    storage_run& m_run;
    std::shared_ptr<bool> m_alive;
    std::map<std::string, identity, std::less<>> m_ids;
    std::string m_ca, m_krl;
    int64_t m_idp_read{0};
};

struct sftp_side
{
    std::unique_ptr<storage_ssh_users> users;
    std::vector<EVP_PKEY*> keys;
    // The Ed25519 host key and its line, which the idp certifies; until when the certificate holds.
    EVP_PKEY* ed{nullptr};
    std::string ed_line;
    int64_t cert_until{0}, cert_asked{0};
    std::shared_ptr<sftp::listener> port;
    ~sftp_side()
    {
        port.reset();
        for (EVP_PKEY* k : keys)
            EVP_PKEY_free(k);
    }
};

bool storage_run::sftp_start(std::string& err)
{
    const uint16_t port = m_owner.sftp_port();
    if (!port)
        return true;
    auto side = std::make_shared<sftp_side>();
    // The host keys, made at the first start and kept: Ed25519, and RSA (3072 bits) for clients that know no other.
    const std::string dir = m_store.options().dir + "/.ssh";
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
    {
        err = "storage: --sftp: cannot make " + dir + ": " + std::strerror(errno);
        return false;
    }
    std::string why;
    // An ECDSA key an earlier version made (host_ecdsa) stays on disk unused: the NIST curves are not offered.
    EVP_PKEY* ed = ed25519::load_or_make(dir + "/host_ed25519", "the SSH host key", why);
    EVP_PKEY* rsa = ed ? key_file::load_or_make(dir + "/host_rsa", "the SSH RSA host key", make_rsa, why) : nullptr;
    if (!ed || !rsa)
    {
        EVP_PKEY_free(ed);
        err = "storage: --sftp: " + why;
        return false;
    }
    side->keys = {ed, rsa};
    ssh::transport_config cfg;
    const std::string ed_blob = ssh::ed25519_blob(ed25519::public_raw(ed)), r_blob = rsa_blob(rsa);
    cfg.host_keys.push_back({"ssh-ed25519", ed, ed_blob});
    cfg.host_keys.push_back({"rsa-sha2-512", rsa, r_blob});
    cfg.host_keys.push_back({"rsa-sha2-256", rsa, r_blob});
    side->ed_line = ssh::line_of(ed_blob);
    side->ed = ed;
    side->users = std::make_unique<storage_ssh_users>(*this);
    const size_t max_conns = m_owner.get_max_connections() ? m_owner.get_max_connections() : 1024;
    side->port = std::make_shared<sftp::listener>(m_loop, m_owner, *m_fs_backing, *side->users, std::move(cfg),
                                                  max_conns);
    side->port->set_on_accept([this] { arm_sweep(); });
    const std::string host = m_owner.sftp_host();
    if (!side->port->listen(host.empty() ? std::string(m_owner.get_bind_address()) : host, port, why))
    {
        err = "storage: --sftp " + std::to_string(port) + ": " + why +
              storage_instance::low_port_note(port);
        return false;
    }
    if (m_store.shards() > 1)
    {
        const std::string name(m_owner.get_name());
        std::string hwhy;
        if (!side->port->listen_handover(static_cast<uint32_t>(m_store.shard()), m_store.shards(),
                                         [name](uint32_t s) { return storage_instance::sftp_shard_socket(name, s); }, hwhy))
            LOG_WARN(("storage " + name + ": SFTP connections are not spread over the shards -- " + hwhy).c_str());
    }
    m_sftp = std::move(side);
    sftp_host_cert();
    return true;
}

void storage_run::sftp_host_cert()
{
    // With --idp and --domain, the drive's Ed25519 host key certified by the idp's SSH authority for the drive's names,
    // so a client that trusts the authority (@cert-authority in known_hosts) never asks about the host key. Renewed a
    // day before its thirty days run out; an idp without --ssh-ca says so, and the host key alone serves.
    const std::string idp(m_owner.get_idp());
    const std::string domains(m_owner.get_domain());
    // Every shard asks for its own: a connection lands on any of them, and all hold the one host key.
    if (!m_sftp || idp.empty() || domains.empty())
        return;
    const int64_t now = wall::now_sec();
    if (m_sftp->cert_until > now + 86400 || now - m_sftp->cert_asked < 600)
        return;
    m_sftp->cert_asked = now;
    std::string payload(socketley::idp::command_marker);
    payload += "ssh-host\n" + m_sftp->ed_line + "\n" + domains + "\n30";
    std::weak_ptr<sftp_side> weak = m_sftp;
    m_transport.ask(idp, std::move(payload), [this, weak, now](bool ok, std::string_view reply)
    {
        auto side = weak.lock();
        if (!side || !side->port)
            return;
        // "ssh-ed25519-cert-v01@openssh.com <base64> [comment]"
        if (!ok || !reply.starts_with("ssh-ed25519-cert-v01@openssh.com "))
        {
            if (side->cert_until == 0)
                LOG_INFO(("storage " + std::string(m_owner.get_name()) + ": SFTP has no host certificate: " +
                          std::string(reply.substr(0, reply.find('\n')))).c_str());
            return;
        }
        std::string_view b64 = reply.substr(reply.find(' ') + 1);
        b64 = b64.substr(0, b64.find_first_of(" \n"));
        std::string blob;
        ssh::cert c;
        std::string why;
        if (!base64::decode(b64, blob) || !ssh::parse_cert(blob, c, why))
            return;
        side->cert_until = static_cast<int64_t>(c.valid_before);
        side->port->prefer_host_key({"ssh-ed25519-cert-v01@openssh.com", side->ed, blob});
        (void)now;
    });
}

void storage_run::sftp_sweep(int64_t now, int64_t idle)
{
    if (m_sftp && m_sftp->port)
        m_sftp->port->sweep(now, idle);
    sftp_host_cert();
}

void storage_run::sftp_turn()
{
    if (m_sftp && m_sftp->port)
        m_sftp->port->on_loop_turn();
}

void storage_run::sftp_stop()
{
    if (m_sftp && m_sftp->port)
        m_sftp->port->stop();
}

size_t storage_run::sftp_drain_step()
{
    return m_sftp && m_sftp->port ? m_sftp->port->drain_step() : 0;
}

size_t storage_run::sftp_connections() const
{
    return m_sftp && m_sftp->port ? m_sftp->port->connections() : 0;
}

}   // namespace socketley::storage
