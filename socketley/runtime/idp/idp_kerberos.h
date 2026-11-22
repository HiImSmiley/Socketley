#pragma once
// An idp's KDC (--kerberos <port>, share_P76 6.3.3): the realm is the idp's first domain in capitals; a user's keys
// are its drive passwords' (made when one is made, a key of each AES type), the services' -- krbtgt and cifs, host
// and nfs of each of the idp's domains -- random, kept in <state>/idp/<name>.krb5 (0600) and written for a storage
// of the same daemon as the keytab <state>/idp/<name>.keytab (0600). Requests come over UDP and TCP (RFC 4120 7.2).
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>

#include "../../shared/crypto/krb5_acceptor.h"
#include "../../shared/crypto/krb5_kdc.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/loop/event_loop.h"

class runtime_instance;

namespace socketley::idp
{

class account_store;

// The realm an idp of these domains (its --domain list) serves, empty for none.
std::string realm_of(std::string_view domains);
// The Kerberos column of a drive password: the keys a password makes under the realm for `user`, each AES type
// ("<salt hex>;<etype>:<key hex>,..."); empty when there is no realm.
std::string drive_kerberos_keys(std::string_view password, std::string_view realm, std::string_view user);
// The keytab a storage of the same daemon accepts tickets with for the idp `idp_name`, read whole; false when there
// is none.
bool read_idp_keytab(std::string_view idp_name, std::vector<krb5::keytab_entry>& out);
std::string idp_krb5_keys_path(std::string_view runtime_name);
std::string idp_keytab_path(std::string_view runtime_name);

class kdc_service final : public socketley::http::conn_hooks, public krb5::key_source
{
public:
    kdc_service(event_loop& loop, io_handler* owner, runtime_instance& rt, const account_store& accounts);
    ~kdc_service() override;

    // The service keys made or read, the keytab written, and the port listened on (UDP and TCP, by --bind);
    // false with `why`.
    bool start(std::string_view runtime_name, std::string_view domains, std::string_view bind, uint16_t port,
               std::string& why);
    void stop();
    bool drained() const;
    // True when the completion was this service's.
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void on_loop_turn() { m_tcp.on_loop_turn(); }
    const std::string& realm() const { return m_realm; }

    // krb5::key_source
    bool user(std::string_view name, krb5::user_keys& out) override;
    bool service(std::string_view name, int32_t etype, krb5::key& out, int32_t& kvno) override;
    bool service_kvno(std::string_view name, int32_t etype, int32_t kvno, krb5::key& out) override;
    void signed_in(std::string_view name, bool ok, std::string_view why) override;

    // conn_hooks: TCP, each message behind its four-byte length.
    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;

    uint64_t answered() const { return m_answered; }
    // A KDC message answered as one over the network is (IAKerb's, carried by a storage); empty for none.
    std::string answer(std::string_view request);
    // What `socketley <idp> kerberos` prints: the realm, the port, the keytab and each service principal's types.
    std::string describe(uint16_t port, std::string_view runtime_name) const;
    uint64_t refused() const { return m_refused; }

private:
    struct udp_ep
    {
        int fd{-1};
        io_request rd{};
        bool rd_pending{false};
        msghdr msg{};
        iovec iov{};
        sockaddr_storage src{};
        char buf[8192];
        // The answer going out, one at a time.
        io_request wr{};
        bool wr_pending{false};
        msghdr wmsg{};
        iovec wiov{};
        sockaddr_storage dst{};
        std::string out;
    };
    bool open_udp(int family, const sockaddr* sa, socklen_t len, std::string& why);
    void arm_udp(udp_ep& ep);
    void udp_done(udp_ep& ep, int res);

    struct service_key
    {
        std::string name;
        int32_t     kvno{1};
        krb5::key   k;
    };
    bool load_or_make_keys(std::string_view runtime_name, std::string_view domains, std::string& why);

    event_loop& m_loop;
    io_handler* m_owner;
    const account_store& m_accounts;
    socketley::http::conn_server m_tcp;
    std::unique_ptr<krb5::kdc> m_kdc;
    std::string m_realm;
    std::vector<service_key> m_services;
    std::vector<std::unique_ptr<udp_ep>> m_udp;
    bool m_stopped{false};
    uint64_t m_answered{0}, m_refused{0};
};

}   // namespace socketley::idp
