#pragma once
// A Kerberos KDC (share_P76 6.3.3): AS and TGS (RFC 4120) for one realm, with pre-authentication required
// (PA-ENC-TIMESTAMP, so no one fetches an AS-REP to guess a password offline) and the AES types alone. It holds no
// keys of its own: a key_source (the idp) gives a user's long-term keys -- one per drive password and type -- and the
// services' (krbtgt and cifs/host/nfs of the realm's domain). No transport either: a request's bytes in, a reply's out.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "krb5_codec.h"
#include "krb5_crypto.h"

namespace socketley::krb5
{

struct user_keys
{
    // Each key a password of the user gives (each drive password a key of each type), and the salt they were made with.
    std::vector<key> keys;
    std::string      salt;
    // Barred from signing in (a disabled account): the KDC answers CLIENT_REVOKED.
    bool             disabled{false};
};

class key_source
{
public:
    virtual ~key_source() = default;
    // A user's keys by its name (the principal's one component), false for no such user.
    virtual bool user(std::string_view name, user_keys& out) = 0;
    // A service's key of `etype` (the newest), with its version number; false for no such service. `name` is the
    // principal's text ("krbtgt/EXAMPLE.COM", "cifs/files.example.com").
    virtual bool service(std::string_view name, int32_t etype, key& out, int32_t& kvno) = 0;
    // The key a ticket of `name` was made with, by its version: the same unless keys were made anew.
    virtual bool service_kvno(std::string_view name, int32_t etype, int32_t kvno, key& out) = 0;
    // Told of each sign-in it decided, for the audit and the failure counts.
    virtual void signed_in(std::string_view name, bool ok, std::string_view why) { (void)name, (void)ok, (void)why; }
};

class kdc
{
public:
    // `now` gives seconds and microseconds since 1970.
    kdc(std::string realm, key_source& keys, std::function<void(int64_t& sec, int32_t& usec)> now);

    // A request (AS-REQ or TGS-REQ) answered: the reply or a KRB-ERROR; empty for bytes that are no request.
    std::string answer(std::string_view request);

    const std::string& realm() const { return m_realm; }
    // Tickets last at most this long (10 hours) and may be renewed up to a week.
    static constexpr int64_t ticket_secs = 10 * 3600, renew_secs = 7 * 86400, skew_secs = 300;

private:
    std::string as(const kdc_req& r);
    std::string tgs(const kdc_req& r);
    std::string error(int32_t code, const kdc_req& r, std::string text = {}, std::string data = {});
    // The strongest type the client listed that `have` has a key of.
    static int32_t pick(const std::vector<int32_t>& asked, const std::vector<key>& have);
    static int32_t pick_session(const std::vector<int32_t>& asked);
    // An authenticator not seen again within the skew (a replay of a TGS request is refused).
    bool fresh(std::string_view who, int64_t ctime, int32_t cusec);

    std::string m_realm;
    key_source& m_keys;
    std::function<void(int64_t&, int32_t&)> m_now;
    std::unordered_map<std::string, int64_t> m_seen;
};

}   // namespace socketley::krb5
