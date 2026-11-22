#pragma once
// Accepting Kerberos (share_P76 6.3.3): an AP-REQ in its GSS-API framing (RFC 4121) checked against a keytab -- the
// ticket decrypted under the service's key, its times, the authenticator under the ticket's session key, its time and
// that it is not a replay -- and the mutual-authentication AP-REP made. What the session is keyed with (the
// authenticator's subkey, else the ticket's session key) and who signed in come back. And the MIT keytab file format
// (0x0502), which the idp writes for the storage of its daemon and `klist -k` reads.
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

// The mechanism OIDs a SPNEGO token names Kerberos by (their DER contents): RFC 4121's, and the one Windows sends
// first (a historical misspelling of it).
std::string_view oid_krb5();
std::string_view oid_ms_krb5();
std::string_view oid_iakerb();

struct keytab_entry
{
    std::string principal;   // "cifs/files.example.com"
    std::string realm;
    int32_t     kvno{0};
    key         k;
    int64_t     timestamp{0};
};

std::string encode_keytab(const std::vector<keytab_entry>& entries);
bool decode_keytab(std::string_view bytes, std::vector<keytab_entry>& out);

struct accepted
{
    std::string crealm;
    principal   client;
    // What the session is keyed with: the authenticator's subkey when it gave one, else the ticket's session key.
    key         session;
    // GSS context flags the initiator asked for (RFC 4121 4.1.1.1).
    uint32_t    gss_flags{0};
    // The mutual-authentication answer, framed, when the initiator asked for one; empty otherwise.
    std::string ap_rep;
    int64_t     endtime{0};
};

class acceptor
{
public:
    acceptor(std::vector<keytab_entry> keys, std::function<void(int64_t& sec, int32_t& usec)> now);
    void set_keys(std::vector<keytab_entry> keys) { m_keys = std::move(keys); }

    // A GSS token carrying an AP-REQ accepted, or false with `why` (and a framed KRB-ERROR in `error_token` where
    // the initiator is to be told).
    bool accept(std::string_view token, accepted& out, std::string& error_token, std::string& why);

    static constexpr int64_t skew_secs = 300;

private:
    const keytab_entry* key_for(const principal& sname, std::string_view realm, int32_t etype, int32_t kvno) const;
    bool fresh(std::string_view who, int64_t ctime, int32_t cusec, int64_t now);

    std::vector<keytab_entry> m_keys;
    std::function<void(int64_t&, int32_t&)> m_now;
    std::unordered_map<std::string, int64_t> m_seen;
};

}   // namespace socketley::krb5
