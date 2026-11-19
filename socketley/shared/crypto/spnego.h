#pragma once
// SPNEGO (RFC 4178) as an SMB server speaks it: the NegTokenInit it offers in NEGOTIATE, and the NegTokenInit and
// NegTokenResp a client wraps its NTLMSSP or Kerberos token in, read with the strict DER of shared/util/der.
#include <string>
#include <string_view>
#include <vector>

namespace socketley::spnego
{

inline constexpr std::string_view oid_spnego   = "1.3.6.1.5.5.2";
inline constexpr std::string_view oid_ntlmssp  = "1.3.6.1.4.1.311.2.2.10";
inline constexpr std::string_view oid_krb5     = "1.2.840.113554.1.2.2";
inline constexpr std::string_view oid_ms_krb5  = "1.2.840.48018.1.2.2";

// The server's first token: [APPLICATION 0] { SPNEGO, NegTokenInit { mechTypes } } for the mechanisms it takes.
std::string server_init(const std::vector<std::string_view>& mechs);

// What a client's token says: the mechanisms it offers (an init) or none (a response), and the token inside.
struct client_token
{
    std::vector<std::string> mechs;
    std::string              mech_token;
    // A NegTokenResp's negState, -1 when the token says none.
    int                      state{-1};
    bool                     init{false};
    // The mechTypes of an init as they were on the wire, which a mechListMIC is made over, and a token's mechListMIC.
    std::string              mech_types;
    std::string              mic;
};
// False for bytes that are neither a NegTokenInit nor a NegTokenResp.
bool parse_client(std::string_view token, client_token& out);

enum class neg_state : int { accept_completed = 0, accept_incomplete = 1, reject = 2 };
// The server's NegTokenResp: its state, the mechanism it chose (only in its first answer), its token and, in its last
// answer when the mechanism was not the client's first choice or the client sent one, its mechListMIC.
std::string server_resp(neg_state state, std::string_view mech, std::string_view token, std::string_view mic = {});

}   // namespace socketley::spnego
