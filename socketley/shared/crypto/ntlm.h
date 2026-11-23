#pragma once
// NTLM as a server takes it (MS-NLMP): the CHALLENGE it sends a client's NEGOTIATE, the AUTHENTICATE it reads back,
// and the NTLMv2 proof checked against a password's hash. NTLMv1 and LM are not taken: a response of 24 bytes is
// refused. Every name is UTF-8 here and UTF-16LE on the wire.
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::ntlm
{

// NegotiateFlags (MS-NLMP 2.2.2.5).
inline constexpr uint32_t f_unicode       = 0x00000001;
inline constexpr uint32_t f_oem           = 0x00000002;
inline constexpr uint32_t f_request_target = 0x00000004;
inline constexpr uint32_t f_sign          = 0x00000010;
inline constexpr uint32_t f_seal          = 0x00000020;
inline constexpr uint32_t f_ntlm          = 0x00000200;
inline constexpr uint32_t f_anonymous     = 0x00000800;
inline constexpr uint32_t f_always_sign   = 0x00008000;
inline constexpr uint32_t f_target_domain = 0x00010000;
inline constexpr uint32_t f_extended      = 0x00080000;
inline constexpr uint32_t f_target_info   = 0x00800000;
inline constexpr uint32_t f_version       = 0x02000000;
inline constexpr uint32_t f_128           = 0x20000000;
inline constexpr uint32_t f_key_exch      = 0x40000000;
inline constexpr uint32_t f_56            = 0x80000000;

// A password's NT hash, MD4 of its UTF-16LE (16 bytes), empty for a password that is not UTF-8.
std::string nt_hash(std::string_view password);
// NTOWFv2: HMAC-MD5 under the NT hash of the user's name in upper case and the domain as given (16 bytes), empty
// for a name that is not UTF-8.
std::string ntowf_v2(std::string_view nt_hash, std::string_view user, std::string_view domain);

// What the server says of itself in a CHALLENGE's target info.
struct target
{
    std::string nb_domain;
    std::string nb_computer;
    std::string dns_domain;
    std::string dns_computer;
};

bool parse_negotiate(std::string_view msg, uint32_t& flags);
// The CHALLENGE for a client that asked with `client_flags`: `server_challenge` is 8 random bytes and `filetime`
// the time in 100 ns since 1601, which the client's proof carries back.
std::string make_challenge(uint32_t client_flags, std::string_view server_challenge, const target& t,
                           uint64_t filetime);

struct authenticate
{
    uint32_t    flags{0};
    std::string lm_response;
    std::string nt_response;
    std::string domain;
    std::string user;
    std::string workstation;
    std::string encrypted_session_key;
    // The client says, in its proof's target info, that a MIC follows the header at `mic_at`.
    bool        has_mic{false};
    std::string mic;
    size_t      mic_at{0};
    // The client's own time in its proof, 0 for none.
    uint64_t    filetime{0};

    // A sign-in with no name and no proof, which only a guest may be.
    bool anonymous() const { return user.empty() && nt_response.empty() && lm_response.size() <= 1; }
};

// False for a message that is not an AUTHENTICATE or whose fields lie outside it.
bool parse_authenticate(std::string_view msg, authenticate& out);

// The NTLMv2 response a client with `nt_hash` gives to `server_challenge`: NTProofStr and its blob of `client_challenge`
// (8 bytes) and `filetime`, which verify() takes. A server that is handed a password whole (FTP, SSH's password) proves
// it this way to whatever keeps the hash.
std::string client_response(std::string_view nt_hash, std::string_view user, std::string_view domain,
                            std::string_view server_challenge, std::string_view client_challenge, uint64_t filetime);

// Whether the client's NTLMv2 proof holds for `ntowf2` and `server_challenge`; the session key both ends now share
// (the exported one, unsealed from KEY_EXCH when the client chose it) into `session_key`.
bool verify(const authenticate& a, std::string_view ntowf2, std::string_view server_challenge,
            std::string& session_key);
// Whether the MIC holds over the three messages as they were sent, the AUTHENTICATE with its MIC zeroed; true when
// the client sent none.
bool mic_holds(const authenticate& a, std::string_view session_key, std::string_view negotiate_msg,
               std::string_view challenge_msg, std::string_view authenticate_msg);

// NTLM's signature of `msg` under the session's key (MS-NLMP 3.4.4.2, extended session security), as the server signs
// toward the client (`to_client`) or the client toward it, with sequence number `seq`: 16 bytes, the checksum sealed
// with RC4 when the session exchanged keys, from a fresh cipher, as its first and only sealed message is. SPNEGO's
// mechListMIC is this over the DER of the mechanisms the client offered. Empty for a key that is not 16 bytes.
std::string sign(std::string_view session_key, uint32_t flags, bool to_client, uint32_t seq, std::string_view msg);

}   // namespace socketley::ntlm
