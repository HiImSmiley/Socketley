#pragma once
// ONC RPC v2 (RFC 5531) over a stream, as NFS speaks it: records in fragments behind four-byte marks, a call's header
// (its xid, program, version, procedure, credential and verifier), AUTH_SYS's credential read, and the replies --
// accepted with results, or refused for the reasons RFC 5531 names. RPC-over-TLS's probe (RFC 9289: a NULL call under
// AUTH_TLS, answered with the STARTTLS verifier) is recognised here; the TLS itself is the connection's.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::oncrpc
{

inline constexpr uint32_t auth_none = 0, auth_sys = 1, rpcsec_gss = 6, auth_tls = 7;
inline constexpr uint32_t accept_success = 0, prog_unavail = 1, prog_mismatch = 2, proc_unavail = 3,
                          garbage_args = 4, system_err = 5;
inline constexpr uint32_t auth_badcred = 1, auth_rejectedcred = 2, auth_badverf = 3, auth_rejectedverf = 4,
                          auth_tooweak = 5;
// No record is longer than this; a client's WRITE of 1 MiB fits with room.
inline constexpr size_t max_record = 2u << 20;

// What is at the front of `in`: a whole record (its fragments joined) taken out with `consumed` bytes of `in`; false
// while it is not whole yet; `bad` for a fragment past max_record, which ends the connection.
bool take_record(std::string_view in, size_t& consumed, std::string& record, bool& bad);
// `body` as one record, behind its last-fragment mark.
std::string frame(std::string_view body);

struct auth_sys_cred
{
    uint32_t stamp{0};
    std::string machine;
    uint32_t uid{0}, gid{0};
    std::vector<uint32_t> gids;
};

struct call
{
    uint32_t xid{0};
    uint32_t prog{0}, vers{0}, proc{0};
    uint32_t cred_flavor{0};
    std::string_view cred;
    uint32_t verf_flavor{0};
    std::string_view verf;
    // The procedure's arguments.
    std::string_view args;
};
// A record as a CALL; false for one that is not (a REPLY, an RPC version other than 2, a malformed header).
bool parse_call(std::string_view record, call& out);
bool parse_auth_sys(std::string_view cred, auth_sys_cred& out);

// The accepted reply to `xid` with `results` (accept_success), or its other accept states; a PROG_MISMATCH names the
// versions taken. `verf_flavor`/`verf` the server's verifier (AUTH_NONE but for the TLS probe's STARTTLS).
std::string accepted(uint32_t xid, uint32_t stat, std::string_view results = {}, uint32_t low = 0, uint32_t high = 0,
                     uint32_t verf_flavor = auth_none, std::string_view verf = {});
// The rejected reply: RPC_MISMATCH (versions 2..2) or AUTH_ERROR with `auth_stat`.
std::string rpc_mismatch(uint32_t xid);
std::string auth_error(uint32_t xid, uint32_t auth_stat);
// The answer to RPC-over-TLS's probe (a NULL call with AUTH_TLS): accepted, verifier AUTH_NONE "STARTTLS".
std::string tls_probe_reply(uint32_t xid);

}   // namespace socketley::oncrpc
