// Fuzz target: the SPNEGO token a stranger's client wraps its NTLMSSP in, through shared/crypto/spnego and the strict
// DER of shared/util/der.
//
// Properties checked, beyond "did it crash":
//   * every mechanism an init offers is a dotted OID: digits and single dots, a digit at each end;
//   * a NegTokenResp the server makes of a token it read is read back with that token and state, and as no init.

#include "fuzz_common.h"
#include "shared/crypto/spnego.h"

#include <string>
#include <string_view>

using namespace socketley;

namespace
{

bool dotted(std::string_view s)
{
    if (s.empty() || s.front() == '.' || s.back() == '.')
        return false;
    for (size_t i = 0; i < s.size(); ++i)
        if (!(s[i] >= '0' && s[i] <= '9') && !(s[i] == '.' && s[i + 1] != '.'))
            return false;
    return true;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 64 * 1024)
        return 0;
    spnego::client_token t;
    if (!spnego::parse_client(std::string_view(reinterpret_cast<const char*>(data), size), t))
        return 0;
    for (const std::string& m : t.mechs)
        FUZZ_CHECK(dotted(m), "an offered mechanism that is no dotted OID");
    const std::string resp = spnego::server_resp(spnego::neg_state::accept_incomplete, spnego::oid_ntlmssp, t.mech_token);
    spnego::client_token back;
    FUZZ_CHECK(spnego::parse_client(resp, back), "the server's own NegTokenResp does not read back");
    FUZZ_CHECK(!back.init && back.state == 1 && back.mech_token == t.mech_token,
               "the server's own NegTokenResp reads back as something else");
    return 0;
}
