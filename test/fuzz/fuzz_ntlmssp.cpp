// Fuzz target: the NTLMSSP messages a stranger's client sends in SESSION_SETUP, through shared/crypto/ntlm: the
// input's first byte chooses NEGOTIATE or AUTHENTICATE, the rest is the message.
//
// Properties checked, beyond "did it crash":
//   * every name an AUTHENTICATE gives (user, domain, workstation) is well-formed UTF-8;
//   * a MIC the client says it sent lies inside the message, 16 bytes;
//   * a proof checked against a hash it was not made with does not hold, and gives no session key;
//   * a CHALLENGE made for whatever flags a NEGOTIATE gave is a CHALLENGE: its signature, type 2, flags inside.

#include "fuzz_common.h"
#include "shared/crypto/ntlm.h"
#include "shared/util/utf8.h"

#include <string>
#include <string_view>

using namespace socketley;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 64 * 1024)
        return 0;
    const std::string_view msg(reinterpret_cast<const char*>(data) + 1, size - 1);
    if (data[0] & 1)
    {
        uint32_t flags = 0;
        if (!ntlm::parse_negotiate(msg, flags))
            return 0;
        const ntlm::target t{"WORKGROUP", "FUZZ", "fuzz.example", "fuzz.fuzz.example"};
        const std::string c = ntlm::make_challenge(flags, std::string(8, '\x11'), t, 0x01d9000000000000ull);
        FUZZ_CHECK(c.size() >= 48 && c.compare(0, 8, std::string_view("NTLMSSP\0", 8)) == 0 && c[8] == 2,
                   "a CHALLENGE that is none");
        return 0;
    }
    ntlm::authenticate a;
    if (!ntlm::parse_authenticate(msg, a))
        return 0;
    FUZZ_CHECK(utf8::valid(a.user) && utf8::valid(a.domain) && utf8::valid(a.workstation),
               "an AUTHENTICATE's name read as no UTF-8");
    if (a.has_mic)
        FUZZ_CHECK(a.mic.size() == 16 && a.mic_at + 16 <= msg.size(), "a MIC outside its message");
    // A hash no client knows: a proof that holds under it is a check that holds for anything.
    const std::string h = ntlm::ntowf_v2(ntlm::nt_hash("not the fuzzer's password"), a.user, a.domain);
    std::string key;
    if (!h.empty())
    {
        const bool ok = ntlm::verify(a, h, std::string(8, '\x11'), key);
        FUZZ_CHECK(!ok, "an NTLMv2 proof held under a hash it was not made with");
        FUZZ_CHECK(key.empty(), "a session key from a proof that did not hold");
    }
    (void)ntlm::mic_holds(a, std::string(16, '\x22'), {}, {}, msg);
    return 0;
}
