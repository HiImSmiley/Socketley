// Fuzz target: a WireGuard configuration in wg-quick's INI form read strictly (socketley/shared/net/wg_config.h), as a
// mesh coordination reads one an operator hands it.
//
// Properties checked, beyond "did it crash":
//   * a configuration read is written again and read back the same, written the same a second time;
//   * every key it holds is 32 bytes of Base64 and every endpoint is host:port;
//   * a refusal says which line, and the line it names is within the text.
//
// WHAT THIS TARGET DOES NOT COVER: whether wg-quick takes what is written (test_mesh_wg_quick.sh runs it).

#include "fuzz_common.h"
#include "shared/net/wg_config.h"

#include <string>

namespace wg = socketley::wg;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 64 * 1024)
        return 0;
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    wg::config c;
    std::string why;
    if (!wg::read(text, c, why))
    {
        FUZZ_CHECK(why.starts_with("line "), "a refusal that names no line");
        size_t lines = 1;
        for (const char ch : text)
            lines += ch == '\n';
        FUZZ_CHECK(std::stoul(why.substr(5)) <= lines + 1, "a refusal naming a line past the text");
        return 0;
    }
    FUZZ_CHECK(c.private_key.empty() || wg::is_key(c.private_key), "a private key read that is not one");
    for (const auto& p : c.peers)
    {
        FUZZ_CHECK(wg::is_key(p.public_key), "a public key read that is not one");
        FUZZ_CHECK(p.endpoint.empty() || wg::is_endpoint(p.endpoint), "an endpoint read that is not one");
    }
    const std::string once = wg::write(c);
    wg::config again;
    FUZZ_CHECK(wg::read(once, again, why), "a configuration written from one read was refused");
    FUZZ_CHECK(wg::write(again) == once, "a configuration written twice came out otherwise");
    return 0;
}
