// Fuzz target: a request body a client compressed, as the search runtime opens it before anything reads it
// (shared/http/body_coding.h) -- gzip, deflate (zlib or raw) and br (shared/util/brotli.h), alone or listed together.
//
// The first byte chooses the Content-Encoding line: 0 br, 1 gzip, 2 deflate, 3 "deflate, br", 4 "br, gzip", 5 a
// coding nobody opens, 6 identity; the rest is the body.  Every body is opened with a limit of 256 KiB.
//
// Properties checked, beyond "did it crash":
//   * nothing opens to more than the limit, refused or not;
//   * a body opens the same way twice (no decoder keeps state between calls);
//   * identity leaves the body as it came, an unknown coding is refused as unsupported;
//   * the brotli decoder alone agrees with what decode_body made of a body sent as br;
//   * the input encoded as an answer is (encode_body: gzip, deflate, br) opens back to itself.
//
// WHAT THIS TARGET DOES NOT COVER: the HTTP framing in front (take_request, fuzz_http_request) and gzip and DEFLATE on
// their own (fuzz_decompress, fuzz_http_codecs).
#include "fuzz_common.h"
#include "shared/http/body_coding.h"
#include "shared/util/brotli.h"

#include <string>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    namespace h = socketley::http;
    constexpr size_t limit = 256u << 10;
    static constexpr std::string_view codings[] = {"br", "gzip", "deflate", "deflate, br", "br, gzip", "compress", "identity"};
    const std::string_view coding = codings[data[0] % 7];
    const std::string body(reinterpret_cast<const char*>(data + 1), size - 1);
    std::string a = body, b = body, wa, wb;
    const auto ra = h::decode_body(coding, a, limit, wa);
    const auto rb = h::decode_body(coding, b, limit, wb);
    FUZZ_CHECK(ra == rb && wa == wb, "a body opens the same way twice");
    if (ra == h::body_coding_status::ok)
    {
        FUZZ_CHECK(a == b, "a body opens to the same bytes twice");
        FUZZ_CHECK(coding == "identity" || a.size() <= limit, "nothing opens past the limit");
    }
    else
        FUZZ_CHECK(!wa.empty(), "a refusal says why");
    if (coding == "identity")
        FUZZ_CHECK(ra == h::body_coding_status::ok && a == body, "identity leaves the body as it came");
    if (coding == "compress")
        FUZZ_CHECK(ra == h::body_coding_status::unsupported, "an unknown coding is refused as unsupported");
    // What an answer is sent in opens again to itself, in each coding.
    for (const std::string_view c : {"gzip", "deflate", "br"})
    {
        std::string back = socketley::http::encode_body(c, body), why;
        FUZZ_CHECK(h::decode_body(c, back, body.size() + 1, why) == h::body_coding_status::ok && back == body,
                   "an answer encoded opens to itself");
    }
    if (coding == "br")
    {
        std::string direct;
        const auto s = socketley::brotli::decompress(body, direct, limit);
        FUZZ_CHECK(direct.size() <= limit, "brotli never opens past its limit");
        FUZZ_CHECK((s == socketley::brotli::status::ok) == (ra == h::body_coding_status::ok), "br is brotli's verdict");
        if (s == socketley::brotli::status::ok)
            FUZZ_CHECK(direct == a, "br opens to what brotli opens");
    }
    return 0;
}
