#pragma once
// A request body a client compressed (Content-Encoding, RFC 9110 8.4): opened before anything reads it, bounded by
// the size a runtime takes for a body, so a small body that opens to gigabytes is refused, never held.
//
// The codings: identity, gzip (x-gzip), deflate -- the zlib stream RFC 9110 names, or the raw DEFLATE some clients
// send for it -- and br (RFC 7932, shared/util/brotli.h).  A list ("gzip, br") is opened from its last coding back.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley::http
{

enum class body_coding_status : unsigned char
{
    ok,           // `body` holds what was sent, opened
    unsupported,  // a coding none of the above names
    bad,          // not what its coding says it is
    too_large,    // opens to more than `limit` bytes
};

// Opens `body` by the codings `codings` lists, in place; `why` says what was refused when the answer is not ok.
body_coding_status decode_body(std::string_view codings, std::string& body, size_t limit, std::string& why);

// The coding an answer is sent in for a client's Accept-Encoding: gzip where it takes gzip, else br, else deflate,
// else none ("").  A client that asked for one coding alone (meilisearch-go's WithContentEncoding) reads every answer
// in it, whatever the answer's own Content-Encoding says, so whenever it is taken an answer is sent in it.
std::string_view answer_coding(std::string_view accept_encoding);

// `in` in `coding` (gzip, deflate as RFC 9110's zlib stream, br as uncompressed meta-blocks, which every brotli reader
// opens): what decode_body opens again.
std::string encode_body(std::string_view coding, std::string_view in);

}   // namespace socketley::http
