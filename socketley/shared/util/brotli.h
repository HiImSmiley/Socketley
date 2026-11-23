#pragma once
// Brotli (RFC 7932) opened in memory: a whole stream given at once, as an HTTP body compressed with
// `Content-Encoding: br` arrives -- its window, its meta-blocks (compressed, uncompressed and metadata), their prefix
// codes, block switches, context maps and the static dictionary with its 121 transforms.  Nothing here compresses.
#include <cstddef>
#include <string>
#include <string_view>

namespace socketley::brotli
{

enum class status : unsigned char
{
    ok,
    bad,         // not a brotli stream, or bytes after its end
    too_large,   // opens to more than the limit
};

// `in` opened and appended to `out`, at most `limit` bytes.
status decompress(std::string_view in, std::string& out, size_t limit);

}   // namespace socketley::brotli
