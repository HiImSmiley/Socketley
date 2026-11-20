#pragma once
// A --keys file: `name secret [admin]` a line, '#' starting a comment, as mcp, and now the stream, read it.
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace socketley
{

struct service_key
{
    std::string name;
    std::string secret;
    // A key that may administer the runtime, beside reading and writing.
    bool admin{false};
};

// The keys of `text`; false with `why` naming the first line that is no key, a secret shorter than `min_secret` too.
bool parse_service_keys(std::string_view text, size_t min_secret, std::vector<service_key>& out, std::string& why);

}   // namespace socketley
