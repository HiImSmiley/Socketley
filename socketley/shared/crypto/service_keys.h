#pragma once
// A --keys file: `name secret [admin]` a line, a '#' that begins a word starting a comment, as mcp, db, metrics
// and the stream read it.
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

// The keys of `text`; false with `why` naming the first line that is no key, a secret shorter than `min_secret`, or a
// name given twice (`line N: ...`).
bool parse_service_keys(std::string_view text, size_t min_secret, std::vector<service_key>& out, std::string& why);

// The key whose secret is `secret`, compared in constant time against every key so the time says nothing of how near a
// guess came; null for none.
const service_key* find_key_by_secret(const std::vector<service_key>& keys, std::string_view secret);
// The key named `name` whose secret is `secret` (HTTP Basic's pair), the secret compared in constant time; null for
// none.
const service_key* find_key(const std::vector<service_key>& keys, std::string_view name, std::string_view secret);

}   // namespace socketley
