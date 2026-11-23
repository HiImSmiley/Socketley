#pragma once
// The sources of a stream's mirrors (stream_mirror.h): --replicate's list and the --replicate-key file of how to sign
// in to each, read here apart from the mirror so a fuzzer can read them.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "stream_kafka_client.h"

namespace socketley::stream
{

struct mirror_source
{
    std::string name, host;
    uint16_t port{0};
    kafka_client_auth auth;
    bool tls{false};
    std::string ca;
};

// The sources --replicate and --replicate-key name; false with `why`, which never holds a password.
bool parse_mirror_sources(std::string_view list, std::string_view key_file, std::vector<mirror_source>& out,
                          std::string& why);
// The --replicate-key file's text applied to the sources `out` holds.
bool parse_mirror_keys(std::string_view text, std::vector<mirror_source>& out, std::string& why);

}   // namespace socketley::stream
