#pragma once
// UUIDs as RFC 9562 has them: version 4 from the system's random bytes, the 8-4-4-4-12 text, and the form Kafka
// prints topic ids and cluster ids in (URL-safe base64 of the 16 bytes, unpadded, 22 characters).
#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::uuid
{

using bytes = std::array<uint8_t, 16>;

// A version-4 UUID (its version and variant bits set); never all zeros.
bytes v4();
// As Kafka's Uuid.randomUuid: version 4, never its two reserved ids (all zeros, and one), and never one whose base64
// begins with '-', which a command line would read as a flag.
bytes kafka_random();

std::string text(const bytes& u);                    // "0f1e2d3c-…", lower case
bool parse(std::string_view s, bytes& out);          // the text form, either case
std::string base64url(const bytes& u);               // 22 characters
bool parse_base64url(std::string_view s, bytes& out);

}   // namespace socketley::uuid
