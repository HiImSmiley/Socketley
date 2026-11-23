#pragma once
// A tiered partition's manifest.json (stream_tier.h): the segments its bucket holds, written by the leader and read
// back by followers and by `tier restore` -- from a bucket, so read as untrusted text.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::stream
{

struct remote_segment
{
    int64_t base{0}, last{0};
    int32_t epoch{0};
    uint64_t size{0};
    int64_t max_ts{-1};
    // The objects' common name, without the extension.
    std::string name;
};

struct tier_manifest
{
    std::string topic, topic_id;
    int32_t partition{0};
    std::vector<remote_segment> segments;
};
std::string manifest_json(const tier_manifest& m);
bool parse_manifest(std::string_view text, tier_manifest& m);

}   // namespace socketley::stream
