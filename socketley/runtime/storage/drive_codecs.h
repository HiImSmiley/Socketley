#pragma once
// The codecs of what a network drive's client hands the storage whole, declared here for their fuzz target
// (test/fuzz/fuzz_storage_parsers.cpp): WebDAV's AppleDouble bodies and the dead properties kept beside a file
// (storage_dav.cpp), and a storage_rpc changes_since token (storage_rpc_drive.cpp).
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace socketley::storage
{

// An AppleDouble file (RFC 1740, version 2, as macOS writes `._` files): the Finder's 32 bytes, the extended
// attributes macOS packs behind them in the same entry, and the resource fork.
struct apple_double
{
    std::string finder;
    std::string attrs;
    std::string resource;
};
bool parse_apple_double(std::string_view b, apple_double& out);
std::string build_apple_double(const apple_double& a);

// Dead properties as the stream dav:props keeps them: namespace, name and text of each.
struct dead_prop
{
    std::string ns, name, value;
};
std::string encode_dead(const std::vector<dead_prop>& props);
std::vector<dead_prop> decode_dead(std::string_view in);

// A changes_since token: each shard's start and the number of its last change answered, in shard order.
bool parse_changes_token(std::string_view token, std::vector<std::pair<uint64_t, uint64_t>>& out);

}   // namespace socketley::storage
