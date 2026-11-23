#pragma once
// Where a runtime keeps its objects (S18): one `--storage` grammar for every runtime that is a storage's client — sync,
// mail, the stream's tiered storage, metrics archives — and one credentials file they all read.
//
//   name                   a storage runtime of this daemon (its default bucket where the client has one)
//   name/bucket            a bucket of it
//   host:port/bucket       a storage elsewhere, over http
//   https://host[:port]/bucket
//
// The credentials file: `key = value` lines (access_key, secret_key, session_token, region; '#' a comment), or the
// storage runtime's own `--credentials` form, a `[user]` line and `ACCESS_KEY:SECRET` lines, of which the first is
// used, so one file serves a storage and the clients that sign in to it. It must be the caller's alone (mode 600).
#include <string>
#include <string_view>
#include <vector>

namespace socketley::storage
{

struct storage_target
{
    // As it was written.
    std::string name;
    // The runtime's name, empty when the target is an address.
    std::string runtime;
    // `http://host:port` or `https://host[:port]`, empty when the target names a runtime.
    std::string url;
    // Empty only where the bucket may be left out.
    std::string bucket;
};

// False with `why` (an example included) for a target of none of the forms, a bucket that is no bucket name, or (with
// `bucket_required`) none; `runtime_only` refuses an address.
bool parse_storage_target(std::string_view entry, storage_target& out, std::string& why, bool bucket_required = true,
                          bool runtime_only = false);
// A comma-separated list of targets, each trimmed, the empty ones dropped.
std::vector<std::string> split_storage_targets(std::string_view list);

struct storage_credentials
{
    std::string access_key;
    std::string secret;
    std::string session_token;
    std::string region{"us-east-1"};
};

// The file at `path`, read through one descriptor that is checked to be a regular file nobody else may read.
bool read_storage_credentials(const std::string& path, storage_credentials& out, std::string& why);
// The text alone, for a test or a fuzzer.
bool parse_storage_credentials(std::string_view text, storage_credentials& out);

}   // namespace socketley::storage
