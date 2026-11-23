#pragma once
// The file layer's audit (share_P76 6.9, fs_audit): what a client did that a person may later ask about -- a sign-in
// and one refused, a sign-out, a refusal, a file made, written, renamed, removed or its attributes set, a file opened
// to read (`audit = all`), what clamd found -- as one JSON line each, appended to a ring of files per shard,
// `<dir>/.fs/audit.<shard>` and the `.1` before it, each at most ring_bytes, and sent on to the share file's
// audit_targets and the bucket's server access log.
#include <cstdint>
#include <string>
#include <string_view>

#include "fs_session.h"

namespace socketley::fs
{

struct audit_record
{
    int64_t     ms{0};
    // signin, signin_refused, signout, refused, create, write, attributes, read, remove, rename, virus, unscanned,
    // worm_refused.
    std::string action;
    std::string share;
    std::string bucket;
    std::string key;
    // A rename's new key.
    std::string to;
    // What it came to: "ok" or the error's name.
    std::string result{"ok"};
    // What clamd named, what a refusal refused.
    std::string detail;
};

// The JSON of `r` by `w` without the line's end, as an event to a notify target.
std::string audit_json(const who& w, const audit_record& r);

// The JSON line of `r` by `w`, ending in '\n'.
std::string audit_line(const who& w, const audit_record& r);

// Appends `line` to `path`, which becomes `path`.1 (the one before it dropped) once it would pass `ring_bytes`;
// false when the file cannot be written. Blocking: called on a thread for blocking calls, never on a loop.
inline constexpr uint64_t audit_ring_bytes = 4ull << 20;
bool audit_append(const std::string& path, std::string_view line, uint64_t ring_bytes = audit_ring_bytes);

}   // namespace socketley::fs
