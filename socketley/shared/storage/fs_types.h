#pragma once
// The file layer of a storage's buckets: what it answers, in one vocabulary every file protocol maps to its own.
#include <cstdint>

namespace socketley::fs
{

enum class fs_err : uint8_t
{
    ok,
    not_found,
    exists,
    not_dir,
    is_dir,
    not_empty,
    access,
    // An open of another client's refuses this one (a share mode, a WebDAV lock taken as one).
    sharing,
    // A lock another client holds covers what this one would change, and its token was not given.
    lock_conflict,
    name_invalid,
    too_long,
    no_space,
    quota,
    // A handle, a token or an id that names nothing any more.
    stale,
    busy,
    io,
    not_supported,
    read_only,
    virus,
    conflict,
    cross_share,
    // A condition the client set (WebDAV's If, an ETag) does not hold.
    precondition,
    // An unlock of a byte range the open did not lock as it names it.
    not_locked,
    // Another client's lease is being broken, and the open asks again once the break is acknowledged.
    breaking,
    // A lease key the client holds on another file.
    lease_elsewhere,
    // Bytes past the largest object the store keeps.
    too_large,
    // The file is to be removed once its last open closes, and opens no more (MS-FSA 2.1.5.1: STATUS_DELETE_PENDING).
    delete_pending,
    // An open of the same application instance by another client, of a version not older, stays (MS-SMB2 3.3.5.9.15:
    // STATUS_FILE_FORCED_CLOSED).
    forced_closed,
};
inline constexpr fs_err fs_err_last = fs_err::forced_closed;

// The status a WebDAV or HTTP client is answered for each, share_P76 8.2.8.
inline int http_status(fs_err e)
{
    switch (e)
    {
        case fs_err::ok:            return 200;
        case fs_err::not_found:     return 404;
        case fs_err::exists:        return 412;
        case fs_err::not_dir:
        case fs_err::is_dir:
        case fs_err::not_empty:
        case fs_err::conflict:      return 409;
        case fs_err::access:
        case fs_err::read_only:
        case fs_err::virus:         return 403;
        case fs_err::sharing:
        case fs_err::lock_conflict: return 423;
        case fs_err::name_invalid:
        case fs_err::too_long:      return 400;
        case fs_err::no_space:
        case fs_err::quota:         return 507;
        case fs_err::stale:         return 410;
        case fs_err::busy:          return 503;
        case fs_err::not_supported: return 501;
        case fs_err::cross_share:   return 502;
        case fs_err::precondition:  return 412;
        case fs_err::not_locked:    return 409;
        case fs_err::breaking:      return 503;
        case fs_err::lease_elsewhere: return 409;
        case fs_err::too_large:       return 413;
        case fs_err::delete_pending:  return 404;
        case fs_err::forced_closed:   return 409;
        case fs_err::io:            return 500;
    }
    return 500;
}

inline const char* name_of(fs_err e)
{
    switch (e)
    {
        case fs_err::ok:            return "ok";
        case fs_err::not_found:     return "not_found";
        case fs_err::exists:        return "exists";
        case fs_err::not_dir:       return "not_dir";
        case fs_err::is_dir:        return "is_dir";
        case fs_err::not_empty:     return "not_empty";
        case fs_err::access:        return "access";
        case fs_err::sharing:       return "sharing";
        case fs_err::lock_conflict: return "lock_conflict";
        case fs_err::name_invalid:  return "name_invalid";
        case fs_err::too_long:      return "too_long";
        case fs_err::no_space:      return "no_space";
        case fs_err::quota:         return "quota";
        case fs_err::stale:         return "stale";
        case fs_err::busy:          return "busy";
        case fs_err::io:            return "io";
        case fs_err::not_supported: return "not_supported";
        case fs_err::read_only:     return "read_only";
        case fs_err::virus:         return "virus";
        case fs_err::conflict:      return "conflict";
        case fs_err::cross_share:   return "cross_share";
        case fs_err::precondition:  return "precondition";
        case fs_err::not_locked:    return "not_locked";
        case fs_err::breaking:      return "breaking";
        case fs_err::lease_elsewhere: return "lease_elsewhere";
        case fs_err::too_large:       return "too_large";
        case fs_err::delete_pending:  return "delete_pending";
        case fs_err::forced_closed:   return "forced_closed";
    }
    return "io";
}

// A change to a key, as a watcher of a folder it is below is told of it.
// attributes: a file's times, attributes or modify time set (its header), its bytes as they were.
// touched: attributes count as changed though none was set (the handle that renamed a file closed), which a watch of
// attributes alone hears of -- not one of the last write or the creation time, which `attributes` reaches too.
enum class change_action : uint8_t { added = 1, removed = 2, modified = 3, renamed = 4, attributes = 5, touched = 6 };
struct key_change
{
    change_action action{change_action::modified};
    std::string   key;
    // A rename's: the key it had.
    std::string   old_key;
};

}   // namespace socketley::fs
