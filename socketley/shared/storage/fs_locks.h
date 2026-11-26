#pragma once
// Write locks on a storage's files and folders, as WebDAV (RFC 4918) takes them: a token for a client that holds an
// exclusive or a shared lock on a file, or on a folder at depth 0 or to the bottom, until it times out or is given up.
//
// A lock covers its root, and with depth infinity everything under a folder root; a change to what a lock covers is
// made only by its principal and with its token. A change that adds a name to a folder or takes one from it changes
// the folder too, so its depth-0 lock counts. The table is plain memory, the same on every shard of a runtime: one
// shard decides each lock and tells the others before it answers, and the encoding below is what it tells them.
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "fs_types.h"

namespace socketley::fs
{

enum class lock_scope : uint8_t { exclusive, shared };

struct lock_entry
{
    // "opaquelocktoken:" and 32 hex digits.
    std::string token;
    std::string bucket;
    // A key, or a folder's key ending in '/', empty for the bucket itself.
    std::string root;
    bool        infinite{false};
    lock_scope  scope{lock_scope::exclusive};
    // The client's <D:owner> as it sent it, given back in lockdiscovery.
    std::string owner;
    std::string principal;
    uint32_t    timeout_s{0};
    int64_t     expires_ms{0};

    bool operator==(const lock_entry&) const = default;
};

// Whether a lock rooted at `root` covers `path`, at depth infinity when `infinite`.
bool lock_covers(std::string_view root, bool infinite, std::string_view path);
// The folder `path` is named in: "a/b/" for "a/b/c" and for "a/b/c/", empty for a name at the bucket's top.
std::string_view parent_folder(std::string_view path);

// One condition of an If header (RFC 4918 10.4): a state token or an [ETag], perhaps negated.
struct if_condition
{
    bool        negated{false};
    bool        etag{false};
    std::string value;
};
// One list, for the resource its tag names or for the request's own when it has none.
struct if_list
{
    std::string               resource;
    std::vector<if_condition> conditions;
};
struct if_header
{
    std::vector<if_list> lists;
    // False when the header does not parse, which is answered 400.
    bool                 ok{true};
};
if_header parse_if(std::string_view text);
// Every state token the header names, which is what RFC 4918 calls submitted.
std::vector<std::string> submitted_tokens(const if_header& h);

class lock_table
{
public:
    static constexpr uint32_t default_timeout_s = 600;
    // Longer is asked for (Windows asks Infinite), and a client refreshes before this runs out.
    static constexpr uint32_t max_timeout_s     = 3600;
    static constexpr size_t   max_locks         = 65536;
    // What one principal may hold of them, and the bytes of every lock's owner together: whoever may lock one file
    // could take them all, and each shard keeps the table.
    static constexpr size_t   max_locks_each    = 1024;
    static constexpr size_t   max_owner_bytes   = 16u << 20;

    // A new lock, `out` its entry: lock_conflict when a lock it overlaps is exclusive or it is and any is, busy past
    // max_locks, the principal's max_locks_each or max_owner_bytes, io when no random token could be had.
    fs_err lock(std::string_view bucket, std::string_view root, bool infinite, lock_scope scope, uint32_t timeout_s,
                std::string owner, std::string principal, int64_t now_ms, lock_entry& out);
    // A live lock's new timeout, given back to its principal alone.
    fs_err refresh(std::string_view token, std::string_view principal, uint32_t timeout_s, int64_t now_ms,
                   lock_entry& out);
    // Gives up `token`, which must be a live lock of `principal` that covers `path`.
    fs_err unlock(std::string_view bucket, std::string_view path, std::string_view token, std::string_view principal,
                  int64_t now_ms);
    // Whether `principal`, giving `tokens`, may change `path`: with `tree`, a folder and everything under it, and
    // with `binding`, also the name of `path` in its folder. lock_conflict names the root of a lock in the way.
    fs_err may_change(std::string_view bucket, std::string_view path, bool tree, bool binding,
                      const std::vector<std::string>& tokens, std::string_view principal, int64_t now_ms,
                      std::string* in_the_way = nullptr) const;
    // Every live lock that covers `path`.
    std::vector<lock_entry> locks_on(std::string_view bucket, std::string_view path, int64_t now_ms) const;
    // Whether `token` is a live lock that covers `path`, which an If header's token condition asks.
    bool covers(std::string_view token, std::string_view bucket, std::string_view path, int64_t now_ms) const;
    // The locks rooted at `path`, or with `tree` at or under it, which go when what they lock is removed or moved;
    // the tokens it dropped.
    std::vector<std::string> drop(std::string_view bucket, std::string_view path, bool tree);
    void drop_bucket(std::string_view bucket);
    void sweep(int64_t now_ms);

    // A lock another shard decided, put in or replaced; and one it gave up.
    void apply(const lock_entry& e);
    void forget(std::string_view token);
    std::vector<lock_entry> all(int64_t now_ms) const;
    // The live locks whose tokens come after `after`, in the tokens' order, as many as fit `room` bytes encoded and
    // one at least; `more` when others follow, which the last one's token asks for.
    std::vector<lock_entry> page(std::string_view after, size_t room, int64_t now_ms, bool& more) const;
    // The lock of `token`, live or not; null for none.
    const lock_entry* find(std::string_view token) const
    {
        const auto it = m_by_token.find(std::string(token));
        return it == m_by_token.end() ? nullptr : &it->second;
    }
    size_t size() const { return m_by_token.size(); }

private:
    // Each lock by its token, and its token under bucket '\0' root, in order so a folder's locks are one range.
    std::unordered_map<std::string, lock_entry> m_by_token;
    std::multimap<std::string, std::string>     m_by_root;
    // How many each principal holds, and the bytes of all their owners, kept where a lock is put in and taken out.
    std::unordered_map<std::string, size_t>     m_held_by;
    size_t                                      m_owner_bytes{0};

    static std::string root_key(std::string_view bucket, std::string_view root);
    void erase(const std::string& token);
    // The live locks rooted at `root` exactly.
    void rooted_at(std::string_view bucket, std::string_view root, int64_t now_ms,
                   std::vector<const lock_entry*>& out) const;
    // The live locks that cover `path`, and with `tree` every one rooted under it as well.
    void touching(std::string_view bucket, std::string_view path, bool tree, int64_t now_ms,
                  std::vector<const lock_entry*>& out) const;
};

// A lock as one shard tells another of it.
std::string encode_lock(const lock_entry& e);
bool        decode_lock(std::string_view in, lock_entry& out);

}   // namespace socketley::fs
