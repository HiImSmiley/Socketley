#include "fs_locks.h"

#include <algorithm>

#include "../util/byte_codec.h"
#include "../util/random_id.h"

namespace socketley::fs
{

namespace
{

bool is_folder(std::string_view root)
{
    return root.empty() || root.back() == '/';
}

bool live(const lock_entry& e, int64_t now_ms)
{
    return e.expires_ms > now_ms;
}

bool satisfied(const lock_entry& e, const std::vector<std::string>& tokens, std::string_view principal)
{
    return e.principal == principal && std::find(tokens.begin(), tokens.end(), e.token) != tokens.end();
}

uint32_t clamp_timeout(uint32_t t)
{
    return t == 0 ? lock_table::default_timeout_s : std::min(t, lock_table::max_timeout_s);
}

}   // namespace

bool lock_covers(std::string_view root, bool infinite, std::string_view path)
{
    return root == path || (infinite && is_folder(root) && path.starts_with(root));
}

std::string_view parent_folder(std::string_view path)
{
    if (!path.empty() && path.back() == '/')
        path.remove_suffix(1);
    const size_t slash = path.rfind('/');
    return slash == std::string_view::npos ? std::string_view{} : path.substr(0, slash + 1);
}

std::string lock_table::root_key(std::string_view bucket, std::string_view root)
{
    std::string k;
    k.reserve(bucket.size() + 1 + root.size());
    k.append(bucket);
    k.push_back('\0');
    k.append(root);
    return k;
}

void lock_table::rooted_at(std::string_view bucket, std::string_view root, int64_t now_ms,
                           std::vector<const lock_entry*>& out) const
{
    const auto [lo, hi] = m_by_root.equal_range(root_key(bucket, root));
    for (auto it = lo; it != hi; ++it)
        if (const auto e = m_by_token.find(it->second); e != m_by_token.end() && live(e->second, now_ms))
            out.push_back(&e->second);
}

void lock_table::touching(std::string_view bucket, std::string_view path, bool tree, int64_t now_ms,
                          std::vector<const lock_entry*>& out) const
{
    // Each folder above it, the bucket's top first, whose lock reaches it at depth infinity.
    for (size_t at = 0;; ++at)
    {
        const size_t slash = path.find('/', at);
        const std::string_view above = path.substr(0, at);
        if (above != path)
        {
            std::vector<const lock_entry*> here;
            rooted_at(bucket, above, now_ms, here);
            for (const lock_entry* e : here)
                if (e->infinite)
                    out.push_back(e);
        }
        if (slash == std::string_view::npos || slash + 1 >= path.size())
            break;
        at = slash;
    }
    rooted_at(bucket, path, now_ms, out);
    if (!tree || !is_folder(path))
        return;
    const std::string from = root_key(bucket, path);
    for (auto it = m_by_root.upper_bound(from); it != m_by_root.end() && it->first.starts_with(from); ++it)
        if (const auto e = m_by_token.find(it->second); e != m_by_token.end() && live(e->second, now_ms))
            out.push_back(&e->second);
}

fs_err lock_table::lock(std::string_view bucket, std::string_view root, bool infinite, lock_scope scope,
                        uint32_t timeout_s, std::string owner, std::string principal, int64_t now_ms, lock_entry& out)
{
    infinite = infinite && is_folder(root);
    std::vector<const lock_entry*> near;
    touching(bucket, root, infinite, now_ms, near);
    for (const lock_entry* e : near)
        if (scope == lock_scope::exclusive || e->scope == lock_scope::exclusive)
            return fs_err::lock_conflict;
    const auto mine = m_held_by.find(principal);
    if (m_by_token.size() >= max_locks || (mine != m_held_by.end() && mine->second >= max_locks_each) ||
        m_owner_bytes + owner.size() > max_owner_bytes)
        return fs_err::busy;
    const std::string id = random_hex(16);
    if (id.empty())
        return fs_err::io;
    lock_entry e;
    e.token      = "opaquelocktoken:" + id;
    e.bucket     = std::string(bucket);
    e.root       = std::string(root);
    e.infinite   = infinite;
    e.scope      = scope;
    e.owner      = std::move(owner);
    e.principal  = std::move(principal);
    e.timeout_s  = clamp_timeout(timeout_s);
    e.expires_ms = now_ms + static_cast<int64_t>(e.timeout_s) * 1000;
    apply(e);
    out = std::move(e);
    return fs_err::ok;
}

fs_err lock_table::refresh(std::string_view token, std::string_view principal, uint32_t timeout_s, int64_t now_ms,
                           lock_entry& out)
{
    const auto it = m_by_token.find(std::string(token));
    if (it == m_by_token.end() || !live(it->second, now_ms))
        return fs_err::precondition;
    if (it->second.principal != principal)
        return fs_err::access;
    it->second.timeout_s  = clamp_timeout(timeout_s);
    it->second.expires_ms = now_ms + static_cast<int64_t>(it->second.timeout_s) * 1000;
    out = it->second;
    return fs_err::ok;
}

fs_err lock_table::unlock(std::string_view bucket, std::string_view path, std::string_view token,
                          std::string_view principal, int64_t now_ms)
{
    const auto it = m_by_token.find(std::string(token));
    if (it == m_by_token.end() || !live(it->second, now_ms) || it->second.bucket != bucket ||
        !lock_covers(it->second.root, it->second.infinite, path))
        return fs_err::conflict;
    if (it->second.principal != principal)
        return fs_err::access;
    erase(it->first);
    return fs_err::ok;
}

fs_err lock_table::may_change(std::string_view bucket, std::string_view path, bool tree, bool binding,
                              const std::vector<std::string>& tokens, std::string_view principal, int64_t now_ms,
                              std::string* in_the_way) const
{
    if (m_by_token.empty())
        return fs_err::ok;
    std::vector<const lock_entry*> near;
    touching(bucket, path, tree, now_ms, near);
    // A name added to or taken from a folder changes the folder, which its depth-0 lock keeps.
    if (binding && !path.empty())
    {
        std::vector<const lock_entry*> folder;
        rooted_at(bucket, parent_folder(path), now_ms, folder);
        for (const lock_entry* e : folder)
            if (!e->infinite)
                near.push_back(e);
    }
    // Every exclusive lock in the way must be the requester's, and of the shared ones in the way, one.
    const lock_entry* exclusive = nullptr;
    const lock_entry* shared    = nullptr;
    bool shared_held = false;
    for (const lock_entry* e : near)
    {
        const bool held = satisfied(*e, tokens, principal);
        if (e->scope == lock_scope::exclusive && !held)
            exclusive = e;
        else if (e->scope == lock_scope::shared)
        {
            shared      = shared ? shared : e;
            shared_held = shared_held || held;
        }
    }
    const lock_entry* blocking = exclusive ? exclusive : shared && !shared_held ? shared : nullptr;
    if (!blocking)
        return fs_err::ok;
    if (in_the_way)
        *in_the_way = blocking->root;
    return fs_err::lock_conflict;
}

std::vector<lock_entry> lock_table::locks_on(std::string_view bucket, std::string_view path, int64_t now_ms) const
{
    std::vector<const lock_entry*> near;
    touching(bucket, path, false, now_ms, near);
    std::vector<lock_entry> out;
    out.reserve(near.size());
    for (const lock_entry* e : near)
        out.push_back(*e);
    return out;
}

bool lock_table::covers(std::string_view token, std::string_view bucket, std::string_view path, int64_t now_ms) const
{
    const auto it = m_by_token.find(std::string(token));
    return it != m_by_token.end() && live(it->second, now_ms) && it->second.bucket == bucket &&
           lock_covers(it->second.root, it->second.infinite, path);
}

std::vector<std::string> lock_table::drop(std::string_view bucket, std::string_view path, bool tree)
{
    std::vector<std::string> gone;
    const std::string from = root_key(bucket, path);
    for (auto it = m_by_root.lower_bound(from);
         it != m_by_root.end() && (it->first == from || (tree && is_folder(path) && it->first.starts_with(from))); ++it)
        gone.push_back(it->second);
    for (const std::string& t : gone)
        erase(t);
    return gone;
}

void lock_table::drop_bucket(std::string_view bucket)
{
    drop(bucket, {}, true);
}

void lock_table::sweep(int64_t now_ms)
{
    std::vector<std::string> gone;
    for (const auto& [t, e] : m_by_token)
        if (!live(e, now_ms))
            gone.push_back(t);
    for (const std::string& t : gone)
        erase(t);
}

void lock_table::apply(const lock_entry& e)
{
    erase(e.token);
    m_by_token.emplace(e.token, e);
    m_by_root.emplace(root_key(e.bucket, e.root), e.token);
    ++m_held_by[e.principal];
    m_owner_bytes += e.owner.size();
}

void lock_table::forget(std::string_view token)
{
    erase(std::string(token));
}

std::vector<lock_entry> lock_table::all(int64_t now_ms) const
{
    std::vector<lock_entry> out;
    for (const auto& [t, e] : m_by_token)
        if (live(e, now_ms))
            out.push_back(e);
    return out;
}

std::vector<lock_entry> lock_table::page(std::string_view after, size_t room, int64_t now_ms, bool& more) const
{
    std::vector<const lock_entry*> rest;
    for (const auto& [t, e] : m_by_token)
        if (t > after && live(e, now_ms))
            rest.push_back(&e);
    std::sort(rest.begin(), rest.end(), [](const lock_entry* a, const lock_entry* b) { return a->token < b->token; });
    std::vector<lock_entry> out;
    size_t bytes = 0;
    more = false;
    for (const lock_entry* e : rest)
    {
        // What encode_lock makes of it, near enough: its strings, their lengths and the fixed fields.
        const size_t one = e->token.size() + e->bucket.size() + e->root.size() + e->owner.size() + e->principal.size() + 64;
        if (!out.empty() && bytes + one > room)
        {
            more = true;
            break;
        }
        bytes += one;
        out.push_back(*e);
    }
    return out;
}

void lock_table::erase(const std::string& token)
{
    const auto it = m_by_token.find(token);
    if (it == m_by_token.end())
        return;
    const auto [lo, hi] = m_by_root.equal_range(root_key(it->second.bucket, it->second.root));
    for (auto r = lo; r != hi; ++r)
        if (r->second == token)
        {
            m_by_root.erase(r);
            break;
        }
    if (const auto held = m_held_by.find(it->second.principal); held != m_held_by.end() && --held->second == 0)
        m_held_by.erase(held);
    m_owner_bytes -= it->second.owner.size();
    m_by_token.erase(it);
}

if_header parse_if(std::string_view s)
{
    if_header h;
    size_t i = 0;
    const auto ws = [&]() { while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i; };
    // The text up to `close`, after the opening character at `i`.
    const auto upto = [&](char close, std::string& out)
    {
        const size_t end = s.find(close, i + 1);
        if (end == std::string_view::npos)
            return false;
        out.assign(s.substr(i + 1, end - i - 1));
        i = end + 1;
        return true;
    };
    std::string tag;
    bool tagged = false, untagged = false;
    for (ws(); i < s.size(); ws())
    {
        if (s[i] == '<')
        {
            if (untagged || !upto('>', tag) || tag.empty())
            {
                h.ok = false;
                return h;
            }
            tagged = true;
            continue;
        }
        if (s[i] != '(' || (tagged && tag.empty()))
        {
            h.ok = false;
            return h;
        }
        untagged = !tagged;
        ++i;
        if_list l;
        l.resource = tag;
        for (ws(); i < s.size() && s[i] != ')'; ws())
        {
            if_condition c;
            if (s.size() - i >= 3 && (s[i] == 'N' || s[i] == 'n') && (s[i + 1] == 'o' || s[i + 1] == 'O') &&
                (s[i + 2] == 't' || s[i + 2] == 'T'))
            {
                c.negated = true;
                i += 3;
                ws();
            }
            c.etag = i < s.size() && s[i] == '[';
            if (i >= s.size() || (s[i] != '<' && !c.etag) || !upto(c.etag ? ']' : '>', c.value))
            {
                h.ok = false;
                return h;
            }
            l.conditions.push_back(std::move(c));
        }
        if (i >= s.size() || l.conditions.empty())
        {
            h.ok = false;
            return h;
        }
        ++i;
        h.lists.push_back(std::move(l));
    }
    h.ok = !h.lists.empty();
    return h;
}

std::vector<std::string> submitted_tokens(const if_header& h)
{
    std::vector<std::string> out;
    for (const if_list& l : h.lists)
        for (const if_condition& c : l.conditions)
            if (!c.etag && std::find(out.begin(), out.end(), c.value) == out.end())
                out.push_back(c.value);
    return out;
}

std::string encode_lock(const lock_entry& e)
{
    bytes::writer w;
    w.bytes(e.token);
    w.bytes(e.bucket);
    w.bytes(e.root);
    w.flag(e.infinite);
    w.u8(static_cast<uint8_t>(e.scope));
    w.bytes(e.owner);
    w.bytes(e.principal);
    w.u32(e.timeout_s);
    w.u64(static_cast<uint64_t>(e.expires_ms));
    return w.take();
}

bool decode_lock(std::string_view in, lock_entry& out)
{
    bytes::reader r(in);
    uint8_t scope = 0;
    uint64_t expires = 0;
    if (!r.bytes(out.token, 64) || !r.bytes(out.bucket, 255) || !r.bytes(out.root, 1024) || !r.flag(out.infinite) ||
        !r.u8(scope) || scope > static_cast<uint8_t>(lock_scope::shared) || !r.bytes(out.owner, 8192) ||
        !r.bytes(out.principal, 1024) || !r.u32(out.timeout_s) || !r.u64(expires) || r.left() != 0 ||
        !out.token.starts_with("opaquelocktoken:"))
        return false;
    out.scope      = static_cast<lock_scope>(scope);
    out.expires_ms = static_cast<int64_t>(expires);
    return true;
}

}   // namespace socketley::fs
