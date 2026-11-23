#pragma once
// The paths an SFTP or SCP client names, as the drive has them: `/` holds the user's shares as folders, and under a
// share its keys; ".", ".." and repeated slashes are taken as a shell takes them, and nothing climbs above `/`.
#include <string>
#include <string_view>
#include <vector>

#include "../../../shared/storage/fs_backing.h"
#include "../../../shared/storage/fs_names.h"

namespace socketley::storage::sftp
{

struct target
{
    bool root{false};
    bool share_root{false};
    fs::share share;
    std::string key;
    std::string path;
};

// `path` absolute and without "." or "..": "/" or "/a/b".
inline std::string normalize_path(std::string_view path)
{
    std::vector<std::string_view> parts;
    while (!path.empty())
    {
        const size_t slash = path.find('/');
        const std::string_view one = path.substr(0, slash);
        if (one == "..")
        {
            if (!parts.empty())
                parts.pop_back();
        }
        else if (!one.empty() && one != ".")
            parts.push_back(one);
        if (slash == std::string_view::npos)
            break;
        path.remove_prefix(slash + 1);
    }
    std::string out;
    for (const std::string_view p : parts)
        (out += '/') += p;
    return out.empty() ? "/" : out;
}

// The share and key a path names; false for a share this user does not see, or a name no key can be.
inline bool resolve_path(fs::backing& store, const fs::who& who, std::string_view path, target& t, bool folder = false)
{
    t = {};
    t.path = normalize_path(path);
    if (t.path == "/")
    {
        t.root = true;
        return true;
    }
    const std::string_view rest_all = std::string_view(t.path).substr(1);
    const size_t slash = rest_all.find('/');
    const std::string_view name = rest_all.substr(0, slash);
    bool found = false;
    for (fs::share& s : store.shares(who))
        if (s.name == name)
        {
            t.share = std::move(s);
            found = true;
            break;
        }
    if (!found)
        return false;
    if (slash == std::string_view::npos)
    {
        t.share_root = true;
        t.key = t.share.prefix;
        return true;
    }
    return fs::path_to_key(rest_all.substr(slash + 1), '/', t.share.prefix, folder, t.key) == fs::fs_err::ok;
}

}   // namespace socketley::storage::sftp
