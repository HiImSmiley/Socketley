// Fuzz target: the names every file protocol turns into keys (shared/storage/fs_names): check_name, path_to_key with
// either separator and a share's prefix, the Services-for-Macintosh mapping both ways, and the wildcards a listing is
// asked with. The input's first byte chooses the separator, the folder flag and a prefix; the rest is split at the
// first NUL into a path and a pattern.
//
// Properties checked, beyond "did it crash":
//   * a key path_to_key gives begins with the prefix, has no empty, "." or ".." name and no NUL, fits 1024 bytes, and
//     is given again from itself (made NFC once, it stays so);
//   * a name check_name takes that windows_name can give comes back from windows_path as itself;
//   * a name windows_name gives holds none of the characters Windows keeps out of names;
//   * every name matches "*" and itself, and dos_match ends for any pattern.

#include "fuzz_common.h"
#include "shared/storage/fs_names.h"

#include <cstring>
#include <string>
#include <string_view>

using namespace socketley;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 8192)
        return 0;
    const char sep = (data[0] & 1) ? '\\' : '/';
    const bool folder = data[0] & 2;
    static constexpr std::string_view prefixes[] = {"", "scans/", "team/docs/", "\xc3\xa9t\xc3\xa9/"};
    const std::string_view prefix = prefixes[(data[0] >> 2) & 3];
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    const size_t nul = rest.find('\0');
    const std::string_view path = rest.substr(0, nul);
    const std::string_view pattern = nul == std::string_view::npos ? std::string_view{} : rest.substr(nul + 1);

    std::string key;
    if (fs::path_to_key(path, sep, prefix, folder, key) == fs::fs_err::ok)
    {
        FUZZ_CHECK(key.starts_with(prefix), "a key outside its share's prefix");
        FUZZ_CHECK(key.size() <= 1024 && key.find('\0') == std::string::npos, "a key too long or with a NUL");
        const std::string_view own(std::string_view(key).substr(prefix.size()));
        for (size_t at = 0; at < own.size();)
        {
            const size_t slash = own.find('/', at);
            const std::string_view name = own.substr(at, slash == std::string_view::npos ? std::string_view::npos : slash - at);
            if (slash == std::string_view::npos && name.empty())
                break;
            FUZZ_CHECK(!name.empty() && name != "." && name != "..", "a key with an empty, . or .. name");
            if (slash == std::string_view::npos)
                break;
            at = slash + 1;
        }
        std::string again;
        std::string_view inner = own;
        if (folder && inner.ends_with('/'))
            inner.remove_suffix(1);
        FUZZ_CHECK(fs::path_to_key(inner, '/', prefix, folder, again) == fs::fs_err::ok && again == key,
                   "a key that is not given again from itself");
    }

    if (fs::check_name(path) == fs::fs_err::ok)
    {
        const std::string win = fs::windows_name(path);
        if (!win.empty())
        {
            FUZZ_CHECK(win.find_first_of("\\/:*?\"<>|") == std::string::npos, "a Windows name with a character Windows keeps out");
            std::string back;
            FUZZ_CHECK(fs::windows_path(win, back) == fs::fs_err::ok && back == path,
                       "a name the SFM mapping does not give back");
        }
        FUZZ_CHECK(fs::dos_match("*", path), "a name \"*\" does not match");
        FUZZ_CHECK(fs::dos_match(path, path, true) || path.find_first_of("*?<>\"") != std::string_view::npos,
                   "a name that does not match itself");
    }
    if (pattern.size() <= 256)
        (void)fs::dos_match(pattern, path.substr(0, 256));
    return 0;
}
