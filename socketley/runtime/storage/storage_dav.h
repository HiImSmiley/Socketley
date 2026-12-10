#pragma once
// What the WebDAV drive's files share: how a path under /~dav/ names a bucket and a key, and back.
#include <cstdint>
#include <string>
#include <vector>
#include <string_view>

namespace socketley::storage
{

inline constexpr std::string_view multistatus_head =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">";

// A share of the share file as WebDAV serves it: /~dav/<name>/ is the folder `prefix` of `bucket`.
struct dav_view
{
    std::string name, bucket, prefix;
    // The path the view's hrefs begin with: /~dav/, or a Nextcloud client's /remote.php/dav/files/<user>/.
    std::string root{"/~dav/"};
    bool        read_only{false};
    // What it grants the request's user (fs::grant_*).
    uint8_t     grants{0};
    // The share file's veto, extensions_denied and worm, which a WebDAV change is held to as a drive's is.
    std::vector<std::string> veto{}, denied_ext{};
    int64_t     worm_ms{0};
    bool guards() const { return !veto.empty() || !denied_ext.empty() || worm_ms > 0; }
};

// Whether two share names are one, as SMB compares them: the same in any case of ASCII.
inline bool same_share_name(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
    {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y)
            return false;
    }
    return true;
}

// The path under /~dav/ (or the view's root) of `key` in `bucket`, each name percent-encoded; under the share `v` names
// when the key is in its folder.
std::string dav_href(std::string_view bucket, std::string_view key, const dav_view* v = nullptr);
// The same href into `h`, its room kept.
void dav_href_to(std::string& h, std::string_view bucket, std::string_view key, const dav_view* v = nullptr);
// What follows the view's root (or /~dav/) in a Destination's or an If tag's URL, percent-decoded; false for none.
bool dav_url_rest(std::string_view url, const dav_view* v, std::string& rest);
// The bucket and key of a path under /~dav/, the key's names checked and made NFC; false for a name no file may have.
// A path that begins with the name of the share `v` is in its bucket, under its folder.
bool split_dav(std::string_view rest, std::string& bucket, std::string& key, const dav_view* v = nullptr);

}   // namespace socketley::storage
