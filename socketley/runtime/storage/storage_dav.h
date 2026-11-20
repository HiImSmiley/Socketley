#pragma once
// What the WebDAV drive's files share: how a path under /~dav/ names a bucket and a key, and back.
#include <string>
#include <string_view>

namespace socketley::storage
{

inline constexpr std::string_view multistatus_head =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">";

// The path under /~dav/ of `key` in `bucket`, each name percent-encoded.
std::string dav_href(std::string_view bucket, std::string_view key);
// The bucket and key of a path under /~dav/, the key's names checked and made NFC; false for a name no file may have.
bool split_dav(std::string_view rest, std::string& bucket, std::string& key);

}   // namespace socketley::storage
