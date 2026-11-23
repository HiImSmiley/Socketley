#pragma once
// What S3 lets a bucket be called, checked from the name alone: one rule for the storage runtime that serves buckets
// and every client that names one (sync, mail, the stream's tiered storage, metrics archives).
#include <string_view>

namespace socketley::storage
{

// The bucket naming rules of the S3 documentation, stated as the subset that
// can be checked from the name alone.
inline bool valid_bucket_name(std::string_view n)
{
    if (n.size() < 3 || n.size() > 63)
        return false;
    for (char c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'))
            return false;
    const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
    if (!alnum(n.front()) || !alnum(n.back()))
        return false;
    if (n.find("..") != std::string_view::npos || n.find(".-") != std::string_view::npos ||
        n.find("-.") != std::string_view::npos)
        return false;
    // Not an IPv4 address.
    {
        int dots = 0;
        bool digits_only = true;
        for (char c : n)
        {
            if (c == '.') ++dots;
            else if (c < '0' || c > '9') digits_only = false;
        }
        if (dots == 3 && digits_only)
            return false;
    }
    // Reserved prefixes and suffixes.
    if (n.starts_with("xn--") || n.starts_with("sthree-") || n.starts_with("amzn-s3-demo-") ||
        n.ends_with("-s3alias") || n.ends_with("--ol-s3") || n.ends_with(".mrap") ||
        n.ends_with("--x-s3"))
        return false;
    return true;
}

}   // namespace socketley::storage
