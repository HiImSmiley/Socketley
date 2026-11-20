#pragma once
// What another runtime asks of a cache over the request channel: one command under one_command_marker, and a stream
// write's arguments as <length>:<bytes>, the form a stream write survives a text line, the journal and a follower in.
#include <charconv>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "one_command.h"

namespace socketley
{

inline void stream_args_encode(std::string& out, const std::string_view* a, size_t n)
{
    char len[24];
    for (size_t i = 0; i < n; ++i)
    {
        const auto r = std::to_chars(len, len + sizeof(len), a[i].size());
        out.append(len, r.ptr);
        out.push_back(':');
        out.append(a[i].data(), a[i].size());
    }
}

inline bool stream_args_decode(std::string_view in, std::vector<std::string_view>& out)
{
    while (!in.empty())
    {
        size_t len = 0;
        const auto r = std::from_chars(in.data(), in.data() + in.size(), len);
        if (r.ec != std::errc{} || r.ptr == in.data() || r.ptr == in.data() + in.size() || *r.ptr != ':')
            return false;
        const size_t head = static_cast<size_t>(r.ptr - in.data()) + 1;
        if (in.size() - head < len) return false;
        out.push_back(in.substr(head, len));
        in.remove_prefix(head + len);
    }
    return true;
}

// An entry with `fields` (name, value, ...) appended to the cache stream `key`, its id the cache's.
inline std::string cache_xadd_request(std::string_view key, const std::string_view* fields, size_t n)
{
    std::vector<std::string_view> args{"xadd", key, "*"};
    args.insert(args.end(), fields, fields + n);
    std::string cmd(one_command_marker);
    cmd += "xapply ";
    cmd += key;
    cmd += ' ';
    stream_args_encode(cmd, args.data(), args.size());
    return cmd;
}

// `payload` published on the cache's pub/sub channel, as it is.
inline std::string cache_publish_request(std::string_view channel, std::string_view payload)
{
    std::string cmd(one_command_marker);
    cmd += "publish ";
    cmd += channel;
    cmd += ' ';
    cmd += payload;
    return cmd;
}

}   // namespace socketley
