#include "fs_audit.h"

#include <cerrno>
#include <cstdio>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../json/json_escape.h"

namespace socketley::fs
{

std::string audit_line(const who& w, const audit_record& r)
{
    std::string out = audit_json(w, r);
    out += '\n';
    return out;
}

std::string audit_json(const who& w, const audit_record& r)
{
    std::string out;
    out.reserve(256);
    out += "{\"ms\":" + std::to_string(r.ms);
    out += ",\"action\":\"" + json::escape(r.action) + "\"";
    out += ",\"result\":\"" + json::escape(r.result) + "\"";
    out += ",\"user\":\"" + json::escape(w.user) + "\"";
    if (w.guest)
        out += ",\"guest\":true";
    if (!w.device.empty())
        out += ",\"device\":\"" + json::escape(w.device) + "\"";
    if (!w.principal.empty())
        out += ",\"principal\":\"" + json::escape(w.principal) + "\"";
    out += ",\"protocol\":\"" + json::escape(w.protocol) + "\"";
    out += ",\"address\":\"" + json::escape(w.address) + "\"";
    if (!r.share.empty())
        out += ",\"share\":\"" + json::escape(r.share) + "\"";
    if (!r.bucket.empty())
        out += ",\"bucket\":\"" + json::escape(r.bucket) + "\"";
    if (!r.key.empty())
        out += ",\"key\":\"" + json::escape(r.key) + "\"";
    if (!r.to.empty())
        out += ",\"to\":\"" + json::escape(r.to) + "\"";
    if (!r.detail.empty())
        out += ",\"detail\":\"" + json::escape(r.detail) + "\"";
    out += '}';
    return out;
}

bool audit_append(const std::string& path, std::string_view line, uint64_t ring_bytes)
{
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0 && static_cast<uint64_t>(st.st_size) + line.size() > ring_bytes)
        if (::rename(path.c_str(), (path + ".1").c_str()) != 0 && errno != ENOENT)
            return false;
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    bool ok = true;
    while (!line.empty())
    {
        const ssize_t n = ::write(fd, line.data(), line.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
        {
            ok = false;
            break;
        }
        line.remove_prefix(static_cast<size_t>(n));
    }
    ::close(fd);
    return ok;
}

}   // namespace socketley::fs
