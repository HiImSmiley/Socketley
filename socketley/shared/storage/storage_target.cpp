#include "storage_target.h"

#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bucket_name.h"
#include "../http/http_url.h"
#include "../runtime/runtime_name.h"

namespace socketley::storage
{

namespace
{
std::string_view trim(std::string_view v)
{
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
        v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r'))
        v.remove_suffix(1);
    return v;
}
}   // namespace

bool parse_storage_target(std::string_view entry, storage_target& out, std::string& why, bool bucket_required,
                          bool runtime_only)
{
    out = storage_target{};
    out.name.assign(entry);
    const std::string example = runtime_only ? " -- as in files or files/mail"
                                             : " -- as in files/photos, 10.0.0.5:9000/photos or https://files.example/photos";
    const bool addressed = entry.find("://") != std::string_view::npos ||
                           entry.substr(0, entry.find('/')).find(':') != std::string_view::npos;
    if (addressed && runtime_only)
    {
        why = "'" + out.name + "' is an address; a storage runtime of this daemon is named" + example;
        return false;
    }
    // An address's bucket is after its last slash; a runtime's after its first.
    const size_t slash = addressed ? entry.rfind('/') : entry.find('/');
    std::string_view where = slash == std::string_view::npos ? entry : entry.substr(0, slash);
    std::string_view bucket = slash == std::string_view::npos ? std::string_view{} : entry.substr(slash + 1);
    // https://host with no path: the last slash is the scheme's, so the host is all there is, and it names no bucket
    // (only "https://" alone names no storage).
    if (addressed && (where.ends_with(":/") || where.ends_with("://")))
    {
        where = slash + 1 < entry.size() ? entry : std::string_view{};
        bucket = {};
    }
    if (where.empty() || (bucket.empty() && (bucket_required || slash != std::string_view::npos || addressed)))
    {
        why = "'" + out.name + "' names no " + (where.empty() ? "storage" : "bucket") + example;
        return false;
    }
    if (!bucket.empty() && !valid_bucket_name(bucket))
    {
        why = "'" + std::string(bucket) + "' is not a bucket name: 3 to 63 of a-z, 0-9, '.' and '-'";
        return false;
    }
    out.bucket.assign(bucket);
    if (addressed)
    {
        out.url = where.find("://") == std::string_view::npos ? "http://" + std::string(where) : std::string(where);
        socketley::http_target t;
        if (!socketley::parse_http_url(out.url, t, why))
        {
            why = "'" + out.name + "': " + why;
            return false;
        }
        // The bucket is the whole of the path: a host serving its buckets below a path of its own signs another one.
        if (!t.path.empty() && t.path != "/")
        {
            why = "'" + out.name + "' has a path between the host and the bucket, which is not taken" + example;
            return false;
        }
        return true;
    }
    if (!socketley::valid_runtime_name(where))
    {
        why = "'" + std::string(where) + "' is neither a runtime's name nor an address" + example;
        return false;
    }
    out.runtime.assign(where);
    return true;
}

std::vector<std::string> split_storage_targets(std::string_view list)
{
    std::vector<std::string> out;
    while (!list.empty())
    {
        const size_t comma = list.find(',');
        const std::string_view one = trim(list.substr(0, comma));
        if (!one.empty())
            out.emplace_back(one);
        if (comma == std::string_view::npos)
            break;
        list.remove_prefix(comma + 1);
    }
    return out;
}

bool parse_storage_credentials(std::string_view text, storage_credentials& out)
{
    bool keyed = false;
    for (size_t p = 0; p < text.size();)
    {
        const size_t nl = std::min(text.find('\n', p), text.size());
        std::string_view line = text.substr(p, nl - p);
        p = nl + 1;
        if (const size_t hash = line.find('#'); hash != std::string_view::npos)
            line = line.substr(0, hash);
        line = trim(line);
        if (line.empty() || line.front() == '[')
            continue;
        // `name = value`, its '=' before any ':' (which an access key cannot hold).
        const size_t sep = line.find_first_of(":=");
        if (sep == std::string_view::npos)
            continue;
        if (line[sep] == '=')
        {
            const std::string_view k = trim(line.substr(0, sep)), v = trim(line.substr(sep + 1));
            if (k == "access_key")
                out.access_key.assign(v);
            else if (k == "secret_key")
                out.secret.assign(v);
            else if (k == "session_token")
                out.session_token.assign(v);
            else if (k == "region")
                out.region.assign(v);
            continue;
        }
        // The storage's form: ACCESS_KEY:SECRET, the first one taken.
        if (!keyed && out.access_key.empty())
        {
            out.access_key.assign(trim(line.substr(0, sep)));
            out.secret.assign(trim(line.substr(sep + 1)));
            keyed = true;
        }
    }
    return !out.access_key.empty() && !out.secret.empty();
}

bool read_storage_credentials(const std::string& path, storage_credentials& out, std::string& why)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        why = path + ": " + std::strerror(errno);
        return false;
    }
    // Asked of the descriptor read, so the file judged is the file whose secret is used.
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        ::close(fd);
        why = path + " is not a regular file";
        return false;
    }
    if ((st.st_mode & 0077) != 0)
    {
        ::close(fd);
        why = path + " may be read by other users; chmod 600 it";
        return false;
    }
    std::string text;
    char buf[4096];
    for (;;)
    {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        // Half a credentials file is a wrong secret, so a read that breaks off is no read.
        if (n < 0)
        {
            why = path + ": " + std::strerror(errno);
            ::close(fd);
            return false;
        }
        if (n == 0)
            break;
        text.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    if (!parse_storage_credentials(text, out))
    {
        why = path + " holds no access_key and secret_key (nor an ACCESS_KEY:SECRET line)";
        return false;
    }
    return true;
}

}   // namespace socketley::storage
