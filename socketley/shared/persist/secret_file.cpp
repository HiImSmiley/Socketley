#include "secret_file.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

namespace socketley::persist
{

bool read_secret_file(const std::string& path, std::string& out, std::string& why)
{
    out.clear();
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        why = path + ": " + std::strerror(errno);
        return false;
    }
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
    char buf[4096];
    for (;;)
    {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        // Half a secret is a wrong one, so a read that breaks off is no read.
        if (n < 0)
        {
            why = path + ": " + std::strerror(errno);
            ::close(fd);
            out.clear();
            return false;
        }
        if (n == 0)
            break;
        out.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return true;
}

}   // namespace socketley::persist
