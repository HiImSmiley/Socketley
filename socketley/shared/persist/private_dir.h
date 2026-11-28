#pragma once
// A directory that is this user's alone, the only kind a path anyone could have made first may be trusted as.
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <string>

namespace socketley
{

// The account the packaged daemon runs as, or -1 where there is none.
inline uid_t service_uid()
{
    static const uid_t uid = [] {
        struct passwd pw{}, *found = nullptr;
        char buf[1024];
        return ::getpwnam_r("socketley", &pw, buf, sizeof buf, &found) == 0 && found ? pw.pw_uid : static_cast<uid_t>(-1);
    }();
    return uid;
}

// Whether a directory `owner` owns is one a process of `euid` may take as its own: its own user's, and for root also
// the service account's, since the system state directory is that account's (paths.cpp hands it over and the
// package's postinst does again on every upgrade) and root already loads the runtime records it owns there.
inline bool private_owner(uid_t owner, uid_t euid, uid_t service)
{
    return owner == euid || (euid == 0 && service != static_cast<uid_t>(-1) && owner == service);
}

// Whether `dir` is a directory, not a link, owned by this user (private_owner) with no group or other bits; made 0700
// first when `make` is set and it is absent, since mkdir answering EEXIST says nothing about whose it is.
inline bool private_dir(const std::string& dir, bool make)
{
    if (make && ::mkdir(dir.c_str(), 0700) < 0 && errno != EEXIST)
        return false;
    struct stat st{};
    if (::lstat(dir.c_str(), &st) < 0)
        return false;
    return S_ISDIR(st.st_mode) && private_owner(st.st_uid, ::geteuid(), service_uid()) &&
           (st.st_mode & (S_IRWXG | S_IRWXO)) == 0;
}

}   // namespace socketley
