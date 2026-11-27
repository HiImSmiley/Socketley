#include "capabilities.h"

#include <linux/capability.h>
#include <linux/securebits.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace socketley::caps
{

namespace
{

struct sets
{
    uint64_t effective{0}, permitted{0}, inheritable{0};
};

constexpr uint64_t bit(int cap) { return uint64_t{1} << cap; }
constexpr uint64_t mesh_caps = bit(CAP_NET_ADMIN) | bit(CAP_NET_RAW);

// Root whose execve gives every capability back, which SECBIT_NOROOT turns off.
bool root_as_root()
{
    const int bits = ::prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
    return ::geteuid() == 0 && (bits < 0 || !(bits & SECBIT_NOROOT));
}

// Whether execve of `path` puts its file's capabilities in effect.
bool file_in_effect(const char* path)
{
    uint8_t d[sizeof(vfs_ns_cap_data)] = {};
    const ssize_t n = ::getxattr(path, "security.capability", d, sizeof d);
    // magic_etc, little-endian, whose lowest bit is the effective flag.
    return n >= 4 && (d[0] & VFS_CAP_FLAGS_EFFECTIVE);
}

bool get(sets& s)
{
    __user_cap_header_struct h{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct d[2] = {};
    if (::syscall(SYS_capget, &h, d) != 0)
        return false;
    s.effective = d[0].effective | (uint64_t{d[1].effective} << 32);
    s.permitted = d[0].permitted | (uint64_t{d[1].permitted} << 32);
    s.inheritable = d[0].inheritable | (uint64_t{d[1].inheritable} << 32);
    return true;
}

bool set(const sets& s)
{
    __user_cap_header_struct h{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct d[2] = {};
    d[0] = {static_cast<uint32_t>(s.effective), static_cast<uint32_t>(s.permitted), static_cast<uint32_t>(s.inheritable)};
    d[1] = {static_cast<uint32_t>(s.effective >> 32), static_cast<uint32_t>(s.permitted >> 32),
            static_cast<uint32_t>(s.inheritable >> 32)};
    return ::syscall(SYS_capset, &h, d) == 0;
}

}   // namespace

std::string keep_for_mesh_nodes(bool keep_net_admin)
{
    sets s;
    if (root_as_root() || !get(s) || (s.permitted & mesh_caps) == 0)
        return {};
    const uint64_t held = s.permitted & mesh_caps;
    s.inheritable |= held;
    s.effective &= ~(held | bit(CAP_SETPCAP));
    if (keep_net_admin)
        s.effective |= held & bit(CAP_NET_ADMIN);
    if (!set(s))
        return "capabilities: CAP_NET_ADMIN and CAP_NET_RAW could not be kept back from the workers; every one holds them";
    if (file_in_effect("/proc/self/exe"))
        return "capabilities: every worker holds CAP_NET_ADMIN and CAP_NET_RAW, since this binary's capabilities are in "
               "effect on each start; `setcap cap_net_admin,cap_net_raw,cap_setpcap+p` keeps them for mesh nodes";
    for (const int c : {CAP_NET_ADMIN, CAP_NET_RAW})
        if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, c, 0, 0) != 0) {}
    std::string names = (held & bit(CAP_NET_ADMIN)) ? "CAP_NET_ADMIN" : "";
    if (held & bit(CAP_NET_RAW))
        names += names.empty() ? "CAP_NET_RAW" : " and CAP_NET_RAW";
    return "capabilities: " + names + " kept for mesh nodes, in effect in no other worker" +
           (keep_net_admin && (held & bit(CAP_NET_ADMIN)) ? " (CAP_NET_ADMIN in effect in the daemon for --fast-lo)" : "");
}

child_plan plan_for_worker(bool mesh_node, const char* exec_path)
{
    child_plan p;
    sets s;
    if (root_as_root() || !get(s))
        return p;
    if (mesh_node)
        p.raise = s.permitted & s.inheritable & mesh_caps;
    // Only CAP_SETPCAP drops from the bounding set; a daemon without it starts workers whose file holds no capabilities.
    if ((s.permitted & bit(CAP_SETPCAP)) && !file_in_effect(exec_path))
        p.drop = bit(CAP_SETPCAP) | (mesh_node ? 0 : mesh_caps);
    return p;
}

void apply_in_child(const child_plan& p)
{
    if (p.drop)
    {
        sets s;
        if (get(s))
        {
            s.effective |= bit(CAP_SETPCAP);
            if (set(s))
                for (int c = 0; c < 64; ++c)
                    if (p.drop & bit(c))
                        if (::prctl(PR_CAPBSET_DROP, c, 0, 0, 0) != 0) {}
        }
    }
    for (int c = 0; c < 64; ++c)
        if (p.raise & bit(c))
            if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0) != 0) {}
}

void mesh_caps_into_effect()
{
    sets s;
    if (get(s) && (s.permitted & mesh_caps & ~s.effective))
    {
        s.effective |= s.permitted & mesh_caps;
        if (!set(s)) {}
    }
}

bool in_effect(int cap)
{
    sets s;
    return get(s) && (s.effective & bit(cap));
}

}   // namespace socketley::caps
