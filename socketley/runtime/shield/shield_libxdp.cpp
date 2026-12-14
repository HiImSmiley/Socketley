#include "shield_libxdp.h"

#include <dlfcn.h>
#include <signal.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../shared/net/bpf_elf.h"

namespace socketley::shield::libxdp
{

namespace
{

// libxdp's and libbpf's types, opaque here, and the calls of theirs this file makes, as their headers declare them.
struct bpf_object;
struct xdp_program;
struct xdp_multiprog;
enum xdp_attach_mode
{
    XDP_MODE_UNSPEC = 0,
    XDP_MODE_NATIVE,
    XDP_MODE_SKB,
    XDP_MODE_HW
};
using print_fn = int (*)(int level, const char* fmt, va_list ap);

struct api
{
    void* lib{nullptr};
    bpf_object* (*open_mem)(const void*, size_t, const void*){nullptr};
    void (*object_close)(bpf_object*){nullptr};
    long (*bpf_error)(const void*){nullptr};
    print_fn (*bpf_set_print)(print_fn){nullptr};
    xdp_program* (*from_obj)(bpf_object*, const char*){nullptr};
    int (*set_prio)(xdp_program*, unsigned int){nullptr};
    int (*attach)(xdp_program*, int, xdp_attach_mode, unsigned int){nullptr};
    int (*detach)(xdp_program*, int, xdp_attach_mode, unsigned int){nullptr};
    void (*close)(xdp_program*){nullptr};
    const char* (*name)(const xdp_program*){nullptr};
    xdp_multiprog* (*get_mp)(int){nullptr};
    xdp_program* (*next)(const xdp_program*, const xdp_multiprog*){nullptr};
    void (*mp_close)(xdp_multiprog*){nullptr};
    xdp_attach_mode (*mp_mode)(const xdp_multiprog*){nullptr};
    bool (*mp_legacy)(const xdp_multiprog*){nullptr};
    long (*xdp_error)(const void*){nullptr};
    print_fn (*xdp_set_print)(print_fn){nullptr};
};

// What the libraries said last, which their error codes alone do not.
char g_said[256];

int keep_said(int, const char* fmt, va_list ap)
{
    std::vsnprintf(g_said, sizeof g_said, fmt, ap);
    for (size_t n = std::strlen(g_said); n > 0 && (g_said[n - 1] == '\n' || g_said[n - 1] == ' '); --n)
        g_said[n - 1] = '\0';
    return 0;
}

template <class F>
bool sym(void* lib, const char* name, F& out)
{
    out = reinterpret_cast<F>(::dlsym(lib, name));
    return out != nullptr;
}

const api* open_api(std::string& why)
{
    static api a;
    static std::string refused;
    static bool tried = false;
    if (tried)
    {
        why = refused;
        return a.lib ? &a : nullptr;
    }
    tried = true;
    // libbpf comes in as libxdp's own dependency, so both speak of the same objects.
    void* lib = ::dlopen("libxdp.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!lib)
    {
        refused = "libxdp is not installed (libxdp.so.1)";
        why = refused;
        return nullptr;
    }
    const bool all = sym(lib, "bpf_object__open_mem", a.open_mem) && sym(lib, "bpf_object__close", a.object_close) &&
                     sym(lib, "libbpf_get_error", a.bpf_error) && sym(lib, "libbpf_set_print", a.bpf_set_print) &&
                     sym(lib, "xdp_program__from_bpf_obj", a.from_obj) &&
                     sym(lib, "xdp_program__set_run_prio", a.set_prio) && sym(lib, "xdp_program__attach", a.attach) &&
                     sym(lib, "xdp_program__detach", a.detach) && sym(lib, "xdp_program__close", a.close) &&
                     sym(lib, "xdp_program__name", a.name) &&
                     sym(lib, "xdp_multiprog__get_from_ifindex", a.get_mp) &&
                     sym(lib, "xdp_multiprog__next_prog", a.next) && sym(lib, "xdp_multiprog__close", a.mp_close) &&
                     sym(lib, "xdp_multiprog__attach_mode", a.mp_mode) &&
                     sym(lib, "xdp_multiprog__is_legacy", a.mp_legacy) && sym(lib, "libxdp_get_error", a.xdp_error) &&
                     sym(lib, "libxdp_set_print", a.xdp_set_print);
    if (!all)
    {
        refused = std::string("libxdp lacks a call the shield makes (") + ::dlerror() + ")";
        why = refused;
        ::dlclose(lib);
        a = api{};
        return nullptr;
    }
    a.lib = lib;
    a.bpf_set_print(keep_said);
    a.xdp_set_print(keep_said);
    return &a;
}

// A component of a shield is named for its worker's pid, so one whose worker is gone is known as left behind.
constexpr const char* name_prefix = "skl_sh_";

bool left_behind(const char* name)
{
    if (!name || std::strncmp(name, name_prefix, std::strlen(name_prefix)) != 0)
        return false;
    const long pid = std::strtol(name + std::strlen(name_prefix), nullptr, 10);
    return pid > 0 && pid != ::getpid() && ::kill(static_cast<pid_t>(pid), 0) != 0 && errno == ESRCH;
}

std::string said(int rc)
{
    std::string w = std::strerror(rc < 0 ? -rc : rc);
    if (g_said[0])
        w += std::string(" (") + g_said + ")";
    return w;
}

}   // namespace

struct component
{
    int ifindex;
    xdp_attach_mode mode;
    bpf_object* obj;
    xdp_program* prog;
};

component* join(int ifindex, const std::vector<struct bpf_insn>& code, const char* license, std::string& mode,
                std::string& why)
{
    const api* a = open_api(why);
    if (!a)
        return nullptr;
    g_said[0] = '\0';
    xdp_multiprog* mp = a->get_mp(ifindex);
    if (!mp || a->xdp_error(mp))
    {
        why = "its libxdp dispatcher could not be read: " + said(mp ? static_cast<int>(a->xdp_error(mp)) : ENOENT);
        return nullptr;
    }
    if (a->mp_legacy(mp))
    {
        a->mp_close(mp);
        why = "its program is not a libxdp dispatcher";
        return nullptr;
    }
    const xdp_attach_mode m = a->mp_mode(mp);
    // Components of shields whose workers are gone, which their leases already let every packet pass.
    for (const xdp_program* p = a->next(nullptr, mp); p; p = a->next(p, mp))
        if (left_behind(a->name(p)) && a->detach(const_cast<xdp_program*>(p), ifindex, m, 0) != 0)
            break;
    a->mp_close(mp);

    const std::string fn = name_prefix + std::to_string(::getpid());
    const std::string elf = bpf::xdp_object(code, "xdp", fn.c_str(), license);
    bpf_object* obj = a->open_mem(elf.data(), elf.size(), nullptr);
    if (!obj || a->bpf_error(obj))
    {
        why = "libbpf did not take the program: " + said(obj ? static_cast<int>(a->bpf_error(obj)) : EINVAL);
        return nullptr;
    }
    xdp_program* prog = a->from_obj(obj, "xdp");
    if (!prog || a->xdp_error(prog))
    {
        why = "libxdp did not take the program: " + said(prog ? static_cast<int>(a->xdp_error(prog)) : EINVAL);
        a->object_close(obj);
        return nullptr;
    }
    // Ahead of the others (libxdp runs the lowest first, 50 unless told), so a banned packet goes no further.
    if (a->set_prio(prog, 10) != 0) {}
    const int rc = a->attach(prog, ifindex, m, 0);
    if (rc != 0)
    {
        why = "libxdp could not add it to the dispatcher: " + said(rc) +
              (rc == -EPERM || rc == -EACCES ? "; libxdp writes to bpffs (/sys/fs/bpf), which needs root" : "");
        a->close(prog);
        a->object_close(obj);
        return nullptr;
    }
    mode = m == XDP_MODE_NATIVE ? "native" : m == XDP_MODE_HW ? "offload" : "generic";
    return new component{ifindex, m, obj, prog};
}

void leave(component* c)
{
    if (!c)
        return;
    std::string why;
    if (const api* a = open_api(why))
    {
        if (a->detach(c->prog, c->ifindex, c->mode, 0) != 0) {}
        a->close(c->prog);
        a->object_close(c->obj);
    }
    delete c;
}

}   // namespace socketley::shield::libxdp
