#pragma once
// The shield's program as one of several on an interface that a libxdp dispatcher holds: libxdp and the libbpf under
// it are opened when one is met (dlopen), never linked, and handed an object made in memory around the shield's own
// instructions (bpf_elf).  libxdp pins what it attaches in bpffs, so a component outlives a worker that dies; the
// program then passes every packet once its lease, renewed by the shield each second, has run out.
#include <linux/bpf.h>

#include <string>
#include <vector>

namespace socketley::shield::libxdp
{

// A dispatcher's program name, as libxdp gives it.
inline constexpr const char* dispatcher_name = "xdp_dispatcher";

struct component;

// The instructions joined to the dispatcher on `ifindex` in its mode, the components of a shield before it taken off
// first; nullptr with `why`.  `mode` is "native" or "generic" for the dispatcher's.
component* join(int ifindex, const std::vector<struct bpf_insn>& code, const char* license, std::string& mode,
                std::string& why);
// Taken off the dispatcher again, which libxdp rebuilds with the others.
void leave(component* c);

}   // namespace socketley::shield::libxdp
