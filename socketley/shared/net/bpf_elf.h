#pragma once
// An ELF object in memory around instructions socketley built itself, for a loader that takes objects and not
// instructions (libbpf, and libxdp over it): one function in its own section, the license, and the BTF a kernel asks of
// an extension program (BPF_PROG_TYPE_EXT), `int name(struct xdp_md *ctx)`.  Nothing is read from a file; the map
// descriptors the instructions name stay in them as they are, since the loader is this process.
#include <linux/bpf.h>

#include <string>
#include <vector>

namespace socketley::bpf
{

std::string xdp_object(const std::vector<struct bpf_insn>& code, const char* section, const char* name,
                       const char* license);

}   // namespace socketley::bpf
