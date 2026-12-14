#pragma once
// The capabilities a mesh node and a shield need and no other runtime does: CAP_NET_ADMIN (a node's interface, routes,
// nftables; a shield's XDP attach), CAP_NET_RAW (a node's disco and STUN on the WireGuard port) and CAP_BPF (a
// shield's XDP program and maps). A daemon given them, by the packaged service's ambient set or a file's capabilities,
// keeps them for those workers and hands them to none of the others: a mesh node gets CAP_NET_ADMIN and CAP_NET_RAW,
// a shield CAP_BPF and CAP_NET_ADMIN.
//
// A root daemon's workers are root and hold everything, as before; this changes nothing for them, unless SECBIT_NOROOT
// makes root's execve give nothing back, as for any other user.
#include <cstdint>
#include <string>

namespace socketley::caps
{

// At the daemon's start, before any worker: out of the ambient set and the daemon's own effective set, kept in its
// permitted and inheritable ones for the mesh nodes and shields; `keep_net_admin` leaves CAP_NET_ADMIN in effect for --fast-lo.
// The line to log, empty when there is nothing to keep.
// A file whose capabilities are in effect on execve (`+ep`) gives them to every worker, since a bounding set without
// them makes that execve fail; `+p` is the file's way to keep them for the mesh nodes and shields.
std::string keep_for_workers(bool keep_net_admin);

// What one worker's child does between fork and execve, decided before the fork; applying it makes raw system calls
// only, which is what may run there.
struct child_plan
{
    uint64_t raise{0};   // into the ambient set
    uint64_t drop{0};    // out of the bounding set, which a file's capabilities would otherwise give back on execve
};
// The workers that are given some of them.
enum class role : uint8_t { other, mesh_node, shield };
child_plan plan_for_worker(role r, const char* exec_path);
void apply_in_child(const child_plan& p);

// In a mesh node's or a shield's worker: its capabilities into effect where they are permitted, as a file's `+p`
// leaves them; then whether `cap` is in effect.
void mesh_caps_into_effect();
void shield_caps_into_effect();
bool in_effect(int cap);

}   // namespace socketley::caps
