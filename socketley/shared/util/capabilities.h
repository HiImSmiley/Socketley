#pragma once
// The two capabilities a mesh node needs and no other runtime does, CAP_NET_ADMIN (its interface, routes, nftables)
// and CAP_NET_RAW (disco and STUN on the WireGuard port): a daemon given them, by the packaged service's ambient set or
// a file's capabilities, keeps them for the mesh node workers it starts and hands them to none of the others.
//
// A root daemon's workers are root and hold everything, as before; this changes nothing for them, unless SECBIT_NOROOT
// makes root's execve give nothing back, as for any other user.
#include <cstdint>
#include <string>

namespace socketley::caps
{

// At the daemon's start, before any worker: out of the ambient set and the daemon's own effective set, kept in its
// permitted and inheritable ones for the mesh nodes; `keep_net_admin` leaves CAP_NET_ADMIN in effect for --fast-lo.
// The line to log, empty when there is nothing to keep.
// A file whose capabilities are in effect on execve (`+ep`) gives them to every worker, since a bounding set without
// them makes that execve fail; `+p` is the file's way to keep them for the mesh nodes.
std::string keep_for_mesh_nodes(bool keep_net_admin);

// What one worker's child does between fork and execve, decided before the fork; applying it makes raw system calls
// only, which is what may run there.
struct child_plan
{
    uint64_t raise{0};   // into the ambient set
    uint64_t drop{0};    // out of the bounding set, which a file's capabilities would otherwise give back on execve
};
child_plan plan_for_worker(bool mesh_node, const char* exec_path);
void apply_in_child(const child_plan& p);

// In a mesh node's worker: CAP_NET_ADMIN and CAP_NET_RAW into effect where they are permitted, as a file's `+p` leaves
// them; then whether `cap` is in effect.
void mesh_caps_into_effect();
bool in_effect(int cap);

}   // namespace socketley::caps
