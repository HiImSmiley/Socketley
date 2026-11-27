#pragma once
// A mesh runtime's own hooks, functions of its --lua script by these names:
//
//   on_mesh_register(node)        a coordination's: a new machine asks to join; node = {hostname, user, tags, address}.
//                                 true lets it in at once, false refuses it, "pending" holds it for an admin, nil
//                                 leaves what --device-approval and its key say. A hook that raises refuses, and one
//                                 that waits (on socketley.http, a timer) holds the node as pending: its script lets
//                                 it in later with socketley.mesh.approve.
//   on_mesh_node(name, event)     a coordination's: online, offline, approved, expired, removed.
//   on_mesh_policy(ok, error)     a coordination's: the rules were taken, or refused and why.
//   on_mesh_peer(name, event)     a node's: direct, relayed, up, down.
//
// The last three are told and not asked: what they return is nothing.
#include <cstdint>
#include <string>
#include <string_view>

class mesh_instance;

namespace socketley::mesh
{

enum class admission : uint8_t
{
    as_configured,
    allow,
    deny,
    pending,
};

admission hook_register(mesh_instance& owner, std::string_view hostname, std::string_view user, std::string_view tags,
                       std::string_view address);
void hook_event(mesh_instance& owner, const char* hook, std::string_view name, std::string_view event);
void hook_policy(mesh_instance& owner, bool ok, std::string_view error);

}   // namespace socketley::mesh
