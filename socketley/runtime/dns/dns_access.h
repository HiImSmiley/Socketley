#pragma once

// Who a dns runtime resolves for (--recursion), read and decided apart from the resolver, so fuzz_dns reaches it.

#include <sys/socket.h>

#include <string>
#include <string_view>
#include <vector>

#include "../../shared/net/ip_block.h"

namespace socketley::dns
{

// Who may ask a dns runtime to resolve (--recursion): this machine, its local networks, blocks of addresses.
struct recursion_access
{
    bool local{false};
    bool lan{false};
    std::vector<ip_block> blocks;
    // `mesh`: the ranges of this machine's mesh networks, which follow the mesh runtimes as they change.
    bool mesh{false};
    std::vector<ip_block> mesh_blocks;

    bool admits(const sockaddr_storage& peer) const;
    bool any() const { return local || lan || mesh || !blocks.empty(); }
};

// --recursion's value read: `local`, `lan` and addresses or blocks, comma-separated; false with what is wrong,
// in the words of the error the runtime refuses it with. Blocks wider than /8 or /16, and every address, are refused:
// a resolver open to the internet answers forged sources and is a weapon against third parties.
bool parse_recursion(std::string_view text, recursion_access& out, std::string& why);

}   // namespace socketley::dns
