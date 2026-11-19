#pragma once
// DCE/RPC over SMB's named pipe \srvsvc (MS-RPCE, MS-SRVS): the BIND a client opens the pipe with, and the requests
// Explorer's \\server view and `smbclient -L` make of it, NetShareEnumAll at level 1, NetShareGetInfo at level 1 and
// NetSrvGetInfo at level 101, in NDR20 little endian.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::storage::smb::rpc
{

struct share_info
{
    std::string name;
    // STYPE_DISKTREE (0) or, for IPC$, STYPE_IPC | STYPE_SPECIAL.
    uint32_t    type{0};
    std::string remark;
};
inline constexpr uint32_t stype_disk = 0, stype_ipc_special = 0x80000003;

// What the pipe answers each fragment a client writes to it: a BIND_ACK, an ALTER_CONTEXT_RESP, a RESPONSE or a FAULT, or nothing for a
// fragment it does not take, after which the pipe is closed.
struct pipe
{
    std::string server_name;
    std::vector<share_info> shares;
    bool        bound{false};
    uint16_t    context{0};
    // The largest fragment the client receives, as its BIND said.
    uint16_t    max_frag{4280};

    std::string answer(std::string_view fragment);
};

}   // namespace socketley::storage::smb::rpc
