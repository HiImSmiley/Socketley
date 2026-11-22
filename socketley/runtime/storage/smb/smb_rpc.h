#pragma once
// DCE/RPC over SMB's named pipes (MS-RPCE), in NDR20 little endian: \srvsvc (MS-SRVS) for Explorer's \\server view and
// `smbclient -L` -- NetShareEnumAll and NetShareGetInfo at level 1, NetSrvGetInfo at 101; \lsarpc (MS-LSAT) for the
// names a Security tab shows -- LsarOpenPolicy2, LsarClose, LsarLookupSids and LsarLookupSids2; \wkssvc (MS-WKST)
// NetWkstaGetInfo at level 100, which some clients ask before they browse.
#include <cstdint>
#include <string>
#include <memory>
#include <string_view>
#include <unordered_map>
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

// A SID's account as \lsarpc names it: its domain, its name and its SID_NAME_USE (1 user, 2 group, 4 alias, 5 well
// known group).
struct sid_name
{
    std::string domain;
    std::string name;
    uint16_t    use{1};
};
// By the SID's text ("S-1-5-21-..."), filled by whoever makes the SIDs a descriptor names.
using sid_names = std::unordered_map<std::string, sid_name>;

enum class iface : uint8_t { srvsvc, lsarpc, wkssvc };
// The interface a pipe name stands for, false for a pipe there is none of.
bool iface_of(std::string_view pipe_name, iface& out);

// What the pipe answers each fragment a client writes to it: a BIND_ACK, an ALTER_CONTEXT_RESP, a RESPONSE or a FAULT, or nothing for a
// fragment it does not take, after which the pipe is closed.
struct pipe
{
    iface       which{iface::srvsvc};
    std::string server_name;
    // \wkssvc's and \lsarpc's domain (the NetBIOS one), and the names \lsarpc gives SIDs.
    std::string domain;
    std::shared_ptr<const sid_names> names;
    std::vector<share_info> shares;
    bool        bound{false};
    uint16_t    context{0};
    // The largest fragment the client receives, as its BIND said.
    uint16_t    max_frag{4280};

    std::string answer(std::string_view fragment);

private:
    std::string lsa(uint32_t call_id, uint16_t ctx, uint16_t opnum, std::string_view stub);
    std::string wkssvc(uint32_t call_id, uint16_t ctx, uint16_t opnum, std::string_view stub);
    bool names_ok() const { return names != nullptr; }
};

}   // namespace socketley::storage::smb::rpc
