#pragma once
// Who a file protocol's request comes from (share_P76 8.2.1): what every call of the file layer is judged by and told
// to its audit, the same for SMB, WebDAV, NFS, SFTP and FTP.
#include <cstdint>
#include <string>

namespace socketley::fs
{

// Who asks: the user a sign-in names (empty for a guest) and where from.
struct who
{
    std::string user;
    bool        guest{false};
    std::string address;
    // "smb", "webdav", "nfs", "sftp", "ftp".
    std::string protocol;
    // The directory lease (its full key in the open table) of the folder this open is in, as SMB's ParentLeaseKey
    // names it: a change the open makes of a child leaves that one lease of its own client unbroken (MS-SMB2 3.3.4.7).
    std::string parent_lease;
    // Signed in by an idp's drive password: the account's id, the device's sid a revocation names and when.
    std::string account;
    std::string sid;
    int64_t     issued_ms{0};
    // The device the drive password was made for, by the label its owner gave it, for the audit and `sessions`.
    std::string device;
    // A principal the sign-in proved beyond a user name: a Kerberos principal (user@REALM), an idp token's subject.
    std::string principal;
    // The mesh node a connection came over, empty for one that did not (--smb mesh:, P2).
    std::string mesh_node;
};

}   // namespace socketley::fs
