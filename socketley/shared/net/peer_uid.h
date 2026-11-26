#pragma once
// The user a local peer of a connection runs as, for a runtime that believes a field such as X-Forwarded-For only
// from its own entrance: SO_PEERCRED on a unix socket, and on TCP over loopback the owner of the peer's own socket,
// found by an exact NETLINK_SOCK_DIAG lookup of its 4-tuple (what ss(8) reads; no privilege needed).
#include <sys/socket.h>
#include <sys/types.h>

#include "../ipc/daemon_client.h"

namespace socketley
{

// The uid of the process at the far end of `fd`, whose peer is `peer`, into `out`: false for a peer that is not on
// this machine, or whose owner cannot be learned (it has gone, or the lookup failed), which is then not trusted.
bool local_peer_uid(int fd, const sockaddr_storage& peer, uid_t& out);

// Whether the far end of `fd` is a process whose X-Forwarded-For is believed: this user's, root's or the daemon's
// account's, and so the entrance, never any user who connects to a port on 127.0.0.1.
inline bool peer_forwards(int fd, const sockaddr_storage& peer)
{
    uid_t uid = 0;
    return local_peer_uid(fd, peer, uid) && peer_trusted(uid);
}

}   // namespace socketley
