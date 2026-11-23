#pragma once
// Connections handed between a storage runtime's shards: each shard listens on a mailbox of its own per protocol, a
// unix SEQPACKET socket only this user reaches, and a shard that took a connection another shard should serve hands it
// the descriptor (SCM_RIGHTS) with the bytes already read, in one message. The kernel spreads new connections over the
// shards by their ports; SMB hands one to the shard of its client, so a client that comes back after a lost
// connection finds its durable handles there (share_P76 6.4), and NFS to the shard that keeps its client's state.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/loop/file_io.h"

class event_loop;

namespace socketley::storage
{

class handover_box
{
public:
    explicit handover_box(event_loop& loop);
    ~handover_box();
    handover_box(const handover_box&) = delete;
    handover_box& operator=(const handover_box&) = delete;

    // This shard's mailbox at `path` (made 0600 in place of whatever was there); `take` is given each descriptor
    // another shard hands over, with the bytes it had read. false with `why` when it cannot be had.
    bool open(const std::string& path, std::function<void(int fd, std::string backlog)> take, std::string& why);
    // `fd` and `backlog` handed to the mailbox at `path`, `fd` still the caller's after: false, nothing sent, when the
    // mailbox cannot be reached or would not take it at once.
    bool give(const std::string& path, int fd, std::string_view backlog);
    void close();

    // The most bytes a handover carries with its descriptor (a NEGOTIATE and what came behind it).
    static constexpr size_t max_backlog = 64u << 10;

private:
    struct pump;
    void arm_listen();
    void accept_all();
    void arm_conn(int fd);
    void read_conn(int fd);

    event_loop& m_loop;
    std::unique_ptr<pump> m_pump;
    int m_listen{-1};
    bool m_listen_armed{false};
    std::string m_path;
    std::function<void(int, std::string)> m_take;
    // Mailboxes of other shards this one gives to, connected once and kept.
    std::map<std::string, int> m_out;
    std::vector<int> m_in;
    std::string m_buf;
};

}   // namespace socketley::storage
