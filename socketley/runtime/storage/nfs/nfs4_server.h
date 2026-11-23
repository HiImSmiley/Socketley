#pragma once
// NFSv4.1 (RFC 8881) over the file layer (share_P76 6.6): one connection's COMPOUNDs taken one after another, each
// operation on fs::backing as SMB's are -- the same shares, opens, share modes, byte-range locks and commits -- and
// the state a client keeps across its connections (its client ID, its sessions and their slots' reply caches, its
// open and lock stateids) in a table per worker.
//
// A filehandle names a share (by an id of its name) and either a file (by its file id, which a rename keeps) or a
// folder (by its key under the share), sealed with an HMAC under the runtime's key so a client cannot make one up.
// A client is who its share's `squash` says (its AUTH_SYS uid is shown back as the owner, never trusted): NFS's
// AUTH_SYS proves nothing, so a share is offered over NFS only to the addresses its `from` names and only as that user.
#include <array>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../../shared/storage/fs_backing.h"
#include "../../../shared/util/xdr.h"

namespace socketley::storage::nfs
{

struct nfs_config
{
    // The key filehandles are sealed with (32 bytes, the same on every worker and at every start).
    std::string fh_key;
    // Changes at every start: a client that sees it change after an unstable WRITE writes again (RFC 8881 18.32.3).
    std::string write_verifier;
    // The server's owner and scope as EXCHANGE_ID says them.
    std::string server_owner;
    uint32_t    lease_secs{90};
};

// What a worker keeps of its NFS clients, shared by its connections.
class state_table
{
public:
    struct client
    {
        uint64_t    id{0};
        std::string owner;
        std::string verifier;
        uint32_t    create_seq{1};
        bool        confirmed{false};
        int64_t     renewed_ms{0};
    };
    struct slot
    {
        uint32_t    seq{0};
        bool        replied{false};
        std::string reply;
    };
    struct session
    {
        uint64_t          client{0};
        std::vector<slot> slots;
        uint32_t          max_ops{16};
        uint32_t          max_request{0};
        uint32_t          max_response{0};
    };
    // An open's state, or a lock's (lock_of naming the open it was taken under).
    struct open_state
    {
        uint64_t    client{0};
        uint32_t    seqid{1};
        fs::share   share;
        std::string key;
        bool        write{false};
        bool        dirty{false};
        std::string lock_of;
        std::shared_ptr<fs::handle>  handle;
        std::shared_ptr<fs::staging> staging;
    };

    std::unordered_map<uint64_t, client> clients;
    std::unordered_map<std::string, session> sessions;
    std::unordered_map<std::string, open_state> states;
    uint64_t next_client{1};
    uint32_t boot{0};

    // Clients silent past two leases forgotten, their opens closed; how many.
    size_t expire(int64_t now_ms, uint32_t lease_secs);

    static constexpr size_t max_clients = 4096, max_states = 65536, max_slots = 64;
};

class connection
{
public:
    using send_fn = std::function<void(std::string record)>;
    connection(const nfs_config& cfg, state_table& st, fs::backing& store, std::string peer, send_fn send);
    ~connection();
    connection(const connection&) = delete;
    connection& operator=(const connection&) = delete;

    // One record a client sent; its reply goes out through `send`, perhaps later.
    void take(std::string record);
    bool busy() const { return m_running; }
    // Records taken and not yet answered (the one running among them).
    size_t queued() const { return m_queue.size() + (m_running ? 1 : 0); }
    // Told when a record is answered and none runs, so a listener that stopped reading reads again.
    void set_idle(std::function<void()> fn) { m_idle = std::move(fn); }
    // RPC-over-TLS (RFC 9289): `upgrade` answers the probe (a NULL call under AUTH_TLS) with STARTTLS and turns the
    // connection to TLS, false where it cannot (the probe is then answered as any NULL, which says no TLS);
    // `principal` the verified client certificate's name once the handshake is done, empty for none.
    void set_tls(std::function<bool(uint32_t xid)> upgrade, std::function<std::string()> principal)
    {
        m_upgrade = std::move(upgrade);
        m_principal_of = std::move(principal);
    }

private:
    struct fh
    {
        bool        pseudo_root{false};
        fs::share   share;
        std::string key;        // the file's or the folder's key ("" the share's root folder)
        bool        directory{false};
        uint64_t    file_id{0};
    };
    // One COMPOUND as it is run: its ops still to go, the current and saved filehandles, the reply so far.
    struct compound
    {
        uint32_t    xid{0};
        xdr::reader args{std::string_view{}};
        std::string record;
        uint32_t    ops_left{0};
        uint32_t    ops_done{0};
        xdr::writer out;
        size_t      count_at{0};
        uint32_t    status{0};
        bool        has_cur{false}, has_saved{false};
        fh          cur, saved;
        // SEQUENCE's slot, whose reply cache the reply goes to.
        std::string session;
        uint32_t    slot{0};
        bool        sequenced{false};
        bool        cache_this{false};
        uint32_t    uid{0}, gid{0};
        std::string tag;
        uint32_t    minor{1};
        // A compound its connection lost before it was answered gives its slot back, so the client's retry runs.
        uint32_t     seq{0};
        bool         answered{false};
        state_table* table{nullptr};
        compound() = default;
        compound(const compound&) = delete;
        compound& operator=(const compound&) = delete;
        ~compound()
        {
            if (!sequenced || answered || !table)
                return;
            const auto s = table->sessions.find(session);
            if (s != table->sessions.end() && slot < s->second.slots.size() && s->second.slots[slot].seq == seq &&
                !s->second.slots[slot].replied)
                --s->second.slots[slot].seq;
        }
    };

    void next_record();
    void run(std::shared_ptr<compound> c);
    void step(std::shared_ptr<compound> c);
    void finish(std::shared_ptr<compound> c);
    // The op's status and results written; the compound goes on (or ends on an error).
    void done(const std::shared_ptr<compound>& c, uint32_t opnum, uint32_t st, std::string_view results = {});

    // Operations, each answering with done().
    void do_exchange_id(const std::shared_ptr<compound>& c);
    void do_create_session(const std::shared_ptr<compound>& c);
    void do_sequence(const std::shared_ptr<compound>& c);
    void do_putrootfh(const std::shared_ptr<compound>& c);
    void do_putfh(const std::shared_ptr<compound>& c);
    void do_getfh(const std::shared_ptr<compound>& c);
    void do_lookup(const std::shared_ptr<compound>& c, bool parent);
    void do_getattr(const std::shared_ptr<compound>& c);
    void do_access(const std::shared_ptr<compound>& c);
    void do_readdir(const std::shared_ptr<compound>& c);
    void do_open(const std::shared_ptr<compound>& c);
    void do_close(const std::shared_ptr<compound>& c);
    void do_read(const std::shared_ptr<compound>& c);
    void do_write(const std::shared_ptr<compound>& c);
    void do_commit(const std::shared_ptr<compound>& c);
    void do_create(const std::shared_ptr<compound>& c);
    void do_remove(const std::shared_ptr<compound>& c);
    void do_rename(const std::shared_ptr<compound>& c);
    void do_setattr(const std::shared_ptr<compound>& c);
    void do_readlink(const std::shared_ptr<compound>& c);
    void do_lock(const std::shared_ptr<compound>& c, uint32_t opnum);
    void do_test_stateid(const std::shared_ptr<compound>& c);
    void do_open_downgrade(const std::shared_ptr<compound>& c);
    void do_verify(const std::shared_ptr<compound>& c, bool want_same);
    // NFSv4.2.
    void do_allocate(const std::shared_ptr<compound>& c, uint32_t opnum);
    void do_copy(const std::shared_ptr<compound>& c, bool clone);
    void do_seek(const std::shared_ptr<compound>& c);
    void do_read_plus(const std::shared_ptr<compound>& c);
    void do_xattr(const std::shared_ptr<compound>& c, uint32_t opnum);

    // The attributes `want` asks of `f` as GETATTR gives them: a status and, with ok, the bitmap and values.
    void with_attrs(const std::shared_ptr<compound>& c, const fh& f, std::vector<uint32_t> want,
                    std::function<void(uint32_t st, std::string encoded)> cb);
    // The open a stateid is of (a lock's: its open's), by its "other"; empty for none.
    std::string open_of(std::string_view stateid) const;
    // The open's staging, made (holding the file's bytes) when it has none yet.
    void with_staging(const std::string& open, std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb);
    // The size of `f` as an open of it sees it (its staging's), or the store's.
    void size_of(const fh& f, const std::string& open, std::function<void(fs::fs_err, uint64_t)> cb);
    // The data ranges (offset, length) of [off, off + len) of `f`, all data where they cannot be told.
    void ranges_of(const fh& f, const std::string& open, uint64_t off, uint64_t len,
                   std::function<void(std::vector<std::pair<uint64_t, uint64_t>>)> cb);
    struct copy_job;
    void copy_chunk(std::shared_ptr<copy_job> j);

    // Filehandles: made, sealed and read back.
    std::string encode_fh(const fh& f) const;
    bool decode_fh(std::string_view bytes, fh& out);
    // The shares this client's address is offered over NFS, each with the user its clients are.
    const std::vector<fs::share>& my_shares();
    fs::who who_for(const fs::share& s) const;
    // The attributes `want` asks of `n` (the node of `f`), as a bitmap and its values.
    std::string attrs(const fh& f, const fs::node& n, const std::vector<uint32_t>& want, uint32_t uid, uint32_t gid,
                      uint64_t change) const;
    // An open or lock state by a stateid's 16 bytes; null for none (the special stateids read as none).
    state_table::open_state* state_of(std::string_view stateid);
    std::string new_stateid(state_table::open_state s, uint32_t& seqid, std::string& other);
    uint32_t status_of(fs::fs_err e) const;

    const nfs_config& m_cfg;
    state_table& m_st;
    fs::backing& m_store;
    std::string m_peer;
    send_fn m_send;
    std::shared_ptr<bool> m_alive;
    std::deque<std::string> m_queue;
    bool m_running{false};
    std::function<void()> m_idle;
    std::function<bool(uint32_t)> m_upgrade;
    std::function<std::string()> m_principal_of;
    // The client certificate's name, asked once the connection speaks TLS.
    std::string m_principal;
    std::vector<fs::share> m_shares;
    int64_t m_shares_at{0};
    // The minor version of the COMPOUND running, which the attributes offered follow.
    uint32_t m_minor{1};
};

}   // namespace socketley::storage::nfs
