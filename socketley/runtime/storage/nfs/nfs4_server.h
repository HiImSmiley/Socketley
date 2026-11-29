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
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../../shared/crypto/krb5_crypto.h"
#include "../../../shared/net/oncrpc.h"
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
    // The domain the names of an ACL are given in (user@domain): the runtime's first --domain, "localdomain" else.
    std::string domain{"localdomain"};
    // The shard this worker is: a client id's top byte and a session id's first byte name the shard that keeps them,
    // which a new connection of the client is handed to (nfs_listener.h).
    uint32_t    shard{0};
    // Where the clients that hold state are written down (<dir>/.fs/nfs-clients.<shard>), so after a start they, and
    // only they, reclaim it in the grace period; empty for none kept.
    std::string records_path;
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
        // Who made it (RFC 8881 18.35.5's principal): "gss:" and the RPCSEC_GSS user, else "sys:" and AUTH_SYS's
        // uid and gid.
        std::string principal;
        // The last CREATE_SESSION's results, which a retry of its sequence id is given again (RFC 8881 18.36.4).
        std::string create_reply;
        // RECLAIM_COMPLETE came: what it had before the start is reclaimed.
        bool        reclaim_done{false};
        // Its delegations revoked and not yet freed (FREE_STATEID): SEQUENCE says so (RECALLABLE_STATE_REVOKED).
        uint32_t    revoked{0};
    };
    struct slot
    {
        uint32_t    seq{0};
        bool        replied{false};
        std::string reply;
        // The reply went from a file and was not kept: a retry is told so (RETRY_UNCACHED_REP).
        bool        uncached{false};
    };
    struct session
    {
        uint64_t          client{0};
        // The minor version CREATE_SESSION came in: a callback says the same, as a client finds its session by it (a
        // Linux client among its clients of that minor version alone).
        uint32_t          minor{1};
        // The back channel (CREATE_SESSION with CONN_BACK_CHAN, or BIND_CONN_TO_SESSION): the connection it is on, the
        // client's callback program, the security it asked for, and the sequence of its one slot.
        std::function<void(std::string record)> back_send;
        std::weak_ptr<bool> back_alive;
        uint32_t          cb_program{0};
        uint32_t          cb_flavor{0};
        // AUTH_SYS callbacks: the credential the client asked them made with (callback_sec_parms4).
        uint32_t          cb_uid{0};
        uint32_t          cb_gid{0};
        std::string       cb_machine;
        std::vector<uint32_t> cb_gids;
        uint32_t          cb_seq{0};
        std::vector<slot> slots;
        uint32_t          max_ops{16};
        uint32_t          max_request{0};
        uint32_t          max_response{0};
        uint32_t          max_cached{0};
    };
    // An open's state, or a lock's (lock_of naming the open it was taken under).
    struct open_state
    {
        uint64_t    client{0};
        uint32_t    seqid{1};
        fs::share   share;
        std::string key;
        // The file's id (its filehandle's), by which PUTFH finds the open once the file is removed under it.
        uint64_t    file_id{0};
        bool        write{false};
        bool        dirty{false};
        // OPEN's share_access and share_deny, which OPEN_DOWNGRADE lowers.
        uint32_t    access{0}, deny{0};
        // The open-owner: one open of a file per owner, which a further OPEN of it upgrades (RFC 8881 9.1.4).
        std::string owner;
        std::string lock_of;
        // A delegation (RFC 8881 10.2): read or write, its lease held by an open of its own, recalled over the back
        // channel of `session` when another client's open breaks it.
        uint32_t    deleg{0};
        // When it was recalled (0: not yet), and whether it was revoked, not returned within the lease after: its
        // stateid answers DELEG_REVOKED until the client frees it (RFC 8881 10.2.1, 8.2.4).
        int64_t     recalled_ms{0};
        bool        revoked{false};
        // A delegation's file's change attribute when it was granted, which the client's cache is of: told it while the
        // delegation is being recalled, so a write the recall let through before the DELEGRETURN is seen as a change once
        // the delegation is back (knfsd holds that write until then; a client told the new change under its delegation
        // took it as current and read its old pages on).
        uint64_t    deleg_change{0};
        std::string session;
        std::string fh;
        std::shared_ptr<fs::handle>  handle;
        std::shared_ptr<fs::staging> staging;
        // A lock state's byte ranges, as POSIX has them for its lock owner: a lock over its own replaces what it
        // covers, an unlock of a part leaves the rest (the open's handle holds them as handle_table ranges).
        std::vector<fs::range_req> ranges;
    };

    // An RPCSEC_GSS context (RFC 2203): the GSS key its AP-REQ left, the user its principal is, the sequence window
    // of the calls it took, and the sequence numbers of the tokens sent under it.
    struct gss_context
    {
        krb5::key   key;
        std::string user;
        uint32_t    seq_high{0};
        // Bit i: seq_high - i was taken.
        std::array<uint64_t, 2> seen{};
        uint64_t    sent{0};
        int64_t     used_ms{0};
    };
    static constexpr uint32_t gss_window = 128;
    static constexpr size_t max_gss = 4096;
    // Whether `seq` may be taken under `g` (new, within the window), and it marked taken.
    static bool gss_take(gss_context& g, uint32_t seq);

    std::unordered_map<uint64_t, client> clients;
    std::unordered_map<std::string, session> sessions;
    std::unordered_map<std::string, gss_context> gss;
    std::unordered_map<std::string, open_state> states;
    uint64_t next_client{1};
    uint32_t boot{0};

    // Clients silent past two leases forgotten, their opens closed; how many.
    size_t expire(int64_t now_ms, uint32_t lease_secs);
    // One client let go as expire() lets it go: its sessions, and its opens closed with their writes committed.
    void drop(uint64_t id);
    // The same, `done` once every open it had is closed (a conflicting OPEN or LOCK asked again after it).
    void drop(uint64_t id, std::function<void()> done);

    // The grace period after a start (RFC 8881 8.4.2): the owners of the clients written down before it, which only
    // reclaim until each says RECLAIM_COMPLETE or the period (one lease) is over.
    void load(const std::string& path, int64_t now_ms, uint32_t lease_secs);
    bool in_grace(int64_t now_ms) const { return now_ms < grace_until_ms && !reclaimable.empty(); }
    // A client with state is written down; one that is gone is struck off.
    void record(const std::string& owner);
    void forget(const std::string& owner);
    std::set<std::string> reclaimable;
    int64_t grace_until_ms{0};

    static constexpr size_t max_clients = 4096, max_states = 65536, max_slots = 64;

    // When a file's delegation was last recalled, by share and key: none is given for it again for a while, as knfsd
    // does. A client that opens the file again just after it returned one would otherwise hold a new read delegation
    // over the pages it cached before the write that recalled it, and read those on.
    std::unordered_map<std::string, int64_t> recalled_at;
    static constexpr int64_t recall_quiet_ms = 30000;
    bool recently_recalled(const std::string& share, const std::string& key, int64_t now_ms);
    void note_recall(const std::string& share, const std::string& key, int64_t now_ms);

private:
    void write_records() const;
    std::set<std::string> m_recorded;
    std::string m_records_path;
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
    bool busy() const { return m_in_flight != 0; }
    // Records taken and not yet answered (those running among them).
    size_t queued() const { return m_queue.size() + m_in_flight + (m_held ? 1 : 0); }
    // COMPOUNDs of a session on one connection (SEQUENCE first) run side by side, as many as this, each on its slot and
    // answered as it is done, the client taking the replies by XID (RFC 8881 2.10.6). One without a session
    // (EXCHANGE_ID, CREATE_SESSION, BIND_CONN_TO_SESSION, DESTROY_CLIENTID, a minor 0 one) runs alone, after those
    // before it, and those behind it wait for it.
    static constexpr uint32_t max_parallel = 16;
    // Told when a record is answered and none waits to run, so a listener that stopped reading reads again.
    void set_idle(std::function<void()> fn) { m_idle = std::move(fn); }
    // Where a reply that carries a file's bytes goes as they lie on disk: its framed head, the file's runs and its
    // tail; absent (or answering false) where the connection cannot send from a file, and READ answers from memory.
    using send_file_fn = std::function<bool(std::string head, std::vector<fs::file_piece> pieces, std::string tail)>;
    void set_send_file(send_file_fn fn) { m_send_file = std::move(fn); }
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
        // The file's generation (fs::node::generation), part of a file's handle: a file made again under the id is
        // another, and the handle of the one before stale. fs::any_generation in a handle written without one.
        uint32_t    generation{fs::any_generation};
        // A file removed while the client holds it open (a RENAME over it): the handle ends what is held of it --
        // CLOSE, LOCKU, DELEGRETURN -- and is stale to everything else. Never part of the filehandle's bytes.
        bool        gone{false};
        // The COMPOUND's current stateid while this is its current filehandle (RFC 8881 16.2.3.1.2): what OPEN,
        // LOCK, LOCKU and OPEN_DOWNGRADE gave last, empty for none (the invalid one). A new current filehandle comes
        // without one; SAVEFH and RESTOREFH carry it along. Never part of the filehandle's bytes.
        std::string sid;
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
        // The session's ca_maxresponsesize, and ca_maxresponsesize_cached where sa_cachethis asked for the reply to
        // be kept: the most a reply may come to (RFC 8881 2.10.6.4); 0 before SEQUENCE.
        uint32_t    max_response{0}, max_cached{0};
        uint32_t    uid{0}, gid{0};
        // Under RPCSEC_GSS: its context, sequence number and service, whose reply is signed or sealed as the call was.
        bool        gss{false};
        std::string gss_handle;
        krb5::key   gss_key;
        uint32_t    gss_seq{0};
        uint32_t    gss_service{0};
        // The RPCSEC_GSS user the call is of, which the shares it sees follow.
        std::string gss_user;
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
    // The opens writing through `st` hold bytes not committed again (a commit refused), for their COMMIT or CLOSE.
    void redirty(const std::shared_ptr<fs::staging>& st);
    void do_create(const std::shared_ptr<compound>& c);
    void do_remove(const std::shared_ptr<compound>& c);
    void do_rename(const std::shared_ptr<compound>& c);
    void do_setattr(const std::shared_ptr<compound>& c);
    void do_readlink(const std::shared_ptr<compound>& c);
    void do_lock(const std::shared_ptr<compound>& c, uint32_t opnum);
    void do_test_stateid(const std::shared_ptr<compound>& c);
    void do_open_downgrade(const std::shared_ptr<compound>& c);
    // A delegation of `key` for the compound's client where its session has a back channel and the open table
    // grants the lease: its open_delegation4 for the OPEN reply, OPEN_DELEGATE_NONE otherwise. `want` the OPEN's
    // delegation want bits: one asking for none is answered OPEN_DELEGATE_NONE_EXT, WND4_NOT_WANTED.
    void delegate(const std::shared_ptr<compound>& c, const fs::share& share, const std::string& key,
                  const std::string& fh, bool write, uint32_t want, std::function<void(std::string)> then);
    void recall(const std::string& other);
    // The open `other`, which may write, commits what it wrote when another open of the file asks (fs::handle's
    // on_flush), so that one reads it.
    void commit_when_asked(const std::string& other);
    // Whether an OPEN of `key` by `client` (to write where `write`) must wait (NFS4ERR_DELAY) for a delegation another
    // client holds of it: one in its way is recalled, and revoked once a lease has gone by since.
    bool deleg_in_way(const fs::share& share, const std::string& key, uint64_t client, bool write);
    // A revoked delegation's stateid, which READ, WRITE and DELEGRETURN answer DELEG_REVOKED.
    bool revoked(std::string_view stateid) const;
    void do_verify(const std::shared_ptr<compound>& c, bool want_same);
    // NFSv4.2.
    void do_allocate(const std::shared_ptr<compound>& c, uint32_t opnum);
    // ALLOCATE's or DEALLOCATE's work on a staging of the file.
    static void allocate_on(const std::shared_ptr<fs::staging>& st, uint32_t opnum, uint64_t off, uint64_t len,
                            std::function<void(fs::fs_err)> answer);
    // A WRITE or (DE)ALLOCATE under a special stateid (RFC 8881 8.2.3), of the current file: through an open made for
    // it that writes and lets every use be, NFS4ERR_LOCKED where another's share reservation or byte-range lock is
    // in its way, its bytes committed before `answer` (no state keeps them for a later COMMIT or CLOSE).
    void special_io(const std::shared_ptr<compound>& c, uint32_t opnum, uint64_t off, uint64_t len,
                    std::function<void(const std::shared_ptr<fs::staging>&, std::function<void(fs::fs_err)>)> work,
                    std::function<void()> answer);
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
    // Who the running call is: its RPCSEC_GSS context's user, else the client certificate's name.
    const std::string& principal() const { return m_gss_user.empty() ? m_principal : m_gss_user; }
    // RPCSEC_GSS: a context begun (an AP-REQ accepted), a call of one taken, and a reply signed or sealed for it.
    void gss_init(uint32_t xid, std::string token);
    // A call under RPCSEC_GSS: false when it was answered here (a NULL, a DESTROY, a refusal) or dropped (outside its
    // window); else its context's user set and its arguments, opened as its service says, in `args`.
    bool gss_call(std::string_view record, const oncrpc::call& call, compound& c, std::string& args);
    std::string gss_reply(const compound& c, std::string_view body);
    fs::who who_for(const fs::share& s) const;
    // What some attributes need beside the node: the share's space, and the ACL computed from the rights.
    struct attr_extras
    {
        bool space{false};
        uint64_t total{0}, free{0};
        bool acl{false};
        std::string aces;
    };
    // The attributes `want` asks of `n` (the node of `f`), as a bitmap and its values.
    std::string attrs(const fh& f, const fs::node& n, const std::vector<uint32_t>& want, uint32_t uid, uint32_t gid,
                      uint64_t change, const attr_extras* x = nullptr) const;
    // An nfsace4 list of what the rights let be done: OWNER@, the caller, each user and group the share names
    // (user@domain, a group with IDENTIFIER_GROUP), EVERYONE@ for "*".
    std::string aces_of(const fs::rights_view& v, bool directory) const;
    // A stateid argument read: the special {1, 0...0} taken as the COMPOUND's current stateid; false when it names
    // that one and there is none (NFS4ERR_BAD_STATEID).
    static bool take_stateid(compound& c, std::string& sid);
    // A courteous server's revocation (RFC 8881 8.3): the clients whose lease ran out that hold state on `key` of
    // `share` (not `asker`) let go, and `then` once their opens are closed; false when there are none, the conflict
    // then another's that still renews.
    bool revoke_expired(const fs::share& share, const std::string& key, uint64_t asker, std::function<void()> then);
    // RFC 8881 18.35.5's principal of the running call, as a client record keeps it.
    std::string principal_key(const compound& c) const;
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
    // Records running, and whether the one running must run alone.
    uint32_t m_in_flight{0};
    bool m_exclusive{false};
    // Whether a COMPOUND may run beside those running: one of a session, of their minor version and principal (which
    // the attributes and shares the connection keeps follow).
    bool runs_beside(const compound& c) const;
    // A COMPOUND taken that runs alone, waiting for those running to be done; nothing behind it runs before it.
    std::shared_ptr<compound> m_held;
    void start(std::shared_ptr<compound> c, bool beside);
    // A record answered: the next ones taken, and the listener told when none waits.
    void record_done();
    std::function<void()> m_idle;
    send_file_fn m_send_file;
    // A READ that ends its COMPOUND answered from the file: false where it cannot be, and READ reads into memory.
    bool read_from_file(const std::shared_ptr<compound>& c, std::vector<fs::file_piece>& pieces, uint64_t size_left,
                        uint64_t off);
    std::function<bool(uint32_t)> m_upgrade;
    std::function<std::string()> m_principal_of;
    uint32_t m_cb_xid{1};
    // The client certificate's name, asked once the connection speaks TLS.
    std::string m_principal;
    std::vector<fs::share> m_shares;
    int64_t m_shares_at{0};
    // A folder as READDIR gives it: every name, ordered by its cookie (a hash of the name), so a client that goes on
    // from a cookie misses nothing that was there and sees nothing twice however the folder changes meanwhile. Kept
    // for the few folders this connection reads, until the folder's change value moves.
    struct dir_item
    {
        uint64_t cookie{0};
        std::string name;
        fh f;
        fs::node n;
    };
    struct dir_list
    {
        std::string share, key;
        uint64_t change{0};
        int64_t at_ms{0};
        std::vector<dir_item> items;
    };
    std::vector<std::shared_ptr<dir_list>> m_dirs;
    void readdir_emit(const std::shared_ptr<compound>& c, const dir_list& d, uint64_t cookie,
                      const std::vector<uint32_t>& want, uint32_t room);
    // The principal the shares above were asked for, and the running call's RPCSEC_GSS user.
    std::string m_shares_for;
    std::string m_gss_user;
    // The minor version of the COMPOUND running, which the attributes offered follow.
    uint32_t m_minor{1};
};

}   // namespace socketley::storage::nfs
