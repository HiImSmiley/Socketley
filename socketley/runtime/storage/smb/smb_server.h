#pragma once
// One SMB 2/3 connection's conversation, as a server holds it: each message a client sends answered from the store
// through fs::backing, its sessions signed in with NTLMv2 inside SPNEGO, its answers signed and, where the session
// asks it, sealed. It owns no socket: frames come in by take() and go out through `send`, so a unit test drives it
// with bytes and the storage worker with its connections.
//
// Frames are answered as each is done, many at once, so one client's wait on the disk is no other's; a compound's
// messages in order, a related one taking the file, session and tree its predecessor named. A frame that changes the
// connection or a session (NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT) waits for every frame
// before it and holds every frame after it until it is answered.
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <vector>

#include "smb_codec.h"
#include "smb_compress.h"
#include "smb_crypto.h"
#include "smb_info.h"
#include "smb_rpc.h"
#include "../../../shared/storage/fs_backing.h"
#include "../../../shared/storage/fs_names.h"

namespace socketley::storage::smb
{

// What `socketley <storage> sessions` and `opens` show of a connection's sessions and open files.
struct session_view
{
    uint64_t    id{0};
    std::string user, address, device;
    bool        guest{false}, sealed{false};
    uint16_t    dialect{0};
    uint64_t    began_ms{0};
    size_t      trees{0}, opens{0};
};
struct open_view
{
    uint64_t    session{0};
    std::string user, share, key, stream;
    bool        directory{false}, writable{false};
    uint32_t    cached{0};
};

// What a shard's SMB connections did, for the storage runtime's stats (share_P76 8.7): answers by command, errors by
// status, payload bytes, sign-ins by method and result, lease and oplock breaks told.
struct smb_counters
{
    std::array<uint64_t, 19> ops{};
    std::map<uint32_t, uint64_t> errors;
    uint64_t bytes_read{0}, bytes_written{0};
    uint64_t logins_ntlm_ok{0}, logins_ntlm_fail{0}, logins_guest_ok{0}, logins_guest_fail{0};
    uint64_t logins_kerberos_ok{0}, logins_kerberos_fail{0};
    // Breaks told, by cause and by the protocol whose request made them (fs::break_cause, fs::break_proto).
    std::array<std::array<uint64_t, fs::break_protos>, fs::break_causes> breaks{};
    // COMPRESSION_TRANSFORM_HEADER frames opened and sent; connections that became a channel of a session.
    uint64_t compressed_in{0}, compressed_out{0}, channels_bound{0};
    // Connections this shard's QUIC endpoint took for a client another shard serves, relayed there.
    uint64_t relayed_to_shard{0};
    // Message bytes taken and sent sealed (a transform header's, before compression), by cipher id (1 AES-128-CCM,
    // 2 AES-128-GCM, 3 AES-256-CCM, 4 AES-256-GCM).
    std::array<uint64_t, 5> sealed_in{}, sealed_out{};
};
// What a shard's SMB connections hold now (share_P76 8.7): the folders watched by a CHANGE_NOTIFY waiting or kept,
// and the credits granted and not used yet, every channel's.
struct smb_gauges
{
    uint64_t watchers{0};
    uint64_t credits{0};
};

// Opens kept while their client is away (durable handles, MS-SMB2 3.3.5.9.6/7/10/12), by persistent id: who may take
// one back, the v2 CreateGuid it was made with, until when, and how it is let go of when its time is up. One table
// per shard, which every connection of the shard parks in and reconnects from.
struct durable_table
{
    struct entry
    {
        std::shared_ptr<void> open;
        std::string user;
        std::string create_guid;
        uint64_t    expires_ms{0};
        std::function<void()> release;
    };
    std::unordered_map<uint64_t, entry> parked;
    static constexpr size_t max_parked = 16384;
    // Persistent opens (a `persistent = on` share, CONTINUOUS_AVAILABILITY): a line each by persistent id, written to
    // `path` (<dir>/.fs/handles.<shard>) once a second when they changed, so a worker started again (an update)
    // parks them as its predecessor left them and their clients take them back.
    std::string path;
    std::map<uint64_t, std::string> persistent;
    bool persistent_dirty{false};
    // The lines written, when they changed; false with `why` when the file could not be.
    bool save(std::string& why);

    void expire(uint64_t now_ms)
    {
        for (auto it = parked.begin(); it != parked.end();)
            if (now_ms >= it->second.expires_ms)
            {
                auto release = std::move(it->second.release);
                it = parked.erase(it);
                if (release)
                    release();
            }
            else
                ++it;
    }
};

struct server_config
{
    // The server's names, as NTLM's CHALLENGE and a share's UNC path give them.
    std::string netbios_name{"SOCKETLEY"};
    std::string netbios_domain{"WORKGROUP"};
    std::string dns_name;
    std::array<uint8_t, 16> guid{};
    // A sign-in with no name and no proof is a guest's, which only a share that takes guests lets in.
    bool guests{false};
    // Ciphers offered, so a client may seal what it sends and is answered sealed; with `encrypt_required` every session
    // is sealed, and one that cannot seal is refused.
    bool encrypt{true};
    bool encrypt_required{false};
    uint64_t start_time{0};
    // The shard this server runs on, which every session ID it gives carries in its top byte (8.1): a reconnect or a
    // bound channel that lands on another shard knows where its session is.
    uint8_t shard{0};
    // Where its connections count what they do; none counts nothing.
    std::shared_ptr<smb_counters> counters;
    // Durable opens kept while their client reconnects; none keeps none.
    std::shared_ptr<durable_table> durable;
    // The names of the SIDs the shard's descriptors gave, which \lsarpc tells whichever connection asks (a client's
    // lookup comes on another connection than the descriptor did, as rpcclient's and a second Explorer window's do);
    // none: each connection keeps its own.
    std::shared_ptr<rpc::sid_names> sid_names;
    // A node of a storage cluster: the hosts of every node, this one first (in a referral by the name the client asked
    // it by), which each share is a DFS root of (MS-DFSC), so a client goes on at another node when one is gone; empty
    // for no DFS.
    std::vector<std::string> dfs_targets;
    // The shard's signed-in sessions by id and the connection holding each, which a second connection's binding
    // (multichannel) joins; none takes no binding.
    std::shared_ptr<struct session_registry> sessions;
    // The address the port listens on, empty for every one: what a multichannel client is told it may connect to.
    std::string bound;
};

class connection;
struct session_registry
{
    std::unordered_map<uint64_t, connection*> by_id;
    // The connections in the order they were made: a client's lease breaks go out on its oldest one still there.
    uint64_t made{0};
};

// The shard a session ID was given on.
inline uint8_t shard_of_session(uint64_t id)
{
    return static_cast<uint8_t>(id >> 56);
}

class connection : public std::enable_shared_from_this<connection>
{
public:
    using send_fn = std::function<void(std::string frame)>;
    // `now` gives the time as FILETIME, for NTLM's CHALLENGE and NEGOTIATE's answer.
    connection(const server_config& cfg, fs::backing& store, std::string peer, send_fn send,
               std::function<uint64_t()> now);
    ~connection();
    connection(const connection&) = delete;
    connection& operator=(const connection&) = delete;

    // A frame's bytes behind its 4-byte length, from `off` of those given; its answer goes out through `send`, perhaps
    // before this returns.
    void take(std::string frame, size_t off = 0);
    // Multichannel (MS-SMB2 3.3.5.5): another connection of the client bound to a session of this one is a channel
    // of it, its frames taken here, answered through its own send and push, its message ids its own window (carried
    // over from where it stands), its requests and answers signed with the channel's key.
    uint32_t add_channel(std::shared_ptr<connection> origin, send_fn send, send_fn push, std::function<void()> idle,
                         uint64_t session, std::string signing_key, uint64_t seq_low, uint64_t seq_high,
                         std::deque<bool> seq_used);
    void take_on(uint32_t channel, std::string frame, size_t off = 0);
    // A channel's connection went; the last of all of them going ends the connection as closing() does.
    void channel_gone(uint32_t channel);
    // This connection's own transport went: false when no channel is left, and the caller ends it with closing().
    bool primary_gone();
    // Where a binding that finished on this connection is told: the connection it is a channel of now, and which.
    void set_on_bound(std::function<void(std::shared_ptr<connection> primary, uint32_t channel)> fn)
    {
        m_on_bound = std::move(fn);
    }
    // Whether it takes no more frames for now: as many as it answers at once are under way, or one that waits for
    // them all is.
    bool busy() const { return m_barrier || m_inflight >= max_inflight || m_arrivals.size() >= max_inflight; }
    static constexpr size_t max_inflight = 64;
    // Where a large answer's signing or sealing runs, `done` back on the loop; unset, it runs in line.
    using offload_fn = std::function<void(std::function<void()> work, std::function<void()> done)>;
    void set_offload(offload_fn fn) { m_offload = std::move(fn); }
    // Where a large frame that came in is opened or has its signatures checked, when the process has cores beside its
    // shards' loops; unset, it is done in line, as take() reads it.
    void set_check_offload(offload_fn fn) { m_check_offload = std::move(fn); }
    static constexpr size_t offload_min = 256 * 1024;
    // The bound on work its listener's connections may have under way against the store: whether new work must wait,
    // told +1 as a command that starts work is dispatched and -1 as it is answered, and where to ask to be told when
    // it may go on. A command that only ends or answers something (a CLOSE, a break's acknowledgment) never waits,
    // so what holds the room is never what waits for it.
    struct work_gate
    {
        std::function<bool()> closed;
        std::function<void(int)> count;
        std::function<void(std::function<void()>)> when_open;
    };
    void set_work_gate(work_gate g) { m_gate = std::move(g); }
    // Called when the answer a busy frame waited on has gone, so the caller may take the next.
    void set_idle_listener(std::function<void()> fn) { m_idle = std::move(fn); }
    // Where an asynchronous answer goes, a frame of its own sent whenever it is made (`send` when unset).
    void set_push(send_fn fn) { m_push = std::move(fn); }
    // A client on the internet (over QUIC), whose READs a share compresses unasked: a LAN's are faster sent whole.
    void set_wan(bool on) { m_wan = on; }
    // The connection is over: every open file's writes are committed as a close would.
    void closing();
    // Once a second or so: the files written and quiet since are committed.
    void tick();
    // The persistent opens the durable table's file holds, each opened again and parked for its client to take back.
    static void restore_persistent(const server_config& cfg, fs::backing& store, uint64_t now_ms);
    // A persistent open as that file keeps it.
    struct open_record
    {
        uint64_t    id{0};
        std::string user, create_guid, share, key, fs_lease_key, lease_key;
        // The ClientGuid of the connection that made it, which a leased open is taken back by; empty in a line of
        // the builds before it was kept.
        std::string client_guid;
        bool        writable{false}, lease_v2{false}, leased{false}, oplock{false};
        uint32_t    access{0}, share_access{0}, cached{0}, durable_ms{0};
        std::vector<fs::range_req> locks;
        // The wall-clock time (ms) its client must be back by, set when it is parked; 0 while its client holds it.
        uint64_t    deadline_ms{0};
    };
    // What a sign-in may hold before it is done (audit R12-H1): sessions begun and not finished on a connection, the
    // client's NTLM NEGOTIATE and SPNEGO mechanism list kept for the MIC, and the time to finish it or to negotiate.
    static constexpr size_t   max_signing_in   = 4;
    static constexpr size_t   max_signin_bytes = 1024;
    static constexpr uint64_t signin_ms        = 10000;
    // Before a session of the connection was valid (audit full-1 M5): a frame is a NEGOTIATE or a SESSION_SETUP, whose
    // token is at most 64 KiB, and a connection with no session, never one or none any more, ends after this long.
    static constexpr size_t   max_frame_signing_in = 128 * 1024;
    static constexpr uint64_t sessionless_ms       = 60000;
    // Past it a WRITE to a pipe is refused until its answers are read; no answer of \srvsvc or \lsarpc is as long.
    static constexpr size_t   max_pipe_unread      = 256 * 1024;
    // The most message ids a client may hold unused at once, and what a session or a connection may hold besides
    // (share_P76 9.3, audit R12-H10): each past it is INSUFFICIENT_RESOURCES.
    static constexpr uint64_t credits_window    = 8192;
    static constexpr size_t   max_opens         = 16384;
    static constexpr size_t   max_trees         = 1024;
    static constexpr size_t   max_sessions      = 64;
    // What waits at once on a connection's channel (a CREATE behind a break, a lock, a CHANGE_NOTIFY, a read of an
    // empty pipe): one fewer than Windows' and Samba's 512 asynchronous credits, the next INSUFFICIENT_RESOURCES.
    static constexpr size_t   max_pending       = 511;
    static constexpr size_t   max_lock_elements = 64;
    // The named streams' bytes all of a connection's opens hold at once (each stream is held whole while open).
    static constexpr uint64_t max_stream_bytes_held = 256ull << 20;

    // What a test or the runtime's stats look at.
    size_t sessions() const { return m_sessions.size(); }
    // The longest frame the connection takes now: a signed-in client's, or a sign-in's.
    size_t frame_max() const { return m_had_session ? max_frame : max_frame_signing_in; }
    size_t opens() const { return m_opens.size(); }
    size_t leased_keys() const { return m_lease_opens.size(); }
    size_t pending() const { return m_pending.size(); }
    uint16_t dialect() const { return m_dialect; }
    // Its signed-in sessions and their open files, as the CLI lists them.
    void describe(std::vector<session_view>& sessions, std::vector<open_view>& opens) const;
    void gauges(smb_gauges& g) const;
    // Whether a session of it is `who`: its id (hex, as `sessions` prints it), its user or its client's address.
    bool matches(std::string_view who) const;
    // Ended at once, as a revocation ends it.
    void disconnect()
    {
        // Every channel's connection with it.
        for (auto& [id, ch] : m_channels)
            ch.push({});
        end();
    }
    bool primary_alive() const { return m_primary_alive; }
    void count_answer(uint16_t command, uint32_t status);
    // The mechanisms NEGOTIATE's SPNEGO token offers: Kerberos first where the backing takes tickets, then NTLM.
    std::string offered_mechs();
    // Whether a request it took is still to be answered: one being worked on, one waiting (a lock, CHANGE_NOTIFY),
    // one not yet taken up.
    // Whether the streams this connection holds may grow by `more` bytes.
    bool stream_room(uint64_t more) const;
    bool owes_answers() const { return m_inflight > 0 || !m_pending.empty() || !m_arrivals.empty(); }

private:
    struct tree
    {
        uint32_t   id{0};
        bool       ipc{false};
        fs::share  share;
    };
    struct session
    {
        uint64_t   id{0};
        // The session a reconnecting client named (PreviousSessionId): ended once this one is signed in.
        uint64_t   previous{0};
        bool       valid{false};
        bool       guest{false};
        // A guest sign-in that mesh_login made its mesh user's session: the protocol's guest (no key, no signing),
        // the store's user of this name (who::account says whence).
        std::string mesh_user, mesh_account;
        // Every request taken sealed and every answer given so (the drive's --smb ...,seal), or a client that has
        // sealed one of its own.
        bool       encrypt{false};
        bool       client_seals{false};
        fs::who    who;
        std::string preauth;
        std::string server_challenge;
        std::string ntlm_negotiate, ntlm_challenge;
        // A Kerberos sign-in's answer (the AP-REP) and the mechanism it was made under, sent with the success.
        std::string answer_token, answer_mech;
        bool        kerberos{false};
        bool        iakerb{false};
        // The mechanisms the client's SPNEGO init offered, as sent, and whether a mechListMIC must close the sign-in:
        // NTLM was not its first choice (RFC 4178 5), as Windows, offering Kerberos first, checks.
        std::string mech_types;
        bool       mic_due{false};
        // The script's on_session has allowed it.
        bool       hooked{false};
        // A binding's sign-in (multichannel): the session is another connection's, which this one joins.
        bool       binding{false};
        // When its sign-in began, which it has a bound to finish in.
        uint64_t   began_ms{0};
        // Which of the connection's sign-ins it was (1 the first): the one given up for another is the first begun.
        uint64_t   begun{0};
        std::string key;
        session_keys keys;
        uint64_t   nonce{0};
        std::map<uint32_t, tree> trees;
        // Its files open, which max_opens bounds.
        size_t     opens{0};
    };
    struct open
    {
        file_id    id;
        uint64_t   session{0};
        uint32_t   tree{0};
        std::string key;
        bool       directory{false};
        bool       writable{false};
        // The access the CREATE asked for, as it named it.
        uint32_t   access{0};
        bool       delete_on_close{false};
        // The bytes are to be made new (a create or an overwrite) rather than staged from the object's.
        bool       fresh{false};
        // The room this open was said to take (a CREATE's AlSi, a SET_INFO of FileAllocationInformation), held for it as
        // Windows holds a reservation until the handle goes: what its queries answer while its bytes take less.
        uint64_t   allocation{0};
        bool       dirty{false};
        // The writes counted when a commit made the file visible (a CREATE of a new file), ~0 for none: a close with no
        // write since commits it as that one did, its syncs left to the client's FLUSH (names_until_flush).
        uint64_t   visible_writes{~uint64_t{0}};
        // The file was renamed through this open: its CLOSE tells the folder's watchers of attributes, as Windows does
        // when the handle that renamed it goes (smbtorture smb2.notify.mask-change).
        bool       renamed{false};
        // Writes taken, when the last was, and the commit under way with what waits for it.
        uint64_t   writes{0};
        uint64_t   last_write_ms{0};
        // Writes handed to the staging and not answered yet.
        uint32_t   writes_out{0};
        // The client set the last write time on this handle, or said not to move it (-1, MS-FSCC 2.4.7): the
        // handle's writes leave it, until -2.
        bool       write_time_fixed{false};
        // What FilePositionInformation set on the handle, given back as set (the server reads at no position).
        uint64_t   position{0};
        // The file's time before a write through a handle that fixed it, which the write leaves it at.
        int64_t    held_ft{0};
        uint8_t    held_sub{0};
        bool       held_set{false};
        // The key FSCTL_SRV_REQUEST_RESUME_KEY gave for it, which names it as a COPYCHUNK's source.
        std::string resume_key;
        // Opened as it was at a time (a TWrp context, a @GMT path): when, and a file's version read; never written.
        int64_t    at_ms{0};
        std::string version_id;
        // Opened in the recycle view: a file behind its delete marker (version_id), which a rename restores and a
        // delete purges, or a folder of the view.
        bool       recycled{false};
        // QUERY_QUOTA_INFO gave its entry: the next asks without RestartScan are at the end.
        bool       quota_told{false};
        // Opened with the POSIX create context: names as written (any byte but '/' and NUL, case kept and compared),
        // and the owner's ids and mode answered.
        bool       posix{false};
        uint32_t   posix_uid{1000}, posix_gid{1000};
        // A durable open (DHnQ, DH2Q): kept for `durable_ms` when its connection is lost, a v2 one by its CreateGuid.
        bool       durable{false};
        uint32_t   durable_ms{0};
        // Made resilient by FSCTL_LMR_REQUEST_RESILIENCY (durable too), which SMB 2.1's lock replay asks of it.
        bool       resilient{false};
        // Its LOCKs' sequence numbers by bucket (Open.LockSequenceArray, MS-SMB2 3.3.5.14): 0 none, else number + 1.
        std::array<uint8_t, 64> lock_seq{};
        std::string create_guid;
        // Persistent too: written to the durable table's file, so a worker started again keeps it; and what it was
        // opened with, which the next worker opens it with again.
        bool       persistent{false};
        uint32_t   share_access{0};
        std::string fs_lease_key;
        // A persistent open's user and share as its line in the durable file names them, and the byte-range locks it
        // holds, which that line keeps for the next worker too (MS-SMB2 3.3.5.9.12: a CA handle keeps its locks).
        std::string persist_user, persist_share;
        std::vector<fs::range_req> held;
        // The client that made it (its ClientGuid) and the application instance it was made under
        // (SMB2_CREATE_APP_INSTANCE_ID and _VERSION), which a later open of the same instance from another client
        // closes it by (MS-SMB2 3.3.5.9.13).
        std::string client_guid;
        // The ChannelSequence its client last sent a change with (its CREATE's at first; MS-SMB2 3.3.5.2.10).
        uint16_t    channel_seq{0};
        // A parked open's commit under way, and what waits for it to be done.
        std::shared_ptr<std::vector<std::function<void()>>> parked_commit;
        std::string app_id;
        bool        app_versioned{false};
        uint64_t    app_high{0}, app_low{0};
        // A named stream of the file (`name:stream`, share_P76 8.2.5): its bytes held here whole, written to the
        // stream area at a FLUSH or the CLOSE when changed.
        std::string stream;
        std::string stream_bytes;
        bool       committing{false};
        std::vector<std::function<void(uint32_t)>> after_commit;
        std::shared_ptr<fs::staging> staging;
        // Its share modes, and the bytes it was opened on.
        std::shared_ptr<fs::handle> handle;
        fs::node   n;
        // A listing being given out: what was read and how far, and where the store's pages go on.
        std::vector<fs::entry> listed;
        size_t     listed_at{0};
        bool       listing_started{false};
        bool       listing_more{false};
        std::string list_after;
        std::string pattern;
        // The listing's pattern, taken apart once for all its names.
        fs::dos_pattern matcher;
        // IPC$'s \srvsvc, and what it answered that the client has not read yet.
        std::shared_ptr<rpc::pipe> pipe;
        std::string pipe_out;
        // Its lease as the client named it (or its oplock, an `oplock`), what it caches, and a break the client is yet
        // to acknowledge.
        bool       leased{false};
        bool       oplock{false};
        lease_ctx  lease;
        // The version the lease was made with, which its breaks are told in (MS-SMB2 3.3.5.9.8, 3.3.5.9.11).
        bool       lease_v2{false};
        uint32_t   cached{0};
        bool       breaking{false};
        uint32_t   breaking_to{0};
        // Counts the breaks told it, so an acknowledgment's answer clears only the break it acknowledged, not a newer
        // one that came while the table took it in.
        uint32_t   break_seq{0};
        // A folder's watch (CHANGE_NOTIFY): let go of with the open; the changes it asked to hear of, kept until a
        // request takes them or more than fit one came (`notify_over`); the request waiting for them, by async id.
        // The first request's buffer bounds what is kept between requests (as Windows sizes it), each request's
        // what its answer carries; the requests waiting, oldest first, and whether the watch is had yet.
        std::shared_ptr<void> watch;
        bool       watch_asked{false};
        bool       watch_ready{false};
        bool       watch_tree{false};
        uint32_t   watch_filter{0};
        uint32_t   notify_cap{0};
        std::vector<std::pair<uint32_t, std::string>> notify_events;
        // The bytes build_notify_info makes of them, counted as each comes.
        size_t     notify_bytes{0};
        bool       notify_over{false};
        std::deque<std::pair<uint64_t, uint32_t>> notify_queue;
    };
    // The compound being answered: its messages, each answer as it is made, and what a related one takes.
    struct work
    {
        std::vector<std::string_view> parts;
        // The bytes the frame came in, which a write's data is passed on in until it is written, and the frame in them.
        std::shared_ptr<std::string> buf;
        std::string_view frame;
        // The frame's one answer begins at this offset of answers[0], the room before it for what precedes it on
        // the wire; 0 when its answers are made to be joined.
        size_t answer_at{0};
        size_t at{0};
        std::vector<std::string> answers;
        file_id last_id{related_id};
        // The message being taken is related to the one before it.
        bool related{false};
        uint64_t last_session{0};
        uint32_t last_tree{0};
        // What the related messages after it are answered (MS-SMB2 3.3.5.2.7.2, as Samba does): a CREATE's failure, or
        // INVALID_PARAMETER for a first message that says it is related; and whether the last message's session was
        // not found, after which a related one is INVALID_PARAMETER.
        uint32_t chain_err{0};
        bool session_failed{false};
        bool sealed{false};
        uint64_t sealed_session{0};
        // A READ's answer the client asked compressed, or one of a share that compresses.
        bool compress{false};
        // The channel it came by (multichannel), 0 for the connection's own.
        uint32_t channel{0};
        // A session or tree the message being answered made, whose id its answer's header carries.
        uint64_t made_session{0};
        uint32_t made_tree{0};
        // A SESSION_SETUP naming a session another connection holds (a binding's first leg, or a sign-in refused for
        // it): its answer is signed with that session's key.
        uint64_t elsewhere{0};
        // The message being answered went asynchronous under this id, and every one of the frame that did.
        uint64_t async_id{0};
        std::vector<uint64_t> went_async;
        // It changes the connection or a session, so nothing else runs beside it.
        bool barrier{false};
        // Its answer, signed or sealed off the loop and framed, waiting to be sent.
        std::shared_ptr<std::string> offloaded;
        // Its messages' signatures, checked off the loop with the key each one's session had as it came: 1 holds,
        // 0 does not, -1 not checked there; the key beside it, which the check stands for only while it is unchanged.
        std::vector<int8_t> sig;
        std::vector<std::string> sig_key;
    };
    // A frame as it came, checked off the loop when it is large, and taken in the order frames came once its check
    // is back.
    struct arrival
    {
        std::shared_ptr<work> w;
        bool ready{false};
        // Opened off the loop (a sealed frame), or found not to open.
        bool opened{false};
        bool bad{false};
    };
    std::deque<std::shared_ptr<arrival>> m_arrivals;
    offload_fn m_check_offload;
    // A large frame's check sent to the offload, true; false when it is checked in line as it is taken.
    bool check_off_loop(const std::shared_ptr<arrival>& a);
    // The frames whose checks are back, in the order they came.
    void take_arrived();
    void proceed(const std::shared_ptr<work>& w, bool opened);
    // One answer's signing or sealing, taken off the connection: what it needs of the session, copied on the loop.
    struct crypt_job
    {
        std::string m;
        size_t      start{0};
        bool        seal{false};
        bool        sign{false};
        uint16_t    dialect{0};
        uint16_t    signing{0};
        uint16_t    cipher{0};
        std::string key;
        uint64_t    nonce{0};
        uint64_t    sid{0};
        // Compressed after it is signed and before it is sealed, when it pays (MS-SMB2 3.1.4.4).
        compress_choice compress{};
        // Whether run() sent it compressed (only what shrinks is).
        bool compressed{false};
        void run();
        std::string done();
    };
    crypt_job crypt_of(work& w);
    // `msg` sealed for session `sid` under its key and next nonce, counted in sealed_out.
    std::string seal_out(uint64_t sid, std::string_view encrypt_key, uint64_t& nonce, std::string_view msg);
    uint16_t cipher() const;
    offload_fn m_offload;
    // A request answered STATUS_PENDING whose answer comes later: a lock that waits for the ranges it wants, or a
    // CREATE for another client's lease to be broken (`retry`, called with the async id).
    struct waiting
    {
        std::shared_ptr<std::function<void(uint64_t)>> retry;
        header   req;
        bool     sealed{false};
        uint32_t channel{0};
        uint64_t vid{0};
        std::vector<fs::range_req> ranges;
        // A LOCK's bucket and number, recorded in its open once it is granted (0: none).
        uint32_t lock_bucket{0};
        uint8_t  lock_number{0};
        // Its interim answer is still in the frame being answered, so its final one waits for that to go.
        bool     interim_out{false};
        bool     trying{false};
        bool     again{false};
        // The final answer made while the interim was still held.
        bool     done{false};
        uint32_t done_status{0};
        std::string done_body;
        // The rest of a related compound, which waits for this one's answer (MS-SMB2 3.3.5.2.7.2).
        std::function<void()> after;
        // A wait with no interim answer (a rename held by a lease break, as Windows holds one): its answer goes in its
        // frame as a request's own does, once it comes, CANCEL and the session's end reaching it as any other's.
        std::function<void(uint32_t, std::string)> answer_now;
        // A CHANGE_NOTIFY waiting for changes, which its open's CLOSE ends with STATUS_NOTIFY_CLEANUP.
        bool notify{false};
        // A READ of a named pipe with nothing in it, answered once the pipe has an answer (its length the most it
        // takes); the pipe's CLOSE ends it with PIPE_BROKEN.
        bool pipe_read{false};
        uint32_t read_length{0};
    };
    // An answer's body, with `room` bytes at its front for its header and what goes before that on the wire (the frame's
    // length, a transform header), so a large one is sent from where it was read into.
    struct answer_body
    {
        std::string bytes;
        size_t      room{0};
        answer_body() = default;
        answer_body(std::string b) : bytes(std::move(b)) {}
        answer_body(std::string b, size_t r) : bytes(std::move(b)), room(r) {}
    };
    // A message's reply, carried into every step of its work: a copy shares the callable, it does not clone it.
    class reply
    {
    public:
        reply() = default;
        reply(std::nullptr_t) {}
        template <class F, class = std::enable_if_t<!std::is_same_v<std::decay_t<F>, reply> &&
                                                    std::is_invocable_v<std::decay_t<F>&, uint32_t, answer_body>>>
        reply(F&& f) : m_f(std::make_shared<fn_of<std::decay_t<F>>>(std::forward<F>(f)))
        {
        }
        void operator()(uint32_t status, answer_body body) const { m_f->call(status, std::move(body)); }
        explicit operator bool() const { return m_f != nullptr; }

    private:
        struct base
        {
            virtual ~base() = default;
            virtual void call(uint32_t status, answer_body body) = 0;
        };
        template <class F>
        struct fn_of final : base
        {
            explicit fn_of(F&& x) : f(std::move(x)) {}
            explicit fn_of(const F& x) : f(x) {}
            void call(uint32_t status, answer_body body) override { f(status, std::move(body)); }
            F f;
        };
        std::shared_ptr<base> m_f;
    };

    void next(const std::shared_ptr<work>& w);
    void finish(const std::shared_ptr<work>& w);
    void answer(const std::shared_ptr<work>& w, const header& h, uint32_t status, answer_body body);
    // The bytes a frame's answers go out as: joined into one compound, or the one answer where it was made.
    std::string framed_joined(work& w);
    std::string framed_in_place(work& w);
    // Sealed, each interim answer in a frame of its own, the answers before and after it in theirs (finish).
    std::string framed_interims_apart(work& w);
    void dispatch(const std::shared_ptr<work>& w, const header& h, std::string_view msg, reply r);
    void dispatch_one(const std::shared_ptr<work>& w, const header& h, std::string_view msg, reply r);
    // How many holds there are, and the rest of the compounds whose waiting command was ended under them: run when
    // the outermost hold ends, never inside what ended it, which may use a session or tree the rest takes away.
    uint32_t m_dispatching{0};
    std::vector<std::function<void()>> m_after_due;
    // Held while a command is dispatched and by whatever else ends waiting requests (a CLOSE's answer, a server's
    // close, the end of a session): what it ends goes on after it.
    struct holding_after
    {
        connection& c;
        std::shared_ptr<bool> alive;
        explicit holding_after(connection& conn) : c(conn), alive(conn.m_alive) { ++c.m_dispatching; }
        ~holding_after();
        holding_after(const holding_after&) = delete;
        holding_after& operator=(const holding_after&) = delete;
    };

    void do_negotiate(std::string_view msg, reply r);
    void do_smb1_negotiate(bool any, reply r);
    void do_session_setup(const std::shared_ptr<work>& w, const header& h, std::string_view msg, reply r);
    // The sign-in of session `sid` ended, held or not, and answered.
    // A durable open's reconnect (DHnC, DH2C) from this session: the parked open taken back, answered as its CREATE.
    bool durable_reconnect(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, const create_req& q, reply& r);
    // A CREATE replayed on another channel (SMB2_FLAGS_REPLAY_OPERATION, MS-SMB2 3.3.5.9.10): the open its DH2Q's
    // CreateGuid made in this session is answered again, not made twice; false where there is none.
    bool create_replay(const std::shared_ptr<work>& w, const header& h, uint64_t sid, const create_req& q, reply& r);
    void kerberos_setup(const std::shared_ptr<work>& w, const header& h, std::string_view msg, std::string token,
                        std::string mech, reply r);
    // A session made for a Kerberos sign-in (none past the limits: 0), its first request hashed in.
    uint64_t kerberos_session(const std::shared_ptr<work>& w, std::string_view msg);
    // An AP-REQ accepted for session `sid` and the sign-in finished, answered under `mech`.
    void kerberos_finish(uint64_t sid, std::string token, std::string mech, reply r);
    // IAKerb (share_P76 6.3.3): a client with no way to the KDC sends its KDC messages in SESSION_SETUP, which go to
    // the backing's KDC and back, until its AP-REQ.
    void iakerb_step(const std::shared_ptr<work>& w, const header& h, std::string_view msg, std::string token,
                     bool first, reply r);
    void signed_in(uint64_t sid, bool ok, std::string key, uint32_t ntlm_flags, bool client_mic, bool wrapped, reply r);
    void do_tree_connect(const std::shared_ptr<work>& w, uint64_t sid, std::string_view msg, reply r);
    void do_create(const std::shared_ptr<work>& w, const header& h, uint64_t sid, uint32_t tid, std::string_view msg,
                   reply r);
    // The CREATE once its name is a path (a file opened by id has had its key looked up and written as one).
    // A CREATE of a file as it was at `at_ms` (a TWrp context): read only, the version then, no share modes.
    // SET_INFO on a file of the recycle view: a rename out of it restores, a delete purges; nothing else.
    void set_info_recycled(open& o, const set_info_req& q, reply r);
    // The Security Descriptor a file is shown with, computed from what the rights let whom do (share_P76 6.2): owner
    // the bucket's owner, Administrators and the share file's users and groups beside the caller; SIDs in a domain of
    // the server's GUID, a user's RID from its name.
    security_desc computed_security(const fs::rights_view& v, bool directory) const;
    sid user_sid(std::string_view name) const;
    void security_of(open& o, uint32_t additional, std::function<void(uint32_t, security_desc)> cb);
    void create_stream(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, create_req q, std::string key,
                       std::string stream, reply r);
    // FileStreamInformation of a file: its own bytes and each named stream with its size.
    void stream_list(open& o, std::function<void(uint32_t, std::string)> cb);
    void create_recycled(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, create_req q, std::string key,
                         bool view_root, reply r);
    void create_at_time(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, create_req q, std::string key,
                        int64_t at_ms, reply r);
    void do_create_named(const std::shared_ptr<work>& w, const header& h, uint64_t sid, uint32_t tid, create_req q,
                         reply r);
    void do_break_ack(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, std::string_view msg, reply r);
    // Another connection of this client (its ClientGuid) whose open holds lease `key` under a session of the same user
    // as `sid`, and that session; null for none.
    std::pair<connection*, uint64_t> lease_elsewhere(const std::array<uint8_t, 16>& key, uint64_t sid) const;
    // A break of the lease or oplock `vid` holds, told to the client in a frame of its own.
    void send_break(uint64_t vid, const fs::lease_break& b);
    // The connection a lease break of this client goes out on: its oldest one of this shard still there (MS-SMB2
    // 3.3.4.7 leaves which to the server; Windows and Samba use that one, smbtorture smb2.lease.v2_complex1).
    connection* lease_channel();
    // The lease or oplock a CREATE asks, into `ask` (a lease is the client's GUID and its key; an oplock a lease of
    // its own named by this connection): `asked` the lease context, `leased` or `oplock` which it was.
    void lease_ask(const create_req& q, bool dir, fs::open_ask& ask, lease_ctx& asked, bool& leased, bool& oplock);
    // The CREATE's answer of what the table granted: the lease context in the lease's version, or the oplock level.
    void lease_answer(create_resp& a, const open& o, const lease_ctx& asked, bool leased, bool oplock,
                      const fs::open_got& got);
    // Where the open `vid`'s handle sends its breaks and its asks to commit: this connection.
    void route_breaks(const open& o);
    void do_close(uint64_t vid, std::string_view msg, reply r);
    void do_read(const std::shared_ptr<work>& w, const header& h, uint64_t vid, std::string_view msg, reply r);
    void do_change_notify(const std::shared_ptr<work>& w, const header& h, uint64_t vid, std::string_view msg, reply r);
    // A change under a folder an open watches, and the answer that gives it what was kept.
    void notified(uint64_t vid, const fs::key_change& c);
    std::pair<uint32_t, std::string> notify_take(open& o, uint32_t room);
    // What waits for an open's watch to be had: the interim answers of the requests made meanwhile.
    std::unordered_map<uint64_t, std::vector<std::function<void()>>> m_watch_ready_then;
    void do_write(const std::shared_ptr<work>& w, uint64_t vid, std::string_view msg, reply r);
    void do_flush(uint64_t vid, reply r);
    void do_query_directory(uint64_t vid, std::string_view msg, reply r);
    void do_query_info(uint64_t vid, std::string_view msg, reply r);
    void do_set_info(const std::shared_ptr<work>& w, const header& h, uint64_t vid, std::string_view msg, reply r);
    void do_ioctl(open* o, std::string_view msg, reply r);
    void do_copychunk(open* o, const ioctl_req& q, reply r);
    // FSCTL_DUPLICATE_EXTENTS_TO_FILE(_EX): a range of another open's file into this one, made by the server as a
    // COPYCHUNK's chunks are (a clone where the file system has one), 16 MiB at a time.
    void do_duplicate_extents(open* o, const ioctl_req& q, reply r);
    // The file system controls of a file or folder (snapshots, sparse, zeroing, ranges, object ID, compression, trim);
    // false for a control it does not know.
    bool do_file_control(open* o, const ioctl_req& q, reply r);
    void zero_range(uint64_t vid, uint64_t off, uint64_t end, std::function<void(fs::fs_err)> done);
    // An open's bytes as a READ of them reads them; false when its share is gone.
    bool read_open(open& o, uint64_t off, uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> give);
    // Bytes into an open's staging as a WRITE puts them, `done` once they are on it.
    // The file's last write time as its staging or another open of it on the shard has it, on the open.
    void took_write_time(open& o);
    // A write, a copy or a size change through the open: it moves the file's time unless the open fixed it.
    void wrote_through(open& o);
    // The file's time as it stands, kept by an open that fixed it, before its write.
    void hold_write_time(open& o);
    void write_staged(open& p, uint64_t vid, uint64_t at, std::string_view data, std::shared_ptr<const void> keep,
                      std::function<void(fs::fs_err)> done);
    // `len` bytes at `from` of the file `src` holds open put at `at` of an open's staging by the file layer itself, as
    // write_staged would put them; fs_err::not_supported, nothing written, where it cannot.
    void copy_staged(open& p, uint64_t vid, std::shared_ptr<fs::handle> src, uint64_t from, uint64_t len, uint64_t at,
                     std::function<void(fs::fs_err)> done);
    void do_lock(const std::shared_ptr<work>& w, const header& h, uint64_t vid, std::string_view msg, reply r);
    // A request gone asynchronous answered at last, in a frame of its own signed or sealed as its request was.
    void complete(uint64_t async_id, uint32_t status, std::string body);
    // How many wait on `channel` (max_pending); the reads of pipe `vid` that wait given what it has.
    size_t pending_on(uint32_t channel) const;
    void serve_pipe_reads(uint64_t vid);
    // Every waiting request that `which` picks answered with `status`, as a CLOSE or a CANCEL ends it: under a hold,
    // so the rest of an ended request's compound runs after the caller, never under what the caller still uses.
    void end_waiting(const holding_after& held, const std::function<bool(const waiting&)>& which, uint32_t status);
    // Each lock and CREATE that waits tried again, after another open's locks or leases changed.
    void retry_locks();
    // What the oplocks a client sees stand for in the table's lease states.
    static uint32_t cached_of_oplock(uint8_t level);
    static uint8_t oplock_of_cached(uint32_t cached);
    void open_pipe(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, const create_req& q, reply r);

    // The open a request names, or the one its compound's last CREATE made; null when there is none of its tree.
    open* find_open(const std::shared_ptr<work>& w, const file_id& id, uint64_t session_id, uint32_t tree_id);
    // The open's staging, made from its object's bytes or empty, and its writes made the object; both by its id.
    void staged(uint64_t vid, std::function<void(uint32_t)> then);
    // `visible`: a file a CREATE made, committed empty so a stat finds it, with nothing synced (its close's commit
    // syncs it; fs::staging::commit_visible).
    void commit(uint64_t vid, std::function<void(uint32_t)> then, bool visible = false);
    void fill_listing(uint64_t vid, query_directory_req q, std::string out, size_t last, bool first, reply r);
    open* open_of(uint64_t vid);
    // An open the client leaves without a CLOSE (a disconnect, LOGOFF, TREE_DISCONNECT), settled as its CLOSE would be.
    void let_go(open& o);
    // A durable open parked for its client to come back to, for its time; any other let go of.
    void park_or_let_go(open& o, uint64_t now_ms);
    // A session ended as a reconnect ends the one it names (MS-SMB2 3.3.5.5.3): its waits answered, its durable
    // opens parked for the new one to reclaim, the rest let go of.
    void end_session(uint64_t sid);
    // The PreviousSessionId of the SESSION_SETUP being taken, which the session it makes keeps, and the session id
    // its header names (a re-authentication's).
    uint64_t m_setup_previous{0};
    uint64_t m_setup_session{0};
    // Re-authentication (MS-SMB2 3.3.5.5.3): a SESSION_SETUP on a valid session signs in again under its id, the
    // session kept aside meanwhile with its keys; it comes back when the same user has signed in, and is ended when
    // the sign-in fails. True when the setup being taken is one, the session set aside.
    bool begin_reauth();
    std::unordered_map<uint64_t, session> m_reauth_saved;
    // The signing key of a session a failed re-authentication ended, for the one answer that says so.
    void farewell(uint64_t sid, const std::string& key);
    std::unordered_map<uint64_t, std::string> m_farewell_keys;
    // What let_go does, with the share and the user given: an open whose connection is gone (a durable one
    // whose time ran out) is let go of so too.
    static void release(fs::backing& store, open& o, const fs::share& share, const fs::who& who);
    const fs::share* share_of(const open& o) const;
    fs::who who_of(const open& o);
    info_entry entry_of(const open& o) const;
    file_basics basics_of(const fs::node& n) const;
    uint32_t status_of(fs::fs_err e) const;

    // Whether the connection is still there when the store answers, which a callback looks at first.
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    const server_config& m_cfg;
    fs::backing&         m_store;
    std::string          m_peer;
    send_fn              m_send;
    std::function<uint64_t()> m_now;
    // SMB3 POSIX extensions negotiated (3.1.1 with the context).
    bool m_posix{false};
    // A path of a POSIX open: '/' between names, as Linux's cifs sends them on a mount with -o posix (and '\', as
    // other clients do), every other byte but NUL the name's own.
    static fs::fs_err posix_path(std::string_view name, std::string& out);
    bool posix_asked(const create_req& q) const;
    std::function<void()> m_idle;
    send_fn              m_push;
    // The frames under way, whether one of them holds the rest, and a frame that waits for them to be done; whether
    // take() is on the stack, so an answer made in it goes out with the rest of what the caller reads.
    size_t               m_inflight{0};
    bool                 m_barrier{false};
    std::shared_ptr<work> m_barrier_next;
    bool                 m_in_take{false};
    void start(const std::shared_ptr<work>& w);
    // The frame's answer, or the end of the connection, through `send` within take() and `push` after it.
    void deliver(std::string frame);
    // The connection is over at once: nothing more is taken or answered (MS-SMB2's "terminate the connection").
    void end();
    // The compounds whose next command waits for the work gate, oldest first, and whether the gate was asked to say.
    work_gate m_gate;
    std::deque<std::shared_ptr<work>> m_gated;
    bool m_gate_asked{false};
    // Apple's AAPL extension, once a Mac asked the server about it on this connection: listings then carry
    // READ_DIR_ATTR's fields.
    bool m_aapl{false};
    // A CREATE's close, a delete-on-close or a rename answered before its syncs (fs::backing::names_until_flush):
    // the next FLUSH on this connection waits for the group sync that makes them durable.
    bool m_names_unsynced{false};
    std::string aapl_reply(std::string_view req, const fs::share& share, const create_req& q);
    void resume_gated();
    static bool starts_work(uint16_t command);
    // An open made and one let go, counted against its session's max_opens.
    void keep_open(open o);
    void drop_open(uint64_t vid);
    bool                 m_ended{false};
    // Its place among the shard's connections (session_registry::made), 0 with no registry.
    uint64_t             m_order{0};
    // MS-SMB2 3.3.1.1's command sequence window: the message ids the client may still use, [m_seq_low, m_seq_high),
    // and which of them it already has; each id is taken once, a request outside it or reused ends the connection.
    // consume(channel, ...) below; and the credits an answer grants, as many as asked up to what keeps the window
    // within credits_window (grant(channel, ...)).
    uint64_t             m_seq_low{0};
    uint64_t             m_seq_high{1};
    std::deque<bool>     m_seq_used{false};
    // The channels bound to this connection's sessions (multichannel), and which one take_on() runs for.
    struct channel_state
    {
        // The channel's own connection, which its listener lets go at the binding, perhaps inside that connection's
        // own frame: it lives until the channel goes.
        std::shared_ptr<connection> origin;
        send_fn send, push;
        std::function<void()> idle;
        uint64_t session{0};
        std::string signing;
        uint64_t seq_low{0}, seq_high{1};
        std::deque<bool> seq_used{false};
    };
    std::map<uint32_t, channel_state> m_channels;
    uint32_t             m_next_channel{1};
    uint32_t             m_take_channel{0};
    bool                 m_primary_alive{true};
    // A binding finished on this connection, done once its answer went: the session, the channel's signing key.
    bool                 m_bind_due{false};
    uint64_t             m_bind_sid{0};
    std::string          m_bind_key;
    // The session id a binding's sign-in takes in place of a new one.
    uint64_t             m_bind_next{0};
    std::function<void(std::shared_ptr<connection>, uint32_t)> m_on_bound;
    bool consume(uint32_t channel, uint64_t mid, uint16_t charge);
    uint16_t grant(uint32_t channel, uint16_t asked);
    // The frame through the channel's send (or push outside take), or the connection's own; one for a channel that is
    // gone goes nowhere, an unasked one (a break) by any channel left.
    void deliver_on(uint32_t channel, std::string frame);
    void push_any(std::string frame);
    // The key a session's message on `channel` is signed with.
    const std::string& signing_key(uint32_t channel, uint64_t session) const;
    // Told that it takes frames again: its own transport and its channels'.
    void notify_idle();
    // The connection in this shard's registry holding session `sid` valid, or null.
    connection* holder_of(uint64_t sid) const;
    // Another connection of this shard holds the session, and the request is signed with its key and algorithm: what
    // may be answered signed with that key (no answer is signed with a session's key for a request that is not).
    bool signed_by_holder(uint64_t sid, std::string_view msg) const;
    void finish_binding();
    // A persistent open's line in the durable table, written again as it is now (its locks included).
    void persist(const open& o);
    // Whether a WRITE, SET_INFO or IOCTL of `o` carries a ChannelSequence (h.status's low 16 bits, 3.x) that is not
    // older than the open's, which then becomes it (MS-SMB2 3.3.5.2.10).
    bool channel_sequence_holds(open& o, const header& h) const;
    // An open closed by the server, as at the end of its connection: its writes made, its waits ended.
    void close_by_server(uint64_t vid);
    // A parked open's sink for what shard 0's table tells it: closed for another client's open of its instance.
    static void sink_parked(const std::shared_ptr<open>& o, const std::shared_ptr<durable_table>& table);
    // What a LOCK that was granted or an unlock that was done leaves a persistent open holding.
    void track_locks(open& o, const std::vector<fs::range_req>& ranges, bool unlock);
    std::map<uint64_t, waiting> m_pending;
    // A lease's break as this connection told it (MS-SMB2's Lease.Breaking is the lease's, not an open's): which
    // the next acknowledgment answers, whichever open of the lease the break went through and whether it is still
    // open, and a count, so an acknowledgment's answer clears only the break it acknowledged.
    struct lease_break_state
    {
        bool     breaking{false};
        uint32_t to{0};
        uint32_t seq{0};
    };
    std::map<std::array<uint8_t, 16>, lease_break_state> m_lease_breaks;
    uint64_t             m_next_async{1};
    // What the store calls when any key's locks change, while this connection lives.
    std::shared_ptr<std::function<void()>> m_lock_watch;

    uint16_t             m_dialect{0};
    uint16_t             m_cipher{0};
    uint16_t             m_signing{sign_aes_cmac};
    bool                 m_negotiated{false};
    // The compression algorithms negotiated (3.1.1), whether chained, and what answers are compressed with.
    std::vector<uint16_t> m_compression;
    bool                 m_compression_chained{false};
    compress_choice      m_compress_send{};
    bool                 m_wan{false};
    // When the connection was taken, which it has a bound to negotiate in.
    uint64_t             m_born_ms{0};
    // Whether a session of it was ever valid, and when one last was (0: never).
    bool                 m_had_session{false};
    uint64_t             m_session_seen_ms{0};
    // 3.1.1's hash over NEGOTIATE, which each session's starts from.
    std::string          m_preauth;
    // What a 3.0 client's VALIDATE_NEGOTIATE_INFO is checked against.
    negotiate_req        m_offer;
    uint16_t             m_security_mode{0};
    uint32_t             m_capabilities{0};
    std::map<uint64_t, session> m_sessions;
    std::map<uint64_t, open>    m_opens;
    // The leased opens of each lease key (its 16 bytes), so a CREATE finds its lease's other opens without looking at
    // every open of the connection (share_P76 W5: a CREATE cost O(opens), and cifs keeps handles open under leases).
    // Kept with m_opens: index_lease where an open is kept, unindex_lease wherever one goes.
    std::unordered_map<std::string, std::vector<uint64_t>> m_lease_opens;
    void index_lease(const open& o);
    void unindex_lease(const open& o);
    uint64_t             m_next_session{1};
    uint64_t             m_signins_begun{0};
    uint32_t             m_next_tree{1};
    uint64_t             m_next_open{1};
    // The names of the SIDs descriptors gave, which \lsarpc tells a Security tab: the shard's (server_config::sid_names),
    // or this connection's own.
    std::shared_ptr<rpc::sid_names> m_sid_names;
    // Each oplock is a lease of its own in the table, named by this connection and a count.
    uint64_t             m_next_oplock{1};
    std::string          m_oplock_prefix;
};

// A persistent open as the durable table's file keeps it, one line, and the line read back (false for one that is
// none: the file is the disk's, and a start reads it).
std::string persistent_line(const connection::open_record& r);
bool parse_persistent_line(std::string_view line, connection::open_record& r);

}   // namespace socketley::storage::smb
