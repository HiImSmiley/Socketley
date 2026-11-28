#pragma once
// The share file of --shares (share_P76 8.3.2): which shares a storage runtime's network drives offer, each a bucket or
// a folder of one, in the grammar of the credentials file -- `[name]` begins a share, `setting = value` lines, `#` a
// comment. Read whole or refused whole, with the line that is wrong.
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../../shared/net/ip_block.h"

namespace socketley::storage
{

struct share_rule
{
    std::string name;
    std::string bucket;
    // A folder of the bucket, ending in '/', or empty for the whole bucket.
    std::string prefix;
    std::string comment;
    bool read_only{false};
    // Offered to a guest (which --anonymous lets in).
    bool guest{false};
    // Shown when a client lists the shares; a hidden one is still reached by its name.
    bool browseable{true};
    // `persistent = on`: continuously available over SMB 3 -- its opens are kept through a restart of the worker
    // (persistent handles, written to <dir>/.fs/handles.<shard>), and a client writes through.
    bool persistent{false};
    // `case = sensitive`: names are looked up only as written (a share for Linux clients); `insensitive` looks a missing
    // name up again ignoring case. The default is insensitive for a share SMB offers, sensitive for one it does not.
    bool case_sensitive{false};
    // `recycle_name`: the recycle view's name at the share's root in a bucket that keeps versions; `off` (empty) for
    // none.
    std::string recycle_name{"#recycle"};
    // `versions = 10m`: in a bucket that keeps versions, a commit by the user who made the latest version less than
    // this long ago replaces that version rather than adding one; 0 adds every one.
    int64_t versions_ms{10 * 60 * 1000};
    // `commit_after`: how long a file open for writing stays quiet before its writes are committed while it is still
    // open (a close commits at once).
    int64_t commit_after_ms{1000};
    // `time_machine = <size>`: a share a Mac backs up to with Time Machine, its volume this size (0: none).
    uint64_t time_machine_bytes{0};
    // The addresses it is offered to; empty for any the listener admits (with from_mesh: those alone).
    std::vector<ip_block> from;
    // `from = mesh:<node>[/tag:<t>]` (share_P76 5.4): the addresses the whois file of the mesh runtime <node> names, a
    // member's own (not one behind a router), and with a tag only a member that has it.
    struct mesh_from
    {
        std::string node;
        std::string tag;
    };
    std::vector<mesh_from> from_mesh;
    // `bind_user = mesh`: an SMB, SFTP or FTP session only by the user the client's mesh address belongs to.
    bool bind_user_mesh{false};
    // `mesh_login = on`: an SMB guest from a mesh address with a user is that user's session.
    bool mesh_login{false};
    // Users the share lets read, write (and remove), or do anything to its files, beside what IAM and the bucket's
    // policy let them do and short of what they deny (share_P76 6.3.10); `group:<name>` the members of an IAM group,
    // `*` every signed-in user.
    std::vector<std::string> read, write, admin;
    // The protocols it is offered over (share_protocol bits): every one served unless `protocols` names fewer. Over
    // NFS (share_P76 5.4, 6.3.7) to a client whose TLS certificate the runtime's --ca verified, as the user its name
    // maps to; or, AUTH_SYS proving nothing, to an address `from` names as the `squash` user.
    uint8_t protocols{0xFF};
    // `squash = <user>`: the user (an access key of the credentials) every NFS client from `from` without a
    // certificate is, whatever uid it claims; the uid is shown back only as the owner of what it sees.
    std::string squash;
    // `tls_user = <name>:<user>, ...`: the user an NFS client whose certificate has that name (its subject's CN) is,
    // `*` for any name; a name no pair has is the user of that name.
    std::vector<std::pair<std::string, std::string>> tls_user;
    // `audit = off|writes|all` (share_audit_*): which of what its clients do goes into the audit, `all` adding opens
    // for reading to the changes and sign-ins.
    uint8_t audit{1};
    // `av = off`: what is written through the share is not streamed to --clamav's clamd.
    bool av{true};
    // `worm = <duration>`: a file written through the share can be neither overwritten nor removed for this long after,
    // held by an object lock retention in COMPLIANCE mode (0: none).
    int64_t worm_ms{0};
    // `veto = *.tmp, .DS_Store`: names not shown and not made; `extensions_denied = exe, js`: endings not written;
    // `hide_dot = on`: dot names shown hidden; `max_file = 10G`: the largest file (0: the store's bound); `home = on`:
    // each user's share is the folder `<prefix><user>/`, made as they write into it.
    std::vector<std::string> veto{};
    std::vector<std::string> extensions_denied{};
    bool hide_dot{false};
    uint64_t max_file{0};
    bool home{false};
    // `recycle = 30d`: in a bucket that keeps versions, what was removed through the share, and the versions a save
    // replaced, are removed for good this many days after, by a lifecycle rule of the bucket the runtime keeps (0: none).
    uint32_t recycle_days{0};
    // `quota = 500G`: the share's size, which its clients see as the volume's and which its files may not pass together
    // (0: the bucket's and the store's limits alone).
    uint64_t quota_bytes{0};
    // `lock_home = <node>`: the node of the cluster whose table decides the bucket's opens for writing and their
    // byte-range locks, for every node (share_P76 6.16); empty for each node its own.
    std::string lock_home;
};

// The user an NFS client with the verified certificate name `cn` is on the share `r`.
std::string tls_user_of(const share_rule& r, std::string_view cn);

inline constexpr uint8_t share_smb = 1, share_webdav = 2, share_nfs = 4, share_sftp = 8, share_ftp = 16;
inline constexpr uint8_t share_audit_off = 0, share_audit_writes = 1, share_audit_all = 2;

// Whether `sa` is this machine's or a private network's (loopback, RFC 1918, CGNAT, link-local, ULA): where a guest
// share without `from` is offered.
bool address_is_private(const sockaddr* sa);

// What a share grants `user` (an id; empty for a guest), a member of `groups`, as fs::grant_* bits.
uint8_t grants_of(const share_rule& r, std::string_view user, const std::vector<std::string>& groups = {});

struct share_set
{
    std::vector<share_rule> shares;
    // `audit_targets = <name>, ...` before the first share: the --notify-targets the audit's lines and what clamd
    // found are sent to, beside the local audit ring.
    std::vector<std::string> audit_targets;
    // `ftp_ports = 40000-40099` (global): the ports FTP's passive data connections are offered on; 0 and 0 for the
    // default span.
    uint16_t ftp_ports_lo{0}, ftp_ports_hi{0};
    // `keytab = /etc/socketley/ad.keytab` (global): an Active Directory's keytab, whose tickets sign in this storage's
    // user of the principal's name; empty for none.
    std::string keytab;
};

// `text` as a share file; false with `why` naming the line and what is wrong with it.
bool parse_shares(std::string_view text, share_set& out, std::string& why);
// The file at `path` read and parsed, as parse_shares.
bool load_shares(const std::string& path, share_set& out, std::string& why);
// The node `bucket`'s locks are kept at (lock_home of a share of it), empty for none.
std::string lock_home_of(const share_set& s, std::string_view bucket);

}   // namespace socketley::storage
