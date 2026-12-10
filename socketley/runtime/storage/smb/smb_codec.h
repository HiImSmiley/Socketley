#pragma once
// SMB 2 and 3 on the wire (MS-SMB2 2.2): the Direct TCP frame, the 64-byte header, a compound's messages, and the
// fixed part of each request a server reads and each answer it writes. Nothing here knows a file or a session; every
// length and offset is held inside the message it came in, and a field that is not is a message refused.
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::storage::smb
{

enum class cmd : uint16_t
{
    negotiate = 0, session_setup = 1, logoff = 2, tree_connect = 3, tree_disconnect = 4, create = 5, close = 6,
    flush = 7, read = 8, write = 9, lock = 10, ioctl = 11, cancel = 12, echo = 13, query_directory = 14,
    change_notify = 15, query_info = 16, set_info = 17, oplock_break = 18,
};
inline constexpr uint16_t cmd_count = 19;

// Header flags.
inline constexpr uint32_t flag_response = 0x00000001;
inline constexpr uint32_t flag_async    = 0x00000002;
inline constexpr uint32_t flag_related  = 0x00000004;
inline constexpr uint32_t flag_signed   = 0x00000008;
inline constexpr uint32_t flag_dfs      = 0x10000000;
inline constexpr uint32_t flag_replay   = 0x20000000;

// Dialects.
inline constexpr uint16_t dialect_202 = 0x0202, dialect_210 = 0x0210, dialect_300 = 0x0300, dialect_302 = 0x0302,
                          dialect_311 = 0x0311, dialect_wildcard = 0x02FF;

// Status codes a file server answers with (MS-ERREF 2.3).
namespace status
{
inline constexpr uint32_t success                 = 0x00000000;
inline constexpr uint32_t pending                 = 0x00000103;
inline constexpr uint32_t unsuccessful            = 0xC0000001;
inline constexpr uint32_t notify_cleanup          = 0x0000010B;
inline constexpr uint32_t notify_enum_dir         = 0x0000010C;
inline constexpr uint32_t buffer_overflow         = 0x80000005;
inline constexpr uint32_t no_more_files           = 0x80000006;
inline constexpr uint32_t no_more_entries         = 0x8000001A;
inline constexpr uint32_t not_implemented         = 0xC0000002;
inline constexpr uint32_t invalid_info_class      = 0xC0000003;
inline constexpr uint32_t info_length_mismatch    = 0xC0000004;
inline constexpr uint32_t invalid_handle          = 0xC0000008;
inline constexpr uint32_t invalid_parameter       = 0xC000000D;
inline constexpr uint32_t invalid_view_size       = 0xC000001F;
inline constexpr uint32_t no_such_file            = 0xC000000F;
inline constexpr uint32_t invalid_device_request  = 0xC0000010;
inline constexpr uint32_t end_of_file             = 0xC0000011;
inline constexpr uint32_t more_processing_required = 0xC0000016;
inline constexpr uint32_t access_denied           = 0xC0000022;
inline constexpr uint32_t buffer_too_small        = 0xC0000023;
inline constexpr uint32_t object_name_invalid     = 0xC0000033;
inline constexpr uint32_t object_name_not_found   = 0xC0000034;
inline constexpr uint32_t object_name_collision   = 0xC0000035;
inline constexpr uint32_t cannot_delete           = 0xC0000121;
inline constexpr uint32_t bad_impersonation_level = 0xC00000A5;
inline constexpr uint32_t object_path_not_found   = 0xC000003A;
inline constexpr uint32_t not_found               = 0xC0000225;
inline constexpr uint32_t sharing_violation       = 0xC0000043;
inline constexpr uint32_t file_lock_conflict      = 0xC0000054;
inline constexpr uint32_t lock_not_granted        = 0xC0000055;
inline constexpr uint32_t delete_pending          = 0xC0000056;
inline constexpr uint32_t no_eas_on_file          = 0xC0000052;
inline constexpr uint32_t ea_too_large            = 0xC0000050;
inline constexpr uint32_t logon_failure           = 0xC000006D;
inline constexpr uint32_t range_not_locked        = 0xC000007E;
inline constexpr uint32_t internal_error          = 0xC00000E5;
inline constexpr uint32_t disk_full               = 0xC000007F;
inline constexpr uint32_t insufficient_resources  = 0xC000009A;
inline constexpr uint32_t media_write_protected   = 0xC00000A2;
inline constexpr uint32_t virus_infected          = 0xC0000906;
inline constexpr uint32_t file_is_a_directory     = 0xC00000BA;
inline constexpr uint32_t not_supported           = 0xC00000BB;
inline constexpr uint32_t request_out_of_sequence = 0xC000042A;
inline constexpr uint32_t pipe_busy               = 0xC00000AE;
inline constexpr uint32_t pipe_disconnected       = 0xC00000B0;
inline constexpr uint32_t invalid_oplock_protocol = 0xC00000E3;
inline constexpr uint32_t unexpected_io_error     = 0xC00000E9;
inline constexpr uint32_t network_name_deleted    = 0xC00000C9;
inline constexpr uint32_t bad_network_name        = 0xC00000CC;
inline constexpr uint32_t request_not_accepted    = 0xC00000D0;
inline constexpr uint32_t pipe_empty              = 0xC00000D9;
inline constexpr uint32_t pipe_broken             = 0xC000014B;
inline constexpr uint32_t not_same_device         = 0xC00000D4;
inline constexpr uint32_t directory_not_empty     = 0xC0000101;
inline constexpr uint32_t not_a_directory         = 0xC0000103;
inline constexpr uint32_t cancelled               = 0xC0000120;
inline constexpr uint32_t file_too_large          = 0xC0000904;
inline constexpr uint32_t file_closed             = 0xC0000128;
inline constexpr uint32_t file_forced_closed      = 0xC00000B6;
inline constexpr uint32_t file_not_available      = 0xC0000467;
inline constexpr uint32_t invalid_device_state    = 0xC0000184;
inline constexpr uint32_t not_a_reparse_point     = 0xC0000275;
inline constexpr uint32_t stopped_on_symlink      = 0x8000002D;
inline constexpr uint32_t io_reparse_tag_invalid  = 0xC0000276;
inline constexpr uint32_t privilege_not_held      = 0xC0000061;
inline constexpr uint32_t invalid_security_descr  = 0xC0000079;
inline constexpr uint32_t fs_driver_required      = 0xC000019C;
inline constexpr uint32_t invalid_lock_range      = 0xC00001A1;
inline constexpr uint32_t account_locked_out      = 0xC0000234;
inline constexpr uint32_t user_session_deleted    = 0xC0000203;
inline constexpr uint32_t network_session_expired = 0xC000035C;
}   // namespace status

inline constexpr size_t header_size = 64;
// What one frame may carry: an 8 MiB read or write and its headers, as MaxReadSize says.
inline constexpr size_t max_io = 8u << 20;
inline constexpr size_t max_frame = max_io + 64 * 1024;

struct header
{
    uint16_t credit_charge{0};
    // The status of an answer; a 3.x request's ChannelSequence in its low 16 bits.
    uint32_t status{0};
    uint16_t command{0};
    uint16_t credits{0};
    uint32_t flags{0};
    uint32_t next{0};
    uint64_t message_id{0};
    // Sync: the process and tree; async (flag_async): async_id in their place.
    uint32_t process_id{0};
    uint32_t tree_id{0};
    uint64_t async_id{0};
    uint64_t session_id{0};
    std::array<uint8_t, 16> signature{};
};

bool parse_header(std::string_view msg, header& h);
void write_header(std::string& out, const header& h);
// The same, written over the header_size bytes at `p`.
void write_header_at(char* p, const header& h);

enum class frame_status : uint8_t { need_more, ok, bad };
// The Direct TCP frame at the front of `in` (a zero byte and 24 bits of length, MS-SMB2 2.1): `len` the message's
// length behind the four bytes; bad past `max` or for a first byte that is not zero.
frame_status frame_length(std::string_view in, size_t max, size_t& len);
void write_frame_length(std::string& out, size_t len);

// The messages of a compound, each running to the next one's NextCommand, which must be 8-byte aligned and inside.
bool split_compound(std::string_view frame, std::vector<std::string_view>& out);

// The bytes a request carries or asks to be answered with, whichever is the more, which its CreditCharge pays for in
// 64 KiB units (MS-SMB2 3.3.5.2.5); 0 for a command whose size is not charged.
uint64_t charged_payload(std::string_view msg);

// An old client's SMB1 NEGOTIATE that offers "SMB 2.002" or "SMB 2.???", which is answered with an SMB2 NEGOTIATE.
enum class smb1_offer : uint8_t { none, smb2_002, smb2_any };
smb1_offer smb1_negotiate(std::string_view msg);

struct file_id
{
    uint64_t persistent{0};
    uint64_t volatile_id{0};
    bool operator==(const file_id&) const = default;
};
// The "use the last one opened in this compound" id of a related request.
inline constexpr file_id related_id{~uint64_t{0}, ~uint64_t{0}};

// ─── NEGOTIATE ───────────────────────────────────────────────────────────────
// SMB3 POSIX extensions (Samba's and Linux cifs's "posix"): the negotiate context and the create context, both named
// by this GUID (93AD2550-9CB4-11E7-B423-83DE968BCD7C).
inline constexpr uint16_t ctx_posix = 0x100;
inline constexpr std::string_view posix_guid = std::string_view("\x93\xAD\x25\x50\x9C\xB4\x11\xE7\xB4\x23\x83\xDE\x96\x8B\xCD\x7C", 16);
inline constexpr uint16_t ctx_preauth = 1, ctx_encryption = 2, ctx_compression = 3, ctx_netname = 5,
                          ctx_transport = 6, ctx_signing = 8;
inline constexpr uint16_t hash_sha512 = 1;
inline constexpr uint16_t cipher_aes128_ccm = 1, cipher_aes128_gcm = 2, cipher_aes256_ccm = 3, cipher_aes256_gcm = 4;
inline constexpr uint16_t sign_hmac_sha256 = 0, sign_aes_cmac = 1, sign_aes_gmac = 2;
inline constexpr uint16_t security_signing_enabled = 1, security_signing_required = 2;
inline constexpr uint32_t cap_dfs = 1, cap_leasing = 2, cap_large_mtu = 4, cap_multi_channel = 8,
                          cap_persistent_handles = 0x10, cap_directory_leasing = 0x20, cap_encryption = 0x40,
                          cap_notifications = 0x80;

struct negotiate_req
{
    uint16_t security_mode{0};
    uint32_t capabilities{0};
    std::array<uint8_t, 16> client_guid{};
    std::vector<uint16_t> dialects;
    // 3.1.1's contexts, as the client offered them.
    bool has_preauth{false};
    std::vector<uint16_t> hashes;
    std::string salt;
    std::vector<uint16_t> ciphers;
    std::vector<uint16_t> signing;
    std::string netname;
    bool posix{false};
    // COMPRESSION_CAPABILITIES: the algorithms offered, in the client's order, and its flags (chained).
    std::vector<uint16_t> compression;
    uint32_t compression_flags{0};
};
bool parse_negotiate(std::string_view msg, negotiate_req& out);

struct negotiate_resp
{
    uint16_t security_mode{security_signing_enabled};
    uint16_t dialect{dialect_311};
    std::array<uint8_t, 16> server_guid{};
    uint32_t capabilities{0};
    uint32_t max_transact{max_io}, max_read{max_io}, max_write{max_io};
    uint64_t system_time{0};
    std::string security_blob;
    // 3.1.1: the hash and salt of the preauth context, and the cipher and signing algorithm chosen (0 for none).
    std::string salt;
    uint16_t cipher{0};
    uint16_t signing{0};
    bool     has_signing{false};
    // The POSIX extensions taken (the context echoed).
    bool     posix{false};
    // The compression algorithms taken, in the client's order, and whether chained; none for no context.
    std::vector<uint16_t> compression;
    uint32_t compression_flags{0};
};
// The body of the answer, which follows its header in the message.
std::string build_negotiate(const negotiate_resp& r);

// ─── SESSION_SETUP, LOGOFF, TREE_CONNECT ────────────────────────────────────
inline constexpr uint8_t setup_binding = 1;
inline constexpr uint16_t session_guest = 1, session_null = 2, session_encrypt = 4;

struct session_setup_req
{
    uint8_t  flags{0};
    uint8_t  security_mode{0};
    uint32_t capabilities{0};
    uint64_t previous_session{0};
    std::string_view blob;
};
bool parse_session_setup(std::string_view msg, session_setup_req& out);
std::string build_session_setup(uint16_t session_flags, std::string_view blob);

inline constexpr uint8_t share_disk = 1, share_pipe = 2;
inline constexpr uint32_t shareflag_manual_caching = 0, shareflag_no_caching = 0x30, shareflag_access_based_enum = 0x800,
                          shareflag_encrypt = 0x8000, shareflag_compress_data = 0x00100000;
// A TREE_CONNECT answer's Capabilities (MS-SMB2 2.2.10), and the share flags of a DFS root.
inline constexpr uint32_t share_cap_dfs = 0x8, share_cap_continuous_availability = 0x10;
inline constexpr uint32_t shareflag_dfs = 0x1, shareflag_dfs_root = 0x2;

// MS-DFSC 2.2.2/2.2.4: REQ_GET_DFS_REFERRAL's path read, and RESP_GET_DFS_REFERRAL of root targets (version 3)
// written: `consumed` the path it answers for (\server\share), each target a \host\share path.
bool parse_dfs_referral_req(std::string_view in, uint16_t& max_level, std::string& path);
std::string build_dfs_referral(std::string_view consumed, const std::vector<std::string>& targets, uint32_t ttl_secs);
struct tree_connect_req
{
    // "\\server\share" in UTF-8.
    std::string path;
};
bool parse_tree_connect(std::string_view msg, tree_connect_req& out);
std::string build_tree_connect(uint8_t share_type, uint32_t share_flags, uint32_t capabilities, uint32_t max_access);

// A body of nothing but its StructureSize of 4 and two reserved bytes: LOGOFF, TREE_DISCONNECT, ECHO, their
// answers, and FLUSH's and LOCK's answers.
std::string build_empty();
bool parse_empty(std::string_view msg);

// ─── CREATE, CLOSE ──────────────────────────────────────────────────────────
inline constexpr uint32_t disp_supersede = 0, disp_open = 1, disp_create = 2, disp_open_if = 3, disp_overwrite = 4,
                          disp_overwrite_if = 5;
inline constexpr uint32_t opt_directory = 0x1, opt_write_through = 0x2, opt_non_directory = 0x40,
                          opt_delete_on_close = 0x1000, opt_open_reparse_point = 0x200000,
                          // The name is no path but the 8-byte file id of the file to open (MS-SMB2 2.2.13).
                          opt_open_by_file_id = 0x2000,
                          // A tree connection opened by name, and a filter oplock's reservation: neither had here, as
                          // Windows has neither over SMB 2 (NOT_SUPPORTED, smbtorture smb2.create.gentest).
                          opt_create_tree_connection = 0x80, opt_reserve_opfilter = 0x100000;
inline constexpr uint32_t action_superseded = 0, action_opened = 1, action_created = 2, action_overwritten = 3;
inline constexpr uint32_t attr_readonly = 0x1, attr_hidden = 0x2, attr_system = 0x4, attr_volume = 0x8,
                          attr_directory = 0x10, attr_archive = 0x20, attr_device = 0x40, attr_normal = 0x80,
                          attr_temporary = 0x100, attr_sparse = 0x200, attr_offline = 0x1000,
                          attr_not_content_indexed = 0x2000;

struct create_context
{
    std::string name;
    std::string_view data;
};
struct create_req
{
    uint8_t  oplock{0};
    // ImpersonationLevel: anonymous 0 to delegate 3, nothing above (MS-SMB2 2.2.13).
    uint32_t impersonation{0};
    uint32_t desired_access{0};
    uint32_t attributes{0};
    uint32_t share_access{0};
    uint32_t disposition{0};
    uint32_t options{0};
    // The path relative to the share, in UTF-8, as the client wrote it ('\' between names).
    std::string name;
    // With opt_open_by_file_id: the id the name field carries instead, which is never 0.
    uint64_t file_id{0};
    std::vector<create_context> contexts;
    // An AAPL kAAPL_RESOLVE_ID context resolved before the CREATE goes on: the status and the path it gives.
    bool        aapl_resolved{false};
    // The script's on_file has allowed it already.
    bool        hooked{false};
    uint32_t    aapl_status{0};
    std::string aapl_path;
};
bool parse_create(std::string_view msg, create_req& out);

// A file's times (100 ns since 1601), sizes and attributes, as CREATE, CLOSE and the info classes give them.
struct file_basics
{
    uint64_t creation{0}, last_access{0}, last_write{0}, change{0};
    uint64_t allocation{0}, end_of_file{0};
    uint32_t attributes{0};
};
struct create_resp
{
    uint8_t     oplock{0};
    uint32_t    action{action_opened};
    file_basics basics;
    file_id     id;
    // Each answered context, its name and data, laid out with Next and 8-byte alignment.
    std::vector<std::pair<std::string, std::string>> contexts;
};
std::string build_create(const create_resp& r);

inline constexpr uint16_t close_postquery = 1;
struct close_req
{
    uint16_t flags{0};
    file_id  id;
};
bool parse_close(std::string_view msg, close_req& out);
std::string build_close(uint16_t flags, const file_basics& b);

// ─── FLUSH, READ, WRITE ─────────────────────────────────────────────────────
bool parse_flush(std::string_view msg, file_id& id);

// A READ that asks for its answer compressed (MS-SMB2 2.2.19).
inline constexpr uint8_t read_request_compressed = 0x02;
struct read_req
{
    uint8_t  flags{0};
    uint32_t length{0};
    uint64_t offset{0};
    file_id  id;
    uint32_t minimum{0};
};
bool parse_read(std::string_view msg, read_req& out);
// The data's offset from the header's start in a READ answer, where the body built below puts it.
// A READ answer's fields before its data, and where the data begins, counted from the header.
inline constexpr size_t read_head_size = 16;
inline constexpr size_t read_data_offset = header_size + read_head_size;
// A READ answer's body up to its data, which the caller appends.
std::string build_read_head(uint32_t data_length);

struct write_req
{
    uint64_t offset{0};
    file_id  id;
    uint32_t flags{0};
    std::string_view data;
};
bool parse_write(std::string_view msg, write_req& out);
std::string build_write(uint32_t count);

// ─── QUERY_DIRECTORY, QUERY_INFO, SET_INFO ──────────────────────────────────
inline constexpr uint8_t dir_restart = 1, dir_single = 2, dir_index = 4, dir_reopen = 0x10;
struct query_directory_req
{
    uint8_t  info_class{0};
    uint8_t  flags{0};
    uint32_t file_index{0};
    file_id  id;
    // The pattern, in UTF-8, "*" for every name.
    std::string pattern;
    uint32_t output_length{0};
};
bool parse_query_directory(std::string_view msg, query_directory_req& out);

inline constexpr uint8_t info_file = 1, info_filesystem = 2, info_security = 3, info_quota = 4;
struct query_info_req
{
    uint8_t  type{0};
    uint8_t  info_class{0};
    uint32_t output_length{0};
    uint32_t additional{0};
    uint32_t flags{0};
    file_id  id;
    std::string_view input;
};
bool parse_query_info(std::string_view msg, query_info_req& out);
// QUERY_DIRECTORY's, QUERY_INFO's and CHANGE_NOTIFY's answer: a buffer at the 8 bytes after its StructureSize.
std::string build_buffer_resp(std::string_view buffer);

struct set_info_req
{
    uint8_t  type{0};
    uint8_t  info_class{0};
    uint32_t additional{0};
    file_id  id;
    std::string_view buffer;
};
bool parse_set_info(std::string_view msg, set_info_req& out);
std::string build_set_info();

// ─── IOCTL, LOCK, CHANGE_NOTIFY, the error answer ───────────────────────────
inline constexpr uint32_t ioctl_is_fsctl = 1;
inline constexpr uint32_t fsctl_validate_negotiate_info = 0x00140204, fsctl_pipe_transceive = 0x0011C017,
                          fsctl_srv_request_resume_key = 0x00140078, fsctl_srv_copychunk = 0x001440F2,
                          fsctl_srv_copychunk_write = 0x001480F2, fsctl_srv_enumerate_snapshots = 0x00144064,
                          fsctl_set_sparse = 0x000900C4, fsctl_query_network_interface_info = 0x001401FC,
                          fsctl_dfs_get_referrals = 0x00060194, fsctl_get_reparse_point = 0x000900A8,
                          fsctl_create_or_get_object_id = 0x000900C0, fsctl_get_object_id = 0x0009009C,
                          fsctl_set_zero_data = 0x000980C8, fsctl_query_allocated_ranges = 0x000940CF,
                          fsctl_get_compression = 0x0009003C, fsctl_set_compression = 0x0009C040,
                          fsctl_file_level_trim = 0x00098208, fsctl_offload_read = 0x00094264,
                          fsctl_offload_write = 0x00098268, fsctl_duplicate_extents = 0x00098344,
                          fsctl_duplicate_extents_ex = 0x000983E8, fsctl_set_reparse_point = 0x000900A4,
                          fsctl_delete_reparse_point = 0x000900AC, fsctl_lmr_request_resiliency = 0x001401D4;
inline constexpr uint32_t reparse_tag_symlink = 0xA000000C, reparse_tag_nfs = 0x80000014,
                          reparse_tag_lx_symlink = 0xA000001D, attr_reparse_point = 0x400;
struct ioctl_req
{
    uint32_t ctl_code{0};
    file_id  id;
    std::string_view input;
    uint32_t max_output{0};
    uint32_t flags{0};
};
bool parse_ioctl(std::string_view msg, ioctl_req& out);
std::string build_ioctl(uint32_t ctl_code, const file_id& id, std::string_view output);

inline constexpr uint32_t lock_shared = 1, lock_exclusive = 2, lock_unlock = 4, lock_fail_immediately = 0x10;
struct lock_element
{
    uint64_t offset{0};
    uint64_t length{0};
    uint32_t flags{0};
};
struct lock_req
{
    uint32_t sequence{0};
    file_id  id;
    std::vector<lock_element> locks;
};
bool parse_lock(std::string_view msg, lock_req& out);

inline constexpr uint16_t notify_watch_tree = 1;
struct change_notify_req
{
    uint16_t flags{0};
    uint32_t output_length{0};
    file_id  id;
    uint32_t filter{0};
};
bool parse_change_notify(std::string_view msg, change_notify_req& out);
// What CHANGE_NOTIFY's completion filter asks to hear of (MS-SMB2 2.2.35) and the actions it is told (MS-FSCC 2.4.42).
inline constexpr uint32_t notify_file_name = 0x1, notify_dir_name = 0x2, notify_attributes = 0x4, notify_size = 0x8,
                          notify_last_write = 0x10, notify_creation = 0x40;
inline constexpr uint32_t action_added = 1, action_removed = 2, action_modified = 3, action_renamed_old = 4,
                          action_renamed_new = 5;
// FILE_NOTIFY_INFORMATION entries, one for each action and name (relative to the watched folder, '/' between its parts,
// written with backslashes in UTF-16LE), each on a 4-byte boundary with NextEntryOffset pointing at the next.
std::string build_notify_info(const std::vector<std::pair<uint32_t, std::string>>& changes);
// The length of build_notify_info's answer of `had` bytes once a change of `name` is added to it.
size_t notify_info_size(size_t had, std::string_view name);

// ─── Oplocks and leases ─────────────────────────────────────────────────────
inline constexpr uint8_t oplock_none = 0, oplock_level2 = 1, oplock_exclusive = 8, oplock_batch = 9, oplock_lease = 0xFF;
inline constexpr uint32_t lease_break_ack_required = 1;
// RqLs flags (MS-SMB2 2.2.13.2.10): a break under way, and a ParentLeaseKey given.
inline constexpr uint32_t lease_flag_breaking = 2, lease_flag_parent_key = 4;
// The create context RqLs: a lease asked for (v1, 32 bytes; v2, 52 bytes with a parent key and an epoch).
struct lease_ctx
{
    std::array<uint8_t, 16> key{};
    uint32_t state{0};
    uint32_t flags{0};
    bool     v2{false};
    std::array<uint8_t, 16> parent{};
    uint16_t epoch{0};
};
bool parse_lease_ctx(std::string_view data, lease_ctx& out);
// The answer's RqLs, the same shape as asked, with the state granted and its epoch.
std::string build_lease_ctx(const lease_ctx& l);
// The unsolicited break notifications (MS-SMB2 2.2.23) a server sends with message id 0xFFFFFFFFFFFFFFFF.
std::string build_oplock_break(uint8_t level, const file_id& id);
std::string build_lease_break(const std::array<uint8_t, 16>& key, uint16_t epoch, uint32_t flags, uint32_t from,
                              uint32_t to);
// OPLOCK_BREAK from the client: an oplock's acknowledgment (24 bytes) or a lease's (36 bytes); the answer is the
// same shape.
struct break_ack
{
    bool     lease{false};
    uint8_t  level{0};
    file_id  id;
    std::array<uint8_t, 16> key{};
    uint32_t state{0};
};
bool parse_break_ack(std::string_view msg, break_ack& out);
std::string build_break_ack(const break_ack& a);

// The answer of a refusal, and of STATUS_PENDING's interim one.
std::string build_error();

}   // namespace socketley::storage::smb
