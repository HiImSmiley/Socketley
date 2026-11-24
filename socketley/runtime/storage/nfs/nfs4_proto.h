#pragma once
// NFSv4.1 (RFC 8881) as the storage's NFS server speaks it: program and procedure numbers, operation numbers, status
// codes and attribute numbers, in the RFC's names.
#include <cstdint>

namespace socketley::storage::nfs
{

inline constexpr uint32_t nfs_program = 100003, nfs_version = 4, minor_version = 1, minor_version_max = 2;
inline constexpr uint32_t proc_null = 0, proc_compound = 1;

enum op : uint32_t
{
    op_access = 3, op_close = 4, op_commit = 5, op_create = 6, op_delegpurge = 7, op_delegreturn = 8, op_getattr = 9,
    op_getfh = 10, op_link = 11, op_lock = 12, op_lockt = 13, op_locku = 14, op_lookup = 15, op_lookupp = 16,
    op_nverify = 17, op_open = 18, op_openattr = 19, op_open_confirm = 20, op_open_downgrade = 21, op_putfh = 22,
    op_putpubfh = 23, op_putrootfh = 24, op_read = 25, op_readdir = 26, op_readlink = 27, op_remove = 28,
    op_rename = 29, op_renew = 30, op_restorefh = 31, op_savefh = 32, op_secinfo = 33, op_setattr = 34,
    op_setclientid = 35, op_setclientid_confirm = 36, op_verify = 37, op_write = 38, op_release_lockowner = 39,
    op_backchannel_ctl = 40, op_bind_conn_to_session = 41, op_exchange_id = 42, op_create_session = 43,
    op_destroy_session = 44, op_free_stateid = 45, op_get_dir_delegation = 46, op_getdeviceinfo = 47,
    op_getdevicelist = 48, op_layoutcommit = 49, op_layoutget = 50, op_layoutreturn = 51, op_secinfo_no_name = 52,
    op_sequence = 53, op_set_ssv = 54, op_test_stateid = 55, op_want_delegation = 56, op_destroy_clientid = 57,
    op_reclaim_complete = 58,
    // NFSv4.2 (RFC 7862) and its extended attributes (RFC 8276).
    op_allocate = 59, op_copy = 60, op_copy_notify = 61, op_deallocate = 62, op_io_advise = 63, op_layouterror = 64,
    op_layoutstats = 65, op_offload_cancel = 66, op_offload_status = 67, op_read_plus = 68, op_seek = 69,
    op_write_same = 70, op_clone = 71, op_getxattr = 72, op_setxattr = 73, op_listxattrs = 74, op_removexattr = 75,
    op_illegal = 10044
};

enum status : uint32_t
{
    ok = 0, perm = 1, noent = 2, io = 5, nxio = 6, access = 13, exist = 17, xdev = 18, notdir = 20, isdir = 21,
    inval = 22, fbig = 27, nospc = 28, rofs = 30, mlink = 31, nametoolong = 63, notempty = 66, dquot = 69, stale = 70,
    badhandle = 10001, bad_cookie = 10003, notsupp = 10004, toosmall = 10005, serverfault = 10006, badtype = 10007,
    delay = 10008, same = 10009, denied = 10010, expired = 10011, locked = 10012, grace = 10013, fhexpired = 10014,
    share_denied = 10015, wrongsec = 10016, clid_inuse = 10017, moved = 10019, nofilehandle = 10020,
    minor_vers_mismatch = 10021, stale_clientid = 10022, stale_stateid = 10023, old_stateid = 10024,
    bad_stateid = 10025, bad_seqid = 10026, not_same = 10027, lock_range = 10028, symlink = 10029,
    restorefh = 10030, attrnotsupp = 10032, no_grace = 10033, reclaim_bad = 10034, badxdr = 10036,
    locks_held = 10037, openmode = 10038, badowner = 10039, badchar = 10040, badname = 10041, bad_range = 10042,
    lock_notsupp = 10043, op_illegal_status = 10044, deadlock = 10045, file_open = 10046, admin_revoked = 10047,
    cb_path_down = 10048, badiomode = 10049, badlayout = 10050, bad_session_digest = 10051, badsession = 10052,
    badslot = 10053, complete_already = 10054, conn_not_bound_to_session = 10055, deleg_already_wanted = 10056,
    back_chan_busy = 10057, layouttrylater = 10058, layoutunavailable = 10059, nomatching_layout = 10060,
    recallconflict = 10061, unknown_layouttype = 10062, seq_misordered = 10063, sequence_pos = 10064,
    req_too_big = 10065, rep_too_big = 10066, rep_too_big_to_cache = 10067, retry_uncached_rep = 10068,
    unsafe_compound = 10069, too_many_ops = 10070, op_not_in_session = 10071, hash_alg_unsupp = 10072,
    clientid_busy = 10074, pnfs_io_hole = 10075, seq_false_retry = 10076, bad_high_slot = 10077, deadsession = 10078,
    encr_alg_unsupp = 10079, pnfs_no_layout = 10080, not_only_op = 10081, wrong_cred = 10082, wrong_type = 10083,
    dirdeleg_unavail = 10084, reject_deleg = 10085, returnconflict = 10086, deleg_revoked = 10087,
    partner_notsupp = 10088, offload_denied = 10091, noxattr = 10095, xattr2big = 10096
};

// File types (nfs_ftype4).
inline constexpr uint32_t nf4reg = 1, nf4dir = 2, nf4blk = 3, nf4chr = 4, nf4lnk = 5, nf4sock = 6, nf4fifo = 7;

// Attributes this server gives.
enum attr : uint32_t
{
    fa_supported_attrs = 0, fa_type = 1, fa_fh_expire_type = 2, fa_change = 3, fa_size = 4, fa_link_support = 5,
    fa_symlink_support = 6, fa_named_attr = 7, fa_fsid = 8, fa_unique_handles = 9, fa_lease_time = 10,
    fa_rdattr_error = 11, fa_acl = 12, fa_aclsupport = 13, fa_archive = 14, fa_cansettime = 15,
    fa_case_insensitive = 16, fa_case_preserving = 17, fa_hidden = 25, fa_quota_avail_hard = 38,
    fa_quota_avail_soft = 39, fa_quota_used = 40, fa_system = 46, fa_time_create = 50,
    fa_chown_restricted = 18, fa_filehandle = 19, fa_fileid = 20, fa_files_avail = 21, fa_files_free = 22,
    fa_files_total = 23, fa_homogeneous = 24, fa_maxfilesize = 27, fa_maxlink = 28, fa_maxname = 29, fa_maxread = 30,
    fa_maxwrite = 31, fa_mode = 33, fa_no_trunc = 34, fa_numlinks = 35, fa_owner = 36, fa_owner_group = 37,
    fa_rawdev = 41, fa_space_avail = 42, fa_space_free = 43, fa_space_total = 44, fa_space_used = 45,
    fa_time_access = 47, fa_time_access_set = 48, fa_time_delta = 51, fa_time_metadata = 52, fa_time_modify = 53,
    fa_time_modify_set = 54, fa_mounted_on_fileid = 55, fa_suppattr_exclcreat = 75, fa_clone_blksize = 77,
    fa_xattr_support = 82
};

// ACCESS bits.
inline constexpr uint32_t access_read = 1, access_lookup = 2, access_modify = 4, access_extend = 8,
                          access_delete = 0x10, access_execute = 0x20;
// NFSv4.2's extended attributes (RFC 8276 8.4.3): read, write and list them.
inline constexpr uint32_t access_xaread = 0x40, access_xawrite = 0x80, access_xalist = 0x100;

// OPEN share access and deny bits, create modes and claims.
inline constexpr uint32_t share_access_read = 1, share_access_write = 2, share_access_both = 3;
inline constexpr uint32_t createmode_unchecked = 0, createmode_guarded = 1, createmode_exclusive = 2,
                          createmode_exclusive4_1 = 3;
inline constexpr uint32_t claim_null = 0, claim_previous = 1, claim_delegate_cur = 2, claim_delegate_prev = 3,
                          claim_fh = 4, claim_deleg_cur_fh = 5, claim_deleg_prev_fh = 6;
inline constexpr uint32_t open4_result_locktype_posix = 4, open4_result_preserve_unlinked = 8;
// OPEN's delegation wants (RFC 8881 18.16.3), the bits of share_access above its access; open_delegation4's
// OPEN_DELEGATE_NONE_EXT and its reason (why_no_delegation4).
inline constexpr uint32_t share_access_want_deleg_mask = 0xFF00, share_access_want_no_deleg = 0x0400;
inline constexpr uint32_t open_delegate_none_ext = 3, wnd4_not_wanted = 0;
// WRITE's stability.
inline constexpr uint32_t unstable4 = 0, data_sync4 = 1, file_sync4 = 2;
// READ_PLUS and SEEK contents; SETXATTR's options.
inline constexpr uint32_t content_data = 0, content_hole = 1;
inline constexpr uint32_t setxattr_either = 0, setxattr_create = 1, setxattr_replace = 2;
// LOCK types.
inline constexpr uint32_t read_lt = 1, write_lt = 2, readw_lt = 3, writew_lt = 4;

// EXCHANGE_ID and CREATE_SESSION flags.
inline constexpr uint32_t exchgid_use_non_pnfs = 0x00010000, exchgid_confirmed_r = 0x80000000,
                          exchgid_supp_move_refer = 0x1, exchgid_bind_princ_stateid = 0x100;
inline constexpr uint32_t session_persist = 0x1, session_conn_back_chan = 0x2;

}   // namespace socketley::storage::nfs
