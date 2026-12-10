#pragma once
// fs::backing answered by the storage runtime, in storage_fs.cpp.
#include <array>
#include <memory>
#include <string>
#include <unordered_set>

#include "../../shared/crypto/krb5_acceptor.h"
#include "../../shared/storage/fs_backing.h"
#include "object_format.h"

namespace socketley::storage
{

class storage_run;
struct conn;
struct tree_move;
struct auth_verdict;
struct list_entry;

class storage_backing final : public fs::backing
{
public:
    explicit storage_backing(storage_run& run);
    ~storage_backing() override { *m_alive = false; }

    std::vector<fs::share> shares(const fs::who& w) override;
    void ids_of(const fs::who& w, uint32_t& uid, uint32_t& gid) override;
    void set_posix(const fs::who& w, const fs::share& s, std::string key, bool set_mode, uint32_t mode, bool set_owner,
                   uint32_t uid, uint32_t gid, std::function<void(fs::fs_err)> cb) override;
    std::string nt_hash(std::string_view user) override;
    void may_sign_in(const fs::who& w, std::function<void(int64_t)> cb) override;
    void signed_in(const fs::who& w, bool held) override;
    void signed_out(const fs::who& w) override;
    bool mesh_login_of(const fs::who& w, std::string& user, std::string& account) override;
    bool hooks_sessions() const override;
    void admit_session(const fs::who& w, std::function<void(bool)> cb) override;
    bool hooks_files() const override;
    void admit_file(const fs::who& w, const fs::share& s, const file_ask& a, std::function<void(bool)> cb) override;
    void check_ntlm(const fs::who& w, const ntlm::authenticate& a, std::string challenge,
                    std::function<void(fs::ntlm_check)> cb) override;
    bool still_signed_in(const fs::who& w) override;
    bool kerberos_ready() override;
    void accept_kerberos(const fs::who& w, std::string token, std::function<void(fs::kerberos_check)> cb) override;
    void kdc_proxy(const fs::who& w, std::string request, std::function<void(bool, std::string)> cb) override;
    bool congested() const override;
    size_t request_budget() const override;
    void when_uncongested(std::function<void()> fn) override;
    void stat(const fs::who& w, const fs::share& s, std::string key, std::function<void(fs::node)> cb) override;
    bool live_mtime(const fs::share& s, const std::string& key, int64_t& ft, uint8_t& sub) override;
    bool live_ctime(const fs::share& s, const std::string& key, int64_t& ft) override;
    void resolve(const fs::who& w, const fs::share& s, std::string key, std::function<void(std::string)> cb) override;
    void set_link(const fs::who& w, const fs::share& s, std::string key, std::string target,
                  std::function<void(fs::fs_err)> cb) override;
    void attributes_touched(const fs::who& w, const fs::share& s, std::string key) override;
    void set_basics(const fs::who& w, const fs::share& s, std::string key, const fs::time_set& t, bool set_attrs,
                    uint32_t attrs, std::function<void(fs::fs_err)> cb) override;
    void set_written(const fs::who& w, const fs::share& s, std::string key, int64_t written_ft, uint8_t written_sub,
                     std::function<void(fs::fs_err)> cb) override;
    void folder_changed(const fs::who& w, const fs::share& s, const std::string& key, fs::break_cause cause) override;
    void set_times(const fs::who& w, const fs::share& s, std::string key, const fs::time_set& t,
                   std::function<void(fs::fs_err)> cb) override;
    void xattrs(const fs::who& w, const fs::share& s, std::string key,
                std::function<void(fs::fs_err, std::vector<std::pair<std::string, std::string>>)> cb) override;
    void set_xattr(const fs::who& w, const fs::share& s, std::string key, std::string name, std::string value,
                   std::function<void(fs::fs_err)> cb) override;
    void read_stream(const fs::who& w, const fs::share& s, std::string key, std::string name,
                     std::function<void(fs::fs_err, std::string)> cb) override;
    void write_stream(const fs::who& w, const fs::share& s, std::string key, std::string name, std::string data,
                      bool remove, std::function<void(fs::fs_err)> cb) override;
    // FTP's PASS: an access key and its secret or a user and its login profile's password, as WebDAV and SFTP take
    // them; else a drive password of the --idp runtime.
    void check_password(const fs::who& w, std::string user, std::string password,
                        std::function<void(fs::ntlm_check)> cb) override;
    // The same for a request judged already (WebDAV's: AppleDouble `._name` files are the streams of `name`; a
    // Nextcloud upload's chunks are read and staged into the file they make); `s` names only the bucket and its
    // versions setting.
    void read_into_as(std::shared_ptr<conn> c, const fs::share& s, std::string key, uint64_t off, uint32_t len, char* dst,
                      std::function<void(fs::fs_err, uint32_t)> cb);
    void stage_as(std::shared_ptr<conn> c, const fs::share& s, const fs::who& w, std::string key, bool keep,
                  std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb);
    // fs_versions for a caller already judged (WebDAV's ?trash and ?restore): every file under `prefix` whose newest
    // version is a delete marker no rename left, with when it was deleted and the version a restore brings back (its
    // size; none behind the marker: size 0, no id), at most `max`; and such a file made its latest again, every
    // marker in front of that version taken away (not_found for a file that is not in the trash).
    struct trashed
    {
        std::string key;
        int64_t     deleted_ms{0};
        uint64_t    size{0};
        std::string version_id;
    };
    void trash_as(std::shared_ptr<conn> c, std::string bucket, std::string prefix, size_t max,
                  std::function<void(fs::fs_err, std::vector<trashed>)> cb);
    void restore_trashed_as(std::shared_ptr<conn> c, std::string bucket, std::string key,
                            std::function<void(fs::fs_err)> cb);
    void read_stream_as(std::shared_ptr<conn> c, std::string bucket, std::string key, std::string name,
                        std::function<void(fs::fs_err, std::string)> cb);
    void write_stream_as(std::shared_ptr<conn> c, std::string bucket, std::string key, std::string name,
                         std::string data, bool remove, std::function<void(fs::fs_err)> cb);
    void stream_names(const fs::who& w, const fs::share& s, std::string key,
                      std::function<void(fs::fs_err, std::vector<std::string>)> cb) override;
    void versions(const fs::who& w, const fs::share& s, std::string key,
                  std::function<void(fs::fs_err, std::vector<fs::version_entry>)> cb) override;
    void snapshots(const fs::who& w, const fs::share& s, size_t max,
                   std::function<void(fs::fs_err, std::vector<int64_t>)> cb) override;
    std::vector<int64_t> named_snapshots(const fs::share& s) override;
    void version_at(const fs::who& w, const fs::share& s, std::string key, int64_t at_ms,
                    std::function<void(fs::fs_err, fs::version_entry, fs::node)> cb) override;
    void read_version(const fs::who& w, const fs::share& s, std::string key, std::string version_id, uint64_t off,
                      uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> cb) override;
    void removed(const fs::who& w, const fs::share& s, std::string folder,
                 std::function<void(fs::fs_err, std::vector<std::pair<std::string, fs::version_entry>>)> cb) override;
    void rights(const fs::who& w, const fs::share& s, std::string key,
                std::function<void(fs::fs_err, fs::rights_view)> cb) override;
    void allocated(const fs::who& w, const fs::share& s, std::string key, uint64_t off, uint64_t len,
                   std::function<void(fs::fs_err, std::vector<std::pair<uint64_t, uint64_t>>)> cb) override;
    void purge(const fs::who& w, const fs::share& s, std::string key, std::function<void(fs::fs_err)> cb) override;
    void list_at(const fs::who& w, const fs::share& s, std::string folder, int64_t at_ms, size_t max,
                 std::function<void(fs::fs_err, std::vector<fs::entry>)> cb) override;
    void restore(const fs::who& w, const fs::share& s, std::string key, std::string version_id,
                 std::function<void(fs::fs_err)> cb) override;
    void folder_change(const fs::who& w, const fs::share& s, std::string folder,
                       std::function<void(uint64_t)> cb) override;
    void key_of_id(const fs::who& w, const fs::share& s, uint64_t fid, uint32_t gen,
                   std::function<void(fs::fs_err, std::string)> cb) override;
    void list(const fs::who& w, const fs::share& s, std::string folder, std::string cursor, size_t max,
              std::function<void(fs::fs_err, std::vector<fs::entry>, std::string)> cb) override;
    void read(const fs::who& w, const fs::share& s, std::string key, uint64_t off, uint32_t len,
              std::function<void(fs::fs_err, std::string)> cb) override;
    void read_into(const fs::who& w, const fs::share& s, std::string key, uint64_t off, uint32_t len, char* dst,
                   std::function<void(fs::fs_err, uint32_t)> cb) override;
    uint64_t max_file_bytes() const override;
    bool names_until_flush() const override;
    void sync_names(std::function<void(fs::fs_err)> cb) override;
    bool closes_share_syncs() const override;
    uint64_t watch(const fs::who& w, const fs::share& s, std::string folder, bool tree,
                   std::function<void(const fs::key_change&)> sink, std::function<void()> ready) override;
    void unwatch(uint64_t id) override;
    void open(const fs::who& w, const fs::share& s, std::string key, fs::open_ask ask,
              std::function<void(fs::fs_err, std::shared_ptr<fs::handle>, fs::open_got)> cb) override;
    uint64_t new_file_id(const fs::share& s, const std::string& key, int64_t created_ft) override;
    void tell_move(const fs::share& s, const std::string& from, const std::string& to, bool after,
                   std::function<void()> then);
    // move() on this shard, once the other shards' stagings of the file are told (tell_move).
    void move_here(const fs::who& w, const fs::share& s, std::string from, std::string to, bool replace,
                   std::function<void(fs::fs_err)> cb);
    // When a name in `folder` was last made, removed or replaced, on any shard since it started; 0 if not.
    void folder_named(const fs::share& s, std::string folder, std::function<void(int64_t)> cb);
    // set_xattr's change, once an entry of the name spelled otherwise is gone from the header.
    // `fid` the file's id where it has an object (its stream holds what the header has no room for), 0 where not;
    // `room` whether the entry fits the header's share of it.
    void set_xattr_now(std::shared_ptr<conn> c, const fs::share& s, std::string key, std::string name,
                       std::string value, uint64_t fid, bool room, bool until_flush,
                       std::function<void(fs::fs_err)> cb);
    void stage(const fs::who& w, const fs::share& s, std::string key, bool keep,
               std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb) override;
    void make_folder(const fs::who& w, const fs::share& s, std::string key, std::function<void(fs::fs_err)> cb) override;
    void remove(const fs::who& w, const fs::share& s, std::string key, bool tree,
                std::function<void(fs::fs_err)> cb) override;
    void move(const fs::who& w, const fs::share& s, std::string from, std::string to, bool replace,
              std::function<void(fs::fs_err)> cb) override;
    void space(const fs::who& w, const fs::share& s, std::function<void(uint64_t, uint64_t)> cb) override;
    void watch_locks(std::weak_ptr<std::function<void()>> fn) override;

    // What the user table says of `w` now, and whether `id` is a user a sign-in elsewhere may name.
    auth_verdict user_verdict(const fs::who& w);
    bool is_user(std::string_view id);
    // The folders' renames this shard had under way when it last ended, by where each was written down: looked for
    // as the shard starts, before it renames anything itself, and then ended -- forward, or back where one was being
    // taken back -- once its siblings list, which is tried again until they do.
    std::vector<std::string> tree_moves_left();
    void resume_tree_moves();
    // A request's stand-in for `w`, which the policies judge as they judge an S3 request of that user; for a runtime
    // asking through storage_rpc without a principal (protocol "rpc", no user), the runtime's own, as the daemon is.
    std::shared_ptr<conn> judge(const fs::who& w);
    // The same for a request through share `s`, which carries what the share grants its user.
    std::shared_ptr<conn> judge(const fs::who& w, const fs::share& s);
    // An open entered in shard 0's table once its lock home (`home`, empty for none) gave it `token`.
    void enter_open(const fs::who& w, const std::shared_ptr<conn>& c, const fs::share& s, std::string key,
                    fs::open_ask ask, std::string home, uint64_t token,
                    std::function<void(fs::fs_err, std::shared_ptr<fs::handle>, fs::open_got)> cb);

private:
    // The fs part of `key` read, changed by `edit` and written back unless it is the same (set_basics, set_written).
    void edit_fs(const fs::who& w, const fs::share& s, std::string key, std::shared_ptr<conn> c,
                 std::function<void(decoded_header::fs_fields&)> edit, std::function<void(fs::fs_err)> cb);
    // A folder's rename: a page of its keys listed (judged, renamed or renamed back, as its step says), the page's
    // keys renamed, and its answer given.
    void list_tree(std::shared_ptr<tree_move> t, std::string resume);
    void move_tree(std::shared_ptr<tree_move> t);
    // A file's rename once its target is decided (a share that ignores case: the spelling it collides with, if any).
    void move_file(const fs::who& w, std::shared_ptr<conn> c, const fs::share& s, std::string from, std::string to,
                   bool replace, std::function<void(fs::fs_err)> cb);
    void finish_tree(tree_move& t, fs::fs_err listed);
    // The rename written down as its step is, false when it cannot be; and its answer, the record gone with it.
    bool tree_journal(tree_move& t);
    void end_tree(tree_move& t, fs::fs_err e);
    // Whether the rename's user may take `e` from its old name and put it under its new one.
    bool may_move(const tree_move& t, const list_entry& e);
    storage_run& m_run;
    // False once this is gone, for an answer that comes from a digest thread's completion.
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::unordered_set<std::string> m_short_said;
    // Kerberos: the acceptor over the keytab of the --idp runtime and the share file's `keytab` (an Active Directory's),
    // read when either changed and looked at once a minute; the realm each one's keys are of.
    std::unique_ptr<krb5::acceptor> m_krb;
    int64_t m_krb_checked_ms{0};
    std::string m_krb_stamp;
    std::string m_krb_idp_realm;
    std::string m_krb_ad_realm;
    // The stand-ins the last few (who, share) pairs were judged as, while the credentials stay those they were judged
    // by: judging only reads them, and puts back what a policy's check changes on them.
    struct judged
    {
        std::string user, address, protocol, account, parent_lease, bucket, prefix;
        uint64_t generation{0};
        uint8_t  grants{0};
        bool     guest{false}, read_only{false}, guest_ok{false}, guest_writes{false};
        std::shared_ptr<conn> c;
    };
    std::array<judged, 4> m_judged{};
    uint8_t m_judged_next{0};
};

}   // namespace socketley::storage
