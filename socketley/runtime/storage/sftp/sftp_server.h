#pragma once
// SFTP version 3 (draft-ietf-secsh-filexfer-02, which OpenSSH speaks) over the file layer, as one SSH channel's
// program (share_P76 6.7): the client sees its shares as the folders of `/`, and nothing beneath them but their keys,
// so there is nowhere to escape to. Requests run one after another, each answered before the next begins; opens,
// writes and commits are the file layer's as SMB's and NFS's are, so an SMB share mode keeps an SFTP writer out.
//
// The OpenSSH extensions: posix-rename, statvfs / fstatvfs (the share's space), fsync (a commit), lsetstat, limits
// (256 KiB packets, 1,024 handles), expand-path, copy-data (the file system's own copy where it can), home-directory
// and users-groups-by-id. hardlink is not offered: the store has no second name for one object.
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../../../shared/net/ssh_connection.h"
#include "../../../shared/net/ssh_wire.h"
#include "sftp_paths.h"
#include "../../../shared/storage/fs_backing.h"

namespace socketley::storage::sftp
{

class session final : public ssh::channel_app
{
public:
    // `who` the signed-in user; `uid`/`gid` what its files are shown to belong to; `kick` told when an answer was
    // made on a later turn, so the connection sends it.
    session(fs::backing& store, fs::who who, uint32_t uid, uint32_t gid, ssh::channel_out& out,
            std::function<void()> kick);
    ~session() override;

    void data(std::string_view bytes) override;
    void eof() override;
    bool busy() const override { return m_queue.size() >= max_queued || m_out.pending() > max_unsent; }
    // A stop lets an upload under way finish (within stop_answer_bound): a request at work or queued, one partly come
    // (m_in), and a file open for writing, which its client is in the middle of.
    bool owes() const override
    {
        if (m_ended)
            return false;
        if (m_running || !m_queue.empty() || !m_in.empty())
            return true;
        for (const auto& [id, h] : m_handles)
            if (h.writable)
                return true;
        return false;
    }
    void drained() override;

    static constexpr uint32_t max_packet = 256u << 10;
    static constexpr uint32_t max_io = max_packet - 1024;
    static constexpr size_t max_handles = 1024;

private:
    struct handle_state
    {
        bool dir{false};
        bool root{false};
        fs::share share;
        std::string key;
        std::string path;
        // A file's.
        std::shared_ptr<fs::handle> h;
        std::shared_ptr<fs::staging> st;
        bool readable{false}, writable{false}, append{false}, dirty{false};
        // A folder's, a page at a time.
        std::vector<fs::entry> entries;
        size_t pos{0};
        std::string cursor;
        bool listed{false};
    };
    struct request
    {
        uint8_t type{0};
        uint32_t id{0};
        std::string packet;
        ssh::wire_reader r{std::string_view{}};
    };
    using req_ptr = std::shared_ptr<request>;

    void next();
    void run(const req_ptr& q);
    void finished();
    // Answers.
    void status(const req_ptr& q, uint32_t code, std::string_view msg = {});
    void status_of(const req_ptr& q, fs::fs_err e);
    void reply(std::string body);
    // A packet whose first 4 bytes are room for its length: sent as it is.
    void reply_framed(std::string pkt);
    void name_one(const req_ptr& q, std::string_view name, std::string_view longname, const std::string& attrs);

    // Paths and attributes.
    bool resolve(std::string_view path, target& t, bool folder = false);
    std::string attrs_of(const fs::node& n, bool read_only) const;
    std::string dir_attrs(bool read_only) const;
    std::string longname(std::string_view name, const fs::node& n, bool read_only) const;
    handle_state* handle_of(std::string_view h);
    std::string new_handle(handle_state s);

    // Requests.
    void do_init(const req_ptr& q);
    void do_realpath(const req_ptr& q, bool expand);
    void do_stat(const req_ptr& q, bool follow);
    void do_fstat(const req_ptr& q);
    void do_open(const req_ptr& q);
    void do_close(const req_ptr& q);
    void do_read(const req_ptr& q);
    void do_write(const req_ptr& q);
    void do_opendir(const req_ptr& q);
    void do_readdir(const req_ptr& q);
    void do_remove(const req_ptr& q, bool dir);
    void do_mkdir(const req_ptr& q);
    void do_rename(const req_ptr& q, bool replace);
    void do_readlink(const req_ptr& q);
    void do_symlink(const req_ptr& q);
    void do_setstat(const req_ptr& q, bool by_handle);
    void do_extended(const req_ptr& q);
    void do_statvfs(const req_ptr& q, bool by_handle);
    void do_fsync(const req_ptr& q);
    void do_copy_data(const req_ptr& q);
    // check-file-handle and check-file-name (draft-ietf-secsh-filexfer-extensions-00 3.4): a range's hash, block by
    // block or whole; the whole file's MD5 is its ETag where it is one, which is not read for it.
    void do_check_file(const req_ptr& q, bool by_handle);
    void with_staging(uint32_t hid, std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb);
    // A size set through the open `hid` (0 for none: a staging made and committed for it).
    void set_size(const target& t, uint32_t hid, uint64_t size, std::function<void(fs::fs_err)> cb);

    static constexpr size_t max_queued = 64;
    // The answers waiting for the client's window, past which no further request is begun: a client that asks and
    // never reads holds this much and one answer, not every READ it could send.
    static constexpr size_t max_unsent = 4u << 20;

    fs::backing& m_store;
    fs::who m_who;
    uint32_t m_uid, m_gid;
    ssh::channel_out& m_out;
    std::function<void()> m_kick;
    std::shared_ptr<bool> m_alive;
    std::string m_in;
    // A small reply's packet, its room kept from the one before up to pkt_room_kept.
    std::string m_pkt;
    static constexpr size_t pkt_room_kept = 64u << 10;
    std::deque<req_ptr> m_queue;
    bool m_running{false};
    // A READ's answer buffer once sent, the next READ's to fill; let go when the session has nothing to do.
    std::string m_spare;
    bool m_in_data{false};
    bool m_inited{false};
    // The channel ended by the session (a length that cannot be one): nothing the client sends after is a request.
    bool m_ended{false};
    std::map<uint32_t, handle_state> m_handles;
    uint32_t m_next_handle{1};
};

}   // namespace socketley::storage::sftp
