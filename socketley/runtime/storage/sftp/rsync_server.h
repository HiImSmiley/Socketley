#pragma once
// rsync's own protocol (31, as rsync 3.x speaks it to `rsync --server`) as the program of an `exec` request, so
// `rsync -a ~/fotos user@drive:fotos/` and back run with no rsync on the server (share_P76 6.7 P4): the handshake (MD5
// for checksums, no incremental recursion, no compression), the file list both ways, and the files -- taken whole
// into a staging and committed, or given with rsync's rolling checksums against the client's blocks, so a file the
// client mostly has costs its changed blocks. Paths are the drive's (sftp_paths.h); a file's modification time is
// kept as its x-amz-meta-mtime, as rclone keeps it, since the object's own time is its commit's.
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "rsync_wire.h"
#include "sftp_paths.h"
#include "../../../shared/net/ssh_connection.h"

namespace socketley::storage::sftp
{

class rsync_server final : public ssh::channel_app
{
public:
    // The program for an exec `command`; null for a command that is not `rsync --server`.
    static std::unique_ptr<rsync_server> make(fs::backing& store, fs::who who, uint32_t uid, uint32_t gid,
                                              std::string_view command, ssh::channel_out& out,
                                              std::function<void()> kick);
    rsync_server(fs::backing& store, fs::who who, uint32_t uid, uint32_t gid, ssh::channel_out& out,
                 std::function<void()> kick);
    ~rsync_server() override;

    void data(std::string_view bytes) override;
    void eof() override;
    bool busy() const override { return m_busy || m_raw.size() > (8u << 20); }
    void drained() override;

    // One entry of a file list, as rsync numbers them once sorted.
    struct entry
    {
        std::string name;     // relative to the transfer's top, "." for the top folder itself
        uint32_t mode{0};
        uint64_t size{0};
        int64_t mtime{0};     // seconds since 1970
        std::string link;     // a symlink's target
        // The sender's: where it is on the drive.
        target where;
        bool top{false};
    };
    // rsync's file list order (flist.c f_name_cmp): at each level the files before the folders, a folder's name as if
    // it ended in '/'.
    static bool before(const entry& a, const entry& b);

private:
    enum class stage : uint8_t
    {
        version, strings, filters, flist, ids, generate, files, sending, goodbye, done
    };

    // ─── the wire ───
    void run();
    bool take_raw();
    void put(std::string_view bytes);
    void put_msg(uint8_t tag, std::string_view text);
    void fail(std::string why);
    void finish(int status);
    void kick();

    // ─── receiving (a push) ───
    bool read_filters();
    bool read_flist();
    bool read_ids();
    void generate(size_t i);
    void generate_file(size_t i, const target& t, std::function<void()> next);
    // The drive's file as rsync's blocks, their sums sent with the request so the client sends what differs.
    void send_sums(size_t i, const target& t, uint64_t size, uint16_t iflags, std::function<void()> next);
    void delete_extras(size_t dir, std::function<void()> next);
    bool read_files();
    void write_piece(std::string bytes, std::function<void()> then);
    void file_done(bool sum_ok);
    // A file committed (and moved over its old self): its kept time and mode set, then the next.
    void settled(size_t i, const target& t, fs::fs_err e);
    void answer_done();
    std::string key_of_entry(const entry& e) const;
    bool dest_target(const entry& e, target& t, bool folder) const;

    // ─── sending (a pull) ───
    void build_list(size_t arg);
    void walk(target t, std::string name, std::function<void(bool)> done);
    void with_mtime(entry e, std::function<void(entry)> then);
    void send_list();
    bool serve_requests();
    void send_file(size_t ndx, uint16_t iflags, std::string head, std::shared_ptr<std::vector<std::pair<uint32_t, std::string>>> sums,
                   int32_t blength, int32_t remainder);

    fs::backing& m_store;
    fs::who m_who;
    uint32_t m_uid{0}, m_gid{0};
    ssh::channel_out& m_out;
    std::function<void()> m_kick;
    std::shared_ptr<bool> m_alive;

    // The options of `rsync --server`.
    bool m_sender{false}, m_recursive{false}, m_links{false}, m_perms{false}, m_times{false}, m_owner{false},
        m_group{false}, m_delete{false}, m_numeric{false}, m_ignore_times{false}, m_whole{false}, m_compress{false},
        m_checksum{false}, m_dry{false}, m_dirs{false};
    std::string m_caps;
    uint32_t m_caps_flags{0};
    std::vector<std::string> m_args;

    stage m_stage{stage::version};
    std::string m_raw;    // as it came
    std::string m_in;     // its MSG_DATA, once the client multiplexes
    bool m_muxed_in{false};
    bool m_busy{false}, m_eof{false}, m_failed{false};
    uint32_t m_seed{0};
    rsync::writer m_w;
    rsync::reader::ndx_state m_rd_ndx;

    // The file list, sorted; the receiver's id lists still to read.
    std::vector<entry> m_list;
    std::string m_last_name;
    int m_ids_left{0};
    std::vector<std::string> m_filters;
    target m_dest;
    bool m_dest_is_dir{true};

    // Receiving one file: its entry, the staging it goes into, its bytes so far and their MD5.
    size_t m_file{0};
    // A file asked for against the drive's copy: its blocks, and the temporary name it is rebuilt under.
    struct basis
    {
        int32_t blength{0}, count{0}, remainder{0};
    };
    std::unordered_map<size_t, basis> m_basis;
    std::string m_tmp_key;
    bool m_in_file{false};
    std::shared_ptr<fs::staging> m_staging;
    uint64_t m_file_off{0};
    std::shared_ptr<struct md5_state> m_md5;
    int m_dones_in{0};

    // Sending: the requests read, phases.
    int m_phase{0};
    uint64_t m_total_size{0};
    std::function<void()> m_more;
};

}   // namespace socketley::storage::sftp
