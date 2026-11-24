#pragma once
// rsync's own protocol (31, as rsync 3.x speaks it to `rsync --server`) as the program of an `exec` request, so
// `rsync -a ~/fotos user@drive:fotos/` and back run with no rsync on the server (share_P76 6.7 P4): the handshake (MD5
// for checksums, zlibx for -z), the file list both ways, and the files -- rebuilt from the client's literals and the
// drive's blocks, or given with rsync's rolling checksums against the client's blocks a piece at a time, so a file the
// client mostly has costs its changed blocks and no file is held whole. --delete removes what the client's filter
// rules do not shield (shared/util/path_filter.h). Paths are the drive's (sftp_paths.h); a file's modification time is kept as
// its x-amz-meta-mtime, as rclone keeps it, since the object's own time is its commit's.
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

#include "../../../shared/util/path_filter.h"
#include "rsync_wire.h"
#include "sftp_paths.h"
#include "../../../shared/net/ssh_connection.h"

namespace socketley::storage::sftp
{

struct token_in;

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
        int32_t mtime_ns{0};  // and the nanoseconds past them, where the client sent them (protocol 31)
        std::string link;     // a symlink's target
        // The sender's: where it is on the drive.
        target where;
        bool top{false};
        // The copy of a list's folder before its entries (incremental recursion), which is no entry of its own.
        bool gap{false};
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
    // A file's state on the drive asked ahead: its node and the time rsync kept for it.
    struct looked
    {
        fs::node n;
        int64_t kept{0};
        bool done{false};
        std::function<void()> waiter;
    };
    void look(size_t i);
    std::unordered_map<size_t, std::shared_ptr<looked>> m_looks;
    // The drive's file as rsync's blocks, their sums sent with the request so the client sends what differs.
    void send_sums(size_t i, const target& t, uint64_t size, uint16_t iflags, std::function<void()> next);
    void delete_extras(size_t dir, std::function<void()> next);
    // What folder `key` (named `rel` under the transfer's top) holds that no rule shields removed, the folders in it
    // the same way; `done` with whether it is empty after.
    void prune(fs::share share, std::string key, std::string rel, std::function<void(bool)> done);
    // The next of a file's tokens: a literal's bytes (1), a block's number (2), or the end and the file's MD5 (3);
    // false where more must come first or the stream is bad.
    bool next_token(int& kind, int32_t& block, std::string& bytes);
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
    void walk(target t, std::string name, bool deep, std::function<void(bool)> done);
    static void time_of(entry& e, const fs::node& n);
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
    // The entries of the lists not yet done, from file index m_base on; with incremental recursion each list's folder
    // is the entry before its first (a copy, as rsync numbers it), and a list done is let go of.
    std::deque<entry> m_list;
    size_t m_base{0};
    entry& at(size_t ndx) { return m_list[ndx - m_base]; }
    size_t ndx_end() const { return m_base + m_list.size(); }
    bool has(size_t ndx) const { return ndx >= m_base && ndx < ndx_end(); }
    std::string m_last_name;
    int m_ids_left{0};
    std::vector<std::string> m_filters;
    path_filter::rule_list m_rules;
    std::string m_rules_why;   // a rule this side cannot apply, after which --delete removes nothing
    bool m_rules_said{false};
    // -z as zlibx, and a pushed file's compressed tokens as they are read.
    bool m_zip{false};
    std::shared_ptr<token_in> m_tin;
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
    // Files received whose commits are still on their way; whether the reading waits for one, or the end for all.
    int m_settling{0};
    bool m_settle_wait{false}, m_finish_owed{false};

    // ─── incremental recursion (CF_INC_RECURSE) ───
    // A list of the run: where its entries begin, how many, and on the receiving side how many of its files were
    // asked for and have come.
    struct flist
    {
        size_t start{0}, count{0}, asked{0}, got{0};
        bool generated{false};
    };
    // Every folder any list held, numbered as rsync's dir_flist (each list's folders in its order), and on the
    // sending side the tree its lists are sent in: a folder's first child, then its next sibling, then up.
    struct dir_node
    {
        std::string name;
        target where;
        int32_t parent{-1}, first_child{-1}, next_sibling{-1};
    };
    bool m_inc{false}, m_whole_list{false}, m_flist_eof{false};
    std::deque<flist> m_flists;
    std::vector<dir_node> m_dir_list;
    int32_t m_send_dir{-1};
    // The folder of the list being read (-1 for the first), its entries so far, and what the next entry takes as the
    // one before's (rsync keeps it across lists).
    int32_t m_reading_dir{-1};
    std::vector<entry> m_incoming;
    uint32_t m_prev_mode{0};
    int64_t m_prev_mtime{0};
    // The protocol both sides speak, the lower of the two versions: 31 sends a file's nanoseconds (x_mod_nsec).
    int32_t m_proto{30};
    std::string m_sent_last;
    // A list's end the generator walks to, and what then.
    size_t m_gen_end{0};
    std::function<void()> m_gen_done;
    // The client's answers still owed to the ends of lists this side sent, which are no phase's end.
    int m_echoes_owed{0};
    // The receiver: how many of the lists from the first kept have been told done.
    size_t m_told{0};
    // A list taken in: the folder entry before it, its entries, its folders numbered; and the first list let go of.
    void start_list(std::vector<entry> items, int32_t parent);
    void add_dirs(size_t from, size_t to, int32_t parent);
    void free_front();
    // The receiver: lists whose files have all come told done, the first first; a list read and generated.
    void lists_done();
    void list_read();
    void count_got(size_t ndx);
    // The sender: the next folder's list sent, and the encoding of entries.
    void next_list(std::function<void()> then);
    void send_entries(size_t from, size_t to);

    // Sending: the requests read, phases.
    int m_phase{0};
    uint64_t m_total_size{0};
    std::function<void()> m_more;
};

}   // namespace socketley::storage::sftp
