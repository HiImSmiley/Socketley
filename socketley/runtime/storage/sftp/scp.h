#pragma once
// Legacy SCP (the rcp protocol `scp -O` speaks, OpenSSH before 9.0 by default) as the program of an `exec` request:
// `scp -t <path>` takes files and, with -r, folders from the client (C, D, E and T records, each answered with a zero
// byte or a "\1scp: ..." line); `scp -f <path>` gives a file or a folder's tree. Paths are the drive's (sftp_paths.h);
// a file goes into the store through a staging and is committed whole, as SFTP's are. Modern scp speaks SFTP and
// never comes here.
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "sftp_paths.h"
#include "../../../shared/net/ssh_connection.h"

namespace socketley::storage::sftp
{

class scp final : public ssh::channel_app
{
public:
    // The program for an exec `command`; null for a command that is not scp -t or scp -f.
    static std::unique_ptr<scp> make(fs::backing& store, fs::who who, std::string_view command, ssh::channel_out& out,
                                      std::function<void()> kick);
    scp(fs::backing& store, fs::who who, ssh::channel_out& out, std::function<void()> kick);
    ~scp() override;

    void data(std::string_view bytes) override;
    void eof() override;
    bool busy() const override { return m_busy || m_in.size() > (4u << 20); }
    void drained() override;

private:
    enum class sink_state { line, body, body_ack };

    // Sink.
    void sink_start();
    void sink_run();
    void sink_line(std::string_view line);
    void sink_fail(std::string_view why, bool fatal = false);
    // Source.
    void source_start();
    void send_path(const std::string& path, std::function<void(bool)> done);
    void send_file(const target& t, const fs::node& n, std::string name, std::function<void(bool)> done);
    void send_dir(const target& t, std::string name, std::function<void(bool)> done);
    void send_bytes(std::shared_ptr<struct source_file> f);
    void wait_ack(std::function<void(bool)> cb);
    void take_acks();
    void finish(bool ok);
    void ok_byte();
    void kick();

    fs::backing& m_store;
    fs::who m_who;
    ssh::channel_out& m_out;
    std::function<void()> m_kick;
    std::shared_ptr<bool> m_alive;
    bool m_sink{false};
    bool m_recursive{false}, m_preserve{false}, m_target_dir_flag{false};
    std::string m_path;
    std::string m_in;
    bool m_busy{false};
    bool m_ready{false};
    bool m_done{false};
    bool m_failed{false};

    // Sink: the folders entered, the file being taken.
    sink_state m_state{sink_state::line};
    bool m_target_is_dir{false};
    std::vector<std::string> m_dirs;
    std::shared_ptr<fs::staging> m_file;
    uint64_t m_file_left{0}, m_file_off{0};
    // The modify time a T record (scp -p) gave the next file, -1 for none, and the file it goes to after its commit.
    int64_t m_next_mtime{-1};
    int64_t m_file_mtime{-1};
    fs::share m_file_share;
    std::string m_file_key;

    // Source: who waits for the client's next answer, and the file being sent.
    std::function<void(bool)> m_ack;
    std::function<void()> m_more;
};

}   // namespace socketley::storage::sftp
