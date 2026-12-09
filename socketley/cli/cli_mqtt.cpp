#include "cli.h"

#include <chrono>
#include <csignal>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <termios.h>
#include <unistd.h>

#include "../daemon/ipc_client.h"
#include "../shared/crypto/password_hash.h"
#include "../shared/crypto/password_writer.h"
#include "../shared/crypto/sasl.h"
#include "../shared/ipc/ipc_framing.h"
#include "../shared/persist/read_file.h"
#include "../shared/persist/replaced_file.h"
#include "../shared/runtime/command_usage.h"
#include "../shared/sql/my_auth.h"
#include "../shared/util/base64.h"
#include "../shared/util/base64.h"
#include "../shared/util/random_id.h"

namespace
{

volatile std::sig_atomic_t g_stop = 0;

void on_stop_signal(int)
{
    g_stop = 1;
}


}   // namespace

// The payload goes in base64, so a space, a tab or a NUL in it arrives as it was typed or piped.
int cli_mqtt_pub(int argc, char** argv)
{
    if (argc < 4)
    {
        std::cerr << command_usage::line("mqtt-pub");
        return 1;
    }
    std::string cmd = "mqtt-pub ";
    ipc_frame::append_arg(cmd, argv[2]);
    int i = 3;
    for (; i < argc; ++i)
    {
        const std::string_view a = argv[i];
        if (a == "--retain")
            cmd += " --retain";
        else if (a == "--qos" && i + 1 < argc)
        {
            const std::string_view q = argv[++i];
            if (q != "0" && q != "1" && q != "2")
            {
                std::cout << "--qos takes 0, 1 or 2\n";
                return 1;
            }
            cmd += " --qos ";
            cmd += q;
        }
        else if (a.starts_with("--"))
        {
            std::cerr << command_usage::line("mqtt-pub");
            return 1;
        }
        else
            break;
    }
    if (i >= argc)
    {
        std::cerr << command_usage::line("mqtt-pub");
        return 1;
    }
    cmd += ' ';
    ipc_frame::append_arg(cmd, argv[i]);
    std::string payload;
    if (i + 1 < argc)
    {
        for (int k = i + 1; k < argc; ++k)
        {
            if (k > i + 1)
                payload += ' ';
            payload += argv[k];
        }
    }
    else if (!isatty(STDIN_FILENO))
    {
        std::ostringstream ss;
        ss << std::cin.rdbuf();
        payload = ss.str();
        // The newline a pipe ends with is not the message's, as it is not for `send`.
        if (payload.ends_with("\r\n"))
            payload.resize(payload.size() - 2);
        else if (payload.ends_with('\n'))
            payload.pop_back();
    }
    cmd += " --base64";
    if (!payload.empty())
        cmd += " " + socketley::base64::encode(payload);
    std::string data;
    const int rc = ipc_send(cmd, data);
    if (rc < 0)
        return ipc_report_failure(rc);
    cli_print(data);
    return rc;
}

// A tap on every shard, asked what it saw every tenth of a second, until a signal or --count messages.
int cli_mqtt_sub(int argc, char** argv)
{
    long want = 0;
    if (argc == 6 && std::string_view(argv[4]) == "--count")
    {
        char* end = nullptr;
        want = std::strtol(argv[5], &end, 10);
        if (!end || *end || want < 1)
        {
            std::cout << "--count takes how many messages, from 1\n";
            return 1;
        }
    }
    else if (argc != 4)
    {
        std::cerr << command_usage::line("mqtt-sub");
        return 1;
    }
    std::string rt;
    ipc_frame::append_arg(rt, argv[2]);
    std::string open = "mqtt-tap " + rt + " open ";
    ipc_frame::append_arg(open, argv[3]);
    std::string data;
    int rc = ipc_send(open, data);
    if (rc < 0)
        return ipc_report_failure(rc);
    if (rc != 0)
    {
        cli_print(data);
        return rc;
    }
    const std::string ids = data.substr(0, data.find('\n'));
    struct sigaction sa{};
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGPIPE, &sa, nullptr);
    long seen = 0;
    int result = 0;
    while (!g_stop)
    {
        data.clear();
        rc = ipc_send("mqtt-tap " + rt + " poll " + ids, data);
        if (rc < 0)
        {
            result = ipc_report_failure(rc);
            break;
        }
        if (rc != 0)
        {
            cli_print(data);
            result = rc;
            break;
        }
        std::istringstream lines(data);
        for (std::string line; !g_stop && std::getline(lines, line);)
        {
            std::cout << line << '\n';
            if (line.starts_with("{\"topic\":") && want && ++seen >= want)
                g_stop = 1;
        }
        std::cout << std::flush;
        if (!g_stop)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    data.clear();
    if (ipc_send("mqtt-tap " + rt + " close " + ids, data) < 0) {}
    return result;
}

// A users file as --users reads it, changed here without a daemon: the password from stdin or a terminal, hashed.
int cli_mqtt_passwd(int argc, char** argv)
{
    const std::string_view verb = argv[1];
    const bool sql = verb == "sql-passwd";
    // The usage line is the type's, `socketley sql passwd ...`, from the one table `help` and the docs read too.
    const auto usage = [&] {
        return "usage: " + command_usage::type_line(verb.substr(0, verb.find('-')), "passwd") + "\n" +
               std::string(command_usage::second_line(verb)) + "\n";
    };
    if (argc == 3 && (std::string_view(argv[2]) == "--help" || std::string_view(argv[2]) == "-h"))
    {
        std::cout << usage();
        return 0;
    }
    bool remove = false, make_admin = false, ed25519 = false, bad = argc < 4;
    for (int i = 4; i < argc; ++i)
    {
        const std::string_view a = argv[i];
        if (a == "--delete")
            remove = true;
        else if (a == "--admin")
            make_admin = true;
        else if (a == "--ed25519" && sql)
            ed25519 = true;
        else
            bad = true;
    }
    if (bad || (remove && (make_admin || ed25519)))
    {
        std::cerr << usage();
        return 1;
    }
    const std::string path = cli_caller_path("--users", argv[2]);
    const std::string_view user = argv[3];
    std::string why = socketley::user_name_refusal(user);
    if (!why.empty())
    {
        std::cout << why << "\n";
        return 1;
    }
    std::string line;
    if (!remove)
    {
        std::string pw, again;
        if (!cli_read_secret("password: ", pw) || pw.empty())
        {
            std::cout << "no password given\n";
            return 1;
        }
        if (isatty(STDIN_FILENO) && (!cli_read_secret("again: ", again) || again != pw))
        {
            std::cout << "the passwords differ\n";
            return 1;
        }
        // The SCRAM credentials of the same password beside the hash, which a stream's SASL takes and mqtt and mail
        // pass over.
        line = socketley::user_line(user, pw, why);
        if (line.empty())
        {
            std::cout << why << "\n";
            return 2;
        }
        // MariaDB's client_ed25519 key of the same password, which a sql runtime's MySQL clients then sign in by.
        if (ed25519)
        {
            std::string key = socketley::sql::my::auth::ed25519_public(pw);
            if (key.size() != 32)
            {
                std::cout << "no ed25519 key could be made\n";
                return 2;
            }
            std::string b64 = socketley::base64::encode(key);
            while (!b64.empty() && b64.back() == '=')
                b64.pop_back();
            line += " ed25519=" + b64;
        }
    }
    if (!socketley::set_user_line(path, user, line, make_admin, why))
    {
        std::cout << why << "\n";
        return remove ? 1 : 2;
    }
    return 0;
}
