#pragma once
// A sql runtime's studio: one page in the storage interface's look, served on --web beside /_changes, from which a
// browser browses, edits and designs the runtime's databases. It signs in with an account of --users and its password,
// and every call is SQL that the runtime's own listener runs for that account over a connection of the studio's
// (shared/sql/sql_client.h), so its rights, rules, limits and pg_stat_activity are exactly those of psql signed in so.
//
// The session is a cookie that holds the account and its password sealed (XChaCha20-Poly1305) under a key of the
// runtime's directory, so every shard of a sharded runtime reads it and nothing is kept per session but the
// connections, which are made again from it. Each time the runtime reads --users again every connection is made anew,
// signing in again: a password changed or an account taken out ends the session at its next call. A sign-out marks it
// revoked on disk.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "../../shared/http/key_bar.h"

namespace socketley::sql
{

class sql_run;
class sql_client;

// The startup parameter by which the studio's connections say whose they are: the browser's address, so the runtime
// takes them as that browser's and never as this machine's own (client_link::take_studio_hop).
inline constexpr std::string_view studio_hop_param = "socketley.studio";

class studio
{
public:
    explicit studio(sql_run& run);
    ~studio();
    studio(const studio&) = delete;
    studio& operator=(const studio&) = delete;

    // Whether a path is the studio's: its page at / and its calls under /_studio/.
    static bool owns(std::string_view path);

    struct request
    {
        std::string method, path, body;
        std::string cookie, origin, host, forwarded_for, forwarded_proto, studio_header, accept_encoding, if_none_match;
        sockaddr_storage peer{};
    };
    struct reply
    {
        int status{200};
        std::string type{"application/json"};
        std::string body;
        // Further header lines, each ending in CRLF.
        std::string extra;
    };
    // Answers now or on a later loop turn, `done` called once (not after stop()).
    void handle(request r, std::function<void(reply)> done);
    // Connections idle past their time closed.
    void tick(int64_t now_ms);
    void stop();

    // A session lasts this long from its sign-in.
    static constexpr int64_t session_s = 12 * 3600;
    // A connection of the studio's closes after this long without a call.
    static constexpr int64_t idle_ms = 5 * 60 * 1000;
    // What a call may carry: SQL text and its parameters, an import's rows.
    static constexpr size_t max_body = 8u << 20;
    // What one answer holds of rows at most, and of their text, past which it says it was cut.
    static constexpr size_t max_rows_cap = 10000;
    static constexpr size_t max_answer_bytes = 32u << 20;

private:
    struct link;
    struct session
    {
        std::string user, password, token;
        int64_t expires{0};
    };

    void page(const request& r, const std::function<void(reply)>& done);
    void sign_in(const request& r, const std::function<void(reply)>& done);
    void sign_out(const request& r, const std::function<void(reply)>& done);
    void me(const session& s, const request& r, const std::function<void(reply)>& done);
    void query(const session& s, const request& r, const std::function<void(reply)>& done);
    void cancel(const session& s, const request& r, const std::function<void(reply)>& done);

    // The session the request's cookie holds, false when none verifies.
    bool session_of(const request& r, session& out);
    std::string seal(const session& s);
    bool open_token(std::string_view token, session& out);
    bool key_ready();
    std::string revoked_path(std::string_view token) const;
    static bool https(const request& r);
    static std::string cookie_name(const request& r);

    // The connection of a session to a database, made when there is none.
    // `client`: the browser's address, which the connection names as whose it is (studio_hop_param).
    link& link_for(const session& s, const std::string& db, const std::string& client);
    std::unique_ptr<sql_client> dial(const std::string& user, const std::string& password, const std::string& db,
                                     const std::string& client);
    static std::string client_of(const request& r);

    sql_run& m_run;
    std::string m_key;   // 32 bytes once read or made, empty until then
    std::map<std::string, std::unique_ptr<link>> m_links;
    // Links replaced while a call was still on them, let go once it answered.
    std::vector<std::unique_ptr<link>> m_retired;
    socketley::http::key_bar m_bar;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql
