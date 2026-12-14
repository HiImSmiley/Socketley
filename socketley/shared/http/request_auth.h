#pragma once
// --auth: who may send a request through a proxy, a tunnel's edge or the dashboard, asked before anything of the
// request reaches what is behind it.
//
//   bearer:<file>   `Authorization: Bearer <token>`, with a token one line of the file
//   basic:<file>    HTTP Basic with an access key and its secret key, from a storage runtime's credentials file, of
//                   a user who is an admin there (a key outside any [user] is the default owner's, an admin)
//   idp:<runtime>   the sign-in cookie of an idp runtime of this daemon, verified here against the key it publishes
//                   beside its state; a browser without one is sent to sign in and back
//   mesh:<node>[/<selector>]   who the request's address is in the network of a mesh node of this daemon: any member
//                   of it, or with a selector, as a policy names its sources, the ones it names (tag:<name>,
//                   group:<name>, autogroup:admin, a user as alice@); nothing is asked of the client, since WireGuard
//                   lets a packet in only from the address its peer holds
//
// Either file is read again when it changes, at most once a second; one that has gone or no longer parses refuses
// everybody until it is whole again. An address that keeps failing is refused even the right answer for a while,
// so guessing costs it the window and tells it nothing.
#include <optional>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../persist/file_stamp.h"
#include "../net/failure_bar.h"

namespace socketley::storage { class credential_set; }
namespace socketley::idp { class session_verifier; }
namespace socketley::net { class mesh_whois; }

class request_auth
{
public:
    request_auth();
    ~request_auth();

    // Why `spec` is no --auth, empty when it is one.
    static std::string spec_error(std::string_view spec);

    // Takes up `spec`; an empty one lets everybody through.
    void configure(std::string_view spec, std::string_view runtime);
    bool enabled() const { return m_kind != kind::none; }

    enum class verdict { pass, refuse, barred };
    // The request's Authorization field (empty for none) from `client`; `retry_after` is set when barred.
    verdict check(std::string_view authorization, std::string_view client, int64_t& retry_after);

    // The id of the user an access key of the basic file signs for, empty for the default owner or no such key.
    std::string user_of(std::string_view access_key) const;
    // The secret an access key of the basic file signs an admin in with now, the file read again if it changed; empty
    // once the key is gone or no longer an admin's.
    std::string admin_secret(std::string_view access_key);

    // Whether this is an idp:<runtime> --auth, which a request's cookies answer rather than its Authorization.
    bool idp() const { return m_kind == kind::idp; }
    // Whether this is a mesh:<node> --auth, which the request's address answers.
    bool mesh() const { return m_kind == kind::mesh; }
    // The signed-in account the request's Cookie fields name: pass with its id, username and email set, or refuse.
    verdict check_session(std::string_view cookies, std::string& sub, std::string& username, std::string& email);
    // Where a browser signs in and is sent back to `return_to` from, empty while the provider's key is not known.
    std::string login_url(std::string_view return_to);

    // The WWW-Authenticate field a refusal carries, with its line end.
    const std::string& challenge() const { return m_challenge; }

    // What one request is told: let through, with who signed in for an idp:<runtime> --auth, or the answer that
    // refuses it -- its status line's text, body, and header lines each with its line end.
    struct request_verdict
    {
        bool pass{false};
        std::string status, body, headers;
        std::string sub, username, email;
        // For mesh:<node>: the node or member the request came from, its user and its tags.
        std::string mesh_node, mesh_user, mesh_tags;
        // What let it through, an Authorization or the Cookie fields, which a connection it opened is asked again by.
        std::string proof;
    };
    // The request whose head runs from its request line to the blank line, from the socket's `peer` address, over
    // TLS here or not; `method`, `path` and `host` are what the caller read off it, and a hop on this machine is
    // believed about the client and the scheme it used.
    request_verdict decide(std::string_view head, std::string_view peer, bool tls, std::string_view method,
                           std::string_view path, std::string_view host);
    // Whether the `proof` a request passed with would pass now, against the file or the provider as they are now.
    bool still_admits(std::string_view proof);

    // A client barred is told to the runtime's shield (its --shield) through `to`.
    void reports_to(socketley::shield::link* to) { m_misses.reports_to(to); }

    // Failures from one address that bar it, and for how long from the first of them.
    static constexpr uint32_t tries = 5;
    static constexpr std::chrono::minutes window{15};

private:
    enum class kind { none, bearer, basic, idp, mesh };
    void reload(std::chrono::steady_clock::time_point now);
    bool admit(std::string_view authorization) const;

    kind m_kind{kind::none};
    std::string m_file, m_runtime, m_challenge;
    std::chrono::steady_clock::time_point m_checked{};
    // What the file was when last read, none before the first read.
    std::optional<socketley::file_stamp> m_stamp;
    bool m_loaded{false};
    std::vector<std::string> m_tokens;
    std::unique_ptr<socketley::storage::credential_set> m_keys;
    std::unique_ptr<socketley::idp::session_verifier> m_sessions;
    std::unique_ptr<socketley::net::mesh_whois> m_whois;
    std::string m_selector;

    socketley::failure_bar m_misses{tries, window};
};
