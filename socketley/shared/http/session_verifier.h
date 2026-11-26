#pragma once
// A sign-in an idp runtime of this daemon gave, verified where it is used -- a proxy, a storage, the dashboard, a mesh --
// against the key the provider publishes beside its state, with no request to the provider, and against its account's
// standing published beside the key, so a sign-in the provider no longer holds is refused here as well.
#include <algorithm>
#include <optional>
#include <unordered_map>
#include <cstdint>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include <string_view>

#include "../crypto/jwt_verify.h"
#include "../util/transparent_string.h"
#include "../persist/file_stamp.h"

// <state>/idp/<name>.jwks, the public half of the provider's key, which a runtime of this daemon verifies sessions with.
std::string idp_jwks_path(std::string_view runtime_name);
// <state>/idp/<name>.standing, beside it: each account's id and whether it may still be signed in, which that runtime
// checks every session against.
std::string idp_standing_path(std::string_view runtime_name);

namespace socketley::idp
{

using socketley::jwt::claims;
using socketley::jwt::verified_tokens;

// The cookie an idp runtime signs a browser in with, which every runtime that trusts it reads.
inline constexpr std::string_view session_cookie_name = "skl_idp";
// The subject of a token the client credentials grant gave, before the client's id; no account id starts so.
inline constexpr std::string_view service_prefix = "client:";
// The same session as a cookie of the provider's host alone, which the provider takes its own sign-in from where it is
// served over HTTPS: a page on another name under the same domain can set a skl_idp of its own that the browser sends
// here first (at a longer path), but no __Host- cookie of another host's.
inline constexpr std::string_view host_cookie_name = "__Host-skl_idp";
// The cookie a browser keeps once an account has signed in on it, which only the provider reads, and a runtime it does not concern drops.
inline constexpr std::string_view known_cookie_name = "skl_idp_known";

// The client `socketley login` signs in as, and so the one a tunnel edge takes when no --idp-audience is named.
inline constexpr std::string_view cli_client = "socketley";

// When a token of this provider was given, to the millisecond its own claim says, or its iat's second.
int64_t issued_ms(const claims& c);

// An account's standing as the provider publishes it beside its key, for a runtime that verifies its sessions alone:
// whether it is an admin, disabled or told to set its password again, and since when its sign-ins hold.
struct standing
{
    int64_t revoked_before{0};
    bool admin{false};
    bool disabled{false};
    bool reset{false};
    // The sessions signed out one at a time, by the sid each names, while they would still verify.
    std::vector<std::string> ended;
    // The account's groups as they are now, which a stream's --acl names as Group:<name>.
    std::vector<std::string> groups;
    // Its username as it is now, by which a runtime that kept a name and no id (a mesh's node) finds the account.
    std::string username;

    // Whether a sign-in given at `issued` milliseconds still holds.
    bool admits(int64_t issued) const { return !disabled && !reset && issued >= revoked_before; }
    // Whether the session naming `sid` was signed out on its own.
    bool ended_session(std::string_view sid) const
    {
        return !sid.empty() && std::find(ended.begin(), ended.end(), sid) != ended.end();
    }
};
using standing_table = std::unordered_map<std::string, standing, string_hash, string_equal>;

// A session signed out on its own, a field each, so.<sid> holding when it would have expired.
inline constexpr std::string_view signed_out_prefix = "so.";
// Whether an account's standing line is made from this field.
inline bool shapes_standing(std::string_view field)
{
    return field == "revoked_before" || field == "groups" || field == "username" || field == "disabled" || field == "reset" ||
           field.starts_with(signed_out_prefix);
}

// The file's first line, which names its format.
inline constexpr std::string_view standing_format = "socketley-idp-standing 1\n";

// One account's line, `<id> <revoked_before> <flags>` and then each ended sid, the flags `a` admin, `d` disabled and
// `r` reset, or `-`; its groups, when it has any, as one more word `groups=<a>,<b>` (a reader before them took it for
// a sid no session names), and its username alike as `user=<name>`.
void append_standing(std::string& out, std::string_view id, const standing& s);
// The file whole, or false and `out` untouched when it is not one, so a reader keeps what it had.
bool parse_standing(std::string_view text, standing_table& out);


class session_verifier
{
public:
    session_verifier();
    ~session_verifier();
    session_verifier(const session_verifier&) = delete;
    session_verifier& operator=(const session_verifier&) = delete;

    // The idp runtime whose sessions are taken, by name; empty takes none.  `audiences` names, comma-separated, the
    // clients whose access tokens are taken as well, since a token the provider gave any other application is that
    // application's and not a key to this runtime.
    void configure(std::string_view idp_runtime, std::string_view audiences = {});
    bool enabled() const { return !m_path.empty(); }

    struct who
    {
        // The account's id, which never changes, and its username, which may.
        std::string sub;
        std::string username;
        std::string email;
        // From the account's groups as they are now, not as the token was signed.
        bool admin{false};
        // When the sign-in was given, in milliseconds, for holds() to ask about again.
        int64_t issued_ms{0};
        // The session or grant it is of, which a sign-out of that one alone ends; empty for none.
        std::string sid;
        // The client credentials grant's: `sub` is client:<id> and no account stands behind it.
        bool service{false};
        // When the token expires, in seconds.
        int64_t expires{0};
        // The account's groups as they are now.
        std::vector<std::string> groups;
    };

    // The signed-in account a request's Cookie fields name, false when none does.
    bool check(std::string_view cookies, who& out);
    // The account an access token names, for an `Authorization: Bearer`, when the client it was given to is one of
    // the audiences configure() named; with `services`, a client credentials token of such a client as well.
    bool check_bearer(std::string_view token, who& out, bool services = false);
    // Whether a sign-in check() or check_bearer() took, the account `sub` given it at `given_ms`, still holds by its
    // account's standing now, and with `admin` whether the account is an admin now; for what lives past one request.
    bool holds(const std::string& sub, int64_t given_ms, bool& admin);
    // And not signed out on its own by the sid `sid` names, for a sign-in check() or check_bearer() gave a sid.
    bool holds(const std::string& sub, int64_t given_ms, std::string_view sid, bool& admin);
    // Whether the account of `username` is one this idp holds now and is not disabled, its admin bit and its groups.
    bool groups_of(std::string_view username, bool& admin, std::vector<std::string>& groups);

    // The provider's issuer, where a CLI signs in, empty while its key is not known.
    std::string issuer();
    // Where a browser signs in and is sent back to `return_to` from, empty while the provider's key is not known.
    std::string login_url(std::string_view return_to);
    // Where it signs out, and back to `return_to`.
    std::string logout_url(std::string_view return_to);

private:
    void reload();
    // The provider's standing file read again when it changed.
    void reload_standing();
    // The account's standing, the file looked at again for an id it does not hold, since one just made is new to it.
    const standing* standing_of(const std::string& sub);

    std::string m_path;
    std::string m_issuer;
    std::vector<std::string> m_audiences;
    // The clients a refused token was given to, each said once in the log.
    std::set<std::string> m_refused;
    std::unique_ptr<socketley::jwt::jwks_keys> m_keys;
    std::optional<socketley::file_stamp> m_stamp;
    int64_t m_checked{0};
    // Every account's standing; empty, so every session is refused, until the file has been read once.
    std::string m_standing_path;
    standing_table m_standing;
    std::optional<socketley::file_stamp> m_standing_stamp;
    bool m_standing_read{false};
    bool verified(std::string_view token, bool bearer, int64_t now, who& out, bool services = false);
    // Sessions already verified, so a signature is checked once a session and not once a request; the standing is
    // looked up on every request, so a remembered session never outlives its account's sign-out.
    verified_tokens m_seen;
};

}   // namespace socketley::idp
