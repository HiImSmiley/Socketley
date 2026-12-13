#pragma once
// Passkeys (WebAuthn) of the identity provider's accounts: each kept as a field of its account, the options a page
// hands the browser's navigator.credentials, and the one script those pages run.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "idp_accounts.h"
#include "../../shared/crypto/webauthn.h"

namespace socketley::idp
{

// A passkey of an account, as its field passkey.<32 hex> keeps it, the hex being the start of its credential id's
// SHA-256: so the field of a credential an assertion names is found without a scan.
struct passkey
{
    std::string field;
    std::string cred_id;
    std::string name;
    socketley::webauthn::public_key key;
    uint32_t sign_count{0};
    // Whether it may be backed up, whether it is, as the last ceremony said, and whether it verified the user then.
    bool be{false}, bs{false}, uv{false};
    int64_t created{0}, used{0};
    // The transports the browser named for it, comma-separated, and the authenticator's model, hex.
    std::string transports;
    std::string aaguid;
};

inline constexpr std::string_view passkey_prefix = "passkey.";
// The most passkeys an account keeps.
inline constexpr size_t max_passkeys = 20;

std::string passkey_field(std::string_view cred_id);
std::string passkey_value(const passkey& k);
// False for a value that is no passkey's.
bool parse_passkey(std::string_view field, std::string_view value, passkey& out);
// An account's passkeys, oldest first.
std::vector<passkey> passkeys_of(const account& a);
bool has_passkeys(const account& a);
// A name a person gives a passkey: 1 to 64 bytes, no control characters.
bool valid_passkey_name(std::string_view name);

// Whether an account signs in with a second step: a code of its authenticator app, or a passkey after the password.
bool two_step(const account& a);

// A credential the browser is to offer or to refuse: its id, and the transports it was made over.
struct credential_ref
{
    std::string id;
    std::string transports;
};

// The JSON a page's script reads, buffers in base64url: a get (an assertion) of `challenge` for `rp_id`, with the
// credentials allowed (none: any discoverable one), and a create for `user`.
std::string request_options(std::string_view ceremony, std::string_view challenge, std::string_view rp_id,
                            bool require_uv, const std::vector<credential_ref>& allow, bool conditional, bool named,
                            bool automatic);
std::string creation_options(std::string_view ceremony, std::string_view challenge, std::string_view rp_id,
                             std::string_view rp_name, std::string_view user_id, std::string_view user_name,
                             std::string_view display_name, bool require_uv, const std::vector<credential_ref>& exclude);

// The script every passkey page runs, inline, and the CSP source that lets it run and nothing else.
std::string_view passkey_script();
const std::string& passkey_script_source();

// The origin of an https or http address, scheme://host[:port] with the host lower case; empty for anything else.
std::string origin_of(std::string_view url);

}   // namespace socketley::idp
