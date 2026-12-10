#pragma once
// The storage runtime's authenticator for AWS Signature Version 4: the
// credentials it accepts, the verification of each request's signature by the
// library in shared/storage/s3_sigv4.h, and the body hooks that check a signed payload
// hash or decode and verify an aws-chunked stream on its way in.
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/persist/file_stamp.h"
#include "s3_auth.h"
#include "s3_users.h"
#include "../../shared/storage/s3_sigv4.h"

namespace socketley::storage
{

// The access keys the runtime accepts, the secret of each and the user it signs for.
class credential_set
{
public:
    // False with `err` for a key or secret that cannot be used; a null `user` is the default owner, an admin.
    bool add(std::string_view access_key, std::string_view secret, std::string& err,
             std::shared_ptr<const user_identity> user = nullptr);
    // False with `err` for a second user of the same id.
    bool add_user(std::shared_ptr<const user_identity> user, std::string& err);
    // Puts `user` in place of the user of its id, for that user's keys too.
    void replace_user(std::shared_ptr<const user_identity> user);

    // Empty for an access key that is not here.
    std::string_view secret(std::string_view access_key) const;
    // The user of an access key that is here.
    std::shared_ptr<const user_identity> user_of(std::string_view access_key) const;
    // The user of that id a section declared, null for none.
    const user_identity* find_user(std::string_view id) const;
    std::shared_ptr<const user_identity> shared_user(std::string_view id) const;
    // The first access key that signs for user `id`, empty for none.
    std::string_view key_of(std::string_view id) const;
    // The one user whose email is `email`, compared without case; empty for none or for more than one.
    std::string user_of_email(std::string_view email) const;

    size_t size() const { return m_map.size(); }
    // The ids of the users declared.
    std::vector<std::string> user_ids() const
    {
        std::vector<std::string> out;
        for (const auto& [id, u] : m_users)
            out.push_back(id);
        return out;
    }
    size_t user_count() const { return m_users.size(); }
    std::vector<std::shared_ptr<const user_identity>> users() const
    {
        std::vector<std::shared_ptr<const user_identity>> out;
        for (const auto& [id, u] : m_users)
            out.push_back(u);
        return out;
    }

private:
    struct entry
    {
        std::string secret;
        std::shared_ptr<const user_identity> user;
    };
    std::map<std::string, entry, std::less<>> m_map;
    std::map<std::string, std::shared_ptr<const user_identity>, std::less<>> m_users;
};

// One `access:secret` per line; blank lines and lines starting with '#' are
// skipped, and the secret is everything after the first ':' so it may hold one.
// A line `[id]` begins a user, whose `name = ...`, `admin = true|false` and
// `policy = <inline JSON or a file>` lines and keys follow it; a key before any
// user is the default owner's.  A relative policy file is under `dir`, and every
// file read is added to `files`.
bool parse_credentials(std::string_view text, credential_set& out, std::string& err, std::string_view dir = {},
                       std::vector<std::string>* files = nullptr);

struct sigv4_config
{
    // One pair given on the command line.
    std::string access_key;
    std::string secret_key;
    // A file of pairs, re-read when it changes.
    std::string credentials_file;
    // A request that names no credentials at all is let through as anonymous.
    bool        anonymous{false};
    // The IAM API's document, beside the buckets, empty for none.
    std::string iam_file;
    // The key the nodes of a cluster sign for each other with, empty for a runtime that is no node of one.
    std::string cluster_key;
    std::string cluster_secret;
};

// The empty string when the configuration can be served, and what is wrong
// with it otherwise.
std::string sigv4_config_error(const sigv4_config& cfg);

class sigv4_authenticator final : public authenticator
{
public:
    explicit sigv4_authenticator(sigv4_config cfg);

    // Reads the credentials; false with `err` when there are none to serve with.
    bool load(std::string& err);

    auth_verdict authorize(const request_view& req) override;
    auth_verdict authorize_post(const post_signature& sig) override;
    auth_verdict authorize_basic(std::string_view access_key, std::string_view secret) override;
    auth_verdict authorize_ui_session(std::string_view access_key, int64_t issued_ms, int64_t expires_ms,
                                      std::string_view mac_hex) override;

    std::string display_name(std::string_view id) const override;
    uint64_t max_bytes_of(std::string_view id) const override;
    void keep_current() override { maybe_reload(); }
    uint64_t generation() override
    {
        maybe_reload();
        return m_generation;
    }
    bool issue_session(std::string_view access_key, int64_t expires, std::string_view policy, std::string_view role,
                       session_credentials& out) override;
    bool issue_session_as(std::string_view user_id, int64_t expires, std::string_view policy, std::string_view role,
                          session_credentials& out) override;
    bool has_user(std::string_view id) const override { return m_creds.find_user(id) != nullptr; }
    bool holds_users() const override { return true; }
    auth_verdict authorize_password(std::string_view user, std::string_view password) override;
    password_probe probe_password(std::string_view user, std::string_view password) override;
    auth_verdict password_verdict(std::string_view user, std::string_view password, const password_probe& probe) override;
    auth_verdict authorize_identity(std::string_view id) override;
    auth_verdict authorize_key(std::string_view access_key) override;
    std::shared_ptr<const user_identity> key_user(std::string_view access_key) override;
    std::string smb_secret(std::string_view access_key) override
    {
        maybe_reload();
        return std::string(secret_or_reload(access_key));
    }
    int login_state(std::string_view id) const override;
    std::string login_hash(std::string_view id) const override;
    std::string ui_session_mac(std::string_view access_key, int64_t issued_ms, int64_t expires_ms) const override;
    bool admin_user(std::string_view id) const override;
    std::vector<std::shared_ptr<const user_identity>> users() const override { return m_creds.users(); }
    std::string user_of_email(std::string_view email) const override { return m_creds.user_of_email(email); }
    std::string seal_key(std::string_view user_id, std::string_view purpose) const override;
    int role_check(std::string_view role, std::string_view user_id, int64_t& max_session) override;
    std::string iam_file() const override { return m_cfg.iam_file; }
    void refresh() override;
    bool file_user(std::string_view id) const override { return m_file_users.count(std::string(id)) != 0; }

private:
    // The secret of the session `token` gives `access_key`, with its user, empty for a token that is not one this
    // runtime sealed for that key or that ended before `now`, which `expired` then says.
    std::string_view session_secret(std::string_view token, std::string_view access_key, int64_t now,
                                    std::shared_ptr<const user_identity>& user, bool& expired);

    // Re-reads the file when it has changed, at most once a second.  A file
    // that has gone or no longer parses leaves the set as it was, because a
    // half-written edit must not lock every client out.
    void maybe_reload();
    bool rebuild(std::string& err);

    sigv4_config m_cfg;
    credential_set m_creds;
    uint64_t m_generation{1};
    s3::verify_options m_opts;
    std::vector<s3::header_field> m_fields;

    std::chrono::steady_clock::time_point m_last_check{};
    // What the file looked like when it was last read, none before the first read.
    std::optional<socketley::file_stamp> m_stamp;
    // The policy files the users name, by what each looked like when it was read.
    struct watched_file
    {
        std::string          path;
        socketley::file_stamp stamp;
    };
    std::vector<watched_file> m_policy_stamps;

    // The last session a request was signed for, which a client signs for again and again.
    struct session_entry
    {
        std::string token;
        std::string parent_secret;
        std::shared_ptr<const user_identity> parent_user;
        std::string secret;
        std::shared_ptr<const user_identity> user;
    };
    session_entry m_session;

    // The IAM file as last read, and its roles: each one's trust policy, longest session and identity.
    watched_file m_iam_stamp;
    struct role_entry
    {
        std::string trust;
        int64_t     max_session{3600};
        std::shared_ptr<const user_identity> identity;
    };
    std::map<std::string, role_entry, std::less<>> m_roles;
    std::set<std::string> m_file_users;
    // The login profiles of the IAM file, by user: the password's hash, whether it must be set again, and when it
    // was set, before which no session of it is good.
    struct login_entry
    {
        std::string hash;
        bool reset{false};
        int64_t set_ms{0};
    };
    std::map<std::string, login_entry, std::less<>> m_logins;
    // A password that matched lately, by user: the SHA-256 of what was given and of the hash it matched, and until
    // when, so a WebDAV client that sends it with every request costs one scrypt in five minutes and not one each.
    struct login_seen
    {
        std::string given, hash;
        std::chrono::steady_clock::time_point until;
    };
    std::map<std::string, login_seen, std::less<>> m_logins_seen;
    std::chrono::steady_clock::time_point m_last_iam_probe{};
    // Reads the IAM file into `set`, its roles into m_roles.
    void add_iam(credential_set& set);
    bool iam_changed();
    // An access key's secret, the IAM file read again first when it is not here and the file changed since.
    std::string_view secret_or_reload(std::string_view access_key);
};

// The hook for a body that is aws-chunked with no signature, which a request
// with no credentials may still send.  Null when the request is not one.
std::unique_ptr<body_hook> unsigned_trailer_hook(const request_view& req);

}   // namespace socketley::storage
