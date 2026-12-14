#pragma once
// The identity provider's running half: its listener, its connections and the HTTP it speaks on them, the accounts
// it keeps, the keys it signs with, and the commands `socketley idp-user` sends it.
#include <optional>
#include <array>
#include <chrono>
#include <cstdint>
#include <span>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <atomic>
#include <thread>
#include <vector>

#include <sys/socket.h>
#include <time.h>

#include "idp_accounts.h"
#include "idp_people.h"
#include "idp_feed.h"
#include "idp_kerberos.h"
#include "idp_logic.h"
#include "idp_ssh_certs.h"
#include "idp_shard.h"
#include "idp_upstream.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/net/rate_bucket.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/runtime/latency_histogram.h"
#include "../../shared/loop/event_loop_definitions.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/ipc/request_channel.h"
#include "../../shared/persist/file_stamp.h"
#include "../../shared/util/transparent_string.h"
#include "../../shared/ipc/call_markers.h"

class idp_instance;

namespace socketley::idp
{

// A drive password of an account (`drive_keys`, a line each): label, device id, NT hash, when made and last used, and
// its Kerberos keys (idp_kerberos.h drive_kerberos_keys), empty for one made without a realm.
struct drive_key
{
    std::string label, id, nt_hash;
    int64_t     created{0}, used{0};
    std::string krb;
};
// An account's app passwords, a line each: label, hash and when made, apart by tabs.
std::vector<std::string> app_password_lines(std::string_view field);
std::vector<drive_key> drive_keys_of(const account& a);
// A notice in the storage interface's sign-in card, as every page of this provider's but the admin page is framed.
std::string page(std::string_view title, std::string_view body);

class idp_run : public io_handler, public request_origin, public socketley::http::conn_hooks
{
public:
    // Failures at one account before each try waits, and wrong second steps one password step may be followed by.
    static constexpr int account_free_count = 10;
    static constexpr int code_tries_count = 3;

    idp_run(idp_instance& owner, event_loop& loop);
    ~idp_run() override;

    bool start(std::string& why);
    void stop();
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool drained() const;
    // `socketley <idp> kerberos`, empty where this shard runs no KDC.
    std::string kerberos_text() const;
    size_t conn_count() const { return m_http.size(); }
    std::string stats() const;

    // A `socketley idp-user` command, answered through the request channel under `ticket`.
    void command(uint64_t ticket, std::string_view payload);
    // Another shard's question, answered under `ticket`.
    void shard_answer(uint64_t ticket, std::string_view payload);
    // A search runtime's `cdc` call for the accounts' changes (source=idp://<this>/users), from `asker`.
    void feed_call(uint64_t ticket, std::string_view asker, std::string_view call);
    void on_request_reply(uint64_t cookie, request_status st, std::string_view reply) override;
    // This runtime's name, which the request channel stamps on what it asks.
    std::string_view request_from() const override;

private:
    using conn = socketley::http::server_conn;

    // One request, read whole.
    struct request
    {
        std::string method;
        std::string path;
        std::string query;
        std::string body;
        std::string cookie;
        std::string authorization;
        std::string forwarded_for;
        // The page a browser says sent the request, Origin and else Referer, for a form posted from another site.
        std::string origin;
        std::string referer;
        // Where a browser says the request came from: same-origin, same-site, cross-site or none.
        std::string fetch_site;
        // Whether the browser takes a gzip body, and whether the admin page's script sent it (X-Idp-Admin: 1), which a
        // form or a page elsewhere cannot set without asking first.
        bool gzip{false};
        bool admin_call{false};
    };


    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void accepted(const std::shared_ptr<conn>& c) override;
    void serve(const std::shared_ptr<conn>& c) override;
    void arm_tick();
    void tick();

    // The request at the front of `in`: 1 taken, 0 not whole yet, -1 malformed.
    int take_request(conn& c, request& rq, int& refusal);
    void handle(const std::shared_ptr<conn>& c, request& rq);
    // The request answered by what it asks for, once the accounts are as current as handle() wants them.
    void route(const std::shared_ptr<conn>& c, request& rq);
    // MS-KKDCP: a Kerberos client's KDC message over HTTPS, answered by this provider's KDC (--kerberos).
    void kdc_proxy(const std::shared_ptr<conn>& c, request& rq);
    void respond(const std::shared_ptr<conn>& c, int status, std::string_view type, std::string_view body,
                 std::string_view extra_headers = {});
    void redirect(const std::shared_ptr<conn>& c, std::string_view location, std::string_view extra_headers = {});
    void json_error(const std::shared_ptr<conn>& c, int status, std::string_view error, std::string_view description,
                    std::string_view extra_headers = {});

    void discovery(const std::shared_ptr<conn>& c);
    void jwks(const std::shared_ptr<conn>& c);
    // `fetched` once the metadata document of the client it names has been asked for.
    void authorize(const std::shared_ptr<conn>& c, const request& rq, bool fetched = false);
    void sign_in(const std::shared_ptr<conn>& c, const request& rq);
    void token(const std::shared_ptr<conn>& c, const request& rq, bool fetched = false);
    // What an application known by its address asks of a signed-in person, and the person's answer.
    void consent_page(const std::shared_ptr<conn>& c, const params& p, const account& who, const client& cl,
                      std::string_view set_cookie);
    void consent_post(const std::shared_ptr<conn>& c, const request& rq);
    void userinfo(const std::shared_ptr<conn>& c, const request& rq);
    // GET /users?q=&limit=: people search with an access token of this idp.
    // GET /groups?q=&limit=: the same for the groups the accounts are in (`groups`).
    void users(const std::shared_ptr<conn>& c, const request& rq, bool groups);
    // ─── /admin: the accounts managed in a browser by a member of the admins group (idp_admin.cpp) ───
    // The page, and its calls under /admin/api/: state (GET), prove and run (POST).
    void admin(const std::shared_ptr<conn>& c, const request& rq);
    void admin_state(const std::shared_ptr<conn>& c, const request& rq, const account& me);
    // The admin proving again who they are, which the changes then take for ten minutes.
    void admin_prove(const std::shared_ptr<conn>& c, const request& rq, const account& me);
    // One change, as the command `socketley <idp> user` sends: the same checks and the same door to the accounts.
    void admin_run(const std::shared_ptr<conn>& c, const request& rq, const account& me);
    // Seconds left on the proof the request's cookie carries for `me`, 0 for none.
    int64_t admin_proved(const request& rq, const account& me) const;
    std::string admin_proof_cookie(const account& me, int64_t until) const;
    // A page of its own whose one script runs by the hash in `csp`, which respond()'s policy for HTML would not let run.
    void respond_page(const std::shared_ptr<conn>& c, const request& rq, std::string_view html, std::string_view gz,
                      std::string_view etag, std::string_view csp);
    // A command as `socketley idp-user` sends it, one word an argument, run by shard 0 (asked of it from another), and
    // `then` given its answer once this shard reads what it changed.
    void run_command(std::vector<std::string> args, std::function<void(std::string)> then);
    // The answers command() gives one of those, by the ticket answer_command() is handed: tickets with the top bit set.
    static constexpr uint64_t local_ticket = uint64_t(1) << 63;
    std::unordered_map<uint64_t, std::function<void(std::string)>> m_local_commands;
    uint64_t m_next_local{1};
    void logout(const std::shared_ptr<conn>& c, const request& rq);
    void home(const std::shared_ptr<conn>& c, const request& rq);
    void account_page(const std::shared_ptr<conn>& c, const request& rq, std::string_view note, std::string_view error,
                      int status);
    void account_post(const std::shared_ptr<conn>& c, const request& rq);
    void password_post(const std::shared_ptr<conn>& c, const request& rq);
    void password_form(const std::shared_ptr<conn>& c, const request& rq, params p);

    // The device grant (RFC 8628): a client asks for a pair of codes, a person allows the user code on /device, and
    // the client polls the token endpoint with the device code until that person has.
    void device_authorization(const std::shared_ptr<conn>& c, const request& rq);
    void device_page(const std::shared_ptr<conn>& c, const request& rq, std::string_view note, std::string_view error,
                     int status);
    void device_post(const std::shared_ptr<conn>& c, const request& rq);
    // What allowing the grant `e` gives, said before it is allowed, with the password or code asked for where it
    // reaches the account's servers.
    void device_confirm(const std::shared_ptr<conn>& c, const account& who, const std::string& user_code,
                        const device_entry& e, std::string_view error, int status);
    // Whether allowing the grant `e` asks the person to prove again who they are: a client marked ssh, which can
    // get SSH certificates naming root for an admin.
    bool device_needs_proof(const device_entry& e) const;
    // The waiting grant the user code `normal` names, from the shard that keeps it, `then` told whether there is one.
    void find_device(const std::string& normal, int64_t now, std::function<void(bool, const device_entry&)> then);
    // The grant decided at the shard that keeps it, `then` told whether it was waiting.
    void decide_at(const std::string& normal, bool allow, const std::string& sub, int64_t now,
                   std::function<void(bool)> then);
    void device_token(const std::shared_ptr<conn>& c, const client& cl, std::string device_code);
    // The client credentials grant: a token whose subject is the client itself, for a service signing in as itself.
    void service_token(const std::shared_ptr<conn>& c, const client& cl, const params& p);
    void device_answered(const std::shared_ptr<conn>& c, const client& cl, device_poll what, const device_entry& e);
    // A grant of this shard's let go of, with its user code and its count at the address that asked; the next one after.
    using device_map = std::unordered_map<std::string, device_entry, string_hash, string_equal>;
    device_map::iterator forget_device(device_map::iterator it);
    // This shard's own grants: a user code decided, and a device code polled.
    bool decide_device(const std::string& user_code, bool allow, const std::string& sub, int64_t at);
    device_poll poll_device(const std::string& device_code, std::string_view client_id, int64_t now,
                            device_entry& out);
    // The client a token or device request names, authenticated; null with the error already sent.
    const client* requesting_client(const std::shared_ptr<conn>& c, const request& rq, const params& p);
    // A sign-in that went through, counted and said in the log with who and from where.
    void signed_in(const account& who, std::string_view ip, std::string_view how);

    // The SSH certificate authority (--ssh-ca): its public key, and a user certificate for the account an access
    // token names, for a key the token's holder sends.
    void ssh_ca_pub(const std::shared_ptr<conn>& c);
    void ssh_user_cert(const std::shared_ptr<conn>& c, const request& rq);
    // The revocation list sshd's RevokedKeys reads, for a server that fetches it rather than reading the file.
    void ssh_krl(const std::shared_ptr<conn>& c);
    // Every current SSH certificate `which` picks revoked, how many; -1 with `why` when the list cannot be written.
    int revoke_ssh(const std::function<bool(const socketley::idp::issued_cert&)>& which, std::string& why);
    // The principals a user certificate names: the username, root for the admins group, and <p> for each ssh:<p>.
    static std::vector<std::string> ssh_principals(const account& who);
    // A host certificate for `key_line` naming `names`, holding `days`; the certificate line, or `error: ...`.
    std::string ssh_host_cert(std::string_view key_line, std::string_view names, uint32_t days);

    // What an authorize request asks, checked: the client and its redirect, or an error page when there is no
    // address to send the error to.
    const client* checked_client(const std::shared_ptr<conn>& c, const params& p);
    // The code for a signed-in account, sent to the client's redirect, or the browser sent on; an application known
    // by its address is first allowed by the person, `consented` once they have.
    void grant(const std::shared_ptr<conn>& c, const params& p, const account& who, std::string_view set_cookie,
               int64_t auth_time = 0, bool consented = false);
    // The resource server a request names, as tokens name it, empty for none; `bad` when it names one this provider
    // gives no tokens for, or more than one.
    std::string requested_resource(const params& p, bool& bad) const;
    // The sign-in form, with a passkey's where the request it answers is given, which its cookie binds to the browser.
    void login_page(const std::shared_ptr<conn>& c, const params& p, std::string_view error, int status,
                    const request* rq = nullptr);
    // The authorize parameters a sign-in carries through its forms.
    static std::span<const std::string_view> carried_params();

    void reset_page(const std::shared_ptr<conn>& c, const std::string& token, std::string_view error, int status);
    // A sign-in whose password, and code where the account has one, were right, sent to set its password again.
    void reset_after_sign_in(const std::shared_ptr<conn>& c, const account& a, const params& p, bool remember);
    // The tokens of a sign-in, its refresh token, where it gets one, the first of a family kept with the account.
    void issue_tokens(const std::shared_ptr<conn>& c, const client& cl, const code_entry& e, const account& who);
    // The tokens answered, the refresh token of the family `family` at its `generation`, none for an empty family.
    void send_tokens(const std::shared_ptr<conn>& c, const client& cl, const code_entry& e, const account& who,
                     std::string_view family, uint64_t generation);
    // A refresh token exchanged: the next of its family given, and the family ended when one before the newest comes.
    void refresh_grant(const std::shared_ptr<conn>& c, const client& cl, const claims& r, const account& who);
    // An authorization code exchanged, once the shard that gave it has said what it was and handed over its entry.
    void redeemed(const std::shared_ptr<conn>& c, const client& cl, const params& p, code_use use, const code_entry& e);
    // The code `code` taken for an exchange by `client_id` at the shard that gave it: its first exchange marks it used
    // and names its grant, a later one by the client it was given to is told to revoke that grant, once.
    code_use take_code(const std::string& code, std::string_view client_id, code_entry& out);
    // The tokens a code reused gave revoked: its access tokens' sid signed out and its refresh family ended.
    void revoke_grant(const code_entry& e, std::function<void()> then);
    // Whether the tokens of the grant an access token's `sid` names were revoked since.
    static bool grant_revoked(const account& who, const claims& a);

    // Whether `password` is the account's, on the hash pool, with `then` called on the loop.
    void check_password(const account* who, std::string_view password, std::function<void(bool)> then);
    // `password` against one hash, `real` false for a hash that stands for no account, so the time says nothing.
    void check_hash(std::string hash, bool real, std::string_view password, std::function<void(bool)> then);
    // A mail app's sign-in: the account's password unless its second step is on, and each of its app passwords.
    void check_mail_password(const account* who, std::string password, std::function<void(bool)> then);
    // The app passwords' hashes from the `i`th on, each tried in turn until one is the password.
    void check_app_passwords(std::shared_ptr<const std::vector<std::string>> hashes, size_t i, std::string password,
                             std::function<void(bool)> then);
    // The second step of a web sign-in, its password already right: what it carries until the code comes.
    struct pending_sign_in
    {
        std::string id;
        bool remember{false};
        params p;
        int64_t until_s{0};
        // The proof a forced reset carries: the sign-in passed every step, and only its password is still to be set.
        bool reset{false};
        // Wrong codes given for it, three of which end it.
        int misses{0};
        // The challenge of the passkey the page last offered for it, taken by the first answer.
        std::string challenge{};
    };
    std::unordered_map<std::string, pending_sign_in, string_hash, string_equal> m_pending;
    std::string pending_token() const;
    bool take_pending(const std::shared_ptr<conn>& c, const request& rq, params& p, std::string_view field,
                      void (idp_run::*step)(const std::shared_ptr<conn>&, const request&, params));
    static std::string encode_pending(const pending_sign_in* e);
    static bool decode_pending(std::string_view in, bool& found, pending_sign_in& out);
    // A secret an account is enrolling, until a code of it proves the app has it.
    std::unordered_map<std::string, std::pair<std::string, int64_t>, string_hash, string_equal> m_enrolling;
    void code_page(const std::shared_ptr<conn>& c, const std::string& pending, std::string_view error, int status);
    void second_step(const std::shared_ptr<conn>& c, const request& rq, params p);
    void security_post(const std::shared_ptr<conn>& c, const request& rq);
    std::string security_html(const account& who);
    // Whether the person at `c` is `who` again, before a change a stolen session must not make alone: the code where
    // the account has a second step, its password otherwise, counted against the account and the address like a
    // sign-in; `then` given 0 when they are, else the status to answer and why.
    void prove_again(const std::shared_ptr<conn>& c, const request& rq, const account& who, const params& p,
                     std::function<void(int, std::string_view)> then);
    // Whether `code` is the account's now and of a later step than the last it took, that step kept with the account
    // by shard 0, so a code is taken once at every shard and across a restart.
    void check_code(const account& a, std::string_view code, std::function<void(bool)> then);
    // A scrypt hash of `password` made on the hash pool, empty when it could not be.
    void hash_password(std::string_view password, std::function<void(std::string)> then);

    // The signed-in account the request's cookie names, null when there is none, it does not verify, or the
    // account has since been disabled, removed or signed out everywhere.
    const account* session_of(const request& rq, int64_t* auth_time = nullptr, std::string* sid = nullptr) const;
    std::string session_cookie(const account& who, bool remember);
    std::string clear_cookie() const;
    std::string client_ip(const conn& c, const request& rq) const;
    bool barred(const std::string& ip, int64_t now);
    // A failed sign-in from `ip`, and at the account keyed `acct` unless it is empty, with `then` called once every
    // shard counts it.
    void missed(const std::string& ip, const std::string& acct, int64_t now, std::function<void()> then);
    // A failure at each of `keys`, told to every shard, `then` called once all of them count it.
    void count_failed(std::vector<std::string> keys, int64_t now, std::function<void()> then);
    // The keys an attempt from `ip` at `acct` counts in flight under while it is checked, and their release after.
    std::vector<std::string> hold(const std::string& ip, const std::string& acct);
    void hold_keys(const std::vector<std::string>& keys);
    void release(const std::vector<std::string>& keys);
    // Every other shard told of attempts at `keys` begun or ended here, so a burst spread over them is counted as one.
    void tell_shards(shard_call::op_t op, const std::vector<std::string>& keys);
    // What failures at the account `who` (or the username `user` where there is none) count under: its own key for
    // a browser it signed in on before, so guesses from elsewhere never hold that one up, and the account's otherwise.
    std::string account_key(const request& rq, std::string_view prefix, const account* who, std::string_view user) const;
    // Whether the request comes from a browser `who` signed in on before, which the address's bar does not hold up.
    bool known_device(const request& rq, const account* who) const;
    // The cookie a browser keeps once an account has signed in on it, which account_key() reads.
    std::string known_cookie(const account& who) const;
    // Whether every hashing thread has as much waiting as the bound, so a sign-in is turned away rather than queued.
    bool hashing_full() const { return m_hashing >= 64; }
    const client* find_client(std::string_view id);
    void load_clients();
    // Whether `id` is a client known by its metadata document, not fetched lately.
    bool needs_fetch(std::string_view id) const;
    // The document of `id` fetched off the loop, and `then` run once it was taken or refused; at once, finding no
    // client, when too many are being fetched.
    void fetch_client(const std::shared_ptr<conn>& c, const std::string& id,
                      std::function<void(const std::shared_ptr<conn>&)> then);
    // The profile claims every token of the account carries.
    std::string profile_claims(const account& who) const;
    // Whether `who`'s e-mail is one an admin gave them, or their own username on a domain of this provider's: what a
    // mail runtime, a proxy and a token's email_verified may take as theirs.
    bool email_trusted(const account& who) const;
    std::string_view trusted_email(const account& who) const { return email_trusted(who) ? who.field("email") : std::string_view{}; }
    // Why `who` may not give themselves `email`: no plain address, or one another account has or could have.
    std::string self_email_problem(const account& who, std::string_view email) const;
    // Whether `domain` is this provider's host or its cookie domain.
    bool own_domain(std::string_view domain) const;
    // Whether a token given at `issued`, in milliseconds, still holds: the account was not signed out everywhere since.
    static bool still_signed_in(const account& who, int64_t issued);

    // Fields of an account set by shard 0, here or asked of it, with `then` called once this shard reads the change; a
    // field named ?<name> sets nothing and makes the change wait on <name> still holding that value.
    void update_account(const std::string& id, field_list fields, std::function<void(bool, const std::string&)> then);
    // The change update_account() asks, made here at shard 0.
    bool write_account(const std::string& id, const field_list& fields, std::string& why);
    // Asks shard `shard`, with `then` called on its answer, or with false when it gave none.
    bool cross(uint32_t shard, const shard_call& call, std::function<void(bool, std::string_view)> then);
    // Shard 0's journal as far as it has written it: said to the other shards, which read it before every answer, and
    // the accounts' standing written beside the key once a change has altered it.
    // `then` runs once the standing is on the disk as of every change made so far.
    void publish_accounts(std::function<void()> then = {});
    // Each account's standing where the runtimes that verify its sessions alone read it, by shard 0 alone, as it
    // writes the accounts; false when it could not be written, which the next change tries again. In line, at start.
    bool publish_standing();
    // The same off the loop, the waiters each run once a write covering their change has ended.
    void write_standing();
    // The lines of the accounts whose standing changed, made again here, since only the loop reads the accounts:
    // every account's when `all`, and none for an account gone.
    struct standing_update
    {
        bool all{false};
        std::vector<std::pair<std::string, std::optional<std::string>>> lines;
    };
    standing_update standing_changed();
    using standing_lines = std::unordered_map<std::string, std::string, string_hash, string_equal>;
    // The lines updated and the whole file made from every one of them, by whoever holds the lines: the loop in line,
    // or the write under way, as there is only ever one.
    static std::string standing_doc(standing_lines& lines, standing_update u);
    // What shard 0 has written by now, read in; `then` runs once it is, which waits out a store being read whole.
    void catch_up(std::function<void()> then = {});

    // ─── Passkeys (idp_passkeys.cpp) ───
    // A WebAuthn ceremony waiting for the browser's answer: a sign-in's bound to the browser's cookie (`binder`), and
    // by a username to that account where it has passkeys; a registration's to the session (its sid) and account.
    struct ceremony
    {
        enum kind_t : uint8_t
        {
            sign_in = 1,
            enroll  = 2,
        };
        kind_t kind{sign_in};
        std::string challenge;
        std::string binder;
        std::string account;
        std::string name;
        // The address or IPv6 site that began it, whose ceremonies are counted.
        std::string from;
        int64_t until_s{0};
        bool uv{false};
        bool named{false};
    };
    // An assertion as a page's script posts it, decoded.
    struct assertion_in
    {
        std::string cred_id, client, auth, sig, user;
    };
    std::unordered_map<std::string, ceremony, string_hash, string_equal> m_ceremonies;
    std::unordered_map<std::string, std::deque<std::string>, string_hash, string_equal> m_ceremonies_from;
    // Every ceremony's token as it was begun, the oldest first.
    std::deque<std::string> m_ceremony_order;
    socketley::rate_table m_ceremony_rate{4096};
    // The RP ID (the issuer's host) and the origins a ceremony may run at.
    std::string m_rp_id;
    std::vector<std::string> m_origins;
    void passkey_setup();
    // A ceremony kept here under a new token and its challenge, the token empty when the address begins them too fast
    // or no randomness came.
    std::string begin_ceremony(const std::string& ip, ceremony c, std::string& challenge);
    void forget_ceremony_order(const std::string& from, const std::string& token);
    void expire_ceremonies(int64_t now);
    bool take_local_ceremony(const std::string& token, ceremony& out);
    // The ceremony `token` names taken, here or from the shard that keeps it, `then` told whether it still held; true
    // when the answer waits on another shard.
    bool take_ceremony(const std::string& token, std::function<void(bool, ceremony)> then);
    static std::string encode_ceremony(const ceremony* c);
    static bool decode_ceremony(std::string_view in, bool& found, ceremony& out);
    // The browser's binder cookie, and in `set_cookie` the header that sets a new one where it had none.
    std::string binder_cookie(std::string_view cookies, std::string& set_cookie) const;
    // A passkey button, the hidden form its answer is posted with and the script, for `options`.
    std::string passkey_form(std::string_view options, const params& carried, std::string_view action,
                             std::string_view button, std::string_view extra_fields = {}) const;
    std::string passkey_login_part(const std::string& ip, std::string_view cookies, const params& carried,
                                   std::string& set_cookie);
    // The passkeys of the username a person gave, offered by the browser.
    void passkey_named_page(const std::shared_ptr<conn>& c, const request& rq, params p);
    static bool read_assertion(const params& p, assertion_in& out);
    // Whether the assertion is a passkey of `who` for `challenge`, with `update` the fields its counter and use move.
    bool check_passkey(const account& who, const assertion_in& in, std::string_view challenge, bool require_uv,
                       field_list& update, std::string& why);
    void passkey_sign_in(const std::shared_ptr<conn>& c, const request& rq, params p);
    void passkey_signed(const std::shared_ptr<conn>& c, const request& rq, params p, const assertion_in& in, bool found,
                        ceremony cm);
    // The sign-in a passkey finished, once its counter is kept.
    void passkey_done(const std::shared_ptr<conn>& c, const request& rq, const std::string& id, const field_list& update,
                      bool remember, const params& p, const std::string& ip, std::string_view how);
    // The second step's passkey, on the code page: offered, and taken.
    std::string passkey_step_part(pending_sign_in& e, const std::string& token);
    void passkey_second(const std::shared_ptr<conn>& c, const request& rq, const std::string& token, const params& p);
    std::string passkeys_html(const account& who) const;
    void passkey_post(const std::shared_ptr<conn>& c, const request& rq);
    void passkey_made(const std::shared_ptr<conn>& c, const request& rq, const std::string& id, const std::string& sid,
                      const std::string& client, const std::string& att, const std::string& transports, bool found,
                      ceremony cm);
    // `passkey <user> list|remove <name>|remove-all`: the answer, with `change` the fields to write.
    std::string passkey_command(const account& who, const std::vector<std::string>& args, field_list& change);

    // ─── Signing in through another provider (idp_broker.cpp) ───
    // A sign-in begun at another provider and waiting for its answer, under the token its `state` carries, kept by the
    // shard that began it: bound to the browser by a cookie of its own, and a link's or a proof's to the session.
    struct upstream_flow
    {
        enum intent_t : uint8_t
        {
            sign_in = 1,
            link    = 2,
            prove   = 3,
        };
        intent_t intent{sign_in};
        std::string provider;
        std::string binder;
        std::string nonce, verifier;
        // A link's or a proof's account and the session that asked.
        std::string account, sid;
        // What a sign-in carries on, and whether it stays signed in.
        params p;
        bool remember{false};
        // E-mail's: the address and the code mailed to it, and the wrong codes given for it.
        std::string email, code;
        int misses{0};
        // The address or IPv6 site that began it, whose flows are counted.
        std::string from;
        int64_t until_s{0};
    };
    std::unordered_map<std::string, upstream_flow, string_hash, string_equal> m_flows;
    std::unordered_map<std::string, std::deque<std::string>, string_hash, string_equal> m_flows_from;
    std::deque<std::string> m_flow_order;
    socketley::rate_table m_flow_rate{4096};
    // A provider of the providers file, with what was fetched of it: its discovery document and its JWK Set.
    struct upstream_state
    {
        upstream cfg;
        upstream_discovery disc;
        int64_t disc_until{0};
        socketley::jwt::jwks_keys keys;
        int64_t keys_until{0};
        // The kids its keys were last fetched for and lacked, by when, so a stranger's made-up kid refetches them once a
        // minute; and when they were fetched again for a kid at all, so many made-up kids refetch them a few times a minute.
        std::unordered_map<std::string, int64_t, string_hash, string_equal> kids_asked;
        std::deque<int64_t> refetched;
    };
    std::vector<std::unique_ptr<upstream_state>> m_upstreams;
    std::optional<socketley::file_stamp> m_providers_stamp;
    int64_t m_providers_checked{0};
    // What waits for a provider's document or keys, by "<provider>\n<what>".
    std::unordered_map<std::string, std::vector<std::function<void(std::string)>>, string_hash, string_equal> m_upstream_waits;
    // The threads a provider is asked on: its document, its keys, the code exchanged, its profile.
    hash_pool m_upstream_pool{4};
    bool m_upstream_attached{false};

    // The providers file read again when it changed, at most once a second.
    void load_providers();
    // A provider of --providers that is set up, null otherwise.
    upstream_state* find_upstream(std::string_view name);
    // The providers of --providers that are set up, in its order.
    std::vector<const upstream_state*> enabled_upstreams();
    // The provider's discovery document, or its JWK Set (fetched again for `fresh_kid`, a kid it lacked), known: `then`
    // given why not.
    void with_discovery(const std::string& name, std::function<void(std::string)> then);
    void with_keys(const std::string& name, std::string_view fresh_kid, std::function<void(std::string)> then);
    // The flow kept here under a new token, empty when the address begins them too fast or no randomness came.
    std::string begin_flow(const std::string& ip, upstream_flow f);
    void forget_flow_order(const std::string& from, const std::string& token);
    void expire_flows(int64_t now);
    bool take_local_flow(const std::string& token, upstream_flow& out);
    // The flow `token` names taken, here or from the shard that keeps it; true when the answer waits on another shard.
    bool take_flow(const std::string& token, std::function<void(bool, upstream_flow)> then);
    static std::string encode_flow(const upstream_flow* f);
    static bool decode_flow(std::string_view in, bool& found, upstream_flow& out);
    // The browser's cookie a flow is bound to, sent on the provider's way back, and in `set_cookie` one made new.
    std::string flow_binder(std::string_view cookies, std::string& set_cookie) const;
    // A sign-in, link or proof sent to the provider `name`.
    void upstream_begin(const std::shared_ptr<conn>& c, const request& rq, params p, upstream_flow::intent_t intent,
                        const std::string& name, const account* who = nullptr, const std::string& sid = {});
    // The provider's answer at /callback/<name>, a redirect's query or Apple's form_post.
    void upstream_callback(const std::shared_ptr<conn>& c, const request& rq);
    void upstream_answered(const std::shared_ptr<conn>& c, const request& rq, const params& answer, bool found,
                           upstream_flow f);
    // The person the provider vouched for, signed in, made, linked or proved, as the flow asked.
    void upstream_signed(const std::shared_ptr<conn>& c, const request& rq, const upstream_flow& f,
                         upstream_identity id);
    // An OpenID provider's ID token checked against its keys, fetched again once (`again`) for a kid they lack.
    void upstream_token(const std::shared_ptr<conn>& c, const request& rq, upstream_flow f, std::string id_token,
                        std::string apple_user, bool again);
    void upstream_refused(const std::shared_ptr<conn>& c, const request& rq, const upstream_flow& f, std::string_view why,
                          int status = 401);
    // A sign-in through a provider that found its account: the second step where it has one, the grant otherwise.
    void upstream_sign_in(const std::shared_ptr<conn>& c, const request& rq, const upstream_flow& f, const account& a);
    // A new account for the provider's person, made by shard 0 under a username free there, its id to `then`.
    void create_upstream_account(const upstream_identity& id, std::function<void(bool, std::string)> then);
    bool create_account_here(const std::string& base, const field_list& fields, std::string& id, std::string& why);
    // E-mail: the code sent and the page it is typed on; its answer, typed or by the mail's link.
    void email_begin(const std::shared_ptr<conn>& c, const request& rq, params p, upstream_flow::intent_t intent,
                     const account* who = nullptr, const std::string& sid = {});
    void email_page(const std::shared_ptr<conn>& c, const std::string& token, std::string_view address,
                    std::string_view error, int status, std::string_view set_cookie = {});
    void email_answer(const std::shared_ptr<conn>& c, const request& rq, params p);
    void send_code_mail(const upstream& u, const std::string& to, const std::string& code, const std::string& token);
    // The sign-in page's buttons, one a provider of --providers, with what the sign-in carries.
    std::string providers_login_part(const params& carried);
    // The account page's providers: linked ones to unlink, the others to link, and the proof again for an account
    // without a password.
    std::string providers_html(const account& who, const request& rq);
    void provider_post(const std::shared_ptr<conn>& c, const request& rq);
    // The field a change asks the person to prove again with: the code, the password, or none where a fresh sign-in at a
    // provider already proved it (proved()).
    std::string again_field(const account& who, std::string_view id, std::string_view what) const;
    // A fresh sign-in at a linked provider, kept in a cookie bound to the session for ten minutes.
    std::string proof_cookie(const account& who, std::string_view sid) const;
    bool proved(const request& rq, const account& who) const;
    // Password, passkeys and providers: the ways into an account, the last of which is never taken away.
    static size_t ways_in(const account& a);
    // What `socketley idp-user show` and the account page say of a link: the provider's address or id.
    static std::string link_shown(std::string_view value);

    void answer_command(uint64_t ticket, std::string_view text);
    // The same once every account change made so far is on the disk, and told to the other shards.
    void answer_durable(uint64_t ticket, std::string text);
    // One page of a storage's users, as its request channel answers `users`, taken in as accounts.
    void import_page(uint64_t ticket, std::string_view reply);

    idp_instance& m_owner;
    event_loop& m_loop;
    file_io m_io;
    socketley::http::conn_server m_http;
    // --kerberos: the realm's KDC, on the writing shard.
    std::unique_ptr<kdc_service> m_kdc;
    // A thread a core the process may run on, up to four, as each sign-in's scrypt is one core's milliseconds.
    hash_pool m_hash;
    // The hashers of the slots homed in this shard (shard_batch::serve), stopped before the pool.
    std::vector<std::thread> m_hashers;
    std::atomic<bool> m_hashers_stop{false};
    // Password checks waiting for a hashing thread, which takes up to four at once.
    struct password_checks
    {
        struct check
        {
            std::string hash;
            std::string password;
            bool real{false};
            std::function<void(bool)> then;
        };
        std::mutex mu;
        std::deque<check> waiting;
    };
    std::shared_ptr<password_checks> m_checks{std::make_shared<password_checks>()};
    // A check posted to the region the shards share whose answer the loop waits for on its cell's bell, by cell; one
    // waiting a second is handed to a hashing thread, which may answer it itself (shard_batch::await).
    struct bell_wait
    {
        uint32_t gen{0};
        bool real{false};
        bool waiting{false};
        std::chrono::steady_clock::time_point posted_at{};
        std::function<void(bool)> then;
    };
    std::array<bell_wait, 64> m_bells{};
    uint32_t m_bells_waiting{0};
    // The kernel waits on a word for the ring (6.7), so no thread of this shard sits between the hasher and the loop.
    bool m_loop_bells{false};
    uint64_t m_checks_on_loop{0};
    uint64_t m_checks_handed{0};
    void bell_step(uint32_t i);
    void bell_hand_over(uint32_t i);
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::string m_issuer;
    std::string m_issuer_json;
    std::string m_cookie_domain;
    bool m_secure_cookie{true};


    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};

    EVP_PKEY* m_key{nullptr};
    std::string m_kid;
    std::string m_jwk;
    // What signs the refresh tokens, which only this provider reads back.
    std::string m_secret;
    // What signs SSH certificates under --ssh-ca, null without it, and its public key as authorized_keys writes it.
    EVP_PKEY* m_ssh_ca{nullptr};
    std::string m_ssh_ca_line;
    std::string m_ssh_ca_blob;
    uint32_t m_ssh_hours{0};
    // Session cookies and access tokens already verified, so one sent again is not verified again.
    mutable verified_tokens m_verified;

    account_store m_accounts;
    people_directory m_people{m_accounts};
    // The accounts' change stream, made at the start on the shard that writes them when --search names a runtime.
    std::unique_ptr<account_feed> m_feed;
    // Presence (the change stream's `online`): the sessions signed in this run, per account by sid, with their expiry
    // in seconds and when given in milliseconds; kept by shard 0, which the other shards tell of theirs.
    struct held_session
    {
        int64_t exp_s{0}, iat_ms{0};
    };
    std::unordered_map<std::string, std::unordered_map<std::string, held_session>> m_sessions;
    int64_t m_sessions_swept_s{0};
    // A session given (`on`) or ended; an account's first or last one tells the stream.
    void note_session(const std::string& id, const std::string& sid, int64_t exp_s, bool on);
    // The account's sessions ended since `before_ms` (a sign-out everywhere), or all where it is gone.
    void end_sessions(const std::string& id, int64_t before_ms);
    // The sessions past their expiry let go of, once a second.
    void sweep_sessions(int64_t now_s);
    // A session a request carried, signed in before this run (a restart) or at another shard: told to note_session()
    // on the loop's next turn, each sid once.
    void seen_session(const std::string& id, const std::string& sid, int64_t exp_s) const;
    struct seen_one
    {
        std::string id, sid;
        int64_t exp_s{0};
    };
    mutable std::vector<seen_one> m_seen;
    mutable std::unordered_set<std::string> m_seen_sids;
    bool online(std::string_view id) const;
    std::vector<client> m_clients;
    // The resource servers of --resources, as each names itself.
    std::vector<std::string> m_resources;
    // Clients known by the address of their metadata document, kept as its Cache-Control says.
    struct fetched_client
    {
        client cl;
        int64_t fresh_until{0};
    };
    std::unordered_map<std::string, fetched_client, string_hash, string_equal> m_fetched;
    // The requests waiting on a document being fetched, by its address.
    std::unordered_map<std::string, std::vector<std::function<void()>>, string_hash, string_equal> m_fetching;
    // Addresses whose document was refused, each said once in the log.
    std::unordered_set<std::string, string_hash, string_equal> m_fetch_said;
    // The threads documents are fetched on, apart from the sign-ins' hashing, which a slow host would hold up.
    hash_pool m_fetch_pool{2};
    bool m_fetch_attached{false};
    std::string m_clients_error;
    std::optional<socketley::file_stamp> m_clients_stamp;
    int64_t m_clients_checked{0};

    std::unordered_map<std::string, code_entry, string_hash, string_equal> m_codes;
    // How many of them each account holds: those not yet exchanged, and all with the markers of the exchanged.
    struct codes_held
    {
        uint32_t open{0}, all{0};
    };
    std::unordered_map<std::string, codes_held, string_hash, string_equal> m_codes_of;
    // A code of `sub` was exchanged (`open`) or dropped (`gone`), or both for one that ran out unexchanged.
    void code_let_go(const std::string& sub, bool open, bool gone);
    // Device grants by device code, and each one's device code by its user code in normal form.
    device_map m_devices;
    std::unordered_map<std::string, std::string, string_hash, string_equal> m_user_codes;
    // The grants waiting by the address or IPv6 site that asked for them, so one cannot take every one there is.
    std::unordered_map<std::string, uint32_t, string_hash, string_equal> m_devices_from;
    // Failures by address and by account, and the attempts at each being checked.
    attempt_limits m_limits;
    // Mail's password checks for an account waiting for one of its own in flight to end, the oldest first.
    std::unordered_map<std::string, std::deque<std::function<void()>>, string_hash, string_equal> m_mail_waiting;
    void wake_mail(const std::string& acct);
    // Password checks given to the hashing threads and not answered yet.
    uint32_t m_hashing{0};

    bool m_stopped{false};

    // This shard's place among the runtime's: shard 0 writes the accounts, every other reads its journal.
    uint32_t m_shard{0};
    uint32_t m_shards{1};
    bool m_reader{false};
    uint64_t m_told_id{0}, m_told_end{0};
    std::string m_follow_error;
    // A reader's store read whole off the loop after shard 0 began a new journal, and what waits for it to be in.
    bool m_reloading{false};
    std::vector<std::function<void()>> m_reload_waiters;
    // The accounts' change count the standing was last written at, each account's line of it by id, the write under
    // way, and who waits for one as of which change count.
    uint64_t m_standing_at{UINT64_MAX};
    std::shared_ptr<standing_lines> m_standing_lines{std::make_shared<standing_lines>()};
    bool m_standing_writing{false};
    std::vector<std::pair<uint64_t, std::function<void()>>> m_standing_waiters;
    // The thread the standing is written and synced on, or a reader's accounts read whole, apart from the sign-ins'
    // hashing, which it would wait behind.
    hash_pool m_standing_pool{1};
    bool m_standing_attached{false};
    std::unordered_map<uint64_t, std::function<void(bool, std::string_view)>> m_crossed;
    uint64_t m_next_cookie{1};

    struct counters
    {
        uint64_t sign_ins{0}, refused{0}, barred{0}, codes{0}, tokens{0}, refreshes{0}, userinfo{0}, devices{0}, ssh_certs{0};
        uint64_t consents{0}, client_fetches{0}, client_fetch_failures{0};
        uint64_t passkey_sign_ins{0}, passkey_refused{0}, passkeys_made{0};
        uint64_t upstream_sign_ins{0}, upstream_refused{0}, upstream_signups{0}, upstream_links{0}, mail_codes{0};
        uint64_t crossed{0}, crossings_served{0}, reopened{0};
    } m_c;
    // A password sign-in from its form to its answer, the hash and a refusal's record included, in loop turns.
    socketley::latency_histogram m_lat_sign_in;
    std::string latency_line() const;
};

}   // namespace socketley::idp
