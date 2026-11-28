// The SMB server's conversation, driven as a client drives it: NEGOTIATE, an NTLMv2 sign-in inside SPNEGO with the
// client's own proof and keys, TREE_CONNECT, and files written, read, listed, renamed, made and removed in a share
// the memory backing holds, every request signed as a signing session requires, over 3.1.1 and over 2.1.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <chrono>
#include <cstring>

#include <string>
#include <vector>

#include "fs_memory_backing.h"
#include "runtime/storage/smb/smb_server.h"
#include "runtime/storage/smb/smb_ifinfo.h"
#include "shared/crypto/mac.h"
#include "shared/crypto/ntlm.h"
#include "shared/crypto/spnego.h"
#include "shared/util/der.h"
#include "shared/util/unicode.h"

using namespace socketley::storage::smb;
namespace ntlm = socketley::ntlm;

namespace
{

void p16(std::string& o, uint16_t v) { o += static_cast<char>(v & 0xff); o += static_cast<char>(v >> 8); }
void p32(std::string& o, uint32_t v) { p16(o, static_cast<uint16_t>(v)); p16(o, static_cast<uint16_t>(v >> 16)); }
void p64(std::string& o, uint64_t v) { p32(o, static_cast<uint32_t>(v)); p32(o, static_cast<uint32_t>(v >> 32)); }
uint16_t g16(std::string_view s, size_t at) { return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8); }
uint32_t g32(std::string_view s, size_t at) { return g16(s, at) | static_cast<uint32_t>(g16(s, at + 2)) << 16; }
uint64_t g64(std::string_view s, size_t at) { return g32(s, at) | static_cast<uint64_t>(g32(s, at + 4)) << 32; }

// A name as SMB carries it, UTF-16LE of the UTF-8 given.
std::string u16(std::string_view utf8)
{
    std::string o;
    REQUIRE(socketley::unicode::to_utf16le(utf8, o));
    return o;
}

// A client of one connection: it builds each request, signs it once it has a key, and reads the answer back.
struct client
{
    // Its own store, or another client's, so two connections meet on one.
    socketley::fs::test::memory_backing own_store;
    socketley::fs::test::memory_backing& store;
    server_config cfg;
    std::vector<std::string> sent;
    std::unique_ptr<connection> conn;
    uint64_t mid{0}, session{0};
    // The CreditCharge each request is sent with.
    uint16_t charge{0};
    // The credits each request asks for.
    uint16_t ask_credits{32};
    uint32_t tree{0};
    uint16_t dialect{0};
    std::string preauth = preauth_start();
    // The connection's hash after NEGOTIATE, which every session's sign-in starts from.
    std::string conn_preauth;
    session_keys keys;
    uint16_t signing{sign_aes_cmac};
    // The connection's clock, FILETIME (100 ns), which a test moves on.
    uint64_t now_ft{0x01d9000000000000ull};

    explicit client(socketley::fs::test::memory_backing* shared = nullptr) : store(shared ? *shared : own_store)
    {
        cfg.netbios_name = "NAS";
        cfg.encrypt = false;
        if (!shared)
        {
            store.hashes["ann"] = ntlm::nt_hash("a-secret-of-twenty-chars-or-more");
            store.objects["readme.txt"] = "hello from the store";
            store.objects["docs/"] = "";
            store.objects["docs/a.txt"] = "aaa";
        }
        conn = std::make_unique<connection>(cfg, store, "127.0.0.1:1234", [this](std::string f) { sent.push_back(std::move(f)); },
                                            [this] { return now_ft; });
    }

    std::string request(cmd c, const std::string& body, uint64_t sid, uint32_t tid)
    {
        header h;
        h.command    = static_cast<uint16_t>(c);
        h.message_id    = mid++;
        h.credit_charge = charge;
        h.credits       = ask_credits;
        h.session_id = sid;
        h.tree_id    = tid;
        std::string m;
        write_header(m, h);
        return m + body;
    }

    // The answer of one request, its header read into `h`, its body the rest.
    std::string send(cmd c, const std::string& body, header& h, bool sign_it = true)
    {
        std::string m = request(c, body, session, tree);
        if (sign_it && !keys.signing.empty())
            ::socketley::storage::smb::sign(dialect, signing, keys.signing, m);
        sent.clear();
        conn->take(m);
        // Its own answer: an asynchronous one's final answer it made ready goes beside it (a pipe's waiting read).
        REQUIRE(!sent.empty());
        size_t own = 0;
        for (size_t i = 0; i < sent.size(); ++i)
            if (header x; sent[i].size() > 4 + header_size && parse_header(sent[i].substr(4), x) && x.message_id == mid - 1)
            {
                own = i;
                break;
            }
        const std::string& f = sent[own];
        REQUIRE(f.size() > 4 + header_size);
        const std::string answer = f.substr(4);
        REQUIRE(parse_header(answer, h));
        if (!keys.signing.empty() && h.status == status::success && c != cmd::session_setup)
            CHECK_MESSAGE(signature_holds(dialect, signing, keys.signing, answer), "the answer to ", int(c), " is signed");
        last_request = m;
        last_answer  = answer;
        return answer.substr(header_size);
    }
    std::string last_request, last_answer;

    // What NEGOTIATE offers, and the ClientGuid's every byte.
    uint32_t offer_caps{cap_large_mtu};
    char guid_byte{'\x42'};
    // With `posix`, the SMB3 POSIX extensions' context beside the others (3.1.1).
    void negotiate(std::vector<uint16_t> dialects, bool posix = false)
    {
        std::string b;
        p16(b, 36);
        p16(b, static_cast<uint16_t>(dialects.size()));
        p16(b, security_signing_enabled);
        p16(b, 0);
        p32(b, offer_caps);
        b += std::string(16, guid_byte);
        const size_t ctx_field = b.size();
        p32(b, 0);
        p16(b, 0);
        p16(b, 0);
        for (const uint16_t d : dialects)
            p16(b, d);
        const bool v311 = std::find(dialects.begin(), dialects.end(), dialect_311) != dialects.end();
        if (v311)
        {
            while ((header_size + b.size()) % 8)
                b += '\0';
            const uint32_t at = static_cast<uint32_t>(header_size + b.size());
            for (int i = 0; i < 4; ++i)
                b[ctx_field + static_cast<size_t>(i)] = static_cast<char>((at >> (8 * i)) & 0xff);
            b[ctx_field + 4] = posix ? 3 : 2;
            p16(b, ctx_preauth);
            p16(b, 38);
            p32(b, 0);
            p16(b, 1);
            p16(b, 32);
            p16(b, hash_sha512);
            b += std::string(32, 's');
            while ((header_size + b.size()) % 8)
                b += '\0';
            p16(b, ctx_signing);
            p16(b, 4);
            p32(b, 0);
            p16(b, 1);
            p16(b, sign_aes_gmac);
            if (posix)
            {
                while ((header_size + b.size()) % 8)
                    b += '\0';
                p16(b, ctx_posix);
                p16(b, 16);
                p32(b, 0);
                b += std::string(posix_guid);
            }
        }
        header h;
        const std::string body = send(cmd::negotiate, b, h, false);
        REQUIRE(h.status == status::success);
        dialect = g16(body, 4);
        if (v311)
        {
            preauth = preauth_next(preauth, last_request);
            preauth = preauth_next(preauth, last_answer);
            signing = sign_aes_gmac;
        }
        else
            signing = dialect >= dialect_300 ? sign_aes_cmac : sign_hmac_sha256;
        conn_preauth = preauth;
    }

    // The mechListMIC of the server's last SESSION_SETUP answer, empty when it sent none.
    std::string server_mic;

    // A sign-in as smbclient makes it, or as Windows does (`windows`): Kerberos offered first, a mechListMIC sent,
    // and `bad_mic` a wrong one.
    // With `reauth`, a re-authentication of the session signed in: its keys stay, and the answer is signed with them.
    uint32_t sign_in(const std::string& user, const std::string& password, bool windows = false, bool bad_mic = false,
                     bool reauth = false)
    {
        namespace d = socketley::der;
        // NEGOTIATE inside a NegTokenInit.
        std::string neg("NTLMSSP\0\x01\0\0\0", 12);
        p32(neg, ntlm::f_unicode | ntlm::f_ntlm | ntlm::f_extended | ntlm::f_128);
        const std::string ntlm_oid = d::tlv(d::oid_tag, d::oid(socketley::spnego::oid_ntlmssp));
        const std::string mechs = d::tlv(d::sequence, windows ? d::tlv(d::oid_tag, d::oid(socketley::spnego::oid_ms_krb5)) +
                                                                d::tlv(d::oid_tag, d::oid(socketley::spnego::oid_krb5)) +
                                                                ntlm_oid
                                                              : ntlm_oid);
        const std::string init = d::tlv(d::sequence, d::tlv(d::context(0), mechs) + d::tlv(d::context(2), d::tlv(d::octets, neg)));
        const std::string token = d::tlv(0x60, d::tlv(d::oid_tag, d::oid(socketley::spnego::oid_spnego)) + d::tlv(d::context(0), init));
        const auto setup = [](const std::string& blob)
        {
            std::string b;
            p16(b, 25);
            b += '\0';
            b += '\x01';
            p32(b, 0);
            p32(b, 0);
            p16(b, 64 + 24);
            p16(b, static_cast<uint16_t>(blob.size()));
            p64(b, 0);
            return b + blob;
        };
        preauth = conn_preauth;
        if (failed && !reauth)
            session = 0;
        header h;
        // A re-authentication's legs are signed with the session's key, as a client signs them.
        std::string body = send(cmd::session_setup, setup(token), h, reauth);
        REQUIRE(h.status == status::more_processing_required);
        session = h.session_id;
        CHECK(session != 0);
        if (dialect == dialect_311)
        {
            preauth = preauth_next(preauth, last_request);
            preauth = preauth_next(preauth, last_answer);
        }
        socketley::spnego::client_token resp;
        REQUIRE(socketley::spnego::parse_client(std::string_view(body).substr(8), resp));
        const std::string challenge = resp.mech_token;
        REQUIRE(challenge.substr(0, 8) == std::string("NTLMSSP\0", 8));
        const std::string server_challenge = challenge.substr(24, 8);
        const uint16_t info_len = g16(challenge, 40);
        const std::string info = challenge.substr(g32(challenge, 44), info_len);
        // The client's proof, as MS-NLMP 3.3.2 has it.
        std::string temp("\x01\x01\0\0\0\0\0\0", 8);
        p64(temp, 0x01d9000000000000ull);
        temp += std::string(8, '\xcc');
        p32(temp, 0);
        temp += info;
        p32(temp, 0);
        const std::string v2 = ntlm::ntowf_v2(ntlm::nt_hash(password), user, "WORKGROUP");
        const std::string proof = socketley::crypto::hmac_md5(v2, server_challenge + temp);
        const std::string session_key = socketley::crypto::hmac_md5(v2, proof);
        // AUTHENTICATE inside a NegTokenResp.
        const std::string nt = proof + temp, lm(24, '\0'), dom = u16("WORKGROUP"), usr = u16(user), ws = u16("PC");
        std::string auth("NTLMSSP\0\x03\0\0\0", 12);
        uint32_t at = 88;
        std::string payload;
        for (const std::string* f : {&lm, &nt, &dom, &usr, &ws})
        {
            p16(auth, static_cast<uint16_t>(f->size()));
            p16(auth, static_cast<uint16_t>(f->size()));
            p32(auth, at);
            at += static_cast<uint32_t>(f->size());
            payload += *f;
        }
        p16(auth, 0);
        p16(auth, 0);
        p32(auth, at);
        p32(auth, ntlm::f_unicode | ntlm::f_ntlm | ntlm::f_extended | ntlm::f_128);
        auth += std::string(24, '\0');
        auth += payload;
        std::string fields = d::tlv(d::context(2), d::tlv(d::octets, auth));
        if (windows)
        {
            std::string mic = ntlm::sign(session_key, ntlm::f_unicode | ntlm::f_ntlm | ntlm::f_extended | ntlm::f_128,
                                         false, 0, mechs);
            if (bad_mic)
                mic[5] ^= 1;
            fields += d::tlv(d::context(3), d::tlv(d::octets, mic));
        }
        const std::string resp_token = d::tlv(d::context(1), d::tlv(d::sequence, fields));
        std::string req = request(cmd::session_setup, setup(resp_token), session, 0);
        if (reauth && !keys.signing.empty())
            ::socketley::storage::smb::sign(dialect, signing, keys.signing, req);
        if (dialect == dialect_311)
            preauth = preauth_next(preauth, req);
        sent.clear();
        conn->take(req);
        REQUIRE(sent.size() == 1);
        REQUIRE(parse_header(sent[0].substr(4), h));
        server_mic.clear();
        if (h.status == status::success)
        {
            if (!reauth)
                keys = derive_keys(dialect, session_key, preauth, 0);
            CHECK(signature_holds(dialect, signing, keys.signing, sent[0].substr(4)));
            socketley::spnego::client_token last;
            REQUIRE(socketley::spnego::parse_client(sent[0].substr(4 + 64 + 8), last));
            server_mic = last.mic;
            if (windows)
                CHECK(server_mic == ntlm::sign(session_key, ntlm::f_unicode | ntlm::f_ntlm | ntlm::f_extended | ntlm::f_128,
                                               true, 0, mechs));
        }
        // A session that failed is gone: the next sign-in begins without it, as a client does.
        failed = h.status != status::success;
        return h.status;
    }
    bool failed{false};

    uint32_t connect(const std::string& share)
    {
        const std::string path = u16("\\\\NAS\\" + share);
        std::string b;
        p16(b, 9);
        p16(b, 0);
        p16(b, 64 + 8);
        p16(b, static_cast<uint16_t>(path.size()));
        header h;
        send(cmd::tree_connect, b + path, h);
        tree = h.status == status::success ? h.tree_id : 0;
        return h.status;
    }

    // A CREATE's status and file id.
    uint32_t create(const std::string& name, uint32_t disposition, uint32_t options, file_id& id,
                    uint32_t access = 0x0012019f, uint32_t share = 7, uint32_t attributes = 0)
    {
        const std::string n = u16(name);
        std::string b;
        p16(b, 57);
        b += '\0';
        b += '\0';
        p32(b, 2);
        p64(b, 0);
        p64(b, 0);
        p32(b, access);
        p32(b, attributes);
        p32(b, share);
        p32(b, disposition);
        p32(b, options);
        p16(b, static_cast<uint16_t>(n.empty() ? 0 : 64 + 56));
        p16(b, static_cast<uint16_t>(n.size()));
        p32(b, 0);
        p32(b, 0);
        b += n.empty() ? std::string(1, '\0') : n;
        header h;
        const std::string body = send(cmd::create, b, h);
        if (h.status == status::success)
            id = {g64(body, 64), g64(body, 72)};
        return h.status;
    }

    // A CREATE asking for an oplock, or with `lease_key` set for a lease of `lease_state` (a v1 RqLs); its header
    // in `h`, the body back.
    std::string create_leased(const std::string& name, uint32_t disposition, header& h, uint8_t oplock,
                              const std::string& lease_key = {}, uint32_t lease_state = 0, uint32_t access = 0x0012019f)
    {
        const std::string n = u16(name);
        std::string ctx;
        if (!lease_key.empty())
        {
            p32(ctx, 0);
            p16(ctx, 16);
            p16(ctx, 4);
            p16(ctx, 0);
            p16(ctx, 24);
            p32(ctx, 32);
            ctx += "RqLs";
            ctx += std::string(4, '\0');
            ctx += lease_key;
            p32(ctx, lease_state);
            p32(ctx, 0);
            p64(ctx, 0);
        }
        std::string b;
        p16(b, 57);
        b += '\0';
        b += static_cast<char>(lease_key.empty() ? oplock : oplock_lease);
        p32(b, 2);
        p64(b, 0);
        p64(b, 0);
        p32(b, access);
        p32(b, 0);
        p32(b, 7);
        p32(b, disposition);
        p32(b, 0);
        p16(b, 64 + 56);
        p16(b, static_cast<uint16_t>(n.size()));
        std::string tail = n;
        while ((56 + tail.size()) % 8)
            tail += '\0';
        p32(b, ctx.empty() ? 0 : static_cast<uint32_t>(64 + 56 + tail.size()));
        p32(b, static_cast<uint32_t>(ctx.size()));
        return send(cmd::create, b + tail + ctx, h);
    }
    // The lease state a CREATE answer's RqLs grants, or ~0 for none.
    static uint32_t lease_of(std::string_view body)
    {
        const uint32_t off = g32(body, 80), len = g32(body, 84);
        if (!off || len < 16 + 8 + 32)
            return ~0u;
        const std::string_view c = body.substr(off - header_size, len);
        return g32(c, 24 + 16);
    }
    // An OPLOCK_BREAK acknowledgment of a lease (36 bytes) or an oplock (24 bytes).
    uint32_t ack_lease(const std::string& key, uint32_t state)
    {
        std::string b;
        p16(b, 36);
        p16(b, 0);
        p32(b, 0);
        b += key;
        p32(b, state);
        p64(b, 0);
        header h;
        send(cmd::oplock_break, b, h);
        return h.status;
    }
    uint32_t ack_oplock(const file_id& id, uint8_t level)
    {
        std::string b;
        p16(b, 24);
        b += static_cast<char>(level);
        b += '\0';
        p32(b, 0);
        b += id_bytes(id);
        header h;
        send(cmd::oplock_break, b, h);
        return h.status;
    }

    static std::string id_bytes(const file_id& id)
    {
        std::string s;
        p64(s, id.persistent);
        p64(s, id.volatile_id);
        return s;
    }

    uint32_t write(const file_id& id, uint64_t off, const std::string& data)
    {
        std::string b;
        p16(b, 49);
        p16(b, 64 + 48);
        p32(b, static_cast<uint32_t>(data.size()));
        p64(b, off);
        b += id_bytes(id);
        p32(b, 0);
        p32(b, 0);
        p16(b, 0);
        p16(b, 0);
        p32(b, 0);
        header h;
        send(cmd::write, b + data, h);
        return h.status;
    }

    // A WRITE sent and no answer looked for: one the store holds up is answered later.
    void write_unanswered(const file_id& id, uint64_t off, const std::string& data)
    {
        std::string b;
        p16(b, 49);
        p16(b, 64 + 48);
        p32(b, static_cast<uint32_t>(data.size()));
        p64(b, off);
        b += id_bytes(id);
        p32(b, 0);
        p32(b, 0);
        p16(b, 0);
        p16(b, 0);
        p32(b, 0);
        std::string m = request(cmd::write, b + data, session, tree);
        if (!keys.signing.empty())
            ::socketley::storage::smb::sign(dialect, signing, keys.signing, m);
        sent.clear();
        conn->take(m);
    }

    uint32_t read(const file_id& id, uint64_t off, uint32_t len, std::string& data)
    {
        std::string b;
        p16(b, 49);
        b += '\0';
        b += '\0';
        p32(b, len);
        p64(b, off);
        b += id_bytes(id);
        p32(b, 0);
        p32(b, 0);
        p32(b, 0);
        p16(b, 0);
        p16(b, 0);
        b += '\0';
        header h;
        const std::string body = send(cmd::read, b, h);
        if (h.status == status::success)
            data = body.substr(16, g32(body, 4));
        return h.status;
    }

    // A LOCK of `els` (offset, length, flags), its header in `h`.
    uint32_t lock(const file_id& id, const std::vector<lock_element>& els, header* out = nullptr, uint32_t sequence = 0)
    {
        std::string b;
        p16(b, 48);
        p16(b, static_cast<uint16_t>(els.size()));
        p32(b, sequence);
        b += id_bytes(id);
        for (const lock_element& e : els)
        {
            p64(b, e.offset);
            p64(b, e.length);
            p32(b, e.flags);
            p32(b, 0);
        }
        header h;
        send(cmd::lock, b, h);
        if (out)
            *out = h;
        return h.status;
    }

    // A CANCEL of the request gone asynchronous under `async_id`, which has no answer of its own.
    void cancel(uint64_t async_id)
    {
        header h;
        h.command    = static_cast<uint16_t>(cmd::cancel);
        h.flags      = flag_async;
        h.async_id   = async_id;
        h.session_id = session;
        std::string m;
        write_header(m, h);
        std::string b;
        p16(b, 4);
        p16(b, 0);
        m += b;
        if (!keys.signing.empty())
            ::socketley::storage::smb::sign(dialect, signing, keys.signing, m);
        conn->take(m);
    }

    uint32_t close(const file_id& id)
    {
        std::string b;
        p16(b, 24);
        p16(b, close_postquery);
        p32(b, 0);
        b += id_bytes(id);
        header h;
        send(cmd::close, b, h);
        return h.status;
    }

    // The names a listing of `id` gives, one QUERY_DIRECTORY after another until the store has no more.
    std::vector<std::string> list(const file_id& id, uint32_t& status_out)
    {
        std::vector<std::string> names;
        for (int round = 0; round < 10; ++round)
        {
            std::string b;
            p16(b, 33);
            b += static_cast<char>(37);
            b += static_cast<char>(round == 0 ? dir_restart : 0);
            p32(b, 0);
            b += id_bytes(id);
            p16(b, 64 + 32);
            p16(b, 2);
            p32(b, 65536);
            header h;
            const std::string body = send(cmd::query_directory, b + u16("*"), h);
            status_out = h.status;
            if (h.status != status::success)
                break;
            const std::string buf = body.substr(8, g32(body, 4));
            for (size_t at = 0;;)
            {
                const uint32_t next = g32(buf, at);
                const uint32_t nlen = g32(buf, at + 60);
                std::string name;
                REQUIRE(socketley::unicode::from_utf16le(std::string_view(buf).substr(at + 104, nlen), name));
                names.push_back(name);
                if (!next)
                    break;
                at += next;
            }
        }
        return names;
    }

    // A request whose answer is not looked for: what the server sends meanwhile is left in `sent`.
    void take_only(cmd c, const std::string& body)
    {
        std::string m = request(c, body, session, tree);
        if (!keys.signing.empty())
            ::socketley::storage::smb::sign(dialect, signing, keys.signing, m);
        sent.clear();
        conn->take(m);
    }

    std::string rename_body(const file_id& id, const std::string& to, bool replace)
    {
        const std::string n = u16(to);
        std::string info;
        info += static_cast<char>(replace ? 1 : 0);
        info += std::string(7, '\0');
        p64(info, 0);
        p32(info, static_cast<uint32_t>(n.size()));
        info += n;
        std::string b;
        p16(b, 33);
        b += static_cast<char>(info_file);
        b += static_cast<char>(fi_rename);
        p32(b, static_cast<uint32_t>(info.size()));
        p16(b, 64 + 32);
        p16(b, 0);
        p32(b, 0);
        b += id_bytes(id);
        return b + info;
    }

    uint32_t rename(const file_id& id, const std::string& to, bool replace)
    {
        const std::string n = u16(to);
        std::string info;
        info += static_cast<char>(replace ? 1 : 0);
        info += std::string(7, '\0');
        p64(info, 0);
        p32(info, static_cast<uint32_t>(n.size()));
        info += n;
        std::string b;
        p16(b, 33);
        b += static_cast<char>(info_file);
        b += static_cast<char>(fi_rename);
        p32(b, static_cast<uint32_t>(info.size()));
        p16(b, 64 + 32);
        p16(b, 0);
        p32(b, 0);
        b += id_bytes(id);
        header h;
        send(cmd::set_info, b + info, h);
        return h.status;
    }

    uint32_t set_delete(const file_id& id)
    {
        std::string b;
        p16(b, 33);
        b += static_cast<char>(info_file);
        b += static_cast<char>(fi_disposition);
        p32(b, 1);
        p16(b, 64 + 32);
        p16(b, 0);
        p32(b, 0);
        b += id_bytes(id);
        header h;
        send(cmd::set_info, b + std::string(1, '\x01'), h);
        return h.status;
    }

    uint32_t query_info(const file_id& id, uint8_t type, uint8_t cls, std::string& out, uint32_t room = 4096)
    {
        std::string b;
        p16(b, 41);
        b += static_cast<char>(type);
        b += static_cast<char>(cls);
        p32(b, room);
        p16(b, 0);
        p16(b, 0);
        p32(b, 0);
        p32(b, 0);
        p32(b, 0);
        b += id_bytes(id);
        header h;
        const std::string body = send(cmd::query_info, b, h);
        if (h.status == status::success || h.status == status::buffer_overflow)
            out = body.substr(8, g32(body, 4));
        return h.status;
    }
};

void conversation(std::vector<uint16_t> dialects, uint16_t want)
{
    client c;
    c.negotiate(dialects);
    CHECK(c.dialect == want);
    CHECK(c.sign_in("ann", "a-wrong-secret") == status::logon_failure);
    CHECK(c.conn->sessions() == 0);
    c.keys = {};
    CHECK(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    CHECK(c.connect("nope") == status::bad_network_name);
    REQUIRE(c.connect("files") == status::success);
    {
        // FileNormalizedNameInformation is 3.1.1's alone (smbtorture smb2.getinfo.normalized).
        file_id n;
        std::string out;
        REQUIRE(c.create("readme.txt", disp_open, 0, n) == status::success);
        CHECK(c.query_info(n, info_file, fi_normalized_name, out) ==
              (c.dialect == dialect_311 ? status::success : status::not_supported));
        REQUIRE(c.close(n) == status::success);
    }

    // Unsigned, a request of a signing session is refused.
    {
        const std::string saved = c.keys.signing;
        c.keys.signing.clear();
        file_id id;
        CHECK(c.create("readme.txt", disp_open, 0, id) == status::access_denied);
        c.keys.signing = saved;
    }

    file_id id;
    REQUIRE(c.create("readme.txt", disp_open, opt_non_directory, id) == status::success);
    std::string data;
    REQUIRE(c.read(id, 0, 100, data) == status::success);
    CHECK(data == "hello from the store");
    CHECK(c.read(id, 100, 10, data) == status::end_of_file);
    std::string info;
    REQUIRE(c.query_info(id, info_file, fi_standard, info) == status::success);
    CHECK(g64(info, 8) == 20);
    REQUIRE(c.query_info(id, info_filesystem, fs_full_size, info) == status::success);
    CHECK(info.size() == 32);
    // No 8.3 name: not supported, which smbclient's allinfo passes over (an unknown class ends it).
    CHECK(c.query_info(id, info_file, fi_alternate_name, info) == status::not_supported);
    REQUIRE(c.close(id) == status::success);
    CHECK(c.conn->opens() == 0);

    // A new file written at two offsets, committed at its close.
    REQUIRE(c.create("new\xc3\xa9.bin", disp_create, opt_non_directory, id) == status::success);
    CHECK(c.write(id, 0, "abcdef") == status::success);
    CHECK(c.write(id, 10, "XYZ") == status::success);
    REQUIRE(c.read(id, 0, 64, data) == status::success);
    CHECK(data == std::string("abcdef\0\0\0\0XYZ", 13));
    // Made at the CREATE, empty, so a stat by its name finds it; its bytes are the store's at the close.
    CHECK(c.store.objects.count("new\xc3\xa9.bin") == 1);
    CHECK(c.store.objects["new\xc3\xa9.bin"].empty());
    REQUIRE(c.close(id) == status::success);
    CHECK(c.store.objects["new\xc3\xa9.bin"] == std::string("abcdef\0\0\0\0XYZ", 13));
    file_id again;
    CHECK(c.create("new\xc3\xa9.bin", disp_create, 0, again) == status::object_name_collision);

    // The share's root lists its names, a folder's its own.
    file_id root;
    REQUIRE(c.create("", disp_open, opt_directory, root) == status::success);
    uint32_t st = 0;
    const std::vector<std::string> names = c.list(root, st);
    CHECK(st == status::no_more_files);
    CHECK(names == std::vector<std::string>{".", "..", "docs", "new\xc3\xa9.bin", "readme.txt"});
    REQUIRE(c.close(root) == status::success);
    file_id docs;
    REQUIRE(c.create("docs", disp_open, opt_directory, docs) == status::success);
    CHECK(c.list(docs, st) == std::vector<std::string>{".", "..", "a.txt"});
    CHECK(c.create("readme.txt", disp_open, opt_directory, again) == status::not_a_directory);
    CHECK(c.create("docs", disp_open, opt_non_directory, again) == status::file_is_a_directory);

    // A rename, refused onto a name that is there unless it replaces.
    REQUIRE(c.create("docs\\a.txt", disp_open, 0, id, 0x0013019f) == status::success);
    CHECK(c.rename(id, "readme.txt", false) == status::object_name_collision);
    CHECK(c.rename(id, "docs\\b.txt", false) == status::success);
    REQUIRE(c.close(id) == status::success);
    CHECK(c.store.objects.count("docs/a.txt") == 0);
    CHECK(c.store.objects["docs/b.txt"] == "aaa");

    // A folder made, a file in it deleted on close, and a folder with something in it not deleted.
    file_id made;
    REQUIRE(c.create("made", disp_create, opt_directory, made) == status::success);
    REQUIRE(c.close(made) == status::success);
    CHECK(c.store.objects.count("made/") == 1);
    REQUIRE(c.create("docs\\b.txt", disp_open, 0, id, 0x0013019f) == status::success);
    REQUIRE(c.set_delete(id) == status::success);
    REQUIRE(c.close(id) == status::success);
    CHECK(c.store.objects.count("docs/b.txt") == 0);
    c.store.objects["docs/keep.txt"] = "k";
    REQUIRE(c.create("docs", disp_open, opt_directory, docs) == status::success);
    CHECK(c.set_delete(docs) == status::directory_not_empty);
    REQUIRE(c.close(docs) == status::success);
    CHECK(c.store.objects.count("docs/keep.txt") == 1);

    // A path that names nothing, and one that is no name at all.
    CHECK(c.create("missing.txt", disp_open, 0, id) == status::object_name_not_found);
    CHECK(c.create("a\\..\\b", disp_open, 0, id) == status::object_name_invalid);

    header h;
    c.send(cmd::logoff, std::string("\x04\0\0\0", 4), h);
    CHECK(h.status == status::success);
    CHECK(c.conn->sessions() == 0);
}

}   // namespace

TEST_CASE("an SMB 3.1.1 conversation: GMAC signatures over a session whose keys the preauth hash made")
{
    conversation({dialect_210, dialect_300, dialect_311}, dialect_311);
}

TEST_CASE("an SMB 2.1 conversation: HMAC-SHA256 signatures with the session key itself")
{
    conversation({dialect_202, dialect_210}, dialect_210);
}

TEST_CASE("an old client's SMB1 NEGOTIATE is answered with SMB2's wildcard, and a guest has a share that takes one")
{
    client c;
    std::string smb1("\xFFSMB\x72", 5);
    smb1 += std::string(27, '\0');
    smb1 += '\0';
    const std::string dialects("\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0", 34);
    p16(smb1, static_cast<uint16_t>(dialects.size()));
    smb1 += dialects;
    c.conn->take(smb1);
    REQUIRE(c.sent.size() == 1);
    header h;
    REQUIRE(parse_header(c.sent[0].substr(4), h));
    CHECK(g16(c.sent[0], 4 + 64 + 4) == dialect_wildcard);
    CHECK(c.conn->dialect() == 0);
    // The SMB1 NEGOTIATE was message 0, so the SMB2 one is message 1.
    c.mid = 1;
    c.negotiate({dialect_202, dialect_210});
    CHECK(c.dialect == dialect_210);
    // A malformed frame is no conversation at all.
    c.sent.clear();
    c.conn->take("garbage");
    REQUIRE(c.sent.size() == 1);
    CHECK(c.sent[0].empty());
}

namespace
{

// A DCE/RPC fragment as a client writes it: BIND for srvsvc over NDR20, or a REQUEST of `opnum`.
std::string rpc_pdu(uint8_t type, const std::string& body)
{
    std::string p("\x05\x00", 2);
    p += static_cast<char>(type);
    p += '\x03';
    p += std::string("\x10\0\0\0", 4);
    p16(p, static_cast<uint16_t>(16 + body.size()));
    p16(p, 0);
    p32(p, 1);
    return p + body;
}

std::string rpc_bind()
{
    std::string b;
    p16(b, 4280);
    p16(b, 4280);
    p32(b, 0);
    b += std::string("\x01\0\0\0", 4);
    p16(b, 0);
    b += std::string("\x01\0", 2);
    b += std::string("\xc8\x4f\x32\x4b\x70\x16\xd3\x01\x12\x78\x5a\x47\xbf\x6e\xe1\x88", 16);
    p32(b, 3);
    b += std::string("\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60", 16);
    p32(b, 2);
    return rpc_pdu(11, b);
}

std::string rpc_request(uint16_t opnum, const std::string& stub)
{
    std::string b;
    p32(b, static_cast<uint32_t>(stub.size()));
    p16(b, 0);
    p16(b, opnum);
    return rpc_pdu(0, b + stub);
}

}   // namespace

TEST_CASE("a pipe's answers nobody reads are held to a bound: a WRITE past it is PIPE_BUSY until they are read "
          "(audit full-1 M4: each WRITE's answer was appended without end)")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("IPC$") == status::success);
    file_id pipe_id;
    REQUIRE(c.create("srvsvc", disp_open, 0, pipe_id) == status::success);
    REQUIRE(c.write(pipe_id, 0, rpc_bind()) == status::success);
    const std::string ask = rpc_request(15, std::string(4, '\0') + std::string("\x01\0\0\0\x01\0\0\0", 8));
    // 256 KiB of answers nobody reads is some thousands of NetShareEnumAll at most.
    uint32_t st = status::success;
    size_t taken = 0;
    while (st == status::success && taken < 100000)
    {
        st = c.write(pipe_id, 0, ask);
        taken += st == status::success;
    }
    CHECK(st == status::pipe_busy);
    CHECK(taken > 8);
    CHECK(taken < 20000);
    // Read, and it takes requests again.
    std::string rest;
    for (int i = 0; i < 64 && c.write(pipe_id, 0, ask) != status::success; ++i)
        c.read(pipe_id, 0, 65536, rest);
    CHECK(c.write(pipe_id, 0, ask) == status::success);
}

TEST_CASE("before a session is valid a connection takes a sign-in's frames alone, and without a session it ends in a "
          "minute (audit full-1 M5: 8 MiB a frame and two hours for anyone who negotiated)")
{
    client c;
    CHECK(c.conn->frame_max() == connection::max_frame_signing_in);
    c.negotiate({dialect_311});
    CHECK(c.conn->frame_max() == connection::max_frame_signing_in);
    // Negotiated and never signed in: gone after the minute, not before.
    c.now_ft += 59ull * 10000000;
    c.sent.clear();
    c.conn->tick();
    CHECK(c.sent.empty());
    c.now_ft += 2ull * 10000000;
    c.conn->tick();
    REQUIRE(c.sent.size() == 1);
    CHECK(c.sent.front().empty());

    // Signed in it takes a client's frames, and lives while its session does.
    client d;
    d.negotiate({dialect_311});
    REQUIRE(d.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    CHECK(d.conn->frame_max() == max_frame);
    d.now_ft += 3600ull * 10000000;
    d.sent.clear();
    d.conn->tick();
    CHECK(d.sent.empty());
    // Logged off, it has the minute again.
    header h;
    d.send(cmd::logoff, std::string("\x04\0\0\0", 4), h);
    REQUIRE(h.status == status::success);
    d.sent.clear();
    d.now_ft += 30ull * 10000000;
    d.conn->tick();
    CHECK(d.sent.empty());
    d.now_ft += 61ull * 10000000;
    d.conn->tick();
    REQUIRE(d.sent.size() == 1);
    CHECK(d.sent.front().empty());
}

TEST_CASE("IPC$'s \\srvsvc lists the shares over IOCTL and over WRITE and READ, a long answer read in parts")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("IPC$") == status::success);
    file_id pipe_id;
    // A pipe of no interface this server speaks is not there; \lsarpc and \wkssvc are (B57).
    CHECK(c.create("samr", disp_open, 0, pipe_id) == status::object_name_not_found);
    CHECK(c.create("lsarpc", disp_open, 0, pipe_id) == status::success);
    CHECK(c.create("wkssvc", disp_open, 0, pipe_id) == status::success);
    REQUIRE(c.create("srvsvc", disp_open, 0, pipe_id) == status::success);
    const auto transceive = [&c](const file_id& id, const std::string& in, uint32_t max_out, header& h)
    {
        std::string b;
        p16(b, 57);
        p16(b, 0);
        p32(b, fsctl_pipe_transceive);
        b += client::id_bytes(id);
        p32(b, 64 + 56);
        p32(b, static_cast<uint32_t>(in.size()));
        p32(b, 0);
        p32(b, 0);
        p32(b, 0);
        p32(b, max_out);
        p32(b, 1);
        p32(b, 0);
        const std::string body = c.send(cmd::ioctl, b + in, h);
        return body.size() >= 48 ? body.substr(48, g32(body, 36)) : std::string{};
    };
    header h;
    const std::string ack = transceive(pipe_id, rpc_bind(), 4280, h);
    CHECK(h.status == status::success);
    REQUIRE(ack.size() > 3);
    CHECK(static_cast<uint8_t>(ack[2]) == 12);
    // NetShareEnumAll written, and its answer read 32 bytes first: BUFFER_OVERFLOW with the bytes, then the rest.
    CHECK(c.write(pipe_id, 0, rpc_request(15, std::string(4, '\0') + std::string("\x01\0\0\0\x01\0\0\0", 8))) ==
          status::success);
    std::string b;
    p16(b, 49);
    b += '\0';
    b += '\0';
    p32(b, 32);
    p64(b, 0);
    b += client::id_bytes(pipe_id);
    b += std::string(17, '\0');
    std::string body = c.send(cmd::read, b, h);
    CHECK(h.status == status::buffer_overflow);
    std::string answer = body.substr(16, g32(body, 4));
    CHECK(answer.size() == 32);
    std::string rest;
    CHECK(c.read(pipe_id, 0, 65536, rest) == status::success);
    answer += rest;
    CHECK(g16(answer, 8) == answer.size());
    CHECK(answer.find(u16("files")) != std::string::npos);
    CHECK(answer.find(u16("test files")) != std::string::npos);
    CHECK(answer.find(u16("IPC$")) != std::string::npos);
    // A read of the pipe with nothing in it waits, as Windows' and Samba's do (smbtorture smb2.credits' ipc reads):
    // STATUS_PENDING now, and the pipe's next answer is its final one.
    const auto read_async = [&c, &pipe_id](header& rh)
    {
        std::string rb;
        p16(rb, 49);
        rb += '\0';
        rb += '\0';
        p32(rb, 65536);
        p64(rb, 0);
        rb += client::id_bytes(pipe_id);
        rb += std::string(17, '\0');
        c.send(cmd::read, rb, rh);
    };
    const auto final_of = [&c](const header& rh, std::string* data = nullptr)
    {
        for (const auto& m : c.sent)
        {
            header fh;
            if (parse_header(m.substr(4), fh) && (fh.flags & flag_async) && fh.async_id == rh.async_id &&
                fh.status != status::pending)
            {
                if (data && m.size() >= 4 + 64 + 16)
                    *data = m.substr(4 + 64 + 16);
                return fh.status;
            }
        }
        return uint32_t{0};
    };
    header rh;
    read_async(rh);
    CHECK(rh.status == status::pending);
    CHECK(rh.async_id != 0);
    CHECK(c.conn->pending() == 1);
    c.sent.clear();
    CHECK(c.write(pipe_id, 0, rpc_request(15, std::string(4, '\0') + std::string("\x01\0\0\0\x01\0\0\0", 8))) ==
          status::success);
    std::string waited;
    CHECK(final_of(rh, &waited) == status::success);
    CHECK(waited.find(u16("IPC$")) != std::string::npos);
    CHECK(c.conn->pending() == 0);
    // Another waits again; a fragment the pipe does not take disconnects it, and its CLOSE ends the read with
    // PIPE_BROKEN. A file of a disk share is no pipe.
    read_async(rh);
    CHECK(rh.status == status::pending);
    CHECK(c.write(pipe_id, 0, "not dce/rpc at all") == status::pipe_disconnected);
    c.sent.clear();
    CHECK(c.close(pipe_id) == status::success);
    CHECK(final_of(rh) == status::pipe_broken);
    CHECK(c.conn->pending() == 0);
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    REQUIRE(c.create("readme.txt", disp_open, 0, f) == status::success);
    transceive(f, rpc_bind(), 4280, h);
    CHECK(h.status == status::invalid_device_request);
}

TEST_CASE("a file left open is settled as its CLOSE would be: by TREE_DISCONNECT, LOGOFF and a connection's end")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id a, b, gone;
    REQUIRE(c.create("left-by-tree.txt", disp_overwrite_if, 0, a) == status::success);
    REQUIRE(c.write(a, 0, "written, never closed") == status::success);
    REQUIRE(c.create("made-and-left.txt", disp_create, 0, b) == status::success);
    REQUIRE(c.create("readme.txt", disp_open, opt_delete_on_close, gone, 0x00010000) == status::success);
    std::string body;
    p16(body, 4);
    p16(body, 0);
    header h;
    c.send(cmd::tree_disconnect, body, h);
    REQUIRE(h.status == status::success);
    CHECK(c.store.objects["left-by-tree.txt"] == "written, never closed");
    CHECK(c.store.objects.contains("made-and-left.txt"));
    CHECK_FALSE(c.store.objects.contains("readme.txt"));
    // A connection that ends with a file open stores what was written to it.
    REQUIRE(c.connect("files") == status::success);
    file_id d;
    REQUIRE(c.create("left-by-close.txt", disp_overwrite_if, 0, d) == status::success);
    REQUIRE(c.write(d, 0, "the client went away") == status::success);
    c.conn->closing();
    CHECK(c.store.objects["left-by-close.txt"] == "the client went away");
}

TEST_CASE("CANCEL has no answer, MAXIMUM_ALLOWED reads a read-only share, and a renamed file's writes keep its name")
{
    client c;
    c.store.share_list.push_back({"ro", "b", "", true, false, "read only"});
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    // A frame of a CANCEL alone is answered with nothing at all, not with a frame of no length.
    std::string cancel = c.request(cmd::cancel, std::string("\x04\0\0\0", 4), c.session, 0);
    ::socketley::storage::smb::sign(c.dialect, c.signing, c.keys.signing, cancel);
    c.sent.clear();
    c.conn->take(cancel);
    CHECK(c.sent.empty());
    CHECK_FALSE(c.conn->busy());
    // MAXIMUM_ALLOWED is whatever the share gives: reading here, and writing nothing.
    REQUIRE(c.connect("ro") == status::success);
    file_id r;
    REQUIRE(c.create("readme.txt", disp_open, 0, r, 0x02000000) == status::success);
    std::string got;
    CHECK(c.read(r, 0, 100, got) == status::success);
    CHECK(got == "hello from the store");
    CHECK(c.write(r, 0, "x") == status::access_denied);
    CHECK(c.close(r) == status::success);
    // On a share that writes, MAXIMUM_ALLOWED writes; and what is written after a rename lands on the new name.
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    REQUIRE(c.create("before.txt", disp_create, 0, f, 0x02000000) == status::success);
    REQUIRE(c.write(f, 0, "first") == status::success);
    REQUIRE(c.rename(f, "after.txt", false) == status::success);
    REQUIRE(c.write(f, 0, "again") == status::success);
    REQUIRE(c.close(f) == status::success);
    CHECK(c.store.objects["after.txt"] == "again");
    CHECK_FALSE(c.store.objects.contains("before.txt"));
}

TEST_CASE("credits as many as asked, up to the window of 8192 (smbtorture smb2.credits, as Windows and Samba grant)")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    header h;
    c.ask_credits = 4096;
    c.send(cmd::echo, std::string("\x04\0\0\0", 4), h);
    CHECK(h.status == status::success);
    CHECK(h.credits == 4096);
    // The next asks past the window: given what keeps every unused id within 8192.
    c.ask_credits = 8000;
    header h2;
    c.send(cmd::echo, std::string("\x04\0\0\0", 4), h2);
    CHECK(h2.credits > 0);
    CHECK(h2.credits < 8000);
    header h3;
    c.send(cmd::echo, std::string("\x04\0\0\0", 4), h3);
    CHECK(h3.credits == 1);
}

TEST_CASE("each message id is taken once and only from the credits granted, and a large READ pays for its size")
{
    client c;
    c.store.objects["big.bin"] = std::string(200000, 'b');
    c.negotiate({dialect_202, dialect_210});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    // An id skipped within the window is taken later, out of order.
    const uint64_t skipped = c.mid;
    c.mid += 3;
    file_id f;
    REQUIRE(c.create("big.bin", disp_open, 0, f) == status::success);
    const uint64_t fresh = c.mid;
    c.mid = skipped;
    std::string got;
    CHECK(c.read(f, 0, 100, got) == status::success);
    c.mid = fresh;
    // 128 KiB asked for with one credit is refused; with the two it costs, read (MS-SMB2 3.3.5.2.5).
    CHECK(c.read(f, 0, 131072, got) == status::invalid_parameter);
    c.charge = 2;
    CHECK(c.read(f, 0, 131072, got) == status::success);
    CHECK(got.size() == 131072);
    ++c.mid;
    c.charge = 0;
    // The same signed request again ends the connection, and nothing is taken after it.
    c.sent.clear();
    c.conn->take(c.last_request);
    REQUIRE(c.sent.size() == 1);
    CHECK(c.sent[0].empty());
    c.sent.clear();
    c.conn->take(c.request(cmd::echo, std::string("\x04\0\0\0", 4), c.session, 0));
    CHECK(c.sent.empty());

    // A message id far past every credit granted ends the connection too.
    client d;
    d.negotiate({dialect_210});
    REQUIRE(d.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    d.mid = 1000000000000000ull;
    std::string far = d.request(cmd::echo, std::string("\x04\0\0\0", 4), d.session, 0);
    ::socketley::storage::smb::sign(d.dialect, d.signing, d.keys.signing, far);
    d.sent.clear();
    d.conn->take(far);
    REQUIRE(d.sent.size() == 1);
    CHECK(d.sent[0].empty());
}

TEST_CASE("what a session holds is bounded, a CANCEL acts only when signed, a VALIDATE_NEGOTIATE that differs ends it")
{
    client a;
    client b(&a.store);
    for (client* c : {&a, &b})
    {
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    constexpr uint32_t sh = lock_shared | lock_fail_immediately, ex = lock_exclusive | lock_fail_immediately;
    a.store.objects["db.bin"] = std::string(200, 'd');
    a.store.objects["w.bin"] = "w";
    file_id fa, wa, wb;
    REQUIRE(a.create("db.bin", disp_open, 0, fa) == status::success);
    REQUIRE(a.create("w.bin", disp_open, 0, wa) == status::success);
    REQUIRE(b.create("w.bin", disp_open, 0, wb) == status::success);

    // A LOCK of more elements than a client sends is refused; a key holds 4,096 locks and no more.
    std::vector<lock_element> els;
    for (uint64_t i = 0; i < 65; ++i)
        els.push_back({i * 2, 1, sh});
    CHECK(a.lock(fa, els) == status::insufficient_resources);
    for (uint64_t r = 0; r < 64; ++r)
    {
        els.clear();
        for (uint64_t i = 0; i < 64; ++i)
            els.push_back({(r * 64 + i) * 2, 1, sh});
        REQUIRE(a.lock(fa, els) == status::success);
    }
    CHECK(a.lock(fa, {{1000000, 1, sh}}) == status::insufficient_resources);

    // An unsigned CANCEL of b's waiting lock is not taken; the signed one is.
    REQUIRE(a.lock(wa, {{0, 1, ex}}) == status::success);
    header ih;
    REQUIRE(b.lock(wb, {{0, 1, lock_exclusive}}, &ih) == status::pending);
    {
        header h;
        h.command    = static_cast<uint16_t>(cmd::cancel);
        h.flags      = flag_async;
        h.async_id   = ih.async_id;
        h.session_id = b.session;
        std::string m;
        write_header(m, h);
        p16(m, 4);
        p16(m, 0);
        b.sent.clear();
        b.conn->take(m);
    }
    CHECK(b.conn->pending() == 1);
    CHECK(b.sent.empty());
    b.cancel(ih.async_id);
    CHECK(b.conn->pending() == 0);
    // At most 511 requests wait on a connection's channel (Windows' and Samba's 512 asynchronous credits); one more is
    // refused rather than kept.
    for (int i = 0; i < 511; ++i)
        REQUIRE(b.lock(wb, {{0, 1, lock_exclusive}}) == status::pending);
    CHECK(b.lock(wb, {{0, 1, lock_exclusive}}) == status::insufficient_resources);

    // A session opens 16,384 files at most, and trees 1,024.
    file_id x;
    for (size_t i = 2; i < 16384; ++i)
        REQUIRE(a.create("w.bin", disp_open, 0, x) == status::success);
    CHECK(a.create("w.bin", disp_open, 0, x) == status::insufficient_resources);
    REQUIRE(a.close(x) == status::success);
    CHECK(a.create("w.bin", disp_open, 0, x) == status::success);
    for (int i = 1; i < 1024; ++i)
        REQUIRE(a.connect("files") == status::success);
    CHECK(a.connect("files") == status::insufficient_resources);

    // VALIDATE_NEGOTIATE_INFO as the client negotiated is answered; one that differs ends the connection unanswered.
    const auto validate = [](client& c, uint32_t caps)
    {
        std::string in;
        p32(in, caps);
        in += std::string(16, '\x42');
        p16(in, security_signing_enabled);
        p16(in, 1);
        p16(in, dialect_300);
        std::string b;
        p16(b, 57);
        p16(b, 0);
        p32(b, fsctl_validate_negotiate_info);
        b += client::id_bytes(file_id{~uint64_t{0}, ~uint64_t{0}});
        p32(b, 64 + 56);
        p32(b, static_cast<uint32_t>(in.size()));
        p32(b, 0);
        p32(b, 0);
        p32(b, 0);
        p32(b, 24);
        p32(b, 1);
        p32(b, 0);
        std::string m = c.request(cmd::ioctl, b + in, c.session, c.tree);
        ::socketley::storage::smb::sign(c.dialect, c.signing, c.keys.signing, m);
        c.sent.clear();
        c.conn->take(m);
    };
    for (const bool same : {true, false})
    {
        client d;
        d.negotiate({dialect_300});
        REQUIRE(d.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(d.connect("files") == status::success);
        validate(d, same ? cap_large_mtu : 0);
        REQUIRE(d.sent.size() == 1);
        header h;
        if (same)
        {
            REQUIRE(parse_header(d.sent[0].substr(4), h));
            CHECK(h.status == status::success);
        }
        else
        {
            CHECK(d.sent[0].empty());
            d.sent.clear();
            d.conn->take(d.request(cmd::echo, std::string("\x04\0\0\0", 4), d.session, 0));
            CHECK(d.sent.empty());
        }
    }
}

TEST_CASE("a large answer is signed or sealed off the loop, sent only once that is done, and signed right")
{
    for (const uint16_t d : {dialect_210, dialect_311})
    {
        client c;
        c.store.objects["big.bin"] = std::string(600000, 'q');
        std::vector<std::pair<std::function<void()>, std::function<void()>>> queued;
        c.conn->set_offload([&queued](std::function<void()> work, std::function<void()> done)
        {
            queued.emplace_back(std::move(work), std::move(done));
        });
        c.negotiate({d});
        REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c.connect("files") == status::success);
        file_id f;
        REQUIRE(c.create("big.bin", disp_open, 0, f) == status::success);
        // A small READ goes out in line.
        std::string got;
        CHECK(c.read(f, 0, 100, got) == status::success);
        CHECK(queued.empty());
        // A READ of 512 KiB waits for its signature from the offload, and is sent once it is made.
        std::string b;
        p16(b, 49);
        b += '\0';
        b += '\0';
        p32(b, 524288);
        p64(b, 0);
        b += client::id_bytes(f);
        p32(b, 0);
        p32(b, 0);
        p32(b, 0);
        p16(b, 0);
        p16(b, 0);
        b += '\0';
        c.charge = 8;
        std::string m = c.request(cmd::read, b, c.session, c.tree);
        ::socketley::storage::smb::sign(c.dialect, c.signing, c.keys.signing, m);
        c.sent.clear();
        c.conn->take(m);
        CHECK(c.sent.empty());
        CHECK(c.conn->busy() == false);
        REQUIRE(queued.size() == 1);
        queued[0].first();
        queued[0].second();
        REQUIRE(c.sent.size() == 1);
        const std::string answer = c.sent[0].substr(4);
        header h;
        REQUIRE(parse_header(answer, h));
        CHECK(h.status == status::success);
        CHECK(answer.size() == 64 + 16 + 524288);
        CHECK(signature_holds(c.dialect, c.signing, c.keys.signing, answer));
        CHECK(answer.substr(80, 3) == "qqq");
    }
}

TEST_CASE("a sign-in that offered Kerberos first is closed with a mechListMIC, and a wrong one of the client's refused")
{
    client c;
    c.negotiate({dialect_311});
    CHECK(c.sign_in("ann", "a-secret-of-twenty-chars-or-more", true, true) == status::logon_failure);
    c.keys = {};
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more", true) == status::success);
    CHECK(c.server_mic.size() == 16);
    // smbclient offers NTLMSSP alone and sends none, and is answered with none.
    client plain;
    plain.negotiate({dialect_311});
    REQUIRE(plain.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    CHECK(plain.server_mic.empty());
}

TEST_CASE("two connections on one file: share modes kept, a delete under a reader, a write the other reads")
{
    client a;
    client b(&a.store);
    for (client* c : {&a, &b})
    {
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    constexpr uint32_t read = 0x00120089, write = 0x00120116, del = 0x00110080;
    // a reads, sharing reading only: b reads beside it, and may not write or delete.
    file_id ra, rb, x;
    REQUIRE(a.create("readme.txt", disp_open, 0, ra, read, 1) == status::success);
    REQUIRE(b.create("readme.txt", disp_open, 0, rb, read, 7) == status::success);
    CHECK(b.close(rb) == status::success);
    CHECK(b.create("readme.txt", disp_open, 0, x, write, 7) == status::sharing_violation);
    CHECK(b.create("readme.txt", disp_open, 0, x, del, 7) == status::sharing_violation);
    CHECK(b.create("readme.txt", disp_open, 0, x, read, 0) == status::sharing_violation);
    REQUIRE(a.close(ra) == status::success);
    REQUIRE(b.create("readme.txt", disp_open, 0, x, write, 7) == status::success);
    CHECK(b.close(x) == status::success);

    // b writes over the file and closes; a, open all along, reads b's bytes.
    REQUIRE(a.create("readme.txt", disp_open, 0, ra, read, 7) == status::success);
    REQUIRE(b.create("readme.txt", disp_overwrite_if, 0, x, write, 7) == status::success);
    REQUIRE(b.write(x, 0, "b wrote this") == status::success);
    REQUIRE(b.close(x) == status::success);
    std::string got;
    REQUIRE(a.read(ra, 0, 100, got) == status::success);
    CHECK(got == "b wrote this");

    // b deletes it while a has it open: a reads on, and the name is gone.
    REQUIRE(b.create("readme.txt", disp_open, opt_delete_on_close, x, del, 7) == status::success);
    REQUIRE(b.close(x) == status::success);
    CHECK_FALSE(a.store.objects.contains("readme.txt"));
    CHECK(b.create("readme.txt", disp_open, 0, x, read, 7) == status::object_name_not_found);
    REQUIRE(a.read(ra, 0, 100, got) == status::success);
    CHECK(got == "b wrote this");
    CHECK(a.close(ra) == status::success);
}

TEST_CASE("a folder's rename takes everything under it, and is refused onto a folder that is there or over an open")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    c.store.objects["docs/sub/deep.txt"] = "deep";
    c.store.objects["taken/"] = "";
    file_id d;
    REQUIRE(c.create("docs", disp_open, opt_directory, d, 0x00110080) == status::success);
    CHECK(c.rename(d, "taken", false) == status::object_name_collision);
    // Another client has a file under it open: no rename over it, as Windows refuses one; once it closes, there is.
    client other(&c.store);
    other.negotiate({dialect_311});
    REQUIRE(other.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(other.connect("files") == status::success);
    file_id held;
    REQUIRE(other.create("docs\\a.txt", disp_open, 0, held, 0x00120089) == status::success);
    CHECK(c.rename(d, "archiv", false) == status::access_denied);
    CHECK(c.store.objects.contains("docs/a.txt"));
    REQUIRE(other.close(held) == status::success);
    REQUIRE(c.rename(d, "archiv", false) == status::success);
    CHECK(c.close(d) == status::success);
    CHECK(c.store.objects["archiv/a.txt"] == "aaa");
    CHECK(c.store.objects["archiv/sub/deep.txt"] == "deep");
    CHECK(c.store.objects.contains("archiv/"));
    CHECK_FALSE(c.store.objects.contains("docs/a.txt"));
    CHECK_FALSE(c.store.objects.contains("docs/"));
}

TEST_CASE("byte-range locks between two connections: held against reads and writes, refused, waited for, cancelled")
{
    client a;
    client b(&a.store);
    for (client* c : {&a, &b})
    {
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    a.store.objects["db.bin"] = std::string(200, 'd');
    file_id fa, fb;
    REQUIRE(a.create("db.bin", disp_open, 0, fa) == status::success);
    REQUIRE(b.create("db.bin", disp_open, 0, fb) == status::success);
    constexpr uint32_t sh = lock_shared | lock_fail_immediately, ex = lock_exclusive | lock_fail_immediately;

    // a's exclusive lock: b neither reads nor writes inside it, reads beside it, and is refused a lock over it.
    REQUIRE(a.lock(fa, {{0, 10, ex}}) == status::success);
    std::string got;
    CHECK(b.read(fb, 0, 5, got) == status::file_lock_conflict);
    CHECK(b.read(fb, 9, 5, got) == status::file_lock_conflict);
    CHECK(b.read(fb, 10, 5, got) == status::success);
    CHECK(b.write(fb, 5, "x") == status::file_lock_conflict);
    CHECK(b.lock(fb, {{5, 1, sh}}) == status::lock_not_granted);
    CHECK(b.lock(fb, {{20, 5, ex}, {9, 2, ex}}) == status::lock_not_granted);
    // and the first of those two was let go with the second: a takes it.
    CHECK(a.lock(fa, {{20, 5, ex}}) == status::success);
    // a reads and writes its own exclusive range.
    CHECK(a.read(fa, 0, 5, got) == status::success);
    CHECK(a.write(fa, 0, "aa") == status::success);
    // Unlocked as it was locked, and once only.
    CHECK(a.lock(fa, {{0, 10, lock_unlock}}) == status::success);
    CHECK(a.lock(fa, {{0, 10, lock_unlock}}) == status::range_not_locked);
    CHECK(a.lock(fa, {{20, 4, lock_unlock}}) == status::range_not_locked);
    CHECK(b.read(fb, 0, 5, got) == status::success);

    // A shared lock: both read, nobody writes, not even its holder; a second shared lock stacks beside it.
    REQUIRE(a.lock(fa, {{50, 10, sh}}) == status::success);
    CHECK(b.lock(fb, {{55, 10, sh}}) == status::success);
    CHECK(b.read(fb, 50, 10, got) == status::success);
    CHECK(a.write(fa, 52, "a") == status::file_lock_conflict);
    CHECK(b.write(fb, 52, "b") == status::file_lock_conflict);
    CHECK(a.lock(fa, {{50, 1, ex}}) == status::lock_not_granted);

    // What a LOCK may not ask: no kind, several of which one would wait, a range past 2^64.
    CHECK(a.lock(fa, {{0, 1, 0}}) == status::invalid_parameter);
    CHECK(a.lock(fa, {{0, 1, sh}, {5, 1, lock_shared}}) == status::invalid_parameter);
    CHECK(a.lock(fa, {{~uint64_t{0} - 1, 3, ex}}) == status::invalid_lock_range);
    // An unlock before a lock in one request: the request is refused and the unlock stands.
    REQUIRE(a.lock(fa, {{30, 1, ex}}) == status::success);
    CHECK(a.lock(fa, {{30, 1, lock_unlock}, {31, 1, ex}}) == status::invalid_parameter);
    CHECK(b.lock(fb, {{30, 1, ex}}) == status::success);
    CHECK(b.lock(fb, {{30, 1, lock_unlock}}) == status::success);

    // b waits for a range a holds: STATUS_PENDING now, with an async id, and success once a lets it go.
    REQUIRE(a.lock(fa, {{100, 10, ex}}) == status::success);
    header ih;
    REQUIRE(b.lock(fb, {{100, 10, lock_exclusive}}, &ih) == status::pending);
    CHECK((ih.flags & flag_async) != 0);
    CHECK(ih.async_id != 0);
    CHECK(b.conn->pending() == 1);
    b.sent.clear();
    a.store.wake();
    CHECK(b.sent.empty());
    REQUIRE(a.lock(fa, {{100, 10, lock_unlock}}) == status::success);
    a.store.wake();
    REQUIRE(b.sent.size() == 1);
    header fh;
    REQUIRE(parse_header(b.sent[0].substr(4), fh));
    CHECK(fh.status == status::success);
    CHECK((fh.flags & flag_async) != 0);
    CHECK(fh.async_id == ih.async_id);
    CHECK(fh.message_id == ih.message_id);
    CHECK(signature_holds(b.dialect, b.signing, b.keys.signing, b.sent[0].substr(4)));
    CHECK(b.conn->pending() == 0);
    CHECK(a.lock(fa, {{105, 1, sh}}) == status::lock_not_granted);

    // A CANCEL ends a wait with STATUS_CANCELLED, and so does its own open's CLOSE.
    REQUIRE(b.lock(fb, {{120, 10, ex}}) == status::success);
    REQUIRE(a.lock(fa, {{120, 10, lock_exclusive}}, &ih) == status::pending);
    a.sent.clear();
    a.cancel(ih.async_id);
    REQUIRE(a.sent.size() == 1);
    REQUIRE(parse_header(a.sent[0].substr(4), fh));
    CHECK(fh.status == status::cancelled);
    CHECK(fh.async_id == ih.async_id);
    REQUIRE(a.lock(fa, {{120, 10, lock_exclusive}}, &ih) == status::pending);
    file_id fa2;
    REQUIRE(a.create("db.bin", disp_open, 0, fa2) == status::success);
    a.sent.clear();
    std::string cl;
    p16(cl, 24);
    p16(cl, 0);
    p32(cl, 0);
    std::string close_req = a.request(cmd::close, cl + client::id_bytes(fa), a.session, a.tree);
    ::socketley::storage::smb::sign(a.dialect, a.signing, a.keys.signing, close_req);
    a.conn->take(close_req);
    // The CLOSE's answer, and the wait it ended, never granted.
    REQUIRE(a.sent.size() == 2);
    REQUIRE(parse_header(a.sent[0].substr(4), fh));
    CHECK(fh.status == status::range_not_locked);
    CHECK(a.conn->pending() == 0);

    // A client that goes while it holds a lock lets it go: b's wait for it ends in success.
    REQUIRE(b.lock(fb, {{120, 10, lock_unlock}}) == status::success);
    REQUIRE(a.lock(fa2, {{150, 10, ex}}) == status::success);
    REQUIRE(b.lock(fb, {{150, 10, lock_exclusive}}, &ih) == status::pending);
    b.sent.clear();
    a.conn->closing();
    a.conn.reset();
    a.store.wake();
    REQUIRE(b.sent.size() == 1);
    REQUIRE(parse_header(b.sent[0].substr(4), fh));
    CHECK(fh.status == status::success);
    CHECK(b.close(fb) == status::success);
    CHECK(a.store.handles->ranges_of("db.bin").empty());
}

TEST_CASE("two opens of one file read each other's writes before either is committed, and an overwrite empties both")
{
    client a;
    a.negotiate({dialect_311});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(a.connect("files") == status::success);
    a.store.objects["w.bin"] = "";
    file_id x, y, z;
    REQUIRE(a.create("w.bin", disp_open, 0, x) == status::success);
    REQUIRE(a.create("w.bin", disp_open, 0, y) == status::success);
    REQUIRE(a.write(x, 0, "written by x") == status::success);
    std::string got;
    REQUIRE(a.read(y, 0, 100, got) == status::success);
    CHECK(got == "written by x");
    CHECK(a.store.objects["w.bin"].empty());
    REQUIRE(a.write(y, 8, "Y") == status::success);
    REQUIRE(a.read(x, 0, 100, got) == status::success);
    CHECK(got == "written Yy x");
    // A third open that overwrites empties the file for the other two.
    REQUIRE(a.create("w.bin", disp_overwrite, 0, z) == status::success);
    CHECK(a.read(x, 0, 100, got) == status::end_of_file);
    REQUIRE(a.write(z, 0, "z") == status::success);
    for (const file_id& f : {x, y, z})
        CHECK(a.close(f) == status::success);
    CHECK(a.store.objects["w.bin"] == "z");
}

TEST_CASE("a CREATE finds its lease's other opens by the key, not by every open: its cost stays flat as opens grow")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    constexpr uint32_t R = 1;
    header h;
    // The same key twice on its file: both are the lease's, and the index lets each go with its close.
    const std::string key(16, '\x31');
    std::string body = c.create_leased("readme.txt", disp_open, h, 0, key, R);
    REQUIRE(h.status == status::success);
    const file_id f1{g64(body, 64), g64(body, 72)};
    body = c.create_leased("readme.txt", disp_open, h, 0, key, R);
    REQUIRE(h.status == status::success);
    const file_id f2{g64(body, 64), g64(body, 72)};
    CHECK(c.conn->leased_keys() == 1);
    REQUIRE(c.close(f1) == status::success);
    CHECK(c.conn->leased_keys() == 1);
    REQUIRE(c.close(f2) == status::success);
    CHECK(c.conn->leased_keys() == 0);
    // 15,000 leased opens, each a file of its own made by its CREATE and kept open (mdtest's and an unpack's pattern
    // over a client that caches handles): the last thousand CREATEs cost about what the first thousand did (a look at
    // every open per CREATE made them 15 times dearer).
    using clock = std::chrono::steady_clock;
    const auto batch = [&c, &h](int from)
    {
        const auto t = clock::now();
        for (int i = from; i < from + 1000; ++i)
        {
            std::string k(16, '\0');
            std::memcpy(k.data(), &i, sizeof i);
            c.create_leased("f" + std::to_string(i) + ".txt", disp_overwrite_if, h, 0, k, R);
            REQUIRE(h.status == status::success);
        }
        return std::chrono::duration<double>(clock::now() - t).count();
    };
    const double first = batch(0);
    for (int from = 1000; from < 14000; from += 1000)
        batch(from);
    const double last = batch(14000);
    CHECK(c.conn->opens() == 15000);
    CHECK(c.conn->leased_keys() == 15000);
    INFO("first thousand " << first << " s, last thousand " << last << " s");
    CHECK(last < first * 4);
    // A LOGOFF lets them all go, and their keys with them.
    header lh;
    std::string lb;
    p16(lb, 4);
    p16(lb, 0);
    c.send(cmd::logoff, lb, lh);
    CHECK(c.conn->leased_keys() == 0);
}

TEST_CASE("a named stream has a lease of its own beside its file's, broken by another client's open of the stream "
          "and not of the file (smbtorture smb2.lease.request, smb2.oplock.stream1)")
{
    client a;
    client b(&a.store);
    for (client* c : {&a, &b})
    {
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    const std::string kf(16, '\x31'), ks(16, '\x32'), kb(16, '\x33');
    constexpr uint32_t R = 1, H = 2, W = 4;
    header h;
    // The stream made and closed first, as smbtorture does: a stream's bytes are the store's from its close.
    std::string body = a.create_leased("readme.txt:s1", disp_create, h, 0);
    REQUIRE(h.status == status::success);
    REQUIRE(a.close({g64(body, 64), g64(body, 72)}) == status::success);
    body = a.create_leased("readme.txt", disp_open, h, 0, kf, R | H | W);
    REQUIRE(h.status == status::success);
    REQUIRE(client::lease_of(body) == (R | H | W));
    // The stream, under a key of its own, is granted all it asks with the file's lease held: nothing of it broken
    // (what a's connection is sent after its own CREATE's answer).
    body = a.create_leased("readme.txt:s1", disp_open, h, 0, ks, R | H | W);
    REQUIRE(h.status == status::success);
    CHECK(client::lease_of(body) == (R | H | W));
    const file_id fs1{g64(body, 64), g64(body, 72)};
    a.sent.clear();
    a.store.wake();
    CHECK(a.sent.empty());
    // Another client's open of the stream breaks the stream's lease, the file's not; it does not wait for that.
    body = b.create_leased("readme.txt:s1", disp_open, h, 0, kb, R | H);
    REQUIRE(h.status == status::success);
    CHECK(client::lease_of(body) == (R | H));
    a.store.wake();
    REQUIRE(a.sent.size() == 1);
    const std::string nb = a.sent[0].substr(4 + header_size);
    CHECK(nb.substr(8, 16) == ks);
    CHECK(g32(nb, 24) == (R | H | W));
    CHECK(g32(nb, 28) == (R | H));
    CHECK(a.ack_lease(ks, R | H) == status::success);
    CHECK(a.close(fs1) == status::success);
}

TEST_CASE("leases and oplocks: granted, broken for another client, the other's CREATE waits for the acknowledgment")
{
    client a;
    client b(&a.store);
    for (client* c : {&a, &b})
    {
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    const std::string key1(16, '\x11'), key2(16, '\x22');
    constexpr uint32_t R = 1, H = 2, W = 4;
    header h;
    // Alone, a client is granted the whole lease it asks for.
    std::string body = a.create_leased("readme.txt", disp_open, h, 0, key1, R | H | W);
    REQUIRE(h.status == status::success);
    CHECK(static_cast<uint8_t>(body[2]) == oplock_lease);
    CHECK(client::lease_of(body) == (R | H | W));
    const file_id fa{g64(body, 64), g64(body, 72)};
    // A lease key is one file's (MS-SMB2 3.3.5.9.8).
    a.create_leased("docs\\a.txt", disp_open, h, 0, key1, R);
    CHECK(h.status == status::invalid_parameter);

    // Another client's open: a's lease loses W, with an acknowledgment asked, and b waits for it.
    a.sent.clear();
    body = b.create_leased("readme.txt", disp_open, h, 0, key2, R | H);
    REQUIRE(h.status == status::pending);
    const uint64_t waited = h.async_id;
    a.store.wake();
    REQUIRE(a.sent.size() == 1);
    header bh;
    REQUIRE(parse_header(a.sent[0].substr(4), bh));
    CHECK(bh.command == static_cast<uint16_t>(cmd::oplock_break));
    CHECK(bh.message_id == ~uint64_t{0});
    CHECK(bh.session_id == 0);
    CHECK(bh.tree_id == 0);
    const std::string nb = a.sent[0].substr(4 + header_size);
    CHECK(g16(nb, 0) == 44);
    CHECK(g32(nb, 4) == lease_break_ack_required);
    CHECK(nb.substr(8, 16) == key1);
    CHECK(g32(nb, 24) == (R | H | W));
    CHECK(g32(nb, 28) == (R | H));
    // An acknowledgment of more than the break leaves is refused; the right one is had, and b's open goes on.
    CHECK(a.ack_lease(key1, R | H | W) == status::request_not_accepted);
    b.sent.clear();
    REQUIRE(a.ack_lease(key1, R | H) == status::success);
    CHECK(a.ack_lease(key1, R | H) == status::unsuccessful);
    a.store.wake();
    REQUIRE(b.sent.size() == 1);
    REQUIRE(parse_header(b.sent[0].substr(4), bh));
    CHECK(bh.status == status::success);
    CHECK(bh.async_id == waited);
    const std::string fbody = b.sent[0].substr(4 + header_size);
    CHECK(client::lease_of(fbody) == (R | H));
    const file_id fb{g64(fbody, 64), g64(fbody, 72)};

    // A write through b breaks a's lease to none (MS-FSA 2.1.4.12, MS-SMB2 3.3.1.4), nothing waiting for it.
    a.sent.clear();
    REQUIRE(b.write(fb, 0, "b writes") == status::success);
    a.store.wake();
    REQUIRE(a.sent.size() == 1);
    CHECK(g32(a.sent[0].substr(4 + header_size), 28) == 0);
    CHECK(a.ack_lease(key1, 0) == status::success);
    CHECK(a.close(fa) == status::success);
    CHECK(b.close(fb) == status::success);

    // A batch oplock, another client's open: broken to level II, the open waiting for the acknowledgment.
    body = a.create_leased("docs\\a.txt", disp_open, h, oplock_batch);
    REQUIRE(h.status == status::success);
    CHECK(static_cast<uint8_t>(body[2]) == oplock_batch);
    const file_id oa{g64(body, 64), g64(body, 72)};
    a.sent.clear();
    b.create_leased("docs\\a.txt", disp_open, h, oplock_none);
    REQUIRE(h.status == status::pending);
    a.store.wake();
    REQUIRE(a.sent.size() == 1);
    REQUIRE(parse_header(a.sent[0].substr(4), bh));
    CHECK(bh.session_id == a.session);
    CHECK(bh.tree_id == 0);
    const std::string ob = a.sent[0].substr(4 + header_size);
    CHECK(g16(ob, 0) == 24);
    CHECK(static_cast<uint8_t>(ob[2]) == oplock_level2);
    CHECK(g64(ob, 8) == oa.persistent);
    // A batch oplock may not be acknowledged as a lease, nor as batch (MS-SMB2 3.3.5.22.1).
    b.sent.clear();
    REQUIRE(a.ack_oplock(oa, oplock_level2) == status::success);
    CHECK(a.ack_oplock(oa, oplock_level2) == status::invalid_device_state);
    a.store.wake();
    REQUIRE(b.sent.size() == 1);
    REQUIRE(parse_header(b.sent[0].substr(4), bh));
    CHECK(bh.status == status::success);
    CHECK(a.close(oa) == status::success);

    // A holder that goes while its break is under way: its lease goes with it, and the CREATE that waited goes on.
    body = a.create_leased("readme.txt", disp_open, h, 0, key1, R | H | W);
    REQUIRE(h.status == status::success);
    CHECK(client::lease_of(body) == (R | H | W));
    client c(&a.store);
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    c.create_leased("readme.txt", disp_open, h, oplock_none);
    REQUIRE(h.status == status::pending);
    a.store.wake();
    c.sent.clear();
    a.conn->closing();
    a.conn.reset();
    a.store.wake();
    REQUIRE(c.sent.size() == 1);
    REQUIRE(parse_header(c.sent[0].substr(4), bh));
    CHECK(bh.status == status::success);
    CHECK(a.store.handles->leases_of("readme.txt").empty());
}

TEST_CASE("a file is not committed as quiet while a write of it is unanswered, and is a second after the answer")
{
    client a;
    a.negotiate({dialect_311});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(a.connect("files") == status::success);
    a.store.objects["q.bin"] = "";
    file_id x;
    REQUIRE(a.create("q.bin", disp_open, 0, x) == status::success);
    a.store.hold_writes = true;
    a.write_unanswered(x, 0, "slow");
    CHECK(a.sent.empty());
    // Three seconds with the write held up, as a disk throttling dirty pages holds one: the file is not quiet.
    a.now_ft += 30000000;
    a.conn->tick();
    CHECK(a.store.commits == 0);
    a.store.release_writes();
    REQUIRE(a.sent.size() == 1);
    // Half a second after the answer it is not quiet yet; a second and a half after, it is committed.
    a.now_ft += 5000000;
    a.conn->tick();
    CHECK(a.store.commits == 0);
    a.now_ft += 10000000;
    a.conn->tick();
    CHECK(a.store.commits == 1);
    CHECK(a.store.objects["q.bin"] == "slow");
    CHECK(a.close(x) == status::success);
}

TEST_CASE("server-side copy: a resume key names the source, COPYCHUNK_WRITE copies its chunks, past the bounds the client is told them")
{
    client a;
    a.negotiate({dialect_311});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(a.connect("files") == status::success);
    a.store.objects["src.bin"] = "0123456789abcdefghijklmnopqrstuvwxyz";
    a.store.objects["dst.bin"] = "";
    file_id s, d;
    REQUIRE(a.create("src.bin", disp_open, 0, s) == status::success);
    REQUIRE(a.create("dst.bin", disp_open, 0, d) == status::success);
    const auto ioctl = [&a](uint32_t ctl, const file_id& id, const std::string& in, uint32_t max_out, header& h)
    {
        std::string b;
        p16(b, 57);
        p16(b, 0);
        p32(b, ctl);
        b += client::id_bytes(id);
        p32(b, 64 + 56);
        p32(b, static_cast<uint32_t>(in.size()));
        p32(b, 0);
        p32(b, 0);
        p32(b, 0);
        p32(b, max_out);
        p32(b, 1);
        p32(b, 0);
        const std::string body = a.send(cmd::ioctl, b + in, h);
        return body.size() >= 48 ? body.substr(48, g32(body, 36)) : std::string{};
    };
    header h;
    const std::string key = ioctl(fsctl_srv_request_resume_key, s, {}, 32, h);
    REQUIRE(h.status == status::success);
    REQUIRE(key.size() >= 28);
    const auto copy = [&](uint32_t ctl, const std::vector<std::array<uint64_t, 3>>& chunks, header& hh)
    {
        std::string in = key.substr(0, 24);
        p32(in, static_cast<uint32_t>(chunks.size()));
        p32(in, 0);
        for (const auto& c : chunks)
        {
            p64(in, c[0]);
            p64(in, c[1]);
            p32(in, static_cast<uint32_t>(c[2]));
            p32(in, 0);
        }
        return ioctl(ctl, d, in, 12, hh);
    };
    // Three chunks, one of them past where the target ended: the target grows to hold it.
    std::string out = copy(fsctl_srv_copychunk_write, {{{0, 0, 10}}, {{26, 10, 10}}, {{10, 30, 6}}}, h);
    REQUIRE(h.status == status::success);
    REQUIRE(out.size() == 12);
    CHECK(g32(out, 0) == 3);
    CHECK(g32(out, 8) == 26);
    std::string got;
    REQUIRE(a.read(d, 0, 100, got) == status::success);
    CHECK(got == std::string("0123456789qrstuvwxyz") + std::string(10, '\0') + "abcdef");
    // A chunk past the source's end, and one over the bounds, which the answer then names: 256 chunks, 1 MiB, 16 MiB.
    out = copy(fsctl_srv_copychunk_write, {{{30, 0, 10}}}, h);
    CHECK(h.status == status::invalid_view_size);
    REQUIRE(out.size() == 12);
    CHECK(g32(out, 0) == 0);
    // Past the end at the second chunk: the first is written, and the answer says so (smbtorture
    // copy_chunk_src_exceed_multi).
    out = copy(fsctl_srv_copychunk_write, {{{0, 40, 4}}, {{30, 44, 10}}}, h);
    CHECK(h.status == status::invalid_view_size);
    REQUIRE(out.size() == 12);
    CHECK(g32(out, 0) == 1);
    CHECK(g32(out, 8) == 4);
    // A chunk of nothing is no chunk: INVALID_PARAMETER with the bounds (copy_chunk_zero_length).
    out = copy(fsctl_srv_copychunk_write, {{{0, 0, 0}}}, h);
    CHECK(h.status == status::invalid_parameter);
    REQUIRE(out.size() == 12);
    CHECK(g32(out, 0) == 256);
    out = copy(fsctl_srv_copychunk_write, {{{0, 0, (1u << 20) + 1}}}, h);
    CHECK(h.status == status::invalid_parameter);
    REQUIRE(out.size() == 12);
    CHECK(g32(out, 0) == 256);
    CHECK(g32(out, 4) == 1u << 20);
    CHECK(g32(out, 8) == 16u << 20);
    // A key no open has is no source.
    std::string bad(24, 'x');
    p32(bad, 1);
    p32(bad, 0);
    p64(bad, 0);
    p64(bad, 0);
    p32(bad, 4);
    p32(bad, 0);
    ioctl(fsctl_srv_copychunk_write, d, bad, 12, h);
    CHECK(h.status == status::object_name_not_found);
    // A target whose data its open may not write (attribute rights alone) takes no copy (copy_chunk_bad_access).
    {
        file_id dl;
        REQUIRE(a.create("dst.bin", disp_open, 0, dl, 0x00120089 | 0x00000100 | 0x00000010) == status::success);
        std::string in = key.substr(0, 24);
        p32(in, 1);
        p32(in, 0);
        p64(in, 0);
        p64(in, 0);
        p32(in, 4);
        p32(in, 0);
        ioctl(fsctl_srv_copychunk_write, dl, in, 12, h);
        CHECK(h.status == status::access_denied);
        REQUIRE(a.close(dl) == status::success);
    }
    // SRV_COPYCHUNK also reads its target: FILE_READ_DATA there, FILE_EXECUTE not standing for it.
    {
        file_id dr;
        REQUIRE(a.create("dst.bin", disp_open, 0, dr, 0x001F01FF & ~0x00000001u) == status::success);
        std::string in = key.substr(0, 24);
        p32(in, 1);
        p32(in, 0);
        p64(in, 0);
        p64(in, 0);
        p32(in, 4);
        p32(in, 0);
        ioctl(fsctl_srv_copychunk, dr, in, 12, h);
        CHECK(h.status == status::access_denied);
        REQUIRE(a.close(dr) == status::success);
    }
    for (const file_id& f : {s, d})
        CHECK(a.close(f) == status::success);
    CHECK(a.store.objects["dst.bin"].substr(0, 10) == "0123456789");
}

TEST_CASE("NETWORK_INTERFACE_INFO names the bound address, loopback too, and every other one for a listener on all")
{
    using socketley::storage::smb::network_interface_info;
    // An entry is 152 bytes: Next, IfIndex, Capability, Reserved, LinkSpeed (24), then a 128-byte SOCKADDR_STORAGE.
    const auto ipv4_at = [](const std::string& list, size_t i)
    {
        const std::string_view e = std::string_view(list).substr(i * 152 + 24, 8);
        return std::to_string(static_cast<uint8_t>(e[4])) + "." + std::to_string(static_cast<uint8_t>(e[5])) + "." +
               std::to_string(static_cast<uint8_t>(e[6])) + "." + std::to_string(static_cast<uint8_t>(e[7]));
    };
    // Named, as --smb 127.0.0.1:445 names it: that address alone, though it is loopback's.
    const std::string lo = network_interface_info("127.0.0.1");
    REQUIRE(lo.size() == 152);
    CHECK(lo[24] == 2);
    CHECK(ipv4_at(lo, 0) == "127.0.0.1");
    CHECK(std::string_view(lo).substr(0, 4) == std::string_view("\0\0\0\0", 4));
    // On all addresses (0.0.0.0, the default): every address but loopback's, each entry but the last pointing on.
    for (const char* any : {"0.0.0.0", "", "::"})
    {
        const std::string all = network_interface_info(any);
        CHECK(all.size() % 152 == 0);
        for (size_t i = 0; i < all.size() / 152; ++i)
        {
            CHECK(static_cast<uint8_t>(all[i * 152]) == (i + 1 < all.size() / 152 ? 152 : 0));
            if (all[i * 152 + 24] == 2)
                CHECK(ipv4_at(all, i).rfind("127.", 0) != 0);
        }
    }
    CHECK(network_interface_info("203.0.113.77").empty());
}

namespace
{

// One create context: Next (0 for the last), its name, its data, each at its 8-byte place.
std::string ctx_entry(const std::string& name, const std::string& data, bool last)
{
    const size_t data_off = (16 + name.size() + 7) & ~size_t{7};
    const size_t total = data_off + data.size();
    const size_t next = last ? 0 : (total + 7) & ~size_t{7};
    std::string e;
    p32(e, static_cast<uint32_t>(next));
    p16(e, 16);
    p16(e, static_cast<uint16_t>(name.size()));
    p16(e, 0);
    p16(e, static_cast<uint16_t>(data.empty() ? 0 : data_off));
    p32(e, static_cast<uint32_t>(data.size()));
    e += name;
    e.resize(data_off, '\0');
    e += data;
    if (!last)
        e.resize(next, '\0');
    return e;
}

// A v2 RqLs (52 bytes): its key, the state asked, a ParentLeaseKey where `parent` is given.
std::string lease_v2(const std::string& key, uint32_t state, const std::string& parent = {})
{
    std::string d = key;
    p32(d, state);
    p32(d, parent.empty() ? 0 : lease_flag_parent_key);
    p64(d, 0);
    d += parent.empty() ? std::string(16, '\0') : parent;
    p16(d, 0);
    p16(d, 0);
    return d;
}

// A CREATE with the create contexts `ctxs`; its header in `h`, the body back.
std::string create_with(client& c, const std::string& name, uint32_t disposition, uint32_t options, uint8_t oplock,
                        const std::string& ctxs, header& h, uint32_t access = 0x0012019f)
{
    const std::string n = u16(name);
    std::string b;
    p16(b, 57);
    b += '\0';
    b += static_cast<char>(oplock);
    p32(b, 2);
    p64(b, 0);
    p64(b, 0);
    p32(b, access);
    p32(b, 0);
    p32(b, 7);
    p32(b, disposition);
    p32(b, options);
    p16(b, 64 + 56);
    p16(b, static_cast<uint16_t>(n.size()));
    std::string tail = n;
    while ((56 + tail.size()) % 8)
        tail += '\0';
    p32(b, ctxs.empty() ? 0 : static_cast<uint32_t>(64 + 56 + tail.size()));
    p32(b, static_cast<uint32_t>(ctxs.size()));
    return c.send(cmd::create, b + tail + ctxs, h);
}

// The lease breaks a connection was told: each its key and the state it goes to.
std::vector<std::pair<std::string, uint32_t>> breaks_in(const std::vector<std::string>& sent)
{
    std::vector<std::pair<std::string, uint32_t>> out;
    for (const std::string& f : sent)
    {
        header bh;
        if (f.size() < 4 + header_size || !parse_header(f.substr(4), bh) ||
            bh.command != static_cast<uint16_t>(cmd::oplock_break))
            continue;
        const std::string nb = f.substr(4 + header_size);
        if (nb.size() >= 32 && g16(nb, 0) == 44)
            out.emplace_back(nb.substr(8, 16), g32(nb, 28));
    }
    return out;
}

void signed_in(client& c, const std::string& share, bool posix = false)
{
    c.negotiate({dialect_311}, posix);
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect(share) == status::success);
}

// A pipe's transceive: the DCE/RPC fragment in, the answer's.
std::string transceive(client& c, const file_id& id, const std::string& in, header& h)
{
    std::string b;
    p16(b, 57);
    p16(b, 0);
    p32(b, fsctl_pipe_transceive);
    b += client::id_bytes(id);
    p32(b, 64 + 56);
    p32(b, static_cast<uint32_t>(in.size()));
    p32(b, 0);
    p32(b, 0);
    p32(b, 0);
    p32(b, 65536);
    p32(b, 1);
    p32(b, 0);
    const std::string body = c.send(cmd::ioctl, b + in, h);
    return body.size() >= 48 ? body.substr(48, g32(body, 36)) : std::string{};
}

// A BIND to lsarpc 0.0 under NDR.
std::string rpc_bind_lsa()
{
    std::string b;
    p16(b, 4280);
    p16(b, 4280);
    p32(b, 0);
    b += std::string("\x01\0\0\0", 4);
    p16(b, 0);
    b += std::string("\x01\0", 2);
    b += std::string("\x78\x57\x34\x12\x34\x12\xcd\xab\xef\x00\x01\x23\x45\x67\x89\xab", 16);
    p32(b, 0);
    b += std::string("\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60", 16);
    p32(b, 2);
    return rpc_pdu(11, b);
}

}   // namespace

TEST_CASE("directory leases: a folder's v2 lease granted; another client's change in it breaks it, its own under ParentLeaseKey does not")
{
    client a;
    client b(&a.store);
    signed_in(a, "files");
    signed_in(b, "files");
    constexpr uint32_t R = 1, H = 2;
    const std::string dir_key(16, '\x31'), file_key(16, '\x32');
    header h;
    std::string body = create_with(a, "docs", disp_open, opt_directory, oplock_lease,
                                   ctx_entry("RqLs", lease_v2(dir_key, R | H), true), h);
    REQUIRE(h.status == status::success);
    CHECK(client::lease_of(body) == (R | H));
    // a's own new file in the folder, under its lease of the folder: committed, and a's folder lease stays.
    body = create_with(a, "docs\\mine.txt", disp_create, 0, oplock_lease,
                       ctx_entry("RqLs", lease_v2(file_key, R | H, dir_key), true), h);
    REQUIRE(h.status == status::success);
    const file_id mine{g64(body, 64), g64(body, 72)};
    a.sent.clear();
    REQUIRE(a.close(mine) == status::success);
    a.store.wake();
    for (const auto& [k, to] : breaks_in(a.sent))
        CHECK_MESSAGE(k != dir_key, "a's own change broke its folder lease to ", to);
    // Another client's new file there: a's folder lease is broken to none, as Windows breaks it (smb2.dirlease).
    file_id theirs;
    REQUIRE(b.create("docs\\theirs.txt", disp_create, 0, theirs) == status::success);
    a.sent.clear();
    REQUIRE(b.close(theirs) == status::success);
    a.store.wake();
    bool broken = false;
    for (const auto& [k, to] : breaks_in(a.sent))
        if (k == dir_key)
        {
            broken = true;
            CHECK(to == 0);
        }
    CHECK(broken);
}

TEST_CASE("lsarpc: LookupNames3 resolves the names it knows, LookupSids3 needs no policy handle")
{
    client c;
    signed_in(c, "IPC$");
    file_id pipe;
    REQUIRE(c.create("lsarpc", disp_open, 0, pipe) == status::success);
    header h;
    const std::string ack = transceive(c, pipe, rpc_bind_lsa(), h);
    REQUIRE(h.status == status::success);
    REQUIRE(ack.size() > 3);
    CHECK(static_cast<uint8_t>(ack[2]) == 12);
    // LookupNames3: a handle, two names (one known, one not), an empty TranslatedSids, level, count, options, revision.
    std::string stub(20, '\0');
    const std::vector<std::string> names{"Everyone", "nobody-at-all"};
    p32(stub, 2);
    p32(stub, 2);
    for (size_t i = 0; i < names.size(); ++i)
    {
        p16(stub, static_cast<uint16_t>(2 * names[i].size()));
        p16(stub, static_cast<uint16_t>(2 * names[i].size()));
        p32(stub, 0x20000 + 4 * static_cast<uint32_t>(i));
    }
    for (const std::string& nm : names)
    {
        p32(stub, static_cast<uint32_t>(nm.size()));
        p32(stub, 0);
        p32(stub, static_cast<uint32_t>(nm.size()));
        stub += u16(nm);
        while (stub.size() % 4)
            stub += '\0';
    }
    p32(stub, 0);
    p32(stub, 0);
    p16(stub, 1);
    p16(stub, 0);
    p32(stub, 0);
    p32(stub, 0);
    p32(stub, 2);
    std::string answer = transceive(c, pipe, rpc_request(68, stub), h);
    REQUIRE(answer.size() >= 32);
    CHECK(static_cast<uint8_t>(answer[2]) == 2);   // a RESPONSE, no FAULT
    CHECK(g32(answer, answer.size() - 8) == 1);    // mapped
    CHECK(g32(answer, answer.size() - 4) == 0x00000107u);   // STATUS_SOME_NOT_MAPPED
    CHECK(answer.find(std::string("\x01\x01\0\0\0\0\0\x01\0\0\0\0", 12)) != std::string::npos);   // S-1-1-0
    // LookupSids3 of S-1-1-0, its SidEnumBuffer first, no handle.
    std::string sids;
    p32(sids, 1);
    p32(sids, 0x20000);
    p32(sids, 1);
    p32(sids, 0x20004);
    p32(sids, 1);
    sids += std::string("\x01\x01\0\0\0\0\0\x01\0\0\0\0", 12);
    p32(sids, 0);
    p32(sids, 0);
    p16(sids, 1);
    p16(sids, 0);
    p32(sids, 0);
    p32(sids, 0);
    p32(sids, 2);
    answer = transceive(c, pipe, rpc_request(76, sids), h);
    REQUIRE(answer.size() >= 32);
    CHECK(static_cast<uint8_t>(answer[2]) == 2);
    CHECK(g32(answer, answer.size() - 4) == 0u);
    CHECK(answer.find(u16("Everyone")) != std::string::npos);
}

TEST_CASE("QUERY_QUOTA_INFO: the user's entry from the share's space, then the end")
{
    client c;
    signed_in(c, "files");
    file_id f;
    REQUIRE(c.create("readme.txt", disp_open, 0, f) == status::success);
    std::string out;
    REQUIRE(c.query_info(f, info_quota, 0, out) == status::success);
    REQUIRE(out.size() >= 40 + 12);
    CHECK(g32(out, 0) == 0);
    const uint32_t sid_len = g32(out, 4);
    CHECK(out.size() == 40 + sid_len);
    CHECK(g64(out, 16) == c.store.total - c.store.free);   // used
    CHECK(g64(out, 24) == c.store.total);                  // threshold
    CHECK(g64(out, 32) == c.store.total);                  // limit
    CHECK(c.query_info(f, info_quota, 0, out) == status::no_more_entries);
}

TEST_CASE("SMB3 POSIX: negotiated, a name as written, POSIX info with the mode and the owner's Unix SID")
{
    client c;
    signed_in(c, "files", true);
    std::string mode;
    p32(mode, 0644);
    header h;
    // A ':' is a name's own under the POSIX context, where a Windows path takes it for a stream.
    const std::string body = create_with(c, "x:y.txt", disp_create, 0, 0, ctx_entry(std::string(posix_guid), mode, true), h);
    REQUIRE(h.status == status::success);
    const file_id f{g64(body, 64), g64(body, 72)};
    std::string info;
    REQUIRE(c.query_info(f, info_file, fi_posix, info) == status::success);
    // The four times, EndOfFile, AllocationSize, attributes, inode, device, a zero; then links, reparse tag, mode, SIDs.
    REQUIRE(info.size() >= 80 + 16);
    CHECK(g32(info, 68) == 1);
    CHECK((g32(info, 76) & 0777) == 0644u);
    // The owner: S-1-22-1-1000.
    CHECK(info.substr(80, 16) == std::string("\x01\x02\0\0\0\0\0\x16\x01\0\0\0\xe8\x03\0\0", 16));
    REQUIRE(c.close(f) == status::success);
    CHECK(c.store.objects.contains("x:y.txt"));
    // Without the context the same kind of name is a stream of a file, never a key of its own.
    file_id g;
    if (c.create("u:v.txt", disp_create, 0, g) == status::success)
        c.close(g);
    CHECK_FALSE(c.store.objects.contains("u:v.txt"));
}

TEST_CASE("a session ID carries its shard in its top byte, random bits beside it, and is another for every sign-in")
{
    socketley::fs::test::memory_backing store;
    store.hashes["ann"] = ntlm::nt_hash("a-secret-of-twenty-chars-or-more");
    const auto session_of = [&store](uint8_t shard)
    {
        client c(&store);
        c.cfg.shard = shard;
        c.conn = std::make_unique<connection>(c.cfg, c.store, "127.0.0.1:1234",
                                              [&c](std::string f) { c.sent.push_back(std::move(f)); },
                                              [&c] { return c.now_ft; });
        c.negotiate({dialect_311});
        REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        return c.session;
    };
    const uint64_t a = session_of(3), b = session_of(3), z = session_of(0);
    CHECK(shard_of_session(a) == 3);
    CHECK(shard_of_session(b) == 3);
    CHECK(shard_of_session(z) == 0);
    // Two connections' first sessions are not the same (no counter from 1 a stranger could guess).
    CHECK(a != b);
    CHECK((a & 0x00FFFFFFFFFF0000ull) != (b & 0x00FFFFFFFFFF0000ull));
    CHECK(a != 0);
    CHECK(z != 0);
    CHECK(a != ~uint64_t{0});
}

TEST_CASE("a file overwritten keeps its old version until its close; a file made is there, empty, at once")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id id;
    REQUIRE(c.create("readme.txt", disp_overwrite_if, opt_non_directory, id) == status::success);
    // Not emptied in the store: S3 and a versioned bucket see one change, the close's.
    CHECK(c.store.objects["readme.txt"] == "hello from the store");
    CHECK(c.write(id, 0, "new") == status::success);
    REQUIRE(c.close(id) == status::success);
    CHECK(c.store.objects["readme.txt"] == "new");
    // A file made is in the store at its CREATE, empty.
    REQUIRE(c.create("fresh.txt", disp_overwrite_if, opt_non_directory, id) == status::success);
    CHECK(c.store.objects.count("fresh.txt") == 1);
    CHECK(c.store.objects["fresh.txt"].empty());
    REQUIRE(c.close(id) == status::success);
}

TEST_CASE("a read-only file is not deleted: opened to be (delete on close) or marked so, STATUS_CANNOT_DELETE")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    // FileBasicInformation: four times left as they are (0), then the attributes.
    const auto set_attributes = [&c](const file_id& id, uint32_t attributes)
    {
        std::string info(32, '\0');
        p32(info, attributes);
        p32(info, 0);
        std::string b;
        p16(b, 33);
        b += static_cast<char>(info_file);
        b += static_cast<char>(fi_basic);
        p32(b, static_cast<uint32_t>(info.size()));
        p16(b, 64 + 32);
        p16(b, 0);
        p32(b, 0);
        b += client::id_bytes(id);
        header h;
        c.send(cmd::set_info, b + info, h);
        return h.status;
    };
    file_id f;
    REQUIRE(c.create("kept.txt", disp_overwrite_if, 0, f) == status::success);
    REQUIRE(c.write(f, 0, "keep me") == status::success);
    REQUIRE(set_attributes(f, attr_readonly | attr_archive) == status::success);
    REQUIRE(c.close(f) == status::success);
    file_id g;
    CHECK(c.create("kept.txt", disp_open, opt_delete_on_close, g, 0x00010000) == status::cannot_delete);
    REQUIRE(c.create("kept.txt", disp_open, 0, g, 0x00010000 | 0x00000100) == status::success);
    CHECK(c.set_delete(g) == status::cannot_delete);
    REQUIRE(c.close(g) == status::success);
    CHECK(c.store.objects.count("kept.txt") == 1);
    // Writable again, it goes.
    REQUIRE(c.create("kept.txt", disp_open, 0, g, 0x00010000 | 0x00000100) == status::success);
    REQUIRE(set_attributes(g, attr_archive) == status::success);
    CHECK(c.set_delete(g) == status::success);
    REQUIRE(c.close(g) == status::success);
    CHECK(c.store.objects.count("kept.txt") == 0);
}

TEST_CASE("READ needs FILE_READ_DATA or FILE_EXECUTE of the open, WRITE FILE_WRITE_DATA or FILE_APPEND_DATA")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    const auto opened = [&c](uint32_t access)
    {
        file_id id;
        REQUIRE(c.create("readme.txt", disp_open, 0, id, access) == status::success);
        return id;
    };
    std::string got;
    // FILE_READ_ATTRIBUTES alone (smbtorture smb2.read.access): no bytes.
    file_id a = opened(0x00000080);
    CHECK(c.read(a, 0, 5, got) == status::access_denied);
    REQUIRE(c.close(a) == status::success);
    // FILE_EXECUTE reads, as FILE_READ_DATA does.
    file_id x = opened(0x00000080 | 0x00000020);
    CHECK(c.read(x, 0, 2, got) == status::success);
    REQUIRE(c.close(x) == status::success);
    // FILE_WRITE_ATTRIBUTES (and READ_DATA) writes no bytes, nor does DELETE.
    file_id w = opened(0x00000100 | 0x00000001 | 0x00010000);
    CHECK(c.write(w, 0, "changed") == status::access_denied);
    REQUIRE(c.close(w) == status::success);
    CHECK(c.store.objects["readme.txt"].rfind("changed", 0) != 0);
    // FILE_APPEND_DATA writes.
    file_id p = opened(0x00000004 | 0x00000080);
    CHECK(c.write(p, 0, "ok") == status::success);
    REQUIRE(c.close(p) == status::success);
}

TEST_CASE("delete on close needs DELETE granted, and a file made read-only to be deleted is refused")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id id;
    // smbtorture smb2.delete-on-close-perms OVERWRITE_IF / CREATE_IF: read and write, no DELETE.
    CHECK(c.create("doc.txt", disp_overwrite_if, opt_delete_on_close | opt_non_directory, id, 0x0012019f) ==
          status::access_denied);
    CHECK(c.create("doc.txt", disp_open_if, opt_delete_on_close | opt_non_directory, id, 0x0012019f) ==
          status::access_denied);
    CHECK(c.store.objects.count("doc.txt") == 0);
    // READONLY: a new file asked read-only and deleted at close.
    CHECK(c.create("doc.txt", disp_create, opt_delete_on_close | opt_non_directory, id, 0x001f01ff, 7,
                   attr_readonly) == status::cannot_delete);
    CHECK(c.store.objects.count("doc.txt") == 0);
    // With DELETE, made and gone at its close.
    REQUIRE(c.create("doc.txt", disp_create, opt_delete_on_close | opt_non_directory, id, 0x001f01ff) ==
            status::success);
    REQUIRE(c.close(id) == status::success);
    CHECK(c.store.objects.count("doc.txt") == 0);
}

TEST_CASE("a last write time set (FileBasicInformation) is the file's until its bytes are written again")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    // Creation, access, write, change: the write time alone, as robocopy /COPY:T and Explorer's copy set it.
    const uint64_t when = 134477141140000000ull;   // 2027-02-21, whole seconds
    const auto set_write_time = [&c](const file_id& id, uint64_t ft)
    {
        std::string info;
        p64(info, 0);
        p64(info, 0);
        p64(info, ft);
        p64(info, 0);
        p32(info, 0);
        p32(info, 0);
        std::string b;
        p16(b, 33);
        b += static_cast<char>(info_file);
        b += static_cast<char>(fi_basic);
        p32(b, static_cast<uint32_t>(info.size()));
        p16(b, 64 + 32);
        p16(b, 0);
        p32(b, 0);
        b += client::id_bytes(id);
        header h;
        c.send(cmd::set_info, b + info, h);
        return h.status;
    };
    const auto write_time = [&c](const file_id& id)
    {
        std::string out;
        REQUIRE(c.query_info(id, info_file, fi_basic, out) == status::success);
        REQUIRE(out.size() >= 40);
        return g64(out, 16);
    };
    file_id f;
    REQUIRE(c.create("copied.txt", disp_overwrite_if, 0, f) == status::success);
    REQUIRE(c.write(f, 0, "copied bytes") == status::success);
    REQUIRE(set_write_time(f, when) == status::success);
    CHECK(write_time(f) == when);
    REQUIRE(c.close(f) == status::success);
    // Kept past the close (the commit), seen by a new open.
    REQUIRE(c.create("copied.txt", disp_open, 0, f) == status::success);
    CHECK(write_time(f) == when);
    // Bytes written again: the file's own time is its write time.
    REQUIRE(c.write(f, 0, "edited") == status::success);
    REQUIRE(c.close(f) == status::success);
    REQUIRE(c.create("copied.txt", disp_open, 0, f) == status::success);
    CHECK(write_time(f) != when);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("CREATE refuses what no request may ask, and a file made keeps the attributes it asked")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id id;
    // smbtorture smb2.create.gentest, .leading-slash, .dosattr_tmp_dir
    CHECK(c.create("g.txt", disp_open_if, 0xF0000000u, id) == status::invalid_parameter);
    CHECK(c.create("g.txt", disp_open_if, 0, id, 0x0012019f, 7, attr_volume) == status::invalid_parameter);
    CHECK(c.create("g.txt", disp_open_if, 0, id, 0x0012019f, 7, attr_device) == status::invalid_parameter);
    CHECK(c.create("tmpdir", disp_create, opt_directory, id, 0x001f01ff, 7, attr_directory | attr_temporary) ==
          status::invalid_parameter);
    CHECK(c.create("g.txt", disp_create, 0, id, 0x08000000u) == status::access_denied);
    CHECK(c.create("g.txt", disp_create, 0, id, 0x04000000u) == status::access_denied);
    CHECK(c.create("\\g.txt", disp_open_if, 0, id) == status::invalid_parameter);
    CHECK(c.store.objects.count("g.txt") == 0);
    // MS-FSA 2.1.5.1.2.1: the attributes asked, ARCHIVE with them.
    REQUIRE(c.create("ro.txt", disp_create, opt_non_directory, id, 0x0012019f, 7, attr_readonly) == status::success);
    REQUIRE(c.close(id) == status::success);
    REQUIRE(c.create("ro.txt", disp_open, 0, id) == status::success);
    std::string basic;
    REQUIRE(c.query_info(id, info_file, fi_basic, basic) == status::success);
    CHECK((g32(basic, 32) & (attr_readonly | attr_archive)) == (attr_readonly | attr_archive));
    REQUIRE(c.close(id) == status::success);
    // smbtorture smb2.delete-on-close-perms READONLY: so it is not deleted at a close.
    CHECK(c.create("ro.txt", disp_open, opt_delete_on_close, id, 0x00010000 | 0x00120089) == status::cannot_delete);
}

TEST_CASE("CREATE: an impersonation level past delegate is BAD_IMPERSONATION_LEVEL")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    const std::string n = u16("imp.txt");
    std::string b;
    p16(b, 57);
    b += '\0';
    b += '\0';
    p32(b, 4);   // ImpersonationLevel: none is 4 (smbtorture smb2.create.impersonation)
    p64(b, 0);
    p64(b, 0);
    p32(b, 0x0012019f);
    p32(b, 0);
    p32(b, 7);
    p32(b, disp_open_if);
    p32(b, 0);
    p16(b, static_cast<uint16_t>(64 + 56));
    p16(b, static_cast<uint16_t>(n.size()));
    p32(b, 0);
    p32(b, 0);
    b += n;
    header h;
    c.send(cmd::create, b, h);
    CHECK(h.status == status::bad_impersonation_level);
}

TEST_CASE("CREATE judges the access asked before the attributes; a folder is never made temporary")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id id;
    // smbtorture smb2.create.gentest: a volume attribute and a reserved access bit -- ACCESS_DENIED, as Windows.
    CHECK(c.create("v.txt", disp_create, 0, id, 0x04000000u, 7, attr_volume) == status::access_denied);
    // .dosattr_tmp_dir: FileBasicInformation with TEMPORARY on a folder.
    REQUIRE(c.create("adir", disp_create, opt_directory, id, 0x001f01ff, 7, attr_directory) == status::success);
    std::string info(32, '\0');
    p32(info, attr_directory | attr_temporary);
    p32(info, 0);
    std::string b;
    p16(b, 33);
    b += static_cast<char>(info_file);
    b += static_cast<char>(fi_basic);
    p32(b, static_cast<uint32_t>(info.size()));
    p16(b, 64 + 32);
    p16(b, 0);
    p32(b, 0);
    b += client::id_bytes(id);
    header h;
    c.send(cmd::set_info, b + info, h);
    CHECK(h.status == status::invalid_parameter);
    REQUIRE(c.close(id) == status::success);
}

TEST_CASE("re-authentication keeps the session and its opens; one that fails ends it (smbtorture smb2.session.reauth)")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    REQUIRE(c.create("readme.txt", disp_open, 0, f) == status::success);
    const uint64_t first = c.session;
    // The same user again, on the same session: the same id, the open still read through, the old keys still sign.
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more", false, false, true) == status::success);
    CHECK(c.session == first);
    std::string got;
    CHECK(c.read(f, 0, 5, got) == status::success);
    CHECK(got == "hello");
    // A wrong password: LOGON_FAILURE, and the session is no more.
    CHECK(c.sign_in("ann", "not-the-secret-of-twenty-chars-x", false, false, true) == status::logon_failure);
    CHECK(c.read(f, 0, 5, got) == status::user_session_deleted);
}

namespace
{
// One message of a compound: its command and body, whether it says it is related, and the session it names (the
// client's own when 0).
struct part
{
    cmd c;
    std::string body;
    bool related{false};
    uint64_t session{0};
};

// The compound of `parts` as one frame, each message 8-byte aligned before the next and signed; the status of each
// answer, in order.
std::vector<uint32_t> compound_statuses(client& c, const std::vector<part>& parts)
{
    std::string frame;
    for (size_t i = 0; i < parts.size(); ++i)
    {
        std::string m = c.request(parts[i].c, parts[i].body, parts[i].session ? parts[i].session : c.session, c.tree);
        if (parts[i].related)
            m[16] = static_cast<char>(static_cast<uint8_t>(m[16]) | flag_related);
        if (i + 1 < parts.size())
        {
            while (m.size() % 8)
                m += '\0';
            const auto next = static_cast<uint32_t>(m.size());
            for (int k = 0; k < 4; ++k)
                m[20 + k] = static_cast<char>((next >> (8 * k)) & 0xFF);
        }
        if (!c.keys.signing.empty())
            ::socketley::storage::smb::sign(c.dialect, c.signing, c.keys.signing, m);
        frame += m;
    }
    c.sent.clear();
    c.conn->take(frame);
    std::vector<uint32_t> out;
    for (const std::string& f : c.sent)
    {
        std::string_view rest = std::string_view(f).substr(4);
        for (header h; parse_header(rest, h);)
        {
            out.push_back(h.status);
            if (!h.next || h.next > rest.size())
                break;
            rest.remove_prefix(h.next);
        }
    }
    return out;
}

std::string create_body(const std::string& name, uint32_t disposition)
{
    const std::string n = u16(name);
    std::string b;
    p16(b, 57);
    b += '\0';
    b += '\0';
    p32(b, 2);
    p64(b, 0);
    p64(b, 0);
    p32(b, 0x0012019f);
    p32(b, 0);
    p32(b, 7);
    p32(b, disposition);
    p32(b, 0);
    p16(b, static_cast<uint16_t>(64 + 56));
    p16(b, static_cast<uint16_t>(n.size()));
    p32(b, 0);
    p32(b, 0);
    b += n;
    return b;
}

// A CLOSE of the related FileId (all ones).
std::string close_related_body()
{
    std::string b;
    p16(b, 24);
    p16(b, 0);
    p32(b, 0);
    b += std::string(16, '\xFF');
    return b;
}
}   // namespace

TEST_CASE("compounds (MS-SMB2 3.3.5.2.7, as smbtorture smb2.compound): the related FileId only in a related message, "
          "a failed CREATE's status for the related ones after it, a related first message or one after a lost "
          "session INVALID_PARAMETER")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    using st = std::vector<uint32_t>;
    // unrelated1: a CREATE, then unrelated CLOSEs of the related FileId -- no open of their own, FILE_CLOSED.
    CHECK(compound_statuses(c, {{cmd::create, create_body("u1.txt", disp_open_if)},
                                {cmd::close, close_related_body()},
                                {cmd::close, close_related_body()}}) ==
          st{status::success, status::file_closed, status::file_closed});
    // related: CREATE and a related CLOSE close what it opened, as before.
    CHECK(compound_statuses(c, {{cmd::create, create_body("u1.txt", disp_open_if)},
                                {cmd::close, close_related_body(), true}}) == st{status::success, status::success});
    // related8: a CREATE of a name that is not there; the related messages after it are told the same.
    CHECK(compound_statuses(c, {{cmd::create, create_body("not-there.txt", disp_open)},
                                {cmd::close, close_related_body(), true},
                                {cmd::close, close_related_body(), true}}) ==
          st{status::object_name_not_found, status::object_name_not_found, status::object_name_not_found});
    // invalid1: the first message related -- INVALID_PARAMETER, and the related one after it; an unrelated one after
    // that is answered as itself.
    CHECK(compound_statuses(c, {{cmd::create, create_body("i1.txt", disp_open_if), true},
                                {cmd::close, close_related_body(), true},
                                {cmd::close, close_related_body()}}) ==
          st{status::invalid_parameter, status::invalid_parameter, status::file_closed});
    // invalid2: a related message takes its predecessor's session; unrelated ones of a session that is not there are
    // USER_SESSION_DELETED, and a related one after them INVALID_PARAMETER.
    CHECK(compound_statuses(c, {{cmd::create, create_body("i2.txt", disp_open_if)},
                                {cmd::close, close_related_body(), true, ~uint64_t{0}},
                                {cmd::close, close_related_body(), false, ~uint64_t{0}},
                                {cmd::close, close_related_body(), true, ~uint64_t{0}}}) ==
          st{status::success, status::success, status::user_session_deleted, status::invalid_parameter});
}

TEST_CASE("a lease is its client's: a break acknowledged on another connection of the same client and user is taken")
{
    // smbtorture smb2.lease.v2_complex2: the client's second connection acknowledges what the first holds.
    client a;
    client b(&a.store);
    const auto registry = std::make_shared<session_registry>();
    for (client* c : {&a, &b})
    {
        c->cfg.sessions = registry;
        c->conn = std::make_unique<connection>(c->cfg, c->store, "127.0.0.1:1234",
                                               [c](std::string f) { c->sent.push_back(std::move(f)); },
                                               [c] { return c->now_ft; });
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    const std::string key1(16, '\x11'), key2(16, '\x22');
    constexpr uint32_t R = 1, H = 2, W = 4;
    header h;
    a.create_leased("readme.txt", disp_open, h, 0, key1, R | H | W);
    REQUIRE(h.status == status::success);
    b.create_leased("readme.txt", disp_open, h, 0, key2, R | H);
    REQUIRE(h.status == status::pending);
    a.store.wake();
    // Not b's lease before the break is acknowledged on it: the key is unknown on b alone, a's open is found.
    CHECK(b.ack_lease(std::string(16, '\x33'), R) == status::object_name_not_found);
    REQUIRE(b.ack_lease(key1, R | H) == status::success);
    b.sent.clear();
    a.store.wake();
    REQUIRE(b.sent.size() == 1);
    header done;
    REQUIRE(parse_header(b.sent[0].substr(4), done));
    CHECK(done.status == status::success);
}

TEST_CASE("an open of a file that deletes it meets its named streams' opens: one that does not share deleting refuses "
          "it (smbtorture smb2.streams.delete)")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    constexpr uint32_t del = 0x00010000;
    file_id st, x;
    REQUIRE(c.create("readme.txt:s1", disp_create, 0, st, 0x0012019f, 0) == status::success);
    CHECK(c.create("readme.txt", disp_open, opt_delete_on_close, x, del) == status::sharing_violation);
    CHECK(c.create("readme.txt", disp_open, 0, x, del) == status::sharing_violation);
    REQUIRE(c.close(st) == status::success);
    // A stream open that shares deleting lets it be.
    REQUIRE(c.create("readme.txt:s1", disp_open, 0, st, 0x00000003, 7) == status::success);
    REQUIRE(c.create("readme.txt", disp_open, 0, x, del) == status::success);
    CHECK(c.close(x) == status::success);
    CHECK(c.close(st) == status::success);
}

TEST_CASE("a client's lease break goes out on its oldest connection, whichever holds the open (smbtorture "
          "smb2.lease.v2_complex1)")
{
    client a;
    client b(&a.store);
    const auto registry = std::make_shared<session_registry>();
    for (client* c : {&a, &b})
    {
        c->cfg.sessions = registry;
        c->conn = std::make_unique<connection>(c->cfg, c->store, "127.0.0.1:1234",
                                               [c](std::string f) { c->sent.push_back(std::move(f)); },
                                               [c] { return c->now_ft; });
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    const std::string key1(16, '\x41'), key2(16, '\x42');
    constexpr uint32_t R = 1;
    header h;
    std::string body = a.create_leased("readme.txt", disp_open, h, 0, key1, R);
    REQUIRE(h.status == status::success);
    const file_id fa{g64(body, 64), g64(body, 72)};
    body = b.create_leased("readme.txt", disp_open, h, 0, key2, R);
    REQUIRE(h.status == status::success);
    REQUIRE(client::lease_of(body) == R);
    // A write through a's open breaks key2, whose one open is b's: the break goes out on a, the older connection.
    a.sent.clear();
    b.sent.clear();
    REQUIRE(a.write(fa, 0, "a writes") == status::success);
    a.store.wake();
    const auto breaks_of = [](const std::vector<std::string>& frames, const std::string& key)
    {
        int n = 0;
        for (const std::string& f : frames)
        {
            header x;
            if (parse_header(f.substr(4), x) && x.command == static_cast<uint16_t>(cmd::oplock_break) &&
                f.substr(4 + header_size + 8, 16) == key)
                ++n;
        }
        return n;
    };
    CHECK(breaks_of(a.sent, key2) == 1);
    CHECK(breaks_of(b.sent, key2) == 0);
}

TEST_CASE("a rename breaks the other leases' handles as it is taken, before its file is committed")
{
    // smbtorture smb2.lease.rename_wait: the client copies the break when the next answer comes, the rename still
    // waiting; a commit that takes its time is not to hold the break back.
    client a;
    client b(&a.store);
    for (client* c : {&a, &b})
    {
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    const std::string key1(16, '\x11'), key2(16, '\x22');
    constexpr uint32_t R = 1, H = 2;
    header h;
    // Opened with DELETE, which a rename needs.
    std::string body = a.create_leased("readme.txt", disp_open, h, 0, key1, R | H, 0x0013019f);
    REQUIRE(h.status == status::success);
    const file_id fa{g64(body, 64), g64(body, 72)};
    REQUIRE(a.write(fa, 0, "written") == status::success);
    b.create_leased("readme.txt", disp_open, h, 0, key2, R | H);
    REQUIRE(h.status == status::success);
    a.store.hold_commits = true;
    b.sent.clear();
    // It waits for the break with no interim answer, as Windows' rename does (smbtorture
    // smb2.compound_async.rename_non_compound_no_async).
    a.take_only(cmd::set_info, a.rename_body(fa, "moved.txt", false));
    CHECK(a.sent.empty());
    a.store.wake();
    const auto breaks = breaks_in(b.sent);
    REQUIRE(breaks.size() == 1);
    CHECK(breaks[0].first == key2);
    CHECK(breaks[0].second == R);
    a.store.release_commits();
}

TEST_CASE("QUERY_INFO and READ as Windows answers them (smbtorture getinfo, rw, setinfo, dosmode)")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    // getinfo.granted: the access granted, not the share's most -- FILE_EXECUTE | FILE_READ_ATTRIBUTES.
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x00000020 | 0x00000080) == status::success);
    std::string out;
    REQUIRE(c.query_info(f, info_file, fi_access, out) == status::success);
    CHECK(g32(out, 0) == (0x00000020u | 0x00000080u));
    // getinfo buffercheck: short of a fixed class is INFO_LENGTH_MISMATCH; of a name after the fixed part, the part.
    CHECK(c.query_info(f, info_file, fi_basic, out, 39) == status::info_length_mismatch);
    // FILE_NAME_INFORMATION is 8 as Windows declares it (its name's first character, padded): 7 is too little.
    CHECK(c.query_info(f, info_file, fi_name, out, 7) == status::info_length_mismatch);
    CHECK(c.query_info(f, info_file, fi_name, out, 8) == status::buffer_overflow);
    CHECK(out.size() == 8);
    CHECK(c.query_info(f, info_file, fi_all, out, 103) == status::info_length_mismatch);
    CHECK(c.query_info(f, info_file, fi_all, out, 104) == status::buffer_overflow);
    CHECK(c.query_info(f, info_filesystem, fs_volume, out, 23) == status::info_length_mismatch);
    // getinfo.normalized, fsinfo: FileNormalizedNameInformation and FileFsControlInformation are answered.
    CHECK(c.query_info(f, info_file, fi_normalized_name, out) == status::success);
    // getinfo.normalized: the name from the share's root without the '\' before it, the root's empty.
    CHECK(out == std::string("\x14\0\0\0", 4) + u16("readme.txt"));
    {
        file_id root;
        REQUIRE(c.create("", disp_open, opt_directory, root) == status::success);
        REQUIRE(c.query_info(root, info_file, fi_normalized_name, out) == status::success);
        CHECK(out == std::string(4, '\0'));
        REQUIRE(c.close(root) == status::success);
    }
    CHECK(c.query_info(f, info_filesystem, fs_control, out) == status::success);
    CHECK(out.size() == 48);
    REQUIRE(c.close(f) == status::success);
    // rw.invalid: nothing asked at the end, or far past it, is nothing read, and a success.
    REQUIRE(c.create("readme.txt", disp_open, 0, f) == status::success);
    std::string got = "x";
    CHECK(c.read(f, 20, 0, got) == status::success);
    CHECK(got.empty());
    CHECK(c.read(f, 0x7FFFFFFFFFFFFFFFull, 0, got) == status::success);
    // An offset is signed: past INT64_MAX, or a range ending past it, is INVALID_PARAMETER, even of nothing.
    CHECK(c.read(f, 0x7FFFFFFFFFFFFFFFull, 1, got) == status::invalid_parameter);
    CHECK(c.read(f, 0x8000000000000000ull, 0, got) == status::invalid_parameter);
    CHECK(c.read(f, ~uint64_t{1}, 0, got) == status::invalid_parameter);
    REQUIRE(c.close(f) == status::success);
    // A WRITE alike, and one ending past MAXFILESIZE (16 TiB less 64 KiB); nothing written is a success anywhere in
    // range, and an offset of all ones is no end of the file for an open that may write.
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x0012019f) == status::success);
    CHECK(c.write(f, ~uint64_t{1}, "x") == status::invalid_parameter);
    CHECK(c.write(f, ~uint64_t{0}, "x") == status::invalid_parameter);
    CHECK(c.write(f, 0x7FFFFFFFFFFFFFFFull, "x") == status::invalid_parameter);
    CHECK(c.write(f, 0xfffffff0000ull, "x") == status::invalid_parameter);
    CHECK(c.write(f, 0x7FFFFFFFFFFFFFFFull, "") == status::success);
    CHECK(c.write(f, 0xfffffff0000ull, "") == status::success);
    REQUIRE(c.close(f) == status::success);
    CHECK(c.store.objects["readme.txt"] == "hello from the store");
}

TEST_CASE("a file is never set a folder, and a hidden file is overwritten only by a CREATE that keeps it hidden")
{
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    const auto set_attributes = [&c](const file_id& id, uint32_t attributes)
    {
        std::string info(32, '\0');
        p32(info, attributes);
        p32(info, 0);
        std::string b;
        p16(b, 33);
        b += static_cast<char>(info_file);
        b += static_cast<char>(fi_basic);
        p32(b, static_cast<uint32_t>(info.size()));
        p16(b, 64 + 32);
        p16(b, 0);
        p32(b, 0);
        b += client::id_bytes(id);
        header h;
        c.send(cmd::set_info, b + info, h);
        return h.status;
    };
    file_id f;
    REQUIRE(c.create("hid.txt", disp_create, 0, f) == status::success);
    CHECK(set_attributes(f, attr_directory) == status::invalid_parameter);   // smbtorture smb2.setinfo
    REQUIRE(set_attributes(f, attr_hidden) == status::success);
    REQUIRE(c.close(f) == status::success);
    // smbtorture smb2.dosmode: OVERWRITE_IF asking NORMAL of a hidden file, ACCESS_DENIED; asking HIDDEN, it goes.
    CHECK(c.create("hid.txt", disp_overwrite_if, 0, f, 0x0012019f, 7, attr_normal) == status::access_denied);
    REQUIRE(c.create("hid.txt", disp_overwrite_if, 0, f, 0x0012019f, 7, attr_hidden) == status::success);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("a file made by an open that reads only is shared as one that reads (smbtorture smb2.sharemode)")
{
    client a;
    a.negotiate({dialect_311});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(a.connect("files") == status::success);
    client b(&a.store);
    b.negotiate({dialect_311});
    REQUIRE(b.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(b.connect("files") == status::success);
    file_id fa, fb;
    // The first makes the file asking FILE_READ_DATA; a second that lets others only read is not in its way.
    REQUIRE(a.create("shared.txt", disp_open_if, 0, fa, 0x00000001, 7) == status::success);
    CHECK(b.create("shared.txt", disp_open, 0, fb, 0x001f01ff, 1) == status::success);
    REQUIRE(b.close(fb) == status::success);
    REQUIRE(a.close(fa) == status::success);
}

namespace
{
// Two connections on one shard's session registry, as the listener has them.
void two_on_one_shard(client& a, client& b)
{
    const auto registry = std::make_shared<session_registry>();
    for (client* c : {&a, &b})
    {
        c->cfg.sessions = registry;
        c->conn = std::make_unique<connection>(c->cfg, c->store, "127.0.0.1:1234",
                                               [c](std::string f) { c->sent.push_back(std::move(f)); },
                                               [c] { return c->now_ft; });
    }
}

// A SESSION_SETUP leg on b naming `sid`, with `flags` (setup_binding or none), signed as Samba's client signs a
// binding's: with a's session key and a's algorithm. Its answer, the header read into `h`.
std::string bind_leg(client& a, client& b, uint64_t sid, uint8_t flags, header& h)
{
    std::string neg("NTLMSSP\0\x01\0\0\0", 12);
    p32(neg, ntlm::f_unicode | ntlm::f_ntlm | ntlm::f_extended | ntlm::f_128);
    std::string body;
    p16(body, 25);
    body += static_cast<char>(flags);
    body += '\x01';
    p32(body, 0);
    p32(body, 0);
    p16(body, 64 + 24);
    p16(body, static_cast<uint16_t>(neg.size()));
    p64(body, 0);
    body += neg;
    std::string m = b.request(cmd::session_setup, body, sid, 0);
    sign(a.dialect, a.signing, a.keys.signing, m);
    b.sent.clear();
    b.conn->take(m);
    REQUIRE(b.sent.size() == 1);
    const std::string answer = b.sent[0].substr(4);
    REQUIRE(parse_header(answer, h));
    return answer;
}
}   // namespace

TEST_CASE("a binding refused, and a sign-in again of a session the connection does not have, are answered signed with the "
          "session's key, which the client checks them with")
{
    // smbtorture smb2.session.bind_negative_*: a 2.02 connection binding a session of another one is
    // REQUEST_NOT_ACCEPTED -- signed with the session's key and algorithm, or the client takes it for a forged answer
    // (ACCESS_DENIED).
    client a;
    client b(&a.store);
    two_on_one_shard(a, b);
    a.negotiate({dialect_300});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    b.negotiate({dialect_202});
    // Signed as Samba's client signs a binding's legs, and checked as it checks their answers: with the session's own
    // key, its algorithm the first connection's (3.0, AES-CMAC), not the 2.02 connection's HMAC-SHA256.
    header h;
    const std::string answer = bind_leg(a, b, a.session, setup_binding, h);
    CHECK(h.status == status::request_not_accepted);
    CHECK(signature_holds(a.dialect, a.signing, a.keys.signing, answer));
    // Without the flag it is no new session under another id: the session is not this connection's, said with its
    // key -- and of one no connection has, said all the same.
    for (const uint64_t sid : {a.session, static_cast<uint64_t>(a.session ^ 0x0000123400000000ull)})
    {
        const std::string again = bind_leg(a, b, sid, 0, h);
        CHECK(h.status == status::user_session_deleted);
        CHECK(h.session_id == sid);
        if (sid == a.session)
            CHECK(signature_holds(a.dialect, a.signing, a.keys.signing, again));
    }
    // a's session is a's still.
    REQUIRE(a.connect("files") == status::success);
}

TEST_CASE("a binding meets the session's signing as Windows and Samba have it: AES-GMAC only with AES-GMAC, another "
          "ClientGuid alike")
{
    // smbtorture smb2.session.bind_negative_smb3signGtoC*, CtoG*, CtoH*: the session's GMAC against the channel's
    // CMAC is REQUEST_OUT_OF_SEQUENCE, the channel's GMAC against the session's CMAC NOT_SUPPORTED.
    for (const bool session_gmac : {true, false})
    {
        client a;
        client b(&a.store);
        two_on_one_shard(a, b);
        a.offer_caps = b.offer_caps = cap_large_mtu | cap_multi_channel;
        a.negotiate({session_gmac ? dialect_311 : dialect_300});
        REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        b.negotiate({session_gmac ? dialect_300 : dialect_311});
        header h;
        bind_leg(a, b, a.session, setup_binding, h);
        CHECK(h.status == (session_gmac ? status::request_out_of_sequence : status::not_supported));
    }
    // Another ClientGuid, the same dialect and signing: taken (the key is the proof), its sign-in begun.
    client a;
    client b(&a.store);
    two_on_one_shard(a, b);
    a.offer_caps = b.offer_caps = cap_large_mtu | cap_multi_channel;
    b.guid_byte = '\x43';
    a.negotiate({dialect_300});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    b.negotiate({dialect_300});
    header h;
    bind_leg(a, b, a.session, setup_binding, h);
    CHECK(h.status == status::more_processing_required);
    CHECK(h.session_id == a.session);
}

TEST_CASE("a re-authentication's leg is the session's only signed, and only when its signature holds")
{
    // smbtorture smb2.session.bind_negative_smb3signCtoH*: a sign-in signed with a key that is not the one the
    // connection checks the session with is ACCESS_DENIED, and so is one not signed (as smbd answers), the session
    // left as it was; one signed with it begins.
    client a;
    client b(&a.store);
    two_on_one_shard(a, b);
    a.negotiate({dialect_311});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    header h;
    client other(&a.store);
    other.dialect = a.dialect;
    other.signing = a.signing;
    other.keys.signing = std::string(16, '\x5a');
    bind_leg(other, a, a.session, 0, h);
    CHECK(h.status == status::access_denied);
    REQUIRE(a.connect("files") == status::success);
    {
        std::string neg("NTLMSSP\0\x01\0\0\0", 12);
        p32(neg, ntlm::f_unicode | ntlm::f_ntlm | ntlm::f_extended | ntlm::f_128);
        std::string body;
        p16(body, 25);
        body += '\0';
        body += '\x01';
        p32(body, 0);
        p32(body, 0);
        p16(body, 64 + 24);
        p16(body, static_cast<uint16_t>(neg.size()));
        p64(body, 0);
        a.sent.clear();
        a.conn->take(a.request(cmd::session_setup, body + neg, a.session, 0));
        REQUIRE(a.sent.size() == 1);
        REQUIRE(parse_header(a.sent[0].substr(4), h));
        CHECK(h.status == status::access_denied);
    }
    REQUIRE(a.connect("files") == status::success);
    bind_leg(a, a, a.session, 0, h);
    CHECK(h.status == status::more_processing_required);
    CHECK(h.session_id == a.session);
}

TEST_CASE("a delete-on-close the store refuses is ACCESS_DENIED at the close, and the file stays")
{
    // test_storage_drive_smb_auth "ben's del is refused": a user whose policies let him open a file but not delete
    // it is told so, not given an I/O error.
    client c;
    c.store.no_remove.insert("readme.txt");
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    REQUIRE(c.create("readme.txt", disp_open, opt_delete_on_close, f, 0x00010000) == status::success);
    CHECK(c.close(f) == status::access_denied);
    CHECK(c.store.objects.contains("readme.txt"));
}

TEST_CASE("of more sign-ins begun on one connection than it holds, the first begun is given up")
{
    // test_storage_drive_smb_signin_bounds (audit R12-H1): the oldest is the first begun -- not the smallest id, whose
    // middle is random, so that the first was given up one time in five. Ten connections, the first each time.
    for (int round = 0; round < 10; ++round)
    {
        client c;
        c.negotiate({dialect_311});
        const auto leg = [&c](uint64_t sid, header& h)
        {
            std::string neg("NTLMSSP\0\x01\0\0\0", 12);
            p32(neg, ntlm::f_unicode | ntlm::f_ntlm | ntlm::f_extended | ntlm::f_128);
            std::string body;
            p16(body, 25);
            body += '\0';
            body += '\x01';
            p32(body, 0);
            p32(body, 0);
            p16(body, 64 + 24);
            p16(body, static_cast<uint16_t>(neg.size()));
            p64(body, 0);
            c.sent.clear();
            c.conn->take(c.request(cmd::session_setup, body + neg, sid, 0));
            REQUIRE(c.sent.size() == 1);
            REQUIRE(parse_header(c.sent[0].substr(4), h));
        };
        std::vector<uint64_t> begun;
        header h;
        for (size_t i = 0; i <= connection::max_signing_in; ++i)
        {
            leg(0, h);
            REQUIRE(h.status == status::more_processing_required);
            begun.push_back(h.session_id);
        }
        leg(begun.front(), h);
        CHECK(h.status == status::user_session_deleted);
    }
}

TEST_CASE("what a client sends a session that ended is USER_SESSION_DELETED, signed with its key, every time")
{
    // smbtorture smb2.session.reconnect1/2, reauth6: a client of a signed session takes no unsigned answer -- the
    // ending session's key signs what it is told after, not only the first answer.
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    header h;
    c.send(cmd::logoff, std::string("\x04\0\0\0", 4), h);
    REQUIRE(h.status == status::success);
    for (int i = 0; i < 2; ++i)
    {
        CHECK(c.connect("files") == status::user_session_deleted);
        CHECK(signature_holds(c.dialect, c.signing, c.keys.signing, c.last_answer));
    }
}

TEST_CASE("nothing is answered signed with a session's key for a request that is not signed with it")
{
    // A session's key signs what is said of it on another connection only for its key's holder: a binding leg or a
    // sign-in naming it unsigned or signed with another key is answered unsigned (ACCESS_DENIED, USER_SESSION_DELETED),
    // as smbd checks the signature first -- else anyone who saw a session's id could have answers signed with its key.
    client a;
    client b(&a.store);
    two_on_one_shard(a, b);
    a.offer_caps = b.offer_caps = cap_large_mtu | cap_multi_channel;
    a.negotiate({dialect_300});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    b.negotiate({dialect_300});
    client other(&a.store);
    other.dialect = a.dialect;
    other.signing = a.signing;
    other.keys.signing = std::string(16, '\x5a');
    header h;
    std::string answer = bind_leg(other, b, a.session, setup_binding, h);
    CHECK(h.status == status::access_denied);
    CHECK_FALSE(signature_holds(a.dialect, a.signing, a.keys.signing, answer));
    answer = bind_leg(other, b, a.session, 0, h);
    CHECK(h.status == status::user_session_deleted);
    CHECK_FALSE(signature_holds(a.dialect, a.signing, a.keys.signing, answer));
    // A request of the session on b, which is no channel of it, signed with its key: said with that key
    // (smbtorture smb2.session.bind_invalid_auth).
    std::string tc;
    p16(tc, 9);
    p16(tc, 0);
    const std::string path = u16("\\\\NAS\\files");
    p16(tc, 64 + 8);
    p16(tc, static_cast<uint16_t>(path.size()));
    std::string m = b.request(cmd::tree_connect, tc + path, a.session, 0);
    sign(a.dialect, a.signing, a.keys.signing, m);
    b.sent.clear();
    b.conn->take(m);
    REQUIRE(b.sent.size() == 1);
    answer = b.sent[0].substr(4);
    REQUIRE(parse_header(answer, h));
    CHECK(h.status == status::user_session_deleted);
    CHECK(signature_holds(a.dialect, a.signing, a.keys.signing, answer));
}

TEST_CASE("an acknowledgment of a level II oplock broken to none is INVALID_OPLOCK_PROTOCOL")
{
    // smbtorture smb2.oplock.levelii500: a write breaks the writer's own level II to none, which asks no
    // acknowledgment; one sent all the same is refused as Windows refuses it.
    client a;
    a.negotiate({dialect_311});
    REQUIRE(a.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(a.connect("files") == status::success);
    header h;
    const std::string body = a.create_leased("readme.txt", disp_open, h, oplock_level2);
    REQUIRE(h.status == status::success);
    REQUIRE(static_cast<uint8_t>(body[2]) == oplock_level2);
    const file_id fa{g64(body, 64), g64(body, 72)};
    REQUIRE(a.write(fa, 0, "x") == status::success);
    a.store.wake();
    CHECK(a.ack_oplock(fa, oplock_none) == status::invalid_oplock_protocol);
}

TEST_CASE("a folder's times are set as a file's, and shown on the open that set them")
{
    // smbtorture smb2.getinfo.complex sets a folder's four times and reads them back; robocopy /DCOPY:T alike.
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id d;
    REQUIRE(c.create("docs", disp_open, opt_directory, d, 0x0012019f) == status::success);
    // Whole milliseconds, which creation, access and change are kept in (smbtorture sets whole seconds).
    const uint64_t created = 0x01d8000000000000ull / 10000 * 10000, accessed = created + 300000000, written = created + 600000000,
                   changed = created + 900000000;
    std::string info;
    p64(info, created);
    p64(info, accessed);
    p64(info, written);
    p64(info, changed);
    p32(info, 0);
    p32(info, 0);
    std::string b;
    p16(b, 33);
    b += static_cast<char>(info_file);
    b += static_cast<char>(fi_basic);
    p32(b, static_cast<uint32_t>(info.size()));
    p16(b, 64 + 32);
    p16(b, 0);
    p32(b, 0);
    b += client::id_bytes(d);
    header h;
    c.send(cmd::set_info, b + info, h);
    REQUIRE(h.status == status::success);
    std::string out;
    REQUIRE(c.query_info(d, info_file, fi_basic, out) == status::success);
    CHECK(g64(out, 0) == created);
    CHECK(g64(out, 8) == accessed);
    CHECK(g64(out, 16) == written);
    CHECK(g64(out, 24) == changed);
    CHECK((g32(out, 32) & attr_directory) != 0);
    REQUIRE(c.close(d) == status::success);
}

TEST_CASE("a v2 lease's parent key sent without PARENT_LEASE_KEY_SET is answered as none")
{
    // smbtorture smb2.lease.v2_flags_parentkey.
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    const std::string key(16, '\x51');
    std::string d = key;
    p32(d, 7);
    p32(d, 0);   // no PARENT_LEASE_KEY_SET
    p64(d, 0);
    d += std::string(16, '\x52');
    p16(d, 0x4711);
    p16(d, 0);
    header h;
    const std::string body = create_with(c, "pk.txt", disp_open_if, 0, oplock_lease, ctx_entry("RqLs", d, true), h);
    REQUIRE(h.status == status::success);
    const uint32_t off = g32(body, 80), len = g32(body, 84);
    REQUIRE(len >= 24 + 52);
    const std::string ctx = body.substr(off - header_size, len);
    CHECK(g32(ctx, 24 + 20) == 0);                                // flags: no parent key
    CHECK(ctx.substr(24 + 32, 16) == std::string(16, '\0'));      // ParentLeaseKey
    CHECK(g16(ctx, 24 + 48) == 0x4712);                           // epoch + 1
}

TEST_CASE("a write the open may not make is refused, and breaks the file's level II oplocks all the same")
{
    // smbtorture smb2.oplock.batch9: a write through a handle without FILE_WRITE_DATA is ACCESS_DENIED, and the
    // level II oplocks of the file, the writer's own and another client's, are broken to none, as Windows breaks them.
    client a;
    client b(&a.store);
    for (client* c : {&a, &b})
    {
        c->negotiate({dialect_311});
        REQUIRE(c->sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
        REQUIRE(c->connect("files") == status::success);
    }
    header h;
    // Read-only, level II each.
    const std::string ba = a.create_leased("readme.txt", disp_open, h, oplock_level2, {}, 0, 0x00120089);
    REQUIRE(h.status == status::success);
    REQUIRE(static_cast<uint8_t>(ba[2]) == oplock_level2);
    const file_id fa{g64(ba, 64), g64(ba, 72)};
    const std::string bb = b.create_leased("readme.txt", disp_open, h, oplock_level2, {}, 0, 0x00120089);
    REQUIRE(h.status == status::success);
    REQUIRE(static_cast<uint8_t>(bb[2]) == oplock_level2);
    b.sent.clear();
    CHECK(a.write(fa, 0, "x") == status::access_denied);
    a.sent.clear();
    a.store.wake();
    // Each is told its level II is none, the writer too.
    const auto told = [](const std::vector<std::string>& sent)
    {
        for (const std::string& f : sent)
        {
            header bh;
            if (f.size() >= 4 + header_size && parse_header(f.substr(4), bh) &&
                bh.command == static_cast<uint16_t>(cmd::oplock_break) &&
                static_cast<uint8_t>(f[4 + header_size + 2]) == oplock_none)
                return true;
        }
        return false;
    };
    CHECK(told(b.sent));
    CHECK(told(a.sent));
    CHECK(a.store.objects["readme.txt"] == "hello from the store");
}

TEST_CASE("a data stream is no folder: a folder's ::$DATA, and any stream asked as a folder, are refused as Windows")
{
    // smbtorture smb2.streams.dir.
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    CHECK(c.create("readme.txt:one", disp_create, opt_directory, f, 0x0012019f) == status::not_a_directory);
    CHECK(c.create("docs::$DATA", disp_open, opt_directory, f) == status::not_a_directory);
    CHECK(c.create("docs::$DATA", disp_open, 0, f) == status::file_is_a_directory);
    REQUIRE(c.create("readme.txt::$DATA", disp_open, 0, f) == status::success);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("a stream is opened in any case of its name, and keeps the case it was made in")
{
    // smbtorture smb2.streams.io: "Second Stream" opened as "SECOND STREAM:$DATA" reads what was written.
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    REQUIRE(c.create("readme.txt:Second Stream", disp_create, 0, f, 0x0012019f) == status::success);
    REQUIRE(c.write(f, 0, "SECOND STREAM") == status::success);
    REQUIRE(c.close(f) == status::success);
    REQUIRE(c.create("readme.txt:SECOND STREAM:$DATA", disp_open, 0, f) == status::success);
    std::string got;
    REQUIRE(c.read(f, 0, 100, got) == status::success);
    CHECK(got == "SECOND STREAM");
    REQUIRE(c.close(f) == status::success);
    CHECK(c.create("readme.txt:second stream", disp_create, 0, f, 0x0012019f) == status::object_name_collision);
}

TEST_CASE("a file overwritten or superseded keeps no named stream")
{
    // smbtorture smb2.streams.create-disposition (MS-FSA 2.1.5.1.2.1).
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    REQUIRE(c.create("readme.txt:Stream One", disp_create, 0, f, 0x0012019f) == status::success);
    REQUIRE(c.write(f, 0, "kept") == status::success);
    REQUIRE(c.close(f) == status::success);
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x0012019f) == status::success);
    REQUIRE(c.close(f) == status::success);
    CHECK(c.store.streams["readme.txt"].size() == 1);
    REQUIRE(c.create("readme.txt", disp_overwrite, 0, f, 0x0012019f) == status::success);
    REQUIRE(c.close(f) == status::success);
    CHECK(c.store.streams["readme.txt"].empty());
}

TEST_CASE("an information class is answered only to an open with the access it needs, as Windows")
{
    // smbtorture smb2.getinfo.getinfo_access, smb2.streams.attributes1.
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    file_id f;
    std::string out;
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x00100000 | 0x00000001) == status::success);   // SYNCHRONIZE, READ_DATA
    CHECK(c.query_info(f, info_file, fi_standard, out) == status::success);
    CHECK(c.query_info(f, info_file, fi_internal, out) == status::success);
    CHECK(c.query_info(f, info_file, fi_basic, out) == status::access_denied);
    CHECK(c.query_info(f, info_file, fi_all, out) == status::access_denied);
    CHECK(c.query_info(f, info_file, fi_network_open, out) == status::access_denied);
    CHECK(c.query_info(f, info_file, fi_full_ea, out) == status::access_denied);
    REQUIRE(c.close(f) == status::success);
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x00100000 | 0x00000080) == status::success);   // READ_ATTRIBUTES
    CHECK(c.query_info(f, info_file, fi_basic, out) == status::success);
    CHECK(c.query_info(f, info_file, fi_all, out) == status::success);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("file controls ask the access Windows asks: a sparse flag, compression, a copy's target, and an interface list names no file")
{
    // smbtorture smb2.ioctl.sparse_perms, compress_notsup_set, copy_chunk_bad_access, bug14788.NETWORK_INTERFACE.
    client c;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    const auto ioctl = [&c](uint32_t ctl, const file_id& id, const std::string& in, header& h)
    {
        std::string b;
        p16(b, 57);
        p16(b, 0);
        p32(b, ctl);
        b += client::id_bytes(id);
        p32(b, 64 + 56);
        p32(b, static_cast<uint32_t>(in.size()));
        p32(b, 0);
        p32(b, 0);
        p32(b, 0);
        p32(b, 4096);
        p32(b, 1);
        p32(b, 0);
        c.send(cmd::ioctl, b + in, h);
        return h.status;
    };
    header h;
    file_id f;
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x00000010) == status::success);   // FILE_WRITE_EA alone
    CHECK(ioctl(fsctl_set_sparse, f, std::string(1, '\1'), h) == status::access_denied);
    REQUIRE(c.close(f) == status::success);
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x0012019f) == status::success);
    std::string def;
    p16(def, 1);   // COMPRESSION_FORMAT_DEFAULT
    CHECK(ioctl(fsctl_set_compression, f, def, h) == status::not_supported);
    std::string none;
    p16(none, 0);
    CHECK(ioctl(fsctl_set_compression, f, none, h) == status::success);
    CHECK(ioctl(fsctl_query_network_interface_info, f, {}, h) == status::invalid_parameter);
    REQUIRE(c.close(f) == status::success);
    // Where the data lies is read of the file: FILE_READ_DATA, not attributes alone.
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x00000080) == status::success);
    std::string range;
    p64(range, 0);
    p64(range, 4096);
    CHECK(ioctl(fsctl_query_allocated_ranges, f, range, h) == status::access_denied);
    REQUIRE(c.close(f) == status::success);
    // Zeroing bytes needs FILE_WRITE_DATA: appending alone may not.
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x00000004) == status::success);
    CHECK(ioctl(fsctl_set_zero_data, f, range, h) == status::access_denied);
    REQUIRE(c.close(f) == status::success);
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x00000002) == status::success);
    CHECK(ioctl(fsctl_set_zero_data, f, range, h) == status::success);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("a LOCK sent again with its bucket's number is a replay on a resilient or durable handle, a new request on another")
{
    // smbtorture smb2.lock.replay_broken_windows, replay_smb3_specification_* (MS-SMB2 3.3.5.14).
    client c;
    c.cfg.durable = std::make_shared<durable_table>();
    c.conn = std::make_unique<connection>(c.cfg, c.store, "127.0.0.1:1234",
                                          [&c](std::string f) { c.sent.push_back(std::move(f)); }, [&c] { return c.now_ft; });
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    const std::vector<lock_element> take{{0, 100, lock_exclusive | lock_fail_immediately}};
    const std::vector<lock_element> give{{0, 100, lock_unlock}};
    file_id f;
    // A handle neither durable nor resilient: the same LOCK again is another, which its own lock refuses.
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x0012019f) == status::success);
    REQUIRE(c.lock(f, take, nullptr, 0x11) == status::success);
    CHECK(c.lock(f, take, nullptr, 0x11) == status::lock_not_granted);
    REQUIRE(c.lock(f, give, nullptr, 0x12) == status::success);
    // Made resilient: the bucket's number again is a replay, answered success with nothing done twice.
    std::string res;
    p32(res, 1000);
    p32(res, 0);
    std::string b;
    p16(b, 57);
    p16(b, 0);
    p32(b, fsctl_lmr_request_resiliency);
    b += client::id_bytes(f);
    p32(b, 64 + 56);
    p32(b, static_cast<uint32_t>(res.size()));
    p32(b, 0);
    p32(b, 0);
    p32(b, 0);
    p32(b, 0);
    p32(b, 1);
    p32(b, 0);
    header h;
    c.send(cmd::ioctl, b + res, h);
    REQUIRE(h.status == status::success);
    REQUIRE(c.lock(f, take, nullptr, 0x11) == status::success);
    CHECK(c.lock(f, take, nullptr, 0x11) == status::success);           // replay
    CHECK(c.lock(f, take, nullptr, 0x12) == status::lock_not_granted);   // a new one, refused; the bucket emptied
    CHECK(c.lock(f, take, nullptr, 0x12) == status::lock_not_granted);
    REQUIRE(c.lock(f, give, nullptr, 0x13) == status::success);
    CHECK(c.lock(f, give, nullptr, 0x13) == status::success);           // the unlock's replay
    // Bucket 0 is none: no replay is looked for.
    REQUIRE(c.lock(f, take, nullptr, 0x01) == status::success);
    CHECK(c.lock(f, take, nullptr, 0x01) == status::lock_not_granted);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("on SMB 3 a connection that does multichannel has its LOCKs replayed on any handle")
{
    // smbtorture smb2.lock.replay_smb3_specification_multi (MS-SMB2 3.3.5.14): a handle neither durable nor resilient.
    client c;
    client other(&c.store);
    two_on_one_shard(c, other);   // a shard that takes bindings, so the connection does multichannel
    c.offer_caps = cap_large_mtu | cap_multi_channel;
    c.negotiate({dialect_311});
    REQUIRE(c.sign_in("ann", "a-secret-of-twenty-chars-or-more") == status::success);
    REQUIRE(c.connect("files") == status::success);
    const std::vector<lock_element> take{{0, 100, lock_exclusive | lock_fail_immediately}};
    file_id f;
    REQUIRE(c.create("readme.txt", disp_open, 0, f, 0x0012019f) == status::success);
    REQUIRE(c.lock(f, take, nullptr, 0x11) == status::success);
    CHECK(c.lock(f, take, nullptr, 0x11) == status::success);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("a TREE_DISCONNECT that ends a waiting LOCK runs the rest of that LOCK's compound after it, never inside it "
          "(audit full-1 H1: a related TREE_DISCONNECT of the same tree erased it under the outer one)")
{
    client a;
    client b(&a.store);
    signed_in(a, "files");
    signed_in(b, "files");
    a.store.objects["w.bin"] = "w";
    file_id wa, wb;
    REQUIRE(a.create("w.bin", disp_open, 0, wa) == status::success);
    REQUIRE(b.create("w.bin", disp_open, 0, wb) == status::success);
    REQUIRE(a.lock(wa, {{0, 1, lock_exclusive | lock_fail_immediately}}) == status::success);
    // Frame A: b's LOCK of a's range, which waits, and a TREE_DISCONNECT related to it, which waits behind it.
    std::string lk;
    p16(lk, 48);
    p16(lk, 1);
    p32(lk, 0);
    lk += client::id_bytes(wb);
    p64(lk, 0);
    p64(lk, 1);
    p32(lk, lock_exclusive);
    p32(lk, 0);
    std::string tdis;
    p16(tdis, 4);
    p16(tdis, 0);
    using st = std::vector<uint32_t>;
    REQUIRE(compound_statuses(b, {{cmd::lock, lk}, {cmd::tree_disconnect, tdis, true}}) == st{status::pending});
    // Frame B: the tree disconnected. Its end of the LOCK answers the LOCK, then this TREE_DISCONNECT is done, and
    // only then does frame A's go on -- finding the tree gone. Before, frame A's ran inside this one and erased the
    // tree this one went on to erase (a use after free; it answered SUCCESS first).
    CHECK(compound_statuses(b, {{cmd::tree_disconnect, tdis}}) ==
          st{status::range_not_locked, status::success, status::network_name_deleted});
}

TEST_CASE("a LOGOFF that ends a waiting LOCK runs the rest of that LOCK's compound after it, and a LOGOFF behind a "
          "LOGOFF in one compound finds the session there once (audit full-1 H1)")
{
    client a;
    client b(&a.store);
    signed_in(a, "files");
    signed_in(b, "files");
    a.store.objects["w.bin"] = "w";
    file_id wa, wb;
    REQUIRE(a.create("w.bin", disp_open, 0, wa) == status::success);
    REQUIRE(b.create("w.bin", disp_open, 0, wb) == status::success);
    REQUIRE(a.lock(wa, {{0, 1, lock_exclusive | lock_fail_immediately}}) == status::success);
    std::string lk;
    p16(lk, 48);
    p16(lk, 1);
    p32(lk, 0);
    lk += client::id_bytes(wb);
    p64(lk, 0);
    p64(lk, 1);
    p32(lk, lock_exclusive);
    p32(lk, 0);
    const std::string off("\x04\0\0\0", 4);
    using st = std::vector<uint32_t>;
    REQUIRE(compound_statuses(b, {{cmd::lock, lk}, {cmd::logoff, off, true}}) == st{status::pending});
    // The LOCK's end, this LOGOFF, and only then the LOGOFF behind the LOCK, whose session is gone. Before, that one
    // ran inside this one and erased the session this one went on to read and erase (it answered SUCCESS first).
    CHECK(compound_statuses(b, {{cmd::logoff, off}}) ==
          st{status::range_not_locked, status::success, status::user_session_deleted});
    // Two in one compound: the second runs while the first is answered, and the first looks the session up again.
    CHECK(compound_statuses(a, {{cmd::logoff, off}, {cmd::logoff, off, true}}) == st{status::success, status::success});
    file_id again;
    CHECK(a.create("w.bin", disp_open, 0, again) == status::user_session_deleted);
}

TEST_CASE("a new file's AlSi is the allocation its open's queries answer, as its CREATE's answer says it")
{
    client c;
    signed_in(c, "files");
    std::string alsi;
    p64(alsi, 1000000);
    header h;
    const std::string body = create_with(c, "reserved.bin", disp_create, 0, 0, ctx_entry("AlSi", alsi, true), h);
    REQUIRE(h.status == status::success);
    // Rounded up to 4 KiB, as the answer's AllocationSize.
    CHECK(g64(body, 40) == 1003520);
    const file_id f{g64(body, 64), g64(body, 72)};
    std::string info;
    REQUIRE(c.query_info(f, info_file, fi_standard, info) == status::success);
    REQUIRE(info.size() >= 16);
    // smbtorture smb2.create.open: before, the query answered the bytes' 0.
    CHECK(g64(info, 0) == 1003520);
    CHECK(g64(info, 8) == 0);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("CREATE options Windows does not have over SMB 2 are NOT_SUPPORTED: a tree connection, a filter oplock, a file id that is a name")
{
    client c;
    signed_in(c, "files");
    file_id id;
    // smbtorture smb2.create.gentest's not_supported_mask 0x00102080; these three were OK (0x80, 0x100000) or
    // INVALID_PARAMETER (0x2000 with a name of more than eight bytes).
    CHECK(c.create("gen.dat", disp_open_if, 0x80, id) == status::not_supported);
    CHECK(c.create("gen.dat", disp_open_if, 0x100000, id) == status::not_supported);
    CHECK(c.create("gen.dat", disp_open_if, 0x2000, id) == status::not_supported);
    // An option of the defined ones beside them opens the file.
    REQUIRE(c.create("gen.dat", disp_open_if, 0x800, id) == status::success);
    REQUIRE(c.close(id) == status::success);
}

TEST_CASE("every answer of a compound is padded to eight bytes, the last one too; an answer alone is not (smbtorture "
          "smb2.compound.compound-padding)")
{
    client c;
    signed_in(c, "files");
    file_id f;
    REQUIRE(c.create("readme.txt", disp_open, 0, f) == status::success);
    std::string rd;
    p16(rd, 49);
    rd += '\0';
    rd += '\0';
    p32(rd, 3);
    p64(rd, 0);
    rd += client::id_bytes(f);
    p32(rd, 1);
    p32(rd, 0);
    p32(rd, 0);
    p16(rd, 0);
    p16(rd, 0);
    rd += '\0';
    // Two unrelated READs of three bytes in one compound, as the case sends them: 64 of header, 16 of head and 3 of
    // data, each padded to 88. Before, the last was 83.
    REQUIRE(compound_statuses(c, {{cmd::read, rd}, {cmd::read, rd}}) == std::vector<uint32_t>{status::success, status::success});
    REQUIRE(c.sent.size() == 1);
    std::string_view rest = std::string_view(c.sent[0]).substr(4);
    header h;
    REQUIRE(parse_header(rest, h));
    CHECK(h.next == 88);
    CHECK(rest.size() == 176);
    // One READ alone: no padding.
    REQUIRE(compound_statuses(c, {{cmd::read, rd}}) == std::vector<uint32_t>{status::success});
    REQUIRE(c.sent.size() == 1);
    CHECK(c.sent[0].size() == 4 + 83);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("a CHANGE_NOTIFY with related requests behind it in its compound is INTERNAL_ERROR, and they go on "
          "(smbtorture smb2.compound.interim2)")
{
    client c;
    signed_in(c, "files");
    std::string nt;
    p16(nt, 32);
    p16(nt, 1);          // WATCH_TREE
    p32(nt, 0x1000);
    nt += std::string(16, '\xFF');
    p32(nt, 0x3);        // FILE_NOTIFY_CHANGE_FILE_NAME | DIR_NAME
    p32(nt, 0);
    using st = std::vector<uint32_t>;
    // Before, the NOTIFY waited and the CLOSE behind it with it, for a change nobody made.
    CHECK(compound_statuses(c, {{cmd::create, create_body("docs", disp_open)}, {cmd::change_notify, nt, true},
                                {cmd::close, close_related_body(), true}}) ==
          st{status::success, status::internal_error, status::success});
}

TEST_CASE("a file set to be removed has no link left in FileStandardInformation (smbtorture smb2.setinfo)")
{
    client c;
    signed_in(c, "files");
    file_id f;
    REQUIRE(c.create("gone-soon.txt", disp_create, 0, f) == status::success);
    std::string info;
    REQUIRE(c.query_info(f, info_file, fi_standard, info) == status::success);
    REQUIRE(info.size() >= 22);
    CHECK(g32(info, 16) == 1);
    REQUIRE(c.set_delete(f) == status::success);
    REQUIRE(c.query_info(f, info_file, fi_standard, info) == status::success);
    // Before, one link beside DeletePending.
    CHECK(g32(info, 16) == 0);
    CHECK(info[20] == 1);
    REQUIRE(c.close(f) == status::success);
}

TEST_CASE("a named stream is renamed within its file: its bytes under the new name, the old name gone; a path is no "
          "stream's name (smbtorture smb2.streams.rename)")
{
    client c;
    signed_in(c, "files");
    file_id s;
    REQUIRE(c.create("readme.txt:one", disp_create, 0, s) == status::success);
    REQUIRE(c.write(s, 0, "stream bytes") == status::success);
    const auto rename_to = [&](const std::string& name, bool replace)
    {
        const std::string n = u16(name);
        std::string info(1, replace ? '\x01' : '\0');
        info += std::string(7, '\0');
        p64(info, 0);
        p32(info, static_cast<uint32_t>(n.size()));
        info += n;
        std::string b;
        p16(b, 33);
        b += static_cast<char>(info_file);
        b += static_cast<char>(fi_rename);
        p32(b, static_cast<uint32_t>(info.size()));
        p16(b, 64 + 32);
        p16(b, 0);
        p32(b, 0);
        b += client::id_bytes(s);
        header h;
        c.send(cmd::set_info, b + info, h);
        return h.status;
    };
    // Before, any rename of a stream was NOT_SUPPORTED.
    CHECK(rename_to("readme.txt:two", true) == status::sharing_violation);
    CHECK(rename_to(":two:$DATA", false) == status::success);
    REQUIRE(c.close(s) == status::success);
    file_id again;
    CHECK(c.create("readme.txt:one", disp_open, 0, again) == status::object_name_not_found);
    REQUIRE(c.create("readme.txt:two", disp_open, 0, again) == status::success);
    std::string got;
    CHECK(c.read(again, 0, 64, got) == status::success);
    CHECK(got == "stream bytes");
    REQUIRE(c.close(again) == status::success);
}
