// The SMB2 codec: the frame, the header, compounds, an SMB1 offer of SMB2, and each request read and answer written
// as MS-SMB2 2.2 lays them out.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "runtime/storage/smb/smb_codec.h"

using namespace socketley::storage::smb;

namespace
{

void p16(std::string& o, uint16_t v) { o += static_cast<char>(v & 0xff); o += static_cast<char>(v >> 8); }
void p32(std::string& o, uint32_t v) { p16(o, static_cast<uint16_t>(v)); p16(o, static_cast<uint16_t>(v >> 16)); }
void p64(std::string& o, uint64_t v) { p32(o, static_cast<uint32_t>(v)); p32(o, static_cast<uint32_t>(v >> 32)); }
uint16_t g16(std::string_view s, size_t at) { return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8); }
uint32_t g32(std::string_view s, size_t at) { return g16(s, at) | static_cast<uint32_t>(g16(s, at + 2)) << 16; }

std::string u16(std::string_view ascii)
{
    std::string o;
    for (const char c : ascii)
    {
        o += c;
        o += '\0';
    }
    return o;
}

std::string head(cmd c, uint64_t mid = 1, uint32_t next = 0, uint32_t flags = 0)
{
    header h;
    h.command    = static_cast<uint16_t>(c);
    h.message_id = mid;
    h.next       = next;
    h.flags      = flags;
    h.credits    = 1;
    h.tree_id    = 7;
    h.session_id = 0x1122334455667788ull;
    std::string o;
    write_header(o, h);
    return o;
}

}   // namespace

TEST_CASE("a header round-trips, sync and async, and anything else is no header")
{
    header h;
    h.credit_charge = 2;
    h.status        = status::pending;
    h.command       = static_cast<uint16_t>(cmd::read);
    h.credits       = 31;
    h.flags         = flag_response | flag_signed;
    h.next          = 0;
    h.message_id    = 0x0102030405060708ull;
    h.process_id    = 0xfeff;
    h.tree_id       = 9;
    h.session_id    = 0xabcdef;
    h.signature[0]  = 0x5a;
    std::string o;
    write_header(o, h);
    REQUIRE(o.size() == header_size);
    header back;
    REQUIRE(parse_header(o, back));
    CHECK(back.status == status::pending);
    CHECK(back.command == static_cast<uint16_t>(cmd::read));
    CHECK(back.message_id == h.message_id);
    CHECK(back.tree_id == 9);
    CHECK(back.process_id == 0xfeff);
    CHECK(back.signature[0] == 0x5a);
    h.flags |= flag_async;
    h.async_id = 0x99;
    o.clear();
    write_header(o, h);
    REQUIRE(parse_header(o, back));
    CHECK(back.async_id == 0x99);
    CHECK(back.tree_id == 0);
    CHECK_FALSE(parse_header(o.substr(0, 63), back));
    o[0] = '\xff';
    CHECK_FALSE(parse_header(o, back));
}

TEST_CASE("the Direct TCP frame, and a compound's messages by NextCommand")
{
    size_t len = 0;
    CHECK(frame_length(std::string("\0\0", 2), max_frame, len) == frame_status::need_more);
    CHECK(frame_length(std::string("\0\x01\x00\x40", 4), max_frame, len) == frame_status::ok);
    CHECK(len == 0x10040);
    CHECK(frame_length(std::string("\x85\0\0\x04", 4), max_frame, len) == frame_status::bad);
    CHECK(frame_length(std::string("\0\xff\xff\xff", 4), max_frame, len) == frame_status::bad);
    std::string f;
    write_frame_length(f, 0x123456);
    CHECK(f == std::string("\0\x12\x34\x56", 4));

    // Three messages, the middle related, each padded to eight bytes.
    std::string a = head(cmd::create, 1, 72) + std::string(8, 'a');
    std::string b = head(cmd::read, 2, 72, flag_related) + std::string(8, 'b');
    std::string c = head(cmd::close, 3) + std::string(5, 'c');
    std::vector<std::string_view> parts;
    // The frame outlives the views split_compound() gives into it.
    const std::string frame = a + b + c;
    REQUIRE(split_compound(frame, parts));
    REQUIRE(parts.size() == 3);
    CHECK(parts[0].size() == 72);
    CHECK(parts[2].size() == 69);
    header h;
    REQUIRE(parse_header(parts[1], h));
    CHECK((h.flags & flag_related));
    // A NextCommand that is not aligned, too small, or past the frame.
    std::string bad = head(cmd::create, 1, 70) + std::string(16, 'x');
    CHECK_FALSE(split_compound(bad, parts));
    bad = head(cmd::create, 1, 32) + std::string(64, 'x');
    CHECK_FALSE(split_compound(bad, parts));
    bad = head(cmd::create, 1, 4096) + std::string(8, 'x');
    CHECK_FALSE(split_compound(bad, parts));
    const std::string junk(64, 'x');
    CHECK_FALSE(split_compound(junk, parts));
}

TEST_CASE("an SMB1 NEGOTIATE that offers SMB2 is told apart from one that does not")
{
    const auto smb1 = [](std::string dialects)
    {
        std::string m("\xFFSMB\x72", 5);
        m += std::string(27, '\0');
        m += '\0';
        p16(m, static_cast<uint16_t>(dialects.size()));
        return m + dialects;
    };
    CHECK(smb1_negotiate(smb1(std::string("\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0", 34))) == smb1_offer::smb2_any);
    CHECK(smb1_negotiate(smb1(std::string("\x02NT LM 0.12\0\x02SMB 2.002\0", 23))) == smb1_offer::smb2_002);
    CHECK(smb1_negotiate(smb1(std::string("\x02NT LM 0.12\0", 12))) == smb1_offer::none);
    CHECK(smb1_negotiate("not smb at all, but long enough to be looked at") == smb1_offer::none);
}

TEST_CASE("a NEGOTIATE with 3.1.1's contexts, and the answer that chooses")
{
    std::string body;
    p16(body, 36);
    p16(body, 4);
    p16(body, security_signing_enabled);
    p16(body, 0);
    p32(body, cap_large_mtu | cap_encryption);
    body += std::string(16, '\x42');
    const size_t ctx_off_at = body.size();
    p32(body, 0);
    p16(body, 4);
    p16(body, 0);
    for (const uint16_t d : {dialect_202, dialect_210, dialect_300, dialect_311})
        p16(body, d);
    // Contexts, 8-byte aligned from the header's start.
    std::string msg = head(cmd::negotiate) + body;
    while (msg.size() % 8)
        msg += '\0';
    const uint32_t ctx_at = static_cast<uint32_t>(msg.size());
    for (int i = 0; i < 4; ++i)
        msg[header_size + ctx_off_at + static_cast<size_t>(i)] = static_cast<char>((ctx_at >> (8 * i)) & 0xff);
    const auto ctx = [&msg](uint16_t type, const std::string& data)
    {
        while (msg.size() % 8)
            msg += '\0';
        p16(msg, type);
        p16(msg, static_cast<uint16_t>(data.size()));
        p32(msg, 0);
        msg += data;
    };
    std::string pre;
    p16(pre, 1);
    p16(pre, 32);
    p16(pre, hash_sha512);
    pre += std::string(32, 's');
    ctx(ctx_preauth, pre);
    std::string enc;
    p16(enc, 2);
    p16(enc, cipher_aes128_gcm);
    p16(enc, cipher_aes128_ccm);
    ctx(ctx_encryption, enc);
    std::string sig;
    p16(sig, 2);
    p16(sig, sign_aes_gmac);
    p16(sig, sign_aes_cmac);
    ctx(ctx_signing, sig);
    ctx(ctx_netname, u16("nas.example"));

    negotiate_req r;
    REQUIRE(parse_negotiate(msg, r));
    CHECK(r.dialects == std::vector<uint16_t>{dialect_202, dialect_210, dialect_300, dialect_311});
    CHECK(r.client_guid[0] == 0x42);
    CHECK(r.has_preauth);
    CHECK(r.hashes == std::vector<uint16_t>{hash_sha512});
    CHECK(r.salt == std::string(32, 's'));
    CHECK(r.ciphers == std::vector<uint16_t>{cipher_aes128_gcm, cipher_aes128_ccm});
    CHECK(r.signing == std::vector<uint16_t>{sign_aes_gmac, sign_aes_cmac});
    CHECK(r.netname == "nas.example");
    // 3.1.1 offered without its preauth context, and contexts past the message, are refused.
    CHECK_FALSE(parse_negotiate(msg.substr(0, ctx_at + 4), r));

    negotiate_resp a;
    a.dialect = dialect_311;
    a.security_blob = "SPNEGO";
    a.salt = std::string(32, 'v');
    a.cipher = cipher_aes128_gcm;
    a.has_signing = true;
    a.signing = sign_aes_gmac;
    const std::string out = head(cmd::negotiate) + build_negotiate(a);
    CHECK(g16(out, 64) == 65);
    CHECK(g16(out, 68) == dialect_311);
    CHECK(g16(out, 70) == 3);
    CHECK(g16(out, 64 + 56) == 128);
    CHECK(out.substr(128, 6) == "SPNEGO");
    const uint32_t at = g32(out, 64 + 60);
    CHECK(at % 8 == 0);
    CHECK(g16(out, at) == ctx_preauth);
    CHECK(g16(out, at + 8) == 1);
    CHECK(g16(out, at + 10) == 32);
    CHECK(g16(out, at + 12) == hash_sha512);
    CHECK(out.find(std::string("\x02\0\x04\0\0\0\0\0\x01\0\x02\0", 12)) != std::string::npos);

    negotiate_resp old;
    old.dialect = dialect_210;
    const std::string o2 = build_negotiate(old);
    CHECK(o2.size() == 65);
    CHECK(g16(o2, 6) == 0);
}

TEST_CASE("SESSION_SETUP, TREE_CONNECT and the bodies of nothing")
{
    std::string b;
    p16(b, 25);
    b += '\0';
    b += '\x01';
    p32(b, 0);
    p32(b, 0);
    p16(b, 64 + 24);
    p16(b, 5);
    p64(b, 0);
    std::string msg = head(cmd::session_setup) + b + "TOKEN";
    session_setup_req s;
    REQUIRE(parse_session_setup(msg, s));
    CHECK(s.blob == "TOKEN");
    CHECK(s.security_mode == 1);
    msg[64 + 14] = 9;
    CHECK_FALSE(parse_session_setup(msg, s));
    const std::string resp = build_session_setup(session_guest, "OK");
    CHECK(g16(resp, 0) == 9);
    CHECK(g16(resp, 2) == session_guest);
    CHECK(g16(resp, 4) == 72);
    CHECK(resp.substr(8) == "OK");

    b.clear();
    p16(b, 9);
    p16(b, 0);
    p16(b, 64 + 8);
    p16(b, static_cast<uint16_t>(u16("\\\\nas\\fotos").size()));
    tree_connect_req t;
    REQUIRE(parse_tree_connect(head(cmd::tree_connect) + b + u16("\\\\nas\\fotos"), t));
    CHECK(t.path == "\\\\nas\\fotos");
    CHECK(build_tree_connect(share_disk, 0, 0, 0x1f01ff).size() == 16);
    CHECK(parse_empty(head(cmd::echo) + build_empty()));
    CHECK_FALSE(parse_empty(head(cmd::echo) + std::string("\x05\0\0\0", 4)));
    CHECK(build_error().size() == 9);
}

TEST_CASE("CREATE with its contexts, and the answer with its own")
{
    std::string b;
    p16(b, 57);
    b += '\0';
    b += '\x08';
    p32(b, 2);
    p64(b, 0);
    p64(b, 0);
    p32(b, 0x0012019f);
    p32(b, attr_normal);
    p32(b, 7);
    p32(b, disp_open_if);
    p32(b, opt_non_directory);
    const std::string name = u16("dir\\Bericht.docx");
    p16(b, 64 + 56);
    p16(b, static_cast<uint16_t>(name.size()));
    const size_t ctx_field = b.size();
    p32(b, 0);
    p32(b, 0);
    std::string msg = head(cmd::create) + b + name;
    while (msg.size() % 8)
        msg += '\0';
    const uint32_t ctx_at = static_cast<uint32_t>(msg.size());
    // Two contexts: MxAc with no data, then QFid with four bytes.
    std::string c1;
    p32(c1, 24);
    p16(c1, 16);
    p16(c1, 4);
    p16(c1, 0);
    p16(c1, 0);
    p32(c1, 0);
    c1 += "MxAc";
    c1 += std::string(4, '\0');
    std::string c2;
    p32(c2, 0);
    p16(c2, 16);
    p16(c2, 4);
    p16(c2, 0);
    p16(c2, 24);
    p32(c2, 4);
    c2 += "QFid";
    c2 += std::string(4, '\0');
    c2 += "data";
    msg += c1 + c2;
    for (int i = 0; i < 4; ++i)
    {
        msg[64 + ctx_field + static_cast<size_t>(i)] = static_cast<char>((ctx_at >> (8 * i)) & 0xff);
        msg[64 + ctx_field + 4 + static_cast<size_t>(i)] = static_cast<char>(((c1.size() + c2.size()) >> (8 * i)) & 0xff);
    }
    create_req r;
    REQUIRE(parse_create(msg, r));
    CHECK(r.name == "dir\\Bericht.docx");
    CHECK(r.oplock == 8);
    CHECK(r.disposition == disp_open_if);
    CHECK(r.share_access == 7);
    REQUIRE(r.contexts.size() == 2);
    CHECK(r.contexts[0].name == "MxAc");
    CHECK(r.contexts[0].data.empty());
    CHECK(r.contexts[1].name == "QFid");
    CHECK(r.contexts[1].data == "data");
    // A context whose Next is not aligned, and a name of odd length.
    std::string bad = msg;
    bad[ctx_at] = 23;
    CHECK_FALSE(parse_create(bad, r));
    bad = msg;
    bad[64 + 46] = static_cast<char>(name.size() - 1);
    CHECK_FALSE(parse_create(bad, r));
    // A context's name of fewer than four bytes, which Windows answers INVALID_PARAMETER (smbtorture smb2.create.blob,
    // "bad tag length"); four or more of any bytes is a context nobody knows, which is passed over.
    for (const char len : {'\0', '\1', '\3'})
    {
        bad = msg;
        bad[ctx_at + 6] = len;
        CHECK_FALSE(parse_create(bad, r));
    }

    create_resp a;
    a.action = action_created;
    a.id = {1, 2};
    a.basics.end_of_file = 1234;
    a.contexts = {{"MxAc", std::string(8, '\x01')}, {"QFid", std::string(32, '\x02')}};
    const std::string out = build_create(a);
    CHECK(g16(out, 0) == 89);
    CHECK(g32(out, 4) == action_created);
    CHECK(g32(out, 80) == 64 + 88);
    const uint32_t next = g32(out, 88);
    CHECK(next % 8 == 0);
    CHECK(out.substr(88 + 16, 4) == "MxAc");
    CHECK(out.substr(88 + next + 16, 4) == "QFid");
    CHECK(g32(out, 88 + next) == 0);
}

TEST_CASE("CLOSE, READ, WRITE, QUERY_DIRECTORY, QUERY_INFO, SET_INFO, IOCTL, LOCK and CHANGE_NOTIFY")
{
    std::string b;
    p16(b, 24);
    p16(b, close_postquery);
    p32(b, 0);
    p64(b, 5);
    p64(b, 6);
    close_req c;
    REQUIRE(parse_close(head(cmd::close) + b, c));
    CHECK(c.id == file_id{5, 6});
    CHECK(c.flags == close_postquery);
    CHECK(build_close(0, {}).size() == 60);

    b.clear();
    p16(b, 49);
    b += '\0';
    b += '\0';
    p32(b, 65536);
    p64(b, 1u << 20);
    p64(b, 5);
    p64(b, 6);
    p32(b, 1);
    p32(b, 0);
    p32(b, 0);
    p16(b, 0);
    p16(b, 0);
    b += '\0';
    read_req rd;
    REQUIRE(parse_read(head(cmd::read) + b, rd));
    CHECK(rd.length == 65536);
    CHECK(rd.offset == 1u << 20);
    CHECK(build_read_head(3).size() == 16);
    CHECK(static_cast<uint8_t>(build_read_head(3)[2]) == read_data_offset);

    b.clear();
    p16(b, 49);
    p16(b, 64 + 48);
    p32(b, 5);
    p64(b, 100);
    p64(b, 5);
    p64(b, 6);
    p32(b, 0);
    p32(b, 0);
    p16(b, 0);
    p16(b, 0);
    p32(b, 1);
    write_req w;
    // Each message a named string, since write_req.data is a view into it.
    const std::string whole = head(cmd::write) + b + "hello";
    REQUIRE(parse_write(whole, w));
    CHECK(w.data == "hello");
    CHECK(w.offset == 100);
    CHECK(w.flags == 1);
    const std::string short_by_one = head(cmd::write) + b + "hell";
    CHECK_FALSE(parse_write(short_by_one, w));
    CHECK(g32(build_write(5), 4) == 5);

    b.clear();
    p16(b, 33);
    b += '\x25';
    b += static_cast<char>(dir_restart);
    p32(b, 0);
    p64(b, 5);
    p64(b, 6);
    p16(b, 64 + 32);
    p16(b, 2);
    p32(b, 65536);
    query_directory_req q;
    REQUIRE(parse_query_directory(head(cmd::query_directory) + b + u16("*"), q));
    CHECK(q.info_class == 0x25);
    CHECK(q.pattern == "*");
    CHECK(q.output_length == 65536);
    CHECK(g16(build_buffer_resp("xyz"), 2) == 72);

    b.clear();
    p16(b, 41);
    b += static_cast<char>(info_file);
    b += '\x12';
    p32(b, 4096);
    p16(b, 0);
    p16(b, 0);
    p32(b, 0);
    p32(b, 0);
    p32(b, 0);
    p64(b, 5);
    p64(b, 6);
    query_info_req qi;
    const std::string qmsg = head(cmd::query_info) + b;
    REQUIRE(parse_query_info(qmsg, qi));
    CHECK(qi.info_class == 0x12);
    CHECK(qi.id == file_id{5, 6});

    b.clear();
    p16(b, 33);
    b += static_cast<char>(info_file);
    b += '\x0a';
    p32(b, 3);
    p16(b, 64 + 32);
    p16(b, 0);
    p32(b, 0);
    p64(b, 5);
    p64(b, 6);
    set_info_req si;
    const std::string smsg = head(cmd::set_info) + b + "abc";
    REQUIRE(parse_set_info(smsg, si));
    CHECK(si.buffer == "abc");
    CHECK(si.info_class == 0x0a);
    CHECK(build_set_info().size() == 2);

    b.clear();
    p16(b, 57);
    p16(b, 0);
    p32(b, fsctl_validate_negotiate_info);
    p64(b, ~0ull);
    p64(b, ~0ull);
    p32(b, 64 + 56);
    p32(b, 4);
    p32(b, 0);
    p32(b, 0);
    p32(b, 0);
    p32(b, 24);
    p32(b, ioctl_is_fsctl);
    p32(b, 0);
    ioctl_req io;
    const std::string imsg = head(cmd::ioctl) + b + "data";
    REQUIRE(parse_ioctl(imsg, io));
    CHECK(io.ctl_code == fsctl_validate_negotiate_info);
    CHECK(io.input == "data");
    CHECK(io.max_output == 24);
    const std::string ir = build_ioctl(io.ctl_code, io.id, "out");
    CHECK(g16(ir, 0) == 49);
    CHECK(g32(ir, 32) == 112);
    CHECK(ir.substr(48) == "out");

    b.clear();
    p16(b, 48);
    p16(b, 2);
    p32(b, 0);
    p64(b, 5);
    p64(b, 6);
    for (int i = 0; i < 2; ++i)
    {
        p64(b, static_cast<uint64_t>(i) * 100);
        p64(b, 10);
        p32(b, lock_exclusive | lock_fail_immediately);
        p32(b, 0);
    }
    lock_req l;
    REQUIRE(parse_lock(head(cmd::lock) + b, l));
    REQUIRE(l.locks.size() == 2);
    CHECK(l.locks[1].offset == 100);
    CHECK_FALSE(parse_lock(head(cmd::lock) + b.substr(0, b.size() - 1), l));

    b.clear();
    p16(b, 32);
    p16(b, notify_watch_tree);
    p32(b, 4096);
    p64(b, 5);
    p64(b, 6);
    p32(b, 0x17);
    p32(b, 0);
    change_notify_req n;
    REQUIRE(parse_change_notify(head(cmd::change_notify) + b, n));
    CHECK(n.filter == 0x17);
    CHECK(n.flags == notify_watch_tree);
}

TEST_CASE("CHANGE_NOTIFY's entries are 4-byte aligned, chained by NextEntryOffset, named in UTF-16 with backslashes")
{
    const std::string info = build_notify_info({{action_renamed_old, "a.txt"}, {action_renamed_new, "sub/bb.txt"}});
    auto u32 = [&](size_t at)
    {
        return static_cast<uint32_t>(static_cast<uint8_t>(info[at])) | static_cast<uint32_t>(static_cast<uint8_t>(info[at + 1])) << 8 |
               static_cast<uint32_t>(static_cast<uint8_t>(info[at + 2])) << 16 | static_cast<uint32_t>(static_cast<uint8_t>(info[at + 3])) << 24;
    };
    // The first: 12 bytes of fields and "a.txt" in UTF-16 (10), padded to 24 for the next.
    CHECK(u32(0) == 24);
    CHECK(u32(4) == action_renamed_old);
    CHECK(u32(8) == 10);
    CHECK(info.substr(12, 2) == std::string("a\0", 2));
    // The last points at nothing, and its name's separator is a backslash.
    CHECK(u32(24) == 0);
    CHECK(u32(28) == action_renamed_new);
    CHECK(u32(32) == 20);
    CHECK(info.substr(36 + 6, 2) == std::string("\\\0", 2));
    CHECK(info.size() == 36 + 20);
    CHECK(build_notify_info({}).empty());
    // Counted as each change comes, the length is the answer's: with the padding between, and none after the last.
    std::vector<std::pair<uint32_t, std::string>> many;
    size_t counted = 0;
    for (const char* name : {"a", "sub/bb.txt", "\xC3\xBC" "ber.docx", "\xF0\x9F\x98\x80", "abc", "\xFF not a name"})
    {
        many.emplace_back(action_renamed_new, name);
        counted = notify_info_size(counted, name);
        CHECK(counted == build_notify_info(many).size());
    }
}
