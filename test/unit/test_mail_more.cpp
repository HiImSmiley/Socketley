#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "thread_cpu.h"
#include <chrono>
#include <cmath>

#include <ctime>
#include <random>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <unistd.h>

#include "runtime/mail/imap_utf7.h"
#include "runtime/mail/mail_bayes.h"
#include "runtime/mail/mail_content.h"
#include "shared/crypto/sasl_bearer.h"
#include "runtime/mail/mail_setup.h"
#include "runtime/mail/mail_greylist.h"
#include "runtime/mail/mail_mbox.h"
#include "runtime/mail/mail_mime.h"
#include "runtime/mail/imap_store.h"
#include "runtime/mail/dav_store.h"
#include "shared/http/dav_xml.h"
#include "runtime/mail/mail_reports.h"
#include "runtime/mail/mail_verify.h"
#include "runtime/mail/mail_rspamd.h"
#include "runtime/mail/mail_srs.h"
#include "runtime/mail/mail_text.h"
#include "runtime/mail/mail_compose.h"
#include "runtime/mail/pop3_session.h"
#include "shared/crypto/mac.h"
#include "shared/util/ascii.h"
#include "shared/util/base64.h"
#include "shared/util/xml_doc.h"
#include "shared/http/conditional.h"
#include "shared/util/civil_time.h"
#include "shared/util/inflate.h"

using namespace socketley::mail;

TEST_CASE("SRS: a forwarded sender is rewritten under this domain and read back, and a forged or old one is not")
{
    const std::string key = "a secret of the runtime's own";
    const int64_t day = 20000;
    const std::string fwd = srs::forward("alice@origin.test", "fwd.test", key, day);
    CHECK(fwd.starts_with("SRS0="));
    CHECK(fwd.ends_with("=origin.test=alice@fwd.test"));
    // The hash is eight base32 characters, 40 bits that folding case does not shrink.
    CHECK(fwd.find('=', 5) == 13);
    CHECK(fwd.substr(5, 8).find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == std::string::npos);
    CHECK(srs::reverse(fwd, "fwd.test", key, day) == "alice@origin.test");
    CHECK(srs::reverse(fwd, "fwd.test", key, day + 21) == "alice@origin.test");
    CHECK(srs::reverse(fwd, "fwd.test", key, day + 22).empty());
    // The stamp counts days modulo 1024, and a day after the wrap is still one day.
    const std::string wrap = srs::forward("bob@x.test", "fwd.test", key, 1023);
    CHECK(srs::reverse(wrap, "fwd.test", key, 1024) == "bob@x.test");
    CHECK(srs::reverse(fwd, "fwd.test", "another key", day).empty());
    std::string forged = fwd;
    forged.replace(forged.find("alice@"), 5, "mallo");
    CHECK(srs::reverse(forged, "fwd.test", key, day).empty());
    // Case folded on the way still reads.
    std::string folded = fwd;
    for (char& c : folded)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    CHECK(srs::reverse(folded, "fwd.test", key, day) == "alice@origin.test");
    // A second forwarder makes SRS1, which goes back to the first forwarder as its own SRS0.
    const std::string again = srs::forward(fwd, "second.test", "second key", day);
    CHECK(again.starts_with("SRS1="));
    CHECK(again.find("=fwd.test==") != std::string::npos);
    CHECK(srs::reverse(again, "second.test", "second key", day) == fwd);
    // An SRS1 address is as old as the first forwarder's stamp inside it.
    CHECK(srs::reverse(again, "second.test", "second key", day + 21) == fwd);
    CHECK(srs::reverse(again, "second.test", "second key", day + 22).empty());
    // The four base64 characters of a pre-release build, about 21 bits, are not read back even with the right MAC.
    const int64_t late = 20810;
    const std::string stamp = srs::forward("carol@origin.test", "fwd.test", key, late).substr(14, 2);
    std::string signed_text = stamp + "origin.testcarol";
    socketley::ascii::lower_in_place(signed_text);
    const std::string old_hash = socketley::base64::encode(socketley::crypto::hmac_sha1(key, signed_text)).substr(0, 4);
    const std::string old_form = "SRS0=" + old_hash + "=" + stamp + "=origin.test=carol@fwd.test";
    CHECK(srs::reverse(old_form, "fwd.test", key, late).empty());
    // The hash binds where the host ends, so one address does not vouch for another split of the same characters.
    const std::string split = srs::forward("ictim.orgbob@v", "fwd.test", key, day);
    CHECK(srs::reverse(split, "fwd.test", key, day) == "ictim.orgbob@v");
    std::string moved = split;
    moved.replace(moved.find("=v=ictim.orgbob@"), 16, "=victim.org=bob@");
    CHECK(moved.find("=victim.org=bob@fwd.test") != std::string::npos);
    CHECK(srs::reverse(moved, "fwd.test", key, day).empty());
    // An SRS1 first forwarder holding '=' is not vouched for, so its '=' cannot become the end of a shorter host.
    const std::string t = split.substr(14, 2);
    const std::string first = "SRS0=ABCDEFGH=" + t + "=h=l@";
    CHECK(srs::forward(first + "a=b", "second.test", "second key", day) == first + "a=b");
    const std::string honest = srs::forward(first + "ab", "second.test", "second key", day);
    CHECK(honest.starts_with("SRS1="));
    CHECK(srs::reverse(honest, "second.test", "second key", day) == first + "ab");
    // A bounce, a sender of this domain and a non-SRS address are left alone.
    CHECK(srs::forward("", "fwd.test", key, day).empty());
    CHECK(srs::forward("me@fwd.test", "fwd.test", key, day) == "me@fwd.test");
    CHECK(srs::reverse("alice@fwd.test", "fwd.test", key, day).empty());
}

TEST_CASE("greylist: a first triplet waits, one that comes back after the delay passes and is let by after")
{
    const std::string dir = "/tmp/test-mail-greylist-" + std::to_string(::getpid());
    std::filesystem::create_directories(dir);
    greylist a(dir + "/g", 300000), b(dir + "/g", 300000);
    const int64_t t0 = 1'700'000'000'000;
    CHECK(greylist::network_of("192.0.2.77") == "192.0.2.0/24");
    CHECK(greylist::network_of("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64");
    const std::string net = greylist::network_of("192.0.2.77");
    CHECK(a.check(net, "s@x.test", "r@y.test", t0) == 300);
    CHECK(a.check(net, "s@x.test", "r@y.test", t0 + 60000) == 240);
    // Another shard reads what this one wrote.
    CHECK(b.check(net, "s@x.test", "r@y.test", t0 + 120000) == 180);
    CHECK(b.check(net, "s@x.test", "r@y.test", t0 + 300000) == 0);
    CHECK(a.check(net, "s@x.test", "r@y.test", t0 + 400000) == 0);
    CHECK(a.check(greylist::network_of("192.0.2.200"), "S@X.test", "r@y.test", t0 + 400000) == 0);
    CHECK(a.check(net, "other@x.test", "r@y.test", t0 + 400000) == 300);
    // One that comes back past a day starts again.
    CHECK(a.check(net, "late@x.test", "r@y.test", t0) == 300);
    CHECK(a.check(net, "late@x.test", "r@y.test", t0 + greylist::retry_window_ms + 1) == 300);
    std::filesystem::remove_all(dir);
}

namespace
{

struct pop_hooks : pop3_session::hooks
{
    std::string out;
    std::vector<uint32_t> removed;
    bool closed{false};
    std::vector<pop3_session::message> drop{{3, 0, "k3"}, {7, 0, "k7"}};
    std::string m3 = "From: a@x.test\r\nSubject: one\r\n\r\nline 1\r\n.dot line\r\nline 3\r\n";
    std::string m7 = "Subject: two\r\n\r\nbody\r\n";
    void reply(std::string_view b) override { out.append(b); }
    void start_tls() override {}
    void login(std::string u, std::string p, std::function<void(account, std::string)> done) override
    {
        done(u == "alice" && p == "pw" ? account::yes : account::no, u);
    }
    void maildrop(const std::string&, std::function<void(bool, uint32_t, std::vector<pop3_session::message>)> done) override
    {
        drop[0].size = m3.size();
        drop[1].size = m7.size();
        done(true, 42, drop);
    }
    void read(const pop3_session::message& m, std::function<void(std::shared_ptr<const std::string>)> done) override
    {
        done(std::make_shared<const std::string>(m.uid == 3 ? m3 : m7));
    }
    void remove(const std::string&, std::vector<uint32_t> uids, std::function<void(bool)> done) override
    {
        removed = uids;
        done(true);
    }
    void close() override { closed = true; }
    std::string take()
    {
        std::string s = std::move(out);
        out.clear();
        return s;
    }
};

}   // namespace

TEST_CASE("POP3: a sign-in, STAT, LIST, UIDL, RETR dot-stuffed, TOP, DELE taken back by RSET, and QUIT removing")
{
    pop_hooks h;
    pop3_config cfg;
    cfg.hostname = "mx.test";
    cfg.tls_offered = true;
    pop3_session s(cfg, h);
    s.greet();
    // The greeting names no host, which whoever connects to the address would learn.
    CHECK(h.take() == "+OK POP3 ready\r\n");
    s.input("CAPA\r\n");
    std::string capa = h.take();
    CHECK(capa.find("STLS\r\n") != std::string::npos);
    CHECK(capa.find("USER\r\n") == std::string::npos);
    s.input("USER alice\r\n");
    CHECK(h.take().starts_with("-ERR [AUTH]"));
    s.tls_started();
    s.input("USER alice\r\nPASS wrong\r\n");
    CHECK(h.take() == "+OK send the password\r\n-ERR [AUTH] authentication failed\r\n");
    s.input("STAT\r\n");
    CHECK(h.take().starts_with("-ERR sign in first"));
    s.input("AUTH PLAIN AGFsaWNlAHB3\r\n");
    CHECK(h.take() == "+OK maildrop has 2 messages\r\n");
    s.input("STAT\r\nLIST\r\nUIDL 2\r\n");
    CHECK(h.take() == "+OK 2 " + std::to_string(h.m3.size() + h.m7.size()) + "\r\n+OK\r\n1 " +
                          std::to_string(h.m3.size()) + "\r\n2 " + std::to_string(h.m7.size()) +
                          "\r\n.\r\n+OK 2 42.7\r\n");
    s.input("RETR 1\r\n");
    CHECK(h.take() == "+OK\r\nFrom: a@x.test\r\nSubject: one\r\n\r\nline 1\r\n..dot line\r\nline 3\r\n.\r\n");
    s.input("TOP 1 1\r\n");
    CHECK(h.take() == "+OK\r\nFrom: a@x.test\r\nSubject: one\r\n\r\nline 1\r\n.\r\n");
    s.input("DELE 1\r\nDELE 1\r\nLIST\r\nRSET\r\nDELE 2\r\nQUIT\r\n");
    const std::string tail = h.take();
    CHECK(tail.find("-ERR no such message") != std::string::npos);
    CHECK(tail.find("+OK\r\n2 ") != std::string::npos);
    CHECK(tail.ends_with("+OK closing\r\n"));
    CHECK(h.removed == std::vector<uint32_t>{7});
    CHECK(h.closed);
}

TEST_CASE("POP3: RETR stuffs every line that starts with a dot, and only those, in any message")
{
    // Line by line, as RETR was written first.
    const auto by_line = [](std::string_view m) {
        std::string out = "+OK\r\n";
        for (size_t at = 0; at < m.size();)
        {
            const size_t nl = m.find("\r\n", at);
            const std::string_view l = m.substr(at, nl == std::string_view::npos ? std::string_view::npos : nl - at);
            at = nl == std::string_view::npos ? m.size() : nl + 2;
            if (l.starts_with('.'))
                out += '.';
            out.append(l).append("\r\n");
        }
        return out + ".\r\n";
    };
    std::mt19937 rnd(3);
    const char pick[] = {'.', '.', '\r', '\n', 'a', 'b', ' '};
    std::vector<std::string> messages = {"", ".", "..", ".\r\n", "a\r\n.", "\r\n.\r\n.", "a\r", "a\n.b", "x\r\n\r\n"};
    for (int i = 0; i < 400; ++i)
    {
        std::string m;
        const size_t len = rnd() % 64;
        for (size_t k = 0; k < len; ++k)
            m += pick[rnd() % sizeof pick];
        messages.push_back(m);
    }
    size_t differ = 0;
    for (const auto& m : messages)
    {
        pop_hooks h;
        h.m3 = m;
        pop3_config cfg;
        cfg.hostname = "mx.test";
        cfg.login_in_clear = true;
        pop3_session s(cfg, h);
        s.greet();
        s.input("USER alice\r\nPASS pw\r\n");
        h.take();
        s.input("RETR 1\r\n");
        differ += h.take() != by_line(m);
    }
    CHECK(differ == 0);
}

TEST_CASE("POP3: a USER given before STLS, which anyone between could have written, is not taken after it")
{
    pop_hooks h;
    pop3_config cfg;
    cfg.hostname = "mx.test";
    cfg.tls_offered = true;
    cfg.login_in_clear = true;
    pop3_session s(cfg, h);
    s.greet();
    h.take();
    s.input("USER alice\r\n");
    CHECK(h.take() == "+OK send the password\r\n");
    s.input("STLS\r\n");
    CHECK(h.take() == "+OK begin TLS negotiation\r\n");
    s.tls_started();
    s.input("PASS pw\r\n");
    CHECK(h.take().starts_with("-ERR USER first"));
    s.input("STAT\r\n");
    CHECK(h.take().starts_with("-ERR sign in first"));
    // Nor an AUTH that waits for its response.
    pop3_session s2(cfg, h);
    s2.greet();
    h.take();
    s2.input("AUTH PLAIN\r\n");
    h.take();
    s2.tls_started();
    s2.input("AGFsaWNlAHB3\r\n");
    CHECK(h.take().starts_with("-ERR"));
    s2.input("STAT\r\n");
    CHECK(h.take().starts_with("-ERR sign in first"));
}

TEST_CASE("modified UTF-7: RFC 3501's example, an astral character, & and what does not decode")
{
    using namespace socketley::mail;
    CHECK(imap_utf7::encode("~peter/mail/\xe5\x8f\xb0\xe5\x8c\x97/\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e") ==
          "~peter/mail/&U,BTFw-/&ZeVnLIqe-");
    CHECK(imap_utf7::decode("~peter/mail/&U,BTFw-/&ZeVnLIqe-") ==
          "~peter/mail/\xe5\x8f\xb0\xe5\x8c\x97/\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e");
    CHECK(imap_utf7::encode("A&B") == "A&-B");
    CHECK(imap_utf7::decode("A&-B") == "A&B");
    CHECK(imap_utf7::decode(imap_utf7::encode("\xf0\x9f\x98\x80 Smile")) == "\xf0\x9f\x98\x80 Smile");
    CHECK(imap_utf7::encode("Entw\xc3\xbcrfe") == "Entw&APw-rfe");
    CHECK(imap_utf7::decode("&AGE-").empty());
    CHECK(imap_utf7::decode("&Jjo").empty());
    CHECK(imap_utf7::encode("\xff").empty());
}

TEST_CASE("reports: a day's DMARC rows and TLS sessions become gzip'd RFC 7489 XML and RFC 8460 JSON once it ends")
{
    reports r;
    reports::dmarc_seen s;
    s.policy_domain = "origin.test";
    s.rua = "mailto:dmarc@origin.test!10m, mailto:copy@else.test";
    s.p = "reject";
    s.header_from = "origin.test";
    s.source_ip = "192.0.2.1";
    s.disposition = "reject";
    s.dkim = {{"origin.test", "fail"}};
    s.spf_domain = "origin.test";
    s.spf_result = "fail";
    r.dmarc(s);
    r.dmarc(s);
    r.tls("dest.test", "sts", {"version: STSv1", "mode: enforce"}, "mx.dest.test", false, "certificate-host-mismatch",
          "198.51.100.5", "203.0.113.1");
    r.tls("dest.test", "sts", {"version: STSv1", "mode: enforce"}, "mx.dest.test", true, "", "", "203.0.113.1");
    const int64_t now = ::time(nullptr);
    CHECK(r.due(now, "mx.here.test", "postmaster@here.test").empty());
    const auto out = r.due(now + 2 * 86400, "mx.here.test", "postmaster@here.test");
    REQUIRE(out.size() == 2);
    const auto unzip = [](const std::string& gz) {
        REQUIRE(gz.size() > 18);
        socketley::inflater in;
        in.feed(reinterpret_cast<const uint8_t*>(gz.data()) + 10, gz.size() - 18);
        std::string text;
        in.run(text, 1u << 20);
        return text;
    };
    CHECK(out[0].to == std::vector<std::string>{"dmarc@origin.test", "copy@else.test"});
    CHECK(out[0].filename.starts_with("mx.here.test!origin.test!"));
    const std::string x = unzip(out[0].data);
    CHECK(x.find("<count>2</count>") != std::string::npos);
    CHECK(x.find("<disposition>reject</disposition>") != std::string::npos);
    CHECK(x.find("<p>reject</p>") != std::string::npos);
    CHECK(out[1].to.empty());
    CHECK(out[1].content_type == "application/tlsrpt+gzip");
    const std::string j = unzip(out[1].data);
    CHECK(j.find("\"total-successful-session-count\":1,\"total-failure-session-count\":1") != std::string::npos);
    CHECK(j.find("\"result-type\":\"certificate-host-mismatch\"") != std::string::npos);
    CHECK(r.due(now + 2 * 86400, "mx.here.test", "postmaster@here.test").empty());
}

TEST_CASE("rspamd: the top-level score, not a symbol's, and the levels spamtest reads")
{
    const std::string body = R"({"symbols":{"A":{"score":9.5,"name":"A"}},"score": 7.25 ,"required_score":15,)"
                             R"("action":"add header","messages":{}})";
    CHECK(json_member(body, "score") == "7.25");
    CHECK(json_member(body, "required_score") == "15");
    CHECK(json_member(body, "action") == "add header");
    CHECK(json_member(body, "name").empty());
    spam_verdict v;
    CHECK(v.level() == 0);
    v.scored = true;
    v.score = 7.5;
    v.required = 15;
    CHECK(v.level() == 6);
    CHECK(v.percent() == 50);
    v.score = -2;
    CHECK(v.level() == 1);
    v.score = 40;
    CHECK(v.level() == 10);
}

namespace
{

// A message with what search reads in every form: a folded header, encoded words, a quoted-printable text part, a
// base64 text part in another charset, and an attachment.
std::string search_message()
{
    return "From: =?UTF-8?Q?J=C3=BCrgen_M=C3=BCller?= <jm@else.test>\r\n"
           "To: alice@example.test\r\n"
           "Subject: a subject that is folded\r\n"
           " over two lines\r\n"
           "Message-ID: <s1@else.test>\r\n"
           "MIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=b\r\n"
           "\r\n"
           "--b\r\n"
           "Content-Type: text/plain; charset=utf-8\r\n"
           "Content-Transfer-Encoding: quoted-printable\r\n"
           "\r\n"
           "Gr=C3=BC=C3=9Fe aus K=C3=B6ln, the meeting is at noon and the long word is extraordin=\r\n"
           "arily split\r\n"
           "--b\r\n"
           "Content-Type: text/plain; charset=iso-8859-1\r\n"
           "Content-Transfer-Encoding: base64\r\n"
           "\r\n"
           "U2No9m5lIEfkc3RlIGluIExhdGluLTE=\r\n"
           "--b\r\n"
           "Content-Type: application/octet-stream\r\n"
           "Content-Disposition: attachment; filename=report.bin\r\n"
           "Content-Transfer-Encoding: base64\r\n"
           "\r\n"
           "c2VjcmV0aW5zaWRldGhlYXR0YWNobWVudA==\r\n"
           "--b--\r\n";
}

}   // namespace

TEST_CASE("search: what a client looks for is found decoded, and what an attachment holds is not")
{
    const std::string msg = search_message();
    const std::string_view head = header_block(msg);
    const mime::part root = mime::parse(msg);
    // A quoted-printable soft break, and a charset undone.
    CHECK(body_has(msg, head, &root, "extraordinarily"));
    // Unicode letters fold as ASCII ones do (text::casefold, ß as ss): the capitals find the text.
    CHECK(body_has(msg, head, &root, "GRÜSSE AUS KÖLN"));
    CHECK(body_has(msg, head, &root, "GRÜßE AUS KÖLN"));
    CHECK(body_has(msg, head, &root, "Grüße aus Köln"));
    CHECK(body_has(msg, head, &root, "schöne gäste"));
    // As written, too.
    CHECK(body_has(msg, head, &root, "K=C3=B6ln"));
    // An encoded word, and a header the body does not hold.
    CHECK(header_has(head, "From", "jürgen müller"));
    CHECK(text_has(msg, head, &root, "jürgen"));
    CHECK(body_has(msg, head, &root, "jürgen") == false);
    // What only an attachment holds, written or decoded, is nowhere; its name is in its part's header.
    CHECK(text_has(msg, head, &root, "c2VjcmV0") == false);
    CHECK(text_has(msg, head, &root, "secretinside") == false);
    CHECK(text_has(msg, head, &root, "report.bin"));
}

TEST_CASE("search: what the index keeps of a message answers every search as the message itself does")
{
    const std::vector<std::string> msgs = {
        search_message(),
        "From: a@x.test\r\nSubject: seam test\r\n\r\nSeamword starts the body\r\n",
        "To: a@x.test,\r\n\tbob@example.test\r\nSubject: Project\r\n Phoenix\r\nContent-Type: application/pdf\r\n\r\nJVBERi0=\r\n",
    };
    for (const std::string& msg : msgs)
    {
        const std::string_view head = header_block(msg);
        const mime::part root = mime::parse(msg);
        const message_text read(msg, head, &root);
        const kept_fields k = kept_of(msg, &root);
        const message_text kept = message_text::kept(k.head, k.rest, k.body);
        CHECK(kept.head() == head);
        // And as the index's document, written and read back: a text written as decoded is kept once.
        std::string json;
        socketley::search::write_json(json, kept_document(1, msg));
        kept_doc doc;
        REQUIRE(doc.read(json));
        const message_text stored = doc.text();
        CHECK(stored.head() == head);
        std::vector<std::string> a, b;
        read.body_texts(a);
        kept.body_texts(b);
        CHECK(a == b);
        // Every needle of one to twenty bytes the message holds, and a few it does not.
        std::vector<std::string> needles = {"zzz", "seam test\r\n\r\nSeam", "test\r\n\r\nSeamword", "Project Phoenix",
                                            "c2VjcmV0", "jürgen", "Grüße aus Köln"};
        for (size_t at = 0; at < msg.size(); at += 7)
            for (size_t n = 1; n <= 20 && at + n <= msg.size(); n += 3)
                needles.push_back(msg.substr(at, n));
        for (const std::string& n : needles)
        {
            INFO(n);
            CHECK(read.text_has(n) == kept.text_has(n));
            CHECK(read.body_has(n) == kept.body_has(n));
            CHECK(read.text_has(n) == stored.text_has(n));
            CHECK(read.body_has(n) == stored.body_has(n));
            for (const char* name : {"", "From", "To", "Subject"})
                CHECK(read.header_has(name, n) == kept.header_has(name, n));
        }
    }
}

TEST_CASE("search: contains_ci finds just what a plain scan with letters of either case alike finds")
{
    // Few letters, both cases and a byte past ASCII, so needles repeat themselves and their first letter is everywhere.
    std::mt19937 rng(11);
    const std::string alphabet = "aAbBn \xc3";
    const auto random_text = [&](size_t n) {
        std::string t;
        for (size_t i = 0; i < n; ++i)
            t += alphabet[rng() % alphabet.size()];
        return t;
    };
    const auto plain = [](std::string_view hay, std::string_view needle) {
        for (size_t i = 0; i + needle.size() <= hay.size(); ++i)
        {
            size_t k = 0;
            while (k < needle.size() && socketley::ascii::lower(hay[i + k]) == socketley::ascii::lower(needle[k]))
                ++k;
            if (k == needle.size())
                return true;
        }
        return false;
    };
    size_t wrong = 0, found = 0;
    for (int round = 0; round < 20000; ++round)
    {
        const std::string hay = random_text(rng() % 40), needle = random_text(1 + rng() % 6);
        const bool want = plain(hay, needle);
        found += want;
        wrong += contains_ci(hay, needle) != want;
    }
    CHECK(wrong == 0);
    // Both answers came up often enough to mean something.
    CHECK(found > 2000);
    CHECK(found < 18000);
    // A needle longer than the stack holds, and one of a repeated letter that falls back at its last byte.
    const std::string long_needle = std::string(100, 'a') + "B";
    CHECK(contains_ci(std::string(300, 'A') + "b", long_needle));
    CHECK(contains_ci(std::string(300, 'A') + "c", long_needle) == false);
}

TEST_CASE("search: a message's trigram filter lets through every string the search finds in it")
{
    const std::string msg = search_message();
    const std::string_view head = header_block(msg);
    const mime::part root = mime::parse(msg);
    const std::string filter = text_filter(msg, head, &root);
    // Every piece of the message as written, of its decoded text and of its headers as a client reads them.
    std::vector<std::string> sources = {msg, "Grüße aus Köln, the meeting is at noon and the long word is extraordinarily split",
                                        "Schöne Gäste in Latin-1", "Jürgen Müller <jm@else.test>",
                                        "a subject that is folded over two lines"};
    size_t tried = 0, missed = 0;
    for (const auto& src : sources)
        for (size_t len = 3; len <= 12; ++len)
            for (size_t at = 0; at + len <= src.size(); ++at)
            {
                const std::string_view needle(src.data() + at, len);
                // As IMAP finds it, and as JMAP reads a header: its folds undone.
                const bool found = text_has(msg, head, &root, needle) || contains_ci(header_value(head, "Subject"), needle) ||
                                   contains_ci(mime::decode_words(header_value(head, "From")), needle);
                if (!found)
                    continue;
                ++tried;
                if (!may_hold(filter, needle))
                    ++missed;
                std::string upper(needle);
                for (char& c : upper)
                    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                if (!may_hold(filter, upper))
                    ++missed;
            }
    CHECK(tried > 5000);
    CHECK(missed == 0);
    // A string shorter than a trigram, and a filter this build cannot read, rule nothing out.
    CHECK(may_hold(filter, "zq"));
    CHECK(may_hold("", "anything at all"));
    CHECK(may_hold(std::string("\x07\x08", 2), "anything at all"));
}

TEST_CASE("search: the filter made in one pass is the two-pass filter of every size, byte for byte")
{
    // The construction as it was: every trigram's three letters lowered, the different ones counted in one pass and
    // the bits set in a second, at the size the count asks for.
    const auto two_pass = [](std::string_view p) {
        const auto low = [](char c) { return static_cast<uint32_t>(static_cast<unsigned char>(c >= 'A' && c <= 'Z' ? c + 32 : c)); };
        const auto each = [&](auto&& take) {
            for (size_t i = 0; i + 3 <= p.size(); ++i)
            {
                uint64_t h = (low(p[i]) << 16 | low(p[i + 1]) << 8 | low(p[i + 2])) * 0x9E3779B97F4A7C15ull;
                take(h ^ h >> 29);
            }
        };
        std::vector<uint64_t> seen(1024, 0);
        each([&](uint64_t h) { seen[(h >> 6) & 1023] |= uint64_t{1} << (h & 63); });
        size_t clear = 0;
        for (const uint64_t w : seen)
            clear += 64 - static_cast<size_t>(__builtin_popcountll(w));
        const double distinct = clear ? -65536.0 * std::log(static_cast<double>(clear) / 65536.0) : 65536.0;
        unsigned log = 10;
        while (log < 15 && static_cast<double>(size_t{1} << log) < 5 * distinct)
            ++log;
        std::string out(2 + ((size_t{1} << log) >> 3), '\0');
        out[0] = 2;
        out[1] = static_cast<char>(log);
        each([&](uint64_t h) {
            const uint32_t mask = (1u << log) - 1, h1 = static_cast<uint32_t>(h), h2 = static_cast<uint32_t>(h >> 32) | 1;
            for (uint32_t i = 0; i < 3; ++i)
            {
                const uint32_t bit = (h1 + i * h2) & mask;
                out[2 + (bit >> 3)] |= static_cast<char>(1u << (bit & 7));
            }
        });
        return out;
    };
    std::mt19937 rnd(11);
    std::set<int> logs;
    // Up to 64 KiB of random letters from alphabets of 216 to 140,608 trigrams: every size from 2^10 to 2^15 bits.
    for (const size_t len : {2u, 3u, 40u, 400u, 2000u, 6000u, 20000u, 65536u})
        for (const int alphabet : {6, 8, 10, 13, 16, 26, 52})
        {
            std::string msg;
            for (size_t i = 0; i < len; ++i)
            {
                const int k = static_cast<int>(rnd() % alphabet);
                msg += static_cast<char>(k < 26 ? 'a' + k : 'A' + k - 26);
            }
            const std::string got = text_filter(msg, {}, nullptr), want = two_pass(msg);
            CHECK(got == want);
            logs.insert(want[1]);
        }
    CHECK(logs.size() == 6);
}

TEST_CASE("search: a trigram filter rules out nearly every string a message does not hold")
{
    const std::string msg = search_message();
    const std::string_view head = header_block(msg);
    const mime::part root = mime::parse(msg);
    const std::string filter = text_filter(msg, head, &root);
    std::mt19937 rnd(7);
    size_t through = 0;
    for (int i = 0; i < 20000; ++i)
    {
        std::string w;
        for (int k = 0; k < 8; ++k)
            w += static_cast<char>('a' + rnd() % 26);
        if (!text_has(msg, head, &root, w) && may_hold(filter, w))
            ++through;
    }
    CHECK(through < 20);
    // What only the attachment holds is ruled out like the rest.
    CHECK(may_hold(filter, "secretinsidetheattachment") == false);
}

TEST_CASE("search: a filter is as large as the different trigrams a message holds, not its length")
{
    // A newsletter of one row a hundred and twenty times over has some 600 trigrams in 16 KB.
    std::string rows;
    for (int i = 0; i < 120; ++i)
        rows += "<table><tr><td style=\"padding:0;font-family:Arial\"><a href=\"https://news.example.com/track?id=" +
                std::to_string(i) + "\">Article " + std::to_string(i) + "</a></td></tr></table>\r\n";
    const std::string letter = "From: news@example.com\r\nSubject: this week\r\nContent-Type: text/html\r\n\r\n" + rows;
    const mime::part root = mime::parse(letter);
    const std::string filter = text_filter(letter, header_block(letter), &root);
    CHECK(filter.size() <= 2 + 512);
    for (const char* held : {"Article 117", "track?id=99", "font-family:Arial", "this week"})
        CHECK(may_hold(filter, held));
    std::mt19937 rnd(5);
    size_t through = 0;
    for (int i = 0; i < 20000; ++i)
    {
        std::string w;
        for (int k = 0; k < 8; ++k)
            w += static_cast<char>('a' + rnd() % 26);
        through += !contains_ci(letter, w) && may_hold(filter, w);
    }
    CHECK(through < 20);
    // Text of many different words gets the largest filter.
    std::string varied = "Subject: words\r\n\r\n";
    while (varied.size() < 200000)
    {
        for (int k = 0; k < 7; ++k)
            varied += static_cast<char>('a' + rnd() % 26);
        varied += ' ';
    }
    const mime::part vroot = mime::parse(varied);
    CHECK(text_filter(varied, header_block(varied), &vroot).size() == 2 + 4096);
}

TEST_CASE("search: past a mebibyte a message's filter holds anything, and an empty message's nothing")
{
    std::string big = "Subject: big\r\n\r\n";
    for (int i = 0; i < 40000; ++i)
        big += "line " + std::to_string(i) + " of a long message\r\n";
    const mime::part root = mime::parse(big);
    CHECK(may_hold(text_filter(big, header_block(big), &root), "nowhere in it"));
    const std::string empty = "\r\n";
    const mime::part none = mime::parse(empty);
    CHECK(may_hold(text_filter(empty, header_block(empty), &none), "anything") == false);
}

namespace
{

std::string sample_mail(const std::string& subject, const std::string& body, const std::string& from = "a@b.test")
{
    return "From: " + from + "\r\nTo: u@x.test\r\nSubject: " + subject + "\r\nContent-Type: text/plain\r\n\r\n" + body + "\r\n";
}

const char* const spammy[] = {"cheap pills online pharmacy discount", "win money lottery prize claim now",
                              "viagra cialis cheap pharmacy order", "casino bonus free spins jackpot win",
                              "crypto investment guaranteed profit double money"};
const char* const hammy[] = {"meeting notes from tuesday about the release plan", "lunch on friday with the team at noon",
                             "please review the pull request for the parser", "the invoice for september is attached",
                             "family dinner sunday with grandma and the kids"};

}   // namespace

TEST_CASE("bayes: a message's words are its subject's, its text's and its From's domain, each once")
{
    const auto t = spam_tokens(sample_mail("Hello Hello", "hello world, the world is round", "Ann <ann@Example.TEST>"));
    const auto again = spam_tokens(sample_mail("Hello Hello", "hello world, the world is round", "Ann <ann@Example.TEST>"));
    CHECK(t == again);
    CHECK(t.size() == 6);   // s:hello, f:example.test, hello, world, the, round
    const auto html = spam_tokens("Subject: x\r\nContent-Type: text/html\r\n\r\n<style>.a{color:red}</style><p>Visit <a "
                                  "href=\"https://shop.example.test/x\">here</a></p>\r\n");
    const auto plain = spam_tokens("Subject: x\r\nContent-Type: text/plain\r\n\r\nVisit here\r\n");
    CHECK(html.size() == plain.size() + 1);   // the link's host, and no word of the style
}

TEST_CASE("bayes: trained on what users said, it tells spam it has not seen from the rest, and learns a message once")
{
    bayes b;
    std::mt19937 rng(7);
    const auto mixed = [&](const char* const* set) {
        std::string s;
        for (int i = 0; i < 3; ++i)
            s += std::string(set[rng() % 5]) + " ";
        return s;
    };
    CHECK(b.score(spam_tokens(sample_mail("x", "cheap pills"))) == 0.5);
    for (uint64_t i = 0; i < 30; ++i)
    {
        CHECK(b.learn(i, true, spam_tokens(sample_mail("offer", mixed(spammy), "x@spam.test"))));
        CHECK(b.learn(1000 + i, false, spam_tokens(sample_mail("work", mixed(hammy), "y@work.test"))));
    }
    REQUIRE(b.trained());
    CHECK(b.score(spam_tokens(sample_mail("claim your prize", "free money jackpot pharmacy discount"))) >= bayes::spam_at);
    CHECK(b.score(spam_tokens(sample_mail("release", "review the release notes with the team on tuesday"))) <= 0.2);
    // Learned again as the same, nothing changes; said otherwise, it is unlearned first.
    const auto t = spam_tokens(sample_mail("offer", "casino bonus"));
    CHECK_FALSE(b.learn(5, true, spam_tokens(sample_mail("offer", mixed(spammy)))));
    CHECK(b.learn(5000, true, t));
    CHECK(b.spam_learned() == 31);
    CHECK(b.learn(5000, false, t));
    CHECK(b.spam_learned() == 30);
    CHECK(b.ham_learned() == 31);
}

TEST_CASE("bayes: the table survives its file and its journal's lines, a line cut off left for the next read")
{
    bayes b;
    const auto t = spam_tokens(sample_mail("offer", "cheap pills"));
    std::string journal = bayes::line(1, true, t) + bayes::line(2, false, spam_tokens(sample_mail("hi", "meeting notes")));
    const std::string cut = bayes::line(3, true, t);
    journal += cut.substr(0, cut.size() / 2);
    CHECK(b.apply(journal) == journal.size() - cut.size() / 2);
    CHECK(b.spam_learned() == 1);
    CHECK(b.ham_learned() == 1);
    const std::string path = std::filesystem::temp_directory_path() / ("bayes-" + std::to_string(::getpid()));
    std::string why;
    REQUIRE(b.save(path, why));
    bayes back;
    REQUIRE(back.load(path, why));
    CHECK(back.spam_learned() == 1);
    CHECK(back.words() == b.words());
    CHECK_FALSE(back.learn(1, true, t));
    std::filesystem::remove(path);
    bayes none;
    CHECK(none.load(path, why));
    CHECK(none.words() == 0);
}

TEST_CASE("bayes: a restart reads the file, the folding file and the journal, a line in two of them learned once")
{
    // A line a shard wrote again into the new journal, the one it wrote first having gone into the folding file, and
    // the folding file a fold before got into the file: the table as a restart reads it counts each message once, and
    // a message said otherwise later as said last.
    const auto t = spam_tokens(sample_mail("offer", "cheap pills"));
    bayes b;
    b.apply(bayes::line(1, true, t));
    const std::string path = std::filesystem::temp_directory_path() / ("bayes-restart-" + std::to_string(::getpid()));
    std::string why;
    REQUIRE(b.save(path, why));
    const std::string folding = bayes::line(1, true, t) + bayes::line(2, true, t) + bayes::line(3, true, t);
    const std::string journal = bayes::line(2, true, t) + bayes::line(3, false, t) + bayes::line(4, true, t);
    bayes back;
    REQUIRE(back.load(path, why));
    back.apply(folding);
    back.apply(journal);
    CHECK(back.spam_learned() == 3);
    CHECK(back.ham_learned() == 1);
    std::filesystem::remove(path);
}

TEST_CASE("sasl: XOAUTH2 and OAUTHBEARER give their user and token, and anything else none")
{
    std::string user, token;
    CHECK(socketley::sasl::parse_bearer("XOAUTH2", std::string("user=alice@x.test\x01" "auth=Bearer tok.en-1\x01\x01"), user, token));
    CHECK(user == "alice@x.test");
    CHECK(token == "tok.en-1");
    CHECK(socketley::sasl::parse_bearer("OAUTHBEARER", std::string("n,a=bob,\x01host=mail\x01port=993\x01" "auth=Bearer abc\x01\x01"), user, token));
    CHECK(user == "bob");
    CHECK(token == "abc");
    CHECK(socketley::sasl::parse_bearer("OAUTHBEARER", std::string("n,,\x01" "auth=Bearer abc\x01\x01"), user, token));
    CHECK(user.empty());
    CHECK_FALSE(socketley::sasl::parse_bearer("XOAUTH2", std::string("user=a\x01" "auth=Basic abc\x01\x01"), user, token));
    CHECK_FALSE(socketley::sasl::parse_bearer("XOAUTH2", std::string("user=a\x01" "auth=Bearer \x01\x01"), user, token));
    CHECK_FALSE(socketley::sasl::parse_bearer("PLAIN", std::string("\0a\0b", 4), user, token));
}

TEST_CASE("content: an attachment of a kind that runs is named, an ordinary one and a list of none are not")
{
    const auto with = [](const std::string& name) {
        return "From: a@b\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
               "Content-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/octet-stream; name=\"" + name +
               "\"\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\n\r\nxx\r\n--b--\r\n";
    };
    CHECK(refused_attachment(with("Setup.EXE"), "default") == "Setup.EXE");
    CHECK(refused_attachment(with("budget.xlsm"), "default") == "budget.xlsm");
    CHECK(refused_attachment(with("report.pdf"), "default").empty());
    CHECK(refused_attachment(with("setup.exe"), "none").empty());
    CHECK(refused_attachment(with("report.pdf"), "pdf, .zip") == "report.pdf");
    CHECK(refused_attachment("From: a@b\r\nSubject: plain\r\n\r\nno parts\r\n", "default").empty());
}

TEST_CASE("setup: what Thunderbird, Outlook and an Apple device are told names the host, the TLS ports and the address")
{
    client_settings s;
    s.hostname = "mail.x.test";
    s.email = "a&b@x.test";
    s.domain = "x.test";
    s.imaps = 993;
    s.submission = 587;
    const std::string tb = thunderbird_autoconfig(s);
    CHECK(tb.find("<hostname>mail.x.test</hostname>") != std::string::npos);
    CHECK(tb.find("<port>993</port>\n      <socketType>SSL</socketType>") != std::string::npos);
    CHECK(tb.find("<port>587</port>\n      <socketType>STARTTLS</socketType>") != std::string::npos);
    CHECK(tb.find("pop3") == std::string::npos);
    const std::string ol = outlook_autodiscover(s);
    CHECK(ol.find("<LoginName>a&amp;b@x.test</LoginName>") != std::string::npos);
    CHECK(ol.find("<Encryption>TLS</Encryption>") != std::string::npos);
    const std::string ap = apple_mobileconfig(s);
    CHECK(ap.find("<key>EmailAddress</key><string>a&amp;b@x.test</string>") != std::string::npos);
    CHECK(ap == apple_mobileconfig(s));
    CHECK(autodiscover_address("<Request><EMailAddress> u@x.test </EMailAddress></Request>") == "u@x.test");
    CHECK(autodiscover_address("<EMailAddress>bad\"x</EMailAddress>").empty());
    CHECK(outlook_autodiscover_json("autodiscover.x.test") ==
          "{\"Protocol\":\"AutodiscoverV1\",\"Url\":\"https://autodiscover.x.test/autodiscover/autodiscover.xml\"}");
}

TEST_CASE("mbox: a message written out reads back as itself, its flags, keywords and date with it")
{
    const std::string msg = "Subject: hi\r\n\r\nFrom the start\r\n>From before\r\nlast\r\n\r\n";
    const std::string e = mbox::entry(msg, flag_seen | flag_flagged | flag_answered, {"$Forwarded", "work"},
                                      1792900800000);
    CHECK(e.starts_with("From MAILER-DAEMON Sun Oct 25 04:00:00 2026\nStatus: RO\nX-Status: AF\n"
                        "X-Keywords: $Forwarded work\nSubject: hi\n\n>From the start\n>>From before\n"));
    CHECK(e.find('\r') == std::string::npos);
    // Two entries one after the other, the first ending in an empty line of its own.
    const std::string two = e + mbox::entry("Subject: two\r\n\r\nbody\r\n", 0, {}, 0);
    size_t at = 0;
    mbox::message m;
    REQUIRE(mbox::next(two, at, true, m));
    CHECK(m.bytes == msg);
    CHECK(m.flags == (flag_seen | flag_flagged | flag_answered));
    CHECK(m.keywords == std::vector<std::string>{"$Forwarded", "work"});
    CHECK(m.date_ms == 1792900800000);
    REQUIRE(mbox::next(two, at, true, m));
    CHECK(m.bytes == "Subject: two\r\n\r\nbody\r\n");
    CHECK(m.flags == 0);
    CHECK(at == two.size());
    CHECK_FALSE(mbox::next(two, at, true, m));
    // A message still being read is not taken until what follows it is.
    at = 0;
    CHECK(mbox::next(two, at, false, m));
    CHECK_FALSE(mbox::next(two, at, false, m));
    // An empty message between two is one, and no part of the next.
    const std::string empty = "From a Thu Jan  1 00:00:00 2026\nFrom b Thu Jan  1 00:00:00 2026\nX: y\n";
    at = 0;
    REQUIRE(mbox::next(empty, at, true, m));
    CHECK(m.bytes.empty());
    REQUIRE(mbox::next(empty, at, true, m));
    CHECK(m.bytes == "X: y\r\n");
}

TEST_CASE("mbox: a Takeout's labels say the folder and the flags")
{
    uint8_t f = 0;
    CHECK(mbox::folder_of_labels("Inbox,Opened,Category Updates", f) == "INBOX");
    CHECK(f == flag_seen);
    f = 0;
    CHECK(mbox::folder_of_labels("Spam,Unread", f) == "Junk");
    CHECK(f == 0);
    f = 0;
    CHECK(mbox::folder_of_labels("Important,Work/Projects,Starred", f) == "Work/Projects");
    CHECK(f == (flag_seen | flag_flagged));
    f = 0;
    CHECK(mbox::folder_of_labels("Archived,Opened", f) == "Archive");
    CHECK(mbox::folder_of_labels("\"Clients, old\",Opened", f) == "Clients, old");
    CHECK(mbox::folder_of_labels("Inbox,Sent", f) == "Sent");
    CHECK(mbox::folder_of_labels("Trash,Inbox", f) == "Trash");
    const std::string takeout = "From 1234@xxx Mon Oct 19 10:00:00 +0000 2026\r\nX-GM-THRID: 1\r\n"
                                "X-Gmail-Labels: Inbox,\r\n Unread\r\nSubject: s\r\n\r\nb\r\n";
    size_t at = 0;
    mbox::message m;
    REQUIRE(mbox::next(takeout, at, true, m));
    CHECK(m.folder == "INBOX");
    CHECK(m.flags == 0);
    CHECK(m.date_ms == 1792404000000);
    CHECK(m.bytes == "X-GM-THRID: 1\r\nSubject: s\r\n\r\nb\r\n");
}

TEST_CASE("mime: what a sender writes costs time linear in the message to parse, preview and score")
{
    const auto cpu = [](auto&& f)
    {
        const auto t0 = thread_cpu_now();
        f();
        return std::chrono::duration<double>(thread_cpu_now() - t0).count();
    };
    // 50,000 continued parameters were grouped by a walk of the groups for each: about 5e9 comparisons.
    std::string many = "Content-Type: multipart/mixed";
    for (int i = 0; i < 50000; ++i)
        many += "; a" + std::to_string(i) + "*=";
    many += "\r\n\r\n";
    CHECK(cpu([&] { (void)mime::parse(many); }) < 1.0 * build_cpu_factor);
    // RFC 2231 still joins a continued value, in place of a plain one of the same name.
    const mime::part joined = mime::parse("Content-Type: text/plain; name=plain; name*1=\"b\"; name*0=\"a\"; x=1\r\n\r\nhi");
    CHECK(mime::param(joined.params, "name") == "ab");
    CHECK(mime::param(joined.params, "x") == "1");

    // A boundary longer than RFC 2046's 70 made the search for it cost the body times itself.
    const std::string longb = "Content-Type: multipart/mixed; boundary=\"" + std::string(300000, '-') + "x\"\r\n\r\n" +
                              std::string(1000000, '-');
    CHECK(cpu([&] { (void)mime::parse(longb); }) < 1.0 * build_cpu_factor);
    CHECK(mime::parse(longb).children.empty());
    const std::string seventy = "Content-Type: multipart/mixed; boundary=\"" + std::string(69, '-') + "x\"\r\n\r\n" +
                                std::string(2000000, '-') + "\r\n---" + std::string(68, '-') + "x\r\nhi\r\n";
    CHECK(cpu([&] { (void)mime::parse(seventy); }) < 1.0 * build_cpu_factor);

    // A run of '<' with no '>' after it was searched to the end for each.
    const std::string lts = "Content-Type: text/html\r\n\r\n" + std::string(262144, '<');
    const mime::part lr = mime::parse(lts);
    CHECK(cpu([&] { (void)mime::preview(lts, *mime::preview_part(lr)); }) < 1.0 * build_cpu_factor);
    const std::string quoted = "Content-Type: text/html\r\n\r\n<p>mine</p><div class=\"gmail_quote\">theirs</div>";
    CHECK(mime::preview(quoted, *mime::preview_part(mime::parse(quoted))) == "mine");

    // Each <style> copied and lowered the rest of the part to find its end.
    std::string styles = "Subject: x\r\nContent-Type: text/html\r\n\r\n";
    for (int i = 0; i < 70000; ++i)
        styles += "<style></style>";
    styles += "<p>word</p>\r\n";
    CHECK(cpu([&] { (void)spam_tokens(styles); }) < 1.0 * build_cpu_factor);
    CHECK(spam_tokens("Subject: x\r\nContent-Type: text/html\r\n\r\n<STYLE>.a{}</Style><p>word</p>\r\n") ==
          spam_tokens("Subject: x\r\nContent-Type: text/plain\r\n\r\nword\r\n"));
}

TEST_CASE("preview: a message's text from its start, its white space one space and its tags out, of 256 bytes")
{
    const std::string msg = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
                            "Content-Type: text/plain; name=x.txt\r\nContent-Disposition: attachment\r\n\r\nnot this\r\n"
                            "--b\r\nContent-Type: text/html\r\n\r\n<p>Hello\r\n  <b>there</b></p>  \r\n--b--\r\n";
    const mime::part root = mime::parse(msg);
    const mime::part* text = mime::preview_part(root);
    REQUIRE(text);
    CHECK(text->subtype == "html");
    CHECK(mime::preview(msg, *text) == "Hello there");
    const std::string longer = "Subject: x\r\n\r\n" + std::string(300, 'a');
    const mime::part r2 = mime::parse(longer);
    CHECK(mime::preview(longer, *mime::preview_part(r2)).size() == 256);
    const std::string umlauts = "Content-Type: text/plain; charset=utf-8\r\n\r\n" + std::string(255, 'a') + "\xc3\xa4";
    const mime::part r3 = mime::parse(umlauts);
    CHECK(mime::preview(umlauts, *mime::preview_part(r3)) == std::string(255, 'a'));
}

TEST_CASE("preview: what a reply says, without what it quotes, as Outlook, Gmail and plain quoting mark it")
{
    const auto of = [](const std::string& body, const char* type = "text/plain") {
        const std::string msg = std::string("Content-Type: ") + type + "; charset=utf-8\r\n\r\n" + body;
        const mime::part root = mime::parse(msg);
        return mime::preview(msg, *mime::preview_part(root));
    };
    CHECK(of("yea\r\n________________________________\r\nVon: smiley@smileygames.online <smiley@smileygames.online>\r\n"
             "Gesendet: Dienstag\r\n\r\nTrue\r\n") == "yea");
    CHECK(of("test\r\nOn Tue, Oct 27, 2026, 03:43 PM, Jonas Schenk wrote:\r\n> yea\r\n") == "test");
    CHECK(of("ok\r\n\r\nAm 27.10.2026 um 15:42 schrieb smiley <smiley@x.de>:\r\n> True\r\n") == "ok");
    CHECK(of("<div>moin</div><div id=\"appendonsend\"></div><hr><div id=\"divRplyFwdMsg\">Von: a@b</div>", "text/html") ==
          "moin");
    CHECK(of("<p>fine</p><blockquote type=\"cite\">earlier</blockquote>", "text/html") == "fine");
    // A message that is nothing but a quote, a forward, still says what it holds.
    CHECK(of("> only quoted\r\n> lines\r\n") == "> only quoted > lines");
    // A From: line without an address is the message's own words.
    CHECK(of("From: the start, as agreed\r\nmore") == "From: the start, as agreed more");
}

TEST_CASE("xml: elements know their namespace through prefixes and defaults, attributes and entities are read")
{
    socketley::xml::node doc;
    REQUIRE(socketley::xml::reader("\xEF\xBB\xBF<?xml version=\"1.0\"?>\n<!-- c --><d:propfind xmlns:d=\"DAV:\">"
                                   "<d:prop xmlns=\"urn:x\"><a/><d:b q='1 &gt; 0'/><c xmlns=\"\">&lt;&#x41;&#66;&amp;</c></d:prop>"
                                   "</d:propfind>").document(doc));
    CHECK(doc.name == "propfind");
    CHECK(doc.ns == "DAV:");
    const socketley::xml::node* prop = doc.child("prop", "DAV:");
    REQUIRE(prop);
    REQUIRE(prop->kids.size() == 3);
    CHECK(prop->kids[0].ns == "urn:x");
    CHECK(prop->kids[1].ns == "DAV:");
    CHECK(prop->kids[1].attr("q") == "1 > 0");
    CHECK(prop->kids[2].ns.empty());
    CHECK(prop->kids[2].text == "<AB&");
    for (const char* bad : {"<a>", "<a></b>", "<a><![CDATA[x]]></a>", "<!DOCTYPE a><a/>", "<a>x<b/></a>", "<a b=c/>",
                            "<a>&bogus;</a>", "<a/><b/>", "<a/>junk", "<a xmlns:p=\"\"/>"})
    {
        socketley::xml::node n;
        CHECK_FALSE(socketley::xml::reader(bad).document(n));
    }
    // A PROPFIND's or REPORT's <prop>: each property once and at most 64, false where there is none.
    std::string many = "<d:propfind xmlns:d=\"DAV:\" xmlns:x=\"urn:x\"><d:prop><d:getetag/><d:getetag/>";
    for (int i = 0; i < 100; ++i)
        many += "<x:p" + std::to_string(i) + "/>";
    many += "</d:prop></d:propfind>";
    socketley::xml::node pf;
    REQUIRE(socketley::xml::reader(many).document(pf));
    std::vector<socketley::http::dav::prop_name> asked;
    REQUIRE(socketley::http::dav::asked_props(&pf, asked));
    CHECK(asked.size() == 64);
    CHECK((asked[0].ns == "DAV:" && asked[0].name == "getetag" && asked[1].name == "p0"));
    socketley::xml::node all;
    REQUIRE(socketley::xml::reader("<d:propfind xmlns:d=\"DAV:\"><d:allprop/></d:propfind>").document(all));
    CHECK_FALSE(socketley::http::dav::asked_props(&all, asked));
    // xmlns="" undoes a default namespace, which a prefix bound to none may not (litmus props:propfind_invalid2).
    socketley::xml::node undone;
    REQUIRE(socketley::xml::reader("<a xmlns=\"urn:x\"><b xmlns=\"\"/></a>").document(undone));
    CHECK(undone.kids.at(0).ns.empty());
    std::string deep;
    for (int i = 0; i < 40; ++i)
        deep += "<a>";
    socketley::xml::node n;
    CHECK_FALSE(socketley::xml::reader(deep).document(n));
    std::string back;
    CHECK(socketley::xml::unescape(socketley::xml::escape("a<b>&\"c'\x01"), back));
    CHECK(back == "a<b>&\"c'");
    // One escape for every writer: a document's drops what XML cannot carry and keeps a line's end, S3's writes it.
    CHECK(socketley::xml::escape("x\ty\nz\r\x01\x1f\x7f\xc3\xa9") == "x\ty\nz\r\x7f\xc3\xa9");
    std::string s3 = "<";
    socketley::xml::escape_to(s3, "k\r\x01\x1f'", true);
    CHECK(s3 == "<k&#xD;&#x1;&#x1F;&apos;");
}

// The entries as the piecewise writers made them before the one-pass ones, from the plain escape and dates.
static std::string dav_file_ref(std::string_view href, std::string_view name, uint64_t size, std::string_view type,
                                std::string_view etag, int64_t ms, std::string_view extra)
{
    using socketley::xml::escape;
    const int64_t secs = ms >= 0 ? ms / 1000 : (ms - 999) / 1000;
    return "<D:response><D:href>" + escape(href) + "</D:href><D:propstat><D:prop><D:displayname>" + escape(name) +
           "</D:displayname><D:resourcetype/><D:getcontentlength>" + std::to_string(size) +
           "</D:getcontentlength><D:getcontenttype>" + escape(type.empty() ? "application/octet-stream" : type) +
           "</D:getcontenttype><D:getetag>&quot;" + escape(etag) + "&quot;</D:getetag><D:getlastmodified>" +
           socketley::http::http_date_of(secs) + "</D:getlastmodified><D:creationdate>" + socketley::civil::iso8601_of(ms) +
           "</D:creationdate>" + std::string(extra) + "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
}

static std::string dav_collection_ref(std::string_view href, std::string_view name, int64_t ms, std::string_view extra)
{
    using socketley::xml::escape;
    return "<D:response><D:href>" + escape(href) + "</D:href><D:propstat><D:prop><D:displayname>" + escape(name) +
           "</D:displayname><D:resourcetype><D:collection/></D:resourcetype>" +
           (ms > 0 ? "<D:getlastmodified>" + socketley::http::http_date_of(ms / 1000) + "</D:getlastmodified>" : std::string()) +
           std::string(extra) + "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
}

TEST_CASE("dav: a file's and a folder's response written in one pass are the bytes the piecewise writers made")
{
    namespace dav = socketley::http::dav;
    const std::vector<std::string> names = {
        "a", "plain-name.jpg", "b c&d.txt", "<tag>", "\"quoted\"", "it's", "50% off", "caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac.txt",
        "tab\there", "ctl\x01\x1f", "line\nend\r", "a long name of more than sixteen bytes & then <more>", "&",
        "0123456789abcdef0123456789abcdef", std::string(300, 'x'), ""};
    const std::vector<int64_t> times = {
        0, 1, 999, 1000, -1, -999, -1000, -1001, 1700000000123, 1700000000999,
        2147483647000, 2147483648000, 2147483647999,                   // 2038
        951782400000, 951868799999, 1709164800000, 1709251199999,      // 2000-02-29, 2024-02-29
        4107542399999, 4107542400000,                                   // 2100-02-28/03-01, no leap day
        253402300799999, 253402300800000, -62167219200000, -62167219200001, -9000000000000000};
    const std::vector<std::string> extras = {
        "", "<D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:owner>a&amp;b</D:owner></D:activelock>"
            "</D:lockdiscovery>",
        "<D:quota-available-bytes>1234</D:quota-available-bytes><D:quota-used-bytes>0</D:quota-used-bytes>"};
    const std::vector<std::pair<std::string, std::string>> types = {{"", ""}, {"image/jpeg", "d41d8cd98f00b204e9800998ecf8427e"},
                                                                    {"text/plain; charset=\"x\"", "ab\"c"},
                                                                    {"a<b", "&"}, {"", "0123456789abcdef0123456789abcdef-12"}};
    const std::vector<uint64_t> sizes = {0, 1, 4096, 18446744073709551615ull};
    size_t n = 0, bad = 0;
    std::string seen;
    for (const std::string& name : names)
        for (const int64_t ms : times)
        {
            const std::string href = "/~dav/b/dir/" + name;
            for (const std::string& extra : extras)
            {
                std::string x = "<prior/>", c = "<prior/>";
                dav::collection_response(c, href + "/", name, ms, extra);
                if (c != "<prior/>" + dav_collection_ref(href + "/", name, ms, extra) && ++bad < 4)
                    seen += c + "\n";
                ++n;
                for (const auto& [type, etag] : types)
                    for (const uint64_t size : sizes)
                    {
                        x.resize(8);
                        dav::file_response(x, href, name, size, type, etag, ms, extra);
                        if (x != "<prior/>" + dav_file_ref(href, name, size, type, etag, ms, extra) && ++bad < 4)
                            seen += x + "\n";
                        ++n;
                    }
            }
        }
    INFO(seen);
    CHECK(bad == 0);
    CHECK(n > 20000);
    // Every millisecond pattern of a day's edges in four centuries, and random instants, through the dates.
    std::mt19937_64 rng(7);
    for (int i = 0; i < 200000; ++i)
    {
        const int64_t ms = static_cast<int64_t>(rng() % 320000000000000ull) - 62200000000000;
        std::string x;
        dav::file_response(x, "/h", "n", 1, "t", "e", ms, "");
        if (x != dav_file_ref("/h", "n", 1, "t", "e", ms, ""))
        {
            CHECK(x == dav_file_ref("/h", "n", 1, "t", "e", ms, ""));
            break;
        }
    }
}

TEST_CASE("dav: an entry's XML is written byte for byte, and escape_to matches a byte-at-a-time escape at every position")
{
    namespace dav = socketley::http::dav;
    std::string f;
    dav::file_response(f, "/a/b c&d.txt", "b c&d.txt", 1234, "text/plain", "ab\"c", 1700000000123, "<x/>");
    CHECK(f == "<D:response><D:href>/a/b c&amp;d.txt</D:href><D:propstat><D:prop><D:displayname>b c&amp;d.txt"
               "</D:displayname><D:resourcetype/><D:getcontentlength>1234</D:getcontentlength><D:getcontenttype>"
               "text/plain</D:getcontenttype><D:getetag>&quot;ab&quot;c&quot;</D:getetag><D:getlastmodified>"
               "Tue, 14 Nov 2023 22:13:20 GMT</D:getlastmodified><D:creationdate>2023-11-14T22:13:20.123Z"
               "</D:creationdate><x/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
    std::string c;
    dav::collection_response(c, "/a/", "a", 1700000000999, "");
    CHECK(c == "<D:response><D:href>/a/</D:href><D:propstat><D:prop><D:displayname>a</D:displayname><D:resourcetype>"
               "<D:collection/></D:resourcetype><D:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</D:getlastmodified>"
               "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
    CHECK(dav::iso8601_ms(0) == "1970-01-01T00:00:00.000Z");
    CHECK(dav::iso8601_ms(-1) == "1969-12-31T23:59:59.999Z");
    CHECK(dav::iso8601_ms(253402300799999) == "9999-12-31T23:59:59.999Z");

    // The same escape a byte at a time, against which the 16-byte scan is checked with specials at every position.
    const auto slow = [](std::string_view in, bool refs)
    {
        std::string out;
        for (const char ch : in)
        {
            const auto u = static_cast<unsigned char>(ch);
            if (ch == '&') out += "&amp;";
            else if (ch == '<') out += "&lt;";
            else if (ch == '>') out += "&gt;";
            else if (ch == '"') out += "&quot;";
            else if (ch == '\'') out += "&apos;";
            else if (u >= 0x20 || ch == '\t' || ch == '\n' || (ch == '\r' && !refs)) out += ch;
            else if (refs)
            {
                static constexpr char hex[] = "0123456789ABCDEF";
                out += "&#x";
                if (u >= 0x10)
                    out += hex[u >> 4];
                out += hex[u & 15];
                out += ';';
            }
        }
        return out;
    };
    const std::string pick = std::string("&<>\"'\t\n\r\x01\x1f\x20\x7f\x80\xff", 15) + "abcdefgh";
    std::mt19937 rng(7);
    for (int round = 0; round < 4000; ++round)
    {
        std::string in(rng() % 70, 'x');
        for (char& ch : in)
            if (rng() % 4 == 0)
                ch = pick[rng() % pick.size()];
        for (const bool refs : {false, true})
        {
            std::string got = "pre";
            socketley::xml::escape_to(got, in, refs);
            REQUIRE(got == "pre" + slow(in, refs));
        }
    }
}

TEST_CASE("reports: a DMARC report goes to another domain's address only where that domain says it takes them")
{
    struct table : socketley::mail::check_resolver
    {
        std::map<std::string, std::vector<std::string>> txts;
        bool txt(const std::string& name, std::vector<std::string>& out, bool& nx) override
        {
            const auto it = txts.find(name);
            nx = it == txts.end();
            if (!nx)
                out = it->second;
            return true;
        }
        bool addrs(const std::string&, std::vector<std::string>&, bool& nx) override { return nx = true; }
        bool mx(const std::string&, std::vector<std::string>&, bool& nx) override { return nx = true; }
    } r;
    r.txts["origin.test._report._dmarc.vendor.test"] = {"v=DMARC1"};
    const std::vector<std::string> asked = {"dmarc@origin.test", "ops@mail.origin.test", "x@vendor.test",
                                            "victim@else.test", "a@sub.origin.test", "b@origin.test", "c@origin.test"};
    // Its own domain's, a domain that published the record, and none other; five at the most.
    CHECK(socketley::mail::dmarc_destinations("Origin.test", asked, r) ==
          std::vector<std::string>{"dmarc@origin.test", "ops@mail.origin.test", "x@vendor.test", "a@sub.origin.test",
                                   "b@origin.test"});
}


TEST_CASE("search: a letter past ASCII is seen wherever it stands, so the text is folded and ß finds ss")
{
    // A byte at or past 0x80 at any place of a long text, in the blocks of 64 and the tail after them alike.
    for (size_t len : {1u, 63u, 64u, 65u, 130u, 200u})
        for (size_t at = 0; at < len; ++at)
        {
            std::string hay(len, 'a');
            hay.replace(at, 1, "\xc3\x9f");
            INFO("len " << len << " at " << at);
            CHECK(contains_ci(hay, "ASS") == (at > 0));
            CHECK(contains_ci(hay, "SS"));
        }
}
