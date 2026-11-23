// The share file of --shares: what it takes, and every way it is refused with the line that is wrong.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <arpa/inet.h>
#include <string>

#include "../../socketley/runtime/storage/fs_shares.h"
#include "../../socketley/shared/storage/fs_backing.h"

using socketley::storage::parse_shares;
using socketley::storage::share_set;

namespace
{

std::string refusal(const char* text)
{
    share_set s;
    std::string why;
    return parse_shares(text, s, why) ? std::string("taken") : why;
}

bool admits(const socketley::storage::share_rule& r, const char* ip)
{
    sockaddr_in a{};
    a.sin_family = AF_INET;
    ::inet_pton(AF_INET, ip, &a.sin_addr);
    return socketley::ip_block::any_contains(r.from, reinterpret_cast<const sockaddr*>(&a));
}

}   // namespace

TEST_CASE("a file of shares is read whole, each with its settings and its defaults")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("# shares\n"
                         "[Fotos]\n"
                         "comment = Familienfotos   # shown in the list\n"
                         "from = 192.168.1.0/24, 10.0.0.5\n"
                         "\n"
                         "[eingang]\n"
                         "bucket = verein\n"
                         "prefix = scans/\n"
                         "read_only = on\n"
                         "browseable = off\n"
                         "guest = yes\r\n",
                         s, why));
    REQUIRE(s.shares.size() == 2);
    const auto& f = s.shares[0];
    CHECK(f.name == "Fotos");
    CHECK(f.bucket == "fotos");
    CHECK(f.prefix.empty());
    CHECK(f.comment == "Familienfotos");
    CHECK_FALSE(f.read_only);
    CHECK(f.browseable);
    CHECK(admits(f, "192.168.1.77"));
    CHECK(admits(f, "10.0.0.5"));
    CHECK_FALSE(admits(f, "10.0.0.6"));
    const auto& e = s.shares[1];
    CHECK(e.bucket == "verein");
    CHECK(e.prefix == "scans/");
    CHECK(e.read_only);
    CHECK_FALSE(e.browseable);
    CHECK(e.guest);
    CHECK(e.from.empty());
}

TEST_CASE("an empty file offers no share")
{
    share_set s;
    std::string why;
    CHECK(parse_shares("# nothing yet\n\n", s, why));
    CHECK(s.shares.empty());
}

TEST_CASE("every refusal names its line")
{
    CHECK(refusal("[abc]\n[ABC]\n") == "line 2: the share ABC is named twice (share names are the same in any case)");
    CHECK(refusal("[okay]\n[Team Docs]\ncomment = x\n") ==
          "line 2: the share Team Docs names no bucket, and its name is none (3 to 63 of a-z, 0-9, . and -): give it bucket = ...");
    CHECK(refusal("[Team Docs]\nbucket = team\n") == "taken");
    CHECK(refusal("bucket = x\n") == "line 1: bucket is no setting before the first [share]");
    CHECK(refusal("[okay]\nbucket = Not_A_Bucket\n") == "line 2: \"Not_A_Bucket\" is no bucket name");
    CHECK(refusal("[okay]\nprefix = /scans/\n").starts_with("line 2: prefix is a folder"));
    CHECK(refusal("[okay]\nprefix = scans\n").starts_with("line 2: prefix is a folder"));
    CHECK(refusal("[okay]\nread_only = maybe\n") == "line 2: read_only is on or off, not maybe");
    CHECK(refusal("[okay]\nfrom = 192.168.1.0/33\n").starts_with("line 2: from is a list of addresses"));
    CHECK(refusal("[okay]\ncolour = blue\n") == "line 2: colour is no share setting");
    CHECK(refusal("[okay]\njust words\n") == "line 2: a line is [name] or setting = value");
    CHECK(refusal("[ok\n") == "line 1: a share begins with [name]");
    CHECK(refusal("[a/b]\n").starts_with("line 1: \"a/b\" is no share name"));
    CHECK(refusal("[IPC$]\n").starts_with("line 1: \"IPC$\" is no share name"));
    // A share's own whole: squash without from names the share's line, the last share's too.
    CHECK(refusal("[okay]\nsquash = AKIA1\n[next]\nbucket = next\n").starts_with("line 1: the share okay has squash without from"));
    CHECK(refusal("[first]\nbucket = first\n\n[nfs]\nbucket = b2b\nsquash = AKIA1\n").starts_with("line 4: the share nfs has squash without from"));
    CHECK(refusal("[nfs]\nbucket = b2b\nsquash = AKIA1\nfrom = 10.0.0.0/8\n") == "taken");
}

TEST_CASE("a setting this socketley's drives do not act on yet is refused by name, never ignored")
{
    CHECK(refusal("[okay]\nencrypt = required\n") == "line 2: encrypt is not taken yet by this socketley's network drives");
    CHECK(refusal("[okay]\nlock_home = node1\n") == "line 2: lock_home is not taken yet by this socketley's network drives");
    CHECK(refusal("keytab = /etc/k\n") == "line 1: keytab is not taken yet by this socketley's network drives");
}

TEST_CASE("from names this machine and private networks only, SMB being served to no one on the internet")
{
    CHECK(refusal("[okay]\nfrom = 127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, fd00::/8\n") == "taken");
    CHECK(refusal("[okay]\nfrom = 0.0.0.0/0\n").starts_with("line 2: from names addresses on the internet"));
    CHECK(refusal("[okay]\nfrom = 192.168.1.0/24, 8.8.8.8\n").starts_with("line 2: from names addresses on the internet"));
    CHECK(refusal("[okay]\nfrom = 10.0.0.0/7\n").starts_with("line 2: from names addresses on the internet"));
    CHECK(refusal("[okay]\nfrom = 0.0.0.0/1\n").starts_with("line 2: from names addresses on the internet"));
    CHECK(refusal("[okay]\nfrom = ::/0\n").starts_with("line 2: from names addresses on the internet"));
    CHECK(refusal("[okay]\nfrom = 100.64.0.0/10, fe80::/64, 169.254.1.0/24\n") == "taken");
}

TEST_CASE("read, write and admin name users or everyone signed in, each right taking those below it")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("[team]\nread = ben, cid\nwrite = ann\nadmin = dora\n[open]\nread = *\n", s, why));
    const auto& t = s.shares[0];
    using socketley::storage::grants_of;
    namespace fs = socketley::fs;
    CHECK(grants_of(t, "ben") == fs::grant_read);
    CHECK(grants_of(t, "ann") == (fs::grant_read | fs::grant_write));
    CHECK(grants_of(t, "dora") == (fs::grant_read | fs::grant_write | fs::grant_admin));
    CHECK(grants_of(t, "eve") == 0);
    CHECK(grants_of(t, "") == 0);
    CHECK(grants_of(s.shares[1], "eve") == fs::grant_read);
    // A guest is no signed-in user, even for *.
    CHECK(grants_of(s.shares[1], "") == 0);
    CHECK(refusal("[okay]\nread = group:\n") == "line 2: read names a group without its name, such as group:familie");
    CHECK(refusal("[okay]\nwrite = ann,,ben\n") == "line 2: write is a list of users, or *, separated by commas");
}

TEST_CASE("the example share file is one the runtime takes")
{
    share_set s;
    std::string why;
    // Run from the repository's root, or from bin/<config>/.
    bool read = socketley::storage::load_shares("examples/storage/shares", s, why);
    if (!read)
        read = socketley::storage::load_shares("../../examples/storage/shares", s, why);
    INFO(why);
    CHECK(read);
    REQUIRE(s.shares.size() == 6);
    // The settings the later shares show are taken as written.
    CHECK(s.shares[4].case_sensitive);
    CHECK(s.shares[4].versions_ms == 0);
    CHECK(s.shares[4].recycle_name == "Papierkorb");
    CHECK(s.shares[5].guest);
}

TEST_CASE("protocols names smb, nfs, sftp and webdav, all without it, and refuses what this socketley does not serve")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("[aaa]\n[bbb]\nprotocols = smb\n[ccc]\nprotocols = WebDAV, smb\n", s, why));
    using socketley::storage::share_smb;
    using socketley::storage::share_webdav;
    CHECK((s.shares[0].protocols & share_smb));
    CHECK((s.shares[0].protocols & share_webdav));
    CHECK(s.shares[1].protocols == share_smb);
    CHECK(s.shares[2].protocols == (share_smb | share_webdav));
    REQUIRE(parse_shares("[ddd]\nprotocols = nfs, smb\n", s, why));
    CHECK(s.shares[0].protocols == (socketley::storage::share_nfs | share_smb));
    REQUIRE(parse_shares("[eee]\nprotocols = sftp\n", s, why));
    CHECK(s.shares[0].protocols == socketley::storage::share_sftp);
    CHECK(refusal("[a]\nprotocols = smb, ftp\n") == "line 2: ftp is not served by this socketley yet; protocols names smb, nfs, sftp and webdav");
    CHECK(refusal("[a]\nprotocols = gopher\n") == "line 2: protocols is a list of smb, nfs, sftp and webdav, not gopher");
}

TEST_CASE("group:<name> grants the members of an IAM group, and nobody else")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("[grp]\nread = group:familie\nwrite = group:eltern, ann\n", s, why));
    using socketley::storage::grants_of;
    namespace fs = socketley::fs;
    CHECK(grants_of(s.shares[0], "kid", {"familie"}) == fs::grant_read);
    CHECK(grants_of(s.shares[0], "mum", {"familie", "eltern"}) == (fs::grant_read | fs::grant_write));
    CHECK(grants_of(s.shares[0], "ann") == (fs::grant_read | fs::grant_write));
    CHECK(grants_of(s.shares[0], "eve", {"nachbarn"}) == 0);
    // A user named like a group is not its member.
    CHECK(grants_of(s.shares[0], "familie") == 0);
}
