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
    // A sockaddr_storage, as the runtime's peers are: contains() reads as far as the family it names.
    sockaddr_storage ss{};
    auto* a = reinterpret_cast<sockaddr_in*>(&ss);
    a->sin_family = AF_INET;
    ::inet_pton(AF_INET, ip, &a->sin_addr);
    return socketley::ip_block::any_contains(r.from, reinterpret_cast<const sockaddr*>(&ss));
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
                         "read_only\n"
                         "no-browseable\n"
                         "guest\r\n",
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
    CHECK(refusal("[okay]\nread_only = maybe\n").starts_with("line 2: read_only is a switch written as a bare word"));
    CHECK(refusal("[okay]\nfrom = 192.168.1.0/33\n").starts_with("line 2: from is a list of addresses"));
    CHECK(refusal("[okay]\ncolour = blue\n") == "line 2: colour is no share setting");
    CHECK(refusal("[okay]\njust words\n").starts_with("line 2: a line is [name], a switch"));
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
}

TEST_CASE("lock_home names one node, and a bucket's shares name at most one")
{
    CHECK(refusal("[okay]\nlock_home = node1\n") == "taken");
    CHECK(refusal("[okay]\nlock_home = two words\n").starts_with("line 2: lock_home names one node of the cluster file"));
    CHECK(refusal("[a]\nbucket = docs\nlock_home = n1\n[b]\nbucket = docs\nlock_home = n1\n") == "taken");
    // Refused at the second share's lock_home, as every refusal names its line (fuzz_shares_file checks it).
    CHECK(refusal("[a]\nbucket = docs\nlock_home = n1\n[b]\nbucket = docs\nlock_home = n2\n").starts_with(
        "line 6: the shares a and b of bucket docs name two lock homes"));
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

TEST_CASE("protocols names smb, nfs, sftp, ftp and webdav, all without it, and refuses any other")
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
    REQUIRE(parse_shares("[fff]\nprotocols = ftp, smb\n", s, why));
    CHECK(s.shares[0].protocols == (socketley::storage::share_ftp | share_smb));
    CHECK(refusal("[a]\nprotocols = gopher\n") == "line 2: protocols is a list of smb, nfs, sftp, ftp and webdav, not gopher");
}

TEST_CASE("ftp_ports and keytab are settings of the whole file, before the first share")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("ftp_ports = 40000-40099\nkeytab = /etc/socketley/ad.keytab\n[aaa]\nbucket = aaa\n", s, why));
    CHECK(s.ftp_ports_lo == 40000);
    CHECK(s.ftp_ports_hi == 40099);
    CHECK(s.keytab == "/etc/socketley/ad.keytab");
    CHECK(refusal("keytab = ad.keytab\n").starts_with("line 1: keytab is the absolute path of a keytab"));
    CHECK(refusal("ftp_ports = 21-30\n").starts_with("line 1: ftp_ports is a span of ports from 1024 to 65535"));
    CHECK(refusal("ftp_ports = 40099-40000\n").starts_with("line 1: ftp_ports is a span of ports"));
    CHECK(refusal("[a]\nkeytab = /etc/k\n").starts_with("line 2: keytab"));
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

TEST_CASE("what protects a share's files: audit, av, worm and audit_targets")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("audit_targets = siem, log\n[akten]\naudit = all\nno-av\nworm = 10y\n[other]\n", s, why));
    CHECK(s.audit_targets == std::vector<std::string>{"siem", "log"});
    using socketley::storage::share_audit_all;
    using socketley::storage::share_audit_writes;
    CHECK(s.shares[0].audit == share_audit_all);
    CHECK_FALSE(s.shares[0].av);
    CHECK(s.shares[0].worm_ms == 10ll * 365 * 86400000);
    // Without them: writes audited, clamd given every file, nothing held.
    CHECK(s.shares[1].audit == share_audit_writes);
    CHECK(s.shares[1].av);
    CHECK(s.shares[1].worm_ms == 0);
    CHECK(refusal("[a]\naudit = some\n") == "line 2: audit is writes or all (no-audit for none), not some");
    CHECK(refusal("[a]\nav = maybe\n").starts_with("line 2: av is a switch written as a bare word (no-av"));
    CHECK(refusal("[a]\nworm = 30s\n").starts_with("line 2: worm is how long a file stays unchangeable"));
    CHECK(refusal("[a]\nworm = 101y\n").starts_with("line 2: worm is how long"));
    CHECK(refusal("audit_targets = a b\n") == "line 1: audit_targets is a list of --notify-targets names separated by commas");
}

TEST_CASE("veto, extensions_denied, hide_dot, max_file, home, recycle and quota")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("[ablage]\nveto = /*.tmp/.DS_Store/\nextensions_denied = .EXE, js\nhide_dot\n"
                         "max_file = 10G\nhome\nrecycle = 30d\nquota = 500G\n", s, why));
    const auto& r = s.shares[0];
    CHECK(r.veto == std::vector<std::string>{"*.tmp", ".DS_Store"});
    CHECK(r.extensions_denied == std::vector<std::string>{"exe", "js"});
    CHECK(r.hide_dot);
    CHECK(r.max_file == 10ull << 30);
    CHECK(r.home);
    CHECK(r.recycle_days == 30);
    CHECK(r.quota_bytes == 500ull << 30);
    CHECK(refusal("[a]\nmax_file = big\n") == "line 2: max_file is the largest file, such as 10G or 500M, not big");
    CHECK(refusal("[a]\nrecycle = 30\n").starts_with("line 2: recycle is how many days"));
    CHECK(refusal("[a]\nquota = 1K\n").starts_with("line 2: quota is the share's size, 1M or more"));
    CHECK(refusal("[a]\nveto = ,\n").starts_with("line 2: veto is a list of names or globs"));

    // What the file layer then holds a name to: any part of the path below the share's folder.
    socketley::fs::share sh;
    sh.prefix = "ablage/";
    sh.veto = r.veto;
    sh.denied_ext = r.extensions_denied;
    CHECK(socketley::fs::vetoed(sh, "ablage/x.tmp"));
    CHECK(socketley::fs::vetoed(sh, "ablage/sub/.DS_Store"));
    CHECK(socketley::fs::vetoed(sh, "ablage/a.TMP/inner.txt"));
    CHECK_FALSE(socketley::fs::vetoed(sh, "ablage/x.txt"));
    sh.case_sensitive = true;
    CHECK_FALSE(socketley::fs::vetoed(sh, "ablage/a.TMP/inner.txt"));
    CHECK(socketley::fs::ext_denied(sh, "ablage/Setup.EXE"));
    CHECK_FALSE(socketley::fs::ext_denied(sh, "ablage/exe"));
    CHECK_FALSE(socketley::fs::ext_denied(sh, "ablage/folder.exe/"));
}

TEST_CASE("the drives' own settings at their bounds: commit_after, versions, time_machine, tls_user, squash")
{
    const auto one = [](const std::string& setting, socketley::storage::share_rule& out)
    {
        share_set s;
        std::string why;
        const bool ok = parse_shares("[nfs]\nbucket = bkt\n" + setting + "\n", s, why);
        if (ok)
            out = s.shares.front();
        return ok ? std::string("taken") : why;
    };
    socketley::storage::share_rule r;
    // commit_after: 100 ms to an hour.
    CHECK(one("commit_after = 99ms", r) != "taken");
    REQUIRE(one("commit_after = 100ms", r) == "taken");
    CHECK(r.commit_after_ms == 100);
    REQUIRE(one("commit_after = 1h", r) == "taken");
    CHECK(r.commit_after_ms == 3600 * 1000);
    CHECK(one("commit_after = 2h", r) != "taken");
    REQUIRE(one("commit_after = 10s", r) == "taken");
    CHECK(r.commit_after_ms == 10000);
    // versions: a duration or 0; off is not served.
    REQUIRE(one("versions = 0", r) == "taken");
    CHECK(r.versions_ms == 0);
    REQUIRE(one("versions = 30s", r) == "taken");
    CHECK(r.versions_ms == 30000);
    REQUIRE(one("versions = 10m", r) == "taken");
    CHECK(r.versions_ms == 600000);
    // time_machine: a size of 1G or more.
    CHECK(one("time_machine = 999M", r) != "taken");
    REQUIRE(one("time_machine = 1G", r) == "taken");
    CHECK(r.time_machine_bytes == (1ull << 30));
    REQUIRE(one("time_machine = 2T", r) == "taken");
    CHECK(r.time_machine_bytes == (2ull << 40));
    CHECK(one("time_machine = lots", r) != "taken");
    // tls_user: name:user pairs, * for any certificate; squash needs from.
    REQUIRE(one("protocols = nfs\ntls_user = node1.lab:AKIAK8S, *:AKIAOTHER", r) == "taken");
    CHECK(socketley::storage::tls_user_of(r, "node1.lab") == "AKIAK8S");
    CHECK(socketley::storage::tls_user_of(r, "node2.lab") == "AKIAOTHER");
    REQUIRE(one("protocols = nfs\ntls_user = node1.lab:AKIAK8S", r) == "taken");
    CHECK(socketley::storage::tls_user_of(r, "node3.lab") == "node3.lab");
    CHECK(one("squash = AKIA1", r).find("squash without from") != std::string::npos);
    REQUIRE(one("protocols = nfs\nfrom = 10.0.0.0/8\nsquash = AKIA1", r) == "taken");
    CHECK(r.squash == "AKIA1");
    CHECK(one("squash = two words", r) != "taken");
}

TEST_CASE("the mesh identity: from = mesh:<node>[/tag:<t>], bind_user = mesh, mesh_login")
{
    const auto one = [](const std::string& setting, socketley::storage::share_rule& out)
    {
        share_set s;
        std::string why;
        const bool ok = parse_shares("[nfs]\nbucket = bkt\n" + setting + "\n", s, why);
        if (ok)
            out = s.shares.front();
        return ok ? std::string("taken") : why;
    };
    socketley::storage::share_rule r;
    REQUIRE(one("from = 192.168.1.0/24, mesh:home, mesh:lab/tag:k8s", r) == "taken");
    CHECK(r.from.size() == 1);
    REQUIRE(r.from_mesh.size() == 2);
    CHECK(r.from_mesh[0].node == "home");
    CHECK(r.from_mesh[0].tag.empty());
    CHECK(r.from_mesh[1].node == "lab");
    CHECK(r.from_mesh[1].tag == "tag:k8s");
    // A mesh entry alone, and in any order.
    REQUIRE(one("from = mesh:home", r) == "taken");
    CHECK(r.from.empty());
    CHECK(r.from_mesh.size() == 1);
    // Not a node name, not a tag, a selector other than a tag.
    CHECK(one("from = mesh:", r).find("mesh:<node>") != std::string::npos);
    CHECK(one("from = mesh:Home", r) != "taken");
    CHECK(one("from = mesh:home/laptop", r) != "taken");
    CHECK(one("from = mesh:home/group:x", r) != "taken");
    CHECK(one("from = mesh:home/tag:", r) != "taken");
    // squash with a mesh entry alone: its members without a user, and routed addresses, are the squash user.
    REQUIRE(one("protocols = nfs\nfrom = mesh:home\nsquash = AKIA1", r) == "taken");
    CHECK(r.squash == "AKIA1");
    // bind_user and mesh_login name the node through from.
    REQUIRE(one("from = mesh:home\nbind_user = mesh\nmesh_login", r) == "taken");
    CHECK(r.bind_user_mesh);
    CHECK(r.mesh_login);
    CHECK(one("bind_user = mesh", r).find("without from = mesh:<node>") != std::string::npos);
    CHECK(one("from = 10.0.0.0/8\nmesh_login", r).find("without from = mesh:<node>") != std::string::npos);
    CHECK(one("from = mesh:home\nbind_user = yes", r).find("bind_user is mesh") != std::string::npos);
    CHECK(one("from = mesh:home\nmesh_login = yes", r).find("is written as mesh_login now") != std::string::npos);
    REQUIRE(one("from = mesh:home", r) == "taken");
    CHECK(!r.bind_user_mesh);
    CHECK(!r.mesh_login);
}

TEST_CASE("a switch is a bare word: the old on/off/yes/no/true/false forms refused with their line and what to write")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("[akten]\nread_only\nguest\npersistent\nhide_dot\nhome\nno-browseable\nno-av\nno-recycle_name\n"
                         "no-audit\n", s, why));
    const auto& r = s.shares[0];
    CHECK(r.read_only);
    CHECK(r.guest);
    CHECK(r.persistent);
    CHECK(r.hide_dot);
    CHECK(r.home);
    CHECK_FALSE(r.browseable);
    CHECK_FALSE(r.av);
    CHECK(r.recycle_name.empty());
    CHECK(r.audit == socketley::storage::share_audit_off);
    // Each old form, and what it is now.
    CHECK(refusal("[a]\nguest = on\n") == "line 2: guest = on is written as guest now, a bare word on its own line");
    CHECK(refusal("[a]\nread_only = yes\n") == "line 2: read_only = yes is written as read_only now, a bare word on its own line");
    CHECK(refusal("[a]\nguest = off\n") == "line 2: guest = off is written as nothing now: leave the line out");
    CHECK(refusal("[a]\nav = off\n") == "line 2: av = off is written as no-av now, a bare word on its own line");
    CHECK(refusal("[a]\nbrowseable = false\n") ==
          "line 2: browseable = false is written as no-browseable now, a bare word on its own line");
    CHECK(refusal("[a]\nav = on\n") == "line 2: av = on is written as nothing now: leave the line out");
    CHECK(refusal("[a]\naudit = off\n") == "line 2: audit = off is written as no-audit now, a bare word on its own line");
    CHECK(refusal("[a]\nrecycle_name = off\n").starts_with("line 2: recycle_name = off is written as no-recycle_name"));
    CHECK(refusal("[a]\nworm = off\n").find("leave the line out") != std::string::npos);
    CHECK(refusal("[a]\nrecycle = no\n").find("leave the line out") != std::string::npos);
    CHECK(refusal("[a]\nfrom = mesh:home\nbind_user = off\n").find("leave the line out") != std::string::npos);
    CHECK(refusal("[a]\nversions = off\n").starts_with("line 2: versions takes a duration"));
    // A bare word that turns off what is off, or names what is on, says so; one that is no switch is refused.
    CHECK(refusal("[a]\nno-guest\n") == "line 2: no-guest is how a share is without guest: leave it out");
    CHECK(refusal("[a]\nav\n").starts_with("line 2: av is how a share is unless it says no-av"));
    CHECK(refusal("guest\n") == "line 1: guest is no setting before the first [share]");
    CHECK(refusal("[a]\nshiny\n").starts_with("line 2: a line is [name], a switch"));
}

TEST_CASE("case: insensitive by default where SMB is offered, sensitive where it is not, and as written either way")
{
    share_set s;
    std::string why;
    REQUIRE(parse_shares("[all]\nbucket = allp\n"
                         "[nfsonly]\nbucket = nfsb\nprotocols = nfs\n"
                         "[posix]\nbucket = posx\nprotocols = sftp, ftp, webdav\n"
                         "[smbtoo]\nbucket = smbn\nprotocols = smb, nfs\n"
                         "[asked]\nbucket = askd\nprotocols = nfs\ncase = insensitive\n"
                         "[smbsens]\nbucket = smbs\ncase = sensitive\n",
                         s, why));
    INFO(why);
    REQUIRE(s.shares.size() == 6);
    CHECK_FALSE(s.shares[0].case_sensitive);   // every protocol, SMB among them
    CHECK(s.shares[1].case_sensitive);         // NFS alone: a Linux client's names, a kernel tree's ipt_ECN.h and ipt_ecn.h
    CHECK(s.shares[2].case_sensitive);
    CHECK_FALSE(s.shares[3].case_sensitive);
    CHECK_FALSE(s.shares[4].case_sensitive);   // said, so taken
    CHECK(s.shares[5].case_sensitive);
}
