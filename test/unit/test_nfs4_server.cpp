// The NFSv4.1/4.2 server (runtime/storage/nfs/nfs4_server) over the memory backing, as a client drives it: a session's
// slots answer a retry from their cache and refuse what is out of order; a COMPOUND opens with SEQUENCE and repeats
// its tag; filehandles are sealed, so a changed one is refused; a file opened, written, committed, read and closed
// reaches the store; nothing is written or sized past the largest object the store keeps; NFSv4.2's operations are
// not had in 4.1. And (B77-B79): READDIR of a large folder ends and gives each name once; the grace period after a
// start; LOCKT seen from another client; OPEN_DOWNGRADE lowering share modes; a delegation recalled when another
// client opens; a mode set and shown back.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "fs_memory_backing.h"
#include "runtime/storage/nfs/nfs4_proto.h"
#include "runtime/storage/nfs/nfs4_server.h"
#include "shared/crypto/krb5_gss.h"
#include "shared/net/oncrpc.h"
#include "shared/util/xdr.h"

#include <cstdio>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <unistd.h>

#include "shared/util/wall_clock.h"

using namespace socketley;
using namespace socketley::storage::nfs;

namespace
{

struct result
{
    std::string raw;
    uint32_t status{~0u};
    std::string tag;
    uint32_t count{0};
    std::unique_ptr<xdr::reader> r;
    // The next operation's result: its number and status as expected; false where they are not.
    bool next(uint32_t op, uint32_t st)
    {
        const uint32_t got_op = r->u32(), got_st = r->u32();
        if (got_op != op || got_st != st)
        {
            MESSAGE("op " << got_op << " status " << got_st << ", want op " << op << " status " << st);
            return false;
        }
        return r->ok();
    }
};

struct client
{
    fs::test::memory_backing store;
    nfs_config cfg;
    state_table st;
    std::vector<std::string> sent;
    std::unique_ptr<connection> c;
    uint32_t xid{1};
    uint64_t client_id{0};
    std::string session;
    uint32_t seq{0};
    // CREATE_SESSION's sequence id for the next session of this client ID (open_session's was 1).
    uint32_t create_seq_next{2};
    // The AUTH_SYS uid calls are made under (its gid the same); ~0 for AUTH_NONE.
    uint32_t auth_uid{~0u};
    // The store and the state this client's connection is on: its own, or another client's (a second client of one
    // server), and the owner it says it is.
    fs::test::memory_backing* sp{&store};
    state_table* tp{&st};
    std::string owner{"test client"};

    // A second client of `base`'s server: its store and state, a connection of its own.
    client(client& base, std::string name) : sp(&base.store), tp(&base.st), owner(std::move(name))
    {
        c = std::make_unique<connection>(base.cfg, *tp, *sp, "127.0.0.2", [this](std::string r) { sent.push_back(std::move(r)); });
    }

    client()
    {
        store.objects["a.txt"] = "alpha";
        store.objects["dir/"] = "";
        store.share_list.front().squash = "ann";
        cfg.fh_key = std::string(32, 'k');
        cfg.write_verifier = "verifier";
        cfg.server_owner = "test";
        st.boot = 7;
        c = std::make_unique<connection>(cfg, st, store, "127.0.0.1", [this](std::string r) { sent.push_back(std::move(r)); });
    }

    // The record of a COMPOUND of `ops` (each its number and arguments, written by `w`).
    std::string record(const std::string& ops, uint32_t n, uint32_t minor, const std::string& tag)
    {
        xdr::writer w;
        w.u32(xid++);
        w.u32(0);
        w.u32(2);
        w.u32(nfs_program);
        w.u32(nfs_version);
        w.u32(proc_compound);
        if (auth_uid == ~0u)
        {
            w.u32(oncrpc::auth_none);
            w.opaque("");
        }
        else
        {
            // AUTH_SYS: stamp, machine name, uid, gid, no other groups.
            xdr::writer cred;
            cred.u32(0);
            cred.opaque("test");
            cred.u32(auth_uid);
            cred.u32(auth_uid);
            cred.u32(0);
            w.u32(oncrpc::auth_sys);
            w.opaque(cred.out());
        }
        w.u32(oncrpc::auth_none);
        w.opaque("");
        w.opaque(tag);
        w.u32(minor);
        w.u32(n);
        w.raw(ops);
        return w.take();
    }

    result run(const std::string& ops, uint32_t n, uint32_t minor = 1, const std::string& tag = "t")
    {
        sent.clear();
        c->take(record(ops, n, minor, tag));
        sp->wake();
        result res;
        REQUIRE(sent.size() == 1);
        res.raw = sent.front();
        res.r = std::make_unique<xdr::reader>(res.raw);
        xdr::reader& r = *res.r;
        r.u32();
        REQUIRE(r.u32() == 1);
        REQUIRE(r.u32() == 0);
        r.u32();
        r.opaque(400);
        REQUIRE(r.u32() == oncrpc::accept_success);
        res.status = r.u32();
        res.tag.assign(r.opaque(64));
        res.count = r.u32();
        REQUIRE(r.ok());
        return res;
    }

    static void op(xdr::writer& w, uint32_t n) { w.u32(n); }

    // callback_sec_parms4 of AUTH_SYS: machine "cb host", uid `uid`, gid `uid` + 2, no more groups.
    static void sys_cred(xdr::writer& w, uint32_t uid)
    {
        w.u32(oncrpc::auth_sys);
        w.u32(13);
        w.opaque("cb host");
        w.u32(uid);
        w.u32(uid + 2);
        w.u32(0);
    }

    void sequence(xdr::writer& w, uint32_t s, uint32_t slot = 0)
    {
        op(w, op_sequence);
        w.fixed(session);
        w.u32(s);
        w.u32(slot);
        w.u32(0);
        w.boolean(true);
    }

    // With `back`, a back channel on this connection (CONN_BACK_CHAN, AUTH_NONE callbacks), which delegations need;
    // AUTH_SYS callbacks as `cb_uid` and `cb_uid` + 2 where it is given.
    void open_session(uint32_t slots = 4, bool back = false, uint32_t cb_uid = ~0u, uint32_t minor = 1)
    {
        xdr::writer w;
        op(w, op_exchange_id);
        w.fixed("verifier");
        w.opaque(owner);
        w.u32(0);
        w.u32(0);
        w.u32(0);
        result r = run(w.out(), 1, minor);
        REQUIRE(r.next(op_exchange_id, ok));
        client_id = r.r->u64();
        xdr::writer s;
        op(s, op_create_session);
        s.u64(client_id);
        s.u32(1);
        s.u32(back ? session_conn_back_chan : 0);
        // Every COMPOUND of these tests asks for its reply to be kept (sa_cachethis): as much as the server keeps.
        for (const uint32_t v : {0u, 1u << 20, 1u << 20, 65536u, 16u, slots})
            s.u32(v);
        s.u32(0);
        for (const uint32_t v : {0u, 4096u, 4096u, 0u, 2u, 1u})
            s.u32(v);
        s.u32(0);
        s.u32(0x40000000);
        if (back && cb_uid != ~0u)
        {
            s.u32(1);
            sys_cred(s, cb_uid);
        }
        else if (back)
        {
            s.u32(1);
            s.u32(oncrpc::auth_none);
        }
        else
            s.u32(0);
        result cs = run(s.out(), 1, minor);
        REQUIRE(cs.next(op_create_session, ok));
        session.assign(cs.r->fixed(16));
        REQUIRE(cs.r->ok());
    }

    // SEQUENCE, then the share's folder as the current filehandle.
    std::string in_share(uint32_t& n)
    {
        xdr::writer w;
        sequence(w, ++seq);
        op(w, op_putrootfh);
        op(w, op_lookup);
        w.opaque("files");
        n = 3;
        return w.take();
    }

    // A new file opened for reading and writing; its stateid.
    std::string open_new(const std::string& name)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(in_share(n));
        op(w, op_open);
        w.u32(0);
        w.u32(share_access_both);
        w.u32(0);
        w.u64(client_id);
        w.opaque("owner");
        w.u32(1);
        w.u32(createmode_unchecked);
        w.u32(0);
        w.opaque("");
        w.u32(claim_null);
        w.opaque(name);
        result r = run(w.out(), n + 1);
        REQUIRE(r.next(op_sequence, ok));
        r.r->fixed(16);
        for (int i = 0; i < 5; ++i)
            r.r->u32();
        REQUIRE(r.next(op_putrootfh, ok));
        REQUIRE(r.next(op_lookup, ok));
        REQUIRE(r.next(op_open, ok));
        return std::string(r.r->fixed(16));
    }
};

}   // namespace

TEST_CASE("sessions: a retry answered from the slot's cache, out of order refused, an unknown slot or session")
{
    client c;
    c.open_session(2);
    xdr::writer w;
    c.sequence(w, 1);
    c.op(w, op_putrootfh);
    c.op(w, op_getfh);
    result first = c.run(w.out(), 3, 1, "first");
    CHECK(first.status == ok);
    CHECK(first.count == 3);
    // The same sequence id again: the cached answer, with the first request's tag, the second's ops never run.
    xdr::writer again;
    c.sequence(again, 1);
    c.op(again, op_putrootfh);
    result retry = c.run(again.out(), 2, 1, "second");
    CHECK(retry.tag == "first");
    CHECK(retry.raw.substr(4) == first.raw.substr(4));
    // One past is new; two past is misordered; slot 2 of two is none; a session not made is none.
    xdr::writer skip;
    c.sequence(skip, 3);
    result mis = c.run(skip.out(), 1);
    CHECK(mis.status == seq_misordered);
    xdr::writer bad_slot;
    c.sequence(bad_slot, 1, 2);
    CHECK(c.run(bad_slot.out(), 1).status == badslot);
    xdr::writer slot1;
    c.sequence(slot1, 1, 1);
    CHECK(c.run(slot1.out(), 1).status == ok);
    const std::string real = c.session;
    c.session = std::string(16, 'x');
    xdr::writer none;
    c.sequence(none, 1);
    CHECK(c.run(none.out(), 1).status == badsession);
    c.session = real;
    // A CREATE_SESSION of a client never exchanged.
    xdr::writer cs;
    c.op(cs, op_create_session);
    cs.u64(0xdead);
    cs.u32(1);
    cs.u32(0);
    for (int i = 0; i < 14; ++i)
        cs.u32(0);
    cs.u32(0);
    cs.u32(0);
    CHECK(c.run(cs.out(), 1).status == stale_clientid);
}

TEST_CASE("a COMPOUND opens with SEQUENCE, has it once, repeats its tag, and keeps 4.2's operations to 4.2")
{
    client c;
    c.open_session();
    xdr::writer w;
    c.op(w, op_putrootfh);
    result r = c.run(w.out(), 1, 1, "no sequence");
    CHECK(r.status == op_not_in_session);
    CHECK(r.tag == "no sequence");
    xdr::writer twice;
    c.sequence(twice, ++c.seq);
    c.sequence(twice, ++c.seq);
    CHECK(c.run(twice.out(), 2).status == sequence_pos);
    // The first SEQUENCE took its slot's next id; the second, refused, none.
    --c.seq;
    // An operation of 4.2 in a 4.1 COMPOUND is illegal; in 4.2 it is run.
    xdr::writer seek;
    c.sequence(seek, ++c.seq);
    c.op(seek, op_seek);
    seek.fixed(std::string(16, '\0'));
    seek.u64(0);
    seek.u32(0);
    result illegal = c.run(seek.out(), 2, 1);
    CHECK(illegal.next(op_sequence, ok));
    illegal.r->fixed(16);
    for (int i = 0; i < 5; ++i)
        illegal.r->u32();
    CHECK(illegal.next(op_illegal, op_illegal_status));
    xdr::writer minor3;
    c.op(minor3, op_putrootfh);
    CHECK(c.run(minor3.out(), 1, 3).status == minor_vers_mismatch);
    CHECK(c.run(minor3.out(), 1, 0).status == minor_vers_mismatch);
}

// A folder's handle names its key (a file's its file id, which the memory backing cannot look up again).
TEST_CASE("filehandles are sealed: GETFH's is taken back, one with a byte changed is not")
{
    client c;
    c.open_session();
    uint32_t n = 0;
    xdr::writer w;
    w.raw(c.in_share(n));
    c.op(w, op_lookup);
    w.opaque("dir");
    c.op(w, op_getfh);
    result r = c.run(w.out(), n + 2);
    REQUIRE(r.status == ok);
    REQUIRE(r.next(op_sequence, ok));
    r.r->fixed(16);
    for (int i = 0; i < 5; ++i)
        r.r->u32();
    REQUIRE(r.next(op_putrootfh, ok));
    REQUIRE(r.next(op_lookup, ok));
    REQUIRE(r.next(op_lookup, ok));
    REQUIRE(r.next(op_getfh, ok));
    const std::string fh(r.r->opaque(128));
    REQUIRE(fh.size() > 16);
    const auto putfh = [&c](const std::string& h)
    {
        xdr::writer p;
        c.sequence(p, ++c.seq);
        c.op(p, op_putfh);
        p.opaque(h);
        c.op(p, op_getfh);
        return c.run(p.out(), 3).status;
    };
    CHECK(putfh(fh) == ok);
    for (size_t i = 0; i < fh.size(); ++i)
    {
        CAPTURE(i);
        std::string bad = fh;
        bad[i] ^= 0x01;
        const uint32_t st = putfh(bad);
        CHECK((st == stale || st == badhandle));
    }
    CHECK(putfh(fh.substr(0, fh.size() - 1)) != ok);
    CHECK(putfh("") == badhandle);
}

TEST_CASE("a file opened, written unstable, committed, read and closed is the store's")
{
    client c;
    c.open_session();
    const std::string sid = c.open_new("new.txt");
    uint32_t n = 0;
    xdr::writer w;
    w.raw(c.in_share(n));
    c.op(w, op_lookup);
    w.opaque("new.txt");
    c.op(w, op_write);
    w.fixed(sid);
    w.u64(0);
    w.u32(unstable4);
    w.opaque("hello nfs");
    c.op(w, op_commit);
    w.u64(0);
    w.u32(0);
    c.op(w, op_read);
    w.fixed(sid);
    w.u64(6);
    w.u32(100);
    c.op(w, op_close);
    w.u32(0);
    w.fixed(sid);
    result r = c.run(w.out(), n + 5);
    CHECK(r.status == ok);
    REQUIRE(r.next(op_sequence, ok));
    r.r->fixed(16);
    for (int i = 0; i < 5; ++i)
        r.r->u32();
    REQUIRE(r.next(op_putrootfh, ok));
    REQUIRE(r.next(op_lookup, ok));
    REQUIRE(r.next(op_lookup, ok));
    REQUIRE(r.next(op_write, ok));
    CHECK(r.r->u32() == 9);
    r.r->u32();
    CHECK(r.r->fixed(8) == "verifier");
    REQUIRE(r.next(op_commit, ok));
    CHECK(r.r->fixed(8) == "verifier");
    REQUIRE(r.next(op_read, ok));
    CHECK(r.r->boolean());
    CHECK(r.r->opaque(100) == "nfs");
    REQUIRE(r.next(op_close, ok));
    c.store.wake();
    CHECK(c.store.objects["new.txt"] == "hello nfs");
}

TEST_CASE("nothing is written or sized past the largest object the store keeps (R12-H2 for NFS)")
{
    client c;
    c.store.max_bytes = 1u << 20;
    c.open_session();
    const std::string sid = c.open_new("big.bin");
    const auto write_at = [&](uint64_t off, const std::string& data)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(c.in_share(n));
        c.op(w, op_lookup);
        w.opaque("big.bin");
        c.op(w, op_write);
        w.fixed(sid);
        w.u64(off);
        w.u32(unstable4);
        w.opaque(data);
        return c.run(w.out(), n + 2).status;
    };
    CHECK(write_at(0, "x") == ok);
    CHECK(write_at((1u << 20) - 1, "y") == ok);
    CHECK(write_at(1u << 20, "z") == fbig);
    CHECK(write_at((1u << 20) - 1, "yz") == fbig);
    CHECK(write_at(~uint64_t{0} - 1, "wrap") == fbig);
    CHECK(write_at(uint64_t{1} << 62, "far") == fbig);
    const auto size_to = [&](uint64_t size)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(c.in_share(n));
        c.op(w, op_lookup);
        w.opaque("big.bin");
        c.op(w, op_setattr);
        w.fixed(sid);
        w.u32(1);
        w.u32(1u << fa_size);
        xdr::writer v;
        v.u64(size);
        w.opaque(v.out());
        return c.run(w.out(), n + 2).status;
    };
    CHECK(size_to(4096) == ok);
    CHECK(size_to(1u << 20) == ok);
    CHECK(size_to((1u << 20) + 1) == fbig);
    CHECK(size_to(~uint64_t{0}) == fbig);
}

TEST_CASE("ACCESS: 4.2 gives the xattr bits (RFC 8276), which a Linux client asks before setfattr; 4.1 knows none")
{
    client c;
    c.open_session();
    const auto access = [&c](uint32_t minor, std::pair<uint32_t, uint32_t>& got)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(c.in_share(n));
        c.op(w, op_access);
        w.u32(0x1ff);
        result r = c.run(w.out(), n + 1, minor);
        REQUIRE(r.next(op_sequence, ok));
        r.r->fixed(16);
        for (int i = 0; i < 5; ++i)
            r.r->u32();
        REQUIRE(r.next(op_putrootfh, ok));
        REQUIRE(r.next(op_lookup, ok));
        REQUIRE(r.next(op_access, ok));
        got.first = r.r->u32();
        got.second = r.r->u32();
    };
    std::pair<uint32_t, uint32_t> v42, v41;
    access(2, v42);
    CHECK(v42.first == 0x1ff);
    CHECK(v42.second == 0x1ff);
    access(1, v41);
    CHECK(v41.first == 0x3f);
    CHECK(v41.second == 0x3f);
    c.store.share_list.front().read_only = true;
    std::pair<uint32_t, uint32_t> ro;
    // The share list is asked again at most once a second.
    c.c = std::make_unique<connection>(c.cfg, c.st, c.store, "127.0.0.1", [&c](std::string r) { c.sent.push_back(std::move(r)); });
    access(2, ro);
    CHECK(ro.second == (access_read | access_lookup | access_execute | access_xaread | access_xalist));
}

namespace
{

// What a SEQUENCE's result holds, passed over.
void skip_sequence(result& r)
{
    REQUIRE(r.next(op_sequence, ok));
    r.r->fixed(16);
    for (int i = 0; i < 5; ++i)
        r.r->u32();
}

// OPEN's arguments: of `name` in the current folder (claim_null), or of the current file (claim_previous).
void open_op(xdr::writer& w, uint64_t client_id, uint32_t access, uint32_t deny, uint32_t claim,
             const std::string& name, bool create, const std::string& owner = "owner")
{
    w.u32(op_open);
    w.u32(0);
    w.u32(access);
    w.u32(deny);
    w.u64(client_id);
    w.opaque(owner);
    if (create)
    {
        w.u32(1);
        w.u32(createmode_unchecked);
        w.u32(0);
        w.opaque("");
    }
    else
        w.u32(0);
    w.u32(claim);
    if (claim == claim_null)
        w.opaque(name);
    else
        w.u32(0);   // claim_previous: the delegation it had, none
}

struct opened
{
    uint32_t status{~0u};
    std::string sid;
    uint32_t deleg{0};
    uint32_t why{~0u};   // OPEN_DELEGATE_NONE_EXT's reason
    std::string deleg_sid;   // a read or write delegation's stateid
};

// SEQUENCE, the share's folder, OPEN; the OPEN's status, stateid and delegation type.
opened open_file(client& c, const std::string& name, uint32_t access, uint32_t deny, bool create,
                 const std::string& owner = "owner")
{
    uint32_t n = 0;
    xdr::writer w;
    w.raw(c.in_share(n));
    open_op(w, c.client_id, access, deny, claim_null, name, create, owner);
    result r = c.run(w.out(), n + 1);
    skip_sequence(r);
    REQUIRE(r.next(op_putrootfh, ok));
    REQUIRE(r.next(op_lookup, ok));
    opened o;
    const uint32_t got_op = r.r->u32();
    o.status = r.r->u32();
    REQUIRE(got_op == op_open);
    if (o.status != ok)
        return o;
    o.sid.assign(r.r->fixed(16));
    r.r->u32();
    r.r->u64();
    r.r->u64();
    r.r->u32();
    for (uint32_t k = r.r->u32(); k; --k)
        r.r->u32();
    o.deleg = r.r->u32();
    if (o.deleg == 3)
        o.why = r.r->u32();
    if (o.deleg == 1 || o.deleg == 2)
        o.deleg_sid.assign(r.r->fixed(16));
    REQUIRE(r.r->ok());
    return o;
}

// SEQUENCE, the share's folder, LOOKUP `name`: the file as the current filehandle; `n` the ops so far.
std::string at_file(client& c, const std::string& name, uint32_t& n)
{
    xdr::writer w;
    w.raw(c.in_share(n));
    w.u32(op_lookup);
    w.opaque(name);
    ++n;
    return w.take();
}

void skip_to_file(result& r)
{
    skip_sequence(r);
    REQUIRE(r.next(op_putrootfh, ok));
    REQUIRE(r.next(op_lookup, ok));
    REQUIRE(r.next(op_lookup, ok));
}

}   // namespace

TEST_CASE("READDIR: a folder of 25,000 names ends, each name once, with a name made between its pages")
{
    client c;
    for (int i = 0; i < 25000; ++i)
    {
        char k[32];
        std::snprintf(k, sizeof k, "big/n%05d", i);
        c.store.objects[k] = "x";
    }
    c.open_session();
    std::set<std::string> seen;
    uint64_t cookie = 0;
    bool eof = false;
    int pages = 0;
    size_t twice = 0;
    while (!eof && pages < 400)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(c, "big", n));
        w.u32(op_readdir);
        w.u64(cookie);
        w.fixed(std::string(8, '\0'));
        w.u32(8192);
        w.u32(32768);
        w.u32(0);   // no attributes
        result r = c.run(w.out(), n + 1);
        skip_to_file(r);
        REQUIRE(r.next(op_readdir, ok));
        r.r->fixed(8);
        while (r.r->boolean())
        {
            cookie = r.r->u64();
            const std::string name(r.r->opaque(255));
            r.r->u32();
            r.r->opaque(1u << 20);
            if (!seen.insert(name).second)
                ++twice;
        }
        eof = r.r->boolean();
        REQUIRE(r.r->ok());
        if (pages == 3)
            c.store.objects["big/a-made-between"] = "x";
        ++pages;
    }
    CHECK(eof);
    CHECK(twice == 0);
    CHECK(seen.size() >= 25000);
}

TEST_CASE("grace: after a start only a client written down reclaims, until it says RECLAIM_COMPLETE")
{
    client c;
    // The client is on the list a start finds (its owner in hex), so the grace period is on.
    char path[] = "/tmp/test_nfs4_clients_XXXXXX";
    const int fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    static constexpr char hexd[] = "0123456789abcdef";
    std::string line;
    for (const char ch : c.owner)
        (line += hexd[static_cast<uint8_t>(ch) >> 4]) += hexd[static_cast<uint8_t>(ch) & 15];
    line += '\n';
    REQUIRE(::write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size()));
    ::close(fd);
    c.st.load(path, socketley::wall::now_ms(), 90);
    c.open_session();
    client other(c, "another client");
    other.open_session();

    // A new open in the grace period: refused, for anyone.
    CHECK(open_file(c, "a.txt", share_access_read, 0, false).status == grace);
    // A reclaim of the file it had: taken from the client written down, refused from one that is not.
    for (client* who : {&c, &other})
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(*who, "a.txt", n));
        open_op(w, who->client_id, share_access_read, 0, claim_previous, "", false);
        result r = who->run(w.out(), n + 1);
        skip_to_file(r);
        CHECK(r.r->u32() == op_open);
        CHECK(r.r->u32() == (who == &c ? ok : reclaim_bad));
    }
    // RECLAIM_COMPLETE once; again is COMPLETE_ALREADY; with every client written down done the grace period is over.
    for (const uint32_t want : {static_cast<uint32_t>(ok), static_cast<uint32_t>(complete_already)})
    {
        xdr::writer w;
        c.sequence(w, ++c.seq);
        w.u32(op_reclaim_complete);
        w.boolean(false);
        result r = c.run(w.out(), 2);
        skip_sequence(r);
        CHECK(r.next(op_reclaim_complete, want));
    }
    CHECK(open_file(other, "a.txt", share_access_read, 0, false).status == ok);
    ::unlink(path);
}

TEST_CASE("LOCKT: another client's lock is in the way, the client's own is not")
{
    client a;
    a.open_session();
    const std::string sid = a.open_new("l.txt");
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "l.txt", n));
        w.u32(op_lock);
        w.u32(write_lt);
        w.boolean(false);
        w.u64(0);
        w.u64(10);
        w.boolean(true);   // a new lock owner, under the open
        w.u32(0);
        w.fixed(sid);
        w.u32(0);
        w.u64(a.client_id);
        w.opaque("locker");
        result r = a.run(w.out(), n + 1);
        skip_to_file(r);
        REQUIRE(r.next(op_lock, ok));
    }
    client b(a, "another client");
    b.open_session();
    const auto lockt = [](client& who)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(who, "l.txt", n));
        w.u32(op_lockt);
        w.u32(write_lt);
        w.u64(0);
        w.u64(10);
        w.u64(who.client_id);
        w.opaque("tester");
        result r = who.run(w.out(), n + 1);
        skip_to_file(r);
        CHECK(r.r->u32() == op_lockt);
        return r.r->u32();
    };
    CHECK(lockt(b) == denied);
    CHECK(lockt(a) == ok);
}

TEST_CASE("WRITE: an open's first write under its lock's stateid is the open's, as a client holding a lock sends it")
{
    client a;
    a.open_session();
    const std::string sid = a.open_new("w.txt");
    std::string lock_sid;
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "w.txt", n));
        w.u32(op_lock);
        w.u32(write_lt);
        w.boolean(false);
        w.u64(0);
        w.u64(~0ull);
        w.boolean(true);
        w.u32(0);
        w.fixed(sid);
        w.u32(0);
        w.u64(a.client_id);
        w.opaque("locker");
        result r = a.run(w.out(), n + 1);
        skip_to_file(r);
        REQUIRE(r.next(op_lock, ok));
        lock_sid.assign(r.r->fixed(16));
        REQUIRE(r.r->ok());
    }
    // The Linux client writes with the lock's stateid while the lock is held; before any write the open has no copy
    // being written, which this WRITE makes -- on the open, where the next WRITE and the commit look for it.
    for (const char* part : {"held ", "and again"})
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "w.txt", n));
        w.u32(op_write);
        w.fixed(lock_sid);
        w.u64(std::string_view(part) == "held " ? 0 : 5);
        w.u32(file_sync4);
        w.opaque(part);
        result r = a.run(w.out(), n + 1);
        skip_to_file(r);
        CHECK(r.next(op_write, ok));
    }
    CHECK(a.store.objects["w.txt"] == "held and again");
}

TEST_CASE("OPEN_DOWNGRADE: a deny dropped lets another client in, and nothing is asked past what the open had")
{
    client a;
    a.open_session();
    const opened o = open_file(a, "d.txt", share_access_both, share_access_write, true);
    REQUIRE(o.status == ok);
    client b(a, "another client");
    b.open_session();
    CHECK(open_file(b, "d.txt", share_access_write, 0, false).status == share_denied);
    const auto downgrade = [&a, &o](uint32_t access, uint32_t deny)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "d.txt", n));
        w.u32(op_open_downgrade);
        w.fixed(o.sid);
        w.u32(0);
        w.u32(access);
        w.u32(deny);
        result r = a.run(w.out(), n + 1);
        skip_to_file(r);
        CHECK(r.r->u32() == op_open_downgrade);
        return r.r->u32();
    };
    CHECK(downgrade(share_access_read, 0) == ok);
    CHECK(open_file(b, "d.txt", share_access_write, 0, false).status == ok);
    CHECK(downgrade(share_access_both, 0) == inval);
}

TEST_CASE("OPEN: an owner's second OPEN of a file upgrades its first, the same stateid; another owner's has its own")
{
    client a;
    a.open_session();
    const opened first = open_file(a, "u.txt", share_access_read, 0, true);
    REQUIRE(first.status == ok);
    const opened again = open_file(a, "u.txt", share_access_both, 0, false);
    REQUIRE(again.status == ok);
    // RFC 8881 18.16.3: the same "other", its seqid one on, and no delegation of its own.
    CHECK(again.sid.substr(4) == first.sid.substr(4));
    CHECK(static_cast<uint8_t>(again.sid[3]) == static_cast<uint8_t>(first.sid[3]) + 1);
    CHECK(again.deleg == 0);
    const opened other = open_file(a, "u.txt", share_access_read, 0, false, "another owner");
    REQUIRE(other.status == ok);
    CHECK(other.sid.substr(4) != first.sid.substr(4));
    // What the open may do is the sum of both: down to writing only is within it, which reading only was not.
    uint32_t n = 0;
    xdr::writer w;
    w.raw(at_file(a, "u.txt", n));
    w.u32(op_open_downgrade);
    w.fixed(again.sid);
    w.u32(0);
    w.u32(share_access_write);
    w.u32(0);
    result r = a.run(w.out(), n + 1);
    skip_to_file(r);
    CHECK(r.r->u32() == op_open_downgrade);
    CHECK(r.r->u32() == ok);
}

TEST_CASE("one connection: COMPOUNDs of a session run side by side, one of no session waits for them, and those behind it for it")
{
    client a;
    a.open_session(4);
    const std::string sid = a.open_new("p.bin");
    uint32_t n = 0;
    xdr::writer g;
    g.raw(a.in_share(n));
    client::op(g, op_lookup);
    g.opaque("p.bin");
    client::op(g, op_getfh);
    result gr = a.run(g.out(), n + 2);
    skip_sequence(gr);
    REQUIRE(gr.next(op_putrootfh, ok));
    REQUIRE(gr.next(op_lookup, ok));
    REQUIRE(gr.next(op_lookup, ok));
    REQUIRE(gr.next(op_getfh, ok));
    const std::string fhb(gr.r->opaque(128));
    REQUIRE(gr.r->ok());
    // SEQUENCE on a slot of its own, PUTFH, WRITE of a block at `off`.
    const auto write_on = [&](uint32_t slot, uint64_t off)
    {
        xdr::writer w;
        a.sequence(w, 1, slot);
        client::op(w, op_putfh);
        w.opaque(fhb);
        client::op(w, op_write);
        w.fixed(sid);
        w.u64(off);
        w.u32(0);
        w.opaque(std::string(4096, static_cast<char>('a' + slot)));
        return a.record(w.out(), 3, 1, "w");
    };
    a.store.hold_writes = true;
    a.sent.clear();
    a.c->take(write_on(1, 0));
    a.c->take(write_on(2, 4096));
    // A GETATTR on a slot of its own runs beside them, answered while they wait.
    xdr::writer q;
    a.sequence(q, 1, 3);
    client::op(q, op_putfh);
    q.opaque(fhb);
    client::op(q, op_getattr);
    q.u32(1);
    q.u32(1u << fa_size);
    a.c->take(a.record(q.out(), 3, 1, "q"));
    // A COMPOUND of no session runs alone: after the writes; a session's one behind it waits for it.
    xdr::writer z;
    client::op(z, op_putrootfh);
    a.c->take(a.record(z.out(), 1, 1, "z"));
    xdr::writer s;
    a.sequence(s, ++a.seq);
    client::op(s, op_putfh);
    s.opaque(fhb);
    a.c->take(a.record(s.out(), 2, 1, "s"));
    a.store.wake();
    CHECK(a.store.held_writes.size() == 2);
    CHECK(a.sent.size() == 1);
    CHECK(a.c->queued() == 4);
    a.store.release_writes();
    a.store.wake();
    REQUIRE(a.sent.size() == 5);
    std::string order;
    for (const std::string& rec : a.sent)
    {
        xdr::reader r(rec);
        r.u32();
        r.u32();
        r.u32();
        r.u32();
        r.opaque(400);
        CHECK(r.u32() == oncrpc::accept_success);
        const uint32_t st = r.u32();
        const std::string tag(r.opaque(64));
        order += tag;
        CHECK(st == (tag == "z" ? op_not_in_session : ok));
    }
    CHECK(order == "qwwzs");
    CHECK(a.c->queued() == 0);
}

// SEQUENCE, the file `name`, DELEGRETURN of `sid`: its status.
uint32_t deleg_return(client& c, const std::string& name, const std::string& sid)
{
    uint32_t n = 0;
    xdr::writer w;
    w.raw(at_file(c, name, n));
    w.u32(op_delegreturn);
    w.fixed(sid);
    result r = c.run(w.out(), n + 1);
    skip_to_file(r);
    const uint32_t got = r.r->u32();
    REQUIRE(got == op_delegreturn);
    return r.r->u32();
}

TEST_CASE("delegations: a read delegation given over a back channel, recalled when another client opens to write")
{
    client a;
    a.open_session(4, true);
    const opened o = open_file(a, "a.txt", share_access_read, 0, false);
    REQUIRE(o.status == ok);
    CHECK(o.deleg == 1);   // OPEN_DELEGATE_READ
    // Without a back channel no delegation is given.
    client b(a, "another client");
    b.open_session();
    a.sent.clear();
    // The OPEN waits (DELAY) while the delegation is recalled: a CB_COMPOUND (a CALL of the client's callback
    // program, CB_COMPOUND) on a's connection, once however often b asks.
    CHECK(open_file(b, "a.txt", share_access_write, 0, false).status == delay);
    CHECK(open_file(b, "a.txt", share_access_write, 0, false).status == delay);
    REQUIRE(a.sent.size() == 1);
    xdr::reader cb(a.sent.front());
    cb.u32();
    CHECK(cb.u32() == 0);
    CHECK(cb.u32() == 2);
    CHECK(cb.u32() == 0x40000000u);
    CHECK(cb.u32() == 1);
    CHECK(cb.u32() == 1);
    // Returned: b's OPEN is had.
    CHECK(deleg_return(a, "a.txt", o.deleg_sid) == ok);
    CHECK(open_file(b, "a.txt", share_access_write, 0, false).status == ok);
}

TEST_CASE("delegations: an OPEN wanting none (WANT_NO_DELEG) is answered OPEN_DELEGATE_NONE_EXT, WND4_NOT_WANTED, "
          "where one with no want is given a delegation (pynfs DELEG4)")
{
    client a;
    a.open_session(4, true);
    const opened none = open_file(a, "a.txt", share_access_read | 0x0400u, 0, false);
    REQUIRE(none.status == ok);
    CHECK(none.deleg == 3);   // OPEN_DELEGATE_NONE_EXT
    CHECK(none.why == 0);     // WND4_NOT_WANTED
    // The same file without the want, by another owner of the client: a read delegation, as before.
    const opened some = open_file(a, "a.txt", share_access_read, 0, false, "owner 2");
    REQUIRE(some.status == ok);
    CHECK(some.deleg == 1);
}

TEST_CASE("delegations: none while another client has the file open to write, one again once it closed (pynfs "
          "DELEG9)")
{
    client a;
    a.open_session(4, true);
    client b(a, "another client");
    b.open_session();   // no back channel: the writer holds no delegation of its own
    const opened w = open_file(b, "a.txt", share_access_write, 0, false);
    REQUIRE(w.status == ok);
    const opened r = open_file(a, "a.txt", share_access_read, 0, false);
    REQUIRE(r.status == ok);
    CHECK(r.deleg == 0);   // OPEN_DELEGATE_NONE
    // The writer closed: a's next OPEN, by another owner, is given its read delegation.
    {
        uint32_t n = 0;
        xdr::writer x;
        x.raw(at_file(b, "a.txt", n));
        x.u32(op_close);
        x.u32(0);
        x.fixed(w.sid);
        result res = b.run(x.out(), n + 1);
        skip_to_file(res);
        REQUIRE(res.next(op_close, ok));
    }
    const opened again = open_file(a, "a.txt", share_access_read, 0, false, "owner 2");
    REQUIRE(again.status == ok);
    CHECK(again.deleg == 1);
}

// The AUTH_SYS credential of a CB_COMPOUND the server sent: its machine name, uid and gid.
std::string callback_cred(const std::string& call)
{
    xdr::reader cb(call);
    for (int i = 0; i < 6; ++i)
        cb.u32();   // xid, CALL, RPC version, program, version, procedure
    if (cb.u32() != oncrpc::auth_sys)
        return "not AUTH_SYS";
    xdr::reader body(cb.opaque(400));
    body.u32();
    std::string out(body.opaque(255));
    const uint32_t uid = body.u32();
    const uint32_t gid = body.u32();
    return out + " " + std::to_string(uid) + " " + std::to_string(gid);
}

TEST_CASE("delegations: a recall is made with the AUTH_SYS credential CREATE_SESSION asked for, and with the one "
          "BACKCHANNEL_CTL changed it to (pynfs DELEG5, DELEG7)")
{
    client a;
    a.store.objects["b.txt"] = "beta";
    a.open_session(4, true, 17);
    client b(a, "another client");
    b.open_session();
    REQUIRE(open_file(a, "a.txt", share_access_read, 0, false).deleg == 1);
    a.sent.clear();
    CHECK(open_file(b, "a.txt", share_access_write, 0, false).status == delay);
    REQUIRE(a.sent.size() == 1);
    CHECK(callback_cred(a.sent.front()) == "cb host 17 19");
    {
        xdr::writer w;
        a.sequence(w, ++a.seq);
        w.u32(op_backchannel_ctl);
        w.u32(0x40000000);
        w.u32(1);
        client::sys_cred(w, 29);
        result r = a.run(w.out(), 2);
        skip_sequence(r);
        REQUIRE(r.next(op_backchannel_ctl, ok));
    }
    REQUIRE(open_file(a, "b.txt", share_access_read, 0, false).deleg == 1);
    a.sent.clear();
    CHECK(open_file(b, "b.txt", share_access_write, 0, false).status == delay);
    REQUIRE(a.sent.size() == 1);
    CHECK(callback_cred(a.sent.front()) == "cb host 29 31");
}

// SEQUENCE alone: its status flags.
uint32_t sequence_flags(client& c)
{
    xdr::writer w;
    c.sequence(w, ++c.seq);
    result r = c.run(w.out(), 1);
    REQUIRE(r.next(op_sequence, ok));
    r.r->fixed(16);
    for (int i = 0; i < 4; ++i)
        r.r->u32();
    return r.r->u32();
}

TEST_CASE("delegations: one not returned within a lease of its recall is revoked -- the OPEN in its way had, its "
          "stateid DELEG_REVOKED to READ and TEST_STATEID, SEQUENCE saying so until FREE_STATEID (pynfs DELEG8)")
{
    client a;
    a.open_session(4, true);
    client b(a, "another client");
    b.open_session();
    const opened o = open_file(a, "a.txt", share_access_read, 0, false);
    REQUIRE(o.deleg == 1);
    CHECK(open_file(b, "a.txt", share_access_write, 0, false).status == delay);
    // Still within the lease: DELAY again. A lease after the recall: revoked, and b's OPEN is had.
    CHECK(open_file(b, "a.txt", share_access_write, 0, false).status == delay);
    CHECK(sequence_flags(a) == 0);
    a.st.states[o.deleg_sid.substr(4)].recalled_ms -= static_cast<int64_t>(a.cfg.lease_secs) * 1000 + 1;
    CHECK(open_file(b, "a.txt", share_access_write, 0, false).status == ok);
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "a.txt", n));
        w.u32(op_read);
        w.fixed(o.deleg_sid);
        w.u64(0);
        w.u32(100);
        result r = a.run(w.out(), n + 1);
        skip_to_file(r);
        CHECK(r.next(op_read, deleg_revoked));
    }
    CHECK(sequence_flags(a) == 0x40u);   // SEQ4_STATUS_RECALLABLE_STATE_REVOKED
    CHECK(deleg_return(a, "a.txt", o.deleg_sid) == deleg_revoked);
    {
        xdr::writer w;
        a.sequence(w, ++a.seq);
        w.u32(op_test_stateid);
        w.u32(1);
        w.fixed(o.deleg_sid);
        w.u32(op_free_stateid);
        w.fixed(o.deleg_sid);
        result r = a.run(w.out(), 3);
        skip_sequence(r);
        REQUIRE(r.next(op_test_stateid, ok));
        REQUIRE(r.r->u32() == 1);
        CHECK(r.r->u32() == deleg_revoked);
        CHECK(r.next(op_free_stateid, ok));
    }
    CHECK(sequence_flags(a) == 0);
}

TEST_CASE("a file removed while open (as a RENAME over it removes it): its filehandle still ends the open by CLOSE, "
          "and is stale to the rest and once closed (pynfs RNM21)")
{
    client a;
    a.store.objects["gone.txt"] = "g";
    a.open_session();
    const opened o = open_file(a, "gone.txt", share_access_read, 0, false);
    REQUIRE(o.status == ok);
    std::string fhb;
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "gone.txt", n));
        client::op(w, op_getfh);
        result r = a.run(w.out(), n + 1);
        skip_to_file(r);
        REQUIRE(r.next(op_getfh, ok));
        fhb.assign(r.r->opaque(128));
    }
    a.store.objects.erase("gone.txt");
    const auto at_gone = [&](xdr::writer& w)
    {
        a.sequence(w, ++a.seq);
        client::op(w, op_putfh);
        w.opaque(fhb);
    };
    {
        xdr::writer w;
        at_gone(w);
        client::op(w, op_getattr);
        w.u32(1);
        w.u32(1u << 1);
        result r = a.run(w.out(), 3);
        skip_sequence(r);
        REQUIRE(r.next(op_putfh, ok));
        CHECK(r.next(op_getattr, stale));
    }
    {
        xdr::writer w;
        at_gone(w);
        client::op(w, op_close);
        w.u32(0);
        w.fixed(o.sid);
        result r = a.run(w.out(), 3);
        skip_sequence(r);
        REQUIRE(r.next(op_putfh, ok));
        CHECK(r.next(op_close, ok));
    }
    {
        xdr::writer w;
        at_gone(w);
        result r = a.run(w.out(), 2);
        skip_sequence(r);
        CHECK(r.next(op_putfh, stale));
    }
}

TEST_CASE("delegations: a recall says the minor version the session was made in, which a 4.2 client finds its "
          "session under (Linux answers BADSESSION to a CB_COMPOUND of another)")
{
    for (const uint32_t minor : {1u, 2u})
    {
        client a;
        a.open_session(4, true, ~0u, minor);
        client b(a, "another client");
        b.open_session();
        REQUIRE(open_file(a, "a.txt", share_access_read, 0, false).deleg == 1);
        a.sent.clear();
        CHECK(open_file(b, "a.txt", share_access_write, 0, false).status == delay);
        REQUIRE(a.sent.size() == 1);
        xdr::reader cb(a.sent.front());
        for (int i = 0; i < 6; ++i)
            cb.u32();   // xid, CALL, RPC version, program, version, procedure
        for (int i = 0; i < 2; ++i)
        {
            cb.u32();
            cb.opaque(400);   // credential, verifier
        }
        cb.opaque(64);   // tag
        CHECK(cb.u32() == minor);
    }
}

TEST_CASE("an open that wrote commits it when another open of the file asks (on_flush), so that one reads the writes "
          "-- a SMB client reading what NFS wrote and has not committed")
{
    client a;
    a.open_session();
    const std::string sid = a.open_new("fl.txt");
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "fl.txt", n));
        w.u32(op_write);
        w.fixed(sid);
        w.u64(0);
        w.u32(unstable4);
        w.opaque("written over NFS");
        result r = a.run(w.out(), n + 1);
        skip_to_file(r);
        REQUIRE(r.next(op_write, ok));
    }
    CHECK(a.store.objects["fl.txt"] != "written over NFS");   // unstable, not committed
    std::shared_ptr<fs::handle> h;
    for (const auto& [o, st] : a.st.states)
        if (st.key == "fl.txt" && st.lock_of.empty() && !st.deleg)
            h = st.handle;
    const auto mh = std::dynamic_pointer_cast<fs::test::memory_backing::mem_handle>(h);
    REQUIRE(mh);
    REQUIRE(mh->flush);
    bool done = false;
    mh->flush([&done]() { done = true; });
    a.store.wake();
    CHECK(done);
    CHECK(a.store.objects["fl.txt"] == "written over NFS");
}

TEST_CASE("SETATTR: a mode is kept and shown back; an owner by name is no owner this server keeps")
{
    client c;
    c.open_session();
    c.open_new("m.txt");
    const auto setattr = [&c](uint32_t attr, const std::string& vals)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(c, "m.txt", n));
        w.u32(op_setattr);
        w.fixed(std::string(16, '\0'));
        w.u32(2);
        w.u32(attr < 32 ? 1u << attr : 0);
        w.u32(attr < 32 ? 0 : 1u << (attr - 32));
        w.opaque(vals);
        result r = c.run(w.out(), n + 1);
        skip_to_file(r);
        CHECK(r.r->u32() == op_setattr);
        return r.r->u32();
    };
    xdr::writer mode;
    mode.u32(0600);
    CHECK(setattr(fa_mode, mode.out()) == ok);
    uint32_t n = 0;
    xdr::writer w;
    w.raw(at_file(c, "m.txt", n));
    w.u32(op_getattr);
    w.u32(2);
    w.u32(0);
    w.u32(1u << (fa_mode - 32));
    result r = c.run(w.out(), n + 1);
    skip_to_file(r);
    REQUIRE(r.next(op_getattr, ok));
    for (uint32_t k = r.r->u32(); k; --k)
        r.r->u32();
    xdr::reader v(r.r->opaque(1024));
    CHECK(v.u32() == 0600u);
    xdr::writer owner;
    owner.opaque("alice@example.com");
    CHECK(setattr(fa_owner, owner.out()) == badowner);

    // A modify time set (cp -p, rsync -t, touch -d) is shown back to the ns, and one before 1970 as an nfstime4 has it:
    // the seconds one lower and the nanoseconds counted up from there (-1.5 s is -2 and 500000000).
    const auto modify_time = [&c]()
    {
        uint32_t k = 0;
        xdr::writer g;
        g.raw(at_file(c, "m.txt", k));
        g.u32(op_getattr);
        g.u32(2);
        g.u32(0);
        g.u32(1u << (fa_time_modify - 32));
        result got = c.run(g.out(), k + 1);
        skip_to_file(got);
        REQUIRE(got.next(op_getattr, ok));
        for (uint32_t m = got.r->u32(); m; --m)
            got.r->u32();
        xdr::reader t(got.r->opaque(1024));
        const auto secs = static_cast<int64_t>(t.u64());
        const uint32_t ns = t.u32();
        return std::pair<int64_t, uint32_t>{secs, ns};
    };
    for (const auto& [secs, ns] : {std::pair<int64_t, uint32_t>{1614830767, 123456789}, {-2, 500000000}})
    {
        xdr::writer when;
        when.u32(1);   // SET_TO_CLIENT_TIME4
        when.u64(static_cast<uint64_t>(secs));
        when.u32(ns);
        CHECK(setattr(fa_time_modify_set, when.out()) == ok);
        CHECK(modify_time() == std::pair<int64_t, uint32_t>{secs, ns});
    }
}

namespace
{

// A client speaking RPCSEC_GSS (RFC 2203) over a context the memory backing's Kerberos acceptor makes: the record of
// a call, signed by the initiator's GetMIC of its header, its arguments as the service carries them.
struct gss_client
{
    client& base;
    krb5::key key{krb5::random_key(krb5::etype_aes256_sha1)};
    std::string handle;
    uint32_t seq{1};
    uint64_t mic_seq{0};
    explicit gss_client(client& b) : base(b)
    {
        fs::kerberos_check k;
        k.ok = true;
        k.key = key.bytes;
        k.key_etype = key.etype;
        k.answer = "AP-REP";
        k.username = "ann";
        k.principal = "ann@EXAMPLE.TEST";
        base.store.tickets["AP-REQ"] = k;
    }
    static std::string cred(uint32_t proc, uint32_t s, uint32_t service, std::string_view h)
    {
        xdr::writer w;
        w.u32(1);
        w.u32(proc);
        w.u32(s);
        w.u32(service);
        w.opaque(h);
        return w.take();
    }
    // The call: `proc` of NFS with a credential of (gproc, s, service), its header signed (bent: a wrong MIC).
    std::string call(uint32_t xid, uint32_t proc, uint32_t gproc, uint32_t s, uint32_t service, std::string_view args,
                     bool bent = false)
    {
        xdr::writer w;
        w.u32(xid);
        w.u32(0);
        w.u32(2);
        w.u32(nfs_program);
        w.u32(nfs_version);
        w.u32(proc);
        w.u32(oncrpc::rpcsec_gss);
        w.opaque(cred(gproc, s, service, handle));
        std::string head = w.out();
        std::string mic = gproc == oncrpc::gss_init ? std::string() : krb5::gss::initiator_mic(key, mic_seq++, head);
        if (bent && !mic.empty())
            mic.back() ^= 1;
        w.u32(gproc == oncrpc::gss_init ? oncrpc::auth_none : oncrpc::rpcsec_gss);
        w.opaque(mic);
        w.raw(args);
        return w.take();
    }
    // The arguments of `body` as `service` carries them under sequence number `s`.
    std::string carried(uint32_t service, uint32_t s, std::string_view body)
    {
        if (service == oncrpc::gss_svc_none)
            return std::string(body);
        xdr::writer d;
        d.u32(s);
        d.raw(body);
        xdr::writer w;
        if (service == oncrpc::gss_svc_integrity)
        {
            w.opaque(d.out());
            w.opaque(krb5::gss::initiator_mic(key, mic_seq++, d.out()));
        }
        else
            w.opaque(krb5::gss::initiator_wrap(key, mic_seq++, d.out(), true, 28));
        return w.take();
    }
    std::vector<std::string> send(const std::string& record)
    {
        base.sent.clear();
        base.c->take(record);
        base.sp->wake();
        return base.sent;
    }
};

// A reply's head: accepted (its verifier and accept_stat) or denied (its auth_stat); the rest in `r`.
struct gss_reply
{
    bool accepted{false};
    uint32_t verf_flavor{0}, stat{~0u};
    std::string verf;
    std::unique_ptr<xdr::reader> r;
    std::string raw;
    explicit gss_reply(std::string rec) : raw(std::move(rec))
    {
        r = std::make_unique<xdr::reader>(raw);
        r->u32();
        r->u32();
        accepted = r->u32() == 0;
        if (accepted)
        {
            verf_flavor = r->u32();
            verf.assign(r->opaque(400));
            stat = r->u32();
        }
        else
        {
            r->u32();
            stat = r->u32();
        }
    }
};

}   // namespace

TEST_CASE("RPCSEC_GSS: a context made of a Kerberos AP-REQ, calls signed and carried with integrity or sealed, replays dropped")
{
    client a;
    gss_client g(a);
    // An AP-REQ the KDC's keys do not take: GSS_S_FAILURE, no context.
    {
        xdr::writer t;
        t.opaque("NOT-AN-AP-REQ");
        const auto out = g.send(g.call(100, 0, oncrpc::gss_init, 0, oncrpc::gss_svc_none, t.out()));
        REQUIRE(out.size() == 1);
        gss_reply rep(out[0]);
        REQUIRE(rep.accepted);
        CHECK(rep.stat == oncrpc::accept_success);
        rep.r->opaque(64);
        CHECK(rep.r->u32() == 0x000D0000u);
    }
    // The AP-REQ taken: a handle, the window, the AP-REP, and a verifier that is the acceptor's MIC of the window.
    xdr::writer t;
    t.opaque("AP-REQ");
    auto out = g.send(g.call(101, 0, oncrpc::gss_init, 0, oncrpc::gss_svc_none, t.out()));
    REQUIRE(out.size() == 1);
    {
        gss_reply rep(out[0]);
        REQUIRE(rep.accepted);
        CHECK(rep.verf_flavor == oncrpc::rpcsec_gss);
        g.handle.assign(rep.r->opaque(64));
        CHECK(g.handle.size() == 16);
        CHECK(rep.r->u32() == 0);
        CHECK(rep.r->u32() == 0);
        const uint32_t window = rep.r->u32();
        CHECK(window == state_table::gss_window);
        CHECK(rep.r->opaque(64) == "AP-REP");
        xdr::writer w;
        w.u32(window);
        uint64_t s = 0;
        CHECK(krb5::gss::verify_acceptor_mic(g.key, w.out(), rep.verf, s));
    }
    const auto verf_of_seq = [&g](const gss_reply& rep, uint32_t s)
    {
        xdr::writer w;
        w.u32(s);
        uint64_t m = 0;
        return rep.verf_flavor == oncrpc::rpcsec_gss && krb5::gss::verify_acceptor_mic(g.key, w.out(), rep.verf, m);
    };
    // A NULL in the context: answered, its verifier the MIC of its sequence number.
    out = g.send(g.call(102, 0, oncrpc::gss_data, g.seq, oncrpc::gss_svc_none, {}));
    REQUIRE(out.size() == 1);
    CHECK(verf_of_seq(gss_reply(out[0]), g.seq));
    ++g.seq;
    // A COMPOUND (EXCHANGE_ID) with integrity and then sealed: the reply carried the same way, its sequence number
    // inside, opened with the acceptor's usages.
    for (const uint32_t service : {oncrpc::gss_svc_integrity, oncrpc::gss_svc_privacy})
    {
        CAPTURE(service);
        xdr::writer ops;
        ops.u32(op_exchange_id);
        ops.fixed("verifier");
        ops.opaque("gss client " + std::to_string(service));
        ops.u32(0);
        ops.u32(0);
        ops.u32(0);
        const std::string args = a.record(ops.out(), 1, 1, "g").substr(40);
        const uint32_t s = g.seq++;
        out = g.send(g.call(110 + service, proc_compound, oncrpc::gss_data, s, service, g.carried(service, s, args)));
        REQUIRE(out.size() == 1);
        gss_reply rep(out[0]);
        REQUIRE(rep.accepted);
        CHECK(rep.stat == oncrpc::accept_success);
        CHECK(verf_of_seq(rep, s));
        std::string data;
        if (service == oncrpc::gss_svc_integrity)
        {
            data.assign(rep.r->opaque(1 << 20));
            const std::string mic(rep.r->opaque(1024));
            uint64_t m = 0;
            CHECK(krb5::gss::verify_acceptor_mic(g.key, data, mic, m));
        }
        else
        {
            uint64_t m = 0;
            CHECK(krb5::gss::unwrap_acceptor(g.key, rep.r->opaque(1 << 20), data, m));
        }
        xdr::reader d(data);
        CHECK(d.u32() == s);
        CHECK(d.u32() == ok);
        CHECK(d.opaque(64) == "g");
        CHECK(d.u32() == 1);
        CHECK(d.u32() == op_exchange_id);
        CHECK(d.u32() == ok);
    }
    // A NULL in the context (pynfs pings so) with integrity and sealed: its empty result carried the same way, the
    // sequence number alone inside.
    for (const uint32_t service : {oncrpc::gss_svc_integrity, oncrpc::gss_svc_privacy})
    {
        CAPTURE(service);
        const uint32_t s = g.seq++;
        out = g.send(g.call(115 + service, proc_null, oncrpc::gss_data, s, service, g.carried(service, s, {})));
        REQUIRE(out.size() == 1);
        gss_reply rep(out[0]);
        REQUIRE(rep.accepted);
        CHECK(rep.stat == oncrpc::accept_success);
        CHECK(verf_of_seq(rep, s));
        std::string data;
        uint64_t m = 0;
        if (service == oncrpc::gss_svc_integrity)
        {
            data.assign(rep.r->opaque(1 << 20));
            const std::string mic(rep.r->opaque(1024));
            CHECK(krb5::gss::verify_acceptor_mic(g.key, data, mic, m));
        }
        else
            CHECK(krb5::gss::unwrap_acceptor(g.key, rep.r->opaque(1 << 20), data, m));
        CHECK(rep.r->ok());
        xdr::reader d(data);
        CHECK(d.u32() == s);
        CHECK(d.rest().empty());
    }
    // The same sequence number again: dropped without a word (RFC 2203 5.3.3.1).
    CHECK(g.send(g.call(120, 0, oncrpc::gss_data, g.seq - 1, oncrpc::gss_svc_none, {})).empty());
    // A header whose MIC is not the initiator's: AUTH_ERROR RPCSEC_GSS_CREDPROBLEM.
    out = g.send(g.call(121, 0, oncrpc::gss_data, g.seq++, oncrpc::gss_svc_none, {}, true));
    REQUIRE(out.size() == 1);
    {
        gss_reply rep(out[0]);
        CHECK_FALSE(rep.accepted);
        CHECK(rep.stat == oncrpc::rpcsec_gss_credproblem);
    }
    // Arguments whose integrity checksum is another's: GARBAGE_ARGS.
    {
        xdr::writer d;
        const uint32_t s = g.seq++;
        d.u32(s);
        d.raw("rest");
        xdr::writer w;
        w.opaque(d.out());
        w.opaque(krb5::gss::initiator_mic(krb5::random_key(krb5::etype_aes256_sha1), 0, d.out()));
        out = g.send(g.call(122, proc_compound, oncrpc::gss_data, s, oncrpc::gss_svc_integrity, w.out()));
        REQUIRE(out.size() == 1);
        gss_reply rep(out[0]);
        REQUIRE(rep.accepted);
        CHECK(rep.stat == oncrpc::garbage_args);
    }
    // DESTROY ends the context: the next call in it is CREDPROBLEM.
    out = g.send(g.call(123, 0, oncrpc::gss_destroy, g.seq++, oncrpc::gss_svc_none, {}));
    REQUIRE(out.size() == 1);
    out = g.send(g.call(124, 0, oncrpc::gss_data, g.seq++, oncrpc::gss_svc_none, {}));
    REQUIRE(out.size() == 1);
    CHECK(gss_reply(out[0]).stat == oncrpc::rpcsec_gss_credproblem);
}

namespace
{
// The rest of an OK OPEN's results after its status: stateid, change_info, rflags, attrset; the delegation none.
std::string skip_open_result(result& r)
{
    std::string sid(r.r->fixed(16));
    r.r->u32();
    r.r->u64();
    r.r->u64();
    r.r->u32();
    for (uint32_t k = r.r->u32(); k; --k)
        r.r->u32();
    REQUIRE(r.r->u32() == 0);
    return sid;
}
const std::string current_sid = std::string("\0\0\0\1", 4) + std::string(12, '\0');
}   // namespace

TEST_CASE("the current stateid (RFC 8881 16.2.3.1.2): OPEN's taken by WRITE and CLOSE, kept by SAVEFH/RESTOREFH, "
          "gone with a new filehandle; FREE_STATEID of an open is LOCKS_HELD")
{
    client a;
    a.open_session();
    {
        // OPEN, WRITE {1, 0}, SAVEFH, PUTROOTFH, RESTOREFH, CLOSE {1, 0}: one COMPOUND, as the Linux client's
        // open-write-close of a small file and pynfs's CSID1/CSID3/CSID10 send it.
        uint32_t n = 0;
        xdr::writer w;
        w.raw(a.in_share(n));
        open_op(w, a.client_id, share_access_both, 0, claim_null, "cur.txt", true);
        w.u32(op_write);
        w.fixed(current_sid);
        w.u64(0);
        w.u32(file_sync4);
        w.opaque("current");
        w.u32(op_savefh);
        w.u32(op_putrootfh);
        w.u32(op_restorefh);
        w.u32(op_close);
        w.u32(0);
        w.fixed(current_sid);
        result r = a.run(w.out(), n + 6);
        skip_sequence(r);
        REQUIRE(r.next(op_putrootfh, ok));
        REQUIRE(r.next(op_lookup, ok));
        REQUIRE(r.next(op_open, ok));
        skip_open_result(r);
        REQUIRE(r.next(op_write, ok));
        r.r->u32();
        r.r->u32();
        r.r->fixed(8);
        CHECK(r.next(op_savefh, ok));
        CHECK(r.next(op_putrootfh, ok));
        CHECK(r.next(op_restorefh, ok));
        CHECK(r.next(op_close, ok));
        CHECK(a.store.objects["cur.txt"] == "current");
    }
    {
        // A new current filehandle has no current stateid: CLOSE {1, 0} after PUTROOTFH is a bad one.
        uint32_t n = 0;
        xdr::writer w;
        w.raw(a.in_share(n));
        open_op(w, a.client_id, share_access_both, 0, claim_null, "cur2.txt", true);
        w.u32(op_putrootfh);
        w.u32(op_close);
        w.u32(0);
        w.fixed(current_sid);
        result r = a.run(w.out(), n + 3);
        skip_sequence(r);
        REQUIRE(r.next(op_putrootfh, ok));
        REQUIRE(r.next(op_lookup, ok));
        REQUIRE(r.next(op_open, ok));
        skip_open_result(r);
        REQUIRE(r.next(op_putrootfh, ok));
        CHECK(r.next(op_close, bad_stateid));
    }
    {
        // FREE_STATEID of the open (CSID9): LOCKS_HELD, and the CLOSE after it is not run; a stateid never given:
        // BAD_STATEID.
        uint32_t n = 0;
        xdr::writer w;
        w.raw(a.in_share(n));
        open_op(w, a.client_id, share_access_both, 0, claim_null, "cur3.txt", true);
        w.u32(op_free_stateid);
        w.fixed(current_sid);
        w.u32(op_close);
        w.u32(0);
        w.fixed(current_sid);
        result r = a.run(w.out(), n + 3);
        CHECK(r.status == locks_held);
        skip_sequence(r);
        REQUIRE(r.next(op_putrootfh, ok));
        REQUIRE(r.next(op_lookup, ok));
        REQUIRE(r.next(op_open, ok));
        skip_open_result(r);
        CHECK(r.next(op_free_stateid, locks_held));
        uint32_t m = 0;
        xdr::writer u;
        u.raw(a.in_share(m));
        u.u32(op_free_stateid);
        u.fixed(std::string(4, '\0') + std::string(12, 'x'));
        result q = a.run(u.out(), m + 1);
        skip_sequence(q);
        REQUIRE(q.next(op_putrootfh, ok));
        REQUIRE(q.next(op_lookup, ok));
        CHECK(q.next(op_free_stateid, bad_stateid));
    }
}

TEST_CASE("special stateids (RFC 8881 8.2.3): an anonymous WRITE or ALLOCATE of a file nobody opened is the store's, "
          "and LOCKED where another's share reservation denies writing")
{
    client a;
    a.open_session();
    const auto write_with = [&a](const std::string& sid, uint64_t off, const std::string& data)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "a.txt", n));
        w.u32(op_write);
        w.fixed(sid);
        w.u64(off);
        w.u32(unstable4);
        w.opaque(data);
        result r = a.run(w.out(), n + 1);
        skip_to_file(r);
        CHECK(r.r->u32() == op_write);
        return r.r->u32();
    };
    const std::string anonymous(16, '\0');
    const std::string bypass = std::string(4, '\xff') + std::string(12, '\xff');
    // pynfs OPEN31: WRITE under the anonymous stateid; committed at once, as no state keeps it for a COMMIT.
    CHECK(write_with(anonymous, 0, "ALPHA") == ok);
    CHECK(a.store.objects["a.txt"] == "ALPHA");
    CHECK(write_with(bypass, 5, "!") == ok);
    CHECK(a.store.objects["a.txt"] == "ALPHA!");
    {
        // ALLOC2: ALLOCATE under the anonymous stateid makes the file longer.
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "a.txt", n));
        w.u32(op_allocate);
        w.fixed(anonymous);
        w.u64(0);
        w.u64(10);
        result r = a.run(w.out(), n + 1, 2);
        skip_to_file(r);
        CHECK(r.next(op_allocate, ok));
        CHECK(a.store.objects["a.txt"].size() == 10);
    }
    // Another client's open that denies writing is in the anonymous owner's way too.
    client b(a, "another client");
    b.open_session();
    REQUIRE(open_file(b, "a.txt", share_access_read, share_access_write, false).status == ok);
    CHECK(write_with(anonymous, 0, "no") == locked);
    CHECK(a.store.objects["a.txt"].substr(0, 6) == "ALPHA!");
}

TEST_CASE("NOT_ONLY_OP, DESTROY_CLIENTID, SECINFO and RECLAIM_COMPLETE as RFC 8881 has them (pynfs EID8, CSESS2, "
          "DESCID3/6, SEC2, SECNN3, RECC1)")
{
    client c;
    c.open_session();
    {
        // EXCHANGE_ID without SEQUENCE is alone: what follows is NOT_ONLY_OP.
        xdr::writer w;
        c.op(w, op_exchange_id);
        w.fixed("verifier");
        w.opaque(c.owner);
        w.u32(0);
        w.u32(0);
        w.u32(0);
        c.op(w, op_putrootfh);
        result r = c.run(w.out(), 2);
        CHECK(r.next(op_exchange_id, not_only_op));
        CHECK(r.status == not_only_op);
    }
    {
        // After SEQUENCE it runs (the Linux client's EXCHANGE_ID to renew one), as DESTROY_CLIENTID does.
        xdr::writer w;
        c.sequence(w, ++c.seq);
        c.op(w, op_exchange_id);
        w.fixed("verifier");
        w.opaque(c.owner);
        w.u32(0);
        w.u32(0);
        w.u32(0);
        result r = c.run(w.out(), 2);
        skip_sequence(r);
        CHECK(r.next(op_exchange_id, ok));
    }
    const auto destroy = [&c](uint64_t id)
    {
        xdr::writer w;
        c.op(w, op_destroy_clientid);
        w.u64(id);
        result r = c.run(w.out(), 1);
        return r.status;
    };
    CHECK(destroy(c.client_id + 1000) == stale_clientid);
    CHECK(destroy(c.client_id) == clientid_busy);
    {
        // SECINFO_NO_NAME consumes the current filehandle; its parent style at the root names nothing.
        xdr::writer w;
        c.sequence(w, ++c.seq);
        c.op(w, op_putrootfh);
        c.op(w, op_secinfo_no_name);
        w.u32(0);
        c.op(w, op_getfh);
        result r = c.run(w.out(), 4);
        skip_sequence(r);
        REQUIRE(r.next(op_putrootfh, ok));
        REQUIRE(r.next(op_secinfo_no_name, ok));
        for (uint32_t k = r.r->u32(); k; --k)
            if (r.r->u32() == oncrpc::rpcsec_gss)
            {
                r.r->opaque(64);
                r.r->u32();
                r.r->u32();
            }
        CHECK(r.next(op_getfh, nofilehandle));
        xdr::writer p;
        c.sequence(p, ++c.seq);
        c.op(p, op_putrootfh);
        c.op(p, op_secinfo_no_name);
        p.u32(1);
        result q = c.run(p.out(), 3);
        skip_sequence(q);
        REQUIRE(q.next(op_putrootfh, ok));
        CHECK(q.next(op_secinfo_no_name, noent));
    }
    {
        // RECLAIM_COMPLETE of one file system is not the client's own: that one still answers OK, and only then
        // COMPLETE_ALREADY.
        const auto reclaim = [&c](bool one_fs)
        {
            xdr::writer w;
            c.sequence(w, ++c.seq);
            c.op(w, op_putrootfh);
            c.op(w, op_reclaim_complete);
            w.boolean(one_fs);
            result r = c.run(w.out(), 3);
            skip_sequence(r);
            REQUIRE(r.next(op_putrootfh, ok));
            CHECK(r.r->u32() == op_reclaim_complete);
            return r.r->u32();
        };
        CHECK(reclaim(true) == ok);
        CHECK(reclaim(false) == ok);
        CHECK(reclaim(false) == complete_already);
    }
}

TEST_CASE("RENAME as RFC 8881 18.26.3 has it: an empty name INVAL, onto itself nothing changed, a file onto a folder "
          "or a folder onto a file EXIST, a folder onto an empty folder replacing it (pynfs RNM6/7/12-14/17-19)")
{
    client a;
    a.open_session();
    a.store.objects["empty/"] = "";
    a.store.objects["full/"] = "";
    a.store.objects["full/x.txt"] = "x";
    // RENAME `from` to `to`, both in the share's folder: its status and, when OK, whether its change_info moved.
    const auto rename = [&a](const std::string& from, const std::string& to, bool* changed = nullptr)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(a.in_share(n));
        w.u32(op_savefh);
        w.u32(op_rename);
        w.opaque(from);
        w.opaque(to);
        result r = a.run(w.out(), n + 2);
        skip_sequence(r);
        REQUIRE(r.next(op_putrootfh, ok));
        REQUIRE(r.next(op_lookup, ok));
        REQUIRE(r.next(op_savefh, ok));
        CHECK(r.r->u32() == op_rename);
        const uint32_t st = r.r->u32();
        if (st == ok && changed)
        {
            r.r->boolean();
            const uint64_t before = r.r->u64(), after = r.r->u64();
            *changed = before != after;
        }
        return st;
    };
    CHECK(rename("", "b.txt") == inval);
    CHECK(rename("a.txt", "") == inval);
    bool changed = true;
    CHECK(rename("a.txt", "a.txt", &changed) == ok);
    CHECK_FALSE(changed);
    CHECK(rename("a.txt", "dir") == exist);
    CHECK(rename("dir", "a.txt") == exist);
    CHECK(rename("dir", "full") == exist);
    CHECK(rename("dir", "empty", &changed) == ok);
    CHECK(changed);
    CHECK(a.store.objects.contains("empty/"));
    CHECK_FALSE(a.store.objects.contains("dir/"));
    CHECK(a.store.objects["a.txt"] == "alpha");
}

namespace
{
// CREATE_SESSION for `c`'s client ID with the fore channel's maxrequestsize, maxresponsesize, maxresponsesize_cached
// and maxoperations given (the back channel's the same sizes): its status; with OK the session is `c`'s.
uint32_t create_session_with(client& c, uint32_t req, uint32_t resp, uint32_t cached, uint32_t ops)
{
    xdr::writer s;
    client::op(s, op_create_session);
    s.u64(c.client_id);
    s.u32(c.create_seq_next);
    s.u32(0);
    for (const uint32_t v : {0u, req, resp, cached, ops, 4u})
        s.u32(v);
    s.u32(0);
    for (const uint32_t v : {0u, req, resp, 0u, 2u, 1u})
        s.u32(v);
    s.u32(0);
    s.u32(0x40000000);
    s.u32(0);
    result r = c.run(s.out(), 1);
    const uint32_t got_op = r.r->u32(), st = r.r->u32();
    REQUIRE(got_op == op_create_session);
    if (st == ok)
    {
        c.session.assign(r.r->fixed(16));
        c.seq = 0;
        ++c.create_seq_next;
    }
    return st;
}
}   // namespace

TEST_CASE("a session's limits (RFC 8881 2.10.6.4): TOOSMALL channels, TOO_MANY_OPS, REQ_TOO_BIG, REP_TOO_BIG and "
          "REP_TOO_BIG_TO_CACHE (pynfs SEQ6, SEQ7, CSESS25-28)")
{
    client c;
    c.open_session();
    c.store.objects["big.bin"] = std::string(4096, 'b');
    CHECK(create_session_with(c, 20, 8192, 8192, 16) == toosmall);
    CHECK(create_session_with(c, 8192, 0, 8192, 16) == toosmall);
    // Four ops at most: SEQUENCE and three is the most, a fifth op TOO_MANY_OPS at SEQUENCE.
    REQUIRE(create_session_with(c, 8192, 8192, 8192, 4) == ok);
    const auto ops = [&c](uint32_t getattrs)
    {
        xdr::writer w;
        c.sequence(w, ++c.seq);
        client::op(w, op_putrootfh);
        for (uint32_t i = 0; i < getattrs; ++i)
        {
            client::op(w, op_getattr);
            w.u32(0);
        }
        result r = c.run(w.out(), 2 + getattrs);
        if (r.status == too_many_ops)
            --c.seq;   // the slot was not taken
        return r.status;
    };
    CHECK(ops(2) == ok);
    CHECK(ops(3) == too_many_ops);
    // 512 bytes a request: a LOOKUP of a 500-byte name does not fit.
    REQUIRE(create_session_with(c, 512, 8192, 8192, 16) == ok);
    {
        xdr::writer w;
        c.sequence(w, ++c.seq);
        client::op(w, op_putrootfh);
        client::op(w, op_lookup);
        w.opaque(std::string(500, 'n'));
        CHECK(c.run(w.out(), 3).status == req_too_big);
        --c.seq;
    }
    // 512 bytes a reply: a READ of 4 KiB is REP_TOO_BIG; 10 bytes to keep a reply: SEQUENCE with cachethis already
    // is too big to keep.
    REQUIRE(create_session_with(c, 8192, 512, 10, 16) == ok);
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(c, "big.bin", n));
        // in_share's SEQUENCE asks for the reply to be kept: this one must not.
        xdr::writer seq;
        client::op(seq, op_sequence);
        seq.fixed(c.session);
        seq.u32(c.seq);
        seq.u32(0);
        seq.u32(0);
        seq.boolean(false);
        std::string body = w.take();
        // The SEQUENCE in_share wrote is 4 + 16 + 4 * 3 + 4 bytes; the one without cachethis replaces it.
        body.replace(0, seq.out().size(), seq.out());
        xdr::writer rd;
        rd.raw(body);
        client::op(rd, op_read);
        rd.fixed(std::string(16, '\0'));
        rd.u64(0);
        rd.u32(4096);
        result r = c.run(rd.out(), n + 1);
        CHECK(r.status == rep_too_big);
    }
    {
        xdr::writer w;
        c.sequence(w, ++c.seq);
        CHECK(c.run(w.out(), 1).status == rep_too_big_to_cache);
    }
}

namespace
{
// EXCHANGE_ID of `owner` with `verifier` and `flags`: its status, and the client ID with OK.
uint32_t exchange_id_with(client& c, const std::string& owner, const std::string& verifier, uint32_t flags,
                          uint64_t* id = nullptr)
{
    xdr::writer w;
    client::op(w, op_exchange_id);
    w.fixed(verifier);
    w.opaque(owner);
    w.u32(flags);
    w.u32(0);
    w.u32(0);
    result r = c.run(w.out(), 1);
    REQUIRE(r.r->u32() == op_exchange_id);
    const uint32_t st = r.r->u32();
    if (st == ok && id)
        *id = r.r->u64();
    return st;
}
}   // namespace

TEST_CASE("EXCHANGE_ID and CREATE_SESSION as RFC 8881 18.35.5 and 18.36 have them: flags, an update, a replay, "
          "another principal, a client that restarted (pynfs EID4-7, CSESS5/9/10/15)")
{
    client c;
    c.auth_uid = 1000;
    c.open_session();
    CHECK(exchange_id_with(c, "flags", "verifier", 0x4) == inval);
    CHECK(exchange_id_with(c, "flags", "verifier", exchgid_confirmed_r) == inval);
    // An update of a record there is none of, or that is not confirmed, is NOENT.
    CHECK(exchange_id_with(c, "nobody yet", "verifier", 0x40000000) == noent);
    // The confirmed record, updated by another principal: PERM; with another verifier: NOT_SAME.
    c.auth_uid = 2000;
    CHECK(exchange_id_with(c, c.owner, "verifier", 0x40000000) == perm);
    c.auth_uid = 1000;
    CHECK(exchange_id_with(c, c.owner, "other ve", 0x40000000) == not_same);
    // CREATE_SESSION: a flag there is none of is INVAL; its last request again is answered as it was.
    {
        xdr::writer s;
        client::op(s, op_create_session);
        s.u64(c.client_id);
        s.u32(c.create_seq_next);
        s.u32(0x8);
        for (const uint32_t v : {0u, 8192u, 8192u, 8192u, 16u, 4u})
            s.u32(v);
        s.u32(0);
        for (const uint32_t v : {0u, 8192u, 8192u, 0u, 2u, 1u})
            s.u32(v);
        s.u32(0);
        s.u32(0x40000000);
        s.u32(0);
        result r = c.run(s.out(), 1);
        CHECK(r.status == inval);
    }
    const std::string first_session = c.session;
    {
        // open_session's CREATE_SESSION (sequence id 1) again, under another principal too: the same session.
        xdr::writer s;
        client::op(s, op_create_session);
        s.u64(c.client_id);
        s.u32(1);
        s.u32(0);
        for (const uint32_t v : {0u, 1u << 20, 1u << 20, 8192u, 16u, 4u})
            s.u32(v);
        s.u32(0);
        for (const uint32_t v : {0u, 4096u, 4096u, 0u, 2u, 1u})
            s.u32(v);
        s.u32(0);
        s.u32(0x40000000);
        s.u32(0);
        c.auth_uid = 2000;
        result r = c.run(s.out(), 1);
        c.auth_uid = 1000;
        REQUIRE(r.next(op_create_session, ok));
        CHECK(std::string(r.r->fixed(16)) == first_session);
    }
    // A record confirmed by another principal than made it: CLID_INUSE.
    {
        client d;
        d.auth_uid = 3000;
        uint64_t id = 0;
        REQUIRE(exchange_id_with(d, "collides", "verifier", 0, &id) == ok);
        d.client_id = id;
        d.create_seq_next = 1;
        d.auth_uid = 3001;
        CHECK(create_session_with(d, 8192, 8192, 8192, 16) == clid_inuse);
        d.auth_uid = 3000;
        CHECK(create_session_with(d, 8192, 8192, 8192, 16) == ok);
    }
    // A client that restarted (another verifier, the same principal): a new client ID; the old session works until
    // the new one is confirmed, then it is gone.
    uint64_t again = 0;
    REQUIRE(exchange_id_with(c, c.owner, "restartd", 0, &again) == ok);
    CHECK(again != c.client_id);
    const auto sequence_status = [&c]()
    {
        xdr::writer w;
        c.sequence(w, ++c.seq);
        return c.run(w.out(), 1).status;
    };
    CHECK(sequence_status() == ok);
    const uint64_t old_id = c.client_id;
    c.client_id = again;
    c.create_seq_next = 1;
    REQUIRE(create_session_with(c, 8192, 8192, 8192, 16) == ok);
    c.client_id = old_id;
    c.session = first_session;
    c.seq = 1;
    CHECK(sequence_status() == badsession);
}

namespace
{
struct lock_result
{
    uint32_t status{~0u};
    std::string sid;
};
// LOCK (`new_owner`: under the open's stateid, as a new lock owner) or LOCKU of `name` in the share's folder.
lock_result lock_op(client& c, const std::string& name, uint32_t opnum, const std::string& sid, bool new_owner, uint64_t off,
               uint64_t len, uint32_t type = write_lt)
{
    uint32_t n = 0;
    xdr::writer w;
    w.raw(at_file(c, name, n));
    w.u32(opnum);
    w.u32(type);
    if (opnum == op_lock)
    {
        w.boolean(false);
        w.u64(off);
        w.u64(len);
        w.boolean(new_owner);
        if (new_owner)
        {
            w.u32(0);
            w.fixed(sid);
            w.u32(0);
            w.u64(c.client_id);
            w.opaque("posix owner");
        }
        else
        {
            w.fixed(sid);
            w.u32(0);
        }
    }
    else
    {
        w.u32(0);
        w.fixed(sid);
        w.u64(off);
        w.u64(len);
    }
    result r = c.run(w.out(), n + 1);
    skip_to_file(r);
    lock_result out;
    REQUIRE(r.r->u32() == opnum);
    out.status = r.r->u32();
    if (out.status == ok)
        out.sid.assign(r.r->fixed(16));
    return out;
}
}   // namespace

TEST_CASE("LOCKU of a part of a lock leaves the rest, a lock over the owner's own replaces it (POSIX; cthon04 lock "
          "test 10)")
{
    client a;
    a.open_session();
    const std::string open_a = a.open_new("l.txt");
    client b(a, "another client");
    b.open_session();
    const opened ob = open_file(b, "l.txt", share_access_both, 0, false);
    REQUIRE(ob.status == ok);
    // b's view: whether it may lock [off, off + len) for writing (and lets it go at once).
    const auto free_for_b = [&b, &ob](uint64_t off, uint64_t len)
    {
        const lock_result l = lock_op(b, "l.txt", op_lock, ob.sid, true, off, len);
        if (l.status == ok)
            REQUIRE(lock_op(b, "l.txt", op_locku, l.sid, false, off, len).status == ok);
        return l.status == ok;
    };
    // 10.0: [0, 3) locked; 10.1: [1, 2) unlocked -- [0, 1) and [2, 3) still a's, [1, 2) free.
    lock_result l = lock_op(a, "l.txt", op_lock, open_a, true, 0, 3);
    REQUIRE(l.status == ok);
    l = lock_op(a, "l.txt", op_locku, l.sid, false, 1, 1);
    REQUIRE(l.status == ok);
    CHECK_FALSE(free_for_b(0, 1));
    CHECK(free_for_b(1, 1));
    CHECK_FALSE(free_for_b(2, 1));
    CHECK(free_for_b(3, 10));
    // 10.6, 10.7: both pieces unlocked -- nothing held; 10.9: an unlock of what is not held is OK.
    l = lock_op(a, "l.txt", op_locku, l.sid, false, 0, 1);
    REQUIRE(l.status == ok);
    l = lock_op(a, "l.txt", op_locku, l.sid, false, 2, 1);
    REQUIRE(l.status == ok);
    CHECK(free_for_b(0, 3));
    l = lock_op(a, "l.txt", op_locku, l.sid, false, 0, 1);
    REQUIRE(l.status == ok);
    // 10.10: [1, 4) locked again (DENIED before: [0, 3) had never been given up); 10.11: [2, 3) unlocked.
    l = lock_op(a, "l.txt", op_lock, l.sid, false, 1, 3);
    REQUIRE(l.status == ok);
    l = lock_op(a, "l.txt", op_locku, l.sid, false, 2, 1);
    REQUIRE(l.status == ok);
    CHECK_FALSE(free_for_b(1, 1));
    CHECK_FALSE(free_for_b(3, 1));
    CHECK(free_for_b(2, 1));
    CHECK(free_for_b(0, 1));
    // A lock over the owner's own: a write lock on [0, 10) takes [1, 2) and [3, 4) into it.
    l = lock_op(a, "l.txt", op_lock, l.sid, false, 0, 10);
    REQUIRE(l.status == ok);
    CHECK_FALSE(free_for_b(5, 1));
    CHECK(lock_op(a, "l.txt", op_lock, l.sid, false, 0, 0).status == inval);
}

TEST_CASE("OPEN that creates: the file there before any WRITE (commit_visible), and its CLOSE commits it once more, "
          "which syncs it with its folder")
{
    client a;
    a.open_session();
    const size_t at_start = a.store.commits;
    const std::string sid = a.open_new("made.txt");
    CHECK(a.store.objects.contains("made.txt"));
    CHECK(a.store.commits == at_start + 1);
    uint32_t n = 0;
    xdr::writer w;
    w.raw(at_file(a, "made.txt", n));
    w.u32(op_close);
    w.u32(0);
    w.fixed(sid);
    result r = a.run(w.out(), n + 1);
    skip_to_file(r);
    CHECK(r.next(op_close, ok));
    CHECK(a.store.commits == at_start + 2);
}

TEST_CASE("a courteous server (RFC 8881 8.3): an expired client's open or lock in another's way is let go, and the "
          "OPEN or LOCK that met it is granted (pynfs COUR2, COUR3, COUR5, COUR6)")
{
    client a;
    a.open_session();
    client b(a, "another client");
    b.open_session();
    // a opens denying writes and locks; b is refused while a renews.
    const opened oa = open_file(a, "cour.txt", share_access_both, share_access_write, true);
    REQUIRE(oa.status == ok);
    const lock_result la = lock_op(a, "cour.txt", op_lock, oa.sid, true, 0, 10);
    REQUIRE(la.status == ok);
    CHECK(open_file(b, "cour.txt", share_access_write, 0, false).status == share_denied);
    // a's lease runs out (two leases and more, as a client that went away).
    a.st.clients[a.client_id].renewed_ms -= 3 * static_cast<int64_t>(a.cfg.lease_secs) * 1000;
    const opened ob = open_file(b, "cour.txt", share_access_both, 0, false);
    CHECK(ob.status == ok);
    CHECK(lock_op(b, "cour.txt", op_lock, ob.sid, true, 0, 1).status == ok);
    // a's state went with it: its session is gone.
    xdr::writer w;
    a.sequence(w, ++a.seq);
    CHECK(a.run(w.out(), 1).status == badsession);
    // A lock alone (no deny in the way of the OPEN): the LOCK is what meets it, and is granted once it is let go.
    client e(a, "a third client");
    e.open_session();
    client f(a, "a fourth client");
    f.open_session();
    const opened oe = open_file(e, "cour2.txt", share_access_both, 0, true);
    REQUIRE(oe.status == ok);
    REQUIRE(lock_op(e, "cour2.txt", op_lock, oe.sid, true, 0, 10).status == ok);
    const opened of = open_file(f, "cour2.txt", share_access_both, 0, false);
    REQUIRE(of.status == ok);
    CHECK(lock_op(f, "cour2.txt", op_lock, of.sid, true, 5, 1).status == denied);
    // The table e's connection is on is a's (a second client of one server keeps its own `st` unused).
    a.st.clients[e.client_id].renewed_ms -= 3 * static_cast<int64_t>(a.cfg.lease_secs) * 1000;
    CHECK(lock_op(f, "cour2.txt", op_lock, of.sid, true, 5, 1).status == ok);
}

TEST_CASE("READ_PLUS gives a file's bytes as data and its end, and IO_ADVISE takes hints it follows none of (RFC 7862 "
          "15.5, 15.10)")
{
    // No pynfs test and no Linux client in these tests asks either; a 4.2 client may.
    client a;
    a.open_session();
    a.store.objects["r.txt"] = "read plus, whole";
    const std::string anonymous(16, '\0');
    const auto read_plus = [&a, &anonymous](uint64_t off, uint32_t len)
    {
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "r.txt", n));
        w.u32(op_read_plus);
        w.fixed(anonymous);
        w.u64(off);
        w.u32(len);
        return a.run(w.out(), n + 1, 2);
    };
    {
        result r = read_plus(0, 4096);
        skip_to_file(r);
        REQUIRE(r.next(op_read_plus, ok));
        CHECK(r.r->boolean());          // eof: the read reached the end
        REQUIRE(r.r->u32() == 1);       // one part
        CHECK(r.r->u32() == content_data);
        CHECK(r.r->u64() == 0);
        CHECK(r.r->opaque(4096) == "read plus, whole");
    }
    {
        // From the middle, short of the end: the part starts where it was asked, and it is no end.
        result r = read_plus(5, 4);
        skip_to_file(r);
        REQUIRE(r.next(op_read_plus, ok));
        CHECK(!r.r->boolean());
        REQUIRE(r.r->u32() == 1);
        CHECK(r.r->u32() == content_data);
        CHECK(r.r->u64() == 5);
        CHECK(r.r->opaque(16) == "plus");
    }
    {
        // Past the end: the end, and nothing of the file.
        result r = read_plus(100, 10);
        skip_to_file(r);
        REQUIRE(r.next(op_read_plus, ok));
        CHECK(r.r->boolean());
        CHECK(r.r->u32() == 0);
    }
    {
        // IO_ADVISE (stateid, offset, count, hints): taken, and the hints it will follow none.
        uint32_t n = 0;
        xdr::writer w;
        w.raw(at_file(a, "r.txt", n));
        w.u32(op_io_advise);
        w.fixed(anonymous);
        w.u64(0);
        w.u64(4096);
        w.u32(1);
        w.u32(1u << 4);   // IO_ADVISE4_SEQUENTIAL
        result r = a.run(w.out(), n + 1, 2);
        skip_to_file(r);
        REQUIRE(r.next(op_io_advise, ok));
        CHECK(r.r->u32() == 0);
    }
}
