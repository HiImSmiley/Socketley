// The NFSv4.1/4.2 server (runtime/storage/nfs/nfs4_server) over the memory backing, as a client drives it: a session's
// slots answer a retry from their cache and refuse what is out of order; a COMPOUND opens with SEQUENCE and repeats
// its tag; filehandles are sealed, so a changed one is refused; a file opened, written, committed, read and closed
// reaches the store; nothing is written or sized past the largest object the store keeps; NFSv4.2's operations are
// not had in 4.1.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "fs_memory_backing.h"
#include "runtime/storage/nfs/nfs4_proto.h"
#include "runtime/storage/nfs/nfs4_server.h"
#include "shared/net/oncrpc.h"
#include "shared/util/xdr.h"

#include <memory>
#include <string>
#include <vector>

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
        w.u32(oncrpc::auth_none);
        w.opaque("");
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
        store.wake();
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

    void sequence(xdr::writer& w, uint32_t s, uint32_t slot = 0)
    {
        op(w, op_sequence);
        w.fixed(session);
        w.u32(s);
        w.u32(slot);
        w.u32(0);
        w.boolean(true);
    }

    void open_session(uint32_t slots = 4)
    {
        xdr::writer w;
        op(w, op_exchange_id);
        w.fixed("verifier");
        w.opaque("test client");
        w.u32(0);
        w.u32(0);
        w.u32(0);
        result r = run(w.out(), 1);
        REQUIRE(r.next(op_exchange_id, ok));
        client_id = r.r->u64();
        xdr::writer s;
        op(s, op_create_session);
        s.u64(client_id);
        s.u32(1);
        s.u32(0);
        for (const uint32_t v : {0u, 1u << 20, 1u << 20, 8192u, 16u, slots})
            s.u32(v);
        s.u32(0);
        for (const uint32_t v : {0u, 4096u, 4096u, 0u, 2u, 1u})
            s.u32(v);
        s.u32(0);
        s.u32(0x40000000);
        s.u32(0);
        result cs = run(s.out(), 1);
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
