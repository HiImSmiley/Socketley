#pragma once
// A storage runtime's file layer on a real store and ring, for the unit tests of fs_move and fs_write: one runtime of
// one shard in a directory of its own, the drives' backing (storage_backing) called as a protocol calls it, and the
// loop run until each answer comes. A guest of a share that lets guests write is the caller.
#include "doctest.h"

#include <cstdlib>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "runtime/storage/object_format.h"
#include "runtime/storage/object_store.h"
#include "runtime/storage/s3_auth.h"
#include "runtime/storage/storage_fs.h"
#include "runtime/storage/storage_instance.h"
#include "runtime/storage/storage_run.h"
#include "shared/loop/event_loop.h"

namespace socketley::storage::test
{

struct drive_rig
{
    std::string                  dir;
    event_loop                   loop{256};
    storage_instance             inst{"fsunit"};
    anonymous_authenticator      auth;
    std::unique_ptr<storage_run> run;
    std::shared_ptr<storage_backing> b;
    fs::share                    s;
    fs::who                      w;

    explicit drive_rig(std::string bucket = "files")
    {
        char tmpl[] = "/tmp/socketley-fsunit-XXXXXX";
        dir = ::mkdtemp(tmpl);
        REQUIRE(loop.init());
        inst.set_dir(dir);
        store_options o;
        o.dir = dir;
        run = std::make_unique<storage_run>(inst, loop, o, &auth);
        std::string err;
        const bool opened = run->open(err);
        INFO(err);
        REQUIRE(opened);
        b = std::make_shared<storage_backing>(*run);
        s.name = "files";
        s.bucket = bucket;
        s.guest_ok = true;
        s.guest_writes = true;
        s.case_sensitive = true;
        w.guest = true;
        w.protocol = "smb";
        w.address = "127.0.0.1";
        st made = st::io_error;
        bool fired = false;
        run->store().create_bucket(bucket, {}, [&](st r) { made = r; fired = true; });
        REQUIRE(until([&] { return fired; }));
        REQUIRE(made == st::ok);
    }
    ~drive_rig()
    {
        b.reset();
        run->stop();
        until([] { return false; }, 50);
        run.reset();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    bool until(const std::function<bool()>& done, int budget_ms = 10000)
    {
        for (int i = 0; i < budget_ms && !done(); ++i)
            loop.poll_completions(1);
        return done();
    }

    // ── What S3 does to a key, beside the drive ─────────────────────────────
    st put(const std::string& key, const std::string& body)
    {
        st why = st::ok;
        auto op = run->store().begin_put(s.bucket, key, object_meta{}, body.size(), true, why, false);
        if (!op)
            return why;
        size_t off = 0;
        while (off < body.size() && !op->failed())
        {
            const size_t took = op->append(body.data() + off, body.size() - off);
            off += took;
            if (took == 0)
            {
                bool ready = false;
                op->on_ready([&] { ready = true; });
                if (!until([&] { return ready || op->failed(); }))
                    return st::io_error;
            }
        }
        put_result out;
        bool fired = false;
        op->finish(nullptr, [&](put_result r) { out = std::move(r); fired = true; });
        REQUIRE(until([&] { return fired; }));
        return out.status;
    }
    st remove(const std::string& key)
    {
        st got = st::io_error;
        bool fired = false;
        run->store().remove(s.bucket, key, [&](st r, bool) { got = r; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }

    // ── The drive's calls, answered ─────────────────────────────────────────
    fs::node stat(const std::string& key)
    {
        fs::node out;
        bool fired = false;
        b->stat(w, s, key, [&](fs::node n) { out = std::move(n); fired = true; });
        REQUIRE(until([&] { return fired; }));
        return out;
    }
    std::vector<std::string> names(const std::string& folder)
    {
        std::vector<std::string> out;
        std::string cursor;
        for (;;)
        {
            bool fired = false;
            fs::fs_err e = fs::fs_err::io;
            std::string next;
            b->list(w, s, folder, cursor, 1000, [&](fs::fs_err r, std::vector<fs::entry> got, std::string n)
            {
                e = r;
                for (fs::entry& x : got)
                    out.push_back(x.name + (x.n.directory ? "/" : ""));
                next = std::move(n);
                fired = true;
            });
            REQUIRE(until([&] { return fired; }));
            REQUIRE(e == fs::fs_err::ok);
            if (next.empty())
                return out;
            cursor = std::move(next);
        }
    }
    fs::fs_err move(const std::string& from, const std::string& to, bool replace = false)
    {
        fs::fs_err got = fs::fs_err::io;
        bool fired = false;
        b->move(w, s, from, to, replace, [&](fs::fs_err e) { got = e; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }
    std::pair<fs::fs_err, std::string> key_of_id(uint64_t fid, uint32_t gen)
    {
        std::pair<fs::fs_err, std::string> out{fs::fs_err::io, {}};
        bool fired = false;
        b->key_of_id(w, s, fid, gen, [&](fs::fs_err e, std::string k) { out = {e, std::move(k)}; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return out;
    }
    // A staging of `key` (keeping its bytes or not), as an open for writing makes it.
    std::shared_ptr<fs::staging> stage(const std::string& key, bool keep)
    {
        std::shared_ptr<fs::staging> out;
        fs::fs_err got = fs::fs_err::io;
        bool fired = false;
        b->stage(w, s, key, keep, [&](fs::fs_err e, std::shared_ptr<fs::staging> st) { got = e; out = std::move(st); fired = true; });
        REQUIRE(until([&] { return fired; }));
        REQUIRE(got == fs::fs_err::ok);
        return out;
    }
    fs::fs_err write(fs::staging& st, uint64_t off, const std::string& data)
    {
        fs::fs_err got = fs::fs_err::io;
        bool fired = false;
        st.write(off, data, [&](fs::fs_err e) { got = e; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }
    fs::fs_err commit(fs::staging& st)
    {
        fs::fs_err got = fs::fs_err::io;
        bool fired = false;
        st.commit([&](fs::fs_err e) { got = e; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }
    std::string read(const std::string& key)
    {
        std::string out;
        bool fired = false;
        b->read(w, s, key, 0, 1u << 20, [&](fs::fs_err e, std::string got) { if (e == fs::fs_err::ok) out = std::move(got); fired = true; });
        REQUIRE(until([&] { return fired; }));
        return out;
    }
    std::vector<std::string> keys(const std::string& prefix = {})
    {
        std::vector<std::string> out;
        list_query q;
        q.prefix = prefix;
        q.max_keys = 100000;
        list_page p;
        REQUIRE(run->store().list(s.bucket, q, p) == st::ok);
        for (auto& e : p.objects)
            out.push_back(e.key);
        return out;
    }
};

}   // namespace socketley::storage::test
