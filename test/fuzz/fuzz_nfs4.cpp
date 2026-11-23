// Fuzz target: an NFSv4.1/4.2 client as runtime/storage/nfs/nfs4_server meets one -- the input is a run of RPC records,
// each a 16-bit length and its bytes, fed to one connection over a memory backing.
//
// The session and the stateids a server makes are random, which no input could guess: so a record's 16 bytes
// "SESSIONID-MARK-n" become the n-th session the table holds and its 12 bytes "STATEID-MRKn" the n-th open or lock
// state's id, both in an order that does not depend on the random ids. The corpus (make_corpus.py) is a client's
// conversation written so.
//
// Properties checked, beyond "did it crash":
//   * every record that is an RPC CALL is answered once, by a REPLY of its xid, and nothing else is answered; what
//     else the server sends is a CALL of its own (a callback over the back channel);
//   * a COMPOUND's answer repeats the request's tag (RFC 8881 16.2.3) and has no more results than it had operations,
//     unless it is a retry's, answered from the slot's cache;
//   * the table holds no more clients and sessions than records it was given, and no more states than operations.

#include "fuzz_common.h"
#include "../unit/fs_memory_backing.h"
#include "runtime/storage/nfs/nfs4_proto.h"
#include "runtime/storage/nfs/nfs4_server.h"
#include "shared/net/oncrpc.h"
#include "shared/util/xdr.h"

#include <algorithm>
#include <cstdio>
#include <set>
#include <string>
#include <vector>

using namespace socketley;
using namespace socketley::storage::nfs;

namespace
{

void substitute(std::string& rec, const state_table& st)
{
    std::vector<const std::pair<const std::string, state_table::session>*> sessions;
    for (const auto& p : st.sessions)
        sessions.push_back(&p);
    std::sort(sessions.begin(), sessions.end(), [](auto* a, auto* b) {
        return a->second.client != b->second.client ? a->second.client < b->second.client : a->first < b->first;
    });
    std::vector<const std::pair<const std::string, state_table::open_state>*> states;
    for (const auto& p : st.states)
        states.push_back(&p);
    std::sort(states.begin(), states.end(), [](auto* a, auto* b) {
        if (a->second.key != b->second.key)
            return a->second.key < b->second.key;
        if (a->second.lock_of.empty() != b->second.lock_of.empty())
            return a->second.lock_of.empty();
        return a->second.client < b->second.client;
    });
    for (size_t at = 0; (at = rec.find("SESSIONID-MARK-", at)) != std::string::npos;)
    {
        if (at + 16 > rec.size() || sessions.empty())
            break;
        rec.replace(at, 16, sessions[static_cast<uint8_t>(rec[at + 15]) % sessions.size()]->first);
        at += 16;
    }
    for (size_t at = 0; (at = rec.find("STATEID-MRK", at)) != std::string::npos;)
    {
        if (at + 12 > rec.size() || states.empty())
            break;
        rec.replace(at, 12, states[static_cast<uint8_t>(rec[at + 11]) % states.size()]->first);
        at += 12;
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 1u << 20)
        return 0;
    fs::test::memory_backing store;
    store.objects["a.txt"] = "alpha";
    store.objects["dir/"] = "";
    store.objects["dir/b.bin"] = std::string(5000, 'b');
    store.share_list.front().squash = "ann";
    nfs_config cfg;
    cfg.fh_key = std::string(32, 'k');
    cfg.write_verifier = "verifier";
    cfg.server_owner = "fuzz";
    state_table st;
    st.boot = 1;
    std::vector<std::string> sent;
    connection c(cfg, st, store, "127.0.0.1", [&sent](std::string r) { sent.push_back(std::move(r)); });
    size_t frames = 0, ops = 0;
    for (size_t at = 0; at + 2 <= size;)
    {
        const size_t n = static_cast<size_t>(data[at]) | static_cast<size_t>(data[at + 1]) << 8;
        at += 2;
        const size_t take = std::min(n, size - at);
        std::string rec(reinterpret_cast<const char*>(data) + at, take);
        at += take;
        ++frames;
        substitute(rec, st);
        oncrpc::call call;
        const bool is_call = oncrpc::parse_call(rec, call);
        std::string tag;
        uint32_t asked_ops = 0;
        if (is_call)
        {
            xdr::reader r(call.args);
            tag.assign(r.opaque(64));
            r.u32();
            asked_ops = r.u32();
            ops += std::min<uint32_t>(asked_ops, 64);
        }
        // What the slots hold before: an answer that is one of them is a retry's, of another request's ops and tag.
        std::set<std::string> cached;
        for (const auto& [id, ses] : st.sessions)
            for (const state_table::slot& sl : ses.slots)
                if (sl.replied)
                    cached.insert(sl.reply);
        sent.clear();
        c.take(std::move(rec));
        store.wake();
        FUZZ_CHECK(!c.busy(), "a memory backing's answer left the connection waiting");
        // What went out for it: its REPLY, and the server's own CALLs over the session's back channel (a CB_RECALL of
        // a delegation this record's OPEN conflicts with), which must be calls and nothing else.
        std::vector<std::string> replies;
        for (std::string& out : sent)
        {
            xdr::reader m(out);
            m.u32();
            if (m.u32() == 1)
                replies.push_back(std::move(out));
            else
            {
                oncrpc::call back;
                FUZZ_CHECK(oncrpc::parse_call(out, back), "a message to the client that is neither a REPLY nor a CALL");
            }
        }
        FUZZ_CHECK(replies.size() == (is_call ? 1u : 0u), "a record answered other than once, or a non-call answered");
        if (replies.empty())
            continue;
        xdr::reader r(replies.front());
        FUZZ_CHECK(r.u32() == call.xid && r.u32() == 1, "an answer that is no REPLY of the call's xid");
        if (call.prog != nfs_program || call.vers != nfs_version || call.proc != proc_compound)
            continue;
        // An accepted COMPOUND answer: verifier, accept state, then the COMPOUND4res.
        if (r.u32() != 0)
            continue;
        r.u32();
        r.opaque(400);
        if (r.u32() != oncrpc::accept_success)
            continue;
        if (cached.contains(std::string(r.rest())))
            continue;
        r.u32();
        const std::string_view back_tag = r.opaque(64);
        const uint32_t results = r.u32();
        FUZZ_CHECK(r.ok(), "a COMPOUND answer that does not read");
        FUZZ_CHECK(back_tag == tag, "an answer that does not repeat its request's tag");
        FUZZ_CHECK(results <= asked_ops, "more results than operations");
    }
    FUZZ_CHECK(st.clients.size() <= frames && st.sessions.size() <= frames, "more clients or sessions than records");
    FUZZ_CHECK(st.states.size() <= ops, "more states than operations");
    return 0;
}
