// Fuzz target: an SMB 2/3 conversation with runtime/storage/smb/smb_server, as a stranger on port 445 holds one: the
// input is a run of frames, each a 16-bit length and its bytes, fed to one connection over a memory backing whose
// config takes guests, so an anonymous sign-in reaches CREATE, READ, WRITE, the listings and the information
// classes without a signature.
//
// Properties checked, beyond "did it crash":
//   * every frame is answered once, with a Direct TCP length that is the answer's own, or with nothing, which closes;
//   * an answer is SMB2 or the sealed form of it, never anything else;
//   * an asynchronous answer (a lock that waited, ended by a CLOSE, a CANCEL or the locks it waited on) is a frame
//     of its own, SMB2 or sealed, never in the middle of another;
//   * the connection holds no more sessions, opens and waiting requests than frames it was given.

#include "fuzz_common.h"
#include "../unit/fs_memory_backing.h"
#include "runtime/storage/smb/smb_server.h"

#include <string>
#include <vector>

using namespace socketley::storage::smb;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 1u << 20)
        return 0;
    socketley::fs::test::memory_backing store;
    store.objects["a.txt"] = "alpha";
    store.objects["dir/"] = "";
    store.objects["dir/b.bin"] = std::string(5000, 'b');
    store.share_list.front().guest_ok = true;
    server_config cfg;
    cfg.guests = true;
    cfg.encrypt = false;
    std::vector<std::string> sent, pushed;
    connection c(cfg, store, "fuzz", [&sent](std::string f) { sent.push_back(std::move(f)); },
                 [] { return uint64_t{0x01d9000000000000ull}; });
    c.set_push([&pushed](std::string f) { pushed.push_back(std::move(f)); });
    const auto framed = [](const std::string& f)
    {
        FUZZ_CHECK(f.size() >= 4 && f[0] == '\0', "an answer without its Direct TCP length");
        const size_t len = static_cast<size_t>(static_cast<uint8_t>(f[1])) << 16 |
                           static_cast<size_t>(static_cast<uint8_t>(f[2])) << 8 | static_cast<uint8_t>(f[3]);
        FUZZ_CHECK(len == f.size() - 4, "an answer's length is not its own");
        FUZZ_CHECK(len > 0, "an answer of no length, which breaks the stream");
        FUZZ_CHECK(f.compare(4, 4, "\xFESMB") == 0 || f.compare(4, 4, "\xFDSMB") == 0, "an answer that is no SMB2");
    };
    size_t frames = 0;
    for (size_t at = 0; at + 2 <= size;)
    {
        const size_t n = static_cast<size_t>(data[at]) | static_cast<size_t>(data[at + 1]) << 8;
        at += 2;
        const size_t take = std::min(n, size - at);
        sent.clear();
        pushed.clear();
        c.take(std::string(reinterpret_cast<const char*>(data) + at, take));
        at += take;
        ++frames;
        store.wake();
        for (const std::string& f : pushed)
            framed(f);
        FUZZ_CHECK(sent.size() <= 1, "a frame was answered more than once");
        FUZZ_CHECK(!c.busy(), "a memory backing's answer left the connection waiting");
        // A frame of CANCELs alone has no answer.
        if (sent.empty())
            continue;
        const std::string& f = sent.front();
        if (f.empty())
            break;
        framed(f);
    }
    FUZZ_CHECK(c.sessions() <= frames && c.opens() <= frames && c.pending() <= frames,
               "more sessions, opens or waiting requests than frames");
    return 0;
}
