// Fuzz target: an rsync client as runtime/storage/sftp/rsync_server meets one after an `exec rsync --server` -- the
// input is the client's byte stream (its version, the negotiated strings, multiplexed frames with filter rules, file
// lists, incremental lists, requests and file data, plain or compressed), fed to one server over a memory backing in
// pieces whose sizes the input's second byte picks. Its first byte picks the run: receiving (a push) or sending (a
// pull of a small tree the backing holds), -z, incremental recursion offered, --delete; or, with its top bit, the
// filter rules alone (rules, an empty line, then names to judge).
//
// Properties checked, beyond "did it crash":
//   * nothing is written outside the share's folder: every key the backing holds is one a path under / could name;
//   * a pull leaves the backing's files as they were;
//   * a filter verdict is -1, 0 or 1, and a pattern with no special character matches its own text.
//
// WHAT THIS TARGET DOES NOT COVER: the SSH transport and channel (fuzz_ssh), the store's own judgement of a request
// (the memory backing allows every one), and its timing: the memory backing answers at once, so the server's
// callbacks nest; the input is kept to 32 KiB so a list stays short enough for that.

#include "fuzz_common.h"
#include "../unit/fs_memory_backing.h"
#include "runtime/storage/sftp/rsync_filter.h"
#include "runtime/storage/sftp/rsync_server.h"
#include "shared/net/ssh_connection.h"
#include "shared/net/ssh_transport.h"

#include <openssl/evp.h>

#include <string>
#include <vector>

using namespace socketley;

namespace
{

EVP_PKEY* host_key()
{
    static EVP_PKEY* k = []
    {
        EVP_PKEY* p = nullptr;
        EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
        if (c && EVP_PKEY_keygen_init(c) > 0)
            EVP_PKEY_keygen(c, &p);
        EVP_PKEY_CTX_free(c);
        return p;
    }();
    return k;
}

void filters(std::string_view in)
{
    storage::rsync::filter_list f;
    std::string why;
    size_t at = 0;
    bool rules = true;
    while (at <= in.size())
    {
        const size_t nl = in.find('\n', at);
        const std::string_view line = in.substr(at, nl == std::string_view::npos ? std::string_view::npos : nl - at);
        at = nl == std::string_view::npos ? in.size() + 1 : nl + 1;
        if (rules)
        {
            if (line.empty())
            {
                rules = false;
                continue;
            }
            f.add(line, why);
            continue;
        }
        if (line.empty())
            continue;
        for (const bool dir : {false, true})
            for (const bool perishable : {false, true})
            {
                const int v = f.check(line, dir, "files/dest", perishable);
                FUZZ_CHECK(v >= -1 && v <= 1, "a filter verdict that is none");
            }
        if (line.find_first_of("*?[\\") == std::string_view::npos)
            FUZZ_CHECK(storage::rsync::wildmatch(line, line), "a plain pattern did not match its own text");
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 2 || size > 32 * 1024 || !host_key())
        return 0;
    const uint8_t mode = data[0];
    if (mode & 0x80)
    {
        filters(std::string_view(reinterpret_cast<const char*>(data) + 2, size - 2));
        return 0;
    }
    const bool sender = mode & 1, zip = mode & 2, inc = mode & 4, del = mode & 8;

    fs::test::memory_backing store;
    store.objects["dest/a.txt"] = "hello\n";
    store.objects["dest/sub/b.bin"] = std::string(3000, 'b');
    store.objects["dest/sub/deep/c.txt"] = "deep\n";
    const auto before = store.objects;

    ssh::transport_config tc;
    ssh::host_key hk;
    hk.algo = "ssh-ed25519";
    hk.key = host_key();
    tc.host_keys.push_back(hk);
    ssh::transport t(tc, 0);
    ssh::connection_layer conn(t, [](std::string_view, std::string_view, ssh::channel_out&) { return nullptr; });
    ssh::channel_out out(conn, 0);
    fs::who w;
    w.user = "ann";
    w.protocol = "rsync";
    w.address = "127.0.0.1:2222";
    std::string cmd = "rsync --server ";
    if (sender)
        cmd += "--sender ";
    cmd += zip ? "-logDtprze." : "-logDtpre.";
    cmd += inc ? "iLsfxCIvu " : "LsfxCIvu ";
    if (del && !sender)
        cmd += "--delete ";
    cmd += ". files/dest/";
    {
        auto s = storage::sftp::rsync_server::make(store, w, 1000, 1000, cmd, out, [] {});
        FUZZ_CHECK(s != nullptr, "rsync --server was not taken");
        const size_t piece = 1 + data[1] % 64;
        for (size_t at = 2; at < size; at += piece)
            s->data(std::string_view(reinterpret_cast<const char*>(data) + at, std::min(piece, size - at)));
        s->eof();
    }
    for (const auto& [key, bytes] : store.objects)
    {
        (void)bytes;
        std::string_view rest = key;
        while (!rest.empty())
        {
            const size_t slash = rest.find('/');
            const std::string_view part = rest.substr(0, slash);
            FUZZ_CHECK(slash == std::string_view::npos || !part.empty() || rest.size() == 1,
                       "a key with an empty name in it was made");
            FUZZ_CHECK(part != "." && part != "..", "a key with . or .. in it was made");
            rest = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash + 1);
        }
    }
    if (sender)
        FUZZ_CHECK(store.objects == before, "a pull changed the backing's files");
    return 0;
}
