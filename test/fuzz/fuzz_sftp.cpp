// Fuzz target: an SFTP client as runtime/storage/sftp/sftp_server meets one after it signed in -- the input is the
// subsystem's byte stream (SFTP packets, each a 32-bit length and its type and fields), fed to one session over a
// memory backing in pieces whose sizes the input's first byte picks, as a channel's windows cut it.
//
// The session's answers go to a connection layer over a transport that has exchanged no keys, which keeps them; what
// is checked is what the session does to the files.
//
// Properties checked, beyond "did it crash":
//   * nothing is written outside the share's folder: every key the backing holds is one a path under / could name;
//   * the backing holds no more files than the input had packets that make one (OPEN, MKDIR, SYMLINK, copy-data).
//
// WHAT THIS TARGET DOES NOT COVER: the key exchange and the sign-in before it (fuzz_ssh), SCP's records, and the
// store's own judgement of a request (the memory backing allows every one).

#include "fuzz_common.h"
#include "../unit/fs_memory_backing.h"
#include "runtime/storage/sftp/sftp_server.h"
#include "shared/net/ssh_connection.h"
#include "shared/net/ssh_transport.h"

#include <openssl/evp.h>

#include <string>

using namespace socketley;

namespace
{

// One host key for the process, which the transport needs and nothing here signs with.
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

uint32_t be32(const uint8_t* p)
{
    return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | p[3];
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 256 * 1024 || !host_key())
        return 0;
    // The packets that may make a file or folder, counted from the input as the session will read it.
    size_t makers = 0;
    for (size_t at = 1; at + 5 <= size;)
    {
        const uint32_t len = be32(data + at);
        const uint8_t type = data[at + 4];
        makers += type == 3 || type == 14 || type == 20 || type == 200 ? 1 : 0;
        if (len == 0 || len > size)
            break;
        at += 4 + len;
    }

    fs::test::memory_backing store;
    ssh::transport_config tc;
    ssh::host_key hk;
    hk.algo = "ssh-ed25519";
    hk.key = host_key();
    tc.host_keys.push_back(hk);
    ssh::transport t(tc, 0);
    std::unique_ptr<storage::sftp::session> app;
    ssh::connection_layer conn(t, [](std::string_view, std::string_view, ssh::channel_out&) { return nullptr; });
    ssh::channel_out out(conn, 0);
    fs::who w;
    w.user = "ann";
    w.protocol = "sftp";
    w.address = "127.0.0.1:2222";
    {
        storage::sftp::session s(store, w, 1000, 1000, out, [] {});
        const size_t piece = 1 + data[0] % 64;
        for (size_t at = 1; at < size; at += piece)
            s.data(std::string_view(reinterpret_cast<const char*>(data) + at, std::min(piece, size - at)));
        s.eof();
    }
    // Every key one a path under the share could name: no empty part, no "." or "..".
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
    FUZZ_CHECK(store.objects.size() <= makers + 1, "more files were made than packets that make one");
    return 0;
}
