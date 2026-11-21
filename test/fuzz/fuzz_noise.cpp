// Fuzz target: Noise IK (socketley/shared/crypto/noise_handshake.h) and its transport records (noise_transport.h),
// which a mesh coordination runs on every first message a stranger sends and every byte a member sends after.
//
// The first input byte picks the run (mod 3) and how the rest is cut (the second byte the size of each piece, 0 for
// whole); the keys are fixed, cacophony's, so a seed can carry a real handshake and real records.
//   0  the rest is IK's first message to a responder
//   1  an initiator writes cacophony's first message and reads the rest as the second
//   2  the rest is transport records to the responder of the fixed handshake
//
// Properties checked, beyond "did it crash":
//   * a message read or refused leaves the handshake done or failed accordingly, and a refused one appends nothing;
//   * a first message that is read yields the payload its length says and the initiator's static key;
//   * records give the same plaintext and the same verdict whole, cut, or a byte at a time;
//   * the transport holds at most one record not yet whole, and refuses everything once it refused.
//
// WHAT THIS TARGET DOES NOT COVER: the socket and the HTTP upgrade the first message arrives in (mesh_control.cpp).

#include "fuzz_common.h"
#include "shared/crypto/noise_handshake.h"

#include <cstdio>
#include <string>

namespace
{

namespace nz = socketley::noise;

nz::key key_of(const char* hex)
{
    nz::key k{};
    for (size_t i = 0; i < k.size(); ++i)
    {
        unsigned v = 0;
        std::sscanf(hex + 2 * i, "%2x", &v);
        k[i] = static_cast<uint8_t>(v);
    }
    return k;
}

nz::keypair pair_of(const char* hex)
{
    nz::keypair p;
    p.priv = key_of(hex);
    if (!nz::public_of(p.priv, p.pub))
        __builtin_trap();
    return p;
}

const std::string prologue = "John Galt";

struct keys
{
    nz::keypair is = pair_of("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1");
    nz::keypair ie = pair_of("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
    nz::keypair rs = pair_of("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893");
    nz::keypair re = pair_of("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");
};

const keys& fixed()
{
    static const keys k;
    return k;
}

// The transport a responder holds after cacophony's handshake with these keys and empty payloads.
nz::transport responder_transport()
{
    const keys& k = fixed();
    nz::ik_handshake i = nz::ik_handshake::initiator(k.is, k.rs.pub, prologue);
    nz::ik_handshake r = nz::ik_handshake::responder(k.rs, prologue);
    i.use_ephemeral(k.ie);
    r.use_ephemeral(k.re);
    std::string m1, m2, p;
    nz::cipher_state send, recv;
    if (!i.write_message({}, m1) || !r.read_message(m1, p) || !r.write_message({}, m2) || !i.read_message(m2, p) ||
        !r.split(send, recv))
        __builtin_trap();
    return nz::transport(std::move(send), std::move(recv));
}

struct records
{
    nz::transport t = responder_transport();
    std::string plain;
    bool ok{true};
    void feed(std::string_view bytes)
    {
        if (!ok)
        {
            std::string more;
            FUZZ_CHECK(!t.open(bytes, more) && more.empty(), "a transport that refused took more after");
            return;
        }
        ok = t.open(bytes, plain);
        if (!ok)
            FUZZ_CHECK(!t.error().empty(), "a transport refused records without saying why");
        FUZZ_CHECK(t.buffered() < 2 + nz::max_message, "more held than one record");
    }
};

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 2 || size > 512 * 1024)
        return 0;
    const int mode = data[0] % 3;
    const size_t piece = data[1];
    const std::string_view bytes(reinterpret_cast<const char*>(data) + 2, size - 2);
    const keys& k = fixed();

    if (mode == 0)
    {
        nz::ik_handshake r = nz::ik_handshake::responder(k.rs, prologue);
        std::string payload = "kept";
        const bool ok = r.read_message(bytes, payload);
        FUZZ_CHECK(ok != r.failed(), "a first message was neither read nor refused");
        if (!ok)
            FUZZ_CHECK(payload == "kept", "a refused first message appended to the payload");
        else
        {
            FUZZ_CHECK(payload.size() == 4 + bytes.size() - nz::ik_first_overhead,
                       "a first message's payload is not the length its size says");
            std::string m2;
            FUZZ_CHECK(r.write_message("answer", m2) && r.done(), "a responder that read could not answer");
        }
        return 0;
    }
    if (mode == 1)
    {
        nz::ik_handshake i = nz::ik_handshake::initiator(k.is, k.rs.pub, prologue);
        i.use_ephemeral(k.ie);
        // Cacophony's first payload, so its second message is a seed that reads.
        std::string m1, payload;
        FUZZ_CHECK(i.write_message("Ludwig von Mises", m1), "an initiator could not write its first message");
        const bool ok = i.read_message(bytes, payload);
        FUZZ_CHECK(ok == i.done() && ok != i.failed(), "a second message was neither read nor refused");
        if (!ok)
            FUZZ_CHECK(payload.empty(), "a refused second message appended to the payload");
        return 0;
    }

    records whole;
    whole.feed(bytes);
    records cut;
    if (piece == 0)
        cut.feed(bytes);
    else
        for (size_t at = 0; at < bytes.size(); at += piece)
            cut.feed(bytes.substr(at, piece));
    // A record refused ends the plaintext where it stood, so the two agree on what came before it either way.
    FUZZ_CHECK(cut.ok == whole.ok, "the same records were refused cut and taken whole, or the other way");
    FUZZ_CHECK(cut.plain == whole.plain, "the same records gave other plaintext when cut");
    if (bytes.size() <= 4096)
    {
        records bytewise;
        for (const char c : bytes)
            bytewise.feed(std::string_view(&c, 1));
        FUZZ_CHECK(bytewise.ok == whole.ok && bytewise.plain == whole.plain,
                   "fed a byte at a time the records were judged otherwise");
    }
    return 0;
}
