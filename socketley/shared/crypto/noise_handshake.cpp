#include "noise_handshake.h"

#include <cstring>

namespace socketley::noise
{

namespace
{

std::string_view bytes_of(const uint8_t* p, size_t n)
{
    return {reinterpret_cast<const char*>(p), n};
}

}   // namespace

symmetric_state::~symmetric_state()
{
    wipe(m_ck.data(), m_ck.size());
    wipe(m_h.data(), m_h.size());
}

bool symmetric_state::init(std::string_view protocol)
{
    // A name of at most HASHLEN bytes is the hash itself, zero-padded; a longer one is hashed.
    if (protocol.size() <= hash_bytes)
    {
        m_h.fill(0);
        std::memcpy(m_h.data(), protocol.data(), protocol.size());
    }
    else if (!blake2s(protocol, {}, m_h.data()))
        return m_ok = false;
    m_ck = m_h;
    return m_ok = true;
}

void symmetric_state::mix_hash(std::string_view data)
{
    hash h{};
    if (!blake2s(bytes_of(m_h.data(), m_h.size()), data, h.data()))
        m_ok = false;
    m_h = h;
}

bool symmetric_state::mix_key(std::string_view ikm)
{
    hash temp{};
    m_ok = m_ok && hkdf(m_ck.data(), ikm, m_ck.data(), temp.data()) && m_k.set_key(temp.data());
    m_n = 0;
    wipe(temp.data(), temp.size());
    return m_ok;
}

bool symmetric_state::mix_key_and_hash(std::string_view ikm)
{
    hash temp_h{}, temp_k{};
    m_ok = m_ok && hkdf(m_ck.data(), ikm, m_ck.data(), temp_h.data(), temp_k.data());
    if (m_ok)
    {
        mix_hash(bytes_of(temp_h.data(), temp_h.size()));
        m_ok = m_ok && m_k.set_key(temp_k.data());
    }
    m_n = 0;
    wipe(temp_h.data(), temp_h.size());
    wipe(temp_k.data(), temp_k.size());
    return m_ok;
}

bool symmetric_state::encrypt_and_hash(std::string_view plain, std::string& out)
{
    const size_t at = out.size();
    if (!m_ok)
        return false;
    if (m_k.has_key())
    {
        if (!m_k.seal(m_n, bytes_of(m_h.data(), m_h.size()), plain, out))
            return m_ok = false;
        ++m_n;
    }
    else
        out.append(plain);
    mix_hash(std::string_view(out).substr(at));
    return m_ok;
}

bool symmetric_state::decrypt_and_hash(std::string_view sealed, std::string& out)
{
    if (!m_ok)
        return false;
    if (m_k.has_key())
    {
        if (!m_k.open(m_n, bytes_of(m_h.data(), m_h.size()), sealed, out))
            return m_ok = false;
        ++m_n;
    }
    else
        out.append(sealed);
    mix_hash(sealed);
    return m_ok;
}

bool symmetric_state::split(cipher_state& first, cipher_state& second)
{
    hash k1{}, k2{};
    const bool ok = m_ok && hkdf(m_ck.data(), {}, k1.data(), k2.data()) && first.set_key(k1.data()) &&
                    second.set_key(k2.data());
    wipe(k1.data(), k1.size());
    wipe(k2.data(), k2.size());
    return ok;
}

ik_handshake ik_handshake::initiator(const keypair& s, const key& rs, std::string_view prologue)
{
    ik_handshake h;
    h.m_initiator = true;
    h.m_s = s;
    h.m_rs = rs;
    if (!h.begin(prologue))
        h.m_failed = true;
    return h;
}

ik_handshake ik_handshake::responder(const keypair& s, std::string_view prologue)
{
    ik_handshake h;
    h.m_s = s;
    if (!h.begin(prologue))
        h.m_failed = true;
    return h;
}

ik_handshake ik_handshake::initiator_psk2(const keypair& s, const key& rs, const key& psk, std::string_view prologue)
{
    ik_handshake h;
    h.m_initiator = true;
    h.m_psk2 = true;
    h.m_psk = psk;
    h.m_s = s;
    h.m_rs = rs;
    if (!h.begin(prologue))
        h.m_failed = true;
    return h;
}

ik_handshake ik_handshake::responder_psk2(const keypair& s, const key& psk, std::string_view prologue)
{
    ik_handshake h;
    h.m_psk2 = true;
    h.m_psk = psk;
    h.m_s = s;
    if (!h.begin(prologue))
        h.m_failed = true;
    return h;
}

bool ik_handshake::begin(std::string_view prologue)
{
    if (!m_ss.init(m_psk2 ? ikpsk2_protocol : ik_protocol))
        return false;
    m_ss.mix_hash(prologue);
    // The pre-message `<- s`: both sides hash the responder's static key.
    m_ss.mix_hash(bytes_of(m_initiator ? m_rs.data() : m_s.pub.data(), key_bytes));
    return true;
}

bool ik_handshake::write_message(std::string_view payload, std::string& out)
{
    const bool mine = m_initiator ? m_step == 0 : m_step == 1;
    if (m_failed || !mine)
        return fail();
    const size_t overhead = m_step == 0 ? ik_first_overhead : ik_second_overhead;
    if (payload.size() > max_message - overhead)
        return fail();
    const size_t at = out.size();
    if (!m_fixed_e && !generate(m_e))
        return fail();
    m_fixed_e = false;
    key shared{};
    bool ok = true;
    // e
    out.append(bytes_of(m_e.pub.data(), key_bytes));
    m_ss.mix_hash(bytes_of(m_e.pub.data(), key_bytes));
    if (m_psk2)
        ok = m_ss.mix_key(bytes_of(m_e.pub.data(), key_bytes));
    if (ok && m_step == 0)
    {
        // es, s, ss
        ok = dh(m_e.priv, m_rs, shared) && m_ss.mix_key(bytes_of(shared.data(), key_bytes)) &&
             m_ss.encrypt_and_hash(bytes_of(m_s.pub.data(), key_bytes), out) && dh(m_s.priv, m_rs, shared) &&
             m_ss.mix_key(bytes_of(shared.data(), key_bytes));
    }
    else if (ok)
    {
        // ee, se, and psk where it is psk2
        ok = dh(m_e.priv, m_re, shared) && m_ss.mix_key(bytes_of(shared.data(), key_bytes)) &&
             dh(m_e.priv, m_rs, shared) && m_ss.mix_key(bytes_of(shared.data(), key_bytes)) &&
             (!m_psk2 || m_ss.mix_key_and_hash(bytes_of(m_psk.data(), key_bytes)));
    }
    wipe(shared.data(), shared.size());
    if (!ok || !m_ss.encrypt_and_hash(payload, out))
    {
        out.resize(at);
        return fail();
    }
    ++m_step;
    return true;
}

bool ik_handshake::read_message(std::string_view msg, std::string& payload)
{
    const bool theirs = m_initiator ? m_step == 1 : m_step == 0;
    if (m_failed || !theirs || msg.size() > max_message)
        return fail();
    const size_t overhead = m_step == 0 ? ik_first_overhead : ik_second_overhead;
    if (msg.size() < overhead)
        return fail();
    key shared{};
    bool ok = true;
    // e
    std::memcpy(m_re.data(), msg.data(), key_bytes);
    m_ss.mix_hash(msg.substr(0, key_bytes));
    if (m_psk2)
        ok = m_ss.mix_key(msg.substr(0, key_bytes));
    msg.remove_prefix(key_bytes);
    if (ok && m_step == 0)
    {
        // es, s, ss
        std::string rs;
        ok = dh(m_s.priv, m_re, shared) && m_ss.mix_key(bytes_of(shared.data(), key_bytes)) &&
             m_ss.decrypt_and_hash(msg.substr(0, key_bytes + tag_bytes), rs) && rs.size() == key_bytes;
        if (ok)
        {
            std::memcpy(m_rs.data(), rs.data(), key_bytes);
            msg.remove_prefix(key_bytes + tag_bytes);
            ok = dh(m_s.priv, m_rs, shared) && m_ss.mix_key(bytes_of(shared.data(), key_bytes));
        }
    }
    else if (ok)
    {
        // ee, se, and psk where it is psk2
        ok = dh(m_e.priv, m_re, shared) && m_ss.mix_key(bytes_of(shared.data(), key_bytes)) &&
             dh(m_s.priv, m_re, shared) && m_ss.mix_key(bytes_of(shared.data(), key_bytes)) &&
             (!m_psk2 || m_ss.mix_key_and_hash(bytes_of(m_psk.data(), key_bytes)));
    }
    wipe(shared.data(), shared.size());
    const size_t at = payload.size();
    if (!ok || !m_ss.decrypt_and_hash(msg, payload))
    {
        payload.resize(at);
        return fail();
    }
    ++m_step;
    return true;
}

bool ik_handshake::split(cipher_state& send, cipher_state& recv)
{
    if (!done())
        return false;
    return m_initiator ? m_ss.split(send, recv) : m_ss.split(recv, send);
}

}   // namespace socketley::noise
