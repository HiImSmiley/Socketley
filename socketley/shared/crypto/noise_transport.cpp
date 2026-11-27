#include "noise_transport.h"

#include <algorithm>

namespace socketley::noise
{

bool cipher_state::set_key(const uint8_t k[key_bytes])
{
    m_n = 0;
    return m_k.set_key(k);
}

bool cipher_state::encrypt(std::string_view ad, std::string_view plain, std::string& out)
{
    if (!m_k.has_key())
    {
        out.append(plain);
        return true;
    }
    if (m_n >= max_nonce || !m_k.seal(m_big ? __builtin_bswap64(m_n) : m_n, ad, plain, out))
        return false;
    ++m_n;
    return true;
}

bool cipher_state::decrypt(std::string_view ad, std::string_view sealed, std::string& out)
{
    if (!m_k.has_key())
    {
        out.append(sealed);
        return true;
    }
    if (m_n >= max_nonce || !m_k.open(m_big ? __builtin_bswap64(m_n) : m_n, ad, sealed, out))
        return false;
    ++m_n;
    return true;
}

bool transport::seal(std::string_view plain, std::string& out)
{
    if (m_broken || !m_send.has_key())
        return false;
    do
    {
        const std::string_view part = plain.substr(0, max_record_plain);
        plain.remove_prefix(part.size());
        const size_t at = out.size();
        const size_t len = part.size() + tag_bytes;
        out += static_cast<char>(len >> 8);
        out += static_cast<char>(len & 0xff);
        if (!m_send.encrypt({}, part, out))
        {
            out.resize(at);
            m_broken = true;
            return false;
        }
    } while (!plain.empty());
    return true;
}

bool transport::open(std::string_view bytes, std::string& plain)
{
    if (m_broken)
        return false;
    // Records whole in the caller's bytes are opened from them; only a partial one is copied.
    std::string_view in = bytes;
    if (!m_in.empty())
    {
        m_in.append(bytes);
        in = m_in;
    }
    size_t at = 0;
    bool ok = true;
    while (in.size() - at >= 2)
    {
        const size_t len = (static_cast<uint8_t>(in[at]) << 8) | static_cast<uint8_t>(in[at + 1]);
        if (len < tag_bytes)
        {
            m_error = "a record shorter than its tag";
            ok = false;
            break;
        }
        if (in.size() - at - 2 < len)
            break;
        if (!m_recv.decrypt({}, in.substr(at + 2, len), plain))
        {
            m_error = "a record that is not authentic";
            ok = false;
            break;
        }
        at += 2 + len;
    }
    if (!ok)
    {
        m_broken = true;
        m_in.clear();
        return false;
    }
    if (m_in.empty())
        m_in.assign(in.substr(at));
    else
        m_in.erase(0, at);
    return true;
}

}   // namespace socketley::noise
