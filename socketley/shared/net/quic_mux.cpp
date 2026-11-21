#include "quic_mux.h"

#if SOCKETLEY_HTTP3

#include <openssl/ssl.h>

namespace socketley::quic
{

app& mux::of(const conn& c) const
{
    // A pointer into the session's own state, read per event: nothing is kept per connection that could outlive it.
    const unsigned char* p = nullptr;
    unsigned int n = 0;
    if (c.ssl)
        SSL_get0_alpn_selected(c.ssl, &p, &n);
    if (n && m_second.speaks(std::string_view(reinterpret_cast<const char*>(p), n)))
        return m_second;
    return m_first;
}

}   // namespace socketley::quic

#endif   // SOCKETLEY_HTTP3
