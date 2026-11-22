#pragma once
// A zone fetched whole from its primary (AXFR, RFC 5936) over TCP, signed with TSIG when a key is given. Blocking, with
// a deadline over the whole transfer: it runs off the loop, as a list's download does (the resolver's RPZ feeds, a
// local root zone later).
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "tsig.h"

namespace socketley::dns::xfr
{

struct record
{
    std::string owner;   // lower case wire form
    uint16_t type{0};
    uint16_t rclass{0};
    uint32_t ttl{0};
    std::string rdata;   // the names in it uncompressed and in lower case (expand_rdata)
};

struct limits
{
    int timeout_s{120};
    size_t max_records{4u << 20};
    size_t max_bytes{size_t(256) << 20};
};

// The zone `zone` (lower case wire form) from `server`: its records in the order sent, the SOA first and not repeated
// at the end; false with `why` for a refusal, a cut or unverified answer, a deadline passed or a limit reached.
bool axfr(const sockaddr_storage& server, std::string_view zone, const tsig::key* key, const limits& lim,
          std::vector<record>& out, std::string& why);

// The messages of one transfer taken one by one, as axfr() takes them off its connection and a fuzzer hands them in:
// each checked (ID, QR, rcode, TSIG when `key`), its answer records added to `out` until the zone's SOA comes again.
class taker
{
public:
    enum class state : uint8_t
    {
        more,     // the transfer goes on
        done,     // the closing SOA came, the last message signed when keyed
        failed,   // `why` says why; nothing more is taken
    };
    taker(std::string_view zone, uint16_t id, const tsig::key* key, std::string request_mac, const limits& lim,
          std::vector<record>& out);
    state take(const uint8_t* msg, size_t n, int64_t now_s, std::string& why);

private:
    static const tsig::key& no_key();
    std::string m_zone;
    uint16_t m_id;
    const tsig::key* m_key;
    tsig::verifier m_check;
    limits m_lim;
    std::vector<record>& m_out;
    size_t m_bytes{0};
    size_t m_soas{0};
};

// An SOA's serial and refresh from its data (expanded); false when it is not one.
bool soa_numbers(const record& soa, uint32_t& serial, uint32_t& refresh);

}   // namespace socketley::dns::xfr
