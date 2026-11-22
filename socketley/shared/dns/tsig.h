#pragma once
// TSIG (RFC 8945): a message signed with a key both ends hold, HMAC-SHA256 or HMAC-SHA512 over the message and the
// TSIG record's variables, within 300 s of the signer's clock. A zone transfer's request is signed, and every message
// of its answer is checked: the first against the request's MAC, each later one against the MAC before it, with up to
// 99 unsigned messages between two signed ones folded into the next (5.3.1), and the last one signed.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::dns::tsig
{

inline constexpr uint16_t type = 250;
inline constexpr uint16_t fudge = 300;
// RFC 8945 5.2's errors, in the record's error field.
inline constexpr uint16_t badsig = 16, badkey = 17, badtime = 18, badtrunc = 22;

enum class algorithm : uint8_t
{
    hmac_sha256,
    hmac_sha512,
};

struct key
{
    std::string name;   // lower case wire form
    algorithm alg{algorithm::hmac_sha256};
    std::string secret;
};

// The algorithm a name (hmac-sha256, hmac-sha512, with or without the trailing dot) means; false for another.
bool algorithm_of(std::string_view text, algorithm& out);

// `msg` (a whole message, its additional count as it is) signed: a TSIG record appended and the count raised, the MAC
// into `mac`; false when the message is not one.
bool sign(std::string& msg, const key& k, int64_t now_s, std::string& mac);

// The answers to one signed request, message by message.
class verifier
{
public:
    verifier(const key& k, std::string request_mac) : m_key(k), m_prior(std::move(request_mac)) {}

    // One message of the answer: false with `why` for a TSIG that does not verify, a key or algorithm other than the
    // request's, a time outside the window, an error the server set, a first message unsigned, or a 100th unsigned
    // one in a row.
    bool take(const uint8_t* msg, size_t len, int64_t now_s, std::string& why);
    // Whether the last message taken was signed, as the last of a transfer must be.
    bool last_signed() const { return m_unsigned.empty() && m_seen > 0; }

private:
    const key& m_key;
    std::string m_prior;
    // The unsigned messages since the last signed one, folded into the next MAC.
    std::string m_unsigned;
    uint32_t m_unsigned_count{0};
    uint64_t m_seen{0};
};

}   // namespace socketley::dns::tsig
