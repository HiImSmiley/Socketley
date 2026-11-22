#pragma once
// TSIG (RFC 8945): a message signed with a key both ends hold, HMAC-SHA256 or HMAC-SHA512 over the message and the
// TSIG record's variables, within 300 s of the signer's clock. A zone transfer's request is signed, and every message
// of its answer is checked: the first against the request's MAC, each later one against the MAC before it, with up to
// 99 unsigned messages between two signed ones folded into the next (5.3.1), and the last one signed.
#include <cstddef>
#include <functional>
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

// A request as a server takes it (an UPDATE, a transfer): whether it carries a TSIG, the key it names found with `find`
// `lookup` (its owner name, lower case wire, to the key or null), the error to answer with (0, BADKEY, BADSIG, BADTIME), and
// the MAC a response is then signed after.
struct request_check
{
    bool present{false};
    uint16_t error{0};
    const key* used{nullptr};
    std::string mac;
    // Where the TSIG record begins, so the rest of the message is read without it.
    size_t start{0};
    // The algorithm the request was signed with, which a key of a --keys file does not fix; its response's too.
    algorithm alg{algorithm::hmac_sha256};
    // The key's name as the request gave it, lower case wire, which an error's TSIG names back.
    std::string key_name;
};
request_check verify_request(const uint8_t* msg, size_t len, const std::function<const key*(std::string_view)>& lookup,
                             int64_t now_s);

// A response (`msg` whole, the request's ID) signed after the request's MAC (RFC 8945 4.3.2); with `error`
// (BADKEY, BADSIG, BADTIME), a TSIG that carries it and no MAC, as 5.3.2 asks.
bool sign_response(std::string& msg, const key& k, const std::string& request_mac, int64_t now_s, uint16_t error = 0,
                   std::string_view key_name = {}, algorithm alg = algorithm::hmac_sha256);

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
