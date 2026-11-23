#pragma once
// Kerberos's GSS-API per-message tokens (RFC 4121 4.2): GetMIC's and Wrap's, as an acceptor makes and takes them over
// the context key an AP-REQ left (the initiator's subkey, else the ticket's session key; this acceptor asserts none of
// its own). What RPCSEC_GSS's integrity and privacy (RFC 2203) are made of.
#include <cstdint>
#include <string>
#include <string_view>

#include "krb5_crypto.h"

namespace socketley::krb5::gss
{

// The key usages of RFC 4121 2.
inline constexpr uint32_t usage_acceptor_seal = 22, usage_acceptor_sign = 23, usage_initiator_seal = 24,
                          usage_initiator_sign = 25;

// GetMIC of `msg` sent by the acceptor with sequence number `seq`.
std::string get_mic(const key& k, uint64_t seq, std::string_view msg);
// Whether `token` is the initiator's GetMIC of `msg`; its sequence number in `seq`.
bool verify_mic(const key& k, std::string_view msg, std::string_view token, uint64_t& seq);

// Wrap of `msg` with confidentiality, sent by the acceptor.
std::string wrap(const key& k, uint64_t seq, std::string_view msg);
// The initiator's Wrap token opened, sealed or not, whatever its rotation (RRC); false for one that is not.
bool unwrap(const key& k, std::string_view token, std::string& msg, uint64_t& seq);

// The initiator's side, which a client (and a test of the acceptor) makes: GetMIC, and Wrap sealed or with integrity
// alone, its data rotated right by `rrc` bytes as Windows' and MIT's initiators may send it.
std::string initiator_mic(const key& k, uint64_t seq, std::string_view msg);
std::string initiator_wrap(const key& k, uint64_t seq, std::string_view msg, bool sealed, uint16_t rrc = 0);
// Whether `token` is the acceptor's GetMIC of `msg` / the acceptor's sealed Wrap opened, as an initiator checks them.
bool verify_acceptor_mic(const key& k, std::string_view msg, std::string_view token, uint64_t& seq);
bool unwrap_acceptor(const key& k, std::string_view token, std::string& msg, uint64_t& seq);

}   // namespace socketley::krb5::gss
