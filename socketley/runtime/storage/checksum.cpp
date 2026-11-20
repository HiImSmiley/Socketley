#include "checksum.h"

#include <array>
#include <cctype>
#include <cstring>

#include <openssl/evp.h>


#include "digest.h"
#include "../../shared/util/crc.h"
#include "../../shared/util/base64.h"

namespace socketley::storage
{

namespace
{

constexpr std::string_view header_prefix = "x-amz-checksum-";

std::string be_bytes(uint64_t v, size_t n)
{
    std::string out(n, '\0');
    for (size_t i = 0; i < n; ++i)
        out[n - 1 - i] = static_cast<char>((v >> (8 * i)) & 0xFF);
    return out;
}

constexpr checksum_algo all_algos[] = {checksum_algo::crc32, checksum_algo::crc32c, checksum_algo::crc64nvme,
                                       checksum_algo::sha1, checksum_algo::sha256};

}   // namespace

struct checksum_stream::digest
{
    EVP_MD_CTX* ctx{nullptr};
    explicit digest(const EVP_MD* md) : ctx(EVP_MD_CTX_new())
    {
        if (ctx)
            EVP_DigestInit_ex(ctx, md, nullptr);
    }
    ~digest() { EVP_MD_CTX_free(ctx); }
};

std::string_view checksum_header(checksum_algo a)
{
    switch (a)
    {
        case checksum_algo::crc32:     return "x-amz-checksum-crc32";
        case checksum_algo::crc32c:    return "x-amz-checksum-crc32c";
        case checksum_algo::crc64nvme: return "x-amz-checksum-crc64nvme";
        case checksum_algo::sha1:      return "x-amz-checksum-sha1";
        case checksum_algo::sha256:    return "x-amz-checksum-sha256";
        case checksum_algo::none:      break;
    }
    return {};
}

std::string_view checksum_name(checksum_algo a)
{
    switch (a)
    {
        case checksum_algo::crc32:     return "CRC32";
        case checksum_algo::crc32c:    return "CRC32C";
        case checksum_algo::crc64nvme: return "CRC64NVME";
        case checksum_algo::sha1:      return "SHA1";
        case checksum_algo::sha256:    return "SHA256";
        case checksum_algo::none:      break;
    }
    return {};
}

size_t checksum_raw_len(checksum_algo a)
{
    switch (a)
    {
        case checksum_algo::crc32:
        case checksum_algo::crc32c:    return 4;
        case checksum_algo::crc64nvme: return 8;
        case checksum_algo::sha1:      return 20;
        case checksum_algo::sha256:    return 32;
        case checksum_algo::none:      break;
    }
    return 0;
}

size_t checksum_b64_len(checksum_algo a)
{
    return (checksum_raw_len(a) + 2) / 3 * 4;
}

checksum_algo checksum_from_header(std::string_view h)
{
    for (checksum_algo a : all_algos)
        if (h == checksum_header(a))
            return a;
    return checksum_algo::none;
}

checksum_algo checksum_from_name(std::string_view n)
{
    for (checksum_algo a : all_algos)
    {
        const std::string_view want = checksum_name(a);
        if (n.size() != want.size())
            continue;
        bool same = true;
        for (size_t i = 0; i < n.size(); ++i)
            if (std::toupper(static_cast<unsigned char>(n[i])) != want[i])
                same = false;
        if (same)
            return a;
    }
    return checksum_algo::none;
}

bool is_checksum_header(std::string_view h)
{
    return h.starts_with(header_prefix) && h != "x-amz-checksum-algorithm" && h != "x-amz-checksum-mode" &&
           h != "x-amz-checksum-type";
}

checksum_stream::checksum_stream(checksum_algo a) : m_algo(a)
{
    if (a == checksum_algo::sha1)
        m_digest = std::make_unique<digest>(fetched_sha1());
    else if (a == checksum_algo::sha256)
        m_digest = std::make_unique<digest>(fetched_sha256());
}

checksum_stream::~checksum_stream() = default;

void checksum_stream::update(const void* data, size_t n)
{
    if (n == 0)
        return;
    const auto* p = static_cast<const unsigned char*>(data);
    switch (m_algo)
    {
        case checksum_algo::crc32:     m_crc = crc::crc32(p, n, static_cast<uint32_t>(m_crc)); break;
        case checksum_algo::crc32c:    m_crc = crc::crc32c(p, n, static_cast<uint32_t>(m_crc)); break;
        case checksum_algo::crc64nvme: m_crc = crc::crc64nvme(p, n, m_crc); break;
        case checksum_algo::sha1:
        case checksum_algo::sha256:
            if (m_digest && m_digest->ctx)
                EVP_DigestUpdate(m_digest->ctx, data, n);
            break;
        case checksum_algo::none: break;
    }
}

std::string checksum_stream::peek_raw() const
{
    switch (m_algo)
    {
        case checksum_algo::crc32:
        case checksum_algo::crc32c:    return be_bytes(m_crc, 4);
        case checksum_algo::crc64nvme: return be_bytes(m_crc, 8);
        case checksum_algo::sha1:
        case checksum_algo::sha256:
        {
            std::string out(EVP_MAX_MD_SIZE, '\0');
            unsigned    len = 0;
            EVP_MD_CTX* copy = EVP_MD_CTX_new();
            if (copy && m_digest && m_digest->ctx && EVP_MD_CTX_copy_ex(copy, m_digest->ctx))
                EVP_DigestFinal_ex(copy, reinterpret_cast<unsigned char*>(out.data()), &len);
            EVP_MD_CTX_free(copy);
            out.resize(len);
            return out;
        }
        case checksum_algo::none: break;
    }
    return {};
}

std::string checksum_stream::peek_b64() const
{
    return base64::encode(peek_raw());
}



bool checksum_combinable(checksum_algo a)
{
    return a == checksum_algo::crc32 || a == checksum_algo::crc32c || a == checksum_algo::crc64nvme;
}

std::string full_object_checksum_b64(checksum_algo a, const std::vector<std::pair<std::string, uint64_t>>& parts)
{
    if (!checksum_combinable(a))
        return {};
    const size_t bytes = checksum_raw_len(a);
    uint64_t crc = 0;
    for (const auto& [raw, len] : parts)
    {
        if (raw.size() != bytes)
            return {};
        uint64_t v = 0;
        for (unsigned char ch : raw)
            v = (v << 8) | ch;
        crc = a == checksum_algo::crc32    ? crc::crc32_combine(static_cast<uint32_t>(crc), static_cast<uint32_t>(v), len)
              : a == checksum_algo::crc32c ? crc::crc32c_combine(static_cast<uint32_t>(crc), static_cast<uint32_t>(v), len)
                                           : crc::crc64nvme_combine(crc, v, len);
    }
    return base64::encode(be_bytes(crc, bytes));
}

std::string composite_checksum_b64(checksum_algo a, std::string_view concatenated_raw, size_t parts)
{
    checksum_stream s(a);
    s.update(concatenated_raw.data(), concatenated_raw.size());
    return s.peek_b64() + "-" + std::to_string(parts);
}

}   // namespace socketley::storage
