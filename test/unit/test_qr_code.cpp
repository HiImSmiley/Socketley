// The QR encoder: a code another implementation draws bit for bit, the version each length needs, and none past 40.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include <unistd.h>

#include "shared/util/qr_code.h"

using socketley::qr::encode;

TEST_CASE("HELLO in byte mode at level M is the code a reference encoder draws")
{
    // From python-qrcode 8 in byte mode at level M with the same mask, and read back by OpenCV.
    const std::vector<std::string> want{
        "111111101001001111111",
        "100000101111001000001",
        "101110100010101011101",
        "101110101010101011101",
        "101110100001001011101",
        "100000100001101000001",
        "111111101010101111111",
        "000000001001100000000",
        "101101110101101001011",
        "011011010111111001100",
        "100010100101000000011",
        "101100010001001111010",
        "010111111000100100101",
        "000000001111001000101",
        "111111101001100100000",
        "100000101010000111110",
        "101110100000111111011",
        "101110101011001011110",
        "101110101100101100100",
        "100000100010010110001",
        "111111101010010100000"};
    const auto m = encode("HELLO");
    REQUIRE(m.size() == want.size());
    for (size_t y = 0; y < m.size(); ++y)
    {
        std::string row;
        for (const bool d : m[y])
            row += d ? '1' : '0';
        CHECK(row == want[y]);
    }
}

TEST_CASE("the smallest version the text fits in, and nothing past version 40")
{
    CHECK(encode(std::string(14, 'x')).size() == 21);
    CHECK(encode(std::string(15, 'x')).size() == 25);
    CHECK(encode(std::string(213, 'x')).size() == 57);
    CHECK(encode(std::string(214, 'x')).size() == 61);
    CHECK(encode(std::string(2331, 'x')).size() == 177);
    CHECK(encode(std::string(2332, 'x')).empty());
    using socketley::qr::level;
    CHECK(encode(std::string(2953, 'x'), level::low).size() == 177);
    CHECK(encode(std::string(2954, 'x'), level::low).empty());
    // Level L holds more in the same version: 17 bytes in version 1 where M holds 14.
    CHECK(encode(std::string(17, 'x'), level::low).size() == 21);
    // An authenticator key's address of 116 bytes is version 7, the first with version blocks drawn.
    CHECK(encode("otpauth://totp/auth.smileygames.online:smiley?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567&issuer=auth."
                 "smileygames.online")
              .size() == 45);
    CHECK(encode(std::string(106, 'x')).size() == 41);
}

TEST_CASE("the svg holds the quiet zone and one square per dark module")
{
    const auto m = encode("HELLO");
    size_t dark = 0;
    for (const auto& row : m)
        for (const bool d : row)
            dark += d;
    const std::string s = socketley::qr::svg("HELLO");
    CHECK(s.find("viewBox=\"0 0 29 29\"") != std::string::npos);
    size_t squares = 0;
    for (size_t at = s.find("h1v1h-1z"); at != std::string::npos; at = s.find("h1v1h-1z", at + 1))
        ++squares;
    CHECK(squares == dark);
    CHECK(socketley::qr::svg(std::string(2332, 'x')).empty());
}

namespace
{

std::string text_of(size_t n)
{
    std::string t;
    for (size_t i = 0; i < n; ++i)
        t += static_cast<char>(33 + (i * 7) % 90);
    return t;
}

uint64_t fnv_of(const std::vector<std::vector<bool>>& m)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (const auto& row : m)
        for (const bool d : row)
        {
            h ^= static_cast<unsigned char>(d ? '1' : '0');
            h *= 0x100000001b3ull;
        }
    return h;
}

}   // namespace

TEST_CASE("versions past ten, at levels M and L, are the codes python-qrcode 8 draws with the same mask")
{
    using socketley::qr::level;
    // Each the FNV-1a of the rows as 0 and 1, from python-qrcode in byte mode with mask_pattern=3.
    struct want
    {
        size_t n;
        level lv;
        size_t side;
        uint64_t fnv;
    };
    const want cases[] = {
        {230, level::medium, 61, 0x8843e57e5da2c71dull},  {620, level::medium, 93, 0x8b65ac7a6333cb13ull},
        {2300, level::medium, 177, 0xabab9bb34d11d01full}, {2900, level::low, 177, 0x84f5abba6345c3f1ull},
        {400, level::low, 69, 0x71746d5ddce00577ull},
    };
    for (const want& w : cases)
    {
        const auto m = encode(text_of(w.n), w.lv, 3);
        INFO(w.n);
        REQUIRE(m.size() == w.side);
        CHECK(fnv_of(m) == w.fnv);
    }
}

TEST_CASE("zbar reads back a version 13 code the encoder chose the mask for, when zbarimg is here")
{
    if (std::system("command -v zbarimg >/dev/null 2>&1") != 0)
    {
        MESSAGE("SKIP: no zbarimg");
        return;
    }
    const std::string t = text_of(300);
    const auto m = encode(t);
    REQUIRE(!m.empty());
    char path[] = "/tmp/test_qr_XXXXXX.pbm";
    const int fd = ::mkstemps(path, 4);
    REQUIRE(fd >= 0);
    // A plain PBM, four pixels a module with a four-module quiet zone.
    const size_t side = (m.size() + 8) * 4;
    std::string pbm = "P1\n" + std::to_string(side) + " " + std::to_string(side) + "\n";
    for (size_t py = 0; py < side; ++py)
    {
        for (size_t px = 0; px < side; ++px)
        {
            const long y = static_cast<long>(py / 4) - 4, x = static_cast<long>(px / 4) - 4;
            const bool dark = y >= 0 && x >= 0 && y < static_cast<long>(m.size()) && x < static_cast<long>(m.size()) &&
                              m[static_cast<size_t>(y)][static_cast<size_t>(x)];
            pbm += dark ? '1' : '0';
        }
        pbm += '\n';
    }
    REQUIRE(::write(fd, pbm.data(), pbm.size()) == static_cast<ssize_t>(pbm.size()));
    ::close(fd);
    const std::string cmd = std::string("zbarimg -q --raw ") + path;
    FILE* p = ::popen(cmd.c_str(), "r");
    REQUIRE(p);
    std::string got;
    char buf[4096];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, p)) > 0)
        got.append(buf, n);
    ::pclose(p);
    ::unlink(path);
    while (!got.empty() && got.back() == '\n')
        got.pop_back();
    CHECK(got == t);
}
