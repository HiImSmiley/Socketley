#pragma once
// A QR code (ISO/IEC 18004) of a text, as a page shows an authenticator app's key or a WireGuard app scans its
// configuration: byte mode, error correction level M unless L is asked for, the smallest version from 1 to 40 the
// text fits in.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::qr
{

// How much of the code may be lost and still read: L about 7%, M about 15%, at the cost of a larger code.
enum class level : uint8_t
{
    low,
    medium,
};

// The modules row by row, true for dark, without the quiet zone; empty when the text does not fit in version 40.
// `mask` 0-7 draws that mask rather than the plainest, for a comparison with another encoder.
std::vector<std::vector<bool>> encode(std::string_view text, level lv = level::medium, int mask = -1);

// The code as an SVG of dark squares on white with its four-module quiet zone, empty when it does not fit.
std::string svg(std::string_view text, level lv = level::medium);

// The code as lines of a terminal, two rows of modules a line in half blocks, the light modules drawn so a terminal
// with a dark background shows dark on light; empty when it does not fit.
std::string terminal(std::string_view text, level lv = level::medium);

}   // namespace socketley::qr
