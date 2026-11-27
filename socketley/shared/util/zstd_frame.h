#pragma once
// A Zstandard frame of raw blocks (RFC 8878): what any zstd decoder takes, for a peer that asks for zstd where the
// bytes are small or already dense and no compressor is worth its table.
#include <string>
#include <string_view>

namespace socketley
{

// Appends one frame holding `bytes` as they are: twelve bytes of frame, three more per 128 KiB.
void zstd_raw_frame(std::string& out, std::string_view bytes);

} // namespace socketley
