#pragma once
// The HTTP/1.1 upgrade a tunnel's dialling side opens with and the answer it waits for: link_mux under the tunnel's name.
#include <string_view>

namespace socketley::tunnel
{

inline constexpr std::string_view upgrade_token = "socketley-tunnel/1";

}   // namespace socketley::tunnel
