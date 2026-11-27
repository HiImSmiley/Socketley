#pragma once
// What a node and a relay share in reaching their coordination: the X25519 pair each is known by, the coordination
// pinned at the join (where it is, the key it must prove, the credential that was spent on it), and a header of the
// upgrade's answer.
#include <string>
#include <string_view>

#include "../../shared/crypto/noise_primitives.h"
#include "../../shared/http/conn_server.h"

namespace socketley::mesh
{

// The pair in `path`, made on first use; false with `why`, `what` naming it.
bool load_pair(const std::string& path, std::string_view what, noise::keypair& out, std::string& why);

struct pin
{
    // The coordination: where, and the key it must prove it holds.
    std::string to;
    noise::key control{};
    // What is still to be spent on joining; empty once the coordination knows this machine by its key.
    std::string credential;
    // The id of the credential spent on joining, so a --join with another one (`mesh login`) is a sign-in again.
    std::string spent;
    // The name and tags the coordination last took from this machine.
    std::string name, tags;
};

// The pin of <dir>/control, or for a machine that has not joined the one its --join names with --to; a --join that is
// another credential than the one spent is a sign-in again at the same coordination. False with `why`.
bool load_pin(const std::string& dir, std::string_view join, std::string_view to, pin& out, std::string& why);
bool save_pin(const std::string& dir, const pin& p, std::string& why);

// An HTTP/1.1 answer that ends the connection, written to `c`.
void http_answer(http::server_conn& c, int status, std::string_view type, std::string_view body,
                 std::string_view headers = {});

// The value of header `name` in a request's or an answer's head, without the blanks around it; empty for none.
std::string_view header_of(std::string_view head, std::string_view name);

}   // namespace socketley::mesh
