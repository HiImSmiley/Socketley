// Fuzz target: SMB 2 and 3 as a stranger's client sends them on port 445, through the codec of
// runtime/storage/smb/smb_codec: the input is one Direct TCP frame's message, split into a compound's messages and
// each read by the parser of the command its header names.
//
// Properties checked, beyond "did it crash":
//   * a compound's messages tile the frame, each at least a header long and the ones before the last 8-byte aligned;
//   * every span a parser hands back (a security blob, a write's data, an IOCTL's input, a create context's data)
//     lies inside the message it came from;
//   * every name a parser hands back is well-formed UTF-8;
//   * an SMB1 NEGOTIATE's offer is read without reading past it.

#include "fuzz_common.h"
#include "runtime/storage/smb/smb_codec.h"
#include "shared/util/utf8.h"

#include <string_view>
#include <vector>

using namespace socketley::storage::smb;

namespace
{

void inside(std::string_view msg, std::string_view part, const char* what)
{
    FUZZ_CHECK(part.empty() || (part.data() >= msg.data() && part.data() + part.size() <= msg.data() + msg.size()), what);
}

void one(std::string_view msg)
{
    header h;
    if (!parse_header(msg, h))
        return;
    switch (static_cast<cmd>(h.command))
    {
        case cmd::negotiate:
        {
            negotiate_req r;
            if (parse_negotiate(msg, r))
            {
                FUZZ_CHECK(!r.dialects.empty(), "a NEGOTIATE read with no dialect");
                FUZZ_CHECK(socketley::utf8::valid(r.netname), "a NETNAME read as no UTF-8");
            }
            break;
        }
        case cmd::session_setup:
        {
            session_setup_req r;
            if (parse_session_setup(msg, r))
                inside(msg, r.blob, "a SESSION_SETUP's blob lies outside its message");
            break;
        }
        case cmd::tree_connect:
        {
            tree_connect_req r;
            if (parse_tree_connect(msg, r))
                FUZZ_CHECK(socketley::utf8::valid(r.path), "a TREE_CONNECT's path read as no UTF-8");
            break;
        }
        case cmd::create:
        {
            create_req r;
            if (parse_create(msg, r))
            {
                FUZZ_CHECK(socketley::utf8::valid(r.name), "a CREATE's name read as no UTF-8");
                FUZZ_CHECK(r.contexts.size() <= 65, "a CREATE read with more contexts than its bound");
                for (const create_context& c : r.contexts)
                {
                    inside(msg, c.data, "a create context's data lies outside its message");
                    // A lease context, read and written back the same: its key, state and (v2) epoch kept.
                    lease_ctx l;
                    if (c.name == "RqLs" && parse_lease_ctx(c.data, l))
                    {
                        const std::string back = build_lease_ctx(l);
                        lease_ctx again;
                        FUZZ_CHECK(back.size() == c.data.size() && parse_lease_ctx(back, again) &&
                                       again.key == l.key && again.state == l.state && again.epoch == l.epoch,
                                   "a lease context does not read back as it was built");
                    }
                }
            }
            break;
        }
        case cmd::oplock_break:
        {
            break_ack a;
            if (parse_break_ack(msg, a))
            {
                const std::string body = build_break_ack(a);
                FUZZ_CHECK(body.size() == (a.lease ? 36u : 24u), "a break acknowledgment answered at another size");
            }
            break;
        }
        case cmd::write:
        {
            write_req r;
            if (parse_write(msg, r))
                inside(msg, r.data, "a WRITE's data lies outside its message");
            break;
        }
        case cmd::query_directory:
        {
            query_directory_req r;
            if (parse_query_directory(msg, r))
                FUZZ_CHECK(!r.pattern.empty() && socketley::utf8::valid(r.pattern), "a pattern read as no UTF-8");
            break;
        }
        case cmd::query_info:
        {
            query_info_req r;
            if (parse_query_info(msg, r))
                inside(msg, r.input, "a QUERY_INFO's input lies outside its message");
            break;
        }
        case cmd::set_info:
        {
            set_info_req r;
            if (parse_set_info(msg, r))
                inside(msg, r.buffer, "a SET_INFO's buffer lies outside its message");
            break;
        }
        case cmd::ioctl:
        {
            ioctl_req r;
            if (parse_ioctl(msg, r))
                inside(msg, r.input, "an IOCTL's input lies outside its message");
            break;
        }
        case cmd::lock:
        {
            lock_req r;
            if (parse_lock(msg, r))
                FUZZ_CHECK(!r.locks.empty() && r.locks.size() <= msg.size() / 24, "a LOCK read with more locks than bytes");
            break;
        }
        default:
        {
            close_req c;
            read_req rd;
            change_notify_req n;
            file_id id;
            (void)parse_close(msg, c);
            (void)parse_read(msg, rd);
            (void)parse_change_notify(msg, n);
            (void)parse_flush(msg, id);
            (void)parse_empty(msg);
            break;
        }
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > max_frame)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    (void)smb1_negotiate(in);
    std::vector<std::string_view> parts;
    if (!split_compound(in, parts))
        return 0;
    size_t total = 0;
    for (size_t i = 0; i < parts.size(); ++i)
    {
        FUZZ_CHECK(parts[i].size() >= header_size, "a compound's message shorter than a header");
        FUZZ_CHECK(i + 1 == parts.size() || parts[i].size() % 8 == 0, "a compound's message not 8-byte aligned");
        total += parts[i].size();
        one(parts[i]);
    }
    FUZZ_CHECK(total == size, "a compound's messages do not tile the frame");
    return 0;
}
