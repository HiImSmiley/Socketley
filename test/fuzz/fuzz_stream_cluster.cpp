// Fuzz target: what a stream in a cluster reads from other machines and from its operator's cluster files --
// the --nodes file (stream_nodes.cpp), the frames between nodes (stream_node_frames.h), the KIP-848 consumer protocol's
// subscriptions and assignments a classic member sends (stream_consumer_protocol.cpp), the transaction log's records
// (stream_txn.cpp), the share-group state (stream_share.cpp), a tiered partition's manifest from its bucket
// (stream_tier_manifest.cpp), and the mirrors' --replicate list and --replicate-key file (stream_mirror_sources.cpp).
//
// The first byte picks the reader (its value mod 8), the rest is its input.
//
// Properties checked, beyond "did it crash":
//   * a nodes file or a key file is refused without its secret or a password in the refusal (it goes to the log);
//   * a nodes file that reads names its self among its nodes, every voter among them, and broker ids that give back
//     the node and the shard;
//   * every node frame that reads is written again to the same bytes, so two nodes cannot read one frame two ways;
//   * an assignment, a transaction record, a share state and a manifest that read are written again to bytes that
//     read to the same thing; a manifest never names a segment by a path.
//
// WHAT THIS TARGET DOES NOT COVER: the Raft messages inside 'R' frames (fuzz_raft_msg), the Kafka requests inside 'K'
// frames (fuzz_kafka_request), and what the controller does with what it reads.

#include "fuzz_common.h"
#include "runtime/stream/stream_groups.h"
#include "runtime/stream/stream_mirror_sources.h"
#include "runtime/stream/stream_node_frames.h"
#include "runtime/stream/stream_nodes.h"
#include "runtime/stream/stream_share.h"
#include "runtime/stream/stream_tier_manifest.h"
#include "runtime/stream/stream_txn.h"

#include <string>
#include <vector>

namespace st = socketley::stream;
namespace nf = socketley::stream::node_frame;

namespace
{

std::vector<std::string_view> words(std::string_view line)
{
    std::vector<std::string_view> w;
    size_t at = 0;
    while (at < line.size())
    {
        const size_t s = line.find_first_not_of(" \t\r", at);
        if (s == std::string_view::npos)
            break;
        const size_t e = std::min(line.find_first_of(" \t\r", s), line.size());
        w.push_back(line.substr(s, e - s));
        at = e;
    }
    return w;
}

// The text with every value a line `key <name> <secret>` (a nodes file) or a word `password=<v>` (a key file) gives
// replaced by as many bytes of one value the text holds nowhere, and that byte: a refusal of the marked text that
// holds the byte quoted a secret, whatever words of its own wording a secret happened to spell. 0 when no byte is
// free or there is no secret.
char mark_secrets(std::string_view text, bool nodes_file, std::string& marked)
{
    bool seen[256] = {};
    for (const unsigned char ch : text)
        seen[ch] = true;
    char m = 0;
    for (int b = 1; b < 256 && !m; ++b)
        if (!seen[b] && b != ' ' && b != '\t' && b != '\r' && b != '\n' && b != '#' && b != '=' && (b < 0x20 || b > 0x7e))
            m = static_cast<char>(b);
    if (!m)
        return 0;
    marked.clear();
    bool any = false;
    for (size_t at = 0; at <= text.size();)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        const std::string_view line = text.substr(at, nl - at);
        std::string out(line);
        const auto w = words(line);
        const auto blank = [&](std::string_view v) {
            const size_t off = static_cast<size_t>(v.data() - line.data());
            out.replace(off, v.size(), std::string(v.size(), m));
            any = any || !v.empty();
        };
        if (nodes_file && w.size() >= 3 && w[0] == "key")
            blank(w[2]);
        for (auto x : w)
            if (!nodes_file && x.starts_with("password="))
                blank(x.substr(9));
        marked += out;
        if (nl < text.size())
            marked += '\n';
        at = nl + 1;
    }
    return any ? m : 0;
}

void nodes(std::string_view text)
{
    st::nodes_config c;
    std::string why;
    if (!st::parse_nodes(text, c, why))
    {
        std::string marked, why2;
        st::nodes_config c2;
        if (const char m = mark_secrets(text, true, marked); m && !st::parse_nodes(marked, c2, why2))
            FUZZ_CHECK(why2.find(m) == std::string::npos, "a refusal of a nodes file quotes its key");
        return;
    }
    FUZZ_CHECK(c.self_node() != nullptr, "a nodes file that reads names no node as self");
    FUZZ_CHECK(c.secret.size() >= 16, "a nodes file reads with a short key");
    for (const auto& v : c.voters)
        FUZZ_CHECK(c.find(v) != nullptr, "a voter is none of the nodes");
    for (const auto& n : c.nodes)
        for (uint32_t s : {0u, 1u, 999u})
        {
            const int32_t b = st::broker_of(n.number, s);
            FUZZ_CHECK(st::node_of_broker(b) == n.number && st::shard_of_broker(b) == s, "a broker id loses its node or shard");
        }
}

void mirrors(std::string_view in)
{
    const size_t nl = in.find('\n');
    const std::string_view list = in.substr(0, nl);
    const std::string_view keys = nl == std::string_view::npos ? std::string_view() : in.substr(nl + 1);
    std::vector<st::mirror_source> out;
    std::string why;
    if (!st::parse_mirror_sources(list, {}, out, why))
        return;
    for (const auto& s : out)
        FUZZ_CHECK(s.port != 0 && !s.name.empty(), "a source reads without a port or a name");
    if (!st::parse_mirror_keys(keys, out, why))
    {
        std::string marked, why2;
        auto again = out;
        if (const char m = mark_secrets(keys, false, marked); m && !st::parse_mirror_keys(marked, again, why2))
            FUZZ_CHECK(why2.find(m) == std::string::npos, "a refusal of a key file quotes a password");
    }
}

void groups(std::string_view in)
{
    st::consumer_subscription sub;
    (void)st::decode_subscription(in, sub);
    std::map<std::string, std::set<int32_t>> a;
    if (!st::decode_assignment(in, a))
        return;
    const std::string enc = st::encode_assignment(a);
    std::map<std::string, std::set<int32_t>> b;
    FUZZ_CHECK(st::decode_assignment(enc, b), "an assignment written does not read");
    FUZZ_CHECK(a == b, "an assignment written reads to another");
}

void txn(std::string_view in)
{
    namespace t = socketley::stream::txn;
    if (std::string id; t::parse_log_key(in, id))
    {
        std::string back;
        FUZZ_CHECK(t::parse_log_key(t::log_key(id), back) && back == id, "a transaction key written reads to another");
    }
    t::meta m;
    if (!t::parse_log_value(in, m))
        return;
    const std::string enc = t::log_value(m);
    t::meta m2;
    FUZZ_CHECK(t::parse_log_value(enc, m2), "a transaction record written does not read");
    FUZZ_CHECK(t::log_value(m2) == enc, "a transaction record written reads to another");
    (void)t::marker_type(in);
}

void share(std::string_view in)
{
    namespace s = socketley::stream::share;
    s::partition_state p;
    if (!s::load(in, p))
        return;
    const std::string enc = s::snapshot(p);
    s::partition_state q;
    FUZZ_CHECK(s::load(enc, q), "a share state written does not read");
    FUZZ_CHECK(s::snapshot(q) == enc, "a share state written reads to another");
}

void manifest(std::string_view in)
{
    st::tier_manifest m;
    if (!st::parse_manifest(in, m))
        return;
    for (const auto& seg : m.segments)
    {
        FUZZ_CHECK(seg.name.find('/') == std::string::npos && seg.name.find("..") == std::string::npos,
                   "a manifest names a segment by a path");
        FUZZ_CHECK(seg.last >= seg.base, "a manifest's segment ends before it begins");
    }
    const std::string enc = st::manifest_json(m);
    st::tier_manifest m2;
    FUZZ_CHECK(st::parse_manifest(enc, m2), "a manifest written does not read");
    FUZZ_CHECK(st::manifest_json(m2) == enc, "a manifest written reads to another");
}

void frame(std::string_view in)
{
    if (in.empty())
        return;
    const char tag = in.front();
    const std::string_view body = in.substr(1);
    switch (tag % 8)
    {
        case 0:
        {
            nf::greeting g;
            if (nf::decode_greeting(body, g))
                FUZZ_CHECK(nf::encode_greeting(g.name, g.nonce, g.mac) == body, "a greeting reads two ways");
            break;
        }
        case 1:
        {
            uint64_t cookie = 0;
            std::string field;
            if (nf::decode_cookie_bytes(body, nf::payload_cap, cookie, field))
                FUZZ_CHECK(nf::encode_cookie_bytes(cookie, field) == body, "a cookie frame reads two ways");
            break;
        }
        case 2:
        {
            uint64_t cookie = 0;
            bool ok = false;
            if (nf::decode_verdict(body, cookie, ok))
                FUZZ_CHECK(nf::encode_verdict(cookie, ok) == body, "a verdict reads two ways");
            break;
        }
        case 3:
        {
            nf::kafka_ask k;
            if (nf::decode_kafka_ask(body, k))
                FUZZ_CHECK(nf::encode_kafka_ask(k.cookie, k.principal, k.admin, k.address, k.frame) == body, "a Kafka ask reads two ways");
            break;
        }
        case 4:
        {
            uint32_t node = 0;
            int64_t sent = 0;
            if (nf::decode_beat(body, node, sent))
            {
                uint32_t n2 = 0;
                int64_t s2 = 0;
                FUZZ_CHECK(nf::decode_beat(nf::encode_beat(node, sent), n2, s2) && n2 == node && s2 == sent,
                           "a heartbeat written reads to another");
            }
            break;
        }
        case 5:
        {
            int64_t sent = 0;
            bool fenced = false;
            uint64_t commit = 0;
            if (nf::decode_beat_answer(body, sent, fenced, commit))
            {
                int64_t s2 = 0;
                bool f2 = !fenced;
                uint64_t c2 = commit + 1;
                FUZZ_CHECK(nf::decode_beat_answer(nf::encode_beat_answer(sent, fenced, commit), s2, f2, c2) && s2 == sent &&
                               f2 == fenced && c2 == commit,
                           "a heartbeat's answer written reads to another");
            }
            break;
        }
        case 6:
        {
            uint64_t cookie = 0, after = 0;
            std::string answer;
            if (nf::decode_answer(body, cookie, after, answer))
                FUZZ_CHECK(nf::encode_answer(cookie, after, answer) == body, "an answer reads two ways");
            break;
        }
        default:
        {
            uint32_t node = 0;
            if (nf::decode_stopping(body, node))
            {
                uint32_t n2 = 0;
                FUZZ_CHECK(nf::decode_stopping(nf::encode_stopping(node), n2) && n2 == node, "a stopping node reads two ways");
            }
            break;
        }
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 8)
    {
        case 0: nodes(in); break;
        case 1: frame(in); break;
        case 2: groups(in); break;
        case 3: txn(in); break;
        case 4: share(in); break;
        case 5: manifest(in); break;
        case 6: mirrors(in); break;
        default: frame(in); break;
    }
    return 0;
}
