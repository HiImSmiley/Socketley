// Fuzz target: the storage runtime's parsers of what a client or the disk hands it whole -- an LZ4 block and a
// compressed body's table, a SelectObjectContent request and the records it reads, an ACL document and grant
// headers, a JWT and the JWK Set it is checked against, and a photo's EXIF.
//
// The first input byte picks the parser, and the rest is its input:
//   0  an LZ4 block opened into a buffer of the size the next two bytes say
//   1  a compressed body: a size of two bytes, then the bytes after the header as they lie on disk
//   2  a select: a request document up to the first NUL, then the object's bytes
//   3  an ACL: an AccessControlPolicy document up to the first NUL, then grant headers, one a line
//   4  a token: a JWK Set up to the first NUL, then a JWT
//   5  a photo's first bytes (JPEG, TIFF, HEIF), and the same read as a HEIF's Exif item
// and a first byte of 0xF8 or more (which the six above never took from the corpus) picks a bucket configuration:
//      a LifecycleConfiguration (even byte) or a ReplicationConfiguration (odd)
// and 0xF4 to 0xF7 what the disk holds: an object file's first bytes (0xF4, 0xF5) or a journal record (0xF6, 0xF7)
// and 0xF2, 0xF3 what a WebDAV client and a sibling shard say of locks: an If header, a lock entry
// and 0xF0, 0xF1 what another runtime's script asks over storage_rpc, and a reply, of the op the next byte names
// and 0xEE, 0xEF what a network drive keeps beside an object: the file of its parts' digests, and an apply journal
// and 0xEC, 0xED what ?x-socketley-delta carries: an object's signature, and a PUT's tokens against a copy of as
//      many blocks as the next eight bytes say
// and 0xEA a file's x-amz-meta-mtime as a client or rclone wrote it, and the first eight bytes as a time to write
// and 0xE9 the whois file a mesh node writes for the drives' `from = mesh:` (names and tags come from the
//      coordination) up to the first NUL, then an IPv4 and an IPv6 address looked up in it (4 and 16 bytes)
// and 0xEB what clamd answers a scan (--clamav)
// and 0xE0 to 0xE8 what the network drives read whole: a durable journal (0xE8), a share's snapshots file (0xE7), a
//      times change of the meta journal (0xE6), a storage_rpc changes_since token (0xE5), a WebDAV AppleDouble body
//      (0xE4), the dead properties kept beside a file (0xE3), a Nextcloud path (0xE2) and its history path, trashbin
//      or versions by the next byte (0xE1), and a persistent SMB open's line of the durable table (0xE0)
// and 0xDF the NFS server's records of its clients (state_table::load, the owners a restart lets reclaim)
//
// Properties checked, beyond "did it crash":
//   * any bytes compressed open back to themselves, and a block opens to no more than the room it is given;
//   * a select fed its object whole gives the records it gives fed a byte at a time, and the records it gives
//     paused at every look at the clock and fed the rest again;
//   * an ACL that parses encodes and decodes back to itself, and grants nothing a grantee it does not name;
//   * a photo's facts are a time or a place on the globe, and a HEIF's boxes end however large they say they are;
//   * a bucket configuration that parses is written as one that parses to the same text, a lifecycle rule names at
//     most 10 tags, and neither is read in more than a second (PUT ?lifecycle runs on the storage's loop);
//   * a header that decodes takes a tag slot and a rename slot written into it and decodes to what they say, its
//     other fields carried, and a journal record that decodes encodes to one that decodes to itself;
//   * an If header's tokens are each a condition of a list it parsed, and a lock entry that decodes encodes to
//     the same bytes and is taken into a table that then holds it;
//   * a storage_rpc request or reply that decodes encodes to bytes that decode and encode to themselves;
//   * a file of parts' digests read for the version it names encodes to its bytes again and makes that version's
//     ETag, and an apply journal that reads encodes to the head it was read from, its ranges inside the file;
//   * a delta signature that decodes encodes to its bytes again, and tokens that decode name only blocks the copy
//     has, each literal inside the body;
//   * an x-amz-meta-mtime that parses is written as one that parses to the same time, and any time written parses
//     back to itself;
//   * a whois file that parses is written as one that parses to the same text;
//   * a clamd answer ending in FOUND is a find, never nothing found, named by what stands before it;
//   * a durable journal's records lie inside the file and end where its sound part ends; a snapshots file, a times
//     change, a changes token, an AppleDouble, dead properties and a persistent line that read are written as bytes
//     that read back to the same; every owner an NFS records file gives is one of its lines decoded, no more of them
//     than it has lines.

#include <algorithm>
#include <chrono>

#include "fuzz_common.h"
#include "runtime/storage/compression.h"
#include "shared/storage/s3_delta.h"
#include "runtime/storage/drive_parts.h"
#include "runtime/storage/exif.h"
#include "runtime/storage/lifecycle.h"
#include "runtime/storage/lz4_block.h"
#include "runtime/storage/object_format.h"
#include "shared/storage/fs_locks.h"
#include "shared/storage/storage_rpc.h"
#include "shared/net/clamd.h"
#include "shared/net/mesh_whois.h"
#include "runtime/storage/s3_acl.h"
#include "runtime/storage/s3_federation.h"
#include "runtime/storage/s3_replication.h"
#include "runtime/storage/s3_select.h"
#include "runtime/storage/drive_codecs.h"
#include "runtime/storage/fs_snapshots.h"
#include "runtime/storage/object_store.h"
#include "runtime/storage/nextcloud/nc_api.h"
#include "runtime/storage/smb/smb_server.h"
#include "runtime/storage/nfs/nfs4_server.h"

#include <cstring>
#include <sys/mman.h>
#include <unistd.h>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <vector>

using namespace socketley::storage;

namespace
{

void lz4(std::string_view in)
{
    if (in.size() < 2)
        return;
    const size_t cap = static_cast<size_t>(static_cast<uint8_t>(in[0])) << 8 | static_cast<uint8_t>(in[1]);
    in.remove_prefix(2);
    std::string out(cap, '\0');
    const long n = lz4_decompress(reinterpret_cast<const uint8_t*>(in.data()), in.size(),
                                  reinterpret_cast<uint8_t*>(out.data()), out.size());
    FUZZ_CHECK(n <= static_cast<long>(cap), "a block opened to more than the room it was given");
    std::string packed(lz4_bound(in.size()), '\0');
    packed.resize(lz4_compress(reinterpret_cast<const uint8_t*>(in.data()), in.size(),
                               reinterpret_cast<uint8_t*>(packed.data())));
    FUZZ_CHECK(packed.size() <= lz4_bound(in.size()), "a block compressed past its bound");
    std::string back(in.size(), '\0');
    const long b = lz4_decompress(reinterpret_cast<const uint8_t*>(packed.data()), packed.size(),
                                  reinterpret_cast<uint8_t*>(back.data()), back.size());
    FUZZ_CHECK(b == static_cast<long>(in.size()) && back == in, "bytes compressed did not open back to themselves");
}

void body(std::string_view in)
{
    if (in.size() < 2)
        return;
    object_meta m;
    m.size = static_cast<uint64_t>(static_cast<uint8_t>(in[0])) << 10 | static_cast<uint8_t>(in[1]);
    in.remove_prefix(2);
    // The record says the table follows the chunks, wherever the input puts the end of them.
    const uint64_t chunks = lz4_chunks_of(m.size);
    const uint64_t table  = chunks * 4;
    if (m.size == 0 || in.size() < table)
        return;
    const lz4_record r{in.size() - table, chunks};
    set_lz4_record(m, &r);
    std::string plain;
    if (lz4_open_body(m, in, plain))
        FUZZ_CHECK(plain.size() == m.size, "a compressed body opened to another size than its own");
}

void select(std::string_view in)
{
    const size_t nul = in.find('\0');
    if (nul == std::string_view::npos)
        return;
    select_request req;
    s3_error err;
    if (!parse_select_request(in.substr(0, nul), req, err))
        return;
    const std::string_view object = in.substr(nul + 1);
    select_engine whole, piecewise, paused;
    if (!whole.init(req, err, object.size()) || !piecewise.init(req, err, object.size()) ||
        !paused.init(req, err, object.size()))
        return;
    whole.feed(object);
    whole.finish();
    std::string a = whole.take_output();
    std::string b;
    for (size_t i = 0; i < object.size() && !piecewise.done(); ++i)
    {
        piecewise.feed(object.substr(i, 1));
        b += piecewise.take_output();
    }
    piecewise.finish();
    b += piecewise.take_output();
    if (!whole.failed() && !piecewise.failed())
        FUZZ_CHECK(a == b, "a select fed in pieces gave other records than fed whole");
    std::string c;
    for (std::string_view rest = object; !rest.empty() && !paused.done();)
    {
        const size_t took = paused.feed_until(rest, std::chrono::steady_clock::time_point{});
        FUZZ_CHECK(took <= rest.size(), "a paused select took more bytes than it was given");
        FUZZ_CHECK(took > 0 || paused.done(), "a paused select took nothing and is not done");
        rest.remove_prefix(took);
        c += paused.take_output();
    }
    paused.finish();
    c += paused.take_output();
    if (!whole.failed() && !paused.failed())
        FUZZ_CHECK(a == c, "a select paused and fed the rest again gave other records than fed whole");
}

void acl(std::string_view in)
{
    const size_t nul = in.find('\0');
    if (nul == std::string_view::npos)
        return;
    acl_resolver res;
    res.has_user      = [](std::string_view id) { return id == "owner" || id == "alice"; };
    res.user_of_email = [](std::string_view e) { return e == "alice@example.org" ? std::string("alice") : std::string(); };
    acl_list a;
    s3_error err;
    if (parse_acl_xml(in.substr(0, nul), "owner", res, a, err))
    {
        acl_list back;
        FUZZ_CHECK(decode_acl(encode_acl(a), back) && back == a, "an ACL did not encode and decode to itself");
        FUZZ_CHECK(acl_grants(a, "mallory", true, true) == 0, "an ACL granted a user it does not name");
        (void)acl_xml(a, [](std::string_view id) { return std::string(id); });
    }
    std::string_view rest = in.substr(nul + 1);
    acl_request rq;
    for (size_t i = 0; i < 5 && !rest.empty(); ++i)
    {
        const size_t nl = rest.find('\n');
        rq.grant[i] = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
    }
    acl_list h;
    if (acl_from_request(rq, false, "owner", "owner", res, h, err))
    {
        acl_list back;
        FUZZ_CHECK(decode_acl(encode_acl(h), back) && back == h, "grant headers' ACL did not encode and decode to itself");
    }
    acl_list d;
    if (decode_acl(rest, d))
        (void)encode_acl(d);
}

void token(std::string_view in)
{
    const size_t nul = in.find('\0');
    if (nul == std::string_view::npos)
        return;
    jwks_keys keys;
    std::string why;
    if (!parse_jwks(in.substr(0, nul), keys, why))
        keys = jwks_keys{};
    federation_oidc cfg;
    cfg.issuer = "https://idp.example";
    cfg.clients.push_back("storage");
    oidc_identity id;
    const bool ok = oidc_verify(cfg, keys, in.substr(nul + 1), 1790683200, id, why);
    // Nothing a fuzzer writes is signed by a key it does not hold.
    FUZZ_CHECK(!ok || !keys.keys.empty(), "a token verified with no key to verify it");
}

void photo(std::string_view in)
{
    photo_facts f;
    exif_place elsewhere;
    if (photo_facts_of(in, f, &elsewhere))
    {
        FUZZ_CHECK(!f.taken.empty() || f.located, "facts said with neither a time nor a place");
        FUZZ_CHECK(!f.located || (f.lat >= -90 && f.lat <= 90 && f.lon >= -180 && f.lon <= 180), "a place off the globe");
    }
    photo_facts g;
    if (exif_item_facts(in, g)) {}
}

void bucket_config(std::string_view in, bool replication)
{
    s3_error err;
    const auto start = std::chrono::steady_clock::now();
    if (replication)
    {
        replication_config c;
        if (parse_replication_config(in, c, err))
        {
            const std::string x = replication_config_xml(c);
            replication_config again;
            FUZZ_CHECK(parse_replication_config(x, again, err), "a replication configuration written does not read back");
            FUZZ_CHECK(replication_config_xml(again) == x, "a replication configuration read back is written otherwise");
        }
    }
    else
    {
        lifecycle_config c;
        if (parse_lifecycle(in, c, err))
        {
            for (const auto& r : c.rules)
                FUZZ_CHECK(r.tags.size() <= 10, "a lifecycle rule naming more tags than an object can carry");
            const std::string x = lifecycle_xml(c);
            lifecycle_config again;
            FUZZ_CHECK(parse_lifecycle(x, again, err), "a lifecycle configuration written does not read back");
            FUZZ_CHECK(lifecycle_xml(again) == x, "a lifecycle configuration read back is written otherwise");
        }
    }
    FUZZ_CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(1),
               "a bucket configuration took more than a second to read");
}

void header_case(std::string_view in)
{
    const decoded_header d = decode_object_header(in);
    if (d.status != header_status::ok)
        return;
    FUZZ_CHECK(d.meta_end <= d.header_len && d.header_len % object_header_align == 0,
               "a header decoded with its fields past its length");
    // A slot is written where the header's padding is, which the input holds up to its length or not at all.
    std::string h(in.substr(0, std::min(in.size(), d.header_len)));
    h.resize(std::max(h.size(), std::min<size_t>(d.header_len, object_header_align)), '\0');
    uint64_t at = 0;
    std::string slot = encode_tag_slot(d, std::string("t\0" "v\0", 4), at);
    if (!slot.empty())
    {
        FUZZ_CHECK(at + slot.size() <= h.size(), "a tag slot written past the header's padding");
        std::string t = h;
        t.replace(at, slot.size(), slot);
        const decoded_header e = decode_object_header(t);
        FUZZ_CHECK(e.status == header_status::ok && tags_of(e.meta) == std::string("t\0" "v\0", 4),
                   "a header did not read back the tags its slot was given");
        FUZZ_CHECK(e.key == d.key && e.moved_from == d.moved_from && e.slot_kind == d.slot_kind &&
                   e.slot_fields == d.slot_fields, "a tag slot lost the fields of the slot before it");
    }
    slot = encode_rename_slot(d, "renamed/key", d.key, at);
    if (!slot.empty())
    {
        h.replace(at, slot.size(), slot);
        const decoded_header e = decode_object_header(h);
        FUZZ_CHECK(e.status == header_status::ok && e.key == "renamed/key" && e.moved_from == d.key &&
                   e.slot_kind >= 4 && tags_of(e.meta) == tags_of(d.meta),
                   "a header did not read back the key its rename slot gave it");
    }
}

void journal_case(std::string_view in)
{
    const decoded_record d = decode_journal_record(in);
    FUZZ_CHECK(d.consumed <= in.size(), "a record took more bytes than it was given");
    if (d.status != record_status::ok)
        return;
    const auto encode = [](const journal_record& r)
    {
        std::string out;
        switch (r.type)
        {
            // A segment put decodes as a put with its offset set, so a put with an offset encodes as one again.
            case record_type::put:
            case record_type::sput:
                if (r.seg_off >= 0)
                    encode_seg_put_record(out, r.key, r.meta, r.seg_off);
                else
                    encode_put_record(out, r.key, r.meta);
                break;
            case record_type::vput: encode_version_record(out, r.key, r.meta); break;
            case record_type::del:  encode_delete_record(out, r.key, r.mtime_ms); break;
            case record_type::vdel: encode_version_drop_record(out, r.key, r.version_id); break;
        }
        return out;
    };
    // What it encodes to may be written another way than the input was, and then it stays that way.
    const std::string out = encode(d.rec);
    const decoded_record e = decode_journal_record(out);
    FUZZ_CHECK(e.status == record_status::ok && e.consumed == out.size() && e.rec.type == d.rec.type &&
               e.rec.key == d.rec.key && encode(e.rec) == out, "a journal record did not encode back to itself");
}

void rpc_request_case(std::string_view in)
{
    namespace rpc = socketley::storage_rpc;
    rpc::request r;
    if (!rpc::decode(in, r))
        return;
    const std::string once = rpc::encode(r);
    rpc::request again;
    FUZZ_CHECK(rpc::decode(once, again) && rpc::encode(again) == once, "a storage_rpc request did not encode back");
}

void rpc_reply_case(std::string_view in)
{
    namespace rpc = socketley::storage_rpc;
    if (in.empty())
        return;
    const auto kind = static_cast<rpc::op>(static_cast<uint8_t>(in[0]) % rpc::op_last + 1);
    rpc::reply r;
    if (!rpc::decode(in.substr(1), kind, r))
        return;
    const std::string once = rpc::encode(r, kind);
    rpc::reply again;
    FUZZ_CHECK(rpc::decode(once, kind, again) && rpc::encode(again, kind) == once, "a storage_rpc reply did not encode back");
}

void if_case(std::string_view in)
{
    const socketley::fs::if_header h = socketley::fs::parse_if(in);
    if (!h.ok)
        return;
    FUZZ_CHECK(!h.lists.empty(), "an If header parsed with no list");
    size_t conditions = 0;
    for (const auto& l : h.lists)
    {
        FUZZ_CHECK(!l.conditions.empty(), "an If header parsed with an empty list");
        conditions += l.conditions.size();
    }
    FUZZ_CHECK(socketley::fs::submitted_tokens(h).size() <= conditions, "an If header gave more tokens than conditions");
}

// The digests' file read for the version its own fields name, so a fuzzer gets past that check to the parts.
void part_digests_case(std::string_view in)
{
    object_meta m;
    // After the magic: the size and the time (little-endian u64s), then the MD5 behind its u32 length.
    if (in.size() >= 8 + 8 + 8 + 4 + 16)
    {
        uint64_t size = 0, mtime = 0;
        std::memcpy(&size, in.data() + 8, 8);
        std::memcpy(&mtime, in.data() + 16, 8);
        m.size     = size;
        m.mtime_ms = static_cast<int64_t>(mtime);
        std::memcpy(m.md5.data(), in.data() + 28, 16);
        m.parts = static_cast<uint32_t>(drive_part_count(size, drive_part_bytes));
    }
    uint64_t part = 0;
    std::vector<part_digest> d;
    if (!decode_part_digests(in, m, part, d))
        return;
    FUZZ_CHECK(encode_part_digests(m, part, d) == in, "a file of parts' digests did not encode back to its bytes");
    object_meta again = m;
    set_drive_meta(again, m.size, part, d);
    FUZZ_CHECK(again.md5 == m.md5 && again.parts == m.parts, "parts' digests read back did not make the ETag");
}

void apply_case(std::string_view in)
{
    apply_plan p;
    uint64_t at = 0;
    if (!decode_apply(in, p, at))
        return;
    FUZZ_CHECK(encode_apply_head(p) == in.substr(0, at), "an apply journal's head did not encode back to its bytes");
    uint64_t sum = 0;
    for (const apply_range& r : p.ranges)
    {
        FUZZ_CHECK(r.len > 0 && r.off + r.len <= p.file_len, "an apply journal's range reached past its file");
        sum += r.len;
    }
    FUZZ_CHECK(at + sum + apply_trailer_len == in.size(), "an apply journal's ranges did not fill it");
}

void lock_case(std::string_view in)
{
    socketley::fs::lock_entry e;
    if (!socketley::fs::decode_lock(in, e))
        return;
    FUZZ_CHECK(socketley::fs::encode_lock(e) == in, "a lock entry did not encode back to its bytes");
    socketley::fs::lock_table t;
    t.apply(e);
    FUZZ_CHECK(t.size() == 1 && (e.expires_ms == INT64_MIN || t.covers(e.token, e.bucket, e.root, e.expires_ms - 1)),
               "a table did not hold the entry it was given");
    t.forget(e.token);
    FUZZ_CHECK(t.size() == 0, "a table kept an entry it forgot");
}

void nfs_records_case(std::string_view in)
{
    const int fd = ::memfd_create("records", MFD_CLOEXEC);
    if (fd < 0)
        return;
    if (::write(fd, in.data(), in.size()) == static_cast<ssize_t>(in.size()))
    {
        nfs::state_table st;
        st.load("/proc/self/fd/" + std::to_string(fd), 1000, 90);
        const size_t lines = static_cast<size_t>(std::count(in.begin(), in.end(), '\n')) + 1;
        FUZZ_CHECK(st.reclaimable.size() <= lines, "more owners to reclaim than lines in the records file");
        FUZZ_CHECK(st.grace_until_ms == 1000 + 90 * 1000, "a grace that is not the lease after the start");
    }
    ::close(fd);
}

void drive_case(uint8_t which, std::string_view in)
{
    switch (which)
    {
        case 0xE8:
        {
            const int fd = ::memfd_create("durable", MFD_CLOEXEC);
            if (fd < 0)
                return;
            if (::write(fd, in.data(), in.size()) == static_cast<ssize_t>(in.size()))
            {
                durable_journal j;
                if (read_durable_journal(fd, j))
                {
                    FUZZ_CHECK(j.end <= in.size(), "a durable journal's sound part ran past the file");
                    for (const durable_record& r : j.records)
                        FUZZ_CHECK(r.at <= j.end && r.len <= j.end - r.at && (r.kind == 'W' || r.len == 0), "a durable record lay outside the sound part");
                }
            }
            ::close(fd);
            return;
        }
        case 0xE7:
        {
            std::vector<share_snapshot> all, again;
            std::string why;
            if (!parse_snapshots(in, all, why))
                return;
            const std::string text = format_snapshots(all);
            FUZZ_CHECK(parse_snapshots(text, again, why), "a snapshots file written did not read");
            FUZZ_CHECK(format_snapshots(again) == text, "a snapshots file read back as other text");
            return;
        }
        case 0xE6:
        {
            socketley::fs::time_set t, u;
            if (!decode_times_change(in, t))
                return;
            const std::string v = times_change_value(t);
            FUZZ_CHECK(decode_times_change(v, u), "a times change written did not decode");
            FUZZ_CHECK(times_change_value(u) == v, "a times change read back as another value");
            return;
        }
        case 0xE5:
        {
            std::vector<std::pair<uint64_t, uint64_t>> tok, again;
            if (!parse_changes_token(in, tok))
                return;
            std::string joined;
            for (const auto& [a, b] : tok)
                joined += (joined.empty() ? "" : "-") + std::to_string(a) + "." + std::to_string(b);
            FUZZ_CHECK(parse_changes_token(joined, again) && again == tok, "a changes token joined again read as another");
            return;
        }
        case 0xE4:
        {
            apple_double a, b;
            if (!parse_apple_double(in, a))
                return;
            FUZZ_CHECK(a.finder.size() == 32, "an AppleDouble's Finder info is not 32 bytes");
            FUZZ_CHECK(parse_apple_double(build_apple_double(a), b), "an AppleDouble built did not parse");
            FUZZ_CHECK(b.finder == a.finder && b.resource == a.resource && b.attrs == a.attrs, "an AppleDouble built read back as another");
            return;
        }
        case 0xE3:
        {
            const std::vector<dead_prop> props = decode_dead(in);
            const std::string bytes = encode_dead(props);
            const std::vector<dead_prop> again = decode_dead(bytes);
            FUZZ_CHECK(again.size() == props.size() && encode_dead(again) == bytes, "dead properties written read back as others");
            return;
        }
        case 0xE2:
            (void)nextcloud::classify(in);
            return;
        case 0xE1:
            if (!in.empty())
                (void)nextcloud::parse_history(in[0] & 1, in.substr(1));
            return;
        default:
        {
            smb::connection::open_record r, again;
            if (!smb::parse_persistent_line(in, r))
                return;
            std::string line = smb::persistent_line(r);
            FUZZ_CHECK(!line.empty() && line.back() == '\n', "a persistent line written does not end in a line break");
            line.pop_back();
            FUZZ_CHECK(smb::parse_persistent_line(line, again), "a persistent line written did not read");
            FUZZ_CHECK(smb::persistent_line(again) == smb::persistent_line(r), "a persistent line read back as another open");
            return;
        }
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    if (data[0] >= 0xF8)
    {
        bucket_config(in, data[0] & 1);
        return 0;
    }
    if (data[0] == 0xF0 || data[0] == 0xF1)
    {
        if (data[0] == 0xF0)
            rpc_request_case(in);
        else
            rpc_reply_case(in);
        return 0;
    }
    if (data[0] >= 0xF2 && data[0] < 0xF4)
    {
        if (data[0] == 0xF2)
            if_case(in);
        else
            lock_case(in);
        return 0;
    }
    if (data[0] >= 0xF4)
    {
        if (data[0] < 0xF6)
            header_case(in);
        else
            journal_case(in);
        return 0;
    }
    if (data[0] == 0xEA)
    {
        using namespace socketley::storage;
        if (int64_t ns = 0; parse_mtime_meta(in, ns))
        {
            int64_t again = 1;
            FUZZ_CHECK(parse_mtime_meta(mtime_meta_value(ns), again) && again == ns, "an x-amz-meta-mtime read back as another time");
        }
        if (in.size() >= 8)
        {
            uint64_t raw = 0;
            for (int i = 0; i < 8; ++i)
                raw |= uint64_t{static_cast<uint8_t>(in[i])} << (8 * i);
            const auto t = static_cast<int64_t>(raw);
            int64_t back = 0;
            FUZZ_CHECK(t == INT64_MIN || (parse_mtime_meta(mtime_meta_value(t), back) && back == t),
                       "a time written as x-amz-meta-mtime does not read back");
        }
        return 0;
    }
    if (data[0] == 0xE9)
    {
        // The whois file a mesh node writes (shared/net/mesh_whois): one that reads is written as one that reads back
        // to the same text; and every drive client's address looked up in it, as the drives ask.
        const size_t z = in.find('\0');
        const std::string_view text_in = in.substr(0, z), addrs = z == std::string_view::npos ? std::string_view() : in.substr(z + 1);
        socketley::net::whois_table t;
        std::string why;
        if (socketley::net::parse_whois(text_in, t, why))
        {
            const std::string text = socketley::net::render_whois(t);
            socketley::net::whois_table again;
            // The table is a map, so the file it writes lists the addresses in no set order: what it says, not its text,
            // is what must come back.
            bool same = socketley::net::parse_whois(text, again, why) && again.ranges.size() == t.ranges.size() &&
                        again.by_address.size() == t.by_address.size();
            for (const auto& [k, id] : t.by_address)
            {
                const auto it = again.by_address.find(k);
                same = same && it != again.by_address.end() && it->second.name == id.name && it->second.user == id.user &&
                       it->second.tags == id.tags && it->second.groups == id.groups && it->second.member == id.member;
            }
            FUZZ_CHECK(same, "a whois file written does not read back to the same table");
            if (addrs.size() >= 20)
            {
                const auto look = [&t](const void* bytes, size_t n)
                {
                    const auto it = t.by_address.find(std::string(static_cast<const char*>(bytes), n));
                    if (it != t.by_address.end())
                        (void)it->second.is("tag:laptop");
                };
                look(addrs.data(), 4);
                look(addrs.data() + 4, 16);
            }
        }
        return 0;
    }
    if (data[0] == 0xEB)
    {
        const socketley::virus_verdict v = socketley::clamd_verdict(std::string(in));
        // An answer that ends in " FOUND" is a find, named by what stands before it, or "unnamed".
        std::string_view r(in.substr(0, in.find('\0')));
        while (!r.empty() && (r.back() == '\n' || r.back() == '\r'))
            r.remove_suffix(1);
        if (r.ends_with(" FOUND"))
            FUZZ_CHECK(v.scanned && !v.found.empty(), "a find taken for nothing found");
        if (!v.found.empty())
        {
            FUZZ_CHECK(v.scanned, "a find in an answer that was no scan");
            FUZZ_CHECK(v.found == "unnamed" || std::string(r).ends_with(v.found + " FOUND"),
                       "a find's name not what stands before the answer's FOUND");
        }
        return 0;
    }
    if (data[0] == 0xEC)
    {
        socketley::s3::delta::signature sig;
        if (socketley::s3::delta::decode_signature(in, sig))
            FUZZ_CHECK(socketley::s3::delta::encode_signature(sig) == in, "a delta signature encodes to other bytes");
        return 0;
    }
    if (data[0] == 0xED)
    {
        if (in.size() < 8)
            return 0;
        uint64_t count = 0;
        for (int i = 0; i < 8; ++i)
            count |= uint64_t{static_cast<uint8_t>(in[i])} << (8 * i);
        const std::string_view body = in.substr(8);
        std::vector<socketley::s3::delta::token> toks;
        if (socketley::s3::delta::decode_tokens(body, count, toks))
            for (const auto& t : toks)
            {
                if (t.literal)
                    FUZZ_CHECK(t.bytes.data() >= body.data() && t.bytes.data() + t.bytes.size() <= body.data() + body.size(),
                               "a literal outside the body");
                else
                    FUZZ_CHECK(t.run > 0 && t.first < count && t.run <= count - t.first, "a run past the copy's blocks");
            }
        return 0;
    }
    if (data[0] == 0xEE || data[0] == 0xEF)
    {
        if (data[0] == 0xEE)
            part_digests_case(in);
        else
            apply_case(in);
        return 0;
    }
    if (data[0] == 0xDF)
    {
        nfs_records_case(in);
        return 0;
    }
    if (data[0] >= 0xE0 && data[0] <= 0xE8)
    {
        drive_case(data[0], in);
        return 0;
    }
    switch (data[0] % 6)
    {
        case 0: lz4(in); break;
        case 1: body(in); break;
        case 2: select(in); break;
        case 3: acl(in); break;
        case 4: token(in); break;
        default: photo(in); break;
    }
    return 0;
}
