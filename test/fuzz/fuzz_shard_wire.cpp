// Fuzz target: the messages a storage runtime's shards send each other (runtime/storage/shard_wire), read by the
// shard that receives them. A sibling is trusted to be this binary, but a message cut short by a dying worker or a
// torn frame reaches the same decoders, and the network drives' fs_* calls ride this wire too (share_P76 14.4).
//
// The first byte picks the decoder, the rest is the message. Properties checked, beyond "did it crash":
//   * a message a decoder takes, encoded again from what it read, is taken again and reads the same;
//   * encoded a second time it gives the same bytes (one form for what was read);
//   * request_op of an encoded request names the op it was encoded as.

#include "fuzz_common.h"
#include "runtime/storage/shard_wire.h"

#include <string>
#include <string_view>
#include <vector>

using namespace socketley::storage;
using namespace socketley::storage::wire;

namespace
{

template <class F>
void twice(const std::string& first, F again)
{
    const std::string second = again(first);
    FUZZ_CHECK(second == first, "a message encoded again from what was read gives other bytes");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 256 * 1024)
        return 0;
    const uint8_t which = data[0];
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    op o{};
    (void)request_op(in, o);

    switch (which % 24)
    {
        case 0:
        {
            std::string bucket, key, version;
            bool bypass = false;
            change_origin who;
            delete_condition cond;
            if (!decode_remove(in, bucket, key, &version, &bypass, &who, &cond))
                break;
            const std::string e = encode_remove(bucket, key, version, bypass, who, cond);
            FUZZ_CHECK(request_op(e, o) && o == op::remove, "an encoded remove names another op");
            twice(e, [](const std::string& m) {
                std::string b, k, v;
                bool by = false;
                change_origin w;
                delete_condition c;
                FUZZ_CHECK(decode_remove(m, b, k, &v, &by, &w, &c), "an encoded remove is not taken");
                return encode_remove(b, k, v, by, w, c);
            });
            break;
        }
        case 1:
        {
            std::string bucket, key, version, value;
            uint8_t what = 0;
            bool bypass = false;
            change_origin who;
            if (!decode_set_tags(in, bucket, key, version, value, &what, &bypass, &who))
                break;
            twice(encode_set_tags(bucket, key, version, value, what, bypass, who), [](const std::string& m) {
                std::string b, k, v, val;
                uint8_t wh = 0;
                bool by = false;
                change_origin w;
                FUZZ_CHECK(decode_set_tags(m, b, k, v, val, &wh, &by, &w), "encoded tags are not taken");
                return encode_set_tags(b, k, v, val, wh, by, w);
            });
            break;
        }
        case 2:
        {
            st s{};
            std::string version;
            if (!decode_tagged(in, s, version))
                break;
            twice(encode_tagged(s, version), [](const std::string& m) {
                st s2{};
                std::string v;
                FUZZ_CHECK(decode_tagged(m, s2, v), "an encoded tagging answer is not taken");
                return encode_tagged(s2, v);
            });
            break;
        }
        case 3:
        {
            std::string bucket, from, to;
            bool replace = false;
            change_origin who;
            if (!decode_move(in, bucket, from, to, replace, who))
                break;
            twice(encode_move(bucket, from, to, replace, who), [](const std::string& m) {
                std::string b, f, t;
                bool r = false;
                change_origin w;
                FUZZ_CHECK(decode_move(m, b, f, t, r, w), "an encoded move is not taken");
                return encode_move(b, f, t, r, w);
            });
            break;
        }
        case 4:
        {
            std::string_view body;
            if (!decode_fs(in, body))
                break;
            const std::string e = encode_fs(body);
            std::string_view back;
            FUZZ_CHECK(decode_fs(e, back) && back == body, "an encoded fs call does not read back");
            break;
        }
        case 5:
        {
            std::string_view body;
            if (!decode_search(in, body))
                break;
            const std::string e = encode_search(body);
            std::string_view back;
            FUZZ_CHECK(decode_search(e, back) && back == body, "an encoded search call does not read back");
            break;
        }
        case 6:
        {
            std::string bucket, key;
            if (!decode_hot_drop(in, bucket, key))
                break;
            twice(encode_hot_drop(bucket, key), [](const std::string& m) {
                std::string b, k;
                FUZZ_CHECK(decode_hot_drop(m, b, k), "an encoded hot drop is not taken");
                return encode_hot_drop(b, k);
            });
            break;
        }
        case 7:
        {
            uint32_t shard = 0;
            if (!decode_hot_owner_started(in, shard))
                break;
            twice(encode_hot_owner_started(shard), [](const std::string& m) {
                uint32_t s = 0;
                FUZZ_CHECK(decode_hot_owner_started(m, s), "an encoded owner start is not taken");
                return encode_hot_owner_started(s);
            });
            break;
        }
        case 8:
        {
            uint32_t shard = 0;
            std::vector<hold_entry> entries;
            if (!decode_hot_hold(in, shard, entries))
                break;
            twice(encode_hot_hold(shard, entries.data(), entries.size()), [](const std::string& m) {
                uint32_t s = 0;
                std::vector<hold_entry> e;
                FUZZ_CHECK(decode_hot_hold(m, s, e), "an encoded hold is not taken");
                return encode_hot_hold(s, e.data(), e.size());
            });
            break;
        }
        case 9:
        {
            std::vector<uint8_t> held;
            if (!decode_held(in, held))
                break;
            twice(encode_held(held), [](const std::string& m) {
                std::vector<uint8_t> h;
                FUZZ_CHECK(decode_held(m, h), "an encoded held answer is not taken");
                return encode_held(h);
            });
            break;
        }
        case 10:
        {
            std::string bucket;
            list_query q;
            if (!decode_list(in, bucket, q))
                break;
            twice(encode_list(bucket, q), [](const std::string& m) {
                std::string b;
                list_query q2;
                FUZZ_CHECK(decode_list(m, b, q2), "an encoded list is not taken");
                return encode_list(b, q2);
            });
            break;
        }
        case 11:
        {
            std::string bucket, owner;
            int64_t created = 0;
            if (!decode_bucket(in, bucket, created, &owner) || !request_op(in, o))
                break;
            const op was = o;
            twice(encode_bucket(was, bucket, created, owner), [was](const std::string& m) {
                std::string b, ow;
                int64_t c = 0;
                FUZZ_CHECK(decode_bucket(m, b, c, &ow), "an encoded bucket call is not taken");
                return encode_bucket(was, b, c, ow);
            });
            break;
        }
        case 12:
        {
            st s{};
            int64_t created = 0;
            std::string owner;
            if (!decode_created(in, s, created, &owner))
                break;
            twice(encode_created(s, created, owner), [](const std::string& m) {
                st s2{};
                int64_t c = 0;
                std::string ow;
                FUZZ_CHECK(decode_created(m, s2, c, &ow), "an encoded created answer is not taken");
                return encode_created(s2, c, ow);
            });
            break;
        }
        case 13:
        {
            st s{};
            if (!decode_status(in, s))
                break;
            twice(encode_status(s), [](const std::string& m) {
                st s2{};
                FUZZ_CHECK(decode_status(m, s2), "an encoded status is not taken");
                return encode_status(s2);
            });
            break;
        }
        case 14:
        {
            std::string bucket;
            upload_page_query q;
            if (!decode_upload_query(in, bucket, q))
                break;
            twice(encode_upload_query(bucket, q), [](const std::string& m) {
                std::string b;
                upload_page_query q2;
                FUZZ_CHECK(decode_upload_query(m, b, q2), "an encoded upload query is not taken");
                return encode_upload_query(b, q2);
            });
            break;
        }
        case 15:
        {
            st s{};
            std::string id;
            if (!decode_mpu_created(in, s, id))
                break;
            twice(encode_mpu_created(s, id), [](const std::string& m) {
                st s2{};
                std::string i;
                FUZZ_CHECK(decode_mpu_created(m, s2, i), "an encoded multipart id is not taken");
                return encode_mpu_created(s2, i);
            });
            break;
        }
        // The rest are read for what they do with a message cut or bent; their parts have no one form to compare.
        case 16:
        {
            commit_request req;
            (void)decode_commit(in, req);
            put_result r;
            (void)decode_committed(in, r);
            break;
        }
        case 17:
        {
            std::string bucket;
            version_query q;
            (void)decode_list_versions(in, bucket, q);
            st s{};
            version_page page;
            (void)decode_version_page(in, s, page);
            break;
        }
        case 18:
        {
            bucket_doc kind{};
            std::string bucket, xml;
            uint64_t seq = 0;
            (void)decode_doc(in, op::doc_put, kind, bucket, xml, seq);
            (void)decode_doc(in, op::doc_adopt, kind, bucket, xml, seq);
            break;
        }
        case 19:
        {
            std::string bucket, key;
            object_meta meta;
            checksum_algo algo{};
            (void)decode_mpu_create(in, bucket, key, meta, algo);
            mpu_ref r;
            (void)decode_mpu_ref(in, op::mpu_abort, r);
            break;
        }
        case 20:
        {
            commit_request req;
            std::string id;
            uint32_t number = 0;
            (void)decode_mpu_part(in, req, id, number);
            mpu_ref r;
            std::vector<complete_part> parts;
            (void)decode_mpu_prepare(in, r, parts);
            break;
        }
        case 21:
        {
            st s{};
            checksum_algo algo{};
            part_place place;
            (void)decode_mpu_begin(in, s, algo, place);
            s3_error err;
            assemble_plan plan;
            (void)decode_mpu_plan(in, err, plan);
            break;
        }
        case 22:
        {
            parts_page pg;
            (void)decode_parts_page(in, pg);
            std::vector<upload_stub> ups;
            (void)decode_upload_list(in, ups);
            break;
        }
        default:
        {
            remove_result rr;
            (void)decode_removed(in, rr);
            st s{};
            list_page page;
            (void)decode_page(in, s, page);
            break;
        }
    }
    return 0;
}
