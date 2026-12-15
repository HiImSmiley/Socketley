// What another runtime's script asks of this one through socketley.storage.*:
// put, get, head, delete and list, answered through the request channel's ticket
// on a later turn.
//
// They are the same operations an S3 client asks for, on the same store, with
// the same counters and the same hooks, and they hold an object whole in memory
// (storage_rpc::max_value) where the S3 port streams it.
#include "storage_run.h"

#include <algorithm>

#include "body_reader.h"
#include "s3_encryption.h"
#include "s3_names.h"
#include "s3_tagging.h"
#include "s3_xml.h"
#include "storage_instance.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/runtime/runtime_manager.h"

namespace socketley::storage
{

using storage_rpc::op;

// One call in flight that has more than one step: a put feeding its staging
// buffer, or a get reading what the header read did not bring.
struct storage_run::rpc_state
{
    uint64_t    ticket{0};
    std::string bucket;
    std::string key;
    // put
    std::shared_ptr<whole_put> whole;
    // get
    int         fd{-1};
    size_t      data_off{0};
    std::string body;
    object_meta meta;
    bool        done{false};
};

namespace
{

storage_rpc::reply refusal(std::string code, std::string message)
{
    storage_rpc::reply r;
    r.ok      = false;
    r.code    = std::move(code);
    r.message = std::move(message);
    return r;
}

storage_rpc::reply refusal_for(st s)
{
    const s3_error e = error_for(s);
    return refusal(e.code, e.message);
}

constexpr std::string_view user_prefix = "x-amz-meta-";

}   // namespace

storage_rpc::object_info rpc_info_of(const object_meta& m, std::string key)
{
    storage_rpc::object_info i;
    i.key          = std::move(key);
    i.size         = m.size;
    i.etag         = m.etag();
    i.content_type = m.content_type;
    i.mtime_ms     = m.mtime_ms;
    for (const auto& [k, v] : m.extra)
        if (k.size() > user_prefix.size() && k.compare(0, user_prefix.size(), user_prefix) == 0)
            i.metadata.emplace_back(k.substr(user_prefix.size()), v);
    return i;
}

bool storage_run::serve_rpc(uint64_t ticket, std::string_view payload)
{
    if (m_stopped)
        return false;
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return false;

    // Answers exactly once, whichever step gets there first, and forgets what
    // was being kept for it.
    const auto answer = [this, ticket](op kind, const storage_rpc::reply& r)
    {
        m_rpc.erase(ticket);
        if (auto* m = m_owner.get_runtime_manager())
            m->requests().complete_deferred(ticket, request_status::ok, storage_rpc::encode(r, kind));
    };

    storage_rpc::request rq;
    if (!storage_rpc::decode(payload, rq))
    {
        answer(op::get, refusal("InvalidRequest", "the request could not be read"));
        return true;
    }
    if (!valid_bucket_name(rq.bucket) && (rq.kind == op::put || rq.kind == op::put_begin || rq.kind == op::make_bucket))
    {
        answer(rq.kind, refusal_for(st::invalid_bucket_name));
        return true;
    }
    ++m_c.requests;
    runtime_instance::stat_add(m_owner.m_stat_total_messages, 1);
    // Who asks, as the channel stamped it: the daemon (empty), or a runtime by its name (share_P76 H9), a shard as its
    // runtime, so a bucket one shard made is its siblings' too and its tag holds no '#', which S3 refuses in a value.
    std::string from(request_channel::serving().from);
    std::string_view base;
    uint32_t shard = 0;
    if (parse_shard_target(from, base, shard))
        from.resize(base.size());
    // The users and their passwords' hashes go to the daemon and to an identity provider, and to no other runtime.
    if (rq.kind == op::users && !from.empty())
    {
        bool idp = false;
        {
            std::shared_lock lock(mgr->mutex);
            const runtime_instance* asker = mgr->get(from);
            idp = asker && asker->get_type() == runtime_idp;
        }
        if (!idp)
        {
            answer(rq.kind, refusal("AccessDenied", "only the daemon and an idp runtime are given this storage's users"));
            return true;
        }
    }
    if (static_cast<uint8_t>(rq.kind) >= static_cast<uint8_t>(op::move))
    {
        serve_rpc_drive(std::move(rq), from, answer);
        return true;
    }
    // A stream its writer stopped feeding is looked for at every request, not only as another begins.
    sweep_streams();

    switch (rq.kind)
    {
        case op::users:
        {
            // An identity provider taking this storage's users over: a page of them, each with its password's hash.
            if (!m_auth)
            {
                answer(rq.kind, refusal("AccessDenied", "this storage has no users"));
                return true;
            }
            std::vector<std::shared_ptr<const user_identity>> all = m_auth->users();
            std::sort(all.begin(), all.end(), [](const auto& x, const auto& y) { return x->id < y->id; });
            storage_rpc::reply r;
            for (const auto& u : all)
            {
                if (!u || u->cluster || u->id <= rq.start_after)
                    continue;
                if (r.objects.size() >= storage_rpc::max_list)
                {
                    r.truncated = true;
                    break;
                }
                storage_rpc::object_info i;
                i.key = u->id;
                i.metadata = {{"name", u->display_name == u->id ? std::string() : u->display_name},
                              {"email", u->email},
                              {"admin", u->admin ? "1" : "0"},
                              {"reset", m_auth->login_state(u->id) == 1 ? "1" : ""},
                              {"password", m_auth->login_hash(u->id)}};
                r.objects.push_back(std::move(i));
            }
            answer(rq.kind, r);
            return true;
        }

        case op::head:
        {
            ++m_c.heads;
            if (!m_store.has_bucket(rq.bucket))
            {
                answer(rq.kind, refusal_for(st::no_such_bucket));
                return true;
            }
            // From memory when this shard owns the key and from the object's header otherwise.
            m_store.stat_object(rq.bucket, rq.key, [answer](st s, const object_meta& m)
            {
                if (s != st::ok)
                {
                    answer(op::head, refusal_for(s));
                    return;
                }
                storage_rpc::reply r;
                r.info = rpc_info_of(m);
                answer(op::head, r);
            });
            return true;
        }

        case op::list:
        {
            ++m_c.lists;
            list_query lq;
            lq.prefix      = rq.prefix;
            lq.delimiter   = rq.delimiter;
            lq.start_after = rq.start_after;
            lq.max_keys    = std::clamp<size_t>(rq.max_keys, 1, storage_rpc::max_list);
            // Every shard's keys, merged.
            m_node.list(rq.bucket, lq, [answer](st s, list_page page)
            {
                if (s != st::ok)
                {
                    answer(op::list, refusal_for(s));
                    return;
                }
                storage_rpc::reply r;
                r.truncated = page.truncated;
                for (const auto& o : page.objects)
                    r.objects.push_back(rpc_info_of(o.meta, o.key));
                r.prefixes = page.prefixes;
                // What the next page is asked to start after: the last thing this one said.
                if (page.truncated)
                {
                    std::string last;
                    if (!page.objects.empty())
                        last = page.objects.back().key;
                    if (!page.prefixes.empty() && page.prefixes.back() > last)
                        last = page.prefixes.back();
                    r.next = last;
                }
                answer(op::list, r);
            });
            return true;
        }

        case op::del:
        {
            ++m_c.deletes;
            // A conditional delete is asked of the latest under its lane, so a write between the ask and the removal
            // cannot be what goes.
            if (!rq.if_match.empty())
            {
                delete_condition cond;
                cond.if_match = rq.if_match;
                m_store.remove_version(rq.bucket, rq.key, {}, [this, answer, bucket = rq.bucket, key = rq.key](remove_result r)
                {
                    if (r.status != st::ok)
                    {
                        answer(op::del, refusal_for(r.status));
                        return;
                    }
                    answer(op::del, storage_rpc::reply{});
                    if (r.existed)
                        notify_delete(bucket, key);
                }, false, {}, std::move(cond));
                return true;
            }
            m_store.remove(rq.bucket, rq.key, [this, answer, bucket = rq.bucket, key = rq.key](st s, bool existed)
            {
                if (s != st::ok)
                {
                    answer(op::del, refusal_for(s));
                    return;
                }
                answer(op::del, storage_rpc::reply{});
                if (existed)
                    notify_delete(bucket, key);
            });
            return true;
        }

        case op::get:
        {
            ++m_c.gets;
            if (!m_store.has_bucket(rq.bucket))
            {
                answer(rq.kind, refusal_for(st::no_such_bucket));
                return true;
            }
            // The size is known here for a key this shard owns; for another shard's the
            // file is opened with a guess and the header says.
            const bool mine = m_store.owns(rq.bucket, rq.key);
            const object_meta* mem = mine ? m_store.find(rq.bucket, rq.key) : nullptr;
            if (mine && !mem)
            {
                answer(rq.kind, refusal_for(st::no_such_key));
                return true;
            }
            const auto too_large = [](uint64_t size)
            {
                return refusal("EntityTooLarge", "the object is " + std::to_string(size) +
                       " bytes and a script may read at most " + std::to_string(storage_rpc::max_value) +
                       " -- read it over the S3 port");
            };
            if (mem && mem->size > storage_rpc::max_value)
            {
                answer(rq.kind, too_large(mem->size));
                return true;
            }
            auto state = std::make_shared<rpc_state>();
            state->ticket = ticket;
            state->bucket = rq.bucket;
            state->key    = rq.key;
            m_rpc[ticket] = state;
            const size_t want = mem ? static_cast<size_t>(stored_size(*mem)) : 60000;
            m_store.open_object(rq.bucket, rq.key, want,
                [this, state, answer, too_large](open_result o)
                {
                    if (state->done)
                    {
                        if (o.fd >= 0)
                            m_loop.close_fd(o.fd);
                        return;
                    }
                    if (o.status != st::ok)
                    {
                        state->done = true;
                        answer(op::get, refusal_for(o.status));
                        return;
                    }
                    if (o.meta.size > storage_rpc::max_value)
                    {
                        state->done = true;
                        m_loop.close_fd(o.fd);
                        answer(op::get, too_large(o.meta.size));
                        return;
                    }
                    // A script holds no client's key, so an object sealed under one is not its to read.
                    if (sse_mode_of(o.meta) == sse_mode::c)
                    {
                        state->done = true;
                        m_loop.close_fd(o.fd);
                        answer(op::get, refusal("InvalidRequest", "the object is encrypted with a customer key -- "
                                                                  "read it over the S3 port with that key"));
                        return;
                    }
                    state->fd       = o.fd;
                    state->data_off = o.data_off;
                    state->meta     = o.meta;
                    state->body     = std::move(o.prefetch);
                    // The rest, when the read that brought the header did not bring the body.
                    auto step = std::make_shared<std::function<void()>>();
                    std::weak_ptr<std::function<void()>> weak = step;
                    *step = [this, state, answer, weak]()
                    {
                        auto self = weak.lock();
                        if (state->done || !self)
                            return;
                        const size_t have = state->body.size();
                        const uint64_t whole = stored_size(state->meta);
                        if (have >= whole)
                        {
                            state->done = true;
                            m_loop.close_fd(state->fd);
                            state->fd = -1;
                            storage_rpc::reply r;
                            r.info = rpc_info_of(state->meta);
                            if (is_encrypted(state->meta))
                            {
                                sse_key key{};
                                s3_error err;
                                if (!sse_data_key(state->meta, std::nullopt, key, err) ||
                                    !sse_open_body(state->meta, key, state->body, r.data))
                                {
                                    answer(op::get, err.code.empty() ? refusal_for(st::io_error)
                                                                     : refusal(err.code, err.message));
                                    return;
                                }
                            }
                            else if (is_tiered(state->meta))
                            {
                                answer(op::get, refusal("InvalidObjectState", "The object was moved to the tier " +
                                                        std::string(storage_class_of(state->meta))));
                                return;
                            }
                            else if (is_compressed(state->meta))
                            {
                                if (!lz4_open_body(state->meta, state->body, r.data))
                                {
                                    answer(op::get, refusal_for(st::io_error));
                                    return;
                                }
                            }
                            else
                            {
                                // A multipart object's part list may follow its bytes, which are not the object's.
                                state->body.resize(static_cast<size_t>(state->meta.size));
                                r.data = std::move(state->body);
                            }
                            answer(op::get, r);
                            return;
                        }
                        const size_t n = static_cast<size_t>(std::min<uint64_t>(whole - have, 1u << 20));
                        state->body.resize(have + n);
                        if (!m_io.pread(state->fd, state->body.data() + have, static_cast<uint32_t>(n),
                                        state->data_off + have,
                                        [this, state, self, have, answer](int64_t res)
                                        {
                                            if (state->done)
                                                return;
                                            if (res <= 0)
                                            {
                                                // The file is shorter than its header said.
                                                state->done = true;
                                                m_loop.close_fd(state->fd);
                                                state->fd = -1;
                                                answer(op::get, refusal_for(st::io_error));
                                                return;
                                            }
                                            state->body.resize(have + static_cast<size_t>(res));
                                            (*self)();
                                        }))
                        {
                            state->done = true;
                            m_loop.close_fd(state->fd);
                            state->fd = -1;
                            answer(op::get, refusal_for(st::io_error));
                        }
                    };
                    (*step)();
                });
            return true;
        }

        case op::put:
        {
            ++m_c.puts;
            object_meta meta;
            meta.content_type = rq.content_type.empty() ? "binary/octet-stream" : rq.content_type;
            size_t user = 0;
            for (const auto& [k, v] : rq.metadata)
            {
                meta.extra.emplace_back(std::string(user_prefix) + k, v);
                user += k.size() + v.size();
            }
            if (user > max_user_meta_bytes)
            {
                answer(rq.kind, refusal_for(st::metadata_too_large));
                return true;
            }
            auto state = std::make_shared<rpc_state>();
            state->ticket = ticket;
            m_rpc[ticket] = state;
            s3_error err;
            state->whole = put_whole(rq.bucket, rq.key, std::move(meta), std::move(rq.data),
                                     [state, answer](st s, const put_result* pr)
            {
                if (state->done)
                    return;
                state->done = true;
                if (s != st::ok)
                {
                    answer(op::put, refusal_for(s));
                    return;
                }
                storage_rpc::reply r;
                r.info = rpc_info_of(pr->meta);
                answer(op::put, r);
            }, err, put_condition{rq.if_match, rq.if_none_match});
            if (!state->whole && !state->done)
            {
                state->done = true;
                answer(rq.kind, refusal(err.code, err.message));
            }
            return true;
        }

        case op::get_range:
        {
            ++m_c.gets;
            auto state = std::make_shared<rpc_state>();
            state->ticket = ticket;
            m_rpc[ticket] = state;
            const uint64_t off = rq.size;
            const uint64_t len = std::min<uint64_t>(rq.length, storage_rpc::max_value);
            m_store.open_object(rq.bucket, rq.key, 4096, [this, state, answer, off, len](open_result o) {
                if (state->done)
                {
                    if (o.fd >= 0)
                        m_loop.close_fd(o.fd);
                    return;
                }
                if (o.status != st::ok)
                {
                    state->done = true;
                    answer(op::get_range, refusal_for(o.status));
                    return;
                }
                // A script holds no client's key, so an object sealed under one is not its to read.
                if (sse_mode_of(o.meta) == sse_mode::c)
                {
                    state->done = true;
                    m_loop.close_fd(o.fd);
                    answer(op::get_range, refusal("InvalidRequest", "the object is encrypted with a customer key -- "
                                                                    "read it over the S3 port with that key"));
                    return;
                }
                state->fd = o.fd;
                state->meta = o.meta;
                const uint64_t n = off >= o.meta.size ? 0 : std::min<uint64_t>(len, o.meta.size - off);
                state->body.resize(static_cast<size_t>(n));
                const auto done = [this, state, answer](bool ok) {
                    if (state->done)
                        return;
                    state->done = true;
                    if (state->fd >= 0)
                        m_loop.close_fd(state->fd);
                    state->fd = -1;
                    if (!ok)
                    {
                        answer(op::get_range, refusal_for(st::io_error));
                        return;
                    }
                    storage_rpc::reply r;
                    r.info = rpc_info_of(state->meta);
                    r.data = std::move(state->body);
                    answer(op::get_range, r);
                };
                if (n == 0)
                {
                    done(true);
                    return;
                }
                if (!is_encrypted(o.meta) && !is_compressed(o.meta) && !is_tiered(o.meta))
                {
                    // A record's body comes whole in the prefetch, with no descriptor to read it from again.
                    if (off + n <= o.prefetch.size())
                    {
                        state->body.assign(o.prefetch, static_cast<size_t>(off), static_cast<size_t>(n));
                        done(true);
                        return;
                    }
                    if (!m_io.pread(state->fd, state->body.data(), static_cast<uint32_t>(n), o.data_off + off,
                                    [state, done, n](int64_t res) { done(res == static_cast<int64_t>(n)); }))
                        done(false);
                    return;
                }
                // A sealed, compressed or tiered body is opened a window at a time, only the chunks the range
                // touches, the decryption and the decompression on the hash pool.
                sse_key key{};
                if (s3_error err; is_encrypted(o.meta) && !sse_data_key(o.meta, std::nullopt, key, err))
                {
                    done(false);
                    return;
                }
                std::shared_ptr<body_reader> rd;
                if (is_tiered(o.meta))
                {
                    m_loop.close_fd(state->fd);
                    state->fd = -1;
                    rd = m_tier.reader(o.meta, off, n);
                }
                else
                    rd = body_reader::make(m_io, &m_hash, m_store.alive_token(), state->fd, o.data_off, o.meta,
                                           is_encrypted(o.meta) ? &key : nullptr, off, n);
                if (!rd)
                {
                    done(false);
                    return;
                }
                state->body.clear();
                state->body.reserve(static_cast<size_t>(n));
                auto pull = std::make_shared<std::function<void()>>();
                std::weak_ptr<std::function<void()>> weak = pull;
                *pull = [state, done, rd, n, weak] {
                    rd->next([state, done, n, self = weak.lock()](bool ok, std::string_view plain) {
                        if (state->done || !self)
                            return;
                        if (!ok || (plain.empty() && state->body.size() < n))
                        {
                            done(false);
                            return;
                        }
                        state->body.append(plain.substr(0, static_cast<size_t>(n - state->body.size())));
                        if (state->body.size() >= n)
                        {
                            done(true);
                            return;
                        }
                        (*self)();
                    });
                };
                // The read in flight holds the loop, and nothing else does once it ends.
                (*pull)();
            });
            return true;
        }

        case op::make_bucket:
        {
            m_rpc[ticket] = std::make_shared<rpc_state>();
            // Made on every shard, as an S3 CreateBucket is: a request after it may land on any of them.
            m_node.create_bucket(rq.bucket, {}, [this, ticket, answer, bucket = rq.bucket, from](st s) {
                // Answered by stop_rpc() already when the runtime stopped first.
                if (!m_rpc.count(ticket))
                    return;
                if (s != st::ok && s != st::bucket_exists)
                {
                    answer(op::make_bucket, refusal_for(s));
                    return;
                }
                // The runtime that made it is its runtime (socketley:runtime), which storage_rpc's version 5 lets it
                // reach without a principal. A bucket that was there already, a user's, is not claimed by asking to
                // make it again.
                if (!from.empty() && s == st::ok && rpc_runtime_of(bucket).empty())
                {
                    tag_set tags;
                    s3_error err;
                    if (const auto xml = m_store.bucket_tagging(bucket))
                        if (!parse_tagging_xml(*xml, tags, err, max_bucket_tags))
                            tags.clear();
                    if (tags.size() < max_bucket_tags)
                    {
                        tags.emplace_back(std::string(rpc_runtime_tag), from);
                        m_node.set_doc(bucket_doc::tagging, bucket, tagging_xml(tags), [this, ticket, answer](st)
                        {
                            if (m_rpc.count(ticket))
                                answer(op::make_bucket, storage_rpc::reply{});
                        });
                        return;
                    }
                }
                answer(op::make_bucket, storage_rpc::reply{});
            });
            return true;
        }

        case op::put_begin:
        {
            ++m_c.puts;
            object_meta meta;
            meta.content_type = rq.content_type.empty() ? "binary/octet-stream" : rq.content_type;
            for (const auto& [k, v] : rq.metadata)
                meta.extra.emplace_back(std::string(user_prefix) + k, v);
            s3_error err;
            auto put = begin_own_put(rq.bucket, rq.key, std::move(meta), rq.size, err);
            if (!put)
            {
                answer(rq.kind, refusal(err.code, err.message));
                return true;
            }
            auto s = std::make_shared<rpc_stream>();
            s->put = std::move(put);
            s->bucket = rq.bucket;
            s->key = rq.key;
            s->touched_ms = wall::now_ms_coarse();
            std::string id = socketley::random_hex(12);
            const std::string sid = id;
            s->put->on_ready([this, sid]() { pump_stream(sid); });
            s->put->on_failed([this, sid](st why) { end_stream(sid, why, nullptr); });
            m_rpc_streams[id] = std::move(s);
            storage_rpc::reply r;
            r.next = std::move(id);
            answer(op::put_begin, r);
            return true;
        }

        // Version 5's, answered by serve_rpc_drive above.
        case op::move:
        case op::move_prefix:
        case op::changes_since:
        case op::versions:
        case op::restore:
        case op::sessions:
        case op::disconnect:
            return true;

        case op::abort:
        {
            // A writer that gave up says so, and its stream goes now rather than at the next sweep.
            if (m_rpc_streams.count(rq.stream))
                end_stream(rq.stream, st::io_error, nullptr);
            answer(rq.kind, storage_rpc::reply{});
            return true;
        }

        case op::put_more:
        {
            const auto it = m_rpc_streams.find(rq.stream);
            if (it == m_rpc_streams.end() || it->second->ticket)
            {
                answer(rq.kind, refusal("NoSuchUpload", "no stream " + rq.stream + " is open"));
                return true;
            }
            rpc_stream& s = *it->second;
            s.buf = std::move(rq.data);
            s.off = 0;
            s.last = rq.last;
            s.ticket = ticket;
            s.touched_ms = wall::now_ms_coarse();
            m_rpc[ticket] = std::make_shared<rpc_state>();
            pump_stream(rq.stream);
            return true;
        }
    }
    return false;
}

void storage_run::pump_stream(const std::string& id)
{
    const auto it = m_rpc_streams.find(id);
    if (it == m_rpc_streams.end())
        return;
    std::shared_ptr<rpc_stream> s = it->second;
    if (s->finishing || !s->ticket)
        return;
    if (s->put->failed())
    {
        end_stream(id, s->put->status(), nullptr);
        return;
    }
    while (s->off < s->buf.size())
    {
        const size_t took = s->put->append(s->buf.data() + s->off, s->buf.size() - s->off);
        s->off += took;
        if (took == 0)
            return;   // resumed by the put's ready callback
    }
    if (!s->last)
    {
        // The piece is taken: the next is asked for.
        const uint64_t ticket = s->ticket;
        s->ticket = 0;
        s->buf.clear();
        m_rpc.erase(ticket);
        if (auto* m = m_owner.get_runtime_manager())
            m->requests().complete_deferred(ticket, request_status::ok,
                                            storage_rpc::encode(storage_rpc::reply{}, op::put_more));
        return;
    }
    s->finishing = true;
    s->put->finish(nullptr, [this, id](put_result pr) { end_stream(id, pr.status, pr.status == st::ok ? &pr : nullptr); });
}

void storage_run::end_stream(const std::string& id, st s, const put_result* pr)
{
    const auto it = m_rpc_streams.find(id);
    if (it == m_rpc_streams.end())
        return;
    std::shared_ptr<rpc_stream> stream = it->second;
    m_rpc_streams.erase(it);
    stream->put->on_ready(nullptr);
    stream->put->on_failed(nullptr);
    if (s != st::ok)
        stream->put->abort();
    if (pr)
        notify_put(stream->bucket, stream->key, pr->meta);
    if (!stream->ticket)
        return;
    const uint64_t ticket = stream->ticket;
    m_rpc.erase(ticket);
    storage_rpc::reply r = s == st::ok ? storage_rpc::reply{} : refusal_for(s);
    if (pr)
        r.info = rpc_info_of(pr->meta);
    if (auto* m = m_owner.get_runtime_manager())
        m->requests().complete_deferred(ticket, request_status::ok, storage_rpc::encode(r, op::put_more));
}

void storage_run::sweep_streams()
{
    // A stream its writer stopped feeding a minute ago is given up, and what it wrote removed.
    const int64_t now = wall::now_ms_coarse();
    std::vector<std::string> stale;
    for (const auto& [id, s] : m_rpc_streams)
        if (!s->ticket && !s->finishing && now - s->touched_ms > 60000)
            stale.push_back(id);
    for (const auto& id : stale)
        end_stream(id, st::io_error, nullptr);
}

std::shared_ptr<put_op> storage_run::begin_own_put(const std::string& bucket, const std::string& key, object_meta meta,
                                                   uint64_t size, s3_error& err, bool poolable)
{
    // A bucket that encrypts its new objects encrypts this one too.
    sse_seal_spec seal;
    const bool sealed = m_store.bucket_encrypts(bucket);
    sse_ask ask;
    if (sealed)
    {
        // The bucket's default decides between SSE-S3 and SSE-KMS under its key.
        const auto def = m_store.bucket_encryption(bucket);
        ask.mode = def && def->kms ? sse_mode::kms : sse_mode::s3;
        if (ask.mode == sse_mode::kms)
            ask.kms_key = def->kms_key.empty() ? std::string(default_kms_key) : def->kms_key;
    }
    if (sealed && (!m_has_master || !sse_new_key(ask, false, meta, seal, err)))
    {
        if (!m_has_master)
        {
            err         = make_error("NotImplemented");
            err.message = "the bucket encrypts its objects and this runtime has no --sse-key-file";
        }
        return nullptr;
    }
    replication_mark(bucket, key, meta, false, false);
    // Given S3's default checksum like a client's object.
    reserve_checksum(meta, default_checksum_algo);
    st why = st::ok;
    auto op_ptr = m_store.begin_put(bucket, key, std::move(meta), size, true, why, poolable, sealed ? &seal : nullptr);
    if (!op_ptr)
    {
        err = error_for(why);
        return nullptr;
    }
    op_ptr->track_checksum(default_checksum_algo, {});
    return op_ptr;
}

std::shared_ptr<storage_run::whole_put> storage_run::put_whole(const std::string& bucket, const std::string& key,
                                                              object_meta meta, std::string data,
                                                              std::function<void(st, const put_result*)> done,
                                                              s3_error& err, put_condition cond)
{
    // A pooled file is rolled forward after a crash without its condition, so a conditional put is not pooled.
    auto op_ptr = begin_own_put(bucket, key, std::move(meta), data.size(), err, !cond.any());
    if (!op_ptr)
        return nullptr;
    if (cond.any())
        op_ptr->set_condition(std::move(cond));
    auto w  = std::make_shared<whole_put>();
    w->put  = std::move(op_ptr);
    w->data = std::move(data);

    // The put takes what fits, says when it has room for more, and says once if it cannot go on; each ends here.
    auto finish_with = [w, done](st s, const put_result* pr)
    {
        if (w->done)
            return;
        w->done = true;
        w->put->on_ready(nullptr);
        w->put->on_failed(nullptr);
        done(s, pr);
    };
    auto pump = std::make_shared<std::function<void()>>();
    *pump = [this, w, finish_with, bucket, key]()
    {
        if (w->done || w->finishing)
            return;
        if (w->put->failed())
        {
            finish_with(w->put->status(), nullptr);
            return;
        }
        while (w->off < w->data.size())
        {
            const size_t took = w->put->append(w->data.data() + w->off, w->data.size() - w->off);
            w->off += took;
            if (w->done)
                return;
            if (took == 0)
                return;   // resumed by the put's ready callback
        }
        w->finishing = true;
        w->put->finish(nullptr, [this, finish_with, bucket, key](put_result pr)
        {
            if (pr.status != st::ok)
            {
                finish_with(pr.status, nullptr);
                return;
            }
            finish_with(st::ok, &pr);
            notify_put(bucket, key, pr.meta);
        });
    };
    w->put->on_ready([pump]() { (*pump)(); });
    w->put->on_failed([finish_with](st why) { finish_with(why, nullptr); });
    (*pump)();
    return w;
}

void storage_run::whole_put::abort()
{
    if (done)
        return;
    done = true;
    put->on_ready(nullptr);
    put->on_failed(nullptr);
    put->abort();
}

// A stop answers what is still owed: a put that will not be finished is
// removed and every call in flight is told the service went.
void storage_run::stop_rpc()
{
    std::vector<std::string> streams;
    for (const auto& [id, s] : m_rpc_streams)
        streams.push_back(id);
    for (const auto& id : streams)
        end_stream(id, st::io_error, nullptr);
    auto* mgr = m_owner.get_runtime_manager();
    auto owed = std::move(m_rpc);
    m_rpc.clear();
    for (auto& [ticket, state] : owed)
    {
        if (state->done)
            continue;
        state->done = true;
        if (state->whole)
            state->whole->abort();
        if (state->fd >= 0)
        {
            m_loop.close_fd(state->fd);
            state->fd = -1;
        }
        if (mgr)
            mgr->requests().complete_deferred(
                ticket, request_status::ok,
                storage_rpc::encode(refusal("ServiceUnavailable", "the storage runtime is stopping"),
                                    op::get));
    }
}

}   // namespace socketley::storage
