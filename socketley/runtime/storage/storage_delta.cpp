// ?x-socketley-delta (share_P76 P4, "sync mit Delta"; framing in shared/storage/s3_delta.h): the signature of a plain
// object's blocks, and an object rebuilt from literals and the blocks of the one it replaces, committed as one PUT is.
#include "storage_run.h"

#include "compression.h"
#include "sse.h"

#include "../../shared/storage/s3_delta.h"
#include "../../shared/util/hex.h"
#include <charconv>
#include <cstring>

#include <openssl/rand.h>

namespace socketley::storage
{

namespace delta = socketley::s3::delta;

namespace
{

constexpr size_t piece = 256u << 10;

// Whether an object's file holds its bytes as they are, which the blocks are read from.
bool plain(const object_meta& m)
{
    return !is_encrypted(m) && !is_compressed(m) && !is_tiered(m);
}

std::string in_quotes(const std::string& etag)
{
    return "\"" + etag + "\"";
}

std::string unquoted(std::string_view v)
{
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"')
        v = v.substr(1, v.size() - 2);
    return std::string(v);
}

}   // namespace

void storage_run::op_delta(const std::shared_ptr<conn>& c)
{
    const std::string_view m = c->req.method;
    if (m == "HEAD")
        op_delta_head(c);
    else if (m == "GET")
        op_delta_signature(c);
    else if (m == "PUT")
        op_delta_put(c);
    else
        send_error(c, make_error("MethodNotAllowed"));
}

void storage_run::op_delta_head(const std::shared_ptr<conn>& c)
{
    std::weak_ptr<conn> weak = c;
    m_store.stat_object(c->req.bucket, c->req.key, [this, weak](st s, const object_meta& meta)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s != st::ok)
        {
            send_error_st(cc, s);
            return;
        }
        response resp;
        resp.status = 200;
        resp.headers.emplace_back("ETag", in_quotes(meta.etag()));
        resp.headers.emplace_back("Content-Length", std::to_string(meta.size));
        // 1 where its blocks can be had; 0 says the storage speaks the extension, not for this object.
        resp.headers.emplace_back(std::string(delta::able_header), plain(meta) ? "1" : "0");
        send_response(cc, std::move(resp));
    });
}

// The object's blocks read a piece at a time and summed as they come; the answer is the whole signature.
void storage_run::op_delta_signature(const std::shared_ptr<conn>& c)
{
    std::weak_ptr<conn> weak = c;
    m_store.open_object(c->req.bucket, c->req.key, 0, [this, weak](open_result o)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead || o.status != st::ok)
        {
            if (o.fd >= 0)
                m_loop.close_fd(o.fd);
            if (cc && !cc->dead)
                send_error_st(cc, o.status == st::ok ? st::io_error : o.status);
            return;
        }
        if (!plain(o.meta))
        {
            m_loop.close_fd(o.fd);
            send_error(cc, make_error("NotImplemented"));
            return;
        }
        struct pass
        {
            explicit pass(block_delta::layout l, uint32_t seed) : sig(l, seed) {}
            int fd{-1};
            size_t data_off{0};
            uint64_t size{0}, off{0};
            std::string buf, out;
            block_delta::signer sig;
            std::string etag;
            uint32_t strong{16};
        };
        uint32_t seed = 0;
        if (RAND_bytes(reinterpret_cast<unsigned char*>(&seed), sizeof seed) != 1 || seed == 0)
            seed = 0x5eed5eed;
        const block_delta::layout l = block_delta::layout_for(o.meta.size);
        auto p = std::make_shared<pass>(l, seed);
        p->fd = o.fd;
        p->data_off = o.data_off;
        p->size = o.meta.size;
        p->etag = o.meta.etag();
        p->strong = static_cast<uint32_t>(block_delta::strong_length(p->size, l.block));
        p->out = delta::signature_head(p->size, l, seed, p->strong);
        p->out.reserve(p->out.size() + l.count * (4 + p->strong));
        p->buf.resize(piece);
        std::weak_ptr<bool> alive = m_store.alive_token();
        auto step = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> w_step = step;
        *step = [this, alive, weak, p, w_step]()
        {
            auto step = w_step.lock();
            if (!step || alive.expired() || !*alive.lock())
                return;
            auto cc = weak.lock();
            if (!cc || cc->dead)
            {
                m_loop.close_fd(p->fd);
                return;
            }
            if (p->off >= p->size)
            {
                p->sig.finish([p](const block_delta::block_sum& s) { delta::append_sum(p->out, s, p->strong); });
                m_loop.close_fd(p->fd);
                response resp;
                resp.status = 200;
                resp.headers.emplace_back("ETag", in_quotes(p->etag));
                resp.headers.emplace_back("Content-Type", "application/octet-stream");
                resp.headers.emplace_back(std::string(delta::able_header), "1");
                resp.body = std::move(p->out);
                send_response(cc, std::move(resp));
                return;
            }
            const auto n = static_cast<uint32_t>(std::min<uint64_t>(piece, p->size - p->off));
            if (!m_io.pread(p->fd, p->buf.data(), n, p->data_off + p->off, [this, p, step, weak](int64_t r)
                {
                    if (r <= 0)
                    {
                        m_loop.close_fd(p->fd);
                        if (auto cc = weak.lock(); cc && !cc->dead)
                            send_error_st(cc, st::io_error);
                        return;
                    }
                    p->sig.add(std::string_view(p->buf.data(), static_cast<size_t>(r)),
                               [p](const block_delta::block_sum& s) { delta::append_sum(p->out, s, p->strong); });
                    p->off += static_cast<uint64_t>(r);
                    (*step)();
                }))
            {
                m_loop.close_fd(p->fd);
                send_error_st(cc, st::io_error);
            }
        };
        (*step)();
    });
}

// The tokens checked whole, then the new object written a piece at a time from the literals and the old object's
// blocks into a put begun as the runtime's own, committed only where its MD5 is the one the client said.
void storage_run::op_delta_put(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    const std::string base = unquoted(http_trim_ows(r.header(delta::base_header)));
    uint64_t size = 0;
    std::string md5_raw;
    md5_t want{};
    const std::string_view size_text = http_trim_ows(r.header(delta::size_header));
    if (base.empty() || size_text.empty() || std::from_chars(size_text.data(), size_text.data() + size_text.size(), size).ec != std::errc{} ||
        !hex_decode(http_trim_ows(r.header(delta::md5_header)), md5_raw) || md5_raw.size() != want.size())
    {
        send_error(c, make_error("InvalidRequest"));
        return;
    }
    std::memcpy(want.data(), md5_raw.data(), want.size());
    if (size > m_store.options().max_put_bytes)
    {
        send_error(c, make_error("EntityTooLarge"));
        return;
    }
    object_meta meta;
    s3_error err;
    if (!object_meta_from_headers(c, meta, err))
    {
        send_error(c, err);
        return;
    }
    std::weak_ptr<conn> weak = c;
    m_store.open_object(r.bucket, r.key, 0, [this, weak, base, size, want, meta = std::move(meta)](open_result o) mutable
    {
        auto cc = weak.lock();
        if (!cc || cc->dead || o.status != st::ok)
        {
            if (o.fd >= 0)
                m_loop.close_fd(o.fd);
            if (cc && !cc->dead)
                send_error_st(cc, o.status == st::ok ? st::io_error : o.status);
            return;
        }
        // The object the signature was of, as it is: anything else is answered 412, and the client sends it whole.
        if (o.meta.etag() != base)
        {
            m_loop.close_fd(o.fd);
            send_error(cc, make_error("PreconditionFailed"));
            return;
        }
        if (!plain(o.meta))
        {
            m_loop.close_fd(o.fd);
            send_error(cc, make_error("NotImplemented"));
            return;
        }
        const block_delta::layout l = block_delta::layout_for(o.meta.size);
        // The rebuild's state, which keeps itself until it ends; what it hands its put and its reads holds it weakly.
        struct pass
        {
            std::shared_ptr<pass> self;
            std::string body, bucket, key;
            std::vector<delta::token> toks;
            size_t t{0};
            uint64_t in_tok{0};       // how far into the record
            int fd{-1};
            size_t data_off{0};
            block_delta::layout l;
            std::shared_ptr<put_op> op;
            std::string buf;
            size_t at{0}, fill{0};
            bool reading{false}, finishing{false}, done{false};
            md5_t want{};
            std::function<void()> step;
        };
        auto p = std::make_shared<pass>();
        p->self = p;
        p->body = std::move(cc->body);
        p->bucket = cc->req.bucket;
        p->key = cc->req.key;
        p->fd = o.fd;
        p->data_off = o.data_off;
        p->l = l;
        p->want = want;
        // Answered with `s` where it failed; the state let go of either way.
        const auto end = [this, weak](const std::shared_ptr<pass>& q, st s)
        {
            if (q->done)
                return;
            q->done = true;
            m_loop.close_fd(q->fd);
            if (s != st::ok && q->op && !q->finishing)
                q->op->abort();
            if (auto c2 = weak.lock(); c2 && !c2->dead && s != st::ok)
                send_error_st(c2, s);
            q->self.reset();
        };
        uint64_t total = 0;
        if (!delta::decode_tokens(p->body, l.count, p->toks))
        {
            m_loop.close_fd(p->fd);
            p->self.reset();
            send_error(cc, make_error("MalformedXML"));
            return;
        }
        for (const auto& t : p->toks)
            total += t.literal ? t.bytes.size()
                               : l.offset(t.first + t.run - 1) + l.length(t.first + t.run - 1) - l.offset(t.first);
        if (total != size)
        {
            m_loop.close_fd(p->fd);
            p->self.reset();
            send_error(cc, make_error("IncompleteBody"));
            return;
        }
        s3_error perr;
        p->op = begin_own_put(cc->req.bucket, cc->req.key, std::move(meta), size, perr, false);
        if (!p->op)
        {
            m_loop.close_fd(p->fd);
            p->self.reset();
            send_error(cc, perr);
            return;
        }
        p->op->set_origin(origin_of(*cc));
        p->buf.resize(piece);
        std::weak_ptr<bool> alive = m_store.alive_token();
        std::weak_ptr<pass> wp = p;
        p->step = [this, alive, weak, wp, end]()
        {
            auto p = wp.lock();
            if (!p || alive.expired() || !*alive.lock() || p->done || p->reading || p->finishing)
                return;
            if (p->op->failed())
            {
                end(p, p->op->status());
                return;
            }
            while (true)
            {
                // What was read goes to the put first, as far as it takes it.
                while (p->at < p->fill)
                {
                    const size_t took = p->op->append(p->buf.data() + p->at, p->fill - p->at);
                    p->at += took;
                    if (took == 0)
                        return;
                }
                if (p->t == p->toks.size())
                {
                    p->finishing = true;
                    p->op->finish(&p->want, [this, wp, weak, end](put_result pr)
                    {
                        auto q = wp.lock();
                        if (!q)
                            return;
                        q->finishing = false;
                        if (pr.status != st::ok)
                        {
                            end(q, pr.status);
                            return;
                        }
                        notify_put(q->bucket, q->key, pr.meta);
                        if (auto c2 = weak.lock(); c2 && !c2->dead)
                        {
                            response resp;
                            resp.status = 200;
                            resp.headers.emplace_back("ETag", in_quotes(pr.meta.etag()));
                            send_response(c2, std::move(resp));
                        }
                        end(q, st::ok);
                    });
                    return;
                }
                const delta::token& t = p->toks[p->t];
                p->at = p->fill = 0;
                if (t.literal)
                {
                    const size_t n = std::min<size_t>(piece, t.bytes.size() - p->in_tok);
                    std::memcpy(p->buf.data(), t.bytes.data() + p->in_tok, n);
                    p->fill = n;
                    p->in_tok += n;
                    if (p->in_tok == t.bytes.size())
                    {
                        ++p->t;
                        p->in_tok = 0;
                    }
                    continue;
                }
                // A run of the old object's blocks, read a piece at a time.
                const uint64_t from = p->l.offset(t.first);
                const uint64_t len = p->l.offset(t.first + t.run - 1) + p->l.length(t.first + t.run - 1) - from;
                const auto n = static_cast<uint32_t>(std::min<uint64_t>(piece, len - p->in_tok));
                p->reading = true;
                if (!m_io.pread(p->fd, p->buf.data(), n, p->data_off + from + p->in_tok, [wp, end, n, len](int64_t r)
                    {
                        auto q = wp.lock();
                        if (!q)
                            return;
                        q->reading = false;
                        if (q->done)
                            return;
                        if (r != static_cast<int64_t>(n))
                        {
                            end(q, st::io_error);
                            return;
                        }
                        q->fill = n;
                        q->in_tok += n;
                        if (q->in_tok == len)
                        {
                            ++q->t;
                            q->in_tok = 0;
                        }
                        q->step();
                    }))
                {
                    p->reading = false;
                    end(p, st::io_error);
                }
                return;
            }
        };
        p->op->on_ready([wp]()
        {
            if (auto q = wp.lock())
                q->step();
        });
        p->op->on_failed([wp, end](st why)
        {
            if (auto q = wp.lock())
                end(q, why);
        });
        p->step();
    });
}

}   // namespace socketley::storage
