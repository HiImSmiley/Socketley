// The vectors of embedders that compute them: documents are found by their words as soon as they are indexed, and a
// pump on the loop sends those still without a vector to their embedder a batch at a time; what comes back is written
// as the runtime's own task, which checks first that each document still renders to the text that was sent.  A search
// whose embedder computes vectors has its query's made first, from the cache or with a deadline.
#include "search_run.h"
#include "../../shared/search/block_cache.h"

#include <charconv>

#include "../../shared/json/json_escape.h"
#include "../../shared/util/logging.h"
#include "search_json.h"
#include "search_instance.h"

namespace socketley::search
{

namespace
{

// The `embedders` setting of an index, null where it has none.
jvalue embedders_of(const std::string& settings_json)
{
    jvalue s;
    if (!json::json_reader(settings_json, json::json_policy{64, true, false, false}).document(s))
        return {};
    const jvalue* e = value_at(s, "embedders");
    return e && e->k == jvalue::kind::object ? *e : jvalue{};
}

jvalue vector_json(const std::vector<float>& v)
{
    jvalue a;
    a.k = jvalue::kind::array;
    a.items.reserve(v.size());
    for (const float f : v)
    {
        jvalue n;
        n.k = jvalue::kind::number;
        char b[32];
        const auto r = std::to_chars(b, b + sizeof b, f);
        n.s.assign(b, r.ptr);
        a.items.push_back(std::move(n));
    }
    return a;
}

void set_member(jvalue& o, const std::string& name, jvalue v)
{
    for (auto& [k, x] : o.members)
        if (k == name)
        {
            x = std::move(v);
            return;
        }
    o.members.emplace_back(name, std::move(v));
}

const embedder_role* role_of(const view& v, const std::string& name)
{
    for (const embedder_role& r : v.settings->roles.embedders)
        if (r.name == name)
            return &r;
    return nullptr;
}

}   // namespace

std::vector<bitmap> search_run::with_vectors_of(const api_index& ix, const std::string& embedder) const
{
    std::vector<bitmap> out;
    for (const auto& v : ix.views())
    {
        bitmap have;
        for (size_t si = 0; si < v->segs.size(); ++si)
        {
            const auto& seg = v->segs[si];
            const hnsw* g = seg->vectors_of(embedder);
            if (!g)
                continue;
            auto& slot = m_vec_bits[{seg.get(), embedder}];
            if (slot.first.lock() != seg)
            {
                std::vector<uint32_t> ids = g->ids();
                std::sort(ids.begin(), ids.end());
                ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
                slot = {seg, bitmap::from_sorted(ids)};
            }
            have |= slot.second - *v->deleted[si];
        }
        out.push_back(have & v->live);
    }
    return out;
}

void search_run::embedding_counts(const api_index& ix, uint64_t& vectors, uint64_t& docs,
                                  std::map<std::string, uint64_t>& pending) const
{
    vectors = docs = 0;
    const auto views = ix.views();
    if (views.empty())
        return;
    std::vector<bitmap> any(views.size());
    for (const embedder_role& r : views.front()->settings->roles.embedders)
    {
        const auto have = with_vectors_of(ix, r.name);
        uint64_t lacking = 0;
        for (size_t p = 0; p < have.size() && p < views.size(); ++p)
        {
            vectors += have[p].size();
            any[p] |= have[p];
            lacking += views[p]->live.size() - have[p].size();
        }
        if (r.tmpl)
            pending[r.name] = lacking;
    }
    for (const bitmap& b : any)
        docs += b.size();
}

void search_run::pump_embeddings()
{
    // Shard 0 writes the vectors, as it runs every task.
    if (!m_embed || m_stopped || m_shard != 0)
        return;
    for (auto it = m_vec_bits.begin(); it != m_vec_bits.end();)
        it = it->second.first.expired() ? m_vec_bits.erase(it) : std::next(it);
    for (auto it = m_embedding.begin(); it != m_embedding.end();)
        it = m_indexes.count(it->first) ? std::next(it) : m_embedding.erase(it);
    for (auto& [uid, ix] : m_indexes)
        pump_index(uid, *ix);
}

void search_run::pump_index(const std::string& uid, api_index& ix)
{
    const jvalue embedders = embedders_of(ix.settings_json);
    auto& states = m_embedding[uid];
    std::set<std::string> named;
    const auto views = ix.views();
    const auto now = std::chrono::steady_clock::now();
    for (const auto& [name, e] : embedders.members)
    {
        embedder_config c;
        std::string why;
        if (!read_embedder(name, e, c, why) || !c.computes())
            continue;
        named.insert(name);
        std::string setting;
        write_json(setting, e);
        embed_state& st = states[name];
        if (st.setting != setting)
        {
            st = embed_state{};
            st.setting = setting;
            st.c = c;
        }
        st.out.resize(views.size());
        st.given_up.resize(views.size());
        if (now < st.quiet_until || views.empty())
            continue;
        const embedder_role* role = role_of(*views.front(), name);
        if (!role || !role->tmpl || role->fingerprint != c.fingerprint())
            continue;
        const auto pk = views.front()->primary_key;
        // A failure answered at once (a URL that cannot be sent to) pauses the embedder here, not only on the next pump.
        while (st.flying < 2 && std::chrono::steady_clock::now() >= st.quiet_until)
        {
            const auto have = with_vectors_of(ix, name);
            const size_t most = st.one_by_one ? 1 : std::min<size_t>(c.batch_limit(), 128);
            // The batch's documents chosen here, from the bitmaps alone; read and rendered on the query pool where
            // they are in files, then sent from the loop.
            struct one
            {
                uint32_t part;
                ordinal o;
                std::string key, tag;
            };
            struct prepared
            {
                std::vector<std::shared_ptr<const view>> views;
                std::vector<std::pair<uint32_t, ordinal>> chosen, unreadable;
                std::vector<one> batch;
                std::vector<std::string> texts;
            };
            auto job = std::make_shared<prepared>();
            job->views = views;
            for (size_t p = 0; p < views.size() && job->chosen.size() < most; ++p)
            {
                const bitmap waiting = views[p]->live - have[p] - st.out[p] - st.given_up[p];
                waiting.each([&](uint32_t o) {
                    job->chosen.push_back({static_cast<uint32_t>(p), o});
                    return job->chosen.size() < most;
                });
            }
            if (job->chosen.empty())
                break;
            for (const auto& [p, o] : job->chosen)
                st.out[p].add(o);
            ++st.flying;
            if (st.one_by_one)
                --st.one_by_one;
            const auto render = [job, role, pk] {
                const cache_budget budget(cache_budget::query());
                for (const auto& [p, o] : job->chosen)
                {
                    jvalue d;
                    const doc_text t = job->views[p]->doc(o);
                    if (!json::json_reader(t.text, json::json_policy{json::document_depth, true, false, false}).document(d))
                    {
                        job->unreadable.push_back({p, o});
                        continue;
                    }
                    const jvalue* k = pk ? value_at(d, *pk) : nullptr;
                    std::string text = role->tmpl->render(d, role->searchable, role->max_bytes);
                    job->batch.push_back({p, o, k ? key_text(*k) : std::string(), embed_tag(role->fingerprint, text)});
                    job->texts.push_back(std::move(text));
                }
            };
            auto alive = m_alive;
            const auto send = [this, alive, uid, name, setting, job, c] {
                if (!*alive)
                    return;
                auto ix_states = m_embedding.find(uid);
                if (ix_states == m_embedding.end())
                    return;
                auto sit = ix_states->second.find(name);
                if (sit == ix_states->second.end() || sit->second.setting != setting)
                    return;
                embed_state& state = sit->second;
                for (const auto& [p, o] : job->unreadable)
                    if (p < state.given_up.size())
                    {
                        state.given_up[p].add(o);
                        state.out[p].remove(o);
                    }
                if (job->batch.empty())
                {
                    --state.flying;
                    m_embed_due = true;
                    return;
                }
                const std::vector<one> batch = job->batch;
                m_embed->embed(c, std::move(job->texts), false, {},
                               [this, alive, uid, name, setting, batch](bool ok, std::vector<std::vector<float>> v,
                                                                        std::string fault) {
                if (!*alive)
                    return;
                m_embed_due = true;
                auto ix_states = m_embedding.find(uid);
                if (ix_states == m_embedding.end())
                    return;
                auto sit = ix_states->second.find(name);
                if (sit == ix_states->second.end() || sit->second.setting != setting)
                    return;
                embed_state& state = sit->second;
                --state.flying;
                if (ok)
                {
                    state.made += batch.size();
                    auto& writes = m_vector_writes[uid];
                    for (size_t i = 0; i < batch.size() && i < v.size(); ++i)
                        writes.push_back({batch[i].key, name, batch[i].tag, std::move(v[i]), batch[i].part, batch[i].o});
                    schedule();
                    return;
                }
                state.failed += batch.size();
                state.last_error = fault;
                for (const auto& b : batch)
                    if (b.part < state.out.size())
                        state.out[b.part].remove(b.o);
                // A service that refused a document it was sent alone does not get it again until it changes; one that
                // refused a batch has the next ones sent singly, and one that failed is left alone for half a minute.
                const bool refused = fault.rfind("the service answered 4", 0) == 0 &&
                                     fault.rfind("the service answered 429", 0) != 0;
                if (refused && batch.size() == 1 && batch[0].part < state.given_up.size())
                    state.given_up[batch[0].part].add(batch[0].o);
                else if (refused)
                    state.one_by_one = batch.size();
                else
                    state.quiet_until = std::chrono::steady_clock::now() + std::chrono::seconds(30);
                });
            };
            bool disk = false;
            for (const auto& v : views)
                for (const auto& sg : v->segs)
                    disk = disk || sg->stored != nullptr;
            if (disk && m_query_pool)
                m_query_pool->submit(m_query_next++, render, send);
            else
            {
                render();
                send();
            }
        }
    }
    std::erase_if(states, [&](const auto& kv) { return !named.count(kv.first); });
}

bool search_run::run_vector_writes()
{
    while (!m_vector_writes.empty())
    {
        const std::string uid = m_vector_writes.begin()->first;
        std::vector<vector_write> writes = std::move(m_vector_writes.begin()->second);
        m_vector_writes.erase(m_vector_writes.begin());
        api_index* ix = find_index(uid);
        if (!ix)
            continue;
        // Each document as it is now, given the vectors made for the text it still renders to; one changed since is
        // passed over, its new text asked for by the next pump.
        std::map<std::string, jvalue> docs;
        for (const vector_write& w : writes)
        {
            const auto v = ix->view_of_key(w.key);
            const embedder_role* role = role_of(*v, w.embedder);
            const auto o = v->find_key(w.key);
            if (!role || !role->tmpl || !o)
                continue;
            auto at = docs.find(w.key);
            if (at == docs.end())
            {
                jvalue d;
                if (!json::json_reader(v->doc(*o).text, json::json_policy{json::document_depth, true, false, false}).document(d))
                    continue;
                at = docs.emplace(w.key, std::move(d)).first;
            }
            jvalue& d = at->second;
            if (embed_tag(role->fingerprint, role->tmpl->render(d, role->searchable, role->max_bytes)) != w.tag)
                continue;
            jvalue made;
            made.k = jvalue::kind::object;
            jvalue list;
            list.k = jvalue::kind::array;
            list.items.push_back(vector_json(w.v));
            made.members.emplace_back("embeddings", std::move(list));
            jvalue regen;
            regen.k = jvalue::kind::boolean;
            regen.b = true;
            made.members.emplace_back("regenerate", regen);
            jvalue tag;
            tag.k = jvalue::kind::string;
            tag.s = w.tag;
            made.members.emplace_back("x-socketley-tag", std::move(tag));
            jvalue* all = nullptr;
            for (auto& [k, x] : d.members)
                if (k == "_vectors" && x.k == jvalue::kind::object)
                    all = &x;
            if (!all)
            {
                std::erase_if(d.members, [](const auto& m) { return m.first == "_vectors"; });
                jvalue empty;
                empty.k = jvalue::kind::object;
                d.members.emplace_back("_vectors", std::move(empty));
                all = &d.members.back().second;
            }
            set_member(*all, w.embedder, std::move(made));
        }
        m_vector_writing = std::move(writes);
        m_vector_writing_uid = uid;
        if (docs.empty())
        {
            vector_task_done();
            continue;
        }
        m_vector_task = std::make_unique<task>();
        task& t = *m_vector_task;
        t.internal = true;
        t.index_uid = uid;
        t.type = "documentAdditionOrUpdate";
        t.status = "processing";
        t.started_ns = now_ns();
        for (auto& [key, d] : docs)
        {
            write_op op;
            op.k = write_op::kind::replace;
            op.only_existing = true;
            op.doc = std::move(d);
            t.ops.push_back(std::move(op));
        }
        t.received = t.ops.size();
        run_batch({&t});
        return true;
    }
    return false;
}

void search_run::vector_task_done()
{
    // The documents written are no longer asked for: their vectors are in the index now, or they changed.
    if (auto ix_states = m_embedding.find(m_vector_writing_uid); ix_states != m_embedding.end())
        for (const vector_write& w : m_vector_writing)
            if (auto sit = ix_states->second.find(w.embedder);
                sit != ix_states->second.end() && w.part < sit->second.out.size())
                sit->second.out[w.part].remove(w.o);
    m_vector_writing.clear();
    m_embed_due = true;
}

bool search_run::embed_queries(const request& r, std::vector<std::pair<std::string, jvalue*>> queries)
{
    if (!m_embed)
        return false;
    struct need
    {
        embedder_config c;
        std::string text;
    };
    std::vector<need> needs;
    uint64_t cutoff_ms = 1500;
    for (auto& [uid, q] : queries)
    {
        if (!q || q->k != jvalue::kind::object || value_at(*q, "vector"))
            continue;
        const jvalue* hy = value_at(*q, "hybrid");
        const jvalue* en = hy && hy->k == jvalue::kind::object ? value_at(*hy, "embedder") : nullptr;
        const jvalue* qt = value_at(*q, "q");
        if (!en || en->k != jvalue::kind::string || !qt || qt->k != jvalue::kind::string || qt->s.empty())
            continue;
        if (const jvalue* sr = value_at(*hy, "semanticRatio");
            sr && sr->k == jvalue::kind::number && std::strtod(sr->s.c_str(), nullptr) == 0.0)
            continue;
        const api_index* ix = find_index(uid);
        if (!ix)
            continue;
        const jvalue embedders = embedders_of(ix->settings_json);
        const jvalue* e = value_at(embedders, en->s);
        embedder_config c;
        std::string why;
        if (!e || !read_embedder(en->s, *e, c, why) || !c.computes())
            continue;
        // The query as the embedder takes it: a composite's search embedder, a search fragment rendered with it.
        const std::string text = query_text(c, qt->s);
        c = embedder_config(query_embedder(c));
        if (const auto* v = m_embed->cached(c, text))
        {
            q->members.emplace_back("vector", vector_json(*v));
            continue;
        }
        if (m_embed_retry || !m_serving)
            continue;
        cutoff_ms = std::min<uint64_t>(ix->current()->settings->search_cutoff_ms.value_or(1500),
                                       m_owner.get_query_timeout_ms());
        needs.push_back({std::move(c), text});
    }
    if (needs.empty())
        return false;
    auto c = m_serving;
    auto again = std::make_shared<request>(r);
    auto left = std::make_shared<size_t>(needs.size());
    auto in_line = std::make_shared<bool>(true);
    auto all_in_line = std::make_shared<bool>(false);
    const int64_t started = mono_ns();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(cutoff_ms);
    for (need& n : needs)
        m_embed->embed(n.c, {n.text}, true, deadline,
                       [this, alive = m_alive, c, again, left, in_line, all_in_line, started](
                           bool, std::vector<std::vector<float>>, std::string) {
            if (!*alive || --*left)
                return;
            if (*in_line)
            {
                *all_in_line = true;
                return;
            }
            // Every vector came or will not: the request is run again, its queries' vectors from the cache now or
            // none, and answered.
            if (c->dead)
            {
                c->waiting = false;
                return;
            }
            m_serving = c;
            m_embed_retry = true;
            const response out = route(*again);
            m_embed_retry = false;
            m_serving.reset();
            if (out.deferred)
                return;
            count_request(*again, "meilisearch", out.status, started);
            c->waiting = false;
            answer(c, out, again->origin);
            m_http.resume(c);
        });
    *in_line = false;
    // Every answer came at once (a service that cannot be sent to): the search goes on now, by words.
    return !*all_in_line;
}

}   // namespace socketley::search
