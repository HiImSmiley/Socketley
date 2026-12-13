// An index in partitions over a runtime's shards: shard 0 runs each task and gives every partition its share, the
// shard that writes a partition applies it, and every shard reads the others' partitions again once a task is done.
#include "search_run.h"
#include "../../shared/search/block_cache.h"

#include <sys/stat.h>
#include <unistd.h>

#include "search_instance.h"
#include "search_json.h"
#include "search_shards.h"
#include "../../shared/ipc/shard_fanout.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"

namespace socketley::search
{

namespace
{

// A change as it goes to the shard that writes its partition.
part_op op_out(const write_op& op)
{
    part_op out;
    out.kind = static_cast<uint8_t>(op.k);
    out.only_existing = op.only_existing;
    if (op.k == write_op::kind::replace || op.k == write_op::kind::update)
        write_json(out.text, op.doc);
    else if (op.k == write_op::kind::remove)
        out.text = op.key;
    return out;
}

// The partition a change is for, or all of them (UINT32_MAX) for a filter or a clear.
uint32_t part_of_op(const write_op& op, const std::optional<std::string>& pk, uint32_t partitions)
{
    if (op.k == write_op::kind::remove)
        return partition_of(op.key, partitions);
    if ((op.k == write_op::kind::replace || op.k == write_op::kind::update) && pk)
        if (const jvalue* id = value_at(op.doc, *pk))
            return partition_of(key_text(*id), partitions);
    return op.k == write_op::kind::replace || op.k == write_op::kind::update ? 0 : UINT32_MAX;
}

}   // namespace

void search_run::apply_part(const std::string& uid, uint32_t k, std::vector<write_op> ops,
                            std::optional<std::string> pk, bool force_pk,
                            std::shared_ptr<const index_settings> settings, std::optional<std::string> settings_text,
                            applied_fn done)
{
    api_index* ix = find_index(uid);
    if (!ix || k >= ix->partitions)
    {
        done("index_not_found", "Index `" + uid + "` not found.", 0);
        return;
    }
    std::string why;
    if ((k >= ix->parts.size() || !ix->parts[k]) && (!open_parts(*ix, pk, true, why) || !ix->parts[k]))
    {
        done("index_creation_failed", why.empty() ? "partition " + std::to_string(k) + " could not be made" : why, 0);
        return;
    }
    if (!ix->writes[k])
    {
        done("internal", "partition " + std::to_string(k) + " of `" + uid + "` is another shard's to write", 0);
        return;
    }
    index* lib = ix->parts[k].get();
    // A partition the task leaves as it is writes nothing: no change of its own, no settings, the key it has.
    if (ops.empty() && !settings && (!pk || lib->current()->primary_key == pk) && !force_pk)
    {
        done({}, {}, 0);
        return;
    }
    auto staged = std::make_shared<staged_batch>(lib->stage(ops, pk, settings, settings_text));
    if (force_pk && pk)
        staged->primary_key = pk;
    if (!staged->error.empty())
    {
        done(staged->error_code, staged->error, 0);
        return;
    }
    auto built = std::make_shared<built_batch>();
    auto merge = std::make_shared<std::optional<built_batch>>();
    const std::string dir = part_dir(uid, k, ix->partitions);
    m_lane.submit(0, [lib, staged, built, lanes = m_cut_lanes.get()] { *built = lib->build(*staged, false, lanes); },
                  [this, uid, k, lib, staged, built, merge, dir, done]() mutable {
        api_index* still = find_index(uid);
        if (!still || k >= still->parts.size() || still->parts[k].get() != lib)
        {
            done("index_not_found", "Index `" + uid + "` not found.", 0);
            return;
        }
        if (!built->ok)
        {
            done("io_error", built->error, 0);
            return;
        }
        lib->publish(*staged, *built);
        const uint64_t deleted = staged->deleted;
        // Far past the bound, the merge lane has fallen behind: the smallest neighbours merged here, before the share is
        // answered, as the segments would otherwise pile up under a steady stream of writes.
        if (lib->current()->segs.size() > 3 * lib->opts().max_segments)
        {
            m_lane.submit(0, [lib, merge] { *merge = lib->plan_merge(); },
                          [this, uid, k, lib, merge, dir, deleted, done]() mutable {
                api_index* now = find_index(uid);
                if (now && k < now->parts.size() && now->parts[k].get() == lib)
                {
                    if (*merge && (*merge)->ok && lib->publish_merge(**merge))
                        count_merge(dir, (*merge)->seg_id);
                    lib->collect();
                }
                done({}, {}, deleted);
            });
            return;
        }
        // A merge published while the batch was built left the manifest the build wrote without the merged segment:
        // written again behind it before the share is answered.
        if (std::string now = lib->current_manifest(); now != built->manifest)
        {
            m_lane.submit(0, [path = dir + "/MANIFEST", now = std::move(now), sync = lib->opts().sync] {
                if (!replace_file(path, now, sync ? durability::data_and_dir : durability::none)) {}
            }, [this, uid, k, lib, deleted, done]() {
                merge_later(uid, k, lib);
                done({}, {}, deleted);
            });
            return;
        }
        merge_later(uid, k, lib);
        done({}, {}, deleted);
    });
}

void search_run::count_merge(const std::string& dir, uint64_t seg_id)
{
    ++m_fig.merges;
    const std::string seg = dir + "/seg-" + std::to_string(seg_id);
    for (const std::string& f : {seg, seg + ".d"})
        if (struct stat st{}; ::stat(f.c_str(), &st) == 0)
            m_fig.merge_bytes += static_cast<uint64_t>(st.st_size);
}

void search_run::merge_later(const std::string& uid, uint32_t k, index* lib)
{
    if (lib->current()->segs.size() <= lib->opts().max_segments || !m_merging.insert(lib).second)
        return;
    auto base = std::make_shared<index::merge_base>(lib->merge_base_now());
    auto merge = std::make_shared<std::optional<built_batch>>();
    m_merge_lane.submit(0, [base, merge] { *merge = index::plan_merge_of(*base); }, [this, uid, k, lib, base, merge]() {
        m_merging.erase(lib);
        api_index* now = find_index(uid);
        // An index gone or made anew meanwhile keeps the files the merge wrote: they are no segment its manifest names.
        if (!*merge || !(*merge)->ok || !now || k >= now->parts.size() || now->parts[k].get() != lib ||
            !lib->publish_merge(**merge))
            return;
        count_merge(base->opts.dir, (*merge)->seg_id);
        // The manifest naming the merged segment, behind every write handed to the lane before it; the sources' files
        // are let go only once no manifest names them, and the next merge where more are due.
        m_lane.submit(0, [path = base->opts.dir + "/MANIFEST", text = lib->current_manifest(), sync = base->opts.sync] {
            if (!replace_file(path, text, sync ? durability::data_and_dir : durability::none)) {}
        }, [this, uid, k, lib]() {
            api_index* again = find_index(uid);
            if (!again || k >= again->parts.size() || again->parts[k].get() != lib)
                return;
            lib->collect();
            merge_later(uid, k, lib);
        });
    });
}

void search_run::apply_parts(const std::string& uid, std::vector<uint32_t> ks, std::vector<std::vector<write_op>> ops,
                             std::optional<std::string> pk, bool force_pk,
                             std::shared_ptr<const index_settings> settings, std::optional<std::string> settings_text,
                             applied_fn done)
{
    // One partition after the other on the lane, each answered before the next starts; the first fault ends it.
    struct state
    {
        std::vector<uint32_t> ks;
        std::vector<std::vector<write_op>> ops;
        size_t at{0};
        uint64_t deleted{0};
    };
    auto s = std::make_shared<state>();
    s->ks = std::move(ks);
    s->ops = std::move(ops);
    auto next = std::make_shared<std::function<void()>>();
    *next = [this, uid, s, pk, force_pk, settings, settings_text, done, next]() {
        if (s->at == s->ks.size())
        {
            done({}, {}, s->deleted);
            *next = nullptr;
            return;
        }
        const size_t i = s->at++;
        apply_part(uid, s->ks[i], std::move(s->ops[i]), pk, force_pk, settings, settings_text,
                   [s, done, next](std::string code, std::string error, uint64_t deleted) {
            if (!code.empty())
            {
                done(std::move(code), std::move(error), 0);
                *next = nullptr;
                return;
            }
            s->deleted += deleted;
            (*next)();
        });
    };
    (*next)();
}

void search_run::run_partitioned(std::vector<task*> batch, std::vector<write_op> ops,
                                 std::optional<std::string> pk_hint, bool force_pk,
                                 std::shared_ptr<const index_settings> settings,
                                 std::optional<std::string> settings_text, std::string filter_text,
                                 batch_fail fail_all, batch_done done_all)
{
    task& head = *batch.front();
    const std::string uid = head.index_uid;
    api_index* ix = find_index(uid);
    if (!ix)
    {
        fail_all(batch, api_fail("index_not_found", "Index `" + uid + "` not found."));
        return;
    }
    const uint32_t P = ix->partitions;
    // The primary key the batch is cut by: the index's, else the one the write names, else the one inferred.
    std::optional<std::string> pk;
    if (const auto v = ix->current())
        pk = v->primary_key;
    if (pk_hint)
    {
        if (pk && *pk != *pk_hint && !force_pk)
        {
            fail_all(batch, api_fail("index_primary_key_already_exists",
                                     "Index `" + uid + "`: Index already has a primary key: `" + *pk + "`."));
            return;
        }
        pk = pk_hint;
    }
    bool any_doc = false;
    for (const write_op& op : ops)
        any_doc = any_doc || op.k == write_op::kind::replace || op.k == write_op::kind::update;
    if (!pk && any_doc)
    {
        std::string name, code, why;
        if (!infer_primary_key(ops, name, code, why))
        {
            fail_all(batch, api_fail(code, why));
            return;
        }
        pk = name;
    }
    // Every document's key checked before any partition takes a change, so one bad document changes none.
    if (pk)
        for (const write_op& op : ops)
            if (op.k == write_op::kind::replace || op.k == write_op::kind::update)
            {
                const jvalue* id = value_at(op.doc, *pk);
                std::string text;
                if (!id)
                {
                    write_json(text, op.doc);
                    fail_all(batch, api_fail("missing_document_id",
                                             "Document doesn't have a `" + *pk + "` attribute: `" + text + "`."));
                    return;
                }
                if (!key_valid(*id))
                {
                    write_json(text, *id);
                    fail_all(batch, api_fail("invalid_document_id",
                                             "Document identifier `" + text +
                                                 "` is invalid. A document identifier can be of type integer or "
                                                 "string, only composed of alphanumeric characters (a-z A-Z 0-9), "
                                                 "hyphens (-) and underscores (_), and can not be more than 511 bytes."));
                    return;
                }
            }
    auto b = std::make_shared<std::vector<task*>>(batch);
    distribute(uid, P, std::move(ops), pk, force_pk, settings, settings_text, std::move(filter_text),
               [this, b, uid, settings_text, fail_all, done_all](std::string code, std::string error, uint64_t deleted) {
        if (!code.empty())
        {
            fail_all(*b, api_fail(code, error));
            return;
        }
        if (api_index* ix = find_index(uid))
            ix->updated_ns = now_ns();
        if (api_index* ix = find_index(uid); ix && settings_text)
        {
            jvalue s;
            json::json_reader(*settings_text, json::json_policy{64, true, false, false}).document(s);
            ix->settings_json = *settings_text;
            const jvalue* t = value_at(s, "x-socketley-tenantFilter");
            ix->tenant_filter = t && t->k == jvalue::kind::string ? t->s : std::string();
        }
        // Every shard reads the partitions again before the task is answered, so a search after it finds what it did.
        refresh_everywhere(uid, [this, b, uid, deleted, done_all]() {
            const auto end = [this, b, deleted, done_all]() {
            for (task* t : *b)
            {
                std::string d = t->details;
                if (t->type == "documentAdditionOrUpdate")
                {
                    const std::string slot = "\"indexedDocuments\":null";
                    if (const size_t at = d.find(slot); at != std::string::npos)
                        d.replace(at, slot.size(), "\"indexedDocuments\":" + std::to_string(t->received));
                }
                else if (t->type == "documentDeletion")
                {
                    const std::string slot = "\"deletedDocuments\":null";
                    if (const size_t at = d.find(slot); at != std::string::npos)
                        d.replace(at, slot.size(), "\"deletedDocuments\":" + std::to_string(deleted));
                }
                finish(*t, d, {});
            }
            done_all(*b);
            };
            // An edition is named beside the index once every partition holds it, before its task is said done: a
            // start that finds the task unfinished ends it and does not edit again.
            api_index* ix = find_index(uid);
            if (b->front()->type != "documentEdition" || !ix)
                return end();
            ix->applied_task = std::max(ix->applied_task, b->front()->uid);
            m_lane.submit(0, [dir = index_dir(uid), task = ix->applied_task] {
                replace_file(dir + "/applied-task", std::to_string(task) + "\n", durability::data_and_dir);
                if (::unlink((dir + "/edition.todo").c_str()) < 0) {}
            }, end);
        });
    });
}

void search_run::distribute(const std::string& uid, uint32_t P, std::vector<write_op> ops,
                            std::optional<std::string> pk, bool force_pk,
                            std::shared_ptr<const index_settings> settings, std::optional<std::string> settings_text,
                            std::string filter_text, applied_fn done)
{
    // Each partition's share; a filter or a clear goes to every one.
    std::vector<std::vector<write_op>> per(P);
    for (write_op& op : ops)
    {
        const uint32_t k = part_of_op(op, pk, P);
        if (k == UINT32_MAX)
            for (uint32_t j = 0; j < P; ++j)
                per[j].push_back(op);
        else
            per[k].push_back(std::move(op));
    }
    struct join
    {
        size_t pending{0};
        std::string code, error;
        uint64_t deleted{0};
    };
    auto j = std::make_shared<join>();
    const auto answered = [j, done](std::string code, std::string error, uint64_t deleted) {
        if (!code.empty() && j->code.empty())
        {
            j->code = std::move(code);
            j->error = std::move(error);
        }
        j->deleted += deleted;
        if (--j->pending == 0)
            done(j->code, j->error, j->deleted);
    };
    // By shard: the partitions it writes.
    std::vector<std::vector<uint32_t>> owned(m_nshards);
    for (uint32_t k = 0; k < P; ++k)
        owned[k % m_nshards].push_back(k);
    for (const auto& ks : owned)
        j->pending += !ks.empty();
    for (uint32_t s = 0; s < m_nshards; ++s)
    {
        const auto& ks = owned[s];
        if (ks.empty())
            continue;
        if (s == m_shard)
        {
            std::vector<std::vector<write_op>> mine;
            for (const uint32_t k : ks)
                mine.push_back(std::move(per[k]));
            apply_parts(uid, ks, std::move(mine), pk, force_pk, settings, settings_text, answered);
            continue;
        }
        part_apply a;
        a.uid = uid;
        a.partitions = P;
        a.parts = ks;
        a.pk = pk.value_or(std::string());
        a.force_pk = force_pk;
        a.settings = settings_text.value_or(std::string());
        for (const uint32_t k : ks)
        {
            bool filter_sent = false;
            for (const write_op& op : per[k])
            {
                // A filter goes once, as its text, to be read again where it is applied.
                if (op.k == write_op::kind::remove_filter)
                {
                    if (!filter_sent && !filter_text.empty())
                        a.ops.push_back(part_op{static_cast<uint8_t>(op.k), false, filter_text});
                    filter_sent = true;
                    continue;
                }
                a.ops.push_back(op_out(op));
            }
        }
        if (!m_peers)
        {
            answered("internal", "the shards cannot reach each other", 0);
            continue;
        }
        m_peers->call(s, encode_apply(a), [answered, s](bool ok, std::string_view reply) {
            std::string code, error;
            uint64_t deleted = 0;
            if (!ok || !decode_applied(reply, code, error, deleted))
            {
                answered("internal", "shard " + std::to_string(s) + " did not take its partitions' share", 0);
                return;
            }
            answered(std::move(code), std::move(error), deleted);
        });
    }
}

void search_run::repartition(std::vector<task*> batch, batch_fail fail_all, batch_done done_all)
{
    task& head = *batch.front();
    const std::string uid = head.index_uid;
    uint32_t P = 0;
    std::from_chars(head.body.data(), head.body.data() + head.body.size(), P);
    api_index* ix = find_index(uid);
    if (!ix)
    {
        fail_all(batch, api_fail("index_not_found", "Index `" + uid + "` not found."));
        return;
    }
    const std::string details = "{\"partitions\":" + std::to_string(P) + "}";
    if (P == ix->partitions)
    {
        finish(head, details, {});
        done_all(batch);
        return;
    }
    // The index made again beside it under a name no index can have, every document given to its new partition.
    const std::string tmp = uid + ".repartition";
    auto a = std::make_unique<api_index>();
    a->uid = tmp;
    a->partitions = P;
    a->created_ns = ix->created_ns;
    a->settings_json = ix->settings_json;
    const auto pk = ix->current()->primary_key;
    // Every document read on the lane, which clears the new index's place first, not on the loop.
    auto ops = std::make_shared<std::vector<write_op>>();
    jvalue s;
    json::json_reader(ix->settings_json, json::json_policy{64, true, false, false}).document(s);
    auto settings = std::make_shared<index_settings>(typed_settings(s, dictionaries_dir()));
    const std::string settings_text = ix->settings_json;
    auto b = std::make_shared<std::vector<task*>>(std::move(batch));
    m_lane.submit(0, [dir = index_dir(tmp), views = ix->views(), ops] {
        remove_tree(dir);
        const cache_budget keep_none(0);
        for (const auto& v : views)
            v->live.each([&](uint32_t o) {
                write_op op;
                json::json_reader(v->doc(o).text, json::json_policy{json::document_depth, true, false, false}).document(op.doc);
                ops->push_back(std::move(op));
                return true;
            });
    }, [=, this, a = std::shared_ptr<api_index>(std::move(a))]() mutable {
        std::string why;
        if (!open_parts(*a, pk, true, why))
        {
            fail_all(*b, api_fail("index_creation_failed", why));
            return;
        }
        m_indexes[tmp] = std::make_unique<api_index>(std::move(*a));
        distribute(tmp, P, std::move(*ops), pk, false, settings, settings_text, {},
                   [this, b, uid, tmp, P, details, fail_all, done_all](std::string code, std::string error, uint64_t) {
            // The new index's partitions are let go everywhere before its files are taken away or moved.
            m_indexes.erase(tmp);
            refresh_everywhere(tmp, [this, b, uid, tmp, P, details, code, error, fail_all, done_all]() {
                if (!code.empty())
                {
                    m_lane.submit(0, [dir = index_dir(tmp)] { remove_tree(dir); },
                                  [b, code, error, fail_all]() { fail_all(*b, api_fail(code, error)); });
                    return;
                }
                const std::string dir = index_dir(uid), moved = index_dir(tmp);
                m_lane.submit(0, [dir, moved] {
                    ::rename(dir.c_str(), (dir + ".old").c_str());
                    ::rename(moved.c_str(), dir.c_str());
                }, [this, b, uid, P, details, dir, done_all]() {
                    // Every shard opens the index again where its new partitions are; the old ones go after.
                    if (api_index* ix = find_index(uid))
                        ix->partitions = P;
                    m_reopen.insert(uid);
                    refresh_everywhere(uid, [this, b, uid, details, dir, done_all]() {
                        m_reopen.erase(uid);
                        save_meta();
                        m_lane.submit(0, [dir] { remove_tree(dir + ".old"); }, [this, b, details, done_all]() {
                            for (task* t : *b)
                                finish(*t, details, {});
                            done_all(*b);
                        });
                    });
                });
            });
        });
    });
}

void search_run::on_apply(uint64_t ticket, std::string_view payload)
{
    auto* mgr = m_owner.get_runtime_manager();
    const auto reply = [mgr, ticket](std::string_view code, std::string_view error, uint64_t deleted) {
        if (mgr)
            mgr->requests().complete_deferred(ticket, request_status::ok, encode_applied(code, error, deleted));
    };
    part_apply a;
    if (!decode_apply(payload, a) || a.partitions < 1 || a.partitions > 64)
    {
        reply("internal", "a share that could not be read", 0);
        return;
    }
    api_index* ix = find_index(a.uid);
    if (!ix)
    {
        auto entry = std::make_unique<api_index>();
        entry->uid = a.uid;
        entry->partitions = a.partitions;
        entry->created_ns = entry->updated_ns = now_ns();
        write_json(entry->settings_json, default_settings());
        ix = entry.get();
        m_indexes[a.uid] = std::move(entry);
    }
    std::optional<std::string> pk;
    if (!a.pk.empty())
        pk = a.pk;
    std::shared_ptr<const index_settings> settings;
    std::optional<std::string> settings_text;
    if (!a.settings.empty())
    {
        jvalue s;
        json::json_reader(a.settings, json::json_policy{64, true, false, false}).document(s);
        settings = std::make_shared<index_settings>(typed_settings(s, dictionaries_dir()));
        settings_text = a.settings;
    }
    // The changes read back, each to the partition its key gives; a filter or a clear to every one.
    std::vector<std::vector<write_op>> per(a.parts.size());
    const auto place = [&](write_op op) {
        const uint32_t k = part_of_op(op, pk, a.partitions);
        for (size_t i = 0; i < a.parts.size(); ++i)
            if (k == UINT32_MAX || a.parts[i] == k)
                per[i].push_back(op);
    };
    for (part_op& o : a.ops)
    {
        write_op op;
        op.k = static_cast<write_op::kind>(o.kind);
        op.only_existing = o.only_existing;
        if (op.k == write_op::kind::replace || op.k == write_op::kind::update)
            json::json_reader(o.text, json::json_policy{json::document_depth, true, false, false}).document(op.doc);
        else if (op.k == write_op::kind::remove)
            op.key = std::move(o.text);
        else if (op.k == write_op::kind::remove_filter)
        {
            jvalue f;
            json::json_reader(o.text, json::json_policy{32, false, false, true}).document(f);
            std::vector<filter_node> fs;
            api_error err;
            if (!read_filter(f, fs, err, "invalid_document_filter"))
            {
                reply(err.code, err.message, 0);
                return;
            }
            for (auto& node : fs)
            {
                write_op each;
                each.k = write_op::kind::remove_filter;
                each.filter = std::move(node);
                place(std::move(each));
            }
            continue;
        }
        place(std::move(op));
    }
    apply_parts(a.uid, a.parts, std::move(per), pk, a.force_pk, settings, settings_text,
                [reply](std::string code, std::string error, uint64_t deleted) { reply(code, error, deleted); });
}

part_refresh search_run::refresh_of(const std::string& uid) const
{
    part_refresh r;
    r.uid = uid;
    const auto it = m_indexes.find(uid);
    if (it == m_indexes.end())
        r.gone = true;
    else
    {
        r.reopen = m_reopen.contains(uid);
        r.partitions = it->second->partitions;
        r.created_ns = it->second->created_ns;
        r.updated_ns = it->second->updated_ns;
        r.settings = it->second->settings_json;
    }
    r.features = "{";
    for (const auto& [name, on] : m_features)
        r.features += std::string(r.features.size() > 1 ? "," : "") + jstr(name) + (on ? ":true" : ":false");
    r.features += "}";
    return r;
}

void search_run::take_refresh(const part_refresh& r)
{
    if (!r.features.empty())
    {
        jvalue f;
        if (json::json_reader(r.features, json::json_policy{4, true, false, false}).document(f))
            for (const auto& [name, v] : f.members)
                m_features[name] = v.k == jvalue::kind::boolean && v.b;
    }
    if (r.gone)
    {
        m_indexes.erase(r.uid);
        return;
    }
    api_index* ix = find_index(r.uid);
    if (!ix)
    {
        auto entry = std::make_unique<api_index>();
        entry->uid = r.uid;
        entry->partitions = r.partitions;
        ix = entry.get();
        m_indexes[r.uid] = std::move(entry);
    }
    if (r.reopen)
    {
        ix->parts.clear();
        ix->writes.clear();
    }
    ix->partitions = r.partitions;
    ix->created_ns = r.created_ns;
    ix->updated_ns = r.updated_ns;
    std::string why;
    if (!open_parts(*ix, std::nullopt, false, why))
        LOG_WARN(("search " + std::string(m_owner.get_name()) + ": index " + r.uid + ": " + why).c_str());
    for (size_t k = 0; k < ix->parts.size(); ++k)
        if (ix->parts[k] && !ix->writes[k] && !ix->parts[k]->refresh(why))
            LOG_WARN(("search " + std::string(m_owner.get_name()) + ": index " + r.uid + ": " + why).c_str());
    take_settings(*ix);
    if (!r.settings.empty())
    {
        ix->settings_json = r.settings;
        jvalue s;
        json::json_reader(r.settings, json::json_policy{64, true, false, false}).document(s);
        const jvalue* t = value_at(s, "x-socketley-tenantFilter");
        ix->tenant_filter = t && t->k == jvalue::kind::string ? t->s : std::string();
    }
}

void search_run::refresh_everywhere(const std::string& uid, std::function<void()> then)
{
    const part_refresh r = refresh_of(uid);
    take_refresh(r);
    if (m_nshards <= 1 || !m_peers)
    {
        then();
        return;
    }
    const std::string payload = encode_refresh(r);
    const uint64_t all = m_nshards >= 64 ? ~uint64_t{0} : (uint64_t{1} << m_nshards) - 1;
    socketley::ipc::each_peer(
        *m_peers, m_shard, m_nshards, all, [&payload](uint32_t) { return payload; },
        [this, uid](uint32_t peer, bool ok, std::string_view) {
            if (!ok)
                LOG_WARN(("search " + std::string(m_owner.get_name()) + ": shard " + std::to_string(peer) +
                          " did not read index " + uid + " again")
                             .c_str());
        },
        std::move(then), m_alive);
}

void search_run::on_shard(uint64_t ticket, std::string_view payload)
{
    auto* mgr = m_owner.get_runtime_manager();
    shard_kind kind{};
    if (!mgr || !shard_kind_of(payload, kind))
        return;
    switch (kind)
    {
        case shard_kind::apply: on_apply(ticket, payload); return;
        case shard_kind::refresh:
        {
            part_refresh r;
            if (decode_refresh(payload, r))
                take_refresh(r);
            mgr->requests().complete_deferred(ticket, request_status::ok, {});
            return;
        }
        case shard_kind::live:
        {
            live_set l;
            if (decode_live(payload, l))
            {
                std::vector<live_change> changes;
                changes.reserve(l.changes.size());
                for (auto& c : l.changes)
                    changes.push_back({std::move(c.key), std::move(c.field),
                                       c.has ? std::optional<std::string>(std::move(c.value)) : std::nullopt});
                apply_live(l.uid, changes);
            }
            mgr->requests().complete_deferred(ticket, request_status::ok, {});
            return;
        }
        case shard_kind::task_event:
        {
            uint64_t seq = 0;
            std::string name, json;
            if (decode_task_event(payload, seq, name, json))
                take_task_event(seq, std::move(name), std::move(json));
            mgr->requests().complete_deferred(ticket, request_status::ok, {});
            return;
        }
        case shard_kind::forward:
        {
            forwarded f;
            if (!decode_forward(payload, f))
            {
                mgr->requests().complete_deferred(ticket, request_status::ok,
                                                  encode_answer(400, {}, api_fail("bad_request", "A request that could not be read.").json()));
                return;
            }
            request r;
            r.method = std::move(f.method);
            r.path = std::move(f.path);
            r.query = std::move(f.query);
            r.body = std::move(f.body);
            r.content_type = std::move(f.content_type);
            r.authorization = std::move(f.authorization);
            r.origin = std::move(f.origin);
            r.forwarded_for = std::move(f.peer);
            r.include_metadata = f.include_metadata;
            if (f.has_typesense_key)
                r.typesense_key = f.typesense_key;
            r.local = f.local;
            r.accept = std::move(f.accept);
            r.parts = path_parts(r.path);
            m_line_wait = false;
            m_keys_wait = false;
            const int64_t started = mono_ns();
            const std::string_view api = api_of(r, f.has_typesense_key);
            const response out = api == "elasticsearch" ? route_es(r)
                                 : api == "typesense"   ? route_typesense(r, f.typesense_key)
                                                        : route(r);
            count_request(r, api, out.status, started);
            // A change of the keys goes back to the shard that asked once keys.json holds it, which that shard reads.
            if (m_keys_wait)
            {
                m_keys_wait = false;
                m_lane.submit(0, [] {}, [mgr, ticket, answer = encode_answer(out.status, out.extra, out.body)] {
                    mgr->requests().complete_deferred(ticket, request_status::ok, answer);
                });
                return;
            }
            // A task's uid goes back to the shard that asked once its line is on the disk (--fsync always).
            if (m_line_wait)
            {
                m_line_wait = false;
                m_log_lane.submit(0, [] {}, [mgr, ticket, answer = encode_answer(out.status, out.extra, out.body)] {
                    mgr->requests().complete_deferred(ticket, request_status::ok, answer);
                });
                return;
            }
            mgr->requests().complete_deferred(ticket, request_status::ok, encode_answer(out.status, out.extra, out.body));
            return;
        }
    }
}

size_t search_run::apply_live(const std::string& uid, const std::vector<live_change>& changes)
{
    api_index* ix = find_index(uid);
    if (!ix)
        return 0;
    size_t n = 0;
    for (auto& part : ix->parts)
        if (part)
            n += part->set_live(changes);
    m_fig.live_changes += n;
    return n;
}

size_t search_run::live_everywhere(const std::string& uid, const std::vector<live_change>& changes)
{
    const size_t n = apply_live(uid, changes);
    tell_replicas_live(uid, changes);
    if (m_nshards <= 1 || !m_peers || changes.empty())
        return n;
    live_set l;
    l.uid = uid;
    l.changes.reserve(changes.size());
    for (const live_change& c : changes)
        l.changes.push_back({c.key, c.field, c.value.value_or(std::string()), c.value.has_value()});
    const std::string payload = encode_live(l);
    const uint64_t all = m_nshards >= 64 ? ~uint64_t{0} : (uint64_t{1} << m_nshards) - 1;
    socketley::ipc::each_peer(
        *m_peers, m_shard, m_nshards, all, [&payload](uint32_t) { return payload; },
        [this, uid](uint32_t peer, bool ok, std::string_view) {
            if (!ok)
                LOG_WARN(("search " + std::string(m_owner.get_name()) + ": shard " + std::to_string(peer) +
                          " did not take index " + uid + "'s live values")
                             .c_str());
        },
        [] {}, m_alive);
    return n;
}

}   // namespace socketley::search
