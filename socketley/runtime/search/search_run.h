#pragma once
// The search runtime's running half: the Meilisearch API on its connections, the indexes of shared/search behind
// it, the task queue that applies writes one batch at a time (staged on the loop, written to disk on a thread of its
// own, published on the loop), and the API keys made through /keys beside those of --keys.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <array>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <time.h>

#include "../../shared/cluster/raft.h"
#include "../../shared/cluster/raft_storage.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/http/cors.h"
#include "../../shared/http/key_bar.h"
#include "../../shared/http/notifier.h"
#include "../../shared/http/outbound_http.h"
#include "../../shared/http/session_verifier.h"
#include "../../shared/ipc/shard_call.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/event_loop_definitions.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/loop/parallel_batch.h"
#include "../../shared/persist/watched_file.h"
#include "../../shared/runtime/latency_histogram.h"
#include "../../shared/search/index.h"
#include "../../shared/search/index_journal.h"
#include "../../shared/search/search.h"
#include "../../shared/util/transparent_string.h"
#include "../stream/stream_cdc.h"
#include "search_archive.h"
#include "search_embed.h"
#include "search_es.h"
#include "search_lua.h"
#include "search_schema.h"
#include "search_shards.h"

class search_instance;

namespace socketley::search
{

// An API error: Meilisearch's code, its message, the status and type its code carries.
struct api_error
{
    int status{400};
    std::string code, message;
    std::string json() const;
};
api_error api_fail(std::string code, std::string message);
// The bytes of every file under `dir`, its directories walked too.
uint64_t file_bytes_under(const std::string& dir);

// What an index of the API holds beside the library's index.
struct api_index
{
    std::string uid;
    int64_t created_ns{0}, updated_ns{0};
    // The index's partitions by number (one unless --shards made more), those this shard writes (k mod shards is its
    // own) and the others it reads, each following its writer's manifest; null for one not open.
    uint32_t partitions{1};
    std::vector<std::unique_ptr<index>> parts;
    std::vector<bool> writes;
    // The view of the one partition, or of the first open, for what every partition holds alike (settings, key).
    std::shared_ptr<const view> current() const;
    std::vector<std::shared_ptr<const view>> views() const;
    // The view of the partition a document of key `key` lives in.
    std::shared_ptr<const view> view_of_key(std::string_view key) const;
    uint64_t documents() const;
    // Bytes in memory, made again when a partition's view changed or 10 s passed: the worker's stats are pushed four
    // times a second, and a view's sum walks every key, word and stored string of every segment.
    size_t memory() const;
    mutable std::vector<const view*> m_memory_of;
    mutable size_t m_memory{0};
    mutable int64_t m_memory_ns{0};
    // With one shard: the batches not yet in a segment file, each answered once its record is synced (8.3.3).
    std::unique_ptr<index_journal> journal;
    // The last task whose journal record named it (a document edition), from the journal and, past a flush, from
    // <dir>/applied-task: a start finishes such a task it finds unfinished rather than running it again.
    uint64_t applied_task{0};
    // The tasks the journal's records name instead of holding their documents, by the generation that names them: each
    // keeps what it was sent, in memory and in tasks.log, until that generation is in a segment file.
    std::map<uint64_t, std::vector<uint64_t>> journal_tasks;
    int64_t last_write_ns{0};
    // The settings as Meilisearch renders them, and as the library reads them.
    std::string settings_json;
    // The experimental foreignKeys setting, kept as given.
    std::string foreign_keys{"[]"};
    // The x-socketley-tenantFilter setting: the filter an idp token's search is held to, {sub}, {username}, {email},
    // {groups} and {admin} put in; empty when idp tokens may not search the index.
    std::string tenant_filter;
};

struct api_key
{
    std::string uid, name, description;
    bool has_name{false}, has_description{false};
    std::vector<std::string> actions, indexes;
    std::string expires_at;   // as written back, empty for null
    int64_t expires_s{0};     // 0: never
    int64_t created_ns{0}, updated_ns{0};
};

struct task
{
    uint64_t uid{0};
    std::optional<uint64_t> batch;
    std::string index_uid;    // empty for a task of no index
    std::string type;
    std::string status{"enqueued"};
    std::optional<uint64_t> canceled_by;
    std::string details;      // a JSON object, or empty for none
    std::string error;        // a JSON error object, or empty for null
    int64_t enqueued_ns{0}, started_ns{0}, finished_ns{0};
    std::string custom_metadata;
    bool has_metadata{false};
    // The work, kept until it is done.
    std::vector<write_op> ops;
    std::optional<std::string> primary_key;
    std::string body;          // settings, index update, swaps, cancel/delete filters
    uint64_t received{0};
    // The runtime's own write of the vectors its embedders made: never listed, kept or told of.
    bool internal{false};
    // In a cluster (--nodes): proposed and not yet committed, so not run; and the log entry that carries it.
    bool held{false};
    uint64_t raft_index{0};
    // A document write's documents as the door read them, handed to its run so it does not read them again; never
    // kept on disk, and absent after a restart or past the runtime's bound, when the run reads the body.
    std::shared_ptr<std::vector<jvalue>> parsed;
    // A document edition's changes as its function made them off the loop, taken by the run that goes on with them.
    struct edited_docs
    {
        std::vector<write_op> ops;
        uint64_t edited{0}, deleted{0};
        std::string error;
        // Kept in <index>/edition.todo, where an index without a journal keeps them until every partition took them.
        bool saved{false};
    };
    // A deletion of tasks that had the journals naming some of them written to segment files first.
    bool released{false};
    std::shared_ptr<edited_docs> edition;
};

class search_run : public io_handler, public socketley::http::conn_hooks, public request_origin
{
public:
    search_run(search_instance& owner, event_loop& loop);
    ~search_run() override;

    bool start(std::string& why);
    void stop();
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool drained() const;
    size_t conn_count() const { return m_http.size(); }
    // A call of socketley.search: a request of the API made by a script, the operator's own code, so with the master
    // key's reach; answered on `ticket`, a write given "wait" once its task is done.
    void call(uint64_t ticket, std::string_view json);
    // A sibling shard's request (search::shard_marker).
    void shard_call(uint64_t ticket, std::string_view payload) { on_shard(ticket, payload); }
    std::string stats() const;

private:
    // ---- HTTP ----
    struct request
    {
        std::string method, path, query, body, content_type, authorization, origin, forwarded_for;
        std::vector<std::string> parts;   // the path split at '/'
        bool include_metadata{false};
        std::string acrh;                 // Access-Control-Request-Headers
        bool preflight{false};
        bool trusted{false};              // socketley.search's, which no key is asked of
        std::string accept;               // an ES client's media type, answered in kind
        std::string last_event_id;        // a task stream's resumption
        bool local{false};                // from this machine or the entrance, where Basic may go in the clear
        std::optional<std::string> typesense_key;   // X-TYPESENSE-API-KEY, where the request carried one
        uint8_t prefetched{0};            // an ES bulk: the rounds of reads the pool has made for its lines' documents
        // Emptied for the next request, its strings keeping their room; a body's room is let go past a megabyte.
        void reset()
        {
            for (std::string* s : {&method, &path, &query, &content_type, &authorization, &origin, &forwarded_for, &acrh,
                                   &accept, &last_event_id})
                s->clear();
            if (body.capacity() > (1u << 20))
                std::string().swap(body);
            body.clear();
            parts.clear();
            include_metadata = preflight = trusted = local = false;
            prefetched = 0;
            typesense_key.reset();
        }
    };
    // The request serve() reads into, kept so a request's strings are not made anew each time; m_request_held while a
    // serve is using it, so one begun inside another reads into its own.
    request m_request;
    bool m_request_held{false};
    struct response
    {
        int status{200};
        std::string body;
        std::string extra;
        // Answered later, on the connection being served (a search run on the query pool).
        bool deferred{false};
    };
    // A connection that keeps the coding its request's answer goes out in (Accept-Encoding), answered on it later.
    struct search_conn : socketley::http::server_conn
    {
        std::string_view coding;
        // The address a task stream on it is counted under: the client's, which behind the entrance is not the peer's.
        std::string stream_from;
        // A task stream's key's index patterns, where it is held to some: it is told of their tasks and of no other
        // index's.
        std::optional<std::vector<std::string>> stream_indexes;
    };
    std::shared_ptr<socketley::http::server_conn> make_conn() override;
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
    void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;
    // The answer, with the CORS lines --origins gives a browser's `origin` (none where it is empty).
    void answer(const std::shared_ptr<socketley::http::server_conn>& c, const response& r, std::string_view origin);
    response route(request& r);
    // The API `r` speaks: meilisearch, elasticsearch or typesense.
    static std::string_view api_of(const request& r, bool typesense_key);

    // ---- who asks ----
    struct who
    {
        bool master{false};
        const api_key* key{nullptr};
        bool search_only{false};          // a --keys key that is not admin
        // A tenant token's rules: index pattern -> filter JSON (empty for none).
        bool tenant{false};
        std::vector<std::pair<std::string, std::string>> rules;
        // An access token of --idp: it searches an index whose x-socketley-tenantFilter it is held to.
        bool idp{false};
        socketley::idp::session_verifier::who account;
        // A search with no key that holds: it reaches the indexes --schema makes public, and is told `refusal` at
        // any other.
        bool anyone{false};
        api_error refusal;
    };
    std::optional<api_error> authenticate(const request& r, const std::string& action, who& w);
    std::optional<api_error> authenticate_key(const request& r, const std::string& action, who& w);
    // Whether `authorization` bears a credential this runtime knows, whatever it may do: a key of --keys or of /keys,
    // a scoped Typesense key of one, a tenant or idp token, the cluster's key; `why` is the refusal of one that is not.
    bool credential_known(const std::string& authorization, api_error& why);
    // The Authorization an ES client sent as the bearer of its secret: Basic's password, ApiKey's key, or as it came.
    static std::string es_bearer(std::string_view authorization);
    // The key a Typesense client sent, in its header or its query string.
    static std::string ts_secret(const request& r, std::string_view header_key);
    // Asked when a request's head is whole and its body is not: false, and the refusal answered in the request's own
    // API, for a request that shows no credential this runtime knows, so nobody without one has a body held.
    bool admits_head(const std::shared_ptr<socketley::http::server_conn>& c, request& r, bool typesense_key,
                     std::string_view ts_key);
    std::optional<api_error> may_index(const who& w, const std::string& uid, bool search);
    // The `_acl` tokens an asker that is not the master key holds.
    static std::vector<std::string> acl_tokens_of(const who& w);
    // Whether an asker may see document `o` of `v`: the master key every one, any other one whose `_acl` it holds.
    static bool sees(const who& w, const view& v, ordinal o);
    bool reload_keys(std::string& why);
    const std::string& master_key() const;
    const std::string& key_of(const api_key& k) const;
    // Each /keys key's secret as derived from the master key, by its uid, and the master key they were derived from.
    mutable std::unordered_map<std::string, std::string> m_derived;
    mutable std::string m_derived_from;
    std::optional<api_error> tenant_token(std::string_view token, who& w);
    // The filter an idp token's search of `ix` is held to: its tenantFilter with the account put in.
    static std::string idp_filter(const api_index& ix, const who& w);
    // The filters every search by `w` of `ix` is held to, through whichever API it came: an idp token's tenantFilter
    // and a tenant token's rule for the index; false with `err` where it may not search the index.
    bool asker_filters(const who& w, const api_index& ix, std::vector<filter_node>& out, api_error& err) const;

    // ---- the API ----
    response r_indexes(request& r, who& w);
    response r_index(request& r, who& w, const std::string& uid);
    response r_documents(request& r, who& w, api_index* ix, const std::string& uid);
    response r_search(request& r, who& w, const std::string& uid);
    response r_multi_search(request& r, who& w);
    response r_facet_search(request& r, who& w, const std::string& uid);
    // /indexes/<i>/similar: the documents nearest to one by its own vector.
    response r_similar(request& r, who& w, const std::string& uid);
    response r_settings(request& r, who& w, const std::string& uid);
    // POST /export, checked as Meilisearch checks it and enqueued.
    response r_export(request& r);
    response r_tasks(request& r, who& w);
    response r_batches(request& r, who& w);
    response r_keys(request& r, who& w);
    // The chat workspaces (search_chats.cpp).
    response r_chats(request& r, who& w);
    // Dynamic search rules (search_rules.cpp): the routes, a rule as answers show it, the task that changes them.
    response r_rules(request& r, who& w);
    // /render-template (search_render.cpp).
    response r_render(request& r, who& w);
    std::string rule_json(const jvalue& rule) const;
    std::string apply_rules_task(const task& t);
    void load_rules();
    void save_rules();
    // The experimental features as last set, in <dir>/features.json, which Meilisearch keeps over a restart too.
    void load_features();
    void save_features();
    response r_stats(request& r, who& w, const std::string* uid);
    response enqueue(task t, int status = 202);
    std::string index_json(const api_index& ix) const;
    std::string task_json(const task& t) const;
    // socketley.search's calls waiting for a task to be done, by its uid; answered by task_done().
    std::unordered_map<uint64_t, std::vector<uint64_t>> m_task_waiters;
    void task_done(const task& t);
    std::string summary_json(const task& t) const;
    std::string key_json(const api_key& k) const;
    std::string stats_json(const api_index& ix, bool internal = false, bool human = false) const;
    // A search's parts: prepared on the loop (the query read, on_search, rights, filters), run (on the loop, or on the
    // query pool for a large index), and its answer made on the loop again (facets, on_results, the JSON).
    struct search_job
    {
        jvalue q, changed;
        bool scripted{false}, federated{false};
        std::string uid;
        search_request req;
        std::vector<std::string> tokens;   // req.acl_tokens points here, so a job does not move once prepared
        std::shared_ptr<const view> v;
        std::vector<std::shared_ptr<const view>> views;
        search_result res;
        search_error se;
        int64_t t0{0};
        bool ran{false};
        // A hybrid search whose embedder computes vectors and whose query has none: by words alone.
        bool words_only{false};
        // The actions of the dynamic search rules whose conditions this search meets, in their precedence, resolved
        // on the loop and applied where the search runs: documents pinned at a place, scores scaled (0 hides).
        struct rule_pin
        {
            std::string id;
            uint32_t position{0};
            std::optional<uint64_t> precedence;
            std::string rule;
        };
        struct rule_scale
        {
            std::optional<std::vector<std::string>> ids;
            std::optional<filter_node> filter;
            double weight{1};
            std::string rule;
        };
        std::vector<rule_pin> pins;
        std::vector<rule_scale> scales;
        std::string rule_outcomes;   // an inlineRule's condition outcomes as JSON
    };
    bool prepare_search(const jvalue& q, const who& w, const std::string& uid, bool federated, search_job& job,
                        api_error& err);
    bool finish_search(search_job& job, std::string& out, api_error& err);
    // The rules (and the query's inlineRule) whose conditions the search `q` of `uid` meets, their actions put in
    // `job`.
    bool resolve_rules(const jvalue& q, const std::string& uid, search_job& job, api_error& err);
    // A prepared search run, its rules' actions applied; it reads only the job, so it runs on the query pool too.
    static bool run_job(search_job& job);
    // `work`, which reads nothing of the runtime's own, on the query pool, then `done` on the loop, whose answer goes
    // to the client being served, counted under `api`; false where there is no pool or no client, and nothing ran.
    bool off_loop(const request& r, std::string_view api, std::function<void()> work, std::function<response()> done);
    // A handler whose searches go through one_search, given the request served or a copy of it, run on the loop with
    // each search only prepared, the searches of indexes with segments on disk then run on the query pool (8.3.6),
    // and the handler again with their results in the order asked -- or answered by its first run where none reads.
    response pooled(request& r, std::string_view api, const std::function<response(request&)>& handler);
    static response refused(const api_error& e);
    // The searches one request may carry (/multi-search, _msearch; Typesense's limit_multi_searches is its own 50).
    static constexpr size_t max_multi_searches = 100;
    static constexpr size_t ts_max_multi_searches = 50;
    // The bytes one page of GET /indexes/<i>/documents or /documents/fetch holds.
    static constexpr size_t browse_bytes = 64u << 20;
    // A handler that only reads, run with every read that misses the cache put off to the query pool and run again on
    // what is then in memory, up to three rounds (8.3.6: plan, fetch, evaluate), or answered by a first run that
    // missed none.
    response fetched(request& r, std::string_view api, const std::function<response(request&)>& handler, int round = 0);
    struct replay_state
    {
        bool collecting{false};
        std::vector<std::shared_ptr<search_job>> jobs;
        size_t next{0};
    };
    replay_state* m_replay{nullptr};
    bool one_search(const json::jvalue& q, const who& w, const std::string& uid, bool federated, std::string& out,
                    search_result& res, api_error& err, double weight = 1.0, size_t query_at = 0);

    // ---- Elasticsearch (search_es.cpp) ----
    struct es_sort_value
    {
        bool has{false}, is_number{false};
        double number{0};
        std::string text;
    };
    struct es_hit
    {
        std::string index;   // its index's uid: a scroll outlives the request, and may outlive the index

        std::shared_ptr<const view> v;
        ordinal o{0};
        double score{0};
        std::vector<es_sort_value> keys;
        // collapse: the hit's value of the collapsed field.
        std::optional<std::string> group;
    };
    struct es_result
    {
        std::vector<es_hit> hits;
        uint64_t total{0};
        size_t from{0}, size{10};
        double max_score{0};
        bool sorted_by_score{true};
        std::vector<es_sort> sorts;
        std::string aggregations;
        bool has_aggs{false};
        bool keep_all{false};   // every hit kept in order, for a scroll
        std::string collapse_field;
        // The fields each hit shows under `fields` (the request's fields and docvalue_fields), patterns with `*`.
        std::vector<std::string> fields_asked;
        std::string suggest;    // the inside of the answer's `suggest`, where one was asked
    };
    struct es_scroll_state
    {
        std::vector<es_hit> hits;
        size_t at{0}, size{10};
        json::jvalue body;
        std::map<std::string, std::string> params;
        uint64_t total{0};
        bool sorted_by_score{true};
        std::vector<es_sort> sorts;
        int64_t until_ms{0};
        // The SHA-256 of the credential that made it, the only one that reads or frees it.
        std::string owner;
    };
    struct es_pit
    {
        std::vector<std::pair<std::string, std::vector<std::shared_ptr<const view>>>> views;
        int64_t until_ms{0};
        std::string owner;
    };
    // ES's bounds on what searches may keep open: contexts each, their keep_alive, and the hits scrolls hold in all.
    static constexpr size_t es_max_contexts = 500;
    static constexpr int64_t es_max_keep_ms = 24 * 3600 * 1000;
    static constexpr size_t es_max_scroll_hits = 5'000'000;
    // The keep_alive `text` asks for, false with `err` set past es_max_keep_ms or where it does not read.
    static bool es_keep_alive(std::string_view text, int64_t& keep, es_error& err);
    struct source_filter_spec
    {
        bool none{false};
        std::vector<std::string> includes, excludes;
    };
    response route_es(request& r);
    response es_out(const request& r, int status, std::string body) const;
    response es_fail(const request& r, const es_error& e) const;
    // Answered once the tasks are done (a write with refresh, an index made), at once where they are.
    response es_wait(const request& r, std::vector<uint64_t> tasks, std::function<response()> make);
    // A refresh, flush or force-merge waiting for `waits`; a force-merge told wait_for_completion=false answers its
    // task at once, which GET /_tasks/<id> then reports done or running.
    response es_settle(const request& r, std::vector<uint64_t> waits, bool merge,
                       const std::map<std::string, std::string>& params);
    // Whether every one of `tasks` has ended.
    bool es_ended(const std::vector<uint64_t>& tasks) const;
    std::vector<uint64_t> es_pending(const std::string& uid) const;
    uint64_t es_write(const std::string& uid, std::string docs_json, size_t count, bool update, const who& w);
    uint64_t es_delete(const std::string& uid, const std::vector<std::string>& keys);
    bool es_exists(const std::string& uid, const std::string& key) const;
    // A document's version and sequence number as kept in it (`_es_v`, `_es_s`, hidden from its source).
    struct es_doc_state
    {
        bool exists{false};
        int64_t version{1};
        int64_t seq{0};
    };
    es_doc_state es_state(const std::string& uid, const std::string& key) const;
    // An ES write answered but not yet published: what es_state says of its key until its task is done, so a client
    // reads its own write (create twice, if_seq_no, GET by id) as ES's real time does.
    struct es_unpublished
    {
        es_doc_state st;
        uint64_t task{0};
    };
    void es_note(const std::string& uid, const std::string& key, const es_doc_state& st, uint64_t task);
    // The notes of a task that is done let go; the published view answers from now on.
    void es_published(uint64_t task);
    std::unordered_map<std::string, std::unordered_map<std::string, es_unpublished>> m_es_unpublished;
    std::unordered_map<uint64_t, std::vector<std::pair<std::string, std::string>>> m_es_task_keys;
    int64_t es_next_seq();
    void es_stamp(json::jvalue& doc, const std::string& key, int64_t version, int64_t seq);
    // A write's if_seq_no or external version that does not hold, as ES words the conflict; `version` the one the
    // write gives the document.
    std::optional<std::string> es_conflict(const es_doc_state& st, const std::string& id,
                                           const std::map<std::string, std::string>& params, const json::jvalue* meta,
                                           int64_t& version) const;
    std::vector<uint64_t> es_create_index(const std::string& uid, const json::jvalue* mappings,
                                          const json::jvalue* settings = nullptr);
    void es_auto_create(const std::string& uid, std::vector<uint64_t>& tasks);
    uint64_t es_delete_index(const std::string& uid);
    std::map<std::string, std::string> es_types(const api_index& ix) const;
    std::string es_mapping(const api_index& ix) const;
    std::string es_settings(const api_index& ix) const;
    // An index's analysis and mapping read into the switches its cutting comes to; the reason where one cannot be.
    std::string es_check_analysis(const json::jvalue* settings, const json::jvalue* mappings, es_cutting* out = nullptr) const;
    std::vector<api_index*> es_targets(std::string_view names, es_error& err, bool must_exist);
    // An index as a search of it reads it, taken on the loop so the search itself may run on the query pool.
    struct es_target
    {
        std::string uid;
        std::vector<std::shared_ptr<const view>> views;
        std::map<std::string, std::string> types;
        bool on_disk{false};   // a segment of it is read from its file
        // The `_acl` tokens of an asker that is not the master key, which a search of it is held to; none for the
        // master.
        std::optional<std::vector<std::string>> tokens;
        // The filters of an idp or tenant token the search is held to, and why it may not search at all.
        std::vector<filter_node> filters;
        std::string refusal;
    };
    // What an asker may find of `v`: what its `_acl` tokens open held to its filters, every live document for the
    // master.
    static bitmap es_seen(const es_target& t, const view& v);
    // `targets` as searched now, or by a point in time's views where `pit` holds them.
    std::vector<es_target> es_snapshot(const std::vector<api_index*>& targets,
                                       const std::vector<std::pair<api_index*, std::vector<std::shared_ptr<const view>>>>* pit = nullptr,
                                       const who* asker = nullptr) const;
    // The documents of a result's page read once, off the loop, so making the answer finds them in the cache.
    void es_warm(const es_result& res) const;
    // Reads nothing of the runtime's own but `targets`: it may run off the loop.
    bool es_search(const std::vector<es_target>& targets, const json::jvalue& body,
                   const std::map<std::string, std::string>& params, es_result& out, es_error& err) const;
    std::string es_hit_json(const es_hit& h, const source_filter_spec& sf, const es_result& res,
                            const json::jvalue* highlight, const std::vector<std::string>& words) const;
    std::string es_result_json(const es_result& res, const json::jvalue& body,
                               const std::map<std::string, std::string>& params, int64_t took_ms,
                               const std::string& extra_head);
    response es_document(request& r, who& w, const request& authed, const std::string& uid,
                         const std::map<std::string, std::string>& params);
    response es_bulk(request& r, who& w, const request& authed, const std::string& default_index,
                     const std::map<std::string, std::string>& params);
    response es_msearch(request& r, who& w, const request& authed, const std::string& names,
                        const std::map<std::string, std::string>& params);
    // A scroll read on or freed by `owner`, the hash of the credential that asks.
    response es_scroll(request& r, const std::map<std::string, std::string>& params, const std::string& owner);
    void es_expire();
    // --keep: indexes named by a day past it are deleted.
    void retire_day_indexes();
    void load_es_meta();
    void save_es_meta();

    // ---- Typesense (search_typesense.cpp) ----
    response route_typesense(request& r, std::string_view header_key);
    std::string ts_search(const std::string& uid, std::map<std::string, std::string> sp, const who& w,
                          const json::jvalue& embedded, int& status,
                          std::vector<std::pair<double, std::string>>* union_hits, uint64_t* union_found);
    std::string ts_schema(const api_index& ix) const;
    json::jvalue ts_meta(const api_index& ix) const;
    // The collection's settings made from its schema (searched fields, separators, synonyms), as a task.
    uint64_t ts_settings(const std::string& uid, const json::jvalue& meta);
    std::string ts_collection(std::string_view name) const;
    bool ts_document(const json::jvalue& meta, json::jvalue& doc, bool whole, std::string& why) const;
    void load_ts_meta();
    void save_ts_meta();
    std::map<std::string, std::string> m_ts_aliases;
    // Typesense 30's synonym and curation sets by name, each its items (objects with an `id`), which collections name.
    std::map<std::string, json::jvalue> m_ts_synonym_sets, m_ts_curation_sets;
    std::map<std::string, uint64_t> m_ts_key_ids;   // a key's uid -> the number Typesense calls it by
    uint64_t m_ts_next_key{1};
    uint64_t m_ts_next_doc{1};

    // ---- task events as Server-Sent Events (GET /tasks/events) ----
    // Each task that ends, numbered in the order they end; the last ones kept so a stream that broke resumes.
    struct task_event
    {
        uint64_t seq;
        std::string name, json;
    };
    std::deque<task_event> m_task_events;
    uint64_t m_task_event_seq{0};
    std::vector<std::weak_ptr<socketley::http::server_conn>> m_task_streams;
    // Opens a stream on `c` (the request already checked), replaying what came after Last-Event-ID.
    void open_task_stream(const std::shared_ptr<socketley::http::server_conn>& c, const request& r, const who& w);
    // Whether a stream held to `patterns` is told of the task event `json`, as GET /tasks would list its task.
    static bool stream_takes(const std::optional<std::vector<std::string>>& patterns, const std::string& json,
                             std::optional<std::string>& index);
    void tell_task_streams(const task& t);
    // An event written to this shard's streams and kept for their resumption, under shard 0's number.
    void take_task_event(uint64_t seq, std::string name, std::string json);
    void ping_task_streams();

    // ---- replication (search_replicate.cpp): a copy following another search runtime (--replicate) ----
    // The source's side: each stream at /~replicate is sent the writes that succeeded, in task order, once every task
    // before them has ended; one that is behind what the tasks still hold is sent a copy of every index first.
    struct replica_stream
    {
        std::weak_ptr<socketley::http::server_conn> conn;
        uint64_t sent{0};
        bool copying{false};
        uint64_t synced{0};
        // A cluster node installing a snapshot: the task the snapshot names, sent as `synced` once the tasks up to it
        // are; 0 for a replica, which follows on.
        uint64_t until{0};
        // The indexes a copy still sends, each as it stood when the copy opened: its head and its partitions' views.
        struct held
        {
            std::string uid, head;
            std::vector<std::shared_ptr<const view>> views;
        };
        std::vector<held> left;
        // What of meta_json() it was last sent, by m_meta_seq.
        uint64_t meta{0};
        std::string uid;
        std::vector<std::shared_ptr<const view>> views;
        std::vector<std::pair<uint32_t, uint32_t>> docs;
        size_t at{0};
        // A page of documents being read on the query pool, and the one read, to send next.
        uint64_t id{0};
        bool reading{false};
        std::string ready;
        // The live values of every index, owed once the stream has caught up, and the events of them still to send.
        bool live_owed{true};
        std::vector<std::string> live_left;
    };
    std::vector<replica_stream> m_replica_streams;
    uint64_t m_replica_next{0};
    uint64_t m_replica_mark{0};    // every task up to it has ended
    uint64_t m_replica_floor{0};   // the last task deleted from the list; a replica before it is sent a copy
    std::string m_replica_id;      // this runtime's replication id, kept in <dir>/replication-id
    void open_replica_stream(const std::shared_ptr<socketley::http::server_conn>& c, const request& r, bool node);
    void feed_replicas();
    void mark_replicas();
    bool feed_replica(replica_stream& s, socketley::http::server_conn& c);
    // Every index's live values as `live` events, the last to send first.
    std::vector<std::string> live_events() const;
    // A replica sets live values once every task it took before them is done, as their documents come by task.
    void live_after_tasks(const std::string& uid, std::vector<live_change> changes);
    void ping_replicas();
    static bool replicated_type(const task& t);
    // The replica's side: a thread following the source's stream, handing its events to the loop.
    struct replica_in
    {
        std::string name;
        uint64_t id{0};
        std::string data;
    };
    std::thread m_replica;
    std::atomic<bool> m_replica_stop{false};
    mutable std::mutex m_replica_mu;
    std::deque<replica_in> m_replica_inbox;
    std::string m_replica_state;
    std::string m_replica_url;
    std::string m_replica_source;  // the source's replication id the copy is of
    std::atomic<uint64_t> m_replica_seq{0};
    uint64_t m_replicated{0}, m_replica_resets{0};
    void start_replica();
    void stop_replica();
    // `secret` the key itself where it is not read from `key_path` (a cluster node copying its leader).
    void replica_main(std::string url, std::string key_path, std::string secret = {}, uint64_t until = 0);
    void take_replicated();
    void save_replica_seq();
    // The positions a replica took under --fsync interval and never, each with its source and the last task of this
    // runtime it made, held until those tasks have ended and the journals' sync after them is in (the tick's
    // save_replica_seq_synced or save_replica_seq_at_stop), so the position kept is never ahead of the disk.
    struct replica_due
    {
        std::string source;
        uint64_t seq{0}, upto{0};
    };
    std::deque<replica_due> m_replica_due;
    replica_due m_replica_ready;           // the furthest of them whose tasks have all ended
    uint64_t m_replica_ended{0};           // every task of this runtime up to it ended
    uint64_t m_replica_saved{0};           // the position last given to the disk
    bool replica_ready();
    // The task every task up to which has ended (m_replica_ended, moved on).
    uint64_t tasks_ended();
    void write_replica_seq(const std::string& source, uint64_t seq, bool now);
    void save_replica_seq_synced();
    void save_replica_seq_at_stop();
    bool replica() const;
    // What no task carries -- the dynamic search rules, the experimental features, ES aliases and templates, Typesense
    // aliases and sets -- as one JSON object (the rules left out for a cluster, where they are tasks of the log), taken
    // whole by a replica or a cluster's node, and told to both whenever one of them is saved.
    uint64_t m_meta_seq{1};
    bool m_meta_taking{false};
    std::string meta_json(bool rules) const;
    void take_meta(std::string_view text);
    void meta_changed();
    // Live values set on the source, sent on to its replicas as they are set.
    void tell_replicas_live(const std::string& uid, const std::vector<live_change>& changes);
    // A write a replica refuses: 403 naming where to make it; nullopt for a read.
    std::optional<response> replica_refusal(const request& r, bool typesense);

    // ---- a cluster (search_nodes.cpp, --nodes): the write tasks a Raft log every node holds and runs once committed
    // ----
    struct cluster_peer
    {
        std::string name, url;
        socketley::raft::node_id id{0};
        std::unique_ptr<socketley::http_peer> peer;
        std::deque<std::string> out;
        bool sending{false};
    };
    struct cluster_state
    {
        std::string self, key;
        socketley::raft::node_id id{0};
        std::vector<cluster_peer> peers;
        std::unique_ptr<socketley::raft::node> node;
        socketley::raft::storage::wal wal;
        socketley::raft::ready pending;
        socketley::raft::index_t applied{0};
        uint64_t applied_uid{0};
        // The term whose leader's uids are past every entry it took over (leader_next_uid), zero for none yet.
        socketley::raft::term_t uids_term{0};
        socketley::raft::soft_state soft;
        // A proposal not yet committed, by its index: its task and the term it was proposed in.
        struct proposed
        {
            uint64_t uid{0};
            socketley::raft::term_t term{0};
        };
        std::map<socketley::raft::index_t, proposed> held;
        io_request tick_req{};
        __kernel_timespec tick_ts{};
        bool tick_armed{false};
        // Under --fsync interval and never: positions (applied, applied_uid) not yet written to raft-applied.
        std::deque<std::pair<uint64_t, uint64_t>> applied_due;
        uint64_t sent{0}, dropped{0}, received{0}, lost{0};
        // Compaction: where the last snapshot stands.
        socketley::raft::index_t snap_index{0};
        uint64_t snapshots{0};
        // A snapshot being installed: the indexes copied from the leader, the entries after it held until the copy
        // is in and its tasks have run.
        bool restoring{false}, restore_idle_wait{false};
        uint64_t restore_uid{0};
        // The last task the snapshot holds; whether the leader sent a copy of every index (a node with nothing applied,
        // or behind a task the leader deleted) rather than the tasks after this node's last one alone.
        uint64_t restore_upto{0};
        bool restore_copy{false};
        // A snapshot taken and not installed -- in the Raft log of a run that ended before its copy was in, or come
        // while no leader was known -- installed once one is, the entries after it waiting till then.
        std::optional<socketley::raft::snapshot> restore_pending;
        std::vector<socketley::raft::entry> held_back;
        uint64_t restores{0}, restore_copies{0}, restore_tasks{0};
        // This restore's: the task it asked from, and the writes it took (each one's log line says which way it came).
        uint64_t restore_since{0}, restore_taken{0};
        // The nodes file as last read, and what it asks the membership to be.
        int64_t nodes_mtime{0};
        std::vector<socketley::raft::node_id> wanted;
        uint32_t ticks{0};
    };
    std::unique_ptr<cluster_state> m_cluster;
    uint32_t m_cluster_wal_token{0};
    std::map<std::string, std::string> m_schema_led;   // the --schema lines this node made as the cluster's leader
    bool setup_cluster(std::string& why);
    void stop_cluster();
    bool cluster_follower() const;
    std::string cluster_leader_url() const;
    void cluster_pump();
    void cluster_after_persist(bool ok);
    void cluster_apply(const socketley::raft::ready& r);
    void cluster_send(const socketley::raft::message& m);
    void cluster_flush(cluster_peer& p);
    response cluster_receive(const request& r);
    void cluster_tick();
    bool cluster_propose(task& t);
    // The proposals whose entry is no longer this node's to commit failed.
    void cluster_drop_lost();
    bool m_cluster_local{false};
    std::string keys_json() const;   // tasks enqueued for this node alone (a snapshot's copy), not proposed
    void cluster_apply_entry(const socketley::raft::entry& e);
    void save_raft_applied();
    void write_raft_applied(uint64_t applied, uint64_t applied_uid, bool now);
    // The furthest position due whose tasks have all ended, taken out of the due ones; false where there is none.
    bool raft_applied_ready(std::pair<uint64_t, uint64_t>& at);
    void save_raft_applied_synced();
    void save_raft_applied_at_stop();
    void cluster_take(task&& t);
    void cluster_restore(const socketley::raft::snapshot& snap);
    void cluster_restored();
    void cluster_compact();
    void cluster_membership();
    void cluster_keys_changed();

    // ---- the archive (search_tiers.cpp): each index's files copied to --archive once it is quiet; with --keep an old
    // day index is kept there alone and read back when a request names it; --scrub reads every segment file back ----
    std::unique_ptr<archive_bucket> m_bucket;
    struct archived_part
    {
        uint64_t generation{0};
        std::vector<std::string> files;   // what the copy of this generation holds, its MANIFEST last
    };
    std::map<std::string, archived_part> m_archived;   // by "<uid>/<partition>"
    std::set<std::string> m_in_bucket;                 // "<uid>/<partition>/<file>" put already
    struct frozen_index
    {
        uint32_t partitions{1};
        int64_t created_ns{0};
    };
    std::map<std::string, frozen_index> m_frozen;
    std::map<std::string, int64_t> m_restored;   // an index read back, when; --keep leaves it a day
    std::set<std::string> m_freeze_wanted;
    std::string m_archiving, m_restoring;
    bool m_archive_said{false};
    uint64_t m_frozen_count{0}, m_restored_count{0};
    void setup_archive();
    void archive_tick();

    // ---- export to a remote Meilisearch (search_export.cpp) ----
    struct export_job;
    std::shared_ptr<export_job> m_export, m_export_old;
    // The export task `t` run, `done` told its details or its error.
    void run_export(task& t, std::function<void(std::string details, std::string error)> done);
    void export_send(std::string method, std::string path, std::string body, std::string type,
                     std::function<void(const http_answer&)> then);
    void export_flush();
    void export_tick();
    void export_end(std::string details, std::string error);
    void export_stop();
    void export_index();
    void export_settings();
    void export_documents_found();
    void export_documents();
    void archive_part(const std::string& uid, uint32_t k);
    bool archived_whole(const api_index& ix) const;
    bool freeze(const std::string& uid);
    std::optional<response> frozen_answer(const request& r, bool typesense);
    void restore(const std::string& uid);
    void save_archived();
    void load_archived();
    struct scrub_file
    {
        std::string path, archive_key;
    };
    std::deque<scrub_file> m_scrub_left;
    int64_t m_scrub_next_ns{0};
    bool m_scrubbing{false};
    std::set<std::string> m_scrub_said;
    uint64_t m_scrubbed{0}, m_scrub_errors{0}, m_scrub_repaired{0};
    void scrub_tick();

    // ---- sources (search_sources.cpp): an index following a db collection (--schema source=db://) ----
    struct db_source
    {
        std::string runtime, collection;
        // A sql runtime's table (source=sql://): its reader instead of `reader`, where the index stands kept as
        // (applied, applied_skip).
        std::string table;
        std::unique_ptr<socketley::stream::sql_cdc_reader> sql;
        uint32_t applied_skip{0};
        // The index it fills, and whom it asks: the runtime, or one shard of it (`<runtime>#<shard>`) where each shard
        // keeps its own (source=storage://), whose documents' ids begin with the shard and a '-'.
        std::string index_uid, target;
        uint32_t shard{0};
        bool sharded{false};
        // The line has live fields: the first call after a start or a failed one asks the source for every live value
        // first ("live":true), and the index's searches wait for that (live_wait) at most live_wait_ms.
        bool live{false}, live_asking{false}, live_synced{false};
        // The change number the source's live snapshot stood at: its history's live events up to it are passed over.
        uint64_t live_at{0};
        int64_t created_ms{0};
        std::unique_ptr<socketley::stream::cdc_reader> reader;
        bool asking{false};
        int64_t ask_at_ms{0};
        std::string after;
        uint64_t at{0};
        std::vector<socketley::stream::db_change> pending;
        // During a copy (a reset), the keys it brought, so what it did not bring is deleted at its end.
        bool copying{false};
        std::set<std::string> seen;
        uint64_t applied{0};   // the change number the index holds, saved once its tasks are done
        std::string state{"starting"};
        uint64_t changes{0};
    };
    void on_request_reply(uint64_t cookie, request_status st, std::string_view reply) override;
    std::string_view request_from() const override;
    void pump_sources();
    void ask_source(const std::string& uid, db_source& s);
    void took_source(const std::string& uid, request_status st, std::string_view reply);
    void took_sql_source(const std::string& uid, db_source& s, std::string_view reply);
    void apply_source(const std::string& uid, db_source& s);
    // Keyed by the index, and `<index>#<shard>` for a shard after the first.
    std::map<std::string, db_source> m_sources;
    // Searches of an index whose source's live values have not come yet, each run again once they have.
    static constexpr int64_t live_wait_ms = 3000;
    // The finished tasks kept before the oldest are forgotten, and how many are left after.
    static constexpr size_t max_tasks = 100000;
    static constexpr size_t tasks_after_trim = 90000;
    // The bodies finished tasks hold before tasks.log is rewritten, and what the newest keep of them after.
    static constexpr uint64_t held_bodies_limit = 64u << 20;
    static constexpr uint64_t kept_bodies_bytes = 32u << 20;
    std::map<std::string, std::vector<std::function<void()>>> m_live_waiters;
    bool m_live_retry{false};
    // Whether a search of `uid` waits for its source's live values; true when `r` was put off until they come.
    bool live_wait(const request& r, const std::string& uid);
    void live_came(const std::string& uid);
    // How many shards a sharded source's runtime has, as its shard 0 says; one until it has.
    std::map<std::string, uint32_t> m_source_shards;
    // A storage's or mail runtime's rights over an index that follows it (source=storage://, mail://, 8.4.3), for an
    // --idp account searching /indexes/<uid>/search alone: the tokens the source gives it (b:<storage>/<bucket> each
    // bucket it lists, m:<mail>/<user> its mailbox, f:<mail>/<owner>/<folder> each folder shared to it) and whether it
    // may read each key a hit holds, each asked of the source and kept 5 seconds.
    struct storage_check
    {
        bool on{false};
        std::string storage, username;
        // The keys a hit held that no verdict was kept for, left out of this answer and asked about for the next.
        std::vector<std::pair<std::string, std::string>> unchecked;   // bucket, key
    };
    storage_check m_storage_check;
    struct kept_rights
    {
        std::vector<std::string> tokens;
        int64_t until_ms{0};
    };
    std::map<std::string, kept_rights> m_storage_rights;   // "<storage>\n<username>"
    std::map<std::string, std::pair<bool, int64_t>> m_storage_verdicts;   // "<storage>\n<username>\n<bucket>\n<key>"
    std::map<uint64_t, std::function<void(request_status, std::string_view)>> m_storage_asks;
    // The rounds an answer has been run again for the storage: at most two, the tokens and then the hits' verdicts.
    int m_storage_rounds{0};
    // Live values set on this shard's copy of every partition of `uid`, and from shard 0 on every other shard's too,
    // as each answers searches from its own copies; how many changes this shard found its document for.
    size_t live_everywhere(const std::string& uid, const std::vector<live_change>& changes);
    size_t apply_live(const std::string& uid, const std::vector<live_change>& changes);
    // The storage or mail line of `uid`, null for an index that follows neither.
    const schema_line* storage_line(const std::string& uid) const;
    // Asks the storage for what an answer to `r` lacks -- the asker's tokens, or the verdicts of the keys the last run
    // left unchecked -- and runs `r` again once it came; true when the answer waits for that.
    bool storage_wait(const request& r, const std::string& uid, bool verdicts);
    // The asker's b: tokens for `uid`, as kept; none where they are not.
    void storage_tokens(const std::string& uid, std::vector<std::string>& tokens) const;
    // Whether the hit `doc` (its text) of `uid` stays in the answer: only with a kept verdict that it may be read.
    bool storage_keeps(const std::string& uid, std::string_view doc);
    std::map<uint64_t, std::string> m_source_asks;
    // An index following a stream topic (source=stream://, search_sources.cpp): each partition read from where the
    // index stands, a page at a time, the next asked once the page's tasks are done, where it stands then saved.
    struct stream_source
    {
        std::string runtime, topic;
        uint32_t partitions{0};
        std::map<uint32_t, int64_t> next;   // the offset each partition is read from
        std::set<uint32_t> busy;            // a page asked for or not yet indexed
        bool showing{false};
        int64_t ask_at_ms{0};
        std::string state{"starting"};
        uint64_t records{0};
    };
    std::map<std::string, stream_source> m_stream_sources;
    std::map<uint64_t, std::pair<std::string, int64_t>> m_stream_asks;   // cookie -> index, partition (-1: its count)
    void pump_stream_sources();
    void took_stream(const std::string& uid, int64_t part, request_status st, std::string_view reply);
    void save_stream_offsets(const std::string& uid);
    uint64_t m_next_cookie{1};

    // ---- embedders that compute vectors (search_vectors.cpp) ----
    // One embedder of an index: what its setting says, the documents asked for and those given up on.
    struct embed_state
    {
        std::string setting;            // the embedder's JSON, which a change to starts it over
        embedder_config c;
        // Per partition, the documents asked for and those the service refused one at a time.
        std::vector<bitmap> out, given_up;
        size_t flying{0};
        // After a batch the service refused, this many documents are sent one at a time, so one it cannot take is
        // told from the rest.
        size_t one_by_one{0};
        std::chrono::steady_clock::time_point quiet_until{};
        uint64_t made{0}, failed{0};
        std::string last_error;
    };
    struct vector_write
    {
        std::string key, embedder, tag;
        std::vector<float> v;
        uint32_t part{0};
        ordinal o{0};
    };
    // Every index's documents that lack a vector of a computing embedder, sent to it a batch at a time.
    void pump_embeddings();
    void pump_index(const std::string& uid, api_index& ix);
    // The vectors that came back written as the runtime's own task, before the next of the clients'; false with none.
    bool run_vector_writes();
    // Per partition, the documents that hold a vector of `embedder`.
    std::vector<bitmap> with_vectors_of(const api_index& ix, const std::string& embedder) const;
    // An index's vectors, documents with one, and per computing embedder the documents still waiting for theirs.
    void embedding_counts(const api_index& ix, uint64_t& vectors, uint64_t& docs,
                          std::map<std::string, uint64_t>& pending) const;
    // Searches whose embedder computes vectors get their query's from the cache, else ask for them and run `r` again
    // once they came or the deadline passed: true where the answer was deferred so.
    bool embed_queries(const request& r, std::vector<std::pair<std::string, jvalue*>> queries);

    // ---- tasks ----
    void schedule();
    void run_batch(std::vector<task*> batch);
    void finish(task& t, std::string details, std::string error);
    void finish_batch(std::vector<task*>& batch);
    void persist_task(const task& t);
    // Under --fsync always the answer to a request that enqueued a task goes out once the task's line is on the disk,
    // so no uid a client was told is given out again after a crash: true when `out` was put off until then.
    bool m_line_wait{false};
    // With shards the answer to a change of the keys goes once keys.json holds it, which the other shards read for a key
    // they lack: one answered before the file is written is refused there (403) for a moment.
    bool m_keys_wait{false};
    // In a cluster the answer to a request that proposed a task goes out once a majority holds its entry, and a
    // proposal lost with its leader is answered 503: no uid a client was told is given out again by the next leader.
    std::vector<uint64_t> m_commit_wait;
    const socketley::http::server_conn* m_commit_conn{nullptr};
    std::map<uint64_t, std::vector<std::function<void(bool lost)>>> m_commit_hooks;
    void commit_ended(uint64_t uid, bool lost);
    response leader_lost(std::string_view api) const;
    bool answer_after_line(const std::shared_ptr<socketley::http::server_conn>& c, const response& out,
                           const std::string& origin, std::string_view api = "meilisearch");
    // A task's line of tasks.log as it stands, with what it sent while it is still to run or, by `with_work`, for a
    // finished one a journal names.
    std::string task_line(const task& t, bool with_work = false) const;
    // The tasks some index's journal names, which keep what they were sent whatever else lets it go.
    std::unordered_set<uint64_t> journal_held() const;
    // The task a journal's record names: among the tasks, or among those a start has read and not yet settled.
    const task* journal_task(uint64_t uid) const;
    // The changes a journal's record of tasks stands for, made from what each was sent as its run made them; false
    // with the task that is missing or holds no documents.
    bool ops_of_tasks(const std::vector<uint64_t>& uids, std::vector<write_op>& ops, uint64_t& missing) const;
    // Each index of `owed` written to a segment file, one after the other, then the tasks run on.
    void release_journals(std::vector<std::string> owed);
    // A rewrite of tasks.log kept what journals name: they are flushed when no batch runs, then the log is written
    // again.
    bool m_release_wanted{false}, m_compact_after_release{false};
    // tasks.log read into m_read_tasks, before the indexes open: a journal's records may name its tasks.
    void read_tasks();
    std::map<uint64_t, std::unique_ptr<task>> m_read_tasks;
    bool m_tasks_read{false};
    // tasks.log rewritten as the tasks stand, the bodies of finished writes let go but for the newest `keep`, which
    // a replica may still be sent; one behind them is sent a copy; `then` runs once the new file is in place.
    void compact_tasks(size_t keep, std::function<void()> then = {});
    // Finished tasks forgotten as a taskDeletion forgets them, and past max_tasks the oldest of them.
    void drop_tasks(const std::vector<uint64_t>& gone);
    void trim_tasks();
    // Where the first unfinished task stands in m_tasks, so each look for open tasks starts there, reset wherever the
    // list changes but at its end.
    size_t open_from() const;
    void tasks_moved() const { m_open_from = 0; }
    mutable size_t m_open_from{0};
    void load_tasks();
    // The swap task swap.todo names, which a start ended where a crash left it; the tasks a start found done and
    // finishes without running; whether indexes.json is written again once the start is through.
    uint64_t m_swap_done{0};
    std::vector<uint64_t> m_start_finished;
    bool m_start_dirty{false};
    void save_meta();
    void save_keys();
    // The newest keys.json not yet written, and whether a job on the lane is writing: one job writes until none is
    // newer.
    struct keys_write
    {
        std::mutex mu;
        std::optional<std::string> next;
        bool running{false};
    };
    std::shared_ptr<keys_write> m_keys_write{std::make_shared<keys_write>()};
    // The keys made through /keys as keys.json holds them; false where there is no such file yet.
    bool load_api_keys();
    int64_t m_keys_json_mtime{-1}, m_keys_json_checked{-1};
    // The keys as `keys` (keys.json's text) holds them.
    void take_api_keys(std::string_view keys);
    api_index* find_index(const std::string& uid);
    const api_index* find_index(const std::string& uid) const
    {
        const auto it = m_indexes.find(uid);
        return it == m_indexes.end() ? nullptr : it->second.get();
    }
    api_index* make_index(const std::string& uid, std::optional<std::string> pk, std::string& why);
    // The partitions of `a` opened where they are on disk: written where this shard writes them (made there with
    // `pk` where `create`), read where another does; false with `why` where one could not be read.
    bool open_parts(api_index& a, std::optional<std::string> pk, bool create, std::string& why);
    // The settings every partition takes, from what the first open one keeps.
    void take_settings(api_index& a);
    // The index's journal opened and what it holds replayed into RAM segments (one shard, one partition only).
    bool attach_journal(api_index& a, std::string& why);
    // The index's RAM segments written as one segment file once past the bounds (or `now`), the journal moved on;
    // `then` after, on the loop.
    void flush_index(const std::string& uid, bool now, std::function<void()> then);
    uint32_t m_shard{0}, m_nshards{1};

    // ---- shards (search_parts.cpp) ----
    // The siblings, reached by name#index; null with one shard.
    std::unique_ptr<socketley::ipc::channel_transport> m_peers;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    using applied_fn = std::function<void(std::string code, std::string error, uint64_t deleted)>;
    using batch_fail = std::function<void(std::vector<task*>, const api_error&)>;
    using batch_done = std::function<void(std::vector<task*>&)>;
    // A sibling's request: a share of a task, a refresh, or a request for shard 0 to answer.
    void on_shard(uint64_t ticket, std::string_view payload);
    void on_apply(uint64_t ticket, std::string_view payload);
    // Ops applied to partition `k`, which this shard writes: staged, built on the lane, published, merged where due.
    void apply_part(const std::string& uid, uint32_t k, std::vector<write_op> ops, std::optional<std::string> pk,
                    bool force_pk, std::shared_ptr<const index_settings> settings,
                    std::optional<std::string> settings_text, applied_fn done);
    // Partition `k`'s smallest neighbours merged on the merge lane where it holds more segments than its bound, the
    // manifest written behind it on the lane and the next merge after, one at a time a partition.
    void merge_later(const std::string& uid, uint32_t k, index* lib);
    // A merge counted in the stats, with the bytes it wrote.
    void count_merge(const std::string& dir, uint64_t seg_id);
    // The same for several partitions, one after the other.
    void apply_parts(const std::string& uid, std::vector<uint32_t> ks, std::vector<std::vector<write_op>> ops,
                     std::optional<std::string> pk, bool force_pk, std::shared_ptr<const index_settings> settings,
                     std::optional<std::string> settings_text, applied_fn done);
    // Shard 0's task over every partition of an index: the key settled, each partition's share given to the shard
    // that writes it, the tasks answered once all took theirs and every shard read them again.
    void run_partitioned(std::vector<task*> batch, std::vector<write_op> ops, std::optional<std::string> pk_hint,
                         bool force_pk, std::shared_ptr<const index_settings> settings,
                         std::optional<std::string> settings_text, std::string filter_text, batch_fail fail_all,
                         batch_done done_all);
    // Each partition of `uid` (P of them) given its share of `ops`, here or on the shard that writes it; `done` once
    // all answered, with the first fault.
    void distribute(const std::string& uid, uint32_t P, std::vector<write_op> ops, std::optional<std::string> pk,
                    bool force_pk, std::shared_ptr<const index_settings> settings,
                    std::optional<std::string> settings_text, std::string filter_text, applied_fn done);
    // An index made again in another number of partitions (`socketley search-repartition`): built beside it from
    // its documents, put in its place, and opened anew by every shard.
    void repartition(std::vector<task*> batch, batch_fail fail_all, batch_done done_all);
    // The indexes a refresh tells every shard to open anew.
    std::set<std::string, std::less<>> m_reopen;
    part_refresh refresh_of(const std::string& uid) const;
    void take_refresh(const part_refresh& r);
    // Every shard, this one first, reads the index again and takes what it now is; `then` once all have.
    void refresh_everywhere(const std::string& uid, std::function<void()> then);
    // A request this shard does not answer, handed to shard 0 and its answer sent back on `c`.
    void forward_to_leader(const std::shared_ptr<socketley::http::server_conn>& c, const request& r,
                           const std::string& from);
    // Whether a request is answered by the shard that took it: a search; every other is shard 0's.
    static bool answered_here(const request& r);
    // A path's segments, each decoded.
    static std::vector<std::string> path_parts(const std::string& path);
    std::string index_dir(const std::string& uid) const;
    // Where partition `k` of an index of `partitions` is kept: the index's directory itself when there is one.
    std::string part_dir(const std::string& uid, uint32_t k, uint32_t partitions) const;
    // The bytes every index takes on disk, which --max-bytes bounds.
    uint64_t disk_bytes() const;
    std::map<std::string, std::pair<int64_t, uint64_t>> m_index_disk;   // an index's bytes, and the second they were read
    mutable int64_t m_disk_at{-1};
    mutable uint64_t m_disk_sum{0};
    // `event` about index `uid`, its fields `detail` (a JSON object's members, or empty), told to every target of
    // --notify-targets.
    void notify_event(std::string_view event, const std::string& uid, std::string_view detail);

    search_instance& m_owner;
    event_loop& m_loop;
    socketley::file_io m_io;
    socketley::http::conn_server m_http;
    // The threads a batch's documents are cut on while the lane builds its segment, which only the lane hands work;
    // made at the start, and above the lane so they outlive it.
    std::unique_ptr<socketley::parallel_batch> m_cut_lanes;
    // The lane that writes: segments, manifests, the task log; one thread, so writes stay in order.
    socketley::hash_pool m_lane{1};
    // The merges of partitions written without a journal, beside the lane, so a share's answer never waits for one.
    socketley::hash_pool m_merge_lane{1};
    std::unordered_set<const index*> m_merging;
    // The lane of tasks.log and of what is written behind its lines (a replica's place, a node's place in the log): one
    // thread of its own, so a line and the answer that waits for it never stand behind a segment being built.
    socketley::hash_pool m_log_lane{1};
    // The searches of large indexes, run off the loop (SOCKETLEY_SEARCH_THREADS); null where there are none.
    std::unique_ptr<socketley::hash_pool> m_query_pool;
    uint32_t m_query_next{0};
    // The connection serve() is answering now, which a deferred answer goes back to; null for a script's call.
    std::shared_ptr<socketley::http::server_conn> m_serving;
    // A search's answer from its result: the cutoff header, metadata, performance details, the closing brace.
    response search_answer(const jvalue& q, const std::string& uid, bool include_metadata, const search_result& res,
                           std::string body, int64_t t0);
    std::string m_dir;
    // Where the operator puts the dictionaries x-socketley-segmentation names.
    std::string dictionaries_dir() const { return m_dir + "/dictionaries"; }

    std::map<std::string, std::unique_ptr<api_index>> m_indexes;
    std::deque<std::unique_ptr<task>> m_tasks;            // every kept task, ascending by uid
    std::unordered_map<uint64_t, task*> m_task_by_uid;
    uint64_t m_next_task{0};
    uint64_t m_next_batch{0};
    struct batch_record
    {
        uint64_t uid{0};
        std::vector<uint64_t> tasks;
        int64_t started_ns{0}, finished_ns{0};
        std::string details;
        // A batch that wrote documents: what Meilisearch's batch stats say of its writing -- the documents sent
        // (writeChannelCongestion's attempts; nothing here waits on a channel) and the index's size before and after
        // (internalDatabaseSizes).
        bool documents{false};
        uint64_t sent{0}, bytes_before{0}, bytes_after{0};
    };
    std::map<uint64_t, batch_record> m_batches;
    bool m_busy{false};
    int64_t m_last_update_ns{0};
    int m_log_fd{-1};
    uint64_t m_log_lines{0};
    // The lines tasks.log held after it was last rewritten, and the body bytes finished tasks hold for the task
    // documents route and the replicas: either past its bound rewrites the log and lets the older bodies go.
    uint64_t m_log_base{0};
    // The indexes.json entries of indexes that did not open at start, written back as they were.
    std::map<std::string, std::string> m_unopened;
    uint64_t m_held_bytes{0};
    // The body bytes whose documents wait read (task::parsed), at most parsed_bound of them.
    uint64_t m_parsed_bytes{0};
    static constexpr uint64_t parsed_bound = 64u << 20;
    void drop_parsed(task& t);

    std::vector<api_key> m_api_keys;
    struct file_key
    {
        std::string name, secret;
        bool admin{false};
    };
    std::vector<file_key> m_file_keys;
    int64_t m_keys_mtime{-1}, m_keys_checked{-1}, m_keys_size{-1};
    socketley::http::key_bar m_wrong_keys;
    socketley::http::cors::origins m_origins;
    std::string m_origins_text;
    bool m_origins_read{false};
    std::map<std::string, bool> m_features;
    // Webhooks made through the API: uuid -> (url, headers JSON); kept in memory, as no task uses them yet.
    std::map<std::string, std::pair<std::string, std::string>> m_webhooks;
    // The dynamic search rules by uid, each as kept in <dir>/rules.json.
    std::map<std::string, jvalue> m_rules;
    // The chat workspaces' settings by uid, the apiKey as given (search_chats.cpp).
    std::map<std::string, json::jvalue> m_chats;

    // The figures of stats beside the instance's: requests by operation, by API and by status, searches that found
    // nothing by index, merges, the time of searches and of tasks, and each index's bytes on disk as last walked.
    struct figures
    {
        // By name in the order the stats print them, and by status: counted for every request, so no map is searched.
        static constexpr std::array<std::string_view, 7> op_names{"facet", "get", "multi", "other", "search", "settings", "write"};
        static constexpr std::array<std::string_view, 4> api_names{"elasticsearch", "lua", "meilisearch", "typesense"};
        std::array<uint64_t, 7> ops{};
        std::array<uint64_t, 4> apis{};
        std::array<uint64_t, 600> codes{};
        std::map<std::string, uint64_t, std::less<>> no_hits;
        uint64_t merges{0}, merge_bytes{0}, keys_refused{0}, live_changes{0};
        latency_histogram search_time, task_time;
        std::map<std::string, uint64_t, std::less<>> disk;
    };
    figures m_fig;
    // A request answered: its operation, API and status counted, a search's time observed.
    void count_request(const request& r, std::string_view api, int status, int64_t started_ns);
    // What --origins says of the origin a request named, kept for the next request of the same page: it is asked once
    // to admit the request and once to head its answer.
    const socketley::http::cors::answer& cors_for(std::string_view origin);
    std::string m_cors_origin;
    socketley::http::cors::answer m_cors_answer;
    bool m_cors_known{false};
    // The callbacks of --lua.
    search_lua m_script{m_owner};
    // The asker as on_search is told of it.
    static std::string who_json(const who& w);
    // --schema as last read, and the lines reconciled, by index.
    socketley::watched<schema_lines> m_schema;
    std::map<std::string, schema_line, std::less<>> m_declared;
    // Indexes made and settings applied for the lines of --schema that are new or changed since the last read.
    void reconcile_schema();
    const schema_line* declared(std::string_view uid) const;
    bool any_open_index() const;
    // The sign-ins of --idp, whose access tokens search as tenant tokens.
    socketley::idp::session_verifier m_idp;
    // Tasks done and the bound reached, told to the targets of --notify-targets.
    std::unique_ptr<socketley::notifier> m_notify;
    std::unique_ptr<embed_service> m_embed;
    // Done-hooks of tasks a client waits on (an ES write with refresh, an index made).
    std::map<uint64_t, std::vector<std::function<void(const task&)>>> m_task_hooks;
    std::map<std::string, std::set<std::string>> m_es_aliases;
    // Force-merges asked not to wait (wait_for_completion=false), by task number, with the tasks they wait for.
    std::map<uint64_t, std::vector<uint64_t>> m_es_merges;
    uint64_t m_es_merge_next{1};
    std::map<std::string, json::jvalue> m_es_templates;
    std::map<std::string, es_scroll_state> m_es_scrolls;
    std::map<std::string, es_pit> m_es_pits;
    std::set<std::string> m_es_creating;
    int64_t m_es_seq{0};
    std::string m_es_cluster_uuid;
    std::map<std::string, std::map<std::string, embed_state>> m_embedding;   // index -> embedder -> state
    std::map<std::string, std::vector<vector_write>> m_vector_writes;
    std::unique_ptr<task> m_vector_task;
    // What the vector task in progress writes, taken out of the embedders' asked-for documents once it is done.
    std::vector<vector_write> m_vector_writing;
    std::string m_vector_writing_uid;
    void vector_task_done();
    bool m_embed_due{false};
    // A request run again once its queries' vectors were asked for, which waits for them no second time.
    bool m_embed_retry{false};
    // Per segment and embedder, its documents with a vector, kept while the segment lives.
    mutable std::map<std::pair<const segment*, std::string>, std::pair<std::weak_ptr<const segment>, bitmap>> m_vec_bits;
    std::vector<std::string> m_notify_names;

    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};
    uint64_t m_trim_searches_seen{0}, m_trim_searches_done{0};   // the searches counted at the last tick, at the last trim
    bool m_stopped{false};
    void arm_tick();
};

}   // namespace socketley::search
