#pragma once
// A sql runtime's change feed outside the database (plan sqldb_P61 6.8): /_changes on --web, beside the studio's
// page and calls (sql_studio.h), server-sent events as the
// db runtime's /_feed sends them (id = the commit's position, `reset`, `synced`, Last-Event-ID and ?since= to resume,
// a key of --keys as Bearer), and the in-daemon cdc call stream's and search's sql:// sources make, which answers a
// page of the same events.  A database another shard owns is read through that shard's cdc call.
#include <cstdint>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "db_changes.h"
#include "sql_studio.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/http/key_bar.h"
#include "../../shared/json/json_doc.h"

namespace socketley::sql
{

class sql_run;

// A query of the cdc call, {"db","table","since","skip","after","at","before","limit"}: false with `why`.
bool feed_query_of(const socketley::json::jvalue& q, std::string& db, db::feed_query& out, std::string& why);
// The query as the cdc call writes it, for the shard that owns the database.
std::string feed_query_json(std::string_view db, const db::feed_query& q);
// A page as the cdc call answers it: {"status":200,"body":{"events":[...],"next":{...}}}.
std::string feed_page_json(const db::feed_page& p);
// And read back on the shard that asked.
bool feed_page_of(std::string_view reply, db::feed_page& out, std::string& why);

struct feed_conn final : socketley::http::server_conn
{
    bool feeding{false};
    std::string db;
    db::feed_query q;
    std::set<const change_relation*> told;
    bool asking{false};       // a page is on its way
    bool caught_up{false};    // the last page left nothing: wait for a commit
    uint64_t listener{0};     // on the local feed, 0 for none
    uint64_t last_id{0};      // the position the reader was last given
    int64_t quiet_since_s{0}; // when the stream last sent anything
    int64_t polled_ms{0};     // another shard's database: when its page was last asked for
    std::string client;       // address_key, for the per-address bound
};

class changes_front final : public socketley::http::conn_hooks
{
public:
    explicit changes_front(sql_run& run);
    ~changes_front() override;
    bool start(uint16_t port, bool shared, std::string& why);
    void stop();
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe) { return m_http.on_cqe(req, cqe); }
    void on_loop_turn() { m_http.on_loop_turn(); }
    // Keep-alives and the pages of streams on other shards' databases, asked again while they are quiet.
    void tick(int64_t now_ms);
    size_t streams() const { return m_streams; }

    std::shared_ptr<socketley::http::server_conn> make_conn() override { return std::make_shared<feed_conn>(); }
    void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
    bool keeps_open(const socketley::http::server_conn& c) const override
    {
        return static_cast<const feed_conn&>(c).feeding;
    }
    bool written(const std::shared_ptr<socketley::http::server_conn>& c) override;
    void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;

    static constexpr size_t max_head = 16u << 10;
    // A remote database's stream asks again this often while it is caught up.
    static constexpr int64_t poll_ms = 250;

private:
    void answer(const std::shared_ptr<feed_conn>& c, int status, std::string_view body, std::string_view extra = {});
    void open(const std::shared_ptr<feed_conn>& c, std::string_view query, std::string_view last_event_id);
    // The next page asked for while the window has room.
    void pump(const std::shared_ptr<feed_conn>& c);
    void took(const std::shared_ptr<feed_conn>& c, db::feed_page p);
    void answer_studio(const std::shared_ptr<feed_conn>& c, const studio::reply& r);

    sql_run& m_run;
    studio m_studio;
    socketley::http::conn_server m_http;
    socketley::http::key_bar m_bar;
    size_t m_streams{0};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::sql
