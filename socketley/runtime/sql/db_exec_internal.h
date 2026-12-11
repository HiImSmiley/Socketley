#pragma once
// What db_exec's files share: an operator as a coroutine that yields batches, the statement's environment, and the
// program interpreter.  A wait (a page, a lock, the turn's budget) suspends the innermost coroutine alone; the
// driver resumes it where it stopped, and each yield hands the batch up to the operator that asked by symmetric
// transfer.  An operator yields nullptr at the end of a round; a nested loop's inner side is resumed for the next
// round after its outer row changed, so its coroutine and its buffers are made once.
#include <array>
#include <coroutine>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "../../shared/util/build_cost.h"
#include "db_exec.h"

// GCC makes symmetric transfer a tail call only optimizing at -O2 and up without a sanitizer: elsewhere every await of
// a step that ends at once left a frame behind, and a 216k-row INSERT's loop overflowed the stack.  There the awaited
// coroutine runs inside await_suspend, and the awaiting one goes on without suspending when it has already handed up.
#if defined(SOCKETLEY_BUILD_SANITIZED) || !defined(__OPTIMIZE__)
#define SOCKETLEY_SQL_INLINE_AWAIT 1
#endif

namespace socketley::sql::db
{
class copy_reader;
}

namespace socketley::sql::db::exec
{

struct env;

// A row of values a program reads with `outer` or `param`.
struct row_ref
{
    std::vector<datum> values;
    std::vector<bool> nulls;
    void clear()
    {
        values.clear();
        nulls.clear();
    }
};

class stream
{
public:
    struct promise_type
    {
        const batch* value{nullptr};
        bool has_value{false};
        bool inline_run{false};   // resumed inside next_awaiter::await_suspend, which goes on itself
        std::coroutine_handle<> consumer;

        stream get_return_object() { return stream(std::coroutine_handle<promise_type>::from_promise(*this)); }
        std::suspend_always initial_suspend() noexcept { return {}; }
        struct hand_up
        {
            bool await_ready() noexcept { return false; }
            std::coroutine_handle<> await_suspend(std::coroutine_handle<promise_type> h) noexcept
            {
                auto c = h.promise().consumer;
                h.promise().consumer = nullptr;
                return c && !h.promise().inline_run ? c : std::noop_coroutine();
            }
            void await_resume() noexcept {}
        };
        hand_up final_suspend() noexcept
        {
            has_value = true;
            value = nullptr;
            return {};
        }
        hand_up yield_value(const batch* b) noexcept
        {
            value = b;
            has_value = true;
            return {};
        }
        void return_void() {}
        void unhandled_exception() { std::terminate(); }
    };

    stream() = default;
    explicit stream(std::coroutine_handle<promise_type> h) : m_h(h) {}
    stream(stream&& o) noexcept : m_h(std::exchange(o.m_h, nullptr)) {}
    stream& operator=(stream&& o) noexcept
    {
        if (this != &o)
        {
            if (m_h)
                m_h.destroy();
            m_h = std::exchange(o.m_h, nullptr);
        }
        return *this;
    }
    ~stream()
    {
        if (m_h)
            m_h.destroy();
    }
    explicit operator bool() const { return static_cast<bool>(m_h); }

    // co_await s.next(): the next batch, or nullptr at the end of the round (or an error, which env holds).
    struct next_awaiter
    {
        stream& s;
        bool await_ready() const noexcept { return s.m_h.promise().has_value || s.m_h.done(); }
#ifdef SOCKETLEY_SQL_INLINE_AWAIT
        bool await_suspend(std::coroutine_handle<> parent) noexcept
        {
            auto& p = s.m_h.promise();
            p.consumer = parent;
            p.inline_run = true;
            s.m_h.resume();
            p.inline_run = false;
            if (!p.has_value && !s.m_h.done())
                return true;
            p.consumer = nullptr;
            return false;
        }
#else
        std::coroutine_handle<> await_suspend(std::coroutine_handle<> parent) noexcept
        {
            s.m_h.promise().consumer = parent;
            return s.m_h;
        }
#endif
        const batch* await_resume() noexcept { return s.take(); }
    };
    next_awaiter next() { return next_awaiter{*this}; }

    // For a caller that is no coroutine (the driver, a sublink): resume until a value or a suspension.
    bool pull(const batch*& out)
    {
        if (!m_h.promise().has_value && !m_h.done())
            m_h.resume();
        if (!m_h.promise().has_value && !m_h.done())
            return false;
        out = take();
        return true;
    }
    // Goes on from where it yielded last (the driver alone, at the root).
    void resume() { m_h.resume(); }
    // The coroutine to hand the next value to, for a caller that waits on a pull that suspended.
    void hand_to(std::coroutine_handle<> h) { m_h.promise().consumer = h; }
    bool ready() const { return m_h.promise().has_value || m_h.done(); }

private:
    const batch* take()
    {
        auto& p = m_h.promise();
        const batch* b = p.value;
        p.has_value = false;
        p.value = nullptr;
        return b;
    }
    std::coroutine_handle<promise_type> m_h;
};

// A step of an operator that may wait itself (a row's change, a foreign key's check): co_await runs it, its waits
// suspend it alone, and its end hands back to the awaiting coroutine.
template <typename T>
class task
{
public:
    struct promise_type
    {
        T value{};
        bool inline_run{false};   // resumed inside task::await_suspend, which goes on itself
        std::coroutine_handle<> continuation;
        task get_return_object() { return task(std::coroutine_handle<promise_type>::from_promise(*this)); }
        std::suspend_always initial_suspend() noexcept { return {}; }
        struct back
        {
            bool await_ready() noexcept { return false; }
            std::coroutine_handle<> await_suspend(std::coroutine_handle<promise_type> h) noexcept
            {
                auto c = h.promise().continuation;
                return c && !h.promise().inline_run ? c : std::noop_coroutine();
            }
            void await_resume() noexcept {}
        };
        back final_suspend() noexcept { return {}; }
        void return_value(T v) { value = std::move(v); }
        void unhandled_exception() { std::terminate(); }
    };
    explicit task(std::coroutine_handle<promise_type> h) : m_h(h) {}
    task(task&& o) noexcept : m_h(std::exchange(o.m_h, nullptr)) {}
    task& operator=(task&&) = delete;
    ~task()
    {
        if (m_h)
            m_h.destroy();
    }
    bool await_ready() const noexcept { return false; }
#ifdef SOCKETLEY_SQL_INLINE_AWAIT
    bool await_suspend(std::coroutine_handle<> parent) noexcept
    {
        auto& p = m_h.promise();
        p.continuation = parent;
        p.inline_run = true;
        m_h.resume();
        p.inline_run = false;
        return !m_h.done();
    }
#else
    std::coroutine_handle<> await_suspend(std::coroutine_handle<> parent) noexcept
    {
        m_h.promise().continuation = parent;
        return m_h;
    }
#endif
    T await_resume() { return std::move(m_h.promise().value); }

private:
    std::coroutine_handle<promise_type> m_h;
};

// Suspends until `arm` has registered its callback and the callback ran; the env resumes the coroutine then.
//
// The constructors are load-bearing: G++ 12, which builds the release packages, destroys twice a temporary inside a
// co_await operand that binds to a template constructor's parameter (a lambda turned into a std::function) or is
// the object of a member call. A lambda capturing a shared_ptr lost one reference too many and its slot was freed
// while armed: COPY FROM and an INSERT into a table without a primary key crashed the shard. So an arm comes as a
// named callable or as a std::function, and a lambda written into the braces does not compile. An aggregate is
// destroyed twice as well, hence no aggregate. G++ 13 and later are correct, so only the package build showed it.
struct wait_awaiter
{
    using arm_fn = std::function<void(std::function<void()>)>;
    wait_awaiter(env& e_, arm_fn&& arm_) : e(e_), arm(std::move(arm_)) {}
    template <class F>
    wait_awaiter(env& e_, F& arm_) : e(e_), arm(arm_) {}
    template <class F>
    wait_awaiter(env&, F&&) = delete;
    env& e;
    arm_fn arm;
    bool await_ready() const noexcept { return false; }
    // false (go on at once) when the callback ran while it was armed.
    bool await_suspend(std::coroutine_handle<> h);
    void await_resume() const noexcept {}
};
static_assert(!std::is_aggregate_v<wait_awaiter>, "an aggregate wait_awaiter is freed twice by G++ 12, see above");

// Suspends after handing the coroutine to a sublink stream that is to give its value to it.
struct hand_awaiter
{
    stream* s;
    bool await_ready() const noexcept { return s->ready(); }
    void await_suspend(std::coroutine_handle<> h) noexcept { s->hand_to(h); }
    void await_resume() const noexcept {}
};

// The budget's check between batches of a scan: past it, the statement parks until a later loop turn.
struct checkpoint_awaiter
{
    env& e;
    bool await_ready() const noexcept;
    void await_suspend(std::coroutine_handle<> h);
    void await_resume() const noexcept {}
};

// A temporary file a sort or an aggregate spills to past work_mem: unnamed in temp_dir, gone when closed; written
// at its end, read anywhere, through the ring when the statement has one.
class spill_file
{
public:
    explicit spill_file(env& e) : m_e(e) {}
    ~spill_file();
    spill_file(const spill_file&) = delete;
    spill_file& operator=(const spill_file&) = delete;
    task<bool> append(std::string bytes, uint64_t& at);
    // The bytes copied once, for a caller that keeps its buffer to fill again.
    task<bool> append(std::string_view bytes, uint64_t& at);
    // The bytes written where they are, `owner` kept alive until the kernel took them.
    task<bool> append(std::shared_ptr<const void> owner, std::string_view bytes, uint64_t& at);
    task<bool> read(uint64_t off, uint32_t len, std::string& out);
    uint64_t size() const { return m_size; }

private:
    task<bool> open();
    task<bool> write(std::shared_ptr<const void> keep, std::string_view bytes, uint64_t& at);
    env& m_e;
    int m_fd{-1};
    uint64_t m_size{0};
};

// Program evaluation: the registers of one program, kept between batches.
struct evaluator
{
    std::vector<column> regs;
    arena scratch;                             // what the registers' bytes point into, cleared per batch
    // Where a run that waited goes on: its program, the instruction and row, the mask stack then.  The registers
    // and the scratch keep what the run computed before, so a wait costs no work done twice (and no sequence values).
    const program* resume_prog{nullptr};
    size_t resume_pc{SIZE_MAX};
    uint16_t resume_row{0};
    std::vector<std::array<uint64_t, 4>> resume_masks;
    evaluator() = default;
    evaluator(evaluator&&) = default;
    evaluator& operator=(evaluator&&) = default;
    ~evaluator() { give_columns(regs); }
};

enum class eval_status : uint8_t { ok, wait, error };

// A sublink's state across a wait: its stream and what it gave so far.
struct sublink_run
{
    stream s;
    row_ref outer;
    std::vector<std::pair<std::string, bool>> first_col;   // encoded values of the first column so far, NULL flags
    std::vector<datum> values;
    std::vector<bool> nulls;
    arena a;
    bool done{false};
};

// Whether the thread's stack has less left than a nested call may take, where Postgres' check_stack_depth refuses.
bool stack_short();

// Rows a statement inserts into a partition on another shard (plan P3), as COPY's text, sent once its change is done.
struct part_insert_rows
{
    std::string copy;
    size_t rows{0};
};

struct env
{
    const plan* p{nullptr};
    std::map<const target_table*, part_insert_rows> part_inserts;
    std::shared_ptr<txn> t;
    eval_context cx{};
    exec_options opt;
    row_ref params;
    std::vector<type_ref> param_types;
    db_error err;
    bool failed() const { return !err.sqlstate.empty(); }
    void fail(db_error e)
    {
        if (!err.sqlstate.empty())
            return;
        err = std::move(e);
        if (copy.reader && copy.row < (copy.of ? copy.of->size() : copy.lines.size()))
            copy_context(err);
    }
    // The COPY line of the row failing, after the context the error has (a trigger's): Postgres' context stack.
    void copy_context(db_error& x) const;
    void fail(std::string state, std::string msg) { fail(db_error{std::move(state), std::move(msg)}); }

    // Where a resume continues, and the driver's way back into the loop after a wait.
    std::coroutine_handle<> resume_at;
    std::function<void()> wake;
    std::shared_ptr<bool> alive = std::make_shared<bool>(true);
    uint64_t turn_start_us{0};
    bool parked{false};
    bool cancelled{false};
    bool timed_out{false};   // the cancel was the runtime's deadline, not a client's request

    // A top-n's last kept row, for the scan right below it to drop rows past it on their stored bytes.
    struct scan_bound
    {
        const node* scan{nullptr};
        const std::vector<sort_key>* keys{nullptr};
        uint16_t column{0};                         // the scan's output column the first key reads
        const std::vector<datum>* worst{nullptr};   // empty until the top-n keeps rows
        const std::vector<uint8_t>* worst_n{nullptr};
    };
    std::vector<scan_bound> bounds;

    // A split of the plan (exec_options::split): `top` runs once per range of `scan`'s stored keys and its results are
    // combined; `cut` is the range the scan runs over in the run going on, [lo, hi) with an empty side unbounded.
    struct split_plan
    {
        const node* top{nullptr};
        const node* scan{nullptr};
    };
    std::optional<split_plan> split;
    struct key_cut
    {
        const node* scan{nullptr};
        std::string lo, hi;
    };
    std::optional<key_cut> cut;

    // The sublinks run so far, by their instruction and their encoded arguments (none for an uncorrelated one).
    std::map<std::pair<const void*, std::string>, std::unique_ptr<sublink_run>> sublinks;
    // A sublink that suspended, which the operator waits on before it evaluates again.
    sublink_run* pending_sublink{nullptr};
    uint32_t calls_deep{0};
    uint32_t pg_stack{0};                     // what Postgres' stack would hold for the sublinks being read (pg_depth)                   // the sublinks being read inside each other, a function's calls of itself among them
    // A function that waits on the session (nextval): its `ready` lands here, and the operator arms its wake on it.
    struct host_slot
    {
        bool fired{false};
        std::function<void()> wake;
    };
    std::shared_ptr<host_slot> host_wait = std::make_shared<host_slot>();
    bool pending_host{false};
    std::function<void(std::function<void()>)> host_arm()
    {
        return [slot = host_wait](std::function<void()> cb) {
            if (slot->fired)
            {
                slot->fired = false;
                cb();
                return;
            }
            slot->wake = std::move(cb);
        };
    }
    // The materialized CTEs, by their subplan, computed at the first read.
    std::map<uint32_t, std::shared_ptr<void>> ctes;
    // COPY FROM STDIN: what the session handed over so far, and the operator's wake for more.
    struct copy_feed
    {
        // What the session hands over before it stops reading the client, until the operator took it.
        static constexpr size_t room = 8u << 20;
        std::string bytes;
        std::function<void()> drained;
        bool done{false}, failed{false};
        std::string message;
        std::shared_ptr<host_slot> slot = std::make_shared<host_slot>();
        // The rows of the batch the source yielded last, each its line and where its text is in the reader, and the
        // row the step after it works on: an error there is told where in the input it is (none while the source reads).
        std::string relation;
        const copy_reader* reader{nullptr};
        std::vector<std::pair<uint64_t, std::pair<size_t, uint32_t>>> lines;
        uint16_t row{UINT16_MAX};
        // A routed batch's leaf rows: each one's row in the source's batch, as `row` counts the leaf's.
        const std::vector<uint16_t>* of{nullptr};
    } copy;
    // WITH RECURSIVE: each recursive union's worktable, the rows its last round gave, by its id.
    std::map<uint32_t, std::shared_ptr<void>> ctes_work;

    // The rows a change wrote, deleted or changed, for the command tag.
    uint64_t affected{0};
    uint64_t row_no{0};    // MySQL's row of an error in an UPDATE, the rows read so far; 0 counts the rows changed
    uint64_t changed{0};   // statement_run::changed
    // AFTER ROW triggers' calls, run by the session after the statement.
    std::vector<trigger_event> events;
    // EXPLAIN ANALYZE's figures are kept when asked.
    bool analyze{false};
    uint64_t now_us() const { return opt.now_us ? opt.now_us() : 0; }
    // A cancel or statement_timeout come due: the statement fails with 57014 and the caller stops.
    bool interrupted()
    {
        if (!cancelled && !(opt.deadline_us && now_us() >= opt.deadline_us))
            return false;
        fail("57014", cancelled && !timed_out ? "canceling statement due to user request"
                                              : "canceling statement due to statement timeout");
        return true;
    }
};

// The program over `in`'s first `rows` rows, with `outer` (may be null) as its outer row; the result in
// `ev.regs[p.result]`.  wait: a sublink suspended (env::pending_sublink), the batch is to be evaluated again.
eval_status run_program(const program& p, const batch* in, uint16_t rows, const row_ref* outer, env& e, evaluator& ev);
// A program that is one column of its input: that column, read in place instead of a run copying it row by row.
inline const column* bare_column(const program& p, const batch* in)
{
    return p.code.size() == 1 && p.code[0].op == opcode::column && p.result == p.code[0].a ? &in->cols[p.code[0].b]
                                                                                           : nullptr;
}
// A point scan's key as its parameters and its columns as `proj` (null: the scan) gives them, into `r`; false for a
// scan or projection that is no point read.
bool point_of_scan(const scan_node& s, const project_node* proj, point_read& r);
// The statements run as point reads or writes, counted by db_exec.
extern uint64_t g_point_statements;
// One value against a domain's NOT NULL and CHECKs: false with `err` for one it refuses.
bool check_domain_value(const domain_program& d, const datum& v, bool null, env& e, db_error& err);
// Each element of array `v` against `d`, a NULL element too.
bool check_domain_elements(const domain_program& d, const datum& v, env& e, db_error& err);
// The fields of record `v` of type `t` (or of each record of an array of them) held to their domains, nested ones too.
bool check_field_domains(type_ref t, const datum& v, const domain_checker& ds, db_error& err);
// The domain rules of a call (json_populate_record's), as the function asks them.
struct domain_set final : domain_checker
{
    std::span<const std::shared_ptr<const domain_program>> rules;
    env* e{nullptr};
    bool check(type_oid domain, type_ref t, const datum& v, bool null, db_error& err) const override;
};
// A program of no input (a key bound, LIMIT's count, VALUES): one row.
eval_status run_scalar(const program& p, const row_ref* outer, env& e, evaluator& ev, datum& out, bool& null);

// The operator of a plan node, its outer row read from `outer` (null at the top).
stream build(const node& n, env& e, const row_ref* outer);
// Where a plan may be split (exec_options::split): its first aggregate of calls a split can combine, or top-n, whose
// input reaches one forward sequential scan through filters, projections and the probe sides of hash joins alone.
std::optional<env::split_plan> split_of(const node& root);
// Whether `n` and what is below it call nothing volatile, so another shard's run of it reads what this one would.
bool split_steady(const node& n);
extern uint64_t g_ranges_elsewhere, g_ranges_for_others, g_splits, g_ranges_refused;
extern std::string g_ranges_refused_why;
// The statement's root, after the plan's `first` subplans (WITH's changes) have each run to their end.
stream changes_then_root(env& e);
// The root's rows, then the rows held for partitions on other shards sent there (plan P3).
stream parts_after_root(env& e, stream root);
// The modify and lock nodes (db_exec_modify.cpp).
stream build_modify(const modify_node& n, env& e, const row_ref* outer);
stream build_routine(const routine_node& n, env& e, const row_ref* outer);
stream build_lock_rows(const lock_rows_node& n, env& e, const row_ref* outer);

// A batch's row as values (copied into `a`), for an outer row or a buffered one.
void row_of(const batch& b, uint16_t row, row_ref& out);
// Copies `src`'s row into `dst`'s next row, bytes and numerics into dst's arena.
void copy_row(const batch& src, uint16_t row, batch& dst);
void copy_value(const type_ref& t, const datum& d, arena& a, datum& out);

}   // namespace socketley::sql::db::exec
