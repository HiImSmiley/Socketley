#pragma once

// A PL/pgSQL loop whose body only assigns, tests, exits and continues over integer expressions, run over int64
// registers: its variables and constants in registers of their own, each expression's steps taken from its program.

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "db_exec.h"

namespace socketley::sql::db
{

class pl_ints
{
public:
    // A step of the loop's body, as pl_fast holds it.
    struct stmt
    {
        enum class kind : uint8_t { assign, test, jump, exit_, continue_ } k;
        const program* prog;   // assign: the value; test, exit_, continue_: the condition (none: always)
        uint32_t to;           // assign: the slot set; test: the step after a false condition; jump: the next step
        bool not_null;
    };
    enum class stop : uint8_t { turns, done, exit, error, not_null };

    // Null where a slot it touches is no int2, int4 or int8 (`widths` 2, 4, 8 or 0 by slot), or a step is no
    // integer one; `loop_slot` is a FOR's variable, `cond` a WHILE's condition, neither a plain LOOP's (`plain`).
    // The programs read a slot by `reads`: a session's loop by param, a compiled body's by outer.
    static std::unique_ptr<pl_ints> make(std::span<const stmt> body, const program* cond,
                                         std::span<const uint8_t> widths, int64_t loop_slot, opcode reads, bool plain);

    // The slots it reads and writes, and their values in and out.
    const std::vector<uint32_t>& slots() const { return m_slots; }
    bool writes(uint32_t slot) const;
    void load(uint32_t slot, const datum& v, bool null);
    void store(uint32_t slot, datum& v, bool& null) const;

    // Up to `turns` turns: a FOR's from `i` by `step` to `upper` (downward when `reverse`), a WHILE's or a LOOP's.
    // `ran` the turns begun; on an error `err`, and `at` the body's step it names (-1 for WHILE's condition).
    stop run(uint32_t turns, int64_t& i, int64_t upper, int64_t step, bool reverse, uint32_t& ran, db_error& err,
             int32_t& at);

private:
    enum class op : uint8_t
    {
        mov, add, sub, mul, div, mod, neg, eq, ne, lt, le, gt, ge, cast, is_null, is_not_null,
        assign, test, jump, exit_, continue_, wtest,
    };
    struct ins
    {
        op o;
        uint8_t w;           // arithmetic and cast: the result's width; assign: NOT NULL
        uint16_t a, b, c;    // registers: the result, the operands (c none for a condition-less exit)
        int16_t s;           // the body's step an error names
        uint32_t to;         // test, jump: the next pc
    };
    static constexpr uint16_t none = 0xFFFF;
    static constexpr uint16_t temps = 64;   // registers 0..63 each program's own, the variables and constants after

    bool emit(const program& p, int16_t s, uint16_t& result, uint8_t& width);
    uint16_t slot_reg(uint32_t slot);

    std::vector<ins> m_code;
    std::vector<int64_t> m_x;
    std::vector<int64_t> m_null;            // 1 for NULL: no char type, so a store here aliases nothing else
    std::vector<uint32_t> m_slots;          // the slots in registers, each at m_reg[slot]
    std::vector<uint16_t> m_reg;            // by slot: its register, `none` for one not read nor written
    std::vector<uint8_t> m_width, m_written;
    std::span<const uint8_t> m_widths;
    uint16_t m_loop{none};
    opcode m_reads{opcode::param};
    bool m_while{false}, m_plain{false};
};

}   // namespace socketley::sql::db
