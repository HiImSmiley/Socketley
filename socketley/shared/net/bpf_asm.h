#pragma once
// The bpf(2) calls and a small assembler for the programs socketley writes itself (fast_lo's sockops and sk_msg,
// shield's XDP): no clang, no libbpf, no object files, only instructions built here and checked by the verifier.
#include <linux/bpf.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

namespace socketley::bpf
{

inline long sys_bpf(int cmd, union bpf_attr* attr)
{
    return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

inline int map_create(uint32_t type, uint32_t key, uint32_t value, uint32_t entries, const char* name, uint32_t flags = 0)
{
    union bpf_attr a{};
    a.map_type = type;
    a.key_size = key;
    a.value_size = value;
    a.max_entries = entries;
    a.map_flags = flags;
    // The kernel keeps 15 characters of a map's name and a NUL, so a longer name is cut there.
    std::memcpy(a.map_name, name, std::min(std::strlen(name), sizeof(a.map_name) - 1));
    return static_cast<int>(sys_bpf(BPF_MAP_CREATE, &a));
}

inline bool map_put(int fd, const void* key, const void* value, uint64_t flags)
{
    union bpf_attr a{};
    a.map_fd = static_cast<uint32_t>(fd);
    a.key = reinterpret_cast<uint64_t>(key);
    a.value = reinterpret_cast<uint64_t>(value);
    a.flags = flags;
    return sys_bpf(BPF_MAP_UPDATE_ELEM, &a) == 0;
}

// Whether `key` is in the map, its value copied to `value`.
inline bool map_has(int fd, const void* key, void* value)
{
    union bpf_attr a{};
    a.map_fd = static_cast<uint32_t>(fd);
    a.key = reinterpret_cast<uint64_t>(key);
    a.value = reinterpret_cast<uint64_t>(value);
    return sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) == 0;
}

inline bool map_erase(int fd, const void* key)
{
    union bpf_attr a{};
    a.map_fd = static_cast<uint32_t>(fd);
    a.key = reinterpret_cast<uint64_t>(key);
    return sys_bpf(BPF_MAP_DELETE_ELEM, &a) == 0;
}

// A few instructions and forward labels, enough to write a program as it reads rather than as hand-counted jump
// offsets.
class bpf_asm
{
public:
    int label() { m_at.push_back(-1); return static_cast<int>(m_at.size()) - 1; }
    void bind(int l) { m_at[l] = static_cast<int>(m_code.size()); }

    void op(uint8_t code, uint8_t dst, uint8_t src, int16_t off, int32_t imm)
    {
        struct bpf_insn i{};
        i.code = code; i.dst_reg = dst; i.src_reg = src; i.off = off; i.imm = imm;
        m_code.push_back(i);
    }
    void mov(uint8_t dst, uint8_t src) { op(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0); }
    void movi(uint8_t dst, int32_t imm) { op(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm); }
    void addi(uint8_t dst, int32_t imm) { op(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm); }
    void add(uint8_t dst, uint8_t src) { op(BPF_ALU64 | BPF_ADD | BPF_X, dst, src, 0, 0); }
    void sub(uint8_t dst, uint8_t src) { op(BPF_ALU64 | BPF_SUB | BPF_X, dst, src, 0, 0); }
    void mul(uint8_t dst, uint8_t src) { op(BPF_ALU64 | BPF_MUL | BPF_X, dst, src, 0, 0); }
    void divi(uint8_t dst, int32_t imm) { op(BPF_ALU64 | BPF_DIV | BPF_K, dst, 0, 0, imm); }
    void andi(uint8_t dst, int32_t imm) { op(BPF_ALU64 | BPF_AND | BPF_K, dst, 0, 0, imm); }
    void lshi(uint8_t dst, int32_t imm) { op(BPF_ALU64 | BPF_LSH | BPF_K, dst, 0, 0, imm); }
    void rshi(uint8_t dst, int32_t imm) { op(BPF_ALU64 | BPF_RSH | BPF_K, dst, 0, 0, imm); }
    void ori(uint8_t dst, int32_t imm) { op(BPF_ALU64 | BPF_OR | BPF_K, dst, 0, 0, imm); }
    void xori(uint8_t dst, int32_t imm) { op(BPF_ALU64 | BPF_XOR | BPF_K, dst, 0, 0, imm); }
    void be16(uint8_t dst) { op(BPF_ALU | BPF_END | BPF_TO_BE, dst, 0, 0, 16); }
    void be32(uint8_t dst) { op(BPF_ALU | BPF_END | BPF_TO_BE, dst, 0, 0, 32); }
    void ldb(uint8_t dst, uint8_t src, int16_t off) { op(BPF_LDX | BPF_MEM | BPF_B, dst, src, off, 0); }
    void ldh(uint8_t dst, uint8_t src, int16_t off) { op(BPF_LDX | BPF_MEM | BPF_H, dst, src, off, 0); }
    void ldw(uint8_t dst, uint8_t src, size_t off) { op(BPF_LDX | BPF_MEM | BPF_W, dst, src, static_cast<int16_t>(off), 0); }
    void lddw(uint8_t dst, uint8_t src, long off) { op(BPF_LDX | BPF_MEM | BPF_DW, dst, src, static_cast<int16_t>(off), 0); }
    void stx8(uint8_t dst, int off, uint8_t src) { op(BPF_STX | BPF_MEM | BPF_DW, dst, src, static_cast<int16_t>(off), 0); }
    void stx4(uint8_t dst, int off, uint8_t src) { op(BPF_STX | BPF_MEM | BPF_W, dst, src, static_cast<int16_t>(off), 0); }
    void stx2(uint8_t dst, int off, uint8_t src) { op(BPF_STX | BPF_MEM | BPF_H, dst, src, static_cast<int16_t>(off), 0); }
    void stx1(uint8_t dst, int off, uint8_t src) { op(BPF_STX | BPF_MEM | BPF_B, dst, src, static_cast<int16_t>(off), 0); }
    void st2i(uint8_t dst, int off, int32_t imm) { op(BPF_ST | BPF_MEM | BPF_H, dst, 0, static_cast<int16_t>(off), imm); }
    void st1i(uint8_t dst, int off, int32_t imm) { op(BPF_ST | BPF_MEM | BPF_B, dst, 0, static_cast<int16_t>(off), imm); }
    void st4i(uint8_t dst, int off, int32_t imm) { op(BPF_ST | BPF_MEM | BPF_W, dst, 0, static_cast<int16_t>(off), imm); }
    void stw(int16_t fp_off, uint8_t src) { op(BPF_STX | BPF_MEM | BPF_W, BPF_REG_10, src, fp_off, 0); }
    void stdw(int16_t fp_off, uint8_t src) { op(BPF_STX | BPF_MEM | BPF_DW, BPF_REG_10, src, fp_off, 0); }
    void stwi(int16_t fp_off, int32_t imm) { op(BPF_ST | BPF_MEM | BPF_W, BPF_REG_10, 0, fp_off, imm); }
    void stdwi(int16_t fp_off, int32_t imm) { op(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_10, 0, fp_off, imm); }
    void fp_ptr(uint8_t dst, int16_t fp_off) { mov(dst, BPF_REG_10); addi(dst, fp_off); }
    void call(int32_t fn) { op(BPF_JMP | BPF_CALL, 0, 0, 0, fn); }
    void exit() { op(BPF_JMP | BPF_EXIT, 0, 0, 0, 0); }
    void ret(int32_t v) { movi(BPF_REG_0, v); exit(); }

    void ld64(uint8_t dst, uint64_t v)
    {
        op(BPF_LD | BPF_DW | BPF_IMM, dst, 0, 0, static_cast<int32_t>(v & 0xffffffffu));
        op(0, 0, 0, 0, static_cast<int32_t>(v >> 32));
    }
    void ld_map(uint8_t dst, int fd)
    {
        op(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, fd);
        op(0, 0, 0, 0, 0);
    }
    // A pointer to byte `off` of a one-entry array's value, without a lookup (BPF_PSEUDO_MAP_VALUE, Linux 5.2).
    void ld_map_value(uint8_t dst, int fd, int32_t off)
    {
        op(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_VALUE, 0, fd);
        op(0, 0, 0, 0, off);
    }

    void jmp(int l) { fix(l); op(BPF_JMP | BPF_JA, 0, 0, 0, 0); }
    void jeqi(uint8_t r, int32_t imm, int l) { fix(l); op(BPF_JMP | BPF_JEQ | BPF_K, r, 0, 0, imm); }
    void jnei(uint8_t r, int32_t imm, int l) { fix(l); op(BPF_JMP | BPF_JNE | BPF_K, r, 0, 0, imm); }
    void jgti(uint8_t r, int32_t imm, int l) { fix(l); op(BPF_JMP | BPF_JGT | BPF_K, r, 0, 0, imm); }
    void jlti(uint8_t r, int32_t imm, int l) { fix(l); op(BPF_JMP | BPF_JLT | BPF_K, r, 0, 0, imm); }
    void jseti(uint8_t r, int32_t imm, int l) { fix(l); op(BPF_JMP | BPF_JSET | BPF_K, r, 0, 0, imm); }
    void jslti(uint8_t r, int32_t imm, int l) { fix(l); op(BPF_JMP | BPF_JSLT | BPF_K, r, 0, 0, imm); }
    // A 32-bit compare, for an immediate with its top bit set.
    void jnei32(uint8_t r, int32_t imm, int l) { fix(l); op(BPF_JMP32 | BPF_JNE | BPF_K, r, 0, 0, imm); }
    void jne(uint8_t r, uint8_t s, int l) { fix(l); op(BPF_JMP | BPF_JNE | BPF_X, r, s, 0, 0); }
    void jeq(uint8_t r, uint8_t s, int l) { fix(l); op(BPF_JMP | BPF_JEQ | BPF_X, r, s, 0, 0); }
    void jge(uint8_t r, uint8_t s, int l) { fix(l); op(BPF_JMP | BPF_JGE | BPF_X, r, s, 0, 0); }
    void jgt(uint8_t r, uint8_t s, int l) { fix(l); op(BPF_JMP | BPF_JGT | BPF_X, r, s, 0, 0); }

    // Map helpers with the key and value on the stack.
    void lookup(int map, int16_t key)
    {
        ld_map(BPF_REG_1, map); fp_ptr(BPF_REG_2, key); call(BPF_FUNC_map_lookup_elem);
    }
    void erase(int map, int16_t key)
    {
        ld_map(BPF_REG_1, map); fp_ptr(BPF_REG_2, key); call(BPF_FUNC_map_delete_elem);
    }
    void update(int map, int16_t key, int16_t value, int32_t flags)
    {
        ld_map(BPF_REG_1, map); fp_ptr(BPF_REG_2, key); fp_ptr(BPF_REG_3, value);
        movi(BPF_REG_4, flags); call(BPF_FUNC_map_update_elem);
    }
    // Adds one to a u64 array slot whose u32 index is on the stack at `key`.
    void bump(int map, int16_t key)
    {
        const int none = label();
        lookup(map, key); jeqi(BPF_REG_0, 0, none);
        movi(BPF_REG_1, 1);
        op(BPF_STX | BPF_ATOMIC | BPF_DW, BPF_REG_0, BPF_REG_1, 0, BPF_ADD);
        bind(none);
    }

    // The same with the key and value at offsets from `base`, a register holding a map's value: a store there is not
    // fenced as one to the stack is for a loader without CAP_PERFMON (Spectre v4), which costs a barrier each.
    void lookup_at(int map, uint8_t base, int16_t key)
    {
        ld_map(BPF_REG_1, map); mov(BPF_REG_2, base); addi(BPF_REG_2, key); call(BPF_FUNC_map_lookup_elem);
    }
    void update_at(int map, uint8_t base, int16_t key, int16_t value, int32_t flags)
    {
        ld_map(BPF_REG_1, map); mov(BPF_REG_2, base); addi(BPF_REG_2, key); mov(BPF_REG_3, base); addi(BPF_REG_3, value);
        movi(BPF_REG_4, flags); call(BPF_FUNC_map_update_elem);
    }
    // Adds one to a u64 array slot whose u32 index `key` (a register, not r1) points at.
    void bump_by(int map, uint8_t key)
    {
        const int none = label();
        mov(BPF_REG_2, key); ld_map(BPF_REG_1, map); call(BPF_FUNC_map_lookup_elem); jeqi(BPF_REG_0, 0, none);
        movi(BPF_REG_1, 1);
        op(BPF_STX | BPF_ATOMIC | BPF_DW, BPF_REG_0, BPF_REG_1, 0, BPF_ADD);
        bind(none);
    }

    // Resolves every jump; false if a label was never bound.
    bool finish()
    {
        for (auto [at, l] : m_fix)
        {
            if (m_at[l] < 0)
                return false;
            m_code[at].off = static_cast<int16_t>(m_at[l] - at - 1);
        }
        return true;
    }
    const std::vector<struct bpf_insn>& code() const { return m_code; }

private:
    void fix(int l) { m_fix.emplace_back(static_cast<int>(m_code.size()), l); }

    std::vector<struct bpf_insn> m_code;
    std::vector<int> m_at;
    std::vector<std::pair<int, int>> m_fix;
};

// The program loaded, its verifier log in `log` (kept so a rejected program is debuggable); the descriptor or -1.
// `license` is what the program declares, which decides the helpers it may call: a GPL-only one needs a GPL-compatible
// declaration, which socketley makes only for a program that calls one.
inline int prog_load(const bpf_asm& a, uint32_t type, const char* name, char* log, uint32_t log_size,
                     uint32_t expected_attach = 0, const char* license = "Apache-2.0")
{
    union bpf_attr at{};
    at.prog_type = type;
    at.expected_attach_type = expected_attach;
    at.insns = reinterpret_cast<uint64_t>(a.code().data());
    at.insn_cnt = static_cast<uint32_t>(a.code().size());
    at.license = reinterpret_cast<uint64_t>(license);
    at.log_level = log ? 1 : 0;
    at.log_size = log ? log_size : 0;
    at.log_buf = reinterpret_cast<uint64_t>(log);
    if (log)
        log[0] = '\0';
    std::strncpy(at.prog_name, name, sizeof(at.prog_name) - 1);
    // The verifier gives up with EAGAIN whenever the caller has a signal or task work pending, which an io_uring
    // queues, so it is retried as libbpf retries it.
    for (int attempt = 1;; ++attempt)
    {
        const long fd = sys_bpf(BPF_PROG_LOAD, &at);
        if (fd >= 0 || errno != EAGAIN || attempt == 5)
            return static_cast<int>(fd);
    }
}

}   // namespace socketley::bpf
