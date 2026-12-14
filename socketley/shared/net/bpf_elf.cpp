#include "bpf_elf.h"

#include <elf.h>
#include <linux/btf.h>

#include <cstdint>
#include <cstring>

#ifndef EM_BPF
#define EM_BPF 247
#endif

namespace socketley::bpf
{

namespace
{

template <class T>
void put(std::string& out, const T& v)
{
    out.append(reinterpret_cast<const char*>(&v), sizeof v);
}

void pad_to(std::string& out, size_t align)
{
    while (out.size() % align)
        out += '\0';
}

// A type's info word and an int's encoding, as the uapi's selftests spell them; the header itself has no macros.
constexpr uint32_t type_info(uint32_t kind, uint32_t vlen)
{
    return (kind << 24) | (vlen & 0xffff);
}
constexpr uint32_t int_encoding(uint32_t encoding, uint32_t offset, uint32_t bits)
{
    return (encoding << 24) | (offset << 16) | bits;
}

// A string table: each string once, its offset given back.
struct strings
{
    std::string bytes{std::string(1, '\0')};
    uint32_t add(const char* s)
    {
        const auto at = static_cast<uint32_t>(bytes.size());
        bytes += s;
        bytes += '\0';
        return at;
    }
};

// The BTF of one function `int name(struct xdp_md *ctx)`, and the string offset of the section's name in it.
std::string make_btf(const char* name, const char* section, uint32_t& section_name_off)
{
    strings s;
    const uint32_t n_int = s.add("int"), n_md = s.add("xdp_md"), n_ctx = s.add("ctx"), n_fn = s.add(name);
    section_name_off = s.add(section);

    std::string types;
    // [1] int
    put(types, btf_type{n_int, type_info(BTF_KIND_INT, 0), {4}});
    put(types, int_encoding(BTF_INT_SIGNED, 0, 32));
    // [2] struct xdp_md, named for the kernel's match of an extension's arguments, which compares names alone
    put(types, btf_type{n_md, type_info(BTF_KIND_STRUCT, 0), {24}});
    // [3] struct xdp_md *
    btf_type ptr{0, type_info(BTF_KIND_PTR, 0), {}};
    ptr.type = 2;
    put(types, ptr);
    // [4] int (struct xdp_md *ctx)
    btf_type proto{0, type_info(BTF_KIND_FUNC_PROTO, 1), {}};
    proto.type = 1;
    put(types, proto);
    put(types, btf_param{n_ctx, 3});
    // [5] the function, global
    btf_type fn{n_fn, type_info(BTF_KIND_FUNC, BTF_FUNC_GLOBAL), {}};
    fn.type = 4;
    put(types, fn);

    btf_header h{};
    h.magic = BTF_MAGIC;
    h.version = BTF_VERSION;
    h.hdr_len = sizeof h;
    h.type_off = 0;
    h.type_len = static_cast<uint32_t>(types.size());
    h.str_off = h.type_len;
    h.str_len = static_cast<uint32_t>(s.bytes.size());
    std::string out;
    put(out, h);
    out += types;
    out += s.bytes;
    return out;
}

// .BTF.ext: the function's info at instruction 0 of its section, and no line info.
std::string make_btf_ext(uint32_t section_name_off)
{
    struct
    {
        uint16_t magic;
        uint8_t version, flags;
        uint32_t hdr_len, func_info_off, func_info_len, line_info_off, line_info_len;
    } h{BTF_MAGIC, 1, 0, 24, 0, 0, 0, 0};
    std::string fi;
    put(fi, uint32_t(8));   // a record: instruction offset in bytes, type id
    put(fi, section_name_off);
    put(fi, uint32_t(1));
    put(fi, uint32_t(0));
    put(fi, uint32_t(5));
    h.func_info_len = static_cast<uint32_t>(fi.size());
    h.line_info_off = h.func_info_len;
    std::string out;
    put(out, h);
    out += fi;
    return out;
}

}   // namespace

std::string xdp_object(const std::vector<struct bpf_insn>& code, const char* section, const char* name,
                       const char* license)
{
    uint32_t sec_name_off = 0;
    const std::string btf = make_btf(name, section, sec_name_off);
    const std::string btf_ext = make_btf_ext(sec_name_off);
    const std::string text(reinterpret_cast<const char*>(code.data()), code.size() * sizeof(struct bpf_insn));
    const std::string lic = std::string(license) + '\0';

    strings sh;
    const uint32_t s_text = sh.add(section), s_lic = sh.add("license"), s_btf = sh.add(".BTF"),
                   s_btf_ext = sh.add(".BTF.ext"), s_sym = sh.add(".symtab"), s_str = sh.add(".strtab"),
                   s_shstr = sh.add(".shstrtab");
    strings st;
    const uint32_t n_fn = st.add(name);

    std::string symtab;
    put(symtab, Elf64_Sym{});
    Elf64_Sym fn{};
    fn.st_name = n_fn;
    fn.st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
    fn.st_shndx = 1;
    fn.st_size = text.size();
    put(symtab, fn);

    // The sections' bytes after the header, each aligned to 8, and their headers after them.
    std::string body(sizeof(Elf64_Ehdr), '\0');
    const auto place = [&](const std::string& bytes) {
        pad_to(body, 8);
        const auto at = static_cast<Elf64_Off>(body.size());
        body += bytes;
        return at;
    };
    const Elf64_Off o_text = place(text), o_lic = place(lic), o_btf = place(btf), o_btf_ext = place(btf_ext),
                    o_sym = place(symtab), o_str = place(st.bytes), o_shstr = place(sh.bytes);
    pad_to(body, 8);
    const auto shoff = static_cast<Elf64_Off>(body.size());

    const auto section_header = [&](uint32_t nm, uint32_t type, uint64_t flags, Elf64_Off off, size_t size,
                                    uint32_t link, uint32_t info, uint64_t align, uint64_t entsize) {
        Elf64_Shdr s{};
        s.sh_name = nm;
        s.sh_type = type;
        s.sh_flags = flags;
        s.sh_offset = off;
        s.sh_size = size;
        s.sh_link = link;
        s.sh_info = info;
        s.sh_addralign = align;
        s.sh_entsize = entsize;
        put(body, s);
    };
    section_header(0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0);
    section_header(s_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, o_text, text.size(), 0, 0, 8, 0);
    section_header(s_lic, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, o_lic, lic.size(), 0, 0, 1, 0);
    section_header(s_btf, SHT_PROGBITS, 0, o_btf, btf.size(), 0, 0, 4, 0);
    section_header(s_btf_ext, SHT_PROGBITS, 0, o_btf_ext, btf_ext.size(), 0, 0, 4, 0);
    section_header(s_sym, SHT_SYMTAB, 0, o_sym, symtab.size(), 6, 1, 8, sizeof(Elf64_Sym));
    section_header(s_str, SHT_STRTAB, 0, o_str, st.bytes.size(), 0, 0, 1, 0);
    section_header(s_shstr, SHT_STRTAB, 0, o_shstr, sh.bytes.size(), 0, 0, 1, 0);

    Elf64_Ehdr e{};
    std::memcpy(e.e_ident, ELFMAG, SELFMAG);
    e.e_ident[EI_CLASS] = ELFCLASS64;
    e.e_ident[EI_DATA] = ELFDATA2LSB;
    e.e_ident[EI_VERSION] = EV_CURRENT;
    e.e_type = ET_REL;
    e.e_machine = EM_BPF;
    e.e_version = EV_CURRENT;
    e.e_ehsize = sizeof(Elf64_Ehdr);
    e.e_shentsize = sizeof(Elf64_Shdr);
    e.e_shoff = shoff;
    e.e_shnum = 8;
    e.e_shstrndx = 7;
    std::memcpy(body.data(), &e, sizeof e);
    return body;
}

}   // namespace socketley::bpf
