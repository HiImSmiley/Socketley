#include "rsync_server.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <unordered_map>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include "../../../shared/util/deflate.h"
#include "../../../shared/util/inflate.h"

namespace socketley::storage::sftp
{

namespace
{

constexpr int32_t protocol = 31;
// The compat flags rsync's server sets from the client's -e.<letters> (compat.c).
constexpr uint32_t cf_inc_recurse = 1u << 0, cf_safe_flist = 1u << 3, cf_avoid_xattr = 1u << 4, cf_seed_fix = 1u << 5,
                   cf_inplace_partial = 1u << 6, cf_varint_flags = 1u << 7, cf_id0_names = 1u << 8;
// The file list's flags (rsync.h XMIT_*).
constexpr uint32_t x_top_dir = 1u << 0, x_same_mode = 1u << 1, x_extended = 1u << 2, x_same_uid = 1u << 3,
                   x_same_gid = 1u << 4, x_same_name = 1u << 5, x_long_name = 1u << 6, x_same_time = 1u << 7,
                   x_same_rdev_major = 1u << 8, x_hlinked = 1u << 9, x_user_name = 1u << 10,
                   x_group_name = 1u << 11, x_hlink_first = 1u << 12, x_mod_nsec = 1u << 13,
                   x_same_atime = 1u << 14, x_crtime_eq = 1u << 17;
// What a generator says of an entry (rsync.h ITEM_*).
constexpr uint16_t it_report_change = 1u << 1, it_report_size = 1u << 2, it_report_time = 1u << 3,
                   it_basis_follows = 1u << 11, it_xname_follows = 1u << 12, it_is_new = 1u << 13,
                   it_local_change = 1u << 14, it_transfer = 1u << 15;
constexpr uint32_t s_ifmt = 0170000, s_ifdir = 0040000, s_ifreg = 0100000, s_iflnk = 0120000;
constexpr size_t chunk = 32u << 10;
constexpr size_t read_piece = 256u << 10;
constexpr size_t max_entries = 1'000'000;
// File indexes with incremental recursion (rsync.h): the end of the lists, and a folder's list as this less its number.
constexpr int32_t ndx_flist_eof = -2, ndx_flist_offset = -101;
// The files the sender keeps in lists ahead of what the client has asked for.
constexpr size_t lookahead = 1000;
// Files received and being committed at once.
constexpr size_t settling_max = 32;
// Files whose state on the drive the generator asks for ahead of the one it is at.
constexpr size_t look_ahead = 16;

std::vector<std::string> words_of(std::string_view s)
{
    std::vector<std::string> out;
    std::string cur;
    bool in_word = false;
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i)
    {
        const char c = s[i];
        if (quote)
        {
            if (c == quote)
                quote = 0;
            else if (c == '\\' && quote == '"' && i + 1 < s.size())
                cur += s[++i];
            else
                cur += c;
            continue;
        }
        if (c == ' ' || c == '\t')
        {
            if (in_word)
                out.push_back(std::move(cur));
            cur.clear();
            in_word = false;
            continue;
        }
        in_word = true;
        if (c == '\'' || c == '"')
            quote = c;
        else if (c == '\\' && i + 1 < s.size())
            cur += s[++i];
        else
            cur += c;
    }
    if (in_word)
        out.push_back(std::move(cur));
    return out;
}

// rsync's rolling checksum (checksum.c get_checksum1): over signed bytes.
uint32_t sum1(const char* p, size_t n)
{
    uint32_t s1 = 0, s2 = 0;
    for (size_t i = 0; i < n; ++i)
    {
        s1 += static_cast<uint32_t>(static_cast<int32_t>(static_cast<signed char>(p[i])));
        s2 += s1;
    }
    return (s1 & 0xffff) + (s2 << 16);
}

// A block's strong checksum: MD5 of the seed (little-endian, where there is one) and the block, as protocol 30's
// proper seed order has it.
std::string sum2(const char* p, size_t n, uint32_t seed)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_MD_CTX* c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_md5(), nullptr);
    if (seed)
    {
        const unsigned char s[4] = {static_cast<unsigned char>(seed), static_cast<unsigned char>(seed >> 8),
                                    static_cast<unsigned char>(seed >> 16), static_cast<unsigned char>(seed >> 24)};
        EVP_DigestUpdate(c, s, 4);
    }
    EVP_DigestUpdate(c, p, n);
    EVP_DigestFinal_ex(c, out, &len);
    EVP_MD_CTX_free(c);
    return std::string(reinterpret_cast<char*>(out), len);
}

// The flags of a compressed token stream (token.c): the end of a file, a block's number whole or relative to the run
// before, with a count of the blocks after it, and a record of deflate's output, at most 16383 bytes.
constexpr uint8_t z_end = 0x00, z_long = 0x20, z_run_long = 0x21, z_data = 0x40, z_rel = 0x80, z_run_rel = 0xc0;
constexpr size_t z_record = 16383;

// A file's data as rsync's tokens: plain, a literal's length and its bytes, a block as -(k+1) and 0 at the end; or
// with -z ("zlibx"), literals as one deflate stream cut in records, each run of blocks one token, the stream flushed
// before each and the 00 00 ff ff that ends a flush left for the other side to put back.
class token_out
{
public:
    explicit token_out(bool zip)
    {
        if (zip)
            m_z = std::make_unique<deflater>();
    }

    void literal(std::string_view bytes, rsync::writer& w)
    {
        if (bytes.empty())
            return;
        if (!m_z)
        {
            while (!bytes.empty())
            {
                const size_t n = std::min(bytes.size(), chunk);
                w.i32(static_cast<int32_t>(n));
                w.raw(bytes.substr(0, n));
                bytes.remove_prefix(n);
            }
            return;
        }
        run_out(w);
        std::string z;
        m_z->compress(bytes, z);
        records(z, w);
        m_pending = true;
    }

    void block(int32_t k, rsync::writer& w)
    {
        if (!m_z)
        {
            w.i32(-k - 1);
            return;
        }
        flush(w);
        if (m_run_start >= 0 && k == m_run_end + 1 && k < m_run_start + 65536)
        {
            m_run_end = k;
            return;
        }
        run_out(w);
        m_run_start = m_run_end = k;
    }

    void end(rsync::writer& w)
    {
        if (!m_z)
        {
            w.i32(0);
            return;
        }
        flush(w);
        run_out(w);
        w.u8(z_end);
    }

private:
    // Every compress() ends on a byte: an empty stored block's header (one zero byte) is the flush whose lengths the
    // other side puts back.
    void flush(rsync::writer& w)
    {
        if (!m_pending)
            return;
        records(std::string_view("\0", 1), w);
        m_pending = false;
    }

    void run_out(rsync::writer& w)
    {
        if (m_run_start < 0)
            return;
        const int32_t rel = m_run_start - m_last_end, more = m_run_end - m_run_start;
        if (rel >= 0 && rel <= 63)
            w.u8(static_cast<uint8_t>((more ? z_run_rel : z_rel) + rel));
        else
        {
            w.u8(more ? z_run_long : z_long);
            w.i32(m_run_start);
        }
        if (more)
        {
            w.u8(static_cast<uint8_t>(more));
            w.u8(static_cast<uint8_t>(more >> 8));
        }
        m_last_end = m_run_end;
        m_run_start = -1;
    }

    static void records(std::string_view z, rsync::writer& w)
    {
        while (!z.empty())
        {
            const size_t n = std::min(z.size(), z_record);
            w.u8(static_cast<uint8_t>(z_data | (n >> 8)));
            w.u8(static_cast<uint8_t>(n));
            w.raw(z.substr(0, n));
            z.remove_prefix(n);
        }
    }

    std::unique_ptr<deflater> m_z;
    bool m_pending{false};
    int32_t m_run_start{-1}, m_run_end{-1}, m_last_end{0};
};

bool is_dir(uint32_t mode) { return (mode & s_ifmt) == s_ifdir; }
bool is_reg(uint32_t mode) { return (mode & s_ifmt) == s_ifreg; }
bool is_link(uint32_t mode) { return (mode & s_ifmt) == s_iflnk; }

// A file's x-amz-meta-mtime as rclone writes it: seconds since 1970, a fraction allowed.
bool mtime_of(const std::vector<std::pair<std::string, std::string>>& xa, int64_t& out)
{
    for (const auto& [k, v] : xa)
        if (k == "user.mtime" || k == "mtime")
        {
            int64_t s = 0;
            const auto r = std::from_chars(v.data(), v.data() + v.size(), s);
            if (r.ec == std::errc{})
            {
                out = s;
                return true;
            }
        }
    return false;
}

}   // namespace

struct md5_state
{
    EVP_MD_CTX* c{EVP_MD_CTX_new()};
    md5_state() { EVP_DigestInit_ex(c, EVP_md5(), nullptr); }
    ~md5_state() { EVP_MD_CTX_free(c); }
    md5_state(const md5_state&) = delete;
    md5_state& operator=(const md5_state&) = delete;
    void add(std::string_view b) { EVP_DigestUpdate(c, b.data(), b.size()); }
    std::string end()
    {
        unsigned char out[EVP_MAX_MD_SIZE];
        unsigned int len = 0;
        EVP_DigestFinal_ex(c, out, &len);
        return std::string(reinterpret_cast<char*>(out), len);
    }
};

// A compressed token stream read: the inflater over its records, the block numbers a run still owes.
struct token_in
{
    inflater z;
    bool inflating{false};    // fed records not all drawn out
    bool after_data{false};   // a record came since the last token, whose flush's 00 00 ff ff is put back
    int32_t token{0}, run{0};
};

bool rsync_server::before(const entry& a, const entry& b)
{
    if (a.name == b.name)
        return false;
    if (a.name == ".")
        return true;
    if (b.name == ".")
        return false;
    // Component by component: a folder (a parent, or the entry itself when it is one) after a file, then by its bytes,
    // a folder's with '/' after them.
    std::string_view x = a.name, y = b.name;
    while (true)
    {
        const size_t xs = x.find('/'), ys = y.find('/');
        const bool xdir = xs != std::string_view::npos || is_dir(a.mode);
        const bool ydir = ys != std::string_view::npos || is_dir(b.mode);
        if (xdir != ydir)
            return !xdir;
        std::string xc(x.substr(0, xs)), yc(y.substr(0, ys));
        if (xdir)
            xc += '/', yc += '/';
        if (xc != yc)
            return std::lexicographical_compare(xc.begin(), xc.end(), yc.begin(), yc.end(),
                                                [](char p, char q) {
                                                    return static_cast<unsigned char>(p) < static_cast<unsigned char>(q);
                                                });
        if (xs == std::string_view::npos || ys == std::string_view::npos)
            return xs == std::string_view::npos && ys != std::string_view::npos;
        x.remove_prefix(xs + 1);
        y.remove_prefix(ys + 1);
    }
}

std::unique_ptr<rsync_server> rsync_server::make(fs::backing& store, fs::who who, uint32_t uid, uint32_t gid,
                                                 std::string_view command, ssh::channel_out& out,
                                                 std::function<void()> kick)
{
    const std::vector<std::string> w = words_of(command);
    if (w.size() < 3 || (w[0] != "rsync" && !w[0].ends_with("/rsync")) || w[1] != "--server")
        return nullptr;
    auto s = std::make_unique<rsync_server>(store, std::move(who), uid, gid, out, std::move(kick));
    bool dot = false;
    std::string refused;
    for (size_t i = 2; i < w.size(); ++i)
    {
        const std::string& a = w[i];
        if (dot)
        {
            s->m_args.push_back(a);
            continue;
        }
        if (a == ".")
        {
            dot = true;
            continue;
        }
        if (a == "--sender")
            s->m_sender = true;
        // rsync sends --delete-excluded alone where nothing else names when to delete: it deletes too.
        else if (a == "--delete" || a == "--delete-during" || a == "--delete-delay" || a == "--delete-after" ||
                 a == "--delete-before" || a == "--delete-excluded")
        {
            s->m_delete = true;
            // Deletes before or after the transfer, and updates moved at the end, need the whole list at once.
            s->m_whole_list = s->m_whole_list || a == "--delete-after" || a == "--delete-before";
        }
        else if (a == "--delay-updates" || a == "--prune-empty-dirs")
            s->m_whole_list = true;
        else if (a == "--numeric-ids")
            s->m_numeric = true;
        else if (a == "--ignore-times")
            s->m_ignore_times = true;
        else if (a.starts_with("--")) {}
        else if (a.size() > 1 && a[0] == '-')
        {
            for (size_t k = 1; k < a.size(); ++k)
            {
                const char c = a[k];
                if (c == 'e')
                {
                    s->m_caps = a.substr(k + 1);
                    break;
                }
                switch (c)
                {
                    case 'r': s->m_recursive = true; break;
                    case 'd': s->m_dirs = true; break;
                    case 'l': s->m_links = true; break;
                    case 'p': s->m_perms = true; break;
                    case 't': s->m_times = true; break;
                    case 'o': s->m_owner = true; break;
                    case 'g': s->m_group = true; break;
                    case 'I': s->m_ignore_times = true; break;
                    case 'W': s->m_whole = true; break;
                    case 'c': s->m_checksum = true; break;
                    case 'n': s->m_dry = true; break;
                    case 'z': s->m_compress = true; break;
                    case 'm': s->m_whole_list = true; break;
                    case 'H': refused = "hard links (-H) are not kept on this drive"; break;
                    case 'A': refused = "ACLs (-A) are not kept on this drive"; break;
                    case 'X': refused = "extended attributes (-X) are not kept on this drive"; break;
                    default: break;   // -v, -i, -D, -x and the like change nothing the server does here
                }
            }
        }
    }
    if (!dot || s->m_args.empty())
        return nullptr;
    // The client's version first, ours beside it, as both sides send theirs at once.
    s->m_w.i32(protocol);
    s->m_out.send(s->m_w.take());
    if (!refused.empty())
        s->m_args.insert(s->m_args.begin(), "\x01" + refused);
    return s;
}

rsync_server::rsync_server(fs::backing& store, fs::who who, uint32_t uid, uint32_t gid, ssh::channel_out& out,
                           std::function<void()> kick)
    : m_store(store), m_who(std::move(who)), m_uid(uid), m_gid(gid), m_out(out), m_kick(std::move(kick)),
      m_alive(std::make_shared<bool>(true))
{
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&m_seed), sizeof m_seed) != 1 || m_seed == 0)
        m_seed = 0x5eed5eed;
}

rsync_server::~rsync_server()
{
    *m_alive = false;
}

void rsync_server::kick()
{
    if (m_kick)
        m_kick();
}

void rsync_server::put(std::string_view bytes)
{
    // Every byte after the handshake goes in MSG_DATA frames.
    while (!bytes.empty())
    {
        const size_t n = std::min<size_t>(bytes.size(), 0xFFFFFF);
        m_out.send(rsync::mux_header(rsync::msg_data, static_cast<uint32_t>(n)));
        m_out.send(bytes.substr(0, n));
        bytes.remove_prefix(n);
    }
}

void rsync_server::put_msg(uint8_t tag, std::string_view text)
{
    m_out.send(rsync::mux_header(tag, static_cast<uint32_t>(text.size())));
    m_out.send(text);
}

void rsync_server::fail(std::string why)
{
    if (m_stage == stage::done)
        return;
    m_failed = true;
    // An error the client prints as rsync's own ("rsync: ..."), then the exit status rsync gives a protocol error.
    if (m_muxed_in || m_stage >= stage::filters)
        put_msg(rsync::msg_error, "rsync: " + why + "\n");
    else
        m_out.send_stderr("rsync: " + why + "\n");
    finish(12);
}

void rsync_server::finish(int status)
{
    if (m_stage == stage::done)
        return;
    m_stage = stage::done;
    m_out.exit(static_cast<uint32_t>(status));
}

void rsync_server::data(std::string_view bytes)
{
    if (m_stage == stage::done)
        return;
    m_raw.append(bytes);
    run();
}

void rsync_server::eof()
{
    m_eof = true;
    // Asked again once the files being committed are (settled).
    if (m_busy || m_settling > 0)
        return;
    // A client that closed its side has nothing more to say: done where it may end (an empty list, the goodbye),
    // cut short anywhere else.
    const bool may_end = m_stage == stage::goodbye || (m_stage == stage::files && m_in.empty() && !m_in_file);
    finish(m_failed ? 23 : may_end ? 0 : 12);
}

void rsync_server::drained()
{
    if (auto more = std::exchange(m_more, {}))
        more();
}

// The raw bytes as the handshake reads them, or their MSG_DATA once the client multiplexes; false on a bad frame.
bool rsync_server::take_raw()
{
    if (!m_muxed_in)
        return true;
    while (true)
    {
        uint8_t tag = 0;
        std::string_view payload;
        size_t used = 0;
        bool bad = false;
        if (!rsync::take_mux(m_raw, tag, payload, used, bad))
        {
            if (bad)
            {
                fail("a frame of the protocol that is none");
                return false;
            }
            return true;
        }
        if (tag == rsync::msg_data)
            m_in.append(payload);
        else if (tag == rsync::msg_error || tag == rsync::msg_error_exit)
            m_failed = true;
        m_raw.erase(0, used);
    }
}

void rsync_server::run()
{
    while (!m_busy && m_stage != stage::done)
    {
        if (m_stage == stage::version)
        {
            if (m_raw.size() < 4)
                return;
            rsync::reader r(m_raw);
            int32_t v = 0;
            r.i32(v);
            m_raw.erase(0, 4);
            if (v < 30)
            {
                fail("this server speaks rsync protocol 30 and later (rsync 3.0 on); the client has " +
                     std::to_string(v));
                return;
            }
            if (!m_args.empty() && m_args.front().starts_with('\x01'))
            {
                fail(m_args.front().substr(1));
                return;
            }
            uint32_t cf = 0;
            const auto has = [&](char c) { return m_caps.find(c) != std::string::npos; };
            if (has('f'))
                cf |= cf_safe_flist;
            if (has('x'))
                cf |= cf_avoid_xattr;
            if (has('C'))
                cf |= cf_seed_fix;
            if (has('I'))
                cf |= cf_inplace_partial;
            if (has('u'))
                cf |= cf_id0_names;
            // The file list a folder at a time, as rsync does where both sides can: the client's 'i', a recursive
            // run, and as the receiver no option that needs the whole list first.
            if (has('i') && m_recursive && (m_sender || !m_whole_list))
            {
                cf |= cf_inc_recurse;
                m_inc = true;
            }
            if (!has('v'))
            {
                fail("this server takes rsync 3.2 and later, which negotiate their checksum");
                return;
            }
            cf |= cf_varint_flags;
            m_caps_flags = cf;
            m_w.varint(static_cast<int32_t>(cf));
            // The checksums, and the compressions where -z asked for one: MD5 alone; zlib's stream without the
            // matched blocks in its history (rsync's zlibx), which every rsync since 3.1.1 speaks, or none.
            m_w.vstring("md5");
            if (m_compress)
                m_w.vstring("zlibx none");
            m_out.send(m_w.take());
            m_stage = stage::strings;
            continue;
        }
        if (m_stage == stage::strings)
        {
            rsync::reader r(m_raw);
            std::string sums, zips;
            if (!r.vstring(sums, 1024) || (m_compress && !r.vstring(zips, 1024)))
                return;
            m_raw.erase(0, r.used());
            if (sums.find("md5") == std::string::npos)
            {
                fail("the client offers no checksum this server has (MD5)");
                return;
            }
            // Both sides take the client's first choice the server has.
            if (m_compress)
            {
                std::string choice;
                for (const std::string& z : words_of(zips))
                    if (z == "zlibx" || z == "none")
                    {
                        choice = z;
                        break;
                    }
                if (choice.empty())
                {
                    fail("the client offers no compression this server has (zlibx, or none): " + zips);
                    return;
                }
                m_zip = choice == "zlibx";
            }
            m_w.i32(static_cast<int32_t>(m_seed));
            m_out.send(m_w.take());
            m_muxed_in = true;
            // A sender reads the client's filter rules always, a receiver where it deletes by them.
            m_stage = m_sender || m_delete ? stage::filters : stage::flist;
            continue;
        }
        if (!take_raw())
            return;
        bool progressed = false;
        switch (m_stage)
        {
            case stage::filters:
                progressed = read_filters();
                break;
            case stage::flist:
                progressed = read_flist();
                break;
            case stage::ids:
                progressed = read_ids();
                break;
            case stage::files:
                progressed = read_files();
                break;
            case stage::sending:
                progressed = serve_requests();
                break;
            case stage::goodbye:
            {
                rsync::reader r(m_in);
                auto st = m_rd_ndx;
                int32_t n = 0;
                if (!r.ndx(st, n))
                    return;
                m_in.erase(0, r.used());
                m_rd_ndx = st;
                progressed = true;
                if (m_sender)
                {
                    // The client's goodbye, ours back, and its last.
                    if (++m_dones_in == 1)
                    {
                        m_w.ndx(rsync::ndx_done);
                        put(m_w.take());
                    }
                    else
                        finish(m_failed ? 23 : 0);
                }
                else
                    finish(m_failed ? 23 : 0);
                break;
            }
            default:
                return;
        }
        if (!progressed)
            return;
    }
}

// ─── receiving ──────────────────────────────────────────────────────────────

bool rsync_server::read_filters()
{
    // The client's filter rules, each a length and its text, ended by a length of 0.
    while (true)
    {
        if (m_in.size() < 4)
            return false;
        rsync::reader r(m_in);
        int32_t len = 0;
        r.i32(len);
        if (len < 0 || len > 4096)
        {
            fail("a filter rule that is none");
            return false;
        }
        if (len == 0)
        {
            m_in.erase(0, 4);
            break;
        }
        if (m_in.size() < 4 + static_cast<size_t>(len))
            return false;
        m_filters.emplace_back(m_in.substr(4, static_cast<size_t>(len)));
        m_in.erase(0, 4 + static_cast<size_t>(len));
        if (std::string why; m_rules_why.empty() && !m_rules.add(m_filters.back(), why))
            m_rules_why = why;
    }
    if (m_sender)
    {
        m_busy = true;
        build_list(0);
        return false;
    }
    m_stage = stage::flist;
    return true;
}

bool rsync_server::read_flist()
{
    while (true)
    {
        rsync::reader r(m_in);
        int32_t flags = 0;
        if (!r.varint(flags))
            return false;
        if (flags == 0)
        {
            int32_t err = 0;
            if (!r.varint(err))
                return false;
            m_in.erase(0, r.used());
            if (m_reading_dir >= 0)
            {
                list_read();
                return false;
            }
            // With incremental recursion the names of ids come with the entries, and no lists follow.
            m_ids_left = m_inc ? 0 : (m_owner && !m_numeric ? 1 : 0) + (m_group && !m_numeric ? 1 : 0);
            m_stage = stage::ids;
            return true;
        }
        const auto xf = static_cast<uint32_t>(flags);
        uint8_t l1 = 0;
        int32_t l2 = 0;
        if (xf & x_same_name)
        {
            if (!r.u8(l1))
                return false;
        }
        if (xf & x_long_name)
        {
            if (!r.varint(l2))
                return false;
        }
        else
        {
            uint8_t b = 0;
            if (!r.u8(b))
                return false;
            l2 = b;
        }
        std::string_view tail;
        if (l1 > m_last_name.size() || l2 < 0 || l2 > 4096 || !r.raw(static_cast<size_t>(l2), tail))
        {
            if (l1 > m_last_name.size() || l2 < 0 || l2 > 4096)
                fail("a file list entry whose name is none");
            return false;
        }
        entry e;
        e.name = m_last_name.substr(0, l1) + std::string(tail);
        if (xf & (x_hlinked | x_hlink_first))
        {
            fail("hard links are not kept on this drive");
            return false;
        }
        int64_t size = 0;
        if (!r.varlong(size, 3))
            return false;
        e.size = static_cast<uint64_t>(std::max<int64_t>(0, size));
        if (!(xf & x_same_time))
        {
            if (!r.varlong(e.mtime, 4))
                return false;
        }
        else
            e.mtime = m_prev_mtime;
        if (xf & x_mod_nsec)
        {
            int32_t ns = 0;
            if (!r.varint(ns))
                return false;
        }
        if (!(xf & x_same_mode))
        {
            int32_t m = 0;
            if (!r.i32(m))
                return false;
            e.mode = static_cast<uint32_t>(m);
        }
        else
            e.mode = m_prev_mode;
        if (m_owner && !(xf & x_same_uid))
        {
            int32_t id = 0;
            if (!r.varint(id))
                return false;
            if (xf & x_user_name)
            {
                uint8_t n = 0;
                std::string_view nm;
                if (!r.u8(n) || !r.raw(n, nm))
                    return false;
            }
        }
        if (m_group && !(xf & x_same_gid))
        {
            int32_t id = 0;
            if (!r.varint(id))
                return false;
            if (xf & x_group_name)
            {
                uint8_t n = 0;
                std::string_view nm;
                if (!r.u8(n) || !r.raw(n, nm))
                    return false;
            }
        }
        // A device or a special file's numbers, which a drive keeps no such file for.
        if ((e.mode & s_ifmt) == 0020000 || (e.mode & s_ifmt) == 0060000)
        {
            int32_t major = 0, minor = 0;
            if (!(xf & x_same_rdev_major) && !r.varint(major))
                return false;
            if (!r.varint(minor))
                return false;
        }
        if (m_links && is_link(e.mode))
        {
            int32_t n = 0;
            std::string_view to;
            if (!r.varint(n) || n < 0 || n > 4096 || !r.raw(static_cast<size_t>(n), to))
                return false;
            e.link = std::string(to);
        }
        if (m_checksum && is_reg(e.mode))
        {
            std::string_view sum;
            if (!r.raw(16, sum))
                return false;
        }
        m_in.erase(0, r.used());
        m_last_name = e.name;
        // A name that climbs, or begins at the root, is refused, as rsync's own receiver refuses it.
        if (e.name.empty() || e.name.front() == '/' || e.name == ".." || e.name.starts_with("../") ||
            e.name.find("/../") != std::string::npos || e.name.ends_with("/.."))
        {
            fail("a file name that leaves the destination: " + e.name);
            return false;
        }
        e.top = (xf & x_top_dir) != 0;
        m_prev_mtime = e.mtime;
        m_prev_mode = e.mode;
        m_incoming.push_back(std::move(e));
        if (m_incoming.size() > max_entries)
        {
            fail(m_inc ? "more than a million files in one folder" : "more than a million files in one run");
            return false;
        }
    }
}

bool rsync_server::read_ids()
{
    // Each id list: an id and its name, ended by 0, then the name of id 0 where the client sends it.
    while (m_ids_left > 0)
    {
        rsync::reader r(m_in);
        while (true)
        {
            int32_t id = 0;
            if (!r.varint(id))
                return false;
            if (id == 0)
                break;
            uint8_t n = 0;
            std::string_view nm;
            if (!r.u8(n) || !r.raw(n, nm))
                return false;
        }
        if (m_caps_flags & cf_id0_names)
        {
            uint8_t n = 0;
            std::string_view nm;
            if (!r.u8(n) || !r.raw(n, nm))
                return false;
        }
        m_in.erase(0, r.used());
        --m_ids_left;
    }
    // Both sides number the entries in rsync's order.
    std::stable_sort(m_incoming.begin(), m_incoming.end(), before);
    m_incoming.erase(std::unique(m_incoming.begin(), m_incoming.end(),
                                 [](const entry& a, const entry& b) { return a.name == b.name; }),
                     m_incoming.end());
    if (!resolve_path(m_store, m_who, m_args.back(), m_dest, true))
    {
        fail(m_args.back() + ": the destination is no share of yours");
        return false;
    }
    m_stage = stage::generate;
    m_busy = true;
    // One file and a destination that is no folder: the file goes to the destination's name.
    const bool one_file = m_incoming.size() == 1 && !is_dir(m_incoming[0].mode);
    // The first list taken in and generated; with incremental recursion "." is its folder, its extras deleted first.
    const auto go = [this]()
    {
        const bool dot = !m_incoming.empty() && m_incoming.front().name == ".";
        start_list(std::exchange(m_incoming, {}), -1);
        const flist f = m_flists.back();
        m_gen_end = f.start + f.count;
        m_gen_done = [this]()
        {
            if (m_inc)
                m_flists.back().generated = true;
            else
            {
                // The end of the first phase; the client then sends what was asked for.
                m_w.ndx(rsync::ndx_done);
                put(m_w.take());
            }
            m_stage = stage::files;
            m_busy = false;
            lists_done();
            run();
            kick();
        };
        if (m_inc && dot)
            delete_extras(f.start, [this, at = f.start]() { generate(at); });
        else
            generate(f.start);
    };
    if (m_dest.root || m_dest.share_root)
    {
        m_dest_is_dir = true;
        go();
        return false;
    }
    auto alive = m_alive;
    m_store.stat(m_who, m_dest.share, m_dest.key, [this, alive, one_file, go](fs::node n)
    {
        if (!*alive)
            return;
        m_dest_is_dir = !(one_file && (n.err != fs::fs_err::ok || !n.directory));
        if (!m_dest_is_dir)
        {
            go();
            return;
        }
        if (n.err == fs::fs_err::ok && n.directory)
        {
            go();
            return;
        }
        m_store.make_folder(m_who, m_dest.share, m_dest.key, [this, alive, go](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok && e != fs::fs_err::exists)
            {
                fail(m_args.back() + ": the destination folder cannot be made");
                return;
            }
            go();
        });
    });
    return false;
}

// ─── the lists of a run ─────────────────────────────────────────────────────

void rsync_server::start_list(std::vector<entry> items, int32_t parent)
{
    if (m_inc)
    {
        // rsync numbers a list from one past the end of the one before: the place between is its folder.
        entry gap;
        gap.gap = true;
        if (parent >= 0)
        {
            gap.name = m_dir_list[static_cast<size_t>(parent)].name;
            gap.mode = s_ifdir | 0755;
            gap.where = m_dir_list[static_cast<size_t>(parent)].where;
        }
        m_list.push_back(std::move(gap));
    }
    flist f;
    f.start = ndx_end();
    f.count = items.size();
    for (entry& e : items)
        m_list.push_back(std::move(e));
    m_flists.push_back(f);
    add_dirs(f.start, f.start + f.count, parent);
}

void rsync_server::add_dirs(size_t from, size_t to, int32_t parent)
{
    int32_t prev = -1;
    for (size_t n = from; n < to; ++n)
    {
        const entry& e = at(n);
        if (!is_dir(e.mode))
            continue;
        dir_node d;
        d.name = e.name;
        d.where = e.where;
        d.parent = parent;
        m_dir_list.push_back(std::move(d));
        const auto me = static_cast<int32_t>(m_dir_list.size() - 1);
        // "." is numbered with the folders but is no folder of the tree.
        if (e.name == ".")
            continue;
        if (prev >= 0)
            m_dir_list[static_cast<size_t>(prev)].next_sibling = me;
        else if (parent >= 0)
            m_dir_list[static_cast<size_t>(parent)].first_child = me;
        else if (m_send_dir < 0)
            m_send_dir = me;
        prev = me;
    }
}

void rsync_server::free_front()
{
    if (m_flists.empty())
        return;
    m_flists.pop_front();
    // Up to the next list's folder, which stays as its entry before its first.
    const size_t keep = m_flists.empty() ? ndx_end() : m_flists.front().start - 1;
    while (m_base < keep && !m_list.empty())
    {
        m_basis.erase(m_base);
        m_list.pop_front();
        ++m_base;
    }
}

void rsync_server::count_got(size_t ndx)
{
    for (flist& f : m_flists)
        if (ndx >= f.start && ndx < f.start + f.count)
        {
            ++f.got;
            return;
        }
}

// The receiver's side of a list's end (generator.c check_for_finished_files): the first list not yet told done,
// once generated and all its files have come, is told so -- unless it is the one the client may still add to,
// which is told only once the client has said no list follows. Each but the last is answered by the client, which
// is no phase's end and comes after whatever else the client says of that list: the list is let go of then.
void rsync_server::lists_done()
{
    if (!m_inc || m_stage == stage::done)
        return;
    while (m_told < m_flists.size())
    {
        const flist& f = m_flists[m_told];
        if (!f.generated || f.got < f.asked)
            return;
        if (m_told + 1 == m_flists.size() && !m_flist_eof)
            return;
        m_w.ndx(rsync::ndx_done);
        put(m_w.take());
        if (++m_told < m_flists.size())
            ++m_echoes_owed;
    }
}

// Another folder's list read: taken in after its folder, the extras of the folder deleted, its entries generated.
void rsync_server::list_read()
{
    std::stable_sort(m_incoming.begin(), m_incoming.end(), before);
    m_incoming.erase(std::unique(m_incoming.begin(), m_incoming.end(),
                                 [](const entry& a, const entry& b) { return a.name == b.name; }),
                     m_incoming.end());
    for (const entry& e : m_incoming)
    {
        const std::string& dir = m_dir_list[static_cast<size_t>(m_reading_dir)].name;
        if (e.name.size() <= dir.size() + 1 || e.name.compare(0, dir.size(), dir) != 0 || e.name[dir.size()] != '/')
        {
            fail("a file list for " + dir + " that names " + e.name);
            return;
        }
    }
    const int32_t parent = std::exchange(m_reading_dir, -1);
    start_list(std::exchange(m_incoming, {}), parent);
    const flist f = m_flists.back();
    m_stage = stage::generate;
    m_busy = true;
    m_gen_end = f.start + f.count;
    m_gen_done = [this]()
    {
        m_flists.back().generated = true;
        m_stage = stage::files;
        m_busy = false;
        lists_done();
        run();
        kick();
    };
    delete_extras(f.start - 1, [this, at = f.start]() { generate(at); });
}

// The drive's key of an entry under the destination.
std::string rsync_server::key_of_entry(const entry& e) const
{
    if (!m_dest_is_dir)
        return m_dest.key;
    std::string base = m_dest.key;
    if (!base.empty() && base.back() != '/')
        base += '/';
    return e.name == "." ? base : base + e.name + (is_dir(e.mode) ? "/" : "");
}

bool rsync_server::dest_target(const entry& e, target& t, bool folder) const
{
    if (!m_dest_is_dir)
    {
        t = m_dest;
        return true;
    }
    const std::string path = m_dest.path == "/" ? "/" + e.name : m_dest.path + "/" + e.name;
    return resolve_path(m_store, m_who, e.name == "." ? m_dest.path : path, t, folder);
}

// The entries one after the other: folders made, links set, files asked for where they differ.
void rsync_server::generate(size_t i)
{
    if (m_stage == stage::done)
        return;
    if (i == m_gen_end)
    {
        if (auto done = std::exchange(m_gen_done, {}))
            done();
        return;
    }
    const entry& e = at(i);
    auto alive = m_alive;
    const auto next = [this, alive, i]()
    {
        if (*alive)
            generate(i + 1);
    };
    target t;
    if (!dest_target(e, t, is_dir(e.mode)))
    {
        put_msg(rsync::msg_error, "rsync: " + e.name + ": no name this drive can keep\n");
        m_failed = true;
        next();
        return;
    }
    const auto itemize = [this, i](uint16_t iflags)
    {
        m_w.ndx(static_cast<int32_t>(i));
        m_w.u8(static_cast<uint8_t>(iflags));
        m_w.u8(static_cast<uint8_t>(iflags >> 8));
        put(m_w.take());
    };
    // With incremental recursion a folder's extras go once its own list has come (list_read).
    const auto extras = [this, i, next]()
    {
        if (m_inc)
            next();
        else
            delete_extras(i, next);
    };
    if (is_dir(e.mode))
    {
        if (t.root || t.share_root || e.name == ".")
        {
            extras();
            return;
        }
        if (t.share.read_only)
        {
            put_msg(rsync::msg_error, "rsync: " + e.name + ": the share is read-only\n");
            m_failed = true;
            next();
            return;
        }
        m_store.make_folder(m_who, t.share, t.key, [this, alive, i, itemize, extras](fs::fs_err err)
        {
            if (!*alive)
                return;
            if (err == fs::fs_err::ok)
                itemize(it_local_change | it_is_new);
            else if (err != fs::fs_err::exists)
            {
                put_msg(rsync::msg_error, "rsync: " + at(i).name + ": the folder cannot be made\n");
                m_failed = true;
            }
            extras();
        });
        return;
    }
    if (t.root || t.share_root)
    {
        next();
        return;
    }
    if (is_link(e.mode))
    {
        if (!m_links || m_dry)
        {
            next();
            return;
        }
        const std::string want = (e.link.starts_with("/") ? "abs:" : "rel:") + e.link;
        const auto set_link = [this, alive, t, want, itemize, next](bool made)
        {
            m_store.set_link(m_who, t.share, t.key, want, [alive, made, itemize, next](fs::fs_err)
            {
                if (!*alive)
                    return;
                itemize(static_cast<uint16_t>(it_local_change | it_report_change | (made ? it_is_new : 0)));
                next();
            });
        };
        // A link that is there already is pointed again where it differs; a new one is made empty first.
        m_store.stat(m_who, t.share, t.key, [this, alive, t, want, set_link, next](fs::node n)
        {
            if (!*alive)
                return;
            if (n.err == fs::fs_err::ok && !n.directory)
            {
                if (n.link == want)
                    next();
                else
                    set_link(false);
                return;
            }
            m_store.stage(m_who, t.share, t.key, false, [alive, set_link, next](fs::fs_err err, std::shared_ptr<fs::staging> st)
            {
                if (!*alive)
                    return;
                if (err != fs::fs_err::ok || !st)
                {
                    next();
                    return;
                }
                // The staging let go of before the link is set, so the store does not take that for another's change.
                auto hold = std::make_shared<std::shared_ptr<fs::staging>>(std::move(st));
                (*hold)->commit([alive, hold, set_link, next](fs::fs_err ce)
                {
                    hold->reset();
                    if (!*alive)
                        return;
                    if (ce != fs::fs_err::ok)
                        next();
                    else
                        set_link(true);
                });
            });
        });
        return;
    }
    if (!is_reg(e.mode))
    {
        next();
        return;
    }
    generate_file(i, t, next);
}

// A file's state on the drive, asked ahead of the generator (look_ahead files at once), as each costs a round trip
// to its shard: its node, and the time rsync last kept for it where its size is the client's.
void rsync_server::look(size_t i)
{
    if (m_looks.contains(i) || !has(i))
        return;
    const entry& e = at(i);
    target t;
    if (e.gap || !is_reg(e.mode) || !dest_target(e, t, false) || t.root || t.share_root)
        return;
    auto l = std::make_shared<looked>();
    m_looks[i] = l;
    auto alive = m_alive;
    const auto ready = [l]()
    {
        l->done = true;
        if (auto w = std::exchange(l->waiter, {}))
            w();
    };
    const uint64_t size = e.size;
    m_store.stat(m_who, t.share, t.key, [this, alive, l, t, size, ready](fs::node n)
    {
        if (!*alive)
            return;
        l->n = n;
        l->kept = n.mtime_ms / 1000;
        const bool exists = n.err == fs::fs_err::ok && !n.directory;
        if (!exists || m_ignore_times || n.size != size)
        {
            ready();
            return;
        }
        m_store.xattrs(m_who, t.share, t.key, [alive, l, ready](fs::fs_err xe, std::vector<std::pair<std::string, std::string>> xa)
        {
            if (!*alive)
                return;
            if (xe == fs::fs_err::ok)
                mtime_of(xa, l->kept);
            ready();
        });
    });
}

void rsync_server::generate_file(size_t i, const target& t, std::function<void()> next)
{
    for (size_t k = i; k < m_gen_end && k < i + look_ahead; ++k)
        look(k);
    const auto it = m_looks.find(i);
    if (it == m_looks.end())
    {
        next();
        return;
    }
    const std::shared_ptr<looked> l = it->second;
    auto decide = [this, i, t, l, next]()
    {
        m_looks.erase(i);
        const fs::node& n = l->n;
        const entry& e = at(i);
        const bool exists = n.err == fs::fs_err::ok && !n.directory;
        const auto ask = [this, i, exists, next]()
        {
            const entry& f = at(i);
            if (m_dry)
            {
                next();
                return;
            }
            m_w.ndx(static_cast<int32_t>(i));
            const uint16_t iflags = static_cast<uint16_t>(it_transfer | (exists ? it_report_size | it_report_time : it_is_new));
            m_w.u8(static_cast<uint8_t>(iflags));
            m_w.u8(static_cast<uint8_t>(iflags >> 8));
            // No blocks of a basis: the client sends the file whole.
            for (int k = 0; k < 4; ++k)
                m_w.i32(0);
            put(m_w.take());
            m_total_size += f.size;
            if (!m_flists.empty())
                ++m_flists.back().asked;
            next();
        };
        // A file the drive has in another state is asked for against its blocks, unless -W asks for it whole.
        if (exists && !m_ignore_times && n.size == e.size && m_times && l->kept == e.mtime)
        {
            // The same size and the same time (the one rsync last kept, or the object's): the file is as it is.
            next();
            return;
        }
        if (!exists || m_whole || m_dry || n.size == 0)
        {
            ask();
            return;
        }
        send_sums(i, t, n.size, static_cast<uint16_t>(it_transfer | it_report_size | it_report_time), next);
    };
    if (l->done)
        decide();
    else
        l->waiter = std::move(decide);
}

void rsync_server::send_sums(size_t i, const target& t, uint64_t size, uint16_t iflags, std::function<void()> next)
{
    // rsync's block size: 700 bytes up to 490,000, else about the square root, a multiple of 8, at most 128 KiB.
    uint64_t bl = 700;
    if (size > 700ull * 700ull)
    {
        uint64_t r = 1;
        while (r * r < size)
            r <<= 1;
        while ((r >> 1) * (r >> 1) >= size)
            r >>= 1;
        bl = std::min<uint64_t>((r + 7) & ~uint64_t{7}, 1u << 17);
    }
    basis b;
    b.blength = static_cast<int32_t>(bl);
    b.count = static_cast<int32_t>((size + bl - 1) / bl);
    b.remainder = static_cast<int32_t>(size % bl);
    if (b.count > (1 << 24))
    {
        next();
        return;
    }
    struct pass
    {
        rsync::writer w;
        std::string block;
        uint64_t off{0};
        bool whole{false};
    };
    auto p = std::make_shared<pass>();
    p->w.i32(b.count);
    p->w.i32(b.blength);
    p->w.i32(16);
    p->w.i32(b.remainder);
    auto alive = m_alive;
    auto step = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> w_step = step;
    *step = [this, alive, i, t, size, iflags, b, p, w_step, next]()
    {
        // Held by what calls it next, not by itself, so it goes once nothing will.
        auto step = w_step.lock();
        if (!step)
            return;
        if (!*alive)
            return;
        if (p->off >= size)
        {
            if (!p->block.empty())
            {
                p->w.i32(static_cast<int32_t>(sum1(p->block.data(), p->block.size())));
                p->w.raw(sum2(p->block.data(), p->block.size(), m_seed));
            }
            if (p->whole)
                m_basis.erase(i);
            else
                m_basis[i] = b;
            m_w.ndx(static_cast<int32_t>(i));
            m_w.u8(static_cast<uint8_t>(iflags));
            m_w.u8(static_cast<uint8_t>(iflags >> 8));
            put(m_w.take());
            put(p->w.take());
            m_total_size += at(i).size;
            if (!m_flists.empty())
                ++m_flists.back().asked;
            next();
            return;
        }
        const auto len = static_cast<uint32_t>(std::min<uint64_t>(read_piece, size - p->off));
        m_store.read(m_who, t.share, t.key, p->off, len, [this, alive, b, p, step, next](fs::fs_err e, std::string got)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok || got.empty())
            {
                // The drive's copy cannot be read: the file is asked for whole after all.
                p->off = UINT64_MAX;
                p->whole = true;
                p->block.clear();
                p->w = rsync::writer();
                for (int k = 0; k < 4; ++k)
                    p->w.i32(0);
                (*step)();
                return;
            }
            p->off += got.size();
            std::string_view rest = got;
            const auto bl = static_cast<size_t>(b.blength);
            while (!rest.empty())
            {
                const size_t take = std::min(rest.size(), bl - p->block.size());
                p->block.append(rest.substr(0, take));
                rest.remove_prefix(take);
                if (p->block.size() == bl)
                {
                    p->w.i32(static_cast<int32_t>(sum1(p->block.data(), bl)));
                    p->w.raw(sum2(p->block.data(), bl, m_seed));
                    p->block.clear();
                }
            }
            (*step)();
        });
    };
    (*step)();
}

// With --delete: what the destination folder of entry `dir` holds that the list does not name, removed, unless a
// filter rule shields it (an exclude or a protect rule the client sent, matched as rsync's receiver matches it).
void rsync_server::delete_extras(size_t dir, std::function<void()> next)
{
    if (!m_delete || m_dry || !(m_recursive || m_dirs))
    {
        next();
        return;
    }
    if (!m_rules_why.empty())
    {
        if (!std::exchange(m_rules_said, true))
            put_msg(rsync::msg_error, "rsync: " + m_rules_why + "; nothing is deleted\n");
        next();
        return;
    }
    const entry& d = at(dir);
    const std::string prefix = d.name == "." ? std::string() : d.name + "/";
    auto named = std::make_shared<std::set<std::string>>();
    for (const entry& e : m_list)
        if (e.name.size() > prefix.size() && e.name.compare(0, prefix.size(), prefix) == 0 &&
            e.name.find('/', prefix.size()) == std::string::npos)
            named->insert(e.name.substr(prefix.size()));
    target t;
    if (!dest_target(d, t, true))
    {
        next();
        return;
    }
    std::string key = t.key;
    if (!key.empty() && key.back() != '/')
        key += '/';
    struct pass
    {
        std::vector<std::pair<std::string, bool>> gone;
        std::string cursor;
    };
    auto p = std::make_shared<pass>();
    auto alive = m_alive;
    auto page = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> w_page = page;
    auto remove_all = std::make_shared<std::function<void(size_t)>>();
    std::weak_ptr<std::function<void(size_t)>> w_remove_all = remove_all;
    *remove_all = [this, alive, t, key, prefix, p, next, w_remove_all](size_t k)
    {
        // Held by what calls it next, not by itself, so it goes once nothing will.
        auto remove_all = w_remove_all.lock();
        if (!remove_all)
            return;
        if (!*alive)
            return;
        if (k == p->gone.size())
        {
            next();
            return;
        }
        const std::string name = p->gone[k].first;
        const bool folder = p->gone[k].second;
        const auto on = [alive, k, remove_all](auto&&...)
        {
            if (*alive)
                (*remove_all)(k + 1);
        };
        // A folder is gone through and removed once empty, as the drive removes a folder alone (and a rule may keep
        // something in it).
        if (folder)
        {
            prune(t.share, key + name + "/", prefix + name, [this, alive, t, key, name, on](bool empty)
            {
                if (!*alive)
                    return;
                if (!empty)
                {
                    on();
                    return;
                }
                m_store.remove(m_who, t.share, key + name + "/", false, on);
            });
            return;
        }
        m_store.remove(m_who, t.share, key + name, false, on);
    };
    *page = [this, alive, t, key, prefix, p, named, w_page, remove_all]()
    {
        // Held by what calls it next, not by itself, so it goes once nothing will.
        auto page = w_page.lock();
        if (!page)
            return;
        m_store.list(m_who, t.share, key, p->cursor, 1000,
                     [this, alive, prefix, p, named, page, remove_all](fs::fs_err e, std::vector<fs::entry> got, std::string nx)
        {
            if (!*alive)
                return;
            if (e == fs::fs_err::ok)
                for (const fs::entry& x : got)
                    if (!named->contains(x.name) &&
                        m_rules.check(prefix + x.name, x.n.directory, m_dest.path, false) >= 0)
                        p->gone.emplace_back(x.name, x.n.directory);
            if (e == fs::fs_err::ok && !nx.empty())
            {
                p->cursor = std::move(nx);
                (*page)();
                return;
            }
            (*remove_all)(0);
        });
    };
    (*page)();
}

void rsync_server::prune(fs::share share, std::string key, std::string rel, std::function<void(bool)> done)
{
    struct pass
    {
        std::vector<std::pair<std::string, bool>> items;
        std::string cursor;
        bool kept{false};
    };
    auto p = std::make_shared<pass>();
    auto alive = m_alive;
    auto page = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> w_page = page;
    auto each = std::make_shared<std::function<void(size_t)>>();
    std::weak_ptr<std::function<void(size_t)>> w_each = each;
    *each = [this, alive, share, key, rel, p, done, w_each](size_t k)
    {
        // Held by what calls it next, not by itself, so it goes once nothing will.
        auto each = w_each.lock();
        if (!each)
            return;
        if (!*alive)
            return;
        if (k == p->items.size())
        {
            done(!p->kept);
            return;
        }
        const std::string name = p->items[k].first;
        const bool folder = p->items[k].second;
        const std::string child = rel + "/" + name;
        // Inside a folder being deleted, a perishable rule keeps nothing, as rsync's receiver has it.
        if (m_rules.check(child, folder, m_dest.path, true) < 0)
        {
            p->kept = true;
            (*each)(k + 1);
            return;
        }
        const auto removed = [alive, p, k, each](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok && e != fs::fs_err::not_found)
                p->kept = true;
            (*each)(k + 1);
        };
        if (!folder)
        {
            m_store.remove(m_who, share, key + name, false, removed);
            return;
        }
        prune(share, key + name + "/", child, [this, alive, share, key, name, p, k, each, removed](bool empty)
        {
            if (!*alive)
                return;
            if (!empty)
            {
                p->kept = true;
                (*each)(k + 1);
                return;
            }
            m_store.remove(m_who, share, key + name + "/", false, removed);
        });
    };
    *page = [this, alive, share, key, p, w_page, each]()
    {
        // Held by what calls it next, not by itself, so it goes once nothing will.
        auto page = w_page.lock();
        if (!page)
            return;
        m_store.list(m_who, share, key, p->cursor, 1000,
                     [alive, p, page, each](fs::fs_err e, std::vector<fs::entry> got, std::string nx)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
                p->kept = true;
            else
                for (const fs::entry& x : got)
                    p->items.emplace_back(x.name, x.n.directory);
            if (e == fs::fs_err::ok && !nx.empty())
            {
                p->cursor = std::move(nx);
                (*page)();
                return;
            }
            (*each)(0);
        });
    };
    (*page)();
}

bool rsync_server::read_files()
{
    while (!m_busy)
    {
        if (m_in_file)
        {
            int kind = 0;
            int32_t tok = 0;
            std::string bytes;
            if (!next_token(kind, tok, bytes))
                return false;
            if (kind == 2)
            {
                // A block of the drive's copy, read and written on as the client's own bytes would be.
                const auto it = m_basis.find(m_file);
                if (it == m_basis.end() || tok < 0 || tok >= it->second.count)
                {
                    fail("the client sent a block this server did not offer");
                    return false;
                }
                const basis& b = it->second;
                const uint64_t off = static_cast<uint64_t>(tok) * static_cast<uint64_t>(b.blength);
                const auto len = static_cast<uint32_t>(tok + 1 == b.count && b.remainder ? b.remainder : b.blength);
                target t;
                dest_target(at(m_file), t, false);
                m_busy = true;
                auto alive = m_alive;
                m_store.read(m_who, t.share, t.key, off, len, [this, alive, len](fs::fs_err e, std::string got)
                {
                    if (!*alive)
                        return;
                    m_busy = false;
                    if (e != fs::fs_err::ok || got.size() != len)
                    {
                        fail(at(m_file).name + ": its copy on the drive changed while it was sent");
                        return;
                    }
                    m_md5->add(got);
                    write_piece(std::move(got), [this]() { run(); });
                });
                return true;
            }
            if (kind == 3)
            {
                m_in_file = false;
                m_tin.reset();
                file_done(m_md5 && m_md5->end() == bytes);
                return true;
            }
            m_md5->add(bytes);
            write_piece(std::move(bytes), [this]() { run(); });
            return true;
        }
        rsync::reader r(m_in);
        auto st = m_rd_ndx;
        int32_t n = 0;
        if (!r.ndx(st, n))
            return false;
        if (n == rsync::ndx_done)
        {
            m_in.erase(0, r.used());
            m_rd_ndx = st;
            // The client's answer to a list told done is no phase's end; the list is let go of.
            if (m_echoes_owed > 0)
            {
                --m_echoes_owed;
                free_front();
                --m_told;
                continue;
            }
            answer_done();
            return true;
        }
        // With incremental recursion, the end of the client's lists, or the list of a folder it sent before.
        if (m_inc && n == ndx_flist_eof)
        {
            m_in.erase(0, r.used());
            m_rd_ndx = st;
            m_flist_eof = true;
            lists_done();
            continue;
        }
        if (m_inc && n <= ndx_flist_offset)
        {
            const int64_t dir = static_cast<int64_t>(ndx_flist_offset) - n;
            if (dir < 0 || static_cast<size_t>(dir) >= m_dir_list.size() || m_flist_eof)
            {
                fail("a file list for a folder the lists do not have");
                return false;
            }
            m_in.erase(0, r.used());
            m_rd_ndx = st;
            m_reading_dir = static_cast<int32_t>(dir);
            m_stage = stage::flist;
            return true;
        }
        uint8_t lo = 0, hi = 0;
        if (!r.u8(lo) || !r.u8(hi))
            return false;
        const auto iflags = static_cast<uint16_t>(lo | hi << 8);
        if (iflags & it_basis_follows)
        {
            uint8_t b = 0;
            if (!r.u8(b))
                return false;
        }
        if (iflags & it_xname_follows)
        {
            std::string x;
            if (!r.vstring(x, 4096))
                return false;
        }
        if (n < 0 || !has(static_cast<size_t>(n)) || at(static_cast<size_t>(n)).gap)
        {
            fail("an index the file list does not have");
            return false;
        }
        if (!(iflags & it_transfer))
        {
            // The client's echo of what the generator said of an entry.
            m_in.erase(0, r.used());
            m_rd_ndx = st;
            continue;
        }
        int32_t count = 0, blength = 0, s2 = 0, rem = 0;
        if (!r.i32(count) || !r.i32(blength) || !r.i32(s2) || !r.i32(rem))
            return false;
        m_in.erase(0, r.used());
        m_rd_ndx = st;
        m_file = static_cast<size_t>(n);
        m_file_off = 0;
        m_md5 = std::make_shared<md5_state>();
        if (m_zip)
            m_tin = std::make_shared<token_in>();
        target t;
        if (!dest_target(at(m_file), t, false) || t.share.read_only)
        {
            fail(at(m_file).name + ": cannot be written here");
            return false;
        }
        m_busy = true;
        auto alive = m_alive;
        // Rebuilt beside the drive's copy, which its blocks are read from, and moved over it at the end, as rsync's
        // own receiver writes a temporary file.
        m_tmp_key.clear();
        std::string key = t.key;
        if (m_basis.contains(m_file))
        {
            const size_t slash = key.rfind('/');
            const std::string dir = slash == std::string::npos ? std::string() : key.substr(0, slash + 1);
            const std::string base = slash == std::string::npos ? key : key.substr(slash + 1);
            m_tmp_key = dir + "." + base + ".rsync" + std::to_string(m_seed % 1000000) + "." + std::to_string(m_file);
            key = m_tmp_key;
        }
        m_store.stage(m_who, t.share, key, false, [this, alive](fs::fs_err e, std::shared_ptr<fs::staging> sg)
        {
            if (!*alive)
                return;
            m_busy = false;
            if (e != fs::fs_err::ok || !sg)
            {
                fail(at(m_file).name + ": cannot be written here");
                return;
            }
            m_staging = std::move(sg);
            m_in_file = true;
            run();
            kick();
        });
        return false;
    }
    return false;
}

bool rsync_server::next_token(int& kind, int32_t& block, std::string& bytes)
{
    if (!m_tin)
    {
        // Plain: a literal's length and its bytes, -(k+1) for block k, 0 at the end, then the file's MD5.
        rsync::reader r(m_in);
        int32_t tok = 0;
        if (!r.i32(tok))
            return false;
        if (tok < 0)
        {
            m_in.erase(0, r.used());
            kind = 2;
            block = static_cast<int32_t>(-(static_cast<int64_t>(tok) + 1));
            return true;
        }
        if (tok == 0)
        {
            std::string_view sum;
            if (!r.raw(16, sum))
                return false;
            bytes.assign(sum);
            m_in.erase(0, r.used());
            kind = 3;
            return true;
        }
        if (static_cast<size_t>(tok) > (1u << 20))
        {
            fail("a piece of a file larger than a MiB");
            return false;
        }
        std::string_view piece;
        if (!r.raw(static_cast<size_t>(tok), piece))
            return false;
        bytes.assign(piece);
        m_in.erase(0, r.used());
        kind = 1;
        return true;
    }
    // Compressed: records of one deflate stream, block numbers as runs.
    token_in& z = *m_tin;
    while (true)
    {
        if (z.run > 0)
        {
            --z.run;
            kind = 2;
            block = ++z.token;
            return true;
        }
        if (z.inflating)
        {
            bytes.clear();
            const inflater::result got = z.z.run(bytes, read_piece);
            if (got == inflater::result::bad || got == inflater::result::done)
            {
                fail("compressed file data that does not open");
                return false;
            }
            if (got == inflater::result::need_input)
                z.inflating = false;
            if (!bytes.empty())
            {
                kind = 1;
                return true;
            }
            continue;
        }
        if (m_in.empty())
            return false;
        const auto flag = static_cast<uint8_t>(m_in[0]);
        if ((flag & 0xc0) == z_data)
        {
            if (m_in.size() < 2)
                return false;
            const size_t n = (static_cast<size_t>(flag & 0x3f) << 8) | static_cast<uint8_t>(m_in[1]);
            if (m_in.size() < 2 + n)
                return false;
            z.z.feed(reinterpret_cast<const uint8_t*>(m_in.data()) + 2, n);
            m_in.erase(0, 2 + n);
            z.inflating = z.after_data = true;
            continue;
        }
        // The flush's last four bytes, which the sender left out, before whatever follows the data.
        if (z.after_data)
        {
            static constexpr uint8_t tail[4] = {0, 0, 0xff, 0xff};
            z.z.feed(tail, 4);
            z.after_data = false;
            z.inflating = true;
            continue;
        }
        if (flag == z_end)
        {
            if (m_in.size() < 17)
                return false;
            bytes.assign(m_in, 1, 16);
            m_in.erase(0, 17);
            kind = 3;
            return true;
        }
        const bool rel = (flag & z_rel) != 0;
        if (!rel && flag != z_long && flag != z_run_long)
        {
            fail("a compressed token that is none");
            return false;
        }
        const bool runs = rel ? (flag & 0x40) != 0 : flag == z_run_long;
        const size_t need = 1 + (rel ? 0 : 4) + (runs ? 2 : 0);
        if (m_in.size() < need)
            return false;
        rsync::reader r(std::string_view(m_in).substr(1));
        if (rel)
            z.token += flag & 0x3f;
        else
        {
            int32_t t = 0;
            r.i32(t);
            z.token = t;
        }
        if (runs)
        {
            uint8_t lo = 0, hi = 0;
            r.u8(lo);
            r.u8(hi);
            z.run = lo | hi << 8;
        }
        m_in.erase(0, need);
        kind = 2;
        block = z.token;
        return true;
    }
}

void rsync_server::write_piece(std::string bytes, std::function<void()> then)
{
    m_busy = true;
    auto alive = m_alive;
    auto held = std::make_shared<std::string>(std::move(bytes));
    const uint64_t off = m_file_off;
    m_file_off += held->size();
    m_staging->write_kept(off, *held, held, [this, alive, then](fs::fs_err e)
    {
        if (!*alive)
            return;
        m_busy = false;
        if (e != fs::fs_err::ok)
        {
            fail(at(m_file).name + ": the write failed");
            return;
        }
        then();
        kick();
    });
}

void rsync_server::file_done(bool sum_ok)
{
    auto sg = std::exchange(m_staging, {});
    const std::string tmp = std::exchange(m_tmp_key, {});
    if (!sum_ok)
    {
        // A file whose bytes are not what the client read: not kept, said, and the run ends in error.
        put_msg(rsync::msg_error, "rsync: " + at(m_file).name + ": its checksum did not match; not kept\n");
        m_failed = true;
        count_got(m_file);
        lists_done();
        return;
    }
    // Committed while the next file comes, as a drive's commit waits for the disk: at most settling_max at once.
    if (++m_settling >= static_cast<int>(settling_max))
    {
        m_settle_wait = true;
        m_busy = true;
    }
    auto alive = m_alive;
    const size_t i = m_file;
    // The staging let go of once committed, before its time and mode are set, so those are no other client's change.
    auto hold = std::make_shared<std::shared_ptr<fs::staging>>(std::move(sg));
    (*hold)->commit([this, alive, hold, i, tmp](fs::fs_err ce)
    {
        hold->reset();
        if (!*alive)
            return;
        target t;
        dest_target(at(i), t, false);
        if (tmp.empty() || ce != fs::fs_err::ok)
        {
            settled(i, t, ce);
            return;
        }
        m_store.move(m_who, t.share, tmp, t.key, true, [this, alive, i, t, tmp](fs::fs_err me)
        {
            if (!*alive)
                return;
            if (me != fs::fs_err::ok)
                m_store.remove(m_who, t.share, tmp, false, [](fs::fs_err) {});
            settled(i, t, me);
        });
    });
}

void rsync_server::settled(size_t i, const target& t, fs::fs_err e)
{
    auto alive = m_alive;
    const auto done = [this, alive, i]()
    {
        if (!*alive)
            return;
        --m_settling;
        if (std::exchange(m_settle_wait, false))
            m_busy = false;
        count_got(i);
        lists_done();
        if (m_settling == 0 && m_finish_owed)
        {
            finish(m_failed ? 23 : 0);
            return;
        }
        if (m_eof && !m_busy && m_settling == 0)
        {
            eof();
            return;
        }
        run();
        kick();
    };
    if (e != fs::fs_err::ok)
    {
        put_msg(rsync::msg_error, "rsync: " + at(i).name + ": cannot be kept (" +
                                      std::to_string(static_cast<int>(e)) + ")\n");
        m_failed = true;
        done();
        return;
    }
    // Its time as the client had it, then its permissions.
    const auto perms = [this, alive, t, i, done]()
    {
        if (!m_perms)
        {
            done();
            return;
        }
        m_store.set_posix(m_who, t.share, t.key, true, at(i).mode & 07777, false, 0, 0,
                          [done](fs::fs_err) { done(); });
    };
    if (!m_times)
    {
        perms();
        return;
    }
    m_store.set_xattr(m_who, t.share, t.key, "mtime", std::to_string(at(i).mtime),
                      [perms](fs::fs_err) { perms(); });
}

// The client ended a phase: the next of ours, and after its last the goodbye.
void rsync_server::answer_done()
{
    ++m_dones_in;
    m_w.ndx(rsync::ndx_done);
    put(m_w.take());
    if (m_dones_in >= 4)
    {
        // Every file committed first, so a failure can still be said.
        if (m_settling > 0)
            m_finish_owed = true;
        else
            finish(m_failed ? 23 : 0);
    }
}

// ─── sending ────────────────────────────────────────────────────────────────

void rsync_server::with_mtime(entry e, std::function<void(entry)> then)
{
    if (!is_reg(e.mode))
    {
        then(std::move(e));
        return;
    }
    auto alive = m_alive;
    const target t = e.where;
    m_store.xattrs(m_who, t.share, t.key, [alive, e = std::move(e), then](fs::fs_err xe, std::vector<std::pair<std::string, std::string>> xa) mutable
    {
        if (!*alive)
            return;
        if (xe == fs::fs_err::ok)
            mtime_of(xa, e.mtime);
        then(std::move(e));
    });
}

void rsync_server::build_list(size_t arg)
{
    if (arg == m_args.size())
    {
        std::stable_sort(m_incoming.begin(), m_incoming.end(), before);
        m_incoming.erase(std::unique(m_incoming.begin(), m_incoming.end(),
                                     [](const entry& a, const entry& b) { return a.name == b.name; }),
                         m_incoming.end());
        send_list();
        return;
    }
    std::string path = m_args[arg];
    const bool contents = path.ends_with("/") || path == "." || path.ends_with("/.");
    target t;
    if (!resolve_path(m_store, m_who, path, t))
    {
        put_msg(rsync::msg_error, "rsync: " + path + ": no such share or file\n");
        m_failed = true;
        build_list(arg + 1);
        return;
    }
    auto alive = m_alive;
    const auto folder = [this, alive, arg, t, contents](bool)
    {
        entry top;
        const size_t slash = t.path.rfind('/');
        const std::string base = t.path == "/" ? std::string(".") : t.path.substr(slash + 1);
        top.name = contents ? "." : base;
        top.mode = s_ifdir | 0755;
        top.top = true;
        top.where = t;
        if (!m_recursive && !m_dirs && !contents)
        {
            put_msg(rsync::msg_info, "skipping directory " + base + "\n");
            build_list(arg + 1);
            return;
        }
        m_incoming.push_back(top);
        // With incremental recursion the first list has a folder's own entries ("src/") or the folder alone ("src"),
        // the rest a list per folder after it.
        if (!m_recursive || (m_inc && !contents))
        {
            build_list(arg + 1);
            return;
        }
        walk(t, contents ? std::string() : base + "/", !m_inc, [this, alive, arg](bool)
        {
            if (*alive)
                build_list(arg + 1);
        });
    };
    if (t.root || t.share_root)
    {
        folder(true);
        return;
    }
    m_store.stat(m_who, t.share, t.key, [this, alive, arg, t, folder](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            put_msg(rsync::msg_error, "rsync: " + t.path + ": no such file\n");
            m_failed = true;
            build_list(arg + 1);
            return;
        }
        if (n.directory)
        {
            folder(true);
            return;
        }
        entry e;
        e.name = t.path.substr(t.path.rfind('/') + 1);
        e.mode = (n.link.empty() ? s_ifreg : s_iflnk) | (n.has_posix ? (n.mode & 07777) : 0644);
        e.size = n.size;
        e.mtime = n.mtime_ms / 1000;
        e.link = n.link.size() > 4 ? n.link.substr(4) : std::string();
        e.where = t;
        with_mtime(std::move(e), [this, alive, arg](entry got)
        {
            if (!*alive)
                return;
            m_incoming.push_back(std::move(got));
            build_list(arg + 1);
        });
    });
}

// The entries under folder `t`, named under `name` ("" for the top's contents), its folders walked in turn where
// `deep` (without incremental recursion), each its own list later where not.
void rsync_server::walk(target t, std::string name, bool deep, std::function<void(bool)> done)
{
    struct pass
    {
        target t;
        std::string name, cursor;
        std::vector<fs::entry> got;
    };
    auto p = std::make_shared<pass>();
    p->t = std::move(t);
    if (!p->t.key.empty() && p->t.key.back() != '/')
        p->t.key += '/';
    p->name = std::move(name);
    auto alive = m_alive;
    auto page = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> w_page = page;
    auto each = std::make_shared<std::function<void(size_t)>>();
    std::weak_ptr<std::function<void(size_t)>> w_each = each;
    *each = [this, alive, p, deep, w_each, done](size_t k)
    {
        // Held by what calls it next, not by itself, so it goes once nothing will.
        auto each = w_each.lock();
        if (!each)
            return;
        if (!*alive)
            return;
        if (k == p->got.size() || m_incoming.size() > max_entries)
        {
            done(m_incoming.size() <= max_entries);
            return;
        }
        const fs::entry& x = p->got[k];
        entry e;
        e.name = p->name + x.name;
        e.where = p->t;
        e.where.key = p->t.key + x.name + (x.n.directory ? "/" : "");
        e.where.path = (p->t.path == "/" ? std::string() : p->t.path) + "/" + x.name;
        e.where.root = e.where.share_root = false;
        e.size = x.n.directory ? 0 : x.n.size;
        e.mtime = x.n.mtime_ms / 1000;
        if (x.n.directory)
        {
            e.mode = s_ifdir | 0755;
            m_incoming.push_back(e);
            if (!deep)
            {
                (*each)(k + 1);
                return;
            }
            walk(e.where, e.name + "/", true, [alive, each, k](bool)
            {
                if (*alive)
                    (*each)(k + 1);
            });
            return;
        }
        const bool link = !x.n.link.empty();
        if (link && !m_links)
        {
            (*each)(k + 1);
            return;
        }
        e.mode = (link ? s_iflnk | 0777 : s_ifreg | (x.n.has_posix ? (x.n.mode & 07777) : 0644));
        e.link = link && x.n.link.size() > 4 ? x.n.link.substr(4) : std::string();
        with_mtime(std::move(e), [this, alive, each, k](entry got)
        {
            if (!*alive)
                return;
            m_incoming.push_back(std::move(got));
            (*each)(k + 1);
        });
    };
    *page = [this, alive, p, w_page, each]()
    {
        // Held by what calls it next, not by itself, so it goes once nothing will.
        auto page = w_page.lock();
        if (!page)
            return;
        m_store.list(m_who, p->t.share, p->t.key, p->cursor, 1000,
                     [alive, p, page, each](fs::fs_err e, std::vector<fs::entry> got, std::string nx)
        {
            if (!*alive)
                return;
            if (e == fs::fs_err::ok)
                for (auto& x : got)
                    p->got.push_back(std::move(x));
            if (e == fs::fs_err::ok && !nx.empty())
            {
                p->cursor = std::move(nx);
                (*page)();
                return;
            }
            (*each)(0);
        });
    };
    (*page)();
}

void rsync_server::send_entries(size_t from, size_t to)
{
    for (size_t i = from; i < to; ++i)
    {
        const entry& e = at(i);
        uint32_t xf = 0;
        if (e.top && is_dir(e.mode))
            xf |= x_top_dir;
        const bool first = m_sent_last.empty();
        if (!first && (m_owner || m_group))
            xf |= (m_owner ? x_same_uid : 0) | (m_group ? x_same_gid : 0);
        // The part of its name it shares with the one sent before (rsync's receiver keeps it across lists).
        size_t l1 = 0;
        while (l1 < m_sent_last.size() && l1 < e.name.size() && l1 < 255 && m_sent_last[l1] == e.name[l1])
            ++l1;
        if (l1)
            xf |= x_same_name;
        const size_t l2 = e.name.size() - l1;
        if (l2 > 255)
            xf |= x_long_name;
        m_w.varint(static_cast<int32_t>(xf ? xf : x_extended));
        if (xf & x_same_name)
            m_w.u8(static_cast<uint8_t>(l1));
        if (xf & x_long_name)
            m_w.varint(static_cast<int32_t>(l2));
        else
            m_w.u8(static_cast<uint8_t>(l2));
        m_w.raw(std::string_view(e.name).substr(l1));
        m_w.varlong(static_cast<int64_t>(e.size), 3);
        m_w.varlong(e.mtime, 4);
        m_w.i32(static_cast<int32_t>(e.mode));
        if (m_owner && first)
            m_w.varint(static_cast<int32_t>(m_uid));
        if (m_group && first)
            m_w.varint(static_cast<int32_t>(m_gid));
        if (m_links && is_link(e.mode))
        {
            m_w.varint(static_cast<int32_t>(e.link.size()));
            m_w.raw(e.link);
        }
        m_sent_last = e.name;
        if (is_reg(e.mode))
            m_total_size += e.size;
    }
}

void rsync_server::send_list()
{
    start_list(std::exchange(m_incoming, {}), -1);
    const flist f = m_flists.back();
    send_entries(f.start, f.start + f.count);
    m_w.varint(0);
    m_w.varint(0);
    if (!m_inc)
    {
        // The id lists: none, the client keeps the numbers (and the name of 0 where it asks for one).
        for (int k = 0; k < (m_owner && !m_numeric ? 1 : 0) + (m_group && !m_numeric ? 1 : 0); ++k)
        {
            m_w.varint(0);
            if (m_caps_flags & cf_id0_names)
                m_w.vstring("root");
        }
        m_flist_eof = true;
    }
    else if (m_send_dir < 0)
    {
        // No folder to send a list of: the lists end with the first.
        m_w.ndx(ndx_flist_eof);
        m_flist_eof = true;
    }
    put(m_w.take());
    m_stage = stage::sending;
    const auto go = [this]()
    {
        m_busy = false;
        run();
        kick();
    };
    // A first list of one entry has the next sent at once, as rsync's sender does, so the client can tell a run of
    // one file from a folder's.
    if (m_inc && !m_flist_eof && f.count == 1)
    {
        next_list(go);
        return;
    }
    go();
}

// The next folder's list (send_extra_file_list): its index as NDX_FLIST_OFFSET less the folder's number, its
// entries, and the next folder found -- its first child, else its next sibling or an ancestor's -- or the lists' end.
void rsync_server::next_list(std::function<void()> then)
{
    if (m_flist_eof || m_send_dir < 0)
    {
        then();
        return;
    }
    const int32_t dir = m_send_dir;
    const dir_node& d = m_dir_list[static_cast<size_t>(dir)];
    auto alive = m_alive;
    walk(d.where, d.name + "/", false, [this, alive, dir, then](bool)
    {
        if (!*alive)
            return;
        std::stable_sort(m_incoming.begin(), m_incoming.end(), before);
        m_incoming.erase(std::unique(m_incoming.begin(), m_incoming.end(),
                                     [](const entry& a, const entry& b) { return a.name == b.name; }),
                         m_incoming.end());
        m_w.ndx(ndx_flist_offset - dir);
        start_list(std::exchange(m_incoming, {}), dir);
        const flist f = m_flists.back();
        send_entries(f.start, f.start + f.count);
        m_w.varint(0);
        m_w.varint(0);
        int32_t cur = dir;
        if (m_dir_list[static_cast<size_t>(cur)].first_child >= 0)
            m_send_dir = m_dir_list[static_cast<size_t>(cur)].first_child;
        else
        {
            while (cur >= 0 && m_dir_list[static_cast<size_t>(cur)].next_sibling < 0)
                cur = m_dir_list[static_cast<size_t>(cur)].parent;
            if (cur < 0)
            {
                m_w.ndx(ndx_flist_eof);
                m_flist_eof = true;
                m_send_dir = -1;
            }
            else
                m_send_dir = m_dir_list[static_cast<size_t>(cur)].next_sibling;
        }
        put(m_w.take());
        then();
    });
}

bool rsync_server::serve_requests()
{
    while (!m_busy)
    {
        rsync::reader r(m_in);
        auto st = m_rd_ndx;
        int32_t n = 0;
        const bool asked = r.ndx(st, n);
        // With incremental recursion, lists kept ahead of what the client has asked for, and sent whenever it has
        // nothing to ask and the connection is idle, so a client that needs no file still gets them all.
        if (m_inc && !m_flist_eof)
        {
            size_t ahead = 0;
            for (const flist& f : m_flists)
                ahead += f.count;
            if (ahead < lookahead || (!asked && m_out.pending() < (256u << 10)))
            {
                m_busy = true;
                next_list([this]()
                {
                    m_busy = false;
                    run();
                    kick();
                });
                return false;
            }
            if (!asked)
                m_more = [this]() { run(); };
        }
        if (!asked)
            return false;
        if (n == rsync::ndx_done)
        {
            m_in.erase(0, r.used());
            m_rd_ndx = st;
            // A list the client is done with is let go of; while others are left, its done is answered and is no
            // phase's end.
            if (m_inc && !m_flists.empty())
            {
                free_front();
                if (!m_flists.empty())
                {
                    m_w.ndx(rsync::ndx_done);
                    put(m_w.take());
                    continue;
                }
            }
            if (++m_phase > 2)
            {
                // The end of the files, the totals, and the client's goodbye.
                m_w.ndx(rsync::ndx_done);
                m_w.varlong(0, 3);
                m_w.varlong(static_cast<int64_t>(m_total_size), 3);
                m_w.varlong(static_cast<int64_t>(m_total_size), 3);
                m_w.varlong(0, 3);
                m_w.varlong(0, 3);
                put(m_w.take());
                m_stage = stage::goodbye;
                m_dones_in = 0;
                return true;
            }
            m_w.ndx(rsync::ndx_done);
            put(m_w.take());
            continue;
        }
        uint8_t lo = 0, hi = 0;
        if (!r.u8(lo) || !r.u8(hi))
            return false;
        const auto iflags = static_cast<uint16_t>(lo | hi << 8);
        std::string head;
        {
            rsync::writer hw;
            hw.u8(lo);
            hw.u8(hi);
            if (iflags & it_basis_follows)
            {
                uint8_t b = 0;
                if (!r.u8(b))
                    return false;
                hw.u8(b);
            }
            if (iflags & it_xname_follows)
            {
                std::string x;
                if (!r.vstring(x, 4096))
                    return false;
                hw.vstring(x);
            }
            head = hw.take();
        }
        if (n < 0 || !has(static_cast<size_t>(n)))
        {
            fail("an index the file list does not have");
            return false;
        }
        if (!(iflags & it_transfer))
        {
            m_in.erase(0, r.used());
            m_rd_ndx = st;
            m_w.ndx(n);
            m_w.raw(head);
            put(m_w.take());
            continue;
        }
        int32_t count = 0, blength = 0, s2 = 0, rem = 0;
        if (!r.i32(count) || !r.i32(blength) || !r.i32(s2) || !r.i32(rem))
            return false;
        if (count < 0 || count > (1 << 24) || s2 < 0 || s2 > 16 || blength < 0 || blength > (1 << 17))
        {
            fail("block sums that are none");
            return false;
        }
        auto sums = std::make_shared<std::vector<std::pair<uint32_t, std::string>>>();
        sums->reserve(static_cast<size_t>(count));
        for (int32_t k = 0; k < count; ++k)
        {
            int32_t s1 = 0;
            std::string_view strong;
            if (!r.i32(s1) || !r.raw(static_cast<size_t>(s2), strong))
                return false;
            sums->emplace_back(static_cast<uint32_t>(s1), std::string(strong));
        }
        m_in.erase(0, r.used());
        m_rd_ndx = st;
        if (at(static_cast<size_t>(n)).gap)
        {
            fail("a file asked for that is a list's folder");
            return false;
        }
        // The head as it came, with the sums' head after it.
        rsync::writer sh;
        sh.i32(count);
        sh.i32(blength);
        sh.i32(s2);
        sh.i32(rem);
        head += sh.take();
        m_busy = true;
        send_file(static_cast<size_t>(n), iflags, std::move(head), sums, blength, rem);
        return false;
    }
    return false;
}

// A file read and sent a piece at a time; where the client offered blocks, each piece searched for them as it comes
// with rsync's rolling checksum, so what is held is a piece and a block whatever the file's size. Tokens as rsync
// writes them (plain, or compressed with -z), the file's MD5 after.
void rsync_server::send_file(size_t ndx, uint16_t iflags, std::string head,
                             std::shared_ptr<std::vector<std::pair<uint32_t, std::string>>> sums, int32_t blength,
                             int32_t remainder)
{
    (void)iflags;
    const entry& e = at(ndx);
    m_w.ndx(static_cast<int32_t>(ndx));
    m_w.raw(head);
    put(m_w.take());
    struct pass
    {
        std::string buf;           // the file's bytes from a piece read before on
        size_t lit{0}, i{0};       // in buf: where the literal not yet sent begins, where the search is
        uint32_t s1{0}, s2{0};     // the rolling sums of the block at i
        bool rolled{false};
        uint64_t off{0};           // read so far
        std::unordered_multimap<uint32_t, size_t> by;
        std::unique_ptr<token_out> out;
        md5_state md5;
    };
    auto p = std::make_shared<pass>();
    p->out = std::make_unique<token_out>(m_zip);
    auto alive = m_alive;
    const target t = e.where;
    const uint64_t size = e.size;
    const bool delta = !sums->empty() && blength > 0;
    const size_t bl = delta ? static_cast<size_t>(blength) : 0;
    const size_t last_len = remainder ? static_cast<size_t>(remainder) : bl;
    if (delta)
    {
        p->by.reserve(sums->size());
        for (size_t k = 0; k < sums->size(); ++k)
            p->by.emplace((*sums)[k].first, k);
    }
    const auto byte = [](const std::string& f, size_t at) {
        return static_cast<uint32_t>(static_cast<int32_t>(static_cast<signed char>(f[at])));
    };
    // The search over what is held: a block found is sent as its number with the literal before it, the bytes it
    // rolled past sent as a literal once a chunk of them gathers; at the end the client's short last block, and the rest.
    const auto search = [this, p, sums, bl, last_len, byte](bool final)
    {
        std::string& f = p->buf;
        const auto strong_is = [&](size_t at, size_t len, size_t k) {
            const std::string& strong = (*sums)[k].second;
            return sum2(f.data() + at, len, m_seed).compare(0, strong.size(), strong) == 0;
        };
        const auto find = [&](size_t at, size_t len, uint32_t weak) -> int64_t {
            const auto range = p->by.equal_range(weak);
            for (auto it = range.first; it != range.second; ++it)
            {
                const size_t k = it->second;
                if ((k + 1 == sums->size() ? last_len : bl) == len && strong_is(at, len, k))
                    return static_cast<int64_t>(k);
            }
            return -1;
        };
        while (p->i + bl <= f.size())
        {
            if (!p->rolled)
            {
                p->s1 = p->s2 = 0;
                for (size_t j = 0; j < bl; ++j)
                {
                    p->s1 += byte(f, p->i + j);
                    p->s2 += p->s1;
                }
                p->rolled = true;
            }
            if (const int64_t k = find(p->i, bl, (p->s1 & 0xffff) + (p->s2 << 16)); k >= 0)
            {
                p->out->literal(std::string_view(f).substr(p->lit, p->i - p->lit), m_w);
                p->out->block(static_cast<int32_t>(k), m_w);
                p->i += bl;
                p->lit = p->i;
                p->rolled = false;
                continue;
            }
            if (p->i + bl == f.size())
                break;
            const uint32_t out = byte(f, p->i), in = byte(f, p->i + bl);
            p->s1 = p->s1 - out + in;
            p->s2 = p->s2 - static_cast<uint32_t>(bl) * out + p->s1;
            ++p->i;
            // What the search has passed is no block's start: sent once a chunk of it gathers.
            if (p->i - p->lit >= chunk)
            {
                p->out->literal(std::string_view(f).substr(p->lit, p->i - p->lit), m_w);
                p->lit = p->i;
            }
        }
        if (!final)
            return;
        if (last_len != bl && f.size() - p->lit >= last_len)
        {
            const size_t at = f.size() - last_len;
            if (const int64_t k = find(at, last_len, sum1(f.data() + at, last_len)); k >= 0)
            {
                p->out->literal(std::string_view(f).substr(p->lit, at - p->lit), m_w);
                p->out->block(static_cast<int32_t>(k), m_w);
                p->lit = f.size();
            }
        }
        p->out->literal(std::string_view(f).substr(p->lit), m_w);
        p->lit = f.size();
    };
    auto step = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> w_step = step;
    const auto end_file = [this, p]()
    {
        p->out->end(m_w);
        m_w.raw(p->md5.end());
        put(m_w.take());
        m_busy = false;
        run();
        kick();
    };
    *step = [this, alive, t, size, delta, p, w_step, search, end_file]()
    {
        // Held by what calls it next, not by itself, so it goes once nothing will.
        auto step = w_step.lock();
        if (!step)
            return;
        if (!*alive)
            return;
        if (p->off >= size)
        {
            if (delta)
                search(true);
            end_file();
            return;
        }
        const auto len = static_cast<uint32_t>(std::min<uint64_t>(read_piece, size - p->off));
        m_store.read(m_who, t.share, t.key, p->off, len, [this, alive, delta, p, step, search, end_file](fs::fs_err e, std::string got)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok || got.empty())
            {
                // A file that changed or went: what was sent ends here, which the client's checksum then refuses.
                put_msg(rsync::msg_error, "rsync: a file could not be read to its end\n");
                m_failed = true;
                if (delta)
                    search(true);
                end_file();
                return;
            }
            p->off += got.size();
            p->md5.add(got);
            if (delta)
            {
                // What was sent or matched let go of once a piece, so the buffer holds about a piece and a block.
                p->buf.erase(0, p->lit);
                p->i -= p->lit;
                p->lit = 0;
                p->buf.append(got);
                search(false);
            }
            else
                p->out->literal(got, m_w);
            put(m_w.take());
            // The next piece once the client's window has room for it.
            if (m_out.pending() > (4u << 20))
            {
                m_more = [step]() { (*step)(); };
                return;
            }
            (*step)();
        });
    };
    (*step)();
}

}   // namespace socketley::storage::sftp
