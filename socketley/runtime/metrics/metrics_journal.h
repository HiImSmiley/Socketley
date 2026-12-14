#pragma once
// systemd's journal files read as they lie on disk ("Journal File Format", systemd.io/JOURNAL_FILE_FORMAT): a file's
// entries in the order of its entry array, each entry's fields found by the data objects its items name. No libsystemd:
// its sd_journal_next() looks at every file of the directory for each entry it steps, 22 us an entry over the 100 files
// of a real /var/log/journal, slower than journald writes; one file read on its own costs about 0.13 us an entry.
//
// The reader is no more than the format: where the bytes come from is the caller's (journal_bytes), so the collector
// reads them on the ring and a fuzzer hands it a buffer. It asks for what it lacks and goes on from where it stood
// once the caller has it, an entry half read kept as far as it got.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::metrics::journal
{

// The bytes of a header the reader looks at, the newest format's whole header.
inline constexpr size_t header_bytes = 272;

struct header
{
    uint32_t incompatible{0};
    uint8_t state{0};
    uint8_t file_id[16]{};
    uint64_t header_size{0};
    uint64_t arena_end{0};
    uint64_t n_entries{0};
    uint64_t entry_array{0};
    uint64_t head_realtime{0};
    uint64_t tail_realtime{0};
    bool compact{false};
};

// `h` as a header; false with `why` when it is none or of a format newer than this reader knows.
bool read_header(std::string_view h, header& out, std::string& why);
// The file's id as 32 hex digits.
std::string file_id_hex(const header& h);

// The fields an entry is collected with.
enum field : uint8_t
{
    f_other,
    f_message,
    f_priority,
    f_unit,
    f_hostname,
    f_comm,
    f_identifier,
    f_container,
    f_count
};

// The fields kept, by name: the journal's files and the export format a journal is uploaded in name them alike.
struct kept_field
{
    std::string_view name;
    field f;
};
inline constexpr kept_field kept_fields[] = {
    {"MESSAGE", f_message},   {"PRIORITY", f_priority}, {"_SYSTEMD_UNIT", f_unit},         {"_HOSTNAME", f_hostname},
    {"_COMM", f_comm},        {"SYSLOG_IDENTIFIER", f_identifier}, {"CONTAINER_NAME", f_container},
};

// A field's value as an entry gave it, and the data object it lies in, which is the same for every entry with that
// value: a stream is known by its objects' offsets without comparing a byte of them.
struct value
{
    std::string_view text;
    uint64_t object{0};
};

struct entry
{
    uint64_t seqnum{0};
    uint64_t realtime{0};
    value f[f_count];
};

// Where the reader gets a file's bytes: [off, off + len), read after the entry `entry_index` was in the file (so the
// objects it names were whole), or null, and `want` set, when they must be read first.
class bytes_source
{
public:
    virtual ~bytes_source() = default;
    virtual const char* get(uint64_t off, size_t len, uint64_t entry_index) = 0;
};

// A compressed field's bytes opened with the library journald used (zstd, lz4, xz), loaded the first time one is met:
// up to `most` bytes of it into `out`; false when the library is not on this machine or the bytes do not open.
bool decompress(uint8_t flags, std::string_view in, size_t most, std::string& out, std::string& why);

class file_reader
{
public:
    // The file's header as last read, which says how far there is to read.
    void set_header(const header& h);
    const header& head() const { return m_h; }
    // Entries read so far, the next one's index.
    uint64_t next() const { return m_next; }
    // Reading goes on at entry `index`.
    void seek(uint64_t index);
    bool caught_up() const { return m_next >= m_h.n_entries; }
    // The memory a reader keeps between reads given back, for a file that will not grow again.
    void release();

    enum class status : uint8_t { caught_up, need, budget, failed };
    // Entries from next() on, each handed to `got`, until the header's last, `budget` of them, or bytes the source
    // lacks; on need, [need_off, need_off + need_len) is what to read. failed says why in `error`.
    status step(bytes_source& b, const std::function<void(const entry&)>& got, size_t budget);
    uint64_t need_off{0};
    size_t need_len{0};
    std::string error;
    // Entries skipped as not whole or not entries, fields whose compression could not be opened.
    uint64_t corrupt{0}, unopened{0};

private:
    // The offset of entry `index`, or 0 with need set or error.
    uint64_t locate(bytes_source& b, uint64_t index, bool& stop);
    // Item `i` of the entry in progress resolved into m_e; false with need set when bytes are lacking.
    bool resolve(bytes_source& b, uint64_t off, bool& stop);
    const char* want(bytes_source& b, uint64_t off, size_t len);
    void clear_cache();

    header m_h;
    uint64_t m_next{0};
    // The entry array holding m_next: its offset, the index of its first item, and how many it holds.
    uint64_t m_arr{0}, m_arr_base{0}, m_arr_cap{0};

    // The entry in progress: its object, how many of its items are resolved, and its message's object.
    uint64_t m_entry_off{0};
    size_t m_items{0}, m_item{0};
    entry m_e;
    uint64_t m_msg_off{0};
    std::string m_msg;
    bool m_msg_ready{false};

    // A data object's field and, for a field kept as a label, its value: known by the object's offset, so an object
    // every entry names (the host, the unit) is read once. Open addressing; emptied between entries when full.
    struct slot
    {
        uint64_t off{0};
        uint32_t at{0};
        uint16_t len{0};
        uint8_t f{0};
    };
    std::vector<slot> m_cache;
    size_t m_cached{0};
    std::string m_arena;
    std::string m_scratch;
};

}   // namespace socketley::metrics::journal
