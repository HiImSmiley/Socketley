// A journal record: one batch's changes as index_journal writes them and a start reads them back, apart from the
// journal's files so a reader of records needs no ring.
#include "index_journal.h"

#include <charconv>

#include "../util/byte_codec.h"

namespace socketley::search
{

namespace
{

// Version 2 names the task that made the batch after the primary key's flag; a batch that names none is written as 1.
constexpr uint8_t record_version = 1;
constexpr uint8_t record_version_task = 2;
// Version 3 holds no changes but the tasks whose documents they are.
constexpr uint8_t record_version_tasks = 3;
// A batch is a thousand tasks at most; a record that names more was not written here.
constexpr uint32_t record_max_tasks = 65536;

}   // namespace

bool encode_journal_batch(const journal_batch& b, std::string& out, std::string& why)
{
    if (!b.tasks.empty())
    {
        if ((b.pk && b.pk->size() > journal_max_pk) || b.tasks.size() > record_max_tasks)
        {
            why = "a primary key or a list of tasks past what a record holds";
            return false;
        }
        out = encode_journal_tasks(b.pk, b.force_pk, b.tasks);
        return true;
    }
    return encode_journal_ops(b.pk, b.force_pk, b.ops, out, why, b.task);
}

std::string encode_journal_tasks(const std::optional<std::string>& pk, bool force_pk, const std::vector<uint64_t>& tasks)
{
    socketley::bytes::writer w;
    w.u8(record_version_tasks);
    w.flag(pk.has_value());
    w.bytes(pk.value_or(std::string()));
    w.flag(force_pk);
    w.u32(static_cast<uint32_t>(tasks.size()));
    for (const uint64_t u : tasks)
        w.u64(u);
    return w.take();
}

bool encode_journal_ops(const std::optional<std::string>& pk, bool force_pk, const std::vector<write_op>& ops,
                        std::string& out, std::string& why, uint64_t task)
{
    if (pk && pk->size() > journal_max_pk)
    {
        why = "a primary key of more than " + std::to_string(journal_max_pk) + " bytes";
        return false;
    }
    socketley::bytes::writer w;
    w.u8(task ? record_version_task : record_version);
    w.flag(pk.has_value());
    w.bytes(pk.value_or(std::string()));
    w.flag(force_pk);
    if (task)
        w.u64(task);
    w.u32(static_cast<uint32_t>(ops.size()));
    for (const write_op& op : ops)
    {
        w.u8(static_cast<uint8_t>(op.k));
        w.flag(op.only_existing);
        std::string doc;
        if (op.k == write_op::kind::replace || op.k == write_op::kind::update)
            write_json(doc, op.doc);
        const std::string& text = op.k == write_op::kind::replace || op.k == write_op::kind::update ? doc
                                  : op.k == write_op::kind::remove                                 ? op.key
                                                                                                   : op.filter_text;
        if (text.size() > journal_max_text)
        {
            why = "a document of more than " + std::to_string(journal_max_text >> 20) + " MiB";
            return false;
        }
        w.bytes(text);
    }
    out = w.take();
    return true;
}

std::string encode_journal_batch(const journal_batch& b)
{
    std::string out, why;
    if (!encode_journal_batch(b, out, why)) {}
    return out;
}

bool decode_journal_batch(std::string_view in, journal_batch& out)
{
    socketley::bytes::reader r(in);
    uint8_t version = 0;
    bool has_pk = false;
    std::string pk;
    uint32_t n = 0;
    out.task = 0;
    out.tasks.clear();
    out.pk.reset();
    if (!r.u8(version) || (version != record_version && version != record_version_task && version != record_version_tasks) ||
        !r.flag(has_pk) || !r.bytes(pk, journal_max_pk) || !r.flag(out.force_pk) ||
        (version == record_version_task && !r.u64(out.task)) || !r.u32(n))
        return false;
    if (has_pk)
        out.pk = std::move(pk);
    out.ops.clear();
    if (version == record_version_tasks)
    {
        if (n == 0 || n > record_max_tasks)
            return false;
        for (uint32_t i = 0; i < n; ++i)
        {
            uint64_t u = 0;
            if (!r.u64(u))
                return false;
            out.tasks.push_back(u);
        }
        return r.left() == 0;
    }
    for (uint32_t i = 0; i < n; ++i)
    {
        uint8_t k = 0;
        write_op op;
        std::string text;
        if (!r.u8(k) || k > static_cast<uint8_t>(write_op::kind::clear) || !r.flag(op.only_existing) ||
            !r.bytes(text, journal_max_text))
            return false;
        op.k = static_cast<write_op::kind>(k);
        if (op.k == write_op::kind::replace || op.k == write_op::kind::update)
        {
            if (!json::json_reader(text, json::json_policy{json::document_depth, true, false, false}).document(op.doc))
                return false;
        }
        else if (op.k == write_op::kind::remove)
            op.key = std::move(text);
        else
            op.filter_text = std::move(text);
        out.ops.push_back(std::move(op));
    }
    return r.left() == 0;
}

}   // namespace socketley::search
