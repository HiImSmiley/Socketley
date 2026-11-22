#include "segment_log_batch.h"

#include "segment_log_codec.h"

namespace socketley::seglog
{

std::string batch_builder::finish(int16_t attributes, int64_t producer_id, int16_t producer_epoch, int32_t base_sequence)
{
    codec c = static_cast<codec>(attributes & attr::codec_mask);
    if (c != codec::none)
    {
        std::string packed;
        if (compress_records(c, std::string_view(m_out).substr(batch_header), packed))
        {
            m_out.resize(batch_header);
            m_out += packed;
            attributes = static_cast<int16_t>((attributes & ~attr::codec_mask) | static_cast<int16_t>(c));
        }
        else
            attributes = static_cast<int16_t>(attributes & ~attr::codec_mask);
    }
    char* p = m_out.data();
    store_be64(p, 0);
    store_be32(p + 8, static_cast<int32_t>(m_out.size() - batch_prefix));
    store_be32(p + 12, 0);
    p[16] = 2;
    store_be16(p + 21, attributes);
    store_be32(p + 23, m_count > 0 ? m_count - 1 : 0);
    store_be64(p + 27, m_base_ts);
    store_be64(p + 35, m_max_ts);
    store_be64(p + 43, producer_id);
    store_be16(p + 51, producer_epoch);
    store_be32(p + 53, base_sequence);
    store_be32(p + 57, m_count);
    reseal(p, static_cast<uint32_t>(m_out.size()));
    return std::move(m_out);
}

}   // namespace socketley::seglog
