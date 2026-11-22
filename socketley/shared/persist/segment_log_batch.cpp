#include "segment_log_batch.h"

#include "segment_log_codec.h"

namespace socketley::seglog
{

std::string batch_builder::finish_packed(codec c, int16_t attributes, int64_t producer_id, int16_t producer_epoch,
                                         int32_t base_sequence)
{
    attributes = static_cast<int16_t>(attributes & ~attr::codec_mask);
    std::string packed;
    if (c != codec::none && compress_records(c, std::string_view(m_out).substr(batch_header), packed))
    {
        m_out.resize(batch_header);
        m_out += packed;
        attributes = static_cast<int16_t>(attributes | static_cast<int16_t>(c));
    }
    return finish(attributes, producer_id, producer_epoch, base_sequence);
}

}   // namespace socketley::seglog
