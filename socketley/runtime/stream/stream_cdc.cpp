#include "stream_cdc.h"

#include <chrono>

#include "../../shared/http/http_framing.h"
#include "../../shared/http/https_client.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/settings.h"

namespace socketley::stream
{

db_follower::db_follower(std::string url, std::string collection, std::string key_file, std::optional<uint64_t> since)
    : m_url(std::move(url)), m_key_file(std::move(key_file)), m_reader(std::move(collection), since)
{
    while (!m_url.empty() && m_url.back() == '/')
        m_url.pop_back();
    m_thread = std::thread([this] { main(); });
}

db_follower::~db_follower()
{
    m_stop = true;
    if (m_thread.joinable())
        m_thread.join();
}

std::vector<db_change> db_follower::take(size_t most)
{
    std::lock_guard lk(m_mu);
    std::vector<db_change> out;
    while (!m_queue.empty() && out.size() < most)
    {
        out.push_back(std::move(m_queue.front()));
        m_queue.pop_front();
    }
    return out;
}

std::string db_follower::state()
{
    std::lock_guard lk(m_mu);
    return m_state;
}

size_t db_follower::waiting()
{
    std::lock_guard lk(m_mu);
    return m_queue.size();
}

void db_follower::main()
{
    const auto say = [this](std::string s) {
        std::lock_guard lk(m_mu);
        m_state = std::move(s);
    };
    std::string text, secret;
    if (socketley::read_whole_file(m_key_file, text))
        secret = std::string(http_trim_ows(text.substr(0, text.find('\n'))));
    // A --keys line is `name secret`; the key file holds the secret, or the line it comes from.
    if (const size_t sp = secret.find(' '); sp != std::string::npos)
    {
        std::string_view rest = std::string_view(secret).substr(sp + 1);
        secret = std::string(rest.substr(0, rest.find(' ')));
    }
    https_client::client cl;
    std::string err;
    if (secret.empty() || !cl.init(err))
    {
        say(secret.empty() ? "the key file " + m_key_file + " holds no key" : err);
        return;
    }
    // A db elsewhere is dialled where it is public; one of this daemon is named db://, and a test's stands in by
    // SOCKETLEY_STREAM_CDC_CONNECT.
    if (const char* to = socketley::settings::text("SOCKETLEY_STREAM_CDC_CONNECT"))
        cl.connect_to(to);
    cl.public_only(true);
    constexpr size_t bound = 100000;
    while (!m_stop)
    {
        std::string buf;
        auto last = std::chrono::steady_clock::now();
        int status = 0;
        err.clear();
        cl.stream(
            m_url + "/_replicate?before=1&since=" + m_reader.since_query(),
            {{"Authorization", "Bearer " + secret}},
            [&](int st) {
                status = st;
                if (st == 200)
                    say("following");
                return st == 200;
            },
            [&](std::string_view data) {
                if (m_stop)
                    return false;
                const auto now = std::chrono::steady_clock::now();
                if (data.empty())
                    // The db sends a comment every fifteen seconds; a minute of nothing is a dead stream.
                    return now - last < std::chrono::seconds(60);
                last = now;
                buf.append(data);
                std::vector<db_change> got;
                socketley::http::sse::read(buf, [&](const socketley::http::sse::received& ev) { m_reader.take(ev, got); });
                if (!got.empty())
                {
                    std::lock_guard lk(m_mu);
                    for (auto& ch : got)
                        m_queue.push_back(std::move(ch));
                }
                // What waits for the loop bounds what is read: the db keeps the rest for this follower meanwhile.
                while (!m_stop && waiting() > bound)
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                return true;
            },
            err, 1);
        say(status && status != 200 ? "refused with " + std::to_string(status)
            : err.empty()           ? "the stream ended; connecting again"
                                    : err);
        for (int i = 0; i < 20 && !m_stop; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

}   // namespace socketley::stream
