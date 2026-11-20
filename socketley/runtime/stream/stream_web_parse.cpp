#include "stream_web_parse.h"

#include <algorithm>
#include <cctype>
#include <charconv>

#include "../../shared/crypto/mac.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/hex.h"

namespace socketley::stream
{

namespace
{
bool lower_equal(std::string_view a, std::string_view b)
{
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
           });
}
}   // namespace

std::string web_request::header(std::string_view name) const
{
    for (const auto& [k, v] : fields)
        if (lower_equal(k, name))
            return v;
    return {};
}

std::string query_param(std::string_view query, std::string_view name)
{
    while (!query.empty())
    {
        const size_t amp = query.find('&');
        const std::string_view kv = query.substr(0, amp);
        query = amp == std::string_view::npos ? std::string_view{} : query.substr(amp + 1);
        const size_t eq = kv.find('=');
        if (kv.substr(0, eq) != name)
            continue;
        const std::string_view raw = eq == std::string_view::npos ? std::string_view{} : kv.substr(eq + 1);
        std::string out;
        for (size_t i = 0; i < raw.size(); ++i)
        {
            if (raw[i] == '+')
                out += ' ';
            else if (raw[i] == '%' && i + 2 < raw.size())
            {
                int v = 0;
                std::from_chars(raw.data() + i + 1, raw.data() + i + 3, v, 16);
                out += static_cast<char>(v);
                i += 2;
            }
            else
                out += raw[i];
        }
        return out;
    }
    return {};
}

// The objects of a body that holds one or several JSON objects one after another, as v3's streaming mode sends them.
std::vector<std::string_view> json_records(std::string_view body)
{
    std::vector<std::string_view> out;
    size_t i = 0;
    while (i < body.size())
    {
        while (i < body.size() && (body[i] == ' ' || body[i] == '\n' || body[i] == '\r' || body[i] == '\t'))
            ++i;
        if (i >= body.size())
            break;
        const size_t start = i;
        int depth = 0;
        bool in_str = false;
        for (; i < body.size(); ++i)
        {
            const char ch = body[i];
            if (in_str)
            {
                if (ch == '\\')
                    ++i;
                else if (ch == '"')
                    in_str = false;
                continue;
            }
            if (ch == '"')
                in_str = true;
            else if (ch == '{' || ch == '[')
                ++depth;
            else if (ch == '}' || ch == ']')
            {
                if (--depth == 0)
                {
                    ++i;
                    break;
                }
            }
        }
        out.push_back(body.substr(start, i - start));
    }
    return out;
}

int64_t inbox_tolerance(const std::function<std::string(std::string_view)>& settings)
{
    int64_t tolerance = 300;
    if (const std::string t = settings("inbox.tolerance"); !t.empty())
        std::from_chars(t.data(), t.data() + t.size(), tolerance);
    return std::clamp<int64_t>(tolerance, 1, 86400);
}

bool inbox_signature_ok(const std::function<std::string(std::string_view)>& settings, const web_request& rq,
                        int64_t now_s, std::string& why)
{
    const std::string mode = settings("inbox");
    std::string secret = settings("inbox.secret");
    if (secret.empty())
    {
        why = "the topic's inbox has no inbox.secret";
        return false;
    }
    const int64_t tolerance = inbox_tolerance(settings);
    const auto in_time = [&](std::string_view ts) {
        int64_t v = 0;
        const auto [end, ec] = std::from_chars(ts.data(), ts.data() + ts.size(), v);
        if (ec != std::errc() || end != ts.data() + ts.size())
            return false;
        return v >= now_s - tolerance && v <= now_s + tolerance;
    };
    if (mode == "standard")
    {
        // Standard Webhooks: whsec_<base64> signs "<id>.<timestamp>.<body>", v1,<base64> among the signatures.
        if (secret.starts_with("whsec_"))
        {
            std::string raw;
            if (!socketley::base64::decode(std::string_view(secret).substr(6), raw))
            {
                why = "inbox.secret is whsec_ and base64";
                return false;
            }
            secret = std::move(raw);
        }
        const std::string id = rq.header("webhook-id"), ts = rq.header("webhook-timestamp"),
                          sigs = rq.header("webhook-signature");
        if (id.empty() || ts.empty() || sigs.empty())
        {
            why = "webhook-id, webhook-timestamp and webhook-signature are required";
            return false;
        }
        if (!in_time(ts))
        {
            why = "the webhook-timestamp is outside the topic's tolerance";
            return false;
        }
        const std::string want = socketley::base64::encode(socketley::crypto::hmac_sha256(secret, id + "." + ts + "." + rq.body));
        for (std::string_view rest = sigs; !rest.empty();)
        {
            const size_t sp = rest.find(' ');
            const std::string_view one = rest.substr(0, sp);
            rest = sp == std::string_view::npos ? std::string_view{} : rest.substr(sp + 1);
            if (one.starts_with("v1,") && socketley::crypto::secure_equal(one.substr(3), want))
                return true;
        }
        why = "no webhook-signature matches";
        return false;
    }
    if (mode != "hmac")
    {
        why = "the topic takes no webhooks; inbox=standard or inbox=hmac opens it";
        return false;
    }
    const std::string header = settings("inbox.header");
    std::string value = rq.header(header.empty() ? std::string_view("x-signature") : std::string_view(header));
    if (value.empty())
    {
        why = "the signature header " + (header.empty() ? std::string("x-signature") : header) + " is missing";
        return false;
    }
    std::string signed_part = rq.body;
    std::vector<std::string> candidates;
    if (const std::string fields = settings("inbox.fields"); !fields.empty())
    {
        // Stripe's form: the header's t= field is the time, signed with the body as "<t>.<body>"; the other the
        // signature, which may come more than once.
        const size_t comma = fields.find(',');
        const std::string tf = fields.substr(0, comma), sf = comma == std::string::npos ? std::string() : fields.substr(comma + 1);
        std::string ts;
        for (std::string_view rest = value; !rest.empty();)
        {
            const size_t c = rest.find(',');
            const std::string_view kv = rest.substr(0, c);
            rest = c == std::string_view::npos ? std::string_view{} : rest.substr(c + 1);
            const size_t eq = kv.find('=');
            if (eq == std::string_view::npos)
                continue;
            if (kv.substr(0, eq) == tf)
                ts = std::string(kv.substr(eq + 1));
            else if (kv.substr(0, eq) == sf)
                candidates.emplace_back(kv.substr(eq + 1));
        }
        if (ts.empty() || !in_time(ts))
        {
            why = "the signature's time is missing or outside the topic's tolerance";
            return false;
        }
        signed_part = ts + "." + rq.body;
    }
    else
    {
        const std::string prefix = settings("inbox.prefix");
        if (!prefix.empty())
        {
            if (!value.starts_with(prefix))
            {
                why = "the signature does not start with " + prefix;
                return false;
            }
            value.erase(0, prefix.size());
        }
        candidates.push_back(value);
    }
    const std::string mac = socketley::crypto::hmac_sha256(secret, signed_part);
    const bool b64 = settings("inbox.encoding") == "base64";
    std::string want = b64 ? socketley::base64::encode(mac) : socketley::hex_encode(mac);
    for (auto& cand : candidates)
    {
        if (!b64)
            std::transform(cand.begin(), cand.end(), cand.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        if (socketley::crypto::secure_equal(cand, want))
            return true;
    }
    why = "the signature does not match";
    return false;
}

}   // namespace socketley::stream
