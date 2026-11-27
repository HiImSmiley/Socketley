// A stream's delegation tokens (P4, KIP-48): CreateDelegationToken, RenewDelegationToken, ExpireDelegationToken and
// DescribeDelegationToken at shard 0, which keeps them in meta/tokens; SCRAM's sign-in by a token is in sasl_step.
#include "stream_run.h"

#include <algorithm>
#include <deque>

#include "stream_instance.h"
#include "kafka/kafka_errors.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace k = socketley::kafka;
namespace err = socketley::kafka::err;

namespace
{
constexpr int16_t token_auth_disabled = 61, token_not_found = 62, token_owner_mismatch = 63,
                  token_request_not_allowed = 64, token_authorization_failed = 65, token_expired = 66,
                  invalid_principal_type = 67;
}   // namespace

bool stream_run::save_tokens(const token_store& next, std::string& why)
{
    if (!socketley::replace_file(m_state_dir + "/meta/tokens", next.save(), socketley::durability::data_and_dir, &why))
        return false;
    load_meta();
    tell_siblings();
    return true;
}

bool stream_run::create_token(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    // A connection a token signed in, or nobody, makes no token (Kafka's DELEGATION_TOKEN_REQUEST_NOT_ALLOWED); asked
    // here before shard 0 is, since a sibling's request does not carry how it signed in.
    const bool not_allowed = !c->token_id.empty() || c->principal.empty() || c->principal == "User:ANONYMOUS";
    if (m_shard != 0 && !c->forwarded && !not_allowed)
        return forward(c, m_frame);
    k::CreateDelegationTokenRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::CreateDelegationTokenResponse resp;
    std::deque<std::string> keep;
    const auto [rtype, rname] = principal_parts(c->principal);
    resp.token_requester_principal_type = rtype;
    resp.token_requester_principal_name = rname;
    std::string owner = c->principal;
    if (v >= 3 && !q.owner_principal_name_null && !q.owner_principal_name.empty())
        owner = keep.emplace_back(std::string(q.owner_principal_type_null ? "User" : q.owner_principal_type) + ":" +
                                  std::string(q.owner_principal_name));
    const auto [otype, oname] = principal_parts(owner);
    resp.principal_type = keep.emplace_back(otype);
    resp.principal_name = keep.emplace_back(oname);
    std::vector<std::string> renewers;
    bool bad_type = otype != "User";
    for (const auto& rn : q.renewers)
    {
        bad_type = bad_type || rn.principal_type != "User";
        renewers.push_back(std::string(rn.principal_type) + ":" + std::string(rn.principal_name));
    }
    // At most 10000 tokens a stream, 100 a requester: the file is read whole by every shard each second it changes.
    const size_t mine = static_cast<size_t>(std::count_if(m_tokens.all().begin(), m_tokens.all().end(),
                                                          [&](const auto& kv) { return kv.second.requester == c->principal; }));
    if (not_allowed || m_tokens.all().size() >= 10000 || mine >= 100)
        resp.error_code = token_request_not_allowed;
    else if (m_owner.get_users().empty() && m_scram.empty() && m_owner.get_keys().empty())
        resp.error_code = token_auth_disabled;
    else if (bad_type)
        resp.error_code = invalid_principal_type;
    else if (owner != c->principal && !administers(*c, acl_op::create, acl_resource::user, oname))
        resp.error_code = token_authorization_failed;
    else
    {
        // The HMAC key, made once and kept beside the tokens.
        if (m_token_secret.empty())
        {
            const std::string path = m_state_dir + "/meta/token-secret";
            if (!socketley::read_file(path, m_token_secret) || m_token_secret.size() < 32)
            {
                m_token_secret = socketley::random_b64url(48);
                std::string why;
                if (!socketley::replace_file(path, m_token_secret, socketley::durability::data_and_dir, &why))
                {
                    m_token_secret.clear();
                    LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + path + ": " + why).c_str());
                }
            }
        }
        token_store next = m_tokens;
        std::string why;
        if (m_token_secret.empty())
            resp.error_code = err::kafka_storage_error;
        else
        {
            const delegation_token t = next.issue(m_token_secret, owner, c->principal, std::move(renewers),
                                                  q.max_lifetime_ms, socketley::wall::now_ms());
            if (!save_tokens(next, why))
                resp.error_code = err::kafka_storage_error;
            else
            {
                resp.issue_timestamp_ms = t.issue_ms;
                resp.expiry_timestamp_ms = t.expiry_ms;
                resp.max_timestamp_ms = t.max_ms;
                resp.token_id = keep.emplace_back(t.id);
                resp.hmac = keep.emplace_back(t.hmac);
                audit("token.create", "delegation-token:" + t.id, true);
            }
        }
    }
    respond(c, 38, v, corr, resp);
    return true;
}

bool stream_run::renew_token(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r, bool expire)
{
    const bool not_allowed = !c->token_id.empty() || c->principal.empty() || c->principal == "User:ANONYMOUS";
    if (m_shard != 0 && !c->forwarded && !not_allowed)
        return forward(c, m_frame);
    std::string_view hmac;
    int64_t period = 0;
    if (expire)
    {
        k::ExpireDelegationTokenRequest q;
        if (!q.decode(r, v))
            return bad_request(c);
        hmac = q.hmac;
        period = q.expiry_time_period_ms;
    }
    else
    {
        k::RenewDelegationTokenRequest q;
        if (!q.decode(r, v))
            return bad_request(c);
        hmac = q.hmac;
        period = q.renew_period_ms;
    }
    int16_t e = err::none;
    int64_t expiry = 0;
    const int64_t now = socketley::wall::now_ms();
    token_store next = m_tokens;
    delegation_token* t = next.by_hmac(hmac);
    if (not_allowed)
        e = token_request_not_allowed;
    else if (!t)
        e = token_not_found;
    else if (t->owner != c->principal &&
             std::find(t->renewers.begin(), t->renewers.end(), c->principal) == t->renewers.end())
        e = token_owner_mismatch;
    else if (t->expiry_ms <= now)
        e = token_expired;
    else
    {
        const std::string id = t->id;
        if (expire && period < 0)
        {
            next.erase(id);
            expiry = now;
        }
        else
        {
            // Never past the token's last day, which also keeps `now + period` from running over.
            const int64_t p = std::min(period < 0 ? token_store::expiry_ms : period, std::max<int64_t>(0, t->max_ms - now));
            t->expiry_ms = now + p;
            expiry = t->expiry_ms;
        }
        if (std::string why; !save_tokens(next, why))
            e = err::kafka_storage_error;
        else
            audit(expire ? "token.expire" : "token.renew", "delegation-token:" + id, true);
    }
    if (expire)
    {
        k::ExpireDelegationTokenResponse resp;
        resp.error_code = e;
        resp.expiry_timestamp_ms = expiry;
        respond(c, 40, v, corr, resp);
    }
    else
    {
        k::RenewDelegationTokenResponse resp;
        resp.error_code = e;
        resp.expiry_timestamp_ms = expiry;
        respond(c, 39, v, corr, resp);
    }
    return true;
}

bool stream_run::describe_tokens(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    const bool not_allowed = !c->token_id.empty() || c->principal.empty() || c->principal == "User:ANONYMOUS";
    k::DescribeDelegationTokenRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeDelegationTokenResponse resp;
    std::deque<std::string> keep;
    // An empty list of owners asks for the requester's own tokens (kafka-delegation-tokens.sh's "current user").
    const bool own_only = !q.owners_null && q.owners.empty();
    if (not_allowed)
        resp.error_code = token_request_not_allowed;
    else
    {
        // A token is told to its owner, its renewers, and whoever may describe it under the --acl or administers.
        const bool all = !m_owner.get_acl().empty() ? false : c->admin || c->idp_admin;
        const int64_t now = socketley::wall::now_ms();
        for (const auto& [id, t] : m_tokens.all())
        {
            if (t.expiry_ms <= now)
                continue;
            if (!q.owners_null && !own_only &&
                std::none_of(q.owners.begin(), q.owners.end(), [&](const auto& o) {
                    return t.owner == std::string(o.principal_type) + ":" + std::string(o.principal_name);
                }))
                continue;
            const bool mine = t.owner == c->principal ||
                              std::find(t.renewers.begin(), t.renewers.end(), c->principal) != t.renewers.end();
            if (!mine && (own_only || (!all && !may(*c, acl_op::describe, acl_resource::delegation_token, id))))
                continue;
            auto& d = resp.tokens.emplace_back();
            const auto [ot, on] = principal_parts(t.owner);
            const auto [rt, rn] = principal_parts(t.requester);
            d.principal_type = ot;
            d.principal_name = on;
            d.token_requester_principal_type = rt;
            d.token_requester_principal_name = rn;
            d.issue_timestamp = t.issue_ms;
            d.expiry_timestamp = t.expiry_ms;
            d.max_timestamp = t.max_ms;
            d.token_id = t.id;
            d.hmac = t.hmac;
            for (const auto& rw : t.renewers)
            {
                const auto [wt, wn] = principal_parts(rw);
                d.renewers.push_back({wt, wn});
            }
        }
    }
    respond(c, 41, v, corr, resp);
    return true;
}

}   // namespace socketley::stream
