#include "entrance_cert.h"
#include "runtime_instance.h"
#include "runtime_manager.h"
#include "runtime_names.h"
#include "../crypto/cert_keeper.h"
#include "../../runtime/dns/dns_instance.h"
#include "../../runtime/mail/mail_instance.h"
#ifndef SOCKETLEY_WITHOUT_STREAM
#include "../../runtime/stream/stream_instance.h"
#endif

namespace entrance_cert
{

std::string of_dns(runtime_manager& manager, std::string_view dns)
{
    if (dns.empty())
        return {};
    std::string entrance = std::string(dns) + "-proxy";
    if (auto* d = manager.get(dns); d && d->get_type() == runtime_dns)
        entrance = std::string(static_cast<dns_instance*>(d)->get_proxy());
    return entrance == "none" ? std::string{} : entrance;
}

void take(runtime_instance& inst, std::string_view entrance)
{
    inst.set_cert_path(cert_keeper::entrance_cert_path(entrance));
    inst.set_key_path(cert_keeper::entrance_key_path(entrance));
}

void entrance_default(runtime_instance* inst)
{
    if (inst && runtime_names::is_entrance(*inst) && inst->get_tls() && inst->get_cert_path().empty() &&
        inst->get_key_path().empty() && inst->get_acme_domains().empty())
        take(*inst, inst->get_name());
}

void mail_default(runtime_manager& manager, runtime_instance* inst)
{
    if (!inst || inst->get_type() != runtime_mail || !inst->get_tls() || !inst->get_cert_path().empty() ||
        !inst->get_key_path().empty())
        return;
    if (const std::string entrance = of_dns(manager, static_cast<mail_instance*>(inst)->get_dns()); !entrance.empty())
        take(*inst, entrance);
}

void stream_default(runtime_manager& manager, runtime_instance* inst)
{
#ifndef SOCKETLEY_WITHOUT_STREAM
    if (!inst || inst->get_type() != runtime_stream || !inst->get_tls() || !inst->get_cert_path().empty() ||
        !inst->get_key_path().empty())
        return;
    if (const std::string entrance = of_dns(manager, static_cast<stream_instance*>(inst)->get_dns()); !entrance.empty())
        take(*inst, entrance);
#else
    (void)manager;
    (void)inst;
#endif
}

void dns_default(runtime_instance* inst)
{
    if (!inst || inst->get_type() != runtime_dns || !inst->get_tls() || !inst->get_cert_path().empty() ||
        !inst->get_key_path().empty())
        return;
    const auto* dns = static_cast<const dns_instance*>(inst);
    std::string entrance(dns->get_proxy());
    if (entrance == "none")
        return;
    if (entrance.empty() && !dns->get_zones().empty())
        entrance = std::string(dns->get_name()) + "-proxy";
    if (!entrance.empty())
        take(*inst, entrance);
}

}   // namespace entrance_cert
