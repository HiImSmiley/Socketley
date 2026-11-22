#pragma once
// The certificate a runtime asked for --tls without one of its own is given: the one the entrance keeps for the names
// it routes, which the proxy, seeing its files, asks the CA for (see proxy_instance::entrance_certify).
#include <string>
#include <string_view>

class runtime_instance;
class runtime_manager;

namespace entrance_cert
{

// The entrance that certifies the names of dns runtime `dns`: its --proxy, or the <dns>-proxy a dns runtime not yet
// made would make; empty when it has none.
std::string of_dns(runtime_manager& manager, std::string_view dns);

// `inst` pointed at `entrance`'s certificate and key.
void take(runtime_instance& inst, std::string_view entrance);

// An entrance asked for --tls with no certificate of its own is issued one for the names it routes.
void entrance_default(runtime_instance* inst);

// A mail runtime asked for --tls with no certificate of its own takes its dns runtime's entrance's.
void mail_default(runtime_manager& manager, runtime_instance* inst);

// A stream asked for --tls with no certificate of its own takes its --dns runtime's entrance's, as mail does.
void stream_default(runtime_manager& manager, runtime_instance* inst);

// A dns runtime asked for --tls (DoT) with no certificate of its own takes its entrance's: --proxy's, or the one
// made with its zones; a resolver with neither has none to take.
void dns_default(runtime_instance* inst);

}   // namespace entrance_cert
