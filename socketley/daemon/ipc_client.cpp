#include "ipc_client.h"
#include "daemon_handler.h"

int ipc_send(std::string_view command, std::string& data, int wait_s)
{
    return socketley::daemon_request(daemon_handler::socket_path, command, data, wait_s);
}

int ipc_report_failure(int rc, int wait_s)
{
    return socketley::daemon_request_failure(daemon_handler::socket_path, rc, wait_s);
}
