#include "sql_run.h"

#include <unistd.h>

#include "sql_instance.h"
#include "../../shared/net/tcp_listen.h"
#include "../../shared/util/logging.h"

namespace socketley::sql
{

sql_run::sql_run(sql_instance& owner, event_loop& loop) : m_owner(owner), m_loop(loop) {}

sql_run::~sql_run()
{
    stop();
    m_loop.deregister_owner(this);
}

bool sql_run::start(std::string& why)
{
    m_loop.register_owner(this);
    // Without TLS the port answers this machine alone unless --bind says otherwise, as data and passwords go in the clear.
    const bool loopback = !m_owner.get_tls();
    if (!socketley::net::listen_dual(m_owner, m_owner.get_bind_address(), m_owner.effective_port(), true, loopback,
                                     false, m_listen4.fd, m_listen6.fd, why))
        return false;
    arm_accept(m_listen4);
    arm_accept(m_listen6);
    return true;
}

void sql_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    for (listener* l : {&m_listen4, &m_listen6})
        if (l->fd >= 0)
        {
            m_loop.close_fd(l->fd);
            l->fd = -1;
        }
}

bool sql_run::drained() const
{
    return m_loop.owner_drained(this);
}

void sql_run::on_loop_turn() {}

void sql_run::arm_accept(listener& l)
{
    if (m_stopped || l.fd < 0 || l.pending)
        return;
    l.req = io_request{};
    l.req.owner = this;
    l.req.fd = l.fd;
    l.req.type = event_loop::supports_multishot_accept() ? op_multishot_accept : op_accept;
    l.pending = l.req.type == op_multishot_accept ? m_loop.submit_multishot_accept(l.fd, &l.req)
                                                  : m_loop.submit_accept(l.fd, nullptr, nullptr, &l.req);
}

void sql_run::accept_done(listener& l, struct io_uring_cqe* cqe)
{
    if (!(cqe->flags & IORING_CQE_F_MORE))
        l.pending = false;
    const int fd = cqe->res;
    if (fd >= 0)
    {
        ++m_accepted;
        // The front end that speaks the client's protocol takes the connection from here.
        ::close(fd);
    }
    arm_accept(l);
}

void sql_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (req == &m_listen4.req)
        accept_done(m_listen4, cqe);
    else if (req == &m_listen6.req)
        accept_done(m_listen6, cqe);
}

std::string sql_run::stats() const
{
    return "protocol:" + std::string(sql_instance::protocol_name(m_owner.get_protocol())) +
           "\npool:" + sql_instance::pool_name(m_owner.get_pool()) + "\npool_size:" +
           std::to_string(m_owner.get_pool_size()) + "\nclients:" + std::to_string(m_clients) +
           "\naccepted:" + std::to_string(m_accepted) + "\nrefused:" + std::to_string(m_refused) + "\n";
}

bool sql_run::serve_deferred(uint64_t, std::string_view, std::string_view)
{
    return false;
}

}   // namespace socketley::sql
