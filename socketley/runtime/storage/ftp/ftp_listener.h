#pragma once
// FTP and FTPS for the storage's shares (share_P76 6.8): RFC 959 with FEAT, UTF8, MLSD/MLST, SIZE, MDTM, REST, EPSV
// and EPRT, explicit TLS (AUTH TLS, RFC 4217) on --ftp and TLS from the first byte on --ftps. `/` lists the shares a
// user may see, as NFS's pseudo-root does; a share's files are the file layer's, shared with SMB, NFS and WebDAV.
//
// What it refuses, so FTP's old holes stay shut: PORT and EPRT only to the control connection's own address and to a
// port of 1024 or more (no FXP, no bounce); a passive port only taken from that address; a TLS data connection only
// when it resumes the TLS session of its control connection, which the session ticket carries (so nobody else's
// connection is let into it); a password over plain FTP only from a private network, and then only the shares whose
// `from` names the client and the guest shares.
//
// One shard serves FTP, as one serves NFS: a session's passive port is that worker's.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "../../../shared/loop/event_loop_definitions.h"
#include "../../../shared/storage/fs_backing.h"

class runtime_instance;
class event_loop;
class tls_context;

namespace socketley::storage::ftp
{

struct ftp_config
{
    // The span passive data connections are offered on (ftp_ports in the share file).
    uint16_t ports_lo{40000}, ports_hi{40099};
    // --anonymous: `anonymous` or `ftp` signs in as a guest, to the shares that take guests.
    bool guests{false};
};

class listener : public io_handler
{
public:
    // `tls` (the runtime's --tls context, which outlives the listener; null for none) is what AUTH TLS and --ftps speak.
    listener(event_loop& loop, runtime_instance& rt, fs::backing& store, ftp_config cfg, size_t max_conns,
             const tls_context* tls);
    ~listener() override;

    // A control port on `host` (every address of both families with none), TLS from its first byte with `implicit`;
    // false with `why` when it cannot be had.
    bool listen(const std::string& host, uint16_t port, bool implicit, std::string& why);
    // A stop's first part: no connection taken from here on, and each closed once it owes its client no answer;
    // how many are still open (storage_run::stop drains them so).
    size_t drain_step();
    void stop();
    bool drained() const;
    void on_cqe(struct io_uring_cqe* cqe) override;
    void on_loop_turn();
    // Silent sessions closed, data connections never made given up, signed-out accounts ended.
    void sweep(int64_t now, int64_t idle_secs);
    size_t connections() const;
    void set_on_accept(std::function<void()> fn);
    // The passive span, as the share file says it now.
    void set_ports(uint16_t lo, uint16_t hi);

    struct impl;

private:
    std::unique_ptr<impl> m;
};

}   // namespace socketley::storage::ftp
