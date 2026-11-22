-- =============================================================================
-- vps-own-resolver.lua - The machine asks itself: a resolver for a VPS
-- =============================================================================
--
-- A server on the internet resolves names many times a second (backends, MX
-- hosts, ACME, webhooks). This gives it a validating resolver of its own on
-- loopback, which every runtime of the daemon asks through daemon.resolver --
-- answers from the root down, checked by DNSSEC, cached across the shards, and
-- nothing asked of the hosting company's resolver.
--
-- USAGE (from the repository root):
--   socketley --lua examples/dns/vps-own-resolver.lua
--   dig @127.0.0.1 -p 5353 example.com +dnssec
-- and in the daemon's configuration (man socketley, "Daemon Configuration"), so every runtime asks it from the next
-- start of the daemon on:
--   daemon = { resolver = "own" }
--
-- It answers this machine alone (--recursion local): a resolver open to the
-- internet is a weapon against others. The root zone is kept locally
-- (--local-root), so a name under a TLD that does not exist costs no question
-- to the root. The query log is off: a server's own lookups are not personal
-- data, and the log is the largest file a resolver writes.
-- =============================================================================

runtimes = {
    {
        type = "dns",
        name = "own",
        port = 5353,
        bind = "127.0.0.1",
        recursion = "local",
        local_root = true,
        no_logs = true,
        maxmemory = "128M",
        start = true,
    },
}
