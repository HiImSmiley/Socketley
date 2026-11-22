-- =============================================================================
-- split-horizon.lua - One name, two answers: inside the house and out
-- =============================================================================
--
-- nas.example.com is a public name (its certificate is for it), but from inside
-- the LAN it should reach the box at 192.168.1.20 and not go out through the
-- router. The authoritative runtime serves the public zone; the resolver for
-- the LAN answers the inside view from its policy file and everything else
-- from the root down.
--
-- USAGE (from the repository root):
--   sudo install -d /etc/socketley
--   cat > /etc/socketley/home.policy <<'END'
--   group lan
--   client 192.168.1.0/24 lan
--   # the inside view: only the LAN's clients get these
--   record nas.example.com A 192.168.1.20 clients=lan
--   record router.home.arpa A 192.168.1.1
--   END
--   socketley --lua examples/dns/split-horizon.lua
--   dig @192.168.1.2 nas.example.com     # 192.168.1.20 from the LAN
--   dig @203.0.113.7 nas.example.com     # the public address from outside
--
-- The policy file is read again whenever it changes; `socketley home record add`
-- edits it as well.
-- =============================================================================

runtimes = {
    -- The public zone, on the public address.
    {
        type = "dns",
        name = "ns",
        port = 53,
        bind = "203.0.113.7",
        zone = "example.com",
        publish = "203.0.113.7",
        dnssec = true,
        start = true,
    },
    -- The LAN's resolver, on the private address, with the inside view.
    {
        type = "dns",
        name = "home",
        port = 53,
        bind = "192.168.1.2",
        recursion = "lan",
        policy = "/etc/socketley/home.policy",
        start = true,
    },
}
