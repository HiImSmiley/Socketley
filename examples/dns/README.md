# DNS examples

A `dns` runtime is an authoritative name server for the zones it is given, and with `--recursion` or `--forward` a
validating resolver as well. See `man socketley`, "DNS FLAGS" and "Resolving".

| File | What it sets up |
|---|---|
| `home-adblock.sh` | A resolver for the home network with a block list: names on the list get 0.0.0.0, the rest is resolved from the root and checked with DNSSEC |
| `phone-dot.sh` | A phone's own encrypted resolver everywhere: DNS over TLS with a device id per phone, the same lists on the go |
| `resolve-and-serve.sh` | A zone of its own and a resolver for the LAN on one machine |
| `vps-own-resolver.lua` | A server that asks itself: a validating resolver on loopback for every runtime of the daemon (`daemon.resolver`) |
| `split-horizon.lua` | One name, two answers: the public zone outside, the LAN's view from the resolver's policy inside |
| `anycast-health.sh` | Several nodes on one anycast address: BIRD or FRR announces it only while this node's resolver answers (its health file) |

## Lists people publish

Any of them in hosts, domain or `||name^` form, as a file or an `https://` URL (fetched and asked again every day with
its ETag):

| List | URL |
|---|---|
| HaGeZi Pro | `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt` |
| HaGeZi Threat Intelligence | `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt` |
| OISD big | `https://big.oisd.nl/domainswild` |
| StevenBlack hosts | `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` |
| AdGuard DNS filter | `https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt` |

AdGuard's DNS modifiers (`$important`, `$dnstype=`, `$client=`, `$ctag=`, `$denyallow=`, `$badfilter`,
`$dnsrewrite=`), `*` patterns and `/regular expressions/` are taken. A threat feed published as a Response Policy Zone
is a source too: `--blocklist rpz://<primary>/<zone>?key=<tsig key of --keys>`.

A list redirects (a `$dnsrewrite` address, RPZ local data) only when the policy trusts it (`trust <list>`); any other
list blocks and allows, so a list taken over on its server cannot send a bank's name elsewhere.

## Devices

`socketley home device add phone` gives a phone an id for its DoT name and DoH URL, printed with a QR code;
`socketley home profile phone` gives an iPhone or Mac a link, good once for a day, to its `.mobileconfig`.
