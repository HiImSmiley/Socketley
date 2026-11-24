#!/usr/bin/env bash
# Integration test: Deckard's resolver scenarios played against the resolver (lib_rpl_replay.py).
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   scenarios    each scenario of PASSING below: its scripted servers on their own addresses in the namespace, a
#                fresh daemon and resolver for it (the scenario's root as SOCKETLEY_DNS_ROOT_HINTS, its trust anchors
#                as --trust-anchor and no root key of the real root's, its signatures judged at its own time with
#                SOCKETLEY_DNS_VALIDATE_AT, whole names asked where it turns minimisation off; no validation where it
#                names no anchor), and every
#                CHECK_ANSWER holding: flags, rcode and sections as the scenario says
#   the rest     every other scenario is played and its result printed, not judged: the count shows how far the
#                resolver is from the whole set, PASSING how far it is held
#
# The scenarios are fetched at test time from Deckard's repository into ~/.cache/socketley/deckard (SKIP without the
# network on first use); DECKARD_DIR names a copy of its sets/resolver instead. DECKARD_ONLY=<name> plays one.

set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
REAL_HOME=$HOME
CACHE="${DECKARD_DIR:-$REAL_HOME/.cache/socketley/deckard/sets/resolver}"

# Fetched before the namespaces, which have no network.
if [ -z "${LAB_INSIDE:-}" ] && [ ! -d "$CACHE" ]; then
    mkdir -p "$REAL_HOME/.cache/socketley/deckard"
    if ! timeout 60 curl -sSf -o "$REAL_HOME/.cache/socketley/deckard/d.tar.gz" \
            "https://gitlab.nic.cz/knot/deckard/-/archive/master/deckard-master.tar.gz?path=sets/resolver" 2>/dev/null ||
        ! tar -xzf "$REAL_HOME/.cache/socketley/deckard/d.tar.gz" -C "$REAL_HOME/.cache/socketley/deckard" \
            --strip-components=1 2>/dev/null; then
        rm -rf "$REAL_HOME/.cache/socketley/deckard"
        echo "=== Integration: Deckard's scenarios ==="
        echo "  SKIP: Deckard's scenarios could not be fetched (no network?)"
        echo "  Results: 0/0 passed (0 failed)"
        exit 0
    fi
    rm -f "$REAL_HOME/.cache/socketley/deckard/d.tar.gz"
fi
export DECKARD_DIR="$CACHE"

. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: Deckard's scenarios ==="
python3 -c 'import dns.message' 2>/dev/null || { echo "  SKIP: dnspython is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }

# The scenarios the resolver plays whole (139 of the 149 this replayer plays, x86, 2026-11-24; the other 10 differ by
# choice, DIFFERS below); a change that breaks one of them is a FAIL. The rest are printed: a line each, with the answer
# that did not hold.
PASSING="
black_data black_dnskey black_ds black_ent black_prime iter_badglue iter_cname_badauth iter_cname_double
iter_cname_nx iter_cname_qnamecopy iter_cycle iter_dnsseclame_ds_ok iter_dnsseclame_ta_ok iter_donotq127
iter_ds_locate_ns iter_ds_locate_ns_nosoa iter_escape_bailiwick iter_hint_lame iter_lame_aaaa iter_lame_nosoa
iter_lame_root iter_lamescrub iter_mod iter_multiple_A iter_ns_badaa iter_ns_badglue iter_ns_noglue iter_ns_spoof
iter_pc_a iter_pc_aaaa iter_pcdiff iter_pcdirect iter_pcname iter_pcnamech iter_pcnamechrec iter_pcnamerec
iter_reclame_one iter_reclame_two iter_req_qname iter_resolve iter_unexpectedrrtype iter_validate
iter_validate_child_zone_noaddr iter_validate_extradata iter_validate_nsec_nxdomain nsec3_wildcard_no_data_response
nsec_name_error_response nsec_name_error_response-part2 nsec_no_data_response nsec_ref_to_unsigned1
nsec_ref_to_unsigned2 nsec_ref_to_unsigned3 nsec_wildcard_no_data_response nsec_wildcard_no_data_response-part2
val_adbit val_adcopy val_anchor_nx_nosig val_ans_dsent val_ans_nx val_cname_loop1 val_cname_loop1_3 val_cname_loop3
val_cname_new_signer val_cname_oob val_cname_to_unsigned val_cname_to_unsigned_fake_rrsig val_cname_trust_domains
val_cnamenx_dblnsec val_cnameqtype val_deleg_nons val_ds_afterprime val_ds_cname val_ds_cnamesub val_faildnskey
val_iter_high val_mal_wc val_minimal_anotherdomainsignature val_minimal_anotherrrtypesignature
val_minimal_baddnskeyalgorithm val_minimal_baddnskeyflags val_minimal_baddnskeyprotocol val_minimal_baddsalgorithm
val_minimal_baddsdigest val_minimal_baddskeytag val_minimal_badpublickey val_minimal_badrrsigalgorithm
val_minimal_badrrsigexpiration val_minimal_badrrsiginception val_minimal_badrrsiglabels
val_minimal_badrrsigsignature val_minimal_badrrsigtag val_minimal_badrrsigttl val_minimal_beforeinception
val_minimal_expiredsignature val_minimal_noerror val_negcache_ds val_noadwhennodo val_nodata_hasdata
val_nodata_zonecut val_nodatawc_badce val_nokeyprime val_nsec3_b1_nameerror val_nsec3_b1_nameerror_noce
val_nsec3_b1_nameerror_nonc val_nsec3_b1_nameerror_nowc val_nsec3_b21_nodataent val_nsec3_b21_nodataent_wr
val_nsec3_b2_nodata val_nsec3_b2_nodata_nons val_nsec3_b3_optout val_nsec3_b3_optout_negcache
val_nsec3_b3_optout_noce val_nsec3_b3_optout_nonc val_nsec3_b4_wild val_nsec3_b5_wcnodata
val_nsec3_b5_wcnodata_noce val_nsec3_b5_wcnodata_nonc val_nsec3_b5_wcnodata_nowc val_nsec3_entnodata_optout_badopt
val_nsec3_nods_badsig val_nsec3_nods_soa val_nsec3_noopt_ref val_nsec3_optout_ad val_nsec3_optout_ns_ad val_nx
val_nx_nodeny val_nx_nowc val_pos_truncns val_qds_oneanc val_qds_twoanc val_referral_nods val_root_ds val_rrsig
val_secds val_unalgo_ds val_unsecds val_unsecds_negcache val_unsecds_qtypeds val_wild_pos
"

# The scenarios the resolver answers otherwise by choice, each with why; printed as such, not judged.
#   val_ad_qtype_ds, val_bogus_nodata  ask test. of the internet: the resolver answers test. itself, as RFC 6761 6.2
#                                      asks of caching servers (special_use.h)
#   val_secds_nosig, val_positive_nosigs
#                                      a chain of DSA keys, which RFC 8624 3.1 says a validator MUST NOT trust: its
#                                      zone is insecure (RFC 4035 5.2), not bogus
#   iter_cycle_noh                     resolves a name from an address given outside the bailiwick of the server
#                                      that gave it, which the resolver never takes (RFC 2181 5.4.1)
#   val_nsec3_cnametocnamewctoposwc   wants the zone's NS set in a positive answer's authority section ("may or may
#                                      not be present", its own comment says, but its MATCH holds it): the resolver
#                                      gives minimal responses, the answer and its proof
#   iter_minim_a, iter_minim_a_nxdomain, iter_minim_nonempty, iter_minim_ns
#                                      script only NS questions for the names between, and nothing for the whole
#                                      name: the resolver asks its minimised questions as type A (RFC 9156 2.1)
DIFFERS="val_ad_qtype_ds val_bogus_nodata val_secds_nosig val_positive_nosigs iter_cycle_noh
iter_minim_a iter_minim_a_nxdomain iter_minim_nonempty iter_minim_ns val_nsec3_cnametocnamewctoposwc"
ip addr add 127.0.0.250/32 dev lo 2>/dev/null
W=$(mktemp -d /tmp/socketley-deckard-XXXXXX)
cleanup() { [ -n "${PLAYER:-}" ] && kill "$PLAYER" 2>/dev/null; daemon_stop 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
# No key of the real root's: a root DS of an algorithm nobody signs with leaves the scenario's root insecure, and only
# its own anchors make anything secure.
printf '. IN DS 1 253 2 %s\n' "$(printf '0%.0s' $(seq 1 64))" > "$W/no-root"

played=0 whole=0 skipped=0
for f in "$DECKARD_DIR"/*.rpl; do
    n=$(basename "$f" .rpl)
    [ -n "${DECKARD_ONLY:-}" ] && [ "$n" != "$DECKARD_ONLY" ] && continue
    rm -rf "$W/s"; mkdir -p "$W/s"
    ROOT="" ADDRS="" AT="" NOQMIN="" ANCHORS="" SKIP=""
    eval "$(python3 "$HERE/lib_rpl_replay.py" config "$f" "$W/s" 2>/dev/null || echo 'SKIP="unreadable"')"
    if [ -n "$SKIP" ]; then skipped=$((skipped + 1)); echo "  skip $n: $SKIP"; continue; fi
    for a in $ADDRS; do
        case $a in *:*) ip addr add "$a/128" dev lo nodad 2>/dev/null ;; *) ip addr add "$a/32" dev lo 2>/dev/null ;; esac
    done
    daemon_isolate deckard
    # No anchor, no validation, as Deckard's resolvers are run; with anchors only the scenario's own.
    if [ -n "$ANCHORS" ]; then export SOCKETLEY_DNS_TRUST_ANCHOR="$W/no-root"; else export SOCKETLEY_DNS_TRUST_ANCHOR=none; fi
    export SOCKETLEY_DNS_ROOT_HINTS="$ROOT"
    if [ -n "$AT" ]; then export SOCKETLEY_DNS_VALIDATE_AT="$AT"; else unset SOCKETLEY_DNS_VALIDATE_AT; fi
    if [ -n "$NOQMIN" ]; then export SOCKETLEY_DNS_NO_MINIMISE=1; else unset SOCKETLEY_DNS_NO_MINIMISE; fi
    daemon_start "$BIN"
    ta=(); [ -n "$ANCHORS" ] && ta=(--trust-anchor "$ANCHORS")
    # On an address no scenario names (some name 127.0.0.1 as a server the resolver must not ask); asked from
    # 127.0.0.1, which --recursion local is.
    out=$("$BIN" create dns rs -p 53 --bind 127.0.0.250 --recursion local --rrl 0 "${ta[@]}" -s 2>&1)
    if ! lab_wait 127.0.0.250 53; then
        result="the resolver did not start: $out $(tail -2 "$SOCKETLEY_DLOG")"; rc=1
    else
        result=$(timeout 120 python3 "$HERE/lib_rpl_replay.py" play "$f" 127.0.0.250:53 2>&1); rc=$?
        [ -n "${DECKARD_ONLY:-}" ] && { echo "$result"; tail -20 "$SOCKETLEY_DLOG";
            sleep 0.6; "$BIN" stats rs 2>/dev/null | grep -E "^(validated|referral_ds|trust|synthesized|upstream_queries)"; }
    fi
    daemon_stop >/dev/null 2>&1
    played=$((played + 1))
    [ $rc -eq 0 ] && whole=$((whole + 1))
    case " $(echo $PASSING) " in
        *" $n "*) if [ $rc -eq 0 ]; then ok "$n"; else bad "$n" "$(tail -3 <<<"$result" | tr '\n' ' ')"; fi ;;
        *) if [[ " $(echo $DIFFERS) " == *" $n "* ]]; then echo "  differs by choice: $n"
           elif [ $rc -eq 0 ]; then echo "  whole (not yet in PASSING): $n"; else
               echo "  not whole: $n -- $(tail -2 <<<"$result" | tr '\n' ' ' | cut -c1-300)"; fi ;;
    esac
done
echo "  played $played, whole $whole, skipped $skipped"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
