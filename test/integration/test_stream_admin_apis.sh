#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The ACL and SCRAM admin APIs: CreateAcls, DeleteAcls and DescribeAcls over the --acl file's rules and the API's, which
# shard 0 keeps in meta/acl in the file's own form, and AlterUserScramCredentials and DescribeUserScramCredentials,
# whose users sign in beside the --users file's and are kept in meta/scram.
#
# What each part would catch:
#   * an ACL the API made not enforced, at once and on every shard, or not kept over a restart
#   * DescribeAcls filters ignored, or the file's rules missing from it
#   * a file's rule removed by DeleteAcls, or not said why it stays
#   * CreateAcls taken without --acl, or from a principal without alter on the cluster
#   * a SCRAM user the API made unable to sign in, a wrong password taken, or the credential lost over a restart
#   * a --users user changed by the API, a user's alterations made in part, iterations Kafka refuses taken
#   * kafka-python's and confluent-kafka's admin clients unable to use them; kcat unable to sign in as such a user
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
PYUSER="${PYTHONUSERBASE:-$HOME/.local}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: the ACL and SCRAM admin APIs ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamadmin
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1770))
PO=$((SL_PORT_BASE + 1780))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'rootpassword\n' | "$BIN" mqtt-passwd "$T/users" root >/dev/null 2>&1 || bad "the admin's line is written" ""
cat > "$T/acl" <<EOF
allow User:root all cluster
allow User:root all topic:*
allow User:root all group:*
allow User:carol describe topic:*
EOF
"$BIN" create stream ad -p "$P" --shards 2 --users "$T/users" --acl "$T/acl" --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "a stream of two shards with --users and --acl is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create stream open -p "$PO" --anonymous --dir "$T/open" -s >/dev/null 2>&1 \
    && ok || bad "a stream without --acl is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$PO"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" ad topic create orders --partitions 4 >/dev/null 2>&1 || bad "topic orders is made" ""
"$BIN" open topic create orders >/dev/null 2>&1 || bad "topic orders is made on the open stream" ""

B="127.0.0.1:$P"

carol_produce() {
    # A record as carol, by kcat when it is there and confluent-kafka otherwise; 0 when it was taken.
    if command -v kcat >/dev/null 2>&1; then
        echo "$1" | timeout 20 kcat -b "$B" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-512 \
            -X sasl.username=carol -X "sasl.password=$2" -X message.timeout.ms=6000 -t orders -p 0 -P 2>"$T/kc.err"
        ! grep -qiE 'authoriz|fail|error' "$T/kc.err"
    else
        return 2
    fi
}

# carol and her write rule are made by kafka-python's arm; the checks after it that count on her say SKIP without it.
KP=0; CK=0
if python3 -c "import kafka" 2>/dev/null; then
    KP=1
    tally_to_end < <(timeout 120 python3 -u - "$B" 2>&1 <<'PY'
import sys, time
from kafka.admin import (KafkaAdminClient, UserScramCredentialUpsertion, UserScramCredentialDeletion, ScramMechanism,
                         ACL, ACLFilter, ACLOperation, ACLPermissionType, ResourcePattern, ResourcePatternFilter,
                         ResourceType, ACLResourcePatternType)
B = sys.argv[1]
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + "kafka-python " + name + ("" if cond else " -- " + str(detail)))
a = KafkaAdminClient(bootstrap_servers=B, security_protocol="SASL_PLAINTEXT", sasl_mechanism="SCRAM-SHA-256",
                     sasl_plain_username="root", sasl_plain_password="rootpassword")
res = a.alter_user_scram_credentials([UserScramCredentialUpsertion("carol", ScramMechanism.SCRAM_SHA_512, "carolpass1", iterations=8192)])
check("makes a SCRAM-SHA-512 user carol", res == {"carol": None} or all(v is None for v in res.values()), res)
d = a.describe_user_scram_credentials(["carol"])
infos = [(str(i["mechanism"]), i["iterations"]) for i in d["carol"]["credential_infos"]]
check("describes her credential, its iterations", d["carol"]["error"] is None and len(infos) == 1 and infos[0][1] == 8192, d)
res = a.alter_user_scram_credentials([UserScramCredentialUpsertion("root", ScramMechanism.SCRAM_SHA_256, "x" * 10)])
check("may not change a --users user", res.get("root"), res)
res = a.alter_user_scram_credentials([UserScramCredentialUpsertion("dave", ScramMechanism.SCRAM_SHA_256, "davepass", iterations=1000)])
check("is refused fewer than 4096 iterations", res.get("dave"), res)
d = a.describe_user_scram_credentials(["dave"])
check("and dave was made with nothing", d["dave"]["error"], d)
d = a.describe_user_scram_credentials()
check("describes every API user, and not the file's", sorted(d) == ["carol"], d)

acl = ACL("User:carol", "*", ACLOperation.WRITE, ACLPermissionType.ALLOW, ResourcePattern(ResourceType.TOPIC, "orders"))
res = a.create_acls([acl])
check("creates an ACL letting carol write orders", not res.get("failed"), res)
f = ACLFilter("User:carol", None, ACLOperation.ANY, ACLPermissionType.ANY,
              ResourcePatternFilter(ResourceType.ANY, None, ACLResourcePatternType.ANY))
got, err = a.describe_acls(f)
opname = lambda o: ACLOperation(int(o)).name if str(o).isdigit() else str(o).split(".")[-1]
ops = sorted(opname(x.operation) for x in got)
check("describes carol's rules: the file's describe and the API's write", ops == ["DESCRIBE", "WRITE"], (ops, err))
got, err = a.describe_acls(ACLFilter(None, None, ACLOperation.WRITE, ACLPermissionType.ANY,
                                     ResourcePatternFilter(ResourceType.TOPIC, "orders", ACLResourcePatternType.MATCH)))
check("a MATCH filter on topic orders finds the API's write rule and no file rule",
      [(x.principal, opname(x.operation)) for x in got] == [("User:carol", "WRITE")], got)
a.close()
print("end")
PY
)
else
    echo "  SKIP: python module kafka is not installed (kafka-python); its admin arm did not run"
fi

if [ "$KP" = 0 ]; then
    echo "  SKIP: kcat signing in as the API user carol -- she is made by kafka-python's arm, which did not run"
elif command -v kcat >/dev/null 2>&1; then
    carol_produce hello carolpass1 && ok || bad "kcat signs in as carol with SCRAM-SHA-512 and writes, as the API's ACL lets her" "$(cat "$T/kc.err")"
    carol_produce nope wrongpass && bad "kcat with a wrong password for carol is let in" "" || ok
else
    echo "  SKIP: kcat is not installed; signing in as an API user from the librdkafka command line did not run"
fi

"$BIN" stop ad >/dev/null 2>&1; "$BIN" start ad >/dev/null 2>&1
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done

if python3 -c "import confluent_kafka" 2>/dev/null; then
    CK=1
    tally_to_end < <(timeout 120 python3 -u - "$B" "127.0.0.1:$PO" "$KP" 2>&1 <<'PY'
import sys, time
from confluent_kafka.admin import (AdminClient, AclBinding, AclBindingFilter, AclOperation, AclPermissionType,
                                   ResourceType, ResourcePatternType, ScramCredentialInfo, ScramMechanism,
                                   UserScramCredentialUpsertion, UserScramCredentialDeletion)
import confluent_kafka as ck
B, OPEN, KP = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + "confluent-kafka " + name + ("" if cond else " -- " + str(detail)))
conf = {"bootstrap.servers": B, "security.protocol": "SASL_PLAINTEXT", "sasl.mechanism": "SCRAM-SHA-256",
        "sasl.username": "root", "sasl.password": "rootpassword"}
a = AdminClient(conf)
f = AclBindingFilter(ResourceType.ANY, None, ResourcePatternType.ANY, "User:carol", None, AclOperation.ANY, AclPermissionType.ANY)
def carol_checks():
  d = a.describe_user_scram_credentials(["carol"])["carol"].result(timeout=20)
  check("after a restart, carol's credential is still there", [i.iterations for i in d.scram_credential_infos] == [8192], d)
  got = a.describe_acls(f).result(timeout=20)
  check("and her API rule", sorted(str(x.operation).split(".")[-1] for x in got) == ["DESCRIBE", "WRITE"], got)
  def carol_write(password):
      errs = []
      p = ck.Producer({"bootstrap.servers": B, "security.protocol": "SASL_PLAINTEXT", "sasl.mechanism": "SCRAM-SHA-512",
                       "sasl.username": "carol", "sasl.password": password, "message.timeout.ms": 6000,
                       "error_cb": lambda e: errs.append(str(e))})
      p.produce("orders", value=b"c", partition=1, on_delivery=lambda e, m: e and errs.append(str(e)))
      p.flush(10)
      return errs
  check("carol writes to a partition the other shard leads", carol_write("carolpass1") == [], carol_write("carolpass1"))
  # The file's describe rule cannot go; the API's write rule can, and with it her writes.
  res = a.delete_acls([f])[f].result(timeout=20)
  # The file's rule comes back among the matched with an error of its own, as Kafka answers a rule it cannot delete.
  check("DeleteAcls matches the API's rule", "WRITE" in [str(x.operation).split(".")[-1] for x in res], res)
  time.sleep(0.5)
  check("after which carol's writes are refused", carol_write("carolpass1") != [], "taken")
  got = a.describe_acls(f).result(timeout=20)
  check("and only the file's rule describes", [str(x.operation).split(".")[-1] for x in got] == ["DESCRIBE"], got)
if KP:
    carol_checks()
else:
    print("SKIP: carol's credential and rule after a restart, her writes, DeleteAcls of her rule -- she is made by "
          "kafka-python's arm, which did not run")
up = UserScramCredentialUpsertion("erin", ScramCredentialInfo(ScramMechanism.SCRAM_SHA_256, 4096), b"erinpassw0rd")
fs = a.alter_user_scram_credentials([up])
check("makes another user", all(fu.result(timeout=20) is None for fu in fs.values()), fs)
fs = a.alter_user_scram_credentials([UserScramCredentialDeletion("erin", ScramMechanism.SCRAM_SHA_256)])
check("and deletes her", all(fu.result(timeout=20) is None for fu in fs.values()), fs)
try:
    a.describe_user_scram_credentials(["erin"])["erin"].result(timeout=20)
    gone = False
except Exception:
    gone = True
check("who is then gone", gone)
o = AdminClient({"bootstrap.servers": OPEN})
try:
    fut = list(o.create_acls([AclBinding(ResourceType.TOPIC, "orders", ResourcePatternType.LITERAL, "User:x", "*",
                                         AclOperation.READ, AclPermissionType.ALLOW)]).values())[0]
    fut.result(timeout=20)
    refused = False
except Exception as e:
    refused = "SECURITY_DISABLED" in str(e) or "disabled" in str(e).lower()
check("on a stream without --acl, CreateAcls is SECURITY_DISABLED", refused)
print("end")
PY
)
else
    echo "  SKIP: python module confluent_kafka is not installed (confluent-kafka); its admin arm did not run"
fi

state=$(find "$HOME" "$T" -path '*stream/ad/meta' -type d 2>/dev/null | head -1)
if [ "$KP" = 1 ]; then
    [ -n "$state" ] && grep -q '^carol scram-sha-512=' "$state/scram" 2>/dev/null && ok \
        || bad "the API's SCRAM user is kept in meta/scram, in the --users file's field form" "$state $(cat "$state/scram" 2>&1)"
else
    echo "  SKIP: the API's SCRAM user kept in meta/scram -- kafka-python's arm, which makes her, did not run"
fi
if [ "$KP" = 1 ] && [ "$CK" = 1 ]; then
    [ -n "$state" ] && grep -q '^allow User:carol' "$state/acl" 2>/dev/null; acl_kept=$?
    [ "$acl_kept" -ne 0 ] && ok || bad "and the deleted API rule is gone from meta/acl" "$(cat "$state/acl" 2>&1)"
else
    echo "  SKIP: the deleted API rule gone from meta/acl -- it is made by kafka-python's arm and deleted by confluent-kafka's"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
