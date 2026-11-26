#!/usr/bin/env bash
# Integration test: a storage's NFS drive as Kubernetes storage (share_P76 6.6, 13 P2 NFS) -- a kind cluster with
# csi-driver-nfs, a StorageClass on the drive, a PersistentVolumeClaim it provisions as a folder of the share, and a
# pod that writes into it and reads what S3 put there. The kernel of the kind node (this machine's) mounts it.
#
# kind, kubectl and the csi-driver-nfs manifests are named by KIND, KUBECTL and CSI_NFS (defaults under
# ~/socketley-perf/share/tools/k8s: kind v0.24.0, kubectl v1.31.0, csi-driver-nfs v4.9.0's deploy/); without them, or
# without docker through sudo -n, the test is skipped. It pulls the node image and the driver's images once.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the driver's mount refused (an export path below the share, NFSv4.1 sessions, the port): no provisioned volume
#   * the provisioner's MKDIR not a folder of the share: no prefix in the bucket for the volume
#   * a pod's write not landed under that prefix, or S3's object not seen by the pod
#   * a volume's removal leaving its folder (the driver's onDelete: delete)
# suite: host
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
# Named before daemon_isolate gives the test a home of its own.
K8S="$HOME/socketley-perf/share/tools/k8s"
KIND="${KIND:-$K8S/kind}"; KUBECTL="${KUBECTL:-$K8S/kubectl}"; CSI_NFS="${CSI_NFS:-$K8S/csi-nfs-v4.9.0}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage NFS drive under Kubernetes (kind, csi-driver-nfs) ==="
[ -x "$KIND" ] && [ -x "$KUBECTL" ] || { echo "  SKIP: kind or kubectl is not there (KIND, KUBECTL)"; exit 0; }
[ -f "$CSI_NFS/csi-nfs-node.yaml" ] || { echo "  SKIP: no csi-driver-nfs manifests at $CSI_NFS (CSI_NFS)"; exit 0; }
sudo -n docker info > /dev/null 2>&1 || { echo "  SKIP: docker through sudo -n is not there"; exit 0; }
CLUSTER="skl-csi-$$"
daemon_isolate nfscsi
cleanup() {
    sudo -n "$KIND" delete cluster --name "$CLUSTER" > /dev/null 2>&1
    daemon_stop
}
trap cleanup EXIT
T="$SOCKETLEY_TMPD"
KCFG="$T/kubeconfig"
sudo -n "$KIND" create cluster --name "$CLUSTER" --kubeconfig "$KCFG" --wait 180s > "$T/kind.out" 2>&1 ||
    { echo "  FAIL [kind]: $(tail -3 "$T/kind.out")"; exit 1; }
sudo -n chown "$(id -u)" "$KCFG"
k() { "$KUBECTL" --kubeconfig "$KCFG" "$@"; }
# The node reaches this machine at its network's gateway, where the drive listens.
GW=$(sudo -n docker network inspect kind -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | tr ' ' '\n' | grep -m1 '\.')
[ -n "$GW" ] || { echo "  FAIL [kind]: no gateway of the kind network"; exit 1; }
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1997))
cat > "$T/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = nfs
from      = 172.16.0.0/12
squash    = $KA
write     = *
SHARES
drive_start nfscsi --nfs "$GW:$PN" --shares "$T/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/$GW/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

k apply -f "$CSI_NFS/rbac-csi-nfs.yaml" -f "$CSI_NFS/csi-nfs-driverinfo.yaml" -f "$CSI_NFS/csi-nfs-controller.yaml" \
    -f "$CSI_NFS/csi-nfs-node.yaml" > "$T/csi.out" 2>&1
k -n kube-system rollout status deployment/csi-nfs-controller --timeout=300s > /dev/null 2>&1 &&
    k -n kube-system rollout status daemonset/csi-nfs-node --timeout=300s > /dev/null 2>&1 ||
    { echo "  FAIL [csi]: the driver did not come up: $(k -n kube-system get pods 2>&1 | tail -4 | tr '\n' ' ')"; exit 1; }
# The driver's DeleteVolume mounts the share with no StorageClass mountOptions (there is no volume capability to carry
# them); it takes them from the provisioner secret's mountOptions -- without, a mount of NFSv3 on 2049.
k apply -f - > /dev/null 2>&1 <<YAML
apiVersion: v1
kind: Secret
metadata: {name: socketley-mount, namespace: default}
stringData: {mountOptions: "nfsvers=4.1,port=$PN"}
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: socketley}
provisioner: nfs.csi.k8s.io
parameters:
  server: "$GW"
  share: /fotos
  onDelete: delete
  csi.storage.k8s.io/provisioner-secret-name: socketley-mount
  csi.storage.k8s.io/provisioner-secret-namespace: default
reclaimPolicy: Delete
mountOptions: [nfsvers=4.1, "port=$PN"]
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data}
spec:
  accessModes: [ReadWriteMany]
  storageClassName: socketley
  resources: {requests: {storage: 1Gi}}
---
apiVersion: v1
kind: Pod
metadata: {name: writer}
spec:
  containers:
  - name: w
    image: busybox:1.36
    command: [sh, -c, "echo 'written in a pod' > /data/a.txt && sleep 3600"]
    volumeMounts: [{name: d, mountPath: /data}]
  volumes: [{name: d, persistentVolumeClaim: {claimName: data}}]
YAML
k wait --for=jsonpath='{.status.phase}'=Bound pvc/data --timeout=180s > /dev/null 2>&1
check "the claim is bound to a volume the driver provisioned on the drive" "$(k get pvc data -o jsonpath='{.status.phase}' 2>&1)" Bound
VOL=$(k get pvc data -o jsonpath='{.spec.volumeName}' 2>/dev/null)
k wait --for=condition=Ready pod/writer --timeout=300s > /dev/null 2>&1
check "a pod with the volume runs" "$(k get pod writer -o jsonpath='{.status.phase}' 2>&1)" Running
for _ in $(seq 1 50); do [ "$(s3 "$ANN" "$U/fotos/$VOL/a.txt")" = "written in a pod" ] && break; sleep 0.2; done
check "what it wrote is in the bucket, under the volume's folder" "$(s3 "$ANN" "$U/fotos/$VOL/a.txt")" "written in a pod"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'put over S3' "$U/fotos/$VOL/b.txt"
check "and it reads what S3 put there" "$(k exec writer -- cat /data/b.txt 2>&1)" "put over S3"
k delete pod writer --wait=true --timeout=120s > /dev/null 2>&1
k delete pvc data --wait=true --timeout=120s > /dev/null 2>&1
# The provisioner removes the folder once the volume is released: it mounts the share, removes, unmounts.
for _ in $(seq 1 180); do
    [ "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=$VOL/" | grep -c '<Key>')" = 0 ] && break; sleep 1
done
left=$(s3 "$ANN" "$U/fotos?list-type=2&prefix=$VOL/" | grep -o '<Key>[^<]*</Key>' | tr '\n' ' ')
check "the volume removed takes its folder with it" "${left:-none}" none
[ -n "$left" ] && { k get pv 2>&1 | tail -3 | sed 's/^/    | pv: /'
    k -n kube-system logs deploy/csi-nfs-controller -c nfs --tail=200 2>&1 | grep -iE 'Mounting command|Mounting arguments|Output:|mount failed' | tail -8 | sed 's/^/    | nfs: /'; }
drive_done
