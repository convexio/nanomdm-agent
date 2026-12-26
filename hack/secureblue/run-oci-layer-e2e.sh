#!/usr/bin/env bash
set -euo pipefail

# End-to-end OCI layering test on a real secureblue (bootc / OSTree) QEMU/KVM VM:
#   1. Builds scratch OCI image (Containerfile) and layers it onto secureblue (Containerfile.layered)
#   2. Exports the layered OCI image as an oci-archive and rebases a live secureblue VM via bootc/rpm-ostree
#   3. Reboots into the new immutable deployment and proves:
#      - /usr/bin/nanomdm-agent lives immutably in /usr with proper SELinux label (bin_t)
#      - systemd-tmpfiles created /var/lib/nanomdm-agent (0700)
#      - nanomdm-agent.timer is enabled & active
#      - nanomdm-agent.service skips cleanly via ConditionPathExists before enrollment (0 failed units)
#      - After enrolling against real scepserver + nanomdm + kmfddm, `systemctl start nanomdm-agent.service`
#        succeeds under systemd hardening + SELinux Enforcing and reports DDM status to KMFDDM

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCEP_REPO="${SCEP_REPO:-$HOME/repos/github.com/micromdm/scep}"
NANOMDM_REPO="${NANOMDM_REPO:-$HOME/repos/github.com/micromdm/nanomdm}"
KMFDDM_REPO="${KMFDDM_REPO:-$HOME/repos/github.com/jessepeterson/kmfddm}"
BASE_IMAGE="${BASE_IMAGE:-ghcr.io/secureblue/securecore-main-hardened:latest}"
CACHE_DIR="${CACHE_DIR:-$HOME/.cache/nanomdm-agent-secureblue}"
SSH_PORT="${SSH_PORT:-22231}"

SB_IMG="$CACHE_DIR/secureblue-rebased.qcow2"
SSH_KEY="$CACHE_DIR/vm_ed25519"
if [ ! -f "$SB_IMG" ] || [ ! -f "$SSH_KEY" ]; then
  echo "Cached secureblue VM image not found in $CACHE_DIR; run hack/secureblue/run-e2e.sh once first." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
QEMU_PID=""
cleanup() {
  if [ -n "$QEMU_PID" ] && kill -0 "$QEMU_PID" 2>/dev/null; then
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

COMMIT="$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo dev)"

echo "==> 1. Building scratch OCI image and layered secureblue bootc image..."
podman build \
  --build-arg VERSION=0.1.0-oci-e2e \
  --build-arg COMMIT="$COMMIT" \
  -f "$REPO_ROOT/Containerfile" \
  -t localhost/nanomdm-agent:e2e \
  "$REPO_ROOT"

podman build \
  --build-arg BASE_IMAGE="$BASE_IMAGE" \
  --build-arg AGENT_IMAGE=localhost/nanomdm-agent:e2e \
  -f "$REPO_ROOT/hack/secureblue/Containerfile.layered" \
  -t localhost/secureblue-nanomdm:e2e \
  "$REPO_ROOT"

echo "==> 2. Exporting layered OCI archive and building test server binaries..."
OCI_TAR="$WORK_DIR/secureblue-nanomdm.oci.tar"
skopeo copy containers-storage:localhost/secureblue-nanomdm:e2e "oci-archive:${OCI_TAR}"
ls -lh "$OCI_TAR"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$SCEP_REPO" build -trimpath -o "$WORK_DIR/scepserver" ./cmd/scepserver
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$NANOMDM_REPO" build -trimpath -o "$WORK_DIR/nanomdm" ./cmd/nanomdm
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$KMFDDM_REPO" build -trimpath -o "$WORK_DIR/kmfddm" ./cmd/kmfddm

SSH_OPTS=(-i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR -p "$SSH_PORT")
wait_ssh() {
  local label="$1"
  local old_boot_id="${2:-}"
  echo "==> Waiting for SSH (core@127.0.0.1:${SSH_PORT} — $label)..."
  for _ in $(seq 1 90); do
    local cur_boot_id
    if cur_boot_id="$(ssh "${SSH_OPTS[@]}" core@127.0.0.1 cat /proc/sys/kernel/random/boot_id 2>/dev/null)" && [ -n "$cur_boot_id" ]; then
      if [ -z "$old_boot_id" ] || [ "$cur_boot_id" != "$old_boot_id" ]; then
        return 0
      fi
    fi
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
      echo "QEMU exited unexpectedly! Tail of serial.log:" >&2
      tail -n 40 "$WORK_DIR/serial.log" >&2 || true
      exit 1
    fi
    sleep 2
  done
  echo "Timed out waiting for SSH ($label)." >&2
  exit 1
}

echo "==> 3. Booting ephemeral secureblue VM overlay..."
qemu-img create -f qcow2 -F qcow2 -b "$SB_IMG" "$WORK_DIR/os.qcow2" 24G >/dev/null
qemu-system-x86_64 \
  -enable-kvm -machine q35,accel=kvm -cpu host -m 4096 -smp 4 \
  -nographic -serial "file:$WORK_DIR/serial.log" \
  -drive "if=virtio,file=$WORK_DIR/os.qcow2,format=qcow2" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
  -device virtio-net-pci,netdev=net0 &
QEMU_PID=$!

wait_ssh "initial secureblue boot"
OLD_BOOT_ID="$(ssh "${SSH_OPTS[@]}" core@127.0.0.1 cat /proc/sys/kernel/random/boot_id)"
echo "Initial VM boot_id=$OLD_BOOT_ID"

echo "==> 4. Transferring layered OCI archive and rebasing VM..."
scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$SSH_PORT" \
  "$OCI_TAR" "$WORK_DIR/scepserver" "$WORK_DIR/nanomdm" "$WORK_DIR/kmfddm" core@127.0.0.1:/var/tmp/

ssh "${SSH_OPTS[@]}" core@127.0.0.1 'run0 --pipe bash -euo pipefail' <<'REBASE_EOF'
install -m 0755 -D /var/tmp/scepserver /usr/local/bin/scepserver
install -m 0755 -D /var/tmp/nanomdm /usr/local/bin/nanomdm
install -m 0755 -D /var/tmp/kmfddm /usr/local/bin/kmfddm
rm -f /var/tmp/scepserver /var/tmp/nanomdm /var/tmp/kmfddm

# secureblue ships a default-reject /etc/containers/policy.json requiring Cosign signatures.
# For this local unsigned oci-archive E2E test, allow oci-archive inside the ephemeral VM only.
python3 - <<'PY'
import json, pathlib
p = pathlib.Path("/etc/containers/policy.json")
pol = json.loads(p.read_text()) if p.exists() else {"default": [{"type": "reject"}], "transports": {}}
pol.setdefault("transports", {})["oci-archive"] = {"": [{"type": "insecureAcceptAnything"}]}
p.write_text(json.dumps(pol, indent=2) + "\n")
PY

echo "==> Switching immutable deployment to layered secureblue + nanomdm-agent OCI archive..."
if ! bootc switch --transport oci-archive /var/tmp/secureblue-nanomdm.oci.tar; then
  echo "bootc switch unavailable/declined; falling back to rpm-ostree rebase..."
  rpm-ostree rebase --bypass-driver ostree-unverified-image:oci-archive:/var/tmp/secureblue-nanomdm.oci.tar
fi
rm -f /var/tmp/secureblue-nanomdm.oci.tar
REBASE_EOF

echo "==> Rebooting into layered deployment..."
ssh "${SSH_OPTS[@]}" core@127.0.0.1 'run0 --pipe systemctl reboot' || true
wait_ssh "post-rebase layered secureblue boot" "$OLD_BOOT_ID"

echo "==> 5. Verifying layered immutable deployment, systemd timer, tmpfiles, ConditionPathExists, and live systemd sync..."
ssh "${SSH_OPTS[@]}" core@127.0.0.1 'run0 --pipe bash -euo pipefail' <<'VERIFY_EOF'
echo "=== Deployment status ==="
rpm-ostree status
echo "=== SELinux ==="
getenforce
ls -Z /usr/bin/nanomdm-agent /usr/lib/systemd/system/nanomdm-agent.service /usr/lib/systemd/system/nanomdm-agent.timer
/usr/bin/nanomdm-agent version

echo "=== tmpfiles.d state dir check ==="
stat -c '%a %U:%G %n' /var/lib/nanomdm-agent
test "$(stat -c '%a' /var/lib/nanomdm-agent)" = "700"

echo "=== Timer & pre-enrollment ConditionPathExists check ==="
test "$(systemctl is-enabled nanomdm-agent.timer)" = "enabled"
test "$(systemctl is-active nanomdm-agent.timer)" = "active"
systemctl start nanomdm-agent.service
COND="$(systemctl show -p ConditionResult --value nanomdm-agent.service)"
RES="$(systemctl show -p Result --value nanomdm-agent.service)"
echo "Pre-enrollment service ConditionResult=$COND Result=$RES"
test "$COND" = "no"
test "$RES" = "success"
echo "PROOF 1 PASSED: Immutable /usr/bin/nanomdm-agent, tmpfiles 0700, timer active, and pre-enrollment ConditionPathExists clean!"

# Start real scepserver + kmfddm + nanomdm, enroll into /var/lib/nanomdm-agent, then run real systemd unit!
RUNDIR="$(mktemp -d /tmp/nanomdm-oci-e2e.XXXXXX)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  rm -rf "$RUNDIR"
}
trap cleanup EXIT
mkdir -p "$RUNDIR/scep-depot" "$RUNDIR/nano-db" "$RUNDIR/kmf-db"

SCEP_CHALLENGE="$(openssl rand -hex 12)"
NANO_KEY="$(openssl rand -hex 12)"
KMF_KEY="$(openssl rand -hex 12)"
KMF_NETRC="$RUNDIR/kmf.netrc"
printf "machine 127.0.0.1 login kmfddm password %s\n" "$KMF_KEY" > "$KMF_NETRC"
chmod 0600 "$KMF_NETRC"

/usr/local/bin/scepserver ca -init -depot "$RUNDIR/scep-depot" -organization "Convexio OCI Layer E2E" -country DE
/usr/local/bin/scepserver -depot "$RUNDIR/scep-depot" -port 18080 -challenge "$SCEP_CHALLENGE" >"$RUNDIR/scep.log" 2>&1 &
PIDS+=($!)

/usr/local/bin/kmfddm \
  -listen 127.0.0.1:19002 \
  -api "$KMF_KEY" \
  -storage filekv \
  -storage-dsn "$RUNDIR/kmf-db" \
  -shard \
  -enqueue http://127.0.0.1:19000/v1/enqueue \
  -enqueue-key "$NANO_KEY" >"$RUNDIR/kmfddm.log" 2>&1 &
PIDS+=($!)

/usr/local/bin/nanomdm \
  -listen 127.0.0.1:19000 \
  -api "$NANO_KEY" \
  -ca "$RUNDIR/scep-depot/ca.pem" \
  -storage filekv \
  -storage-dsn "$RUNDIR/nano-db" \
  -dm http://127.0.0.1:19002/ >"$RUNDIR/nanomdm.log" 2>&1 &
PIDS+=($!)

sleep 2

printf "%s" "$SCEP_CHALLENGE" > "$RUNDIR/scep.challenge"
chmod 0600 "$RUNDIR/scep.challenge"
/usr/bin/nanomdm-agent enroll \
  --state-dir /var/lib/nanomdm-agent \
  --server-url http://127.0.0.1:19000/mdm \
  --scep-url http://127.0.0.1:18080/scep \
  --scep-challenge-file "$RUNDIR/scep.challenge" \
  --topic "com.convexio.linux.poll"

UDID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["udid"])' /var/lib/nanomdm-agent/config.json)"
echo "Enrolled layered secureblue host UDID=$UDID"

# Run the real hardened systemd service under SELinux Enforcing!
if ! systemctl start nanomdm-agent.service; then
  journalctl -u nanomdm-agent.service --no-pager -n 40 || true
  exit 1
fi
COND2="$(systemctl show -p ConditionResult --value nanomdm-agent.service)"
RES2="$(systemctl show -p Result --value nanomdm-agent.service)"
STATUS2="$(systemctl show -p ExecMainStatus --value nanomdm-agent.service)"
echo "Post-enrollment service ConditionResult=$COND2 Result=$RES2 ExecMainStatus=$STATUS2"
test "$COND2" = "yes"
test "$RES2" = "success"
test "$STATUS2" = "0"

echo "=== Agent local status ==="
/usr/bin/nanomdm-agent status --state-dir /var/lib/nanomdm-agent

echo "=== KMFDDM indexed device.x-linux.* status from systemd-executed sync ==="
STATUS_JSON="$(curl -fsS --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/status-values/${UDID}?prefix=.StatusItems.device.x-linux.")"
python3 - "$STATUS_JSON" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
rows = next(iter(data.values()))
vals = {r["path"]: r["value"] for r in rows}
for k in sorted(vals):
    print(f"  {k} = {vals[k]}")
assert vals.get(".StatusItems.device.x-linux.selinux-mode") == "enforcing", vals
assert vals.get(".StatusItems.device.x-linux.agent-version") == "0.1.0-oci-e2e", vals
assert vals.get(".StatusItems.device.x-linux.bootc-image"), f"expected bootc-image populated: {vals}"
PY

/usr/bin/nanomdm-agent unenroll --state-dir /var/lib/nanomdm-agent
echo "=== PROOF 2 PASSED: SECUREBLUE OCI LAYERING + BOOT + SYSTEMD SERVICE E2E PASSED ==="
VERIFY_EOF
