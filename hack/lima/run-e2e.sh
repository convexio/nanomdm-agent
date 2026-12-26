#!/usr/bin/env bash
set -euo pipefail

# End-to-end test inside a Fedora Lima VM against real scepserver, nanomdm, and kmfddm binaries.
VM_NAME="${VM_NAME:-nanomdm-fedora-poc}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCEP_REPO="${SCEP_REPO:-/var/home/gordon/repos/github.com/micromdm/scep}"
NANOMDM_REPO="${NANOMDM_REPO:-/var/home/gordon/repos/github.com/micromdm/nanomdm}"
KMFDDM_REPO="${KMFDDM_REPO:-/var/home/gordon/repos/github.com/jessepeterson/kmfddm}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "==> Building static Linux binaries..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$REPO_ROOT" build -trimpath -o "$WORK_DIR/nanomdm-agent" ./cmd/nanomdm-agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$SCEP_REPO" build -trimpath -o "$WORK_DIR/scepserver" ./cmd/scepserver
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$NANOMDM_REPO" build -trimpath -o "$WORK_DIR/nanomdm" ./cmd/nanomdm
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$KMFDDM_REPO" build -trimpath -o "$WORK_DIR/kmfddm" ./cmd/kmfddm

if ! limactl list -q | grep -qx "$VM_NAME"; then
  echo "==> Creating Fedora Lima VM ($VM_NAME)..."
  limactl start --name="$VM_NAME" --tty=false "$REPO_ROOT/hack/lima/fedora-test.yaml"
elif [ "$(limactl list -f '{{.Status}}' "$VM_NAME")" != "Running" ]; then
  echo "==> Starting Fedora Lima VM ($VM_NAME)..."
  limactl start "$VM_NAME"
fi

echo "==> Copying binaries into $VM_NAME..."
limactl shell "$VM_NAME" -- sudo mkdir -p /opt/nanomdm-poc/bin
limactl copy "$WORK_DIR/nanomdm-agent" "$WORK_DIR/scepserver" "$WORK_DIR/nanomdm" "$WORK_DIR/kmfddm" "$VM_NAME:/tmp/"
limactl shell "$VM_NAME" -- sudo mv /tmp/nanomdm-agent /tmp/scepserver /tmp/nanomdm /tmp/kmfddm /opt/nanomdm-poc/bin/
limactl shell "$VM_NAME" -- sudo chmod 0755 /opt/nanomdm-poc/bin/nanomdm-agent /opt/nanomdm-poc/bin/scepserver /opt/nanomdm-poc/bin/nanomdm /opt/nanomdm-poc/bin/kmfddm

echo "==> Running full SCEP + NanoMDM + KMFDDM + nanomdm-agent E2E inside Fedora VM..."
limactl shell "$VM_NAME" -- sudo bash -euo pipefail -c '
RUNDIR="$(mktemp -d /tmp/nanomdm-e2e.XXXXXX)"
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  rm -rf "$RUNDIR"
}
trap cleanup EXIT
PIDS=()

mkdir -p "$RUNDIR/scep-depot" "$RUNDIR/nano-db" "$RUNDIR/kmf-db" "$RUNDIR/agent-state" "$RUNDIR/bundles/fedora"

SCEP_CHALLENGE="$(openssl rand -hex 12)"
NANO_KEY="$(openssl rand -hex 12)"
KMF_KEY="$(openssl rand -hex 12)"
NANO_NETRC="$RUNDIR/nano.netrc"
KMF_NETRC="$RUNDIR/kmf.netrc"
printf "machine 127.0.0.1 login nanomdm password %s\n" "$NANO_KEY" > "$NANO_NETRC"
printf "machine 127.0.0.1 login kmfddm password %s\n" "$KMF_KEY" > "$KMF_NETRC"
chmod 0600 "$NANO_NETRC" "$KMF_NETRC"

# 1. Initialize SCEP CA and start scepserver on :18080
/opt/nanomdm-poc/bin/scepserver ca -init -depot "$RUNDIR/scep-depot" -organization "Convexio Fedora PoC" -country DE
/opt/nanomdm-poc/bin/scepserver -depot "$RUNDIR/scep-depot" -port 18080 -challenge "$SCEP_CHALLENGE" >"$RUNDIR/scep.log" 2>&1 &
PIDS+=($!)

# 2. Start an internal config-bundle HTTP server behind NanoMDM /authproxy/ on :19008
mkdir -p "$RUNDIR/dconf-src"
printf "[org/gnome/desktop/screensaver]\nlock-enabled=true\n" > "$RUNDIR/dconf-src/99-convexio-lock"
tar -C "$RUNDIR/dconf-src" -czf "$RUNDIR/bundles/fedora/dconf-lock.tar.gz" 99-convexio-lock
BUNDLE_SHA="$(sha256sum "$RUNDIR/bundles/fedora/dconf-lock.tar.gz" | awk "{print \$1}")"
python3 -m http.server 19008 --bind 127.0.0.1 --directory "$RUNDIR/bundles" >"$RUNDIR/bundles.log" 2>&1 &
PIDS+=($!)

# 3. Start KMFDDM on :19002
/opt/nanomdm-poc/bin/kmfddm \
  -listen 127.0.0.1:19002 \
  -api "$KMF_KEY" \
  -storage filekv \
  -storage-dsn "$RUNDIR/kmf-db" \
  -shard \
  -enqueue http://127.0.0.1:19000/v1/enqueue \
  -enqueue-key "$NANO_KEY" >"$RUNDIR/kmfddm.log" 2>&1 &
PIDS+=($!)

# 4. Start NanoMDM on :19000 wired to SCEP CA, KMFDDM (-dm), and /authproxy/
/opt/nanomdm-poc/bin/nanomdm \
  -listen 127.0.0.1:19000 \
  -api "$NANO_KEY" \
  -ca "$RUNDIR/scep-depot/ca.pem" \
  -storage filekv \
  -storage-dsn "$RUNDIR/nano-db" \
  -dm http://127.0.0.1:19002/ \
  -auth-proxy-url http://127.0.0.1:19008 >"$RUNDIR/nanomdm.log" 2>&1 &
PIDS+=($!)

sleep 2

# 5. Enroll Fedora host via SCEP + Authenticate + TokenUpdate
/opt/nanomdm-poc/bin/nanomdm-agent enroll \
  --state-dir "$RUNDIR/agent-state" \
  --server-url http://127.0.0.1:19000/mdm \
  --scep-url http://127.0.0.1:18080/scep \
  --scep-challenge "$SCEP_CHALLENGE" \
  --topic "com.convexio.linux.poll"

UDID="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"udid\"])" "$RUNDIR/agent-state/config.json")"
echo "Enrolled Fedora host UDID=$UDID"

# 6. Enqueue a DeviceInformation MDM command (with ?nopush=1 for Linux polling)
cat <<EOF | curl -fsS -T - --netrc-file "$NANO_NETRC" "http://127.0.0.1:19000/v1/enqueue/${UDID}?nopush=1"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Command</key>
  <dict><key>RequestType</key><string>DeviceInformation</string></dict>
  <key>CommandUUID</key><string>lima-devinfo-001</string>
</dict>
</plist>
EOF

# 7. Create KMFDDM declarations & assign fedora-workstation set to this Fedora UDID
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"fedora-dconf-asset\",
  \"Type\": \"com.apple.asset.data\",
  \"Payload\": {
    \"Reference\": {
      \"DataURL\": \"http://127.0.0.1:19000/authproxy/fedora/dconf-lock.tar.gz\",
      \"ContentType\": \"application/gzip\",
      \"Hash-SHA-256\": \"${BUNDLE_SHA}\"
    },
    \"Authentication\": {\"Type\": \"MDM\"}
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"fedora-dconf-cfg\",
  \"Type\": \"com.apple.configuration.services.configuration-files\",
  \"Payload\": {
    \"ServiceType\": \"org.fedoraproject.dconf\",
    \"DataAssetReference\": \"fedora-dconf-asset\"
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"fedora-base-act\",
  \"Type\": \"com.apple.activation.simple\",
  \"Payload\": {
    \"StandardConfigurations\": [\"fedora-dconf-cfg\"],
    \"Predicate\": \"@property(shard) <= 100\"
  }
}"
for id in fedora-dconf-asset fedora-dconf-cfg fedora-base-act; do
  curl -fsS -X PUT --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/set-declarations/fedora-workstation?declaration=${id}"
done
curl -fsS -X PUT --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/enrollment-sets/${UDID}?set=fedora-workstation"

# 8. Run nanomdm-agent sync on real Fedora
/opt/nanomdm-poc/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"

# 9. Verify real Fedora dconf file written + KMFDDM declaration status + indexed device.x-linux.* status values
test -f /etc/dconf/db/local.d/99-convexio-lock
grep -q "lock-enabled=true" /etc/dconf/db/local.d/99-convexio-lock

echo "=== Agent local status ==="
/opt/nanomdm-poc/bin/nanomdm-agent status --state-dir "$RUNDIR/agent-state"

echo "=== KMFDDM declaration status ==="
curl -fsS --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/declaration-status/${UDID}"

echo "=== KMFDDM indexed device.* status values ==="
curl -fsS --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/status-values/${UDID}?prefix=.StatusItems.device."

# 10. Clean up applied dconf file via KMFDDM set removal + CheckOut
curl -fsS -X DELETE --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/enrollment-sets/${UDID}?set=fedora-workstation"
/opt/nanomdm-poc/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"
test ! -f /etc/dconf/db/local.d/99-convexio-lock
/opt/nanomdm-poc/bin/nanomdm-agent unenroll --state-dir "$RUNDIR/agent-state"
echo "=== FEDORA LIMA E2E PASSED ==="
'
