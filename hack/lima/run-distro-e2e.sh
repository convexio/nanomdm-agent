#!/usr/bin/env bash
set -euo pipefail

# Unified Linux distro E2E test inside a Lima VM (ubuntu | debian | arch)
# against real scepserver, nanomdm, and kmfddm binaries, exercising:
#   - SCEP + NanoMDM (SHA-256 Mdm-Signature) + KMFDDM + /authproxy/
#   - Distro-native package inventory (dpkg / pacman), AppArmor LSM, and UFW firewall detection
#   - Distro-native CA trust store (/usr/local/share/ca-certificates on Debian/Ubuntu,
#     /etc/ca-certificates/trust-source/anchors on Arch/Omarchy) + trust bundle verification
#   - LUKS2 CMS recovery key escrow, SecurityInfo PRK extraction, remote RotateFileVaultKey,
#     OpenSSL cms -decrypt break-glass unlock, and old-slot retirement
DISTRO="${1:-${DISTRO:-ubuntu}}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "$DISTRO" in
  ubuntu)
    LIMA_TEMPLATE="${LIMA_TEMPLATE:-$REPO_ROOT/hack/lima/ubuntu-test.yaml}"
    EXPECTED_CA_DIR="/usr/local/share/ca-certificates"
    ;;
  debian)
    LIMA_TEMPLATE="${LIMA_TEMPLATE:-$REPO_ROOT/hack/lima/debian-test.yaml}"
    EXPECTED_CA_DIR="/usr/local/share/ca-certificates"
    ;;
  arch)
    LIMA_TEMPLATE="${LIMA_TEMPLATE:-$REPO_ROOT/hack/lima/arch-test.yaml}"
    EXPECTED_CA_DIR="/etc/ca-certificates/trust-source/anchors"
    ;;
  *)
    echo "Usage: $0 [ubuntu|debian|arch]" >&2
    exit 2
    ;;
esac

VM_NAME="${VM_NAME:-nanomdm-${DISTRO}-poc}"
SCEP_REPO="${SCEP_REPO:-/var/home/gordon/repos/github.com/micromdm/scep}"
NANOMDM_REPO="${NANOMDM_REPO:-/var/home/gordon/repos/github.com/micromdm/nanomdm}"
KMFDDM_REPO="${KMFDDM_REPO:-/var/home/gordon/repos/github.com/jessepeterson/kmfddm}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "==> Building static Linux amd64 binaries..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$REPO_ROOT" build -trimpath -o "$WORK_DIR/nanomdm-agent" ./cmd/nanomdm-agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$SCEP_REPO" build -trimpath -o "$WORK_DIR/scepserver" ./cmd/scepserver
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$NANOMDM_REPO" build -trimpath -o "$WORK_DIR/nanomdm" ./cmd/nanomdm
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$KMFDDM_REPO" build -trimpath -o "$WORK_DIR/kmfddm" ./cmd/kmfddm

if ! limactl list -q | grep -qx "$VM_NAME"; then
  echo "==> Creating ${DISTRO} Lima VM ($VM_NAME from $LIMA_TEMPLATE)..."
  limactl start --name="$VM_NAME" --tty=false "$LIMA_TEMPLATE"
elif [ "$(limactl list -f '{{.Status}}' "$VM_NAME")" != "Running" ]; then
  echo "==> Starting ${DISTRO} Lima VM ($VM_NAME)..."
  limactl start "$VM_NAME"
fi

echo "==> Copying static binaries into $VM_NAME..."
limactl shell "$VM_NAME" -- sudo mkdir -p /opt/nanomdm-poc/bin
limactl copy "$WORK_DIR/nanomdm-agent" "$WORK_DIR/scepserver" "$WORK_DIR/nanomdm" "$WORK_DIR/kmfddm" "$VM_NAME:/tmp/"
limactl shell "$VM_NAME" -- sudo mv /tmp/nanomdm-agent /tmp/scepserver /tmp/nanomdm /tmp/kmfddm /opt/nanomdm-poc/bin/
limactl shell "$VM_NAME" -- sudo chmod 0755 /opt/nanomdm-poc/bin/nanomdm-agent /opt/nanomdm-poc/bin/scepserver /opt/nanomdm-poc/bin/nanomdm /opt/nanomdm-poc/bin/kmfddm

echo "==> Running full ${DISTRO} SCEP + NanoMDM + KMFDDM + LUKS2 Escrow + UFW + CA Trust E2E inside $VM_NAME..."
limactl shell "$VM_NAME" -- sudo env DISTRO="$DISTRO" EXPECTED_CA_DIR="$EXPECTED_CA_DIR" bash -euo pipefail <<'REMOTE_EOF'
RUNDIR="$(mktemp -d /tmp/nanomdm-distro-e2e.XXXXXX)"
PIDS=()
LOOP_DEV=""
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  umount "$RUNDIR/mnt-luks" 2>/dev/null || true
  cryptsetup close distro-luks 2>/dev/null || true
  if [ -n "$LOOP_DEV" ]; then
    losetup -d "$LOOP_DEV" 2>/dev/null || true
  fi
  ufw --force disable >/dev/null 2>&1 || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

echo "=== OS environment (${DISTRO}) ==="
cat /etc/os-release
echo "kernel: $(uname -r)"
echo "openssl: $(openssl version)"

# Install cryptsetup + ufw (+ python3/curl if missing) for LUKS2 + firewall testing.
if command -v apt-get >/dev/null 2>&1; then
  NEED_PKGS=()
  command -v cryptsetup >/dev/null 2>&1 || NEED_PKGS+=(cryptsetup-bin)
  command -v ufw >/dev/null 2>&1 || NEED_PKGS+=(ufw)
  command -v python3 >/dev/null 2>&1 || NEED_PKGS+=(python3)
  command -v curl >/dev/null 2>&1 || NEED_PKGS+=(curl)
  if [ "${#NEED_PKGS[@]}" -gt 0 ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq "${NEED_PKGS[@]}"
  fi
elif command -v pacman >/dev/null 2>&1; then
  NEED_PKGS=()
  command -v cryptsetup >/dev/null 2>&1 || NEED_PKGS+=(cryptsetup)
  command -v ufw >/dev/null 2>&1 || NEED_PKGS+=(ufw)
  command -v python3 >/dev/null 2>&1 || NEED_PKGS+=(python)
  command -v curl >/dev/null 2>&1 || NEED_PKGS+=(curl)
  if [ "${#NEED_PKGS[@]}" -gt 0 ]; then
    pacman -Sy --noconfirm --needed "${NEED_PKGS[@]}"
  fi
fi

# Enable UFW (allowing SSH so Lima hostagent stays connected) to verify real UFW detection (Ubuntu/Omarchy default).
ufw allow 22/tcp >/dev/null 2>&1 || true
ufw --force enable >/dev/null 2>&1
ufw status

mkdir -p "$RUNDIR/scep-depot" "$RUNDIR/nano-db" "$RUNDIR/kmf-db" "$RUNDIR/agent-state" "$RUNDIR/bundles/linux" "$RUNDIR/mnt-luks"

# 1. Create a real 64MiB loopback LUKS2 device and unlock/mount it.
truncate -s 64M "$RUNDIR/luks-disk.img"
LOOP_DEV="$(losetup --find --show "$RUNDIR/luks-disk.img")"
USER_PASS="$(openssl rand -hex 12)"
printf "%s" "$USER_PASS" > "$RUNDIR/user.pass"
chmod 0600 "$RUNDIR/user.pass"
cryptsetup luksFormat --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --batch-mode "$LOOP_DEV" "$RUNDIR/user.pass"
cryptsetup open --batch-mode --key-file "$RUNDIR/user.pass" "$LOOP_DEV" distro-luks
mkfs.ext4 -q /dev/mapper/distro-luks
mount /dev/mapper/distro-luks "$RUNDIR/mnt-luks"
cryptsetup status distro-luks

# 2. Generate org escrow cert + break-glass private key and a test CA cert for DDM CA trust anchor testing.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$RUNDIR/escrow.key" \
  -out "$RUNDIR/escrow.pem" \
  -days 365 \
  -subj "/CN=Convexio ${DISTRO} LUKS Escrow Test/O=Convexio GmbH" 2>/dev/null
chmod 0600 "$RUNDIR/escrow.key"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$RUNDIR/org-ca.key" \
  -out "$RUNDIR/org-ca.pem" \
  -days 365 \
  -subj "/CN=Convexio ${DISTRO} Test Root CA/O=Convexio GmbH" 2>/dev/null
chmod 0600 "$RUNDIR/org-ca.key"

# 3. Start real scepserver, /authproxy/ bundle server, kmfddm, and nanomdm.
SCEP_CHALLENGE="$(openssl rand -hex 12)"
NANO_KEY="$(openssl rand -hex 12)"
KMF_KEY="$(openssl rand -hex 12)"
NANO_NETRC="$RUNDIR/nano.netrc"
KMF_NETRC="$RUNDIR/kmf.netrc"
printf "machine 127.0.0.1 login nanomdm password %s\n" "$NANO_KEY" > "$NANO_NETRC"
printf "machine 127.0.0.1 login kmfddm password %s\n" "$KMF_KEY" > "$KMF_NETRC"
chmod 0600 "$NANO_NETRC" "$KMF_NETRC"

/opt/nanomdm-poc/bin/scepserver ca -init -depot "$RUNDIR/scep-depot" -organization "Convexio ${DISTRO} PoC" -country DE
/opt/nanomdm-poc/bin/scepserver -depot "$RUNDIR/scep-depot" -port 18080 -challenge "$SCEP_CHALLENGE" >"$RUNDIR/scep.log" 2>&1 &
PIDS+=($!)

mkdir -p "$RUNDIR/resolved-src"
printf "[Resolve]\nDNSOverTLS=opportunistic\n" > "$RUNDIR/resolved-src/99-convexio-dot.conf"
tar -C "$RUNDIR/resolved-src" -czf "$RUNDIR/bundles/linux/resolved.tar.gz" 99-convexio-dot.conf
RES_SHA="$(sha256sum "$RUNDIR/bundles/linux/resolved.tar.gz" | awk '{print $1}')"

python3 -m http.server 19008 --bind 127.0.0.1 --directory "$RUNDIR/bundles" >"$RUNDIR/bundles.log" 2>&1 &
PIDS+=($!)

/opt/nanomdm-poc/bin/kmfddm \
  -listen 127.0.0.1:19002 \
  -api "$KMF_KEY" \
  -storage filekv \
  -storage-dsn "$RUNDIR/kmf-db" \
  -shard \
  -enqueue http://127.0.0.1:19000/v1/enqueue \
  -enqueue-key "$NANO_KEY" >"$RUNDIR/kmfddm.log" 2>&1 &
PIDS+=($!)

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

# 4. Enroll host via SCEP + Authenticate + TokenUpdate.
/opt/nanomdm-poc/bin/nanomdm-agent enroll \
  --state-dir "$RUNDIR/agent-state" \
  --server-url http://127.0.0.1:19000/mdm \
  --scep-url http://127.0.0.1:18080/scep \
  --scep-challenge "$SCEP_CHALLENGE" \
  --topic "com.convexio.linux.poll"

UDID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["udid"])' "$RUNDIR/agent-state/config.json")"
echo "Enrolled ${DISTRO} host UDID=$UDID"

# 5. Initial LUKS2 recovery keyslot enrollment + CMS escrow.
/opt/nanomdm-poc/bin/nanomdm-agent luks-escrow \
  --state-dir "$RUNDIR/agent-state" \
  --device "$LOOP_DEV" \
  --mapper distro-luks \
  --escrow-cert "$RUNDIR/escrow.pem" \
  --unlock-key-file "$RUNDIR/user.pass"

# 6. Enqueue SecurityInfo + InstalledApplicationList, sync, decrypt FDE_PersonalRecoveryKeyCMS, prove unlock!
cat <<EOF | curl -fsS -T - --netrc-file "$NANO_NETRC" "http://127.0.0.1:19000/v1/enqueue/${UDID}?nopush=1"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Command</key>
  <dict><key>RequestType</key><string>SecurityInfo</string></dict>
  <key>CommandUUID</key><string>distro-secinfo-001</string>
</dict>
</plist>
EOF
cat <<EOF | curl -fsS -T - --netrc-file "$NANO_NETRC" "http://127.0.0.1:19000/v1/enqueue/${UDID}?nopush=1"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Command</key>
  <dict><key>RequestType</key><string>InstalledApplicationList</string></dict>
  <key>CommandUUID</key><string>distro-apps-002</string>
</dict>
</plist>
EOF

/opt/nanomdm-poc/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"

RK1="$(python3 - "$RUNDIR/nano-db" "$RUNDIR/escrow.pem" "$RUNDIR/escrow.key" <<'PY'
import pathlib, plistlib, subprocess, sys
nano_db, cert_p, key_p = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
cms_der = None
for p in nano_db.rglob("*"):
    if not p.is_file():
        continue
    raw = p.read_bytes()
    if b"FDE_PersonalRecoveryKeyCMS" in raw and b"<plist" in raw:
        data = plistlib.loads(raw)
        cms_der = data.get("SecurityInfo", {}).get("FDE_PersonalRecoveryKeyCMS")
        if cms_der:
            break
assert cms_der, "FDE_PersonalRecoveryKeyCMS not found in NanoMDM storage"
plain = subprocess.check_output(
    ["openssl", "cms", "-decrypt", "-inform", "DER", "-recip", cert_p, "-inkey", key_p],
    input=cms_der,
)
print(plain.rstrip(b"\x00\r\n ").decode("utf-8"))
PY
)"
printf "%s" "$RK1" | cryptsetup open --test-passphrase --batch-mode --key-file - "$LOOP_DEV"
echo "PROOF 1 PASSED: OpenSSL decrypted initial LUKS2 PRK unlocks $LOOP_DEV"

# 7. Enqueue remote Apple RotateFileVaultKey and prove new key unlocks + old key is rejected!
ESCROW_DER_B64="$(openssl x509 -in "$RUNDIR/escrow.pem" -outform DER | base64 -w0)"
cat <<EOF | curl -fsS -T - --netrc-file "$NANO_NETRC" "http://127.0.0.1:19000/v1/enqueue/${UDID}?nopush=1"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Command</key>
  <dict>
    <key>RequestType</key><string>RotateFileVaultKey</string>
    <key>KeyType</key><string>personal</string>
    <key>ReplyEncryptionCertificate</key><data>${ESCROW_DER_B64}</data>
    <key>FileVaultUnlock</key>
    <dict><key>Password</key><string>${USER_PASS}</string></dict>
  </dict>
  <key>CommandUUID</key><string>distro-rotate-003</string>
</dict>
</plist>
EOF

/opt/nanomdm-poc/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state" --force-ddm

RK2="$(python3 - "$RUNDIR/nano-db" "$RUNDIR/escrow.pem" "$RUNDIR/escrow.key" <<'PY'
import pathlib, plistlib, subprocess, sys
nano_db, cert_p, key_p = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
cms_der = None
for p in nano_db.rglob("*"):
    if not p.is_file():
        continue
    raw = p.read_bytes()
    if b"EncryptedNewRecoveryKey" in raw and b"<plist" in raw:
        data = plistlib.loads(raw)
        cms_der = data.get("RotateResult", {}).get("EncryptedNewRecoveryKey")
        if cms_der:
            break
assert cms_der, "EncryptedNewRecoveryKey not found in NanoMDM storage"
plain = subprocess.check_output(
    ["openssl", "cms", "-decrypt", "-inform", "DER", "-recip", cert_p, "-inkey", key_p],
    input=cms_der,
)
print(plain.rstrip(b"\x00\r\n ").decode("utf-8"))
PY
)"
test "$RK1" != "$RK2"
printf "%s" "$RK2" | cryptsetup open --test-passphrase --batch-mode --key-file - "$LOOP_DEV"
if printf "%s" "$RK1" | cryptsetup open --test-passphrase --batch-mode --key-file - "$LOOP_DEV" 2>/dev/null; then
  echo "ERROR: retired recovery key #1 still unlocked $LOOP_DEV!" >&2
  exit 1
fi
echo "PROOF 2+3 PASSED: Rotated LUKS2 PRK unlocks $LOOP_DEV and retired key #1 is rejected"

# 8. Test KMFDDM declarations: distro-native CA trust anchor + /authproxy/ systemd-resolved + x-linux.file.
ORG_CA_B64="$(base64 -w0 "$RUNDIR/org-ca.pem")"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"distro-org-ca-asset\",
  \"Type\": \"com.apple.asset.credential.certificate\",
  \"Payload\": {
    \"DataBase64\": \"${ORG_CA_B64}\"
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d '{
  "Identifier": "distro-org-ca-cfg",
  "Type": "com.apple.configuration.security.certificate",
  "Payload": {
    "CredentialAssetReference": "distro-org-ca-asset"
  }
}'
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"distro-resolved-asset\",
  \"Type\": \"com.apple.asset.data\",
  \"Payload\": {
    \"Reference\": {
      \"DataURL\": \"http://127.0.0.1:19000/authproxy/linux/resolved.tar.gz\",
      \"ContentType\": \"application/gzip\",
      \"Hash-SHA-256\": \"${RES_SHA}\"
    },
    \"Authentication\": {\"Type\": \"MDM\"}
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d '{
  "Identifier": "distro-resolved-cfg",
  "Type": "com.apple.configuration.services.configuration-files",
  "Payload": {
    "ServiceType": "org.linux.systemd-resolved",
    "DataAssetReference": "distro-resolved-asset"
  }
}'
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d '{
  "Identifier": "distro-policy-file",
  "Type": "com.apple.configuration.x-linux.file",
  "Payload": {
    "Path": "etc/nanomdm-agent/managed-policy.conf",
    "Content": "managed=true\n",
    "Mode": "0644"
  }
}'
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d '{
  "Identifier": "distro-base-act",
  "Type": "com.apple.activation.simple",
  "Payload": {
    "StandardConfigurations": ["distro-org-ca-cfg", "distro-resolved-cfg", "distro-policy-file"],
    "Predicate": "@property(shard) <= 100"
  }
}'

for id in distro-org-ca-asset distro-org-ca-cfg distro-resolved-asset distro-resolved-cfg distro-policy-file distro-base-act; do
  curl -fsS -X PUT --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/set-declarations/linux-workstation?declaration=${id}"
done
curl -fsS -X PUT --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/enrollment-sets/${UDID}?set=linux-workstation"

/opt/nanomdm-poc/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"

# Verify distro-native CA anchor + trust bundle inclusion + managed files!
EXPECTED_CA_FILE="${EXPECTED_CA_DIR}/nanomdm-distro-org-ca-cfg.crt"
test -f "$EXPECTED_CA_FILE"
test -f /etc/systemd/resolved.conf.d/99-convexio-dot.conf
test -f /etc/nanomdm-agent/managed-policy.conf
# Verify the installed CA certificate is actually trusted by openssl against the system trust store!
openssl verify "$RUNDIR/org-ca.pem" >/dev/null
echo "PROOF 4 PASSED: Distro CA anchor installed at $EXPECTED_CA_FILE and verified by system trust store!"

echo "=== Agent local status (${DISTRO}) ==="
/opt/nanomdm-poc/bin/nanomdm-agent status --state-dir "$RUNDIR/agent-state"

echo "=== Verifying KMFDDM indexed device.x-linux.* telemetry ==="
STATUS_JSON="$(curl -fsS --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/status-values/${UDID}?prefix=.StatusItems.device.x-linux.")"
python3 - "$STATUS_JSON" "$DISTRO" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
distro = sys.argv[2]
rows = next(iter(data.values()))
vals = {r["path"]: r["value"] for r in rows}
for k in sorted(vals):
    print(f"  {k} = {vals[k]}")
assert vals.get(".StatusItems.device.x-linux.os-id") == distro, f"unexpected os-id: {vals}"
assert int(vals.get(".StatusItems.device.x-linux.package-count", "0")) > 50, f"expected >50 packages: {vals}"
assert vals.get(".StatusItems.device.x-linux.firewall-active") == "true", f"expected firewall-active=true: {vals}"
assert vals.get(".StatusItems.device.x-linux.firewall-backend") == "ufw", f"expected firewall-backend=ufw: {vals}"
assert vals.get(".StatusItems.device.x-linux.luks-enabled") == "true", f"expected luks-enabled=true: {vals}"
assert vals.get(".StatusItems.device.x-linux.luks-escrowed") == "true", f"expected luks-escrowed=true: {vals}"
PY

# 9. Clean up applied declarations via KMFDDM set removal + CheckOut.
curl -fsS -X DELETE --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/enrollment-sets/${UDID}?set=linux-workstation"
/opt/nanomdm-poc/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"
test ! -f "$EXPECTED_CA_FILE"
test ! -f /etc/systemd/resolved.conf.d/99-convexio-dot.conf
test ! -f /etc/nanomdm-agent/managed-policy.conf
/opt/nanomdm-poc/bin/nanomdm-agent unenroll --state-dir "$RUNDIR/agent-state"
echo "=== ${DISTRO^^} LIMA E2E PASSED ==="
REMOTE_EOF
