#!/usr/bin/env bash
set -euo pipefail

# End-to-end test inside a RHEL-family (default: Rocky Linux 9 / platform:el9) Lima VM
# against real scepserver, nanomdm, and kmfddm binaries, exercising:
#   - SCEP + NanoMDM (SHA-256 Mdm-Signature) + KMFDDM + /authproxy/
#   - RHEL posture collection (os-id, platform-id, selinux-mode, fips-mode, crypto-policy)
#   - RHEL-native DDM actuators: CA trust anchors (/etc/pki/ca-trust/source/anchors + restorecon),
#     NetworkManager conf.d (com.redhat.networkmanager-conf), crypto-policies module (com.redhat.crypto-policies)
#   - LUKS2 CMS recovery key escrow, SecurityInfo PRK extraction, remote RotateFileVaultKey,
#     OpenSSL 3 break-glass decryption, and old-slot retirement
VM_NAME="${VM_NAME:-nanomdm-rhel9-poc}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LIMA_TEMPLATE="${LIMA_TEMPLATE:-$REPO_ROOT/hack/lima/rhel-test.yaml}"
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
  echo "==> Creating RHEL-family Lima VM ($VM_NAME from $LIMA_TEMPLATE)..."
  limactl start --name="$VM_NAME" --tty=false "$LIMA_TEMPLATE"
elif [ "$(limactl list -f '{{.Status}}' "$VM_NAME")" != "Running" ]; then
  echo "==> Starting RHEL-family Lima VM ($VM_NAME)..."
  limactl start "$VM_NAME"
fi

echo "==> Copying static binaries into $VM_NAME..."
limactl shell "$VM_NAME" -- sudo mkdir -p /opt/nanomdm-poc/bin
limactl copy "$WORK_DIR/nanomdm-agent" "$WORK_DIR/scepserver" "$WORK_DIR/nanomdm" "$WORK_DIR/kmfddm" "$VM_NAME:/tmp/"
limactl shell "$VM_NAME" -- sudo mv /tmp/nanomdm-agent /tmp/scepserver /tmp/nanomdm /tmp/kmfddm /opt/nanomdm-poc/bin/
limactl shell "$VM_NAME" -- sudo chmod 0755 /opt/nanomdm-poc/bin/nanomdm-agent /opt/nanomdm-poc/bin/scepserver /opt/nanomdm-poc/bin/nanomdm /opt/nanomdm-poc/bin/kmfddm

echo "==> Running full RHEL-family SCEP + NanoMDM + KMFDDM + LUKS2 Escrow E2E inside $VM_NAME..."
limactl shell "$VM_NAME" -- sudo bash -euo pipefail <<'REMOTE_EOF'
RUNDIR="$(mktemp -d /tmp/nanomdm-rhel-e2e.XXXXXX)"
PIDS=()
LOOP_DEV=""
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  umount "$RUNDIR/mnt-luks" 2>/dev/null || true
  cryptsetup close rhel-luks 2>/dev/null || true
  if [ -n "$LOOP_DEV" ]; then
    losetup -d "$LOOP_DEV" 2>/dev/null || true
  fi
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

echo "=== RHEL-family OS environment ==="
cat /etc/os-release
echo "kernel: $(uname -r)"
echo "selinux: $(getenforce)"
echo "crypto-policy: $(update-crypto-policies --show 2>/dev/null || cat /etc/crypto-policies/state/current 2>/dev/null || echo unknown)"
echo "fips_enabled: $(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo 0)"
echo "openssl: $(openssl version)"

if ! command -v cryptsetup >/dev/null 2>&1; then
  echo "==> Installing cryptsetup for LUKS2 escrow test..."
  dnf -y -q install cryptsetup
fi

mkdir -p "$RUNDIR/scep-depot" "$RUNDIR/nano-db" "$RUNDIR/kmf-db" "$RUNDIR/agent-state" "$RUNDIR/bundles/rhel" "$RUNDIR/mnt-luks"

# 1. Create a real 64MiB loopback LUKS2 device and unlock/mount it.
truncate -s 64M "$RUNDIR/luks-disk.img"
LOOP_DEV="$(losetup --find --show "$RUNDIR/luks-disk.img")"
USER_PASS="$(openssl rand -hex 12)"
printf "%s" "$USER_PASS" > "$RUNDIR/user.pass"
chmod 0600 "$RUNDIR/user.pass"
cryptsetup luksFormat --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --batch-mode "$LOOP_DEV" "$RUNDIR/user.pass"
cryptsetup open --batch-mode --key-file "$RUNDIR/user.pass" "$LOOP_DEV" rhel-luks
mkfs.ext4 -q /dev/mapper/rhel-luks 2>/dev/null || mkfs.xfs -q /dev/mapper/rhel-luks
mount /dev/mapper/rhel-luks "$RUNDIR/mnt-luks"
echo "LUKS2 device active on $LOOP_DEV:"
cryptsetup status rhel-luks
dmsetup table --showkeys rhel-luks | awk '{print "target=" $3, "cipher=" $4, "key_format=" (substr($5,1,1)==":" ? "keyring-sealed" : "hex(" length($5) ")")}' || true

# 2. Generate org escrow cert + break-glass private key and a test CA cert for DDM CA trust anchor testing.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$RUNDIR/escrow.key" \
  -out "$RUNDIR/escrow.pem" \
  -days 365 \
  -subj "/CN=Convexio RHEL LUKS Escrow Test/O=Convexio GmbH" 2>/dev/null
chmod 0600 "$RUNDIR/escrow.key"

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$RUNDIR/org-ca.key" \
  -out "$RUNDIR/org-ca.pem" \
  -days 365 \
  -subj "/CN=Convexio RHEL Test Root CA/O=Convexio GmbH" 2>/dev/null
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

/opt/nanomdm-poc/bin/scepserver ca -init -depot "$RUNDIR/scep-depot" -organization "Convexio RHEL PoC" -country DE
/opt/nanomdm-poc/bin/scepserver -depot "$RUNDIR/scep-depot" -port 18080 -challenge "$SCEP_CHALLENGE" >"$RUNDIR/scep.log" 2>&1 &
PIDS+=($!)

mkdir -p "$RUNDIR/nm-src" "$RUNDIR/cp-src"
printf "[connectivity]\nenabled=false\n" > "$RUNDIR/nm-src/99-convexio-connectivity.conf"
tar -C "$RUNDIR/nm-src" -czf "$RUNDIR/bundles/rhel/nm-conf.tar.gz" 99-convexio-connectivity.conf
NM_SHA="$(sha256sum "$RUNDIR/bundles/rhel/nm-conf.tar.gz" | awk '{print $1}')"

printf "# Managed test subpolicy\nhash = -SHA1\n" > "$RUNDIR/cp-src/CONVEXIO-TEST.pmod"
tar -C "$RUNDIR/cp-src" -czf "$RUNDIR/bundles/rhel/crypto-mod.tar.gz" CONVEXIO-TEST.pmod
CP_SHA="$(sha256sum "$RUNDIR/bundles/rhel/crypto-mod.tar.gz" | awk '{print $1}')"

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

# 4. Enroll RHEL host via SCEP + Authenticate + TokenUpdate.
/opt/nanomdm-poc/bin/nanomdm-agent enroll \
  --state-dir "$RUNDIR/agent-state" \
  --server-url http://127.0.0.1:19000/mdm \
  --scep-url http://127.0.0.1:18080/scep \
  --scep-challenge "$SCEP_CHALLENGE" \
  --topic "com.convexio.linux.poll"

UDID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["udid"])' "$RUNDIR/agent-state/config.json")"
echo "Enrolled RHEL-family host UDID=$UDID"

# 5. Initial LUKS2 recovery keyslot enrollment + CMS escrow.
/opt/nanomdm-poc/bin/nanomdm-agent luks-escrow \
  --state-dir "$RUNDIR/agent-state" \
  --device "$LOOP_DEV" \
  --mapper rhel-luks \
  --escrow-cert "$RUNDIR/escrow.pem" \
  --unlock-key-file "$RUNDIR/user.pass"

# 6. Enqueue DeviceInformation + SecurityInfo, sync, extract & decrypt FDE_PersonalRecoveryKeyCMS via RHEL OpenSSL 3.
cat <<EOF | curl -fsS -T - --netrc-file "$NANO_NETRC" "http://127.0.0.1:19000/v1/enqueue/${UDID}?nopush=1"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Command</key>
  <dict><key>RequestType</key><string>DeviceInformation</string></dict>
  <key>CommandUUID</key><string>rhel-devinfo-001</string>
</dict>
</plist>
EOF
cat <<EOF | curl -fsS -T - --netrc-file "$NANO_NETRC" "http://127.0.0.1:19000/v1/enqueue/${UDID}?nopush=1"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Command</key>
  <dict><key>RequestType</key><string>SecurityInfo</string></dict>
  <key>CommandUUID</key><string>rhel-secinfo-002</string>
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
echo "PROOF 1 PASSED: RHEL OpenSSL 3 decrypted initial LUKS2 PRK unlocks $LOOP_DEV"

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
  <key>CommandUUID</key><string>rhel-rotate-003</string>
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

# 8. Test RHEL-native KMFDDM declarations (CA trust anchor + NetworkManager conf.d + crypto-policies module).
ORG_CA_B64="$(base64 -w0 "$RUNDIR/org-ca.pem")"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"rhel-org-ca-asset\",
  \"Type\": \"com.apple.asset.credential.certificate\",
  \"Payload\": {
    \"DataBase64\": \"${ORG_CA_B64}\"
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d '{
  "Identifier": "rhel-org-ca-cfg",
  "Type": "com.apple.configuration.security.certificate",
  "Payload": {
    "CredentialAssetReference": "rhel-org-ca-asset"
  }
}'
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"rhel-nm-asset\",
  \"Type\": \"com.apple.asset.data\",
  \"Payload\": {
    \"Reference\": {
      \"DataURL\": \"http://127.0.0.1:19000/authproxy/rhel/nm-conf.tar.gz\",
      \"ContentType\": \"application/gzip\",
      \"Hash-SHA-256\": \"${NM_SHA}\"
    },
    \"Authentication\": {\"Type\": \"MDM\"}
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d '{
  "Identifier": "rhel-nm-cfg",
  "Type": "com.apple.configuration.services.configuration-files",
  "Payload": {
    "ServiceType": "com.redhat.networkmanager-conf",
    "DataAssetReference": "rhel-nm-asset"
  }
}'
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"rhel-cp-asset\",
  \"Type\": \"com.apple.asset.data\",
  \"Payload\": {
    \"Reference\": {
      \"DataURL\": \"http://127.0.0.1:19000/authproxy/rhel/crypto-mod.tar.gz\",
      \"ContentType\": \"application/gzip\",
      \"Hash-SHA-256\": \"${CP_SHA}\"
    },
    \"Authentication\": {\"Type\": \"MDM\"}
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d '{
  "Identifier": "rhel-cp-cfg",
  "Type": "com.apple.configuration.services.configuration-files",
  "Payload": {
    "ServiceType": "com.redhat.crypto-policies",
    "DataAssetReference": "rhel-cp-asset"
  }
}'
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d '{
  "Identifier": "rhel-base-act",
  "Type": "com.apple.activation.simple",
  "Payload": {
    "StandardConfigurations": ["rhel-org-ca-cfg", "rhel-nm-cfg", "rhel-cp-cfg"],
    "Predicate": "@property(shard) <= 100"
  }
}'

for id in rhel-org-ca-asset rhel-org-ca-cfg rhel-nm-asset rhel-nm-cfg rhel-cp-asset rhel-cp-cfg rhel-base-act; do
  curl -fsS -X PUT --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/set-declarations/rhel-workstation?declaration=${id}"
done
curl -fsS -X PUT --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/enrollment-sets/${UDID}?set=rhel-workstation"

/opt/nanomdm-poc/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"

# Verify RHEL managed files + SELinux contexts
test -f /etc/pki/ca-trust/source/anchors/nanomdm-rhel-org-ca-cfg.crt
test -f /etc/NetworkManager/conf.d/99-convexio-connectivity.conf
test -f /etc/crypto-policies/policies/modules/CONVEXIO-TEST.pmod
grep -q "enabled=false" /etc/NetworkManager/conf.d/99-convexio-connectivity.conf
echo "=== SELinux labels on managed RHEL files ==="
ls -Z /etc/pki/ca-trust/source/anchors/nanomdm-rhel-org-ca-cfg.crt \
      /etc/NetworkManager/conf.d/99-convexio-connectivity.conf \
      /etc/crypto-policies/policies/modules/CONVEXIO-TEST.pmod

echo "=== Agent local status ==="
/opt/nanomdm-poc/bin/nanomdm-agent status --state-dir "$RUNDIR/agent-state"

echo "=== KMFDDM declaration status ==="
curl -fsS --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/declaration-status/${UDID}"

echo "=== KMFDDM indexed device.* status values ==="
curl -fsS --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/status-values/${UDID}?prefix=.StatusItems.device."

# 9. Clean up applied RHEL declarations via KMFDDM set removal + CheckOut.
curl -fsS -X DELETE --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/enrollment-sets/${UDID}?set=rhel-workstation"
/opt/nanomdm-poc/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"
test ! -f /etc/pki/ca-trust/source/anchors/nanomdm-rhel-org-ca-cfg.crt
test ! -f /etc/NetworkManager/conf.d/99-convexio-connectivity.conf
test ! -f /etc/crypto-policies/policies/modules/CONVEXIO-TEST.pmod
/opt/nanomdm-poc/bin/nanomdm-agent unenroll --state-dir "$RUNDIR/agent-state"
echo "=== RHEL-FAMILY LIMA E2E PASSED ==="
REMOTE_EOF
