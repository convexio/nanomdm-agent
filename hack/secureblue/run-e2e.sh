#!/usr/bin/env bash
set -euo pipefail

# End-to-end test inside a real secureblue (ghcr.io/secureblue/securecore-main-hardened)
# QEMU/KVM VM with a real LUKS2 block device, testing:
#   - SCEP + NanoMDM + KMFDDM + /authproxy/ on immutable bootc/ostree secureblue (no sudo, SELinux enforcing)
#   - LUKS2 recovery keyslot enrollment + CMS encryption (Apple FileVault PRK format)
#   - Remote MDM RotateFileVaultKey keyslot rotation + old-slot retirement
#   - Break-glass `openssl cms -decrypt` + `cryptsetup open --test-passphrase` unlock proof

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCEP_REPO="${SCEP_REPO:-/var/home/gordon/repos/github.com/micromdm/scep}"
NANOMDM_REPO="${NANOMDM_REPO:-/var/home/gordon/repos/github.com/micromdm/nanomdm}"
KMFDDM_REPO="${KMFDDM_REPO:-/var/home/gordon/repos/github.com/jessepeterson/kmfddm}"
SECUREBLUE_IMAGE="${SECUREBLUE_IMAGE:-ghcr.io/secureblue/securecore-main-hardened:latest}"
CACHE_DIR="${CACHE_DIR:-$HOME/.cache/nanomdm-agent-secureblue}"
SSH_PORT="${SSH_PORT:-22229}"

mkdir -p "$CACHE_DIR"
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

echo "==> Building static Linux amd64 binaries..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$REPO_ROOT" build -trimpath -o "$WORK_DIR/nanomdm-agent" ./cmd/nanomdm-agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$SCEP_REPO" build -trimpath -o "$WORK_DIR/scepserver" ./cmd/scepserver
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$NANOMDM_REPO" build -trimpath -o "$WORK_DIR/nanomdm" ./cmd/nanomdm
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$KMFDDM_REPO" build -trimpath -o "$WORK_DIR/kmfddm" ./cmd/kmfddm

BASE_IMG="$CACHE_DIR/fcos-base.qcow2"
if [ ! -f "$BASE_IMG" ]; then
  echo "==> Fetching latest Fedora CoreOS stable QEMU image..."
  FCOS_URL="$(curl -fsS https://builds.coreos.fedoraproject.org/streams/stable.json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["architectures"]["x86_64"]["artifacts"]["qemu"]["formats"]["qcow2.xz"]["disk"]["location"])')"
  echo "    URL: $FCOS_URL"
  curl -fSL "$FCOS_URL" -o "$CACHE_DIR/fcos-base.qcow2.xz"
  xz -df "$CACHE_DIR/fcos-base.qcow2.xz"
fi

# Persist a test SSH key in CACHE_DIR when caching the rebased secureblue disk.
SSH_KEY="$CACHE_DIR/vm_ed25519"
if [ ! -f "$SSH_KEY" ]; then
  ssh-keygen -t ed25519 -N "" -f "$SSH_KEY" -C "nanomdm-secureblue-e2e" >/dev/null
fi
PUBKEY="$(cat "${SSH_KEY}.pub")"

SSH_OPTS=(-i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR -p "$SSH_PORT")
wait_ssh() {
  local user="$1"
  local label="$2"
  echo "==> Waiting for SSH (${user}@127.0.0.1:${SSH_PORT} — $label)..."
  for _ in $(seq 1 90); do
    if ssh "${SSH_OPTS[@]}" "${user}@127.0.0.1" true 2>/dev/null; then
      return 0
    fi
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
      echo "QEMU exited unexpectedly! Tail of serial.log:" >&2
      tail -n 40 "$WORK_DIR/serial.log" >&2 || true
      exit 1
    fi
    sleep 2
  done
  echo "Timed out waiting for SSH ($label). Tail of serial.log:" >&2
  tail -n 40 "$WORK_DIR/serial.log" >&2 || true
  exit 1
}

SB_IMG="$CACHE_DIR/secureblue-rebased.qcow2"
if [ ! -f "$SB_IMG" ]; then
  echo "==> Building cached secureblue disk image from FCOS base..."
  qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMG" "$WORK_DIR/seed.qcow2" 20G >/dev/null

  python3 - "$PUBKEY" "$WORK_DIR/ignition.ign" <<'PY'
import base64, json, sys
pubkey, out_path = sys.argv[1], sys.argv[2]
# secureblue removes SUID sudo and uses systemd run0 + polkit; allow wheel non-interactive run0 in the E2E VM.
polkit_rule = base64.b64encode(
    b'polkit.addRule(function(action, subject) {\n'
    b'    if (subject.isInGroup("wheel")) {\n'
    b'        return polkit.Result.YES;\n'
    b'    }\n'
    b'});\n'
).decode()
ign = {
    "ignition": {"version": "3.4.0"},
    "passwd": {
        "users": [
            {"name": "core", "sshAuthorizedKeys": [pubkey], "groups": ["wheel", "sudo"]},
        ]
    },
    "storage": {
        "files": [
            {
                "path": "/etc/polkit-1/rules.d/00-nanomdm-e2e.rules",
                "mode": 420,
                "contents": {"source": f"data:text/plain;base64,{polkit_rule}"},
            }
        ]
    },
    "systemd": {
        "units": [{"name": "sshd.service", "enabled": True}]
    },
}
with open(out_path, "w") as f:
    json.dump(ign, f)
PY

  qemu-system-x86_64 \
    -enable-kvm -machine q35,accel=kvm -cpu host -m 4096 -smp 4 \
    -nographic -serial "file:$WORK_DIR/serial.log" \
    -drive "if=virtio,file=$WORK_DIR/seed.qcow2,format=qcow2" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0 \
    -fw_cfg "name=opt/com.coreos/config,file=$WORK_DIR/ignition.ign" &
  QEMU_PID=$!

  wait_ssh core "initial FCOS boot"
  echo "==> Rebasing VM to $SECUREBLUE_IMAGE..."
  ssh "${SSH_OPTS[@]}" core@127.0.0.1 "sudo rpm-ostree rebase --bypass-driver ostree-unverified-registry:${SECUREBLUE_IMAGE}"
  ssh "${SSH_OPTS[@]}" core@127.0.0.1 "sudo systemctl poweroff" || true
  wait "$QEMU_PID" || true
  QEMU_PID=""
  mv "$WORK_DIR/seed.qcow2" "$SB_IMG"
fi

echo "==> Creating ephemeral overlay + 64MiB LUKS2 data disk and booting secureblue..."
qemu-img create -f qcow2 -F qcow2 -b "$SB_IMG" "$WORK_DIR/os.qcow2" 20G >/dev/null
qemu-img create -f raw "$WORK_DIR/luks-data.raw" 64M >/dev/null

qemu-system-x86_64 \
  -enable-kvm -machine q35,accel=kvm -cpu host -m 4096 -smp 4 \
  -nographic -serial "file:$WORK_DIR/serial.log" \
  -drive "if=virtio,file=$WORK_DIR/os.qcow2,format=qcow2" \
  -drive "if=virtio,file=$WORK_DIR/luks-data.raw,format=raw" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
  -device virtio-net-pci,netdev=net0 &
QEMU_PID=$!

# secureblue removes SUID sudo and disables root SSH; connect as core and elevate via systemd run0.
wait_ssh core "secureblue boot"

echo "==> Verifying secureblue environment..."
ssh "${SSH_OPTS[@]}" core@127.0.0.1 '
set -eu
cat /etc/os-release
echo "--- uname ---"
uname -a
echo "--- SELinux ---"
getenforce
echo "--- rpm-ostree status ---"
rpm-ostree status
echo "--- bootc status ---"
run0 --pipe bootc status || true
'

echo "==> Copying static binaries to /usr/local/bin inside secureblue VM..."
scp -i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$SSH_PORT" \
  "$WORK_DIR/nanomdm-agent" "$WORK_DIR/scepserver" "$WORK_DIR/nanomdm" "$WORK_DIR/kmfddm" core@127.0.0.1:/tmp/
ssh "${SSH_OPTS[@]}" core@127.0.0.1 'run0 --pipe sh -eu -c "install -m 0755 -D /tmp/nanomdm-agent /usr/local/bin/nanomdm-agent && install -m 0755 -D /tmp/scepserver /usr/local/bin/scepserver && install -m 0755 -D /tmp/nanomdm /usr/local/bin/nanomdm && install -m 0755 -D /tmp/kmfddm /usr/local/bin/kmfddm && rm -f /tmp/nanomdm-agent /tmp/scepserver /tmp/nanomdm /tmp/kmfddm"'

echo "==> Running full SCEP + NanoMDM + KMFDDM + LUKS2 CMS Escrow & Rotation E2E inside secureblue..."
ssh "${SSH_OPTS[@]}" core@127.0.0.1 'run0 --pipe bash -euo pipefail' <<'REMOTE_EOF'
RUNDIR="$(mktemp -d /tmp/nanomdm-sb-e2e.XXXXXX)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  umount /var/mnt/sb-luks 2>/dev/null || true
  cryptsetup close sb-luks 2>/dev/null || true
  rm -rf "$RUNDIR"
}
trap cleanup EXIT

mkdir -p "$RUNDIR/scep-depot" "$RUNDIR/nano-db" "$RUNDIR/kmf-db" "$RUNDIR/agent-state" "$RUNDIR/bundles/fedora"

# 1. Create a real LUKS2 volume on /dev/vdb and unlock/mount it.
LUKS_DEV="/dev/vdb"
USER_PASS="$(openssl rand -hex 12)"
printf "%s" "$USER_PASS" > "$RUNDIR/user.pass"
chmod 0600 "$RUNDIR/user.pass"
cryptsetup luksFormat --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --batch-mode "$LUKS_DEV" "$RUNDIR/user.pass"
cryptsetup open --batch-mode --key-file "$RUNDIR/user.pass" "$LUKS_DEV" sb-luks
mkfs.ext4 -q /dev/mapper/sb-luks
mkdir -p /var/mnt/sb-luks
mount /dev/mapper/sb-luks /var/mnt/sb-luks
echo "LUKS2 device active:"
cryptsetup status sb-luks

# Diagnostic: check whether dmsetup --showkeys is allowed or keyring-sealed on secureblue.
echo "--- dmsetup table --showkeys check on secureblue ---"
dmsetup table --showkeys sb-luks | awk '{print "target=" $3, "cipher=" $4, "key_format=" (substr($5,1,1)==":" ? "keyring-sealed" : "hex(" length($5) ")")}' || true

# 2. Generate org FileVault/LUKS escrow certificate + break-glass private key.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$RUNDIR/escrow.key" \
  -out "$RUNDIR/escrow.pem" \
  -days 365 \
  -subj "/CN=Convexio LUKS Escrow Test/O=Convexio GmbH" 2>/dev/null
chmod 0600 "$RUNDIR/escrow.key"

# 3. Start real scepserver, /authproxy/ bundle server, kmfddm, and nanomdm.
SCEP_CHALLENGE="$(openssl rand -hex 12)"
NANO_KEY="$(openssl rand -hex 12)"
KMF_KEY="$(openssl rand -hex 12)"
NANO_NETRC="$RUNDIR/nano.netrc"
KMF_NETRC="$RUNDIR/kmf.netrc"
printf "machine 127.0.0.1 login nanomdm password %s\n" "$NANO_KEY" > "$NANO_NETRC"
printf "machine 127.0.0.1 login kmfddm password %s\n" "$KMF_KEY" > "$KMF_NETRC"
chmod 0600 "$NANO_NETRC" "$KMF_NETRC"

/usr/local/bin/scepserver ca -init -depot "$RUNDIR/scep-depot" -organization "Convexio Secureblue PoC" -country DE
/usr/local/bin/scepserver -depot "$RUNDIR/scep-depot" -port 18080 -challenge "$SCEP_CHALLENGE" >"$RUNDIR/scep.log" 2>&1 &
PIDS+=($!)

mkdir -p "$RUNDIR/resolved-src"
printf "[Resolve]\nDNSOverTLS=opportunistic\n" > "$RUNDIR/resolved-src/99-convexio-dot.conf"
tar -C "$RUNDIR/resolved-src" -czf "$RUNDIR/bundles/fedora/resolved.tar.gz" 99-convexio-dot.conf
BUNDLE_SHA="$(sha256sum "$RUNDIR/bundles/fedora/resolved.tar.gz" | awk '{print $1}')"
python3 -m http.server 19008 --bind 127.0.0.1 --directory "$RUNDIR/bundles" >"$RUNDIR/bundles.log" 2>&1 &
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
  -dm http://127.0.0.1:19002/ \
  -auth-proxy-url http://127.0.0.1:19008 >"$RUNDIR/nanomdm.log" 2>&1 &
PIDS+=($!)

sleep 2

# 4. Enroll secureblue host into NanoMDM via SCEP.
/usr/local/bin/nanomdm-agent enroll \
  --state-dir "$RUNDIR/agent-state" \
  --server-url http://127.0.0.1:19000/mdm \
  --scep-url http://127.0.0.1:18080/scep \
  --scep-challenge "$SCEP_CHALLENGE" \
  --topic "com.convexio.linux.poll"

UDID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["udid"])' "$RUNDIR/agent-state/config.json")"
echo "Enrolled secureblue host UDID=$UDID"

# 5. Initial LUKS2 recovery keyslot enrollment + CMS escrow via nanomdm-agent luks-escrow.
/usr/local/bin/nanomdm-agent luks-escrow \
  --state-dir "$RUNDIR/agent-state" \
  --device "$LUKS_DEV" \
  --mapper sb-luks \
  --escrow-cert "$RUNDIR/escrow.pem" \
  --unlock-key-file "$RUNDIR/user.pass"

echo "=== LUKS2 keyslots after initial escrow ==="
cryptsetup luksDump "$LUKS_DEV" | grep -E 'Keyslots:|^\s+[0-9]+: luks2'

# 6. Enqueue SecurityInfo MDM command, sync, extract FDE_PersonalRecoveryKeyCMS from NanoMDM DB,
#    break-glass decrypt with `openssl cms -decrypt`, and prove it unlocks /dev/vdb!
cat <<EOF | curl -fsS -T - --netrc-file "$NANO_NETRC" "http://127.0.0.1:19000/v1/enqueue/${UDID}?nopush=1"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Command</key>
  <dict><key>RequestType</key><string>SecurityInfo</string></dict>
  <key>CommandUUID</key><string>sb-secinfo-001</string>
</dict>
</plist>
EOF

/usr/local/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"

# Locate the stored command result plist in NanoMDM filekv storage and decrypt via openssl cms (same as enno/ops/mdm filevault.py).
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
echo "Decrypted initial LUKS2 recovery key from NanoMDM SecurityInfo (length=${#RK1})"
printf "%s" "$RK1" | cryptsetup open --test-passphrase --batch-mode --key-file - "$LUKS_DEV"
echo "PROOF 1 PASSED: Break-glass decrypted recovery key #1 unlocks LUKS2 volume $LUKS_DEV!"

# 7. Enqueue remote Apple RotateFileVaultKey MDM command (using ReplyEncryptionCertificate),
#    sync, verify slot rotation & old slot removal, decrypt new CMS key, and prove:
#    - new key unlocks /dev/vdb
#    - old key is REJECTED by /dev/vdb!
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
  <key>CommandUUID</key><string>sb-rotate-002</string>
</dict>
</plist>
EOF

/usr/local/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state" --force-ddm

echo "=== LUKS2 keyslots after remote RotateFileVaultKey ==="
cryptsetup luksDump "$LUKS_DEV" | grep -E 'Keyslots:|^\s+[0-9]+: luks2'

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
printf "%s" "$RK2" | cryptsetup open --test-passphrase --batch-mode --key-file - "$LUKS_DEV"
echo "PROOF 2 PASSED: Rotated break-glass recovery key #2 unlocks LUKS2 volume $LUKS_DEV!"

if printf "%s" "$RK1" | cryptsetup open --test-passphrase --batch-mode --key-file - "$LUKS_DEV" 2>/dev/null; then
  echo "ERROR: old recovery key #1 still unlocked $LUKS_DEV after rotation!" >&2
  exit 1
fi
echo "PROOF 3 PASSED: Retired recovery key #1 is rejected by LUKS2 volume $LUKS_DEV!"

# 8. Also test KMFDDM declaration + /authproxy/ on immutable secureblue.
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"sb-resolved-asset\",
  \"Type\": \"com.apple.asset.data\",
  \"Payload\": {
    \"Reference\": {
      \"DataURL\": \"http://127.0.0.1:19000/authproxy/fedora/resolved.tar.gz\",
      \"ContentType\": \"application/gzip\",
      \"Hash-SHA-256\": \"${BUNDLE_SHA}\"
    },
    \"Authentication\": {\"Type\": \"MDM\"}
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"sb-resolved-cfg\",
  \"Type\": \"com.apple.configuration.services.configuration-files\",
  \"Payload\": {
    \"ServiceType\": \"org.fedoraproject.systemd-resolved\",
    \"DataAssetReference\": \"sb-resolved-asset\"
  }
}"
curl -fsS -X PUT --netrc-file "$KMF_NETRC" http://127.0.0.1:19002/v1/declarations -d "{
  \"Identifier\": \"sb-base-act\",
  \"Type\": \"com.apple.activation.simple\",
  \"Payload\": {
    \"StandardConfigurations\": [\"sb-resolved-cfg\"],
    \"Predicate\": \"@property(shard) <= 100\"
  }
}"
for id in sb-resolved-asset sb-resolved-cfg sb-base-act; do
  curl -fsS -X PUT --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/set-declarations/secureblue?declaration=${id}"
done
curl -fsS -X PUT --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/enrollment-sets/${UDID}?set=secureblue"

/usr/local/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"
test -f /etc/systemd/resolved.conf.d/99-convexio-dot.conf
grep -q "DNSOverTLS=opportunistic" /etc/systemd/resolved.conf.d/99-convexio-dot.conf

echo "=== Agent local status on secureblue ==="
/usr/local/bin/nanomdm-agent status --state-dir "$RUNDIR/agent-state"

echo "=== KMFDDM indexed device.x-linux.* status values ==="
curl -fsS --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/status-values/${UDID}?prefix=.StatusItems.device.x-linux."

# Clean up applied resolved config + CheckOut
curl -fsS -X DELETE --netrc-file "$KMF_NETRC" "http://127.0.0.1:19002/v1/enrollment-sets/${UDID}?set=secureblue"
/usr/local/bin/nanomdm-agent sync --state-dir "$RUNDIR/agent-state"
test ! -f /etc/systemd/resolved.conf.d/99-convexio-dot.conf
/usr/local/bin/nanomdm-agent unenroll --state-dir "$RUNDIR/agent-state"

echo "=== SECUREBLUE + LUKS2 ESCROW E2E PASSED ==="
REMOTE_EOF
