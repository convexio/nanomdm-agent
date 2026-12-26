# nanomdm-agent

Linux (Fedora Workstation / Atomic / `secureblue`, RHEL 9/10 & derivatives, Debian, Ubuntu, and Arch Linux / Omarchy) MDM and Declarative Device Management (DDM) client agent for **NanoMDM** and **KMFDDM**.

Designed for Mac-first organizations that already operate NanoMDM + SCEP + KMFDDM and want to enroll, inventory, and manage a small fleet of Linux hosts **without expanding their public API or PKI attack surface**.

## Protocol Surface Reused

- **SCEP** (`com.apple.security.scep`) — issues the device X.509 identity certificate from the same CA Macs use (can parse an existing `enroll.mobileconfig`).
- **NanoMDM `/mdm`** — `Authenticate`, `TokenUpdate` (with a synthetic Linux topic such as `org.example.linux.poll`), `CheckOut`, `Status: Idle` command polling, and `DeclarativeManagement` check-ins authenticated via `Mdm-Signature` (PKCS#7 detached CMS) or mTLS.
- **KMFDDM** (via NanoMDM `-dm`) — `tokens`, `declaration-items`, `declaration/<type>/<id>`, and `status` reports (emitting standard `device.*` + custom `device.x-linux.*` status values automatically indexed by KMFDDM).
- **NanoMDM `/authproxy/`** — MDM-authenticated artifact downloads with SHA-256 digest verification for `com.apple.asset.data` configuration bundles.

## Quickstart

```bash
# Run local checks and tests (including full in-process SCEP + NanoMDM + KMFDDM integration tests)
mise run check

# Build static Linux binary
mise run build

# Build native .deb, .rpm, and .pkg.tar.zst packages (requires nfpm)
mise run pkg

# Build minimal scratch OCI image (~8.5 MB, UID 10001) for standalone use or bootc/secureblue layering
podman build -f Containerfile -t nanomdm-agent:local .

# Enroll a host from an Apple .mobileconfig or CLI flags
./dist/nanomdm-agent enroll --profile enroll.mobileconfig --topic com.example.linux.poll

# Run one MDM command + DDM reconciliation pass
./dist/nanomdm-agent sync

# Inspect local enrollment & convergence status
./dist/nanomdm-agent status

# Enroll or rotate a LUKS2 recovery keyslot and CMS-encrypt it for Apple-compatible MDM escrow
./dist/nanomdm-agent luks-escrow --escrow-cert escrow.pem --unlock-key-file /run/luks.pass
```

## Desktop `.mobileconfig` Enrollment (GNOME / KDE / `secureblue`)

Native packages (`.rpm`, `.deb`, `.pkg.tar.zst`) and the `ghcr.io/convexio/nanomdm-agent` OCI layer install Freedesktop XDG integration for `application/x-apple-aspen-config` (`*.mobileconfig`), the custom **`nanomdm-enroll://`** browser URL scheme, and a Polkit policy:

- **Double-click `.mobileconfig`:** Opening an `enroll.mobileconfig` file in GNOME Files / KDE Dolphin — or clicking **Open** after downloading it in Firefox/Chrome (including Flatpak browsers via XDG Desktop Portal) — launches `nanomdm-agent enroll-gui <file>` as the unprivileged desktop user.
- **One-click browser portal (`nanomdm-enroll://`):** An SSO-protected enrollment portal can link directly to `nanomdm-enroll://enroll?url=https%3A%2F%2F...` (e.g. a short-lived single-use profile URL). `enroll-gui` confirms the HTTPS hostname before sending any request, downloads the `.mobileconfig` directly into memory (never touching `~/Downloads`), and proceeds into the same signed-profile review flow.
- **Signature verification & Polkit escalation:** `enroll-gui` parses the profile and verifies any PKCS#7/CMS signature against system CA roots (`Signed & Verified` vs `Unsigned / Untrusted` warning), displays the organization and target MDM/SCEP URLs for confirmation, prompts for a SCEP challenge if not embedded, and pipes the profile over `stdin` (`enroll --profile - --activate`) via `run0 --pipe` (SUID-free Polkit on Fedora 41+ / `secureblue` / RHEL 10 / Arch) or `pkexec` (EL9 / Ubuntu 24.04 / Debian).
- **One-flow LUKS2 escrow:** If the workstation uses LUKS2 disk encryption and an MDM escrow certificate is ready (embedded in the enrollment profile or delivered during initial sync), `enroll-gui` prompts once for the disk unlock passphrase, pipes it over `stdin` (`luks-escrow --unlock-key-file - --sync`) without writing it to disk or `argv`, and escrows the recovery keyslot immediately.
- **Cleanup & notification:** After enrollment, `nanomdm-agent.timer` is enabled & started, an initial sync runs immediately, and local `.mobileconfig` files in `$HOME` containing a plaintext SCEP challenge are offered for deletion.

For `bootc` / `secureblue` custom images, refresh the MIME & desktop caches during image build:

```dockerfile
COPY --from=ghcr.io/convexio/nanomdm-agent:0.3.0 /usr/ /usr/
RUN systemctl enable nanomdm-agent.timer \
 && update-mime-database /usr/share/mime \
 && update-desktop-database /usr/share/applications
```

## Immutable / `bootc` / `secureblue` OCI Layering

Releases publish a Cosign-signed, multi-arch (`linux/amd64` + `linux/arm64`) minimal `scratch` OCI image to **`ghcr.io/convexio/nanomdm-agent`** (`~8.5 MB`, UID `10001`) carrying `/usr/bin/nanomdm-agent`, the hardened `systemd` service & timer, `tmpfiles.d` (`0700 /var/lib/nanomdm-agent`), and `80-nanomdm-agent.preset`. Layer it into any `bootc`, Fedora Atomic, RHEL Image Mode, or `secureblue` Containerfile in two lines:

```dockerfile
COPY --from=ghcr.io/convexio/nanomdm-agent:0.3.0 /usr/ /usr/
RUN systemctl enable nanomdm-agent.timer
```

Because `nanomdm-agent.service` uses `ConditionPathExists=/var/lib/nanomdm-agent/config.json`, un-enrolled fleet images boot with zero failed `systemd` units and automatically begin syncing as soon as `nanomdm-agent enroll` is run. See [hack/secureblue/Containerfile.layered](hack/secureblue/Containerfile.layered) for a complete example.

### Verifying Release & OCI Signatures (Cosign)

Both the multi-arch OCI image (index + per-arch `amd64`/`arm64` manifests) and release `SHA256SUMS.txt` are signed with the public key committed at [cosign.pub](cosign.pub) and recorded in the public Rekor transparency log:

```bash
# Verify multi-arch OCI image (or any pinned @sha256: digest)
cosign verify --key cosign.pub ghcr.io/convexio/nanomdm-agent:0.3.0

# Verify release checksums bundle
cosign verify-blob --key cosign.pub --bundle SHA256SUMS.txt.cosign.bundle SHA256SUMS.txt
```

## VM End-to-End Testing (Fedora, RHEL / EL9–EL10, Ubuntu, Debian, Arch / Omarchy, & secureblue + LUKS2)

- **Fedora 45 (Lima):** See [hack/lima/fedora-test.yaml](hack/lima/fedora-test.yaml) and [hack/lima/run-e2e.sh](hack/lima/run-e2e.sh) to boot a Fedora VM, run real `scepserver` + `nanomdm` + `kmfddm`, enroll the VM, sync DDM declarations, and verify status reports in KMFDDM.
- **RHEL 9/10 & RHEL-family (Lima):** See [hack/lima/rhel-test.yaml](hack/lima/rhel-test.yaml) and [hack/lima/run-rhel-e2e.sh](hack/lima/run-rhel-e2e.sh) to boot a RHEL-family VM (defaults to Rocky Linux 9 `platform:el9`; override `LIMA_TEMPLATE` for `rocky-10`, `almalinux-9`, `centos-stream-10`, or a local RHEL `.qcow2`) and verify SCEP + SHA-256 `Mdm-Signature`, FIPS & `crypto-policies` posture, SELinux `restorecon` CA trust anchors, `com.redhat.networkmanager-conf`, `com.redhat.crypto-policies`, and full LUKS2 CMS recovery key escrow + remote `RotateFileVaultKey` rotation under RHEL OpenSSL 3.
- **Ubuntu 24.04 LTS, Debian 13, & Arch Linux / Omarchy (Lima):** See [hack/lima/run-distro-e2e.sh](hack/lima/run-distro-e2e.sh) (`./hack/lima/run-distro-e2e.sh ubuntu|debian|arch`) to verify `dpkg`/`pacman` package inventory, AppArmor LSM & `ufw` firewall posture, distro-native CA trust anchor installation & system trust verification (`/usr/local/share/ca-certificates` on Debian/Ubuntu, `/etc/ca-certificates/trust-source/anchors` on Arch/Omarchy), and LUKS2 CMS recovery key escrow + rotation.
- **secureblue + LUKS2 Escrow (QEMU/KVM):** See [hack/secureblue/run-e2e.sh](hack/secureblue/run-e2e.sh) to boot a real `ghcr.io/secureblue/securecore-main-hardened` VM (immutable `bootc`/OSTree, SELinux enforcing, `run0` without SUID `sudo`), attach a real LUKS2 volume, enroll/rotate recovery keyslots via `luks-escrow` and remote `RotateFileVaultKey`, decrypt via `openssl cms -decrypt`, and prove break-glass unlock + old-slot retirement with `cryptsetup`.
- **secureblue `bootc` OCI Layering (QEMU/KVM):** See [hack/secureblue/run-oci-layer-e2e.sh](hack/secureblue/run-oci-layer-e2e.sh) to build the scratch `Containerfile`, layer it onto `secureblue`, rebase a live VM via `bootc switch`, reboot into the new immutable deployment, and verify SELinux `bin_t`/`systemd_unit_file_t` labels, `tmpfiles.d` `0700` state directory, `ConditionPathExists`, and hardened `systemctl start nanomdm-agent.service` syncing to KMFDDM under SELinux Enforcing.

