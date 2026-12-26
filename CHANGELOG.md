# Changelog

All notable changes to `nanomdm-agent` are documented in this file.

## [Unreleased]

## [0.4.1] - 2026-12-26

### Added
- Multi-LUKS2-volume escrow support (`DetectAllLUKSDevices`, `EscrowMetadata.Devices`, `device.x-linux.luks-device-count`): when `--device` is omitted, `luks-escrow` enrolls and rotates the same 160-bit recovery key atomically across all active LUKS2 volumes on the host (e.g. multi-disk Btrfs-on-LUKS2 pools) with automatic rollback on partial failure and `/dev/tty` passphrase fallback under Secure Boot lockdown.

## [0.4.0] - 2026-12-26

### Added
- Native Syncthing DDM configuration actuator (`com.apple.configuration.x-linux.syncthing`, `internal/syncthing/`): non-destructive reconciliation of Syncthing options, GUI bind address, canonical peer devices, declared folder memberships, and additive symlink-safe `.stignore` entries (`O_NOFOLLOW` + UID/GID ownership), preserving personal folders, certificates, and API keys.
- Self-healing Syncthing drift reconciliation on every `sync` tick (even when KMFDDM `DeclarationsToken` is unchanged) and KMFDDM `device.x-linux.syncthing-*` status telemetry (`syncthing-device-id`, `syncthing-version`, `syncthing-running`, `syncthing-connected-peers`, `syncthing-folder-count`, `syncthing-folder-errors`).

## [0.3.0] - 2026-12-26

### Added
- Desktop `.mobileconfig` enrollment (`nanomdm-agent enroll-gui`): Freedesktop XDG MIME registration (`application/x-apple-aspen-config` / `*.mobileconfig`), `x-scheme-handler/nanomdm-enroll` one-click browser URI scheme (with pre-fetch HTTPS hostname confirmation and in-memory download), `NoDisplay=true` `.desktop` handler, Polkit action policy, native `zenity`/`kdialog`/TTY review dialogs, Flatpak-safe `stdin` profile piping (`enroll --profile -`), SUID-free `run0 --pipe` / `pkexec` escalation, and optional post-enrollment removal of downloaded profiles with embedded SCEP challenges.
- One-flow LUKS2 recovery key escrow inside `enroll-gui` (automatically detects LUKS2 + ready escrow certificate from embedded `FDERecoveryKeyEscrow` payloads or initial sync, and pipes the disk unlock passphrase over `stdin` to `luks-escrow --unlock-key-file - --sync`).
- PKCS#7/CMS signature verification and metadata extraction (`PayloadDisplayName`, `PayloadOrganization`, `PayloadDescription`, signer CN/O & chain trust verification) for `.mobileconfig` enrollment profiles, plus `enroll --require-signed`, `--activate`, and `--force` overwrite protection.

## [0.2.0] - 2026-12-26

### Added
- Multi-purpose `scratch` OCI `Containerfile` (UID `10001`, ~8.5 MB) carrying `/usr/bin/nanomdm-agent`, `systemd` service & timer, `tmpfiles.d`, and `80-nanomdm-agent.preset` for single-line `bootc` / `secureblue` / Fedora Atomic / RHEL Image Mode layering (`COPY --from=ghcr.io/convexio/nanomdm-agent:<ver> /usr/ /usr/`).
- Deterministic multi-arch (`linux/amd64` + `linux/arm64`) OCI Image Layout builder ([scripts/build-oci-layout.go](scripts/build-oci-layout.go), `mise run oci`) and automated GHCR multi-arch OCI publishing + recursive Cosign signing & verification (`cosign.pub`, `SHA256SUMS.txt.sig`, `SHA256SUMS.txt.cosign.bundle`) in `.forgejo/workflows/release.yaml`.
- `ConditionPathExists=/var/lib/nanomdm-agent/config.json` in `nanomdm-agent.service` and `packaging/linux/nanomdm-agent.preset` so fleet images ship `nanomdm-agent.timer` enabled with zero failed units prior to enrollment.
- Live `bootc` OCI layering E2E harness ([hack/secureblue/Containerfile.layered](hack/secureblue/Containerfile.layered), [hack/secureblue/run-oci-layer-e2e.sh](hack/secureblue/run-oci-layer-e2e.sh)) proving rebase, reboot, SELinux labeling, `tmpfiles.d`, and hardened `systemd` execution under SELinux Enforcing.

## [0.1.0] - 2026-12-26

### Added
- Initial Linux MDM & Declarative Device Management (DDM) client for NanoMDM + KMFDDM (`enroll`, `sync`, `daemon`, `status`, `renew`, `luks-escrow`, `unenroll`, `version`).
- Automatic SCEP `RenewalReq` certificate renewal (`renew` command + 30-day expiry window check in `sync`) with NanoMDM `certauth` re-association.
- Secret-input hygiene: `--scep-challenge-file` / `NANOMDM_SCEP_CHALLENGE_FILE` / stdin for SCEP challenge and no-echo `/dev/tty` passphrase prompt fallback for `luks-escrow`.
- Apple FileVault-compatible LUKS2 CMS recovery key escrow (`FDERecoveryKeyEscrow`, `SecurityInfo.FDE_PersonalRecoveryKeyCMS`, `RotateFileVaultKey`, and `openssl cms -decrypt` break-glass interop).
- Multi-distro platform support across Fedora Workstation / Atomic / `secureblue`, RHEL 9/10 & derivatives, Debian, Ubuntu, and Arch Linux / Omarchy:
  - `rpm`, `dpkg-query`, `pacman`, and `flatpak` package inventory (`package-count`).
  - SELinux and AppArmor LSM detection, `firewalld`/`ufw`/`nftables` detection, kernel `fips_enabled`, `update-crypto-policies`, and `bootc`/`rpm-ostree` image telemetry.
  - Auto-detected CA trust stores (`/etc/pki/ca-trust/source/anchors`, `/etc/ca-certificates/trust-source/anchors`, `/usr/local/share/ca-certificates`) with SELinux `restorecon -F`.
  - SHA-256 detached PKCS#7 CMS `Mdm-Signature` headers.
- Native Linux packaging (`nfpm` `.deb`, `.rpm`, `.pkg.tar.zst`), `systemd` service/timer/tmpfiles units, release workflow, and public GitHub mirror workflow.
