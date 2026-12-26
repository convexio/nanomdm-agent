# AGENTS.md

`convexio/nanomdm-agent` is a Go Linux client agent for **NanoMDM** and **KMFDDM**, enabling macOS-first enterprises to enroll and manage Fedora Workstation (including Fedora Atomic / `bootc` / `secureblue`), RHEL 9/10 (and derivatives), Debian, Ubuntu, and Arch Linux (including Omarchy) hosts without adding new public APIs or identity surfaces.

## Architecture

- `cmd/nanomdm-agent/` — thin CLI entrypoint (`enroll`, `enroll-gui`, `sync`, `daemon`, `status`, `renew`, `luks-escrow`, `unenroll`, `version`).
- `internal/config/` — agent configuration (`0600` JSON) and Apple `.mobileconfig` enrollment profile parser (`com.apple.security.scep` + `com.apple.mdm`, metadata, and PKCS#7 CMS signature verification).
- `internal/desktop/` — unprivileged desktop enrollment flow (`enroll-gui`: `zenity`/`kdialog`/TTY confirmation dialogs, `run0 --pipe`/`pkexec` escalation, Flatpak-safe `stdin` profile piping).
- `internal/identity/` — stable host identity (`UDID` from DMI `product_uuid` / `/etc/machine-id`, `SerialNumber`), X.509 keypair/certificate persistence (`crypto.Signer`), and SCEP enrollment client.
- `internal/mdmclient/` — Apple MDM HTTP transport over NanoMDM `/mdm` (PKCS#7 detached CMS `Mdm-Signature` and mTLS support, check-in messages, command loop, and `/authproxy/` authenticated artifact fetch).
- `internal/ddm/` — Declarative Device Management sync engine for KMFDDM (`tokens`, `declaration-items`, `declaration/<type>/<id>`, `status`, local convergence state, activation/shard evaluation, live drift healing).
- `internal/syncthing/` — non-destructive Syncthing REST `/rest/config` + symlink-safe `.stignore` reconciler and KMFDDM telemetry collector (`com.apple.configuration.x-linux.syncthing`).
- `internal/platform/` — Linux inventory & security collectors (OS/platform ID, DMI, LUKS2, SELinux/AppArmor LSM, Secure Boot, `firewalld`/`ufw`/`nftables`, FIPS mode, `crypto-policies`, `bootc`, RPM/DEB/Pacman/Flatpak) and declarative/command actuators (auto-detected distro CA trust anchors with `restorecon`, `services.configuration-files` bundles for `dconf`/`NetworkManager`/`systemd-resolved`/`crypto-policies`, guarded lifecycle commands).
- `packaging/systemd/`, `packaging/linux/`, & `packaging/desktop/` — `systemd` service/timer, `tmpfiles.d`, `80-nanomdm-agent.preset`, XDG MIME/desktop/Polkit integration for `.mobileconfig`, `nfpm` packaging config, and `Containerfile` (`scratch` OCI image for `bootc` / `secureblue` layering).
- `hack/lima/` & `hack/secureblue/` — Fedora, RHEL-family (EL9/EL10), Ubuntu, Debian, Arch Linux, and `secureblue` (LUKS2 + `bootc` OCI layering) VM E2E harnesses.

## Toolchain & Quality Gates

- Go toolchain pinned to `1.27` in `mise.toml` and `go.mod` (org train).
- Run `mise run check` before committing (`gofmt`, `go vet`, `go test -race -count=1 ./...`, and static build).
- Hooks are managed via `hk.pkl` (`ops/ci-kit/hk/go.pkl`).
- Enrolled in `forgejo-merge-queue`: work on feature branches, open a PR via `tea pr create`, and land via `/merge`. Never push directly to `main`.
