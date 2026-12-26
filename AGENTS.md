# AGENTS.md

`convexio/nanomdm-agent` is a Go Linux client agent for **NanoMDM** and **KMFDDM**, enabling macOS-first enterprises to enroll and manage Fedora Workstation (and Fedora Atomic / `bootc`) hosts without adding new public APIs or identity surfaces.

## Architecture

- `cmd/nanomdm-agent/` — thin CLI entrypoint (`enroll`, `sync`, `daemon`, `status`, `unenroll`, `version`).
- `internal/config/` — agent configuration (`0600` JSON) and Apple `.mobileconfig` enrollment profile parser (`com.apple.security.scep` + `com.apple.mdm`).
- `internal/identity/` — stable host identity (`UDID` from DMI `product_uuid` / `/etc/machine-id`, `SerialNumber`), X.509 keypair/certificate persistence (`crypto.Signer`), and SCEP enrollment client.
- `internal/mdmclient/` — Apple MDM HTTP transport over NanoMDM `/mdm` (PKCS#7 detached CMS `Mdm-Signature` and mTLS support, check-in messages, command loop, and `/authproxy/` authenticated artifact fetch).
- `internal/ddm/` — Declarative Device Management sync engine for KMFDDM (`tokens`, `declaration-items`, `declaration/<type>/<id>`, `status`, local convergence state, activation/shard evaluation).
- `internal/platform/` — Fedora/Linux inventory & security collectors (OS, DMI, LUKS2, SELinux, Secure Boot, `firewalld`, RPM/Flatpak) and declarative/command actuators (CA trust anchors, `services.configuration-files` bundles, guarded lifecycle commands).
- `packaging/systemd/` — `systemd` service, timer, and example config.
- `hack/lima/` — Fedora Lima VM test definition and E2E harness.

## Toolchain & Quality Gates

- Go toolchain pinned to `1.27` in `mise.toml` and `go.mod` (org train).
- Run `mise run check` before committing (`gofmt`, `go vet`, `go test -race -count=1 ./...`, and static build).
- Hooks are managed via `hk.pkl` (`ops/ci-kit/hk/go.pkl`).
- Enrolled in `forgejo-merge-queue`: work on feature branches, open a PR via `tea pr create`, and land via `/merge`. Never push directly to `main`.
