# nanomdm-agent

Linux (Fedora Workstation / Atomic) MDM and Declarative Device Management (DDM) client agent for **NanoMDM** and **KMFDDM**.

Designed for Mac-first organizations that already operate NanoMDM + SCEP + KMFDDM and want to enroll, inventory, and manage a small fleet of Fedora hosts **without expanding their public API or PKI attack surface**.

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

# Enroll a host from an Apple .mobileconfig or CLI flags
./dist/nanomdm-agent enroll --profile enroll.mobileconfig --topic com.example.linux.poll

# Run one MDM command + DDM reconciliation pass
./dist/nanomdm-agent sync

# Inspect local enrollment & convergence status
./dist/nanomdm-agent status
```

## Lima VM End-to-End Testing (Fedora)

See [hack/lima/fedora-test.yaml](hack/lima/fedora-test.yaml) and `hack/lima/run-e2e.sh` to boot a Fedora VM, run real `scepserver` + `nanomdm` + `kmfddm`, enroll the VM, sync DDM declarations, and verify status reports in KMFDDM.
