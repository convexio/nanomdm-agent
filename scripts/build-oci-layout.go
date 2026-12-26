//go:build ignore

// build-oci-layout builds a deterministic, multi-arch (linux/amd64 + linux/arm64)
// scratch OCI Image Layout directory for nanomdm-agent using only the Go standard
// library. The resulting layout can be pushed cleanly to GHCR or any OCI registry
// with `crane push --index` without creating temporary per-arch tags.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	mediaTypeIndex    = "application/vnd.oci.image.index.v1+json"
	mediaTypeManifest = "application/vnd.oci.image.manifest.v1+json"
	mediaTypeConfig   = "application/vnd.oci.image.config.v1+json"
	mediaTypeLayer    = "application/vnd.oci.image.layer.v1.tar+gzip"
	fixedTimestamp    = "2026-01-01T00:00:00Z"
	sourceURL         = "https://github.com/convexio/nanomdm-agent"
	imageDescription  = "Minimalist Linux MDM & DDM client for NanoMDM + KMFDDM with LUKS2 CMS recovery key escrow"
)

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *platform         `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

type ociManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Config        descriptor        `json:"config"`
	Layers        []descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

type ociIndex struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Manifests     []descriptor      `json:"manifests"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

type ociConfig struct {
	Created      string         `json:"created"`
	Architecture string         `json:"architecture"`
	OS           string         `json:"os"`
	Config       containerCfg   `json:"config"`
	RootFS       rootFS         `json:"rootfs"`
	History      []historyEntry `json:"history"`
}

type containerCfg struct {
	User       string            `json:"User"`
	Entrypoint []string          `json:"Entrypoint"`
	Labels     map[string]string `json:"Labels"`
}

type rootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type historyEntry struct {
	Created   string `json:"created"`
	CreatedBy string `json:"created_by"`
}

type tarEntry struct {
	path string
	mode int64
	dir  bool
	data []byte
}

func main() {
	outDir := flag.String("out", "dist/oci", "output OCI image layout directory")
	repoRoot := flag.String("repo-root", ".", "repository root containing packaging/ files")
	version := flag.String("version", "0.1.0-dev", "image version label")
	commit := flag.String("commit", "dev", "git commit revision label")
	amd64Bin := flag.String("amd64-bin", "", "path to linux/amd64 nanomdm-agent binary")
	arm64Bin := flag.String("arm64-bin", "", "path to linux/arm64 nanomdm-agent binary")
	flag.Parse()

	if *amd64Bin == "" && *arm64Bin == "" {
		fatalf("at least one of --amd64-bin or --arm64-bin is required")
	}

	serviceData := mustRead(filepath.Join(*repoRoot, "packaging/systemd/nanomdm-agent.service"))
	timerData := mustRead(filepath.Join(*repoRoot, "packaging/systemd/nanomdm-agent.timer"))
	tmpfilesData := mustRead(filepath.Join(*repoRoot, "packaging/linux/nanomdm-agent.tmpfiles"))
	presetData := mustRead(filepath.Join(*repoRoot, "packaging/linux/nanomdm-agent.preset"))
	mimeData := mustRead(filepath.Join(*repoRoot, "packaging/desktop/nanomdm-agent-mime.xml"))
	desktopData := mustRead(filepath.Join(*repoRoot, "packaging/desktop/de.convexio.nanomdm-agent.desktop"))
	polkitData := mustRead(filepath.Join(*repoRoot, "packaging/desktop/de.convexio.nanomdm-agent.policy"))

	blobsDir := filepath.Join(*outDir, "blobs", "sha256")
	if err := os.RemoveAll(*outDir); err != nil {
		fatalf("remove %s: %v", *outDir, err)
	}
	if err := os.MkdirAll(blobsDir, 0o755); err != nil {
		fatalf("mkdir %s: %v", blobsDir, err)
	}

	labels := map[string]string{
		"org.opencontainers.image.source":      sourceURL,
		"org.opencontainers.image.licenses":    "Apache-2.0",
		"org.opencontainers.image.title":       "nanomdm-agent",
		"org.opencontainers.image.description": imageDescription,
		"org.opencontainers.image.version":     *version,
		"org.opencontainers.image.revision":    *commit,
	}

	type archInput struct {
		arch string
		bin  string
	}
	var inputs []archInput
	if *amd64Bin != "" {
		inputs = append(inputs, archInput{arch: "amd64", bin: *amd64Bin})
	}
	if *arm64Bin != "" {
		inputs = append(inputs, archInput{arch: "arm64", bin: *arm64Bin})
	}

	var manifests []descriptor
	for _, in := range inputs {
		binData := mustRead(in.bin)
		entries := []tarEntry{
			{path: "usr/", mode: 0o755, dir: true},
			{path: "usr/bin/", mode: 0o755, dir: true},
			{path: "usr/bin/nanomdm-agent", mode: 0o755, data: binData},
			{path: "usr/lib/", mode: 0o755, dir: true},
			{path: "usr/lib/systemd/", mode: 0o755, dir: true},
			{path: "usr/lib/systemd/system/", mode: 0o755, dir: true},
			{path: "usr/lib/systemd/system/nanomdm-agent.service", mode: 0o644, data: serviceData},
			{path: "usr/lib/systemd/system/nanomdm-agent.timer", mode: 0o644, data: timerData},
			{path: "usr/lib/systemd/system-preset/", mode: 0o755, dir: true},
			{path: "usr/lib/systemd/system-preset/80-nanomdm-agent.preset", mode: 0o644, data: presetData},
			{path: "usr/lib/tmpfiles.d/", mode: 0o755, dir: true},
			{path: "usr/lib/tmpfiles.d/nanomdm-agent.conf", mode: 0o644, data: tmpfilesData},
			{path: "usr/share/", mode: 0o755, dir: true},
			{path: "usr/share/applications/", mode: 0o755, dir: true},
			{path: "usr/share/applications/de.convexio.nanomdm-agent.desktop", mode: 0o644, data: desktopData},
			{path: "usr/share/mime/", mode: 0o755, dir: true},
			{path: "usr/share/mime/packages/", mode: 0o755, dir: true},
			{path: "usr/share/mime/packages/nanomdm-agent.xml", mode: 0o644, data: mimeData},
			{path: "usr/share/polkit-1/", mode: 0o755, dir: true},
			{path: "usr/share/polkit-1/actions/", mode: 0o755, dir: true},
			{path: "usr/share/polkit-1/actions/de.convexio.nanomdm-agent.policy", mode: 0o644, data: polkitData},
		}

		tarBytes := buildDeterministicTar(entries)
		diffID := sha256Digest(tarBytes)
		gzBytes := gzipDeterministic(tarBytes)
		layerDesc := writeBlob(blobsDir, mediaTypeLayer, gzBytes)

		cfg := ociConfig{
			Created:      fixedTimestamp,
			Architecture: in.arch,
			OS:           "linux",
			Config: containerCfg{
				User:       "10001:10001",
				Entrypoint: []string{"/usr/bin/nanomdm-agent"},
				Labels:     labels,
			},
			RootFS: rootFS{
				Type:    "layers",
				DiffIDs: []string{diffID},
			},
			History: []historyEntry{
				{
					Created:   fixedTimestamp,
					CreatedBy: "nanomdm-agent deterministic oci layout",
				},
			},
		}
		cfgBytes := mustJSON(cfg)
		cfgDesc := writeBlob(blobsDir, mediaTypeConfig, cfgBytes)

		m := ociManifest{
			SchemaVersion: 2,
			MediaType:     mediaTypeManifest,
			Config:        cfgDesc,
			Layers:        []descriptor{layerDesc},
			Annotations:   labels,
		}
		mBytes := mustJSON(m)
		mDesc := writeBlob(blobsDir, mediaTypeManifest, mBytes)
		mDesc.Platform = &platform{OS: "linux", Architecture: in.arch}
		manifests = append(manifests, mDesc)
	}

	imageIdx := ociIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeIndex,
		Manifests:     manifests,
		Annotations:   labels,
	}
	imageIdxBytes := mustJSON(imageIdx)
	imageIdxDesc := writeBlob(blobsDir, mediaTypeIndex, imageIdxBytes)

	layoutIdx := ociIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeIndex,
		Manifests:     []descriptor{imageIdxDesc},
	}

	if err := os.WriteFile(filepath.Join(*outDir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`+"\n"), 0o644); err != nil {
		fatalf("write oci-layout: %v", err)
	}
	layoutIdxBytes := mustJSON(layoutIdx)
	if err := os.WriteFile(filepath.Join(*outDir, "index.json"), append(layoutIdxBytes, '\n'), 0o644); err != nil {
		fatalf("write index.json: %v", err)
	}
	fmt.Printf("Built deterministic OCI layout at %s (index %s, %d platforms)\n", *outDir, imageIdxDesc.Digest, len(manifests))
	for _, m := range manifests {
		fmt.Printf("  %s/%s: %s (%d bytes manifest)\n", m.Platform.OS, m.Platform.Architecture, m.Digest, m.Size)
	}
}

func buildDeterministicTar(entries []tarEntry) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	zeroTime := time.Unix(0, 0).UTC()
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.path,
			Mode:     e.mode,
			Uid:      0,
			Gid:      0,
			Uname:    "root",
			Gname:    "root",
			ModTime:  zeroTime,
			Format:   tar.FormatUSTAR,
			Typeflag: tar.TypeReg,
			Size:     int64(len(e.data)),
		}
		if e.dir {
			hdr.Typeflag = tar.TypeDir
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			fatalf("tar header %s: %v", e.path, err)
		}
		if !e.dir {
			if _, err := tw.Write(e.data); err != nil {
				fatalf("tar write %s: %v", e.path, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func gzipDeterministic(data []byte) []byte {
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		fatalf("gzip writer: %v", err)
	}
	gw.ModTime = time.Unix(0, 0).UTC()
	gw.OS = 255
	if _, err := gw.Write(data); err != nil {
		fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeBlob(blobsDir, mediaType string, data []byte) descriptor {
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(blobsDir, hexSum), data, 0o644); err != nil {
		fatalf("write blob %s: %v", hexSum, err)
	}
	return descriptor{
		MediaType: mediaType,
		Digest:    "sha256:" + hexSum,
		Size:      int64(len(data)),
	}
}

func mustRead(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		fatalf("read %s: %v", path, err)
	}
	return b
}

func mustJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		fatalf("json marshal: %v", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "build-oci-layout: "+format+"\n", args...)
	os.Exit(1)
}
