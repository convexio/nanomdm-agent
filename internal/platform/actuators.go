package platform

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var safeFilenameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Actuator applies and removes declarative configuration artifacts on Fedora/Linux.
type Actuator struct {
	ManagedRoot string
	Runner      Runner
}

// NewActuator constructs an Actuator rooted at managedRoot (defaults to "/").
func NewActuator(managedRoot string, runner Runner) *Actuator {
	if managedRoot == "" {
		managedRoot = "/"
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Actuator{
		ManagedRoot: managedRoot,
		Runner:      runner,
	}
}

// CATrustAnchorsDir returns the distro-appropriate CA trust anchors directory under ManagedRoot.
func (a *Actuator) CATrustAnchorsDir() string {
	dir, _ := a.caTrustStore()
	return dir
}

func (a *Actuator) caTrustStore() (string, []string) {
	// 1. Fedora / RHEL (p11-kit)
	fedoraDir := filepath.Join(a.ManagedRoot, "etc/pki/ca-trust/source/anchors")
	if info, err := os.Stat(fedoraDir); err == nil && info.IsDir() {
		return fedoraDir, []string{"update-ca-trust", "extract"}
	}
	// 2. Arch Linux / Omarchy (p11-kit)
	archDir := filepath.Join(a.ManagedRoot, "etc/ca-certificates/trust-source/anchors")
	if info, err := os.Stat(archDir); err == nil && info.IsDir() {
		return archDir, []string{"update-ca-trust"}
	}
	// 3. Debian / Ubuntu (ca-certificates)
	debianDir := filepath.Join(a.ManagedRoot, "usr/local/share/ca-certificates")
	if info, err := os.Stat(debianDir); err == nil && info.IsDir() {
		return debianDir, []string{"update-ca-certificates"}
	}
	if _, err := os.Stat(filepath.Join(a.ManagedRoot, "etc/debian_version")); err == nil {
		return debianDir, []string{"update-ca-certificates"}
	}
	// Fallback (used in empty temp roots during unit tests)
	return fedoraDir, []string{"update-ca-trust", "extract"}
}

// ApplyCertificate installs a PEM or DER X.509 CA certificate into the host's system trust anchors directory.
// Returns the list of written file paths.
func (a *Actuator) ApplyCertificate(ctx context.Context, declarationID string, certData []byte) ([]string, error) {
	var pemBytes []byte
	if block, _ := pem.Decode(certData); block != nil && block.Type == "CERTIFICATE" {
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("parse PEM certificate: %w", err)
		}
		pemBytes = pem.EncodeToMemory(block)
	} else {
		cert, err := x509.ParseCertificate(certData)
		if err != nil {
			return nil, fmt.Errorf("parse DER certificate: %w", err)
		}
		pemBytes = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}

	anchorsDir, refreshCmd := a.caTrustStore()
	if err := os.MkdirAll(anchorsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create anchors dir: %w", err)
	}
	dst := filepath.Join(anchorsDir, "nanomdm-"+sanitizeName(declarationID)+".crt")
	if err := os.WriteFile(dst, pemBytes, 0o644); err != nil {
		return nil, fmt.Errorf("write trust anchor: %w", err)
	}
	if a.ManagedRoot == "/" {
		a.restoreSELinuxLabels(ctx, []string{dst})
		if len(refreshCmd) > 0 {
			_, _ = a.Runner.Run(ctx, refreshCmd[0], refreshCmd[1:]...)
		}
	}
	return []string{dst}, nil
}

// ApplyServiceConfig extracts a tar.gz/tar bundle or writes a raw configuration file
// for a DDM com.apple.configuration.services.configuration-files declaration.
func (a *Actuator) ApplyServiceConfig(ctx context.Context, declarationID, serviceType string, data []byte, contentType string) ([]string, error) {
	targetDir, filePerm, reloadCmd := a.serviceTarget(serviceType)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return nil, fmt.Errorf("create service config dir %s: %w", targetDir, err)
	}

	var written []string
	var err error
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "gzip") || isGzip(data):
		written, err = extractTarGz(targetDir, data, filePerm)
	case strings.Contains(ct, "tar"):
		written, err = extractTar(targetDir, bytes.NewReader(data), filePerm)
	default:
		dst := filepath.Join(targetDir, sanitizeName(declarationID)+".conf")
		if wErr := os.WriteFile(dst, data, filePerm); wErr != nil {
			return nil, fmt.Errorf("write service config file: %w", wErr)
		}
		written = []string{dst}
	}
	if err != nil {
		return nil, err
	}

	if a.ManagedRoot == "/" {
		a.restoreSELinuxLabels(ctx, written)
		if len(reloadCmd) > 0 {
			_, _ = a.Runner.Run(ctx, reloadCmd[0], reloadCmd[1:]...)
		}
	}
	return written, nil
}

// ApplyManagedFile writes a single declarative file relative to ManagedRoot (strictly sandboxed within ManagedRoot).
func (a *Actuator) ApplyManagedFile(ctx context.Context, relPath string, content []byte, perm os.FileMode) ([]string, error) {
	if perm == 0 {
		perm = 0o644
	}
	dst, err := safeJoin(a.ManagedRoot, relPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, fmt.Errorf("create parent dir: %w", err)
	}
	if err := os.WriteFile(dst, content, perm); err != nil {
		return nil, fmt.Errorf("write managed file: %w", err)
	}
	if a.ManagedRoot == "/" {
		a.restoreSELinuxLabels(ctx, []string{dst})
	}
	return []string{dst}, nil
}

// RemoveFiles removes previously applied files and refreshes trust/service hooks if applicable.
func (a *Actuator) RemoveFiles(ctx context.Context, serviceType string, paths []string) error {
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	if a.ManagedRoot == "/" {
		if serviceType == "certificate" {
			if _, refreshCmd := a.caTrustStore(); len(refreshCmd) > 0 {
				_, _ = a.Runner.Run(ctx, refreshCmd[0], refreshCmd[1:]...)
			}
		} else if _, _, reloadCmd := a.serviceTarget(serviceType); len(reloadCmd) > 0 {
			_, _ = a.Runner.Run(ctx, reloadCmd[0], reloadCmd[1:]...)
		}
	}
	return nil
}

func (a *Actuator) restoreSELinuxLabels(ctx context.Context, paths []string) {
	if len(paths) == 0 {
		return
	}
	args := append([]string{"-F"}, paths...)
	_, _ = a.Runner.Run(ctx, "restorecon", args...)
}

func (a *Actuator) serviceTarget(serviceType string) (string, os.FileMode, []string) {
	switch serviceType {
	case "org.fedoraproject.dconf", "com.redhat.dconf", "org.linux.dconf":
		return filepath.Join(a.ManagedRoot, "etc/dconf/db/local.d"), 0o644, []string{"dconf", "update"}
	case "org.fedoraproject.networkmanager", "com.redhat.networkmanager", "org.linux.networkmanager":
		return filepath.Join(a.ManagedRoot, "etc/NetworkManager/system-connections"), 0o600, []string{"nmcli", "connection", "reload"}
	case "com.redhat.networkmanager-conf", "org.linux.networkmanager-conf":
		return filepath.Join(a.ManagedRoot, "etc/NetworkManager/conf.d"), 0o644, []string{"systemctl", "reload", "NetworkManager"}
	case "org.fedoraproject.systemd-resolved", "org.linux.systemd-resolved":
		return filepath.Join(a.ManagedRoot, "etc/systemd/resolved.conf.d"), 0o644, []string{"systemctl", "reload", "systemd-resolved"}
	case "com.redhat.crypto-policies", "org.linux.crypto-policies":
		return filepath.Join(a.ManagedRoot, "etc/crypto-policies/policies/modules"), 0o644, []string{"update-crypto-policies"}
	default:
		return filepath.Join(a.ManagedRoot, "etc/nanomdm-agent/services", sanitizeName(serviceType)), 0o644, nil
	}
}

func isGzip(data []byte) bool {
	return len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

func extractTarGz(targetDir string, data []byte, perm os.FileMode) ([]string, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	return extractTar(targetDir, gz, perm)
}

func extractTar(targetDir string, r io.Reader, defaultPerm os.FileMode) ([]string, error) {
	tr := tar.NewReader(r)
	var written []string
	const maxFileBytes = 4 << 20
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar header: %w", err)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			dst, err := safeJoin(targetDir, hdr.Name)
			if err != nil {
				return nil, err
			}
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			dst, err := safeJoin(targetDir, hdr.Name)
			if err != nil {
				return nil, err
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return nil, err
			}
			content, err := io.ReadAll(io.LimitReader(tr, maxFileBytes+1))
			if err != nil {
				return nil, err
			}
			if len(content) > maxFileBytes {
				return nil, fmt.Errorf("tar entry %q exceeds max size", hdr.Name)
			}
			if err := os.WriteFile(dst, content, defaultPerm); err != nil {
				return nil, err
			}
			written = append(written, dst)
		default:
			return nil, fmt.Errorf("unsupported tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
	}
	return written, nil
}

func safeJoin(baseDir, rel string) (string, error) {
	cleaned := filepath.Clean(strings.TrimPrefix(rel, "/"))
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "..") || strings.Contains(cleaned, string(filepath.Separator)+"..") {
		return "", fmt.Errorf("unsafe relative path %q", rel)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	dst := filepath.Join(absBase, cleaned)
	prefix := absBase
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	if dst != absBase && !strings.HasPrefix(dst, prefix) {
		return "", fmt.Errorf("path %q escapes base dir %q", rel, absBase)
	}
	return dst, nil
}

func sanitizeName(s string) string {
	cleaned := safeFilenameRe.ReplaceAllString(strings.TrimSpace(s), "_")
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return "default"
	}
	return cleaned
}
