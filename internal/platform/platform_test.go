package platform

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRunner struct {
	outputs map[string][]byte
}

func (f fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	if out, ok := f.outputs[key]; ok {
		return out, nil
	}
	return nil, os.ErrNotExist
}

func TestCollectorReadsFedoraSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc/os-release"), `NAME="Fedora Linux"
ID=fedora
VERSION_ID=42
VARIANT_ID=workstation
PRETTY_NAME="Fedora Linux 42 (Workstation Edition)"
`)
	mustWrite(t, filepath.Join(root, "etc/hostname"), "fedora-test-01\n")
	mustWrite(t, filepath.Join(root, "sys/class/dmi/id/sys_vendor"), "LENOVO\n")
	mustWrite(t, filepath.Join(root, "sys/class/dmi/id/product_name"), "ThinkPad T14s\n")
	mustWrite(t, filepath.Join(root, "sys/fs/selinux/enforce"), "1\n")
	mustWrite(t, filepath.Join(root, "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"), string([]byte{6, 0, 0, 0, 1}))

	runner := fakeRunner{
		outputs: map[string][]byte{
			"uname -r":                       []byte("6.14.2-300.fc42.x86_64\n"),
			"lsblk -rn -o TYPE":              []byte("disk\npart\ncrypt\nlvm\n"),
			"systemctl is-active firewalld":  []byte("active\n"),
			"rpm -qa --qf %{NAME}\t%{EVR}\n": []byte("bash\t5.2.37-1.fc42\nsystemd\t257.3-1.fc42\n"),
			"getenforce":                     []byte("Enforcing\n"),
		},
	}

	snap := NewCollector(root, runner).Collect(context.Background())
	if snap.OSFamily != "Fedora" {
		t.Errorf("OSFamily = %q, want Fedora", snap.OSFamily)
	}
	if snap.OSVersion != "42" {
		t.Errorf("OSVersion = %q, want 42", snap.OSVersion)
	}
	if snap.ProductName != "Fedora-workstation" {
		t.Errorf("ProductName = %q", snap.ProductName)
	}
	if snap.ModelName != "LENOVO ThinkPad T14s" {
		t.Errorf("ModelName = %q", snap.ModelName)
	}
	if !snap.Security.LUKSEnabled || snap.Security.SELinuxMode != "enforcing" || !snap.Security.SecureBoot || !snap.Security.FirewalldActive {
		t.Errorf("unexpected security snapshot: %+v", snap.Security)
	}
	if snap.RPMCount != 2 {
		t.Errorf("RPMCount = %d, want 2", snap.RPMCount)
	}
}

func TestActuatorTarGzAndTraversalRejection(t *testing.T) {
	root := t.TempDir()
	act := NewActuator(root, fakeRunner{})

	goodArchive := buildTarGz(t, map[string]string{
		"10-lockscreen": "[org/gnome/desktop/screensaver]\nlock-enabled=true\n",
	})
	files, err := act.ApplyServiceConfig(context.Background(), "dconf-lock", "org.fedoraproject.dconf", goodArchive, "application/gzip")
	if err != nil {
		t.Fatalf("ApplyServiceConfig good archive: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("expected 1 written file, got %d", len(files))
	}
	got, err := os.ReadFile(filepath.Join(root, "etc/dconf/db/local.d/10-lockscreen"))
	if err != nil {
		t.Fatalf("read written dconf file: %v", err)
	}
	if !strings.Contains(string(got), "lock-enabled=true") {
		t.Errorf("unexpected file content: %q", string(got))
	}

	badArchive := buildTarGz(t, map[string]string{
		"../../etc/shadow": "nope",
	})
	if _, err := act.ApplyServiceConfig(context.Background(), "evil", "org.fedoraproject.dconf", badArchive, "application/gzip"); err == nil {
		t.Fatal("expected path traversal tar entry to be rejected")
	}
}

func TestCollectorReadsRHELSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc/os-release"), `NAME="Red Hat Enterprise Linux"
VERSION="9.5 (Plow)"
ID="rhel"
ID_LIKE="fedora"
VERSION_ID="9.5"
PLATFORM_ID="platform:el9"
PRETTY_NAME="Red Hat Enterprise Linux 9.5 (Plow)"
`)
	mustWrite(t, filepath.Join(root, "etc/hostname"), "rhel9-wks-01\n")
	mustWrite(t, filepath.Join(root, "sys/class/dmi/id/sys_vendor"), "Dell Inc.\n")
	mustWrite(t, filepath.Join(root, "sys/class/dmi/id/product_name"), "Precision 5690\n")
	mustWrite(t, filepath.Join(root, "sys/fs/selinux/enforce"), "1\n")
	mustWrite(t, filepath.Join(root, "proc/sys/crypto/fips_enabled"), "1\n")
	mustWrite(t, filepath.Join(root, "etc/crypto-policies/state/current"), "FIPS\n")

	runner := fakeRunner{
		outputs: map[string][]byte{
			"uname -r":                       []byte("5.14.0-503.14.1.el9_5.x86_64\n"),
			"lsblk -rn -o TYPE":              []byte("disk\npart\ncrypt\nlvm\n"),
			"systemctl is-active firewalld":  []byte("active\n"),
			"rpm -qa --qf %{NAME}\t%{EVR}\n": []byte("kernel-core\t5.14.0-503.14.1.el9_5\nsystemd\t252-46.el9_5\n"),
			"getenforce":                     []byte("Enforcing\n"),
			"update-crypto-policies --show":  []byte("FIPS\n"),
		},
	}

	snap := NewCollector(root, runner).Collect(context.Background())
	if snap.OSFamily != "RHEL" {
		t.Errorf("OSFamily = %q, want RHEL", snap.OSFamily)
	}
	if snap.OSID != "rhel" || snap.PlatformID != "platform:el9" {
		t.Errorf("OSID=%q PlatformID=%q, want rhel / platform:el9", snap.OSID, snap.PlatformID)
	}
	if snap.OSVersion != "9.5" {
		t.Errorf("OSVersion = %q, want 9.5", snap.OSVersion)
	}
	if !snap.Security.FIPSMode {
		t.Errorf("expected FIPSMode=true")
	}
	if snap.Security.CryptoPolicy != "FIPS" {
		t.Errorf("CryptoPolicy = %q, want FIPS", snap.Security.CryptoPolicy)
	}
}

func TestNormalizeOSFamilyRHELClones(t *testing.T) {
	cases := map[string]string{
		"rhel":      "RHEL",
		"rocky":     "Rocky",
		"almalinux": "AlmaLinux",
		"centos":    "CentOS",
		"fedora":    "Fedora",
		"ol":        "OracleLinux",
		"":          "Linux",
	}
	for id, want := range cases {
		if got := normalizeOSFamily(id); got != want {
			t.Errorf("normalizeOSFamily(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestActuatorRHELServiceTargets(t *testing.T) {
	root := t.TempDir()
	act := NewActuator(root, fakeRunner{})

	nmArchive := buildTarGz(t, map[string]string{
		"99-convexio-dns.conf": "[main]\ndns=default\n",
	})
	files, err := act.ApplyServiceConfig(context.Background(), "rhel-nm-conf", "com.redhat.networkmanager-conf", nmArchive, "application/gzip")
	if err != nil {
		t.Fatalf("ApplyServiceConfig nm-conf: %v", err)
	}
	if len(files) != 1 || !strings.HasSuffix(files[0], "etc/NetworkManager/conf.d/99-convexio-dns.conf") {
		t.Fatalf("unexpected nm-conf files: %v", files)
	}

	cpArchive := buildTarGz(t, map[string]string{
		"CONVEXIO-NO-SHA1.pmod": "hash = -SHA1\n",
	})
	cpFiles, err := act.ApplyServiceConfig(context.Background(), "rhel-crypto", "com.redhat.crypto-policies", cpArchive, "application/gzip")
	if err != nil {
		t.Fatalf("ApplyServiceConfig crypto-policies: %v", err)
	}
	if len(cpFiles) != 1 || !strings.HasSuffix(cpFiles[0], "etc/crypto-policies/policies/modules/CONVEXIO-NO-SHA1.pmod") {
		t.Fatalf("unexpected crypto-policies files: %v", cpFiles)
	}
}

func buildTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tw.Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gz.Close: %v", err)
	}
	return buf.Bytes()
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}
