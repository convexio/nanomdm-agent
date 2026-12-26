package luks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestEscrowCert(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{
			CommonName:   "Convexio Test LUKS Escrow",
			Organization: []string{"Convexio GmbH"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert, key
}

func TestGenerateAndCMSEncryptDecryptWithOpenSSL(t *testing.T) {
	cert, key := generateTestEscrowCert(t)
	rk, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatalf("GenerateRecoveryKey: %v", err)
	}
	if len(rk) != 39 || strings.Count(rk, "-") != 7 {
		t.Fatalf("unexpected recovery key format: %q", rk)
	}

	cmsDER, err := EncryptRecoveryKeyCMS(rk, cert)
	if err != nil {
		t.Fatalf("EncryptRecoveryKeyCMS: %v", err)
	}

	// 1. Go pkcs7 round-trip.
	gotGo, err := DecryptRecoveryKeyCMS(cmsDER, cert, key)
	if err != nil {
		t.Fatalf("DecryptRecoveryKeyCMS: %v", err)
	}
	if gotGo != rk {
		t.Fatalf("Go decrypt mismatch: got %q want %q", gotGo, rk)
	}

	// 2. OpenSSL CMS interop (standard Apple FileVault PRK break-glass decryption command).
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "escrow.pem")
	keyPath := filepath.Join(tmp, "escrow.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)

	cmd := exec.Command("openssl", "cms", "-decrypt", "-inform", "DER", "-recip", certPath, "-inkey", keyPath)
	cmd.Stdin = bytes.NewReader(cmsDER)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openssl cms -decrypt failed: %v\n%s", err, string(out))
	}
	gotOpenSSL := strings.TrimRight(string(out), "\x00\r\n ")
	if gotOpenSSL != rk {
		t.Fatalf("openssl decrypt mismatch: got %q want %q", gotOpenSSL, rk)
	}
}

type fakeLUKSRunner struct {
	slots       map[int]string
	nextSlot    int
	killedSlots []int
}

func (r *fakeLUKSRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name != "cryptsetup" {
		return nil, fmt.Errorf("unexpected command %s %v", name, args)
	}
	switch args[0] {
	case "luksDump":
		ks := make(map[string]map[string]any, len(r.slots))
		for id := range r.slots {
			ks[fmt.Sprintf("%d", id)] = map[string]any{"type": "luks2"}
		}
		return json.Marshal(map[string]any{"keyslots": ks})

	case "luksAddKey":
		// Format: luksAddKey --batch-mode --key-file <unlock> <device> <newKeyFile>
		unlockBytes, err := os.ReadFile(args[3])
		if err != nil {
			return nil, err
		}
		matched := false
		for _, v := range r.slots {
			if v == string(unlockBytes) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("no key available with this passphrase")
		}
		newBytes, err := os.ReadFile(args[5])
		if err != nil {
			return nil, err
		}
		slot := r.nextSlot
		r.nextSlot++
		r.slots[slot] = string(newBytes)
		return nil, nil

	case "open":
		// open --test-passphrase --batch-mode --key-file <newKeyFile> <device>
		keyBytes, err := os.ReadFile(args[4])
		if err != nil {
			return nil, err
		}
		for _, v := range r.slots {
			if v == string(keyBytes) {
				return nil, nil
			}
		}
		return nil, fmt.Errorf("test passphrase failed")

	case "luksKillSlot":
		// luksKillSlot --batch-mode --key-file <newKeyFile> <device> <slot>
		var slot int
		_, _ = fmt.Sscanf(args[5], "%d", &slot)
		delete(r.slots, slot)
		r.killedSlots = append(r.killedSlots, slot)
		return nil, nil
	}
	return nil, fmt.Errorf("unhandled cryptsetup args: %v", args)
}

func TestEnrollAndRotateKeyslotsNeverPersistsPlaintext(t *testing.T) {
	ctx := context.Background()
	cert, key := generateTestEscrowCert(t)
	stateDir := t.TempDir()

	runner := &fakeLUKSRunner{
		slots:    map[int]string{0: "initial-user-passphrase"},
		nextSlot: 1,
	}

	// 1. Initial escrow enrolls slot 1.
	cms1, meta1, err := EnrollOrRotate(ctx, EnrollOptions{
		StateDir:   stateDir,
		Device:     "/dev/loop0",
		EscrowCert: cert,
		UnlockKey:  []byte("initial-user-passphrase"),
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("EnrollOrRotate #1: %v", err)
	}
	if meta1.Keyslot != 1 || meta1.RotationCount != 1 {
		t.Fatalf("unexpected meta1: %+v", meta1)
	}
	rk1, err := DecryptRecoveryKeyCMS(cms1, cert, key)
	if err != nil {
		t.Fatalf("Decrypt #1: %v", err)
	}
	if runner.slots[1] != rk1 {
		t.Fatalf("slot 1 key does not match decrypted CMS key")
	}

	// Ensure plaintext recovery key NEVER exists anywhere in stateDir!
	entries, _ := os.ReadDir(stateDir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(stateDir, e.Name()))
		if bytes.Contains(b, []byte(rk1)) {
			t.Fatalf("plaintext recovery key leaked into %s", e.Name())
		}
	}

	// 2. Second rotation adds slot 2 and kills slot 1!
	cms2, meta2, err := EnrollOrRotate(ctx, EnrollOptions{
		StateDir:   stateDir,
		Device:     "/dev/loop0",
		EscrowCert: cert,
		UnlockKey:  []byte("initial-user-passphrase"),
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("EnrollOrRotate #2: %v", err)
	}
	if meta2.Keyslot != 2 || meta2.RotationCount != 2 {
		t.Fatalf("unexpected meta2: %+v", meta2)
	}
	if len(runner.killedSlots) != 1 || runner.killedSlots[0] != 1 {
		t.Fatalf("expected old slot 1 to be killed, got %v", runner.killedSlots)
	}
	rk2, err := DecryptRecoveryKeyCMS(cms2, cert, key)
	if err != nil {
		t.Fatalf("Decrypt #2: %v", err)
	}
	if rk2 == rk1 {
		t.Fatal("expected rotated recovery key to differ from previous key")
	}
	if runner.slots[2] != rk2 {
		t.Fatalf("slot 2 key does not match decrypted rotated CMS key")
	}
}

type fakeMultiLUKSRunner struct {
	devices map[string]*fakeLUKSRunner
	mappers map[string]string // mapper -> device
}

func (r *fakeMultiLUKSRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "lsblk" {
		var lines []string
		for mapper, dev := range r.mappers {
			lines = append(lines, fmt.Sprintf("%s %s part crypto_LUKS", filepath.Base(dev), dev))
			lines = append(lines, fmt.Sprintf("%s /dev/mapper/%s crypt btrfs", mapper, mapper))
		}
		return []byte(strings.Join(lines, "\n") + "\n"), nil
	}
	if name == "cryptsetup" && len(args) >= 2 && args[0] == "status" {
		dev, ok := r.mappers[args[1]]
		if !ok {
			return nil, fmt.Errorf("unknown mapper %s", args[1])
		}
		return []byte(fmt.Sprintf("/dev/mapper/%s is active.\n  type:    LUKS2\n  device:  %s\n", args[1], dev)), nil
	}
	if name == "cryptsetup" {
		// Device is args[2] for luksDump, args[4] for luksAddKey/luksKillSlot, args[5] for open
		var dev string
		switch args[0] {
		case "luksDump":
			dev = args[2]
		case "luksAddKey", "luksKillSlot":
			dev = args[4]
		case "open":
			dev = args[5]
		}
		sub, ok := r.devices[dev]
		if !ok {
			return nil, fmt.Errorf("unknown device %q in args %v", dev, args)
		}
		return sub.Run(ctx, name, args...)
	}
	return nil, fmt.Errorf("unexpected command %s %v", name, args)
}

func TestMultiDeviceLUKSEnrollAndRotate(t *testing.T) {
	ctx := context.Background()
	cert, key := generateTestEscrowCert(t)
	stateDir := t.TempDir()

	dev0 := &fakeLUKSRunner{slots: map[int]string{0: "shared-pass"}, nextSlot: 1}
	dev1 := &fakeLUKSRunner{slots: map[int]string{0: "shared-pass"}, nextSlot: 1}
	runner := &fakeMultiLUKSRunner{
		devices: map[string]*fakeLUKSRunner{
			"/dev/nvme0n1p1": dev0,
			"/dev/nvme1n1p3": dev1,
		},
		mappers: map[string]string{
			"luks-a": "/dev/nvme0n1p1",
			"luks-b": "/dev/nvme1n1p3",
		},
	}

	// 1. Auto-detect enrolls the SAME recovery key onto BOTH LUKS2 volumes!
	cms1, meta1, err := EnrollOrRotate(ctx, EnrollOptions{
		StateDir:   stateDir,
		EscrowCert: cert,
		UnlockKey:  []byte("shared-pass"),
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("EnrollOrRotate #1: %v", err)
	}
	if len(meta1.Devices) != 2 {
		t.Fatalf("expected 2 escrowed devices, got %+v", meta1.Devices)
	}
	rk1, err := DecryptRecoveryKeyCMS(cms1, cert, key)
	if err != nil {
		t.Fatalf("Decrypt #1: %v", err)
	}
	if dev0.slots[1] != rk1 || dev1.slots[1] != rk1 {
		t.Fatalf("expected same recovery key in slot 1 of both drives")
	}

	// 2. Rotation updates BOTH volumes to slot 2 and kills slot 1 on BOTH!
	cms2, meta2, err := EnrollOrRotate(ctx, EnrollOptions{
		StateDir:   stateDir,
		EscrowCert: cert,
		UnlockKey:  []byte("shared-pass"),
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("EnrollOrRotate #2: %v", err)
	}
	if meta2.RotationCount != 2 || len(meta2.Devices) != 2 {
		t.Fatalf("unexpected meta2: %+v", meta2)
	}
	rk2, _ := DecryptRecoveryKeyCMS(cms2, cert, key)
	if dev0.slots[2] != rk2 || dev1.slots[2] != rk2 {
		t.Fatalf("expected rotated key in slot 2 of both drives")
	}
	if len(dev0.killedSlots) != 1 || dev0.killedSlots[0] != 1 || len(dev1.killedSlots) != 1 || dev1.killedSlots[0] != 1 {
		t.Fatalf("expected slot 1 retired on both drives: dev0=%v dev1=%v", dev0.killedSlots, dev1.killedSlots)
	}
}
