package luks

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"
)

const (
	escrowCMSFilename  = "luks-escrow.cms.der"
	escrowMetaFilename = "luks-escrow.json"
	escrowCertFilename = "escrow-cert.pem"

	// Unambiguous uppercase base32-like alphabet (omits 0, 1, I, O) for human-typable recovery keys.
	recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// Runner executes privileged host commands (cryptsetup, lsblk, dmsetup).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner executes real system commands.
type ExecRunner struct{}

// Run executes name with args and returns stdout (including stderr in error messages).
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// DeviceSlot tracks one LUKS2 backing device and its dedicated escrow recovery keyslot.
type DeviceSlot struct {
	Device     string `json:"device"`
	MapperName string `json:"mapper_name,omitempty"`
	Keyslot    int    `json:"keyslot"`
}

// EscrowMetadata records non-secret state about the currently escrowed LUKS2 recovery keyslot(s).
type EscrowMetadata struct {
	Device            string       `json:"device"`
	MapperName        string       `json:"mapper_name,omitempty"`
	Keyslot           int          `json:"keyslot"`
	Devices           []DeviceSlot `json:"devices,omitempty"`
	EscrowCertSHA256  string       `json:"escrow_cert_sha256"`
	EscrowCertSubject string       `json:"escrow_cert_subject,omitempty"`
	EscrowedAt        time.Time    `json:"escrowed_at"`
	CMSSHA256         string       `json:"cms_sha256"`
	RotationCount     int          `json:"rotation_count"`
}

// GenerateRecoveryKey creates a 160-bit cryptographically random, human-typable recovery key
// formatted as 8 groups of 4 characters (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).
func GenerateRecoveryKey() (string, error) {
	const (
		groups     = 8
		groupLen   = 4
		totalChars = groups * groupLen
	)
	alphaLen := big.NewInt(int64(len(recoveryAlphabet)))
	var b strings.Builder
	b.Grow(totalChars + groups - 1)
	for i := 0; i < totalChars; i++ {
		if i > 0 && i%groupLen == 0 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, alphaLen)
		if err != nil {
			return "", fmt.Errorf("generate random recovery key: %w", err)
		}
		b.WriteByte(recoveryAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// EncryptRecoveryKeyCMS encrypts a recovery key string as DER-encoded PKCS#7 CMS EnvelopedData
// (AES-256-CBC) compatible with Apple FileVault PRK escrow and `openssl cms -decrypt -inform DER`.
func EncryptRecoveryKeyCMS(recoveryKey string, cert *x509.Certificate) ([]byte, error) {
	if recoveryKey == "" {
		return nil, errors.New("empty recovery key")
	}
	if cert == nil {
		return nil, errors.New("nil escrow certificate")
	}
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256CBC
	return pkcs7.Encrypt([]byte(recoveryKey), []*x509.Certificate{cert})
}

// DecryptRecoveryKeyCMS decrypts a DER-encoded PKCS#7 CMS EnvelopedData recovery key blob.
func DecryptRecoveryKeyCMS(cmsDER []byte, cert *x509.Certificate, key crypto.PrivateKey) (string, error) {
	p7, err := pkcs7.Parse(cmsDER)
	if err != nil {
		return "", fmt.Errorf("parse CMS envelope: %w", err)
	}
	plain, err := p7.Decrypt(cert, key)
	if err != nil {
		return "", fmt.Errorf("decrypt CMS envelope: %w", err)
	}
	return strings.TrimRight(string(plain), "\x00\r\n "), nil
}

// ParseCertificate accepts either PEM- or DER-encoded X.509 certificate bytes.
func ParseCertificate(raw []byte) (*x509.Certificate, error) {
	if block, _ := pem.Decode(raw); block != nil && block.Type == "CERTIFICATE" {
		return x509.ParseCertificate(block.Bytes)
	}
	return x509.ParseCertificate(raw)
}

// SaveEscrowCert persists an escrow certificate in PEM form inside stateDir.
func SaveEscrowCert(stateDir string, cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("nil escrow cert")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return writeAtomic(filepath.Join(stateDir, escrowCertFilename), pemBytes, 0o644)
}

// LoadEscrowCert loads the persisted escrow certificate from stateDir, if present.
func LoadEscrowCert(stateDir string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, escrowCertFilename))
	if err != nil {
		return nil, err
	}
	return ParseCertificate(raw)
}

// LoadEscrow loads the persisted encrypted CMS blob and non-secret metadata from stateDir.
// Returns (nil, nil, nil) if no recovery key has been escrowed yet.
func LoadEscrow(stateDir string) ([]byte, *EscrowMetadata, error) {
	cmsBytes, err := os.ReadFile(filepath.Join(stateDir, escrowCMSFilename))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	metaBytes, err := os.ReadFile(filepath.Join(stateDir, escrowMetaFilename))
	if err != nil {
		if os.IsNotExist(err) {
			return cmsBytes, nil, nil
		}
		return nil, nil, err
	}
	meta := new(EscrowMetadata)
	if err := json.Unmarshal(metaBytes, meta); err != nil {
		return nil, nil, fmt.Errorf("parse escrow metadata: %w", err)
	}
	return cmsBytes, meta, nil
}

func saveEscrow(stateDir string, cmsDER []byte, meta *EscrowMetadata) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(stateDir, escrowCMSFilename), cmsDER, 0o600); err != nil {
		return fmt.Errorf("write escrow CMS: %w", err)
	}
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	metaJSON = append(metaJSON, '\n')
	if err := writeAtomic(filepath.Join(stateDir, escrowMetaFilename), metaJSON, 0o600); err != nil {
		return fmt.Errorf("write escrow metadata: %w", err)
	}
	return nil
}

// DeviceInfo describes a detected LUKS2 backing block device and its optional open dm-crypt mapper name.
type DeviceInfo struct {
	Device     string
	MapperName string
}

// DetectLUKSDevice finds the first LUKS2 backing block device and active dm-crypt mapper name.
func DetectLUKSDevice(ctx context.Context, runner Runner) (DeviceInfo, error) {
	devs, err := DetectAllLUKSDevices(ctx, runner)
	if err != nil {
		return DeviceInfo{}, err
	}
	return devs[0], nil
}

// DetectAllLUKSDevices finds all LUKS2 backing block devices and their active dm-crypt mapper
// names, sorted deterministically by device path (important for multi-disk Btrfs/LVM-on-LUKS2).
func DetectAllLUKSDevices(ctx context.Context, runner Runner) ([]DeviceInfo, error) {
	if runner == nil {
		runner = ExecRunner{}
	}
	out, err := runner.Run(ctx, "lsblk", "-rn", "-o", "NAME,PATH,TYPE,FSTYPE,PKNAME")
	if err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	var cryptMappers []string
	var closedBackings []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name, path, devType := fields[0], fields[1], fields[2]
		fstype := ""
		if len(fields) >= 4 {
			fstype = fields[3]
		}
		if devType == "crypt" {
			cryptMappers = append(cryptMappers, name)
		}
		if fstype == "crypto_LUKS" && path != "" {
			closedBackings = append(closedBackings, path)
		}
	}

	byDevice := make(map[string]DeviceInfo)
	for _, mapper := range cryptMappers {
		statusOut, err := runner.Run(ctx, "cryptsetup", "status", mapper)
		if err != nil {
			continue
		}
		var dev string
		var isLUKS2 bool
		for _, line := range strings.Split(string(statusOut), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "type:") && strings.Contains(trimmed, "LUKS2") {
				isLUKS2 = true
			}
			if strings.HasPrefix(trimmed, "device:") {
				dev = strings.TrimSpace(strings.TrimPrefix(trimmed, "device:"))
			}
		}
		if dev != "" && isLUKS2 {
			byDevice[dev] = DeviceInfo{Device: dev, MapperName: mapper}
		}
	}
	for _, path := range closedBackings {
		if _, exists := byDevice[path]; !exists {
			byDevice[path] = DeviceInfo{Device: path}
		}
	}
	if len(byDevice) == 0 {
		return nil, errors.New("no LUKS2 block device detected")
	}
	devs := make([]DeviceInfo, 0, len(byDevice))
	for _, d := range byDevice {
		devs = append(devs, d)
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].Device < devs[j].Device })
	return devs, nil
}

// EnrollOptions configures LUKS2 recovery keyslot creation or rotation.
type EnrollOptions struct {
	StateDir   string
	Device     string
	MapperName string
	EscrowCert *x509.Certificate
	UnlockKey  []byte // optional existing passphrase/keyfile content; if empty, tries volume key from active mapper
	Runner     Runner
}

// EnrollOrRotate creates a new LUKS2 recovery keyslot on opts.Device (or on all detected LUKS2
// devices when opts.Device is empty, e.g. multi-disk Btrfs-on-LUKS2), verifies every added
// keyslot before committing, CMS-encrypts the single recovery key to opts.EscrowCert, retires
// any previously tracked escrow keyslots, and persists ONLY the encrypted CMS blob and
// non-secret metadata.
func EnrollOrRotate(ctx context.Context, opts EnrollOptions) ([]byte, *EscrowMetadata, error) {
	if opts.EscrowCert == nil {
		return nil, nil, errors.New("escrow certificate is required")
	}
	if opts.StateDir == "" {
		return nil, nil, errors.New("state dir is required")
	}
	runner := opts.Runner
	if runner == nil {
		runner = ExecRunner{}
	}

	var targets []DeviceInfo
	if opts.Device != "" {
		targets = []DeviceInfo{{Device: opts.Device, MapperName: opts.MapperName}}
	} else {
		detected, err := DetectAllLUKSDevices(ctx, runner)
		if err != nil {
			return nil, nil, err
		}
		targets = detected
	}

	_, prevMeta, err := LoadEscrow(opts.StateDir)
	if err != nil {
		return nil, nil, fmt.Errorf("load previous escrow state: %w", err)
	}

	recoveryKey, err := GenerateRecoveryKey()
	if err != nil {
		return nil, nil, err
	}

	// Stage ephemeral key files in a 0700 temp dir and wipe/remove unconditionally.
	tmpDir, err := os.MkdirTemp("", "nanomdm-luks-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create temp key dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	newKeyFile := filepath.Join(tmpDir, "new.key")
	newKeyBytes := []byte(recoveryKey)
	defer zeroBytes(newKeyBytes)
	if err := os.WriteFile(newKeyFile, newKeyBytes, 0o600); err != nil {
		return nil, nil, fmt.Errorf("write ephemeral new key: %w", err)
	}
	defer wipeFile(newKeyFile)

	var unlockFile string
	if len(opts.UnlockKey) > 0 {
		unlockFile = filepath.Join(tmpDir, "unlock.key")
		if err := os.WriteFile(unlockFile, opts.UnlockKey, 0o600); err != nil {
			return nil, nil, fmt.Errorf("write ephemeral unlock key: %w", err)
		}
		defer wipeFile(unlockFile)
	}

	type addedRecord struct {
		target     DeviceInfo
		newSlot    int
		afterSlots map[int]bool
	}
	added := make([]addedRecord, 0, len(targets))
	rollback := func() {
		for _, rec := range added {
			if rec.newSlot >= 0 {
				if unlockFile != "" {
					_, _ = runner.Run(ctx, "cryptsetup", "luksKillSlot", "--batch-mode", "--key-file", unlockFile, rec.target.Device, strconv.Itoa(rec.newSlot))
				}
			}
		}
	}

	// Phase 1: Add & verify the new recovery keyslot on EVERY target LUKS2 device before
	// retiring any old keyslots or persisting escrow state.
	for idx, target := range targets {
		beforeSlots, err := listLUKS2Keyslots(ctx, runner, target.Device)
		if err != nil {
			rollback()
			return nil, nil, fmt.Errorf("inspect LUKS2 keyslots on %s: %w", target.Device, err)
		}

		if unlockFile != "" {
			if _, err := runner.Run(ctx, "cryptsetup", "luksAddKey", "--batch-mode", "--key-file", unlockFile, target.Device, newKeyFile); err != nil {
				rollback()
				return nil, nil, fmt.Errorf("cryptsetup luksAddKey (passphrase) on %s: %w", target.Device, err)
			}
		} else {
			mapper := target.MapperName
			if mapper == "" {
				if allDevs, detErr := DetectAllLUKSDevices(ctx, runner); detErr == nil {
					for _, d := range allDevs {
						if d.Device == target.Device {
							mapper = d.MapperName
							break
						}
					}
				}
			}
			if mapper == "" {
				rollback()
				return nil, nil, fmt.Errorf("no unlock key supplied and no active dm-crypt mapper found for %s", target.Device)
			}
			volKey, err := extractActiveVolumeKey(ctx, runner, mapper)
			if err != nil {
				rollback()
				return nil, nil, fmt.Errorf("extract active volume key for %s (supply --unlock-key-file or FileVaultUnlock.Password if kernel restricts dmsetup --showkeys): %w", mapper, err)
			}
			volKeyFile := filepath.Join(tmpDir, fmt.Sprintf("volume-%d.key", idx))
			if err := os.WriteFile(volKeyFile, volKey, 0o600); err != nil {
				zeroBytes(volKey)
				rollback()
				return nil, nil, fmt.Errorf("write ephemeral volume key: %w", err)
			}
			zeroBytes(volKey)
			_, addErr := runner.Run(ctx, "cryptsetup", "luksAddKey", "--batch-mode", "--volume-key-file", volKeyFile, target.Device, newKeyFile)
			wipeFile(volKeyFile)
			if addErr != nil {
				rollback()
				return nil, nil, fmt.Errorf("cryptsetup luksAddKey (volume key) on %s: %w", target.Device, addErr)
			}
			target.MapperName = mapper
		}

		if _, err := runner.Run(ctx, "cryptsetup", "open", "--test-passphrase", "--batch-mode", "--key-file", newKeyFile, target.Device); err != nil {
			rollback()
			return nil, nil, fmt.Errorf("verify new LUKS2 recovery keyslot on %s: %w", target.Device, err)
		}

		afterSlots, err := listLUKS2Keyslots(ctx, runner, target.Device)
		if err != nil {
			rollback()
			return nil, nil, fmt.Errorf("re-read LUKS2 keyslots on %s: %w", target.Device, err)
		}
		newSlot := findAddedSlot(beforeSlots, afterSlots)
		added = append(added, addedRecord{
			target:     target,
			newSlot:    newSlot,
			afterSlots: afterSlots,
		})
	}

	// Phase 2: Encrypt recovery key to the escrow certificate BEFORE removing any old slots.
	cmsDER, err := EncryptRecoveryKeyCMS(recoveryKey, opts.EscrowCert)
	if err != nil {
		rollback()
		return nil, nil, fmt.Errorf("encrypt recovery key CMS: %w", err)
	}

	// Phase 3: Retire previous tracked escrow keyslots across all target devices.
	prevSlotsByDev := make(map[string]int)
	if prevMeta != nil {
		if len(prevMeta.Devices) > 0 {
			for _, d := range prevMeta.Devices {
				if d.Device != "" && d.Keyslot >= 0 {
					prevSlotsByDev[d.Device] = d.Keyslot
				}
			}
		} else if prevMeta.Device != "" && prevMeta.Keyslot >= 0 {
			prevSlotsByDev[prevMeta.Device] = prevMeta.Keyslot
		}
	}

	rotCount := 1
	rotatedAny := false
	enrolledSlots := make([]DeviceSlot, 0, len(added))
	for _, rec := range added {
		if oldSlot, hadPrev := prevSlotsByDev[rec.target.Device]; hadPrev && oldSlot >= 0 && oldSlot != rec.newSlot {
			rotatedAny = true
			if _, stillPresent := rec.afterSlots[oldSlot]; stillPresent {
				if _, killErr := runner.Run(ctx, "cryptsetup", "luksKillSlot", "--batch-mode", "--key-file", newKeyFile, rec.target.Device, strconv.Itoa(oldSlot)); killErr != nil {
					return nil, nil, fmt.Errorf("retire previous escrow keyslot %d on %s: %w", oldSlot, rec.target.Device, killErr)
				}
			}
		}
		enrolledSlots = append(enrolledSlots, DeviceSlot{
			Device:     rec.target.Device,
			MapperName: rec.target.MapperName,
			Keyslot:    rec.newSlot,
		})
	}
	if rotatedAny && prevMeta != nil {
		rotCount = prevMeta.RotationCount + 1
	}

	certSum := sha256.Sum256(opts.EscrowCert.Raw)
	cmsSum := sha256.Sum256(cmsDER)
	meta := &EscrowMetadata{
		Device:            enrolledSlots[0].Device,
		MapperName:        enrolledSlots[0].MapperName,
		Keyslot:           enrolledSlots[0].Keyslot,
		Devices:           enrolledSlots,
		EscrowCertSHA256:  hex.EncodeToString(certSum[:]),
		EscrowCertSubject: opts.EscrowCert.Subject.String(),
		EscrowedAt:        time.Now().UTC(),
		CMSSHA256:         hex.EncodeToString(cmsSum[:]),
		RotationCount:     rotCount,
	}
	if err := saveEscrow(opts.StateDir, cmsDER, meta); err != nil {
		return nil, nil, err
	}
	return cmsDER, meta, nil
}

func listLUKS2Keyslots(ctx context.Context, runner Runner, device string) (map[int]bool, error) {
	out, err := runner.Run(ctx, "cryptsetup", "luksDump", "--dump-json-metadata", device)
	if err != nil {
		return nil, err
	}
	var hdr struct {
		Keyslots map[string]json.RawMessage `json:"keyslots"`
	}
	if err := json.Unmarshal(out, &hdr); err != nil {
		return nil, fmt.Errorf("parse LUKS2 JSON metadata: %w", err)
	}
	slots := make(map[int]bool, len(hdr.Keyslots))
	for k := range hdr.Keyslots {
		if n, err := strconv.Atoi(k); err == nil {
			slots[n] = true
		}
	}
	return slots, nil
}

func findAddedSlot(before, after map[int]bool) int {
	var added []int
	for slot := range after {
		if !before[slot] {
			added = append(added, slot)
		}
	}
	if len(added) == 0 {
		return -1
	}
	sort.Ints(added)
	return added[0]
}

// extractActiveVolumeKey reads the hex master key from `dmsetup table --showkeys <mapper>`.
// Format: `<start> <len> crypt <cipher> <hexkey> <iv_offset> <dev> <offset> ...`
func extractActiveVolumeKey(ctx context.Context, runner Runner, mapper string) ([]byte, error) {
	out, err := runner.Run(ctx, "dmsetup", "table", "--showkeys", mapper)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(out))
	if len(fields) < 5 || fields[2] != "crypt" {
		return nil, fmt.Errorf("unexpected dmsetup table output for %q", mapper)
	}
	hexKey := fields[4]
	if hexKey == "" || strings.HasPrefix(hexKey, ":") {
		// Kernel keyring reference (e.g. :64:logon:cryptsetup:...) rather than raw hex key.
		return nil, fmt.Errorf("dm-crypt volume key for %q is keyring-sealed (%s)", mapper, hexKey)
	}
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("decode dm-crypt hex key: %w", err)
	}
	return raw, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func wipeFile(path string) {
	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		zeros := make([]byte, info.Size())
		_ = os.WriteFile(path, zeros, 0o600)
	}
	_ = os.Remove(path)
}

func writeAtomic(dst string, data []byte, perm os.FileMode) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
