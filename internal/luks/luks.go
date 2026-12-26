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

// EscrowMetadata records non-secret state about the currently escrowed LUKS2 recovery keyslot.
type EscrowMetadata struct {
	Device            string    `json:"device"`
	MapperName        string    `json:"mapper_name,omitempty"`
	Keyslot           int       `json:"keyslot"`
	EscrowCertSHA256  string    `json:"escrow_cert_sha256"`
	EscrowCertSubject string    `json:"escrow_cert_subject,omitempty"`
	EscrowedAt        time.Time `json:"escrowed_at"`
	CMSSHA256         string    `json:"cms_sha256"`
	RotationCount     int       `json:"rotation_count"`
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
	if runner == nil {
		runner = ExecRunner{}
	}
	// Check active dm-crypt mappings first so we get both backing device and mapper name.
	out, err := runner.Run(ctx, "lsblk", "-rn", "-o", "NAME,PATH,TYPE,FSTYPE,PKNAME")
	if err != nil {
		return DeviceInfo{}, fmt.Errorf("lsblk: %w", err)
	}
	var cryptMappers []string
	var luksBacking string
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
		if fstype == "crypto_LUKS" && luksBacking == "" {
			luksBacking = path
		}
	}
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
			return DeviceInfo{Device: dev, MapperName: mapper}, nil
		}
		if dev != "" && luksBacking == "" {
			luksBacking = dev
		}
	}
	if luksBacking != "" {
		return DeviceInfo{Device: luksBacking}, nil
	}
	return DeviceInfo{}, errors.New("no LUKS2 block device detected")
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

// EnrollOrRotate creates a new LUKS2 recovery keyslot on opts.Device, verifies it,
// removes any previously tracked escrow keyslot (when rotating), CMS-encrypts the new key
// to opts.EscrowCert, and persists ONLY the encrypted CMS blob and non-secret metadata.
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

	device := opts.Device
	mapper := opts.MapperName
	if device == "" {
		detected, err := DetectLUKSDevice(ctx, runner)
		if err != nil {
			return nil, nil, err
		}
		device = detected.Device
		if mapper == "" {
			mapper = detected.MapperName
		}
	}

	_, prevMeta, err := LoadEscrow(opts.StateDir)
	if err != nil {
		return nil, nil, fmt.Errorf("load previous escrow state: %w", err)
	}

	beforeSlots, err := listLUKS2Keyslots(ctx, runner, device)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect LUKS2 keyslots on %s: %w", device, err)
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

	if len(opts.UnlockKey) > 0 {
		unlockFile := filepath.Join(tmpDir, "unlock.key")
		if err := os.WriteFile(unlockFile, opts.UnlockKey, 0o600); err != nil {
			return nil, nil, fmt.Errorf("write ephemeral unlock key: %w", err)
		}
		defer wipeFile(unlockFile)
		if _, err := runner.Run(ctx, "cryptsetup", "luksAddKey", "--batch-mode", "--key-file", unlockFile, device, newKeyFile); err != nil {
			return nil, nil, fmt.Errorf("cryptsetup luksAddKey (passphrase): %w", err)
		}
	} else {
		if mapper == "" {
			detected, detErr := DetectLUKSDevice(ctx, runner)
			if detErr == nil && detected.Device == device {
				mapper = detected.MapperName
			}
		}
		if mapper == "" {
			return nil, nil, errors.New("no unlock key supplied and no active dm-crypt mapper found for volume-key rotation")
		}
		volKey, err := extractActiveVolumeKey(ctx, runner, mapper)
		if err != nil {
			return nil, nil, fmt.Errorf("extract active volume key for %s (supply --unlock-key-file or FileVaultUnlock.Password if kernel restricts dmsetup --showkeys): %w", mapper, err)
		}
		defer zeroBytes(volKey)
		volKeyFile := filepath.Join(tmpDir, "volume.key")
		if err := os.WriteFile(volKeyFile, volKey, 0o600); err != nil {
			return nil, nil, fmt.Errorf("write ephemeral volume key: %w", err)
		}
		defer wipeFile(volKeyFile)
		if _, err := runner.Run(ctx, "cryptsetup", "luksAddKey", "--batch-mode", "--volume-key-file", volKeyFile, device, newKeyFile); err != nil {
			return nil, nil, fmt.Errorf("cryptsetup luksAddKey (volume key): %w", err)
		}
	}

	// Verify the new keyslot actually unlocks the LUKS2 header before committing or retiring any old slot.
	if _, err := runner.Run(ctx, "cryptsetup", "open", "--test-passphrase", "--batch-mode", "--key-file", newKeyFile, device); err != nil {
		return nil, nil, fmt.Errorf("verify new LUKS2 recovery keyslot: %w", err)
	}

	afterSlots, err := listLUKS2Keyslots(ctx, runner, device)
	if err != nil {
		return nil, nil, fmt.Errorf("re-read LUKS2 keyslots: %w", err)
	}
	newSlot := findAddedSlot(beforeSlots, afterSlots)

	// Encrypt recovery key to the escrow certificate BEFORE removing any old slot.
	cmsDER, err := EncryptRecoveryKeyCMS(recoveryKey, opts.EscrowCert)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt recovery key CMS: %w", err)
	}

	rotCount := 1
	if prevMeta != nil && prevMeta.Device == device && prevMeta.Keyslot >= 0 && prevMeta.Keyslot != newSlot {
		rotCount = prevMeta.RotationCount + 1
		if _, ok := afterSlots[prevMeta.Keyslot]; ok {
			if _, killErr := runner.Run(ctx, "cryptsetup", "luksKillSlot", "--batch-mode", "--key-file", newKeyFile, device, strconv.Itoa(prevMeta.Keyslot)); killErr != nil {
				return nil, nil, fmt.Errorf("retire previous escrow keyslot %d: %w", prevMeta.Keyslot, killErr)
			}
		}
	}

	certSum := sha256.Sum256(opts.EscrowCert.Raw)
	cmsSum := sha256.Sum256(cmsDER)
	meta := &EscrowMetadata{
		Device:            device,
		MapperName:        mapper,
		Keyslot:           newSlot,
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
