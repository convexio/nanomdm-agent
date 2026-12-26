package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/micromdm/plist"
)

const (
	DefaultStateDir     = "/var/lib/nanomdm-agent"
	DefaultPollInterval = 5 * time.Minute
	DefaultLinuxTopic   = "com.convexio.linux.poll"
)

// Config holds the persisted runtime configuration for nanomdm-agent.
type Config struct {
	ServerURL        string        `json:"server_url"`
	CheckInURL       string        `json:"checkin_url,omitempty"`
	AuthProxyURL     string        `json:"auth_proxy_url,omitempty"`
	SCEPURL          string        `json:"scep_url,omitempty"`
	Topic            string        `json:"topic"`
	SignMessage      bool          `json:"sign_message"`
	UseMTLS          bool          `json:"use_mtls,omitempty"`
	CAFile           string        `json:"ca_file,omitempty"`
	UDID             string        `json:"udid"`
	SerialNumber     string        `json:"serial_number,omitempty"`
	PushMagic        string        `json:"push_magic"`
	PushTokenHex     string        `json:"push_token_hex"`
	StateDir         string        `json:"state_dir"`
	ManagedRoot      string        `json:"managed_root,omitempty"`
	LUKSDevice       string        `json:"luks_device,omitempty"`
	LUKSMapper       string        `json:"luks_mapper,omitempty"`
	PollInterval     time.Duration `json:"poll_interval"`
	AllowDestructive bool          `json:"allow_destructive,omitempty"`
}

// EffectiveCheckInURL returns CheckInURL if set, otherwise ServerURL.
func (c *Config) EffectiveCheckInURL() string {
	if c.CheckInURL != "" {
		return c.CheckInURL
	}
	return c.ServerURL
}

// EffectiveManagedRoot returns ManagedRoot if set, otherwise "/".
func (c *Config) EffectiveManagedRoot() string {
	if c.ManagedRoot != "" {
		return c.ManagedRoot
	}
	return "/"
}

// EffectivePollInterval returns PollInterval if positive, otherwise DefaultPollInterval.
func (c *Config) EffectivePollInterval() time.Duration {
	if c.PollInterval > 0 {
		return c.PollInterval
	}
	return DefaultPollInterval
}

// Path returns the canonical config file path inside stateDir.
func Path(stateDir string) string {
	return filepath.Join(stateDir, "config.json")
}

// Save writes cfg atomically with 0600 permissions inside cfg.StateDir.
func Save(cfg *Config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')
	dst := Path(cfg.StateDir)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename config: %w", err)
	}
	return nil
}

// Load reads config.json from stateDir.
func Load(stateDir string) (*Config, error) {
	if stateDir == "" {
		stateDir = DefaultStateDir
	}
	data, err := os.ReadFile(Path(stateDir))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg := new(Config)
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.StateDir == "" {
		cfg.StateDir = stateDir
	}
	return cfg, nil
}

// EnrollmentProfile represents the relevant SCEP and MDM fields extracted from an Apple .mobileconfig profile.
type EnrollmentProfile struct {
	SCEPURL       string
	SCEPChallenge string
	SCEPKeySize   int
	SCEPSubject   string
	ServerURL     string
	CheckInURL    string
	SignMessage   bool
	Topic         string
}

type mobileConfigRoot struct {
	PayloadType    string                `plist:"PayloadType"`
	PayloadContent []mobileConfigPayload `plist:"PayloadContent"`
}

type mobileConfigPayload struct {
	PayloadType    string         `plist:"PayloadType"`
	PayloadContent map[string]any `plist:"PayloadContent"`
	ServerURL      string         `plist:"ServerURL"`
	CheckInURL     string         `plist:"CheckInURL"`
	SignMessage    bool           `plist:"SignMessage"`
	Topic          string         `plist:"Topic"`
}

// ParseMobileConfig parses an unsigned XML .mobileconfig enrollment profile.
// If the profile is CMS-signed, only the XML plist segment between <?xml and </plist> is extracted.
func ParseMobileConfig(raw []byte) (*EnrollmentProfile, error) {
	xmlBytes := extractXMLPlist(raw)
	if len(xmlBytes) == 0 {
		return nil, errors.New("no XML plist found in mobileconfig")
	}
	var root mobileConfigRoot
	if err := plist.Unmarshal(xmlBytes, &root); err != nil {
		return nil, fmt.Errorf("unmarshal mobileconfig plist: %w", err)
	}
	ep := &EnrollmentProfile{
		SCEPKeySize: 2048,
	}
	for _, p := range root.PayloadContent {
		switch p.PayloadType {
		case "com.apple.security.scep":
			if u, ok := p.PayloadContent["URL"].(string); ok {
				ep.SCEPURL = strings.TrimSpace(u)
			}
			if ch, ok := p.PayloadContent["Challenge"].(string); ok {
				ep.SCEPChallenge = ch
			}
			switch ks := p.PayloadContent["Keysize"].(type) {
			case int64:
				if ks > 0 {
					ep.SCEPKeySize = int(ks)
				}
			case uint64:
				if ks > 0 {
					ep.SCEPKeySize = int(ks)
				}
			case int:
				if ks > 0 {
					ep.SCEPKeySize = ks
				}
			}
		case "com.apple.mdm":
			ep.ServerURL = strings.TrimSpace(p.ServerURL)
			ep.CheckInURL = strings.TrimSpace(p.CheckInURL)
			ep.SignMessage = p.SignMessage
			ep.Topic = strings.TrimSpace(p.Topic)
		}
	}
	if ep.ServerURL == "" {
		return nil, errors.New("mobileconfig missing com.apple.mdm ServerURL")
	}
	return ep, nil
}

// ParseEscrowProfile extracts the FileVault/LUKS escrow certificate DER bytes from an Apple
// configuration profile containing com.apple.security.FDERecoveryKeyEscrow + com.apple.security.pkcs1.
func ParseEscrowProfile(raw []byte) (identifier string, certDER []byte, err error) {
	xmlBytes := extractXMLPlist(raw)
	if len(xmlBytes) == 0 {
		return "", nil, errors.New("no XML plist found in profile")
	}
	var root struct {
		PayloadIdentifier string `plist:"PayloadIdentifier"`
		PayloadContent    []struct {
			PayloadType            string `plist:"PayloadType"`
			PayloadUUID            string `plist:"PayloadUUID"`
			PayloadContent         []byte `plist:"PayloadContent"`
			EncryptCertPayloadUUID string `plist:"EncryptCertPayloadUUID"`
		} `plist:"PayloadContent"`
	}
	if err := plist.Unmarshal(xmlBytes, &root); err != nil {
		return "", nil, fmt.Errorf("unmarshal profile plist: %w", err)
	}
	certsByUUID := make(map[string][]byte)
	var targetUUID string
	for _, p := range root.PayloadContent {
		switch p.PayloadType {
		case "com.apple.security.pkcs1", "com.apple.security.root":
			if p.PayloadUUID != "" && len(p.PayloadContent) > 0 {
				certsByUUID[p.PayloadUUID] = p.PayloadContent
			}
		case "com.apple.security.FDERecoveryKeyEscrow":
			targetUUID = p.EncryptCertPayloadUUID
		}
	}
	if targetUUID == "" {
		return root.PayloadIdentifier, nil, nil
	}
	certDER = certsByUUID[targetUUID]
	if len(certDER) == 0 {
		return root.PayloadIdentifier, nil, fmt.Errorf("escrow profile references missing EncryptCertPayloadUUID %q", targetUUID)
	}
	return root.PayloadIdentifier, certDER, nil
}

func extractXMLPlist(raw []byte) []byte {
	start := bytes.Index(raw, []byte("<?xml"))
	if start < 0 {
		start = bytes.Index(raw, []byte("<plist"))
	}
	end := bytes.Index(raw, []byte("</plist>"))
	if start < 0 || end < 0 || end < start {
		return nil
	}
	return raw[start : end+len("</plist>")]
}
