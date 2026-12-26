package platform

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"afar-unnamed-tripping-matchbook-speech-finer.hf40.de/convexio/nanomdm-agent/internal/config"
	"afar-unnamed-tripping-matchbook-speech-finer.hf40.de/convexio/nanomdm-agent/internal/luks"
	"afar-unnamed-tripping-matchbook-speech-finer.hf40.de/convexio/nanomdm-agent/internal/mdmclient"
)

const profilesFilename = "profiles.json"

type installedProfile struct {
	PayloadIdentifier string `json:"payload_identifier"`
	HasEscrowCert     bool   `json:"has_escrow_cert,omitempty"`
}

// CommandHandler dispatches imperative Apple MDM commands to Linux host collectors/actuators.
type CommandHandler struct {
	UDID             string
	SerialNumber     string
	StateDir         string
	LUKSDevice       string
	LUKSMapper       string
	IdentityCert     *x509.Certificate
	Collector        *Collector
	Actuator         *Actuator
	LUKSRunner       luks.Runner
	AllowDestructive bool
	OnDDMSync        func(ctx context.Context, tokensJSON []byte) error
}

// Handle executes a single MDM command envelope and returns the XML-plist-serializable response map.
func (h *CommandHandler) Handle(ctx context.Context, cmd *mdmclient.CommandEnvelope) map[string]any {
	base := map[string]any{
		"UDID":        h.UDID,
		"CommandUUID": cmd.CommandUUID,
		"Status":      "Acknowledged",
	}

	switch cmd.RequestType() {
	case "DeviceInformation":
		snap := h.Collector.Collect(ctx)
		all := map[string]any{
			"UDID":                    h.UDID,
			"DeviceName":              snap.Hostname,
			"HostName":                snap.Hostname,
			"LocalHostName":           snap.Hostname,
			"OSVersion":               snap.OSVersion,
			"BuildVersion":            snap.BuildVersion,
			"ModelName":               snap.ModelName,
			"Model":                   snap.ModelFamily,
			"ProductName":             snap.ProductName,
			"SerialNumber":            h.SerialNumber,
			"DeviceCapacity":          snap.TotalCapacityGB,
			"AvailableDeviceCapacity": snap.AvailableCapacityGB,
		}
		if queries, ok := cmd.Command["Queries"].([]any); ok && len(queries) > 0 {
			filtered := make(map[string]any, len(queries))
			for _, q := range queries {
				if key, ok := q.(string); ok {
					if val, exists := all[key]; exists {
						filtered[key] = val
					}
				}
			}
			base["QueryResponses"] = filtered
		} else {
			base["QueryResponses"] = all
		}
		return base

	case "SecurityInfo":
		snap := h.Collector.Collect(ctx)
		sec := map[string]any{
			"FDE_Enabled":                      snap.Security.LUKSEnabled,
			"FDE_HasPersonalRecoveryKey":       false,
			"SystemIntegrityProtectionEnabled": (snap.Security.SELinuxMode == "enforcing" || snap.Security.AppArmorEnabled) && snap.Security.SecureBoot,
			"FirewallSettings": map[string]any{
				"FirewallEnabled": snap.Security.FirewallActive,
			},
			"LinuxSELinuxMode":     snap.Security.SELinuxMode,
			"LinuxAppArmorEnabled": snap.Security.AppArmorEnabled,
			"LinuxLSM":             snap.Security.LSM,
			"LinuxSecureBoot":      snap.Security.SecureBoot,
			"LinuxFIPSMode":        snap.Security.FIPSMode,
		}
		if snap.Security.FirewallBackend != "" {
			sec["LinuxFirewallBackend"] = snap.Security.FirewallBackend
		}
		if snap.Security.CryptoPolicy != "" {
			sec["LinuxCryptoPolicy"] = snap.Security.CryptoPolicy
		}
		if h.StateDir != "" {
			if cmsDER, meta, err := luks.LoadEscrow(h.StateDir); err == nil && len(cmsDER) > 0 {
				sec["FDE_Enabled"] = true
				sec["FDE_HasPersonalRecoveryKey"] = true
				// Matches Apple's FileVault CMS PRK field read by enno/ops/mdm filevault.py.
				sec["FDE_PersonalRecoveryKeyCMS"] = cmsDER
				if meta != nil {
					sec["LinuxLUKSDevice"] = meta.Device
					sec["LinuxLUKSKeyslot"] = meta.Keyslot
				}
			}
		}
		base["SecurityInfo"] = sec
		return base

	case "InstallProfile":
		payloadData, _ := cmd.Command["Payload"].([]byte)
		if len(payloadData) == 0 {
			return errorReport(h.UDID, cmd.CommandUUID, 400, "InstallProfile missing Payload data")
		}
		ident, certDER, err := config.ParseEscrowProfile(payloadData)
		if err != nil {
			return errorReport(h.UDID, cmd.CommandUUID, 400, fmt.Sprintf("parse InstallProfile: %v", err))
		}
		hasEscrow := false
		if len(certDER) > 0 && h.StateDir != "" {
			cert, err := luks.ParseCertificate(certDER)
			if err != nil {
				return errorReport(h.UDID, cmd.CommandUUID, 400, fmt.Sprintf("parse FDERecoveryKeyEscrow cert: %v", err))
			}
			if err := luks.SaveEscrowCert(h.StateDir, cert); err != nil {
				return errorReport(h.UDID, cmd.CommandUUID, 500, fmt.Sprintf("save escrow cert: %v", err))
			}
			hasEscrow = true
		}
		if ident != "" && h.StateDir != "" {
			_ = h.recordInstalledProfile(installedProfile{
				PayloadIdentifier: ident,
				HasEscrowCert:     hasEscrow,
			})
		}
		return base

	case "RotateFileVaultKey":
		if h.StateDir == "" {
			return errorReport(h.UDID, cmd.CommandUUID, 500, "RotateFileVaultKey requires agent state directory")
		}
		var escrowCert *x509.Certificate
		if certDER, ok := cmd.Command["ReplyEncryptionCertificate"].([]byte); ok && len(certDER) > 0 {
			cert, err := luks.ParseCertificate(certDER)
			if err != nil {
				return errorReport(h.UDID, cmd.CommandUUID, 400, fmt.Sprintf("parse ReplyEncryptionCertificate: %v", err))
			}
			escrowCert = cert
			_ = luks.SaveEscrowCert(h.StateDir, cert)
		} else {
			cert, err := luks.LoadEscrowCert(h.StateDir)
			if err != nil {
				return errorReport(h.UDID, cmd.CommandUUID, 400, "RotateFileVaultKey missing ReplyEncryptionCertificate and no saved escrow cert")
			}
			escrowCert = cert
		}
		var unlockKey []byte
		if fvUnlock, ok := cmd.Command["FileVaultUnlock"].(map[string]any); ok {
			if pw, ok := fvUnlock["Password"].(string); ok && pw != "" {
				unlockKey = []byte(pw)
			}
		}
		cmsDER, _, err := luks.EnrollOrRotate(ctx, luks.EnrollOptions{
			StateDir:   h.StateDir,
			Device:     h.LUKSDevice,
			MapperName: h.LUKSMapper,
			EscrowCert: escrowCert,
			UnlockKey:  unlockKey,
			Runner:     h.LUKSRunner,
		})
		if err != nil {
			return errorReport(h.UDID, cmd.CommandUUID, 500, fmt.Sprintf("rotate LUKS2 recovery key: %v", err))
		}
		// Matches Apple's RotateFileVaultKey response extracted by enno/ops/mdm filevault.py.
		base["RotateResult"] = map[string]any{
			"EncryptedNewRecoveryKey": cmsDER,
		}
		return base

	case "InstalledApplicationList":
		base["InstalledApplicationList"] = h.Collector.InstalledApplications(ctx)
		return base

	case "CertificateList":
		base["CertificateList"] = h.collectCertificates()
		return base

	case "ProfileList":
		base["ProfileList"] = h.listInstalledProfiles()
		return base

	case "DeclarativeManagement":
		var tokensJSON []byte
		if raw, ok := cmd.Command["Data"].([]byte); ok {
			tokensJSON = raw
		}
		if h.OnDDMSync != nil {
			if err := h.OnDDMSync(ctx, tokensJSON); err != nil {
				return errorReport(h.UDID, cmd.CommandUUID, 500, fmt.Sprintf("declarative management sync failed: %v", err))
			}
		}
		return base

	case "DeviceLock":
		if !h.AllowDestructive {
			return errorReport(h.UDID, cmd.CommandUUID, 403, "DeviceLock disabled (set allow_destructive=true to enable)")
		}
		if _, err := h.Collector.Runner.Run(ctx, "loginctl", "lock-sessions"); err != nil {
			return errorReport(h.UDID, cmd.CommandUUID, 500, fmt.Sprintf("lock sessions: %v", err))
		}
		return base

	case "RestartDevice":
		if !h.AllowDestructive {
			return errorReport(h.UDID, cmd.CommandUUID, 403, "RestartDevice disabled (set allow_destructive=true to enable)")
		}
		if _, err := h.Collector.Runner.Run(ctx, "systemctl", "reboot"); err != nil {
			return errorReport(h.UDID, cmd.CommandUUID, 500, fmt.Sprintf("reboot: %v", err))
		}
		return base

	case "ShutDownDevice":
		if !h.AllowDestructive {
			return errorReport(h.UDID, cmd.CommandUUID, 403, "ShutDownDevice disabled (set allow_destructive=true to enable)")
		}
		if _, err := h.Collector.Runner.Run(ctx, "systemctl", "poweroff"); err != nil {
			return errorReport(h.UDID, cmd.CommandUUID, 500, fmt.Sprintf("poweroff: %v", err))
		}
		return base

	case "EraseDevice":
		return errorReport(h.UDID, cmd.CommandUUID, 501, "EraseDevice LUKS crypto-shred is intentionally unimplemented in PoC")

	default:
		return errorReport(h.UDID, cmd.CommandUUID, 400, fmt.Sprintf("unsupported RequestType %q on Linux agent", cmd.RequestType()))
	}
}

func (h *CommandHandler) recordInstalledProfile(p installedProfile) error {
	path := filepath.Join(h.StateDir, profilesFilename)
	var list []installedProfile
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &list)
	}
	updated := false
	for i := range list {
		if list[i].PayloadIdentifier == p.PayloadIdentifier {
			list[i] = p
			updated = true
			break
		}
	}
	if !updated {
		list = append(list, p)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func (h *CommandHandler) listInstalledProfiles() []map[string]any {
	if h.StateDir == "" {
		return []map[string]any{}
	}
	raw, err := os.ReadFile(filepath.Join(h.StateDir, profilesFilename))
	if err != nil {
		return []map[string]any{}
	}
	var list []installedProfile
	if err := json.Unmarshal(raw, &list); err != nil {
		return []map[string]any{}
	}
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {
		out = append(out, map[string]any{
			"PayloadIdentifier": p.PayloadIdentifier,
		})
	}
	return out
}

func (h *CommandHandler) collectCertificates() []map[string]any {
	var list []map[string]any
	if h.IdentityCert != nil {
		list = append(list, map[string]any{
			"CommonName": h.IdentityCert.Subject.CommonName,
			"Data":       h.IdentityCert.Raw,
			"IsIdentity": true,
		})
	}
	if h.Actuator != nil {
		anchorsDir := h.Actuator.CATrustAnchorsDir()
		entries, _ := os.ReadDir(anchorsDir)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(anchorsDir, e.Name()))
			if err != nil {
				continue
			}
			block, _ := pem.Decode(raw)
			if block == nil {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			list = append(list, map[string]any{
				"CommonName": cert.Subject.CommonName,
				"Data":       cert.Raw,
				"IsIdentity": false,
			})
		}
	}
	return list
}

func errorReport(udid, commandUUID string, code int, msg string) map[string]any {
	return map[string]any{
		"UDID":        udid,
		"CommandUUID": commandUUID,
		"Status":      "Error",
		"ErrorChain": []mdmclient.ErrorChainItem{
			{
				ErrorCode:            code,
				ErrorDomain:          "com.convexio.nanomdm-agent",
				LocalizedDescription: msg,
				USEnglishDescription: msg,
			},
		},
	}
}
