package platform

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"afar-unnamed-tripping-matchbook-speech-finer.hf40.de/convexio/nanomdm-agent/internal/mdmclient"
)

// CommandHandler dispatches imperative Apple MDM commands to Linux host collectors/actuators.
type CommandHandler struct {
	UDID             string
	SerialNumber     string
	IdentityCert     *x509.Certificate
	Collector        *Collector
	Actuator         *Actuator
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
		base["SecurityInfo"] = map[string]any{
			"FDE_Enabled":                      snap.Security.LUKSEnabled,
			"SystemIntegrityProtectionEnabled": snap.Security.SELinuxMode == "enforcing" && snap.Security.SecureBoot,
			"FirewallSettings": map[string]any{
				"FirewallEnabled": snap.Security.FirewalldActive,
			},
			"LinuxSELinuxMode": snap.Security.SELinuxMode,
			"LinuxSecureBoot":  snap.Security.SecureBoot,
		}
		return base

	case "InstalledApplicationList":
		base["InstalledApplicationList"] = h.Collector.InstalledApplications(ctx)
		return base

	case "CertificateList":
		base["CertificateList"] = h.collectCertificates()
		return base

	case "ProfileList":
		base["ProfileList"] = []any{}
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
		anchorsDir := filepath.Join(h.Actuator.ManagedRoot, "etc/pki/ca-trust/source/anchors")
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
