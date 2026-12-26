package ddm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/convexio/nanomdm-agent/internal/luks"
	"github.com/convexio/nanomdm-agent/internal/mdmclient"
	"github.com/convexio/nanomdm-agent/internal/platform"
	"github.com/convexio/nanomdm-agent/internal/syncthing"
)

const stateFilename = "ddm-state.json"

// TokensResponse matches Apple DDM /tokens JSON returned by KMFDDM.
type TokensResponse struct {
	SyncTokens struct {
		DeclarationsToken string    `json:"DeclarationsToken"`
		Timestamp         time.Time `json:"Timestamp"`
	} `json:"SyncTokens"`
}

// ManifestDeclaration identifies a declaration and its version token.
type ManifestDeclaration struct {
	Identifier  string `json:"Identifier"`
	ServerToken string `json:"ServerToken"`
}

// DeclarationItemsResponse matches Apple DDM /declaration-items JSON returned by KMFDDM.
type DeclarationItemsResponse struct {
	Declarations struct {
		Activations    []ManifestDeclaration `json:"Activations"`
		Assets         []ManifestDeclaration `json:"Assets"`
		Configurations []ManifestDeclaration `json:"Configurations"`
		Management     []ManifestDeclaration `json:"Management"`
	} `json:"Declarations"`
	DeclarationsToken string `json:"DeclarationsToken"`
}

// Declaration is a fetched DDM JSON declaration.
type Declaration struct {
	Identifier  string          `json:"Identifier"`
	Type        string          `json:"Type"`
	Payload     json.RawMessage `json:"Payload"`
	ServerToken string          `json:"ServerToken"`
}

// AppliedRecord tracks a declaration currently applied on the host.
type AppliedRecord struct {
	ManifestType string   `json:"manifest_type"`
	Identifier   string   `json:"identifier"`
	Type         string   `json:"type"`
	ServerToken  string   `json:"server_token"`
	ServiceType  string   `json:"service_type,omitempty"`
	Files        []string `json:"files,omitempty"`
	Active       bool     `json:"active"`
	Valid        string   `json:"valid"`
	Error        string   `json:"error,omitempty"`
}

// State is the persisted local DDM convergence state.
type State struct {
	DeclarationsToken string                   `json:"declarations_token"`
	LastSync          time.Time                `json:"last_sync"`
	Declarations      map[string]Declaration   `json:"declarations"`
	Applied           map[string]AppliedRecord `json:"applied"`
	Properties        map[string]any           `json:"properties,omitempty"`
}

// Engine reconciles KMFDDM declarations over NanoMDM and submits DDM status reports.
type Engine struct {
	UDID         string
	SerialNumber string
	AgentVersion string
	StateDir     string
	Client       *mdmclient.Client
	Collector    *platform.Collector
	Actuator     *platform.Actuator
	Logger       *slog.Logger
}

// LoadState reads persisted DDM state from stateDir.
func LoadState(stateDir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, stateFilename))
	if err != nil {
		if os.IsNotExist(err) {
			return &State{
				Declarations: make(map[string]Declaration),
				Applied:      make(map[string]AppliedRecord),
				Properties:   make(map[string]any),
			}, nil
		}
		return nil, err
	}
	st := new(State)
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	if st.Declarations == nil {
		st.Declarations = make(map[string]Declaration)
	}
	if st.Applied == nil {
		st.Applied = make(map[string]AppliedRecord)
	}
	if st.Properties == nil {
		st.Properties = make(map[string]any)
	}
	return st, nil
}

func saveState(stateDir string, st *State) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dst := filepath.Join(stateDir, stateFilename)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// SyncResult describes what happened during a DDM reconciliation pass.
type SyncResult struct {
	DeclarationsToken string
	Changed           bool
	AppliedCount      int
	RemovedCount      int
	ErrorCount        int
}

// Sync checks KMFDDM tokens, fetches changed declarations, reconciles local state, and posts a StatusReport.
// If frontLoadedTokensJSON is non-empty (from a DeclarativeManagement MDM command), it skips the /tokens check-in.
func (e *Engine) Sync(ctx context.Context, frontLoadedTokensJSON []byte, force bool) (*SyncResult, error) {
	logger := e.Logger
	if logger == nil {
		logger = slog.Default()
	}

	st, err := LoadState(e.StateDir)
	if err != nil {
		return nil, fmt.Errorf("load ddm state: %w", err)
	}

	tokensRaw := frontLoadedTokensJSON
	if len(tokensRaw) == 0 {
		tokensRaw, err = e.Client.DeclarativeManagement(ctx, e.UDID, "tokens", nil)
		if err != nil {
			return nil, fmt.Errorf("ddm tokens: %w", err)
		}
	}
	var tok TokensResponse
	if err := json.Unmarshal(tokensRaw, &tok); err != nil {
		return nil, fmt.Errorf("parse ddm tokens: %w", err)
	}

	res := &SyncResult{
		DeclarationsToken: tok.SyncTokens.DeclarationsToken,
	}

	if !force && tok.SyncTokens.DeclarationsToken == st.DeclarationsToken && !st.LastSync.IsZero() {
		// Declarations unchanged; still run idempotent drift checks for live-service actuators
		// (e.g. Syncthing local GUI drift or first-boot recovery once the user starts Syncthing).
		if healed, errCount := e.reconcileLiveDrift(ctx, st, logger); healed || errCount > 0 {
			res.Changed = healed
			res.ErrorCount = errCount
			st.LastSync = time.Now().UTC()
			if err := saveState(e.StateDir, st); err != nil {
				return nil, fmt.Errorf("save ddm state: %w", err)
			}
			if err := e.SendStatusReport(ctx, st); err != nil {
				return res, fmt.Errorf("send ddm status report: %w", err)
			}
			return res, nil
		}
		logger.Debug("ddm tokens unchanged", "declarations_token", tok.SyncTokens.DeclarationsToken)
		return res, nil
	}

	res.Changed = true

	itemsRaw, err := e.Client.DeclarativeManagement(ctx, e.UDID, "declaration-items", nil)
	if err != nil {
		return nil, fmt.Errorf("ddm declaration-items: %w", err)
	}
	var items DeclarationItemsResponse
	if err := json.Unmarshal(itemsRaw, &items); err != nil {
		return nil, fmt.Errorf("parse ddm declaration-items: %w", err)
	}

	// Build desired index and fetch any new/updated declarations.
	type desiredEntry struct {
		manifestType string
		item         ManifestDeclaration
	}
	desired := make(map[string]desiredEntry)
	addBucket := func(manifestType string, list []ManifestDeclaration) {
		for _, md := range list {
			desired[md.Identifier] = desiredEntry{manifestType: manifestType, item: md}
		}
	}
	addBucket("activation", items.Declarations.Activations)
	addBucket("asset", items.Declarations.Assets)
	addBucket("configuration", items.Declarations.Configurations)
	addBucket("management", items.Declarations.Management)

	fetched := make(map[string]Declaration, len(desired))
	for id, entry := range desired {
		if existing, ok := st.Declarations[id]; ok && existing.ServerToken == entry.item.ServerToken {
			fetched[id] = existing
			continue
		}
		endpoint := fmt.Sprintf("declaration/%s/%s", entry.manifestType, id)
		raw, err := e.Client.DeclarativeManagement(ctx, e.UDID, endpoint, nil)
		if err != nil {
			return nil, fmt.Errorf("fetch %s: %w", endpoint, err)
		}
		var decl Declaration
		if err := json.Unmarshal(raw, &decl); err != nil {
			return nil, fmt.Errorf("parse %s: %w", endpoint, err)
		}
		fetched[id] = decl
	}

	// Remove previously applied declarations that are no longer assigned.
	for id, prev := range st.Applied {
		if _, stillDesired := desired[id]; !stillDesired {
			if len(prev.Files) > 0 && e.Actuator != nil {
				if err := e.Actuator.RemoveFiles(ctx, prev.ServiceType, prev.Files); err != nil {
					logger.Warn("failed to remove unassigned declaration artifacts", "id", id, "err", err)
				}
			}
			delete(st.Applied, id)
			res.RemovedCount++
		}
	}

	// 1. Evaluate management declarations (e.g. KMFDDM shard properties, org-info).
	props := make(map[string]any)
	newApplied := make(map[string]AppliedRecord, len(desired))
	for _, md := range items.Declarations.Management {
		decl := fetched[md.Identifier]
		rec := AppliedRecord{
			ManifestType: "management",
			Identifier:   decl.Identifier,
			Type:         decl.Type,
			ServerToken:  decl.ServerToken,
			Active:       true,
			Valid:        "valid",
		}
		if decl.Type == "com.apple.management.properties" {
			var p map[string]any
			if err := json.Unmarshal(decl.Payload, &p); err != nil {
				rec.Active = false
				rec.Valid = "invalid"
				rec.Error = err.Error()
			} else {
				for k, v := range p {
					props[k] = v
				}
			}
		}
		newApplied[decl.Identifier] = rec
	}

	// 2. Evaluate activations to find which configurations are active.
	activeConfigs := make(map[string]bool)
	for _, md := range items.Declarations.Activations {
		decl := fetched[md.Identifier]
		rec := AppliedRecord{
			ManifestType: "activation",
			Identifier:   decl.Identifier,
			Type:         decl.Type,
			ServerToken:  decl.ServerToken,
			Active:       true,
			Valid:        "valid",
		}
		var payload struct {
			StandardConfigurations []string `json:"StandardConfigurations"`
			Predicate              string   `json:"Predicate"`
		}
		if err := json.Unmarshal(decl.Payload, &payload); err != nil {
			rec.Active = false
			rec.Valid = "invalid"
			rec.Error = err.Error()
		} else {
			matched, err := evalPredicate(payload.Predicate, props)
			if err != nil {
				rec.Active = false
				rec.Valid = "invalid"
				rec.Error = err.Error()
			} else {
				rec.Active = matched
				if matched {
					for _, cfgID := range payload.StandardConfigurations {
						activeConfigs[cfgID] = true
					}
				}
			}
		}
		newApplied[decl.Identifier] = rec
	}
	// If no activations were assigned at all, treat assigned configurations as active for simpler PoC setups.
	noActivations := len(items.Declarations.Activations) == 0

	// 3. Index assets.
	assets := make(map[string]Declaration, len(items.Declarations.Assets))
	for _, md := range items.Declarations.Assets {
		decl := fetched[md.Identifier]
		assets[md.Identifier] = decl
		newApplied[decl.Identifier] = AppliedRecord{
			ManifestType: "asset",
			Identifier:   decl.Identifier,
			Type:         decl.Type,
			ServerToken:  decl.ServerToken,
			Active:       true,
			Valid:        "valid",
		}
	}

	// 4. Reconcile configurations.
	for _, md := range items.Declarations.Configurations {
		decl := fetched[md.Identifier]
		shouldBeActive := noActivations || activeConfigs[md.Identifier]
		prev, hadPrev := st.Applied[md.Identifier]

		if !shouldBeActive {
			if hadPrev && len(prev.Files) > 0 && e.Actuator != nil {
				_ = e.Actuator.RemoveFiles(ctx, prev.ServiceType, prev.Files)
			}
			newApplied[decl.Identifier] = AppliedRecord{
				ManifestType: "configuration",
				Identifier:   decl.Identifier,
				Type:         decl.Type,
				ServerToken:  decl.ServerToken,
				Active:       false,
				Valid:        "valid",
			}
			continue
		}

		if hadPrev && prev.ServerToken == decl.ServerToken && prev.Active && prev.Valid == "valid" {
			newApplied[decl.Identifier] = prev
			res.AppliedCount++
			continue
		}

		// Clean old files if updating an existing declaration.
		if hadPrev && len(prev.Files) > 0 && e.Actuator != nil {
			_ = e.Actuator.RemoveFiles(ctx, prev.ServiceType, prev.Files)
		}

		rec := e.applyConfiguration(ctx, decl, assets)
		newApplied[decl.Identifier] = rec
		if rec.Valid == "valid" && rec.Active {
			res.AppliedCount++
		} else {
			res.ErrorCount++
		}
	}

	st.DeclarationsToken = items.DeclarationsToken
	if st.DeclarationsToken == "" {
		st.DeclarationsToken = tok.SyncTokens.DeclarationsToken
	}
	st.LastSync = time.Now().UTC()
	st.Declarations = fetched
	st.Applied = newApplied
	st.Properties = props

	if err := saveState(e.StateDir, st); err != nil {
		return nil, fmt.Errorf("save ddm state: %w", err)
	}

	if err := e.SendStatusReport(ctx, st); err != nil {
		return res, fmt.Errorf("send ddm status report: %w", err)
	}
	return res, nil
}

func (e *Engine) applyConfiguration(ctx context.Context, decl Declaration, assets map[string]Declaration) AppliedRecord {
	rec := AppliedRecord{
		ManifestType: "configuration",
		Identifier:   decl.Identifier,
		Type:         decl.Type,
		ServerToken:  decl.ServerToken,
		Active:       true,
		Valid:        "valid",
	}

	switch decl.Type {
	case "com.apple.configuration.management.status-subscriptions":
		// Recognized natively; status report is emitted on every sync.
		return rec

	case "com.apple.configuration.security.certificate":
		var payload struct {
			CredentialAssetReference string `json:"CredentialAssetReference"`
			PEM                      string `json:"PEM"`
		}
		if err := json.Unmarshal(decl.Payload, &payload); err != nil {
			return invalidRecord(rec, err)
		}
		var certBytes []byte
		switch {
		case payload.PEM != "":
			certBytes = []byte(payload.PEM)
		case payload.CredentialAssetReference != "":
			asset, ok := assets[payload.CredentialAssetReference]
			if !ok {
				return invalidRecord(rec, fmt.Errorf("missing asset %q", payload.CredentialAssetReference))
			}
			var err error
			certBytes, _, err = e.resolveDataAsset(ctx, asset)
			if err != nil {
				return invalidRecord(rec, err)
			}
		default:
			return invalidRecord(rec, errors.New("certificate configuration missing CredentialAssetReference or PEM"))
		}
		files, err := e.Actuator.ApplyCertificate(ctx, decl.Identifier, certBytes)
		if err != nil {
			return invalidRecord(rec, err)
		}
		rec.ServiceType = "certificate"
		rec.Files = files
		return rec

	case "com.apple.configuration.services.configuration-files":
		var payload struct {
			ServiceType        string `json:"ServiceType"`
			DataAssetReference string `json:"DataAssetReference"`
		}
		if err := json.Unmarshal(decl.Payload, &payload); err != nil {
			return invalidRecord(rec, err)
		}
		if payload.ServiceType == "" || payload.DataAssetReference == "" {
			return invalidRecord(rec, errors.New("services.configuration-files requires ServiceType and DataAssetReference"))
		}
		asset, ok := assets[payload.DataAssetReference]
		if !ok {
			return invalidRecord(rec, fmt.Errorf("missing data asset %q", payload.DataAssetReference))
		}
		data, contentType, err := e.resolveDataAsset(ctx, asset)
		if err != nil {
			return invalidRecord(rec, err)
		}
		files, err := e.Actuator.ApplyServiceConfig(ctx, decl.Identifier, payload.ServiceType, data, contentType)
		if err != nil {
			return invalidRecord(rec, err)
		}
		rec.ServiceType = payload.ServiceType
		rec.Files = files
		return rec

	case "com.apple.configuration.x-linux.file":
		var payload struct {
			Path          string `json:"Path"`
			Content       string `json:"Content"`
			ContentBase64 string `json:"ContentBase64"`
			Mode          string `json:"Mode"`
		}
		if err := json.Unmarshal(decl.Payload, &payload); err != nil {
			return invalidRecord(rec, err)
		}
		if payload.Path == "" {
			return invalidRecord(rec, errors.New("x-linux.file requires Path"))
		}
		var data []byte
		if payload.ContentBase64 != "" {
			var err error
			data, err = base64.StdEncoding.DecodeString(payload.ContentBase64)
			if err != nil {
				return invalidRecord(rec, fmt.Errorf("decode ContentBase64: %w", err))
			}
		} else {
			data = []byte(payload.Content)
		}
		perm := os.FileMode(0o644)
		if payload.Mode != "" {
			if parsed, err := strconv.ParseUint(payload.Mode, 8, 32); err == nil {
				perm = os.FileMode(parsed)
			}
		}
		files, err := e.Actuator.ApplyManagedFile(ctx, payload.Path, data, perm)
		if err != nil {
			return invalidRecord(rec, err)
		}
		rec.ServiceType = "managed-file"
		rec.Files = files
		return rec

	case "com.apple.configuration.x-linux.syncthing":
		var spec syncthing.Spec
		if err := json.Unmarshal(decl.Payload, &spec); err != nil {
			return invalidRecord(rec, fmt.Errorf("parse syncthing spec: %w", err))
		}
		rec.ServiceType = "syncthing"
		res, err := syncthing.Reconcile(ctx, spec, nil)
		if err != nil {
			// Declaration is syntactically valid; mark temporarily inactive so it retries on next tick
			// (e.g. if the user's Syncthing service has not started yet).
			rec.Active = false
			rec.Valid = "valid"
			rec.Error = err.Error()
			return rec
		}
		if res.Changed && e.Logger != nil {
			e.Logger.Info("reconciled syncthing configuration", "id", decl.Identifier, "changes", res.Changes)
		}
		return rec

	default:
		return invalidRecord(rec, fmt.Errorf("unsupported configuration type %q on Linux", decl.Type))
	}
}

func (e *Engine) reconcileLiveDrift(ctx context.Context, st *State, logger *slog.Logger) (stateChanged bool, errCount int) {
	for id, decl := range st.Declarations {
		if decl.Type != "com.apple.configuration.x-linux.syncthing" {
			continue
		}
		prev, ok := st.Applied[id]
		if !ok || (prev.Valid == "invalid") {
			continue
		}
		var spec syncthing.Spec
		if err := json.Unmarshal(decl.Payload, &spec); err != nil {
			continue
		}
		res, err := syncthing.Reconcile(ctx, spec, nil)
		if err != nil {
			errCount++
			if prev.Active || prev.Error != err.Error() {
				prev.Active = false
				prev.Error = err.Error()
				st.Applied[id] = prev
				stateChanged = true
			}
			continue
		}
		if res.Changed {
			logger.Info("healed syncthing configuration drift", "id", id, "changes", res.Changes)
			stateChanged = true
		}
		if !prev.Active || prev.Error != "" {
			prev.Active = true
			prev.Error = ""
			st.Applied[id] = prev
			stateChanged = true
		}
	}
	return stateChanged, errCount
}

func (e *Engine) resolveDataAsset(ctx context.Context, asset Declaration) ([]byte, string, error) {
	var payload struct {
		Reference struct {
			DataURL     string `json:"DataURL"`
			ContentType string `json:"ContentType"`
			HashSHA256  string `json:"Hash-SHA-256"`
		} `json:"Reference"`
		Authentication struct {
			Type string `json:"Type"`
		} `json:"Authentication"`
		// Allow inline PEM/base64 for self-contained PoC assets.
		DataBase64 string `json:"DataBase64"`
	}
	if err := json.Unmarshal(asset.Payload, &payload); err != nil {
		return nil, "", fmt.Errorf("parse asset %s: %w", asset.Identifier, err)
	}
	if payload.DataBase64 != "" {
		b, err := base64.StdEncoding.DecodeString(payload.DataBase64)
		return b, payload.Reference.ContentType, err
	}
	if payload.Reference.DataURL == "" {
		return nil, "", fmt.Errorf("asset %s missing Reference.DataURL", asset.Identifier)
	}
	data, err := e.Client.FetchAuthenticated(ctx, payload.Reference.DataURL, payload.Reference.HashSHA256)
	if err != nil {
		return nil, "", err
	}
	return data, payload.Reference.ContentType, nil
}

// SendStatusReport builds and submits a KMFDDM-compatible DDM StatusReport.
func (e *Engine) SendStatusReport(ctx context.Context, st *State) error {
	snap := e.Collector.Collect(ctx)

	type declStatusItem struct {
		Identifier  string           `json:"identifier"`
		ServerToken string           `json:"server-token"`
		Active      bool             `json:"active"`
		Valid       string           `json:"valid"`
		Reasons     []map[string]any `json:"reasons,omitempty"`
	}

	activations := []declStatusItem{}
	assets := []declStatusItem{}
	configurations := []declStatusItem{}
	management := []declStatusItem{}

	for _, rec := range st.Applied {
		item := declStatusItem{
			Identifier:  rec.Identifier,
			ServerToken: rec.ServerToken,
			Active:      rec.Active,
			Valid:       rec.Valid,
		}
		if rec.Error != "" {
			item.Reasons = []map[string]any{
				{
					"code":        "Error.LinuxAgentApplyFailed",
					"description": rec.Error,
				},
			}
		}
		switch rec.ManifestType {
		case "activation":
			activations = append(activations, item)
		case "asset":
			assets = append(assets, item)
		case "configuration":
			configurations = append(configurations, item)
		case "management":
			management = append(management, item)
		}
	}

	linuxTelemetry := map[string]any{
		"luks-enabled":     snap.Security.LUKSEnabled,
		"luks-escrowed":    false,
		"selinux-mode":     snap.Security.SELinuxMode,
		"apparmor-enabled": snap.Security.AppArmorEnabled,
		"lsm":              snap.Security.LSM,
		"secure-boot":      snap.Security.SecureBoot,
		"firewall-active":  snap.Security.FirewallActive,
		"firewalld-active": snap.Security.FirewalldActive,
		"fips-mode":        snap.Security.FIPSMode,
		"kernel":           snap.Kernel,
		"package-count":    snap.PackageCount,
		"rpm-count":        snap.RPMCount,
		"agent-version":    e.AgentVersion,
	}
	if snap.Security.FirewallBackend != "" {
		linuxTelemetry["firewall-backend"] = snap.Security.FirewallBackend
	}
	if snap.OSID != "" {
		linuxTelemetry["os-id"] = snap.OSID
	}
	if snap.PlatformID != "" {
		linuxTelemetry["platform-id"] = snap.PlatformID
	}
	if snap.DesktopVariant != "" {
		linuxTelemetry["desktop-variant"] = snap.DesktopVariant
	}
	if snap.Security.CryptoPolicy != "" {
		linuxTelemetry["crypto-policy"] = snap.Security.CryptoPolicy
	}
	if e.StateDir != "" {
		if cmsDER, meta, err := luks.LoadEscrow(e.StateDir); err == nil && len(cmsDER) > 0 {
			linuxTelemetry["luks-escrowed"] = true
			if meta != nil {
				linuxTelemetry["luks-escrow-cert-sha256"] = meta.EscrowCertSHA256
				linuxTelemetry["luks-device"] = meta.Device
				linuxTelemetry["luks-keyslot"] = meta.Keyslot
				if len(meta.Devices) > 0 {
					linuxTelemetry["luks-device-count"] = len(meta.Devices)
				}
				linuxTelemetry["luks-escrowed-at"] = meta.EscrowedAt.Format(time.RFC3339)
			}
		}
	}
	if snap.Security.BootcImage != "" {
		linuxTelemetry["bootc-image"] = snap.Security.BootcImage
	}
	for _, decl := range st.Declarations {
		if decl.Type != "com.apple.configuration.x-linux.syncthing" {
			continue
		}
		var spec syncthing.Spec
		if err := json.Unmarshal(decl.Payload, &spec); err == nil {
			if stStatus, _ := syncthing.CollectStatus(ctx, spec, nil); stStatus != nil {
				linuxTelemetry["syncthing-running"] = stStatus.Running
				if stStatus.DeviceID != "" {
					linuxTelemetry["syncthing-device-id"] = stStatus.DeviceID
				}
				if stStatus.Version != "" {
					linuxTelemetry["syncthing-version"] = stStatus.Version
				}
				linuxTelemetry["syncthing-connected-peers"] = stStatus.ConnectedPeers
				linuxTelemetry["syncthing-folder-count"] = stStatus.FolderCount
				linuxTelemetry["syncthing-folder-errors"] = stStatus.FolderErrors
			}
			break
		}
	}

	deviceItems := map[string]any{
		"identifier": map[string]any{
			"udid":          e.UDID,
			"serial-number": e.SerialNumber,
		},
		"model": map[string]any{
			"family":         snap.ModelFamily,
			"marketing-name": snap.ModelName,
		},
		"operating-system": map[string]any{
			"family":         snap.OSFamily,
			"marketing-name": snap.OSMarketingName,
			"version":        snap.OSVersion,
			"build-version":  snap.BuildVersion,
		},
		// Custom subtree under StatusItems.device.* is automatically extracted
		// into KMFDDM's status_values table with zero server patches.
		"x-linux": linuxTelemetry,
	}

	report := map[string]any{
		"FullReport": true,
		"Errors":     []any{},
		"StatusItems": map[string]any{
			"device": deviceItems,
			"management": map[string]any{
				"client-capabilities": map[string]any{
					"supported-versions": []string{"1.0.0"},
					"supported-features": map[string]any{},
					"supported-payloads": map[string]any{
						"declarations": map[string]any{
							"activations": []string{"com.apple.activation.simple"},
							"assets": []string{
								"com.apple.asset.data",
								"com.apple.asset.credential.certificate",
							},
							"configurations": []string{
								"com.apple.configuration.management.status-subscriptions",
								"com.apple.configuration.security.certificate",
								"com.apple.configuration.services.configuration-files",
								"com.apple.configuration.x-linux.file",
								"com.apple.configuration.x-linux.syncthing",
							},
							"management": []string{
								"com.apple.management.organization-info",
								"com.apple.management.properties",
							},
						},
						"status-items": []string{
							"device.identifier.serial-number",
							"device.identifier.udid",
							"device.model.family",
							"device.model.marketing-name",
							"device.operating-system.build-version",
							"device.operating-system.family",
							"device.operating-system.marketing-name",
							"device.operating-system.version",
							"management.client-capabilities",
							"management.declarations",
						},
					},
				},
				"declarations": map[string]any{
					"activations":    activations,
					"assets":         assets,
					"configurations": configurations,
					"management":     management,
				},
			},
		},
	}

	raw, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshal status report: %w", err)
	}
	_, err = e.Client.DeclarativeManagement(ctx, e.UDID, "status", raw)
	return err
}

func invalidRecord(rec AppliedRecord, err error) AppliedRecord {
	rec.Active = false
	rec.Valid = "invalid"
	rec.Error = err.Error()
	return rec
}

// evalPredicate evaluates a minimal subset of Apple activation predicates used with KMFDDM (including @property(shard)).
func evalPredicate(predicate string, props map[string]any) (bool, error) {
	p := strings.TrimSpace(predicate)
	if p == "" || strings.EqualFold(p, "TRUEPREDICATE") {
		return true, nil
	}
	if strings.EqualFold(p, "FALSEPREDICATE") {
		return false, nil
	}
	// Support `@property(key) <op> <number>` (e.g. `@property(shard) < 50`).
	if strings.HasPrefix(p, "@property(") {
		end := strings.IndexByte(p, ')')
		if end < 0 {
			return false, fmt.Errorf("malformed predicate %q", p)
		}
		key := strings.TrimSpace(p[len("@property("):end])
		rest := strings.TrimSpace(p[end+1:])
		fields := strings.Fields(rest)
		if len(fields) != 2 {
			return false, fmt.Errorf("unsupported predicate expression %q", p)
		}
		op, rhsStr := fields[0], fields[1]
		rhs, err := strconv.ParseFloat(rhsStr, 64)
		if err != nil {
			return false, fmt.Errorf("non-numeric predicate rhs %q", rhsStr)
		}
		rawVal, ok := props[key]
		if !ok {
			return false, nil
		}
		lhs, ok := toFloat64(rawVal)
		if !ok {
			return false, fmt.Errorf("property %q is not numeric", key)
		}
		switch op {
		case "<":
			return lhs < rhs, nil
		case "<=":
			return lhs <= rhs, nil
		case ">":
			return lhs > rhs, nil
		case ">=":
			return lhs >= rhs, nil
		case "==", "=":
			return lhs == rhs, nil
		case "!=":
			return lhs != rhs, nil
		default:
			return false, fmt.Errorf("unsupported predicate operator %q", op)
		}
	}
	return false, fmt.Errorf("unsupported predicate %q", p)
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}
