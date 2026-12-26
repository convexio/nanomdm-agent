package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/convexio/nanomdm-agent/internal/config"
	"github.com/convexio/nanomdm-agent/internal/ddm"
	"github.com/convexio/nanomdm-agent/internal/desktop"
	"github.com/convexio/nanomdm-agent/internal/identity"
	"github.com/convexio/nanomdm-agent/internal/luks"
	"github.com/convexio/nanomdm-agent/internal/mdmclient"
	"github.com/convexio/nanomdm-agent/internal/platform"
	"github.com/google/uuid"
)

var (
	version = "0.1.0-dev"
	commit  = "dev"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var err error
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Printf("%s (%s)\n", version, commit)
		return 0
	case "help", "--help", "-h":
		printUsage()
		return 0
	case "enroll":
		err = cmdEnroll(ctx, logger, args[1:])
	case "enroll-gui":
		err = cmdEnrollGUI(ctx, args[1:])
	case "sync":
		err = cmdSync(ctx, logger, args[1:])
	case "daemon":
		err = cmdDaemon(ctx, logger, args[1:])
	case "status":
		err = cmdStatus(ctx, args[1:])
	case "renew":
		err = cmdRenew(ctx, logger, args[1:])
	case "luks-escrow":
		err = cmdLUKSEscrow(ctx, logger, args[1:])
	case "unenroll":
		err = cmdUnenroll(ctx, logger, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		printUsage()
		return 2
	}

	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, desktop.ErrCancelled) {
			return 130
		}
		logger.Error("command failed", "cmd", args[0], "err", err)
		return 1
	}
	return 0
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `nanomdm-agent — Linux MDM & DDM client for NanoMDM + KMFDDM

Usage:
  nanomdm-agent <command> [flags]

Commands:
  enroll       Enroll host via SCEP and send Authenticate + TokenUpdate to NanoMDM
  enroll-gui   Review a .mobileconfig in a desktop dialog and enroll via run0/pkexec
  sync         Drain queued MDM commands and reconcile KMFDDM declarations once
  daemon       Run periodic sync loop until SIGINT/SIGTERM
  status       Print enrollment, certificate, DDM convergence, and posture status
  renew        Renew SCEP identity certificate and re-associate with NanoMDM
  luks-escrow  Enroll or rotate a LUKS2 recovery keyslot and CMS-encrypt it for MDM escrow
  unenroll     Send CheckOut check-in to NanoMDM
  version      Print version and commit`)
}

func cmdEnroll(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	stateDir := fs.String("state-dir", config.DefaultStateDir, "agent state directory")
	profilePath := fs.String("profile", "", "path to Apple enroll.mobileconfig profile (or '-' for stdin)")
	serverURL := fs.String("server-url", "", "NanoMDM /mdm URL")
	checkInURL := fs.String("checkin-url", "", "NanoMDM /checkin URL (defaults to server-url)")
	scepURL := fs.String("scep-url", "", "SCEP server URL")
	scepChallenge := fs.String("scep-challenge", "", "SCEP enrollment challenge (prefer --scep-challenge-file)")
	scepChallengeFile := fs.String("scep-challenge-file", os.Getenv("NANOMDM_SCEP_CHALLENGE_FILE"), "file path (or '-' for stdin) containing SCEP challenge")
	scepKeyBits := fs.Int("scep-key-bits", 2048, "RSA key size for SCEP enrollment")
	topic := fs.String("topic", config.DefaultLinuxTopic, "synthetic Linux MDM topic (avoid Apple APNs topic)")
	caFile := fs.String("ca-file", "", "optional custom CA PEM file for HTTPS")
	signMessage := fs.Bool("sign-message", true, "authenticate with Mdm-Signature CMS header")
	useMTLS := fs.Bool("use-mtls", false, "also present identity cert over TLS (mTLS)")
	managedRoot := fs.String("managed-root", "/", "root directory for applied declarative configs")
	udidFlag := fs.String("udid", "", "override device UDID")
	serialFlag := fs.String("serial", "", "override device serial number")
	pollInterval := fs.Duration("poll-interval", config.DefaultPollInterval, "daemon poll interval")
	requireSigned := fs.Bool("require-signed", false, "require a cryptographically signed and trusted .mobileconfig profile")
	activate := fs.Bool("activate", false, "enable & start nanomdm-agent.timer and run an initial sync after enrollment")
	force := fs.Bool("force", false, "overwrite an existing enrollment configuration")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !*force {
		if _, err := os.Stat(config.Path(*stateDir)); err == nil {
			return fmt.Errorf("device is already enrolled (%s exists); run `nanomdm-agent unenroll` first or pass --force", config.Path(*stateDir))
		}
	}

	cfg := &config.Config{
		ServerURL:    *serverURL,
		CheckInURL:   *checkInURL,
		SCEPURL:      *scepURL,
		Topic:        *topic,
		SignMessage:  *signMessage,
		UseMTLS:      *useMTLS,
		CAFile:       *caFile,
		StateDir:     *stateDir,
		ManagedRoot:  *managedRoot,
		PollInterval: *pollInterval,
	}
	challenge := *scepChallenge
	if challenge == "" && *scepChallengeFile != "" {
		if *profilePath == "-" && *scepChallengeFile == "-" {
			return errors.New("cannot read both --profile and --scep-challenge-file from stdin ('-')")
		}
		secret, err := readSecretInput(*scepChallengeFile)
		if err != nil {
			return fmt.Errorf("read scep challenge file: %w", err)
		}
		challenge = secret
	}
	keyBits := *scepKeyBits
	var embeddedEscrowCertDER []byte

	if *profilePath != "" {
		var (
			raw []byte
			err error
		)
		if *profilePath == "-" {
			raw, err = io.ReadAll(io.LimitReader(os.Stdin, 4<<20))
		} else {
			raw, err = os.ReadFile(*profilePath)
		}
		if err != nil {
			return fmt.Errorf("read mobileconfig: %w", err)
		}
		ep, err := config.ParseMobileConfig(raw)
		if err != nil {
			return err
		}
		if *requireSigned && (!ep.Signed || !ep.Verified) {
			return fmt.Errorf("mobileconfig signature verification failed: %s", desktop.FormatSignatureStatus(ep))
		}
		if cfg.ServerURL == "" {
			cfg.ServerURL = ep.ServerURL
		}
		if cfg.CheckInURL == "" {
			cfg.CheckInURL = ep.CheckInURL
		}
		if cfg.SCEPURL == "" {
			cfg.SCEPURL = ep.SCEPURL
		}
		if challenge == "" {
			challenge = ep.SCEPChallenge
		}
		if ep.SCEPKeySize > keyBits {
			keyBits = ep.SCEPKeySize
		}
		if _, certDER, escrowErr := config.ParseEscrowProfile(raw); escrowErr == nil && len(certDER) > 0 {
			embeddedEscrowCertDER = certDER
		}
	} else if *requireSigned {
		return errors.New("--require-signed requires --profile")
	}

	if cfg.ServerURL == "" {
		return errors.New("server-url (or --profile) is required")
	}
	if cfg.SCEPURL == "" {
		return errors.New("scep-url (or --profile with com.apple.security.scep) is required")
	}

	hostID := identity.ResolveHostIdentity("/")
	cfg.UDID = hostID.UDID
	if *udidFlag != "" {
		cfg.UDID = *udidFlag
	}
	cfg.SerialNumber = hostID.SerialNumber
	if *serialFlag != "" {
		cfg.SerialNumber = *serialFlag
	}

	scepHTTP, err := identity.NewHTTPClient(cfg.CAFile, nil)
	if err != nil {
		return err
	}
	logger.Info("enrolling identity certificate via SCEP", "scep_url", cfg.SCEPURL, "udid", cfg.UDID)
	id, err := identity.EnrollSCEP(ctx, identity.SCEPOptions{
		ServerURL:  cfg.SCEPURL,
		Challenge:  challenge,
		CommonName: cfg.UDID,
		KeyBits:    keyBits,
		HTTPClient: scepHTTP,
	})
	if err != nil {
		return fmt.Errorf("SCEP enrollment: %w", err)
	}
	if err := identity.Save(cfg.StateDir, id); err != nil {
		return err
	}

	pushToken := make([]byte, 32)
	if _, err := rand.Read(pushToken); err != nil {
		return err
	}
	cfg.PushMagic = strings.ToUpper(uuid.NewString())
	cfg.PushTokenHex = hex.EncodeToString(pushToken)

	var mtlsID *identity.Identity
	if cfg.UseMTLS {
		mtlsID = id
	}
	mdmHTTP, err := identity.NewHTTPClient(cfg.CAFile, mtlsID)
	if err != nil {
		return err
	}
	client := mdmclient.New(cfg.ServerURL, cfg.EffectiveCheckInURL(), cfg.SignMessage, id, mdmHTTP)
	snap := platform.NewCollector("/", nil).Collect(ctx)

	if err := client.Authenticate(ctx, &mdmclient.AuthenticateRequest{
		UDID:         cfg.UDID,
		Topic:        cfg.Topic,
		SerialNumber: cfg.SerialNumber,
		OSVersion:    snap.OSVersion,
		BuildVersion: snap.BuildVersion,
		ProductName:  snap.ProductName,
		ModelName:    snap.ModelName,
	}); err != nil {
		return fmt.Errorf("Authenticate check-in: %w", err)
	}

	if err := client.TokenUpdate(ctx, &mdmclient.TokenUpdateRequest{
		UDID:      cfg.UDID,
		Topic:     cfg.Topic,
		PushMagic: cfg.PushMagic,
		Token:     pushToken,
	}); err != nil {
		return fmt.Errorf("TokenUpdate check-in: %w", err)
	}

	if err := config.Save(cfg); err != nil {
		return err
	}
	if len(embeddedEscrowCertDER) > 0 {
		if escrowCert, certErr := luks.ParseCertificate(embeddedEscrowCertDER); certErr == nil {
			if saveErr := luks.SaveEscrowCert(cfg.StateDir, escrowCert); saveErr != nil {
				logger.Warn("failed to save embedded escrow certificate", "err", saveErr)
			}
		}
	}
	logger.Info("enrollment complete",
		"udid", cfg.UDID,
		"serial", cfg.SerialNumber,
		"topic", cfg.Topic,
		"cert_sha256", id.SHA256Hex(),
		"state_dir", cfg.StateDir,
	)

	if *activate {
		if _, err := exec.LookPath("systemctl"); err == nil {
			if _, statErr := os.Stat("/run/systemd/system"); statErr == nil {
				if out, err := exec.CommandContext(ctx, "systemctl", "enable", "--now", "nanomdm-agent.timer").CombinedOutput(); err != nil {
					logger.Warn("failed to enable nanomdm-agent.timer", "err", err, "output", strings.TrimSpace(string(out)))
				}
			}
		}
		if err := cmdSync(ctx, logger, []string{"--state-dir", cfg.StateDir}); err != nil {
			logger.Warn("initial post-enrollment sync failed", "err", err)
		}
		_, certErr := luks.LoadEscrowCert(cfg.StateDir)
		_, escrowMeta, _ := luks.LoadEscrow(cfg.StateDir)
		escrowReady := snap.Security.LUKSEnabled && certErr == nil && escrowMeta == nil
		logger.Info("activation complete",
			"luks_enabled", snap.Security.LUKSEnabled,
			"escrow_cert_present", certErr == nil,
			"luks_escrowed", escrowMeta != nil,
			"luks_escrow_ready", escrowReady,
		)
	}
	return nil
}

func cmdEnrollGUI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("enroll-gui", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "", "agent state directory override")
	topic := fs.String("topic", "", "synthetic Linux MDM topic override")
	requireSigned := fs.Bool("require-signed", false, "require a cryptographically signed and trusted .mobileconfig profile")
	force := fs.Bool("force", false, "allow overwriting an existing enrollment")
	escrowLUKS := fs.Bool("escrow-luks", false, "always prompt to escrow a LUKS2 recovery key after enrollment")
	allowInsecureHTTP := fs.Bool("allow-insecure-http", false, "allow http:// profile URLs (development/testing only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var target string
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	return desktop.RunEnrollGUI(ctx, desktop.Options{
		ProfilePath:       target,
		StateDir:          *stateDir,
		Topic:             *topic,
		RequireSigned:     *requireSigned,
		Force:             *force,
		EscrowLUKS:        *escrowLUKS,
		AllowInsecureHTTP: *allowInsecureHTTP,
	})
}

func cmdSync(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	stateDir := fs.String("state-dir", config.DefaultStateDir, "agent state directory")
	forceDDM := fs.Bool("force-ddm", false, "force full DDM sync and status report even if tokens match")
	skipDDM := fs.Bool("skip-ddm", false, "only drain MDM command queue, skip DDM sync")
	allowDestructive := fs.Bool("allow-destructive", false, "allow DeviceLock/RestartDevice/ShutDownDevice")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return runSyncOnce(ctx, logger, *stateDir, *forceDDM, *skipDDM, *allowDestructive)
}

func cmdDaemon(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	stateDir := fs.String("state-dir", config.DefaultStateDir, "agent state directory")
	pollOverride := fs.Duration("poll-interval", 0, "override poll interval")
	allowDestructive := fs.Bool("allow-destructive", false, "allow DeviceLock/RestartDevice/ShutDownDevice")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	interval := cfg.EffectivePollInterval()
	if *pollOverride > 0 {
		interval = *pollOverride
	}

	logger.Info("starting nanomdm-agent daemon", "udid", cfg.UDID, "poll_interval", interval.String())
	if err := runSyncOnce(ctx, logger, *stateDir, true, false, *allowDestructive || cfg.AllowDestructive); err != nil {
		logger.Warn("initial sync failed", "err", err)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			logger.Info("shutting down daemon")
			return ctx.Err()
		case <-ticker.C:
			if err := runSyncOnce(ctx, logger, *stateDir, false, false, *allowDestructive || cfg.AllowDestructive); err != nil {
				logger.Warn("periodic sync failed", "err", err)
			}
		}
	}
}

func runSyncOnce(ctx context.Context, logger *slog.Logger, stateDir string, forceDDM, skipDDM, allowDestructive bool) error {
	cfg, err := config.Load(stateDir)
	if err != nil {
		return err
	}
	id, err := identity.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	if cfg.SCEPURL != "" && id.NeedsRenewal(time.Now().UTC(), defaultRenewalWindow) {
		logger.Info("identity certificate approaching expiry; attempting SCEP renewal",
			"not_after", id.Cert.NotAfter.Format(time.RFC3339),
			"window", defaultRenewalWindow.String(),
		)
		renewed, renErr := renewIdentity(ctx, logger, cfg, id, 2048, "")
		if renErr != nil {
			logger.Warn("automatic SCEP renewal failed; continuing with existing certificate", "err", renErr)
		} else {
			id = renewed
		}
	}
	var mtlsID *identity.Identity
	if cfg.UseMTLS {
		mtlsID = id
	}
	httpClient, err := identity.NewHTTPClient(cfg.CAFile, mtlsID)
	if err != nil {
		return err
	}
	client := mdmclient.New(cfg.ServerURL, cfg.EffectiveCheckInURL(), cfg.SignMessage, id, httpClient)
	collector := platform.NewCollector("/", nil)
	actuator := platform.NewActuator(cfg.EffectiveManagedRoot(), nil)
	ddmEngine := &ddm.Engine{
		UDID:         cfg.UDID,
		SerialNumber: cfg.SerialNumber,
		AgentVersion: version,
		StateDir:     cfg.StateDir,
		Client:       client,
		Collector:    collector,
		Actuator:     actuator,
		Logger:       logger,
	}

	ddmSyncedViaCommand := false
	handler := &platform.CommandHandler{
		UDID:             cfg.UDID,
		SerialNumber:     cfg.SerialNumber,
		StateDir:         cfg.StateDir,
		LUKSDevice:       cfg.LUKSDevice,
		LUKSMapper:       cfg.LUKSMapper,
		IdentityCert:     id.Cert,
		Collector:        collector,
		Actuator:         actuator,
		AllowDestructive: allowDestructive || cfg.AllowDestructive,
		OnDDMSync: func(ctx context.Context, tokensJSON []byte) error {
			res, err := ddmEngine.Sync(ctx, tokensJSON, forceDDM)
			if err != nil {
				return err
			}
			ddmSyncedViaCommand = true
			logger.Info("ddm sync triggered by MDM command",
				"declarations_token", res.DeclarationsToken,
				"changed", res.Changed,
				"applied", res.AppliedCount,
				"removed", res.RemovedCount,
				"errors", res.ErrorCount,
			)
			return nil
		},
	}

	// Drain MDM command queue starting with Status: Idle.
	report := map[string]any{
		"UDID":   cfg.UDID,
		"Status": "Idle",
	}
	const maxCommandsPerSync = 64
	processed := 0
	for i := 0; i < maxCommandsPerSync; i++ {
		cmd, err := client.ReportAndFetch(ctx, report)
		if err != nil {
			return fmt.Errorf("mdm command poll: %w", err)
		}
		if cmd == nil {
			break
		}
		processed++
		logger.Info("processing MDM command", "command_uuid", cmd.CommandUUID, "request_type", cmd.RequestType())
		report = handler.Handle(ctx, cmd)
	}
	logger.Info("mdm command queue drained", "processed", processed)

	// Proactive DDM sync (no APNs needed).
	if !skipDDM && !ddmSyncedViaCommand {
		res, err := ddmEngine.Sync(ctx, nil, forceDDM)
		if err != nil {
			return fmt.Errorf("ddm sync: %w", err)
		}
		logger.Info("ddm sync complete",
			"declarations_token", res.DeclarationsToken,
			"changed", res.Changed,
			"applied", res.AppliedCount,
			"removed", res.RemovedCount,
			"errors", res.ErrorCount,
		)
	}
	return nil
}

func cmdStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	stateDir := fs.String("state-dir", config.DefaultStateDir, "agent state directory")
	format := fs.String("o", "table", "output format: table|json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	id, err := identity.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	st, err := ddm.LoadState(cfg.StateDir)
	if err != nil {
		return err
	}
	snap := platform.NewCollector("/", nil).Collect(ctx)
	_, escrowMeta, _ := luks.LoadEscrow(cfg.StateDir)

	out := map[string]any{
		"udid":               cfg.UDID,
		"serial_number":      cfg.SerialNumber,
		"server_url":         cfg.ServerURL,
		"topic":              cfg.Topic,
		"cert_sha256":        id.SHA256Hex(),
		"cert_not_after":     id.Cert.NotAfter,
		"declarations_token": st.DeclarationsToken,
		"last_ddm_sync":      st.LastSync,
		"applied_count":      len(st.Applied),
		"applied":            st.Applied,
		"luks_escrow":        escrowMeta,
		"host":               snap,
	}

	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("UDID:               %s\n", cfg.UDID)
	fmt.Printf("Serial:             %s\n", cfg.SerialNumber)
	fmt.Printf("ServerURL:          %s\n", cfg.ServerURL)
	fmt.Printf("Topic:              %s\n", cfg.Topic)
	fmt.Printf("Cert SHA-256:       %s\n", id.SHA256Hex())
	fmt.Printf("Cert Expires:       %s\n", id.Cert.NotAfter.Format(time.RFC3339))
	fmt.Printf("DeclarationsToken:  %s\n", st.DeclarationsToken)
	fmt.Printf("Applied Decl Count: %d\n", len(st.Applied))
	fmt.Printf("OS:                 %s (%s)\n", snap.OSMarketingName, snap.Kernel)
	if snap.PlatformID != "" {
		fmt.Printf("Platform ID:        %s\n", snap.PlatformID)
	}
	if snap.DesktopVariant != "" {
		fmt.Printf("Desktop Variant:    %s\n", snap.DesktopVariant)
	}
	if snap.Security.BootcImage != "" {
		fmt.Printf("Bootc Image:        %s\n", snap.Security.BootcImage)
	}
	fwSummary := fmt.Sprintf("%t", snap.Security.FirewallActive)
	if snap.Security.FirewallBackend != "" {
		fwSummary += "(" + snap.Security.FirewallBackend + ")"
	}
	fmt.Printf("Security:           LUKS=%t LSM=%s SecureBoot=%t Firewall=%s FIPS=%t\n",
		snap.Security.LUKSEnabled, snap.Security.LSM, snap.Security.SecureBoot, fwSummary, snap.Security.FIPSMode)
	if snap.Security.CryptoPolicy != "" {
		fmt.Printf("Crypto Policy:      %s\n", snap.Security.CryptoPolicy)
	}
	if escrowMeta != nil {
		if len(escrowMeta.Devices) > 1 {
			parts := make([]string, 0, len(escrowMeta.Devices))
			for _, d := range escrowMeta.Devices {
				parts = append(parts, fmt.Sprintf("%s(slot=%d)", d.Device, d.Keyslot))
			}
			fmt.Printf("LUKS Escrow:        devices=%s cert=%s rotations=%d\n",
				strings.Join(parts, ","), escrowMeta.EscrowCertSHA256[:12], escrowMeta.RotationCount)
		} else {
			fmt.Printf("LUKS Escrow:        device=%s slot=%d cert=%s rotations=%d\n",
				escrowMeta.Device, escrowMeta.Keyslot, escrowMeta.EscrowCertSHA256[:12], escrowMeta.RotationCount)
		}
	}
	return nil
}

func cmdLUKSEscrow(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("luks-escrow", flag.ContinueOnError)
	stateDir := fs.String("state-dir", config.DefaultStateDir, "agent state directory")
	device := fs.String("device", "", "LUKS2 backing block device (auto-detected if omitted)")
	mapper := fs.String("mapper", "", "active dm-crypt mapper name (for volume-key rotation)")
	escrowCertPath := fs.String("escrow-cert", "", "path to PEM or DER escrow certificate")
	profilePath := fs.String("profile", "", "path to Apple FDERecoveryKeyEscrow .mobileconfig profile")
	unlockKeyFile := fs.String("unlock-key-file", "", "optional existing LUKS passphrase/keyfile path (or '-' for stdin)")
	syncAfter := fs.Bool("sync", true, "run a forced DDM status report after escrow if enrolled")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var certBytes []byte
	switch {
	case *escrowCertPath != "":
		var err error
		certBytes, err = os.ReadFile(*escrowCertPath)
		if err != nil {
			return fmt.Errorf("read escrow cert: %w", err)
		}
	case *profilePath != "":
		raw, err := os.ReadFile(*profilePath)
		if err != nil {
			return fmt.Errorf("read escrow profile: %w", err)
		}
		_, certBytes, err = config.ParseEscrowProfile(raw)
		if err != nil {
			return err
		}
		if len(certBytes) == 0 {
			return errors.New("profile did not contain a com.apple.security.FDERecoveryKeyEscrow certificate")
		}
	default:
		savedCert, err := luks.LoadEscrowCert(*stateDir)
		if err != nil {
			return fmt.Errorf("no --escrow-cert/--profile provided and no saved escrow cert in %s: %w", *stateDir, err)
		}
		certBytes = savedCert.Raw
	}

	escrowCert, err := luks.ParseCertificate(certBytes)
	if err != nil {
		return fmt.Errorf("parse escrow cert: %w", err)
	}
	if err := luks.SaveEscrowCert(*stateDir, escrowCert); err != nil {
		return err
	}

	var unlockKey []byte
	if *unlockKeyFile == "-" {
		secret, err := readSecretInput("-")
		if err != nil {
			return fmt.Errorf("read unlock passphrase from stdin: %w", err)
		}
		unlockKey = []byte(secret)
	} else if *unlockKeyFile != "" {
		raw, err := os.ReadFile(*unlockKeyFile)
		if err != nil {
			return fmt.Errorf("read unlock key file: %w", err)
		}
		unlockKey = raw
	}

	_, meta, err := luks.EnrollOrRotate(ctx, luks.EnrollOptions{
		StateDir:   *stateDir,
		Device:     *device,
		MapperName: *mapper,
		EscrowCert: escrowCert,
		UnlockKey:  unlockKey,
	})
	if err != nil && len(unlockKey) == 0 && (strings.Contains(err.Error(), "keyring-sealed") || strings.Contains(err.Error(), "extract active volume key")) {
		if ttyKey, ttyErr := readPassphraseTTY("Enter existing LUKS2 passphrase: "); ttyErr == nil && len(ttyKey) > 0 {
			defer func() {
				for i := range ttyKey {
					ttyKey[i] = 0
				}
			}()
			_, meta, err = luks.EnrollOrRotate(ctx, luks.EnrollOptions{
				StateDir:   *stateDir,
				Device:     *device,
				MapperName: *mapper,
				EscrowCert: escrowCert,
				UnlockKey:  ttyKey,
			})
		}
	}
	if err != nil {
		return err
	}

	// Persist explicit device/mapper into config.json if enrolled so subsequent RotateFileVaultKey commands reuse them.
	if cfg, err := config.Load(*stateDir); err == nil {
		changed := false
		if *device != "" && cfg.LUKSDevice != *device {
			cfg.LUKSDevice = *device
			changed = true
		}
		if *mapper != "" && cfg.LUKSMapper != *mapper {
			cfg.LUKSMapper = *mapper
			changed = true
		}
		if changed {
			_ = config.Save(cfg)
		}
	}

	logger.Info("LUKS2 recovery key escrowed",
		"device", meta.Device,
		"keyslot", meta.Keyslot,
		"escrow_cert_sha256", meta.EscrowCertSHA256,
		"rotation_count", meta.RotationCount,
	)

	if *syncAfter {
		if _, err := config.Load(*stateDir); err == nil {
			if err := runSyncOnce(ctx, logger, *stateDir, true, false, false); err != nil {
				logger.Warn("post-escrow DDM sync failed", "err", err)
			}
		}
	}
	return nil
}

const defaultRenewalWindow = 30 * 24 * time.Hour

func cmdRenew(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	stateDir := fs.String("state-dir", config.DefaultStateDir, "agent state directory")
	window := fs.Duration("window", defaultRenewalWindow, "renew if certificate expires within this duration")
	force := fs.Bool("force", false, "force renewal even if certificate is not near expiry")
	keyBits := fs.Int("scep-key-bits", 2048, "RSA key size for renewed identity")
	scepChallengeFile := fs.String("scep-challenge-file", os.Getenv("NANOMDM_SCEP_CHALLENGE_FILE"), "optional file path (or '-' for stdin) containing SCEP challenge")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var challenge string
	if *scepChallengeFile != "" {
		secret, err := readSecretInput(*scepChallengeFile)
		if err != nil {
			return fmt.Errorf("read scep challenge file: %w", err)
		}
		challenge = secret
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	if cfg.SCEPURL == "" {
		return errors.New("config missing scep_url; cannot renew identity via SCEP")
	}
	id, err := identity.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	if !*force && !id.NeedsRenewal(time.Now().UTC(), *window) {
		logger.Info("identity certificate does not require renewal",
			"not_after", id.Cert.NotAfter.Format(time.RFC3339),
			"window", window.String(),
		)
		return nil
	}
	renewed, err := renewIdentity(ctx, logger, cfg, id, *keyBits, challenge)
	if err != nil {
		return err
	}
	logger.Info("identity certificate renewed",
		"udid", cfg.UDID,
		"cert_sha256", renewed.SHA256Hex(),
		"not_after", renewed.Cert.NotAfter.Format(time.RFC3339),
	)
	return nil
}

func renewIdentity(ctx context.Context, logger *slog.Logger, cfg *config.Config, current *identity.Identity, keyBits int, challenge string) (*identity.Identity, error) {
	scepHTTP, err := identity.NewHTTPClient(cfg.CAFile, nil)
	if err != nil {
		return nil, err
	}
	renewed, err := identity.EnrollSCEP(ctx, identity.SCEPOptions{
		ServerURL:    cfg.SCEPURL,
		Challenge:    challenge,
		CommonName:   cfg.UDID,
		KeyBits:      keyBits,
		HTTPClient:   scepHTTP,
		ExistingCert: current.Cert,
		ExistingKey:  current.Key,
	})
	if err != nil {
		return nil, fmt.Errorf("SCEP RenewalReq: %w", err)
	}

	var mtlsID *identity.Identity
	if cfg.UseMTLS {
		mtlsID = renewed
	}
	mdmHTTP, err := identity.NewHTTPClient(cfg.CAFile, mtlsID)
	if err != nil {
		return nil, err
	}
	client := mdmclient.New(cfg.ServerURL, cfg.EffectiveCheckInURL(), cfg.SignMessage, renewed, mdmHTTP)
	snap := platform.NewCollector("/", nil).Collect(ctx)

	// Re-authenticate with NanoMDM so certauth associates the UDID with the renewed certificate hash.
	if err := client.Authenticate(ctx, &mdmclient.AuthenticateRequest{
		UDID:         cfg.UDID,
		Topic:        cfg.Topic,
		SerialNumber: cfg.SerialNumber,
		OSVersion:    snap.OSVersion,
		BuildVersion: snap.BuildVersion,
		ProductName:  snap.ProductName,
		ModelName:    snap.ModelName,
	}); err != nil {
		return nil, fmt.Errorf("Authenticate with renewed cert: %w", err)
	}

	pushToken, err := hex.DecodeString(cfg.PushTokenHex)
	if err != nil || len(pushToken) == 0 {
		pushToken = make([]byte, 32)
		_, _ = rand.Read(pushToken)
		cfg.PushTokenHex = hex.EncodeToString(pushToken)
	}
	if err := client.TokenUpdate(ctx, &mdmclient.TokenUpdateRequest{
		UDID:      cfg.UDID,
		Topic:     cfg.Topic,
		PushMagic: cfg.PushMagic,
		Token:     pushToken,
	}); err != nil {
		return nil, fmt.Errorf("TokenUpdate with renewed cert: %w", err)
	}

	// Only persist after NanoMDM accepted the renewed identity.
	if err := identity.Save(cfg.StateDir, renewed); err != nil {
		return nil, err
	}
	logger.Info("SCEP renewal and NanoMDM certauth re-association complete",
		"old_cert_sha256", current.SHA256Hex(),
		"new_cert_sha256", renewed.SHA256Hex(),
	)
	return renewed, nil
}

func cmdUnenroll(ctx context.Context, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("unenroll", flag.ContinueOnError)
	stateDir := fs.String("state-dir", config.DefaultStateDir, "agent state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	id, err := identity.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	var mtlsID *identity.Identity
	if cfg.UseMTLS {
		mtlsID = id
	}
	httpClient, err := identity.NewHTTPClient(cfg.CAFile, mtlsID)
	if err != nil {
		return err
	}
	client := mdmclient.New(cfg.ServerURL, cfg.EffectiveCheckInURL(), cfg.SignMessage, id, httpClient)
	if err := client.CheckOut(ctx, cfg.UDID, cfg.Topic); err != nil {
		return fmt.Errorf("CheckOut check-in: %w", err)
	}
	logger.Info("CheckOut sent successfully", "udid", cfg.UDID)
	return nil
}
