package desktop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/convexio/nanomdm-agent/internal/config"
)

// ErrCancelled is returned when the user cancels the enrollment dialog.
var ErrCancelled = errors.New("enrollment cancelled by user")

// TargetKind describes whether an enrollment input is a local file or a remote HTTPS URL.
type TargetKind int

const (
	TargetFile TargetKind = iota
	TargetRemoteURL
)

// Target represents a validated local file path or remote profile URL parsed from a file path,
// file:// URI, https:// URL, or nanomdm-enroll:// custom scheme URI.
type Target struct {
	Kind      TargetKind
	LocalPath string
	RemoteURL string
	Host      string
}

// ParseEnrollmentTarget parses a file path, file:// URI, https:// URL, or
// nanomdm-enroll://enroll?url=https://... URI with strict scheme validation.
func ParseEnrollmentTarget(input string, allowInsecureHTTP bool) (*Target, error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return nil, errors.New("profile path or URI is required")
	}

	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "nanomdm-enroll://"):
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid nanomdm-enroll URI: %w", err)
		}
		remote := strings.TrimSpace(u.Query().Get("url"))
		if remote == "" {
			return nil, errors.New("nanomdm-enroll URI is missing required 'url' query parameter")
		}
		return validateRemoteProfileURL(remote, allowInsecureHTTP)

	case strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://"):
		return validateRemoteProfileURL(raw, allowInsecureHTTP)

	case strings.HasPrefix(lower, "file://"):
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid file URI: %w", err)
		}
		if u.Host != "" && u.Host != "localhost" {
			return nil, fmt.Errorf("unsupported remote file URI host %q", u.Host)
		}
		if u.Path == "" {
			return nil, errors.New("empty file URI path")
		}
		return &Target{Kind: TargetFile, LocalPath: u.Path}, nil

	case hasURIScheme(raw):
		u, _ := url.Parse(raw)
		scheme := ""
		if u != nil {
			scheme = u.Scheme
		}
		return nil, fmt.Errorf("unsupported enrollment URI scheme %q (expected file, https, or nanomdm-enroll)", scheme)

	default:
		return &Target{Kind: TargetFile, LocalPath: raw}, nil
	}
}

func hasURIScheme(raw string) bool {
	colon := strings.IndexByte(raw, ':')
	if colon <= 0 {
		return false
	}
	if slash := strings.IndexByte(raw, '/'); slash >= 0 && slash < colon {
		return false
	}
	for i := 0; i < colon; i++ {
		c := raw[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				return false
			}
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func validateRemoteProfileURL(raw string, allowInsecureHTTP bool) (*Target, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid remote profile URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowInsecureHTTP && scheme == "http") {
		return nil, fmt.Errorf("remote enrollment URL must use https:// (got %q)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("remote enrollment URL is missing hostname")
	}
	if u.User != nil {
		return nil, errors.New("remote enrollment URL must not embed userinfo credentials")
	}
	return &Target{
		Kind:      TargetRemoteURL,
		RemoteURL: u.String(),
		Host:      u.Host,
	}, nil
}

// RedactURLForDisplay strips query values and fragments so one-time enrollment tokens are not
// shown verbatim in dialogs or logs while preserving scheme, host, and path.
func RedactURLForDisplay(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// Prompter abstracts native desktop dialogs (zenity, kdialog) or a terminal fallback.
type Prompter interface {
	Confirm(ctx context.Context, title, body, okLabel, cancelLabel string) (bool, error)
	PromptPassword(ctx context.Context, title, prompt string) (string, bool, error)
	ShowInfo(ctx context.Context, title, body string) error
	ShowError(ctx context.Context, title, body string) error
}

// Escalator runs a privileged nanomdm-agent subcommand with optional stdin bytes.
type Escalator interface {
	RunEnroll(ctx context.Context, agentBin string, args []string, stdinBytes []byte) (output string, err error)
}

// Options configures RunEnrollGUI.
type Options struct {
	ProfilePath       string
	AgentBin          string
	StateDir          string
	Topic             string
	RequireSigned     bool
	Force             bool
	EscrowLUKS        bool
	AllowInsecureHTTP bool
	Roots             *x509.CertPool
	HTTPClient        *http.Client
	Prompter          Prompter
	Escalator         Escalator
	Notify            func(ctx context.Context, title, body string)
}

// RunEnrollGUI guides a desktop user through opening a local .mobileconfig file or a
// nanomdm-enroll:// / https:// enrollment URL in user space, reviewing profile metadata and
// signature verification, escalating via run0/pkexec to enroll, and optionally escrowing a
// LUKS2 disk recovery key in the same wizard.
func RunEnrollGUI(ctx context.Context, opts Options) error {
	prompter := opts.Prompter
	if prompter == nil {
		prompter = DetectPrompter()
	}
	escalator := opts.Escalator
	if escalator == nil {
		escalator = NewSystemEscalator()
	}

	target, err := ParseEnrollmentTarget(opts.ProfilePath, opts.AllowInsecureHTTP)
	if err != nil {
		msg := fmt.Sprintf("Cannot open enrollment target:\n\n%v\n\nOpen a .mobileconfig file or a nanomdm-enroll:// link to enroll this device.", err)
		_ = prompter.ShowError(ctx, "NanoMDM Enrollment", msg)
		return err
	}

	var (
		raw        []byte
		sourceName string
	)
	switch target.Kind {
	case TargetRemoteURL:
		// Confirm the exact remote hostname BEFORE sending any network request to prevent
		// drive-by nanomdm-enroll:// links from silently probing arbitrary hosts.
		fetchMsg := fmt.Sprintf(
			"Download an MDM enrollment profile from:\n\nHost: %s\nURL: %s\n\nThe profile will be downloaded into memory and shown for your review before any changes are made.",
			target.Host, RedactURLForDisplay(target.RemoteURL),
		)
		ok, confirmErr := prompter.Confirm(ctx, "Download Enrollment Profile", fetchMsg, "Download & Review", "Cancel")
		if confirmErr != nil {
			return confirmErr
		}
		if !ok {
			return ErrCancelled
		}
		raw, err = fetchRemoteProfile(ctx, opts.HTTPClient, target.RemoteURL)
		if err != nil {
			_ = prompter.ShowError(ctx, "Unable to Download Profile", fmt.Sprintf("Could not download enrollment profile from %s:\n\n%v", target.Host, err))
			return fmt.Errorf("fetch remote profile: %w", err)
		}
		sourceName = target.Host

	case TargetFile:
		// Read the profile in the unprivileged desktop session so Flatpak browser FUSE paths
		// (/run/user/$UID/doc/...) work seamlessly before escalating to root.
		raw, err = os.ReadFile(target.LocalPath)
		if err != nil {
			_ = prompter.ShowError(ctx, "Unable to Open Enrollment Profile", fmt.Sprintf("Could not read %s:\n\n%v", target.LocalPath, err))
			return fmt.Errorf("read profile: %w", err)
		}
		sourceName = target.LocalPath
	}

	ep, err := config.ParseMobileConfigWithRoots(raw, opts.Roots)
	if err != nil {
		_ = prompter.ShowError(ctx, "Invalid Enrollment Profile", fmt.Sprintf("The selected file is not a valid MDM enrollment profile:\n\n%v", err))
		return fmt.Errorf("parse profile: %w", err)
	}

	if opts.RequireSigned && (!ep.Signed || !ep.Verified) {
		msg := "This system requires a cryptographically signed and trusted enrollment profile.\n\n" + FormatSignatureStatus(ep)
		_ = prompter.ShowError(ctx, "Untrusted Enrollment Profile", msg)
		return errors.New("profile signature verification required")
	}

	summary := FormatReviewSummary(ep, sourceName)
	ok, err := prompter.Confirm(ctx, "Enroll Device in NanoMDM", summary, "Enroll Device", "Cancel")
	if err != nil {
		return err
	}
	if !ok {
		return ErrCancelled
	}

	var challengeFile string
	if ep.SCEPChallenge == "" {
		secret, ok, err := prompter.PromptPassword(ctx, "SCEP Enrollment Challenge",
			fmt.Sprintf("Enter the SCEP enrollment challenge for %s:", ep.ServerURL))
		if err != nil {
			return err
		}
		if !ok {
			return ErrCancelled
		}
		if strings.TrimSpace(secret) != "" {
			f, err := os.CreateTemp("", "nanomdm-challenge-*")
			if err != nil {
				_ = prompter.ShowError(ctx, "Enrollment Failed", fmt.Sprintf("Could not prepare temporary challenge file: %v", err))
				return err
			}
			challengeFile = f.Name()
			defer os.Remove(challengeFile)
			if err := f.Chmod(0o600); err != nil {
				_ = f.Close()
				return err
			}
			if _, err := f.WriteString(strings.TrimSpace(secret) + "\n"); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		}
	}

	agentBin := opts.AgentBin
	if agentBin == "" {
		if exe, err := os.Executable(); err == nil && exe != "" {
			agentBin = exe
		} else {
			agentBin = "/usr/bin/nanomdm-agent"
		}
	}

	args := []string{"enroll", "--profile", "-", "--activate"}
	if opts.StateDir != "" {
		args = append(args, "--state-dir", opts.StateDir)
	}
	if opts.Topic != "" {
		args = append(args, "--topic", opts.Topic)
	}
	if opts.RequireSigned {
		args = append(args, "--require-signed")
	}
	if opts.Force {
		args = append(args, "--force")
	}
	if challengeFile != "" {
		args = append(args, "--scep-challenge-file", challengeFile)
	}

	out, err := escalator.RunEnroll(ctx, agentBin, args, raw)
	if err != nil {
		detail := strings.TrimSpace(out)
		if detail != "" {
			detail = "\n\nDetails:\n" + tailLines(detail, 10)
		}
		_ = prompter.ShowError(ctx, "Enrollment Failed", fmt.Sprintf("Could not enroll this device:\n\n%v%s", err, detail))
		return fmt.Errorf("privileged enroll: %w", err)
	}

	// Offer one-flow LUKS2 recovery key escrow when the host uses LUKS2, an escrow certificate
	// is already present (embedded in the enrollment profile or delivered during initial sync),
	// and the volume has not been escrowed yet.
	luksEscrowed := false
	if opts.EscrowLUKS || detectLUKSEscrowReady(out) {
		luksEscrowed = maybeEscrowLUKS(ctx, prompter, escalator, agentBin, opts.StateDir, ep.ServerURL)
	}

	// Offer to remove the downloaded .mobileconfig if it was a local file containing a plaintext
	// SCEP challenge under the user's home directory.
	if target.Kind == TargetFile && ep.SCEPChallenge != "" && isRemovableUserDownload(target.LocalPath) {
		rmOK, rmErr := prompter.Confirm(ctx, "Remove Downloaded Profile?",
			fmt.Sprintf("This device is now enrolled with %s.\n\nThe file %s contains an embedded SCEP enrollment challenge. Delete it now?",
				ep.ServerURL, target.LocalPath),
			"Delete File", "Keep File")
		if rmErr == nil && rmOK {
			_ = os.Remove(target.LocalPath)
		}
	}

	doneMsg := fmt.Sprintf("This device is now enrolled in NanoMDM and periodic sync is enabled.\n\nServer: %s", ep.ServerURL)
	notifyBody := fmt.Sprintf("Enrolled with %s", ep.ServerURL)
	if luksEscrowed {
		doneMsg += "\nLUKS2 Disk Recovery Key: Escrowed to MDM"
		notifyBody += " (LUKS2 recovery key escrowed)"
	}
	if opts.Notify != nil {
		opts.Notify(ctx, "NanoMDM Enrollment Complete", notifyBody)
	} else {
		sendDesktopNotification(ctx, "NanoMDM Enrollment Complete", notifyBody)
	}
	_ = prompter.ShowInfo(ctx, "Enrollment Complete", doneMsg)
	return nil
}

func maybeEscrowLUKS(ctx context.Context, prompter Prompter, escalator Escalator, agentBin, stateDir, serverURL string) bool {
	escrowPrompt := fmt.Sprintf(
		"This workstation uses LUKS2 disk encryption and an MDM recovery key escrow certificate from %s is ready.\n\nCreate a dedicated LUKS2 recovery keyslot and escrow it to MDM now?",
		serverURL,
	)
	ok, err := prompter.Confirm(ctx, "Escrow LUKS2 Disk Recovery Key?", escrowPrompt, "Escrow Recovery Key", "Skip for Now")
	if err != nil || !ok {
		return false
	}

	passphrase, ok, err := prompter.PromptPassword(ctx, "LUKS2 Disk Unlock Passphrase",
		"Enter your current disk encryption passphrase to authorize adding a recovery keyslot:")
	if err != nil || !ok || passphrase == "" {
		return false
	}

	luksArgs := []string{"luks-escrow", "--unlock-key-file", "-", "--sync"}
	if stateDir != "" {
		luksArgs = append(luksArgs, "--state-dir", stateDir)
	}
	out, err := escalator.RunEnroll(ctx, agentBin, luksArgs, []byte(passphrase+"\n"))
	if err != nil {
		detail := strings.TrimSpace(out)
		if detail != "" {
			detail = "\n\nDetails:\n" + tailLines(detail, 8)
		}
		_ = prompter.ShowError(ctx, "LUKS2 Escrow Skipped",
			fmt.Sprintf("Enrollment succeeded, but LUKS2 recovery key escrow failed (you can retry later with `nanomdm-agent luks-escrow`):\n\n%v%s", err, detail))
		return false
	}
	return true
}

func detectLUKSEscrowReady(enrollOutput string) bool {
	scanner := bufio.NewScanner(strings.NewReader(enrollOutput))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var rec struct {
			Msg             string `json:"msg"`
			LUKSEscrowReady bool   `json:"luks_escrow_ready"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err == nil && rec.Msg == "activation complete" && rec.LUKSEscrowReady {
			return true
		}
	}
	return false
}

func fetchRemoteProfile(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/x-apple-aspen-config, application/octet-stream")
	req.Header.Set("User-Agent", "nanomdm-agent/desktop")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from enrollment server", resp.StatusCode)
	}
	const maxProfileBytes = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProfileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxProfileBytes {
		return nil, errors.New("enrollment profile exceeds 4 MiB limit")
	}
	return body, nil
}

// FormatSignatureStatus returns a concise human-readable verification badge for a profile.
func FormatSignatureStatus(ep *config.EnrollmentProfile) string {
	if !ep.Signed {
		return "WARNING: Unsigned configuration profile"
	}
	signer := ep.SignerCommonName
	if ep.SignerOrg != "" && ep.SignerOrg != ep.SignerCommonName {
		if signer != "" {
			signer += " (" + ep.SignerOrg + ")"
		} else {
			signer = ep.SignerOrg
		}
	}
	if signer == "" {
		signer = "unknown signer"
	}
	if ep.Verified {
		return "Verified signature: " + signer
	}
	return fmt.Sprintf("WARNING: Signed by untrusted certificate: %s", signer)
}

// FormatReviewSummary builds the plain-text review prompt displayed before enrollment.
func FormatReviewSummary(ep *config.EnrollmentProfile, profileSource string) string {
	var b strings.Builder
	name := ep.DisplayName
	if name == "" {
		name = filepath.Base(profileSource)
	}
	fmt.Fprintf(&b, "Profile: %s\n", name)
	if ep.Organization != "" {
		fmt.Fprintf(&b, "Organization: %s\n", ep.Organization)
	}
	fmt.Fprintf(&b, "Signature: %s\n", FormatSignatureStatus(ep))
	fmt.Fprintf(&b, "MDM Server: %s\n", ep.ServerURL)
	if ep.SCEPURL != "" {
		fmt.Fprintf(&b, "SCEP Server: %s\n", ep.SCEPURL)
	}
	if ep.Description != "" {
		fmt.Fprintf(&b, "\n%s\n", ep.Description)
	}
	b.WriteString("\nEnrolling allows this MDM server to collect device security posture, manage declarative system configurations, and request LUKS recovery key escrow.\n\nAdministrator authentication will be requested.")
	return b.String()
}

func isRemovableUserDownload(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	rel, err := filepath.Rel(home, abs)
	if err != nil || strings.HasPrefix(rel, "..") {
		return false
	}
	info, err := os.Lstat(abs)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return true
}

func tailLines(s string, max int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) <= max {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[len(lines)-max:], "\n")
}

func sendDesktopNotification(ctx context.Context, title, body string) {
	if _, err := exec.LookPath("notify-send"); err != nil {
		return
	}
	_ = exec.CommandContext(ctx, "notify-send", "--app-name=NanoMDM Agent", title, body).Run()
}

// DetectPrompter selects zenity (GNOME/GTK4), kdialog (KDE/Qt), or an interactive terminal fallback.
func DetectPrompter() Prompter {
	hasDisplay := os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != ""
	if hasDisplay {
		desktopEnv := strings.ToLower(os.Getenv("XDG_CURRENT_DESKTOP"))
		if strings.Contains(desktopEnv, "kde") {
			if path, err := exec.LookPath("kdialog"); err == nil {
				return &KDialogPrompter{Bin: path}
			}
		}
		if path, err := exec.LookPath("zenity"); err == nil {
			return &ZenityPrompter{Bin: path}
		}
		if path, err := exec.LookPath("kdialog"); err == nil {
			return &KDialogPrompter{Bin: path}
		}
	}
	return &TerminalPrompter{In: os.Stdin, Out: os.Stderr}
}

// ZenityPrompter renders native GTK dialogs via zenity (--no-markup prevents Pango injection).
type ZenityPrompter struct {
	Bin string
}

func (z *ZenityPrompter) Confirm(ctx context.Context, title, body, okLabel, cancelLabel string) (bool, error) {
	cmd := exec.CommandContext(ctx, z.Bin,
		"--question",
		"--no-markup",
		"--title="+title,
		"--text="+body,
		"--ok-label="+okLabel,
		"--cancel-label="+cancelLabel,
		"--width=480",
	)
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && (exitErr.ExitCode() == 1 || exitErr.ExitCode() == 5) {
		return false, nil
	}
	return false, err
}

func (z *ZenityPrompter) PromptPassword(ctx context.Context, title, prompt string) (string, bool, error) {
	cmd := exec.CommandContext(ctx, z.Bin,
		"--entry",
		"--hide-text",
		"--title="+title,
		"--text="+prompt,
		"--width=440",
	)
	out, err := cmd.Output()
	if err == nil {
		return strings.TrimRight(string(out), "\r\n"), true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && (exitErr.ExitCode() == 1 || exitErr.ExitCode() == 5) {
		return "", false, nil
	}
	return "", false, err
}

func (z *ZenityPrompter) ShowInfo(ctx context.Context, title, body string) error {
	return exec.CommandContext(ctx, z.Bin, "--info", "--no-markup", "--title="+title, "--text="+body, "--width=440").Run()
}

func (z *ZenityPrompter) ShowError(ctx context.Context, title, body string) error {
	return exec.CommandContext(ctx, z.Bin, "--error", "--no-markup", "--title="+title, "--text="+body, "--width=480").Run()
}

// KDialogPrompter renders native Qt dialogs on KDE Plasma.
type KDialogPrompter struct {
	Bin string
}

func (k *KDialogPrompter) Confirm(ctx context.Context, title, body, okLabel, cancelLabel string) (bool, error) {
	cmd := exec.CommandContext(ctx, k.Bin,
		"--title", title,
		"--yes-label", okLabel,
		"--no-label", cancelLabel,
		"--yesno", body,
	)
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

func (k *KDialogPrompter) PromptPassword(ctx context.Context, title, prompt string) (string, bool, error) {
	cmd := exec.CommandContext(ctx, k.Bin, "--title", title, "--password", prompt)
	out, err := cmd.Output()
	if err == nil {
		return strings.TrimRight(string(out), "\r\n"), true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return "", false, nil
	}
	return "", false, err
}

func (k *KDialogPrompter) ShowInfo(ctx context.Context, title, body string) error {
	return exec.CommandContext(ctx, k.Bin, "--title", title, "--msgbox", body).Run()
}

func (k *KDialogPrompter) ShowError(ctx context.Context, title, body string) error {
	return exec.CommandContext(ctx, k.Bin, "--title", title, "--error", body).Run()
}

// TerminalPrompter provides a fallback when no graphical display or dialog binary is available.
type TerminalPrompter struct {
	In  io.Reader
	Out io.Writer
}

func (t *TerminalPrompter) Confirm(_ context.Context, title, body, okLabel, cancelLabel string) (bool, error) {
	fmt.Fprintf(t.Out, "=== %s ===\n%s\n[%s (y) / %s (N)]: ", title, body, okLabel, cancelLabel)
	r := bufio.NewReader(t.In)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

func (t *TerminalPrompter) PromptPassword(_ context.Context, title, prompt string) (string, bool, error) {
	fmt.Fprintf(t.Out, "=== %s ===\n%s ", title, prompt)
	r := bufio.NewReader(t.In)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", false, err
	}
	val := strings.TrimSpace(line)
	return val, val != "", nil
}

func (t *TerminalPrompter) ShowInfo(_ context.Context, title, body string) error {
	fmt.Fprintf(t.Out, "=== %s ===\n%s\n", title, body)
	return nil
}

func (t *TerminalPrompter) ShowError(_ context.Context, title, body string) error {
	fmt.Fprintf(t.Out, "ERROR: %s\n%s\n", title, body)
	return nil
}

// SystemEscalator invokes nanomdm-agent directly as root, or escalates via run0 --pipe
// (SUID-free Polkit on Fedora 41+/secureblue/Arch/RHEL 10) falling back to pkexec.
type SystemEscalator struct {
	Run0Bin   string
	PkexecBin string
	EUID      func() int
}

// NewSystemEscalator discovers run0 and pkexec on PATH.
func NewSystemEscalator() *SystemEscalator {
	run0Bin, _ := exec.LookPath("run0")
	pkexecBin, _ := exec.LookPath("pkexec")
	return &SystemEscalator{
		Run0Bin:   run0Bin,
		PkexecBin: pkexecBin,
		EUID:      os.Geteuid,
	}
}

// BuildCommand returns the executable and argv used to run privileged enrollment or LUKS escrow.
func (s *SystemEscalator) BuildCommand(agentBin string, agentArgs []string) (string, []string, error) {
	euidFn := s.EUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	if euidFn() == 0 {
		return agentBin, agentArgs, nil
	}
	if s.Run0Bin != "" {
		desc := "Enroll device in NanoMDM"
		if len(agentArgs) > 0 && agentArgs[0] == "luks-escrow" {
			desc = "Escrow LUKS2 recovery key in NanoMDM"
		}
		args := []string{"--pipe", "--description=" + desc, agentBin}
		args = append(args, agentArgs...)
		return s.Run0Bin, args, nil
	}
	if s.PkexecBin != "" {
		args := []string{agentBin}
		args = append(args, agentArgs...)
		return s.PkexecBin, args, nil
	}
	return "", nil, errors.New("neither run0 nor pkexec was found on PATH; run `nanomdm-agent` as root")
}

func (s *SystemEscalator) RunEnroll(ctx context.Context, agentBin string, agentArgs []string, stdinBytes []byte) (string, error) {
	bin, args, err := s.BuildCommand(agentBin, agentArgs)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = bytes.NewReader(stdinBytes)
	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	err = cmd.Run()
	return combined.String(), err
}
