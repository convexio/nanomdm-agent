package desktop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/convexio/nanomdm-agent/internal/config"
)

// ErrCancelled is returned when the user cancels the enrollment dialog.
var ErrCancelled = errors.New("enrollment cancelled by user")

// Prompter abstracts native desktop dialogs (zenity, kdialog) or a terminal fallback.
type Prompter interface {
	Confirm(ctx context.Context, title, body, okLabel, cancelLabel string) (bool, error)
	PromptPassword(ctx context.Context, title, prompt string) (string, bool, error)
	ShowInfo(ctx context.Context, title, body string) error
	ShowError(ctx context.Context, title, body string) error
}

// Escalator runs a privileged nanomdm-agent enroll invocation with profile bytes piped over stdin.
type Escalator interface {
	RunEnroll(ctx context.Context, agentBin string, args []string, profileStdin []byte) (output string, err error)
}

// Options configures RunEnrollGUI.
type Options struct {
	ProfilePath   string
	AgentBin      string
	StateDir      string
	Topic         string
	RequireSigned bool
	Force         bool
	Roots         *x509.CertPool
	Prompter      Prompter
	Escalator     Escalator
	Notify        func(ctx context.Context, title, body string)
}

// RunEnrollGUI guides a desktop user through reviewing and confirming a .mobileconfig
// profile in user space, then escalates via run0/pkexec to execute enrollment as root.
func RunEnrollGUI(ctx context.Context, opts Options) error {
	prompter := opts.Prompter
	if prompter == nil {
		prompter = DetectPrompter()
	}
	escalator := opts.Escalator
	if escalator == nil {
		escalator = NewSystemEscalator()
	}

	if strings.TrimSpace(opts.ProfilePath) == "" {
		msg := "No .mobileconfig file was provided.\n\nOpen a .mobileconfig file from your file manager or pass its path to `nanomdm-agent enroll-gui <file.mobileconfig>`."
		_ = prompter.ShowError(ctx, "NanoMDM Enrollment", msg)
		return errors.New("profile path is required")
	}

	// Read the profile in the unprivileged desktop session so Flatpak browser FUSE paths
	// (/run/user/$UID/doc/...) work seamlessly before escalating to root.
	raw, err := os.ReadFile(opts.ProfilePath)
	if err != nil {
		_ = prompter.ShowError(ctx, "Unable to Open Enrollment Profile", fmt.Sprintf("Could not read %s:\n\n%v", opts.ProfilePath, err))
		return fmt.Errorf("read profile: %w", err)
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

	summary := FormatReviewSummary(ep, opts.ProfilePath)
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

	// Offer to remove the downloaded .mobileconfig if it contained a plaintext SCEP challenge
	// and resides in a writable location under the user's home directory.
	if ep.SCEPChallenge != "" && isRemovableUserDownload(opts.ProfilePath) {
		rmOK, rmErr := prompter.Confirm(ctx, "Remove Downloaded Profile?",
			fmt.Sprintf("This device is now enrolled with %s.\n\nThe file %s contains an embedded SCEP enrollment challenge. Delete it now?",
				ep.ServerURL, opts.ProfilePath),
			"Delete File", "Keep File")
		if rmErr == nil && rmOK {
			_ = os.Remove(opts.ProfilePath)
		}
	}

	doneMsg := fmt.Sprintf("This device is now enrolled in NanoMDM and periodic sync is enabled.\n\nServer: %s", ep.ServerURL)
	if opts.Notify != nil {
		opts.Notify(ctx, "NanoMDM Enrollment Complete", fmt.Sprintf("Enrolled with %s", ep.ServerURL))
	} else {
		sendDesktopNotification(ctx, "NanoMDM Enrollment Complete", fmt.Sprintf("Enrolled with %s", ep.ServerURL))
	}
	_ = prompter.ShowInfo(ctx, "Enrollment Complete", doneMsg)
	return nil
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
func FormatReviewSummary(ep *config.EnrollmentProfile, profilePath string) string {
	var b strings.Builder
	name := ep.DisplayName
	if name == "" {
		name = filepath.Base(profilePath)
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

// SystemEscalator invokes nanomdm-agent enroll directly as root, or escalates via run0 --pipe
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

// BuildCommand returns the executable and argv used to run privileged enrollment.
func (s *SystemEscalator) BuildCommand(agentBin string, enrollArgs []string) (string, []string, error) {
	euidFn := s.EUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	if euidFn() == 0 {
		return agentBin, enrollArgs, nil
	}
	if s.Run0Bin != "" {
		args := []string{"--pipe", "--description=Enroll device in NanoMDM", agentBin}
		args = append(args, enrollArgs...)
		return s.Run0Bin, args, nil
	}
	if s.PkexecBin != "" {
		args := []string{agentBin}
		args = append(args, enrollArgs...)
		return s.PkexecBin, args, nil
	}
	return "", nil, errors.New("neither run0 nor pkexec was found on PATH; run `nanomdm-agent enroll` as root")
}

func (s *SystemEscalator) RunEnroll(ctx context.Context, agentBin string, enrollArgs []string, profileStdin []byte) (string, error) {
	bin, args, err := s.BuildCommand(agentBin, enrollArgs)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = bytes.NewReader(profileStdin)
	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	err = cmd.Run()
	return combined.String(), err
}
