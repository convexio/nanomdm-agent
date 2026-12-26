package desktop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

type fakePrompter struct {
	confirmResults []bool
	confirmBodies  []string
	passwordValue  string
	passwordOK     bool
	infoMessages   []string
	errorMessages  []string
}

func (f *fakePrompter) Confirm(_ context.Context, _, body, _, _ string) (bool, error) {
	f.confirmBodies = append(f.confirmBodies, body)
	if len(f.confirmResults) == 0 {
		return false, nil
	}
	res := f.confirmResults[0]
	f.confirmResults = f.confirmResults[1:]
	return res, nil
}

func (f *fakePrompter) PromptPassword(_ context.Context, _, _ string) (string, bool, error) {
	return f.passwordValue, f.passwordOK, nil
}

func (f *fakePrompter) ShowInfo(_ context.Context, _, body string) error {
	f.infoMessages = append(f.infoMessages, body)
	return nil
}

func (f *fakePrompter) ShowError(_ context.Context, _, body string) error {
	f.errorMessages = append(f.errorMessages, body)
	return nil
}

type escalatorCall struct {
	bin   string
	args  []string
	stdin []byte
}

type fakeEscalator struct {
	called               bool
	calls                []escalatorCall
	gotBin               string
	gotArgs              []string
	gotStdin             []byte
	challengeFileContent string
	returnOutput         string
	returnErr            error
	returnOutputs        []string
	returnErrs           []error
}

func (e *fakeEscalator) RunEnroll(_ context.Context, agentBin string, args []string, profileStdin []byte) (string, error) {
	e.called = true
	e.gotBin = agentBin
	e.gotArgs = append([]string(nil), args...)
	e.gotStdin = append([]byte(nil), profileStdin...)
	idx := len(e.calls)
	e.calls = append(e.calls, escalatorCall{
		bin:   agentBin,
		args:  append([]string(nil), args...),
		stdin: append([]byte(nil), profileStdin...),
	})
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--scep-challenge-file" {
			b, err := os.ReadFile(args[i+1])
			if err == nil {
				e.challengeFileContent = strings.TrimSpace(string(b))
			}
		}
	}
	out := e.returnOutput
	if idx < len(e.returnOutputs) {
		out = e.returnOutputs[idx]
	}
	err := e.returnErr
	if idx < len(e.returnErrs) {
		err = e.returnErrs[idx]
	}
	return out, err
}

const sampleUnsignedProfile = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadDisplayName</key>
	<string>Acme Linux MDM</string>
	<key>PayloadOrganization</key>
	<string>Acme Corp</string>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadContent</key>
			<dict>
				<key>Challenge</key>
				<string>embedded-secret</string>
				<key>Keysize</key>
				<integer>2048</integer>
				<key>URL</key>
				<string>https://mdm.example.org/scep</string>
			</dict>
			<key>PayloadType</key>
			<string>com.apple.security.scep</string>
		</dict>
		<dict>
			<key>PayloadType</key>
			<string>com.apple.mdm</string>
			<key>ServerURL</key>
			<string>https://mdm.example.org/mdm</string>
			<key>SignMessage</key>
			<true/>
		</dict>
	</array>
	<key>PayloadType</key>
	<string>Configuration</string>
</dict>
</plist>`

func TestRunEnrollGUICancelDoesNotEscalate(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "enroll.mobileconfig")
	if err := os.WriteFile(profile, []byte(sampleUnsignedProfile), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &fakePrompter{confirmResults: []bool{false}}
	esc := &fakeEscalator{}
	err := RunEnrollGUI(context.Background(), Options{
		ProfilePath: profile,
		Prompter:    p,
		Escalator:   esc,
		Notify:      func(context.Context, string, string) {},
	})
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("expected ErrCancelled, got %v", err)
	}
	if esc.called {
		t.Fatal("escalator must not be called when user cancels")
	}
	if len(p.confirmBodies) != 1 || !strings.Contains(p.confirmBodies[0], "WARNING: Unsigned configuration profile") {
		t.Fatalf("expected unsigned warning in review prompt, got %v", p.confirmBodies)
	}
}

func TestRunEnrollGUIManualChallengeAndTempFileCleanup(t *testing.T) {
	dir := t.TempDir()
	noChallenge := strings.Replace(sampleUnsignedProfile, "<string>embedded-secret</string>", "<string></string>", 1)
	profile := filepath.Join(dir, "enroll.mobileconfig")
	if err := os.WriteFile(profile, []byte(noChallenge), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &fakePrompter{
		confirmResults: []bool{true},
		passwordValue:  "typed-scep-secret",
		passwordOK:     true,
	}
	esc := &fakeEscalator{}
	err := RunEnrollGUI(context.Background(), Options{
		ProfilePath: profile,
		AgentBin:    "/usr/bin/nanomdm-agent",
		Prompter:    p,
		Escalator:   esc,
		Notify:      func(context.Context, string, string) {},
	})
	if err != nil {
		t.Fatalf("RunEnrollGUI: %v", err)
	}
	if !esc.called {
		t.Fatal("expected escalator to be called")
	}
	if esc.challengeFileContent != "typed-scep-secret" {
		t.Fatalf("expected challenge file to contain typed secret, got %q", esc.challengeFileContent)
	}
	// Verify temp challenge file was deleted after completion
	for i := 0; i < len(esc.gotArgs)-1; i++ {
		if esc.gotArgs[i] == "--scep-challenge-file" {
			if _, statErr := os.Stat(esc.gotArgs[i+1]); !os.IsNotExist(statErr) {
				t.Fatalf("expected temp challenge file %s to be deleted", esc.gotArgs[i+1])
			}
		}
	}
	if len(p.infoMessages) != 1 {
		t.Fatalf("expected success dialog, got %v", p.infoMessages)
	}
}

func TestRunEnrollGUIRequireSigned(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "unsigned.mobileconfig")
	if err := os.WriteFile(profile, []byte(sampleUnsignedProfile), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &fakePrompter{confirmResults: []bool{true}}
	esc := &fakeEscalator{}
	err := RunEnrollGUI(context.Background(), Options{
		ProfilePath:   profile,
		RequireSigned: true,
		Prompter:      p,
		Escalator:     esc,
		Notify:        func(context.Context, string, string) {},
	})
	if err == nil {
		t.Fatal("expected error for unsigned profile with RequireSigned=true")
	}
	if esc.called {
		t.Fatal("escalator must not run for rejected unsigned profile")
	}
	if len(p.errorMessages) != 1 {
		t.Fatalf("expected error dialog, got %v", p.errorMessages)
	}
}

func TestRunEnrollGUISignedVerifiedAndDownloadCleanup(t *testing.T) {
	// Sign sampleUnsignedProfile with a test CA
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Acme Root CA", Organization: []string{"Acme Corp"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "enroll.acme.example", Organization: []string{"Acme Corp"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	leafCert, _ := x509.ParseCertificate(leafDER)

	sd, _ := pkcs7.NewSignedData([]byte(sampleUnsignedProfile))
	_ = sd.AddSigner(leafCert, leafKey, pkcs7.SignerInfoConfig{})
	signedBytes, _ := sd.Finish()

	// Put the profile inside a fake HOME so isRemovableUserDownload triggers
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	profile := filepath.Join(fakeHome, "enroll.mobileconfig")
	if err := os.WriteFile(profile, signedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	// Confirm #1 = Enroll, Confirm #2 = Delete downloaded file
	p := &fakePrompter{confirmResults: []bool{true, true}}
	esc := &fakeEscalator{}
	var notified bool
	err := RunEnrollGUI(context.Background(), Options{
		ProfilePath:   profile,
		RequireSigned: true,
		Roots:         roots,
		Prompter:      p,
		Escalator:     esc,
		Notify:        func(context.Context, string, string) { notified = true },
	})
	if err != nil {
		t.Fatalf("RunEnrollGUI: %v", err)
	}
	if !notified {
		t.Error("expected desktop notification callback")
	}
	if !strings.Contains(p.confirmBodies[0], "Verified signature: enroll.acme.example (Acme Corp)") {
		t.Errorf("expected verified signature badge, got:\n%s", p.confirmBodies[0])
	}
	if _, statErr := os.Stat(profile); !os.IsNotExist(statErr) {
		t.Errorf("expected downloaded profile to be removed after user confirmation")
	}
}

func TestSystemEscalatorBuildCommand(t *testing.T) {
	// Root -> direct invocation
	s := &SystemEscalator{Run0Bin: "/usr/bin/run0", PkexecBin: "/usr/bin/pkexec", EUID: func() int { return 0 }}
	bin, args, err := s.BuildCommand("/usr/bin/nanomdm-agent", []string{"enroll", "--profile", "-"})
	if err != nil || bin != "/usr/bin/nanomdm-agent" || len(args) != 3 {
		t.Fatalf("root build mismatch: bin=%q args=%v err=%v", bin, args, err)
	}

	// Non-root with run0 -> prefers run0 --pipe (SUID-free Polkit on secureblue/Fedora)
	s.EUID = func() int { return 1000 }
	bin, args, err = s.BuildCommand("/usr/bin/nanomdm-agent", []string{"enroll", "--profile", "-"})
	if err != nil || bin != "/usr/bin/run0" || args[0] != "--pipe" {
		t.Fatalf("run0 build mismatch: bin=%q args=%v err=%v", bin, args, err)
	}

	// Non-root without run0 -> falls back to pkexec
	s.Run0Bin = ""
	bin, args, err = s.BuildCommand("/usr/bin/nanomdm-agent", []string{"enroll", "--profile", "-"})
	if err != nil || bin != "/usr/bin/pkexec" || args[0] != "/usr/bin/nanomdm-agent" {
		t.Fatalf("pkexec build mismatch: bin=%q args=%v err=%v", bin, args, err)
	}
}

func TestParseEnrollmentTarget(t *testing.T) {
	// Local file path
	got, err := ParseEnrollmentTarget("/tmp/enroll.mobileconfig", false)
	if err != nil || got.Kind != TargetFile || got.LocalPath != "/tmp/enroll.mobileconfig" {
		t.Fatalf("local path mismatch: %+v err=%v", got, err)
	}

	// file:// URI with percent-encoding
	got, err = ParseEnrollmentTarget("file:///home/user/My%20Downloads/enroll.mobileconfig", false)
	if err != nil || got.Kind != TargetFile || got.LocalPath != "/home/user/My Downloads/enroll.mobileconfig" {
		t.Fatalf("file URI mismatch: %+v err=%v", got, err)
	}

	// nanomdm-enroll:// custom URI scheme
	uri := "nanomdm-enroll://enroll?url=" + url.QueryEscape("https://enroll.example.org/profile?token=abc")
	got, err = ParseEnrollmentTarget(uri, false)
	if err != nil || got.Kind != TargetRemoteURL || got.Host != "enroll.example.org" || got.RemoteURL != "https://enroll.example.org/profile?token=abc" {
		t.Fatalf("nanomdm-enroll URI mismatch: %+v err=%v", got, err)
	}

	// Reject insecure http:// by default
	if _, err := ParseEnrollmentTarget("nanomdm-enroll://enroll?url=http%3A%2F%2Fevil.example%2Fp", false); err == nil {
		t.Fatal("expected http:// to be rejected by default")
	}
	if _, err := ParseEnrollmentTarget("javascript:alert(1)", false); err == nil {
		t.Fatal("expected javascript: scheme to be rejected")
	}
	if _, err := ParseEnrollmentTarget("https://user:pass@enroll.example.org/p", false); err == nil {
		t.Fatal("expected embedded userinfo credentials to be rejected")
	}
	if _, err := ParseEnrollmentTarget("file://evil.example/etc/passwd", false); err == nil {
		t.Fatal("expected remote file:// host to be rejected")
	}
}

func TestRunEnrollGUIRemoteURLSchemeAndRedaction(t *testing.T) {
	var fetched bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched = true
		if r.URL.Query().Get("token") != "one-time-secret" {
			http.Error(w, "missing token", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		_, _ = w.Write([]byte(sampleUnsignedProfile))
	}))
	defer srv.Close()

	uri := "nanomdm-enroll://enroll?url=" + url.QueryEscape(srv.URL+"/profile?token=one-time-secret")

	// Confirm #1 = Download & Review, Confirm #2 = Enroll Device
	p := &fakePrompter{confirmResults: []bool{true, true}}
	esc := &fakeEscalator{}
	err := RunEnrollGUI(context.Background(), Options{
		ProfilePath: uri,
		HTTPClient:  srv.Client(),
		Prompter:    p,
		Escalator:   esc,
		Notify:      func(context.Context, string, string) {},
	})
	if err != nil {
		t.Fatalf("RunEnrollGUI remote: %v", err)
	}
	if !fetched || !esc.called {
		t.Fatalf("expected remote fetch and enroll call: fetched=%v called=%v", fetched, esc.called)
	}
	if strings.Contains(p.confirmBodies[0], "one-time-secret") {
		t.Errorf("pre-fetch confirmation dialog leaked query token: %s", p.confirmBodies[0])
	}
}

func TestRunEnrollGUIRemoteURLCancelBeforeFetch(t *testing.T) {
	var fetched bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched = true
		_, _ = w.Write([]byte(sampleUnsignedProfile))
	}))
	defer srv.Close()

	uri := "nanomdm-enroll://enroll?url=" + url.QueryEscape(srv.URL+"/profile")
	p := &fakePrompter{confirmResults: []bool{false}}
	esc := &fakeEscalator{}
	err := RunEnrollGUI(context.Background(), Options{
		ProfilePath: uri,
		HTTPClient:  srv.Client(),
		Prompter:    p,
		Escalator:   esc,
		Notify:      func(context.Context, string, string) {},
	})
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("expected ErrCancelled, got %v", err)
	}
	if fetched || esc.called {
		t.Fatalf("must not hit remote server or escalate when pre-fetch confirmation is cancelled")
	}
}

func TestRunEnrollGUIOneFlowLUKSEscrow(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "enroll.mobileconfig")
	if err := os.WriteFile(profile, []byte(sampleUnsignedProfile), 0o600); err != nil {
		t.Fatal(err)
	}

	// Confirm #1 = Enroll Device, Confirm #2 = Escrow LUKS2 Recovery Key
	p := &fakePrompter{
		confirmResults: []bool{true, true},
		passwordValue:  "my-disk-passphrase",
		passwordOK:     true,
	}
	esc := &fakeEscalator{
		returnOutputs: []string{
			`{"level":"INFO","msg":"enrollment complete"}` + "\n" + `{"level":"INFO","msg":"activation complete","luks_enabled":true,"escrow_cert_present":true,"luks_escrowed":false,"luks_escrow_ready":true}` + "\n",
			`{"level":"INFO","msg":"LUKS2 recovery key escrowed"}` + "\n",
		},
	}
	var notifyBody string
	err := RunEnrollGUI(context.Background(), Options{
		ProfilePath: profile,
		StateDir:    "/var/lib/nanomdm-agent",
		Prompter:    p,
		Escalator:   esc,
		Notify:      func(_ context.Context, _, body string) { notifyBody = body },
	})
	if err != nil {
		t.Fatalf("RunEnrollGUI with LUKS escrow: %v", err)
	}
	if len(esc.calls) != 2 {
		t.Fatalf("expected 2 privileged calls (enroll + luks-escrow), got %d", len(esc.calls))
	}
	luksCall := esc.calls[1]
	if luksCall.args[0] != "luks-escrow" || strings.TrimSpace(string(luksCall.stdin)) != "my-disk-passphrase" {
		t.Fatalf("unexpected luks-escrow call: args=%v stdin=%q", luksCall.args, string(luksCall.stdin))
	}
	if !strings.Contains(notifyBody, "LUKS2 recovery key escrowed") {
		t.Errorf("expected LUKS2 escrow status in notification, got %q", notifyBody)
	}
	if len(p.infoMessages) != 1 || !strings.Contains(p.infoMessages[0], "LUKS2 Disk Recovery Key: Escrowed to MDM") {
		t.Errorf("expected LUKS2 escrow status in completion dialog, got %v", p.infoMessages)
	}
}
