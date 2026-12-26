package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

func TestParseMobileConfig(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadContent</key>
			<dict>
				<key>Challenge</key>
				<string>test-challenge-123</string>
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
			<key>CheckInURL</key>
			<string>https://mdm.example.org/checkin</string>
			<key>SignMessage</key>
			<true/>
			<key>Topic</key>
			<string>com.apple.mgmt.External.test</string>
		</dict>
	</array>
	<key>PayloadType</key>
	<string>Configuration</string>
</dict>
</plist>`)

	ep, err := ParseMobileConfig(raw)
	if err != nil {
		t.Fatalf("ParseMobileConfig: %v", err)
	}
	if ep.SCEPURL != "https://mdm.example.org/scep" {
		t.Errorf("SCEPURL = %q", ep.SCEPURL)
	}
	if ep.SCEPChallenge != "test-challenge-123" {
		t.Errorf("SCEPChallenge = %q", ep.SCEPChallenge)
	}
	if ep.SCEPKeySize != 2048 {
		t.Errorf("SCEPKeySize = %d", ep.SCEPKeySize)
	}
	if ep.ServerURL != "https://mdm.example.org/mdm" {
		t.Errorf("ServerURL = %q", ep.ServerURL)
	}
	if ep.CheckInURL != "https://mdm.example.org/checkin" {
		t.Errorf("CheckInURL = %q", ep.CheckInURL)
	}
	if !ep.SignMessage {
		t.Errorf("expected SignMessage=true")
	}
}

func TestSaveAndLoadConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		ServerURL:   "https://mdm.example.org/mdm",
		Topic:       DefaultLinuxTopic,
		SignMessage: true,
		UDID:        "11111111-2222-3333-4444-555555555555",
		StateDir:    dir,
	}
	if err := Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("config.json perm = %o, want 0600", perm)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.UDID != cfg.UDID || loaded.ServerURL != cfg.ServerURL {
		t.Errorf("loaded mismatch: %+v", loaded)
	}
}

func TestParseMobileConfigSignedAndMetadata(t *testing.T) {
	rawXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadDisplayName</key>
	<string>Example Corporate MDM</string>
	<key>PayloadOrganization</key>
	<string>Example Corp</string>
	<key>PayloadDescription</key>
	<string>Enrolls Linux and macOS workstations.</string>
	<key>PayloadIdentifier</key>
	<string>com.example.mdm.enroll</string>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadContent</key>
			<dict>
				<key>Challenge</key>
				<string>signed-challenge-xyz</string>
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
			<key>CheckInURL</key>
			<string>https://mdm.example.org/checkin</string>
			<key>SignMessage</key>
			<true/>
		</dict>
	</array>
	<key>PayloadType</key>
	<string>Configuration</string>
</dict>
</plist>`)

	// Create self-signed test CA + signer certificate
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Example MDM Root CA", Organization: []string{"Example Corp"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "mdm.example.org", Organization: []string{"Example Corp"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	sd, err := pkcs7.NewSignedData(rawXML)
	if err != nil {
		t.Fatalf("NewSignedData: %v", err)
	}
	if err := sd.AddSigner(leafCert, leafKey, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatalf("AddSigner: %v", err)
	}
	signedDER, err := sd.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}

	// 1. Trusted root pool -> Signed=true, Verified=true
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	ep, err := ParseMobileConfigWithRoots(signedDER, roots)
	if err != nil {
		t.Fatalf("ParseMobileConfigWithRoots (trusted): %v", err)
	}
	if !ep.Signed || !ep.Verified {
		t.Fatalf("expected Signed=true Verified=true, got Signed=%v Verified=%v VerifyError=%q", ep.Signed, ep.Verified, ep.VerifyError)
	}
	if ep.DisplayName != "Example Corporate MDM" || ep.Organization != "Example Corp" {
		t.Errorf("unexpected metadata: %+v", ep)
	}
	if ep.SignerCommonName != "mdm.example.org" || ep.SignerOrg != "Example Corp" {
		t.Errorf("unexpected signer: CN=%q O=%q", ep.SignerCommonName, ep.SignerOrg)
	}

	// 2. Empty root pool -> Signed=true, Verified=false, non-empty VerifyError
	untrusted, err := ParseMobileConfigWithRoots(signedDER, x509.NewCertPool())
	if err != nil {
		t.Fatalf("ParseMobileConfigWithRoots (untrusted): %v", err)
	}
	if !untrusted.Signed || untrusted.Verified || untrusted.VerifyError == "" {
		t.Fatalf("expected Signed=true Verified=false with VerifyError, got %+v", untrusted)
	}

	// 3. Tampered signed payload -> error
	tampered := bytes.Replace(append([]byte(nil), signedDER...), []byte("mdm.example.org/mdm"), []byte("evil.example.co/mdm"), 1)
	if _, err := ParseMobileConfigWithRoots(tampered, roots); err == nil {
		t.Fatal("expected tampered signed mobileconfig to fail verification")
	}
}
