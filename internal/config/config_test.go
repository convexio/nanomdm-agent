package config

import (
	"os"
	"path/filepath"
	"testing"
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
