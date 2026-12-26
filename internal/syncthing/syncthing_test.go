package syncthing

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestMergeConfigNonDestructive(t *testing.T) {
	live := map[string]any{
		"options": map[string]any{
			"urAccepted":            1,
			"crashReportingEnabled": true,
			"autoUpgradeIntervalH":  12,
			"extraUserSetting":      "keep-me",
		},
		"gui": map[string]any{
			"address": "0.0.0.0:8384",
			"apiKey":  "secret-api-key-never-touch",
		},
		"devices": []any{
			map[string]any{"deviceID": "DEV-HUB", "name": "old-hub-name"},
			map[string]any{"deviceID": "DEV-PERSONAL", "name": "MyPhone"},
		},
		"folders": []any{
			map[string]any{
				"id":    "personal-roms",
				"label": "ROMs",
				"path":  "~/ROMs",
				"type":  "sendreceive",
				"devices": []any{
					map[string]any{"deviceID": "DEV-HUB"},
					map[string]any{"deviceID": "DEV-PERSONAL"},
				},
			},
			map[string]any{
				"id":    "knxmg-fgwtb",
				"label": "OldLabel",
				"path":  "~/Sync/Convexio",
				"type":  "sendreceive",
				"devices": []any{
					map[string]any{"deviceID": "DEV-HUB", "encryptionPassword": "keep"},
					map[string]any{"deviceID": "DEV-STALE"},
				},
			},
		},
	}

	spec := Spec{
		GUIAddress: "127.0.0.1:8384",
		Options: map[string]any{
			"urAccepted":            -1,
			"crashReportingEnabled": false,
			"autoUpgradeIntervalH":  0,
		},
		Devices: []DeviceSpec{
			{DeviceID: "DEV-HUB", Name: "sync-hub"},
			{DeviceID: "DEV-MAC", Name: "Workstation-A"},
		},
		Folders: []FolderSpec{
			{
				ID:        "knxmg-fgwtb",
				Label:     "TeamSync",
				Path:      "~/Sync/TeamSync",
				Type:      "sendreceive",
				DeviceIDs: []string{"DEV-HUB", "DEV-MAC"},
			},
		},
	}

	updated, changes := MergeConfig(live, spec)
	if len(changes) == 0 {
		t.Fatal("expected changes on first merge")
	}

	// Verify API key untouched
	gui := updated["gui"].(map[string]any)
	if gui["apiKey"] != "secret-api-key-never-touch" {
		t.Errorf("gui.apiKey was altered: %v", gui["apiKey"])
	}
	if gui["address"] != "127.0.0.1:8384" {
		t.Errorf("gui.address = %v", gui["address"])
	}

	// Verify personal device and personal folder preserved
	devs := sliceOfMaps(updated["devices"])
	if len(devs) != 3 {
		t.Fatalf("expected 3 devices (2 managed + 1 personal), got %d", len(devs))
	}
	folders := sliceOfMaps(updated["folders"])
	if len(folders) != 2 {
		t.Fatalf("expected 2 folders (1 personal + 1 managed), got %d", len(folders))
	}
	for _, f := range folders {
		if f["id"] == "knxmg-fgwtb" {
			fdevs := sliceOfMaps(f["devices"])
			if len(fdevs) != 2 {
				t.Fatalf("expected 2 peers on managed folder, got %d", len(fdevs))
			}
			// Verify per-device field (encryptionPassword) preserved on DEV-HUB
			for _, fd := range fdevs {
				if fd["deviceID"] == "DEV-HUB" && fd["encryptionPassword"] != "keep" {
					t.Errorf("expected encryptionPassword preserved on DEV-HUB, got %v", fd)
				}
			}
		}
	}

	// Second merge must be 100% idempotent (zero changes)
	_, changes2 := MergeConfig(updated, spec)
	if len(changes2) != 0 {
		t.Errorf("expected idempotent second merge, got changes: %v", changes2)
	}
}

func TestReconcileEndToEndAndSymlinkSafety(t *testing.T) {
	var (
		mu       sync.Mutex
		putCount int
		liveCfg  = map[string]any{
			"options": map[string]any{"urAccepted": 0},
			"gui":     map[string]any{"address": "127.0.0.1:8384", "apiKey": "test-key-123"},
			"devices": []any{map[string]any{"deviceID": "SELF-ID", "name": "old"}},
			"folders": []any{},
		}
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "test-key-123" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/rest/config":
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(liveCfg)
				return
			}
			if r.Method == http.MethodPut {
				body, _ := io.ReadAll(r.Body)
				var next map[string]any
				if err := json.Unmarshal(body, &next); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				liveCfg = next
				putCount++
				w.WriteHeader(http.StatusOK)
				return
			}
		case "/rest/system/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"myID": "SELF-ID"})
		case "/rest/system/version":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": "v2.2.0"})
		case "/rest/system/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connections": map[string]any{
					"SELF-ID": map[string]any{"connected": false},
					"PEER-1":  map[string]any{"connected": true},
				},
			})
		case "/rest/db/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": 0})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	home := t.TempDir()
	cfgPath := filepath.Join(home, "config.xml")
	addr := strings.TrimPrefix(srv.URL, "http://")
	xmlBody := `<configuration><gui><address>` + addr + `</address><apikey>test-key-123</apikey></gui></configuration>`
	if err := os.WriteFile(cfgPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	syncDir := filepath.Join(home, "Sync", "Convexio")
	if err := os.MkdirAll(syncDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(syncDir, ".stignore"), []byte(".DS_Store\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	spec := Spec{
		ConfigPath: cfgPath,
		Options:    map[string]any{"urAccepted": -1},
		Devices:    []DeviceSpec{{DeviceID: "SELF-ID", Name: "sync-hub"}},
		Folders: []FolderSpec{{
			ID:        "knxmg-fgwtb",
			Label:     "TeamSync",
			Path:      syncDir,
			Type:      "sendreceive",
			DeviceIDs: []string{"SELF-ID"},
		}},
		Stignore: map[string][]string{
			syncDir: {"#include Notes/.stignore"},
		},
	}

	res, err := Reconcile(context.Background(), spec, srv.Client())
	if err != nil {
		t.Fatalf("Reconcile #1: %v", err)
	}
	if !res.Changed || putCount != 1 {
		t.Fatalf("expected 1 PUT on first reconcile, got changed=%v putCount=%d", res.Changed, putCount)
	}

	// Verify .stignore preserved existing user line and appended required line
	stBytes, err := os.ReadFile(filepath.Join(syncDir, ".stignore"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(stBytes); got != ".DS_Store\n#include Notes/.stignore\n" {
		t.Errorf("unexpected .stignore content: %q", got)
	}

	// Second reconcile must be a no-op (no PUT!)
	res2, err := Reconcile(context.Background(), spec, srv.Client())
	if err != nil {
		t.Fatalf("Reconcile #2: %v", err)
	}
	if res2.Changed || putCount != 1 {
		t.Fatalf("expected no-op second reconcile, got changed=%v putCount=%d changes=%v", res2.Changed, putCount, res2.Changes)
	}

	// Status collection
	st, err := CollectStatus(context.Background(), spec, srv.Client())
	if err != nil {
		t.Fatalf("CollectStatus: %v", err)
	}
	if !st.Running || st.DeviceID != "SELF-ID" || st.Version != "v2.2.0" || st.ConnectedPeers != 1 || st.FolderCount != 1 || st.FolderErrors != 0 {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Symlink safety: refusing symlinked .stignore
	victim := filepath.Join(home, "victim.txt")
	_ = os.WriteFile(victim, []byte("original\n"), 0o600)
	evilDir := filepath.Join(home, "Evil")
	_ = os.MkdirAll(evilDir, 0o755)
	_ = os.Symlink(victim, filepath.Join(evilDir, ".stignore"))
	if _, err := ReconcileStignore(home, os.Getuid(), os.Getgid(), map[string][]string{evilDir: {"*.tmp"}}); err == nil {
		t.Fatal("expected symlinked .stignore to be rejected")
	}
}
