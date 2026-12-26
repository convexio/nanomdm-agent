package syncthing

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Spec is the DDM payload for com.apple.configuration.x-linux.syncthing.
// It contains zero secrets: only public Syncthing device IDs, folder topology,
// hardening options, GUI bind address, and additive .stignore entries.
type Spec struct {
	User       string              `json:"user,omitempty"`
	ConfigPath string              `json:"config_path,omitempty"`
	GUIAddress string              `json:"gui_address,omitempty"`
	Options    map[string]any      `json:"options,omitempty"`
	Devices    []DeviceSpec        `json:"devices,omitempty"`
	Folders    []FolderSpec        `json:"folders,omitempty"`
	Stignore   map[string][]string `json:"stignore,omitempty"`
}

// DeviceSpec represents a managed Syncthing peer device entry.
type DeviceSpec struct {
	DeviceID string `json:"deviceID"`
	Name     string `json:"name"`
}

// FolderSpec represents a managed Syncthing folder entry.
type FolderSpec struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Path      string   `json:"path"`
	Type      string   `json:"type,omitempty"`
	DeviceIDs []string `json:"device_ids"`
}

// ReconcileResult reports what changed during a Syncthing reconciliation pass.
type ReconcileResult struct {
	ConfigPath string
	Changed    bool
	Changes    []string
}

// Status holds live Syncthing health and identity telemetry reported to KMFDDM.
type Status struct {
	Running        bool   `json:"running"`
	DeviceID       string `json:"device_id,omitempty"`
	Version        string `json:"version,omitempty"`
	ConnectedPeers int    `json:"connected_peers"`
	FolderCount    int    `json:"folder_count"`
	FolderErrors   int    `json:"folder_errors"`
}

type xmlConfig struct {
	GUI struct {
		Address string `xml:"address"`
		APIKey  string `xml:"apikey"`
	} `xml:"gui"`
}

// TargetAccount holds resolved user/filesystem info for a Syncthing instance.
type TargetAccount struct {
	Username   string
	HomeDir    string
	UID        int
	GID        int
	ConfigPath string
}

// ResolveTarget resolves the target user's home directory, UID/GID, and Syncthing config.xml path.
func ResolveTarget(spec Spec) (*TargetAccount, error) {
	var (
		u   *user.User
		err error
	)
	if strings.TrimSpace(spec.User) != "" {
		u, err = user.Lookup(strings.TrimSpace(spec.User))
		if err != nil {
			return nil, fmt.Errorf("lookup syncthing user %q: %w", spec.User, err)
		}
	} else {
		u, err = user.Current()
		if err != nil {
			return nil, fmt.Errorf("resolve current user: %w", err)
		}
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, fmt.Errorf("parse gid %q: %w", u.Gid, err)
	}

	cfgPath := strings.TrimSpace(spec.ConfigPath)
	if cfgPath != "" {
		cfgPath = expandHome(cfgPath, u.HomeDir)
	} else {
		// Syncthing >= 1.27 uses XDG state dir (~/.local/state/syncthing); older installs use ~/.config/syncthing.
		candidates := []string{
			filepath.Join(u.HomeDir, ".local", "state", "syncthing", "config.xml"),
			filepath.Join(u.HomeDir, ".config", "syncthing", "config.xml"),
		}
		for _, c := range candidates {
			if _, stErr := os.Lstat(c); stErr == nil {
				cfgPath = c
				break
			}
		}
		if cfgPath == "" {
			cfgPath = candidates[0]
		}
	}

	return &TargetAccount{
		Username:   u.Username,
		HomeDir:    u.HomeDir,
		UID:        uid,
		GID:        gid,
		ConfigPath: cfgPath,
	}, nil
}

// ReadGUIAuth reads the local Syncthing GUI bind address and API key from config.xml
// using O_NOFOLLOW so a symlink inside a user's home directory cannot trick root into
// reading unrelated host files.
func ReadGUIAuth(configPath string) (addr, apiKey string, err error) {
	f, err := os.OpenFile(configPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", "", fmt.Errorf("open syncthing config %s: %w", configPath, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("syncthing config %s is not a regular file", configPath)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return "", "", fmt.Errorf("read syncthing config %s: %w", configPath, err)
	}
	var parsed xmlConfig
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return "", "", fmt.Errorf("parse syncthing config %s: %w", configPath, err)
	}
	apiKey = strings.TrimSpace(parsed.GUI.APIKey)
	if apiKey == "" {
		return "", "", fmt.Errorf("syncthing config %s missing <gui><apikey>", configPath)
	}
	addr = normalizeLoopbackAddr(strings.TrimSpace(parsed.GUI.Address))
	return addr, apiKey, nil
}

func normalizeLoopbackAddr(addr string) string {
	if addr == "" {
		return "127.0.0.1:8384"
	}
	if strings.HasPrefix(addr, "0.0.0.0:") {
		return "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	}
	if strings.HasPrefix(addr, "[::]:") {
		return "127.0.0.1:" + strings.TrimPrefix(addr, "[::]:")
	}
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	return addr
}

// Reconcile non-destructively reconciles a local Syncthing instance's live /rest/config
// and declared .stignore files against spec.
func Reconcile(ctx context.Context, spec Spec, client *http.Client) (*ReconcileResult, error) {
	target, err := ResolveTarget(spec)
	if err != nil {
		return nil, err
	}
	addr, apiKey, err := ReadGUIAuth(target.ConfigPath)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	baseURL := "http://" + addr
	liveBytes, err := doSyncthingRequest(ctx, client, http.MethodGet, baseURL+"/rest/config", apiKey, nil)
	if err != nil {
		return nil, fmt.Errorf("get syncthing /rest/config: %w", err)
	}
	var live map[string]any
	if err := json.Unmarshal(liveBytes, &live); err != nil {
		return nil, fmt.Errorf("decode syncthing /rest/config: %w", err)
	}

	updated, cfgChanges := MergeConfig(live, spec)
	if len(cfgChanges) > 0 {
		payload, err := json.Marshal(updated)
		if err != nil {
			return nil, fmt.Errorf("encode updated syncthing config: %w", err)
		}
		if _, err := doSyncthingRequest(ctx, client, http.MethodPut, baseURL+"/rest/config", apiKey, payload); err != nil {
			return nil, fmt.Errorf("put syncthing /rest/config: %w", err)
		}
	}

	stChanges, err := ReconcileStignore(target.HomeDir, target.UID, target.GID, spec.Stignore)
	if err != nil {
		return nil, err
	}

	allChanges := append(cfgChanges, stChanges...)
	return &ReconcileResult{
		ConfigPath: target.ConfigPath,
		Changed:    len(allChanges) > 0,
		Changes:    allChanges,
	}, nil
}

// MergeConfig applies spec non-destructively onto a live /rest/config JSON object.
// Guarantees:
//   - Never touches cert.pem/key.pem or gui.apiKey/user/password.
//   - Never deletes unmanaged peers or undeclared personal folders.
//   - Reconciles declared options, gui.address, canonical peer names, and declared folder memberships.
func MergeConfig(live map[string]any, spec Spec) (map[string]any, []string) {
	cfg := cloneMap(live)
	var changes []string

	// 1. Options
	if len(spec.Options) > 0 {
		opts := ensureMap(cfg, "options")
		keys := make([]string, 0, len(spec.Options))
		for k := range spec.Options {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			want := spec.Options[k]
			cur := opts[k]
			if !jsonEqual(cur, want) {
				opts[k] = want
				changes = append(changes, fmt.Sprintf("options.%s: %v -> %v", k, cur, want))
			}
		}
	}

	// 2. GUI address (preserve apiKey/user/password/tls)
	if strings.TrimSpace(spec.GUIAddress) != "" {
		gui := ensureMap(cfg, "gui")
		curAddr, _ := gui["address"].(string)
		if curAddr != spec.GUIAddress {
			gui["address"] = spec.GUIAddress
			changes = append(changes, fmt.Sprintf("gui.address: %q -> %q", curAddr, spec.GUIAddress))
		}
	}

	// 3. Devices (additive + canonical display name; never delete unmanaged peers)
	devices := sliceOfMaps(cfg["devices"])
	devByID := make(map[string]map[string]any, len(devices))
	for _, d := range devices {
		if id, _ := d["deviceID"].(string); id != "" {
			devByID[id] = d
		}
	}
	for _, want := range spec.Devices {
		if want.DeviceID == "" {
			continue
		}
		if existing, ok := devByID[want.DeviceID]; ok {
			curName, _ := existing["name"].(string)
			if want.Name != "" && curName != want.Name {
				existing["name"] = want.Name
				changes = append(changes, fmt.Sprintf("~ device name (%s): %q -> %q", shortID(want.DeviceID), curName, want.Name))
			}
		} else {
			newDev := map[string]any{
				"deviceID":    want.DeviceID,
				"name":        want.Name,
				"addresses":   []any{"dynamic"},
				"compression": "metadata",
				"introducer":  false,
				"paused":      false,
			}
			devices = append(devices, newDev)
			devByID[want.DeviceID] = newDev
			changes = append(changes, fmt.Sprintf("+ device %s (%s)", want.Name, shortID(want.DeviceID)))
		}
	}
	cfg["devices"] = mapsToAnySlice(devices)

	idToName := make(map[string]string, len(devices))
	for _, d := range devices {
		id, _ := d["deviceID"].(string)
		name, _ := d["name"].(string)
		if id != "" {
			if name == "" {
				name = shortID(id)
			}
			idToName[id] = name
		}
	}

	// 4. Folders (update declared folders; never delete undeclared personal folders)
	folders := sliceOfMaps(cfg["folders"])
	folderByID := make(map[string]map[string]any, len(folders))
	for _, f := range folders {
		if id, _ := f["id"].(string); id != "" {
			folderByID[id] = f
		}
	}
	for _, want := range spec.Folders {
		if want.ID == "" {
			continue
		}
		wantType := want.Type
		if wantType == "" {
			wantType = "sendreceive"
		}
		wantIDs := uniqueSorted(want.DeviceIDs)

		existing, ok := folderByID[want.ID]
		if !ok {
			devEntries := make([]any, 0, len(wantIDs))
			for _, did := range wantIDs {
				devEntries = append(devEntries, map[string]any{"deviceID": did})
			}
			newFolder := map[string]any{
				"id":               want.ID,
				"label":            want.Label,
				"path":             want.Path,
				"type":             wantType,
				"devices":          devEntries,
				"rescanIntervalS":  3600,
				"fsWatcherEnabled": true,
				"fsWatcherDelayS":  10,
				"paused":           false,
			}
			folders = append(folders, newFolder)
			folderByID[want.ID] = newFolder
			changes = append(changes, fmt.Sprintf("+ folder [%s] %q path=%s peers=%d", want.ID, want.Label, want.Path, len(wantIDs)))
			continue
		}

		if curLabel, _ := existing["label"].(string); want.Label != "" && curLabel != want.Label {
			existing["label"] = want.Label
			changes = append(changes, fmt.Sprintf("~ folder [%s] label: %q -> %q", want.ID, curLabel, want.Label))
		}
		if curType, _ := existing["type"].(string); curType != wantType {
			existing["type"] = wantType
			changes = append(changes, fmt.Sprintf("~ folder [%s] type: %q -> %q", want.ID, curType, wantType))
		}

		curDevs := sliceOfMaps(existing["devices"])
		existingByID := make(map[string]map[string]any, len(curDevs))
		curIDs := make([]string, 0, len(curDevs))
		for _, d := range curDevs {
			if id, _ := d["deviceID"].(string); id != "" {
				existingByID[id] = d
				curIDs = append(curIDs, id)
			}
		}
		curIDs = uniqueSorted(curIDs)
		if !stringSlicesEqual(curIDs, wantIDs) {
			curSet := toSet(curIDs)
			wantSet := toSet(wantIDs)
			for _, id := range wantIDs {
				if !curSet[id] {
					changes = append(changes, fmt.Sprintf("+ folder [%s] peer %s", want.ID, lookupOrShort(idToName, id)))
				}
			}
			for _, id := range curIDs {
				if !wantSet[id] {
					changes = append(changes, fmt.Sprintf("- folder [%s] peer %s", want.ID, lookupOrShort(idToName, id)))
				}
			}
			merged := make([]any, 0, len(wantIDs))
			for _, id := range wantIDs {
				if prev, exists := existingByID[id]; exists {
					merged = append(merged, prev)
				} else {
					merged = append(merged, map[string]any{"deviceID": id})
				}
			}
			existing["devices"] = merged
		}
	}
	cfg["folders"] = mapsToAnySlice(folders)
	return cfg, changes
}

// MergeStignoreLines ensures every required line is present in .stignore without deleting user-added lines.
func MergeStignoreLines(existing string, required []string) (string, []string) {
	var lines []string
	if existing != "" {
		lines = strings.Split(strings.TrimRight(existing, "\r\n"), "\n")
	}
	present := make(map[string]bool, len(lines))
	for _, l := range lines {
		present[strings.TrimSpace(l)] = true
	}
	var added []string
	for _, req := range required {
		trimmed := strings.TrimSpace(req)
		if trimmed == "" || present[trimmed] {
			continue
		}
		lines = append(lines, req)
		present[trimmed] = true
		added = append(added, req)
	}
	if len(lines) == 0 {
		return "", nil
	}
	return strings.Join(lines, "\n") + "\n", added
}

// ReconcileStignore additively reconciles declared .stignore files inside user folder paths,
// enforcing symlink safety (O_NOFOLLOW + containment checks) and user UID/GID ownership.
func ReconcileStignore(homeDir string, uid, gid int, stignore map[string][]string) ([]string, error) {
	if len(stignore) == 0 {
		return nil, nil
	}
	paths := make([]string, 0, len(stignore))
	for p := range stignore {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var changes []string
	isRoot := os.Geteuid() == 0
	for _, rawPath := range paths {
		reqLines := stignore[rawPath]
		if len(reqLines) == 0 {
			continue
		}
		dir := expandHome(rawPath, homeDir)
		if err := ensureOwnedDir(dir, homeDir, uid, gid, isRoot); err != nil {
			return changes, fmt.Errorf("prepare syncthing folder %s: %w", dir, err)
		}

		stPath := filepath.Join(dir, ".stignore")
		existingText, err := readRegularNoFollow(stPath)
		if err != nil && !os.IsNotExist(err) {
			return changes, fmt.Errorf("read %s: %w", stPath, err)
		}
		merged, added := MergeStignoreLines(existingText, reqLines)
		if len(added) == 0 {
			continue
		}
		if err := writeFileNoFollowOwned(stPath, []byte(merged), 0o644, uid, gid, isRoot); err != nil {
			return changes, fmt.Errorf("write %s: %w", stPath, err)
		}
		for _, line := range added {
			changes = append(changes, fmt.Sprintf("+ .stignore (%s): %s", rawPath, line))
		}
	}
	return changes, nil
}

// CollectStatus queries live Syncthing identity and peer/folder health from the local REST API.
func CollectStatus(ctx context.Context, spec Spec, client *http.Client) (*Status, error) {
	target, err := ResolveTarget(spec)
	if err != nil {
		return nil, err
	}
	addr, apiKey, err := ReadGUIAuth(target.ConfigPath)
	if err != nil {
		return &Status{Running: false}, err
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	baseURL := "http://" + addr

	sysRaw, err := doSyncthingRequest(ctx, client, http.MethodGet, baseURL+"/rest/system/status", apiKey, nil)
	if err != nil {
		return &Status{Running: false}, err
	}
	var sysResp struct {
		MyID string `json:"myID"`
	}
	if err := json.Unmarshal(sysRaw, &sysResp); err != nil {
		return &Status{Running: false}, err
	}

	st := &Status{
		Running:  true,
		DeviceID: strings.TrimSpace(sysResp.MyID),
	}

	if verRaw, err := doSyncthingRequest(ctx, client, http.MethodGet, baseURL+"/rest/system/version", apiKey, nil); err == nil {
		var verResp struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(verRaw, &verResp) == nil {
			st.Version = strings.TrimSpace(verResp.Version)
		}
	}

	if connRaw, err := doSyncthingRequest(ctx, client, http.MethodGet, baseURL+"/rest/system/connections", apiKey, nil); err == nil {
		var connResp struct {
			Connections map[string]struct {
				Connected bool `json:"connected"`
			} `json:"connections"`
		}
		if json.Unmarshal(connRaw, &connResp) == nil {
			for did, c := range connResp.Connections {
				if did != st.DeviceID && c.Connected {
					st.ConnectedPeers++
				}
			}
		}
	}

	if cfgRaw, err := doSyncthingRequest(ctx, client, http.MethodGet, baseURL+"/rest/config", apiKey, nil); err == nil {
		var cfgResp struct {
			Folders []struct {
				ID string `json:"id"`
			} `json:"folders"`
		}
		if json.Unmarshal(cfgRaw, &cfgResp) == nil {
			st.FolderCount = len(cfgResp.Folders)
			for _, f := range cfgResp.Folders {
				if f.ID == "" {
					continue
				}
				dbURL := baseURL + "/rest/db/status?folder=" + url.QueryEscape(f.ID)
				if dbRaw, err := doSyncthingRequest(ctx, client, http.MethodGet, dbURL, apiKey, nil); err == nil {
					var dbResp struct {
						Errors int `json:"errors"`
					}
					if json.Unmarshal(dbRaw, &dbResp) == nil && dbResp.Errors > 0 {
						st.FolderErrors += dbResp.Errors
					}
				}
			}
		}
	}

	return st, nil
}

func doSyncthingRequest(ctx context.Context, client *http.Client, method, endpoint, apiKey string, body []byte) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, endpoint, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func expandHome(p, homeDir string) string {
	if p == "~" {
		return homeDir
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(homeDir, strings.TrimPrefix(p, "~/"))
	}
	return p
}

func ensureOwnedDir(dir, homeDir string, uid, gid int, isRoot bool) error {
	cleanDir := filepath.Clean(dir)
	cleanHome := filepath.Clean(homeDir)
	if !filepath.IsAbs(cleanDir) {
		return fmt.Errorf("folder path %q must be absolute", dir)
	}
	// If the directory already exists, ensure it is a real directory (not a symlink escape).
	if info, err := os.Lstat(cleanDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked syncthing folder %s", cleanDir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", cleanDir)
		}
		if cleanHome != "" && strings.HasPrefix(cleanDir, cleanHome+string(filepath.Separator)) {
			realHome, err1 := filepath.EvalSymlinks(cleanHome)
			realDir, err2 := filepath.EvalSymlinks(cleanDir)
			if err1 == nil && err2 == nil && realDir != realHome && !strings.HasPrefix(realDir, realHome+string(filepath.Separator)) {
				return fmt.Errorf("folder %s resolves outside user home %s", cleanDir, cleanHome)
			}
		}
		return nil
	}

	// Create missing path components and assign user ownership when running as root.
	var toCreate []string
	cur := cleanDir
	for {
		if _, err := os.Lstat(cur); err == nil {
			break
		}
		toCreate = append(toCreate, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if err := os.MkdirAll(cleanDir, 0o755); err != nil {
		return err
	}
	if isRoot {
		for _, created := range toCreate {
			_ = os.Lchown(created, uid, gid)
		}
	}
	return nil
}

func readRegularNoFollow(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func writeFileNoFollowOwned(dst string, data []byte, perm os.FileMode, uid, gid int, isRoot bool) error {
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", dst)
		}
	}
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".stignore.nanomdm-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if isRoot {
		if err := tmp.Chown(uid, gid); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func cloneMap(in map[string]any) map[string]any {
	b, _ := json.Marshal(in)
	out := make(map[string]any)
	_ = json.Unmarshal(b, &out)
	return out
}

func ensureMap(parent map[string]any, key string) map[string]any {
	if m, ok := parent[key].(map[string]any); ok && m != nil {
		return m
	}
	m := make(map[string]any)
	parent[key] = m
	return m
}

func sliceOfMaps(v any) []map[string]any {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func mapsToAnySlice(in []map[string]any) []any {
	out := make([]any, len(in))
	for i, m := range in {
		out[i] = m
	}
	return out
}

func jsonEqual(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ab, bb)
}

func uniqueSorted(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func toSet(in []string) map[string]bool {
	s := make(map[string]bool, len(in))
	for _, v := range in {
		s[v] = true
	}
	return s
}

func shortID(id string) string {
	if len(id) > 15 {
		return id[:15] + "..."
	}
	return id
}

func lookupOrShort(m map[string]string, id string) string {
	if n := m[id]; n != "" {
		return n
	}
	return shortID(id)
}
