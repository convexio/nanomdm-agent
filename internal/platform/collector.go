package platform

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// Runner abstracts external command execution for testing.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner invokes real OS commands via os/exec.
type ExecRunner struct{}

// Run executes name with args and returns stdout.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.Output()
}

// InstalledApp represents an installed RPM or Flatpak package.
type InstalledApp struct {
	Identifier   string `plist:"Identifier"`
	Name         string `plist:"Name"`
	Version      string `plist:"Version"`
	ShortVersion string `plist:"ShortVersion,omitempty"`
}

// SecurityState summarizes Linux workstation security posture.
type SecurityState struct {
	LUKSEnabled     bool   `json:"luks_enabled"`
	SELinuxMode     string `json:"selinux_mode"`
	AppArmorEnabled bool   `json:"apparmor_enabled"`
	LSM             string `json:"lsm,omitempty"`
	SecureBoot      bool   `json:"secure_boot"`
	FirewallActive  bool   `json:"firewall_active"`
	FirewallBackend string `json:"firewall_backend,omitempty"`
	FirewalldActive bool   `json:"firewalld_active"`
	FIPSMode        bool   `json:"fips_mode"`
	CryptoPolicy    string `json:"crypto_policy,omitempty"`
	BootcImage      string `json:"bootc_image,omitempty"`
}

// Snapshot holds a point-in-time Linux host inventory and posture snapshot.
type Snapshot struct {
	Hostname            string        `json:"hostname"`
	OSID                string        `json:"os_id,omitempty"`
	OSIDLike            string        `json:"os_id_like,omitempty"`
	PlatformID          string        `json:"platform_id,omitempty"`
	DesktopVariant      string        `json:"desktop_variant,omitempty"`
	OSFamily            string        `json:"os_family"`
	OSMarketingName     string        `json:"os_marketing_name"`
	OSVersion           string        `json:"os_version"`
	BuildVersion        string        `json:"build_version"`
	Kernel              string        `json:"kernel"`
	ModelFamily         string        `json:"model_family"`
	ModelName           string        `json:"model_name"`
	ProductName         string        `json:"product_name"`
	Vendor              string        `json:"vendor"`
	TotalCapacityGB     float64       `json:"total_capacity_gb"`
	AvailableCapacityGB float64       `json:"available_capacity_gb"`
	PackageCount        int           `json:"package_count"`
	RPMCount            int           `json:"rpm_count"`
	Security            SecurityState `json:"security"`
}

// Collector gathers Fedora/Linux host inventory and security state.
type Collector struct {
	Root   string
	Runner Runner
}

// NewCollector creates a Collector rooted at root (defaults to "/").
func NewCollector(root string, runner Runner) *Collector {
	if root == "" {
		root = "/"
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Collector{Root: root, Runner: runner}
}

// Collect inspects the host and returns a Snapshot.
func (c *Collector) Collect(ctx context.Context) Snapshot {
	osRel := parseOSRelease(filepath.Join(c.Root, "etc/os-release"))
	hostname, _ := os.Hostname()
	if h := readTrimmed(filepath.Join(c.Root, "etc/hostname")); h != "" && c.Root != "/" {
		hostname = h
	}

	kernel := ""
	if out, err := c.Runner.Run(ctx, "uname", "-r"); err == nil {
		kernel = strings.TrimSpace(string(out))
	}

	vendor := readTrimmed(filepath.Join(c.Root, "sys/class/dmi/id/sys_vendor"))
	product := readTrimmed(filepath.Join(c.Root, "sys/class/dmi/id/product_name"))
	modelName := strings.TrimSpace(strings.TrimSpace(vendor) + " " + strings.TrimSpace(product))
	if modelName == "" {
		modelName = "Linux Workstation"
	}

	osID := strings.ToLower(strings.TrimSpace(osRel["ID"]))
	osIDLike := strings.TrimSpace(osRel["ID_LIKE"])
	platformID := strings.TrimSpace(osRel["PLATFORM_ID"])
	osFamily := normalizeOSFamily(osID)
	osMarketing := osRel["PRETTY_NAME"]
	if osMarketing == "" {
		osMarketing = "Linux"
	}
	osVersion := osRel["VERSION_ID"]
	if osVersion == "" {
		osVersion = osRel["BUILD_ID"]
	}
	if osVersion == "" {
		osVersion = "0"
	}
	variant := osRel["VARIANT_ID"]
	productName := osFamily
	if variant != "" {
		productName = osFamily + "-" + variant
	}

	totalGB, availGB := diskCapacityGB(c.Root)
	apps := c.InstalledApplications(ctx)
	rpmCount := 0
	for _, app := range apps {
		if strings.HasPrefix(app.Identifier, "rpm:") {
			rpmCount++
		}
	}
	desktopVariant := c.detectDesktopVariant(apps)
	if variant == "" && desktopVariant != "" {
		productName = osFamily + "-" + desktopVariant
	}

	selinuxMode := c.detectSELinux(ctx)
	appArmor := c.detectAppArmor()
	fwActive, fwBackend, fwFirewalld := c.detectFirewall(ctx)

	return Snapshot{
		Hostname:            hostname,
		OSID:                osID,
		OSIDLike:            osIDLike,
		PlatformID:          platformID,
		DesktopVariant:      desktopVariant,
		OSFamily:            osFamily,
		OSMarketingName:     osMarketing,
		OSVersion:           osVersion,
		BuildVersion:        kernel,
		Kernel:              kernel,
		ModelFamily:         "Linux",
		ModelName:           modelName,
		ProductName:         productName,
		Vendor:              vendor,
		TotalCapacityGB:     totalGB,
		AvailableCapacityGB: availGB,
		PackageCount:        len(apps),
		RPMCount:            rpmCount,
		Security: SecurityState{
			LUKSEnabled:     c.detectLUKS(ctx),
			SELinuxMode:     selinuxMode,
			AppArmorEnabled: appArmor,
			LSM:             computeLSM(selinuxMode, appArmor),
			SecureBoot:      c.detectSecureBoot(),
			FirewallActive:  fwActive,
			FirewallBackend: fwBackend,
			FirewalldActive: fwFirewalld,
			FIPSMode:        c.detectFIPSMode(),
			CryptoPolicy:    c.detectCryptoPolicy(ctx),
			BootcImage:      c.detectBootcImage(ctx),
		},
	}
}

// InstalledApplications queries installed OS packages (RPM, DEB, Pacman) and Flatpak apps if present.
func (c *Collector) InstalledApplications(ctx context.Context) []InstalledApp {
	var apps []InstalledApp
	if out, err := c.Runner.Run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EVR}\n"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			parts := strings.SplitN(sc.Text(), "\t", 2)
			if len(parts) != 2 || parts[0] == "" {
				continue
			}
			apps = append(apps, InstalledApp{
				Identifier:   "rpm:" + parts[0],
				Name:         parts[0],
				Version:      parts[1],
				ShortVersion: parts[1],
			})
		}
	}
	if out, err := c.Runner.Run(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\n"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			parts := strings.SplitN(sc.Text(), "\t", 2)
			if len(parts) != 2 || parts[0] == "" {
				continue
			}
			apps = append(apps, InstalledApp{
				Identifier:   "deb:" + parts[0],
				Name:         parts[0],
				Version:      parts[1],
				ShortVersion: parts[1],
			})
		}
	}
	if out, err := c.Runner.Run(ctx, "pacman", "-Q"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 || fields[0] == "" {
				continue
			}
			apps = append(apps, InstalledApp{
				Identifier:   "pacman:" + fields[0],
				Name:         fields[0],
				Version:      fields[1],
				ShortVersion: fields[1],
			})
		}
	}
	if out, err := c.Runner.Run(ctx, "flatpak", "list", "--app", "--columns=application,name,version"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			parts := strings.Split(sc.Text(), "\t")
			if len(parts) < 2 || parts[0] == "" {
				continue
			}
			ver := ""
			if len(parts) >= 3 {
				ver = parts[2]
			}
			apps = append(apps, InstalledApp{
				Identifier:   "flatpak:" + parts[0],
				Name:         parts[1],
				Version:      ver,
				ShortVersion: ver,
			})
		}
	}
	return apps
}

func (c *Collector) detectLUKS(ctx context.Context) bool {
	if out, err := c.Runner.Run(ctx, "lsblk", "-rn", "-o", "TYPE"); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(line) == "crypt" {
				return true
			}
		}
	}
	matches, _ := filepath.Glob(filepath.Join(c.Root, "dev/mapper/luks-*"))
	return len(matches) > 0
}

func (c *Collector) detectSELinux(ctx context.Context) string {
	if out, err := c.Runner.Run(ctx, "getenforce"); err == nil {
		if mode := strings.ToLower(strings.TrimSpace(string(out))); mode != "" {
			return mode
		}
	}
	enforcePath := filepath.Join(c.Root, "sys/fs/selinux/enforce")
	b, err := os.ReadFile(enforcePath)
	if err != nil {
		return "disabled"
	}
	switch strings.TrimSpace(string(b)) {
	case "1":
		return "enforcing"
	case "0":
		return "permissive"
	default:
		return "unknown"
	}
}

func (c *Collector) detectSecureBoot() bool {
	matches, err := filepath.Glob(filepath.Join(c.Root, "sys/firmware/efi/efivars/SecureBoot-*"))
	if err != nil || len(matches) == 0 {
		return false
	}
	b, err := os.ReadFile(matches[0])
	// EFI variable format: 4-byte attributes followed by 1-byte boolean value.
	return err == nil && len(b) >= 5 && b[4] == 1
}

func (c *Collector) detectAppArmor() bool {
	val := readTrimmed(filepath.Join(c.Root, "sys/module/apparmor/parameters/enabled"))
	return val == "Y" || val == "1"
}

func computeLSM(selinuxMode string, apparmor bool) string {
	switch selinuxMode {
	case "enforcing", "permissive":
		return "selinux:" + selinuxMode
	}
	if apparmor {
		return "apparmor:enabled"
	}
	return "none"
}

func (c *Collector) detectFirewall(ctx context.Context) (active bool, backend string, firewalldActive bool) {
	if out, err := c.Runner.Run(ctx, "systemctl", "is-active", "firewalld"); err == nil && strings.TrimSpace(string(out)) == "active" {
		return true, "firewalld", true
	}
	if out, err := c.Runner.Run(ctx, "ufw", "status"); err == nil {
		if strings.Contains(strings.ToLower(string(out)), "status: active") {
			return true, "ufw", false
		}
	} else if out, err := c.Runner.Run(ctx, "systemctl", "is-active", "ufw"); err == nil && strings.TrimSpace(string(out)) == "active" {
		if strings.Contains(readTrimmed(filepath.Join(c.Root, "etc/ufw/ufw.conf")), "ENABLED=yes") {
			return true, "ufw", false
		}
	}
	if out, err := c.Runner.Run(ctx, "systemctl", "is-active", "nftables"); err == nil && strings.TrimSpace(string(out)) == "active" {
		return true, "nftables", false
	}
	return false, "", false
}

func (c *Collector) detectDesktopVariant(apps []InstalledApp) string {
	for _, p := range []string{"etc/omarchy", "usr/share/omarchy"} {
		if _, err := os.Stat(filepath.Join(c.Root, p)); err == nil {
			return "omarchy"
		}
	}
	for _, app := range apps {
		if app.Name == "omarchy" || strings.HasPrefix(app.Name, "omarchy-") {
			return "omarchy"
		}
	}
	return ""
}

func (c *Collector) detectFIPSMode() bool {
	return readTrimmed(filepath.Join(c.Root, "proc/sys/crypto/fips_enabled")) == "1"
}

func (c *Collector) detectCryptoPolicy(ctx context.Context) string {
	if out, err := c.Runner.Run(ctx, "update-crypto-policies", "--show"); err == nil {
		if policy := strings.TrimSpace(string(out)); policy != "" {
			return policy
		}
	}
	return readTrimmed(filepath.Join(c.Root, "etc/crypto-policies/state/current"))
}

func normalizeOSFamily(id string) string {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "":
		return "Linux"
	case "rhel":
		return "RHEL"
	case "fedora":
		return "Fedora"
	case "rocky":
		return "Rocky"
	case "almalinux":
		return "AlmaLinux"
	case "centos":
		return "CentOS"
	case "ol":
		return "OracleLinux"
	case "debian":
		return "Debian"
	case "ubuntu":
		return "Ubuntu"
	case "arch":
		return "Arch"
	default:
		return strings.ToUpper(id[:1]) + id[1:]
	}
}

func (c *Collector) detectBootcImage(ctx context.Context) string {
	if out, err := c.Runner.Run(ctx, "bootc", "status", "--json"); err == nil && len(out) > 0 {
		var parsed struct {
			Status struct {
				Booted struct {
					Image struct {
						Image struct {
							Image string `json:"image"`
						} `json:"image"`
					} `json:"image"`
				} `json:"booted"`
			} `json:"status"`
		}
		if err := json.Unmarshal(out, &parsed); err == nil && parsed.Status.Booted.Image.Image.Image != "" {
			return parsed.Status.Booted.Image.Image.Image
		}
	}
	if out, err := c.Runner.Run(ctx, "rpm-ostree", "status", "--json"); err == nil && len(out) > 0 {
		var parsed struct {
			Deployments []struct {
				Booted                  bool   `json:"booted"`
				ContainerImageReference string `json:"container-image-reference"`
				Origin                  string `json:"origin"`
			} `json:"deployments"`
		}
		if err := json.Unmarshal(out, &parsed); err == nil {
			for _, d := range parsed.Deployments {
				if d.Booted {
					if d.ContainerImageReference != "" {
						return d.ContainerImageReference
					}
					if d.Origin != "" {
						return d.Origin
					}
				}
			}
		}
	}
	return ""
}

func parseOSRelease(path string) map[string]string {
	res := make(map[string]string)
	b, err := os.ReadFile(path)
	if err != nil {
		return res
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		res[k] = strings.Trim(v, `"'`)
	}
	return res
}

func diskCapacityGB(path string) (float64, float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bsize := float64(st.Bsize)
	total := (float64(st.Blocks) * bsize) / (1000 * 1000 * 1000)
	avail := (float64(st.Bavail) * bsize) / (1000 * 1000 * 1000)
	return total, avail
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
