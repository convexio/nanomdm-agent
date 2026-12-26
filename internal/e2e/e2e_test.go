package e2e_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/convexio/nanomdm-agent/internal/ddm"
	"github.com/convexio/nanomdm-agent/internal/identity"
	"github.com/convexio/nanomdm-agent/internal/luks"
	"github.com/convexio/nanomdm-agent/internal/mdmclient"
	"github.com/convexio/nanomdm-agent/internal/platform"

	"github.com/alexedwards/flow"
	kitlog "github.com/go-kit/kit/log"
	kmfddm "github.com/jessepeterson/kmfddm/ddm"
	kmfhttp "github.com/jessepeterson/kmfddm/http/ddm"
	kmfstore "github.com/jessepeterson/kmfddm/storage"
	kmfinmem "github.com/jessepeterson/kmfddm/storage/inmem"
	kmfshard "github.com/jessepeterson/kmfddm/storage/shard"
	"github.com/micromdm/nanolib/log"
	"github.com/micromdm/nanomdm/certverify"
	"github.com/micromdm/nanomdm/cryptoutil"
	"github.com/micromdm/nanomdm/http/authproxy"
	httpmdm "github.com/micromdm/nanomdm/http/mdm"
	nanomdm "github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/service/certauth"
	"github.com/micromdm/nanomdm/service/dmhook"
	nanosvc "github.com/micromdm/nanomdm/service/nanomdm"
	nanoinmem "github.com/micromdm/nanomdm/storage/inmem"
	"github.com/micromdm/plist"
	scepdepot "github.com/micromdm/scep/v2/depot"
	scepfile "github.com/micromdm/scep/v2/depot/file"
	scepserver "github.com/micromdm/scep/v2/server"
)

type fakeRunner struct {
	outputs map[string][]byte
}

func (f fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	if out, ok := f.outputs[key]; ok {
		return out, nil
	}
	return nil, os.ErrNotExist
}

func TestEndToEndScepNanoMDMKMFDDMAndAuthProxy(t *testing.T) {
	ctx := context.Background()
	const (
		udid          = "A1B2C3D4-E5F6-47A8-B9C0-112233445566"
		serial        = "PF4FEDORA01"
		scepChallenge = "poc-scep-challenge"
		linuxTopic    = "com.convexio.linux.poll"
	)

	// 1. Start real SCEP server with a freshly generated CA in a temp depot.
	depotDir := t.TempDir()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caKey)})
	if err := os.WriteFile(filepath.Join(depotDir, "ca.key"), caKeyPEM, 0o600); err != nil {
		t.Fatalf("write ca.key: %v", err)
	}
	caTmpl := scepdepot.NewCACert(
		scepdepot.WithYears(1),
		scepdepot.WithCommonName("Convexio Test MDM CA"),
		scepdepot.WithOrganization("Convexio Test"),
		scepdepot.WithCountry("DE"),
	)
	caDER, err := caTmpl.SelfSign(rand.Reader, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("SelfSign CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	if err := os.WriteFile(filepath.Join(depotDir, "ca.pem"), caPEM, 0o644); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	fd, err := scepfile.NewFileDepot(depotDir)
	if err != nil {
		t.Fatalf("NewFileDepot: %v", err)
	}
	signer := scepserver.StaticChallengeMiddleware(
		scepChallenge,
		scepserver.SignCSRAdapter(scepdepot.NewSigner(fd, scepdepot.WithValidityDays(365), scepdepot.WithAllowRenewalDays(0))),
	)
	scepSvc, err := scepserver.NewService(caCert, caKey, signer)
	if err != nil {
		t.Fatalf("scep NewService: %v", err)
	}
	scepEndpoints := scepserver.MakeServerEndpoints(scepSvc)
	scepSrv := httptest.NewServer(scepserver.MakeHTTPHandler(scepEndpoints, scepSvc, kitlog.NewNopLogger()))
	defer scepSrv.Close()

	// 2. Start real KMFDDM HTTP server (in-memory store + dynamic shard storage).
	kmfInMem := kmfinmem.New(sha256.New)
	ddmStore := kmfstore.NewJSONAdapt(kmfstore.NewMulti(kmfshard.NewShardStorage(), kmfInMem), sha256.New)
	kmfMux := flow.New()
	kmfMux.Handle("/tokens", kmfhttp.TokensOrDeclarationItemsHandler(ddmStore, true, log.NopLogger), "GET")
	kmfMux.Handle("/declaration-items", kmfhttp.TokensOrDeclarationItemsHandler(ddmStore, false, log.NopLogger), "GET")
	kmfMux.Handle("/declaration/:type/:id", http.StripPrefix("/declaration/", kmfhttp.DeclarationHandler(ddmStore, log.NopLogger)), "GET")
	kmfMux.Handle("/status", kmfhttp.NewStatusReportHandler(kmfstore.NewStatusStoreHandler(kmfInMem, log.NopLogger), log.NopLogger), "PUT")
	kmfSrv := httptest.NewServer(kmfMux)
	defer kmfSrv.Close()

	// 3. Start internal config bundle server behind NanoMDM /authproxy/.
	dconfTarGz := buildTestTarGz(t, map[string]string{
		"10-lockscreen": "[org/gnome/desktop/screensaver]\nlock-enabled=true\nidle-delay=uint32 300\n",
	})
	dconfSum := sha256.Sum256(dconfTarGz)
	dconfSHA256 := hex.EncodeToString(dconfSum[:])

	var authProxyHits atomic.Int32
	bundleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Enrollment-ID"); got != udid {
			http.Error(w, fmt.Sprintf("unexpected X-Enrollment-ID: %q", got), http.StatusForbidden)
			return
		}
		if r.URL.Path != "/fedora/dconf-lock.tar.gz" {
			http.NotFound(w, r)
			return
		}
		authProxyHits.Add(1)
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(dconfTarGz)
	}))
	defer bundleSrv.Close()

	// 4. Start real NanoMDM server with SCEP CA verification, Mdm-Signature, certauth, dmhook -> KMFDDM, and /authproxy/.
	nanoStore := nanoinmem.New()
	dmHook, err := dmhook.New(kmfSrv.URL + "/")
	if err != nil {
		t.Fatalf("dmhook.New: %v", err)
	}
	coreSvc := nanosvc.New(nanoStore, nanosvc.WithDeclarativeManagement(dmHook))
	authSvc := certauth.New(coreSvc, nanoStore)

	verifier, err := certverify.NewPoolVerifier(caPEM, nil, x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatalf("NewPoolVerifier: %v", err)
	}
	wrapAuth := func(h http.Handler) http.Handler {
		h = httpmdm.CertVerifyMiddleware(h, verifier, log.NopLogger)
		h = httpmdm.CertExtractMdmSignatureMiddleware(h, httpmdm.MdmSignatureVerifierFunc(cryptoutil.VerifyMdmSignature))
		return h
	}

	apHandler, err := authproxy.New(
		bundleSrv.URL,
		authproxy.WithHeaderFunc("X-Enrollment-ID", httpmdm.GetEnrollmentID),
	)
	if err != nil {
		t.Fatalf("authproxy.New: %v", err)
	}

	nanoMux := http.NewServeMux()
	nanoMux.Handle("/mdm", wrapAuth(httpmdm.CheckinAndCommandHandler(authSvc, log.NopLogger)))
	nanoMux.Handle("/authproxy/", wrapAuth(
		httpmdm.CertWithEnrollmentIDMiddleware(
			http.StripPrefix("/authproxy/", apHandler),
			certauth.HashCert,
			nanoStore,
			true,
			log.NopLogger,
		),
	))
	nanoSrv := httptest.NewServer(nanoMux)
	defer nanoSrv.Close()

	// 5. Enroll via real SCEP and perform Authenticate + TokenUpdate against real NanoMDM.
	stateDir := t.TempDir()
	enrolledID, err := identity.EnrollSCEP(ctx, identity.SCEPOptions{
		ServerURL:  scepSrv.URL + "/scep",
		Challenge:  scepChallenge,
		CommonName: udid,
		KeyBits:    2048,
	})
	if err != nil {
		t.Fatalf("EnrollSCEP: %v", err)
	}
	if err := identity.Save(stateDir, enrolledID); err != nil {
		t.Fatalf("identity.Save: %v", err)
	}
	reloadedID, err := identity.Load(stateDir)
	if err != nil {
		t.Fatalf("identity.Load: %v", err)
	}

	client := mdmclient.New(nanoSrv.URL+"/mdm", nanoSrv.URL+"/mdm", true, reloadedID, nanoSrv.Client())

	// Prepare a fake Fedora sysroot for host telemetry + declarative actuators.
	fakeRoot := t.TempDir()
	writeFile(t, filepath.Join(fakeRoot, "etc/os-release"), `NAME="Fedora Linux"
ID=fedora
VERSION_ID=42
PLATFORM_ID="platform:f42"
VARIANT_ID=workstation
PRETTY_NAME="Fedora Linux 42 (Workstation Edition)"
`)
	writeFile(t, filepath.Join(fakeRoot, "etc/hostname"), "fedora-lima-poc\n")
	writeFile(t, filepath.Join(fakeRoot, "sys/class/dmi/id/sys_vendor"), "LENOVO\n")
	writeFile(t, filepath.Join(fakeRoot, "sys/class/dmi/id/product_name"), "ThinkPad X1 Carbon\n")
	writeFile(t, filepath.Join(fakeRoot, "sys/fs/selinux/enforce"), "1\n")
	writeFile(t, filepath.Join(fakeRoot, "proc/sys/crypto/fips_enabled"), "0\n")
	writeFile(t, filepath.Join(fakeRoot, "etc/crypto-policies/state/current"), "DEFAULT\n")
	writeFile(t, filepath.Join(fakeRoot, "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"), string([]byte{6, 0, 0, 0, 1}))

	runner := fakeRunner{
		outputs: map[string][]byte{
			"uname -r":                       []byte("6.14.2-300.fc42.x86_64\n"),
			"lsblk -rn -o TYPE":              []byte("disk\npart\ncrypt\n"),
			"systemctl is-active firewalld":  []byte("active\n"),
			"getenforce":                     []byte("Enforcing\n"),
			"rpm -qa --qf %{NAME}\t%{EVR}\n": []byte("kernel-core\t6.14.2-300.fc42\nsystemd\t257.3-1.fc42\n"),
		},
	}
	collector := platform.NewCollector(fakeRoot, runner)
	managedRoot := t.TempDir()
	actuator := platform.NewActuator(managedRoot, runner)

	snap := collector.Collect(ctx)
	if err := client.Authenticate(ctx, &mdmclient.AuthenticateRequest{
		UDID:         udid,
		Topic:        linuxTopic,
		SerialNumber: serial,
		OSVersion:    snap.OSVersion,
		BuildVersion: snap.BuildVersion,
		ProductName:  snap.ProductName,
		ModelName:    snap.ModelName,
	}); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	pushToken := make([]byte, 32)
	_, _ = rand.Read(pushToken)
	if err := client.TokenUpdate(ctx, &mdmclient.TokenUpdateRequest{
		UDID:      udid,
		Topic:     linuxTopic,
		PushMagic: "11111111-2222-3333-4444-555555555555",
		Token:     pushToken,
	}); err != nil {
		t.Fatalf("TokenUpdate: %v", err)
	}

	// 6. Enqueue imperative MDM commands (DeviceInformation, SecurityInfo, InstalledApplicationList) and drain them.
	enqueueRawCommand(t, ctx, nanoStore, udid, "cmd-devinfo-1", "DeviceInformation")
	enqueueRawCommand(t, ctx, nanoStore, udid, "cmd-secinfo-2", "SecurityInfo")
	enqueueRawCommand(t, ctx, nanoStore, udid, "cmd-apps-3", "InstalledApplicationList")

	cmdHandler := &platform.CommandHandler{
		UDID:         udid,
		SerialNumber: serial,
		StateDir:     stateDir,
		LUKSDevice:   "/dev/loop99",
		IdentityCert: reloadedID.Cert,
		Collector:    collector,
		Actuator:     actuator,
		LUKSRunner: &mockLUKSRunner{
			slots:    map[int]string{0: "boot-passphrase"},
			nextSlot: 1,
		},
	}

	// 6b. Test Apple-compatible RotateFileVaultKey -> LUKS2 CMS escrow -> SecurityInfo PRK extraction!
	escrowCert, escrowKey := createEscrowCert(t)
	rotatePlist, err := plist.Marshal(map[string]any{
		"CommandUUID": "cmd-rotate-fv-4",
		"Command": map[string]any{
			"RequestType":                "RotateFileVaultKey",
			"KeyType":                    "personal",
			"ReplyEncryptionCertificate": escrowCert.Raw,
			"FileVaultUnlock":            map[string]any{"Password": "boot-passphrase"},
		},
	})
	if err != nil {
		t.Fatalf("marshal RotateFileVaultKey: %v", err)
	}
	rotCmd, err := nanomdm.DecodeCommand(rotatePlist)
	if err != nil {
		t.Fatalf("DecodeCommand rotate: %v", err)
	}
	if _, err := nanoStore.EnqueueCommand(ctx, []string{udid}, rotCmd); err != nil {
		t.Fatalf("EnqueueCommand rotate: %v", err)
	}
	enqueueRawCommand(t, ctx, nanoStore, udid, "cmd-secinfo-escrow-5", "SecurityInfo")

	report := map[string]any{"UDID": udid, "Status": "Idle"}
	var handled []string
	var lastRotateCMS, lastSecInfoCMS []byte
	for i := 0; i < 12; i++ {
		cmd, err := client.ReportAndFetch(ctx, report)
		if err != nil {
			t.Fatalf("ReportAndFetch iteration %d: %v", i, err)
		}
		if cmd == nil {
			break
		}
		handled = append(handled, cmd.RequestType())
		report = cmdHandler.Handle(ctx, cmd)
		if rr, ok := report["RotateResult"].(map[string]any); ok {
			if b, ok := rr["EncryptedNewRecoveryKey"].([]byte); ok {
				lastRotateCMS = b
			}
		}
		if si, ok := report["SecurityInfo"].(map[string]any); ok {
			if b, ok := si["FDE_PersonalRecoveryKeyCMS"].([]byte); ok {
				lastSecInfoCMS = b
			}
		}
	}
	if len(handled) != 5 {
		t.Fatalf("handled %d commands (%v), want 5", len(handled), handled)
	}
	if len(lastRotateCMS) == 0 || len(lastSecInfoCMS) == 0 {
		t.Fatalf("expected CMS recovery key in both RotateResult (%d bytes) and SecurityInfo (%d bytes)", len(lastRotateCMS), len(lastSecInfoCMS))
	}
	rkFromRotate, err := luks.DecryptRecoveryKeyCMS(lastRotateCMS, escrowCert, escrowKey)
	if err != nil {
		t.Fatalf("decrypt RotateResult CMS: %v", err)
	}
	rkFromSecInfo, err := luks.DecryptRecoveryKeyCMS(lastSecInfoCMS, escrowCert, escrowKey)
	if err != nil {
		t.Fatalf("decrypt SecurityInfo CMS: %v", err)
	}
	if rkFromRotate == "" || rkFromRotate != rkFromSecInfo {
		t.Fatalf("CMS recovery key mismatch: rotate=%q secinfo=%q", rkFromRotate, rkFromSecInfo)
	}

	// 7. Seed real KMFDDM declarations (activation + /authproxy/ data asset + services.configuration-files + x-linux.file).
	mustStoreDecl(t, ctx, kmfInMem, "fedora-dconf-asset", "com.apple.asset.data", map[string]any{
		"Reference": map[string]any{
			"DataURL":      nanoSrv.URL + "/authproxy/fedora/dconf-lock.tar.gz",
			"ContentType":  "application/gzip",
			"Hash-SHA-256": dconfSHA256,
		},
		"Authentication": map[string]any{"Type": "MDM"},
	})
	mustStoreDecl(t, ctx, kmfInMem, "fedora-dconf-cfg", "com.apple.configuration.services.configuration-files", map[string]any{
		"ServiceType":        "org.fedoraproject.dconf",
		"DataAssetReference": "fedora-dconf-asset",
	})
	mustStoreDecl(t, ctx, kmfInMem, "fedora-banner-cfg", "com.apple.configuration.x-linux.file", map[string]any{
		"Path":    "etc/nanomdm-agent/banner.txt",
		"Content": "Managed by Convexio NanoMDM + KMFDDM\n",
		"Mode":    "0644",
	})
	mustStoreDecl(t, ctx, kmfInMem, "fedora-base-act", "com.apple.activation.simple", map[string]any{
		"StandardConfigurations": []string{"fedora-dconf-cfg", "fedora-banner-cfg"},
		"Predicate":              "@property(shard) <= 100",
	})
	for _, declID := range []string{"fedora-dconf-asset", "fedora-dconf-cfg", "fedora-banner-cfg", "fedora-base-act"} {
		if _, err := kmfInMem.StoreSetDeclaration(ctx, "fedora-workstation", declID); err != nil {
			t.Fatalf("StoreSetDeclaration(%s): %v", declID, err)
		}
	}
	if _, err := kmfInMem.StoreEnrollmentSet(ctx, udid, "fedora-workstation"); err != nil {
		t.Fatalf("StoreEnrollmentSet: %v", err)
	}

	// 8. Run DDM sync against real NanoMDM -> KMFDDM -> /authproxy/.
	ddmEngine := &ddm.Engine{
		UDID:         udid,
		SerialNumber: serial,
		AgentVersion: "0.1.0-test",
		StateDir:     stateDir,
		Client:       client,
		Collector:    collector,
		Actuator:     actuator,
	}
	syncRes, err := ddmEngine.Sync(ctx, nil, false)
	if err != nil {
		t.Fatalf("ddmEngine.Sync: %v", err)
	}
	if !syncRes.Changed || syncRes.AppliedCount != 2 || syncRes.ErrorCount != 0 {
		t.Fatalf("unexpected sync result: %+v", syncRes)
	}
	if authProxyHits.Load() != 1 {
		t.Fatalf("expected 1 authenticated /authproxy/ hit, got %d", authProxyHits.Load())
	}

	// Verify applied files on disk.
	dconfOut, err := os.ReadFile(filepath.Join(managedRoot, "etc/dconf/db/local.d/10-lockscreen"))
	if err != nil || !strings.Contains(string(dconfOut), "lock-enabled=true") {
		t.Fatalf("dconf file missing or wrong: err=%v content=%q", err, string(dconfOut))
	}
	bannerOut, err := os.ReadFile(filepath.Join(managedRoot, "etc/nanomdm-agent/banner.txt"))
	if err != nil || !strings.Contains(string(bannerOut), "NanoMDM + KMFDDM") {
		t.Fatalf("banner file missing or wrong: err=%v content=%q", err, string(bannerOut))
	}

	// Verify KMFDDM recorded declaration status and indexed custom device.x-linux.* status values!
	declStatuses, err := kmfInMem.RetrieveDeclarationStatus(ctx, []string{udid})
	if err != nil {
		t.Fatalf("RetrieveDeclarationStatus: %v", err)
	}
	if len(declStatuses[udid]) < 4 {
		t.Fatalf("expected >=4 declaration statuses in KMFDDM, got %d: %+v", len(declStatuses[udid]), declStatuses[udid])
	}
	for _, ds := range declStatuses[udid] {
		if !ds.Active || ds.Valid != "valid" {
			t.Errorf("declaration %s not active/valid in KMFDDM: %+v", ds.Identifier, ds)
		}
	}

	vals, err := kmfInMem.RetrieveStatusValues(ctx, []string{udid}, ".StatusItems.device.x-linux.")
	if err != nil {
		t.Fatalf("RetrieveStatusValues: %v", err)
	}
	valMap := make(map[string]string)
	for _, sv := range vals[udid] {
		valMap[sv.Path] = sv.Value
	}
	if valMap[".StatusItems.device.x-linux.luks-enabled"] != "true" {
		t.Errorf("expected luks-enabled=true in KMFDDM status_values, got %+v", valMap)
	}
	if valMap[".StatusItems.device.x-linux.luks-escrowed"] != "true" {
		t.Errorf("expected luks-escrowed=true in KMFDDM status_values, got %+v", valMap)
	}
	if valMap[".StatusItems.device.x-linux.selinux-mode"] != "enforcing" {
		t.Errorf("expected selinux-mode=enforcing in KMFDDM status_values, got %+v", valMap)
	}
	if valMap[".StatusItems.device.x-linux.os-id"] != "fedora" {
		t.Errorf("expected os-id=fedora in KMFDDM status_values, got %+v", valMap)
	}
	if valMap[".StatusItems.device.x-linux.platform-id"] != "platform:f42" {
		t.Errorf("expected platform-id=platform:f42 in KMFDDM status_values, got %+v", valMap)
	}
	if valMap[".StatusItems.device.x-linux.crypto-policy"] != "DEFAULT" {
		t.Errorf("expected crypto-policy=DEFAULT in KMFDDM status_values, got %+v", valMap)
	}

	// 9. Second sync with unchanged tokens must be a no-op (zero extra /authproxy/ fetches).
	syncRes2, err := ddmEngine.Sync(ctx, nil, false)
	if err != nil {
		t.Fatalf("second ddmEngine.Sync: %v", err)
	}
	if syncRes2.Changed {
		t.Fatalf("expected second sync to detect unchanged DeclarationsToken")
	}
	if authProxyHits.Load() != 1 {
		t.Fatalf("expected cached declaration not to re-fetch /authproxy/, got %d hits", authProxyHits.Load())
	}

	// 10. Unassign set in KMFDDM and verify agent cleanly removes managed files!
	if _, err := kmfInMem.RemoveEnrollmentSet(ctx, udid, "fedora-workstation"); err != nil {
		t.Fatalf("RemoveEnrollmentSet: %v", err)
	}
	syncRes3, err := ddmEngine.Sync(ctx, nil, false)
	if err != nil {
		t.Fatalf("third ddmEngine.Sync (unassign): %v", err)
	}
	if syncRes3.RemovedCount < 2 {
		t.Fatalf("expected removed declarations >= 2, got %+v", syncRes3)
	}
	if _, err := os.Stat(filepath.Join(managedRoot, "etc/nanomdm-agent/banner.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected banner.txt to be removed after set unassignment")
	}

	// 11. Verify certauth rejects a different CA-issued cert impersonating the same UDID!
	impostorID, err := identity.EnrollSCEP(ctx, identity.SCEPOptions{
		ServerURL:  scepSrv.URL + "/scep",
		Challenge:  scepChallenge,
		CommonName: "impostor-host",
		KeyBits:    2048,
	})
	if err != nil {
		t.Fatalf("impostor EnrollSCEP: %v", err)
	}
	impostorClient := mdmclient.New(nanoSrv.URL+"/mdm", nanoSrv.URL+"/mdm", true, impostorID, nanoSrv.Client())
	if _, err := impostorClient.ReportAndFetch(ctx, map[string]any{"UDID": udid, "Status": "Idle"}); err == nil {
		t.Fatal("expected NanoMDM certauth to reject impostor cert for already-enrolled UDID")
	}

	// 11b. Verify RFC 8894 SCEP RenewalReq + NanoMDM Authenticate/TokenUpdate certauth re-association!
	renewedID, err := identity.EnrollSCEP(ctx, identity.SCEPOptions{
		ServerURL:    scepSrv.URL + "/scep",
		Challenge:    scepChallenge,
		CommonName:   udid,
		KeyBits:      2048,
		ExistingCert: reloadedID.Cert,
		ExistingKey:  reloadedID.Key,
	})
	if err != nil {
		t.Fatalf("EnrollSCEP RenewalReq: %v", err)
	}
	if renewedID.SHA256Hex() == reloadedID.SHA256Hex() {
		t.Fatal("expected renewed certificate to have a new SHA-256 fingerprint")
	}
	renewedClient := mdmclient.New(nanoSrv.URL+"/mdm", nanoSrv.URL+"/mdm", true, renewedID, nanoSrv.Client())
	if err := renewedClient.Authenticate(ctx, &mdmclient.AuthenticateRequest{
		UDID:         udid,
		Topic:        linuxTopic,
		SerialNumber: serial,
		OSVersion:    snap.OSVersion,
		BuildVersion: snap.BuildVersion,
		ProductName:  snap.ProductName,
		ModelName:    snap.ModelName,
	}); err != nil {
		t.Fatalf("Authenticate with renewed cert: %v", err)
	}
	if err := renewedClient.TokenUpdate(ctx, &mdmclient.TokenUpdateRequest{
		UDID:      udid,
		Topic:     linuxTopic,
		PushMagic: "11111111-2222-3333-4444-555555555555",
		Token:     pushToken,
	}); err != nil {
		t.Fatalf("TokenUpdate with renewed cert: %v", err)
	}
	// Verify renewed cert can poll commands and old cert is now rejected by certauth.
	if _, err := renewedClient.ReportAndFetch(ctx, map[string]any{"UDID": udid, "Status": "Idle"}); err != nil {
		t.Fatalf("ReportAndFetch with renewed cert: %v", err)
	}
	if _, err := client.ReportAndFetch(ctx, map[string]any{"UDID": udid, "Status": "Idle"}); err == nil {
		t.Fatal("expected NanoMDM certauth to reject previous certificate after renewal re-association")
	}

	// 12. Clean CheckOut with renewed cert.
	if err := renewedClient.CheckOut(ctx, udid, linuxTopic); err != nil {
		t.Fatalf("CheckOut: %v", err)
	}
}

func enqueueRawCommand(t *testing.T, ctx context.Context, store *nanoinmem.InMem, udid, uuid, reqType string) {
	t.Helper()
	raw := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Command</key>
	<dict>
		<key>RequestType</key>
		<string>%s</string>
	</dict>
	<key>CommandUUID</key>
	<string>%s</string>
</dict>
</plist>`, reqType, uuid)
	cmd, err := nanomdm.DecodeCommand([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeCommand: %v", err)
	}
	if _, err := store.EnqueueCommand(ctx, []string{udid}, cmd); err != nil {
		t.Fatalf("EnqueueCommand: %v", err)
	}
}

func mustStoreDecl(t *testing.T, ctx context.Context, store *kmfinmem.InMem, id, typ string, payload map[string]any) {
	t.Helper()
	payloadRaw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	declBytes, err := json.Marshal(map[string]any{
		"Identifier": id,
		"Type":       typ,
		"Payload":    json.RawMessage(payloadRaw),
	})
	if err != nil {
		t.Fatalf("marshal declaration: %v", err)
	}
	d, err := kmfddm.ParseDeclaration(declBytes)
	if err != nil {
		t.Fatalf("ParseDeclaration: %v", err)
	}
	if _, err := store.StoreDeclaration(ctx, d); err != nil {
		t.Fatalf("StoreDeclaration(%s): %v", id, err)
	}
}

func buildTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tw.Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gz.Close: %v", err)
	}
	return buf.Bytes()
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

func createEscrowCert(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey escrow: %v", err)
	}
	tmpl := scepdepot.NewCACert(
		scepdepot.WithYears(1),
		scepdepot.WithCommonName("Convexio Test Escrow"),
		scepdepot.WithOrganization("Convexio GmbH"),
	)
	der, err := tmpl.SelfSign(rand.Reader, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("SelfSign escrow: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate escrow: %v", err)
	}
	return cert, key
}

type mockLUKSRunner struct {
	slots    map[int]string
	nextSlot int
}

func (m *mockLUKSRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name != "cryptsetup" {
		return nil, fmt.Errorf("unexpected cmd %s", name)
	}
	switch args[0] {
	case "luksDump":
		ks := make(map[string]map[string]any, len(m.slots))
		for id := range m.slots {
			ks[fmt.Sprintf("%d", id)] = map[string]any{"type": "luks2"}
		}
		return json.Marshal(map[string]any{"keyslots": ks})
	case "luksAddKey":
		unlock, err := os.ReadFile(args[3])
		if err != nil {
			return nil, err
		}
		ok := false
		for _, v := range m.slots {
			if v == string(unlock) {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("bad passphrase")
		}
		newKey, err := os.ReadFile(args[5])
		if err != nil {
			return nil, err
		}
		slot := m.nextSlot
		m.nextSlot++
		m.slots[slot] = string(newKey)
		return nil, nil
	case "open":
		k, err := os.ReadFile(args[4])
		if err != nil {
			return nil, err
		}
		for _, v := range m.slots {
			if v == string(k) {
				return nil, nil
			}
		}
		return nil, fmt.Errorf("test passphrase failed")
	case "luksKillSlot":
		var slot int
		_, _ = fmt.Sscanf(args[5], "%d", &slot)
		delete(m.slots, slot)
		return nil, nil
	}
	return nil, fmt.Errorf("unhandled cryptsetup %v", args)
}
