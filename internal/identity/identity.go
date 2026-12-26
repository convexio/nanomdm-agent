package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/scep/v2/cryptoutil/x509util"
	"github.com/smallstep/scep"
)

const (
	keyFilename  = "identity.key"
	certFilename = "identity.crt"
)

// Identity holds a device's X.509 enrollment certificate and private key.
type Identity struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// HostIdentity contains stable hardware/host identifiers for MDM enrollment.
type HostIdentity struct {
	UDID         string
	SerialNumber string
}

// ResolveHostIdentity reads hardware UUID and serial number from sysfs/machine-id under root.
// If neither DMI product_uuid nor /etc/machine-id is available, it generates a random UUID.
func ResolveHostIdentity(root string) HostIdentity {
	if root == "" {
		root = "/"
	}
	udid := readTrimmed(filepath.Join(root, "sys/class/dmi/id/product_uuid"))
	if udid != "" {
		if parsed, err := uuid.Parse(udid); err == nil {
			udid = strings.ToUpper(parsed.String())
		}
	}
	if udid == "" {
		machineID := readTrimmed(filepath.Join(root, "etc/machine-id"))
		if formatted, ok := formatMachineIDAsUUID(machineID); ok {
			udid = formatted
		}
	}
	if udid == "" {
		udid = strings.ToUpper(uuid.NewString())
	}

	serial := readTrimmed(filepath.Join(root, "sys/class/dmi/id/product_serial"))
	if isPlaceholderSerial(serial) {
		serial = readTrimmed(filepath.Join(root, "sys/class/dmi/id/board_serial"))
	}
	if isPlaceholderSerial(serial) {
		serial = ""
	}
	return HostIdentity{
		UDID:         udid,
		SerialNumber: serial,
	}
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func formatMachineIDAsUUID(raw string) (string, bool) {
	clean := strings.TrimSpace(strings.ReplaceAll(raw, "-", ""))
	if len(clean) != 32 {
		return "", false
	}
	if _, err := hex.DecodeString(clean); err != nil {
		return "", false
	}
	formatted := fmt.Sprintf("%s-%s-%s-%s-%s",
		clean[0:8], clean[8:12], clean[12:16], clean[16:20], clean[20:32])
	return strings.ToUpper(formatted), true
}

func isPlaceholderSerial(s string) bool {
	if s == "" {
		return true
	}
	lower := strings.ToLower(s)
	switch lower {
	case "none", "not specified", "to be filled by o.e.m.", "default string", "system serial number", "0":
		return true
	}
	return false
}

// SHA256Hex returns the lowercase hex SHA-256 digest of the leaf certificate DER bytes.
func (id *Identity) SHA256Hex() string {
	if id == nil || id.Cert == nil {
		return ""
	}
	sum := sha256.Sum256(id.Cert.Raw)
	return hex.EncodeToString(sum[:])
}

// NeedsRenewal reports whether the identity certificate expires within window of now.
func (id *Identity) NeedsRenewal(now time.Time, window time.Duration) bool {
	if id == nil || id.Cert == nil {
		return true
	}
	return id.Cert.NotAfter.Sub(now) <= window
}

// TLSCertificate adapts Identity into a tls.Certificate for mTLS connections.
func (id *Identity) TLSCertificate() tls.Certificate {
	return tls.Certificate{
		Certificate: [][]byte{id.Cert.Raw},
		PrivateKey:  id.Key,
		Leaf:        id.Cert,
	}
}

// Save persists the identity key (0600) and certificate (0644) into stateDir.
func Save(stateDir string, id *Identity) error {
	if id == nil || id.Cert == nil || id.Key == nil {
		return errors.New("incomplete identity")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	rsaKey, ok := id.Key.(*rsa.PrivateKey)
	if !ok {
		return fmt.Errorf("unsupported private key type %T for file persistence", id.Key)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	})
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: id.Cert.Raw,
	})
	if err := writeAtomic(filepath.Join(stateDir, keyFilename), keyPEM, 0o600); err != nil {
		return fmt.Errorf("save identity key: %w", err)
	}
	if err := writeAtomic(filepath.Join(stateDir, certFilename), certPEM, 0o644); err != nil {
		return fmt.Errorf("save identity cert: %w", err)
	}
	return nil
}

// Load reads the persisted identity key and certificate from stateDir.
func Load(stateDir string) (*Identity, error) {
	keyBytes, err := os.ReadFile(filepath.Join(stateDir, keyFilename))
	if err != nil {
		return nil, fmt.Errorf("read identity key: %w", err)
	}
	certBytes, err := os.ReadFile(filepath.Join(stateDir, certFilename))
	if err != nil {
		return nil, fmt.Errorf("read identity cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyBytes)
	if keyBlock == nil {
		return nil, errors.New("decode identity key PEM")
	}
	var signer crypto.Signer
	switch keyBlock.Type {
	case "RSA PRIVATE KEY":
		signer, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err == nil {
			var ok bool
			signer, ok = parsed.(crypto.Signer)
			if !ok {
				err = fmt.Errorf("parsed key %T does not implement crypto.Signer", parsed)
			}
		}
	default:
		return nil, fmt.Errorf("unsupported PEM key type %q", keyBlock.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("parse identity key: %w", err)
	}

	certBlock, _ := pem.Decode(certBytes)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, errors.New("decode identity cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse identity cert: %w", err)
	}
	return &Identity{Cert: cert, Key: signer}, nil
}

func writeAtomic(dst string, data []byte, perm os.FileMode) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// SCEPOptions configures SCEP certificate enrollment against a SCEP server (e.g. micromdm/scep).
type SCEPOptions struct {
	ServerURL    string
	Challenge    string
	CommonName   string
	Organization string
	KeyBits      int
	HTTPClient   *http.Client
	// ExistingCert and ExistingKey enable RFC 8894 RenewalReq when both are non-nil;
	// otherwise PKCSReq with a self-signed bootstrap cert is used.
	ExistingCert *x509.Certificate
	ExistingKey  crypto.Signer
}

// EnrollSCEP generates a fresh RSA keypair and enrolls a client identity certificate via SCEP.
func EnrollSCEP(ctx context.Context, opts SCEPOptions) (*Identity, error) {
	if opts.ServerURL == "" {
		return nil, errors.New("empty SCEP server URL")
	}
	keyBits := opts.KeyBits
	if keyBits < 2048 {
		keyBits = 2048
	}
	cn := opts.CommonName
	if cn == "" {
		cn = "nanomdm-linux-client"
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}

	caCerts, err := fetchSCEPCACerts(ctx, httpClient, opts.ServerURL)
	if err != nil {
		return nil, fmt.Errorf("scep GetCACert: %w", err)
	}

	privKey, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return nil, fmt.Errorf("generate RSA key: %w", err)
	}

	subject := pkix.Name{CommonName: cn}
	if opts.Organization != "" {
		subject.Organization = []string{opts.Organization}
	}

	csrTmpl := &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{
			Subject:            subject,
			SignatureAlgorithm: x509.SHA256WithRSA,
		},
		ChallengePassword: opts.Challenge,
	}
	csrDER, err := x509util.CreateCertificateRequest(rand.Reader, csrTmpl, privKey)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}

	signerCert := opts.ExistingCert
	signerKey := opts.ExistingKey
	msgType := scep.RenewalReq
	if signerCert == nil || signerKey == nil {
		msgType = scep.PKCSReq
		signerKey = privKey
		signerCert, err = createSelfSignedSigner(privKey, subject)
		if err != nil {
			return nil, fmt.Errorf("create SCEP self-signed cert: %w", err)
		}
	}

	tmpl := &scep.PKIMessage{
		MessageType: msgType,
		Recipients:  caCerts,
		SignerKey:   signerKey,
		SignerCert:  signerCert,
	}
	if opts.Challenge != "" {
		tmpl.CSRReqMessage = &scep.CSRReqMessage{
			ChallengePassword: opts.Challenge,
		}
	}
	pkiReq, err := scep.NewCSRRequest(csr, tmpl)
	if err != nil {
		return nil, fmt.Errorf("build SCEP PKIMessage: %w", err)
	}

	respBytes, err := postSCEPPKIOperation(ctx, httpClient, opts.ServerURL, pkiReq.Raw)
	if err != nil {
		return nil, fmt.Errorf("scep PKIOperation: %w", err)
	}
	respMsg, err := scep.ParsePKIMessage(respBytes, scep.WithCACerts(caCerts))
	if err != nil {
		return nil, fmt.Errorf("parse SCEP response: %w", err)
	}
	switch respMsg.PKIStatus {
	case scep.SUCCESS:
	case scep.FAILURE:
		return nil, fmt.Errorf("scep enrollment failed: %s", respMsg.FailInfo)
	case scep.PENDING:
		return nil, errors.New("scep enrollment is pending manual approval")
	default:
		return nil, fmt.Errorf("unexpected scep PKIStatus %q", respMsg.PKIStatus)
	}
	if err := respMsg.DecryptPKIEnvelope(signerCert, signerKey); err != nil {
		return nil, fmt.Errorf("decrypt SCEP envelope: %w", err)
	}
	if respMsg.CertRepMessage == nil || respMsg.CertRepMessage.Certificate == nil {
		return nil, errors.New("scep response missing certificate")
	}
	return &Identity{
		Cert: respMsg.CertRepMessage.Certificate,
		Key:  privKey,
	}, nil
}

func fetchSCEPCACerts(ctx context.Context, client *http.Client, serverURL string) ([]*x509.Certificate, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("operation", "GetCACert")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/x-x509-ca-ra-cert") {
		return scep.CACerts(body)
	}
	certs, err := x509.ParseCertificates(body)
	if err != nil {
		// Fallback to PKCS#7 chain parsing if a server omits the chain content type.
		if chain, chainErr := scep.CACerts(body); chainErr == nil {
			return chain, nil
		}
		return nil, err
	}
	return certs, nil
}

func postSCEPPKIOperation(ctx context.Context, client *http.Client, serverURL string, raw []byte) ([]byte, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("operation", "PKIOperation")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = int64(len(raw))

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func createSelfSignedSigner(priv *rsa.PrivateKey, subject pkix.Name) (*x509.Certificate, error) {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "SCEP SIGNER", Organization: subject.Organization},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(1 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// NewHTTPClient creates an HTTP client configured with optional custom CA PEM file and optional mTLS identity.
func NewHTTPClient(caFile string, mtlsID *Identity) (*http.Client, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if caFile != "" {
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file %s: %w", caFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("no valid certificates in CA file %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	if mtlsID != nil {
		tlsCfg.Certificates = []tls.Certificate{mtlsID.TLSCertificate()}
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}
