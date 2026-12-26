package mdmclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"afar-unnamed-tripping-matchbook-speech-finer.hf40.de/convexio/nanomdm-agent/internal/identity"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

const (
	CheckInContentType = "application/x-apple-aspen-mdm-checkin"
	MDMSignatureHeader = "Mdm-Signature"
	maxResponseBytes   = 16 << 20
)

// Client speaks the Apple MDM and DDM transport protocol to NanoMDM.
type Client struct {
	ServerURL   string
	CheckInURL  string
	SignMessage bool
	Identity    *identity.Identity
	HTTPClient  *http.Client
}

// New creates a NanoMDM transport client.
func New(serverURL, checkInURL string, signMessage bool, id *identity.Identity, httpClient *http.Client) *Client {
	if checkInURL == "" {
		checkInURL = serverURL
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{
		ServerURL:   serverURL,
		CheckInURL:  checkInURL,
		SignMessage: signMessage,
		Identity:    id,
		HTTPClient:  httpClient,
	}
}

// AuthenticateRequest is the MDM Authenticate check-in message plist.
type AuthenticateRequest struct {
	MessageType  string `plist:"MessageType"`
	UDID         string `plist:"UDID"`
	Topic        string `plist:"Topic"`
	SerialNumber string `plist:"SerialNumber,omitempty"`
	OSVersion    string `plist:"OSVersion,omitempty"`
	BuildVersion string `plist:"BuildVersion,omitempty"`
	ProductName  string `plist:"ProductName,omitempty"`
	ModelName    string `plist:"ModelName,omitempty"`
}

// TokenUpdateRequest is the MDM TokenUpdate check-in message plist.
type TokenUpdateRequest struct {
	MessageType           string `plist:"MessageType"`
	UDID                  string `plist:"UDID"`
	Topic                 string `plist:"Topic"`
	PushMagic             string `plist:"PushMagic"`
	Token                 []byte `plist:"Token"`
	AwaitingConfiguration bool   `plist:"AwaitingConfiguration,omitempty"`
}

// CheckOutRequest is the MDM CheckOut check-in message plist.
type CheckOutRequest struct {
	MessageType string `plist:"MessageType"`
	UDID        string `plist:"UDID"`
	Topic       string `plist:"Topic"`
}

// DeclarativeManagementRequest is the MDM DeclarativeManagement check-in message plist.
type DeclarativeManagementRequest struct {
	MessageType string `plist:"MessageType"`
	UDID        string `plist:"UDID"`
	Endpoint    string `plist:"Endpoint"`
	Data        []byte `plist:"Data,omitempty"`
}

// CommandEnvelope parses a generic incoming MDM command plist from NanoMDM.
type CommandEnvelope struct {
	CommandUUID string         `plist:"CommandUUID"`
	Command     map[string]any `plist:"Command"`
	Raw         []byte         `plist:"-"`
}

// RequestType returns Command.RequestType if present.
func (c *CommandEnvelope) RequestType() string {
	if c == nil || c.Command == nil {
		return ""
	}
	rt, _ := c.Command["RequestType"].(string)
	return rt
}

// ErrorChainItem represents an Apple MDM ErrorChain element.
type ErrorChainItem struct {
	ErrorCode            int    `plist:"ErrorCode"`
	ErrorDomain          string `plist:"ErrorDomain"`
	LocalizedDescription string `plist:"LocalizedDescription"`
	USEnglishDescription string `plist:"USEnglishDescription,omitempty"`
}

// SignDetached produces a Base64-encoded PKCS#7 detached CMS signature matching Apple's Mdm-Signature header.
func (c *Client) SignDetached(body []byte) (string, error) {
	if c.Identity == nil || c.Identity.Cert == nil || c.Identity.Key == nil {
		return "", errors.New("missing client identity for Mdm-Signature")
	}
	sd, err := pkcs7.NewSignedData(body)
	if err != nil {
		return "", fmt.Errorf("init pkcs7: %w", err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.AddSigner(c.Identity.Cert, c.Identity.Key, pkcs7.SignerInfoConfig{}); err != nil {
		return "", fmt.Errorf("add pkcs7 signer: %w", err)
	}
	sd.Detach()
	sig, err := sd.Finish()
	if err != nil {
		return "", fmt.Errorf("finish pkcs7: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// Authenticate sends an Authenticate check-in message.
func (c *Client) Authenticate(ctx context.Context, req *AuthenticateRequest) error {
	req.MessageType = "Authenticate"
	_, err := c.doPlistCheckIn(ctx, req)
	return err
}

// TokenUpdate sends a TokenUpdate check-in message.
func (c *Client) TokenUpdate(ctx context.Context, req *TokenUpdateRequest) error {
	req.MessageType = "TokenUpdate"
	_, err := c.doPlistCheckIn(ctx, req)
	return err
}

// CheckOut sends a CheckOut check-in message.
func (c *Client) CheckOut(ctx context.Context, udid, topic string) error {
	_, err := c.doPlistCheckIn(ctx, &CheckOutRequest{
		MessageType: "CheckOut",
		UDID:        udid,
		Topic:       topic,
	})
	return err
}

// DeclarativeManagement sends a DeclarativeManagement check-in message to NanoMDM (-dm hook -> KMFDDM).
func (c *Client) DeclarativeManagement(ctx context.Context, udid, endpoint string, data []byte) ([]byte, error) {
	return c.doPlistCheckIn(ctx, &DeclarativeManagementRequest{
		MessageType: "DeclarativeManagement",
		UDID:        udid,
		Endpoint:    endpoint,
		Data:        data,
	})
}

// ReportAndFetch sends a command result report (e.g. Status: Idle, Acknowledge, Error)
// and parses the next queued MDM command if the response body is non-empty.
func (c *Client) ReportAndFetch(ctx context.Context, report any) (*CommandEnvelope, error) {
	body, err := plist.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("marshal command report plist: %w", err)
	}
	respBytes, err := c.doPUT(ctx, c.ServerURL, body, false)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(respBytes)) == 0 {
		return nil, nil
	}
	env := &CommandEnvelope{Raw: respBytes}
	if err := plist.Unmarshal(respBytes, env); err != nil {
		return nil, fmt.Errorf("unmarshal MDM command plist: %w", err)
	}
	return env, nil
}

// FetchAuthenticated performs an MDM-authenticated GET (e.g. against NanoMDM /authproxy/)
// and optionally verifies the SHA-256 hex digest of the response body.
func (c *Client) FetchAuthenticated(ctx context.Context, targetURL, expectedSHA256 string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create authproxy request: %w", err)
	}
	if c.SignMessage {
		sig, err := c.SignDetached(nil)
		if err != nil {
			return nil, fmt.Errorf("sign authproxy request: %w", err)
		}
		req.Header.Set(MDMSignatureHeader, sig)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute authproxy request: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read authproxy response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("authproxy HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if expectedSHA256 != "" {
		sum := sha256.Sum256(data)
		actual := hex.EncodeToString(sum[:])
		if !strings.EqualFold(actual, strings.TrimSpace(expectedSHA256)) {
			return nil, fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", targetURL, actual, expectedSHA256)
		}
	}
	return data, nil
}

func (c *Client) doPlistCheckIn(ctx context.Context, msg any) ([]byte, error) {
	body, err := plist.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("marshal check-in plist: %w", err)
	}
	return c.doPUT(ctx, c.CheckInURL, body, true)
}

func (c *Client) doPUT(ctx context.Context, endpoint string, body []byte, isCheckIn bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create MDM request: %w", err)
	}
	if isCheckIn {
		req.Header.Set("Content-Type", CheckInContentType)
	} else {
		req.Header.Set("Content-Type", "application/xml")
	}
	if c.SignMessage {
		sig, err := c.SignDetached(body)
		if err != nil {
			return nil, fmt.Errorf("sign MDM request: %w", err)
		}
		req.Header.Set(MDMSignatureHeader, sig)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send MDM request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read MDM response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return respBody, fmt.Errorf("MDM HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}
