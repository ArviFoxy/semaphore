package certbroker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxReasonBytes matches cert-broker's 256-byte reason cap.
	MaxReasonBytes      = 256
	defaultPollInterval = time.Second
	httpRequestTimeout  = 15 * time.Second
	maxResponseBytes    = 1 << 20
)

// ErrExpired is returned when the broker approval request expires before approval.
var ErrExpired = errors.New("cert-broker request expired before approval")

// DeniedError is returned when the approver explicitly rejects the request.
type DeniedError struct {
	Reason string
}

func (e *DeniedError) Error() string {
	if e.Reason == "" {
		return "cert-broker request denied"
	}
	return fmt.Sprintf("cert-broker request denied: %s", e.Reason)
}

// Config configures a cert-broker client.
type Config struct {
	URL          string
	User         string
	TokenFile    string
	CACertFile   string
	PollInterval time.Duration
}

// ApprovalInfo is the safe, public-facing status of a pending/finished broker approval.
// It deliberately never includes the broker bearer token, poll token, or private key.
type ApprovalInfo struct {
	RequestID      string    `json:"request_id"`
	ApprovalURL    string    `json:"approval_url"`
	KeyFingerprint string    `json:"key_fingerprint"`
	User           string    `json:"user"`
	Principals     []string  `json:"principals,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	Status         string    `json:"status"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// EphemeralCert holds an in-memory Ed25519 private key, its signed OpenSSH
// user certificate, and an optional RAM-only Ansible Vault passphrase supplied
// during browser approval.
type EphemeralCert struct {
	PrivateKey    ed25519.PrivateKey
	Certificate   *ssh.Certificate
	KeyID         string
	Principals    []string
	ValidUntil    time.Time
	VaultPassword string
}

// Zero overwrites the private key bytes and drops the vault passphrase reference.
func (e *EphemeralCert) Zero() {
	if e != nil {
		if len(e.PrivateKey) > 0 {
			clear(e.PrivateKey)
			e.PrivateKey = nil
		}
		e.VaultPassword = ""
	}
}

// Client requests short-lived SSH user certificates from cert-broker.
type Client struct {
	baseURL      *url.URL
	user         string
	tokenFile    string
	pollInterval time.Duration
	httpClient   *http.Client
}

type createRequestBody struct {
	User                 string `json:"user"`
	SSHPublicKey         string `json:"ssh_public_key"`
	Reason               string `json:"reason,omitempty"`
	RequestVaultPassword bool   `json:"request_vault_password,omitempty"`
}

type createRequestResponse struct {
	RequestID      string   `json:"request_id"`
	ApprovalURL    string   `json:"approval_url"`
	PollToken      string   `json:"poll_token"`
	KeyFingerprint string   `json:"key_fingerprint"`
	Principals     []string `json:"principals"`
	TTLSecs        uint64   `json:"ttl_secs"`
	ExpiresInSecs  uint64   `json:"expires_in_secs"`
}

type pollResponse struct {
	Status         string   `json:"status"`
	Certificate    string   `json:"certificate,omitempty"`
	KeyID          string   `json:"key_id,omitempty"`
	Principals     []string `json:"principals,omitempty"`
	ValidUntilUnix int64    `json:"valid_until_unix,omitempty"`
	VaultPassword  string   `json:"vault_password,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// NewClient validates cfg and builds a Client with strict TLS and redirect checks.
func NewClient(cfg Config) (*Client, error) {
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return nil, errors.New("cert-broker url is required")
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid cert-broker url: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("cert-broker url must include a host")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("cert-broker url must use https (got %q)", u.Scheme)
		}
	default:
		return nil, fmt.Errorf("cert-broker url must use https (got %q)", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""

	user := strings.TrimSpace(cfg.User)
	if user == "" {
		user = "ansible"
	}

	tokenFile := strings.TrimSpace(cfg.TokenFile)
	if tokenFile == "" {
		return nil, errors.New("cert-broker token_file is required")
	}

	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if caFile := strings.TrimSpace(cfg.CACertFile); caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("reading cert-broker ca_cert_file: %w", err)
		}
		// Pin strictly to the configured CA pool instead of trusting public system roots.
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("cert-broker ca_cert_file %q contains no valid PEM certificates", caFile)
		}
		tlsCfg.RootCAs = pool
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   httpRequestTimeout,
		// Never follow redirects so bearer/poll tokens cannot leak to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Client{
		baseURL:      u,
		user:         user,
		tokenFile:    tokenFile,
		pollInterval: pollInterval,
		httpClient:   httpClient,
	}, nil
}

// RequestCertificate generates a fresh Ed25519 keypair in RAM, submits an approval
// request to cert-broker, invokes onPending with the approval metadata, and polls
// until approved, denied, expired, or ctx is canceled.
func (c *Client) RequestCertificate(
	ctx context.Context,
	reason string,
	requestVaultPassword bool,
	onPending func(ApprovalInfo),
) (*EphemeralCert, error) {
	token, err := c.readToken()
	if err != nil {
		return nil, err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral ed25519 key: %w", err)
	}
	clearPriv := true
	defer func() {
		if clearPriv {
			clear(priv)
		}
	}()

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("formatting ephemeral ssh public key: %w", err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	reqBody := createRequestBody{
		User:                 c.user,
		SSHPublicKey:         pubLine,
		Reason:               SanitizeReason(reason),
		RequestVaultPassword: requestVaultPassword,
	}

	created, err := c.createRequest(ctx, token, reqBody)
	if err != nil {
		return nil, err
	}

	if err := c.validateApprovalURL(created.ApprovalURL); err != nil {
		return nil, err
	}

	expiresAt := time.Now().Add(time.Duration(created.ExpiresInSecs) * time.Second)
	if onPending != nil {
		onPending(ApprovalInfo{
			RequestID:      created.RequestID,
			ApprovalURL:    created.ApprovalURL,
			KeyFingerprint: created.KeyFingerprint,
			User:           c.user,
			Principals:     created.Principals,
			Reason:         reqBody.Reason,
			Status:         "pending",
			ExpiresAt:      expiresAt,
		})
	}

	pollDeadline := expiresAt.Add(30 * time.Second)
	for {
		res, retryable, err := c.pollRequest(ctx, created.RequestID, created.PollToken)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !retryable || time.Now().After(pollDeadline) {
				return nil, err
			}
		} else {
			switch res.Status {
			case "pending":
				// Keep waiting.
			case "approved":
				cert, err := parseAndVerifyCert(res.Certificate, sshPub, c.user)
				if err != nil {
					return nil, err
				}
				clearPriv = false
				return &EphemeralCert{
					PrivateKey:    priv,
					Certificate:   cert,
					KeyID:         res.KeyID,
					Principals:    res.Principals,
					ValidUntil:    time.Unix(res.ValidUntilUnix, 0),
					VaultPassword: res.VaultPassword,
				}, nil
			case "denied":
				return nil, &DeniedError{Reason: res.Reason}
			case "expired":
				return nil, ErrExpired
			default:
				return nil, fmt.Errorf("unexpected cert-broker poll status %q", res.Status)
			}
		}

		timer := time.NewTimer(c.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) readToken() (string, error) {
	info, err := os.Lstat(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("stat cert-broker token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("cert-broker token file %q is not a regular file", c.tokenFile)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("cert-broker token file %q has overly permissive mode %04o (expected 0600 or stricter)", c.tokenFile, info.Mode().Perm())
	}
	raw, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", fmt.Errorf("reading cert-broker token file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	clear(raw)
	if token == "" {
		return "", fmt.Errorf("cert-broker token file %q is empty", c.tokenFile)
	}
	return token, nil
}

func (c *Client) createRequest(ctx context.Context, token string, body createRequestBody) (createRequestResponse, error) {
	var out createRequestResponse

	payload, err := json.Marshal(body)
	if err != nil {
		return out, fmt.Errorf("marshaling cert-broker request: %w", err)
	}

	endpoint := c.baseURL.String() + "/broker/v1/requests"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return out, fmt.Errorf("building cert-broker request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return out, fmt.Errorf("calling cert-broker create request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return out, fmt.Errorf("reading cert-broker create response: %w", err)
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return out, fmt.Errorf("cert-broker returned unexpected redirect (%d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return out, fmt.Errorf("cert-broker create request failed (%d): %s", resp.StatusCode, extractErrorMessage(respBytes))
	}

	if err := json.Unmarshal(respBytes, &out); err != nil {
		return out, fmt.Errorf("decoding cert-broker create response: %w", err)
	}
	if out.RequestID == "" || out.ApprovalURL == "" || out.PollToken == "" {
		return out, errors.New("cert-broker create response missing required fields")
	}
	return out, nil
}

func (c *Client) pollRequest(ctx context.Context, requestID, pollToken string) (pollResponse, bool, error) {
	var out pollResponse

	endpoint := c.baseURL.String() + "/broker/v1/requests/" + url.PathEscape(requestID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return out, false, fmt.Errorf("building cert-broker poll request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+pollToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return out, true, fmt.Errorf("polling cert-broker: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return out, true, fmt.Errorf("reading cert-broker poll response: %w", err)
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return out, false, fmt.Errorf("cert-broker poll returned unexpected redirect (%d)", resp.StatusCode)
	}
	if resp.StatusCode >= 500 {
		return out, true, fmt.Errorf("cert-broker poll temporary error (%d): %s", resp.StatusCode, extractErrorMessage(respBytes))
	}
	if resp.StatusCode != http.StatusOK {
		return out, false, fmt.Errorf("cert-broker poll failed (%d): %s", resp.StatusCode, extractErrorMessage(respBytes))
	}

	if err := json.Unmarshal(respBytes, &out); err != nil {
		return out, false, fmt.Errorf("decoding cert-broker poll response: %w", err)
	}
	return out, false, nil
}

func (c *Client) validateApprovalURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("cert-broker returned invalid approval_url: %w", err)
	}
	if u.Scheme != c.baseURL.Scheme || !strings.EqualFold(u.Host, c.baseURL.Host) {
		return fmt.Errorf("cert-broker approval_url origin %q does not match broker origin %q", u.Scheme+"://"+u.Host, c.baseURL.Scheme+"://"+c.baseURL.Host)
	}
	return nil
}

func parseAndVerifyCert(certLine string, expectedPub ssh.PublicKey, expectedPrincipal string) (*ssh.Certificate, error) {
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certLine))
	if err != nil {
		return nil, fmt.Errorf("parsing ssh certificate from cert-broker: %w", err)
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("cert-broker response is not an OpenSSH certificate")
	}
	if cert.CertType != ssh.UserCert {
		return nil, fmt.Errorf("cert-broker returned unexpected certificate type %d", cert.CertType)
	}
	if cert.Key == nil || !bytes.Equal(cert.Key.Marshal(), expectedPub.Marshal()) {
		return nil, errors.New("cert-broker certificate public key does not match ephemeral key")
	}
	now := uint64(time.Now().Unix())
	if cert.ValidBefore != ssh.CertTimeInfinity && now >= cert.ValidBefore {
		return nil, errors.New("cert-broker returned an already-expired certificate")
	}
	if expectedPrincipal != "" && len(cert.ValidPrincipals) > 0 {
		matched := false
		for _, p := range cert.ValidPrincipals {
			if p == expectedPrincipal {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("cert-broker certificate principals %v do not include %q", cert.ValidPrincipals, expectedPrincipal)
		}
	}
	return cert, nil
}

// SanitizeReason strips control characters and trims to MaxReasonBytes on a UTF-8 boundary.
func SanitizeReason(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if len(s) <= MaxReasonBytes {
		return s
	}
	const ellipsis = "..."
	limit := MaxReasonBytes - len(ellipsis)
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + ellipsis
}

func extractErrorMessage(body []byte) string {
	var e errorResponse
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	msg := strings.TrimSpace(string(body))
	if len(msg) > 200 {
		msg = msg[:200] + "..."
	}
	return msg
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
