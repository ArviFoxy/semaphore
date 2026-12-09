package certbroker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func signTestUserCert(t *testing.T, pubLine string, caSigner ssh.Signer, principals []string) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubLine))
	require.NoError(t, err)

	now := time.Now()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          42,
		CertType:        ssh.UserCert,
		KeyId:           "ansible-test-req-1",
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(time.Hour).Unix()),
	}
	require.NoError(t, cert.SignCert(rand.Reader, caSigner))
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
}

func writeServerCACert(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	certDER := srv.TLS.Certificates[0].Certificate[0]
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return writeTempFile(t, t.TempDir(), "ca.pem", string(pemBytes))
}

func TestRequestCertificate_Approved(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	require.NoError(t, err)

	const expectedBearer = "test-bearer-token"
	const pollToken = "test-poll-token"

	var polls atomic.Int32
	var receivedPub string
	var receivedReason string
	var receivedReqVault bool

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/broker/v1/requests":
			assert.Equal(t, "Bearer "+expectedBearer, r.Header.Get("Authorization"))
			var body createRequestBody
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			assert.Equal(t, "ansible", body.User)
			receivedPub = body.SSHPublicKey
			receivedReason = body.Reason
			receivedReqVault = body.RequestVaultPassword

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(createRequestResponse{
				RequestID:      "req-123",
				ApprovalURL:    srv.URL + "/broker/approve/req-123",
				PollToken:      pollToken,
				KeyFingerprint: "SHA256:testfp",
				Principals:     []string{"ansible"},
				TTLSecs:        10800,
				ExpiresInSecs:  300,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/broker/v1/requests/req-123":
			assert.Equal(t, "Bearer "+pollToken, r.Header.Get("Authorization"))
			n := polls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n < 2 {
				_ = json.NewEncoder(w).Encode(pollResponse{Status: "pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(pollResponse{
				Status:         "approved",
				Certificate:    signTestUserCert(t, receivedPub, caSigner, []string{"ansible"}),
				KeyID:          "ansible-test-req-1",
				Principals:     []string{"ansible"},
				ValidUntilUnix: time.Now().Add(time.Hour).Unix(),
				VaultPassword:  "ephemeral-broker-vault-pass",
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tokenFile := writeTempFile(t, t.TempDir(), "ansible.token", expectedBearer+"\n")
	caFile := writeServerCACert(t, srv)

	client, err := NewClient(Config{
		URL:          srv.URL,
		User:         "ansible",
		TokenFile:    tokenFile,
		CACertFile:   caFile,
		PollInterval: 10 * time.Millisecond,
	})
	require.NoError(t, err)

	var pending ApprovalInfo
	cert, err := client.RequestCertificate(context.Background(), "task #7: site.yml @ abc1234", true, func(info ApprovalInfo) {
		pending = info
	})
	require.NoError(t, err)
	defer cert.Zero()

	assert.True(t, receivedReqVault)
	assert.Equal(t, "req-123", pending.RequestID)
	assert.Equal(t, srv.URL+"/broker/approve/req-123", pending.ApprovalURL)
	assert.Equal(t, "SHA256:testfp", pending.KeyFingerprint)
	assert.Equal(t, "pending", pending.Status)
	assert.Equal(t, "task #7: site.yml @ abc1234", receivedReason)
	assert.Equal(t, "ansible-test-req-1", cert.KeyID)
	assert.Equal(t, []string{"ansible"}, cert.Principals)
	assert.Equal(t, "ephemeral-broker-vault-pass", cert.VaultPassword)
	assert.NotNil(t, cert.Certificate)

	// Confirm private key matches certified public key.
	pub, err := ssh.NewPublicKey(cert.PrivateKey.Public())
	require.NoError(t, err)
	assert.Equal(t, pub.Marshal(), cert.Certificate.Key.Marshal())
}

func TestRequestCertificate_DeniedAndExpiredAndCanceled(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_ = json.NewEncoder(w).Encode(createRequestResponse{
					RequestID:     "req-deny",
					ApprovalURL:   srv.URL + "/broker/approve/req-deny",
					PollToken:     "pt",
					ExpiresInSecs: 60,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(pollResponse{Status: "denied", Reason: "denied by user in browser"})
		}))
		defer srv.Close()

		client, err := NewClient(Config{
			URL:          srv.URL,
			TokenFile:    writeTempFile(t, t.TempDir(), "tok", "secret"),
			PollInterval: 5 * time.Millisecond,
		})
		require.NoError(t, err)

		_, err = client.RequestCertificate(context.Background(), "test", false, nil)
		var denied *DeniedError
		require.ErrorAs(t, err, &denied)
		assert.Equal(t, "denied by user in browser", denied.Reason)
	})

	t.Run("expired", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_ = json.NewEncoder(w).Encode(createRequestResponse{
					RequestID:     "req-exp",
					ApprovalURL:   srv.URL + "/broker/approve/req-exp",
					PollToken:     "pt",
					ExpiresInSecs: 60,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(pollResponse{Status: "expired"})
		}))
		defer srv.Close()

		client, err := NewClient(Config{
			URL:          srv.URL,
			TokenFile:    writeTempFile(t, t.TempDir(), "tok", "secret"),
			PollInterval: 5 * time.Millisecond,
		})
		require.NoError(t, err)

		_, err = client.RequestCertificate(context.Background(), "test", false, nil)
		assert.ErrorIs(t, err, ErrExpired)
	})

	t.Run("canceled while pending", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_ = json.NewEncoder(w).Encode(createRequestResponse{
					RequestID:     "req-cancel",
					ApprovalURL:   srv.URL + "/broker/approve/req-cancel",
					PollToken:     "pt",
					ExpiresInSecs: 60,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(pollResponse{Status: "pending"})
		}))
		defer srv.Close()

		client, err := NewClient(Config{
			URL:          srv.URL,
			TokenFile:    writeTempFile(t, t.TempDir(), "tok", "secret"),
			PollInterval: 50 * time.Millisecond,
		})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		_, err = client.RequestCertificate(ctx, "test", false, func(ApprovalInfo) {
			cancel()
		})
		assert.True(t, errors.Is(err, context.Canceled))
	})
}

func TestRequestCertificate_SecurityChecks(t *testing.T) {
	t.Run("rejects non-https non-loopback", func(t *testing.T) {
		_, err := NewClient(Config{
			URL:       "http://broker.example.test",
			TokenFile: writeTempFile(t, t.TempDir(), "tok", "secret"),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https")
	})

	t.Run("rejects redirect", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		}))
		defer srv.Close()

		client, err := NewClient(Config{
			URL:       srv.URL,
			TokenFile: writeTempFile(t, t.TempDir(), "tok", "secret"),
		})
		require.NoError(t, err)

		_, err = client.RequestCertificate(context.Background(), "test", false, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "redirect")
	})

	t.Run("rejects mismatched approval_url origin", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(createRequestResponse{
				RequestID:     "req-evil",
				ApprovalURL:   "https://evil.example/approve/req-evil",
				PollToken:     "pt",
				ExpiresInSecs: 60,
			})
		}))
		defer srv.Close()

		client, err := NewClient(Config{
			URL:       srv.URL,
			TokenFile: writeTempFile(t, t.TempDir(), "tok", "secret"),
		})
		require.NoError(t, err)

		_, err = client.RequestCertificate(context.Background(), "test", false, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "origin")
	})

	t.Run("rejects certificate signed for wrong key", func(t *testing.T) {
		_, caPriv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		caSigner, err := ssh.NewSignerFromKey(caPriv)
		require.NoError(t, err)

		otherPub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		otherSSHPub, err := ssh.NewPublicKey(otherPub)
		require.NoError(t, err)
		otherPubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherSSHPub)))

		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_ = json.NewEncoder(w).Encode(createRequestResponse{
					RequestID:     "req-mismatch",
					ApprovalURL:   srv.URL + "/broker/approve/req-mismatch",
					PollToken:     "pt",
					ExpiresInSecs: 60,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(pollResponse{
				Status:         "approved",
				Certificate:    signTestUserCert(t, otherPubLine, caSigner, []string{"ansible"}),
				KeyID:          "wrong-key",
				Principals:     []string{"ansible"},
				ValidUntilUnix: time.Now().Add(time.Hour).Unix(),
			})
		}))
		defer srv.Close()

		client, err := NewClient(Config{
			URL:          srv.URL,
			TokenFile:    writeTempFile(t, t.TempDir(), "tok", "secret"),
			PollInterval: 5 * time.Millisecond,
		})
		require.NoError(t, err)

		_, err = client.RequestCertificate(context.Background(), "test", false, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not match ephemeral key")
	})

	t.Run("pins strictly to configured CA cert", func(t *testing.T) {
		trustedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer trustedSrv.Close()
		untrustedSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer untrustedSrv.Close()

		caFile := writeServerCACert(t, trustedSrv)
		client, err := NewClient(Config{
			URL:        untrustedSrv.URL,
			TokenFile:  writeTempFile(t, t.TempDir(), "tok", "secret"),
			CACertFile: caFile,
		})
		require.NoError(t, err)

		_, err = client.RequestCertificate(context.Background(), "test", false, nil)
		require.Error(t, err)
	})

	t.Run("rejects symlink and overly permissive token file", func(t *testing.T) {
		dir := t.TempDir()
		realTok := writeTempFile(t, dir, "real.tok", "secret")
		symTok := filepath.Join(dir, "link.tok")
		require.NoError(t, os.Symlink(realTok, symTok))

		client, err := NewClient(Config{
			URL:       "http://127.0.0.1:1",
			TokenFile: symTok,
		})
		require.NoError(t, err)
		_, err = client.RequestCertificate(context.Background(), "test", false, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a regular file")

		wideTok := filepath.Join(dir, "wide.tok")
		require.NoError(t, os.WriteFile(wideTok, []byte("secret"), 0o644))
		require.NoError(t, os.Chmod(wideTok, 0o644))

		client2, err := NewClient(Config{
			URL:       "http://127.0.0.1:1",
			TokenFile: wideTok,
		})
		require.NoError(t, err)
		_, err = client2.RequestCertificate(context.Background(), "test", false, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "overly permissive")
	})
}

func TestSanitizeReason(t *testing.T) {
	assert.Equal(t, "site.yml @ abc123", SanitizeReason("site.yml\n@\tabc123"))

	long := strings.Repeat("a", 300)
	got := SanitizeReason(long)
	assert.LessOrEqual(t, len(got), MaxReasonBytes)
	assert.True(t, strings.HasSuffix(got, "..."))

	// Multi-byte UTF-8 boundary must stay valid UTF-8 and <= 256 bytes.
	utf8Long := strings.Repeat("é", 150) // 300 bytes
	gotUTF8 := SanitizeReason(utf8Long)
	assert.LessOrEqual(t, len(gotUTF8), MaxReasonBytes)
}
