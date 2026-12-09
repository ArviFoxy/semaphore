package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"testing"
	"time"

	"github.com/semaphoreui/semaphore/pkg/task_logger"
	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestStartSSHAgentWithCert(t *testing.T) {
	prevConfig := util.Config
	util.Config = &util.ConfigType{TmpPath: t.TempDir()}
	t.Cleanup(func() { util.Config = prevConfig })

	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	require.NoError(t, err)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)

	cert := &ssh.Certificate{
		Key:             sshPub,
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           "ansible-task-9",
		ValidPrincipals: []string{"ansible"},
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	require.NoError(t, cert.SignCert(rand.Reader, caSigner))

	ag, err := StartSSHAgentWithCert(1, 9, priv, cert, cert.KeyId, task_logger.NopLogger{})
	require.NoError(t, err)
	require.Len(t, ag.Keys, 1)
	assert.Greater(t, ag.Keys[0].LifetimeSecs, uint32(3500))
	assert.LessOrEqual(t, ag.Keys[0].LifetimeSecs, uint32(3605))

	// Socket must be 0600.
	info, err := os.Stat(ag.SocketFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// Connect as SSH client and verify cert is listed and can sign.
	conn, err := net.Dial("unix", ag.SocketFile)
	require.NoError(t, err)
	client := agent.NewClient(conn)

	keys, err := client.List()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, ssh.CertAlgoED25519v01, keys[0].Format)
	assert.Equal(t, "ansible-task-9", keys[0].Comment)

	sig, err := client.Sign(keys[0], []byte("ssh-handshake-challenge"))
	require.NoError(t, err)
	require.NoError(t, cert.Key.Verify([]byte("ssh-handshake-challenge"), sig))
	_ = conn.Close()

	// Closing must remove the socket and zero the private key bytes.
	require.NoError(t, ag.Close())
	// Idempotent second Close().
	require.NoError(t, ag.Close())

	_, err = os.Stat(ag.SocketFile)
	assert.True(t, os.IsNotExist(err))

	allZero := true
	for _, b := range priv {
		if b != 0 {
			allZero = false
			break
		}
	}
	assert.True(t, allZero, "ephemeral private key should be zeroed on Close")
}

func TestCertLifetimeSecs(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	assert.Equal(t, uint32(0), certLifetimeSecs(nil, now))
	assert.Equal(t, uint32(0), certLifetimeSecs(&ssh.Certificate{ValidBefore: ssh.CertTimeInfinity}, now))
	assert.Equal(t, uint32(1), certLifetimeSecs(&ssh.Certificate{ValidBefore: uint64(now.Add(-time.Second).Unix())}, now))
	assert.Equal(t, uint32(121), certLifetimeSecs(&ssh.Certificate{ValidBefore: uint64(now.Add(2 * time.Minute).Unix())}, now))
}
