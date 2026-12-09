package ssh

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path"
	"sync"
	"time"

	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/pkg/random"
	"github.com/semaphoreui/semaphore/util"

	"github.com/semaphoreui/semaphore/pkg/task_logger"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type AgentKey struct {
	Key          []byte
	Passphrase   []byte
	RawKey       any
	Certificate  *ssh.Certificate
	Comment      string
	LifetimeSecs uint32
}

type Agent struct {
	Keys       []AgentKey
	Logger     task_logger.Logger
	listener   net.Listener
	keyring    agent.Agent
	SocketFile string
	done       chan struct{}
	closeOnce  *sync.Once
}

func NewAgent() Agent {
	return Agent{}
}

func (a *Agent) Listen() error {
	keyring := agent.NewKeyring()

	for _, k := range a.Keys {
		var (
			key any
			err error
		)

		switch {
		case k.RawKey != nil:
			key = k.RawKey
		case len(k.Passphrase) == 0:
			key, err = ssh.ParseRawPrivateKey(k.Key)
		default:
			key, err = ssh.ParseRawPrivateKeyWithPassphrase(k.Key, k.Passphrase)
		}

		if err != nil {
			return fmt.Errorf("parsing private key: %w", err)
		}

		if err := keyring.Add(agent.AddedKey{
			PrivateKey:   key,
			Certificate:  k.Certificate,
			Comment:      k.Comment,
			LifetimeSecs: k.LifetimeSecs,
		}); err != nil {
			return fmt.Errorf("adding private key: %w", err)
		}
	}

	a.keyring = keyring

	if err := os.MkdirAll(path.Dir(a.SocketFile), 0o755); err != nil {
		return fmt.Errorf("creating socket directory: %w", err)
	}

	l, err := net.ListenUnix(
		"unix",
		&net.UnixAddr{
			Net:  "unix",
			Name: a.SocketFile,
		},
	)
	if err != nil {
		return fmt.Errorf("listening on socket %q: %w", a.SocketFile, err)
	}

	// Anyone able to connect to the socket can authenticate with the key it
	// holds. The directory is shared with the repository checkout and stays
	// traversable, so the restriction goes on the socket itself.
	if err := os.Chmod(a.SocketFile, 0o600); err != nil {
		_ = l.Close()
		return fmt.Errorf("securing socket %q: %w", a.SocketFile, err)
	}

	l.SetUnlinkOnClose(true)
	a.listener = l
	a.done = make(chan struct{})
	a.closeOnce = &sync.Once{}

	go func() {
		for {
			conn, err := a.listener.Accept()
			if err != nil {
				select {
				case <-a.done:
					return
				default:
					a.Logger.Logf("error accepting socket connection: %w", err)
					return
				}
			}

			go func(conn net.Conn) {
				defer conn.Close() //nolint:errcheck

				// ServeAgent only returns once the connection breaks; io.EOF just
				// means the client went away. staticcheck knows ServeAgent never
				// returns nil, so the defensive nil check needs the nolint.
				if err := agent.ServeAgent(keyring, conn); err != nil && !errors.Is(err, io.EOF) { //nolint:staticcheck // SA4023
					a.Logger.Logf("error serving SSH agent listener: %w", err)
				}
			}(conn)
		}
	}()

	return nil
}

func (a *Agent) Close() error {
	var closeErr error
	doClose := func() {
		if a.keyring != nil {
			_ = a.keyring.RemoveAll()
		}
		for i := range a.Keys {
			clear(a.Keys[i].Key)
			clear(a.Keys[i].Passphrase)
			if priv, ok := a.Keys[i].RawKey.(ed25519.PrivateKey); ok {
				clear(priv)
			}
			a.Keys[i].RawKey = nil
			a.Keys[i].Certificate = nil
		}
		if a.done != nil {
			close(a.done)
		}
		if a.listener != nil {
			closeErr = a.listener.Close()
		}
	}
	if a.closeOnce != nil {
		a.closeOnce.Do(doClose)
	} else {
		doClose()
	}
	return closeErr
}

// StartSSHAgentWithCert starts an in-process SSH agent serving an in-memory private
// key and its OpenSSH certificate on a 0600 per-task Unix domain socket.
func StartSSHAgentWithCert(
	projectID int,
	taskID int,
	privKey any,
	cert *ssh.Certificate,
	comment string,
	logger task_logger.Logger,
) (*Agent, error) {
	socketFilename := fmt.Sprintf("ag-%d-%s.sock", taskID, random.String(8))
	baseDir := util.Config.GetProjectTmpDir(projectID)
	if util.Config.Dirs != nil && util.Config.Dirs.SSHAgentSockets != "" {
		baseDir = util.Config.Dirs.SSHAgentSockets
	}
	socketFile := path.Join(baseDir, socketFilename)
	// Unix domain socket sun_path is capped at 108 bytes on Linux (104 on macOS).
	if len(socketFile) > 96 {
		socketFile = path.Join(os.TempDir(), socketFilename)
	}

	sshAgent := &Agent{
		Logger: logger,
		Keys: []AgentKey{
			{
				RawKey:       privKey,
				Certificate:  cert,
				Comment:      comment,
				LifetimeSecs: certLifetimeSecs(cert, time.Now()),
			},
		},
		SocketFile: socketFile,
	}

	if err := sshAgent.Listen(); err != nil {
		_ = sshAgent.Close()
		return nil, err
	}
	return sshAgent, nil
}

// certLifetimeSecs returns the remaining validity of cert in seconds for
// agent.AddedKey.LifetimeSecs, or 0 when cert has no finite expiration.
func certLifetimeSecs(cert *ssh.Certificate, now time.Time) uint32 {
	if cert == nil || cert.ValidBefore == ssh.CertTimeInfinity {
		return 0
	}
	rem := time.Unix(int64(cert.ValidBefore), 0).Sub(now)
	if rem <= 0 {
		return 1
	}
	secs := uint64(rem.Seconds()) + 1
	if secs > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(secs)
}

func StartSSHAgent(key db.AccessKey, logger task_logger.Logger) (Agent, error) {

	socketFilename := fmt.Sprintf("ssh-agent-%d-%s.sock", key.ID, random.String(10))

	var socketFile string

	if key.ProjectID == nil {
		socketFile = path.Join(util.Config.TmpPath, socketFilename)
	} else {
		socketFile = path.Join(util.Config.GetProjectTmpDir(*key.ProjectID), socketFilename)
	}

	sshAgent := Agent{
		Logger: logger,
		Keys: []AgentKey{
			{
				Key:        []byte(key.SshKey.PrivateKey),
				Passphrase: []byte(key.SshKey.Passphrase),
			},
		},
		SocketFile: socketFile,
	}

	return sshAgent, sshAgent.Listen()
}

type AccessKeyInstallation struct {
	SSHAgent *Agent
	Login    string
	Password string
	Script   string
}

func (key *AccessKeyInstallation) GetGitEnv() (env []string) {
	return key.GetGitEnvWithHostConfigs(nil)
}

// GetGitEnvWithHostConfigs returns the environment for git commands, applying
// the credential mappings of the project when it has any.
//
// The generated config replaces the administrator's as the file given to -F,
// and includes it, so a mapped host uses its own credential while everything
// else keeps the configuration it has today.
func (key *AccessKeyInstallation) GetGitEnvWithHostConfigs(
	hostConfigs *HostConfigInstallation,
) (env []string) {

	env = make([]string, 0)

	env = append(env, "GIT_TERMINAL_PROMPT=0")

	generated := hostConfigs.SSHConfigPath()

	// The command is needed without a key of its own too: a repository which
	// needs no key still has to reach a mapped host with the mapped credential.
	if key.SSHAgent != nil || generated != "" {
		if key.SSHAgent != nil {
			env = append(env, fmt.Sprintf("SSH_AUTH_SOCK=%s", key.SSHAgent.SocketFile))
		}

		// The generated config includes the administrator's, so it replaces it
		// rather than being added to it.
		sshConfigPath := generated
		if sshConfigPath == "" {
			sshConfigPath = util.Config.GetSshConfigPath()
		}

		sshCmd := "ssh " + gitHostKeyCheckingOpts()
		if sshConfigPath != "" {
			sshCmd += " -F " + sshConfigPath
		}
		env = append(env, fmt.Sprintf("GIT_SSH_COMMAND=%s", sshCmd))
	}

	if params := hostConfigs.GitConfigParameters(); params != "" {
		env = append(env, "GIT_CONFIG_PARAMETERS="+params)
	}

	return env
}

// gitHostKeyCheckingOpts returns the ssh host-key verification options used for
// git operations. Host-key checking is enabled so a network attacker cannot
// impersonate the git server. When an explicit known_hosts file is configured
// it is used with strict checking; otherwise a persistent trust-on-first-use
// file under TmpPath is used (accept-new): the first host key seen is pinned and
// any subsequent change is rejected.
func gitHostKeyCheckingOpts() string {
	switch util.Config.Ssh.StrictHostKeyChecking {
	case util.SshStrictHostKeyCheckingYes:
		return fmt.Sprintf("-o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s", util.Config.Ssh.KnownHostsFile)
	case util.SshStrictHostKeyCheckingNo:
		// No leading "ssh": the caller prepends it, and a second one is taken by
		// ssh as the host to connect to ("Could not resolve hostname ssh").
		return "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
	case util.SshStrictHostKeyCheckingAcceptNew:
		return fmt.Sprintf("-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=%s", util.Config.Ssh.KnownHostsFile)
	default:
		panic("Unknown SSH strict host key check option")
	}
}

func (key *AccessKeyInstallation) Destroy() error {
	if key.SSHAgent != nil {
		return key.SSHAgent.Close()
	}
	return nil
}

type KeyInstaller struct{}

func (KeyInstaller) Install(key db.AccessKey, usage db.AccessKeyRole, logger task_logger.Logger) (installation AccessKeyInstallation, err error) {

	switch usage {
	case db.AccessKeyRoleGit:
		switch key.Type {
		case db.AccessKeySSH:
			var agent Agent
			agent, err = StartSSHAgent(key, logger)
			installation.SSHAgent = &agent
			installation.Login = key.SshKey.Login
		}
	case db.AccessKeyRoleAnsiblePasswordVault:
		switch key.Type {
		case db.AccessKeyLoginPassword:
			installation.Password = key.LoginPassword.Password
		default:
			err = fmt.Errorf("access key type not supported for ansible password vault")
		}
	case db.AccessKeyRoleAnsibleBecomeUser:
		if key.Type != db.AccessKeyLoginPassword {
			err = fmt.Errorf("access key type not supported for ansible become user")
		}
		installation.Login = key.LoginPassword.Login
		installation.Password = key.LoginPassword.Password
	case db.AccessKeyRoleAnsibleUser:
		switch key.Type {
		case db.AccessKeySSH:
			var agent Agent
			agent, err = StartSSHAgent(key, logger)
			installation.SSHAgent = &agent
			installation.Login = key.SshKey.Login
		case db.AccessKeyLoginPassword:
			installation.Login = key.LoginPassword.Login
			installation.Password = key.LoginPassword.Password
		case db.AccessKeyNone:
			// No SSH agent or password needed for ansible user with no access key.
		default:
			err = fmt.Errorf("access key type not supported for ansible user")
		}
	}

	return
}
