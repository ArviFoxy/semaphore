package tasks

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/db_lib"
	"github.com/semaphoreui/semaphore/pkg/certbroker"
	pkgssh "github.com/semaphoreui/semaphore/pkg/ssh"
	"github.com/semaphoreui/semaphore/pkg/task_logger"
	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type captureApp struct {
	mu               sync.Mutex
	installEnv       []string
	installCalled    bool
	installBeforeRef *bool
	lastArgs         db_lib.LocalAppRunningArgs
	ran              bool
}

func (a *captureApp) SetLogger(logger task_logger.Logger) task_logger.Logger { return logger }
func (a *captureApp) Clear()                                                  {}

func (a *captureApp) InstallRequirements(args db_lib.LocalAppInstallingArgs) error {
	a.mu.Lock()
	a.installCalled = true
	a.installEnv = append([]string(nil), args.EnvironmentVars...)
	a.mu.Unlock()
	return nil
}

func (a *captureApp) Run(args db_lib.LocalAppRunningArgs) error {
	a.mu.Lock()
	a.lastArgs = args
	a.lastArgs.EnvironmentVars = append([]string(nil), args.EnvironmentVars...)
	a.ran = true
	a.mu.Unlock()
	return nil
}

func startMockBrokerTLS(t *testing.T, approve bool, vaultPass string) (srv *httptest.Server, caFile string, tokenFile string, seenReason *string, seenVaultFlag *bool) {
	t.Helper()

	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	require.NoError(t, err)

	var mu sync.Mutex
	var lastPub string
	var reason string
	var reqVault bool
	seenReason = &reason
	seenVaultFlag = &reqVault

	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/broker/v1/requests":
			var body struct {
				User                 string `json:"user"`
				SSHPublicKey         string `json:"ssh_public_key"`
				Reason               string `json:"reason"`
				RequestVaultPassword bool   `json:"request_vault_password"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			mu.Lock()
			lastPub = body.SSHPublicKey
			reason = body.Reason
			reqVault = body.RequestVaultPassword
			mu.Unlock()

			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"request_id":      "req-exec-1",
				"approval_url":    srv.URL + "/broker/approve/req-exec-1",
				"poll_token":      "poll-secret",
				"key_fingerprint": "SHA256:execfp",
				"principals":      []string{"ansible"},
				"ttl_secs":        10800,
				"expires_in_secs": 300,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/broker/v1/requests/req-exec-1":
			if !approve {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending"})
				return
			}
			mu.Lock()
			pubLine := lastPub
			mu.Unlock()
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubLine))
			require.NoError(t, err)
			cert := &ssh.Certificate{
				Key:             pub,
				Serial:          7,
				CertType:        ssh.UserCert,
				KeyId:           "ansible-exec-7",
				ValidPrincipals: []string{"ansible"},
				ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
				ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
			}
			require.NoError(t, cert.SignCert(rand.Reader, caSigner))
			resp := map[string]any{
				"status":           "approved",
				"certificate":      strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
				"key_id":           cert.KeyId,
				"principals":       []string{"ansible"},
				"valid_until_unix": time.Now().Add(time.Hour).Unix(),
			}
			if vaultPass != "" {
				resp["vault_password"] = vaultPass
			}
			_ = json.NewEncoder(w).Encode(resp)

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	caFile = filepath.Join(dir, "ca.pem")
	certDER := srv.TLS.Certificates[0].Certificate[0]
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o600))

	tokenFile = filepath.Join(dir, "ansible.token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("broker-bearer-token\n"), 0o600))

	return srv, caFile, tokenFile, seenReason, seenVaultFlag
}

func TestLocalExecutor_CertBroker_VaultEnv_HostKeyArgs_And_Order(t *testing.T) {
	setupExecutorConfig(t)
	srv, caFile, tokenFile, seenReason, seenVaultFlag := startMockBrokerTLS(t, true, "ephemeral-vault-secret")

	util.Config.CertBroker = &util.CertBrokerConfig{
		Enabled:         true,
		URL:             srv.URL,
		User:            "ansible",
		TokenFile:       tokenFile,
		CACertFile:      caFile,
		PollIntervalSec: 1,
	}
	util.Config.Ssh = &util.SshConfig{
		StrictHostKeyChecking: util.SshStrictHostKeyCheckingYes,
		KnownHostsFile:        "/etc/ssh/ssh_known_hosts",
	}

	repoDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "site.yml"), []byte("---\n"), 0o644))

	noneKeyID := 99
	commitHash := "abcdef0123456789abcdef0123456789abcdef01"
	app := &captureApp{}

	var events []certbroker.ApprovalInfo
	var evMu sync.Mutex
	var installAlreadyRanAtApproval bool

	executor := &LocalExecutor{
		Task: db.Task{
			ID:         42,
			ProjectID:  1,
			TemplateID: 5,
			CommitHash: &commitHash,
			Message:    "rolling deploy",
			Params: db.MapStringAnyField{
				"dry_run": true,
				"tags":    []any{"web"},
				"limit":   []any{"app-01.example.test"},
			},
		},
		Template: db.Template{
			ID:        5,
			ProjectID: 1,
			Name:      "Site",
			App:       db.AppAnsible,
			Playbook:  "site.yml",
			TaskParams: db.MapStringAnyField{
				"allow_override_tags":  true,
				"allow_override_limit": true,
			},
		},
		Inventory: db.Inventory{
			ID:        2,
			ProjectID: 1,
			Name:      "prod-hosts",
			Type:      db.InventoryStatic,
			Inventory: "localhost ansible_connection=local\n",
			SSHKeyID:  &noneKeyID,
			SSHKey:    db.AccessKey{ID: noneKeyID, Type: db.AccessKeyNone},
		},
		Repository: db.Repository{
			ID:        3,
			GitURL:    repoDir,
			GitBranch: "main",
		},
		App:          app,
		KeyInstaller: pkgssh.KeyInstaller{},
		Logger:       task_logger.NopLogger{},
		RepoLock: &KeyLock{},
		OnCertBrokerApproval: func(info *certbroker.ApprovalInfo) {
			evMu.Lock()
			if info != nil {
				if info.Status == "pending" {
					app.mu.Lock()
					installAlreadyRanAtApproval = app.installCalled
					app.mu.Unlock()
				}
				events = append(events, *info)
			}
			evMu.Unlock()
		},
	}

	client, err := certbroker.NewClient(certbroker.Config{
		URL:          srv.URL,
		User:         "ansible",
		TokenFile:    tokenFile,
		CACertFile:   caFile,
		PollInterval: 10 * time.Millisecond,
	})
	require.NoError(t, err)
	executor.certBrokerClient = client

	require.NoError(t, executor.Prepare("alice", nil, ""))

	// Approval must happen AFTER InstallRequirements, and InstallRequirements must NOT see SSH_AUTH_SOCK.
	assert.True(t, installAlreadyRanAtApproval, "cert-broker approval must run after InstallRequirements")
	for _, e := range app.installEnv {
		assert.False(t, strings.HasPrefix(e, "SSH_AUTH_SOCK="), "InstallRequirements must not receive cert-broker SSH_AUTH_SOCK")
		assert.False(t, strings.HasPrefix(e, "SEMAPHORE_VAULT_PASSWORD="))
	}

	// Verify approval events and request_vault_password=true.
	assert.True(t, *seenVaultFlag)
	evMu.Lock()
	require.Len(t, events, 2)
	assert.Equal(t, "pending", events[0].Status)
	assert.Equal(t, srv.URL+"/broker/approve/req-exec-1", events[0].ApprovalURL)
	assert.Equal(t, "approved", events[1].Status)
	evMu.Unlock()

	assert.Contains(t, *seenReason, "task #42: Site (site.yml main@"+commitHash+")")
	assert.Contains(t, *seenReason, "inv=prod-hosts")
	assert.Contains(t, *seenReason, "[check]")
	assert.Contains(t, *seenReason, "tags=web")
	assert.Contains(t, *seenReason, "limit=app-01.example.test")
	assert.Contains(t, *seenReason, "msg=rolling deploy")
	assert.NotContains(t, *seenReason, "[no-host-key-check]")

	// Inspect prepared environment variables.
	envMap := map[string]string{}
	for _, e := range executor.preparedEnv {
		if k, v, ok := strings.Cut(e, "="); ok {
			envMap[k] = v
		}
	}
	sockPath := envMap["SSH_AUTH_SOCK"]
	cpDir := envMap["ANSIBLE_SSH_CONTROL_PATH_DIR"]
	vaultHelper := envMap["ANSIBLE_VAULT_PASSWORD_FILE"]
	require.NotEmpty(t, sockPath)
	require.NotEmpty(t, cpDir)
	require.NotEmpty(t, vaultHelper)
	assert.Equal(t, "%(directory)s/%%C", envMap["ANSIBLE_SSH_CONTROL_PATH"])
	assert.Equal(t, "ephemeral-vault-secret", envMap["SEMAPHORE_VAULT_PASSWORD"])
	assert.Equal(t, "True", envMap["ANSIBLE_HOST_KEY_CHECKING"])

	// Helper script must NOT contain the passphrase on disk, and executing it prints the env var.
	scriptBytes, err := os.ReadFile(vaultHelper)
	require.NoError(t, err)
	assert.NotContains(t, string(scriptBytes), "ephemeral-vault-secret")

	helperCmd := exec.Command(vaultHelper)
	helperCmd.Env = []string{"SEMAPHORE_VAULT_PASSWORD=ephemeral-vault-secret"}
	helperOut, err := helperCmd.Output()
	require.NoError(t, err)
	assert.Equal(t, "ephemeral-vault-secret\n", string(helperOut))

	// SSH_AUTH_SOCK must serve the signed certificate.
	conn, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	agClient := agent.NewClient(conn)
	keys, err := agClient.List()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, ssh.CertAlgoED25519v01, keys[0].Format)
	_ = conn.Close()

	// CLI args must include --user ansible and --ssh-common-args with strict host-key opts, never the vault password.
	args := executor.preparedArgsMap["default"]
	assert.Contains(t, args, "--user")
	assert.Contains(t, args, "ansible")
	assert.Contains(t, args, "--ssh-common-args")
	assert.Contains(t, args, "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/ssh/ssh_known_hosts")
	for _, a := range args {
		assert.NotContains(t, a, "ephemeral-vault-secret")
		assert.NotContains(t, a, "--vault-id=default@prompt")
	}

	// Run() + Cleanup() must drop prepared secrets and remove socket, helper script, and cpDir.
	require.NoError(t, executor.Run("alice", nil, ""))
	assert.True(t, app.ran)
	assert.Nil(t, executor.preparedEnv)
	assert.Nil(t, executor.preparedInputs)
	_, err = os.Stat(sockPath)
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(vaultHelper)
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(cpDir)
	assert.True(t, os.IsNotExist(err))
}

func TestLocalExecutor_CertBroker_SkipHostKeyChecking(t *testing.T) {
	setupExecutorConfig(t)
	srv, caFile, tokenFile, seenReason, _ := startMockBrokerTLS(t, true, "")

	util.Config.CertBroker = &util.CertBrokerConfig{
		Enabled:         true,
		URL:             srv.URL,
		User:            "ansible",
		TokenFile:       tokenFile,
		CACertFile:      caFile,
		PollIntervalSec: 1,
	}
	util.Config.Ssh = &util.SshConfig{
		StrictHostKeyChecking: util.SshStrictHostKeyCheckingYes,
		KnownHostsFile:        "/etc/ssh/ssh_known_hosts",
	}

	repoDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "bootstrap.yml"), []byte("---\n"), 0o644))

	noneKeyID := 99

	t.Run("relaxes inventory SSH only when template opts in", func(t *testing.T) {
		app := &captureApp{}
		client, err := certbroker.NewClient(certbroker.Config{
			URL:          srv.URL,
			User:         "ansible",
			TokenFile:    tokenFile,
			CACertFile:   caFile,
			PollInterval: 10 * time.Millisecond,
		})
		require.NoError(t, err)

		executor := &LocalExecutor{
			Task: db.Task{ID: 44, ProjectID: 1, TemplateID: 6},
			Template: db.Template{
				ID:        6,
				ProjectID: 1,
				Name:      "Bootstrap",
				App:       db.AppAnsible,
				Playbook:  "bootstrap.yml",
				TaskParams: db.MapStringAnyField{
					"skip_host_key_checking": true,
				},
			},
			Inventory: db.Inventory{
				ID:        2,
				ProjectID: 1,
				Name:      "fleet",
				Type:      db.InventoryStatic,
				Inventory: "localhost ansible_connection=local\n",
				SSHKeyID:  &noneKeyID,
				SSHKey:    db.AccessKey{ID: noneKeyID, Type: db.AccessKeyNone},
			},
			Repository:       db.Repository{ID: 3, GitURL: repoDir, GitBranch: "main"},
			App:              app,
			KeyInstaller:     pkgssh.KeyInstaller{},
			Logger:           task_logger.NopLogger{},
			RepoLock:         &KeyLock{},
			certBrokerClient: client,
		}
		t.Cleanup(executor.Cleanup)

		require.NoError(t, executor.Prepare("alice", nil, ""))

		assert.Contains(t, *seenReason, "[no-host-key-check]")
		assert.NotContains(t, app.installEnv, "ANSIBLE_HOST_KEY_CHECKING=False",
			"Galaxy install must not receive ANSIBLE_HOST_KEY_CHECKING=False")

		envMap := map[string]string{}
		for _, e := range executor.preparedEnv {
			if k, v, ok := strings.Cut(e, "="); ok {
				envMap[k] = v
			}
		}
		assert.Equal(t, "False", envMap["ANSIBLE_HOST_KEY_CHECKING"])

		args := executor.preparedArgsMap["default"]
		assert.Contains(t, args, "--ssh-common-args")
		assert.Contains(t, args, "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null")
		for _, a := range args {
			assert.NotContains(t, a, "StrictHostKeyChecking=yes")
		}
	})

	t.Run("variable group cannot disable strict host-key checking when template does not opt in", func(t *testing.T) {
		app := &captureApp{}
		client, err := certbroker.NewClient(certbroker.Config{
			URL:          srv.URL,
			User:         "ansible",
			TokenFile:    tokenFile,
			CACertFile:   caFile,
			PollInterval: 10 * time.Millisecond,
		})
		require.NoError(t, err)

		envJSON := `{"ANSIBLE_HOST_KEY_CHECKING":"False"}`
		executor := &LocalExecutor{
			Task: db.Task{ID: 45, ProjectID: 1, TemplateID: 7},
			Template: db.Template{
				ID:        7,
				ProjectID: 1,
				Name:      "Site",
				App:       db.AppAnsible,
				Playbook:  "bootstrap.yml",
			},
			Environment: db.Environment{
				ID:  1,
				ENV: &envJSON,
			},
			Inventory: db.Inventory{
				ID:        2,
				ProjectID: 1,
				Name:      "fleet",
				Type:      db.InventoryStatic,
				Inventory: "localhost ansible_connection=local\n",
				SSHKeyID:  &noneKeyID,
				SSHKey:    db.AccessKey{ID: noneKeyID, Type: db.AccessKeyNone},
			},
			Repository:       db.Repository{ID: 3, GitURL: repoDir, GitBranch: "main"},
			App:              app,
			KeyInstaller:     pkgssh.KeyInstaller{},
			Logger:           task_logger.NopLogger{},
			RepoLock:         &KeyLock{},
			certBrokerClient: client,
		}
		t.Cleanup(executor.Cleanup)

		require.NoError(t, executor.Prepare("alice", nil, ""))

		assert.NotContains(t, *seenReason, "[no-host-key-check]")
		var lastHostKeyVal string
		for _, e := range executor.preparedEnv {
			if v, ok := strings.CutPrefix(e, "ANSIBLE_HOST_KEY_CHECKING="); ok {
				lastHostKeyVal = v
			}
		}
		assert.Equal(t, "True", lastHostKeyVal)
		assert.Contains(t, executor.preparedArgsMap["default"], "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/ssh/ssh_known_hosts")
	})
}

func TestLocalExecutor_CertBroker_CanceledViaKill(t *testing.T) {
	setupExecutorConfig(t)
	srv, caFile, tokenFile, _, _ := startMockBrokerTLS(t, false, "")

	util.Config.CertBroker = &util.CertBrokerConfig{
		Enabled:   true,
		URL:       srv.URL,
		User:      "ansible",
		TokenFile: tokenFile,
	}

	repoDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "site.yml"), []byte("---\n"), 0o644))

	client, err := certbroker.NewClient(certbroker.Config{
		URL:          srv.URL,
		User:         "ansible",
		TokenFile:    tokenFile,
		CACertFile:   caFile,
		PollInterval: 20 * time.Millisecond,
	})
	require.NoError(t, err)

	var statuses []string
	var mu sync.Mutex
	pendingCh := make(chan struct{}, 1)

	executor := &LocalExecutor{
		Task: db.Task{ID: 43, ProjectID: 1, TemplateID: 5},
		Template: db.Template{
			ID:        5,
			ProjectID: 1,
			Name:      "Site",
			App:       db.AppAnsible,
			Playbook:  "site.yml",
		},
		Inventory: db.Inventory{
			ID:        2,
			ProjectID: 1,
			Type:      db.InventoryStatic,
			Inventory: "localhost ansible_connection=local\n",
		},
		Repository:       db.Repository{ID: 3, GitURL: repoDir},
		App:              &captureApp{},
		Logger:           task_logger.NopLogger{},
		RepoLock:         &KeyLock{},
		certBrokerClient: client,
		OnCertBrokerApproval: func(info *certbroker.ApprovalInfo) {
			if info == nil {
				return
			}
			mu.Lock()
			statuses = append(statuses, info.Status)
			mu.Unlock()
			if info.Status == "pending" {
				select {
				case pendingCh <- struct{}{}:
				default:
				}
			}
		},
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- executor.Run("alice", nil, "")
	}()

	select {
	case <-pendingCh:
	case <-time.After(3 * time.Second):
		require.FailNow(t, "never reached pending cert-broker approval")
	}

	executor.Kill()

	select {
	case err := <-errCh:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		require.FailNow(t, "Run did not abort on Kill while awaiting approval")
	}

	mu.Lock()
	assert.Equal(t, []string{"pending", "canceled"}, statuses)
	mu.Unlock()
}

func TestLocalExecutor_CertBroker_EnforcePolicy(t *testing.T) {
	setupExecutorConfig(t)
	util.Config.CertBroker = &util.CertBrokerConfig{
		Enabled: true,
		Enforce: true,
	}

	sshKeyID := 10
	becomeKeyID := 11
	noneKeyID := 12

	t.Run("blocks non-Ansible app", func(t *testing.T) {
		ex := &LocalExecutor{
			Template: db.Template{App: db.AppBash},
			Logger:   task_logger.NopLogger{},
		}
		err := ex.Prepare("alice", nil, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "non-Ansible")
	})

	t.Run("blocks inventory with static SSH key", func(t *testing.T) {
		ex := &LocalExecutor{
			Template: db.Template{App: db.AppAnsible},
			Inventory: db.Inventory{
				SSHKeyID: &sshKeyID,
				SSHKey:   db.AccessKey{ID: sshKeyID, Type: db.AccessKeySSH},
			},
			Logger: task_logger.NopLogger{},
		}
		err := ex.Prepare("alice", nil, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "static SSH access key")
	})

	t.Run("blocks inventory with become key", func(t *testing.T) {
		ex := &LocalExecutor{
			Template: db.Template{App: db.AppAnsible},
			Inventory: db.Inventory{
				SSHKeyID:    &noneKeyID,
				SSHKey:      db.AccessKey{ID: noneKeyID, Type: db.AccessKeyNone},
				BecomeKeyID: &becomeKeyID,
				BecomeKey:   db.AccessKey{ID: becomeKeyID, Type: db.AccessKeyLoginPassword},
			},
			Logger: task_logger.NopLogger{},
		}
		err := ex.Prepare("alice", nil, "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "become access key")
	})

	t.Run("allows Ansible with AccessKeyNone", func(t *testing.T) {
		ex := &LocalExecutor{
			Template: db.Template{App: db.AppAnsible},
			Inventory: db.Inventory{
				SSHKeyID: &noneKeyID,
				SSHKey:   db.AccessKey{ID: noneKeyID, Type: db.AccessKeyNone},
			},
		}
		require.NoError(t, ex.validateCertBrokerPolicy())
	})
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.test",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.test",
	)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v failed: %s", args, string(out))
	return strings.TrimSpace(string(out))
}

func TestLocalExecutor_CertBroker_CleanCheckoutAndPostApprovalVerify(t *testing.T) {
	setupExecutorConfig(t)

	// Build a local bare repo with one commit on main.
	bareDir := filepath.Join(t.TempDir(), "remote.git")
	require.NoError(t, os.MkdirAll(bareDir, 0o755))
	runTestGit(t, bareDir, "init", "--bare", "--initial-branch=main")

	workDir := filepath.Join(t.TempDir(), "work")
	require.NoError(t, os.MkdirAll(workDir, 0o755))
	runTestGit(t, workDir, "init", "--initial-branch=main")
	require.NoError(t, os.WriteFile(filepath.Join(workDir, "site.yml"), []byte("---\n"), 0o644))
	runTestGit(t, workDir, "add", "site.yml")
	runTestGit(t, workDir, "commit", "-m", "initial")
	commit1 := runTestGit(t, workDir, "rev-parse", "HEAD")
	runTestGit(t, workDir, "remote", "add", "origin", bareDir)
	runTestGit(t, workDir, "push", "origin", "main")

	srv, caFile, tokenFile, seenReason, _ := startMockBrokerTLS(t, true, "")
	util.Config.CertBroker = &util.CertBrokerConfig{
		Enabled:   true,
		Enforce:   true,
		URL:       srv.URL,
		User:      "ansible",
		TokenFile: tokenFile,
	}

	repo := db.Repository{
		ID:        7,
		ProjectID: 1,
		GitURL:    "file://" + bareDir,
		GitBranch: "main",
		SSHKey:    db.AccessKey{Type: db.AccessKeyNone},
	}

	makeExec := func(taskID int, onApproval func(*certbroker.ApprovalInfo)) *LocalExecutor {
		client, err := certbroker.NewClient(certbroker.Config{
			URL:          srv.URL,
			User:         "ansible",
			TokenFile:    tokenFile,
			CACertFile:   caFile,
			PollInterval: 10 * time.Millisecond,
		})
		require.NoError(t, err)
		return &LocalExecutor{
			Task: db.Task{ID: taskID, ProjectID: 1, TemplateID: 9},
			Template: db.Template{
				ID:        9,
				ProjectID: 1,
				Name:      "Deploy",
				App:       db.AppAnsible,
				Playbook:  "site.yml",
			},
			Inventory: db.Inventory{
				ID:        2,
				ProjectID: 1,
				Name:      "fleet",
				Type:      db.InventoryStatic,
				Inventory: "localhost ansible_connection=local\n",
			},
			Repository:           repo,
			App:                  &captureApp{},
			KeyInstaller:         pkgssh.KeyInstaller{},
			Logger:               task_logger.NopLogger{},
			RepoLock:             &KeyLock{},
			certBrokerClient:     client,
			OnCertBrokerApproval: onApproval,
		}
	}

	// First run clones the repo; verify full 40-char SHA, branch, and inventory appear in reason.
	ex1 := makeExec(50, nil)
	require.NoError(t, ex1.Prepare("alice", nil, ""))
	assert.Contains(t, *seenReason, "site.yml main@"+commit1)
	assert.Contains(t, *seenReason, "inv=fleet")
	checkoutDir := repo.GetFullPath(9)
	ex1.Cleanup()

	// Drop a stale untracked file into the cached checkout before the next run.
	staleFile := filepath.Join(checkoutDir, "callback_plugins", "stale.py")
	require.NoError(t, os.MkdirAll(filepath.Dir(staleFile), 0o755))
	require.NoError(t, os.WriteFile(staleFile, []byte("print('stale')\n"), 0o644))

	// Second run must clean the stale untracked file before approval and succeed.
	ex2 := makeExec(51, nil)
	require.NoError(t, ex2.Prepare("alice", nil, ""))
	_, err := os.Stat(staleFile)
	assert.True(t, os.IsNotExist(err), "stale untracked file should be removed by git clean -ffdx")
	ex2.Cleanup()

	// Third run: dirty the working tree during the approval wait -> must abort after approval and tear down agent.
	var injected bool
	ex3 := makeExec(52, func(info *certbroker.ApprovalInfo) {
		if info != nil && info.Status == "pending" && !injected {
			injected = true
			require.NoError(t, os.WriteFile(filepath.Join(checkoutDir, "injected.py"), []byte("x\n"), 0o644))
		}
	})
	err = ex3.Prepare("alice", nil, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "working tree is dirty")
	require.NotNil(t, ex3.sshKeyInstallation.SSHAgent)
	_, statErr := os.Stat(ex3.sshKeyInstallation.SSHAgent.SocketFile)
	assert.True(t, os.IsNotExist(statErr), "agent socket must be removed on post-approval verification failure")
	ex3.Cleanup()

	// Fourth run: advance HEAD during the approval wait -> must abort with HEAD mismatch error.
	var movedHead bool
	ex4 := makeExec(53, func(info *certbroker.ApprovalInfo) {
		if info != nil && info.Status == "pending" && !movedHead {
			movedHead = true
			require.NoError(t, os.WriteFile(filepath.Join(checkoutDir, "extra.txt"), []byte("v2\n"), 0o644))
			runTestGit(t, checkoutDir, "add", "extra.txt")
			runTestGit(t, checkoutDir, "commit", "-m", "tampered")
		}
	})
	err = ex4.Prepare("alice", nil, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "repository HEAD changed during approval")
	require.NotNil(t, ex4.sshKeyInstallation.SSHAgent)
	_, statErr = os.Stat(ex4.sshKeyInstallation.SSHAgent.SocketFile)
	assert.True(t, os.IsNotExist(statErr), "agent socket must be removed on HEAD mismatch")
	ex4.Cleanup()
}
