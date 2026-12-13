package tasks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/pkg/certbroker"
	"github.com/semaphoreui/semaphore/pkg/random"
	"github.com/semaphoreui/semaphore/pkg/ssh"
	"github.com/semaphoreui/semaphore/util"
	log "github.com/sirupsen/logrus"
)

const vaultEnvHelperScript = "#!/bin/sh\nprintf '%s\\n' \"$SEMAPHORE_VAULT_PASSWORD\"\n"

func (t *LocalExecutor) shouldUseCertBroker() bool {
	if !util.Config.CertBrokerEnabled() {
		return false
	}
	if t.Template.App != db.AppAnsible {
		return false
	}
	return t.Inventory.SSHKeyID == nil || t.Inventory.SSHKey.Type == db.AccessKeyNone
}

// validateCertBrokerPolicy rejects tasks that would bypass cert-broker when
// cert_broker.enforce is enabled.
func (t *LocalExecutor) validateCertBrokerPolicy() error {
	if !util.Config.CertBrokerEnforced() {
		return nil
	}
	if t.Template.App != db.AppAnsible {
		return fmt.Errorf("cert-broker enforcement blocks non-Ansible app %q", t.Template.App)
	}
	if t.Inventory.SSHKeyID != nil && t.Inventory.SSHKey.Type != db.AccessKeyNone {
		return errors.New("cert-broker enforcement blocks inventories with a static SSH access key")
	}
	if t.Inventory.BecomeKeyID != nil && t.Inventory.BecomeKey.Type != db.AccessKeyNone {
		return errors.New("cert-broker enforcement blocks inventories with a stored become access key")
	}
	return nil
}

// prepareCleanCertBrokerCheckout resets and cleans the git working tree inside
// the repo lock and pins the exact checked-out HEAD SHA for approval and
// post-approval verification.
func (t *LocalExecutor) prepareCleanCertBrokerCheckout() error {
	if t.Repository.GetType() == db.RepositoryLocal {
		return nil
	}
	dir := t.Repository.GetFullPath(t.Template.ID)
	if _, err := runGitInDir(dir, "reset", "--hard", "HEAD"); err != nil {
		return fmt.Errorf("resetting repository before approval: %w", err)
	}
	if _, err := runGitInDir(dir, "clean", "-ffdx"); err != nil {
		return fmt.Errorf("cleaning untracked repository files before approval: %w", err)
	}
	head, err := runGitInDir(dir, "rev-parse", "HEAD")
	if err != nil {
		return fmt.Errorf("resolving repository HEAD: %w", err)
	}
	if head == "" {
		return errors.New("repository HEAD is empty")
	}
	t.certBrokerCheckoutDir = dir
	t.certBrokerApprovedCommit = head
	return nil
}

// verifyCertBrokerCheckout ensures the git checkout is still clean and on the
// exact commit that was prepared and approved.
func (t *LocalExecutor) verifyCertBrokerCheckout() error {
	if t.certBrokerCheckoutDir == "" || t.certBrokerApprovedCommit == "" {
		return nil
	}
	head, err := runGitInDir(t.certBrokerCheckoutDir, "rev-parse", "HEAD")
	if err != nil {
		return fmt.Errorf("verifying repository HEAD: %w", err)
	}
	if head != t.certBrokerApprovedCommit {
		return fmt.Errorf(
			"repository HEAD changed during approval (approved %s, now %s)",
			t.certBrokerApprovedCommit,
			head,
		)
	}
	status, err := runGitInDir(
		t.certBrokerCheckoutDir,
		"status",
		"--porcelain",
		"--untracked-files=all",
		"--ignored",
	)
	if err != nil {
		return fmt.Errorf("verifying clean repository working tree: %w", err)
	}
	if status != "" {
		return errors.New("repository working tree is dirty before playbook execution")
	}
	return nil
}

func runGitInDir(dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	trimmed := strings.TrimRight(string(out), "\r\n")
	if err != nil {
		if trimmed != "" {
			return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, trimmed)
		}
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return trimmed, nil
}

// installCertBrokerSSHKey requests a per-task ephemeral SSH certificate (and
// optional RAM-only Ansible Vault passphrase) from cert-broker, starts an
// in-process SSH agent serving that certificate, and returns the optional vault
// passphrase so Prepare can inject it into ansible-playbook's environment.
func (t *LocalExecutor) installCertBrokerSSHKey() (string, error) {
	client := t.certBrokerClient
	if client == nil {
		var err error
		client, err = certbroker.NewClient(certbroker.Config{
			URL:          util.Config.CertBroker.URL,
			User:         util.Config.CertBrokerUser(),
			TokenFile:    util.Config.CertBroker.TokenFile,
			CACertFile:   util.Config.CertBroker.CACertFile,
			PollInterval: util.Config.CertBrokerPollInterval(),
		})
		if err != nil {
			return "", fmt.Errorf("configuring cert-broker client: %w", err)
		}
	}

	reason := t.formatCertBrokerReason()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.mu.Lock()
	stopCh := t.stopCh
	terminated := t.terminationRequested
	t.mu.Unlock()

	if terminated {
		return "", context.Canceled
	}
	if stopCh != nil {
		go func() {
			select {
			case <-stopCh:
				cancel()
			case <-ctx.Done():
			}
		}()
	}

	var lastApproval *certbroker.ApprovalInfo
	emitApproval := func(info *certbroker.ApprovalInfo) {
		if t.OnCertBrokerApproval != nil {
			t.OnCertBrokerApproval(info)
		}
	}

	cert, err := client.RequestCertificate(ctx, reason, true, func(info certbroker.ApprovalInfo) {
		infoCopy := info
		lastApproval = &infoCopy
		t.Log(fmt.Sprintf("SSH certificate approval required (key %s): %s", info.KeyFingerprint, info.ApprovalURL))
		emitApproval(&infoCopy)
	})
	if err != nil {
		if lastApproval != nil {
			terminal := *lastApproval
			var denied *certbroker.DeniedError
			switch {
			case errors.As(err, &denied):
				terminal.Status = "denied"
			case errors.Is(err, certbroker.ErrExpired):
				terminal.Status = "expired"
			case errors.Is(err, context.Canceled) || t.IsKilled():
				terminal.Status = "canceled"
			default:
				terminal.Status = "error"
			}
			emitApproval(&terminal)
		}
		return "", err
	}

	if lastApproval != nil {
		terminal := *lastApproval
		terminal.Status = "approved"
		emitApproval(&terminal)
	}

	vaultPassword := cert.VaultPassword
	cert.VaultPassword = ""

	ag, err := ssh.StartSSHAgentWithCert(
		t.Template.ProjectID,
		t.Task.ID,
		cert.PrivateKey,
		cert.Certificate,
		cert.KeyID,
		t.Logger,
	)
	if err != nil {
		cert.Zero()
		return "", fmt.Errorf("starting ephemeral ssh-agent: %w", err)
	}

	t.sshKeyInstallation = ssh.AccessKeyInstallation{
		SSHAgent: ag,
		Login:    util.Config.CertBrokerUser(),
	}
	t.usedCertBroker = true

	t.Log(fmt.Sprintf(
		"SSH certificate approved (key_id=%s, principals=%s, valid_until=%s)",
		cert.KeyID,
		strings.Join(cert.Principals, ","),
		cert.ValidUntil.UTC().Format(time.RFC3339),
	))

	return vaultPassword, nil
}

func (t *LocalExecutor) formatCertBrokerReason() string {
	playbook := t.Task.Playbook
	if playbook == "" {
		playbook = t.Template.Playbook
	}

	sha := strings.TrimSpace(t.certBrokerApprovedCommit)
	if sha == "" && t.Task.CommitHash != nil {
		sha = strings.TrimSpace(*t.Task.CommitHash)
	}
	branch := strings.TrimSpace(t.Repository.GitBranch)

	var parts []string
	header := fmt.Sprintf("task #%d", t.Task.ID)
	if t.Template.Name != "" {
		header += ": " + t.Template.Name
	}
	parts = append(parts, header)

	if playbook != "" {
		target := playbook
		switch {
		case branch != "" && sha != "":
			target += " " + branch + "@" + sha
		case sha != "":
			target += " @ " + sha
		case branch != "":
			target += " " + branch
		}
		parts = append(parts, "("+target+")")
	}

	if invName := strings.TrimSpace(t.Inventory.Name); invName != "" {
		parts = append(parts, "inv="+invName)
	}

	var tplParams db.AnsibleTemplateParams
	_ = t.Template.FillParams(&tplParams)

	var taskParams db.AnsibleTaskParams
	_ = t.Task.ExtractParams(&taskParams)

	if !tplParams.HideDryRun && taskParams.DryRun {
		parts = append(parts, "[check]")
	}

	if tplParams.SkipHostKeyChecking {
		parts = append(parts, "[no-host-key-check]")
	}

	tags := tplParams.Tags
	if tplParams.AllowOverrideTags && taskParams.Tags != nil {
		tags = taskParams.Tags
	}
	if len(tags) > 0 {
		parts = append(parts, "tags="+strings.Join(tags, ","))
	}

	limit := tplParams.Limit
	if tplParams.AllowOverrideLimit && taskParams.Limit != nil {
		limit = taskParams.Limit
	}
	if len(limit) > 0 {
		parts = append(parts, "limit="+strings.Join(limit, ","))
	}

	if t.Task.Message != "" {
		parts = append(parts, "msg="+t.Task.Message)
	}

	return certbroker.SanitizeReason(strings.Join(parts, " "))
}

func (t *LocalExecutor) skipHostKeyChecking() bool {
	if t.Template.App != db.AppAnsible {
		return false
	}
	var tplParams db.AnsibleTemplateParams
	_ = t.Template.FillParams(&tplParams)
	return tplParams.SkipHostKeyChecking
}

// ansibleHostKeyCheckingArgs builds OpenSSH -o options matching util.Config.Ssh
// so Ansible's ssh honors strict_host_key_checking and known_hosts_file instead
// of falling back to interactive StrictHostKeyChecking=ask on /dev/tty.
// When the Ansible template enables SkipHostKeyChecking, inventory SSH accepts
// unverified host keys non-interactively while git clones keep the global policy.
func (t *LocalExecutor) ansibleHostKeyCheckingArgs() string {
	if t.skipHostKeyChecking() {
		return "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
	}
	if util.Config == nil || util.Config.Ssh == nil {
		return ""
	}
	var opts []string
	switch util.Config.Ssh.StrictHostKeyChecking {
	case util.SshStrictHostKeyCheckingYes:
		opts = append(opts, "-o StrictHostKeyChecking=yes")
	case util.SshStrictHostKeyCheckingAcceptNew:
		opts = append(opts, "-o StrictHostKeyChecking=accept-new")
	default:
		return ""
	}
	if kh := strings.TrimSpace(util.Config.Ssh.KnownHostsFile); kh != "" {
		opts = append(opts, fmt.Sprintf("-o UserKnownHostsFile=%s", kh))
	}
	return strings.Join(opts, " ")
}

// initSSHControlPathDir creates a short per-task 0700 directory for Ansible's
// SSH ControlMaster sockets (and optional vault env helper script) so sessions
// cannot be reused across tasks after an ephemeral certificate is destroyed.
func (t *LocalExecutor) initSSHControlPathDir() (string, error) {
	base := util.Config.TmpPath
	if base == "" {
		base = os.TempDir()
	}
	name := fmt.Sprintf("cp-%d-%s", t.Task.ID, random.String(6))
	dir := filepath.Join(base, name)
	// Leave room for OpenSSH's hashed ControlPath socket filename within sun_path (~104 bytes).
	if len(dir) > 60 {
		dir = filepath.Join(os.TempDir(), name)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	t.sshControlPathDir = dir
	return dir, nil
}

// writeVaultEnvHelper writes a 0700 executable script that prints
// SEMAPHORE_VAULT_PASSWORD from the child process environment. The passphrase
// itself never touches disk, and ANSIBLE_VAULT_PASSWORD_FILE overrides any
// vault_password_file configured in ansible.cfg.
func writeVaultEnvHelper(dir string) (string, error) {
	scriptPath := filepath.Join(dir, "vault-pass.sh")
	if err := os.WriteFile(scriptPath, []byte(vaultEnvHelperScript), 0o700); err != nil {
		return "", err
	}
	return scriptPath, nil
}

func (t *LocalExecutor) cleanupSSHControlPathDir() {
	if t.sshControlPathDir == "" {
		return
	}
	dir := t.sshControlPathDir
	t.sshControlPathDir = ""

	entries, err := os.ReadDir(dir)
	if err == nil {
		for _, entry := range entries {
			sockPath := filepath.Join(dir, entry.Name())
			info, statErr := entry.Info()
			if statErr != nil || info.Mode()&os.ModeSocket == 0 {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			cmd := exec.CommandContext(ctx, "ssh", "-S", sockPath, "-O", "exit", "_") //nolint:gosec
			_ = cmd.Run()
			cancel()
		}
	}

	if err := os.RemoveAll(dir); err != nil && !os.IsNotExist(err) {
		log.WithError(err).WithField("task_id", t.Task.ID).Warn("failed to remove per-task SSH control path directory")
	}
}
