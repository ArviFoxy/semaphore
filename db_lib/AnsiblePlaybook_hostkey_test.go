package db_lib

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/pkg/task_logger"
	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnsiblePlaybookMakeCmd_HostKeyChecking(t *testing.T) {
	tests := []struct {
		name     string
		mode     util.SshStrictHostKeyChecking
		expected string
	}{
		{name: "strict yes enables checking", mode: util.SshStrictHostKeyCheckingYes, expected: "ANSIBLE_HOST_KEY_CHECKING=True"},
		{name: "accept-new enables checking", mode: util.SshStrictHostKeyCheckingAcceptNew, expected: "ANSIBLE_HOST_KEY_CHECKING=True"},
		{name: "strict no keeps disabled", mode: util.SshStrictHostKeyCheckingNo, expected: "ANSIBLE_HOST_KEY_CHECKING=False"},
		{name: "empty defaults to disabled", mode: "", expected: "ANSIBLE_HOST_KEY_CHECKING=False"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prev := util.Config
			util.Config = &util.ConfigType{
				TmpPath: t.TempDir(),
				Ssh: &util.SshConfig{
					StrictHostKeyChecking: tt.mode,
				},
			}
			t.Cleanup(func() { util.Config = prev })

			pb := AnsiblePlaybook{
				Repository: db.Repository{GitURL: t.TempDir()},
				Logger:     task_logger.NopLogger{},
			}
			cmd, err := pb.makeCmd("ansible-playbook", []string{"site.yml"}, nil)
			require.NoError(t, err)
			assert.Contains(t, cmd.Env, tt.expected)
		})
	}
}

func TestAnsiblePlaybookMakeCmd_HostKeyCheckingOverride(t *testing.T) {
	prev := util.Config
	util.Config = &util.ConfigType{
		TmpPath: t.TempDir(),
		Ssh: &util.SshConfig{
			StrictHostKeyChecking: util.SshStrictHostKeyCheckingYes,
		},
	}
	t.Cleanup(func() { util.Config = prev })

	pb := AnsiblePlaybook{
		Repository: db.Repository{GitURL: t.TempDir()},
		Logger:     task_logger.NopLogger{},
	}
	cmd, err := pb.makeCmd("ansible-playbook", []string{"bootstrap.yml"}, []string{"ANSIBLE_HOST_KEY_CHECKING=False"})
	require.NoError(t, err)

	env := cmd.Environ()
	assert.Contains(t, env, "ANSIBLE_HOST_KEY_CHECKING=False")
	assert.NotContains(t, env, "ANSIBLE_HOST_KEY_CHECKING=True")
}

func TestAnsiblePlaybookRunPlaybook_VaultEnvHelperOverridesConfig(t *testing.T) {
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		t.Skip("ansible-playbook not installed")
	}
	if _, err := exec.LookPath("ansible-vault"); err != nil {
		t.Skip("ansible-vault not installed")
	}

	prev := util.Config
	tmpDir := t.TempDir()
	util.Config = &util.ConfigType{
		TmpPath:     tmpDir,
		HomeDirMode: util.HomeDirModeProjectHome,
		Ssh:         &util.SshConfig{StrictHostKeyChecking: util.SshStrictHostKeyCheckingYes},
	}
	t.Cleanup(func() { util.Config = prev })

	repoDir := t.TempDir()
	const vaultPass = "ephemeral-e2e-vault-pass-987"

	helperPath := filepath.Join(t.TempDir(), "vault-pass.sh")
	require.NoError(t, os.WriteFile(helperPath, []byte("#!/bin/sh\nprintf '%s\\n' \"$SEMAPHORE_VAULT_PASSWORD\"\n"), 0o700))

	// Encrypt using the exact same env helper script so both ansible-vault and ansible-playbook are tested.
	encCmd := exec.Command("ansible-vault", "encrypt_string", "--vault-password-file", helperPath, "decrypted-ok", "--name", "secret_msg")
	encCmd.Env = append(os.Environ(), "SEMAPHORE_VAULT_PASSWORD="+vaultPass)
	encOut, err := encCmd.Output()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "vars.yml"), encOut, 0o644))

	// Simulate an ansible.cfg pointing to a nonexistent vault_password_file.
	ansibleCfg := "[defaults]\nvault_password_file = /nonexistent/vault_pass\nhost_key_checking = False\n"
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "ansible.cfg"), []byte(ansibleCfg), 0o644))

	outFile := filepath.Join(t.TempDir(), "result.txt")
	playbookYML := "- hosts: localhost\n" +
		"  gather_facts: false\n" +
		"  vars_files: [vars.yml]\n" +
		"  tasks:\n" +
		"    - copy:\n" +
		"        content: \"{{ secret_msg }}\"\n" +
		"        dest: \"" + outFile + "\"\n"
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "play.yml"), []byte(playbookYML), 0o644))

	var logs strings.Builder
	logger := &captureLogger{buf: &logs}
	pb := AnsiblePlaybook{
		Repository: db.Repository{GitURL: repoDir},
		Logger:     logger,
	}

	stopCh := make(chan struct{})
	err = pb.RunPlaybook(
		[]string{"-i", "localhost,", "-c", "local", "play.yml"},
		[]string{
			"ANSIBLE_VAULT_PASSWORD_FILE=" + helperPath,
			"SEMAPHORE_VAULT_PASSWORD=" + vaultPass,
		},
		nil,
		stopCh,
	)
	require.NoError(t, err, "playbook logs:\n%s", logs.String())

	gotBytes, err := os.ReadFile(outFile)
	require.NoError(t, err)
	assert.Equal(t, "decrypted-ok", string(gotBytes))
	assert.NotContains(t, logs.String(), vaultPass, "vault passphrase must never appear in task logs")
	assert.NotContains(t, logs.String(), "/nonexistent/vault_pass", "ANSIBLE_VAULT_PASSWORD_FILE must override ansible.cfg cleanly")
}

type captureLogger struct {
	task_logger.NopLogger
	buf *strings.Builder
}

func (l *captureLogger) Log(msg string) {
	l.buf.WriteString(msg)
	l.buf.WriteByte('\n')
}

func (l *captureLogger) Logf(format string, a ...any) {
	l.buf.WriteString(format)
	l.buf.WriteByte('\n')
}

func (l *captureLogger) LogCmd(cmd *exec.Cmd) func() {
	cmd.Stdout = l.buf
	cmd.Stderr = l.buf
	return func() {}
}
