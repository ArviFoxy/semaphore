package db_lib

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAnsiblePlaybookListOutput(t *testing.T) {
	sample := `
[WARNING]: Could not match supplied host pattern, ignoring: offline

playbook: site.yml

  play #1 (localhost:all): Guard check	TAGS: [always]
    pattern: ['localhost:all']
    hosts (2):
      localhost
      server1.lan
    TASK TAGS: [always]

  play #2 (tv_streamer:!offline): Configure TV Streamer	TAGS: [tv_streamer,media]
    pattern: ['tv_streamer:!offline']
    hosts (1):
      streambox.lan
    TASK TAGS: [autologin, moonlight, tv_streamer]

  play #3 (empty_group): Nothing matched	TAGS: [unused]
    pattern: ['empty_group']
    hosts (0):
    TASK TAGS: []

  play #4 (proxmox): Proxmox host	TAGS: [pve_firewall]
    pattern: ['proxmox']
    hosts (2):
      server1.lan
      step-ca.lan
    TASK TAGS: [cert_broker, pve_firewall]
`

	tags, hosts := ParseAnsiblePlaybookListOutput(sample)

	assert.Equal(t, []string{
		"always",
		"autologin",
		"cert_broker",
		"media",
		"moonlight",
		"pve_firewall",
		"tv_streamer",
		"unused",
	}, tags)

	assert.Equal(t, []string{
		"localhost",
		"server1.lan",
		"step-ca.lan",
		"streambox.lan",
	}, hosts)
}

func TestParseAnsibleInventoryGraph(t *testing.T) {
	sample := `
[WARNING]: Some warning line
@all:
  |--@ungrouped:
  |--@proxmox:
  |  |--server1.lan
  |--@proxmox_lxc:
  |  |--step-ca.lan
  |  |--ansible.lan
  |--@audio_client:
  |  |--left-corner-speaker.lan
  |  |--streambox.lan
`

	groups, hosts := ParseAnsibleInventoryGraph(sample)

	assert.Equal(t, []string{"audio_client", "proxmox", "proxmox_lxc"}, groups)
	assert.Equal(t, []string{
		"ansible.lan",
		"left-corner-speaker.lan",
		"server1.lan",
		"step-ca.lan",
		"streambox.lan",
	}, hosts)
}

func TestListAnsiblePlaybookOptions_RejectsUnsafePaths(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "site.yml"), []byte("---\n"), 0o644))

	ctx := context.Background()

	_, err := ListAnsiblePlaybookOptions(ctx, dir, "", "../escape.yml", "")
	assert.Error(t, err)

	_, err = ListAnsiblePlaybookOptions(ctx, dir, "", "--extra-vars=foo", "")
	assert.Error(t, err)

	_, err = ListAnsiblePlaybookOptions(ctx, dir, "../outside", "site.yml", "")
	assert.Error(t, err)

	_, err = ListAnsiblePlaybookOptions(ctx, dir, "", "site.yml", "--evil-flag")
	assert.Error(t, err)

	_, err = ListAnsiblePlaybookOptions(ctx, dir, "", "missing.yml", "")
	assert.Error(t, err)
}

func TestListAnsiblePlaybookOptions_WithRealAnsiblePlaybook(t *testing.T) {
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		t.Skip("ansible-playbook not installed on PATH")
	}

	dir := t.TempDir()
	// Include an ansible.cfg pointing at a missing vault password file to verify
	// our dummy ANSIBLE_VAULT_PASSWORD_FILE override prevents failures.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ansible.cfg"), []byte("[defaults]\nvault_password_file = /nonexistent/vault_pass\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hosts.ini"), []byte("[web]\nweb1.lan\nweb2.lan\n\n[db]\ndb1.lan\n"), 0o644))
	playbook := `---
- name: Web play
  hosts: web
  tags: [web, deploy]
  tasks:
    - name: Install nginx
      ansible.builtin.debug:
        msg: hi
      tags: [nginx]

- name: DB play
  hosts: db
  tags: [db]
  tasks:
    - name: Migrate
      ansible.builtin.debug:
        msg: hi
      tags: [migrate]
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "site.yml"), []byte(playbook), 0o644))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	opts, err := ListAnsiblePlaybookOptions(ctx, dir, "", "site.yml", filepath.Join(dir, "hosts.ini"))
	require.NoError(t, err)

	assert.Equal(t, []string{"db", "deploy", "migrate", "nginx", "web"}, opts.Tags)
	assert.Equal(t, []string{"db1.lan", "web1.lan", "web2.lan"}, opts.Hosts)
	assert.Equal(t, []string{"db", "web"}, opts.Groups)
}
