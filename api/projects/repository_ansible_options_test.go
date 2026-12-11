package projects

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/semaphoreui/semaphore/api/helpers"
	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/db_lib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepositoryController_AnsibleOptionsCache(t *testing.T) {
	c := &RepositoryController{}

	_, ok := c.getCachedAnsibleOptions("missing")
	assert.False(t, ok)

	want := db_lib.AnsiblePlaybookOptions{
		Tags:   []string{"sshd", "wifi"},
		Hosts:  []string{"server1.lan"},
		Groups: []string{"proxmox"},
	}

	c.putCachedAnsibleOptions("k1", want, 0)
	got, ok := c.getCachedAnsibleOptions("k1")
	assert.True(t, ok)
	assert.Equal(t, want, got)

	// Expired entries are not returned.
	c.putCachedAnsibleOptions("expiring", want, time.Nanosecond)
	time.Sleep(2 * time.Millisecond)
	_, ok = c.getCachedAnsibleOptions("expiring")
	assert.False(t, ok)
}

func TestRepositoryController_AnsibleOptionsCache_Bounded(t *testing.T) {
	c := &RepositoryController{}
	for i := 0; i < ansibleOptionsCacheMaxSize+10; i++ {
		c.putCachedAnsibleOptions(fmt.Sprintf("k-%d", i), db_lib.AnsiblePlaybookOptions{}, 0)
	}
	assert.LessOrEqual(t, len(c.ansibleOptionsCache), ansibleOptionsCacheMaxSize)
}

func TestGetRepositoryAnsibleOptions_HTTP(t *testing.T) {
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		t.Skip("ansible-playbook not installed on PATH")
	}

	f := newMembershipFixture(t)
	key, err := f.store.CreateAccessKey(db.AccessKey{
		Name:      "None",
		Type:      db.AccessKeyNone,
		ProjectID: &f.project.ID,
	})
	require.NoError(t, err)

	repoDir := t.TempDir()
	playbook := `---
- name: Core
  hosts: servers
  tags: [core]
  tasks:
    - name: Configure sshd
      ansible.builtin.debug:
        msg: ok
      tags: [sshd]
`
	require.NoError(t, os.WriteFile(filepath.Join(repoDir, "site.yml"), []byte(playbook), 0o644))

	repo, err := f.store.CreateRepository(db.Repository{
		Name:      "local-ansible",
		ProjectID: f.project.ID,
		GitURL:    repoDir,
		GitBranch: "main",
		SSHKeyID:  key.ID,
	})
	require.NoError(t, err)

	inv, err := f.store.CreateInventory(db.Inventory{
		Name:      "static-inv",
		ProjectID: f.project.ID,
		Type:      db.InventoryStatic,
		Inventory: "[servers]\nserver1.lan\nserver2.lan\n",
	})
	require.NoError(t, err)

	ctrl := NewRepositoryController(nil, nil)
	router := mux.NewRouter()
	sub := router.PathPrefix("/api/project/{project_id}/repositories").Subrouter()
	sub.Use(ProjectMiddleware, GetMustCanMiddleware(db.CanManageProjectResources), RepositoryMiddleware)
	sub.HandleFunc("/{repository_id}/ansible_options", ctrl.GetRepositoryAnsibleOptions).Methods(http.MethodGet)

	call := func(q url.Values) *httptest.ResponseRecorder {
		u := fmt.Sprintf("/api/project/%d/repositories/%d/ansible_options", f.project.ID, repo.ID)
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		req := httptest.NewRequest(http.MethodGet, u, nil)
		req = helpers.SetContextValue(req, "store", f.store)
		req = helpers.SetContextValue(req, "user", &f.member)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// Missing playbook query parameter -> 400.
	w := call(nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Path traversal -> 422.
	w = call(url.Values{"playbook": {"../etc/passwd"}})
	assert.Equal(t, http.StatusUnprocessableEntity, w.Code)

	// Valid playbook + static inventory -> 200 with tags, hosts, and groups.
	w = call(url.Values{
		"playbook":     {"site.yml"},
		"inventory_id": {fmt.Sprintf("%d", inv.ID)},
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var got db_lib.AnsiblePlaybookOptions
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, []string{"core", "sshd"}, got.Tags)
	assert.Equal(t, []string{"server1.lan", "server2.lan"}, got.Hosts)
	assert.Equal(t, []string{"servers"}, got.Groups)

	// Second call hits cache even if the file is removed from disk.
	require.NoError(t, os.Remove(filepath.Join(repoDir, "site.yml")))
	w2 := call(url.Values{
		"playbook":     {"site.yml"},
		"inventory_id": {fmt.Sprintf("%d", inv.ID)},
	})
	require.Equal(t, http.StatusOK, w2.Code, w2.Body.String())
	var gotCached db_lib.AnsiblePlaybookOptions
	require.NoError(t, json.Unmarshal(w2.Body.Bytes(), &gotCached))
	assert.Equal(t, got, gotCached)
}
