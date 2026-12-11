package projects

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/semaphoreui/semaphore/api/helpers"
	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/db_lib"
	"github.com/semaphoreui/semaphore/services/tasks"
)

const (
	ansibleOptionsTimeout       = 30 * time.Second
	ansibleOptionsCacheMaxSize  = 128
	ansibleOptionsLocalCacheTTL = 2 * time.Minute
)

type ansibleOptionsCacheEntry struct {
	options   db_lib.AnsiblePlaybookOptions
	expiresAt time.Time // zero means immutable (keyed by git commit SHA)
	createdAt time.Time
}

func (c *RepositoryController) getCachedAnsibleOptions(key string) (db_lib.AnsiblePlaybookOptions, bool) {
	c.ansibleOptionsCacheMu.RLock()
	defer c.ansibleOptionsCacheMu.RUnlock()

	if c.ansibleOptionsCache == nil {
		return db_lib.AnsiblePlaybookOptions{}, false
	}
	entry, ok := c.ansibleOptionsCache[key]
	if !ok {
		return db_lib.AnsiblePlaybookOptions{}, false
	}
	if !entry.expiresAt.IsZero() && time.Now().After(entry.expiresAt) {
		return db_lib.AnsiblePlaybookOptions{}, false
	}
	return entry.options, true
}

func (c *RepositoryController) putCachedAnsibleOptions(key string, opts db_lib.AnsiblePlaybookOptions, ttl time.Duration) {
	c.ansibleOptionsCacheMu.Lock()
	defer c.ansibleOptionsCacheMu.Unlock()

	if c.ansibleOptionsCache == nil {
		c.ansibleOptionsCache = make(map[string]ansibleOptionsCacheEntry)
	}

	if len(c.ansibleOptionsCache) >= ansibleOptionsCacheMaxSize {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range c.ansibleOptionsCache {
			if oldestKey == "" || v.createdAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.createdAt
			}
		}
		if oldestKey != "" {
			delete(c.ansibleOptionsCache, oldestKey)
		}
	}

	now := time.Now()
	var exp time.Time
	if ttl > 0 {
		exp = now.Add(ttl)
	}
	c.ansibleOptionsCache[key] = ansibleOptionsCacheEntry{
		options:   opts,
		expiresAt: exp,
		createdAt: now,
	}
}

// GetRepositoryAnsibleOptions inspects an Ansible playbook (and optional
// inventory) via `ansible-playbook --list-tags --list-hosts` and
// `ansible-inventory --graph` and returns available tags, hosts, and groups
// for UI autocomplete. Results are cached by repository commit SHA and
// inventory content/path.
func (c *RepositoryController) GetRepositoryAnsibleOptions(w http.ResponseWriter, r *http.Request) {
	repo := helpers.GetFromContext(r, "repository").(db.Repository)

	playbook := strings.TrimSpace(r.URL.Query().Get("playbook"))
	if playbook == "" {
		helpers.WriteJSON(w, http.StatusBadRequest, map[string]string{
			"error": "playbook query parameter is required",
		})
		return
	}

	workingDir := strings.TrimSpace(r.URL.Query().Get("working_directory"))
	branch := r.URL.Query().Get("branch")

	rootDir, mainDirName, release, ok := c.prepareBrowseCheckout(w, r, repo, branch)
	if !ok {
		return
	}
	defer release()

	ctx, cancel := context.WithTimeout(r.Context(), ansibleOptionsTimeout)
	defer cancel()

	headSHA := db_lib.ResolveGitHeadSHA(ctx, rootDir)

	invPath, invCacheKey, invCleanup, invOK := c.resolveBrowseInventory(w, r, repo, rootDir, mainDirName, ctx)
	if !invOK {
		return
	}
	defer invCleanup()

	cacheKey := fmt.Sprintf("%d|%s|%s|%s|%s", repo.ID, headSHA, workingDir, filepath.Clean(playbook), invCacheKey)
	if r.URL.Query().Get("refresh") != "true" {
		if cached, found := c.getCachedAnsibleOptions(cacheKey); found {
			helpers.WriteJSON(w, http.StatusOK, cached)
			return
		}
	}

	opts, err := db_lib.ListAnsiblePlaybookOptions(ctx, rootDir, workingDir, playbook, invPath)
	if err != nil {
		helpers.WriteJSON(w, http.StatusUnprocessableEntity, map[string]string{
			"error": err.Error(),
		})
		return
	}

	var ttl time.Duration
	if headSHA == "" {
		ttl = ansibleOptionsLocalCacheTTL
	}
	c.putCachedAnsibleOptions(cacheKey, opts, ttl)

	helpers.WriteJSON(w, http.StatusOK, opts)
}

func (c *RepositoryController) resolveBrowseInventory(
	w http.ResponseWriter,
	r *http.Request,
	mainRepo db.Repository,
	mainRootDir string,
	mainDirName string,
	ctx context.Context,
) (invPath string, cacheKey string, cleanup func(), ok bool) {
	cleanup = func() {}

	rawInvID := strings.TrimSpace(r.URL.Query().Get("inventory_id"))
	if rawInvID == "" {
		return "", "none", cleanup, true
	}

	invID, err := strconv.Atoi(rawInvID)
	if err != nil || invID <= 0 {
		return "", "none", cleanup, true
	}

	inv, err := helpers.Store(r).GetInventory(mainRepo.ProjectID, invID)
	if err != nil {
		// An inventory the user cannot load or that was deleted should not fail
		// the request; fall back to repository default inventory.
		return "", "none", cleanup, true
	}

	switch inv.Type {
	case db.InventoryFile:
		invFile := filepath.Clean(strings.TrimSpace(inv.GetFilename()))
		if invFile == "" || invFile == "." || !filepath.IsLocal(invFile) || strings.HasPrefix(invFile, "-") {
			return "", "none", cleanup, true
		}

		if inv.RepositoryID == nil {
			return filepath.Join(mainRootDir, invFile), fmt.Sprintf("file:%d:%s", inv.ID, invFile), cleanup, true
		}

		invRepo, err := helpers.Store(r).GetRepository(mainRepo.ProjectID, *inv.RepositoryID)
		if err != nil {
			return "", "none", cleanup, true
		}

		// Avoid self-deadlock if the inventory explicitly references the same
		// repository and branch already locked by mainDirName.
		branchHash := sha1.Sum([]byte(invRepo.GitBranch))
		candidateDirName := fmt.Sprintf("repository_%d_browse_%x", invRepo.ID, branchHash[:4])
		if mainDirName != "" && invRepo.GetType() != db.RepositoryLocal && invRepo.GetType() != db.RepositoryFile && candidateDirName == mainDirName {
			return filepath.Join(mainRootDir, invFile), fmt.Sprintf("file:%d:%s", inv.ID, invFile), cleanup, true
		}

		invRoot, _, invRelease, invOK := c.prepareBrowseCheckout(w, r, invRepo, "")
		if !invOK {
			return "", "", nil, false
		}
		invSHA := db_lib.ResolveGitHeadSHA(ctx, invRoot)
		return filepath.Join(invRoot, invFile), fmt.Sprintf("file:%d:%s:%s", inv.ID, invSHA, invFile), invRelease, true

	case db.InventoryStatic, db.InventoryStaticYaml:
		return writeTempInventory(inv.ID, inv.Inventory, inv.Type == db.InventoryStaticYaml)

	case db.InventoryManaged:
		content, err := helpers.Store(r).GetInventoryContent(inv.ProjectID, inv.ID)
		if err != nil {
			return "", "none", cleanup, true
		}
		hosts := slices.DeleteFunc(content.Hosts, func(host db.InventoryHost) bool { return !host.Enabled })
		sourceVars := make([]string, 0, len(content.Sources))
		for _, source := range content.Sources {
			sourceVars = append(sourceVars, source.Variables)
		}
		rendered, err := tasks.BuildManagedInventory(inv.VariablesText(), sourceVars, hosts, content.Groups, content.Members)
		if err != nil {
			return "", "none", cleanup, true
		}
		return writeTempInventory(inv.ID, rendered, true)

	default:
		return "", "none", cleanup, true
	}
}

func writeTempInventory(invID int, body string, isYAML bool) (string, string, func(), bool) {
	tmpDir, err := os.MkdirTemp("", "semaphore-browse-inv-*")
	if err != nil {
		return "", "none", func() {}, true
	}
	name := "inventory"
	if isYAML {
		name = "inventory.yml"
	}
	fullPath := filepath.Join(tmpDir, name)
	if err := os.WriteFile(fullPath, []byte(body), 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", "none", func() {}, true
	}
	sum := sha256.Sum256([]byte(body))
	cacheKey := fmt.Sprintf("static:%d:%s", invID, hex.EncodeToString(sum[:8]))
	return fullPath, cacheKey, func() { _ = os.RemoveAll(tmpDir) }, true
}
