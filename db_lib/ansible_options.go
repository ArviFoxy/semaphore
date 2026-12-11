package db_lib

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/semaphoreui/semaphore/util"
)

// AnsiblePlaybookOptions holds the tags, hosts, and inventory groups inferred
// for an Ansible playbook via ansible-playbook (--list-tags --list-hosts) and
// ansible-inventory (--graph).
type AnsiblePlaybookOptions struct {
	Tags   []string `json:"tags"`
	Hosts  []string `json:"hosts"`
	Groups []string `json:"groups"`
}

var (
	rePlaybookTagsHeader = regexp.MustCompile(`\bTAGS:\s*\[([^\]]*)\]`)
	reTaskTagsLine       = regexp.MustCompile(`^TASK TAGS:\s*\[([^\]]*)\]`)
	reHostsHeaderLine    = regexp.MustCompile(`^hosts\s*\(\d+\):$`)
)

// ListAnsiblePlaybookOptions invokes `ansible-playbook --list-tags --list-hosts`
// (and, best-effort in parallel, `ansible-inventory --graph` for group names)
// inside rootDir (or rootDir/workingDir when set) and returns sorted,
// deduplicated tags, hosts, and inventory groups.
//
// A dummy vault password file is supplied via ANSIBLE_VAULT_PASSWORD_FILE so
// repositories whose ansible.cfg references an absent vault_password_file still
// parse cleanly without requiring vault secrets at rest.
func ListAnsiblePlaybookOptions(
	ctx context.Context,
	rootDir string,
	workingDir string,
	playbook string,
	inventoryPath string,
) (AnsiblePlaybookOptions, error) {
	cmdDir, err := resolveSafeSubdir(rootDir, workingDir)
	if err != nil {
		return AnsiblePlaybookOptions{}, err
	}

	cleanPlaybook := filepath.Clean(strings.TrimSpace(playbook))
	if cleanPlaybook == "" || cleanPlaybook == "." || !filepath.IsLocal(cleanPlaybook) || strings.HasPrefix(cleanPlaybook, "-") {
		return AnsiblePlaybookOptions{}, fmt.Errorf("invalid playbook path %q", playbook)
	}

	fullPlaybook := filepath.Join(cmdDir, cleanPlaybook)
	info, err := os.Stat(fullPlaybook)
	if err != nil || info.IsDir() {
		return AnsiblePlaybookOptions{}, fmt.Errorf("playbook %q not found", cleanPlaybook)
	}

	if inventoryPath != "" {
		if strings.HasPrefix(inventoryPath, "-") {
			return AnsiblePlaybookOptions{}, fmt.Errorf("invalid inventory path %q", inventoryPath)
		}
		if absInv, absErr := filepath.Abs(inventoryPath); absErr == nil {
			inventoryPath = absInv
		}
	}

	tmpDir, err := os.MkdirTemp("", "semaphore-ansible-opts-*")
	if err != nil {
		return AnsiblePlaybookOptions{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir) //nolint:errcheck

	localTmp := filepath.Join(tmpDir, "tmp")
	if err := os.MkdirAll(localTmp, 0o700); err != nil {
		return AnsiblePlaybookOptions{}, fmt.Errorf("create ansible local temp dir: %w", err)
	}

	vaultPassFile := filepath.Join(tmpDir, "vault-pass")
	if err := os.WriteFile(vaultPassFile, []byte("dummy\n"), 0o600); err != nil {
		return AnsiblePlaybookOptions{}, fmt.Errorf("write dummy vault file: %w", err)
	}

	env := buildAnsibleInspectEnv(tmpDir, localTmp, vaultPassFile)

	pbArgs := make([]string, 0, 6)
	if inventoryPath != "" {
		pbArgs = append(pbArgs, "-i", inventoryPath)
	}
	pbArgs = append(pbArgs, "--list-tags", "--list-hosts", "--", cleanPlaybook)

	invArgs := make([]string, 0, 3)
	if inventoryPath != "" {
		invArgs = append(invArgs, "-i", inventoryPath)
	}
	invArgs = append(invArgs, "--graph")

	var (
		wg        sync.WaitGroup
		pbStdout  string
		pbErr     error
		invStdout string
		invErr    error
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		pbStdout, pbErr = runInspectCmd(ctx, cmdDir, env, "ansible-playbook", pbArgs)
	}()
	go func() {
		defer wg.Done()
		invStdout, invErr = runInspectCmd(ctx, cmdDir, env, "ansible-inventory", invArgs)
	}()
	wg.Wait()

	if pbErr != nil {
		return AnsiblePlaybookOptions{}, pbErr
	}

	tags, pbHosts := ParseAnsiblePlaybookListOutput(pbStdout)
	hostSet := make(map[string]struct{}, len(pbHosts))
	for _, h := range pbHosts {
		hostSet[h] = struct{}{}
	}

	var groups []string
	if invErr == nil {
		invGroups, invHosts := ParseAnsibleInventoryGraph(invStdout)
		groups = invGroups
		for _, h := range invHosts {
			hostSet[h] = struct{}{}
		}
	}

	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)

	if tags == nil {
		tags = []string{}
	}
	if groups == nil {
		groups = []string{}
	}

	return AnsiblePlaybookOptions{
		Tags:   tags,
		Hosts:  hosts,
		Groups: groups,
	}, nil
}

func resolveSafeSubdir(rootDir, subdir string) (string, error) {
	trimmed := strings.TrimSpace(subdir)
	if trimmed == "" || trimmed == "." {
		return rootDir, nil
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsLocal(clean) {
		return "", fmt.Errorf("working directory %q escapes repository root", subdir)
	}
	joined := filepath.Join(rootDir, clean)
	rel, err := filepath.Rel(rootDir, joined)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("working directory %q escapes repository root", subdir)
	}
	return joined, nil
}

func buildAnsibleInspectEnv(homeDir, localTmp, vaultPassFile string) []string {
	var env []string
	if util.Config != nil {
		env = append(env, BaseEnvironmentVars()...)
	} else {
		env = append(env, os.Environ()...)
	}
	env = append(env,
		"PYTHONUNBUFFERED=1",
		"HOME="+homeDir,
		"ANSIBLE_HOME="+filepath.Join(homeDir, ".ansible"),
		"ANSIBLE_LOCAL_TEMP="+localTmp,
		"ANSIBLE_VAULT_PASSWORD_FILE="+vaultPassFile,
		"ANSIBLE_NOCOLOR=1",
		"ANSIBLE_FORCE_COLOR=0",
		"ANSIBLE_VERBOSITY=0",
		"ANSIBLE_DEBUG=0",
		"ANSIBLE_LOAD_CALLBACK_PLUGINS=0",
		"ANSIBLE_HOST_KEY_CHECKING=False",
	)
	return env
}

func runInspectCmd(ctx context.Context, dir string, env []string, binary string, args []string) (string, error) {
	cmd := exec.CommandContext(ctx, binary, args...) //nolint:gosec
	cmd.Dir = dir
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", ctx.Err()
		}
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		if len(detail) > 400 {
			detail = detail[:400]
		}
		if detail != "" {
			return "", fmt.Errorf("%s failed: %w: %s", binary, err, detail)
		}
		return "", fmt.Errorf("%s failed: %w", binary, err)
	}

	return stdout.String(), nil
}

// ParseAnsiblePlaybookListOutput parses the combined stdout of
// `ansible-playbook --list-tags --list-hosts` and returns sorted unique tags
// and hosts.
func ParseAnsiblePlaybookListOutput(output string) (tags []string, hosts []string) {
	tagSet := map[string]struct{}{}
	hostSet := map[string]struct{}{}

	inHosts := false
	hostsIndent := 0

	addTagList := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			t := strings.TrimSpace(part)
			if t != "" {
				tagSet[t] = struct{}{}
			}
		}
	}

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)

		if trimmed == "" {
			inHosts = false
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " \t"))

		if m := reTaskTagsLine.FindStringSubmatch(trimmed); m != nil {
			inHosts = false
			addTagList(m[1])
			continue
		}

		if strings.HasPrefix(trimmed, "play #") || strings.HasPrefix(trimmed, "playbook:") {
			inHosts = false
			if m := rePlaybookTagsHeader.FindStringSubmatch(trimmed); m != nil {
				addTagList(m[1])
			}
			continue
		}

		if strings.HasPrefix(trimmed, "pattern:") {
			inHosts = false
			continue
		}

		if reHostsHeaderLine.MatchString(trimmed) {
			inHosts = true
			hostsIndent = indent
			continue
		}

		if inHosts {
			if indent <= hostsIndent || strings.HasPrefix(trimmed, "[") || strings.ContainsAny(trimmed, " \t:") {
				inHosts = false
				continue
			}
			hostSet[trimmed] = struct{}{}
		}
	}

	tags = make([]string, 0, len(tagSet))
	for t := range tagSet {
		tags = append(tags, t)
	}
	slices.Sort(tags)

	hosts = make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)

	return tags, hosts
}

// ParseAnsibleInventoryGraph parses the stdout of `ansible-inventory --graph`
// and returns sorted unique group names (excluding `all` and `ungrouped`) and
// host names.
func ParseAnsibleInventoryGraph(output string) (groups []string, hosts []string) {
	groupSet := map[string]struct{}{}
	hostSet := map[string]struct{}{}

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		// Skip Ansible warnings or non-graph lines.
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			continue
		}

		entry := strings.TrimSpace(strings.TrimLeft(line, " |-"))
		if entry == "" || strings.ContainsAny(entry, " \t") {
			continue
		}

		if strings.HasPrefix(entry, "@") && strings.HasSuffix(entry, ":") {
			name := strings.TrimSuffix(strings.TrimPrefix(entry, "@"), ":")
			if name != "" && name != "all" && name != "ungrouped" {
				groupSet[name] = struct{}{}
			}
			continue
		}

		if !strings.HasSuffix(entry, ":") && !strings.HasPrefix(entry, "@") {
			hostSet[entry] = struct{}{}
		}
	}

	groups = make([]string, 0, len(groupSet))
	for g := range groupSet {
		groups = append(groups, g)
	}
	slices.Sort(groups)

	hosts = make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)

	return groups, hosts
}

// ResolveGitHeadSHA returns the commit SHA of HEAD in dir, or empty string if
// dir is not a git worktree.
func ResolveGitHeadSHA(ctx context.Context, dir string) string {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "HEAD") //nolint:gosec
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
