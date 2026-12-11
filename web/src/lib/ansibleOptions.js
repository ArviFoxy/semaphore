import axios from 'axios';

export function mergeLimitSuggestions(hosts, groups) {
  const seen = new Set();
  const result = [];
  [...(groups || []), ...(hosts || [])].forEach((entry) => {
    const trimmed = String(entry || '').trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      result.push(trimmed);
    }
  });
  return result.sort((a, b) => a.localeCompare(b));
}

export async function fetchAnsibleOptions({
  projectId,
  repositoryId,
  playbook,
  branch,
  inventoryId,
  workingDirectory,
  signal,
}) {
  if (!projectId || !repositoryId || !playbook) {
    return { tags: [], limitSuggestions: [] };
  }

  const params = new URLSearchParams({ playbook });
  if (branch) {
    params.set('branch', branch);
  }
  if (inventoryId) {
    params.set('inventory_id', String(inventoryId));
  }
  if (workingDirectory) {
    params.set('working_directory', workingDirectory);
  }

  const { data } = await axios.get(
    `/api/project/${projectId}/repositories/${repositoryId}/ansible_options?${params}`,
    {
      responseType: 'json',
      signal,
    },
  );

  const tags = Array.isArray(data?.tags) ? data.tags : [];
  const limitSuggestions = mergeLimitSuggestions(data?.hosts, data?.groups);
  return { tags, limitSuggestions };
}
