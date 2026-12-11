import { expect } from 'chai';
import { vi } from 'vitest';
import axios from 'axios';
import { fetchAnsibleOptions, mergeLimitSuggestions } from '@/lib/ansibleOptions';

describe('ansibleOptions', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('merges, deduplicates, and sorts hosts and groups for limit autocomplete', () => {
    expect(mergeLimitSuggestions(
      ['server1.lan', 'step-ca.lan', 'server1.lan'],
      ['proxmox', 'step-ca.lan', 'audio_client', ' '],
    )).to.deep.equal(['audio_client', 'proxmox', 'server1.lan', 'step-ca.lan']);
  });

  it('short-circuits without HTTP when required parameters are missing', async () => {
    const spy = vi.spyOn(axios, 'get');
    const empty = await fetchAnsibleOptions({ projectId: 1, repositoryId: null, playbook: 'site.yml' });
    expect(empty).to.deep.equal({ tags: [], limitSuggestions: [] });
    expect(spy.mock.calls.length).to.equal(0);
  });

  it('queries repository ansible_options and returns tags and merged limit suggestions', async () => {
    const spy = vi.spyOn(axios, 'get').mockResolvedValue({
      data: {
        tags: ['pve_firewall', 'sshd'],
        hosts: ['server1.lan', 'step-ca.lan'],
        groups: ['proxmox'],
      },
    });

    const result = await fetchAnsibleOptions({
      projectId: 1,
      repositoryId: 2,
      playbook: 'site.yml',
      branch: 'main',
      inventoryId: 5,
      workingDirectory: 'ansible',
    });

    expect(spy.mock.calls.length).to.equal(1);
    expect(spy.mock.calls[0][0]).to.equal(
      '/api/project/1/repositories/2/ansible_options?playbook=site.yml&branch=main&inventory_id=5&working_directory=ansible',
    );
    expect(result).to.deep.equal({
      tags: ['pve_firewall', 'sshd'],
      limitSuggestions: ['proxmox', 'server1.lan', 'step-ca.lan'],
    });
  });
});
