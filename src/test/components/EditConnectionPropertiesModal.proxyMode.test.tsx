// Copyright (C) 2026 AnalyseDeCircuit
// SPDX-License-Identifier: GPL-3.0-only

import { render, screen } from '@testing-library/react';
import { describe, expect, test, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  getGroups: vi.fn().mockResolvedValue([]),
  getConnectionPassword: vi.fn(),
  saveConnection: vi.fn(),
}));

vi.mock('@/lib/api', () => ({ api: apiMocks }));
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn() }));
vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string) => key,
  }),
}));

import { EditConnectionPropertiesModal } from '@/components/modals/EditConnectionPropertiesModal';

describe('EditConnectionPropertiesModal proxy mode', () => {
  const baseConnection = {
    id: '1',
    name: 'x',
    group: null,
    host: 'h',
    port: 22,
    username: 'u',
    auth_type: 'password' as const,
    key_path: null,
    cert_path: null,
    created_at: '',
    last_used_at: null,
    color: null,
    tags: [],
  };

  test('opening with proxy_command selects command mode', () => {
    render(
      <EditConnectionPropertiesModal
        open
        onOpenChange={() => {}}
        connection={{
          ...baseConnection,
          proxy_command: 'ssh -W %h:%p b',
        }}
      />,
    );
    const radio = screen.getByLabelText('modals.proxy.mode_command') as HTMLInputElement;
    expect(radio.checked).toBe(true);
    expect((screen.getByPlaceholderText('modals.proxy.command_placeholder') as HTMLTextAreaElement).value)
      .toBe('ssh -W %h:%p b');
  });

  test('opening with proxy_chain selects jump mode', () => {
    render(
      <EditConnectionPropertiesModal
        open
        onOpenChange={() => {}}
        connection={{
          ...baseConnection,
          proxy_chain: [{ host: 'j', port: 22, username: 'ju' }] as never,
        }}
      />,
    );
    const radio = screen.getByLabelText('modals.proxy.mode_jump') as HTMLInputElement;
    expect(radio.checked).toBe(true);
  });

  test('opening with neither selects direct mode', () => {
    render(
      <EditConnectionPropertiesModal
        open
        onOpenChange={() => {}}
        connection={baseConnection}
      />,
    );
    const radio = screen.getByLabelText('modals.proxy.mode_direct') as HTMLInputElement;
    expect(radio.checked).toBe(true);
  });
});
