// Copyright (C) 2026 AnalyseDeCircuit
// SPDX-License-Identifier: GPL-3.0-only

import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, test, vi } from 'vitest';

import { createMutableSelectorStore } from '@/test/helpers/mockStore';

const apiMocks = vi.hoisted(() => ({
  getGroups: vi.fn().mockResolvedValue([]),
  isAgentAvailable: vi.fn().mockResolvedValue(true),
  sshPreflight: vi.fn().mockResolvedValue({ status: 'verified' }),
  preflightTreeNode: vi.fn(),
  sshRemoveHostKey: vi.fn().mockResolvedValue(undefined),
  testConnection: vi.fn().mockResolvedValue({
    success: true,
    elapsedMs: 1,
    diagnostic: { phase: 'complete', category: 'success', summary: 'ok', detail: '' },
  }),
  saveConnection: vi.fn(),
  connectV2: vi.fn(),
}));

const appStoreState = vi.hoisted(() => ({
  modals: { newConnection: true },
  toggleModal: vi.fn(),
  createTab: vi.fn(),
  quickConnectData: null as null | {
    alias?: string;
    name?: string;
    host: string;
    port: number;
    username: string;
    authType?: 'key' | 'agent' | 'certificate';
    keyPath?: string | null;
    certPath?: string | null;
    proxyChain?: Array<{
      id: string;
      host: string;
      port: number;
      username: string;
      auth_type: 'password' | 'key' | 'default_key' | 'agent';
      key_path?: string;
    }>;
    proxyCommand?: string;
  },
}));

const sessionTreeState = vi.hoisted(() => ({
  addRootNode: vi.fn().mockResolvedValue('node-1'),
  connectNode: vi.fn().mockResolvedValue(undefined),
  createTerminalForNode: vi.fn().mockResolvedValue('terminal-1'),
  expandManualPreset: vi.fn(),
  removeNode: vi.fn(),
}));

const toastState = vi.hoisted(() => ({
  error: vi.fn(),
  success: vi.fn(),
}));

const settingsStoreMock = vi.hoisted(() => ({
  getState: vi.fn(() => ({
    settings: {
      terminal: {
        scrollback: 3500,
      },
    },
  })),
}));

vi.mock('@/lib/api', () => ({ api: apiMocks }));
vi.mock('@/store/appStore', () => ({
  useAppStore: createMutableSelectorStore(appStoreState),
}));
vi.mock('@/store/sessionTreeStore', () => ({
  useSessionTreeStore: createMutableSelectorStore(sessionTreeState),
}));
vi.mock('@/store/settingsStore', () => ({
  useSettingsStore: settingsStoreMock,
  deriveBackendHotLines: (scrollback: number) => Math.min(12000, Math.max(5000, scrollback * 2)),
}));
vi.mock('@/hooks/useToast', () => ({
  useToast: () => toastState,
}));
vi.mock('@/components/modals/AddJumpServerDialog', () => ({
  AddJumpServerDialog: () => null,
}));
vi.mock('@/components/modals/HostKeyConfirmDialog', () => ({
  HostKeyConfirmDialog: () => null,
}));
vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string) => key,
  }),
}));

import { NewConnectionModal } from '@/components/modals/NewConnectionModal';

describe('NewConnectionModal proxy mode', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    appStoreState.modals.newConnection = true;
    appStoreState.quickConnectData = null;
    apiMocks.getGroups.mockResolvedValue([]);
    apiMocks.isAgentAvailable.mockResolvedValue(true);
    apiMocks.sshPreflight.mockResolvedValue({ status: 'verified' });
    apiMocks.testConnection.mockResolvedValue({
      success: true,
      elapsedMs: 1,
      diagnostic: { phase: 'complete', category: 'success', summary: 'ok', detail: '' },
    });
    sessionTreeState.addRootNode.mockResolvedValue('node-1');
    sessionTreeState.connectNode.mockResolvedValue(undefined);
    sessionTreeState.createTerminalForNode.mockResolvedValue('terminal-1');
  });

  test('default mode is direct; no proxy fields in payload', async () => {
    await act(async () => {
      render(<NewConnectionModal />);
    });

    fireEvent.change(screen.getByLabelText('modals.new_connection.target_host *'), {
      target: { value: 'h' },
    });
    fireEvent.change(screen.getByLabelText('modals.new_connection.target_username *'), {
      target: { value: 'u' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'modals.new_connection.test' }));

    await waitFor(() => {
      expect(apiMocks.testConnection).toHaveBeenCalled();
    });

    const payload = apiMocks.testConnection.mock.calls[0][0];
    expect(payload.proxy_chain).toBeUndefined();
    expect(payload.proxy_command).toBeUndefined();
  });

  test('switching to command mode and submitting puts proxy_command in payload', async () => {
    await act(async () => {
      render(<NewConnectionModal />);
    });

    fireEvent.change(screen.getByLabelText('modals.new_connection.target_host *'), {
      target: { value: 'h' },
    });
    fireEvent.change(screen.getByLabelText('modals.new_connection.target_username *'), {
      target: { value: 'u' },
    });

    // Switch to ProxyCommand mode
    fireEvent.click(screen.getByLabelText('modals.proxy.mode_command'));

    // Fill in the command
    fireEvent.change(screen.getByPlaceholderText('modals.proxy.command_placeholder'), {
      target: { value: 'ssh -W %h:%p b' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'modals.new_connection.test' }));

    await waitFor(() => {
      expect(apiMocks.testConnection).toHaveBeenCalled();
    });

    const payload = apiMocks.testConnection.mock.calls[0][0];
    expect(payload.proxy_command).toBe('ssh -W %h:%p b');
    expect(payload.proxy_chain).toBeUndefined();
  });

  test('switching jump -> command clears proxy_chain from payload', async () => {
    await act(async () => {
      render(<NewConnectionModal />);
    });

    fireEvent.change(screen.getByLabelText('modals.new_connection.target_host *'), {
      target: { value: 'h' },
    });
    fireEvent.change(screen.getByLabelText('modals.new_connection.target_username *'), {
      target: { value: 'u' },
    });

    // Switch to jump mode, then switch to command — chain should be cleared
    fireEvent.click(screen.getByLabelText('modals.proxy.mode_jump'));
    fireEvent.click(screen.getByLabelText('modals.proxy.mode_command'));

    fireEvent.change(screen.getByPlaceholderText('modals.proxy.command_placeholder'), {
      target: { value: 'sh -c x' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'modals.new_connection.test' }));

    await waitFor(() => {
      expect(apiMocks.testConnection).toHaveBeenCalled();
    });

    const payload = apiMocks.testConnection.mock.calls.at(-1)![0];
    expect(payload.proxy_chain).toBeUndefined();
    expect(payload.proxy_command).toBe('sh -c x');
  });
});
