import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type { ConfigSummary, ConnectMode, DnsMode, ImportedConfig, LanMode, Layout, Policy, RouteType, ServiceStatus, Snapshot } from './types';

export const api = {
  /** null until the service has sent a first snapshot. */
  snapshot: () => invoke<Snapshot | null>('get_snapshot'),
  onSnapshot: (cb: (s: Snapshot) => void): Promise<UnlistenFn> =>
    listen<Snapshot>('gate:snapshot', e => cb(e.payload)),
  serviceStatus: () => invoke<ServiceStatus>('get_service_status'),
  onServiceStatus: (cb: (s: ServiceStatus) => void): Promise<UnlistenFn> =>
    listen<ServiceStatus>('gate:service', e => cb(e.payload)),

  setOn: (on: boolean) => invoke<void>('set_on', { on }),
  setPolicy: (policy: Policy) => invoke<void>('set_policy', { policy }),
  /** The welcome card was skipped or finished (decision 18). */
  setWelcomed: (welcomed: boolean) => invoke<void>('set_welcomed', { welcomed }),

  connect: (id: string) => invoke<void>('connect_route', { id }),
  disconnect: (id: string) => invoke<void>('disconnect_route', { id }),
  setConnectMode: (id: string, mode: ConnectMode) => invoke<void>('set_connect_mode', { id, mode }),
  /** server: only needed for custom; null keeps the stored one. */
  setDns: (id: string, mode: DnsMode, server: string | null) => invoke<void>('set_dns', { id, mode, server }),
  setLan: (id: string, lan: LanMode) => invoke<void>('set_lan', { id, lan }),
  addRoute: (kind: RouteType, name: string, config: ImportedConfig | null) => invoke<string>('add_route', { kind, name, config }),
  /** Checks a WireGuard config locally before import; rejects with the reason. */
  checkWgConfig: (text: string) => invoke<ConfigSummary>('check_wg_config', { text }),
  /** Checks an OpenVPN profile locally before import (7.2); rejects with the reason. */
  checkOvpnProfile: (text: string) => invoke<ConfigSummary>('check_ovpn_profile', { text }),
  /** An OpenVPN route's username and password; gated keeps them and never sends them back. */
  setCredentials: (id: string, username: string, password: string) => invoke<void>('set_credentials', { id, username, password }),
  /** Decision 16's fix, or its undo; asks for the password (pkexec). Resolves to gated's message. */
  fixSystemDns: (undo: boolean) => invoke<string>('fix_system_dns', { undo }),
  deleteRoute: (id: string) => invoke<void>('delete_route', { id }),
  renameRoute: (id: string, name: string) => invoke<void>('rename_route', { id, name }),
  setFallback: (id: string, fallback: string) => invoke<void>('set_fallback', { id, fallback }),

  /** routeId: a route id, '' for No route, or null to reset the app to its group. */
  moveApp: (appId: string, routeId: string | null) => invoke<void>('move_app', { appId, routeId }),
  setLocked: (appId: string, locked: boolean) => invoke<void>('set_app_locked', { appId, locked }),

  addGroup: (name: string) => invoke<string>('add_group', { name }),
  deleteGroup: (id: string) => invoke<void>('delete_group', { id }),
  renameGroup: (id: string, name: string) => invoke<void>('rename_group', { id, name }),
  setGroupRoute: (id: string, routeId: string) => invoke<void>('set_group_route', { id, routeId }),
  setGroupApps: (id: string, appIds: string[]) => invoke<void>('set_group_apps', { id, appIds }),
  moveGroup: (id: string, index: number) => invoke<void>('move_group', { id, index }),

  loadLayout: () => invoke<Layout | null>('load_layout'),
  saveLayout: (layout: Layout) => invoke<void>('save_layout', { layout }),
  resetLayout: () => invoke<void>('reset_layout'),

  /** Whether Gate starts at login, hidden in the tray (decision 17). */
  autostart: () => invoke<boolean>('get_autostart'),
  setAutostart: (on: boolean) => invoke<void>('set_autostart', { on }),

  /** An icon name or path as a data URL, null if the theme has none (4.6). */
  appIcon: (name: string, scale: number) => invoke<string | null>('app_icon', { name, scale }),
};
