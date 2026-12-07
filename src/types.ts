// Mirrors src-tauri/src/model.rs.

export type RouteType = 'direct' | 'wg' | 'ovpn' | 'proton' | 'tor';
export type RouteStatus = 'up' | 'connecting' | 'failed' | 'idle';
export type ErrorKind = 'network' | 'auth' | 'config';
export type ConnectMode = 'always' | 'demand' | 'manual';
export type Policy = 'block' | 'direct';
export type DnsMode = 'tunnel' | 'custom' | 'system';
export type LanMode = 'allow' | 'block';
export type AppKind = 'desktop' | 'flatpak' | 'service' | 'cli';
export type GroupKind = 'category' | 'manual';

/** A picked config file, sent to gated as contents, never a path (decision 11). */
export interface ImportedConfig {
  fileName: string;
  text: string;
}

/** A WireGuard config's public parts, shown before import (5.1). No keys. */
export interface ConfigSummary {
  server: string;
  addresses: string[];
  dns: string[];
  peers: number;
  notes: string[];
  /** Set for one of Proton's configs (7.6): its server (NL-FREE#79) and the options baked into it. */
  proton: { server: string | null; options: string[] } | null;
}

export interface Route {
  id: string;
  name: string;
  type: RouteType;
  status: RouteStatus;
  server: string;
  latency: number | null;
  error: string | null;
  errorKind: ErrorKind | null;
  /** Route id, or '' to block traffic while this route is not usable. */
  fallback: string;
  connect: ConnectMode;
  /** Disconnected by the user; sticky until Connect. */
  userOff: boolean;
  /** Unix seconds of the next automatic retry. */
  retryAt: number | null;
  upSince: number | null;
  /** Up again, but inside the 10 s window before it takes new connections. */
  settling: boolean;
  /** App an on-demand connect was started for; its apps are held meanwhile. */
  connectingFor: string | null;
  dns: DnsMode;
  /** The user's server for custom DNS (kept when switching back to the tunnel's). */
  dnsServer: string | null;
  /** The server the tunnel provides (config, built in, or pushed on connect). */
  tunnelDns: string | null;
  /** Local network reachable outside the tunnel. */
  lan: LanMode;
}

/** Where a route's DNS lookups go; blocked = no server known, so nothing leaks. */
export type DnsTarget = { kind: 'system' } | { kind: 'server'; server: string } | { kind: 'blocked' };

export interface App {
  id: string;
  /** Stable identity from the systemd unit, e.g. org.mozilla.firefox, cli:curl. */
  appId: string;
  name: string;
  kind: AppKind;
  categories: string[];
  /** Own assignment: a route id, '' for No route on purpose, null to follow groups. */
  routeId: string | null;
  /** Always protected: stays blocked while Gate is paused. */
  locked: boolean;
  running: boolean;
  /** Unix seconds of the last blocked attempt. */
  triedAt: number | null;
  /** Desktop plumbing (daemons, services), listed under Background apps (decision 15). */
  background: boolean;
  /** Listed only while running (scopes with a new name every run). */
  transient: boolean;
  /** The desktop file's Icon= (theme name or absolute path); null shows the initial. */
  icon: string | null;
}

export interface Group {
  id: string;
  name: string;
  kind: GroupKind;
  categories: string[];
  appIds: string[];
  /** Route id, or '' when not assigned. */
  routeId: string;
}

export type Dest =
  | { kind: 'route'; id: string }
  | { kind: 'direct' }
  | { kind: 'blocked' }
  | { kind: 'held' };

export interface Effective {
  /** Assigned route before fallbacks ('' = unrouted). */
  routeId: string;
  /** Group that decided it, or null. */
  group: string | null;
  dest: Dest;
}

export interface Snapshot {
  on: boolean;
  policy: Policy;
  routes: Route[];
  apps: App[];
  /** In precedence order. */
  groups: Group[];
  effective: Record<string, Effective>;
  /** Route id → where its DNS lookups go. */
  dns: Record<string, DnsTarget>;
  /** Route id → KB/s. */
  rates: Record<string, number>;
  /** Route id → KB today. */
  today: Record<string, number>;
  flash: boolean;
  /** Lookups bypassing Gate through systemd-resolved (decision 16). */
  systemDns: SystemDns;
  /** False until a new user has skipped or finished the welcome card (decision 18). */
  welcomed: boolean;
  now: number;
}

export interface SystemDns {
  /** resolved runs and nsswitch.conf's hosts line uses `resolve`. */
  resolvedBypass: boolean;
  /** Gate's fix is in place (Undo possible). */
  fixApplied: boolean;
  /** The fix can be offered (resolv.conf names a nameserver). */
  fixAvailable: boolean;
}

/** Whether the app is talking to Gate's service (src-tauri/src/backend.rs). */
export interface ServiceStatus {
  mode: 'gated' | 'mock';
  connected: boolean;
  /** The server's name when connected; why not, otherwise. */
  detail: string | null;
  socket: string | null;
  /** This boot was started with gate.off: Gate's service didn't run, on purpose. */
  bootOff: boolean;
  /** While not connected to the system's gated: `systemctl is-enabled gated` (enabled, disabled, not-found, ...). */
  unit: string | null;
  /** Where the recovery notes are installed. */
  recoveryDoc: string;
}

export interface Point {
  x: number;
  y: number;
}

export interface Layout {
  pos: Record<string, Point>;
  snap: boolean;
}

export interface Size {
  w: number;
  h: number;
}
