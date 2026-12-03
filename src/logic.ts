// Pure helpers for the route map: geometry, formatting, and the fallback rules
// (the Rust engine is authoritative; these mirror it for display).

import type { App, Point, Route, RouteType, Size, Snapshot } from './types';

export const GRID = 22;
export const VISIBLE_APPS = 3;
export const NODE_HALF_W = 91;
export const NODE_HALF_H = 49;
export const PAD = 6;
export const MAIN_HALF_W = 120;
export const MAIN_HALF_H = 32;
export const SETTLE_SECS = 10;
/** Longest route or group name gated accepts (service.rs MAX_NAME, 8.4). */
export const MAX_NAME = 64;

export const TYPES: Record<RouteType, { tag: string; label: string; note: string; config: [string, string] | null }> = {
  direct: { tag: 'DIRECT', label: 'Direct', note: 'No tunnel. Traffic leaves through your normal connection — use it to explicitly allow an app.', config: null },
  wg: { tag: 'WG', label: 'WireGuard', note: 'Import a WireGuard .conf file. Keys stay on this machine.', config: ['Config file', 'wg0.conf'] },
  ovpn: { tag: 'OVPN', label: 'OpenVPN', note: 'Import an .ovpn profile. If it needs a username and password, enter them in the route panel after adding it. Gate keeps them and never runs the profile\'s scripts.', config: ['Profile', 'client.ovpn'] },
  proton: { tag: 'PROTON', label: 'Proton', note: 'Import a WireGuard config downloaded from your Proton account. Signing in comes later.', config: ['Config file', 'proton.conf'] },
  tor: { tag: 'TOR', label: 'Tor', note: 'Routes through the Tor network with its own copy of your system\'s tor. TCP only: other traffic from its apps is blocked. Slow, but anonymous.', config: null },
};
export const TYPE_ORDER: RouteType[] = ['direct', 'wg', 'ovpn', 'proton', 'tor'];

/** Default positions, as fractions of the map, so they fit any window size. */
const DEFAULT_FRAC: Record<string, [number, number]> = {
  main: [0.5, 0.47],
  r1: [0.153, 0.156], r2: [0.5, 0.26], r3: [0.847, 0.156],
  r4: [0.847, 0.642], r5: [0.5, 0.711], none: [0.153, 0.607],
};

// Colour helpers; the tokens themselves live in styles.css.
export const C = {
  accent: 'var(--accent)',
  warn: 'var(--warn)',
  danger: 'var(--danger)',
  muted: 'var(--muted)',
  off: 'var(--off)',
};
export const mix = (c: string, pct: number) => `color-mix(in oklch, ${c} ${pct}%, transparent)`;
export const dashed = (c: string, pct: number) =>
  `repeating-linear-gradient(90deg, ${mix(c, pct)} 0 6px, transparent 6px 11px)`;
export const flowing = (c: string) =>
  `repeating-linear-gradient(90deg, ${c} 0 9px, ${mix(c, 35)} 9px 16px)`;

export const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));
export const snapV = (v: number) => Math.round((v - GRID / 2) / GRID) * GRID + GRID / 2;

export const fmtRate = (kb: number) => (kb >= 1000 ? (kb / 1000).toFixed(1) + ' MB/s' : Math.round(kb) + ' KB/s');
export const fmtBytes = (kb: number) => (kb >= 1e6 ? (kb / 1e6).toFixed(2) + ' GB' : Math.max(1, Math.round(kb / 1000)) + ' MB');
export const fmtAgo = (now: number, t: number | null) => {
  if (t === null) return 'recently';
  const s = Math.max(0, now - t);
  if (s < 30) return 'just now';
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
};
export const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** Up and past the 10 s switch-back window (decision 3). */
export const usable = (r: Route) => r.status === 'up' && !r.settling;

/** Follows the fallback chain until a usable route; null = blocked. */
export function resolve(routes: Route[], id: string): Route | null {
  const seen = new Set<string>();
  let cur = routes.find(r => r.id === id);
  while (cur && !usable(cur) && !seen.has(cur.id)) {
    seen.add(cur.id);
    const fb: string = cur.fallback;
    cur = fb ? routes.find(r => r.id === fb) : undefined;
  }
  return cur && usable(cur) ? cur : null;
}

/** True if `from`'s fallback chain reaches `to` (including from === to). */
export function reaches(routes: Route[], from: string, to: string): boolean {
  const seen = new Set<string>();
  let cur = routes.find(r => r.id === from);
  while (cur && !seen.has(cur.id)) {
    if (cur.id === to) return true;
    seen.add(cur.id);
    const fb: string = cur.fallback;
    cur = fb ? routes.find(r => r.id === fb) : undefined;
  }
  return false;
}

export type Tone = 'up' | 'warn' | 'danger' | 'muted';
export const toneColor: Record<Tone, string> = { up: C.accent, warn: C.warn, danger: C.danger, muted: C.muted };

/** "30s", "4 min". */
export const fmtIn = (secs: number) => {
  const s = Math.max(0, Math.ceil(secs));
  return s < 60 ? `${s}s` : `${Math.round(s / 60)} min`;
};

/** Seconds left in a route's switch-back window. */
export const settleLeft = (r: Route, now: number) => (r.upSince === null ? 0 : r.upSince + SETTLE_SECS - now);

export function statusOf(r: Route, on: boolean): { label: string; tone: Tone; pulse: boolean } {
  if (!on) return { label: 'Paused', tone: 'muted', pulse: false };
  switch (r.status) {
    case 'up': return r.settling ? { label: 'Up', tone: 'warn', pulse: true } : { label: 'Up', tone: 'up', pulse: false };
    case 'connecting': return { label: 'Connecting', tone: 'warn', pulse: true };
    case 'failed': return { label: 'Down', tone: 'danger', pulse: false };
    default:
      if (!r.userOff && r.connect === 'demand') return { label: 'Idle', tone: 'muted', pulse: false };
      return { label: 'Off', tone: 'muted', pulse: false };
  }
}

/** Whether a route has a latency worth showing: not Direct (no tunnel) or Tor (circuits change). */
export function hasLatency(r: Route): boolean {
  return r.type !== 'direct' && r.type !== 'tor';
}

export function metaOf(r: Route, now: number): string {
  switch (r.status) {
    case 'up':
      // Direct has no tunnel, and Tor's circuits change all the time: no latency of their own to show (7.1, 7.4).
      return r.settling ? `switching back in ${fmtIn(settleLeft(r, now))}` : !hasLatency(r) ? r.server : `${r.server} · ${r.latency} ms`;
    case 'connecting':
      return r.connectingFor ? `Connecting for ${r.connectingFor}…` : `Connecting to ${r.server}…`;
    case 'failed': {
      const err = r.error || 'Connection failed';
      if (r.retryAt !== null) return `Retrying in ${fmtIn(r.retryAt - now)} · ${err}`;
      if (r.errorKind === 'auth') return `${err} · check sign-in`;
      if (r.errorKind === 'config') return `${err} · check profile`;
      return err;
    }
    default:
      if (r.userOff) return 'Disconnected by you';
      if (r.connect === 'demand') return 'Connects on demand';
      if (r.connect === 'always') return 'Reconnecting…';
      return `${r.server} · connect manually`;
  }
}

/** Half extents of a node, including the column padding around route cards. */
export const halfOf = (key: string) =>
  key === 'main' ? { hw: MAIN_HALF_W, hh: MAIN_HALF_H } : { hw: NODE_HALF_W + PAD, hh: NODE_HALF_H + PAD };

/**
 * Places a node in map units, snapping to the dot grid if enabled. Only the
 * top-left origin limits it; the map grows right and down (decision 5).
 */
export function bound(key: string, x: number, y: number, snap: boolean): Point {
  const { hw, hh } = halfOf(key);
  if (snap) { x = snapV(x); y = snapV(y); }
  return { x: Math.max(x, hw), y: Math.max(y, hh) };
}

export function defaultPositions(routeIds: string[], size: Size, snap: boolean): Record<string, Point> {
  const pos: Record<string, Point> = {};
  for (const [k, [fx, fy]] of Object.entries(DEFAULT_FRAC)) pos[k] = bound(k, fx * size.w, fy * size.h, snap);
  routeIds.forEach((id, i) => { if (!pos[id]) pos[id] = freeSpot(pos.main, i, snap); });
  return pos;
}

/** A spot for a new node, spiralling around the main node. */
export function freeSpot(main: Point, count: number, snap: boolean): Point {
  const ang = ((count * 67 + 20) * Math.PI) / 180;
  return bound('new', main.x + Math.cos(ang) * 320, main.y + Math.sin(ang) * 200, snap);
}

/** Columns Tidy uses for `n` nodes (decision 8). */
export const tidyColumns = (n: number) => Math.max(4, Math.ceil(Math.sqrt(n * 1.6)));

/**
 * Lays out for the current window at 100% zoom. Up to 8 nodes: the main node
 * upper-centre and four columns (outer left, outer right, inner left, inner
 * right). Beyond that: main node top centre, a grid below it that grows as
 * needed (the view then zooms to fit).
 */
export function tidyPositions(keys: string[], size: Size, snap: boolean): Record<string, Point> {
  const { w, h } = size;
  if (keys.length <= 8) {
    const xs = [w * 0.1, w * 0.9, w * 0.29, w * 0.71];
    const cols: string[][] = [[], [], [], []];
    keys.forEach((k, i) => cols[i % 4].push(k));
    const pos: Record<string, Point> = { main: bound('main', w / 2, h * 0.36, snap) };
    cols.forEach((col, ci) => {
      const inner = ci >= 2;
      col.forEach((k, j) => {
        const y = col.length === 1 && inner ? h * 0.6 : j * (h / col.length) + NODE_HALF_H + PAD + 10;
        pos[k] = bound(k, xs[ci], y, snap);
      });
    });
    return pos;
  }
  const n = tidyColumns(keys.length);
  const rows = Math.ceil(keys.length / n);
  const colW = Math.max(w / n, 2 * (NODE_HALF_W + PAD) + 36);
  const top = MAIN_HALF_H * 2 + 80 + NODE_HALF_H;
  const rowH = Math.max((h - top) / rows, 2 * NODE_HALF_H + VISIBLE_APPS * 42 + 90);
  const pos: Record<string, Point> = { main: bound('main', (colW * n) / 2, MAIN_HALF_H + 24, snap) };
  keys.forEach((k, i) => {
    pos[k] = bound(k, colW * (i % n) + colW / 2, top + Math.floor(i / n) * rowH, snap);
  });
  return pos;
}

export interface Rect { x0: number; y0: number; x1: number; y1: number }
export interface View { z: number; x: number; y: number }

export const MIN_ZOOM = 0.25;
export const MAX_ZOOM = 1;

/**
 * Zoom to fit (decision 5): never above 100%. At 100% the map stays anchored at
 * its top-left; zoomed out, the content is centred.
 */
export function fitView(ext: Rect, size: Size): View {
  const margin = 16;
  const ew = ext.x1 - Math.min(0, ext.x0) + margin, eh = ext.y1 - Math.min(0, ext.y0) + margin;
  const z = clamp(Math.min(size.w / ew, size.h / eh), MIN_ZOOM, MAX_ZOOM);
  if (z >= MAX_ZOOM) return { z: 1, x: Math.max(0, -ext.x0), y: Math.max(0, -ext.y0) };
  const cx = (ext.x0 + ext.x1) / 2, cy = (ext.y0 + ext.y1) / 2;
  return { z, x: size.w / 2 - cx * z, y: size.h / 2 - cy * z };
}

/** Zooms to `z` keeping the map point under screen point (sx, sy) fixed. */
export function zoomAt(v: View, z: number, sx: number, sy: number): View {
  const nz = clamp(z, MIN_ZOOM, MAX_ZOOM);
  const wx = (sx - v.x) / v.z, wy = (sy - v.y) / v.z;
  return { z: nz, x: sx - wx * nz, y: sy - wy * nz };
}

/**
 * Which way a node's app list grows. If the card sits directly above or below the
 * main node, away from it; otherwise up only when there isn't room below.
 */
export function listGrowsUp(p: Point, main: Point, need: number, mapH: number): boolean {
  if (Math.abs(p.x - main.x) < MAIN_HALF_W + NODE_HALF_W) return p.y < main.y;
  const below = mapH - (p.y + NODE_HALF_H + PAD);
  const above = p.y - NODE_HALF_H - PAD;
  return below < need && above > below;
}

/** A straight segment from a to b, as a rotated absolutely-positioned div. */
export function segment(a: Point, b: Point) {
  const dx = b.x - a.x, dy = b.y - a.y;
  return {
    left: a.x, top: a.y, width: Math.hypot(dx, dy),
    transform: `rotate(${(Math.atan2(dy, dx) * 180) / Math.PI}deg)`,
  };
}

/**
 * The running apps that would lose the network if unrouted apps were blocked
 * (decision 18): the ones going out directly now because they have no route.
 * Named apps first, then background ones, each by name.
 */
export function wouldLoseNetwork(snap: Snapshot): App[] {
  return snap.apps
    .filter(a => {
      const e = snap.effective[a.id];
      return a.running && !!e && e.routeId === '' && e.dest.kind === 'direct';
    })
    .sort((a, b) => Number(a.background) - Number(b.background) || a.name.localeCompare(b.name));
}

/** The route apps are moved to to keep them online: the first Direct route, if any. */
export function directRoute(snap: Snapshot): Route | undefined {
  return snap.routes.find(r => r.type === 'direct');
}

/** What the welcome card says about a route it's testing (decision 18). */
export function routeTest(r: Route | undefined): { state: 'gone' | 'connecting' | 'up' | 'failed' | 'idle'; text: string } {
  if (!r) return { state: 'gone', text: 'This route was deleted.' };
  switch (r.status) {
    case 'connecting':
      return { state: 'connecting', text: 'Connecting…' };
    case 'up':
      return { state: 'up', text: `Connected${r.latency !== null ? ` · ${r.latency} ms` : ''}. Apps you move onto it use it.` };
    case 'failed': {
      const why = r.error ?? 'it did not come up';
      const next = r.errorKind === 'auth' ? ' Check its username and password in the route\'s panel.'
        : r.errorKind === 'config' ? ' Check the file, or import another one.'
        : ' Apps on it stay blocked until it connects, never sent around it.';
      return { state: 'failed', text: `Couldn't connect: ${why}.${next}` };
    }
    default:
      return { state: 'idle', text: 'Not connected.' };
  }
}

/** The calls keepOnlineThenBlock makes (the app's api, or a test's fake). */
export interface KeepOnlineApi {
  addRoute: (kind: 'direct', name: string, config: null) => Promise<string>;
  connect: (id: string) => Promise<void>;
  moveApp: (appId: string, routeId: string) => Promise<void>;
  setPolicy: (policy: 'block') => Promise<void>;
}

/**
 * "Keep these online" (decision 18): moves the apps that would lose the
 * network to a Direct route (adding one if there's none, connecting it if
 * it's off), then blocks unrouted apps. Any failure rejects before Block,
 * so it never blocks apps it meant to keep. Resolves to a new route's id.
 */
export async function keepOnlineThenBlock(snap: Snapshot, api: KeepOnlineApi): Promise<string | null> {
  const keep = wouldLoseNetwork(snap);
  const d = directRoute(snap);
  let added: string | null = null;
  let id: string;
  if (d) {
    id = d.id;
    if (d.userOff || d.status === 'idle') await api.connect(id);
  } else {
    id = added = await api.addRoute('direct', 'Direct', null);
    await api.connect(id);
  }
  for (const a of keep) await api.moveApp(a.id, id);
  await api.setPolicy('block');
  return added;
}
