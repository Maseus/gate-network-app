import {
  useEffect, useRef, useState,
  type CSSProperties, type DragEvent, type HTMLAttributes, type KeyboardEvent, type PointerEvent,
} from 'react';
import type { App, Group, Point, Route, Size, Snapshot } from '../types';
import {
  C, GRID, MAIN_HALF_H, MAIN_HALF_W, MAX_ZOOM, MIN_ZOOM, NODE_HALF_H, NODE_HALF_W, PAD, TYPES, VISIBLE_APPS,
  bound, clamp, dashed, fitView, flowing, fmtAgo, fmtRate, listGrowsUp, metaOf, mix, plural, resolve, segment,
  settleLeft, fmtIn, statusOf, toneColor, usable, zoomAt, type Rect, type View,
} from '../logic';

interface Props {
  snap: Snapshot;
  pos: Record<string, Point> | null;
  size: Size | null;
  snapGrid: boolean;
  onSize: (s: Size) => void;
  selected: string | null;
  onSelect: (id: string) => void;
  /** Moves a node; `save` is true when the move is finished. */
  onPlace: (key: string, p: Point, save: boolean) => void;
  query: string;
  /** Keys: a column key (`none` or a route id), or `<column>/<group id>`. */
  expanded: Record<string, boolean>;
  onToggleExpand: (key: string) => void;
  onMoveApp: (appId: string, routeId: string) => void;
  onMoveGroup: (groupId: string, routeId: string) => void;
  /** Changes whenever the view should go back to zoom-to-fit (Tidy, Reset). */
  fitSignal: number;
  /** Show background apps (decision 15). Search finds them either way. */
  showBackground: boolean;
}

type Drag =
  | { mode: 'node'; key: string; sx: number; sy: number; ox: number; oy: number; moved: boolean; last: Point | null }
  | { mode: 'pan'; sx: number; sy: number; v: View };

interface AppRow { app: App; match: boolean; note: string; noteColor: string }
type Entry =
  | { kind: 'app'; row: AppRow }
  | { kind: 'group'; group: Group; members: AppRow[]; open: boolean; match: boolean; key: string };

/** Map position key for a route id ('' = the Blocked / No route node). */
const keyOf = (routeId: string) => routeId || 'none';
const routeOfKey = (key: string) => (key === 'none' ? '' : key);
const ROW_H = 42, ROW_NOTE_H = 52, GROUP_H = 50;

const isTyping = (t: EventTarget | null) =>
  t instanceof HTMLElement && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName));

export function RouteMap(p: Props) {
  const { snap, pos, size, snapGrid, query: q } = p;
  const mapRef = useRef<HTMLDivElement>(null);
  const drag = useRef<Drag | null>(null);
  const [moving, setMoving] = useState<string | null>(null);
  const [panning, setPanning] = useState(false);
  const [dragging, setDragging] = useState<string | null>(null);
  const [over, setOver] = useState<string | null>(null);
  /** null = zoom to fit; otherwise a view the user zoomed or panned to. */
  const [manual, setManual] = useState<View | null>(null);
  const [spaceHeld, setSpaceHeld] = useState(false);
  const frozen = useRef<View | null>(null);
  const viewRef = useRef<View | null>(null);
  const sizeRef = useRef<Size | null>(null);
  const spaceRef = useRef(false);

  const { onSize } = p;
  useEffect(() => {
    const el = mapRef.current;
    if (!el) return;
    const measure = () => onSize({ w: el.clientWidth, h: el.clientHeight });
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [onSize]);

  useEffect(() => { setManual(null); }, [p.fitSignal]);

  // Ctrl+wheel / pinch zooms around the pointer; the wheel and touchpad pan.
  // Attached natively because React's wheel listener is passive.
  useEffect(() => {
    const el = mapRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      const v = viewRef.current;
      if (!v) return;
      e.preventDefault();
      if (e.ctrlKey) {
        const r = el.getBoundingClientRect();
        setManual(zoomAt(v, v.z * Math.exp(-clamp(e.deltaY, -60, 60) * 0.01), e.clientX - r.left, e.clientY - r.top));
      } else {
        setManual({ ...v, x: v.x - e.deltaX, y: v.y - e.deltaY });
      }
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  // Ctrl+− / Ctrl+= zoom around the centre, Ctrl+0 fits; Space held turns drags into pans.
  useEffect(() => {
    const down = (e: globalThis.KeyboardEvent) => {
      if (e.key === ' ' && !e.repeat && !isTyping(e.target)) { spaceRef.current = true; setSpaceHeld(true); }
      if (!e.ctrlKey || e.altKey || e.metaKey) return;
      const v = viewRef.current, s = sizeRef.current;
      if (!v || !s) return;
      const step = (f: number) => setManual(zoomAt(v, v.z * f, s.w / 2, s.h / 2));
      if (e.key === '-' || e.key === '_') { e.preventDefault(); step(1 / 1.25); }
      else if (e.key === '=' || e.key === '+') { e.preventDefault(); step(1.25); }
      else if (e.key === '0') { e.preventDefault(); setManual(null); }
    };
    const up = (e: globalThis.KeyboardEvent) => { if (e.key === ' ') { spaceRef.current = false; setSpaceHeld(false); } };
    const blur = () => { spaceRef.current = false; setSpaceHeld(false); };
    window.addEventListener('keydown', down);
    window.addEventListener('keyup', up);
    window.addEventListener('blur', blur);
    return () => {
      window.removeEventListener('keydown', down);
      window.removeEventListener('keyup', up);
      window.removeEventListener('blur', blur);
    };
  }, []);

  if (!pos || !size) return <div ref={mapRef} className="map" />;

  const routes = snap.routes;
  const on = snap.on;
  const direct = snap.policy === 'direct';
  const eff = snap.effective;
  const m = pos.main;

  // ---- Per-app notes ----
  const appRow = (a: App, route: Route | null): AppRow => {
    const match = !!q && a.name.toLowerCase().includes(q);
    const d = eff[a.id]?.dest;
    let note = '', noteColor: string = C.danger;
    if (!on) {
      if (a.locked) note = 'protected · blocked';
    } else if (!a.running) {
      note = 'not running'; noteColor = C.muted;
    } else if (!route) {
      if (!direct) note = 'tried ' + fmtAgo(snap.now, a.triedAt);
    } else if (d?.kind === 'held') {
      note = `waiting for ${route.name}`; noteColor = C.warn;
    } else if (d?.kind === 'route' && d.id !== route.id) {
      const via = routes.find(r => r.id === d.id);
      note = 'via ' + (via?.name ?? 'fallback'); noteColor = C.warn;
    } else if (d?.kind === 'blocked') {
      note = route.status === 'idle' ? 'blocked · route off' : 'blocked · route down';
    }
    return { app: a, match, note, noteColor };
  };
  const rowH = (r: AppRow) => (r.note ? ROW_NOTE_H : ROW_H);

  // ---- One column per route, plus the Blocked / No route node ----
  type Col = ReturnType<typeof column>;
  const column = (routeId: string) => {
    const route = routeId ? routes.find(r => r.id === routeId) ?? null : null;
    const key = keyOf(routeId);
    const at = pos[key];
    const rows = snap.apps
      .filter(a => (eff[a.id]?.routeId ?? '') === routeId)
      .map(a => appRow(a, route))
      .filter(r => p.showBackground || !r.app.background || r.match);
    // Apps that are here because of a group sit under one expandable row per group.
    const grouped = new Map<string, AppRow[]>();
    const single: Entry[] = [];
    for (const r of rows) {
      const g = eff[r.app.id]?.group;
      if (g) grouped.set(g, [...(grouped.get(g) ?? []), r]);
      else single.push({ kind: 'app', row: r });
    }
    const groupEntries: Entry[] = snap.groups.filter(g => grouped.has(g.id)).map(g => {
      const members = grouped.get(g.id)!;
      const match = members.some(r => r.match);
      const gk = `${key}/${g.id}`;
      return { kind: 'group', group: g, members, match, open: !!p.expanded[gk] || match, key: gk };
    });
    const entries = [...groupEntries, ...single];
    const hasMatch = rows.some(r => r.match);
    const open = !!p.expanded[key] || hasMatch;
    const shown = open ? entries : entries.slice(0, VISIBLE_APPS);
    const hidden = Math.max(0, entries.length - VISIBLE_APPS);
    const need = 12
      + shown.reduce((h, e) => h + (e.kind === 'app' ? rowH(e.row) : GROUP_H + (e.open ? e.members.reduce((s, r) => s + rowH(r), 0) : 0)), 0)
      + (hidden && !hasMatch ? 34 : 0) + (entries.length ? 0 : 32);
    const up = listGrowsUp(at, m, need, size.h);
    return { routeId, route, key, at, apps: rows.map(r => r.app), shown, hasMatch, open, hidden, up, need };
  };
  const cols: Col[] = [...routes.map(r => column(r.id)), column('')];

  // ---- View: zoom to fit unless the user zoomed or panned (decisions 5 and 8) ----
  const ext: Rect = {
    x0: m.x - MAIN_HALF_W, y0: m.y - MAIN_HALF_H, x1: m.x + MAIN_HALF_W, y1: m.y + MAIN_HALF_H,
  };
  for (const c of cols) {
    const hh = NODE_HALF_H + PAD;
    ext.x0 = Math.min(ext.x0, c.at.x - NODE_HALF_W);
    ext.x1 = Math.max(ext.x1, c.at.x + NODE_HALF_W);
    ext.y0 = Math.min(ext.y0, c.at.y - hh - (c.up ? c.need : 0));
    ext.y1 = Math.max(ext.y1, c.at.y + hh + (c.up ? 0 : c.need));
  }
  let view: View;
  if (manual) view = manual;
  else if (moving && frozen.current) view = frozen.current; // frozen during a drag, refitted on drop
  else view = fitView(ext, size);
  if (!moving) frozen.current = view;
  viewRef.current = view;
  sizeRef.current = size;
  const z = view.z;

  // ---- Pointer: node drags, pans, and clicks, all handled at the map ----
  const startDrag = (key: string, e: PointerEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    if (spaceRef.current) return; // let the map start a pan instead
    try { e.currentTarget.setPointerCapture(e.pointerId); } catch { /* not capturable */ }
    drag.current = { mode: 'node', key, sx: e.clientX, sy: e.clientY, ox: pos[key].x, oy: pos[key].y, moved: false, last: null };
  };
  const mapPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    if (drag.current || (e.button !== 0 && e.button !== 1)) return;
    const onEmpty = !(e.target as HTMLElement).closest('button, .route-col, .zoom, .legend');
    if (!onEmpty && !spaceRef.current) return;
    e.preventDefault();
    try { e.currentTarget.setPointerCapture(e.pointerId); } catch { /* not capturable */ }
    drag.current = { mode: 'pan', sx: e.clientX, sy: e.clientY, v: view };
    setPanning(true);
  };
  const pointerMove = (e: PointerEvent<HTMLDivElement>) => {
    const d = drag.current;
    if (!d) return;
    const dx = e.clientX - d.sx, dy = e.clientY - d.sy;
    if (d.mode === 'pan') { setManual({ ...d.v, x: d.v.x + dx, y: d.v.y + dy }); return; }
    if (!d.moved && Math.hypot(dx, dy) < 4) return; // under 4 px counts as a click
    if (!d.moved) { d.moved = true; setMoving(d.key); }
    d.last = bound(d.key, d.ox + dx / z, d.oy + dy / z, snapGrid);
    p.onPlace(d.key, d.last, false);
  };
  const pointerUp = (cancelled: boolean) => {
    const d = drag.current;
    drag.current = null;
    if (!d) return;
    if (d.mode === 'pan') { setPanning(false); return; }
    if (d.moved) {
      setMoving(null);
      if (d.last) p.onPlace(d.key, d.last, true);
    } else if (!cancelled && d.key !== 'main') {
      p.onSelect(routeOfKey(d.key));
    }
  };
  const nudge = (key: string, e: KeyboardEvent) => {
    const step = snapGrid ? GRID : 8;
    const dirs: Record<string, [number, number]> = {
      ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step],
    };
    const v = dirs[e.key];
    if (!v) return;
    e.preventDefault();
    p.onPlace(key, bound(key, pos[key].x + v[0], pos[key].y + v[1], snapGrid), true);
  };

  // ---- Lines from the main node, with a pill at the midpoint ----
  const lines: { style: CSSProperties; flow: boolean }[] = [];
  const pills: { x: number; y: number; text: string; color: string; border: string }[] = [];
  const line = (a: Point, b: Point, bg: string, thick: number, flow: boolean, dur: string, zi: number) => {
    const s = segment(a, b);
    lines.push({
      flow,
      style: { ...s, height: thick, marginTop: -thick / 2, background: bg, animationDuration: dur, zIndex: zi },
    });
  };
  for (const c of cols) {
    const r = c.route;
    const mid = { x: (m.x + c.at.x) / 2, y: (m.y + c.at.y) / 2 };
    const pill = (text: string, color: string, border: string) => pills.push({ ...mid, text, color, border });
    if (!on) {
      line(m, c.at, C.off, 1.5, false, '1s', 1);
    } else if (r) {
      const rate = snap.rates[r.id] || 0;
      if (r.status === 'up' && r.settling) {
        line(m, c.at, dashed(C.warn, 70), 2, true, '1.6s', 1);
        pill(`back in ${fmtIn(settleLeft(r, snap.now))}`, C.warn, mix(C.warn, 40));
      } else if (r.status === 'up' && rate > 0) {
        line(m, c.at, flowing(mix(C.accent, 85)), 2 + Math.min(3, rate / 700), true, clamp(2.2 - rate / 1500, 0.45, 2.2).toFixed(2) + 's', 1);
        pill(fmtRate(rate), 'var(--accent-text)', mix(C.accent, 35));
      } else if (r.status === 'up') {
        line(m, c.at, mix(C.accent, 40), 1.5, false, '1s', 1);
      } else if (r.status === 'connecting') {
        line(m, c.at, dashed(C.warn, 80), 2, true, '1.6s', 1);
        pill('connecting…', C.warn, mix(C.warn, 40));
      } else if (r.status === 'failed') {
        line(m, c.at, dashed(C.danger, 75), 2, false, '1s', 1);
        pill(r.retryAt !== null ? `retry in ${fmtIn(r.retryAt - snap.now)}` : 'down', 'var(--danger-text)', mix(C.danger, 45));
      } else {
        line(m, c.at, C.off, 1.5, false, '1s', 1);
      }
    } else if (direct) {
      line(m, c.at, mix(C.warn, 60), 1.5, false, '1s', 1);
      if (c.apps.length) pill(`${c.apps.length} direct`, C.warn, mix(C.warn, 40));
    } else {
      line(m, c.at, dashed(C.danger, snap.flash ? 100 : 60), snap.flash ? 3 : 2, false, '1s', 1);
      if (c.apps.length) {
        if (snap.flash) pill('blocked attempt', 'oklch(0.80 0.16 25)', C.danger);
        else pill(`${c.apps.length} blocked`, 'var(--danger-text)', mix(C.danger, 45));
      }
    }
  }

  // ---- Fallback links between routes; animated while actually in use ----
  for (const r of routes) {
    if (!r.fallback) continue;
    const a = cols.find(c => c.routeId === r.id), b = cols.find(c => c.routeId === r.fallback);
    if (!a || !b) continue;
    const using = a.apps.filter(x => { const d = eff[x.id]?.dest; return x.running && d?.kind === 'route' && d.id !== r.id; }).length;
    const active = on && !usable(r) && using > 0 && !!resolve(routes, r.id);
    line(a.at, b.at, active ? flowing(mix(C.warn, 90)) : dashed(C.warn, on ? 45 : 25), active ? 2.5 : 1.5, active, '1.4s', 2);
    pills.push({
      x: (a.at.x + b.at.x) / 2, y: (a.at.y + b.at.y) / 2,
      text: active ? `fallback · ${plural(using, 'app')}` : 'fallback',
      color: active ? C.warn : 'oklch(0.72 0.06 85)', border: mix(C.warn, active ? 50 : 25),
    });
  }

  // ---- Drag apps and groups between routes (HTML5 drag and drop) ----
  const dropProps = (c: Col) => ({
    onDragOver: (e: DragEvent) => { e.preventDefault(); if (over !== c.key) setOver(c.key); },
    onDragLeave: (e: DragEvent) => {
      if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(null);
    },
    onDrop: (e: DragEvent) => {
      e.preventDefault();
      const data = e.dataTransfer.getData('text/plain') || dragging || '';
      setOver(null);
      setDragging(null);
      const [kind, id] = [data.slice(0, data.indexOf(':')), data.slice(data.indexOf(':') + 1)];
      if (kind === 'app' && id) p.onMoveApp(id, c.routeId);
      else if (kind === 'group' && id) p.onMoveGroup(id, c.routeId);
    },
  });
  const startItemDrag = (data: string, e: DragEvent) => {
    e.stopPropagation();
    e.dataTransfer.setData('text/plain', data);
    e.dataTransfer.effectAllowed = 'move';
    setDragging(data);
  };

  const fitted = !manual;
  const zoomBy = (f: number) => setManual(zoomAt(view, z * f, size.w / 2, size.h / 2));

  return (
    <div
      ref={mapRef}
      className={'map' + (panning ? ' panning' : spaceHeld ? ' pannable' : '')}
      style={{
        opacity: on ? 1 : 0.55,
        backgroundSize: `${GRID * z}px ${GRID * z}px`,
        backgroundPosition: `${view.x}px ${view.y}px`,
      }}
      onPointerDown={mapPointerDown}
      onPointerMove={pointerMove}
      onPointerUp={() => pointerUp(false)}
      onPointerCancel={() => pointerUp(true)}
    >
      <div className="world" style={{ transform: `translate(${view.x}px, ${view.y}px) scale(${z})` }}>
        {lines.map((l, i) => <div key={i} className={'line' + (l.flow ? ' flow' : '')} style={l.style} />)}
        {/* Below 50% the pills overlap cards; line thickness and dashes still carry the meaning. */}
        {z >= 0.5 && pills.map((b, i) => (
          <div key={i} className="pill" style={{ left: b.x, top: b.y, color: b.color, borderColor: b.border }}>{b.text}</div>
        ))}

        <button
          type="button"
          className="main-node"
          aria-label={`This device, ${snap.apps.length} apps, ${routes.length} routes. Arrow keys move it.`}
          style={{
            left: m.x - MAIN_HALF_W, top: m.y - MAIN_HALF_H, zIndex: moving === 'main' ? 25 : 15,
            cursor: moving === 'main' ? 'grabbing' : 'grab',
            borderColor: on ? mix(C.accent, 50) : undefined,
          }}
          onPointerDown={e => startDrag('main', e)}
          onKeyDown={e => nudge('main', e)}
        >
          <span className="main-icon" aria-hidden="true" style={{ background: on ? mix(C.accent, 14) : 'oklch(0.28 0.008 150)' }}>
            <span className="main-icon-inner" style={{ borderColor: on ? C.accent : C.muted }} />
          </span>
          <span className="node-body">
            <span className="node-title-row">
              <span className="node-name">This device</span>
              <span className="badge">GATE</span>
            </span>
            <span className="node-meta ellipsis">{snap.apps.length} apps · {routes.length} routes</span>
          </span>
          <span className="status-dot" style={{ background: on ? C.accent : C.muted }} />
        </button>

        {cols.map(c => (
          <RouteColumn
            key={c.key}
            col={c}
            snap={snap}
            query={q}
            selected={p.selected === c.routeId}
            isMoving={moving === c.key}
            isOver={over === c.key && !!dragging}
            dragging={dragging}
            dropProps={dropProps(c)}
            onPointerDown={e => startDrag(c.key, e)}
            onKeyboardSelect={() => p.onSelect(c.routeId)}
            onKeyDown={e => nudge(c.key, e)}
            onToggle={p.onToggleExpand}
            onItemDragStart={startItemDrag}
            onItemDragEnd={() => { setDragging(null); setOver(null); }}
          />
        ))}
      </div>

      <div className="zoom" role="group" aria-label="Zoom">
        <button type="button" className="zoom-btn" aria-label="Zoom out (Ctrl −)" disabled={z <= MIN_ZOOM + 1e-3} onClick={() => zoomBy(1 / 1.25)}>−</button>
        <span className="zoom-level mono" aria-live="polite">{Math.round(z * 100)}%</span>
        <button type="button" className="zoom-btn" aria-label="Zoom in (Ctrl =)" disabled={z >= MAX_ZOOM - 1e-3} onClick={() => zoomBy(1.25)}>+</button>
        <button type="button" className="zoom-fit" aria-pressed={fitted} title="Zoom to fit (Ctrl 0)" onClick={() => setManual(null)}>Fit</button>
      </div>

      <div className="legend" aria-hidden="true">
        <div><span className="legend-swatch" style={{ height: 3, borderRadius: 2, background: C.accent }} />Traffic</div>
        <div><span className="legend-swatch" style={{ background: `repeating-linear-gradient(90deg, ${C.warn} 0 4px, transparent 4px 7px)` }} />Fallback</div>
        <div><span className="legend-swatch" style={{ background: `repeating-linear-gradient(90deg, ${C.danger} 0 4px, transparent 4px 7px)` }} />Down or blocked</div>
        <div><span className="legend-swatch" style={{ background: C.off }} />Off</div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------

interface ColProps {
  col: {
    routeId: string; route: Route | null; key: string; at: Point; apps: App[];
    shown: Entry[]; hasMatch: boolean; open: boolean; hidden: number; up: boolean;
  };
  snap: Snapshot;
  query: string;
  selected: boolean;
  isMoving: boolean;
  isOver: boolean;
  dragging: string | null;
  dropProps: Pick<HTMLAttributes<HTMLDivElement>, 'onDragOver' | 'onDragLeave' | 'onDrop'>;
  onPointerDown: (e: PointerEvent<HTMLElement>) => void;
  onKeyboardSelect: () => void;
  onKeyDown: (e: KeyboardEvent) => void;
  onToggle: (key: string) => void;
  onItemDragStart: (data: string, e: DragEvent) => void;
  onItemDragEnd: () => void;
}

function RouteColumn(p: ColProps) {
  const { col: c, snap, query: q } = p;
  const on = snap.on;
  const direct = snap.policy === 'direct';
  const r = c.route;

  let tag: string, name: string, meta: string, statusLabel: string, statusColor: string, pulse = false;
  let tagColor: string | undefined, metaColor: string | undefined, cardBorder: string | undefined, treeLine: string;
  if (r) {
    const st = statusOf(r, on);
    tag = TYPES[r.type].tag;
    name = r.name;
    meta = metaOf(r, snap.now);
    statusLabel = st.label;
    statusColor = toneColor[st.tone];
    pulse = st.pulse;
    if (on && r.status === 'failed') { metaColor = 'var(--danger-text)'; cardBorder = mix(C.danger, 45); }
    if (on && r.settling) metaColor = C.warn;
    treeLine = on && usable(r) ? mix(C.accent, 45) : 'oklch(0.36 0.008 150)';
  } else {
    const color = !on ? C.muted : direct ? C.warn : C.danger;
    tag = 'NONE';
    tagColor = color;
    name = !on ? 'Unmanaged' : direct ? 'No route' : 'Blocked';
    meta = !on ? 'Gate is paused' : direct ? 'Falls back to direct' : 'No internet access';
    statusLabel = !on ? 'Paused' : direct ? 'Direct' : 'Blocked';
    statusColor = color;
    if (on && !direct) cardBorder = mix(C.danger, 45);
    treeLine = on ? mix(color, 50) : 'oklch(0.36 0.008 150)';
  }

  const top = c.up ? c.at.y + NODE_HALF_H + PAD : c.at.y - NODE_HALF_H - PAD;
  const dir = c.up ? 'column-reverse' : 'column';
  // Chevron points toward where the list will go when toggled.
  const chevronRot = c.open !== c.up ? '180deg' : '0deg';

  const chip = (row: AppRow, nested = false) => (
    <div key={row.app.id} className={'tree-row' + (nested ? ' nested' : '')} style={{ opacity: q && !row.match ? 0.4 : 1 }}>
      <div className="tree-tick" style={{ background: treeLine }} />
      <div
        className={'app-chip' + (row.match ? ' match' : '') + (row.app.running ? '' : ' stopped')}
        draggable
        onDragStart={e => p.onItemDragStart(`app:${row.app.id}`, e)}
        onDragEnd={p.onItemDragEnd}
        style={{ opacity: p.dragging === `app:${row.app.id}` ? 0.4 : undefined }}
      >
        <div className="app-initial" aria-hidden="true">{row.app.name[0]?.toUpperCase()}</div>
        <div className="app-text">
          <div className="app-name ellipsis">{row.app.name}</div>
          {row.note && <div className="app-note ellipsis" style={{ color: row.noteColor }}>{row.note}</div>}
        </div>
        {row.app.locked && <LockIcon title="Always protected" />}
      </div>
    </div>
  );

  return (
    <div
      className={'route-col' + (p.isOver ? ' drop-target' : '')}
      {...p.dropProps}
      style={{
        left: c.at.x - NODE_HALF_W, top, transform: c.up ? 'translateY(-100%)' : undefined,
        flexDirection: dir, zIndex: p.isMoving ? 25 : p.selected ? 22 : c.open ? 21 : 20,
        opacity: q && !c.hasMatch ? 0.35 : 1,
      }}
    >
      <button
        type="button"
        className="route-card"
        aria-label={`${name}, ${statusLabel}, ${plural(c.apps.length, 'app')}. Arrow keys move it.`}
        aria-pressed={p.selected}
        style={{ cursor: p.isMoving ? 'grabbing' : 'grab', borderColor: cardBorder }}
        onPointerDown={p.onPointerDown}
        // Pointer clicks are handled by the map on pointer-up; detail 0 means Enter/Space.
        onClick={e => { if (e.detail === 0) p.onKeyboardSelect(); }}
        onKeyDown={p.onKeyDown}
      >
        <span className="card-top">
          <span className="tag" style={tagColor ? { color: tagColor, borderColor: tagColor } : undefined}>{tag}</span>
          <span className="card-status" style={{ color: statusColor }}>
            {statusLabel}
            <span className={'status-dot' + (pulse ? ' pulse' : '')} style={{ background: statusColor }} />
          </span>
        </span>
        <span className="card-body">
          <span className="node-name ellipsis">{name}</span>
          <span className="node-meta ellipsis" style={metaColor ? { color: metaColor } : undefined}>{meta}</span>
        </span>
      </button>

      <div className="tree" style={{ borderLeftColor: treeLine, flexDirection: dir }}>
        {c.shown.map(e => {
          if (e.kind === 'app') return chip(e.row);
          const g = e.group;
          const data = `group:${g.id}`;
          const rows = [
            <div key={g.id} className="tree-row" style={{ opacity: q && !e.match ? 0.4 : 1 }}>
              <div className="tree-tick" style={{ background: treeLine }} />
              <div
                className={'app-chip group-chip' + (e.match ? ' match' : '')}
                draggable
                onDragStart={ev => p.onItemDragStart(data, ev)}
                onDragEnd={p.onItemDragEnd}
                style={{ opacity: p.dragging === data ? 0.4 : undefined }}
              >
                <div className="app-initial group-initial" aria-hidden="true">{e.members.length}</div>
                <div className="app-text">
                  <div className="app-name ellipsis">{g.name}</div>
                  <div className="app-note ellipsis" style={{ color: C.muted }}>group</div>
                </div>
                <button
                  type="button"
                  className="group-toggle"
                  aria-expanded={e.open}
                  aria-label={`${e.open ? 'Hide' : 'Show'} ${plural(e.members.length, 'app')} in ${g.name}`}
                  onClick={() => p.onToggle(e.key)}
                >
                  <span className="chevron" aria-hidden="true" style={{ transform: `rotate(${e.open !== c.up ? '180deg' : '0deg'})` }}>▼</span>
                </button>
              </div>
            </div>,
          ];
          if (e.open) rows.push(...e.members.map(m => chip(m, true)));
          return rows;
        })}
        {c.hidden > 0 && !c.hasMatch && (
          <div className="tree-row">
            <div className="tree-tick" style={{ background: treeLine }} />
            <button type="button" className="more-btn" aria-expanded={c.open} onClick={() => p.onToggle(c.key)}>
              <span className="chevron" aria-hidden="true" style={{ transform: `rotate(${chevronRot})` }}>▼</span>
              {c.open ? 'Show less' : `${c.hidden} more`}
            </button>
          </div>
        )}
        {!c.apps.length && (
          <div className="tree-row">
            <div className="tree-tick" style={{ background: treeLine }} />
            <div className="empty-note">No apps — drop one here</div>
          </div>
        )}
      </div>
    </div>
  );
}

export function LockIcon({ title }: { title?: string }) {
  return (
    <svg className="lock-icon" width="12" height="12" viewBox="0 0 12 12" aria-hidden={title ? undefined : true} role={title ? 'img' : undefined}>
      {title && <title>{title}</title>}
      <rect x="2" y="5.5" width="8" height="5.5" rx="1.2" fill="currentColor" />
      <path d="M3.8 5.5V4a2.2 2.2 0 0 1 4.4 0v1.5" fill="none" stroke="currentColor" strokeWidth="1.3" />
    </svg>
  );
}
