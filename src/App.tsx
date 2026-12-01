import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from './api';
import type { ImportedConfig, Point, Policy, RouteType, ServiceStatus, Size, Snapshot } from './types';
import { defaultPositions, directRoute, fmtRate, freeSpot, keepOnlineThenBlock, plural, tidyPositions, wouldLoseNetwork } from './logic';
import { RouteMap } from './components/RouteMap';
import { DetailPanel } from './components/DetailPanel';
import { AddRouteDialog } from './components/AddRouteDialog';
import { GroupsDialog } from './components/GroupsDialog';
import { ServiceDown, SYSTEM_SOCKET, REMOVE_RULES } from './components/ServiceDown';
import { WelcomeDialog } from './components/WelcomeDialog';
import { BlockDialog } from './components/BlockDialog';

export function App() {
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [service, setService] = useState<ServiceStatus | null>(null);
  const [size, setSize] = useState<Size | null>(null);
  const [pos, setPos] = useState<Record<string, Point> | null>(null);
  const [savedPos, setSavedPos] = useState<Record<string, Point> | null | undefined>(undefined);
  const [snapGrid, setSnapGrid] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [groupsOpen, setGroupsOpen] = useState(false);
  // First run (decision 18): the welcome card, reopened from the toolbar, the
  // route added from it (being tested), and the Block question.
  const [welcomeAgain, setWelcomeAgain] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);
  const [welcomeDone, setWelcomeDone] = useState(false);
  const [blockAsk, setBlockAsk] = useState(false);
  const [fitSignal, setFitSignal] = useState(0);
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [savedShown, setSavedShown] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // A view preference, kept per device like the layout.
  const [showBackground, setShowBackground] = useState(() => localStorage.getItem('gate.showBackground') === '1');
  const toggleBackground = () => setShowBackground(v => {
    localStorage.setItem('gate.showBackground', v ? '0' : '1');
    return !v;
  });
  const savedTimer = useRef<number>();
  const errorTimer = useRef<number>();

  const fail = useCallback((e: unknown) => {
    setError(String(e));
    window.clearTimeout(errorTimer.current);
    errorTimer.current = window.setTimeout(() => setError(null), 4000);
  }, []);
  const call = useCallback((p: Promise<unknown>) => { p.catch(fail); }, [fail]);

  // Start at login, hidden in the tray (decision 17): an autostart entry, not a setting of gated's.
  const [autostart, setAutostart] = useState<boolean | null>(null);
  useEffect(() => { api.autostart().then(setAutostart, () => setAutostart(null)); }, []);
  const toggleAutostart = () => {
    if (autostart === null) return;
    api.setAutostart(!autostart).then(() => setAutostart(!autostart), fail);
  };

  // Backend state: initial snapshot, then a push on every change and every tick.
  // Plus whether the Gate service is reachable at all.
  useEffect(() => {
    const unlisten: (() => void)[] = [];
    let cancelled = false;
    const keep = (u: () => void) => { if (cancelled) u(); else unlisten.push(u); };
    api.onSnapshot(setSnap).then(keep);
    api.onServiceStatus(setService).then(keep);
    // A pushed snapshot may already have arrived; never replace it with null.
    api.snapshot().then(s => { if (s) setSnap(cur => cur ?? s); }).catch(fail);
    api.serviceStatus().then(s => setService(cur => cur ?? s)).catch(fail);
    api.loadLayout()
      .then(l => {
        setSavedPos(l ? l.pos : null);
        if (l) setSnapGrid(l.snap);
      })
      .catch(() => setSavedPos(null));
    return () => { cancelled = true; unlisten.forEach(u => u()); };
  }, [fail]);

  // Positions are placed once both the map size and the saved layout are known.
  useEffect(() => {
    if (pos || !size || !snap || savedPos === undefined) return;
    const base = defaultPositions(snap.routes.map(r => r.id), size, snapGrid);
    setPos({ ...base, ...(savedPos ?? {}) });
  }, [pos, size, snap, savedPos, snapGrid]);

  const persist = useCallback((p: Record<string, Point>, snapOn: boolean) => {
    api.saveLayout({ pos: p, snap: snapOn })
      .then(() => {
        setSavedShown(true);
        window.clearTimeout(savedTimer.current);
        savedTimer.current = window.setTimeout(() => setSavedShown(false), 2000);
      })
      .catch(fail);
  }, [fail]);

  // Every route needs a position (e.g. one added elsewhere). Positions are map
  // units and never change with the window; the map zooms to fit instead.
  const shown = useMemo(() => {
    if (!pos || !snap) return null;
    const out: Record<string, Point> = { ...pos };
    snap.routes.forEach((r, i) => { if (!out[r.id]) out[r.id] = freeSpot(pos.main, i, snapGrid); });
    return out;
  }, [pos, snap, snapGrid]);

  // The welcome card: for a new user until they skip or finish it (saved by
  // gated), or when reopened. Hidden while the add-route dialog is over it.
  const welcomeOpen = !!snap && ((!snap.welcomed && !welcomeDone) || welcomeAgain);
  const closeWelcome = useCallback(() => {
    setWelcomeAgain(false);
    setWelcomeDone(true);
    setTesting(null);
    if (snap && !snap.welcomed) api.setWelcomed(true).catch(fail);
  }, [snap, fail]);

  // Esc closes a dialog first, then the panel, then clears the search.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (adding) setAdding(false);
      else if (blockAsk) setBlockAsk(false);
      else if (welcomeOpen) closeWelcome();
      else if (groupsOpen) setGroupsOpen(false);
      else if (selected !== null) setSelected(null);
      else if (query) setQuery('');
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [adding, blockAsk, welcomeOpen, closeWelcome, groupsOpen, selected, query]);

  // A selected route that disappears (deleted) closes the panel.
  useEffect(() => {
    if (snap && selected && !snap.routes.some(r => r.id === selected)) setSelected(null);
  }, [snap, selected]);

  const onMapSize = useCallback((s: Size) => setSize(prev => (prev && prev.w === s.w && prev.h === s.h ? prev : s)), []);

  const offline = !!service && !service.connected;
  if (!snap) return <div className="window">{offline && <ServiceDown status={service} />}</div>;

  const routes = snap.routes;
  const direct = snap.policy === 'direct';
  const total = Object.values(snap.rates).reduce((a, b) => a + b, 0);
  // Counts are of running apps: a stopped app isn't sending anything.
  const running = snap.apps.filter(a => a.running);
  const destOf = (id: string) => snap.effective[id]?.dest.kind;
  const blockedNow = running.filter(a => destOf(a.id) === 'blocked').length;
  const heldNow = running.filter(a => destOf(a.id) === 'held').length;
  const directNow = direct ? running.filter(a => !snap.effective[a.id]?.routeId).length : 0;
  const down = routes.filter(r => r.status === 'failed');
  const parts: string[] = [];
  if (blockedNow) parts.push(`${plural(blockedNow, 'app')} blocked`);
  if (heldNow) parts.push(`${heldNow} waiting for a route`);
  if (directNow) parts.push(`${directNow} using direct`);
  if (down.length) parts.push(down.length === 1 ? `${down[0].name} is down` : `${down.length} routes are down`);
  // A connected route with no DNS server silently breaks its apps' lookups; say so.
  const noDns = routes.filter(r => r.status === 'up' && snap.dns[r.id]?.kind === 'blocked');
  if (noDns.length) parts.push(noDns.length === 1 ? `${noDns[0].name} has no DNS server` : `${noDns.length} routes have no DNS server`);
  const locked = snap.apps.filter(a => a.locked).length;
  const pausedText = 'All traffic passes unmanaged'
    + (locked ? ` · ${plural(locked, 'protected app')} stay${locked === 1 ? 's' : ''} blocked` : '');

  const placeNode = (key: string, p: Point, save: boolean) => {
    if (!pos) return;
    const next = { ...pos, [key]: p };
    setPos(next);
    if (save) persist(next, snapGrid);
  };

  const tidy = () => {
    if (!size) return;
    const next = tidyPositions([...routes.map(r => r.id), 'none'], size, snapGrid);
    setPos(next);
    setExpanded({});
    setFitSignal(n => n + 1);
    persist(next, snapGrid);
  };

  const toggleSnap = () => {
    const v = !snapGrid;
    setSnapGrid(v);
    if (pos) persist(pos, v);
  };

  const resetLayout = () => {
    call(api.resetLayout());
    if (size) setPos(defaultPositions(routes.map(r => r.id), size, snapGrid));
    setExpanded({});
    setFitSignal(n => n + 1);
  };

  const placeNew = (id: string) => {
    if (!pos) return;
    const next = { ...pos, [id]: freeSpot(pos.main, routes.length, snapGrid) };
    setPos(next);
    persist(next, snapGrid);
  };

  const addRoute = async (kind: RouteType, name: string, config: ImportedConfig | null) => {
    try {
      const id = await api.addRoute(kind, name, config);
      setAdding(false);
      placeNew(id);
      if (welcomeOpen) {
        // From the welcome card: connect it once, so the card shows whether
        // it works before any app goes onto it (decision 18).
        setTesting(id);
        call(api.connect(id));
      } else {
        setSelected(id);
      }
    } catch (e) {
      fail(e);
    }
  };

  // Block asks first when running apps would lose the network (decision 18).
  const losing = wouldLoseNetwork(snap);
  const choosePolicy = (p: Policy) => {
    if (p === 'block' && snap.policy === 'direct' && losing.length) setBlockAsk(true);
    else call(api.setPolicy(p));
  };
  const blockAll = async () => {
    try {
      await api.setPolicy('block');
      setBlockAsk(false);
    } catch (e) {
      fail(e);
    }
  };
  // Moves them to a Direct route first, then blocks (logic.ts).
  const keepOnline = async () => {
    try {
      const added = await keepOnlineThenBlock(snap, api);
      if (added) placeNew(added);
      setBlockAsk(false);
    } catch (e) {
      fail(e);
    }
  };

  const deleteRoute = (id: string) => {
    setSelected(null);
    call(api.deleteRoute(id));
    if (pos) {
      const next = { ...pos };
      delete next[id];
      setPos(next);
      persist(next, snapGrid);
    }
  };

  const q = query.trim().toLowerCase();
  const matches = q ? snap.apps.filter(a => a.name.toLowerCase().includes(q)).length : 0;

  return (
    <div className="window">
      <header className="statusbar">
        <button
          type="button"
          className="switch"
          disabled={offline}
          aria-label="Gate on or off"
          aria-pressed={snap.on}
          onClick={() => call(api.setOn(!snap.on))}
        >
          <span className="switch-knob" />
        </button>
        <div className="status-text">
          <div className="status-title">{snap.on ? 'Gate is on' : 'Gate is paused'}</div>
          <div className="status-sub ellipsis">
            {snap.on ? (parts.length ? parts.join(' · ') : 'Every app has a working route') : pausedText}
          </div>
        </div>
        <div className="throughput">
          <div className="label">Throughput</div>
          <div className="throughput-value" style={{ color: snap.on && total > 0 ? 'var(--accent-text)' : 'var(--muted)' }}>
            {snap.on ? fmtRate(total) : '—'}
          </div>
        </div>
        <button type="button" className="btn-add" disabled={offline} onClick={() => setAdding(true)}>
          <span className="btn-add-plus" aria-hidden="true">+</span>Add route
        </button>
      </header>

      <div className="toolbar">
        <div className="label">Routes</div>
        <button type="button" className="tool" onClick={tidy}>Tidy up</button>
        <button type="button" className="tool" aria-pressed={snapGrid} onClick={toggleSnap}>
          <span className="tool-check" aria-hidden="true" />Snap to grid
        </button>
        <button type="button" className="tool tool-ghost" onClick={resetLayout}>Reset</button>
        <div className="tool-sep" aria-hidden="true" />
        <button type="button" className="tool" onClick={() => setGroupsOpen(true)}>Groups</button>
        <button type="button" className="tool" onClick={() => setWelcomeAgain(true)}>Getting started</button>
        {snap.apps.some(a => a.background) && (
          <button
            type="button"
            className="tool"
            aria-pressed={showBackground}
            title="Daemons and services: routable, but rarely what you're looking for"
            onClick={toggleBackground}
          >
            <span className="tool-check" aria-hidden="true" />
            Background apps ({snap.apps.filter(a => a.background).length})
          </button>
        )}
        <div className="tool-sep" aria-hidden="true" />
        <button
          type="button"
          className="tool"
          aria-pressed={autostart === true}
          disabled={autostart === null}
          title="Start Gate hidden in the tray when you log in. The Gate service protects you either way."
          onClick={toggleAutostart}
        >
          <span className="tool-check" aria-hidden="true" />Start at login
        </button>
        <div className="saved" aria-live="polite" style={{ opacity: savedShown ? 1 : 0 }}>
          {savedShown ? 'Layout saved' : ''}
        </div>
        <div className="spacer" />
        <div className="match-count" aria-live="polite">
          {q ? (matches ? `${matches} match${matches > 1 ? 'es' : ''}` : 'No matches') : ''}
        </div>
        <div className="search">
          <span className="search-icon" aria-hidden="true" />
          <input
            type="search"
            aria-label="Find an app"
            placeholder="Find an app"
            value={query}
            onChange={e => setQuery(e.target.value)}
            onKeyDown={e => { if (e.key === 'Escape') { e.stopPropagation(); setQuery(''); } }}
          />
          {q && (
            <button type="button" className="search-clear" aria-label="Clear search" onClick={() => setQuery('')}>×</button>
          )}
        </div>
      </div>

      {offline && (
        <div className="offline-banner" role="status">
          <span className="status-dot pulse" aria-hidden="true" />
          <span className="ellipsis">{service.detail ?? 'Lost the connection to the Gate service'}</span>
          <span className="offline-note">
            Showing the last known state. Changes are paused until it's back.
            {(service.socket ?? SYSTEM_SOCKET) === SYSTEM_SOCKET && <> No network meanwhile? <span className="mono">{REMOVE_RULES}</span></>}
          </span>
        </div>
      )}
      <div className={'map-wrap' + (offline ? ' offline' : '')} aria-disabled={offline || undefined}>
        <RouteMap
          snap={snap}
          pos={shown}
          snapGrid={snapGrid}
          onSize={onMapSize}
          size={size}
          selected={selected}
          onSelect={id => setSelected(cur => (cur === id ? null : id))}
          onPlace={placeNode}
          query={q}
          expanded={expanded}
          onToggleExpand={id => setExpanded(e => ({ ...e, [id]: !e[id] }))}
          onMoveApp={(appId, routeId) => call(api.moveApp(appId, routeId))}
          onMoveGroup={(groupId, routeId) => call(api.setGroupRoute(groupId, routeId))}
          fitSignal={fitSignal}
          showBackground={showBackground}
        />
        {selected !== null && (
          <DetailPanel
            key={selected}
            snap={snap}
            selected={selected}
            onClose={() => setSelected(null)}
            call={call}
            onDelete={deleteRoute}
            onChoosePolicy={choosePolicy}
          />
        )}
      </div>

      {welcomeOpen && !adding && (
        <WelcomeDialog
          snap={snap}
          testing={testing}
          onAddRoute={() => setAdding(true)}
          onRetry={id => call(api.connect(id))}
          onClose={closeWelcome}
        />
      )}
      {blockAsk && (
        <BlockDialog
          apps={losing}
          directName={directRoute(snap)?.name ?? null}
          onKeepOnline={keepOnline}
          onBlockAll={blockAll}
          onCancel={() => setBlockAsk(false)}
        />
      )}
      {adding && <AddRouteDialog onCancel={() => setAdding(false)} onAdd={addRoute} />}
      {groupsOpen && <GroupsDialog snap={snap} call={call} onClose={() => setGroupsOpen(false)} />}
      {error && <div className="error-toast" role="alert">{error}</div>}
    </div>
  );
}

