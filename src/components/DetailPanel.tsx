import { useEffect, useRef, useState } from 'react';
import { api } from '../api';
import type { App, AppKind, ConnectMode, LanMode, Policy, Route, Snapshot } from '../types';
import { C, MAX_NAME, TYPES, fmtBytes, fmtRate, hasLatency, metaOf, mix, plural, reaches, resolve, statusOf, toneColor } from '../logic';
import { inGroup } from './GroupsDialog';
import { LockIcon } from './RouteMap';
import { AppIcon } from './AppIcon';

interface Props {
  snap: Snapshot;
  /** Route id, or '' for the Blocked / No route node. */
  selected: string;
  onClose: () => void;
  call: (p: Promise<unknown>) => void;
  onDelete: (id: string) => void;
  /** Choosing a policy; Block may ask first (decision 18). */
  onChoosePolicy: (policy: Policy) => void;
}

const KIND_LABEL: Record<AppKind, string> = { desktop: '', flatpak: 'Flatpak', service: 'Service', cli: 'CLI' };

const CONNECT_HINT: Record<ConnectMode, string> = {
  always: 'Kept up while Gate runs, and reconnected when Gate starts.',
  demand: 'Connects when one of its apps starts, and disconnects after 5 min with none running. Apps wait while it connects.',
  manual: 'Connects only when you press Connect.',
};

export function DetailPanel({ snap, selected, onClose, call, onDelete, onChoosePolicy }: Props) {
  const ref = useRef<HTMLElement>(null);
  const route = selected ? snap.routes.find(r => r.id === selected) ?? null : null;
  const [draftName, setDraftName] = useState(route?.name ?? '');

  // Move focus into the panel when it opens, and back where it was when it closes.
  // The panel is not modal (the map stays usable), so focus is not trapped.
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    return () => { if (prev && document.contains(prev)) prev.focus(); };
  }, []);

  if (selected && !route) return null;

  const on = snap.on;
  const direct = snap.policy === 'direct';
  const apps = snap.apps.filter(a => (snap.effective[a.id]?.routeId ?? '') === selected);
  const groups = route ? snap.groups.filter(g => g.routeId === route.id) : [];

  let tag: string, tagColor: string | undefined, name: string, meta: string, metaColor: string | undefined;
  let statusLabel: string, statusColor: string, pulse = false;
  if (route) {
    const st = statusOf(route, on);
    tag = TYPES[route.type].tag;
    name = route.name;
    meta = metaOf(route, snap.now);
    metaColor = !on ? undefined : route.status === 'failed' ? 'var(--danger-text)' : route.settling ? C.warn : undefined;
    statusLabel = st.label;
    statusColor = toneColor[st.tone];
    pulse = st.pulse;
  } else {
    const color = !on ? C.muted : direct ? C.warn : C.danger;
    tag = 'NONE';
    tagColor = color;
    name = !on ? 'Unmanaged' : direct ? 'No route' : 'Blocked';
    meta = !on ? 'Gate is paused' : direct ? 'Falls back to direct' : 'No internet access';
    statusLabel = !on ? 'Paused' : direct ? 'Direct' : 'Blocked';
    statusColor = color;
  }

  const commitName = () => {
    const n = draftName.trim();
    if (route && n && n !== route.name) call(api.renameRoute(route.id, n));
    else if (route) setDraftName(route.name);
  };

  return (
    <aside ref={ref} className="panel" aria-label={`${name} details`} tabIndex={-1}>
      <div className="panel-head">
        <span className="tag" style={tagColor ? { color: tagColor, borderColor: tagColor } : undefined}>{tag}</span>
        <span className="status-pill" style={{ color: statusColor, background: mix(statusColor, 14) }}>
          <span className={'status-dot' + (pulse ? ' pulse' : '')} style={{ background: statusColor }} />
          {statusLabel}
        </span>
        <div className="spacer" />
        <button type="button" className="icon-btn" aria-label="Close details" onClick={onClose}>×</button>
      </div>

      <div className="panel-title">
        {route ? (
          <label className="field" style={{ gap: 4 }}>
            <span className="label">Name</span>
            <input
              className="name-input"
              maxLength={MAX_NAME}
              value={draftName}
              onChange={e => setDraftName(e.target.value)}
              onBlur={commitName}
              onKeyDown={e => { if (e.key === 'Enter') e.currentTarget.blur(); }}
            />
          </label>
        ) : (
          <div style={{ fontSize: 18, fontWeight: 600 }}>{name}</div>
        )}
        <div className="mono" style={{ fontSize: 12, color: metaColor ?? 'var(--muted)' }}>{meta}</div>
      </div>

      {route ? <RouteSection snap={snap} routeId={route.id} call={call} /> : <PolicySection policy={snap.policy} onChoose={onChoosePolicy} />}

      {groups.length > 0 && (
        <>
          <div className="apps-head">
            <span className="label">Groups</span>
            <span className="apps-count">{plural(groups.length, 'group')}</span>
          </div>
          <div className="panel-apps">
            {groups.map(g => (
              <div key={g.id} className="panel-app">
                <div className="app-initial group-initial" aria-hidden="true">{snap.apps.filter(a => inGroup(g, a)).length}</div>
                <div className="panel-app-text">
                  <div className="panel-app-name ellipsis">{g.name}</div>
                  <div className="panel-app-sub ellipsis">{g.kind === 'category' ? 'built-in group' : 'your group'}</div>
                </div>
                <select aria-label={`Route for group ${g.name}`} value={g.routeId} onChange={e => call(api.setGroupRoute(g.id, e.target.value))}>
                  <option value="">Not assigned</option>
                  {snap.routes.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
                </select>
              </div>
            ))}
          </div>
        </>
      )}

      <div className="apps-head">
        <span className="label">Apps</span>
        <span className="apps-count">{plural(apps.length, 'app')}</span>
      </div>
      <div className="panel-apps">
        {apps.map(a => <AppRow key={a.id} snap={snap} app={a} call={call} />)}
        {!apps.length && <div className="empty-note" style={{ padding: '6px 0' }}>No apps yet. Drag one or a group onto this route on the map.</div>}
      </div>

      <div style={{ flex: 1, minHeight: 20 }} />
      {route && (
        <div className="panel-foot">
          <button type="button" className="danger-btn" onClick={() => onDelete(route.id)}>Delete route</button>
          <div className="foot-note">Its apps move to their group's route, or to {direct ? 'No route (direct)' : 'Blocked'}</div>
        </div>
      )}
    </aside>
  );
}

function AppRow({ snap, app: a, call }: { snap: Snapshot; app: App; call: Props['call'] }) {
  const eff = snap.effective[a.id];
  const via = eff?.group ? snap.groups.find(g => g.id === eff.group) : undefined;
  // The group this app would follow without its own choice.
  const fallbackGroup = a.routeId !== null ? snap.groups.find(g => g.routeId && inGroup(g, a)) : undefined;
  const sub = [
    KIND_LABEL[a.kind],
    via ? `via group ${via.name}` : a.routeId !== null && fallbackGroup ? 'own choice' : '',
    a.running ? '' : 'not running',
  ].filter(Boolean).join(' · ');

  return (
    <div className="panel-app">
      <AppIcon app={a} />
      <div className="panel-app-text">
        <div className="panel-app-name ellipsis" title={a.appId}>{a.name}</div>
        {(sub || fallbackGroup) && (
          <div className="panel-app-sub ellipsis">
            {sub}
            {fallbackGroup && (
              <button type="button" className="inline-link" onClick={() => call(api.moveApp(a.id, null))}>
                Reset to {fallbackGroup.name}
              </button>
            )}
          </div>
        )}
      </div>
      <button
        type="button"
        className="lock-btn"
        aria-pressed={a.locked}
        aria-label={`Always protect ${a.name}`}
        title={a.locked ? 'Always protected: stays blocked while Gate is paused' : 'Not protected while Gate is paused'}
        onClick={() => call(api.setLocked(a.id, !a.locked))}
      >
        <LockIcon />
      </button>
      <select aria-label={`Route for ${a.name}`} value={eff?.routeId ?? ''} onChange={e => call(api.moveApp(a.id, e.target.value))}>
        <option value="">No route</option>
        {snap.routes.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
      </select>
    </div>
  );
}

function RouteSection({ snap, routeId, call }: { snap: Snapshot; routeId: string; call: Props['call'] }) {
  const routes = snap.routes;
  const r = routes.find(x => x.id === routeId)!;
  const isUp = r.status === 'up', busy = r.status === 'connecting';
  const rate = snap.rates[r.id] || 0;
  const fbTarget = r.fallback ? routes.find(x => x.id === r.fallback) ?? null : null;
  // Where this route's apps would go if it went down now.
  const fbResolved = resolve(routes.map(x => (x.id === r.id ? { ...x, status: 'failed' as const } : x)), r.id);
  const fallbackOptions = [
    { value: '', label: 'Block its traffic' },
    ...routes.filter(x => x.id !== r.id && !reaches(routes, x.id, r.id)).map(x => ({ value: x.id, label: `Use ${x.name}` })),
  ];
  const note = !fbTarget
    ? 'Apps on this route lose internet access while it is down. Nothing leaks.'
    : fbResolved
      ? `Apps switch to ${fbResolved.name}${fbResolved.id !== fbTarget.id ? ` (via ${fbTarget.name})` : ''}. New connections come back 10 s after this route returns; running ones stay put until they close.`
      : `${fbTarget.name} is down too, so apps would be blocked right now.`;
  const stats = [
    ['Server', r.server],
    ['Latency', isUp && hasLatency(r) ? `${r.latency} ms` : '—'],
    ['Throughput', isUp && snap.on ? fmtRate(rate) : '—'],
    ['Data today', fmtBytes(snap.today[r.id] || 0)],
  ];
  const action = busy ? 'Cancel' : isUp ? 'Disconnect' : r.status === 'failed' ? 'Retry now' : 'Connect';

  return (
    <div className="panel-section">
      <button
        type="button"
        className={'action-btn' + (isUp || busy ? '' : ' primary')}
        onClick={() => call(isUp || busy ? api.disconnect(r.id) : api.connect(r.id))}
      >
        {action}
      </button>

      {r.type === 'ovpn' && <SignInField key={r.id} route={r} />}

      <div className="stats">
        {stats.map(([label, value]) => (
          <div key={label} className="stat">
            <div className="stat-label">{label}</div>
            <div className="stat-value ellipsis">{value}</div>
          </div>
        ))}
      </div>

      <label className="field">
        <span className="label">Connect</span>
        <select className="select" value={r.connect} onChange={e => call(api.setConnectMode(r.id, e.target.value as ConnectMode))}>
          <option value="always">Always</option>
          <option value="demand">On demand</option>
          <option value="manual">Manually</option>
        </select>
        <span className="hint">
          {r.userOff ? 'You disconnected this route, so it stays off until you press Connect. ' : ''}
          {CONNECT_HINT[r.connect]}
        </span>
      </label>

      <label className="field">
        <span className="label">If this route goes down</span>
        <select className="select" value={r.fallback} onChange={e => call(api.setFallback(r.id, e.target.value))}>
          {fallbackOptions.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <span className="hint">{note}</span>
      </label>

      {r.type === 'direct' ? (
        <div className="field">
          <span className="label">DNS and local network</span>
          <span className="hint">The Direct route uses your system DNS and always reaches the local network.</span>
        </div>
      ) : (
        <>
          <DnsField key={r.id} snap={snap} route={r} call={call} />
          <LanField route={r} call={call} />
        </>
      )}
    </div>
  );
}

/**
 * An OpenVPN route's username and password (7.2). Open when the server
 * refused them or none are stored yet; otherwise behind "Change". gated
 * never sends them back, so the fields always start empty.
 */
function SignInField({ route: r }: { route: Route }) {
  const needed = r.status === 'failed' && r.errorKind === 'auth';
  const [open, setOpen] = useState(needed);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  useEffect(() => { if (needed) setOpen(true); }, [needed]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await api.setCredentials(r.id, username, password);
      setPassword('');
      setSaved(true);
      setOpen(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  };

  if (!open) {
    return (
      <div className="field">
        <span className="label">Sign-in</span>
        <span className="hint">
          {saved ? 'Username and password saved. ' : 'Gate keeps this profile\'s username and password and never shows them again. '}
          <button type="button" className="link-btn" onClick={() => { setOpen(true); setSaved(false); }}>Change</button>
        </span>
      </div>
    );
  }
  return (
    <form className="field" onSubmit={save} aria-labelledby={`signin-${r.id}`}>
      <span className="label" id={`signin-${r.id}`}>Sign-in</span>
      <span className="hint" style={needed ? { color: 'var(--danger-text)' } : undefined}>
        {needed ? `${r.error}. ` : ''}For Proton, use the OpenVPN username and password from your account page (not your Proton login).
      </span>
      <input className="text-input" aria-label="Username" placeholder="Username" autoComplete="off" spellCheck={false} value={username} onChange={e => setUsername(e.target.value)} />
      <input className="text-input" aria-label="Password" placeholder="Password" type="password" autoComplete="off" value={password} onChange={e => setPassword(e.target.value)} />
      {error && <div className="config-error" role="alert">{error}</div>}
      <div style={{ display: 'flex', gap: 8 }}>
        <button type="submit" className="btn primary" disabled={saving || !username.trim()}>{needed ? 'Save and connect' : 'Save'}</button>
        {!needed && <button type="button" className="btn" onClick={() => { setOpen(false); setPassword(''); setError(null); }}>Cancel</button>}
      </div>
    </form>
  );
}

/** Decision 9: each route's lookups go to its own server, through the tunnel. */
function DnsField({ snap, route: r, call }: { snap: Snapshot; route: Route; call: Props['call'] }) {
  if (r.type === 'tor') return <TorDnsField snap={snap} route={r} />;
  return <TunnelDnsField snap={snap} route={r} call={call} />;
}

/** Tor carries TCP only, so its own resolver is the only one: nothing to choose (7.4). */
function TorDnsField({ snap, route: r }: { snap: Snapshot; route: Route }) {
  const up = r.status === 'up' && snap.dns[r.id]?.kind === 'server';
  return (
    <div className="field">
      <span className="label">DNS</span>
      <span className="hint" style={up ? undefined : { color: 'var(--danger-text)' }}>
        {up
          ? 'Lookups go to Tor, which resolves them at the exit. .onion addresses work.'
          : 'Lookups go to Tor once it has connected. Until then, lookups from this route\'s apps are blocked.'}
      </span>
      <ResolvedNotice snap={snap} />
    </div>
  );
}

function TunnelDnsField({ snap, route: r, call }: { snap: Snapshot; route: Route; call: Props['call'] }) {
  // Choosing Custom without a stored server only shows the input; nothing changes until one is entered.
  const [pendingCustom, setPendingCustom] = useState(false);
  const [draft, setDraft] = useState(r.dnsServer ?? '');
  const mode = pendingCustom ? 'custom' : r.dns;
  const target = snap.dns[r.id];

  const choose = (m: string) => {
    if (m === 'custom' && !r.dnsServer) { setPendingCustom(true); return; }
    setPendingCustom(false);
    call(api.setDns(r.id, m as 'tunnel' | 'custom', null));
  };
  const commit = () => {
    const v = draft.trim();
    if (!v || v === r.dnsServer) { if (!v) setDraft(r.dnsServer ?? ''); return; }
    setPendingCustom(false);
    call(api.setDns(r.id, 'custom', v));
  };

  const tunnelLabel = r.tunnelDns ? `Tunnel's own (${r.tunnelDns})` : "Tunnel's own";
  let hint: string, warn = false;
  if (pendingCustom) hint = 'Enter the server address. Until then this route keeps its current DNS.';
  else if (target?.kind === 'blocked') {
    warn = true;
    hint = r.dns === 'tunnel'
      ? r.type === 'ovpn'
        ? 'OpenVPN sends its DNS server when it connects. Until then, lookups from this route\'s apps are blocked.'
        : 'This tunnel doesn\'t provide a DNS server, so lookups from its apps are blocked. Enter a custom server.'
      : 'No server set, so lookups from this route\'s apps are blocked.';
  } else {
    hint = `Lookups go to ${target?.kind === 'server' ? target.server : 'this server'} through the tunnel, with the app. .local names work only through avahi.`;
    // NetShield is Proton's DNS filtering: it lives in Proton's resolver (7.6).
    if (r.type === 'proton' && mode === 'custom') hint += ' NetShield and Proton\'s own DNS protection work through Proton\'s resolver, so they don\'t apply with a custom server.';
  }

  return (
    <div className="field">
      <label className="label" htmlFor={`dns-${r.id}`}>DNS</label>
      <select id={`dns-${r.id}`} className="select" value={mode} onChange={e => choose(e.target.value)}>
        <option value="tunnel">{tunnelLabel}</option>
        <option value="custom">Custom server</option>
      </select>
      {mode === 'custom' && (
        <input
          className="text-input mono"
          aria-label="Custom DNS server"
          placeholder="e.g. 9.9.9.9"
          value={draft}
          autoFocus={pendingCustom}
          onChange={e => setDraft(e.target.value)}
          onBlur={commit}
          onKeyDown={e => { if (e.key === 'Enter') e.currentTarget.blur(); }}
        />
      )}
      <span className="hint" style={warn ? { color: 'var(--danger-text)' } : undefined}>{hint}</span>
      <ResolvedNotice snap={snap} />
    </div>
  );
}

/**
 * Decision 16: systemd-resolved answers lookups over its own socket, so
 * Gate can't send them through the tunnel. Offers the fix (pkexec) and,
 * once it's in place, Undo.
 */
function ResolvedNotice({ snap }: { snap: Snapshot }) {
  const d = snap.systemDns;
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const run = (undo: boolean) => {
    setBusy(true);
    setMsg(null);
    api.fixSystemDns(undo)
      .then(() => setMsg(undo ? 'Put back. Updating…' : 'Fixed. Updating…'))
      .catch(e => setMsg(String(e)))
      .finally(() => setBusy(false));
  };
  if (d?.resolvedBypass) {
    return (
      <div className="dns-warning" role="alert">
        <strong>DNS may leave outside this tunnel.</strong>{' '}
        systemd-resolved answers lookups for apps directly, so Gate can't send them through the tunnel.
        {d.fixAvailable ? (
          <>
            {' '}Gate can take <code>resolve</code> out of the <code>hosts:</code> line in /etc/nsswitch.conf; lookups then go
            to resolved as DNS, which Gate redirects. resolved keeps working for everything else.
            <div className="dns-warning-actions">
              <button type="button" className="btn" disabled={busy} onClick={() => run(false)}>
                {busy ? 'Waiting for the password…' : 'Fix it (asks for your password)'}
              </button>
            </div>
          </>
        ) : (
          <> /etc/resolv.conf names no nameserver, so Gate can't fix it safely: take <code>resolve</code> out of the <code>hosts:</code> line in /etc/nsswitch.conf by hand.</>
        )}
        {msg && <div className="hint">{msg}</div>}
      </div>
    );
  }
  if (d?.fixApplied) {
    return (
      <span className="hint">
        Gate took <code>resolve</code> out of /etc/nsswitch.conf so lookups go through it.{' '}
        <button type="button" className="inline-link" disabled={busy} onClick={() => run(true)}>Undo</button>
        {msg && <> {msg}</>}
      </span>
    );
  }
  return null;
}

/** Decision 10: local network outside the tunnel, or not at all. */
function LanField({ route: r, call }: { route: Route; call: Props['call'] }) {
  const choices: [LanMode, string][] = [['allow', 'Allow'], ['block', 'Block']];
  return (
    <div className="field" role="group" aria-labelledby={`lan-${r.id}`}>
      <span className="label" id={`lan-${r.id}`}>Local network</span>
      <div className="choice-grid">
        {choices.map(([k, label]) => (
          <button key={k} type="button" className="choice" aria-pressed={r.lan === k} onClick={() => call(api.setLan(r.id, k))}>
            {label}
          </button>
        ))}
      </div>
      <span className="hint">
        {r.lan === 'allow'
          ? 'Apps on this route reach printers, NAS and other devices on your network directly, outside the tunnel. On public Wi-Fi, those are strangers\' devices.'
          : 'Apps on this route can\'t reach devices on your local network.'}
      </span>
    </div>
  );
}

function PolicySection({ policy, onChoose }: { policy: Policy; onChoose: (p: Policy) => void }) {
  const choices: [Policy, string][] = [['block', 'Block'], ['direct', 'Allow direct']];
  return (
    <div className="panel-section" style={{ gap: 8 }}>
      <span className="label">Apps without a route</span>
      <div className="choice-grid">
        {choices.map(([k, label]) => (
          <button key={k} type="button" className="choice" aria-pressed={policy === k} onClick={() => { if (policy !== k) onChoose(k); }}>
            {label}
          </button>
        ))}
      </div>
      <div className="hint">
        {policy === 'direct'
          ? 'Apps you have not routed use your normal connection. Convenient, but new apps are never protected.'
          : 'Apps you have not routed get no internet access. Safest: nothing leaves without a route you chose.'}
      </div>
    </div>
  );
}
