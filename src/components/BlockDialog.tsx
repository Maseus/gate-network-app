import { useState } from 'react';
import type { App } from '../types';
import { plural } from '../logic';
import { useFocusTrap } from '../useFocusTrap';

interface Props {
  /** Running apps that would lose the network (logic.wouldLoseNetwork). */
  apps: App[];
  /** Name of the Direct route they'd be moved to, or null if Gate adds one. */
  directName: string | null;
  onKeepOnline: () => Promise<void>;
  onBlockAll: () => Promise<void>;
  onCancel: () => void;
}

/** How many named apps the list shows before "and N more". */
const SHOWN = 8;

/**
 * Asked before unrouted apps are blocked (decision 18): which running apps
 * would lose the network, and a way to keep them online.
 */
export function BlockDialog({ apps, directName, onKeepOnline, onBlockAll, onCancel }: Props) {
  const ref = useFocusTrap<HTMLDivElement>();
  const [busy, setBusy] = useState(false);
  const named = apps.filter(a => !a.background);
  const background = apps.length - named.length;
  const shown = named.slice(0, SHOWN);
  const more = named.length - shown.length;

  const run = (f: () => Promise<void>) => {
    setBusy(true);
    f().finally(() => setBusy(false));
  };

  return (
    <div className="scrim" onClick={busy ? undefined : onCancel}>
      <div
        ref={ref}
        className="dialog"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="block-title"
        aria-describedby="block-desc"
        onClick={e => e.stopPropagation()}
      >
        <h2 id="block-title">Block apps without a route?</h2>
        <div id="block-desc" className="block-desc">
          <p>
            {plural(apps.length, 'running app')} would lose the network now
            {background > 0 && named.length > 0 && <>, {plural(background, 'background app')} among them</>}:
          </p>
          <ul className="block-list">
            {shown.map(a => <li key={a.id}>{a.name}</li>)}
            {more > 0 && <li className="muted">and {plural(more, 'more app')}</li>}
            {background > 0 && <li className="muted">{named.length ? 'and ' : ''}{plural(background, 'background app')} (daemons and services)</li>}
          </ul>
          <p className="hint">
            <strong>Keep these online</strong> moves them to {directName ? <>the <em>{directName}</em> route</> : <>a new <em>Direct</em> route</>}{' '}
            first, so only apps you start later are blocked. You can move them to other routes any time.
          </p>
        </div>
        <div className="dialog-actions">
          <button type="button" className="btn" disabled={busy} onClick={onCancel}>Cancel</button>
          <button type="button" className="btn" disabled={busy} onClick={() => run(onBlockAll)}>Block them all</button>
          <button type="button" className="btn primary" autoFocus disabled={busy} onClick={() => run(onKeepOnline)}>Keep these online</button>
        </div>
      </div>
    </div>
  );
}
