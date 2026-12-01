import type { Snapshot } from '../types';
import { routeTest } from '../logic';
import { useFocusTrap } from '../useFocusTrap';

interface Props {
  snap: Snapshot;
  /** The route added from this card, being tested (decision 18). */
  testing: string | null;
  onAddRoute: () => void;
  onRetry: (id: string) => void;
  onClose: () => void;
}

/**
 * The first-run card (decision 18): what Gate does, a first route (tested
 * before apps go onto it), and what Block and Allow direct mean. Shown once
 * per user; the toolbar's "Getting started" brings it back.
 */
export function WelcomeDialog({ snap, testing, onAddRoute, onRetry, onClose }: Props) {
  const ref = useFocusTrap<HTMLDivElement>();
  const route = testing ? snap.routes.find(r => r.id === testing) : undefined;
  const test = testing ? routeTest(route) : null;
  const direct = snap.policy === 'direct';

  return (
    <div className="scrim" onClick={onClose}>
      <div
        ref={ref}
        className="dialog welcome-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="welcome-title"
        onClick={e => e.stopPropagation()}
      >
        <h2 id="welcome-title">Welcome to Gate</h2>
        <p className="welcome-lead">
          Gate decides which network each app uses: a VPN, Tor, or your normal connection. The Gate service
          enforces it whether or not this window is open.
        </p>

        <section className="welcome-step" aria-labelledby="welcome-route">
          <div className="welcome-num" aria-hidden="true">1</div>
          <div className="welcome-body">
            <h3 id="welcome-route">Add your first route</h3>
            <p>
              A route is a way out: a WireGuard or OpenVPN config, Proton, Tor, or Direct. Gate connects it once
              so you can see that it works before you move apps onto it.
            </p>
            {test && (
              <div className={'route-test ' + test.state} role="status" aria-live="polite">
                <span className="status-dot" aria-hidden="true" />
                <div className="route-test-text">
                  {route && <strong>{route.name}</strong>} {test.text}
                </div>
                {route && (test.state === 'failed' || test.state === 'idle') && (
                  <button type="button" className="link-btn" onClick={() => onRetry(route.id)}>
                    {test.state === 'failed' ? 'Try again' : 'Connect'}
                  </button>
                )}
              </div>
            )}
            <div>
              <button type="button" className="btn" onClick={onAddRoute}>
                {testing ? 'Add another route…' : 'Add a route…'}
              </button>
            </div>
          </div>
        </section>

        <section className="welcome-step" aria-labelledby="welcome-unrouted">
          <div className="welcome-num" aria-hidden="true">2</div>
          <div className="welcome-body">
            <h3 id="welcome-unrouted">Apps without a route</h3>
            <p>
              {direct
                ? <>Right now they use your normal connection (<strong>Allow direct</strong>), so nothing changes until you route apps.</>
                : <>Right now they get no network (<strong>Block</strong>): only apps on a route you chose get out.</>}
              {' '}<strong>Block</strong> is safer: nothing leaves without a route you chose, new apps included. Choose
              it on the <em>No route</em> card. Gate first shows which running apps would lose the network, and can
              keep those online.
            </p>
          </div>
        </section>

        <section className="welcome-step" aria-labelledby="welcome-down">
          <div className="welcome-num" aria-hidden="true">3</div>
          <div className="welcome-body">
            <h3 id="welcome-down">When a route is down</h3>
            <p>
              Apps on it are blocked, never sent around it, until it's back or you give the route a fallback.
              This window always works, even with everything blocked.
            </p>
          </div>
        </section>

        <div className="dialog-actions">
          {!testing && <button type="button" className="btn" onClick={onClose}>Skip</button>}
          <button type="button" className="btn primary" onClick={onClose}>Done</button>
        </div>
      </div>
    </div>
  );
}
