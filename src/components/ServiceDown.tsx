import type { ServiceStatus } from '../types';

/** Shown instead of the map until the app has heard from the Gate service. */
export function ServiceDown({ status }: { status: ServiceStatus }) {
  const sock = status.socket ?? '/run/gate/gated.sock';
  return (
    <div className="service-down" role="alert">
      <div className="service-down-card">
        <div className="service-down-title">
          <span className="status-dot pulse" aria-hidden="true" />
          Gate service isn't running
        </div>
        <div className="mono service-down-detail">{status.detail}</div>
        <p className="hint">
          The window controls Gate, but the routing itself is done by a background service, <span className="mono">gated</span>.
          Gate keeps trying to reach it and continues as soon as it's up.
        </p>
        <div className="field">
          <span className="label">Start it in development</span>
          <code className="service-down-cmd">GATE_SOCKET={sock} cargo run -p gated</code>
          <span className="hint">Or run the window on its own built-in mock: <span className="mono">GATE_MOCK=1 npm run tauri dev</span></span>
        </div>
      </div>
    </div>
  );
}
