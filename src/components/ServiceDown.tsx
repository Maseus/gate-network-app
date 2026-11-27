import type { ServiceStatus } from '../types';

/** Where the installed service listens; any other socket is a development gated. */
export const SYSTEM_SOCKET = '/run/gate/gated.sock';
/** The way out when the service is down and its rules still hold (roadmap 8.1). */
export const REMOVE_RULES = 'sudo gated --remove-rules';
const DISABLE = 'sudo systemctl disable --now gated gate-lock';
const RECOVERY_DOC = '/usr/local/share/doc/gate/recovery.md';

/** Shown instead of the map until the app has heard from the Gate service. */
export function ServiceDown({ status }: { status: ServiceStatus }) {
  const sock = status.socket ?? SYSTEM_SOCKET;
  if (status.bootOff) {
    return (
      <div className="service-down" role="alert">
        <div className="service-down-card">
          <div className="service-down-title">
            <span className="status-dot" aria-hidden="true" />
            Gate is off for this boot
          </div>
          <p className="hint">
            This boot was started with <span className="mono">gate.off</span> on the kernel command line, so Gate's
            service and boot lock didn't run: all traffic passes unmanaged, nothing is blocked.
          </p>
          <p className="hint">Restart normally, without <span className="mono">gate.off</span>, to turn Gate back on.</p>
        </div>
      </div>
    );
  }
  const system = sock === SYSTEM_SOCKET;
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
        {system ? (
          <>
            <p className="hint">
              Gate's rules stay in place while the service is down, so apps it manages may have no network until it's
              back. It restarts on its own, at least once a minute.
            </p>
            <div className="field">
              <span className="label">Need the network back now?</span>
              <code className="service-down-cmd">{REMOVE_RULES}</code>
              <span className="hint">
                Takes all of Gate's rules out until the service starts again. To keep it from starting at
                all: <span className="mono">{DISABLE}</span>. More in <span className="mono">{RECOVERY_DOC}</span>.
              </span>
            </div>
          </>
        ) : (
          <div className="field">
            <span className="label">Start it in development</span>
            <code className="service-down-cmd">GATE_SOCKET={sock} cargo run -p gated</code>
            <span className="hint">Or run the window on its own built-in mock: <span className="mono">GATE_MOCK=1 npm run tauri dev</span></span>
          </div>
        )}
      </div>
    </div>
  );
}
