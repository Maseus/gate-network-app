import { useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import type { ConfigSummary, ImportedConfig, RouteType } from '../types';
import { api } from '../api';
import { MAX_NAME, TYPES, TYPE_ORDER } from '../logic';
import { useFocusTrap } from '../useFocusTrap';

interface Props {
  onCancel: () => void;
  onAdd: (kind: RouteType, name: string, config: ImportedConfig | null) => void;
}

/** Types whose config Gate can import: WireGuard files (5.1), OpenVPN profiles (7.2). */
const IMPORTS_WG: RouteType[] = ['wg', 'proton'];
const IMPORTS: RouteType[] = [...IMPORTS_WG, 'ovpn'];
/** Real configs are well under 1 KB; gated refuses anything over 64 KB. */
const MAX_BYTES = 64 * 1024;

/** A picked file: checked, or why it can't be used. */
type Picked = { config: ImportedConfig; summary: ConfigSummary } | { fileName: string; error: string };

export function AddRouteDialog({ onCancel, onAdd }: Props) {
  const [kind, setKind] = useState<RouteType>('wg');
  const [name, setName] = useState('');
  const [picked, setPicked] = useState<Picked | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const t = TYPES[kind];
  const ref = useFocusTrap<HTMLFormElement>();
  const imports = IMPORTS.includes(kind);
  const ovpn = kind === 'ovpn';
  const ready = !imports || (picked !== null && 'summary' in picked);
  const stem = picked && 'config' in picked ? picked.config.fileName.replace(/\.(conf|ovpn)$/i, '') : '';
  const summary = picked && 'summary' in picked ? picked.summary : null;
  // gated names a Proton route after its server (7.6); the placeholder says so.
  const placeholder = kind === 'proton' && summary?.proton?.server ? `Proton ${summary.proton.server}` : stem || t.label;

  const choose = (k: RouteType) => {
    setKind(k);
    // A WireGuard file fits both WireGuard and Proton; anything else starts over.
    if (!(IMPORTS_WG.includes(k) && IMPORTS_WG.includes(kind))) setPicked(null);
  };

  const pick = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (!f) return;
    if (f.size > MAX_BYTES) {
      setPicked({ fileName: f.name, error: ovpn ? 'This file is too big to be an OpenVPN profile.' : 'This file is too big to be a WireGuard config.' });
      return;
    }
    try {
      const text = await f.text();
      const summary = ovpn ? await api.checkOvpnProfile(text) : await api.checkWgConfig(text);
      setPicked({ config: { fileName: f.name, text }, summary });
    } catch (err) {
      setPicked({ fileName: f.name, error: String(err) });
    }
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    onAdd(kind, name, imports && picked && 'config' in picked ? picked.config : null);
  };

  return (
    <div className="scrim" onClick={onCancel}>
      <form
        ref={ref}
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="add-route-title"
        onClick={e => e.stopPropagation()}
        onSubmit={submit}
      >
        <h2 id="add-route-title">New route</h2>
        <div className="field" style={{ gap: 8 }}>
          <span className="label" id="add-route-type">Type</span>
          <div className="type-grid" role="group" aria-labelledby="add-route-type">
            {TYPE_ORDER.map(k => (
              <button key={k} type="button" className="type-btn" aria-pressed={kind === k} onClick={() => choose(k)}>
                <span className="mono">{TYPES[k].tag}</span>
                <span className="sub">{TYPES[k].label}</span>
              </button>
            ))}
          </div>
        </div>
        <label className="field" style={{ gap: 8 }}>
          <span className="label">Name</span>
          <input className="text-input" autoFocus maxLength={MAX_NAME} value={name} placeholder={placeholder} onChange={e => setName(e.target.value)} />
        </label>
        {t.config && (
          <div className="field" style={{ gap: 8 }}>
            <span className="label" id="add-route-config">{t.config[0]}</span>
            <div className="config-row">
              <span className={'mono ellipsis' + (picked ? ' picked' : '')}>{picked ? ('config' in picked ? picked.config.fileName : picked.fileName) : t.config[1]}</span>
              <button type="button" className="link-btn" disabled={!imports} aria-describedby="add-route-config" onClick={() => file.current?.click()}>
                {picked ? 'Change' : 'Browse'}
              </button>
              <input ref={file} type="file" accept={ovpn ? '.ovpn,.conf,text/plain' : '.conf,text/plain'} hidden onChange={pick} />
            </div>
            {imports && picked && 'error' in picked && (
              <div className="config-error" role="alert">{picked.error}</div>
            )}
            {imports && picked && 'summary' in picked && (
              <div className="config-summary" aria-live="polite">
                <div className="mono">
                  {picked.summary.proton?.server && `${picked.summary.proton.server} · `}
                  {picked.summary.server}
                  {picked.summary.dns.length > 0 && ` · DNS ${picked.summary.dns.join(', ')}`}
                  {picked.summary.peers > 1 && ` · ${picked.summary.peers} peers`}
                </div>
                {picked.summary.proton && picked.summary.proton.options.length > 0 && (
                  <div className="config-note">{picked.summary.proton.options.join(' · ')}</div>
                )}
                {kind === 'wg' && picked.summary.proton && (
                  <div className="config-note">
                    This is one of Proton's configs.{' '}
                    <button type="button" className="link-btn" onClick={() => setKind('proton')}>Use the Proton type</button>
                    {' '}to name the route after its server and use Proton's DNS defaults.
                  </div>
                )}
                {kind === 'proton' && !picked.summary.proton && (
                  <div className="config-note">This doesn't look like one of Proton's configs (it has no Proton server name). It still works, as a WireGuard tunnel.</div>
                )}
                {picked.summary.notes.map(n => <div key={n} className="config-note">{n}</div>)}
              </div>
            )}
          </div>
        )}
        <div className="hint" style={{ fontSize: 13, lineHeight: 1.5 }}>{t.note}</div>
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onCancel}>Cancel</button>
          <button type="submit" className="btn primary" disabled={!ready} title={ready ? undefined : 'Choose a config file first'}>Add route</button>
        </div>
      </form>
    </div>
  );
}
