import { useState, type FormEvent } from 'react';
import type { RouteType } from '../types';
import { TYPES, TYPE_ORDER } from '../logic';
import { useFocusTrap } from '../useFocusTrap';

interface Props {
  onCancel: () => void;
  onAdd: (kind: RouteType, name: string) => void;
}

export function AddRouteDialog({ onCancel, onAdd }: Props) {
  const [kind, setKind] = useState<RouteType>('wg');
  const [name, setName] = useState('');
  const t = TYPES[kind];
  const ref = useFocusTrap<HTMLFormElement>();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    onAdd(kind, name);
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
              <button key={k} type="button" className="type-btn" aria-pressed={kind === k} onClick={() => setKind(k)}>
                <span className="mono">{TYPES[k].tag}</span>
                <span className="sub">{TYPES[k].label}</span>
              </button>
            ))}
          </div>
        </div>
        <label className="field" style={{ gap: 8 }}>
          <span className="label">Name</span>
          <input className="text-input" autoFocus value={name} placeholder={t.label} onChange={e => setName(e.target.value)} />
        </label>
        {t.config && (
          <div className="field" style={{ gap: 8 }}>
            <span className="label">{t.config[0]}</span>
            <div className="config-row">
              <span className="mono">{t.config[1]}</span>
              {/* Importing configs arrives with the real network backend. */}
              <button type="button" className="link-btn" disabled>Browse</button>
            </div>
          </div>
        )}
        <div className="hint" style={{ fontSize: 13, lineHeight: 1.5 }}>{t.note}</div>
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={onCancel}>Cancel</button>
          <button type="submit" className="btn primary">Add route</button>
        </div>
      </form>
    </div>
  );
}
