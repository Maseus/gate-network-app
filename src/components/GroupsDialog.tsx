import { useState } from 'react';
import { api } from '../api';
import type { App, Group, Snapshot } from '../types';
import { MAX_NAME, plural } from '../logic';
import { useFocusTrap } from '../useFocusTrap';

interface Props {
  snap: Snapshot;
  call: (p: Promise<unknown>) => void;
  onClose: () => void;
}

export const inGroup = (g: Group, a: App) =>
  g.kind === 'category' ? a.categories.some(c => g.categories.includes(c)) : g.appIds.includes(a.appId);

/** Groups in precedence order (decision 6): reorder, assign, and edit manual groups. */
export function GroupsDialog({ snap, call, onClose }: Props) {
  const ref = useFocusTrap<HTMLDivElement>();
  const [editing, setEditing] = useState<string | null>(null);
  const groups = snap.groups;

  const addGroup = () => {
    api.addGroup('New group').then(id => setEditing(id)).catch(e => call(Promise.reject(e)));
  };

  return (
    <div className="scrim" onClick={onClose}>
      <div
        ref={ref}
        className="dialog groups-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="groups-title"
        onClick={e => e.stopPropagation()}
      >
        <h2 id="groups-title">Groups</h2>
        <div className="hint" style={{ fontSize: 13, lineHeight: 1.5 }}>
          An app's own route wins. Otherwise the first group below that has a route decides. Built-in groups
          follow app categories, so new browsers or games are routed as soon as they're installed.
        </div>

        <ol className="group-list">
          {groups.map((g, i) => {
            const members = snap.apps.filter(a => inGroup(g, a));
            return (
              <li key={g.id} className="group-item">
                <div className="group-line">
                  <div className="order-btns">
                    <button type="button" className="order-btn" aria-label={`Move ${g.name} up`} disabled={i === 0}
                      onClick={() => call(api.moveGroup(g.id, i - 1))}>▲</button>
                    <button type="button" className="order-btn" aria-label={`Move ${g.name} down`} disabled={i === groups.length - 1}
                      onClick={() => call(api.moveGroup(g.id, i + 1))}>▼</button>
                  </div>
                  <div className="group-name">
                    {g.kind === 'manual' ? (
                      <GroupName group={g} call={call} />
                    ) : (
                      <div className="group-title">{g.name}</div>
                    )}
                    <div className="group-sub mono">
                      {g.kind === 'category' ? `Built in · ${g.categories.join(', ')} · ` : ''}{plural(members.length, 'app')}
                    </div>
                  </div>
                  <select
                    aria-label={`Route for group ${g.name}`}
                    value={g.routeId}
                    onChange={e => call(api.setGroupRoute(g.id, e.target.value))}
                  >
                    <option value="">Not assigned</option>
                    {snap.routes.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
                  </select>
                </div>
                {g.kind === 'manual' && (
                  <div className="group-actions">
                    <button type="button" className="link-btn" aria-expanded={editing === g.id}
                      onClick={() => setEditing(editing === g.id ? null : g.id)}>
                      {editing === g.id ? 'Done choosing apps' : 'Choose apps'}
                    </button>
                    <button type="button" className="link-btn danger-link" onClick={() => call(api.deleteGroup(g.id))}>Delete group</button>
                  </div>
                )}
                {editing === g.id && (
                  <fieldset className="member-list">
                    <legend className="sr-only">Apps in {g.name}</legend>
                    {snap.apps.map(a => (
                      <label key={a.id} className="member">
                        <input
                          type="checkbox"
                          checked={g.appIds.includes(a.appId)}
                          onChange={e => {
                            const next = e.target.checked ? [...g.appIds, a.appId] : g.appIds.filter(x => x !== a.appId);
                            call(api.setGroupApps(g.id, next));
                          }}
                        />
                        <span className="ellipsis">{a.name}</span>
                        <span className="member-id mono ellipsis">{a.appId}</span>
                      </label>
                    ))}
                  </fieldset>
                )}
              </li>
            );
          })}
        </ol>

        <div className="dialog-actions">
          <button type="button" className="btn" onClick={addGroup}>New group</button>
          <div className="spacer" />
          <button type="button" className="btn primary" onClick={onClose}>Done</button>
        </div>
      </div>
    </div>
  );
}

function GroupName({ group, call }: { group: Group; call: Props['call'] }) {
  const [draft, setDraft] = useState(group.name);
  const commit = () => {
    const n = draft.trim();
    if (n && n !== group.name) call(api.renameGroup(group.id, n));
    else setDraft(group.name);
  };
  return (
    <input
      className="group-name-input"
      maxLength={MAX_NAME}
      aria-label="Group name"
      value={draft}
      onChange={e => setDraft(e.target.value)}
      onBlur={commit}
      onKeyDown={e => { if (e.key === 'Enter') e.currentTarget.blur(); }}
    />
  );
}
