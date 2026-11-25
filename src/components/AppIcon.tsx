import { useEffect, useState } from 'react';
import { api } from '../api';
import type { App } from '../types';

// Icon name → data URL (or null: show the initial), shared by every row and
// kept for the window's lifetime, so each icon is looked up once.
const cache = new Map<string, Promise<string | null>>();

function iconUrl(name: string): Promise<string | null> {
  const scale = Math.min(3, Math.max(1, Math.round(window.devicePixelRatio || 1)));
  const key = `${name}@${scale}`;
  let hit = cache.get(key);
  if (!hit) {
    hit = api.appIcon(name, scale).catch(() => null);
    cache.set(key, hit);
  }
  return hit;
}

/** The app's icon from the user's icon theme (roadmap 4.6), or its initial. */
export function AppIcon({ app }: { app: App }) {
  const [url, setUrl] = useState<string | null>(null);
  const [broken, setBroken] = useState(false);

  useEffect(() => {
    setUrl(null);
    setBroken(false);
    if (!app.icon) return;
    let live = true;
    iconUrl(app.icon).then(u => { if (live) setUrl(u); });
    return () => { live = false; };
  }, [app.icon]);

  if (url && !broken) {
    return <img className="app-icon" src={url} alt="" aria-hidden="true" draggable={false} onError={() => setBroken(true)} />;
  }
  return <div className="app-initial" aria-hidden="true">{app.name[0]?.toUpperCase()}</div>;
}
