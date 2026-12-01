// Run with: node --test src/test/   (Node strips the types itself.)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { directRoute, keepOnlineThenBlock, routeTest, wouldLoseNetwork } from '../logic.ts';
import type { App, Effective, Route, Snapshot } from '../types.ts';

const app = (id: string, over: Partial<App> = {}): App => ({
  id, appId: id, name: id, kind: 'desktop', categories: [], routeId: null, locked: false,
  running: true, triedAt: null, background: false, transient: false, icon: null, ...over,
});

const route = (id: string, over: Partial<Route> = {}): Route => ({
  id, name: id, type: 'wg', status: 'idle', server: '', latency: null, error: null, errorKind: null,
  fallback: '', connect: 'demand', userOff: false, retryAt: null, upSince: null, settling: false,
  connectingFor: null, dns: 'tunnel', dnsServer: null, tunnelDns: null, lan: 'allow', ...over,
});

const snap = (apps: App[], effective: Record<string, Effective>, routes: Route[] = []): Snapshot => ({
  on: true, policy: 'direct', routes, apps, groups: [], effective, dns: {}, rates: {}, today: {}, flash: false,
  systemDns: { resolvedBypass: false, fixApplied: false, fixAvailable: false }, welcomed: false, now: 0,
});

test('only running, unrouted apps going out directly would lose the network', () => {
  const s = snap(
    [
      app('firefox', { name: 'Firefox' }),
      app('stopped', { running: false }),
      app('routed'),
      app('fallen'),
      app('blocked'),
      app('daemon', { name: 'A daemon', background: true }),
      app('chat', { name: 'Chat' }),
    ],
    {
      firefox: { routeId: '', group: null, dest: { kind: 'direct' } },
      stopped: { routeId: '', group: null, dest: { kind: 'direct' } },
      routed: { routeId: 'r1', group: null, dest: { kind: 'route', id: 'r1' } },
      // On a Direct route: it keeps the network under Block.
      fallen: { routeId: 'r1', group: null, dest: { kind: 'direct' } },
      blocked: { routeId: '', group: null, dest: { kind: 'blocked' } },
      daemon: { routeId: '', group: null, dest: { kind: 'direct' } },
      chat: { routeId: '', group: null, dest: { kind: 'direct' } },
    },
  );
  // Named apps first, by name; background ones after.
  assert.deepEqual(wouldLoseNetwork(s).map(a => a.id), ['chat', 'firefox', 'daemon']);
});

test('an app the snapshot has no effective entry for is not listed', () => {
  assert.deepEqual(wouldLoseNetwork(snap([app('new')], {})), []);
});

test('the Direct route is found by type, not name', () => {
  const s = snap([], {}, [route('r1', { name: 'Direct' }), route('r2', { name: 'Home', type: 'direct' })]);
  assert.equal(directRoute(s)?.id, 'r2');
  assert.equal(directRoute(snap([], {}, [route('r1')])), undefined);
});

test('the route test says how a route stands', () => {
  assert.equal(routeTest(undefined).state, 'gone');
  assert.equal(routeTest(route('r', { status: 'connecting' })).state, 'connecting');
  assert.match(routeTest(route('r', { status: 'up', latency: 41 })).text, /Connected · 41 ms/);
  const failed = routeTest(route('r', { status: 'failed', error: 'Server unreachable', errorKind: 'network' }));
  assert.equal(failed.state, 'failed');
  assert.match(failed.text, /Server unreachable/);
  assert.match(failed.text, /stay blocked/, 'says apps on it are blocked, not leaked');
  assert.match(routeTest(route('r', { status: 'failed', errorKind: 'auth' })).text, /username and password/);
  assert.equal(routeTest(route('r')).state, 'idle');
});

/** A fake service that records calls, failing the one named in `failOn`. */
function fakeApi(failOn?: string) {
  const calls: string[] = [];
  const rec = (name: string, ...args: unknown[]) => {
    const call = [name, ...args].join(' ');
    calls.push(call);
    return call === failOn ? Promise.reject(new Error('refused')) : Promise.resolve();
  };
  return {
    calls,
    api: {
      addRoute: async (kind: 'direct', name: string) => { await rec('addRoute', kind, name); return 'r-new1'; },
      connect: (id: string) => rec('connect', id),
      moveApp: (appId: string, routeId: string) => rec('moveApp', appId, routeId),
      setPolicy: (p: 'block') => rec('setPolicy', p),
    },
  };
}

const losing = (routes: Route[]) => snap(
  [app('firefox', { name: 'Firefox' }), app('kitty'), app('routed')],
  {
    firefox: { routeId: '', group: null, dest: { kind: 'direct' } },
    kitty: { routeId: '', group: null, dest: { kind: 'direct' } },
    routed: { routeId: 'r9', group: null, dest: { kind: 'route', id: 'r9' } },
  },
  routes,
);

test('keep online: moves the apps to the Direct route, then blocks', async () => {
  const f = fakeApi();
  const added = await keepOnlineThenBlock(losing([route('r1', { type: 'direct', status: 'up' })]), f.api);
  assert.equal(added, null);
  assert.deepEqual(f.calls, ['moveApp firefox r1', 'moveApp kitty r1', 'setPolicy block']);
});

test('keep online: adds and connects a Direct route when there is none', async () => {
  const f = fakeApi();
  const added = await keepOnlineThenBlock(losing([route('r9')]), f.api);
  assert.equal(added, 'r-new1');
  assert.deepEqual(f.calls, ['addRoute direct Direct', 'connect r-new1', 'moveApp firefox r-new1', 'moveApp kitty r-new1', 'setPolicy block']);
});

test('keep online: connects a Direct route that was switched off', async () => {
  const f = fakeApi();
  await keepOnlineThenBlock(losing([route('r1', { type: 'direct', status: 'idle', userOff: true })]), f.api);
  assert.equal(f.calls[0], 'connect r1');
  assert.equal(f.calls.at(-1), 'setPolicy block');
});

test('keep online: a failed move never blocks', async () => {
  for (const failOn of ['moveApp kitty r1', 'moveApp firefox r1']) {
    const f = fakeApi(failOn);
    await assert.rejects(keepOnlineThenBlock(losing([route('r1', { type: 'direct', status: 'up' })]), f.api));
    assert.ok(!f.calls.includes('setPolicy block'), `blocked after "${failOn}" failed: ${f.calls}`);
  }
  const f = fakeApi('addRoute direct Direct');
  await assert.rejects(keepOnlineThenBlock(losing([]), f.api));
  assert.deepEqual(f.calls, ['addRoute direct Direct']);
});
