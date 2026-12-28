import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

const appHtml = readFileSync('app/index.html', 'utf8');
const indexHtml = readFileSync('index.html', 'utf8');
const swJs = readFileSync('sw.js', 'utf8');
const deployYml = readFileSync('.github/workflows/deploy-pages.yml', 'utf8');
const bundle = JSON.parse(readFileSync('data/bundle.json', 'utf8'));

test('GitHub Pages deploy workflow stages lib/ and verifies staged imports', () => {
  assert.match(deployYml, /cp\s+-r\s+icons\s+lib\s+_site\//);
  assert.match(deployYml, /Verify staged Pages site/);
});

test('all ./lib/*.mjs modules imported by app/index.html and index.html exist and are precached in sw.js CORE', () => {
  const coreMatch = swJs.match(/const\s+CORE\s*=\s*\[(.*?)\];/s);
  assert.ok(coreMatch, 'CORE array must exist in sw.js');
  const core = new Set([...coreMatch[1].matchAll(/["']([^"']+)["']/g)].map(m => m[1]));
  assert.match(swJs, /const\s+CACHE\s*=\s*['"]cte-v2['"]/);
  for (const [label, html] of [['app/index.html', appHtml], ['index.html', indexHtml]]) {
    const libs = [...html.matchAll(/from\s+["']\.\/(lib\/[^"']+\.mjs)["']/g)].map(m => m[1]);
    assert.ok(libs.length >= 8, `${label} should import the lib/*.mjs modules`);
    for (const lib of libs) {
      assert.ok(existsSync(lib), `${lib} referenced in ${label} must exist`);
      assert.ok(core.has(lib), `${lib} must be listed in sw.js CORE for offline cold boot`);
    }
  }
});

test('TACTICS includes every tactic present in data/bundle.json including ATT&CK v20.1 stealth and defense-impairment', () => {
  const tacticsMatch = appHtml.match(/const\s+TACTICS\s*=\s*(\[[^\]]+\]);/);
  assert.ok(tacticsMatch, 'TACTICS array must exist in app/index.html');
  const uiTactics = new Set(JSON.parse(tacticsMatch[1]));
  assert.ok(uiTactics.has('stealth'));
  assert.ok(uiTactics.has('defense-impairment'));
  assert.ok(uiTactics.has('defense-evasion'));
  const bundleTactics = new Set();
  for (const actor of bundle.actors) {
    for (const tech of actor.attack || []) {
      for (const tactic of tech.tactics || []) bundleTactics.add(tactic);
    }
  }
  for (const tactic of bundleTactics) {
    assert.ok(uiTactics.has(tactic), `UI TACTICS is missing bundle tactic "${tactic}"`);
  }
  assert.match(appHtml, /TACTICS\.includes\(x\)/, 'renderCompare should not silently drop unrecognized tactics');
});

test('.meter grid matches the 11 profile sections', () => {
  const secMatch = appHtml.match(/const\s+SECTIONS\s*=\s*\[(.*?)\];/s);
  assert.ok(secMatch, 'SECTIONS array must exist in app/index.html');
  const sectionCount = [...secMatch[1].matchAll(/\["[^"]+","[^"]+"\]/g)].length;
  assert.equal(sectionCount, 11);
  assert.match(appHtml, /\.meter\{display:grid;grid-template-columns:repeat\(11,1fr\);gap:2px;width:100px\}/);
});

import vm from 'node:vm';

test('renderList restricts spotlight feature cards to explicitly featured actors', () => {
  const fnMatch = appHtml.match(/function\s+renderList\(\)\{([\s\S]*?)\n\}/);
  assert.ok(fnMatch, 'renderList must exist in app/index.html');
  assert.match(fnMatch[1], /a\.featured\s*===\s*true/);
  assert.doesNotMatch(fnMatch[1], /provenance\?\.origin==="import\+research"/);
  assert.match(fnMatch[1], /\.slice\(0,\s*6\)/);
});

function createSwHarness({ initialCaches = {}, failAsset = null, failMode = 'network' } = {}) {
  const loc = new URL('https://fixture.invalid/');
  const key = x => new URL(typeof x === 'string' ? x : x.url, loc).href;
  const stores = new Map(
    Object.entries(initialCaches).map(([name, entries]) => [
      name,
      new Map(Object.entries(entries).map(([u, body]) => [key(u), new Response(body, { status: 200 })])),
    ])
  );
  const handlers = {};
  let skipped = false;
  let claimed = false;
  const deleted = [];
  const caches = {
    open: async id => {
      if (!stores.has(id)) stores.set(id, new Map());
      const m = stores.get(id);
      return {
        add: async req => {
          const href = key(req);
          if (failAsset && href.endsWith(failAsset)) {
            if (failMode === 'http') throw new TypeError('Failed to execute add on Cache: Request failed (HTTP 500)');
            throw new TypeError('Failed to fetch');
          }
          m.set(href, new Response(`cached:${href}`, { status: 200 }));
        },
        put: async (req, res) => { m.set(key(req), res); },
        match: async (req, opts) => {
          const target = new URL(key(req));
          for (const [k, v] of m.entries()) {
            const candidate = new URL(k);
            if (opts?.ignoreSearch) {
              candidate.search = '';
              const t = new URL(target.href);
              t.search = '';
              if (candidate.href === t.href) return v;
            } else if (candidate.href === target.href) {
              return v;
            }
          }
          return undefined;
        },
      };
    },
    keys: async () => [...stores.keys()],
    delete: async id => { deleted.push(id); return stores.delete(id); },
    match: async req => {
      for (const m of stores.values()) {
        const hit = m.get(key(req));
        if (hit) return hit;
      }
      return undefined;
    },
  };
  const self = {
    addEventListener: (name, fn) => { handlers[name] = fn; },
    skipWaiting: async () => { skipped = true; },
    clients: { claim: async () => { claimed = true; } },
  };
  class Req {
    constructor(u, opts = {}) {
      this.url = key(u);
      this.method = opts.method || 'GET';
      this.mode = opts.mode || 'cors';
      this.cache = opts.cache || 'default';
    }
  }
  vm.runInNewContext(swJs, {
    self,
    caches,
    Request: Req,
    Response,
    URL,
    location: loc,
    fetch: async () => { throw new TypeError('offline'); },
  });
  const fire = (name, event = {}) => {
    let result;
    handlers[name]({
      ...event,
      waitUntil: p => { result = p; },
      respondWith: p => { result = p; },
    });
    return result;
  };
  return { stores, deleted, fire, Req, state: () => ({ skipped, claimed }) };
}

test('F-06: clean SW update caches all CORE assets, removes prior cte-* cache, and preserves unrelated caches', async () => {
  const h = createSwHarness({
    initialCaches: {
      'cte-v1': { './': 'old-shell', 'lib/campaign-assessment.mjs': 'old-module' },
      'unrelated-origin-cache': { './': 'keep-me' },
    },
  });
  await h.fire('install');
  assert.equal(h.state().skipped, true);
  await h.fire('activate');
  assert.equal(h.state().claimed, true);
  assert.equal(h.stores.has('cte-v2'), true);
  assert.equal(h.stores.get('cte-v2').size, 14);
  assert.equal(h.stores.has('cte-v1'), false);
  assert.equal(h.stores.has('unrelated-origin-cache'), true);
  const modRes = await h.fire('fetch', { request: new h.Req('lib/campaign-assessment.mjs') });
  assert.equal(modRes.status, 200);
  const apiRes = await h.fire('fetch', { request: new h.Req('/api/profiles') });
  assert.equal(apiRes.status, 404);
});

test('F-06: interrupted update (network error or non-2xx HTTP) deletes partial cte-v2, avoids skipWaiting, and preserves prior caches', async () => {
  for (const failMode of ['network', 'http']) {
    const h = createSwHarness({
      initialCaches: {
        'cte-v1': { './': 'old-shell', 'lib/campaign-assessment.mjs': 'old-module' },
        'unrelated-origin-cache': { './': 'keep-me' },
      },
      failAsset: 'lib/campaign-assessment.mjs',
      failMode,
    });
    await assert.rejects(() => h.fire('install'));
    assert.equal(h.state().skipped, false, `skipWaiting must not run on ${failMode} failure`);
    assert.equal(h.stores.has('cte-v2'), false, `partial cte-v2 must be deleted on ${failMode} failure`);
    assert.equal(h.stores.has('cte-v1'), true, `cte-v1 must remain intact on ${failMode} failure`);
    assert.equal(h.stores.has('unrelated-origin-cache'), true);
    // Scoped offline fetch must not read from unrelated-origin-cache
    await assert.rejects(() => h.fire('fetch', { request: new h.Req('lib/campaign-assessment.mjs') }));
  }
});

test('F-06: first-install failure rejects without skipWaiting or leaving partial caches behind', async () => {
  const h = createSwHarness({ failAsset: 'lib/campaign-assessment.mjs', failMode: 'network' });
  await assert.rejects(() => h.fire('install'));
  assert.equal(h.state().skipped, false);
  assert.equal(h.state().claimed, false);
  assert.equal(h.stores.size, 0);
  assert.deepEqual(h.deleted, ['cte-v2']);
});
