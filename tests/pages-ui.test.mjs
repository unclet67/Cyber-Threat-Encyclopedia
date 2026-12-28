import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import vm from 'node:vm';

const appHtml = readFileSync('app/index.html', 'utf8');
const indexHtml = readFileSync('index.html', 'utf8');
const swJs = readFileSync('sw.js', 'utf8');
const deployYml = readFileSync('.github/workflows/deploy-pages.yml', 'utf8');
const bundle = JSON.parse(readFileSync('data/bundle.json', 'utf8'));

function computeExpectedCacheId() {
  const coreMatch = swJs.match(/const\s+CORE\s*=\s*\[(.*?)\];/s);
  assert.ok(coreMatch, 'CORE array must exist in sw.js');
  const assets = [...coreMatch[1].matchAll(/["']([^"']+)["']/g)].map(m => m[1]);
  const h = createHash('sha256');
  for (const asset of assets) {
    const raw = readFileSync(asset === './' ? 'index.html' : asset);
    h.update(`${asset}\0${raw.length}\0`);
    h.update(raw);
  }
  return `cte-v3-${h.digest('hex').slice(0, 12)}`;
}

const cacheMatch = swJs.match(/const\s+CACHE\s*=\s*'(cte-v3-[0-9a-f]{12})';/);
const ACTIVE_CACHE = cacheMatch ? cacheMatch[1] : '';

test('GitHub Pages deploy workflow stages lib/ and verifies staged imports and build cache id', () => {
  assert.match(deployYml, /cp\s+-r\s+icons\s+lib\s+_site\//);
  assert.match(deployYml, /Verify staged Pages site/);
  assert.match(deployYml, /cte-v3-/);
});

test('all ./lib/*.mjs modules imported by app/index.html and index.html exist and are precached in sw.js CORE', () => {
  const coreMatch = swJs.match(/const\s+CORE\s*=\s*\[(.*?)\];/s);
  assert.ok(coreMatch, 'CORE array must exist in sw.js');
  const core = new Set([...coreMatch[1].matchAll(/["']([^"']+)["']/g)].map(m => m[1]));
  assert.match(swJs, /const\s+CACHE\s*=\s*'cte-v3-[0-9a-f]{12}';/);
  const buildPy = readFileSync('scripts/build_pages.py', 'utf8');
  assert.match(buildPy, /def\s+stamp_sw_cache\(/, 'build_pages.py must stamp build-bound SW cache ID');
  const computed = computeExpectedCacheId();
  assert.match(computed, /^cte-v3-[0-9a-f]{12}$/);
  assert.notEqual(
    computed,
    createHash('sha256').update('mutated-core-asset').digest('hex').slice(0, 12),
    'cache id must depend on CORE asset bytes'
  );
  assert.match(deployYml, /_site\/sw\.js CACHE .* != staged hash/, 'deploy-pages.yml must enforce exact hash after build_pages.py');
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

test('renderList restricts spotlight feature cards to explicitly featured actors', () => {
  const fnMatch = appHtml.match(/function\s+renderList\(\)\{([\s\S]*?)\n\}/);
  assert.ok(fnMatch, 'renderList must exist in app/index.html');
  assert.match(fnMatch[1], /a\.featured\s*===\s*true/);
  assert.doesNotMatch(fnMatch[1], /provenance\?\.origin==="import\+research"/);
  assert.match(fnMatch[1], /\.slice\(0,\s*6\)/);
});

function createSwHarness({ initialCaches = {}, failAsset = null, failMode = 'network', onlineBody = null } = {}) {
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
  let isOnline = false;
  const deleted = [];
  const caches = {
    open: async id => {
      if (!stores.has(id)) stores.set(id, new Map());
      const m = stores.get(id);
      return {
        add: async req => {
          const href = key(req);
          if (failAsset && href.endsWith(failAsset)) {
            if (failMode === 'http') throw new TypeError('Failed to execute add on Cache: Request failed (HTTP 404)');
            throw new TypeError('Failed to fetch');
          }
          m.set(href, new Response(`version-new:${href}`, { status: 200 }));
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
              if (candidate.href === t.href) return v.clone ? v.clone() : v;
            } else if (candidate.href === target.href) {
              return v.clone ? v.clone() : v;
            }
          }
          return undefined;
        },
      };
    },
    keys: async () => [...stores.keys()],
    delete: async id => { deleted.push(id); return stores.delete(id); },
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
    fetch: async () => {
      if (!isOnline || onlineBody === null) throw new TypeError('offline');
      return new Response(onlineBody, { status: 200 });
    },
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
  return { stores, deleted, fire, Req, state: () => ({ skipped, claimed }), setOnline: v => { isOnline = v; } };
}

test('F-06: clean SW update caches all 14 CORE assets, removes prior cte-* cache, preserves unrelated caches, and keeps versions consistent', async () => {
  const h = createSwHarness({
    initialCaches: {
      'cte-v1': { './': 'old-shell', 'lib/campaign-assessment.mjs': 'old-module' },
      'unrelated-origin-cache': { './': 'keep-me' },
    },
    onlineBody: 'version-next',
  });
  await h.fire('install');
  assert.equal(h.state().skipped, true);
  await h.fire('activate');
  assert.equal(h.state().claimed, true);
  assert.equal(h.stores.has(ACTIVE_CACHE), true);
  assert.equal(h.stores.get(ACTIVE_CACHE).size, 14);
  assert.equal(h.stores.has('cte-v1'), false);
  assert.equal(h.stores.has('unrelated-origin-cache'), true);
  assert.equal([...h.stores.keys()].some(k => k.includes('-staging-')), false);

  // Partial online update must NEVER mix navigation and CORE module versions
  h.setOnline(true);
  const navText = await (await h.fire('fetch', { request: new h.Req('/', { mode: 'navigate' }) })).text();
  h.setOnline(false);
  const modText = await (await h.fire('fetch', { request: new h.Req('lib/campaign-assessment.mjs') })).text();
  assert.match(navText, /^version-new:/);
  assert.match(modText, /^version-new:/);
  const apiRes = await h.fire('fetch', { request: new h.Req('/api/profiles') });
  assert.equal(apiRes.status, 404);
});

test('F-06: interrupted versioned update and same-version retry failure preserve active complete cache and clean up staging', async () => {
  for (const [priorName, failMode] of [['cte-v1', 'network'], ['cte-v1', 'http'], [ACTIVE_CACHE, 'network'], [ACTIVE_CACHE, 'http']]) {
    const h = createSwHarness({
      initialCaches: {
        [priorName]: { './': 'prior-complete', 'lib/galaxy.mjs': 'prior-complete' },
        'unrelated-origin-cache': { './': 'keep-me' },
      },
      failAsset: 'lib/galaxy.mjs',
      failMode,
    });
    await assert.rejects(() => h.fire('install'));
    assert.equal(h.state().skipped, false, `skipWaiting must not run (${priorName}/${failMode})`);
    assert.equal(h.stores.has(priorName), true, `active cache ${priorName} must stay intact (${failMode})`);
    assert.equal(h.stores.get(priorName).size, 2, `active cache ${priorName} entries must not be wiped`);
    assert.equal(h.stores.has('unrelated-origin-cache'), true);
    assert.equal([...h.stores.keys()].some(k => k.includes('-staging-')), false, 'staging cache must be removed');
    if (priorName !== ACTIVE_CACHE) {
      assert.equal(h.stores.has(ACTIVE_CACHE), false, 'incomplete candidate cache must not be created');
    }
  }
});

test('F-06: first-install failure rejects without skipWaiting or leaving any app or staging cache behind', async () => {
  for (const failMode of ['network', 'http']) {
    const h = createSwHarness({ failAsset: 'lib/campaign-assessment.mjs', failMode });
    await assert.rejects(() => h.fire('install'));
    assert.equal(h.state().skipped, false);
    assert.equal(h.state().claimed, false);
    assert.equal(h.stores.size, 0);
  }
});
