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

function stampSwForAssets(source, assetBytesMap) {
  const coreMatch = source.match(/const\s+CORE\s*=\s*\[(.*?)\];/s);
  assert.ok(coreMatch, 'CORE array must exist in sw.js');
  const assets = [...coreMatch[1].matchAll(/["']([^"']+)["']/g)].map(m => m[1]);
  const combined = createHash('sha256');
  const lines = [];
  for (const asset of assets) {
    const raw = assetBytesMap.get(asset);
    assert.ok(raw, `Missing synthetic bytes for ${asset}`);
    combined.update(`${asset}\0${raw.length}\0`);
    combined.update(raw);
    const entryHash = createHash('sha256').update(raw).digest('hex');
    lines.push(`  '${asset}': '${raw.length}:${entryHash}',`);
  }
  const cacheId = `cte-v3-${combined.digest('hex').slice(0, 12)}`;
  const manifestBlock = `const CORE_INTEGRITY = {\n${lines.join('\n')}\n};`;
  const stamped = source
    .replace(/const\s+CACHE\s*=\s*'[^']+';/, `const CACHE = '${cacheId}';`)
    .replace(/const\s+CORE_INTEGRITY\s*=\s*\{.*?\};/s, manifestBlock);
  return { cacheId, assets, source: stamped };
}

function makeAssetBytesMap(marker = 'version-new') {
  const coreMatch = swJs.match(/const\s+CORE\s*=\s*\[(.*?)\];/s);
  const assets = [...coreMatch[1].matchAll(/["']([^"']+)["']/g)].map(m => m[1]);
  return new Map(assets.map(a => [a, Buffer.from(`${marker}:${a}`)]));
}

function createSwHarness({
  swSource = swJs,
  assetBytes = makeAssetBytesMap(),
  initialCaches = {},
  failAsset = null,
  failMode = 'network',
  onlineBody = null,
  mutatedAsset = null,
  copyFailKey = null,
} = {}) {
  const stamped = stampSwForAssets(swSource, assetBytes);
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
          const rel = stamped.assets.find(a => key(a) === href);
          let body = assetBytes.get(rel);
          if (mutatedAsset && rel === mutatedAsset) {
            body = Buffer.concat([body, Buffer.from('\n// tampered-release\n')]);
          }
          m.set(href, new Response(body, { status: 200 }));
        },
        put: async (req, res) => {
          const href = key(req);
          if (copyFailKey && id === stamped.cacheId && href === key(copyFailKey)) {
            throw new Error('Synthetic CacheStorage write failure');
          }
          m.set(href, res.clone ? res.clone() : res);
        },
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
  vm.runInNewContext(stamped.source, {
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
  const cacheSnapshot = async name => {
    const m = stores.get(name);
    if (!m) return null;
    const h = createHash('sha256');
    for (const a of stamped.assets) {
      const r = m.get(key(a));
      if (!r) return 'INCOMPLETE';
      const b = Buffer.from(await r.clone().arrayBuffer());
      h.update(`${a}\0${b.length}\0`);
      h.update(b);
    }
    return h.digest('hex');
  };
  return {
    cacheId: stamped.cacheId,
    assets: stamped.assets,
    stores,
    deleted,
    fire,
    Req,
    cacheSnapshot,
    state: () => ({ skipped, claimed }),
    setOnline: v => { isOnline = v; },
  };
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
  assert.equal(h.stores.has(h.cacheId), true);
  assert.equal(h.stores.get(h.cacheId).size, 14);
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
  const assetBytes = makeAssetBytesMap();
  const stamped = stampSwForAssets(swJs, assetBytes);
  const completeEntries = Object.fromEntries([...assetBytes.entries()]);
  for (const [priorName, failMode] of [['cte-v1', 'network'], ['cte-v1', 'http'], [stamped.cacheId, 'network'], [stamped.cacheId, 'http']]) {
    const h = createSwHarness({
      assetBytes,
      initialCaches: {
        [priorName]: priorName === stamped.cacheId ? completeEntries : { './': 'prior-complete', 'lib/galaxy.mjs': 'prior-complete' },
        'unrelated-origin-cache': { './': 'keep-me' },
      },
      failAsset: 'lib/galaxy.mjs',
      failMode,
    });
    const before = await h.cacheSnapshot(priorName);
    await assert.rejects(() => h.fire('install'));
    assert.equal(h.state().skipped, false, `skipWaiting must not run (${priorName}/${failMode})`);
    assert.equal(h.stores.has(priorName), true, `active cache ${priorName} must stay intact (${failMode})`);
    assert.equal(await h.cacheSnapshot(priorName), before);
    assert.equal(h.stores.has('unrelated-origin-cache'), true);
    assert.equal([...h.stores.keys()].some(k => k.includes('-staging-')), false, 'staging cache must be removed');
    if (priorName !== h.cacheId) {
      assert.equal(h.stores.has(h.cacheId), false, 'incomplete candidate cache must not be created');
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

test('Pass 3 F-06: rejects HTTP-200 tampered bytes (X02), preserves immutable cache on copy failure (X03/X03b), and rolls back partial upgrade (X03c)', async () => {
  const assetBytes = makeAssetBytesMap();
  const stamped = stampSwForAssets(swJs, assetBytes);
  const completeEntries = Object.fromEntries([...assetBytes.entries()]);

  // F06-X02: HTTP 200 mixed-release content on lib/galaxy.mjs -> reject before touching active cache
  const hX02 = createSwHarness({
    assetBytes,
    initialCaches: { [stamped.cacheId]: completeEntries, 'unrelated-origin-cache': { './': 'keep' } },
    mutatedAsset: 'lib/galaxy.mjs',
  });
  const hashBeforeX02 = await hX02.cacheSnapshot(hX02.cacheId);
  await assert.rejects(() => hX02.fire('install'), /content-integrity/i);
  assert.equal(hX02.state().skipped, false);
  assert.equal(await hX02.cacheSnapshot(hX02.cacheId), hashBeforeX02);
  assert.equal(hX02.stores.has('unrelated-origin-cache'), true);
  assert.equal([...hX02.stores.keys()].some(k => k.includes('-staging-')), false);

  // F06-X03: changed shell + injected CacheStorage.put failure on same-ID cache -> reject; prior bytes identical
  const hX03 = createSwHarness({
    assetBytes,
    initialCaches: { [stamped.cacheId]: completeEntries, 'unrelated-origin-cache': { './': 'keep' } },
    mutatedAsset: './',
    copyFailKey: 'lib/galaxy.mjs',
  });
  const hashBeforeX03 = await hX03.cacheSnapshot(hX03.cacheId);
  await assert.rejects(() => hX03.fire('install'), /content-integrity/i);
  assert.equal(hX03.state().skipped, false);
  assert.equal(await hX03.cacheSnapshot(hX03.cacheId), hashBeforeX03);

  // F06-X03b: identical-byte retry with injected put failure -> returns cleanly without touching live cache
  const hX03b = createSwHarness({
    assetBytes,
    initialCaches: { [stamped.cacheId]: completeEntries, 'unrelated-origin-cache': { './': 'keep' } },
    copyFailKey: 'lib/galaxy.mjs',
  });
  const hashBeforeX03b = await hX03b.cacheSnapshot(hX03b.cacheId);
  await hX03b.fire('install');
  assert.equal(await hX03b.cacheSnapshot(hX03b.cacheId), hashBeforeX03b);
  assert.equal(hX03b.stores.has('unrelated-origin-cache'), true);

  // F06-X03c: versioned upgrade (cte-v1 -> new CACHE) with injected put failure -> rolls back partial CACHE, retains cte-v1
  const hX03c = createSwHarness({
    assetBytes,
    initialCaches: { 'cte-v1': { './': 'old-shell' }, 'unrelated-origin-cache': { './': 'keep' } },
    copyFailKey: 'lib/galaxy.mjs',
  });
  await assert.rejects(() => hX03c.fire('install'), /write failure/i);
  assert.equal(hX03c.state().skipped, false);
  assert.equal(hX03c.stores.has(hX03c.cacheId), false, 'partial new CACHE must be deleted on copy failure');
  assert.equal(hX03c.stores.has('cte-v1'), true);
  assert.equal(hX03c.stores.has('unrelated-origin-cache'), true);
});
