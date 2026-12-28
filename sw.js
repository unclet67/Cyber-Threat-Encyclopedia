// Offline cache for the installed (home-screen) app. Each build stamps a content-addressed immutable
// CACHE id over all CORE assets. Installs stage into an isolated cache and only populate CACHE once
// every CORE asset succeeds and verifies, so failures (even same-version retries) never disturb an
// active complete cache. CORE reads are served strictly from CACHE so navigation, modules, and data
// never mix across releases. /api/* is never cached. Google Fonts use a separate cache.
const CACHE_PREFIX = 'cte-';
const FONTS_CACHE = 'cte-fonts-v1';
const CACHE = 'cte-v3-db0688b76f73';
const CORE = [
  './',
  'data/bundle.json',
  'data/enrichment/galaxy.json',
  'manifest.webmanifest',
  'icons/icon-180.png',
  'icons/icon-192.png',
  'lib/galaxy.mjs',
  'lib/campaign-records.mjs',
  'lib/report.mjs',
  'lib/campaign-timeline.mjs',
  'lib/actor-comparison.mjs',
  'lib/intelligence-gaps.mjs',
  'lib/campaign-assessment.mjs',
  'lib/intelligence-update.mjs',
];

const CORE_URLS = new Set(CORE.map(u => new URL(u, location).href));
const SHELL_URL = new URL('./', location).href;
const INDEX_HTML_URL = new URL('index.html', location).href;

function resolveCoreKey(url) {
  const clean = new URL(url.href);
  clean.search = '';
  clean.hash = '';
  if (clean.href === INDEX_HTML_URL) return SHELL_URL;
  return CORE_URLS.has(clean.href) ? clean.href : null;
}

async function precacheAll() {
  const token = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  const stagingName = `${CACHE}-staging-${token}`;
  const staging = await caches.open(stagingName);
  try {
    const results = await Promise.allSettled(
      CORE.map(u => staging.add(new Request(u, { cache: 'reload' })))
    );
    const failed = results.find(r => r.status === 'rejected');
    if (failed) throw failed.reason;
    const verified = [];
    for (const u of CORE) {
      const req = new Request(u);
      const res = await staging.match(req);
      if (!res) throw new Error(`Missing staged asset: ${u}`);
      verified.push([req, res]);
    }
    const target = await caches.open(CACHE);
    for (const [req, res] of verified) {
      await target.put(req, res);
    }
  } finally {
    await caches.delete(stagingName);
  }
}

self.addEventListener('install', e => {
  e.waitUntil(precacheAll().then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(ks => Promise.all(
        ks.filter(k => k.startsWith(CACHE_PREFIX) && k !== CACHE && k !== FONTS_CACHE).map(k => caches.delete(k))
      ))
      .then(() => self.clients.claim())
  );
});

const putInCache = (cacheName, req, res) => {
  if (res.ok || res.type === 'opaque') {
    const copy = res.clone();
    caches.open(cacheName).then(c => c.put(req, copy));
  }
  return res;
};

const matchInCache = (cacheName, req, opts) => caches.open(cacheName).then(c => c.match(req, opts));

const cacheFirst = (cacheKey, req) => matchInCache(CACHE, cacheKey, { ignoreSearch: true })
  .then(hit => hit || fetch(req));

const staleWhileRevalidateFonts = req => matchInCache(FONTS_CACHE, req).then(hit => {
  const net = fetch(req).then(res => putInCache(FONTS_CACHE, req, res));
  if (hit) { net.catch(() => {}); return hit; }
  return net;
});

self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET') return;
  const local = url.origin === location.origin;
  // Offline, answer API reads with 404 so the page falls back to its read-only bundle.json, as it does on Pages.
  if (local && url.pathname.includes('/api/')) return e.respondWith(fetch(req).catch(() => new Response('', { status: 404 })));
  if (req.mode === 'navigate') return e.respondWith(cacheFirst(SHELL_URL, req));
  if (local) {
    const coreKey = resolveCoreKey(url);
    if (coreKey) return e.respondWith(cacheFirst(coreKey, req));
    return e.respondWith(fetch(req));
  }
  if (/^fonts\.(googleapis|gstatic)\.com$/.test(url.hostname)) return e.respondWith(staleWhileRevalidateFonts(req));
});
