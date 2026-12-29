// Offline cache for the installed (home-screen) app. Each build stamps a content-addressed immutable
// CACHE id and per-asset CORE_INTEGRITY SHA-256 manifest over all CORE assets. Installs stage into
// an isolated cache and verify every asset's exact byte length and SHA-256 (plus combined build ID)
// before touching CACHE. An already-verified immutable CACHE is never overwritten on retry. CORE
// reads are served strictly from CACHE so navigation, modules, and data never mix across releases.
// /api/* is never cached. Google Fonts use a separate cache.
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
const CORE_INTEGRITY = {
  './': '108783:3487cb4b84d9b7b38169e4e7b66d2f0d5a988b5aec5e23462883a44358fd6093',
  'data/bundle.json': '5242116:97cbfdff1cfef837fc9f3f0da5a85a59f8d1ca64ad3b173f0357db8002a2406b',
  'data/enrichment/galaxy.json': '1578664:110c99e627183f333b5f02c56f9cb67e9ab458f6e0bd62f1bb4010997a53a4e3',
  'manifest.webmanifest': '500:97b0bdbbcaee6688ab83032fe5faa1985efa3c78589525e9a7e6300cf3f7dfc7',
  'icons/icon-180.png': '4419:550f79ccbbf455af204d0a99040c48bf6ece5ff4e535a37a8d331c879399e151',
  'icons/icon-192.png': '4662:0170e4573438f66ef10bd23862602faa7205d3cb9b92743e10375964a404a318',
  'lib/galaxy.mjs': '3460:e6e617c60a6603175119a63427333507ab63a960843ef126f0747fdd2f73e086',
  'lib/campaign-records.mjs': '1366:1bbc0466f9b15a9b100174a8bfc9b49d13912d269880e5f98211f824ba9c5ae5',
  'lib/report.mjs': '3357:66674af09982ce814933320761b203a015b95a26987bab0a71e59ae4e92cc02a',
  'lib/campaign-timeline.mjs': '1292:9780c813c717f4a866d299dc28612b3fa4d137079747036e929fbf200d87df94',
  'lib/actor-comparison.mjs': '1458:284fdefa9e52a99027818324f2b98d2d6755677be70847ec2425e9377fb7912b',
  'lib/intelligence-gaps.mjs': '2656:c4abb821f956509425c0b1d306a6622d4159037181e22ea831c675ed88ad03af',
  'lib/campaign-assessment.mjs': '3978:38afa62c7cb9457396dc9e39070e2b3576c6d89f5c79aef7f50db3cd88a186f5',
  'lib/intelligence-update.mjs': '3985:8c68163a40ecf89849a19577b73d691758420eb08f7dc78b1c1aeb5ada5d6629',
};

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function asciiBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

// Pure-JS SHA-256 (Uint8Array/Uint32Array/DataView only; works in Service Workers and bare node:vm).
function sha256Chunks(chunks) {
  let totalLen = 0;
  for (const c of chunks) totalLen += c.byteLength;
  const paddedLen = Math.ceil((totalLen + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  let pos = 0;
  for (const c of chunks) {
    buf.set(c, pos);
    pos += c.byteLength;
  }
  buf[totalLen] = 0x80;
  const view = new DataView(buf.buffer);
  const bitLen = totalLen * 8;
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map(v => v.toString(16).padStart(8, '0')).join('');
}

async function readAndVerifyCache(cacheObj) {
  if (!cacheObj) return null;
  const verified = [];
  const combinedChunks = [];
  for (const u of CORE) {
    const expected = CORE_INTEGRITY[u];
    if (typeof expected !== 'string' || !expected) return null;
    const req = new Request(u);
    const res = await cacheObj.match(req);
    if (!res || typeof res.arrayBuffer !== 'function') return null;
    if (res.status !== undefined && res.status !== 200) return null;
    const buf = new Uint8Array(await res.clone().arrayBuffer());
    const entryHash = `${buf.byteLength}:${sha256Chunks([buf])}`;
    if (entryHash !== expected) return null;
    combinedChunks.push(asciiBytes(`${u}\0${buf.byteLength}\0`));
    combinedChunks.push(buf);
    verified.push([req, res]);
  }
  const combinedId = `cte-v3-${sha256Chunks(combinedChunks).slice(0, 12)}`;
  if (combinedId !== CACHE) return null;
  return verified;
}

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
    const verified = await readAndVerifyCache(staging);
    if (!verified) {
      throw new Error(`Staged assets failed content-integrity verification for ${CACHE}`);
    }
    // Immutable cache protection: never overwrite an already-verified complete cache for CACHE.
    const existingKeys = await caches.keys();
    if (existingKeys.includes(CACHE)) {
      const existing = await caches.open(CACHE);
      if (await readAndVerifyCache(existing)) return;
    }
    const target = await caches.open(CACHE);
    try {
      for (const [req, res] of verified) {
        await target.put(req, res);
      }
      if (!(await readAndVerifyCache(target))) {
        throw new Error(`Published cache failed integrity verification for ${CACHE}`);
      }
    } catch (err) {
      await caches.delete(CACHE);
      throw err;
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
    caches.open(CACHE)
      .then(c => readAndVerifyCache(c))
      .then(verified => {
        if (!verified) throw new Error(`Active cache failed integrity verification: ${CACHE}`);
        return caches.keys();
      })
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
