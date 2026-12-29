"""Build the GitHub Pages version of the encyclopedia.

Usage: python3 scripts/build_pages.py   (run from the repo root)

- index.html: app/index.html wrapped in the same document skeleton claude.ai adds when it publishes
  the Artifact (doctype, charset, viewport, base reset), so GitHub Pages renders it identically,
  plus the home-screen app tags (manifest, iOS icon, service worker in sw.js).
- data/bundle.json: every actor record plus scenarios, which the page loads in read-only mode when
  the claude.ai database is not available.
- sw.js: stamps a deterministic content-addressed CACHE id over all CORE assets.
"""
import glob, hashlib, json, os, re

RESET = (":root{color-scheme:light;padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}"
         "body{margin:0;font:14px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}"
         "img{max-width:100%}[hidden]{display:none!important}")
PWA = ("<link rel=\"manifest\" href=\"manifest.webmanifest\">"
       "<link rel=\"apple-touch-icon\" href=\"icons/icon-180.png\">"
       "<meta name=\"theme-color\" content=\"#17201e\">"
       "<meta name=\"apple-mobile-web-app-capable\" content=\"yes\">"
       "<meta name=\"mobile-web-app-capable\" content=\"yes\">"
       "<meta name=\"apple-mobile-web-app-title\" content=\"Threat Actors\">"
       "<script>if('serviceWorker' in navigator)addEventListener('load',()=>navigator.serviceWorker.register('sw.js'))</script>")
app = open("app/index.html", encoding="utf-8").read()
page = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">"
        f"{PWA}<style>{RESET}</style></head><body>\n{app}\n</body></html>\n")
open("index.html", "w", encoding="utf-8").write(page)

actors = [json.load(open(f, encoding="utf-8")) for f in sorted(glob.glob("data/actors/*.json"))]
scen = [json.load(open(f, encoding="utf-8")) for f in sorted(glob.glob("data/scenarios/*.json"))]
for f, s in zip(sorted(glob.glob("data/scenarios/*.json")), scen):
    s.setdefault("id", f.split("/")[-1][:-5])
exported = max((a.get("updatedAt", "") for a in actors), default="")[:10]
json.dump({"exported": exported, "actors": actors, "scenarios": scen}, open("data/bundle.json", "w", encoding="utf-8"), separators=(",", ":"))

def stamp_sw_cache(sw_path="sw.js"):
    if not os.path.exists(sw_path):
        return None
    text = open(sw_path, encoding="utf-8").read()
    m_core = re.search(r"const\s+CORE\s*=\s*\[(.*?)\];", text, re.S)
    if not m_core:
        raise ValueError("CORE array not found in sw.js")
    assets = re.findall(r"""["']([^"']+)["']""", m_core.group(1))
    h = hashlib.sha256()
    integrity_lines = []
    for asset in assets:
        disk = "index.html" if asset == "./" else asset
        raw = open(disk, "rb").read()
        h.update(f"{asset}\0{len(raw)}\0".encode("utf-8"))
        h.update(raw)
        asset_sha = hashlib.sha256(raw).hexdigest()
        integrity_lines.append(f"  '{asset}': '{len(raw)}:{asset_sha}',")
    cache_id = f"cte-v3-{h.hexdigest()[:12]}"
    updated, count = re.subn(r"const\s+CACHE\s*=\s*'[^']+';", f"const CACHE = '{cache_id}';", text, count=1)
    if count != 1:
        raise ValueError("CACHE declaration not found in sw.js")
    manifest_block = "const CORE_INTEGRITY = {\n" + "\n".join(integrity_lines) + "\n};"
    updated, icount = re.subn(r"const\s+CORE_INTEGRITY\s*=\s*\{.*?\};", manifest_block, updated, count=1, flags=re.S)
    if icount != 1:
        raise ValueError("CORE_INTEGRITY declaration not found in sw.js")
    if updated != text:
        open(sw_path, "w", encoding="utf-8").write(updated)
    return cache_id

cache_id = stamp_sw_cache()
extra = f"; sw cache={cache_id}" if cache_id else ""
print(f"index.html written; bundle: {len(actors)} actors, {len(scen)} scenarios, exported {exported}{extra}")
