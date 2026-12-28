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

test('renderList restricts spotlight feature cards to explicitly featured actors', () => {
  const fnMatch = appHtml.match(/function\s+renderList\(\)\{([\s\S]*?)\n\}/);
  assert.ok(fnMatch, 'renderList must exist in app/index.html');
  assert.match(fnMatch[1], /a\.featured\s*===\s*true/);
  assert.doesNotMatch(fnMatch[1], /provenance\?\.origin==="import\+research"/);
  assert.match(fnMatch[1], /\.slice\(0,\s*6\)/);
});
