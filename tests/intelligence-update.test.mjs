import { test } from 'node:test';
import assert from 'node:assert/strict';
import { intelligenceChanges, monitorReview, stageIntelligence } from '../lib/intelligence-update.mjs';

test('monitor artifacts expose actor leads and taxonomy independently, including partial coverage', () => {
  const item = { title: 'Lead', url: 'https://www.cisa.gov/advisory', profileUpdatesApplied: false };
  const report = { profileUpdatesApplied: false, paidAPICalls: 0, actorsMonitored: ['volt-typhoon'], coverage: 'partial',
    candidates: [
      { ...item, category: 'actor-reporting', actorIds: ['volt-typhoon'] },
      { ...item, category: 'actor-reporting', actorIds: ['salt-typhoon'] },
      { ...item, category: 'taxonomy', actorIds: [] },
      { ...item, category: 'taxonomy', url: 'javascript:alert(1)' },
    ] };
  const volt = monitorReview(report, 'volt-typhoon');
  assert.equal(volt.reporting.length, 1);
  assert.equal(volt.taxonomy.length, 1);
  assert.equal(volt.partial, true);
  assert.equal(monitorReview(report, 'flax-typhoon').monitored, false);
  assert.throws(() => monitorReview({ ...report, paidAPICalls: 1 }, 'volt-typhoon'), /weekly monitoring artifact/);
});

test('staging preserves identity, current citations and unselected sections and rejects stale or empty selections', () => {
  const actor = { id: 'volt-typhoon', _revision: 3, primaryName: 'Volt Typhoon', aliases: [{name: 'Alias'}],
    objectives: 'Old [S1]', capabilities: {summary: 'Curated'}, sources: [{ref: 'S1', url: 'https://example.org'}] };
  const job = { actorId: actor.id, baseRevision: 3, draft: { findings: [],
    sections: { objectives: 'New [R-b1234567-1]', capabilities: {summary: 'Curated'}, primaryName: 'Other' },
    sources: [{ref: 'R-b1234567-1', accessedAt: '2026-12-02'}, {ref: 'R-b1234567-2'}] } };
  assert.deepEqual(intelligenceChanges(actor, job.draft), ['objectives']);
  const next = stageIntelligence(actor, job, new Set(['objectives']));
  assert.deepEqual(next, { ...actor, objectives: job.draft.sections.objectives, sources: [...actor.sources, job.draft.sources[0]] });
  assert.equal(actor.objectives, 'Old [S1]');
  assert.throws(() => stageIntelligence(actor, job, new Set()), /Select at least one/);
  assert.throws(() => stageIntelligence(actor, job, new Set(['primaryName'])), /Select at least one/);
  assert.throws(() => stageIntelligence({ ...actor, _revision: 4 }, job, new Set(['objectives'])), /changed/);
});
