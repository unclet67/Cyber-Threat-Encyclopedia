import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, readdirSync } from 'node:fs';
import { makeResearchRequest, parseResearch, sectionSchemas } from '../server/research-schema.mjs';
import { handleResearch } from '../server/research.mjs';

const snapshot = { actors: [{ id: 'salt-typhoon', primaryName: 'Salt Typhoon' }], scenarios: [] };
const jobId = 'a1234567-1234-4234-8234-123456789012';
const expectedRefPrefix = 'R-a1234567123442348234123456789012-';
const sourceUrl = 'https://www.cisa.gov/news-events/cybersecurity-advisories/example';
function emptySections() {
  return Object.fromEntries(Object.keys(sectionSchemas).map(k => [k, null]));
}
function completion(url = sourceUrl) {
  return { id: 'resp_test', status: 'completed', output: [
    { type: 'web_search_call', status: 'completed', action: { sources: [{ url: sourceUrl }] } },
    { type: 'message', content: [{ type: 'output_text', text: JSON.stringify({
      summary: 'Research found reporting [R1].', cautions: ['Publication date unverified.'],
      sections: { ...emptySections(), identification: { summary: 'Public reporting [R1].', firstObserved: '', notes: '' } },
      sources: [{ ref: 'R1', date: '2025-01-01', publisher: 'CISA', title: 'Public advisory', url, locator: 'p. 1' }],
      findings: [{ id: 'F1', category: 'actor-reporting', actorScope: 'salt-typhoon', claim: 'Public reporting [R1].', confidence: 'moderate', gap: '' }],
      sectionBindings: [{ section: 'identification', findingIds: ['F1'] }],
    }) }] },
  ] };
}
function database() {
  const sql = new DatabaseSync(':memory:');
  for (const file of readdirSync('drizzle').filter(f => f.endsWith('.sql')).sort()) sql.exec(readFileSync(`drizzle/${file}`, 'utf8'));
  return { prepare(query) { return { bind(...args) { return {
    async all() { return { results: sql.prepare(query).all(...args) }; },
    async first() { return sql.prepare(query).get(...args) ?? null; },
    async run() { return { meta: { changes: sql.prepare(query).run(...args).changes } }; },
  }; } }; } };
}
const request = (method, path = '', body, user = 'owner', origin = 'https://encyclopedia.test') => new Request(`https://encyclopedia.test/api/research${path}`, {
  method, headers: { ...(user ? { 'oai-authenticated-user-id': user } : {}), ...(body ? { 'Content-Type': 'application/json', origin } : {}) },
  ...(body ? { body: JSON.stringify({ paidResearchApproved: true, ...body }) } : {}),
});
test('research request excludes saved notes, requires search, and uses structured output', () => {
  const r = makeResearchRequest({ primaryName: 'Salt Typhoon', objectives: 'PRIVATE NOTE' }, 'Attribution');
  assert.ok(!JSON.stringify(r).includes('PRIVATE NOTE'));
  assert.equal(r.tool_choice, 'required');
  assert.equal(r.background, true);
  assert.equal(r.text.format.strict, true);
});
test('matches citation URLs to search evidence and namespaces references', () => {
  const draft = parseResearch(completion(), jobId);
  assert.equal(draft.sources[0].ref, `${expectedRefPrefix}1`);
  assert.ok(draft.sections.identification.summary.includes(`[${expectedRefPrefix}1]`));
  assert.throws(() => parseResearch(completion('https://fabricated.test/source'), jobId), /matched/);
  const noSearch = completion(); noSearch.output.shift();
  assert.throws(() => parseResearch(noSearch, jobId), /web search/);
  const noCitations = completion(); const d = JSON.parse(noCitations.output[1].content[0].text); d.sections.identification.summary = 'Unsupported claim'; noCitations.output[1].content[0].text = JSON.stringify(d);
  assert.throws(() => parseResearch(noCitations, jobId), /lacks valid/);
  const uncitedAttr = completion(); const da = JSON.parse(uncitedAttr.output[1].content[0].text); da.sections.attribution = { sponsor: 'Sponsor [R1]', confidence: 'High without ref', basis: 'Basis [R1]' }; uncitedAttr.output[1].content[0].text = JSON.stringify(da);
  assert.throws(() => parseResearch(uncitedAttr, jobId), /attribution field lacks/);
  const uncitedCamp = completion(); const dc = JSON.parse(uncitedCamp.output[1].content[0].text); dc.sections.campaigns = [{ date: '2025', name: 'Cited', summary: 'Summary [R1]', sources: ['R1'] }, { date: '2025', name: 'Uncited', summary: 'No ref here', sources: [] }]; uncitedCamp.output[1].content[0].text = JSON.stringify(dc);
  assert.throws(() => parseResearch(uncitedCamp, jobId), /campaign lacks/);
  const emptyTitle = completion(); const dt = JSON.parse(emptyTitle.output[1].content[0].text); dt.sources[0].title = '   '; emptyTitle.output[1].content[0].text = JSON.stringify(dt);
  assert.throws(() => parseResearch(emptyTitle, jobId), /matched/);
});
test('enforces identity and same-origin writes before calling provider', async () => {
  const env = { DB: database(), OPENAI_API_KEY: 'test-secret' };
  const never = () => { throw new Error('Provider must not be called'); };
  assert.equal((await handleResearch(request('POST', '', {}, null), env, snapshot, never)).status, 401);
  assert.equal((await handleResearch(request('POST', '', {}, 'owner', 'https://other.test'), env, snapshot, never)).status, 403);
  assert.equal((await handleResearch(request('GET', '?actor=salt-typhoon'), { DB: env.DB }, snapshot, never)).status, 200);
});
test('normalizes written dates and rejects impossible dates', () => {
  const result = completion();
  const draft = JSON.parse(result.output[1].content[0].text);
  draft.sources[0].date = 'September 03, 2025';
  result.output[1].content[0].text = JSON.stringify(draft);
  assert.equal(parseResearch(result, jobId).sources[0].date, '2025-09-03');
  draft.sources[0].date = '2025-02-30';
  result.output[1].content[0].text = JSON.stringify(draft);
  assert.throws(() => parseResearch(result, jobId), /invalid publication date/);
});
test('background jobs are idempotent, private, resumable, and do not save profiles', async () => {
  const env = { DB: database(), OPENAI_API_KEY: 'test-secret' };
  let starts = 0;
  const provider = async (url, options) => {
    assert.equal(options.headers.Authorization, 'Bearer test-secret');
    if (options.method === 'POST') { starts++; return Response.json({ id: 'resp_test', status: 'queued' }); }
    return Response.json(completion());
  };
  const body = { actorId: 'salt-typhoon', focus: '', requestId: jobId };
  assert.equal((await handleResearch(request('POST', '', body), env, snapshot, provider)).status, 202);
  await handleResearch(request('POST', '', body), env, snapshot, provider);
  assert.equal(starts, 1);
  const other = await (await handleResearch(request('GET', `?job=${jobId}`, null, 'other'), env, snapshot, provider)).json();
  assert.equal(other.job, null);
  const ready = await (await handleResearch(request('GET', `?job=${jobId}&poll=1`), env, snapshot, provider)).json();
  assert.equal(ready.job.status, 'completed');
  assert.equal(ready.job.draft.sources.length, 1);
  assert.equal((await env.DB.prepare('SELECT * FROM profiles').bind().all()).results.length, 0);
  const cached = await (await handleResearch(request('GET', '?actor=salt-typhoon'), env, snapshot, () => { throw new Error('Must use cached result'); })).json();
  assert.equal(cached.job.id, jobId);
});
test('provider errors do not leak keys or payloads', async () => {
  const env = { DB: database(), OPENAI_API_KEY: 'test-secret' };
  const result = await handleResearch(request('POST', '', { actorId: 'salt-typhoon', focus: '', requestId: jobId }), env, snapshot,
    async () => Response.json({ error: { message: 'test-secret internal details' } }, { status: 429 }));
  const text = await result.text();
  assert.equal(result.status, 502);
  assert.ok(text.includes('quota'));
  assert.ok(!text.includes('test-secret'));
});

test('research requests have conservative hard ceilings for paid output and search calls',()=>{
 const r=makeResearchRequest({primaryName:'Salt Typhoon'},'');
 assert.ok(r.max_output_tokens<=4000);assert.ok(r.max_tool_calls<=4);
});
test('global monthly research reservation blocks paid starts, including failed attempts',async()=>{
 const env={DB:database(),OPENAI_API_KEY:'test-secret',RESEARCH_MONTHLY_RUNS:'1'};
 const provider=async()=>Response.json({error:{message:'private'}},{status:429});
 const first=await handleResearch(request('POST','',{actorId:'salt-typhoon',focus:'',requestId:jobId}),env,snapshot,provider);assert.equal(first.status,502);
 // Failure retains its reservation. Advance its cooldown timestamp while staying in the month.
 await env.DB.prepare('UPDATE research_jobs SET created_at = ? WHERE id = ?').bind(Date.now()-60000,jobId).run();
 const second=await handleResearch(request('POST','',{actorId:'salt-typhoon',focus:'',requestId:'b1234567-1234-4234-8234-123456789012'}),env,snapshot,()=>{throw new Error('Budget must block provider');});
 assert.equal(second.status,429);assert.match((await second.json()).error,/budget/i);
});
test('budget status is authenticated and invalid quota settings fail closed',async()=>{
 const env={DB:database(),OPENAI_API_KEY:'test-secret',RESEARCH_MONTHLY_RUNS:'0'};
 const status=await handleResearch(request('GET','?budget=1'),env,snapshot);assert.equal(status.status,200);assert.equal((await status.json()).budget.monthlyLimit,0);
 const r=await handleResearch(request('POST','',{actorId:'salt-typhoon',focus:'',requestId:jobId}),env,snapshot,()=>{throw new Error('disabled');});assert.equal(r.status,429);
});

test('opening the workflow and checking budget never contact the provider', async () => {
  const env = { DB: database(), OPENAI_API_KEY: 'test-secret' };
  let calls = 0;
  const provider = () => { calls++; throw new Error('Unexpected provider request'); };
  await env.DB.prepare("INSERT INTO research_jobs (id, user_id, actor_id, base_revision, response_id, status, created_at) VALUES (?, ?, ?, 0, ?, 'queued', ?)").bind(jobId, 'owner', 'salt-typhoon', 'resp_test', Date.now()).run();
  const cached = await (await handleResearch(request('GET', '?actor=salt-typhoon'), env, snapshot, provider)).json();
  assert.equal(cached.job.status, 'queued');
  const budget = await (await handleResearch(request('GET', '?budget=1'), { DB: env.DB }, snapshot, provider)).json();
  assert.equal(budget.configured, false);
  const rejected = await handleResearch(request('POST', '', { actorId: 'salt-typhoon', focus: '', requestId: jobId, paidResearchApproved: false }), env, snapshot, provider);
  assert.equal(rejected.status, 400);
  assert.equal(calls, 0);
});

test('taxonomy findings are reviewable but cannot justify a proposed section', () => {
  const result = completion();
  const part = result.output[1].content[0];
  const draft = JSON.parse(part.text);
  draft.sources[0].date = '2025-09-03';
  draft.findings = [{ id: 'F1', category: 'taxonomy', claim: 'Technique label changed [R1].', confidence: 'high', gap: '' }];
  draft.sectionBindings = [{ section: 'identification', findingIds: ['F1'] }];
  part.text = JSON.stringify(draft);
  assert.throws(() => parseResearch(result, jobId), /Taxonomy and unresolved/);
  draft.sections.identification = null;
  draft.sectionBindings = [];
  part.text = JSON.stringify(draft);
  const parsed = parseResearch(result, jobId);
  assert.equal(parsed.findings[0].category, 'taxonomy');
  assert.match(parsed.sources[0].accessedAt, /^\d{4}-\d{2}-\d{2}$/);
});

test('rename preserves prose tokens like R2/R8/R15 and allows refs shared between reporting and taxonomy findings', () => {
  const result = completion();
  const part = result.output[1].content[0];
  const draft = JSON.parse(part.text);
  draft.sources[0].date = '2025-09-03';
  draft.sources[0].locator = 'p. 2';
  draft.summary = 'Targets Windows Server 2012 R2 and logs R8/R15 values [R1].';
  draft.sections.identification = {
    summary: 'Observed on Windows Server 2012 R2 [R1].',
    firstObserved: '',
    notes: 'Register R8 noted [R1].',
  };
  draft.sections.campaigns = [{ date: '2025-09', name: 'Campaign R2', summary: 'Campaign R2 abused Windows Server 2012 R2 in 2025-09 [R1].', sources: ['R1'] }];
  draft.findings = [
    { id: 'F1', category: 'actor-reporting', actorScope: 'salt-typhoon', claim: 'Observed on Windows Server 2012 R2 [R1].', confidence: 'moderate', gap: '' },
    { id: 'F2', category: 'actor-reporting', actorScope: 'salt-typhoon', claim: 'Register R8 noted [R1].', confidence: 'moderate', gap: '' },
    { id: 'F3', category: 'actor-reporting', actorScope: 'salt-typhoon', claim: 'Campaign R2 abused Windows Server 2012 R2 in 2025-09 [R1].', confidence: 'moderate', gap: '' },
    { id: 'F4', category: 'taxonomy', claim: 'Also discusses technique label change [R1].', confidence: 'high', gap: '' },
  ];
  draft.sectionBindings = [
    { section: 'identification', findingIds: ['F1', 'F2'] },
    { section: 'campaigns', findingIds: ['F3'] },
  ];
  part.text = JSON.stringify(draft);
  const parsed = parseResearch(result, jobId);
  assert.equal(parsed.sources[0].ref, `${expectedRefPrefix}1`);
  assert.ok(parsed.summary.includes('Windows Server 2012 R2'));
  assert.ok(parsed.summary.includes('R8/R15'));
  assert.ok(parsed.summary.includes(`[${expectedRefPrefix}1]`));
  assert.ok(parsed.sections.identification.summary.includes('Windows Server 2012 R2'));
  assert.equal(parsed.sections.identification.notes, `Register R8 noted [${expectedRefPrefix}1].`);
  assert.deepEqual(parsed.sections.campaigns[0].sources, [`${expectedRefPrefix}1`]);
  assert.equal(parsed.sections.campaigns[0].name, 'Campaign R2');
  assert.equal(parsed.findings.length, 4);
});

test('rejects malformed non-UUID requestId values', async () => {
  const env = { DB: database(), OPENAI_API_KEY: 'test-secret' };
  const never = () => { throw new Error('Provider must not be called'); };
  const bad = await handleResearch(request('POST', '', { actorId: 'salt-typhoon', focus: '', requestId: '-'.repeat(36) }), env, snapshot, never);
  assert.equal(bad.status, 400);
});

test('F-03: blocks untyped drafts, actor substitution, polarity reversal, ungrounded nested fields, and taxonomy leakage', () => {
  const makeDraft = (overrides) => {
    const base = completion();
    const part = base.output[1].content[0];
    const draft = {
      summary: 'Fixture Windows Server 2012 R2 [R1]',
      cautions: [],
      sections: emptySections(),
      sources: [{ ref: 'R1', date: '2025-01-01', publisher: 'Fixture', title: 'Advisory | R2', url: sourceUrl, locator: 'p. 1' }],
      ...overrides,
    };
    part.text = JSON.stringify(draft);
    return base;
  };
  const dualFindings = [
    { id: 'F1', category: 'actor-reporting', actorScope: 'fixture-alpha', claim: 'Fixture Alpha targeted telecom networks on Windows Server 2012 R2 [R1].', confidence: 'moderate', gap: '' },
    { id: 'F2', category: 'taxonomy', claim: 'Fixture taxonomy label changed for indicator removal [R1].', confidence: 'high', gap: '' },
  ];
  const objBinding = [{ section: 'objectives', findingIds: ['F1'] }];

  // Untyped draft without findings/sectionBindings -> REJECT (no bypass!)
  assert.throws(() => parseResearch(makeDraft({
    sections: { ...emptySections(), objectives: 'Taxonomy classification changed [R1].' },
  }), jobId), /typed findings and sectionBindings/);

  // Draft with findings but missing sectionBindings -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sections: { ...emptySections(), objectives: dualFindings[0].claim },
  }), jobId), /typed findings and sectionBindings/);

  // Actor substitution with overlapping words -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: 'Fixture Beta targeted telecom networks on Windows Server 2012 R2 [R1].' },
  }), jobId), /not demonstrably grounded/);

  // Negation / polarity reversal -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: 'Fixture Alpha never targeted telecom networks on Windows Server 2012 R2 [R1].' },
  }), jobId), /not demonstrably grounded/);

  // Reverse negation drop (finding is negative, proposed claim drops negation) -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: [{ id: 'F1', category: 'actor-reporting', actorScope: 'fixture-alpha', claim: 'Fixture Alpha never targeted hospitals [R1].', confidence: 'moderate', gap: '' }],
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: 'Fixture Alpha targeted hospitals [R1].' },
  }), jobId), /not demonstrably grounded/);

  // Unsupported qualification -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: 'Fixture Alpha exclusively targeted telecom networks on Windows Server 2012 R2 [R1].' },
  }), jobId), /not demonstrably grounded/);

  // Nested ungrounded targeting sectors/regions -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: [{ section: 'targeting', findingIds: ['F1'] }],
    sections: { ...emptySections(), targeting: { sectors: ['Telecom', 'Unreported sector'], regions: ['Unreported region'], notes: dualFindings[0].claim } },
  }), jobId), /targeting entry is not grounded/);

  // Nested ungrounded software/attack/campaign -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: [{ section: 'capabilities', findingIds: ['F1'] }],
    sections: { ...emptySections(), capabilities: { summary: dualFindings[0].claim, software: [{ id: 'S9999', name: 'InventedTool', type: 'tool' }] } },
  }), jobId), /software name is not grounded/);

  // Dual-use source copying taxonomy or uncertain claim into objectives -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: 'Fixture taxonomy label changed [R1].' },
  }), jobId), /Taxonomy and unresolved/);
  assert.throws(() => parseResearch(makeDraft({
    findings: [
      dualFindings[0],
      { id: 'F2', category: 'uncertain', claim: 'Unverified link to separate regional proxy cluster [R1].', confidence: 'low', gap: 'Needs corroboration' },
    ],
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: 'Unverified link to separate regional proxy cluster [R1].' },
  }), jobId), /Taxonomy and unresolved/);

  // Mixed section (valid sentence + taxonomy sentence) -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: `${dualFindings[0].claim} ${dualFindings[1].claim}` },
  }), jobId), /Taxonomy and unresolved/);

  // Multi-source section where second source only backs taxonomy -> REJECT
  const twoSrc = makeDraft({
    sources: [
      { ref: 'R1', date: '2025-01-01', publisher: 'Fixture', title: 'Report 1', url: sourceUrl, locator: 'p. 1' },
      { ref: 'R2', date: '2025-01-02', publisher: 'MITRE', title: 'Release', url: sourceUrl, locator: 'p. 2' },
    ],
    findings: [
      dualFindings[0],
      { id: 'F2', category: 'taxonomy', claim: 'ATT&CK renamed subtechnique [R2].', confidence: 'high', gap: '' },
    ],
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: 'Fixture Alpha targeted telecom networks on Windows Server 2012 R2 [R1] [R2].' },
  });
  assert.throws(() => parseResearch(twoSrc, jobId), /Taxonomy and unresolved/);

  // Binding a section to a taxonomy finding ID -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: [{ section: 'objectives', findingIds: ['F2'] }],
    sections: { ...emptySections(), objectives: dualFindings[0].claim },
  }), jobId), /Taxonomy and unresolved/);

  // Mismatched actorScope -> REJECT
  assert.throws(() => parseResearch(makeDraft({
    findings: [{ ...dualFindings[0], actorScope: 'Other Actor' }],
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: dualFindings[0].claim },
  }), { id: 'fixture-alpha', primaryName: 'Fixture Alpha' }), /Invalid research job/);
  assert.throws(() => parseResearch(makeDraft({
    findings: [{ ...dualFindings[0], actorScope: 'Other Actor' }],
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: dualFindings[0].claim },
  }), jobId, { actor: { id: 'fixture-alpha', primaryName: 'Fixture Alpha' } }), /actorScope/);

  // Positive control: typed sectionBindings + exact bound actor-reporting claim passes, preserves taxonomy note, R2, and pipes
  const positive = parseResearch(makeDraft({
    findings: dualFindings,
    sectionBindings: objBinding,
    sections: { ...emptySections(), objectives: dualFindings[0].claim },
  }), jobId, { actor: { id: 'fixture-alpha', primaryName: 'Fixture Alpha' } });
  assert.equal(positive.sources[0].ref, `${expectedRefPrefix}1`);
  assert.equal(positive.sources[0].title, 'Advisory | R2');
  assert.ok(positive.sections.objectives.includes('Windows Server 2012 R2'));
  assert.equal(positive.findings[1].category, 'taxonomy');
});

test('Pass 3 F-03: enforces mandatory actorScope, speculation preservation, targeting relations, observed ATT&CK rules, and locator/excerpt provenance', () => {
  const target = { id: 'fixture-alpha', primaryName: 'Fixture Alpha', aliases: [] };
  const mk = (section, val, finding, sourceExtra = { locator: 'p. 3' }) => {
    const base = completion();
    base.output[1].content[0].text = JSON.stringify({
      summary: 'Fixture Windows Server 2012 R2 [R1]',
      cautions: [],
      sections: { ...emptySections(), [section]: val },
      sources: [{ ref: 'R1', date: '2025-01-01', publisher: 'Fixture', title: 'Report', url: sourceUrl, ...sourceExtra }],
      findings: [{ id: 'F1', category: 'actor-reporting', confidence: 'moderate', gap: '', ...finding }],
      sectionBindings: [{ section, findingIds: ['F1'] }],
    });
    return base;
  };
  // F03-X01 positive exact binding
  assert.ok(parseResearch(mk('objectives', 'Fixture Alpha targeted telecom networks [R1].', { actorScope: 'fixture-alpha', claim: 'Fixture Alpha targeted telecom networks [R1].' }), jobId, { actor: target }).sections.objectives);
  // F03-X02 omitted actorScope
  assert.throws(() => parseResearch(mk('objectives', 'Fixture Beta targeted telecom networks [R1].', { claim: 'Fixture Beta targeted telecom networks [R1].' }), jobId, { actor: target }), /actorScope/);
  // F03-X02 spoofed actorScope on foreign actor subject
  assert.throws(() => parseResearch(mk('objectives', 'Fixture Beta targeted telecom networks [R1].', { actorScope: 'fixture-alpha', claim: 'Fixture Beta targeted telecom networks [R1].' }), jobId, { actor: target }), /different threat actor/);
  // F03-X03 speculation prefix removal
  assert.throws(() => parseResearch(mk('objectives', 'Fixture Alpha targeted telecom networks [R1].', { actorScope: 'fixture-alpha', claim: 'Researchers speculate that Fixture Alpha targeted telecom networks [R1].' }), jobId, { actor: target }), /not demonstrably grounded/);
  // F03-X04 conference mention promoted to sector
  assert.throws(() => parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: 'Fixture Alpha appeared at a telecom industry conference [R1].' }, { actorScope: 'fixture-alpha', claim: 'Fixture Alpha appeared at a telecom industry conference [R1].' }), jobId, { actor: target }), /established targeting relationship/);
  // Positive targeting relation control
  assert.ok(parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: 'Fixture Alpha targeted telecom networks [R1].' }, { actorScope: 'fixture-alpha', claim: 'Fixture Alpha targeted telecom networks [R1].' }), jobId, { actor: target }).sections.targeting);
  // F03-X05 taxonomy example promoted to ATT&CK
  assert.throws(() => parseResearch(mk('attack', [{ id: 'T1070', name: 'Indicator Removal', source: 'Fixture Alpha observed this technique [R1].', tactics: ['stealth'] }], { actorScope: 'fixture-alpha', claim: 'Fixture Alpha report discussed T1070 Indicator Removal as a taxonomy example [R1].' }), jobId, { actor: target }), /taxonomy examples are not eligible/);
  // Positive observed ATT&CK control
  assert.ok(parseResearch(mk('attack', [{ id: 'T1070', name: 'Indicator Removal', source: 'Fixture Alpha used T1070 Indicator Removal for stealth [R1].', tactics: ['stealth'] }], { actorScope: 'fixture-alpha', claim: 'Fixture Alpha used T1070 Indicator Removal for stealth [R1].' }), jobId, { actor: target }).sections.attack);
  // F03-X06 missing locator and excerpt
  assert.throws(() => parseResearch(mk('objectives', 'Fixture Alpha targeted telecom networks [R1].', { actorScope: 'fixture-alpha', claim: 'Fixture Alpha targeted telecom networks [R1].' }, {}), jobId, { actor: target }), /locator or excerpt/);
});

test('F-04: canonical 32-hex UUID namespaces prevent collisions across shared prefixes and deduplicate case variants', async () => {
  const env = { DB: database(), OPENAI_API_KEY: 'test-secret' };
  let providerCalls = 0;
  const provider = async () => {
    providerCalls++;
    const c = completion();
    const d = JSON.parse(c.output[1].content[0].text);
    d.sources[0].date = '2025-01-01';
    d.sources[0].title = 'Advisory | Windows 2012 R2';
    c.output[1].content[0].text = JSON.stringify(d);
    return Response.json({ id: 'resp_upper', ...c });
  };
  const upper = jobId.toUpperCase();
  const mixed = jobId.slice(0, 4).toUpperCase() + jobId.slice(4);
  const first = await (await handleResearch(request('POST', '', { actorId: 'salt-typhoon', focus: 'R2', requestId: upper }), env, snapshot, provider)).json();
  const second = await (await handleResearch(request('POST', '', { actorId: 'salt-typhoon', focus: 'R2', requestId: mixed }), env, snapshot, provider)).json();
  assert.equal(providerCalls, 1);
  assert.equal(first.job.id, jobId);
  assert.equal(second.job.id, jobId);
  assert.equal(first.job.draft.sources[0].ref, `${expectedRefPrefix}1`);
  assert.match(first.job.draft.sources[0].ref, /^R-[0-9a-f]{32}-\d+$/);
  assert.equal(first.job.draft.sources[0].title, 'Advisory | Windows 2012 R2');
  const getUpper = await (await handleResearch(request('GET', `?job=${upper}`), env, snapshot, provider)).json();
  assert.equal(getUpper.job.id, jobId);
  assert.equal(providerCalls, 1);

  // Two distinct UUIDs sharing the same 8-character prefix emit distinct refs
  const secondUuid = 'a1234567-9999-4999-8999-999999999999';
  const p1 = parseResearch(completion(), jobId);
  const p2 = parseResearch(completion(), secondUuid);
  assert.notEqual(p1.sources[0].ref, p2.sources[0].ref);
  assert.equal(p2.sources[0].ref, 'R-a1234567999949998999999999999999-1');
});

test('Pass 4 F-03: blocks foreign co-mention, contextual sector after valid predicate, publication/detection date onset misuse, and preserves Y06 & positive onset/compound controls', async () => {
  const target = { id: 'fixture-alpha', primaryName: 'Fixture Alpha', aliases: [] };
  const alphaSnap = { actors: [target], scenarios: [] };
  const mk = (section, val, claim, extra = {}) => {
    const base = completion();
    base.output[1].content[0].text = JSON.stringify({
      summary: 'Fixture Windows Server 2012 R2 [R1]',
      cautions: [],
      sections: { ...emptySections(), [section]: val },
      sources: [{ ref: 'R1', date: '2025-01-01', publisher: 'Fixture', title: 'Report', url: sourceUrl, locator: 'p. 3' }],
      findings: [{ id: 'F1', category: 'actor-reporting', actorScope: 'fixture-alpha', claim, confidence: 'moderate', gap: '', ...extra }],
      sectionBindings: [{ section, findingIds: ['F1'] }],
    });
    return base;
  };

  // F03-Y04 co-mention foreign actor as targeting subject
  const y04Claim = 'Fixture Beta targeted telecom networks while Fixture Alpha attended a meeting [R1].';
  assert.throws(() => parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: y04Claim }, y04Claim), jobId, { actor: target }), /different threat actor|targeting relationship/);

  // Co-mention foreign actor without shared prefix
  const viperClaim = 'Shadow Viper targeted telecom networks while Fixture Alpha attended a meeting [R1].';
  assert.throws(() => parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: viperClaim }, viperClaim), jobId, { actor: target }), /different threat actor|targeting relationship/);

  // Passive foreign actor
  const passiveBad = 'Telecom networks were targeted by Fixture Beta while Fixture Alpha was inactive [R1].';
  assert.throws(() => parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: passiveBad }, passiveBad), jobId, { actor: target }), /different threat actor|targeting relationship/);

  // Multi-actor ambiguity
  const disjClaim = 'Fixture Alpha or Fixture Beta targeted telecom networks [R1].';
  assert.throws(() => parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: disjClaim }, disjClaim), jobId, { actor: target }), /different threat actor|targeting relationship/);

  // F03-Y05 contextual sector after valid targeting predicate
  const y05Claim = 'Fixture Alpha targeted energy networks and met telecom vendors [R1].';
  assert.throws(() => parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: y05Claim }, y05Claim), jobId, { actor: target }), /targeting relationship/);
  for (const badCtx of [
    'Fixture Alpha targeted energy networks and spoke with telecom executives [R1].',
    'Fixture Alpha targeted energy networks after visiting telecom suppliers [R1].',
    'Fixture Alpha targeted energy networks using telecom hardware [R1].',
  ]) {
    assert.throws(() => parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: badCtx }, badCtx), jobId, { actor: target }), /targeting relationship/, `Expected reject: ${badCtx}`);
  }

  // F03-Y06 positive targeting + compound + passive controls
  const y06Claim = 'Fixture Alpha targeted telecom networks [R1].';
  assert.ok(parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: y06Claim }, y06Claim), jobId, { actor: target }).sections.targeting);
  const comp1 = 'Fixture Alpha targeted energy and telecom networks [R1].';
  assert.ok(parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: comp1 }, comp1), jobId, { actor: target }).sections.targeting);
  const comp2 = 'Fixture Alpha targeted energy networks and compromised telecom vendors [R1].';
  assert.ok(parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: comp2 }, comp2), jobId, { actor: target }).sections.targeting);
  const passOk = 'Telecom networks were targeted by Fixture Alpha [R1].';
  assert.ok(parseResearch(mk('targeting', { sectors: ['Telecom'], regions: [], notes: passOk }, passOk), jobId, { actor: target }).sections.targeting);

  // F03-Y07 publication date misclassified as firstObserved
  const y07Claim = 'The report on Fixture Alpha was published in 2025 [R1].';
  assert.throws(() => parseResearch(mk('identification', { summary: y07Claim, firstObserved: '2025', notes: '' }, y07Claim), jobId, { actor: target }), /onset|first-observed/);

  // Separate publication and onset dates in same sentence
  const dualClaim = 'A 2025 report stated that Fixture Alpha was first observed operating in 2021 [R1].';
  assert.throws(() => parseResearch(mk('identification', { summary: dualClaim, firstObserved: '2025', notes: '' }, dualClaim), jobId, { actor: target }), /onset|first-observed/);
  assert.equal(parseResearch(mk('identification', { summary: dualClaim, firstObserved: '2021', notes: '' }, dualClaim), jobId, { actor: target }).sections.identification.firstObserved, '2021');
  assert.throws(() => parseResearch(mk('identification', { summary: dualClaim, firstObserved: '2021-01-01', notes: '' }, dualClaim), jobId, { actor: target }), /onset|first-observed/);

  // Detection-only date cannot establish firstObserved
  const detClaim = 'The intrusion by Fixture Alpha was detected in 2024 [R1].';
  assert.throws(() => parseResearch(mk('identification', { summary: detClaim, firstObserved: '2024', notes: '' }, detClaim), jobId, { actor: target }), /onset|first-observed/);

  // Positive onset phrasing
  const onsetOk = 'Fixture Alpha has been active since 2022 [R1].';
  assert.equal(parseResearch(mk('identification', { summary: onsetOk, firstObserved: '2022', notes: '' }, onsetOk), jobId, { actor: target }).sections.identification.firstObserved, '2022');

  // Campaign publication date cannot establish campaign date
  const campPub = 'The report on Campaign R2 was published in 2025 [R1].';
  assert.throws(() => parseResearch(mk('campaigns', [{ date: '2025', name: 'Campaign R2', summary: campPub, sources: ['R1'] }], campPub), jobId, { actor: target }), /publication dates cannot establish campaign dates/);

  // Mocked handleResearch HTTP boundary: Y04/Y05/Y07 -> 502 + failed job + 0 profile writes; Y06 -> 202 + completed draft
  const postMock = async (id, respPayload) => {
    const db = database();
    const env = { DB: db, OPENAI_API_KEY: 'test-secret' };
    const r = await handleResearch(request('POST', '', { actorId: 'fixture-alpha', focus: 'F-03', requestId: id }), env, alphaSnap, async () => Response.json({ id: 'resp_p4', ...respPayload }));
    const body = await r.json();
    const profilesCount = (await db.prepare('SELECT * FROM profiles').bind().all()).results.length;
    return { status: r.status, jobStatus: body.job?.status, profilesCount };
  };
  const rY04 = await postMock('11111111-1111-4111-8111-111111111111', mk('targeting', { sectors: ['Telecom'], regions: [], notes: y04Claim }, y04Claim));
  assert.equal(rY04.status, 502); assert.equal(rY04.profilesCount, 0);
  const rY05 = await postMock('22222222-2222-4222-8222-222222222222', mk('targeting', { sectors: ['Telecom'], regions: [], notes: y05Claim }, y05Claim));
  assert.equal(rY05.status, 502); assert.equal(rY05.profilesCount, 0);
  const rY07 = await postMock('33333333-3333-4333-8333-333333333333', mk('identification', { summary: y07Claim, firstObserved: '2025', notes: '' }, y07Claim));
  assert.equal(rY07.status, 502); assert.equal(rY07.profilesCount, 0);
  const rY06 = await postMock('44444444-4444-4444-8444-444444444444', mk('targeting', { sectors: ['Telecom'], regions: [], notes: y06Claim }, y06Claim));
  assert.equal(rY06.status, 202); assert.equal(rY06.jobStatus, 'completed'); assert.equal(rY06.profilesCount, 0);
});
