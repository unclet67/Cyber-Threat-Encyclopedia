import { mergeCampaignEdits } from './campaign-records.mjs';

export const MONITOR_ACTIONS = 'https://github.com/unclet67/Cyber-Threat-Encyclopedia/actions/workflows/weekly-monitoring.yml';

export const intelligenceSources = [
  ['Microsoft Threat Intelligence', 'https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/'],
  ['MITRE ATT&CK', 'https://attack.mitre.org/resources/versions/'],
  ['CISA', 'https://www.cisa.gov/news-events/cybersecurity-advisories'],
  ['FBI', 'https://www.fbi.gov/investigate/cyber'],
  ['NSA', 'https://www.nsa.gov/Cybersecurity/Cybersecurity-Advisories-Guidance/'],
  ['Google Threat Intelligence', 'https://cloud.google.com/blog/topics/threat-intelligence'],
];

export function monitorReview(report, actorId) {
  if (!report || report.profileUpdatesApplied !== false || report.paidAPICalls !== 0 ||
      !Array.isArray(report.candidates) || !Array.isArray(report.actorsMonitored)) {
    throw new Error('Choose review-candidates.json from a weekly monitoring artifact.');
  }
  const reporting = [], taxonomy = [];
  for (const item of report.candidates) {
    if (!item || item.profileUpdatesApplied !== false || typeof item.title !== 'string') continue;
    let url;
    try { url = new URL(item.url); } catch { continue; }
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) continue;
    const candidate = { ...item, url: url.href };
    if (item.category === 'taxonomy') taxonomy.push(candidate);
    if (item.category === 'actor-reporting' && Array.isArray(item.actorIds) && item.actorIds.includes(actorId)) reporting.push(candidate);
  }
  return { reporting, taxonomy, monitored: report.actorsMonitored.includes(actorId), generatedAt: report.generatedAt,
    successfulFeeds: report.successfulFeeds, feedCount: report.feedCount, partial: report.coverage === 'partial',
    feedErrors: Array.isArray(report.feedErrors) ? report.feedErrors.filter(row => typeof row?.feed === 'string') : [] };
}

function sameValue(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return false;
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && sameValue(a[key], b[key]));
}

const updateSections = ['identification', 'attribution', 'objectives', 'targeting', 'capabilities', 'attack',
  'campaigns', 'diamond', 'gaps', 'implications'];

export function intelligenceChanges(actor, draft) {
  return updateSections.filter(key => draft.sections[key] != null && !sameValue(actor[key], draft.sections[key]));
}

export function stageIntelligence(actor, job, selected) {
  if (!actor || actor.id !== job.actorId || actor._revision !== job.baseRevision) throw new Error('This profile changed after research started. Reload the profile before reviewing a fresh draft.');
  const available = intelligenceChanges(actor, job.draft);
  if (!selected.size || [...selected].some(key => !available.includes(key))) throw new Error('Select at least one changed section from this draft.');
  if (!job.draft.findings) throw new Error('This earlier draft needs a fresh review with classified findings.');
  const edited = structuredClone(actor);
  for (const key of selected) {
    const proposed = structuredClone(job.draft.sections[key]);
    edited[key] = key === 'campaigns' ? mergeCampaignEdits(actor.campaigns, proposed) : proposed;
  }
  const evidence = JSON.stringify([...selected].map(key => edited[key]));
  for (const source of job.draft.sources) {
    if (!evidence.includes(JSON.stringify(source.ref)) && !evidence.includes('[' + source.ref + ']')) continue;
    const saved = edited.sources.find(row => row.ref === source.ref);
    if (saved && !sameValue(saved, source)) throw new Error('A citation conflicts with an existing source. Review a fresh draft.');
    if (!saved) edited.sources.push(structuredClone(source));
  }
  return edited;
}
