// Stable campaign identity and conservative evidence lifecycle (Phase 2A contract).
// Pure JS SHA-256 keeps version hashing synchronous across browser, Node, and Workers.
export const DIAMOND_ELEMENTS = ['adversary', 'capability', 'infrastructure', 'victim'];
export const EVIDENCE_STATUSES = ['pending', 'current', 'stale', 'rejected'];
export const DATE_PREFIX_RE = /^((19|20)\d{2})(?:-(\d{2})(?:-(\d{2}))?)?(?:\s*\([^)]+\))?$/;
const ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Hex(input) {
  const bytes = new TextEncoder().encode(String(input ?? ''));
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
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
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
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

export function canonicalValue(value) {
  if (Array.isArray(value)) return value.map(canonicalValue);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.keys(value)
        .filter(k => value[k] !== undefined)
        .sort()
        .map(k => [k, canonicalValue(value[k])])
    );
  }
  return value;
}

export function normalizeCampaignSources(sources = []) {
  if (!Array.isArray(sources)) return [];
  return [...new Set(sources.filter(r => typeof r === 'string').map(r => r.trim()).filter(Boolean))].sort();
}

export function isValidEvidenceDate(value) {
  if (typeof value !== 'string') return false;
  const m = DATE_PREFIX_RE.exec(value.trim());
  if (!m) return false;
  const prefix = m[1] + (m[3] ? '-' + m[3] : '') + (m[4] ? '-' + m[4] : '');
  const iso = m[1] + '-' + (m[3] || '01') + '-' + (m[4] || '01');
  return !Number.isNaN(Date.parse(iso)) && new Date(iso).toISOString().slice(0, 10) === iso && prefix <= new Date().toISOString().slice(0, prefix.length);
}

export function isValidSourceForEvidence(source) {
  if (!source || typeof source !== 'object') return false;
  try {
    const u = new URL(String(source.url || '').trim());
    return (u.protocol === 'https:' || u.protocol === 'http:') && !u.username && !u.password &&
      typeof source.ref === 'string' && Boolean(source.ref.trim()) &&
      typeof source.title === 'string' && Boolean(source.title.trim()) &&
      isValidEvidenceDate(source.date);
  } catch {
    return false;
  }
}

const trimCanonicalStrings = value => {
  if (typeof value === 'string') return value.trim();
  if (Array.isArray(value)) return value.map(trimCanonicalStrings);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.keys(value)
        .filter(k => value[k] !== undefined)
        .sort()
        .map(k => [k, trimCanonicalStrings(value[k])])
    );
  }
  return value;
};

export function computeCampaignContextVersion(actorId, campaign, actorSources = []) {
  const evRefs = Array.isArray(campaign?.evidence)
    ? campaign.evidence.map(e => e?.sourceRef)
    : [];
  const srcRefs = normalizeCampaignSources([...(Array.isArray(campaign?.sources) ? campaign.sources : []), ...evRefs]);
  const byRef = new Map();
  if (Array.isArray(actorSources)) {
    for (const src of actorSources) {
      if (!src || typeof src !== 'object' || typeof src.ref !== 'string') continue;
      const key = src.ref.trim();
      if (!byRef.has(key)) byRef.set(key, []);
      byRef.get(key).push(src);
    }
  }
  const referencedSources = srcRefs.map(ref => {
    const matches = byRef.get(ref) || [];
    if (matches.length !== 1) return { ref, ambiguous: matches.length > 1, missing: matches.length === 0 };
    return trimCanonicalStrings(matches[0]);
  });
  const payload = {
    actorId: String(actorId || ''),
    campaignId: String(campaign?.campaignId || ''),
    name: String(campaign?.name || ''),
    date: String(campaign?.date || ''),
    dateInterval: campaign?.dateInterval ?? null,
    eventInterval: campaign?.eventInterval ?? null,
    summary: String(campaign?.summary || ''),
    sources: srcRefs,
    referencedSources,
  };
  return 'ctx-' + sha256Hex(JSON.stringify(canonicalValue(payload))).slice(0, 24);
}

export function computeCampaignEvidenceVersion(evidence = []) {
  // Preserve array order so reordering changes the hash and never clears staleness.
  const list = Array.isArray(evidence) ? evidence : [];
  return 'ev-' + sha256Hex(JSON.stringify(canonicalValue(list))).slice(0, 24);
}

const ALLOWED_CAMPAIGN_SCOPES = new Set(['campaign', 'campaign-specific', 'case', 'case-specific', 'incident']);
const ALLOWED_SOURCE_SCOPES = new Set(['campaign', 'campaign-specific', 'case', 'case-specific', 'incident', 'mixed']);
const DISALLOWED_CAMPAIGN_SCOPE_VALUES = new Set(['actor', 'actor-only', 'actor-level', 'taxonomy', 'uncertain', 'none', 'global', 'general']);
const DISALLOWED_CLAIM_TYPES = new Set(['taxonomy', 'uncertain', 'actor_level_lead', 'actor_overview', 'analytic_inference', 'unknown', 'gap']);
const NON_CAMPAIGN_DISCLAIMERS = [
  /\bactor[- ]level\b[^.]*\bonly\b/i,
  /\bactor[- ]only\b/i,
  /\bno\s+(?:specific\s+)?(?:campaign|case|incident|victim|infrastructure|capability|adversary)\b[^.]*\bidentified\b/i,
  /\bnot\s+a\s+(?:demonstrated\s+)?campaign\b/i,
];

const EVIDENCE_NEGATION_TOKENS = new Set([
  'not', 'never', 'no', 'none', 'neither', 'nor', 'without', 'failed', 'fails', 'fail',
  'unable', 'unsuccessful', 'denied', 'denies', 'deny', 'disputed', 'false', 'refuted',
  'unconfirmed', 'unverified', 'unattributed', 'unproven', 'unsubstantiated', 'unlikely',
  'lacked', 'lacking', 'absent',
]);

const EVIDENCE_CONTRAST_TOKENS = new Set([
  'but', 'however', 'although', 'though', 'yet',
]);

const EVIDENCE_HEDGE_TOKENS = new Set([
  'speculate', 'speculated', 'speculates', 'speculating', 'speculation',
  'rumor', 'rumored', 'rumors', 'hypothesize', 'hypothesized', 'hypothesizing',
  'conjecture', 'purportedly', 'allegedly', 'alleged', 'inconclusive', 'tentative',
  'suspected', 'suspect', 'suspects', 'possibly', 'possible', 'probably', 'probable',
  'likely', 'may', 'might', 'could', 'potentially', 'potential', 'seemingly', 'reportedly',
  'unclear', 'unknown', 'uncertain', 'attempted', 'attempt', 'attempts', 'attempting',
  'tried', 'trying',
]);

const PASSIVE_INTEREST_RE = /\b(?:interested\s+in|interest\s+in|expressed\s+interest|showing\s+interest|exploring\s+interest|general\s+interest)\b/;
const ACTIVE_VICTIM_EVENT_RE = /\b(?:target(?:s|ed|ing)?|compromis(?:e[ds]?|ing)|access(?:ed|es|ing)?|intrud(?:e[ds]?|ing)|breach(?:ed|es|ing)?|exploit(?:s|ed|ing)?|attack(?:s|ed|ing)?|infiltrat(?:e[ds]?|ing)|victimiz(?:e[ds]?|ing)|impact(?:ed|s|ing)?|affected|exfiltrat(?:e[ds]?|ing)|stole|stolen|identified\b[^.;]{0,40}\bvictim)\b/;
const PASSIVE_VICTIM_PARTICIPLE_RE = /\b(?:was|were|have\s+been|has\s+been|are|is)\s+(?:targeted|compromised|accessed|breached|attacked|exploited|infiltrated|impacted|affected|hit|victimized)\b/;
const NON_TARGET_VERB_RE = /\b(?:met|meet|meets|meeting|attended|attend|attending|spoke|speak|speaking|talked|talk|discussed|discuss|mentioned|visited|joined|hosted|published|released|cited|referenced|studied|reviewed|interested|explored|considered|evaluated|partnered|collaborated|hired|recruited|bought|purchased|acquired|appeared|presented|participated|contacted|emailed|called|interacted|interviewed|wrote|reported|described|noted|analyzed|documented)\b/;
const NON_TARGET_CONTEXT_NOUNS_RE = /\b(?:conference|summit|symposium|workshop|forum|webinar|panel|podcast|newsletter|magazine|journal|example|taxonomy|researcher|researchers|analyst|analysts|reporter|reporters|journalist|journalists|advisory|report|reports|blog|standard|standards|regulation|regulations)\b/;
const INFRASTRUCTURE_PREDICATE_RE = /\b(?:compromis(?:e[ds]?|ing)|us(?:e[ds]?|ing)|operat(?:e[ds]?|ing)|control(?:s|led|ling)?|host(?:s|ed|ing)?|leverag(?:e[ds]?|ing)|deploy(?:s|ed|ing)?|stag(?:e[ds]?|ing)|abus(?:e[ds]?|ing)|rout(?:e[ds]?|ing)|c2|command\s+and\s+control|infrastructure|server|servers|router|routers|domain|domains|relay|relays|proxy|proxies|botnet|endpoint|endpoints|vps)\b/;
const CAPABILITY_PREDICATE_RE = /\b(?:us(?:e[ds]?|ing)|deploy(?:s|ed|ing)?|leverag(?:e[ds]?|ing)|employ(?:s|ed|ing)?|execut(?:e[ds]?|ing)|develop(?:s|ed|ing)?|rel(?:ies|ied|ying)\s+on|exploit(?:s|ed|ing)?|abus(?:e[ds]?|ing)|malware|tool|tools|backdoor|implant|trojan|ransomware|technique|capability|t\d{4})\b/;
const ATTRIBUTION_PREDICATE_RE = /\b(?:attribut(?:e[ds]?|ing)|link(?:ed|s)?|associat(?:e[ds]?|ing)|assess(?:ed|es|ing)?|operat(?:e[ds]?|ing)|conduct(?:s|ed|ing)?|behind|responsible|actor|adversary|group|cluster|compromis(?:e[ds]?|ing)|target(?:s|ed|ing)?|access(?:ed|es|ing)?|deploy(?:s|ed|ing)?|us(?:e[ds]?|ing))\b/;
const FOREIGN_TRACKING_CODE_RE = /\b(?:APT\d+|UNC\d+|TA\d{3,4}|FIN\d+|DEV-\d+)\b/gi;
const OPERATIONAL_VERB_RAW_RE = /\b(?:target(?:s|ed|ing)?|compromis(?:e[ds]?|ing)|access(?:ed|es|ing)?|intrud(?:e[ds]?|ing)|breach(?:ed|es|ing)?|exploit(?:s|ed|ing)?|attack(?:s|ed|ing)?|infiltrat(?:e[ds]?|ing)|exfiltrat(?:e[ds]?|ing)|stole|stolen|deploy(?:s|ed|ing)?|operat(?:e[ds]?|ing)|us(?:e[ds]?|ing)|employ(?:s|ed|ing)?|leverag(?:e[ds]?|ing)|execut(?:e[ds]?|ing)|abus(?:e[ds]?|ing)|conduct(?:s|ed|ing)?)\b/i;
const REPORTING_OR_CASE_SUBJECT_RE = /^(?:the\s+|a\s+|an\s+|this\s+|these\s+)?(?:synthetic\s+case|case|campaign|operation|incident|report|advisory|article|paper|researchers|analysts|investigators|defenders|responders|vendors|microsoft|google|mandiant|mitre|cisa|fbi|nsa|they|it|the\s+group|the\s+actor|this\s+actor|the\s+threat\s+actor|the\s+adversary|this\s+group|the\s+campaign)$/i;
const NON_ACTOR_TITLE_WORDS = new Set([
  'the', 'a', 'an', 'this', 'that', 'synthetic', 'case', 'campaign', 'operation', 'incident',
  'report', 'advisory', 'article', 'blog', 'paper', 'publication', 'disclosure', 'analysis',
  'brief', 'bulletin', 'whitepaper', 'document', 'register', 'section', 'table', 'figure',
  'researchers', 'analysts', 'investigators', 'defenders', 'responders', 'microsoft', 'google',
  'mandiant', 'mitre', 'cisa', 'fbi', 'nsa', 'windows', 'server', 'linux', 'public', 'threat',
  'security', 'united', 'states', 'north', 'america', 'south', 'southeast', 'asia', 'middle',
  'east', 'european', 'union', 'hospital', 'bank', 'network', 'networks', 'telecom', 'energy',
  'healthcare', 'financial', 'services', 'critical', 'infrastructure', 'soho', 'router', 'routers',
  'fixture',
]);

function expandNegativeContractions(text) {
  return String(text || '')
    .replace(/\bcan['’]t\b/gi, 'can not')
    .replace(/\bcannot\b/gi, 'can not')
    .replace(/\bwon['’]t\b/gi, 'will not')
    .replace(/\bshan['’]t\b/gi, 'shall not')
    .replace(/\b(did|does|do|was|were|is|are|has|have|had|would|could|should|must|might|need)n['’]t\b/gi, '$1 not');
}

function normalizeEvidenceText(text) {
  return expandNegativeContractions(text)
    .replace(/\[[^\]]+\]/g, ' ')
    .replace(/['’]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function hasAnyToken(normText, tokenSet) {
  if (!normText) return false;
  return normText.split(/\s+/).some(tok => tokenSet.has(tok));
}

function splitEvidenceSentencesRaw(text) {
  return String(text || '')
    .trim()
    .split(/(?<=[.!?])\s+|\n+/)
    .map(p => p.trim())
    .filter(Boolean);
}

function splitEvidenceClausesRaw(text) {
  return String(text || '')
    .replace(/\[[^\]]+\]/g, ' ')
    .split(/(?:(?:(?<!\d)\.(?!\d)|[!?;:\n])+|\b(?:while|whereas|although|though|but|however|yet|after|before|when|where|which|who)\b)/i)
    .map(p => p.trim())
    .filter(Boolean);
}

function collectKnownActorNames(actor) {
  const names = new Set();
  const add = val => {
    const n = normalizeEvidenceText(val);
    if (n) names.add(n);
  };
  if (actor) {
    add(actor.primaryName);
    add(actor.id);
    add(String(actor.id || '').replace(/-/g, ' '));
    for (const al of Array.isArray(actor.aliases) ? actor.aliases : []) {
      add(al?.name || '');
    }
  }
  return names;
}

function matchesKnownName(normText, knownNames) {
  if (!normText || !knownNames.size) return false;
  const padded = ' ' + normText + ' ';
  for (const name of knownNames) {
    if (padded.includes(' ' + name + ' ')) return true;
  }
  return false;
}

function hasForeignActorInEvidence(rawText, knownNames) {
  const clean = String(rawText || '').replace(/\[[^\]]+\]/g, ' ');
  const codes = clean.match(FOREIGN_TRACKING_CODE_RE) || [];
  for (const code of codes) {
    const cNorm = normalizeEvidenceText(code);
    if (cNorm && ![...knownNames].some(n => n === cNorm || (' ' + n + ' ').includes(' ' + cNorm + ' '))) {
      return true;
    }
  }
  for (const clause of splitEvidenceClausesRaw(clean)) {
    const mOp = OPERATIONAL_VERB_RAW_RE.exec(clause);
    if (!mOp) continue;
    const subjRaw = clause.slice(0, mOp.index).trim()
      .replace(/^(?:(?:the|a|an)\s+)?(?:report|advisory|researchers|analysts|cisa|fbi|nsa|microsoft|mandiant|google)\s+(?:reported|stated|noted|observed|found|said|indicated)\s+that\s+/i, '')
      .replace(/^in\s+\d{4}(?:-\d{2}(?:-\d{2})?)?,?\s+/i, '')
      .trim();
    if (!subjRaw) continue;
    if (REPORTING_OR_CASE_SUBJECT_RE.test(subjRaw)) continue;
    const subjNorm = normalizeEvidenceText(subjRaw);
    if (matchesKnownName(subjNorm, knownNames)) continue;
    const properMatches = subjRaw.match(/\b[A-Z][A-Za-z0-9-]*(?:\s+[A-Z][A-Za-z0-9-]*){1,3}\b/g) || [];
    for (const pm of properMatches) {
      const pmNorm = normalizeEvidenceText(pm);
      if (matchesKnownName(pmNorm, knownNames)) continue;
      const words = pmNorm.split(/\s+/).filter(Boolean);
      const isNonActor = words.every(w => NON_ACTOR_TITLE_WORDS.has(w));
      if (!isNonActor) return true;
    }
  }
  return false;
}

const VICTIM_IDENTIFICATION_RE = /\b(?:identified|confirmed|named|documented|listed|reported)\b[^.;]{0,40}\b(?:victim|victims|target|targets|targeted\s+(?:organization|organizations|entity|entities|sector|sectors|hospital|network|networks|operator|operators|provider|providers))\b|\b(?:victim|victims)\s+(?:was|were|included|includes|consisted\s+of|identified\s+as)\b/;
const VICTIM_NON_OBJECT_ARTIFACT_RE = /^(?:cve\s+\d{4}\s+\d{4,7}|t\d{4}(?:\s+\d{3})?|s\d{4}|(?:\d{1,3}\s+){3}\d{1,3}|(?:custom\s+|malicious\s+|new\s+)?(?:malware|backdoor|backdoors|implant|implants|trojan|trojans|ransomware|webshell|web\s+shell|loader|dropper|exploit|exploits|vulnerability|vulnerabilities|tool|tools|payload|payloads|script|scripts|c2\s+servers?|command\s+and\s+control\s+servers?|relay\s+servers?|proxy\s+servers?|soho\s+routers?|routers?|vps|botnet|staging\s+servers?))(?:\s+(?:in|on|during|for|using|via|with)\b|$)/;
const NON_TARGET_CONTEXT_WITH_MEETING_RE = /^(?:conference|summit|symposium|workshop|forum|webinar|panel|podcast|newsletter|magazine|journal|example|taxonomy|meeting|meetings|event|events|briefing|discussion|session|call|interview)\b/;
const VICTIM_STOPWORDS = new Set(['a', 'an', 'the', 'to', 'of', 'in', 'on', 'at', 'by', 'for', 'with', 'from', 'into', 'onto', 'over', 'against', 'and', 'or', 'is', 'are', 'was', 'were', 'it', 'they', 'them', 'this', 'that', 'these', 'those']);
const INFRA_ENTITY_RE = /\b(?:infrastructure|server|servers|router|routers|domain|domains|subdomain|subdomains|ip\s+address(?:es)?|ipv[46]|c2|command\s+and\s+control|relay|relays|proxy|proxies|botnet|endpoint|endpoints|vps|virtual\s+private\s+server|host|hosts|hostname|hostnames|url|urls|appliance|edge\s+device|edge\s+devices|orb\s+network|operational\s+relay\s+box|vpn\s+node|nameserver|dns|cdn|bucket|staging\s+server|listening\s+post|gateway|firewall|switch|switches)\b|\b(?:\d{1,3}\s+){3}\d{1,3}\b/;
const INFRA_ACTION_RE = /\b(?:compromis(?:e[ds]?|ing)|us(?:e[ds]?|ing)|operat(?:e[ds]?|ing)|control(?:s|led|ling)?|host(?:s|ed|ing)?|leverag(?:e[ds]?|ing)|deploy(?:s|ed|ing)?|stag(?:e[ds]?|ing)|abus(?:e[ds]?|ing)|rout(?:e[ds]?|ing)|communicat(?:e[ds]?|ing)|beacon(?:s|ed|ing)?|exfiltrat(?:e[ds]?|ing)|manag(?:e[ds]?|ing)|rent(?:s|ed|ing)?|procur(?:e[ds]?|ing)|acquir(?:e[ds]?|ing)|register(?:s|ed|ing)?|maintain(?:s|ed|ing)?|rel(?:ies|ied|ying)\s+on|identified\b[^.;]{0,35}\binfrastructure)\b/;
const CAPABILITY_ENTITY_RE = /\b(?:malware|tool|tools|tooling|backdoor|backdoors|implant|implants|trojan|trojans|ransomware|webshell|web\s+shell|loader|dropper|stealer|wiper|rootkit|keylogger|beacon|payload|payloads|script|scripts|binary|binaries|exploit|exploits|vulnerability|vulnerabilities|zero\s+day|technique|techniques|ttp|ttps|capability|capabilities|credential\s+dumping|living\s+off\s+the\s+land|lotl|phishing|spearphishing|spear\s+phishing|powershell|wmi|mimikatz|cobalt\s+strike|cve\s+\d{4}\s+\d{4,7}|t\d{4}(?:\s+\d{3})?|s\d{4})\b/;
const CAPABILITY_ACTION_RE = /\b(?:us(?:e[ds]?|ing)|deploy(?:s|ed|ing)?|leverag(?:e[ds]?|ing)|employ(?:s|ed|ing)?|execut(?:e[ds]?|ing)|develop(?:s|ed|ing)?|rel(?:ies|ied|ying)\s+on|exploit(?:s|ed|ing)?|abus(?:e[ds]?|ing)|deliver(?:s|ed|ing)?|drop(?:s|ped|ping)?|install(?:s|ed|ing)?|run|ran|running|conduct(?:s|ed|ing)?|perform(?:s|ed|ing)?|demonstrat(?:e[ds]?|ing)|observ(?:e[ds]?|ing)|identified\b[^.;]{0,35}\b(?:capability|malware|tool|technique|implant|backdoor))\b/;
const ADVERSARY_ROLE_RE = /\b(?:adversary|threat\s+actor|actor|operator|operators|intrusion\s+set|cluster|group|attributed|attribution)\b/;
const ADVERSARY_OPERATION_RE = /\b(?:attribut(?:e[ds]?|ing)|linked\s+to|associated\s+with|assessed\s+(?:as|to\s+be|with)|responsible\s+for|behind\s+(?:the\s+)?(?:campaign|intrusion|operation|attack|activity|case)|conducted\s+(?:the\s+)?(?:campaign|intrusion|operation|attack|espionage|activity)|executed\s+(?:the\s+)?(?:campaign|intrusion|operation|attack)|operated\s+(?:the\s+)?(?:campaign|intrusion|infrastructure|operation)|target(?:s|ed|ing)?|compromis(?:e[ds]?|ing)|access(?:ed|es|ing)?|breach(?:ed|es|ing)?|exploit(?:s|ed|ing)?|infiltrat(?:e[ds]?|ing)|deploy(?:s|ed|ing)?|exfiltrat(?:e[ds]?|ing)|identified\b[^.;]{0,35}\b(?:adversary|actor|operator|group|cluster))\b/;

const EVIDENCE_IRREALIS_TOKENS = new Set([
  'would', 'should', 'will', 'shall', 'whether', 'hypothetically', 'hypothetical',
  'theoretical', 'theoretically', 'simulated', 'simulation', 'tabletop',
  'wargame', 'wargamed', 'wargaming', 'fictional', 'mockup',
]);
const CONDITIONAL_CLAUSE_RE = /\b(?:if|unless|assuming|supposing|suppose|provided\s+that|in\s+case)\b/;
const FACTIVE_INFINITIVE_PREFIX_RE = /\b(?:began|begun|started|continued|managed|proceeded)\s+to$/;
const NON_ASSERTED_INFINITIVE_TAIL_RE = /\b(?:(?:how|whether|when|where|what|ways|steps|methods|options|ability|capability|attempts?|plans?|efforts?)\s+)?to(?:\s+(?:be|have|get))?$/;
const NON_ASSERTED_FRAME_BEFORE_EVENT_RE = /\b(?:discuss(?:ed|es|ing)?|discussion\s+(?:of|about|on|regarding|over|around|into)|talk(?:ed|s|ing)?|spoke|speak(?:s|ing)?|chat(?:ted|s|ting)?|debat(?:ed|es|ing)?|brainstorm(?:ed|s|ing)?|mention(?:ed|s|ing)?|ask(?:ed|s|ing)?|inquir(?:ed|es|ing)?|wonder(?:ed|s|ing)?|planned|planning\s+(?:to|an?|the|how|whether|[a-z]+ing)|plans?\s+(?:to|for|on)|plot(?:ted|s|ting)?|conspir(?:ed|es|ing)?|consider(?:ed|s|ing)?|contemplat(?:ed|es|ing)?|weigh(?:ed|s|ing)?|evaluat(?:ed|es|ing)?|explor(?:ed|es|ing)?|propos(?:ed|es|ing)?|prepar(?:ed|es|ing)?|intend(?:ed|s|ing)?|aim(?:ed|s|ing)?|sought|seek(?:s|ing)?|wanted|want(?:s|ing)?\s+to|wish(?:ed|es|ing)?|hop(?:ed|es|ing)?|threaten(?:ed|s|ing)?|vow(?:ed|s|ing)?|promis(?:ed|es|ing)?|suggest(?:ed|s|ing)?|recommend(?:ed|s|ing)?|advis(?:ed|es|ing)?|encourag(?:ed|es|ing)?|urg(?:ed|es|ing)?|instruct(?:ed|s|ing)?|ordered|train(?:ed|s|ing)?\s+(?:to|on|in|for|how|with)|practic(?:ed|es|ing)?|rehears(?:ed|es|ing)?|stud(?:ied|ies|ying)|learn(?:ed|t|s|ing)?|research(?:ed|es|ing)|solicit(?:ed|s|ing)?|advertis(?:ed|es|ing)?|interested\s+in|interest\s+in|capable\s+of|ability\s+to|capability\s+to|poised|ready\s+to|expected\s+to|scheduled\s+to|designed\s+to|built\s+to|meant\s+to|how\s+to|ways\s+to|steps\s+to|methods\s+to|options\s+to)\b/;
const NON_ASSERTED_WH_CLAUSE_RE = /\b(?:discuss(?:ed|es|ing)?|discussion\s+(?:of|about|on|regarding|over|around|into)|talk(?:ed|s|ing)?|spoke|speak(?:s|ing)?|chat(?:ted|s|ting)?|debat(?:ed|es|ing)?|brainstorm(?:ed|s|ing)?|ask(?:ed|s|ing)?|inquir(?:ed|es|ing)?|wonder(?:ed|s|ing)?|planned|planning|plans?|plot(?:ted|s|ting)?|conspir(?:ed|es|ing)?|consider(?:ed|s|ing)?|contemplat(?:ed|es|ing)?|evaluat(?:ed|es|ing)?|explor(?:ed|es|ing)?|train(?:ed|s|ing)?|practic(?:ed|es|ing)?|rehears(?:ed|es|ing)?|stud(?:ied|ies|ying)|learn(?:ed|t|s|ing)?|research(?:ed|es|ing))\b[^.;]{0,25}\b(?:how|whether|if|when|where|what|which|ways)\b/;
const PASSIVE_CAPABILITY_RE = /\b(?:was|were|have\s+been|has\s+been|are|is)\s+(?:used|deployed|leveraged|employed|executed|developed|exploited|abused|delivered|dropped|installed|run|conducted|performed|demonstrated|observed|identified)\b/;
const PASSIVE_INFRA_RE = /\b(?:was|were|have\s+been|has\s+been|are|is)\s+(?:compromised|used|operated|controlled|hosted|leveraged|deployed|staged|abused|routed|managed|rented|procured|acquired|registered|maintained|identified)\b/;
const CAPABILITY_SPAN_BOUNDARY_RE = /\b(?:at|against|on|in|into|onto|toward|towards|from|by|to|for|after|before|during|near|across|within|targeting|targeted|compromising|compromised|accessing|accessed|breaching|breached|attacking|attacked|infiltrating|infiltrated|impacting|impacted|affecting|affected|victimizing|victimized)\b/;
const INFRA_SPAN_BOUNDARY_RE = /\b(?:against|targeting|targeted|attacking|attacked|victimizing|victimized|to\s+target|to\s+compromise|to\s+attack|to\s+access|to\s+breach|to\s+infiltrate|to\s+exfiltrate)\b/;
const VICTIM_SPAN_INSTRUMENT_RE = /\b(?:using|via|through)\b/;
const CAPABILITY_NON_TOOL_HEAD_RE = /^(?:labs?|researchers?|analysts?|vendors?|compan(?:y|ies)|organizations?|hospitals?|banks?|agenc(?:y|ies)|teams?|departments?|units?|cent(?:er|re)s?|facilit(?:y|ies)|providers?|operators?)\b/;

function findAllMatches(re, str) {
  const flags = re.flags.includes('g') ? re.flags : `${re.flags}g`;
  return [...String(str || '').matchAll(new RegExp(re.source, flags))];
}

function isAssertedPredicateInClause(clauseNorm, matchIndex) {
  if (!clauseNorm) return false;
  if (hasAnyToken(clauseNorm, EVIDENCE_IRREALIS_TOKENS)) return false;
  if (CONDITIONAL_CLAUSE_RE.test(clauseNorm)) return false;
  const prefix = clauseNorm.slice(0, matchIndex).trim();
  if (!prefix) return true;
  if (NON_ASSERTED_INFINITIVE_TAIL_RE.test(prefix)) {
    const mFact = FACTIVE_INFINITIVE_PREFIX_RE.exec(prefix);
    if (!mFact) return false;
    const beforeFactive = prefix.slice(0, mFact.index).trim();
    if (NON_ASSERTED_FRAME_BEFORE_EVENT_RE.test(beforeFactive)) return false;
    return true;
  }
  if (NON_ASSERTED_FRAME_BEFORE_EVENT_RE.test(prefix)) return false;
  return true;
}

function isSpanBoundToAction(clauseNorm, spanStart, spanEnd, activeRe, passiveRe, boundaryRe, maxBetween = 5) {
  for (const mAct of findAllMatches(activeRe, clauseNorm)) {
    if (!isAssertedPredicateInClause(clauseNorm, mAct.index)) continue;
    const actEnd = mAct.index + mAct[0].length;
    if (mAct.index <= spanStart && spanEnd <= actEnd) return true;
    if (actEnd <= spanStart) {
      const between = clauseNorm.slice(actEnd, spanStart).trim();
      const words = between ? between.split(/\s+/).filter(Boolean) : [];
      if (words.length <= maxBetween &&
          !boundaryRe.test(between) &&
          !NON_ASSERTED_FRAME_BEFORE_EVENT_RE.test(between) &&
          !NON_TARGET_VERB_RE.test(between)) {
        return true;
      }
    }
  }
  for (const mPass of findAllMatches(passiveRe, clauseNorm)) {
    if (!isAssertedPredicateInClause(clauseNorm, mPass.index)) continue;
    if (spanEnd <= mPass.index) {
      const between = clauseNorm.slice(spanEnd, mPass.index).trim();
      const words = between ? between.split(/\s+/).filter(Boolean) : [];
      if (words.length <= maxBetween &&
          !boundaryRe.test(between) &&
          !NON_ASSERTED_FRAME_BEFORE_EVENT_RE.test(between) &&
          !NON_TARGET_VERB_RE.test(between)) {
        return true;
      }
    }
  }
  return false;
}

function isCleanVictimObjectPhrase(phraseNorm) {
  const cleaned = String(phraseNorm || '').trim().replace(/^(?:a|an|the)\s+/, '');
  if (!cleaned) return false;
  const beforeNonTarget = cleaned.split(NON_TARGET_VERB_RE)[0].trim();
  const tokens = beforeNonTarget.split(/\s+/).filter(Boolean);
  if (!tokens.some(tok => !VICTIM_STOPWORDS.has(tok))) return false;
  if (NON_TARGET_CONTEXT_WITH_MEETING_RE.test(beforeNonTarget)) return false;
  if (VICTIM_NON_OBJECT_ARTIFACT_RE.test(beforeNonTarget)) return false;
  return true;
}

function hasElementSpecificRelationship(element, rawText, actor, knownNames) {
  const fullNorm = normalizeEvidenceText(rawText);
  if (!fullNorm || NON_ASSERTED_WH_CLAUSE_RE.test(fullNorm)) {
    return {
      ok: false,
      code: 'unsupported_element_relationship',
      reason: `Evidence text does not demonstrate an asserted campaign-specific ${element} relationship.`,
    };
  }
  for (const rawClause of splitEvidenceClausesRaw(rawText)) {
    const clauseNorm = normalizeEvidenceText(rawClause);
    if (!clauseNorm) continue;
    if (hasAnyToken(clauseNorm, EVIDENCE_NEGATION_TOKENS) || hasAnyToken(clauseNorm, EVIDENCE_HEDGE_TOKENS)) continue;
    if (hasForeignActorInEvidence(rawClause, knownNames)) continue;

    if (element === 'victim') {
      for (const mId of findAllMatches(VICTIM_IDENTIFICATION_RE, clauseNorm)) {
        if (isAssertedPredicateInClause(clauseNorm, mId.index)) return { ok: true };
      }
      for (const mAct of findAllMatches(ACTIVE_VICTIM_EVENT_RE, clauseNorm)) {
        if (!isAssertedPredicateInClause(clauseNorm, mAct.index)) continue;
        const afterPred = clauseNorm.slice(mAct.index + mAct[0].length).trim();
        if (isCleanVictimObjectPhrase(afterPred)) return { ok: true };
      }
      for (const mPass of findAllMatches(PASSIVE_VICTIM_PARTICIPLE_RE, clauseNorm)) {
        if (!isAssertedPredicateInClause(clauseNorm, mPass.index)) continue;
        const beforePass = clauseNorm.slice(0, mPass.index).trim();
        if (isCleanVictimObjectPhrase(beforePass)) return { ok: true };
      }
    } else if (element === 'infrastructure') {
      for (const mEnt of findAllMatches(INFRA_ENTITY_RE, clauseNorm)) {
        if (isSpanBoundToAction(clauseNorm, mEnt.index, mEnt.index + mEnt[0].length, INFRA_ACTION_RE, PASSIVE_INFRA_RE, INFRA_SPAN_BOUNDARY_RE, 6)) {
          return { ok: true };
        }
      }
    } else if (element === 'capability') {
      for (const mEnt of findAllMatches(CAPABILITY_ENTITY_RE, clauseNorm)) {
        const trailing = clauseNorm.slice(mEnt.index + mEnt[0].length).trim().split(/\s+/).slice(0, 3).join(' ');
        if (trailing && CAPABILITY_NON_TOOL_HEAD_RE.test(trailing)) continue;
        if (isSpanBoundToAction(clauseNorm, mEnt.index, mEnt.index + mEnt[0].length, CAPABILITY_ACTION_RE, PASSIVE_CAPABILITY_RE, CAPABILITY_SPAN_BOUNDARY_RE, 6)) {
          return { ok: true };
        }
      }
    } else if (element === 'adversary') {
      if (matchesKnownName(clauseNorm, knownNames) || ADVERSARY_ROLE_RE.test(clauseNorm)) {
        for (const mOp of findAllMatches(ADVERSARY_OPERATION_RE, clauseNorm)) {
          if (isAssertedPredicateInClause(clauseNorm, mOp.index)) return { ok: true };
        }
      }
    }
  }
  return {
    ok: false,
    code: 'unsupported_element_relationship',
    reason: `Evidence text does not demonstrate a campaign-specific ${element} relationship.`,
  };
}

function isEvidenceClaimSupportedByExcerpt(item, actor, knownNames) {
  const textNorm = normalizeEvidenceText(item.text);
  const excerptNorm = normalizeEvidenceText(item.excerpt);
  if (!textNorm || !excerptNorm) {
    return { ok: false, code: 'empty_claim_or_excerpt', reason: 'Evidence requires non-empty claim text and excerpt.' };
  }
  // Path 1a: exact normalized claim/excerpt equality must still prove the assigned Diamond element relationship.
  if (textNorm === excerptNorm) {
    return hasElementSpecificRelationship(item.element, item.text, actor, knownNames);
  }
  // Path 1b: exact standalone sentence match inside multi-sentence excerpt with no conflicting sentence,
  // evaluated strictly on the claimed sentence for element-specific relationship proof.
  const rawSentences = splitEvidenceSentencesRaw(item.excerpt);
  if (rawSentences.length > 1) {
    const normSentences = rawSentences.map(normalizeEvidenceText);
    const matchIdx = normSentences.indexOf(textNorm);
    if (matchIdx >= 0) {
      const conflictElsewhere = normSentences.some((s, i) =>
        i !== matchIdx && (hasAnyToken(s, EVIDENCE_NEGATION_TOKENS) || hasAnyToken(s, EVIDENCE_CONTRAST_TOKENS))
      );
      if (!conflictElsewhere) {
        return hasElementSpecificRelationship(item.element, item.text, actor, knownNames);
      }
      return {
        ok: false,
        code: 'contradictory_or_qualified_excerpt',
        reason: 'Claim text omits a negation, qualification, or contrasting statement present in the cited excerpt.',
      };
    }
  }
  // Path 2: conservative short contiguous entity/value span bound to an asserted, role-matched element predicate.
  if (hasAnyToken(excerptNorm, EVIDENCE_NEGATION_TOKENS) || hasAnyToken(textNorm, EVIDENCE_NEGATION_TOKENS)) {
    return {
      ok: false,
      code: 'polarity_mismatch_or_negation',
      reason: 'Claim text does not match a negated or contradictory cited excerpt; retain original polarity and uncertainty.',
    };
  }
  if (hasAnyToken(excerptNorm, EVIDENCE_HEDGE_TOKENS) || hasAnyToken(textNorm, EVIDENCE_HEDGE_TOKENS)) {
    return {
      ok: false,
      code: 'hedged_excerpt_requires_exact_claim',
      reason: 'Hedged or tentative excerpts require exact claim agreement and cannot be promoted to an unqualified span.',
    };
  }
  if (hasAnyToken(excerptNorm, EVIDENCE_IRREALIS_TOKENS) ||
      hasAnyToken(textNorm, EVIDENCE_IRREALIS_TOKENS) ||
      CONDITIONAL_CLAUSE_RE.test(excerptNorm) ||
      NON_ASSERTED_WH_CLAUSE_RE.test(excerptNorm)) {
    return {
      ok: false,
      code: 'unsupported_element_relationship',
      reason: `Evidence text does not demonstrate an asserted campaign-specific ${item.element} relationship.`,
    };
  }
  const needle = ' ' + textNorm + ' ';
  for (const rawClause of splitEvidenceClausesRaw(item.excerpt)) {
    const clauseNorm = normalizeEvidenceText(rawClause);
    if (!clauseNorm) continue;
    if (!hasElementSpecificRelationship(item.element, rawClause, actor, knownNames).ok) continue;
    const padded = ' ' + clauseNorm + ' ';
    let searchFrom = 0;
    let paddedIdx;
    while ((paddedIdx = padded.indexOf(needle, searchFrom)) >= 0) {
      searchFrom = paddedIdx + 1;
      const valIdx = paddedIdx;
      const valEnd = valIdx + textNorm.length;
      const afterVal = clauseNorm.slice(valEnd).trim().split(/\s+/).slice(0, 3).join(' ');
      if (afterVal && NON_TARGET_CONTEXT_NOUNS_RE.test(afterVal)) continue;

      if (item.element === 'victim') {
        if (hasElementSpecificRelationship('victim', item.text, actor, knownNames).ok) return { ok: true };
        if (matchesKnownName(textNorm, knownNames)) continue;
        if (!isCleanVictimObjectPhrase(textNorm)) continue;
        for (const mAct of findAllMatches(ACTIVE_VICTIM_EVENT_RE, clauseNorm)) {
          if (!isAssertedPredicateInClause(clauseNorm, mAct.index)) continue;
          const actEnd = mAct.index + mAct[0].length;
          if (actEnd <= valIdx) {
            const between = clauseNorm.slice(actEnd, valIdx).trim();
            const words = between ? between.split(/\s+/).filter(Boolean) : [];
            if (words.length <= 8 &&
                !NON_TARGET_VERB_RE.test(between) &&
                !NON_ASSERTED_FRAME_BEFORE_EVENT_RE.test(between) &&
                !VICTIM_SPAN_INSTRUMENT_RE.test(between)) {
              return { ok: true };
            }
          }
        }
        for (const mPass of findAllMatches(PASSIVE_VICTIM_PARTICIPLE_RE, clauseNorm)) {
          if (!isAssertedPredicateInClause(clauseNorm, mPass.index)) continue;
          if (valEnd <= mPass.index) {
            const between = clauseNorm.slice(valEnd, mPass.index).trim();
            const words = between ? between.split(/\s+/).filter(Boolean) : [];
            if (words.length <= 5 &&
                !NON_TARGET_VERB_RE.test(between) &&
                !NON_ASSERTED_FRAME_BEFORE_EVENT_RE.test(between)) {
              return { ok: true };
            }
          }
        }
      } else if (item.element === 'infrastructure') {
        if (hasElementSpecificRelationship('infrastructure', item.text, actor, knownNames).ok) return { ok: true };
        if (matchesKnownName(textNorm, knownNames)) continue;
        if (!INFRA_ENTITY_RE.test(textNorm)) continue;
        if (isSpanBoundToAction(clauseNorm, valIdx, valEnd, INFRA_ACTION_RE, PASSIVE_INFRA_RE, INFRA_SPAN_BOUNDARY_RE, 6)) {
          return { ok: true };
        }
      } else if (item.element === 'capability') {
        if (hasElementSpecificRelationship('capability', item.text, actor, knownNames).ok) return { ok: true };
        if (matchesKnownName(textNorm, knownNames)) continue;
        if (!CAPABILITY_ENTITY_RE.test(textNorm)) continue;
        if (afterVal && CAPABILITY_NON_TOOL_HEAD_RE.test(afterVal)) continue;
        if (isSpanBoundToAction(clauseNorm, valIdx, valEnd, CAPABILITY_ACTION_RE, PASSIVE_CAPABILITY_RE, CAPABILITY_SPAN_BOUNDARY_RE, 5)) {
          return { ok: true };
        }
      } else if (item.element === 'adversary') {
        if (hasElementSpecificRelationship('adversary', item.text, actor, knownNames).ok) return { ok: true };
        if (matchesKnownName(textNorm, knownNames)) return { ok: true };
      }
    }
  }
  return {
    ok: false,
    code: 'claim_not_supported_by_excerpt',
    reason: 'Claim text is contradicted by or not demonstrably supported by the cited excerpt.',
  };
}

export function validateCampaignEvidenceItem(actor, campaign, item, source) {
  if (!actor || typeof actor.id !== 'string' || !actor.id.trim()) {
    return { ok: false, code: 'missing_actor_identity', reason: 'Explicit actor identity is required for campaign evidence.' };
  }
  if (!campaign || typeof campaign.campaignId !== 'string' || !campaign.campaignId.trim()) {
    return { ok: false, code: 'missing_campaign_identity', reason: 'Exact saved campaignId is required before campaign evidence can be approved.' };
  }
  if (!item || typeof item !== 'object' ||
      !DIAMOND_ELEMENTS.includes(item.element) ||
      typeof item.text !== 'string' || !item.text.trim() ||
      typeof item.excerpt !== 'string' || !item.excerpt.trim() ||
      typeof item.sourceRef !== 'string' || !item.sourceRef.trim()) {
    return { ok: false, code: 'invalid_evidence_item', reason: 'Every evidence entry requires a valid element, claim text, excerpt, and sourceRef.' };
  }
  if (!isValidSourceForEvidence(source)) {
    return { ok: false, code: 'invalid_source', reason: `Evidence source "${item.sourceRef}" is missing, ambiguous, undated, or invalid.` };
  }
  const hasLocator = Boolean(
    (typeof item.locator === 'string' && item.locator.trim()) ||
    (typeof source.locator === 'string' && source.locator.trim())
  );
  if (!hasLocator) {
    return { ok: false, code: 'missing_locator', reason: 'Every campaign evidence item or its cited source requires a specific locator.' };
  }
  const itemScope = typeof item.scope === 'string' ? item.scope.trim().toLowerCase() : '';
  if (!itemScope || !ALLOWED_CAMPAIGN_SCOPES.has(itemScope)) {
    return { ok: false, code: 'missing_or_invalid_scope', reason: 'Explicit campaign/case scope is required; omitted or actor-only scope cannot be approved as campaign evidence.' };
  }
  const campScope = typeof item.campaignScope === 'string' ? item.campaignScope.trim() : '';
  if (!campScope || DISALLOWED_CAMPAIGN_SCOPE_VALUES.has(campScope.toLowerCase()) || campScope !== campaign.campaignId) {
    return { ok: false, code: 'missing_or_mismatched_campaign_scope', reason: 'Evidence campaignScope must strictly match the exact saved campaignId.' };
  }
  if (item.actorScope !== undefined) {
    const as = typeof item.actorScope === 'string' ? item.actorScope.trim().toLowerCase() : '';
    if (!as || (as !== String(actor.id || '').toLowerCase() && as !== String(actor.primaryName || '').toLowerCase())) {
      return { ok: false, code: 'mismatched_actor_scope', reason: 'Evidence actorScope does not match this actor profile.' };
    }
  }
  if (item.claimType !== undefined) {
    const ct = typeof item.claimType === 'string' ? item.claimType.trim().toLowerCase() : '';
    if (!ct || DISALLOWED_CLAIM_TYPES.has(ct)) {
      return { ok: false, code: 'disallowed_claim_type', reason: 'Evidence claimType is not eligible for campaign approval.' };
    }
  }
  const srcScopeRaw = source?.provenance?.scope ?? source?.scope;
  if (srcScopeRaw !== undefined) {
    const srcScope = typeof srcScopeRaw === 'string' ? srcScopeRaw.trim().toLowerCase() : '';
    if (!srcScope || !ALLOWED_SOURCE_SCOPES.has(srcScope)) {
      return { ok: false, code: 'disallowed_source_scope', reason: 'Cited source scope is actor-only or not eligible for campaign approval.' };
    }
  }
  const texts = [String(item.excerpt || ''), String(item.text || ''), String(source?.title || '')];
  for (const t of texts) {
    if (NON_CAMPAIGN_DISCLAIMERS.some(re => re.test(t))) {
      return { ok: false, code: 'non_campaign_disclaimer', reason: 'Actor-only, wrong-scope, or non-campaign evidence cannot be approved as campaign-specific evidence.' };
    }
  }
  const excerptNorm = normalizeEvidenceText(item.excerpt);
  if (PASSIVE_INTEREST_RE.test(excerptNorm) && !ACTIVE_VICTIM_EVENT_RE.test(excerptNorm)) {
    return { ok: false, code: 'actor_interest_only', reason: 'General actor interest statements cannot be promoted to campaign-specific victim or compromise claims.' };
  }
  const knownNames = collectKnownActorNames(actor);
  if (hasForeignActorInEvidence(item.excerpt, knownNames) || hasForeignActorInEvidence(item.text, knownNames)) {
    return { ok: false, code: 'foreign_actor_reference', reason: 'Evidence text or excerpt attributes activity to a different threat actor than this profile.' };
  }
  return isEvidenceClaimSupportedByExcerpt(item, actor, knownNames);
}

export function isCampaignScopedEvidence(actor, campaign, item, source) {
  return validateCampaignEvidenceItem(actor, campaign, item, source).ok;
}

export function isValidEvidenceReview(actor, campaign) {
  if (!actor || !campaign || campaign.evidenceStatus !== 'current') return false;
  if (!Array.isArray(campaign.evidence) || !campaign.evidence.length) return false;
  const rev = campaign.evidenceReview;
  if (!rev || typeof rev !== 'object' || Array.isArray(rev)) return false;
  if (rev.status !== 'current') return false;
  if (typeof rev.reviewer !== 'string' || !rev.reviewer.trim()) return false;
  if (typeof rev.reviewedAt !== 'string' || !ISO_TS_RE.test(rev.reviewedAt) || Number.isNaN(Date.parse(rev.reviewedAt))) return false;
  if (typeof rev.rationale !== 'string' || rev.rationale.trim().length < 10) return false;
  if (rev.itemCount !== campaign.evidence.length) return false;
  const sourceByRef = new Map();
  for (const src of Array.isArray(actor.sources) ? actor.sources : []) {
    const ref = typeof src?.ref === 'string' ? src.ref.trim() : '';
    if (!ref) continue;
    if (!sourceByRef.has(ref)) sourceByRef.set(ref, []);
    sourceByRef.get(ref).push(src);
  }
  for (const item of campaign.evidence) {
    const ref = typeof item?.sourceRef === 'string' ? item.sourceRef.trim() : '';
    const matches = sourceByRef.get(ref) || [];
    if (matches.length !== 1 || !isValidSourceForEvidence(matches[0])) return false;
    if (!validateCampaignEvidenceItem(actor, campaign, item, matches[0]).ok) return false;
  }
  const expectedCtx = computeCampaignContextVersion(actor.id, campaign, actor.sources || []);
  const expectedEv = computeCampaignEvidenceVersion(campaign.evidence);
  return rev.contextVersion === expectedCtx && rev.evidenceVersion === expectedEv;
}

const stripTransient = obj => {
  const copy = { ...obj };
  delete copy.revalidated;
  delete copy.originName;
  delete copy.isNew;
  delete copy.originCampaignId;
  return copy;
};

const pushHistory = (existing, entry, maxLen = 20) => {
  const list = Array.isArray(existing) ? existing.slice(-(maxLen - 1)) : [];
  list.push(entry);
  return list;
};

const makeCampaignId = (actorId, name, usedIds = new Set(), salt = '') => {
  let candidate = 'cmp-' + sha256Hex(`${actorId || ''}:${name || ''}`).slice(0, 16);
  let counter = 1;
  while (usedIds.has(candidate)) {
    candidate = 'cmp-' + sha256Hex(`${actorId || ''}:${name || ''}:${salt}:${counter}`).slice(0, 16);
    counter++;
  }
  usedIds.add(candidate);
  return candidate;
};

const evidenceSignature = item => JSON.stringify([
  String(item?.element || '').trim(),
  String(item?.text || '').trim(),
  String(item?.excerpt || '').trim(),
  String(item?.sourceRef || '').trim(),
]);

export function resolveCampaignMatch(previous = [], edited = [], options = {}) {
  const deletedCampaignIds = options.deletedCampaignIds instanceof Set
    ? options.deletedCampaignIds
    : new Set(Array.isArray(options.deletedCampaignIds) ? options.deletedCampaignIds.filter(Boolean) : []);
  const prevIds = new Map();
  for (let i = 0; i < previous.length; i++) {
    const cid = previous[i]?.campaignId;
    if (cid) {
      if (prevIds.has(cid)) throw new Error('Existing campaign identity is ambiguous; resolve duplicate IDs before saving.');
      prevIds.set(cid, i);
    }
  }
  const editedIds = new Set(edited.map(c => c?.campaignId).filter(Boolean));
  const matchedPrev = new Set();
  const pairs = edited.map(c => {
    let idx = -1;
    if (c.campaignId) {
      if (deletedCampaignIds.has(c.campaignId)) {
        throw new Error('Campaign ID belongs to a deleted campaign and cannot be reused.');
      }
      if (prevIds.has(c.campaignId)) {
        if (c.isNew === true) {
          throw new Error('New campaign cannot reuse an existing campaignId.');
        }
        idx = prevIds.get(c.campaignId);
      } else if (c.isNew !== true) {
        throw new Error('Unknown campaignId; include an existing campaignId or explicitly designate a new campaign with isNew: true.');
      } else {
        idx = -1;
      }
    } else if (typeof c.originName === 'string' && c.originName) {
      const hits = previous.map((old, i) => (old?.name === c.originName ? i : -1)).filter(i => i >= 0);
      if (hits.some(i => Boolean(previous[i]?.campaignId))) {
        throw new Error('Existing campaign requires its stable campaignId; name-only matching is not permitted for identified campaigns.');
      }
      if (hits.length > 1) throw new Error('Existing campaign identity is ambiguous; resolve duplicate names before saving.');
      if (hits.length === 1) idx = hits[0];
    } else if (c.isNew === true) {
      idx = -1;
    } else {
      const hits = previous.map((old, i) => (old?.name === c.name ? i : -1)).filter(i => i >= 0);
      if (hits.some(i => Boolean(previous[i]?.campaignId))) {
        throw new Error('Existing campaign requires its stable campaignId; name-only matching is not permitted for identified campaigns.');
      }
      if (hits.length > 1) throw new Error('Existing campaign identity is ambiguous; resolve duplicate names before saving.');
      if (hits.length === 1) idx = hits[0];
    }
    if (idx >= 0) {
      if (matchedPrev.has(idx)) throw new Error('Existing campaign identity is ambiguous; resolve duplicate names before saving.');
      matchedPrev.add(idx);
    }
    return { submitted: c, previousIndex: idx, previous: idx >= 0 ? previous[idx] : null };
  });
  return { pairs, matchedPrev };
}

export function buildCampaignDeletionHistory(previous = [], matchedPrev = new Set(), options = {}) {
  const { actorId = '', previousSources = [], existingHistory = [], deletedBy = '', now = new Date().toISOString() } = options;
  const tombstones = [];
  const sourceList = Array.isArray(previousSources) ? previousSources : [];
  for (let i = 0; i < previous.length; i++) {
    if (matchedPrev.has(i)) continue;
    const old = previous[i];
    if (!old || typeof old !== 'object') continue;
    const evRefs = Array.isArray(old.evidence) ? old.evidence.map(e => e?.sourceRef) : [];
    const srcRefs = new Set(normalizeCampaignSources([...(Array.isArray(old.sources) ? old.sources : []), ...evRefs]));
    const referencedSources = sourceList
      .filter(s => s && typeof s.ref === 'string' && srcRefs.has(s.ref.trim()))
      .map(s => structuredClone(s));
    const hasEv = Array.isArray(old.evidence) && old.evidence.length > 0;
    tombstones.push({
      event: 'campaign_deleted',
      deletedAt: now,
      ...(deletedBy ? { deletedBy } : {}),
      actorId: String(actorId || ''),
      campaignId: old.campaignId || null,
      campaignName: old.name || '',
      date: old.date || '',
      contextVersion: computeCampaignContextVersion(actorId, old, sourceList),
      evidenceVersion: hasEv ? computeCampaignEvidenceVersion(old.evidence) : null,
      evidenceStatus: old.evidenceStatus || (hasEv ? 'pending' : 'absent'),
      evidenceCount: hasEv ? old.evidence.length : 0,
      evidenceReview: old.evidenceReview ? structuredClone(old.evidenceReview) : null,
      evidenceHistory: Array.isArray(old.evidenceHistory) ? structuredClone(old.evidenceHistory) : [],
      sources: referencedSources,
    });
  }
  const base = Array.isArray(existingHistory) ? existingHistory.slice() : [];
  if (!tombstones.length) return base.length ? base.slice(-100) : undefined;
  return base.concat(tombstones).slice(-100);
}

export function mergeCampaignsWithHistory(previous = [], edited = [], options = {}) {
  const {
    actorId = '',
    previousSources = null,
    nextSources = null,
    existingHistory = [],
    deletedBy = '',
    now = new Date().toISOString(),
  } = options;
  const names = edited.map(c => c.name);
  if (new Set(names).size !== names.length) throw new Error('Campaign names must be unique before saving.');
  const ids = edited.map(c => c?.campaignId).filter(Boolean);
  if (new Set(ids).size !== ids.length) throw new Error('Campaign IDs must be unique before saving.');

  const deletedCampaignIds = new Set(
    (Array.isArray(existingHistory) ? existingHistory : []).map(h => h?.campaignId).filter(Boolean)
  );
  if (options.deletedCampaignIds) {
    for (const did of options.deletedCampaignIds) if (did) deletedCampaignIds.add(did);
  }
  const { pairs, matchedPrev } = resolveCampaignMatch(previous, edited, { deletedCampaignIds });

  const usedIds = new Set(deletedCampaignIds);
  for (const old of previous) if (old?.campaignId) usedIds.add(old.campaignId);
  for (const c of edited) if (c?.campaignId) usedIds.add(c.campaignId);

  const removedEvidenceVersions = new Set();
  const removedEvidenceItems = new Set();
  for (let i = 0; i < previous.length; i++) {
    if (matchedPrev.has(i)) continue;
    const oldEv = previous[i]?.evidence;
    if (Array.isArray(oldEv) && oldEv.length) {
      removedEvidenceVersions.add(computeCampaignEvidenceVersion(oldEv));
      for (const item of oldEv) removedEvidenceItems.add(evidenceSignature(item));
    }
  }

  const campaigns = pairs.map(({ submitted: c, previous: old }) => {
    if (!old) {
      const next = stripTransient(c);
      // Never accept client-supplied current status or review metadata on a new/unmatched campaign.
      delete next.evidenceReview;
      delete next.evidenceStatus;
      // Always assign a server-authoritative collision-safe campaignId regardless of evidence count.
      next.campaignId = makeCampaignId(actorId, next.name, usedIds, now);
      if (!Array.isArray(next.evidence) || !next.evidence.length) {
        delete next.evidence;
        return next;
      }
      const carriedOver = removedEvidenceVersions.has(computeCampaignEvidenceVersion(next.evidence)) ||
        next.evidence.some(item => removedEvidenceItems.has(evidenceSignature(item)));
      next.evidenceStatus = carriedOver ? 'stale' : 'pending';
      next.evidenceHistory = pushHistory(undefined, {
        event: carriedOver ? 'untracked_rename_stale' : 'evidence_added_pending',
        at: now,
        evidenceVersion: computeCampaignEvidenceVersion(next.evidence),
      });
      return next;
    }

    const cleanSubmitted = stripTransient(c);
    // Preserve authoritative fields from previous record; never allow client saves to forge review approval.
    const next = { ...old, ...cleanSubmitted };
    if (old.campaignId) next.campaignId = old.campaignId;
    else if (!next.campaignId) delete next.campaignId;

    if (old.evidenceHistory) next.evidenceHistory = old.evidenceHistory;
    else delete next.evidenceHistory;

    if (old.evidenceReview) next.evidenceReview = old.evidenceReview;
    else delete next.evidenceReview;

    if (old.evidenceStatus) next.evidenceStatus = old.evidenceStatus;
    else delete next.evidenceStatus;

    const nextEvidence = Array.isArray(cleanSubmitted.evidence) ? cleanSubmitted.evidence : old.evidence;
    const hasOldEvidence = Array.isArray(old.evidence) && old.evidence.length > 0;
    const coreChanged =
      old.name !== next.name ||
      (old.date || '') !== (next.date || '') ||
      JSON.stringify(canonicalValue(old.dateInterval ?? null)) !== JSON.stringify(canonicalValue(next.dateInterval ?? null)) ||
      JSON.stringify(canonicalValue(old.eventInterval ?? null)) !== JSON.stringify(canonicalValue(next.eventInterval ?? null)) ||
      old.summary !== next.summary ||
      JSON.stringify(normalizeCampaignSources(old.sources)) !== JSON.stringify(normalizeCampaignSources(next.sources));

    const sourceMetaChanged = Array.isArray(previousSources) && Array.isArray(nextSources)
      ? computeCampaignContextVersion(actorId, { ...old, campaignId: next.campaignId || '' }, previousSources) !==
        computeCampaignContextVersion(actorId, { ...old, campaignId: next.campaignId || '' }, nextSources)
      : false;
    const contextChanged = coreChanged || sourceMetaChanged;
    const evidenceChanged = Array.isArray(cleanSubmitted.evidence) &&
      computeCampaignEvidenceVersion(cleanSubmitted.evidence) !== computeCampaignEvidenceVersion(old.evidence || []);

    if (!next.campaignId && ((Array.isArray(nextEvidence) && nextEvidence.length > 0) || contextChanged)) {
      next.campaignId = makeCampaignId(actorId, old.name, usedIds, now);
    }

    if (!Array.isArray(nextEvidence) || !nextEvidence.length) {
      delete next.evidence;
      delete next.evidenceStatus;
      delete next.evidenceReview;
      if (hasOldEvidence) {
        next.evidenceHistory = pushHistory(old.evidenceHistory, {
          event: 'evidence_removed',
          at: now,
          ...(old.evidenceReview ? { previousReview: old.evidenceReview } : {}),
        });
      }
      return next;
    }

    next.evidence = nextEvidence;

    if (contextChanged) {
      next.evidenceStatus = 'stale';
      delete next.evidenceReview;
      next.evidenceHistory = pushHistory(old.evidenceHistory, {
        event: old.name !== next.name ? 'renamed_stale' : 'context_changed_stale',
        ...(old.name !== next.name ? { previousName: old.name } : {}),
        at: now,
        ...(old.evidenceReview ? { previousReview: old.evidenceReview } : {}),
      });
    } else if (old.evidenceStatus === 'stale') {
      // Adding, editing, deleting, or reordering evidence never clears stale status.
      next.evidenceStatus = 'stale';
      delete next.evidenceReview;
      if (evidenceChanged) {
        next.evidenceHistory = pushHistory(old.evidenceHistory, {
          event: 'evidence_edited_while_stale',
          at: now,
          evidenceVersion: computeCampaignEvidenceVersion(nextEvidence),
        });
      }
    } else if (old.evidenceStatus === 'rejected') {
      if (evidenceChanged) {
        next.evidenceStatus = 'pending';
        delete next.evidenceReview;
        next.evidenceHistory = pushHistory(old.evidenceHistory, {
          event: 'evidence_edited_pending',
          at: now,
          evidenceVersion: computeCampaignEvidenceVersion(nextEvidence),
        });
      } else {
        next.evidenceStatus = 'rejected';
      }
    } else if (evidenceChanged) {
      next.evidenceStatus = 'pending';
      delete next.evidenceReview;
      next.evidenceHistory = pushHistory(old.evidenceHistory, {
        event: 'evidence_edited_pending',
        at: now,
        evidenceVersion: computeCampaignEvidenceVersion(nextEvidence),
        ...(old.evidenceReview ? { previousReview: old.evidenceReview } : {}),
      });
    } else {
      // Unrelated edits or source-list reordering alone preserve prior review status verbatim.
      if (old.evidenceStatus === undefined) delete next.evidenceStatus;
      else next.evidenceStatus = old.evidenceStatus;
    }
    return next;
  });

  const campaignHistory = buildCampaignDeletionHistory(previous, matchedPrev, {
    actorId,
    previousSources: previousSources || [],
    existingHistory,
    deletedBy,
    now,
  });
  return { campaigns, campaignHistory };
}

export function mergeCampaignEdits(previous = [], edited = [], options = {}) {
  return mergeCampaignsWithHistory(previous, edited, options).campaigns;
}

function httpError(message, statusCode) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

export function reviewCampaignEvidence(actor, params = {}) {
  const {
    campaignId,
    campaignName,
    expectedContextVersion,
    expectedEvidenceVersion,
    decision,
    confirmFullSet,
    rationale,
    reviewer,
    now = new Date().toISOString(),
  } = params;

  if (!actor || !Array.isArray(actor.campaigns)) throw httpError('Actor profile not found.', 404);
  if (typeof reviewer !== 'string' || !reviewer.trim()) throw httpError('Authorized reviewer identity is required.', 400);
  if (!['approve', 'reject'].includes(decision)) throw httpError('Invalid review decision (expected "approve" or "reject").', 400);
  if (typeof rationale !== 'string' || rationale.trim().length < 10 || rationale.length > 2000) {
    throw httpError('Provide a review rationale between 10 and 2,000 characters.', 400);
  }

  let matches;
  if (campaignId) {
    matches = actor.campaigns.map((c, idx) => (c?.campaignId === campaignId ? { c, idx } : null)).filter(Boolean);
  } else {
    matches = actor.campaigns.map((c, idx) => (c?.name === campaignName ? { c, idx } : null)).filter(Boolean);
    if (matches.some(m => Boolean(m.c?.campaignId))) {
      throw httpError('Campaign requires its stable campaignId for review.', 400);
    }
  }
  if (matches.length === 0) throw httpError('Campaign not found.', 404);
  if (matches.length > 1) throw httpError('Campaign identity is ambiguous; resolve duplicates before reviewing.', 409);

  const { c: campaign, idx } = matches[0];
  const contextVersion = computeCampaignContextVersion(actor.id, campaign, actor.sources || []);
  const evidenceVersion = computeCampaignEvidenceVersion(campaign.evidence || []);
  if (expectedContextVersion !== contextVersion || expectedEvidenceVersion !== evidenceVersion) {
    throw httpError('Campaign context or evidence changed. Reload the saved record before reviewing.', 409);
  }

  const evidence = Array.isArray(campaign.evidence) ? campaign.evidence : [];
  if (decision === 'approve') {
    if (confirmFullSet !== true) throw httpError('Confirm review of the complete remaining evidence set before approving.', 400);
    if (!evidence.length) throw httpError('Cannot approve an empty evidence set.', 400);
    const campRefs = new Set(normalizeCampaignSources(campaign.sources));
    const sourceByRef = new Map();
    for (const src of Array.isArray(actor.sources) ? actor.sources : []) {
      const ref = String(src?.ref || '').trim();
      if (!ref) continue;
      if (!sourceByRef.has(ref)) sourceByRef.set(ref, []);
      sourceByRef.get(ref).push(src);
    }
    for (const item of evidence) {
      if (!item || typeof item !== 'object' || !DIAMOND_ELEMENTS.includes(item.element) ||
          typeof item.text !== 'string' || !item.text.trim() ||
          typeof item.excerpt !== 'string' || !item.excerpt.trim() ||
          typeof item.sourceRef !== 'string' || !campRefs.has(item.sourceRef.trim())) {
        throw httpError('Every evidence entry requires a valid element, claim text, excerpt, and campaign sourceRef.', 400);
      }
      const matchesSrc = sourceByRef.get(item.sourceRef.trim()) || [];
      if (matchesSrc.length !== 1 || !isValidSourceForEvidence(matchesSrc[0])) {
        throw httpError(`Evidence source "${item.sourceRef}" is missing, ambiguous, undated, or invalid.`, 400);
      }
      const campCheck = validateCampaignEvidenceItem(actor, campaign, item, matchesSrc[0]);
      if (!campCheck.ok) {
        throw httpError(campCheck.reason, 400);
      }
    }
  }

  const review = {
    status: decision === 'approve' ? 'current' : 'rejected',
    reviewer: reviewer.trim(),
    reviewedAt: now,
    rationale: rationale.trim(),
    contextVersion,
    evidenceVersion,
    itemCount: evidence.length,
  };
  const updatedCampaign = {
    ...campaign,
    evidenceStatus: review.status,
    evidenceReview: review,
    evidenceHistory: pushHistory(campaign.evidenceHistory, {
      event: decision === 'approve' ? 'reviewed_current' : 'reviewed_rejected',
      by: review.reviewer,
      at: now,
      contextVersion,
      evidenceVersion,
    }),
  };
  const campaigns = actor.campaigns.slice();
  campaigns[idx] = updatedCampaign;
  return { campaign: updatedCampaign, campaigns };
}
