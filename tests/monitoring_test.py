import importlib.util, pathlib, unittest, datetime, json
spec=importlib.util.spec_from_file_location('monitoring', pathlib.Path('scripts/monitor-watchlist.py'))
mod=importlib.util.module_from_spec(spec)
try: spec.loader.exec_module(mod)
except FileNotFoundError: mod=None
class MonitoringTests(unittest.TestCase):
 def test_rss_matching_is_boundary_safe_deduplicated_and_review_only(self):
  self.assertIsNotNone(mod,'Monitoring scanner is not implemented')
  xml=b'<rss><channel><item><title>Salt Typhoon targets telecoms</title><link>https://example.org/report</link><pubDate>Sat, 24 Oct 2026 10:00:00 GMT</pubDate><description>APT10 activity</description></item></channel></rss>'
  items=mod.parse_feed(xml,'xml'); actors=[{'id':'salt','primaryName':'Salt Typhoon','aliases':[]},{'id':'apt1','primaryName':'APT1','aliases':[]}]
  now=datetime.datetime(2026,10,24,12,tzinfo=datetime.timezone.utc)
  out,seen=mod.review_candidates(items,actors,{},now,8,'Publisher')
  self.assertEqual(len(out),1);self.assertEqual(out[0]['actorIds'],['salt']);self.assertEqual(out[0]['status'],'Ready for Review');self.assertFalse(out[0]['profileUpdatesApplied'])
  self.assertEqual(mod.review_candidates(items,actors,seen,now,8,'Publisher')[0],[])
 def test_atom_partial_dates_unsafe_links_and_entity_payloads(self):
  self.assertIsNotNone(mod)
  items=mod.parse_feed(b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Volt Typhoon</title><link href="https://example.org/volt"/><published>2026-10-24T10:00:00Z</published></entry></feed>','xml')
  self.assertEqual(items[0]['url'],'https://example.org/volt')
  with self.assertRaises(ValueError):mod.parse_feed(b'<!DOCTYPE rss [<!ENTITY x "bad">]><rss/>','xml')
  now=datetime.datetime(2026,10,24,12,tzinfo=datetime.timezone.utc);actors=[{'id':'volt','primaryName':'Volt Typhoon'}]
  out,_=mod.review_candidates([{'title':'Volt Typhoon','url':'javascript:bad','published':''}],actors,{},now,8,'Publisher');self.assertFalse(out)
  out,_=mod.review_candidates([{'title':'Volt Typhoon','url':'https://example.org/a','published':'2025-01-01'}],actors,{},now,8,'Publisher');self.assertFalse(out)
 def test_defaults_cover_four_countries_and_mitre_release_requires_review(self):
  self.assertIsNotNone(mod)
  config=json.loads(pathlib.Path('config/monitoring.json').read_text());bundle=json.loads(pathlib.Path('data/bundle.json').read_text());actors={a['id']:a for a in bundle['actors']}
  self.assertEqual({actors[i]['country'] for i in config['actorIds']},{'CN','RU','IR','KP'});self.assertFalse(config['paidResearchEnabled']);self.assertTrue(config['profileUpdatesRequireApproval'])
  items=mod.parse_feed(json.dumps([{'tag_name':'v20','name':'ATT&CK release','html_url':'https://github.com/mitre-attack/attack-stix-data/releases/tag/v20','published_at':'2026-10-24T09:00:00Z'}]).encode(),'github-releases')
  now=datetime.datetime(2026,10,24,12,tzinfo=datetime.timezone.utc);out,_=mod.review_candidates(items,[],{},now,8,'MITRE ATT&CK releases')
  self.assertEqual(out[0]['category'],'taxonomy');self.assertEqual(out[0]['status'],'Ready for Review')
 def test_rolie_json_html_rejection_alias_exclusions_and_url_allowlist(self):
  self.assertIsNotNone(mod)
  rolie=json.dumps({'feed':{'entry':[{'title':'CISA advisory referencing Volt Typhoon','summary':{'content':'Network defense update'},'updated':'2026-10-24T09:00:00Z','link':[{'rel':'self','href':'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/2026/va-26-001.json'}]}]}}).encode()
  items=mod.parse_feed(rolie,'rolie-json')
  self.assertEqual(len(items),1)
  self.assertEqual(items[0]['category'],'actor-reporting')
  self.assertTrue(items[0]['url'].endswith('va-26-001.json'))
  with self.assertRaisesRegex(ValueError,'HTML'):
   mod.parse_feed(b'<!doctype html><html><body>Not a feed</body></html>','xml')
  actors=[{'id':'secret-blizzard','primaryName':'Secret Blizzard','msName':'Secret Blizzard','aliases':[{'name':'SUMMIT','vendor':'Other'}]}]
  now=datetime.datetime(2026,10,24,12,tzinfo=datetime.timezone.utc)
  noisy,_=mod.review_candidates([{'title':'Cloud SUMMIT recap','url':'https://example.org/summit','published':'2026-10-24T10:00:00Z'}],actors,{},now,8,'Blog',excluded_aliases=['SUMMIT'])
  self.assertEqual(noisy,[])
  direct,_=mod.review_candidates([{'title':'Secret Blizzard campaign','url':'https://example.org/sb','published':'2026-10-24T10:00:00Z'}],actors,{},now,8,'Blog',excluded_aliases=['SUMMIT'])
  self.assertEqual(direct[0]['actorIds'],['secret-blizzard'])
  self.assertTrue(mod.allowed_feed_url('https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/cisa-csaf-it-feed-tlp-white.json'))
  self.assertFalse(mod.allowed_feed_url('https://raw.githubusercontent.com/other/repo/main/feed.json'))
  self.assertFalse(mod.allowed_feed_url('http://www.microsoft.com/en-us/security/blog/feed/'))
  summary=mod.format_summary(1,6,7,[{'feed':'CISA advisories','error':'HTTP 403'}])
  self.assertIn('Unavailable feeds:',summary)
  self.assertIn('CISA advisories: HTTP 403',summary)
 def test_f05_pre_request_redirect_validation_and_bounds(self):
  self.assertIsNotNone(mod)
  from email.message import Message
  import urllib.request

  def make_opener(responses):
   requested = []
   handler = mod.SafeRedirectHandler()
   class FakeResp:
    def __init__(self, url, data=b'ok'):
     self.url = url; self._data = data
    def read(self, n=-1): return self._data if n < 0 else self._data[:n]
    def close(self): pass
    def __enter__(self): return self
    def __exit__(self, *a): return False
   class FakeOpener:
    def open(self, req, timeout=None):
     req.timeout = timeout
     requested.append(req.full_url)
     spec = responses[req.full_url]
     if isinstance(spec, tuple) and spec[0] == 302:
      hdrs = Message(); hdrs['location'] = spec[1]
      return handler.http_error_302(req, FakeResp(req.full_url, b''), 302, 'Found', hdrs)
     return FakeResp(req.full_url, spec)
   opener = FakeOpener()
   handler.parent = opener
   return opener, requested

  # Disallowed initial URLs never hit transport
  for bad in [
   'http://www.microsoft.com/en-us/security/blog/feed/',
   'https://user:pass@www.microsoft.com/en-us/security/blog/feed/',
   'https://evil.invalid/feed.xml',
   'https://raw.githubusercontent.com/other/repo/main/feed.json',
   'https://raw.githubusercontent.com/cisagov/CSAF/../../other/repo/feed.json',
  ]:
   opener, reqs = make_opener({})
   with self.assertRaises(ValueError):
    mod.fetch_feed(bad, 4000000, 5, opener=opener)
   self.assertEqual(reqs, [])

  # Allowed chain including relative redirect succeeds
  opener, reqs = make_opener({
   'https://www.cisa.gov/cybersecurity-advisories/all.xml': (302, '/cybersecurity-advisories/alt.xml'),
   'https://www.cisa.gov/cybersecurity-advisories/alt.xml': (302, 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/feed.json'),
   'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/feed.json': b'{"feed":{"entry":[]}}',
  })
  data = mod.fetch_feed('https://www.cisa.gov/cybersecurity-advisories/all.xml', 4000000, 5, opener=opener)
  self.assertEqual(data, b'{"feed":{"entry":[]}}')
  self.assertEqual(len(reqs), 3)

  # Disallowed 1st-hop redirect is blocked BEFORE outbound request
  opener, reqs = make_opener({
   'https://www.cisa.gov/test-fixture': (302, 'https://example.invalid/test-fixture'),
  })
  with self.assertRaisesRegex(ValueError, 'Unapproved feed redirect'):
   mod.fetch_feed('https://www.cisa.gov/test-fixture', 4000000, 5, opener=opener)
  self.assertEqual(reqs, ['https://www.cisa.gov/test-fixture'])

  # Disallowed 2nd-hop redirect (to creds/traversal/disallowed host) is blocked BEFORE outbound request
  opener, reqs = make_opener({
   'https://www.cisa.gov/hop1': (302, 'https://www.microsoft.com/en-us/security/blog/feed/'),
   'https://www.microsoft.com/en-us/security/blog/feed/': (302, 'https://raw.githubusercontent.com/cisagov/CSAF/develop/../../../evil.json'),
  })
  with self.assertRaisesRegex(ValueError, 'Unapproved feed redirect'):
   mod.fetch_feed('https://www.cisa.gov/hop1', 4000000, 5, opener=opener)
  self.assertEqual(reqs, ['https://www.cisa.gov/hop1', 'https://www.microsoft.com/en-us/security/blog/feed/'])

  # Redirect loop is bounded and rejected cleanly
  opener, reqs = make_opener({
   'https://www.cisa.gov/a': (302, 'https://www.cisa.gov/b'),
   'https://www.cisa.gov/b': (302, 'https://www.cisa.gov/a'),
  })
  with self.assertRaisesRegex(ValueError, 'Redirect limit exceeded'):
   mod.fetch_feed('https://www.cisa.gov/a', 4000000, 5, opener=opener)
  self.assertEqual(reqs, ['https://www.cisa.gov/a', 'https://www.cisa.gov/b'])

  # Chain exceeding MAX_REDIRECTS is bounded
  chain_map = {f'https://www.cisa.gov/h{i}': (302, f'https://www.cisa.gov/h{i+1}') for i in range(8)}
  opener, reqs = make_opener(chain_map)
  with self.assertRaisesRegex(ValueError, 'Redirect limit exceeded'):
   mod.fetch_feed('https://www.cisa.gov/h0', 4000000, 5, opener=opener)
  self.assertEqual(len(reqs), mod.MAX_REDIRECTS + 1)

  # Sanitized errors stay bounded and never leak query strings/bodies
  self.assertEqual(mod.sanitize_feed_error(ValueError('Redirect limit exceeded')), 'ValueError: Redirect limit exceeded')
  self.assertEqual(mod.sanitize_feed_error(ValueError('secret token leak')), 'ValueError')
