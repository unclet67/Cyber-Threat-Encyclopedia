#!/usr/bin/env python3
"""Bounded public-feed screening. Produces review candidates only; no profile or API writes."""
import datetime as dt
import email.utils
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

ALLOWED_HOSTS = {
    'www.cisa.gov',
    'www.microsoft.com',
    'cloud.google.com',
    'cloudblog.withgoogle.com',
    'blog.talosintelligence.com',
    'www.ncsc.gov.uk',
    'api.github.com',
    'raw.githubusercontent.com',
}
MAX_FEED_BYTES = 4000000
MAX_REDIRECTS = 5
SAFE_VALUE_ERRORS = {
    'Feed exceeds 4 MB ceiling',
    'Response is HTML, not an RSS or Atom feed',
    'Unsupported XML entities',
    'Response is not an RSS or Atom feed',
    'Response is not a ROLIE JSON feed',
    'Unapproved feed host',
    'Unapproved feed redirect',
    'Redirect limit exceeded',
}

def clean(value):
    return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', html.unescape(value or ''))).strip()[:20000]

def safe_url(value):
    try:
        u=urllib.parse.urlsplit(value)
        return u.scheme in ('https','http') and bool(u.hostname) and not u.username and not u.password
    except ValueError:
        return False

def allowed_feed_url(url):
    try:
        u=urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.hostname not in ALLOWED_HOSTS:
        return False
    if u.hostname == 'raw.githubusercontent.com':
        segments = urllib.parse.unquote(u.path).split('/')
        if '..' in segments or not u.path.startswith('/cisagov/CSAF/'):
            return False
    return True

class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        chain = list(getattr(req, '_redirect_chain', [req.full_url]))
        if len(chain) > MAX_REDIRECTS or resolved in chain:
            raise ValueError('Redirect limit exceeded')
        if not allowed_feed_url(resolved):
            raise ValueError('Unapproved feed redirect')
        redirected = urllib.request.Request(
            resolved,
            headers={
                'User-Agent': 'Cyber-Threat-Encyclopedia-Monitor/1.0',
                'Accept': req.get_header('Accept', 'application/rss+xml, application/atom+xml, application/json, application/xml, text/xml'),
            },
        )
        redirected._redirect_chain = chain + [resolved]
        return redirected

def fetch_feed(url, max_bytes, timeout, opener=None):
    if not allowed_feed_url(url):
        raise ValueError('Unapproved feed host')
    if opener is None:
        opener = urllib.request.build_opener(SafeRedirectHandler())
    request = urllib.request.Request(
        url,
        headers={
            'User-Agent': 'Cyber-Threat-Encyclopedia-Monitor/1.0',
            'Accept': 'application/rss+xml, application/atom+xml, application/json, application/xml, text/xml',
        },
    )
    request._redirect_chain = [url]
    with opener.open(request, timeout=timeout) as response:
        if not allowed_feed_url(response.url):
            raise ValueError('Unapproved feed redirect')
        return response.read(max_bytes + 1)

def sanitize_feed_error(error):
    if isinstance(error, urllib.error.HTTPError):
        return f'HTTP {error.code}'
    if isinstance(error, urllib.error.URLError):
        return 'URLError'
    if isinstance(error, TimeoutError):
        return 'TimeoutError'
    if isinstance(error, ValueError):
        msg = str(error)
        if msg in SAFE_VALUE_ERRORS:
            return f'ValueError: {msg}'
        return 'ValueError'
    return type(error).__name__

def format_summary(candidates_count, successful, total, errors):
    lines = [
        '## Weekly actor monitoring',
        '',
        f'{candidates_count} review candidates; {successful}/{total} feeds checked. Paid API calls: 0. Profile writes: 0.',
    ]
    if errors:
        lines.append('')
        lines.append('Unavailable feeds:')
        for row in errors:
            lines.append(f"- {row['feed']}: {row['error']}")
    lines.extend([
        '',
        'Download the review-candidates artifact. Verify sources and approve changes manually.',
        '',
    ])
    return '\n'.join(lines)

def parse_feed(raw, kind):
    if len(raw)>MAX_FEED_BYTES:
        raise ValueError('Feed exceeds 4 MB ceiling')
    if kind=='github-releases':
        return [{'title':clean(x.get('name') or x.get('tag_name')), 'summary':clean(x.get('body')), 'url':x.get('html_url',''), 'published':x.get('published_at',''), 'category':'taxonomy'} for x in json.loads(raw)[:100] if not x.get('draft') and not x.get('prerelease')]
    if kind=='rolie-json':
        data=json.loads(raw)
        entries=data.get('feed',{}).get('entry') if isinstance(data,dict) and isinstance(data.get('feed'),dict) else None
        if not isinstance(entries,list):
            raise ValueError('Response is not a ROLIE JSON feed')
        result=[]
        for entry in entries[:500]:
            if not isinstance(entry,dict): continue
            summary_raw=entry.get('summary','')
            summary_text=summary_raw.get('content','') if isinstance(summary_raw,dict) else (summary_raw if isinstance(summary_raw,str) else '')
            link=''
            for candidate in (entry.get('link') if isinstance(entry.get('link'),list) else []):
                if not isinstance(candidate,dict): continue
                href=candidate.get('href','')
                rel=candidate.get('rel','')
                if rel=='alternate' and isinstance(href,str) and href:
                    link=href; break
                if rel=='self' and not link and isinstance(href,str) and href:
                    link=href
            result.append({
                'title':clean(entry.get('title','') if isinstance(entry.get('title'),str) else ''),
                'summary':clean(summary_text),
                'url':link.strip(),
                'published':entry.get('published') or entry.get('updated') or '',
                'category':'actor-reporting',
            })
        return result
    if raw.lstrip()[:20].lower().startswith((b'<!doctype html', b'<html')):
        raise ValueError('Response is HTML, not an RSS or Atom feed')
    if b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
        raise ValueError('Unsupported XML entities')
    root=ET.fromstring(raw)
    result=[]
    for item in root.iter():
        if item.tag.split('}')[-1] not in ('item','entry'): continue
        vals={}; link=''
        for child in item:
            key=child.tag.split('}')[-1]
            value=''.join(child.itertext())
            if key=='link' and child.attrib.get('rel','alternate')=='alternate':link=child.attrib.get('href') or value
            vals[key]=value
        result.append({'title':clean(vals.get('title')), 'summary':clean(vals.get('description') or vals.get('summary') or vals.get('content')), 'url':link.strip(), 'published':vals.get('pubDate') or vals.get('published') or vals.get('updated') or ''})
        if len(result)>=500:break
    if root.tag.split('}')[-1] not in ('rss','feed','RDF'):
        raise ValueError('Response is not an RSS or Atom feed')
    return result

def published_date(value):
    if not value:return None
    try:
        value=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError:
        try:value=email.utils.parsedate_to_datetime(value)
        except (TypeError,ValueError,OverflowError):return None
    return value.replace(tzinfo=value.tzinfo or dt.timezone.utc).astimezone(dt.timezone.utc)

def review_candidates(items, actors, seen, now, days, publisher, excluded_aliases=None):
    seen=dict(seen);out=[]
    excluded={a.strip().lower() for a in (excluded_aliases or []) if isinstance(a,str) and a.strip()}
    for item in items:
        if not safe_url(item.get('url','')):continue
        published=published_date(item.get('published',''))
        if published and (published < now-dt.timedelta(days=days) or published>now+dt.timedelta(hours=24)):continue
        text=clean(item.get('title','')+' '+item.get('summary',''))
        matches={}
        for actor in actors:
            primary_names=[actor.get('primaryName',''),actor.get('msName','')]
            alias_names=[a.get('name','') for a in actor.get('aliases',[]) if isinstance(a,dict) and a.get('name','').strip().lower() not in excluded]
            names=primary_names+alias_names
            found=sorted({n for n in names if len(n.strip())>=4 and re.search(r'(?<!\w)'+re.escape(n.strip())+r'(?!\w)',text,re.I)})
            if found:matches[actor['id']]=found
        if not matches and item.get('category')!='taxonomy':continue
        # Include content fingerprint so an updated report at the same URL can re-enter review.
        key=hashlib.sha256((item['url']+'\n'+text+'\n'+item.get('published','')).encode()).hexdigest()
        if key in seen:continue
        seen[key]=now.isoformat()
        out.append({'id':key,'title':item.get('title','Untitled'),'url':item['url'],'publisher':publisher,'publicationDate':item.get('published') or None,'publicationDateVerified':False,'retrievedAt':now.isoformat(),'actorIds':list(matches),'matchedNames':matches,'category':item.get('category','actor-reporting'),'summaryExcerpt':clean(item.get('summary',''))[:1200],'status':'Ready for Review','profileUpdatesApplied':False,'cautions':['Feed match is a research lead, not verified attribution or campaign linkage.','Verify original reporting, publication date and alias scope before proposing profile changes.']})
    # Keep one year of deduplication state; invalid cache rows are discarded.
    return out,{k:v for k,v in seen.items() if isinstance(v,str) and published_date(v) and published_date(v)>now-dt.timedelta(days=366)}

def main():
    config=json.loads(Path('config/monitoring.json').read_text())
    if config.get('paidResearchEnabled') is not False or config.get('profileUpdatesRequireApproval') is not True:
        raise ValueError('Monitoring must remain free and review-only')
    bundle=json.loads(Path('data/bundle.json').read_text()); by_id={a['id']:a for a in bundle['actors']}
    actors=[by_id[i] for i in config['actorIds']]
    if {a['country'] for a in actors}!={'CN','RU','IR','KP'}:raise ValueError('Expected all four country watch groups')
    output=Path('.monitoring');output.mkdir(exist_ok=True)
    state=output/'seen.json'
    try:seen=json.loads(state.read_text())
    except (FileNotFoundError,json.JSONDecodeError):seen={}
    now=dt.datetime.now(dt.timezone.utc);candidates=[];errors=[];successful=0
    excluded_aliases=config.get('excludedAliases',[])
    feeds=config['feeds'][:8]
    for feed in feeds:
        try:
            raw = fetch_feed(
                feed['url'],
                min(config['maxFeedBytes'], MAX_FEED_BYTES),
                min(config['requestTimeoutSeconds'], 20),
            )
            items=parse_feed(raw,feed['format'])
            found,seen=review_candidates(items,actors,seen,now,min(config['lookbackDays'],14),feed['name'],excluded_aliases=excluded_aliases)
            candidates.extend(found);successful+=1
        except Exception as error:
            reason=sanitize_feed_error(error)
            errors.append({'feed':feed['name'],'error':reason})
            if os.environ.get('GITHUB_ACTIONS')=='true':
                print(f"::warning title=Monitoring feed unavailable::{feed['name']}: {reason}")
    result={'generatedAt':now.isoformat(),'status':'Ready for Review','profileUpdatesApplied':False,'paidAPICalls':0,'actorsMonitored':config['actorIds'],'successfulFeeds':successful,'feedCount':len(feeds),'coverage':'partial' if errors else 'configured feeds checked','limitations':['Feed screening is not exhaustive web research.','Private Site watchlists are not sent to GitHub; shared config/monitoring.json controls this scan.'],'feedErrors':errors,'candidates':candidates}
    (output/'review-candidates.json').write_text(json.dumps(result,indent=2))
    state.write_text(json.dumps(seen))
    # Feed text is untrusted. Only write fixed labels, counts, configured feed names, and sanitized error codes.
    summary=format_summary(len(candidates),successful,len(feeds),errors)
    (output/'summary.md').write_text(summary)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:f.write(summary)
    print(summary)
    return 0 if successful else 1

if __name__=='__main__':sys.exit(main())
