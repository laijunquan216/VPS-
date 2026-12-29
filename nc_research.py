"""Public research only. Never send a chat, item id or seller document to search."""
import datetime
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

import nc_support as support
from tenant_portal import SITE_NAMES


def catalog():
    raw = json.loads(Path(__file__).with_name('pt_evidence.json').read_text(encoding='utf8'))
    codes = dict.fromkeys([*SITE_NAMES, *raw['notes']])
    result = {}
    for code in codes:
        cn, aliases = SITE_NAMES.get(code, ('', ''))
        refs, status, detail = raw['notes'].get(code, ['表', '仅旧表', '尚无补充依据'])
        result[code] = dict(label=' '.join(dict.fromkeys(x for x in [code, cn, aliases] if x)),
                            name=cn or code, status=status, detail=detail,
                            sources=[raw['sources'][k] for k in refs.split()])
    return result


SITES = catalog()
PRODUCTS = {'rs':'Netcup RS1000 G9.5', 'g12':'Netcup VPS1000 G12'}
TOPICS = {'hr':'HR 保种', 'rss':'RSS 间隔', 'register':'盒子备案', 'speed':'单种限速',
          'vip':'VIP 权益', 'box':'黑盒 白盒 下载统计', 'bench':'带宽 测速'}
RULES = [('hr', '保种|h&?r'), ('rss','rss'), ('register','备案|登记'),
         ('speed','单种|限速|限多少'), ('vip','vip|会员'), ('box','盒子|黑盒|白盒|能刷|可以刷|算下载|计下载')]


def subject(question, site, product):
    if re.search('测速|跑分|speedtest|iperf', question, re.I) and product in PRODUCTS:
        return product, 'bench'
    code = next((c for c,s in SITES.items() if site in (s['name'], c)), None)
    if code:
        for key,pattern in RULES:
            if re.search(pattern,question,re.I):
                return code,key


def query(code, topic):
    if code in PRODUCTS and topic == 'bench':
        return PRODUCTS[code]+' '+TOPICS[topic]
    if code in SITES and topic in TOPICS and topic != 'bench':
        return 'PT '+SITES[code]['label']+' '+TOPICS[topic]
    raise ValueError('请选择对应的站点规则或机型测速。')


def fetch(words):
    # Fixed TLS origin. Do not follow redirects or fetch arbitrary result URLs.
    conn = http.client.HTTPSConnection('api.search.brave.com',timeout=2)
    try:
        conn.request('GET','/res/v1/web/search?'+urlencode(dict(q=words,count=8)),
                     headers={'X-Subscription-Token':os.environ['NC_BRAVE_SEARCH_KEY'],
                              'Accept':'application/json'})
        resp=conn.getresponse()
        if resp.status!=200:
            raise ValueError('搜索服务不可用')
        body=resp.read(262145)
        if len(body)>262144:
            raise ValueError('搜索响应过大')
        return json.loads(body)['web']['results']
    finally:
        conn.close()


def summarize(results,code,topic):
    if not isinstance(results,list):
        raise ValueError('搜索返回异常')
    links, domains, labels = [], set(), {}
    for item in results[:8]:
        if not isinstance(item,dict):
            continue
        url=item.get('url')
        if not isinstance(url,str) or len(url)>500 or re.search(r'[\s\\@?#\x00-\x1f]',url):
            continue
        host=urlsplit(url).hostname or ''
        if not url.startswith('https://') or not re.fullmatch(r'[a-z0-9.-]+\.[a-z]{2,}',host):
            continue
        # Keep references separately. Never include vendor snippets in model context.
        domain='.'.join(host.split('.')[-2:])
        if domain not in domains:
            links.append(url)
            domains.add(domain)
        if topic!='box' or host not in ('guyuan.de','blog.thinkin.top'):
            continue
        # Only a complete, unambiguous row on a known reference site can vote.
        for line in re.split(r'[。\n；;]',str(item.get('description',''))[:800]):
            cells=[v.strip() for v in line.strip(' |').split('|')]
            if len(cells)>=3 and cells[0].casefold() in SITES[code]['label'].casefold().split():
                if host=='guyuan.de' and cells[1] in ('黑盒','白盒'):
                    labels.setdefault(cells[1][0],set()).add(domain)
                if host=='blog.thinkin.top' and cells[1:3] in (['是','黑种'],['否','享受']):
                    labels.setdefault('黑' if cells[1]=='是' else '白',set()).add(domain)
            for alias in SITES[code]['label'].split():
                match=re.fullmatch(r'\s*'+re.escape(alias)+r'\s*[:：|，,]?\s*([黑白])盒\s*',line,re.I)
                if match:
                    labels.setdefault(match[1],set()).add(domain)
    hint=''
    if len(labels)==1 and len(next(iter(labels.values())))>=2:
        hint=SITES[code]['name']+'，两份公开资料都列为'+next(iter(labels))+'盒，具体以站内当前规则为准。'
    return links, hint


def ready():
    return bool(os.getenv('NC_BRAVE_SEARCH_KEY','').strip())


def automatic():
    return ready() and os.getenv('NC_PT_AUTO_SEARCH')=='1'


def pending(panel):
    if not support.path_for(panel).exists():
        return []
    with support.reader(panel) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pt_search'").fetchone():
            return []
        return [dict(row,links=json.loads(row['refs']),date=datetime.datetime.fromtimestamp(
            row['stamp'],datetime.timezone(datetime.timedelta(hours=8))).strftime('%Y-%m-%d %H:%M'))
            for row in db.execute("SELECT * FROM pt_search WHERE state!='done' ORDER BY stamp DESC")]


def search(panel,code,topic):
    words=query(code,topic)
    if not ready():
        raise ValueError('未设置 NC_BRAVE_SEARCH_KEY。')
    now=int(time.time())
    token=uuid4().hex
    with support.writer(panel) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS pt_search(
            code TEXT,topic TEXT,token TEXT UNIQUE,stamp INTEGER,state TEXT,refs TEXT,hint TEXT,
            PRIMARY KEY(code,topic))""")
        old=db.execute('SELECT * FROM pt_search WHERE code=? AND topic=?',(code,topic)).fetchone()
        if old and now-old['stamp'] < (300 if old['state'] in ('失败','查询中') else 86400):
            return old['hint'] if old['state']=='待审核' else ''
        db.execute('CREATE TABLE IF NOT EXISTS pt_calls(stamp INTEGER)')
        db.execute('DELETE FROM pt_calls WHERE stamp<=?',(now-86400,))
        if db.execute('SELECT count(*) FROM pt_calls').fetchone()[0]>=30:
            raise ValueError('已达滚动 24 小时 30 次上限。')
        db.execute("INSERT INTO pt_calls VALUES(?)",(now,))
        db.execute("INSERT OR REPLACE INTO pt_search VALUES(?,?,?,?,'查询中','[]','')",(code,topic,token,now))
    try:
        links,hint=summarize(fetch(words),code,topic)
        state='待审核' if links else '无结果'
    except (OSError,http.client.HTTPException,ValueError,KeyError,TypeError,RecursionError):
        links,hint,state=[],'','失败'
    with support.writer(panel) as db:
        changed=db.execute("UPDATE pt_search SET state=?,refs=?,hint=? WHERE token=? AND state='查询中'",
                           (state,json.dumps(links),hint,token)).rowcount
    return hint if changed else ''


def supplement(panel,question,site,key,entries,advice):
    pair=subject(question,site,key)
    if not pair:
        return advice
    code,topic=pair
    curated=entries.get('review_'+code+'_'+topic,{})
    if curated.get('enabled') and curated['scope'] in ('',key):
        return curated['body']
    if topic=='bench':
        bench=entries.get('rs_bench',{})
        if key=='rs' and bench.get('enabled') and bench.get('scope') in ('',key):
            return bench['body']
    if topic in ('speed','box') and code in ('MT','HH') and not advice:
        entry=entries.get(code.lower()+'_box',{})
        if entry.get('enabled') and entry['scope'] in ('',key):
            return ('单种速度方面，' if topic=='speed' else '')+entry['body']
    if not automatic() or advice:
        return advice
    try:
        return search(panel,*pair) or advice
    except (ValueError,OSError,sqlite3.Error):
        return advice
