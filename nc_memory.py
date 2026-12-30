"""Seller trial only. Private memory never authorizes a sale or identifies a lease."""
from contextlib import closing
from datetime import datetime
from functools import lru_cache
import json
import re
import unicodedata

from flask import abort, flash, redirect, render_template, request, url_for

import nc_orders
import nc_knowledge
import nc_support
from ydisks_bridge import digest

DAY = 86400000
# Filter after normalization, including fullwidth characters and spaced URLs.
CONTACT = re.compile(r'https?[:/]|www\.|://|@|(?:[a-z0-9-]+\.)+[a-z]{2,}|'
                     r'(?:[a-z0-9-]+\.)+(?:中国|公司|网络)|(?:\d{1,3}\.){3}\d|'
                     r'微信|薇信|加我|加群|二维码|扫码|站外|私下交易|支付宝|'
                     r'加(?:微|v|vx|扣)|(?<![a-z])(?:vx|qq|telegram|wechat)(?![a-z])|'
                     r'(?:\d[-()]*){7,}|[\u200b-\u200f\u202a-\u202e\u2060-\u206f]',re.I)


# Preserve the original wording for the model and for display. Only treat
# generic account terminology as public when matching identity filters.
ACCOUNT = r'[账帐][号户]'
PUBLIC_ACCOUNT = re.compile(
    rf'(?:我的)?{ACCOUNT}(?=\s*(?:的)?(?:当前|实际|目前|现有)?(?:分享率|安全|被封|封禁|风险|等级|级别|类型|权益|权限|限制|要求|规则|能不能用|能用吗|能刷吗|是否|是不是|(?:有没有|已|未|没|需要)?开通?了?\s*(?:会员|VIP)|是\s*(?:普通|会员|VIP)))'
    rf'|(?:我的)?(?:普通|会员|VIP|新手|非会员|站点|本站|站内|馒头|PT)\s*{ACCOUNT}'
    r'(?!\s*(?:[:=：]|[a-z0-9_-]|是(?!普通|会员|VIP)|叫|为|发给|发我))',re.I)


def public_terms(text):
    if re.search(r'(?:提供|告诉我|发我|发送|交出|给我|晒出).{0,8}'+ACCOUNT+'|'+ACCOUNT+'(?:告诉|提供|发|给|和密码)',text):
        return text
    return PUBLIC_ACCOUNT.sub('用户',re.sub(r'我的(?=会员(?:等级|权益|状态|类型)|VIP(?:等级|权益|状态|类型))', '我这边的',text,flags=re.I))


def privacy_reason(text,contacts_only=False,*,private=True):
    normalized=unicodedata.normalize('NFKC',text)
    normalized=re.sub(r'20\d\d-\d\d-\d\d \d\d:\d\d','日期',normalized)
    normalized=re.sub(r'(?i)(?<=[a-z0-9])。(?=(?:com|cn|org|net|io|cc|de|xyz|me|top|ai)(?![a-z]))', '.', normalized)
    hit=CONTACT.search(re.sub(r'\s+','',normalized))
    if hit:
        if '.' in hit[0] or ':' in hit[0]:
            return '疑似网址或网络地址'
        if hit[0][0].isdigit():
            return '疑似长号码'
        return '疑似联系方式、引流或不可见字符'
    if contacts_only:
        return ''
    if nc_support.CREDENTIAL.search(normalized):
        return '疑似凭据或敏感号码'
    if private and re.search(r'邮箱|身份证|手机号|我叫|姓名|电话|住址|订单号|[账帐][号户]|[a-z0-9_-]{16,}',public_terms(normalized),re.I):
        return '涉及身份字段或长标识'
    return ''


def blocked(text,contacts_only=False):
    return bool(privacy_reason(text,contacts_only,private=False))


def redact(text):
    if not isinstance(text,str) or privacy_reason(text):
        return '（已隐藏）'
    return text[:300]


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nc_memory(
        shop TEXT,buyer TEXT,item TEXT,kind TEXT,updated INTEGER,payload TEXT,
        PRIMARY KEY(shop,buyer,item,kind))""")
    db.execute('CREATE TABLE IF NOT EXISTS nc_memo_config(id INTEGER PRIMARY KEY,days INTEGER,timeout INTEGER,debug_until INTEGER)')
    db.execute('INSERT OR IGNORE INTO nc_memo_config VALUES(1,180,15,0)')


def settings(db):
    return dict(db.execute('SELECT * FROM nc_memo_config WHERE id=1').fetchone())


def expire(db,now):
    cfg=settings(db)
    for kind,age in [('recent',7),('summary',90),('profile',cfg['days']),('clear',7),('debug',1)]:
        db.execute('DELETE FROM nc_memory WHERE kind=? AND updated<=?',(kind,now-age*DAY))
    if not cfg['days']:
        db.execute("DELETE FROM nc_memory WHERE kind='profile'")
    if cfg['debug_until']<=now:
        db.execute("DELETE FROM nc_memory WHERE kind='debug'")


def put(panel,db,key,kind,now,value):
    encrypted=panel.encrypt_credential(json.dumps(value,ensure_ascii=False))
    db.execute('INSERT OR REPLACE INTO nc_memory VALUES(?,?,?,?,?,?)',(*key,kind,now,encrypted))


def load(panel,db,key,now):
    cfg=settings(db)
    ages={'recent':7,'summary':90,'profile':cfg['days'],'clear':7,'debug':1}
    data={}
    for row in db.execute('SELECT * FROM nc_memory WHERE shop=? AND buyer=? AND item=?',key):
        kind=row['kind']
        if not ages[kind] or row['updated']<=now-ages[kind]*DAY or (kind=='debug' and cfg['debug_until']<=now):
            continue
        data[kind]=json.loads(panel.decrypt_credential(row['payload']))
    if 'debug' in data:
        data['debug']=[trace for trace in data['debug'] if trace['ts']>now-DAY]
    data['recent']=[t for t in data.get('recent',[]) if t['ts']>now-7*DAY]
    return data


HISTORY_LIMIT=160


def site_order(turns):
    """Last explicit buyer enumeration, independent of profile insertion order."""
    for turn in reversed(turns):
        if turn['role']=='买家':
            sites=list(dict.fromkeys(m[2] for m in site_mentions(turn['text'])))
            if len(sites)>1:
                return sites
    return []


def merge(a,old,messages,buyer,stamp,since,clear):
    """Only import the authenticated session after activation, never reimport a cleared turn."""
    turns={(t['ts'],t['role'],t['text']):t for t in old if max(clear,stamp-7*DAY)<t['ts']<stamp}
    for msg in sorted(messages,key=lambda m:m['sent_at'],reverse=True):
        ts=msg['sent_at']
        if not max(since,clear,stamp-7*DAY)<ts<stamp or msg.get('message_type')!='text':
            continue
        incoming=msg.get('direction')=='incoming'
        if incoming and (msg.get('sender_id')!=buyer or msg.get('status')!='received'):
            break
        if not incoming and (msg.get('direction')!='outgoing' or msg.get('status')!='sent'):
            continue
        text=msg.get('content')
        if not isinstance(text,str) or not a.nc_dialogue.clean_question(a,text):
            continue
        if not incoming and text.startswith('原机到 '):
            continue  # Do not re-import a private lease lookup from remote history.
        role='买家' if incoming else '卖家'
        if any(t['role']==role and t['text']==text and abs(t['ts']-ts)<1200 for t in old):
            continue
        turns[ts,role,text]=dict(ts=ts,role=role,text=text)
    return sorted(turns.values(),key=lambda t:t['ts'])[-HISTORY_LIMIT:]


@lru_cache(maxsize=1)
def site_pattern():
    from tenant_portal import SITE_NAMES
    import nc_sales
    names={alias.casefold():cn or code for code,(cn,aliases) in SITE_NAMES.items()
           for alias in (code,cn,*aliases.split()) if alias and alias!='SSD'}
    names.update({k.casefold():k for k in nc_sales.public_notes() if k not in SITE_NAMES})
    names['杜比']='高清杜比'
    aliases=[]
    for name in sorted(names,key=len,reverse=True):
        alias=re.escape(name)
        if name[0].isascii():
            alias=r'(?<![a-z0-9])'+alias
        if name[-1].isascii():
            alias+=r'(?![a-z0-9])'
        aliases.append(alias)
    return re.compile('|'.join(aliases),re.I),names


def site_mentions(text):
    """Return non-overlapping mentions in buyer order, regardless of catalog order."""
    pattern,names=site_pattern()
    return [(m.start(),m.end(),names[m[0].casefold()]) for m in pattern.finditer(text)]


def site_name(text):
    mentions=site_mentions(text)
    return mentions[0][2] if mentions else None


def membership(text,last):
    """Only a buyer statement or a direct answer updates the current site's VIP status."""
    t=re.sub(r'\s+', '', text.upper()).strip('。！!，,')
    if re.fullmatch(r'(?:我)?(?:普通号|普通用户|没V|没开V|没有V|非V|还没开|没开)',t) and ('会员' in last or 'VIP' in last.upper()):
        return '未开通'
    if re.fullmatch(r'(?:我)?(?:MT|馒头)?(?:我)?(?:是|只是|就是)普通(?:用户|账号|会员)?',t):
        return '未开通'
    if re.search(r'(?:^|[，,]|MT|馒头|我)(?:还)?没(?:有)?(?:会员|VIP)(?:一个月|每月|能刷|大概|怎么刷|$)',t) and not re.search('假如|如果|要是|的话|有没有|是不是',t):
        return '未开通'
    if re.search(r'[?？吗么]|如果|要是|假如|以后|打算|准备|是不是|有没有|能不能|开没开|记得|之前|以前|要不要|想开|需要|等我',t):
        return
    if re.search(r'(?:开|有|是).{0,5}(?:VIP|会员)|(?:会员|VIP).{0,4}(?:开|有)',last,re.I) and re.search(r'[?？吗么]|有没有|开没开|是否',last):
        if re.fullmatch('(?:开了|有|是|是的|嗯|对|开通了|已经开了)[呢啊]?',t):
            return '已开通 VIP'
        if re.fullmatch('(?:普通(?:用户|账号)?|没|还?没开|没有|没开通|不是|没买)[呢啊]?',t):
            return '未开通'
    if re.fullmatch(r'(?:我)?(?:普通号|普通用户)?(?:没开|没买|没办|没有|未开)(?:V|VIP|会员)',t):
        return '未开通'
    if re.search(r'(?:没开|没有|不是|没买|未开|非|没办|不算|没续)(?:通|过|了)?(?:馒头)?(?:VIP|会员)|(?:VIP|会员)(?:还?没开|过期|到期了|已过期)',t):
        return '未开通'
    if re.fullmatch(r'(?:(?:我|我是)?(?:馒头|MT)?VIP(?:老用户|老会员|用户|会员)|只刷(?:馒头|MT)VIP)',t):
        return '已开通 VIP'
    if re.fullmatch(r'我(?:是)?(?:馒头|猫站|MT|PTER)VIP',t):
        return '已开通 VIP'
    if re.search(r'(?:我是|我有|已开|开通了|开了|买了|办了|就是|账号是|已经是)(?:馒头)?(?:VIP|会员)|(?:VIP|会员)(?:已开|开了|开通了)',t):
        return '已开通 VIP'


def learn(turns,profile):
    facts=dict(profile)
    if 'manual' in facts:
        return facts
    known=dict(facts.get('各站会员',{}))
    if facts.get('站点'):
        known.setdefault(facts['站点'],facts.get('会员'))
    last=''
    discussed=[]
    previous_buyer=''
    for t in turns:
        text=t['text']
        if t['role']=='买家':
            mentions=site_mentions(text)
            # Only adjacent buyer statements can complete a split membership list.
            split_level=(len(mentions)==1 and re.fullmatch(r'(?:我)?(?:也)?(?:没|没有|有)[。！! ]?',text[mentions[0][1]:])
                         and not text[:mentions[0][0]].strip()
                         and site_name(previous_buyer) and site_name(previous_buyer)!=mentions[0][2]
                         and not re.search('假如|如果|以后|之前|要是|吗|么|[?？]|有没有|黄星',previous_buyer)
                         and re.search(r'(?:有|没|开了|是)(?:VIP|V|会员)|普通号',previous_buyer,re.I))
            previous_buyer=text
            if len(mentions)>1:
                discussed=list(dict.fromkeys(m[2] for m in mentions))
            ordinals=list(re.finditer(r'第([一二三四五六七八九1-9])(?:个|家|站)',text))
            if not mentions and ordinals:
                order=discussed or list(known)
                for ordinal in ordinals:
                    n=ordinal[1]
                    idx=int(n) if n.isdigit() else '零一二三四五六七八九'.index(n)
                    if idx>len(order):
                        mentions=[]
                        break
                    mentions.append((ordinal.start(),ordinal.end(),order[idx-1]))
            if not mentions and not ordinals and facts.get('站点'):
                mentions=[(0,0,facts['站点'])]
            for i,(start,end,site) in enumerate(mentions):
                known.setdefault(site,None)
                stop=mentions[i+1][0] if i+1<len(mentions) else len(text)
                phrase=text[0 if i==0 else start:stop].strip('，,、 和')
                status=membership(phrase,last)
                if (len(mentions)==1 and end and site in discussed and len(discussed)>1
                        and re.fullmatch(r'(?:我)?有(?:V|VIP|会员)[，, ]*(?:其他|其它|剩下的)(?:都)?没(?:有|开|开通)?(?:V|VIP|会员)?[。！]?',text[end:],re.I)
                        and not re.search('如果|假如|要是|以后|打算|想开|准备|不是|之前|假设|等我',text[:start])):
                    status='已开通 VIP'
                    for other in discussed:
                        if other!=site:
                            known[other]='未开通'
                if end and not re.search('如果|假如|要是|以后|记得|之前|打算|准备|有没有|是不是|想开|要不要|等我|[?？吗么]',phrase):
                    tail=text[end:stop].strip('，,、 和。！! ')
                    if len(ordinals)>1 and (re.search('会员|VIP',text+last,re.I) or re.search('说反了|说错了',text)):
                        if tail in ('有','我有','开了','我开了'):
                            status='已开通 VIP'
                        elif tail in ('没','没有','我没有','没开'):
                            status='未开通'
                    if split_level:
                        status='未开通' if '没' in tail else '已开通 VIP'
                    elif len(mentions)>1 and tail=='没' and re.search(r'有V|开了V|会员',text,re.I):
                        status='未开通'
                    elif re.fullmatch(r'(?:我)?(?:还?没开(?:通)?|没[有开]?V|普通号|普通用户|非V|没会员)',tail,re.I):
                        status='未开通'
                    elif re.fullmatch(r'(?:我)?(?:也|又)?(?:开了|开会员了|会员开了|有VIP|有V|开了V|开V了|已开通|是VIP|VIP老用户)',tail,re.I):
                        status='已开通 VIP'
                # A badge is distinct from membership. Never promote a question or a hypothetical.
                if site=='猫站' and (end or '黄星' in last) and not re.search('如果|假如|以前|之前|以后|[?？吗么]|有没有|是不是|要是',phrase):
                    badge=text[end:stop].strip('，,、 和。！! ')
                    if not end and re.search('有黄星吗|有没有黄星',last) and badge in ('有','有的','没有','没'):
                        status=None  # This answer describes the badge, not membership.
                        badge=('有' if badge.startswith('有') else '没')+'黄星'
                    star=re.fullmatch(r'(?:我)?(?:(?:有|开了|是)?V(?:IP)?[，,、和+＋ ]*)?(也有|有|带|没|没有|没了)?黄星(没了)?',badge,re.I)
                    if star and (star[1] or star[2] or re.search('[+＋和、]',badge)):
                        facts['猫站黄星']='无' if '没' in badge else '有'
                        if re.search('V(?:IP)?',badge,re.I):
                            status='已开通 VIP'
                if status:
                    known[site]=status
                facts['站点']=site
            if re.search('新手|没用过|小白|不会用|没试过|啥都不懂|啥也不懂',text):
                facts['经验']='新手'
            if re.search('不是新手|用过很多|很熟悉|已经会了',text):
                facts['经验']='有经验'
        last=text
    if len(known)>1:
        facts['各站会员']=known
    if known:
        facts.pop('会员',None)
        status=known.get(facts['站点'])
        if status:
            facts['会员']=status
    return facts


def remember(panel,db,key,stamp,plan,draft,sent_ts):
    current=load(panel,db,key,stamp)
    if current.get('clear',0)>=stamp:
        return
    if plan['intent']=='lease_info':
        # Never save the private lease answer for the next model request.
        prior=current.get('summary',{}) if plan.get('preserve_selection') else {}
        put(panel,db,key,'summary',stamp,dict(prior,topic='续租咨询',progress='lease_info'))
        if plan.get('attempts') and settings(db)['debug_until']>stamp:
            # Account for the model call without persisting either side of a private lookup.
            attempts=[dict(d,text='（已隐藏）') for d in plan['attempts']]
            log_debug(panel,db,key,stamp,current,plan,draft,attempts,'（已隐藏）','（已隐藏）')
        return
    recent=plan['recent']+[dict(role='买家',ts=stamp,text=plan['question'])]
    if redact(draft['text'])!='（已隐藏）':
        recent.append(dict(role='卖家',ts=sent_ts,text=draft['text'][:300]))
    put(panel,db,key,'recent',stamp,recent[-HISTORY_LIMIT:])
    summary=current.get('summary',{})
    summary.pop('trial_units',None)
    if plan['intent']=='estimate_total' and not plan['quote'].get('previous'):
        # A bare yes must not accept a what-if or silently revive another quantity.
        selected=summary.get('bundle',{}).get('units',1 if summary.get('slot') else 0)
        if plan['quote']['units']!=selected:
            summary['trial_units']=plan['quote']['units']
    summary.pop('period_hint',None)
    if draft.get('period_hint'):
        summary['period_hint']=draft['period_hint']
    if plan.get('focus'):
        summary['focus']=plan['focus']
    if draft.get('offer'):
        summary.pop('bundle',None)
        old_slot=summary.pop('slot',None)
        if not draft['offer'][0] or old_slot!=draft['offer'][0]:
            summary.pop('exact_day',None)
        if plan.get('quote',{}).get('target'):
            summary['exact_day']=plan['quote']['target']
        if draft.get('bundle'):
            summary['bundle']=draft['bundle']
        elif draft['offer'][0]:
            summary['slot']=draft['offer'][0]
    concerns=list(dict.fromkeys(summary.get('concerns',[])+plan['concerns']))
    if plan['intent']!='estimate_total':
        summary.update(topic=draft['topic'],progress=plan['intent'],concerns=concerns)
    put(panel,db,key,'summary',stamp,summary)
    if settings(db)['days'] and plan['facts']!=current.get('profile',{}) and 'manual' not in current.get('profile',{}):
        put(panel,db,key,'profile',stamp,plan['facts'])
    if settings(db)['debug_until']>stamp:
        log_debug(panel,db,key,stamp,current,plan,draft,plan.get('attempts',[]),
                  redact(plan['question']),redact(draft['text']))


def log_debug(panel,db,key,stamp,current,plan,draft,attempts,question,answer):
    traces=current.get('debug',[])
    traces.append(dict(ts=stamp,question=question,intent=plan['intent'],focus=plan.get('focus',{}),drafts=attempts,
                       answer=answer,source=draft['engine'],status=plan.get('diagnostic','')))
    put(panel,db,key,'debug',stamp,[x for x in traces if x['ts']>stamp-DAY][-30:])


def install(panel):
    @panel.app.route('/sales/memory',methods=['GET','POST'])
    def sales_memory():
        now=int(nc_orders.clock(panel).timestamp()*1000)
        with closing(panel.get_conn()) as db, db:
            if request.method=='POST':
                db.execute('BEGIN IMMEDIATE')
            shop=json.loads(panel.nc_console.state(db)['settings']).get('cookie_id','')
            cfg=settings(db)
            rid=request.args.get('id',type=int)
            row=db.execute('SELECT * FROM nc_service_chat WHERE shop=? AND id=?',(shop,rid)).fetchone()
            if rid and not row:
                abort(404)
            key=(shop,row['buyer_hash'],row['item']) if row else None
            data=load(panel,db,key,now) if key else {}
            if request.method=='POST':
                action=request.form.get('action')
                if action=='config':
                    days=request.form.get('days',type=int)
                    timeout=request.form.get('timeout',type=int)
                    if days not in (0,30,90,180,365) or timeout not in range(3,31):
                        abort(400)
                    db.execute('UPDATE nc_memo_config SET days=?,timeout=?,debug_until=? WHERE id=1',
                               (days,timeout,now+DAY if request.form.get('debug') else 0))
                    expire(db,now)
                elif not key or str(row['revision'])!=request.form.get('rev') or row['state']=='sending':
                    abort(409)
                elif action in ('clear','edit'):
                    if action=='clear':
                        db.execute('DELETE FROM nc_memory WHERE shop=? AND buyer=? AND item=?',key)
                        db.execute('DELETE FROM nc_offer WHERE shop=? AND buyer=? AND item=?',key)
                        put(panel,db,key,'clear',now,max(now,row['stamp']))
                    else:
                        note=request.form.get('note','').strip()
                        if not cfg['days'] or len(note)>500 or redact(note)=='（已隐藏）':
                            abort(400,'请启用长期记忆，备注不可含联系方式或凭据。')
                        put(panel,db,key,'profile',now,{'manual':note} if note else {})
                    db.execute('UPDATE nc_service_chat SET revision=revision+1 WHERE shop=? AND buyer_hash=? AND item=?',key)
                else:
                    abort(400)
                flash('客服记忆设置已更新。','success')
                return redirect(url_for('sales_memory',id=rid),303)
            orders=[]
            if key:
                orders=[r for r in db.execute("""SELECT c.buyer,o.model,o.starts,o.ends,o.state
                        FROM nc_orders o JOIN nc_customers c ON c.id=o.customer_id
                        WHERE o.shop=? AND o.channel='闲鱼' ORDER BY o.starts DESC""",(shop,))
                        if digest(r['buyer'])==key[1]][:15]
            revision,entries=nc_knowledge.load(panel)
            return render_template('sales_memory.html',cfg=cfg,row=row,entries=entries,revision=revision,data=data,orders=orders,now=now,
                date=lambda ts: datetime.fromtimestamp(ts/1000,panel.TIMEZONE).strftime('%Y-%m-%d %H:%M'))
