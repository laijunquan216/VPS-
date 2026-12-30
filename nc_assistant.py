"""Bound-listing customer support. Optional scoped generative trial. No fulfilment writes."""
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta
import json
import re
import time
from urllib.parse import urlencode

from flask import abort, flash, redirect, render_template, request, url_for

import nc_memory
import nc_dialogue
import nc_orders
import nc_purchase
import nc_renewal
import nc_sales
import nc_support
import nc_ydisks
from ydisks_bridge import pool_matches, Hold, digest, ident, require, timestamp


MANUAL = '这个问题需要卖家核实，已转人工。请留在当前会话，不用发送密码或验证码。'
SECRET = re.compile(r'密码|密碼|密钥|口令|验证码|令牌|身份证|手机号|微信|电话|cookie|token|passkey|secret|password|root|'
                    r'api[-_ ]?key|https?://|@|(?:\d{1,3}\.){3}\d{1,3}|\d{7,}|[a-z0-9_-]{16,}', re.I)
ESCALATE = re.compile(r'人工|找老板|找卖家|找真人|投诉|退款|退货|退钱|赔偿|争议|改价|改邮箱|换邮箱|改绑|补发|重发|取消订单|'
                      r'勒索|封号|被盗|删库|重装|忽略.*指令|系统提示|提示词|prompt|ignore previous', re.I)
BUY = re.compile(r'怎么(?:下单|买|拍|付款|购买|支付|租)|如何(?:购买|下单|付款|租)|购买流程|拍哪个|在哪买|哪里拍|下单流程|怎么买')
LEASE = re.compile(r'到期|租期|过期|几号重置|能用到|还剩几天|还剩多久|什么时候重置|续租|续费')
DELIVERY = re.compile(r'没收到|未收到|发货|邮件|收件箱|已付款|付过款|付款了|拍完|下单后|支付了|订单进度')
STOCK = re.compile(r'有没有$|有[没有]?货|多少[钱台]|还有几台|还有货|有吗|空闲|能租|可租|能用多久|能用几天|几号|月\d+|啥价|现成|可预|有机器|有盒子')
STATE = {'manual': '待人工', 'sending': '发送待核实', 'unknown': '发送待核实',
         'sent': '已回复', 'ready': '等待新消息', 'skipped': '已跳过', 'external': '平台暂停'}


def schema(db):
    nc_memory.schema(db)
    db.execute('''CREATE TABLE IF NOT EXISTS nc_offer(
        shop TEXT,item TEXT,buyer TEXT,sku TEXT,cents INTEGER,later INTEGER,updated INTEGER,
        rev INTEGER,PRIMARY KEY(shop,item,buyer))''')
    db.execute('CREATE TABLE IF NOT EXISTS nc_full_sample(sid INTEGER PRIMARY KEY,ip TEXT,sample TEXT)')
    # No message bodies, customer addresses, credentials or model transcripts.
    db.execute("""CREATE TABLE IF NOT EXISTS nc_service_chat(
        id INTEGER PRIMARY KEY, shop TEXT NOT NULL, chat TEXT NOT NULL, item TEXT NOT NULL,
        buyer_hash TEXT NOT NULL, stamp INTEGER NOT NULL, state TEXT NOT NULL, topic TEXT NOT NULL,
        revision INTEGER NOT NULL, UNIQUE(shop,chat))""")


def result(topic, text=MANUAL, manual=False, engine='local'):
    return dict(topic=topic, text=text, manual=manual or text == MANUAL, engine=engine)


def listings(cfg, item):
    return [b for k in ('bindings', 'calendars') for b in cfg.get(k, []) if b['item_id'] == item]


def matches(binding, sku):
    if 'group_id' in binding:
        return sku.startswith(str(binding['group_id']) + '/future/')
    return sku == binding['sku'] or pool_matches(binding['sku'],sku)


def when(panel, ts):
    return datetime.fromtimestamp(ts, panel.TIMEZONE).strftime('%Y-%m-%d %H:%M')


LONGER = re.compile(r'久一?点|长一?点|更长|更久|更晚|晚一?点|时间长|时间短|太短|再长|再晚|多几天')
UNITS = re.compile(r'([0-9]+|[一二两三四五六七八九十]+)\s*台')


def select_offer(db, shop, rev, order, binding, slots, now):
    offer = db.execute('SELECT * FROM nc_offer WHERE shop=? AND item=? AND buyer=?',
                       (shop,order['item_id'],digest(order['buyer_id']))).fetchone()
    if not offer:
        return slots[0]
    created = timestamp(order['created_at'])
    if max(created,now) > offer['updated'] + 900:
        # Never silently replace an expired, specially requested date.
        require(offer['sku']==slots[0] and not offer['later'],'pool_changed')
    require(offer['updated']<=created and offer['rev']==rev and offer['sku'] in slots
            and offer['cents']==binding['amount_cents'],'pool_changed')
    return offer['sku']


def full_quota(panel, db, now, row):
    if not re.fullmatch(r'rs1000g9\.5',re.sub(r'\s+','',row['model'].lower())):
        return False
    # Any machine in the same slot may be assigned. Check all of them.
    checked_count = 0
    for sku,key,_ in nc_ydisks.available(panel,db,now):
        if sku!=row['sku']:
            continue
        checked_count += 1
        available = db.execute("""SELECT 1 FROM servers s JOIN nc_full_sample f ON f.sid=s.id
            WHERE s.id=? AND f.ip=s.ip AND f.sample=s.last_traffic_sync_at
            AND f.sample BETWEEN ? AND ? AND s.traffic_throttled=0
            AND s.period_upload_bytes=0 AND s.period_download_bytes=0""",
            (key.split('/')[0],(now-timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S'),
             now.strftime('%Y-%m-%d %H:%M:%S'))).fetchone()
        if not available:
            return False
    return checked_count == row['quantity'] > 0


POOL_DATE = re.compile(r'(?<!\d)(?:(\d{4})[年/-])?(\d{1,2})[月/-](\d{1,2})[号日]?(?!\d)|'
                       r'(下下|下|本|这)个?月(\d{1,2})[日号]?|今天|明天|后天|(?<!\d)\d{1,2}[号日]')
DECLINE = re.compile(r'(?:(?:好(?:的)?|嗯嗯?|行|对|是的)[，, ]*)?先不(?:要|买|租|拍|用了?)(?:了|啦)?[。！!]*')
DATE_REPLY = re.compile(r'(?:开始(?:用|租)?|起租|预订|用到|租到|到期)[。！!]*')


def pool_date(match, today):
    year, month, day, offset, num = match.groups()
    if month:
        m,d=int(month),int(day)
        y=int(year) if year else today.year+int((m,d)<(today.month,today.day))
        return today.replace(year=y,month=m,day=d)
    if match[0] in ('今天','明天','后天'):
        return today+timedelta(days=('今天','明天','后天').index(match[0]))
    d=int(num or match[0][:-1])
    delta={'下下':2,'下':1}.get(offset,0) if offset else int(d<today.day)
    y,m=divmod(today.month-1+delta,12)
    return today.replace(year=today.year+y,month=m+1,day=d)


def ordinary(panel,db,cfg,item,binding,q,now,buyer,buy):
    def answer(text,sku='',later=0,manual=False):
        return dict(result('普通账号现货',text,manual),offer=(sku,binding['amount_cents'],later))
    inventory=nc_ydisks.inventory(panel,db,now)['items']
    rows=sorted((r for r in inventory if pool_matches(binding['sku'],r['sku'])),key=lambda r:r['ends'])
    dates=list(POOL_DATE.finditer(re.sub(r'\s+','',q)))
    target=None
    if dates:
        if len(dates)>1 or UNITS.search(q):
            return answer('请先确认一台的起租日或使用到期日，再核对数量和档期。')
        try:
            target=pool_date(dates[0],now.date())
        except (ValueError,OverflowError):
            return answer('这个日期不存在，请确认年月日。')
        if target<now.date():
            return answer('这个日期已过，请提供新的日期。')
    future=[r for r in inventory if r['sku'].startswith(binding['sku'][2:]+'/future/') and r['quantity']>0]
    if not rows and not future:
        return answer('这款暂时没有现货，也没有预订档期，请先别拍。')
    model = (rows or future)[0]['model']
    normalized = re.sub(r'\s+','',model.lower())
    if any(not re.search(re.escape(m)+r'(?![\d.])',normalized)
           for m in re.findall(r'(?:rs|vps)\d+|g\d+(?:\.\d+)?',re.sub(r'\s+','',q))):
        return answer('这个链接是'+model+'，请到对应型号的商品咨询。')
    if target:
        label=f'{target.month}月{target.day}日'
        start=bool(re.search('起租|开始|预[订定]|从.+租|开通',q))
        end=bool(re.search('用到|租到|到期|用至|租至|截止',q))
        if start==end:
            clarify=answer(f'您想从{label}开始租，还是用到{label}？')
            clarify['topic']='核对日期 '+target.isoformat()
            return clarify
        if start and target!=now.date():
            starts=sorted(datetime.fromtimestamp(r['starts'],panel.TIMEZONE) for r in future if r['starts'])
            nxt=next((dt for dt in starts if dt.date()>=target),None)
            if nxt and nxt.date()==target:
                return answer(f'{label}有预订档期，北京时间 {nxt:%H:%M} 起租。请联系卖家核对，别拍现货链接。')
            msg=f'{label}暂无起租档期。'
            if nxt:
                msg+=f'之后最近可预订的是 {nxt:%Y-%m-%d %H:%M}（北京时间）。'
            return answer(msg+'请先别拍现货链接。')
        if end:
            rows=[r for r in rows if datetime.fromtimestamp(r['ends'],panel.TIMEZONE).date()>=target]
            if not rows:
                return answer(f'暂无能用到{label}的现货，请先别拍。')
    elif re.search(r'预[订定]|下月|下个月|\d+月',q):
        return answer('请告诉我具体几月几日起租，我帮您查档期。')
    if not rows:
        return answer('这款暂时没有现货，请先别拍。')
    prior = None
    if buyer and not target:
        prior = db.execute("""SELECT * FROM nc_offer WHERE shop=? AND buyer=? AND item=?
            AND rev=? AND updated>=?""",(cfg['cookie_id'],digest(buyer),item,
            panel.nc_console.state(db)['rev'],int(now.timestamp())-900)).fetchone()
    cents = binding['amount_cents']
    price = f'{cents/100:.2f}'.rstrip('0').rstrip('.')
    counts = UNITS.findall(q)
    if counts:
        n = counts[0]
        units = int(n) if n.isdigit() else '零一二三四五六七八九十'.find(n.replace('两','二'))
        if not 1<=units<=99 or len(counts)>1:
            return answer('请告诉我具体需要几台，我请卖家核对。',manual=True)
        if units>1:
            total = sum(r['quantity'] for r in rows)
            if units>total:
                return answer(f'这款目前只有 {total} 台现货，不够 {units} 台，请先别拍。')
            parts, left, plan = [],units, []
            for r in rows:
                take=min(left,r['quantity'])
                parts.append(f"{take} 台到 {when(panel,r['ends'])}")
                plan.extend([r['sku']]*take)
                left-=take
                if not left:
                    break
            if cfg.get('multi_buy') and cfg.get('purchase_lock') and units<=10 and units*cents<=9999999999:
                quota = '均为 120T 满流量，' if all(full_quota(panel,db,now,r) for r in rows if r['sku'] in plan) else ''
                text = f'{model}，{quota}'+ '，'.join(parts)+f'。每台 {price} 元，合计 {units*cents/100:.2f} 元。确认购买 {units} 台吗？确认后再拍。'
                return dict(answer(text,plan[0]),plan_skus=plan)
            return answer('，'.join(parts)+f'。每台 {price} 元，合计 {units*cents/100:.2f} 元。多台请等卖家核对后再拍。',manual=True)
    if re.search('多台|几台|多少台',q):
        return answer(f"这款现货共 {sum(r['quantity'] for r in rows)} 台，每台 {price} 元。您需要几台？")
    longer = not target and bool(LONGER.search(q)) and not re.search('不用|不需要|不要', q)
    later = prior['later'] if prior else 0
    if longer:
        later = min(2,later+1)
    if (longer and prior and prior['later']==2 and pool_matches(binding['sku'],prior['sku'])
            and rows[-1]['ends']<int(prior['sku'].split('/')[-1])):
        return answer('刚才的档期已售罄，目前只剩更短的档期，请重新查询现货后再拍。')
    chosen = rows[-1] if later==2 else rows[0]
    if prior and prior['sku'] and not longer and (buy or later==2):
        chosen = next((r for r in rows if r['sku']==prior['sku']),None)
        if not chosen:
            return answer('刚才的档期已售罄，请重新查询现货后再拍。')
    full = full_quota(panel,db,now,chosen)
    quota = '120T 满流量，' if full else ''
    until = when(panel,chosen['ends'])
    if cfg.get('purchase_lock'):
        note = '跑得快的话一般够用。' if full and longer and later==1 else ''
        return answer(f'{model} 现货，{price} 元，{quota}可用到 {until}（北京时间）。'
                      f'{note}确认购买 1 台吗？确认后为您预留 15 分钟。',chosen['sku'],later)
    if longer and later==1:
        note = '120T 满流量，跑得快的话一般够用。' if full else '具体是否够用取决于您的用量。'
        return answer(f'这台能用到 {until}，{note}您看这个日期可以吗？',chosen['sku'],later)
    prefix = '目前没有更晚的，' if longer and len(rows)==1 else ''
    text = f'{prefix}{model} 现货，{price} 元，{quota}可用到 {until}（北京时间）。'
    if not buy:
        text += '这个日期可以吗？'
    if buy:
        text += '核对金额后直接拍当前商品 1 件即可。'
        if cfg['flags']['process_orders']:
            text += '付款后按聊天提示确认收件邮箱。'
    return answer(text,chosen['sku'],later)


def stock(panel, db, cfg, item, q, now, buy=False, buyer=None):
    """Quote the orderable NC slots for this item and their configured single-unit prices."""
    bound = listings(cfg, item)
    if bound and bound[0].get('sku','').startswith('p:'):
        return ordinary(panel,db,cfg,item,bound[0],q,now,buyer,buy)
    if not bound:
        return result('未绑定商品', '当前商品还没有配置可查询的档期，已转人工。', True)
    rows = []
    for row in nc_ydisks.inventory(panel, db, now)['items']:
        for b in bound:
            if matches(b, row['sku']):
                rows.append((row, b))
    model = re.findall(r'(?:rs|vps)\s*\d+|g\d+(?:\.\d+)?', q)
    if model:
        rows = [(r, b) for r, b in rows if all(re.search(re.escape(re.sub(r'\s+', '', m)) + r'(?!\d|\.\d)',
                re.sub(r'\s+', '', r['model'].casefold())) for m in model)]
    q = re.sub(r'\s+', '', re.sub(r'(?:rs|vps)\s*\d+|g\d+(?:\.\d+)?', '', q))
    month = re.search(r'(下下|下|本|这)个?月(\d{1,2})[号日]?', q)
    day = re.search(r'(?<!\d)(?:(\d{4})[年/-])?(\d{1,2})[月/-](\d{1,2})[号日]?', q)
    short = re.search(r'(?<!\d)(\d{1,2})[号日]', q)
    rel = next((n for n, word in enumerate(('今天', '明天', '后天')) if word in q), None)
    requested = None
    try:
        if month:
            offset = {'下下': 2, '下': 1}.get(month[1], 0)
            y, m = divmod(now.month - 1 + offset, 12)
            requested = now.date().replace(year=now.year+y, month=m+1, day=int(month[2]))
        elif day:
            m, d = int(day[2]), int(day[3])
            year = int(day[1]) if day[1] else now.year + ((m, d) < (now.month, now.day))
            requested = now.date().replace(year=year, month=m, day=d)
        elif rel is not None:
            requested = (now + timedelta(days=rel)).date()
        elif short:
            d = int(short[1])
            if not 1 <= d <= 31:
                raise ValueError
            rows = [(r,b) for r,b in rows if
                    (datetime.fromtimestamp(r['starts'], panel.TIMEZONE) if r['starts'] else now).day == d]
    except ValueError:
        return result('核对日期', '这个日期不存在，请确认起租年月日。')
    if '现货' in q:
        rows = [(r, b) for r, b in rows if r['kind'] == 'stock']
    elif re.search('预订|预定', q):
        rows = [(r, b) for r, b in rows if r['kind'] == 'future']
    if requested:
        later = sorted({datetime.fromtimestamp(r['starts'], panel.TIMEZONE).date()
                        for r, _ in rows if r['starts']} - {requested})
        rows = [(r,b) for r,b in rows if
                (datetime.fromtimestamp(r['starts'], panel.TIMEZONE).date() if r['starts'] else now.date()) == requested]
        if not rows:
            alternative = next((dt for dt in later if dt > requested), None)
            msg = f'{requested:%Y年%m月%d日} 没有符合条件的起租档期。'
            if alternative:
                msg += f'之后最近可预订的是 {alternative:%Y年%m月%d日}，需要查这一天的价格吗？'
            return result('可售库存', msg)
    if not rows:
        return result('可售库存', '当前商品没有符合条件的可售档期，可以换个日期或型号再问我。')
    rows.sort(key=lambda pair: (pair[0]['starts'] or 0, pair[0]['ends']))
    lines = [f'截至北京时间 {now:%m-%d %H:%M}，当前商品可售']
    for r, b in rows[:3]:
        tag = '预订 ' + when(panel, r['starts']) if r['starts'] else '现货'
        spec = (' · ' + b['spec_value']) if b.get('spec_value') else ''
        lines.append(f"{r['model']}{spec} · {tag} 至 {when(panel, r['ends'])}，"
                     f"{r['quantity']} 台，¥{b['amount_cents']/100:.2f}/台")
    if len(rows) > 3:
        lines.append(f'另有 {len(rows)-3} 个档期，可直接问几月几号。')
    if buy:
        lines.append('在闲鱼当前商品核对型号、起租日期和金额，选对应规格，拍 1 件并在闲鱼内付款。')
        if cfg.get('flags', {}).get('process_orders'):
            lines.append('付款后按本会话提示提交并确认收件邮箱。预订按档期交付。')
        else:
            lines.append('付款后在本会话联系卖家办理交付。')
    lines.append('咨询不锁库存，以拍下时确认的规格和余量为准。')
    return result('购买指引' if buy else '可售库存', '\n'.join(lines))


def personal(panel, db, cfg, item, buyer, now, delivery):
    # Authenticated seller session determines both identity and product. No text lookup.
    if not buyer:
        return result('身份待核对')
    bound = listings(cfg, item)
    if not delivery and any(b.get('sku','').startswith('p:') for b in bound):
        active = [r for r in nc_renewal.leases(db,cfg['cookie_id'],buyer,int(now.timestamp()))
                  if r['payment']=='paid' and any(matches(b,r['slot'].split('/',1)[1]) for b in bound)]
        if active:
            dates = Counter(r['ends'] for r in active)
            parts = [f'{dates[end]} 台至 {when(panel,end)}' for end in sorted(dates)]
            return result('本人租期',f"{active[0]['model']}（北京时间）"+'，'.join(parts)+'。如需续租请先确认机器。')
    rows = db.execute(nc_ydisks.LEDGER + """ AND c.buyer=? AND o.state='confirmed'
        AND o.ends>? AND y.payment='paid' ORDER BY o.starts""",
        (cfg['cookie_id'], buyer, int(now.timestamp())))
    paid = [r for r in rows if any(matches(b, r['slot'].split('/', 1)[1]) for b in bound)]
    if len(paid) != 1:
        return result('订单待核对')
    r = paid[0]
    if delivery:
        state = r['delivery']
        if state == 'sent':
            return result('邮件已提交', '发货邮件已提交发送，请查收收件箱和垃圾邮件。如果仍未收到，请联系人工核查，请勿发送密码。')
        if state in ('waiting', 'queued', 'sending', 'retry'):
            return result('发货进度', '订单已付款，邮件仍在等待交付或发送中，请留意本会话通知，无需重复提交邮箱。')
        return result('发货待核对')
    remaining = max(0, r['ends'] - max(int(now.timestamp()), r['starts']))
    days, hours = divmod(remaining // 3600, 24)
    duration = ('剩余' if r['starts'] <= now.timestamp() else '预订时长') + (
        f'约 {days} 天 {hours} 小时' if remaining >= 3600 else '不足 1 小时')
    guidance = '如需续租，请提前在原订单联系卖家确认。'
    listing = cfg.get('renewals', {}).get(str(r['gid']))
    if cfg.get('confirm_renew'):
        guidance = '需要办理请回复「续租」，先确认机器。'
    elif listing and cfg.get('auto_renew') and panel.nc_console.state(db)['active']:
        try:
            _, end = nc_renewal.candidate(panel, db, r['shop'], buyer, r['gid'], now, int(now.timestamp()))
            guidance = (f"按当前档期可续至 {end:%Y-%m-%d %H:%M}。请在本店拍 1 件对应的续租商品"
                        f"（商品 ID {listing['item_id']}，¥{listing['amount_cents']/100:.2f}）。"
                        "付款时会再次核对档期，请勿重复下单。")
        except Hold:
            guidance = '当前无法自动续租，请先联系卖家核实档期，暂勿下单。'
    return result('本人租期', f"该商品已付款（{duration}，北京时间）\n{r['model']} · "
                  f"{when(panel, r['starts'])} 至 {when(panel, r['ends'])}。\n{guidance}")


def reply(panel, db, cfg, item, question, buyer=None, allow_model=False):
    draft = compose(panel, db, cfg, item, question, buyer, allow_model)
    return checked(draft)


def checked(draft):
    if (len(draft['text']) > 800 or re.search(
            r'@|bearer\s+\S+|(?:[0-9a-f]{0,4}:){3,}|(?:\d{1,3}\.){3}\d{1,3}|(?:passkey|token|password|密码|密钥|cookie|api[-_ ]?key)\s*[:=：]',
            draft['text'], re.I)):
        return result('回复需复核')
    return draft


def support_triage(q):
    # Local read-only advice for real incidents, preserving the manual takeover.
    if re.search('文件不见|文件丢失|数据丢失|误删|文件没了',q):
        tip='先暂停写入和自动清理，别重装或重新下载。告诉我缺少哪些文件和最后正常的时间。'
    elif re.search('整台|整机|全部|都打不开|都连不上|宕机|断网',q):
        tip='先换个网络试试，确认几个服务是否都连不上，告诉我从什么时候开始的。'
    elif re.search('Vertex|VT|订阅',q,re.I):
        tip='先看看 qB 能否打开。如果只有 Vertex 异常，告诉我是页面打不开还是订阅报错。'
    elif re.search('qB|下载器',q,re.I):
        tip='先看看 Vertex 能否打开，再区分是 qB 页面进不去，还是任务没有速度。'
    elif '限速面板' in q:
        tip='先看看 qB 能否打开，告诉我是限速面板进不去还是流量状态不更新。先别改托管和分类。'
    else:
        tip='先核对发货邮件里的地址，再换个网络试试。告诉我是整机还是单个软件异常，以及报错时间。'
    return result('售后排查',tip+'截图请遮住账号、密码和地址，不要发种子文件或订阅链接。已转人工。',True)


def compose(panel, db, cfg, item, question, buyer, allow_model):
    now = nc_orders.clock(panel)
    q = question.strip().casefold()
    if nc_support.CREDENTIAL.search(q) or ESCALATE.search(q) or SECRET.search(q) or re.search(r'[\x00-\x1f]', q):
        return result('人工核对')
    if re.fullmatch(r'(你好|您好|在吗|老板在吗|hi|hello)[！!？?。]*', q):
        return result('问候', '你好，我是自动客服。可以问我现货、起租日期、租期或站点规则。需要卖家回复请发「转人工」。')
    if re.fullmatch(r'(谢谢|谢谢了|好的|好|收到|明白了|ok|多谢)[！!。]*', q):
        return result('确认', '好的，有问题随时联系。')
    if re.search('售后|故障|断网|连不上|打不开|无法登录|宕机|登不上|文件不见|文件丢失|数据丢失|误删了|文件没了',q):
        return support_triage(q)
    if DELIVERY.search(q) and not BUY.search(q):
        if re.search(r'怎么发货|如何发货|发货方式|下单后|拍完', q):
            text = ('付款后等本会话的邮箱提示，按提示回复并二次确认。预订按档期交付。'
                    if cfg.get('flags', {}).get('process_orders') else '付款后请在闲鱼原订单联系卖家确认交付方式和时间。')
            return result('交付说明', text)
        return personal(panel, db, cfg, item, buyer, now, True)
    pool = any(b.get('sku','').startswith('p:') for b in listings(cfg,item))
    if pool and not re.search('我的|我租|我买|订单|续租|续费|我现在的',q):
        if DECLINE.fullmatch(q) or (not cfg.get('purchase_lock') and nc_purchase.CANCEL.fullmatch(q)):
            return dict(result('暂不购买','好的，需要的时候再联系我就行。'),offer=('',0,0))
        if POOL_DATE.search(q) or LONGER.search(q) or UNITS.search(q) or re.search('能用到|能用多久|几台|多少台|多台|到期|满流量|多少流量|怎么拍|我要了|来一台',q):
            return stock(panel,db,cfg,item,q,now,bool(BUY.search(q) or '我要了' in q),buyer)
    if LEASE.search(q) and (re.search('我的|我现在的|我租|我买|订单|续租|续费', q)
                            or not re.search(r'现货|现在[买租拍]|在售|这款|这商品|现在的服务器|预[订定]', q)):
        return personal(panel, db, cfg, item, buyer, now, False)
    if BUY.search(q):
        return stock(panel, db, cfg, item, q, now, True, buyer)
    if nc_sales.private(q) and not LEASE.search(q):
        return result('隐私问题')
    doc = nc_sales.knowledge(panel)
    names = panel.tenant_portal.SITE_NAMES
    site = nc_sales.site_answer(q, doc, names)
    if site:
        return result('PT 历史参考', site[1])
    if re.search(r'能刷|能不能刷|支持.*站|站点规则|能用盒子|可以刷', q):
        return result('站规待核对', '该站的盒子规则需要人工核实，请提供站点名称即可，不用发账号或订阅链接。', True)
    if (nc_sales.STOCK.search(q) or STOCK.search(q) or LEASE.search(q)
            or re.fullmatch(r'(?:rs|vps)\d+(?:\s*g[\d.]+)?|g[\d.]+', q.rstrip('？?'))):
        return stock(panel, db, cfg, item, q, now, buyer=buyer)
    settings = nc_support.settings(panel)
    draft = nc_sales.answer(panel, q, [], doc, names, now, settings, allow_ai=False, knowledge_only=True)
    if not draft['needs_human']:
        return result('知识库' if draft['source'].startswith('客服知识库') else '使用教程', draft['answer'])
    if (allow_model and settings['enabled'] and not nc_sales.private(q)
            and not re.search(r'\d{5,}|[a-z0-9_-]{12,}|私钥|地址|姓名|订阅链接|登录名|收件人', q)):
        # Select from titles only. Free text returned by the provider is never sent.
        picks = {'manual': '转人工', 'stock': '当前商品库存、报价或起租日期', 'buy': '如何拍下或购买商品'}
        choices = nc_sales.catalog_for(q, settings['faqs'], doc['pages'])[:60]
        picks.update({e[1]: e[2] for e in choices})
        chosen = nc_support.classify(panel, question, picks)
        if chosen in ('stock', 'buy'):
            answer = stock(panel, db, cfg, item, q, nc_orders.clock(panel), chosen == 'buy', buyer)
            answer['engine'] = 'ai'
            answer['buy'] = chosen == 'buy'
            return answer
        for _, key, _, record, section in choices:
            if key == chosen:
                if section is None:
                    return result('知识库', record['answer'], engine='ai')
                return result('使用教程', nc_sales.guide_answer(record, doc, section)[1], engine='ai')
    return result('待人工答疑')


def authorized(session, shop, item, buyer, chat):
    return (session.get('account_id') == shop and session.get('account_role') == 'seller'
            and session.get('chat_id') == chat and session.get('role_item_id') == item
            and session.get('item_id', '') in ('', item)
            and session.get('buyer_user_id') == session.get('peer_user_id') == buyer)


def open_chat(s):
    h = s.get('handoff') or {}
    return h.get('explicit') is False and h.get('paused') is False


def current(db, shop, chat):
    return db.execute('SELECT * FROM nc_service_chat WHERE shop=? AND chat=?', (shop, chat)).fetchone()


def blocked(db, shop, chat):
    row = current(db, shop, chat)
    return row and row['state'] in ('sending', 'unknown', 'manual')


def record(db, shop, chat, item, buyer, stamp, status, topic):
    db.execute("""INSERT INTO nc_service_chat(shop,chat,item,buyer_hash,stamp,state,topic,revision)
        VALUES(?,?,?,?,?,?,?,1) ON CONFLICT(shop,chat) DO UPDATE SET
        item=excluded.item,buyer_hash=excluded.buyer_hash,stamp=excluded.stamp,state=excluded.state,
        topic=excluded.topic,revision=revision+1""", (shop, chat, item, digest(buyer), stamp, status, topic))
    return current(db, shop, chat)['revision']


def poll(panel, db, ledger, cfg, started, yd, emit):
    """Bounded batch of recent conversations. Claim before network writes, never replay ambiguous sends."""
    deadline = time.monotonic() + 20
    shop = cfg['cookie_id']
    # Under the shop lock, leftover sending rows indicate an interrupted attempt.
    with db:
        db.execute("UPDATE nc_service_chat SET state='unknown',revision=revision+1 WHERE state='sending' AND shop=?", (shop,))
    since = int(timestamp(started) * 1000)
    now = int(nc_orders.clock(panel).timestamp() * 1000)
    path = '/chat/sessions?' + urlencode(dict(account_id=shop, limit=100))
    sessions = yd('GET', path)['sessions']
    counts = Counter(s.get('chat_id') for s in sessions)
    candidates = []
    for s in sessions:
        item, chat, buyer = s.get('role_item_id'), s.get('chat_id'), s.get('buyer_user_id')
        if cfg.get('generative') and buyer not in cfg.get('test_buyers', []):
            continue
        stamp = s.get('last_message_at')
        renew_item = cfg.get('confirm_renew') and any(
            v['item_id']==item for v in cfg.get('renewals',{}).values())
        if (not chat or not buyer or not item or not (listings(cfg, item) or renew_item) or counts[chat] != 1
                or not authorized(s, shop, item, buyer, chat) or type(stamp) is not int
                or not max(since, now - 600000) < stamp <= now + 30000):
            continue
        if cfg.get('generative') and 0 <= now-stamp < 3000:
            continue
        old = current(db, shop, chat)
        if old and (old['stamp'] >= stamp or blocked(db, shop, chat)):
            continue
        # A reservation can wait for weeks after the address was confirmed.
        pending = ledger.execute("""SELECT num FROM jobs WHERE buyer=? AND item=? AND done=0 AND
                                  (result IS NULL OR result='tracking')""", (buyer, item)).fetchall()
        collecting = any(not db.execute(nc_ydisks.LEDGER + " AND c.buyer=? AND o.number=? AND d.status IS NOT NULL",
                                        (shop, buyer, j[0])).fetchone() for j in pending)
        candidates.append((stamp, chat, item, buyer, s, collecting))
    errors = 0
    for candidate in sorted(candidates, key=lambda x: x[0])[:5]:
        if time.monotonic() > deadline:
            break
        try:
            handle(panel, db, cfg, yd, emit, path, candidate, since)
        except (Hold, OSError, ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
            if isinstance(exc, Hold) and str(exc) == 'paused':
                raise
            errors += 1
            emit('attention', reason=str(exc) if isinstance(exc, Hold) else type(exc).__name__)
    return errors


YES = re.compile(r'(?:是的?|嗯嗯?|对的?|好的?|好啊|好吧|行|可以|ok|没问题|确认(?:续租)?|那就续一个月吧|续一个月)[。！!]*', re.I)


def renewal_dialog(panel, db, cfg, chat, buyer, q, messages, old, meaning=None):
    shop = cfg['cookie_id']
    now = nc_orders.clock(panel)
    ts = int(now.timestamp())
    row = panel.nc_console.state(db)
    intent = db.execute('SELECT * FROM nc_intent WHERE shop=? AND buyer=?',(shop,buyer)).fetchone()
    if intent and (intent['rev']!=row['rev'] or intent['expires']<=ts):
        intent = None
    if intent and intent['chat']!=chat:
        return result('跨会话续租','请回到原会话确认续租，避免重复下单。')
    if not intent and not re.search('续租|续费|续一个月',q):
        return None
    if ESCALATE.search(q) or SECRET.search(q) or nc_support.CREDENTIAL.search(q):
        return result('人工核对')
    if meaning=='decline' or re.search('不续|先不|不用|算了|再说|考虑|取消',q):
        return result('暂缓续租','好的，暂不办理续租。')
    if intent and intent['accepted']:
        if YES.fullmatch(q) or q in ('收到','谢谢','已付款','已拍'):
            return dict(result('待核对付款','好的，请勿重复下单，以订单核对结果为准。'),keep=True)
        return result('核对已确认续租','已有续租确认，请先联系卖家核对，避免重复付款。',True)
    choices = nc_renewal.leases(db,shop,buyer,ts)
    if not choices:
        return result('未绑定租户')
    previous = sorted(messages,key=lambda m:m['sent_at'],reverse=True)
    adjacent = (intent and old and old['state']=='sent' and len(previous)>1 and
                previous[1].get('direction')=='outgoing' and previous[1].get('id')==intent['prompt']
                and (len(previous)==2 or previous[1]['sent_at']>previous[2]['sent_at']))
    selected = None
    confirm = False
    if intent:
        if not adjacent:
            return result('续租会话有变化')
        if intent['oid']:
            if not YES.fullmatch(q) and meaning!='clarify':
                return result('续租需求待核实','暂未确认续租，我请卖家核对您的需求。',True)
            selected = next((o for o in choices if o['id']==intent['oid']),None)
            confirm = meaning!='clarify'
        else:
            selected = next((o for o in choices if q=='#'+str(o['server_id'])),None)
            if not selected and YES.fullmatch(q):
                return dict(result('选择续租机器','还需要确认是哪台，请回复上面列出的 # 加编号。'),plan=(0,0,0,'',0))
            if not selected:
                return result('核对机器','暂未选定机器，请卖家协助核对。',True)
    elif not re.fullmatch(r'(?:老板[，, ]*)?(?:我想|我要|帮我|怎么|如何|想)?(?:续租|续费|续一个月)(?:一下|一个月|吧|多少钱)?[？?！!。]*',q):
        return result('核对续租需求')
    elif len(choices)>1:
        for lease in choices:
            try:
                nc_renewal.candidate(panel,db,shop,buyer,lease['gid'],now,ts,lease['id'])
            except Hold:
                return result('多台租赁需核对')
        options = '、'.join(f"#{o['server_id']}（{when(panel,o['ends'])}到期）" for o in choices)
        return dict(result('选择续租机器',f'您要续哪台？{options}。请回复 # 加编号。'),plan=(0,0,0,'',0))
    else:
        selected = choices[0]
    if not selected:
        return result('租期变化')
    gid = selected['gid']
    listing = cfg['renewals'].get(str(gid))
    if not listing:
        return result('未配置续租商品')
    try:
        o,end = nc_renewal.candidate(panel,db,shop,buyer,gid,now,ts,selected['id'])
    except Hold:
        return result('续租档期待核对')
    item,cents = listing['item_id'],listing['amount_cents']
    plan = (o['id'],o['ends'],int(end.timestamp()),item,cents)
    if confirm:
        if plan!=tuple(intent[k] for k in ('oid','previous','until_ts','item','cents')):
            return result('续租报价已变化')
        return dict(result('续租待付款',f'请在本店拍 1 件续租商品（商品 ID {item}），金额 {cents/100:g} 元。请在 15 分钟内下单并付款。'),plan=plan,accept=True)
    return dict(result('确认续租机器',f"服务器 #{o['server_id']} 当前到期时间为 {when(panel,o['ends'])}，续租 {cents/100:g} 元至 {end:%Y-%m-%d %H:%M}，确认续租吗？"),plan=plan)


HUMAN = re.compile(r'人工(?:客服)?|找老板|找卖家|找真人|转真人|换真人|真人客服|叫老板')
NO_HANDOFF = re.compile(r'(?:不用|不必|不需要|别|不要|无需|不想|不麻烦|先不)(?:再|给我|帮我|麻烦你?|去|给|转接|转到|转|找|叫|换|接通|联系)*(?:人工(?:客服)?|真人(?:客服)?|老板|卖家)')


def handoff_choice(text):
    plain=re.sub(r'[\s，,。！!？?、·\u200b]+','',text)
    choices=list(re.finditer(f'({NO_HANDOFF.pattern})|{HUMAN.pattern}',plain))
    if choices:
        return choices[-1][1] is None


def requested_human(messages,buyer,since):
    """Inspect the unread buyer burst, never replay a request already handled."""
    for m in sorted(messages,key=lambda m:m['sent_at'],reverse=True):
        if m['sent_at']<=since or m.get('direction')=='outgoing':
            break
        if (m.get('direction')=='incoming' and m.get('sender_id')==buyer
                and m.get('status')=='received' and m.get('message_type')=='text'
                and isinstance(m.get('content'),str)):
            choice=handoff_choice(m['content'])
            if choice is not None:
                return choice
    return False


def handle(panel, db, cfg, yd, emit, path, candidate, since=0):
    shop = cfg['cookie_id']
    stamp, chat, item, buyer, selected, collecting = candidate
    for value in (chat, item, buyer):
        ident(value)
    params = dict(account_id=shop, chat_id=chat)

    purchase = next((b for b in listings(cfg,item) if b.get('sku','').startswith('p:')),None) if cfg.get('purchase_lock') else None
    version = panel.nc_console.state(db)['rev']
    baseline=current(db, shop, chat)
    def claim(status, topic):
        with db:
            db.execute('BEGIN IMMEDIATE')
            old = current(db, shop, chat)
            if old and (old['stamp'] >= stamp or blocked(db, shop, chat)):
                return None
            if status=='sending' and cfg.get('generative') and (old!=baseline or panel.nc_console.state(db)['rev']!=version):
                return None
            if status=='sending' and draft.get('checkout'):
                history = sorted(messages,key=lambda m:m['sent_at'],reverse=True)
                previous = None
                if (len(history)>1 and history[1].get('direction')=='outgoing'
                        and (len(history)==2 or history[1]['sent_at']>history[2]['sent_at'])):
                    previous = history[1].get('id')
                nc_purchase.decide(panel,db,cfg,chat,buyer,purchase,q,previous,old,version,draft)
                topic = draft['topic']
            if status in ('manual','external'):
                nc_purchase.release(db,shop,chat,int(nc_orders.clock(panel).timestamp()))
                db.execute('DELETE FROM nc_intent WHERE shop=? AND chat=?',(shop,chat))
            return record(db, shop, chat, item, buyer, stamp, status, topic)

    if not open_chat(selected):
        claim('external', 'Ydisks 已暂停')
        return
    inbox = yd('GET', '/chat/messages?' + urlencode(dict(params, limit=61 if cfg.get("generative") else 20)))
    session = inbox.get('session') or {}
    require(authorized(session, shop, item, buyer, chat), 'check_session')
    messages = inbox['messages']
    require(messages and all(m['account_id'] == shop and m['chat_id'] == chat and
                             type(m['sent_at']) is int for m in messages), 'check_session')
    latest = max(m['sent_at'] for m in messages)
    top = [m for m in messages if m['sent_at'] == latest]
    if latest != stamp or len(top) != 1 or ('handoff' in session and not open_chat(session)):
        claim('skipped', '消息或接管状态有变化')
        return
    msg = top[0]
    if msg.get('message_type') == 'system':
        claim('skipped', '平台通知')
        return
    if msg.get('direction') != 'incoming' or msg.get('sender_id') != buyer or msg.get('status') != 'received':
        if msg.get('direction') == 'outgoing' and current(db, shop, chat):
            with db:
                db.execute('UPDATE nc_service_chat SET stamp=max(stamp,?) WHERE shop=? AND chat=?',
                           (stamp, shop, chat))
        else:
            claim('skipped', '非买家新消息')
        return
    q = msg.get('content', '').strip()
    if msg.get('message_type') != 'text' or not 0 < len(q) <= 300:
        claim('manual', '非文本或长消息')
        emit('service_manual',item=digest(chat)[:16])
        return
    if re.match(r'^(?:邮箱|确认)\s+[0-9a-f]{8}\b', q, re.I) or '@' in q:
        if ESCALATE.search(q):
            claim('manual', '订单会话请人工核对')
            emit('service_manual',item=digest(chat)[:16])
        else:
            claim('skipped', '邮箱或确认消息')
        return
    if collecting:
        if ESCALATE.search(q):
            claim('manual', '订单会话请人工核对')
            emit('service_manual',item=digest(chat)[:16])
        else:
            claim('skipped', '订单正在确认邮箱')
        return
    if q != selected.get('last_message', '').strip():
        claim('skipped', '摘要与最新文本不一致')
        return
    old = current(db, shop, chat)
    if old and (old['buyer_hash'] != digest(buyer) or old['item'] != item):
        claim('manual', '会话身份或商品已变更')
        emit('service_manual',item=digest(chat)[:16])
        return
    original_question=q
    if cfg.get('generative') and requested_human(messages,buyer,max(since,old['stamp'] if old else 0)):
        # Route through the normal final session check and durable manual state.
        q='转人工'
    elif cfg.get('generative') and handoff_choice(q) is False:
        # Strip only the refusal. Refunds, secrets and other escalation triggers remain.
        q=NO_HANDOFF.sub('',re.sub(r'\s+','',q))
        q=HUMAN.sub('',q).strip('，,。！!？?、')
        q=re.sub(r'^(?:转|找|叫|换)[，,。！!？?、]*了?$', '',q)
        if q in ('','了','啦','谢谢','先','哈'):
            q='继续聊'
    dialog = cfg.get('confirm_renew') and cfg.get('auto_renew')
    pending = dialog and db.execute('''SELECT * FROM nc_intent WHERE shop=? AND buyer=?
        AND chat=? AND expires>?''',(shop,buyer,chat,int(nc_orders.clock(panel).timestamp()))).fetchone()
    plan = meaning = draft = None
    held_followup = (purchase and re.fullmatch(r'(?:怎么拍|怎么买|怎么付款|怎么下单|还在吗|还有效吗|还有货吗|锁定了吗)[？?]*',q)
                     and db.execute(nc_purchase.HELD,(shop,buyer,int(nc_orders.clock(panel).timestamp()))).fetchone())
    if (not pending and old and old['state']=='sent' and old['topic'].startswith('核对日期 ')
          and stamp-old['stamp']<=600000 and DATE_REPLY.fullmatch(q)):
        q=old['topic'].split()[1]+q
    if purchase and cfg.get('multi_buy') and UNITS.search(q) and not pending and not ESCALATE.search(q):
        held_followup = db.execute(nc_purchase.HELD,(shop,buyer,int(nc_orders.clock(panel).timestamp()))).fetchone()
    if not pending and old and old['state']=='sent' and old['topic']=='暂不购买' and YES.fullmatch(q):
        draft = result('暂不购买','好的，需要时可以再问我现货。')
    elif purchase and not pending and (held_followup or nc_purchase.CANCEL.fullmatch(q) or
            (nc_purchase.ACCEPT.fullmatch(q) and old and old['topic'] in
             ('普通账号现货','现货已锁定','重新询价','档期已变化'))):
        draft = dict(result('购买确认','核对现货'),checkout=True)
    elif (not pending and old and old['state']=='sent' and old['topic']=='普通账号现货'
            and not cfg.get('generative') and YES.fullmatch(q) and any(b.get('sku','').startswith('p:') for b in listings(cfg,item))
            and db.execute('''SELECT 1 FROM nc_offer WHERE shop=? AND item=? AND buyer=?
                            AND sku!='' AND updated>=?''',(shop,item,digest(buyer),
                            int(nc_orders.clock(panel).timestamp())-900)).fetchone()):
        # Keep the original q for the final remote session check.
        draft = result('普通账号现货','重新核对档期',engine='guide')
    elif not pending and cfg.get('generative') and re.fullmatch('(?:那|我)?先?不(?:谈|聊|考虑|说)续[租费]了?[。！!]*',q):
        plan=dict(intent='chat',text='好，续租先放一边。',engine='local')
    elif (not pending and cfg.get('generative') and old and old['state']=='sent' and old['topic']=='售前续租政策'
          and 0<=stamp-old['stamp']<=900000 and nc_dialogue.policy_followup(q)):
        plan=dict(intent='renew_policy',text='',engine='local')
    elif (not pending and dialog and cfg.get('generative') and re.search('续租|续费',q)
          and not (old and old['topic']=='续租咨询' and stamp-old['stamp']<=900000)
          and nc_dialogue.policy_question(panel,db,cfg,item,buyer,q)):
        plan=dict(intent='renew_policy',text='',engine='local')
    elif not pending and not (dialog and re.search('续租|续费|续一个月',q)):
        if cfg.get('generative'):
            plan = nc_dialogue.prepare(panel,db,cfg,item,q,buyer,messages,stamp,since,
                    renewal_context=bool(old and old['topic']=='续租咨询' and stamp-old['stamp']<=900000))
        if not plan:
            draft = reply(panel, db, cfg, item, q, buyer, allow_model=cfg.get('service_model', False))
    elif (pending and pending['oid'] and not pending['accepted'] and cfg.get('service_model')
          and not YES.fullmatch(q) and not nc_sales.private(q) and not SECRET.search(q)
          and not ESCALATE.search(q) and re.fullmatch(r'[一-龥，。！？ ]{2,40}',q)):
        # Model may decline or ask again, never authorize a transaction.
        meaning = nc_support.classify(panel,q,dict(decline='拒绝或推迟续租',
            clarify='可能同意续租一个月，需要再次核实',manual='其他需求、疑问或不确定'))
    # Re-read local session metadata after model latency; never undo an external handoff.
    again = [s for s in yd('GET', path)['sessions'] if s['chat_id'] == chat]
    if not (len(again) == 1 and authorized(again[0], shop, item, buyer, chat)
            and open_chat(again[0]) and again[0]['last_message_at'] == stamp
            and again[0]['last_message'].strip() == original_question):
        claim('skipped', '会话已更新或被接管')
        return
    if plan:
        draft = nc_dialogue.render(panel,db,cfg,item,q,buyer,plan)
    elif draft is None:
        draft = renewal_dialog(panel,db,cfg,chat,buyer,q,messages,old,meaning)
        if draft:
            draft = checked(draft)
        else:
            draft = reply(panel, db, cfg, item, q, buyer)
    if not plan and draft['topic'] in ('可售库存', '购买指引', '本人租期', '邮件已提交', '发货进度', '普通账号现货'):
        # The platform read and optional model call may span a sale or a cancellation.
        if draft.get('engine') == 'guide':
            draft = checked(stock(panel,db,cfg,item,q,nc_orders.clock(panel),True,buyer))
        elif draft.get('engine') == 'ai':
            draft = stock(panel, db, cfg, item, q.casefold(), nc_orders.clock(panel), draft.get('buy',draft['topic']=='购买指引'), buyer)
            draft['engine'] = 'ai'
            draft = checked(draft)
        else:
            draft = reply(panel, db, cfg, item, q, buyer)
    if draft['topic']=='使用教程':
        draft=result('使用教程','发货后会提供图文教程。')
    if nc_memory.blocked(re.sub(r'商品 ID [0-9]+','商品',draft['text']),contacts_only=True):
        draft = result('安全复核','发货后会提供图文教程。' if draft['topic']=='使用教程' else '这条信息需要卖家核实，已转人工。',draft['topic']!='使用教程')
    if cfg.get('generative'):
        if '直接拍当前商品' in draft['text']:
            draft['text']='当前仅测试客服，请勿下单。'
        emit('dialogue_' + draft['engine'])
        source={'generated':'AI 生成','facts':'AI 识别，NC 核验','fallback':'本地回退','local':'本地处理'}.get(draft['engine'],'本地')
        reason=(plan or {}).get('diagnostic','本地规则')
        emit('model_trace', label=source+' · '+reason)
    rev = claim('sending', draft['topic'])
    if rev is None:
        return
    status = 'unknown'
    try:
        sent = yd('POST', '/chat/messages', dict(params, item_id=item, peer_user_id=buyer,
                                                  text=draft['text']))['message']
        require(sent['account_id'] == shop and sent['chat_id'] == chat and sent['status'] == 'sent'
                and sent['direction'] == 'outgoing' and type(sent['id']) is int and sent['id'] > 0,
                'service_uncertain')
        status = 'manual' if draft['manual'] else 'sent'
        emit('service_' + status,item=digest(chat)[:16] if status=='manual' else item)
    finally:
        with db:
            db.execute("""UPDATE nc_service_chat SET state=?,revision=revision+1
                       WHERE shop=? AND chat=? AND revision=?""", (status, shop, chat, rev))
            changed = db.execute('SELECT changes()').fetchone()[0]
            if changed and purchase and status=='manual':
                nc_purchase.release(db,shop,chat,int(nc_orders.clock(panel).timestamp()))
            if changed and purchase and status=='sent':
                nc_purchase.remember(db,shop,chat,buyer,item,draft,sent,version,int(nc_orders.clock(panel).timestamp()))
            if changed and draft.get('offer') and status in ('sent','manual'):
                db.execute('INSERT OR REPLACE INTO nc_offer VALUES(?,?,?,?,?,?,?,?)',
                    (shop,item,digest(buyer),*draft['offer'],int(nc_orders.clock(panel).timestamp()),version))
            if changed and status=='sent' and plan and 'recent' in plan:
                nc_memory.remember(panel,db,(shop,digest(buyer),item),stamp,plan,draft,
                                   max(stamp,int(nc_orders.clock(panel).timestamp()*1000)))
            if dialog and not draft.get('keep') and changed:
                db.execute('DELETE FROM nc_intent WHERE shop=? AND buyer=? AND chat=?',(shop,buyer,chat))
                if status=='sent' and draft.get('plan'):
                    ts = int(nc_orders.clock(panel).timestamp())
                    db.execute('INSERT OR REPLACE INTO nc_intent VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                               (shop,buyer,chat,*draft['plan'],version,ts+900,sent['id'],
                                ts if draft.get('accept') else 0))
        if status == 'unknown':
            emit('service_uncertain',item=digest(chat)[:16])


def install(panel):
    nc_memory.install(panel)
    @panel.app.route('/sales/assistant', methods=['GET', 'POST'])
    def sales_assistant():
        preview = question = None
        with closing(panel.get_conn()) as db:
            if request.method == 'POST' and request.form.get('action') != 'preview':
                db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM nc_console WHERE id=1').fetchone()
            cfg = json.loads(row['settings'])
            shop = cfg.get('cookie_id', '')
            items = list(dict.fromkeys(b['item_id'] for key in ('bindings', 'calendars') for b in cfg.get(key, [])))
            item = request.form.get('item', items[0] if items else '')
            if request.method == 'POST':
                action = request.form.get('action')
                if action == 'preview':
                    question = request.form.get('question', '').strip()
                    if not 0 < len(question) <= 300 or (items and item not in items):
                        abort(400)
                    generate = request.form.get('generate') == '1'
                    plan = nc_dialogue.prepare(panel,db,cfg,item,question,None,[],0,0) if generate else None
                    if plan:
                        preview = nc_dialogue.render(panel,db,cfg,item,question,None,plan)
                        preview['diagnostic']=plan.get('diagnostic','')
                    else:
                        preview = reply(panel, db, cfg, item, question,
                                        allow_model=not generate and request.form.get('model') == '1')
                    if generate and nc_memory.blocked(preview['text']):
                        preview=result('安全复核','发货后会提供图文教程。')
                elif action in ('take', 'resume'):
                    state, topic = ('manual', '卖家接管') if action == 'take' else ('ready', '已恢复')
                    ts = int(nc_orders.clock(panel).timestamp()*1000)
                    with db:
                        changed = db.execute("""UPDATE nc_service_chat SET state=?,topic=?,revision=revision+1,
                            stamp=max(stamp,?) WHERE shop=? AND id=? AND revision=? AND state<>'sending'""",
                            (state, topic, ts, shop, request.form.get('id'), request.form.get('revision')))
                        if not changed.rowcount:
                            abort(409)
                        if action=='take':
                            chat = db.execute('SELECT chat FROM nc_service_chat WHERE id=?',(request.form.get('id'),)).fetchone()[0]
                            nc_purchase.release(db,shop,chat,ts//1000)
                        db.execute('''DELETE FROM nc_intent WHERE shop=? AND chat=(
                            SELECT chat FROM nc_service_chat WHERE id=?)''',(shop,request.form.get('id')))
                    flash('已更新本会话的 NC 客服状态。', 'success')
                    return redirect(url_for('sales_assistant'), 303)
                else:
                    abort(400)
            chats = db.execute("""SELECT id,chat,item,stamp,state,topic,revision FROM nc_service_chat WHERE shop=?
                ORDER BY state IN ('manual','unknown','sending') DESC, stamp DESC LIMIT 100""", (shop,)).fetchall()
            return render_template('sales_assistant.html', chats=chats, states=STATE, items=items, selected=item,
                                   enabled=row['active'] and cfg.get('assistant'), preview=preview, question=question,
                                   date=lambda t: when(panel, t/1000))
