"""Opt-in stock checkout. Only the local order ledger owns inventory."""
from datetime import datetime
import json
import re
import secrets

import nc_orders
from ydisks_bridge import digest, pool_matches, require, timestamp


ACCEPT = re.compile(r'(?:好(?:的|啊)?|嗯嗯?|是的?|对的?|行|没问题|ok|可以|确认(?:购买)?|我要了|就这台|就它了|给我留一台|来一台)[。！!]*', re.I)
CANCEL = re.compile(r'(?:嗯[，, ]*)?(?:算了|取消(?:锁定|预留)?|先不买了?|不买了?|不租了?|不要了|不用了|不需要了|放弃)[。！!]*')


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nc_purchase_prompt(
        shop TEXT, chat TEXT, buyer TEXT, item TEXT, sku TEXT, cents INTEGER,
        rev INTEGER, prompt INTEGER, expires INTEGER, PRIMARY KEY(shop,chat))""")
    db.execute("""CREATE TABLE IF NOT EXISTS nc_purchase_hold(
        oid INTEGER PRIMARY KEY, shop TEXT, chat TEXT, item TEXT, rev INTEGER, prompt INTEGER,
        delivered INTEGER DEFAULT 0)""")
    db.execute('CREATE INDEX IF NOT EXISTS nc_purchase_shop ON nc_purchase_hold(shop,item)')


def release(db, shop, chat, ts):
    db.execute('DELETE FROM nc_purchase_prompt WHERE shop=? AND chat=?',(shop,chat))
    db.execute("""UPDATE nc_orders SET state='cancelled',closed_at=? WHERE state='held'
        AND number LIKE 'NC-HOLD-%' AND id IN (
        SELECT oid FROM nc_purchase_hold WHERE shop=? AND chat=?)""",(ts,shop,chat))


def remember(db, shop, chat, buyer, item, draft, sent, rev, ts):
    db.execute('DELETE FROM nc_purchase_prompt WHERE shop=? AND chat=?',(shop,chat))
    if draft.get('hold_id'):
        db.execute("""UPDATE nc_purchase_hold SET delivered=1 WHERE oid=?
            OR oid IN (SELECT id FROM nc_bundle WHERE parent=?)""",(draft['hold_id'],)*2)
    elif draft.get('offer') and draft['offer'][0] and not draft['manual']:
        sku,cents,_ = draft['offer']
        if draft.get('plan_skus'):
            sku=json.dumps(draft['plan_skus'])
        db.execute('INSERT INTO nc_purchase_prompt VALUES(?,?,?,?,?,?,?,?,?)',
                   (shop,chat,digest(buyer),item,sku,cents,rev,sent['id'],ts+nc_orders.TTL))


def notice(panel, db, row, split=False):
    expiry = datetime.fromtimestamp(row['expires'],panel.TIMEZONE)
    group = nc_orders.members(db,row)
    if len(group)>1:
        dates = {}
        for r in group:
            end = datetime.fromtimestamp(r['ends'],panel.TIMEZONE)
            dates[end] = dates.get(end,0)+1
        parts = '，'.join(f'{n} 台至 {end:%m月%d日 %H:%M}' for end,n in dates.items())
        if split:
            return (f"已为您锁定 {len(group)} 台，{parts}。请在北京时间 {expiry:%m月%d日 %H:%M:%S} 前"
                    f"分 {len(group)} 单拍同一商品，每单 1 件，共 {row['cents']/100:.2f} 元。"
                    "已付款的单数请计入，收齐后统一邮件交付。若无法继续下单，请联系卖家。")
        return (f"已为您锁定 {len(group)} 台，{parts}。请在北京时间 {expiry:%m月%d日 %H:%M:%S} 前"
                f"一次拍当前商品 {len(group)} 件，合计 {row['cents']/100:.2f} 元。请勿拆单，付款后确认邮箱，统一发一封邮件。")
    end = datetime.fromtimestamp(row['ends'],panel.TIMEZONE)
    return (f"已为您锁定 1 台，租期至 {end:%m月%d日 %H:%M}。请在北京时间 {expiry:%m月%d日 %H:%M:%S} "
            f"前拍当前商品 1 件并付款 {row['cents']/100:.2f} 元，付款后按提示确认邮箱。")


HELD = """SELECT o.*,h.chat,h.item,h.rev,h.delivered FROM nc_purchase_hold h
          JOIN nc_orders o ON o.id=h.oid AND h.shop=o.shop
          JOIN nc_customers c ON c.id=o.customer_id
          WHERE o.shop=? AND o.channel='闲鱼' AND c.buyer=? AND o.state='held'
          AND o.number LIKE 'NC-HOLD-%' AND o.expires>? ORDER BY o.id"""


def decide(panel, db, cfg, chat, buyer, binding, q, previous, old, rev, draft):
    """Called within the same IMMEDIATE transaction as the message claim."""
    shop,item = cfg['cookie_id'],binding['item_id']
    panel.nc_console.active(db,rev)
    now = nc_orders.clock(panel)
    ts = int(now.timestamp())
    held = db.execute(HELD,(shop,buyer,ts)).fetchone()
    if CANCEL.fullmatch(q) and held and held['chat']!=chat:
        draft.update(topic='核对预留',text='请在原预留会话取消，其他会话的预留没有变动。')
        return
    if CANCEL.fullmatch(q):
        release(db,shop,chat,ts)
        draft.update(topic='取消预留',text='本会话已停止预留。已付款订单请联系卖家核对。')
        return
    if held:
        if held['chat']==chat and held['item']==item and held['rev']==rev and held['delivered']:
            draft.update(topic='现货已锁定',text=notice(panel,db,held,cfg.get('split_buy')))
        else:
            draft.update(topic='核对预留',text='已有预留，请回原会话核对，不要重复下单。',manual=True)
        return
    prompt = db.execute('SELECT * FROM nc_purchase_prompt WHERE shop=? AND chat=?',(shop,chat)).fetchone()
    if not (ACCEPT.fullmatch(q) and prompt and prompt['buyer']==digest(buyer) and prompt['item']==item and
            prompt['rev']==rev and old and old['state']=='sent' and previous==prompt['prompt']
            and prompt['expires']>ts and prompt['cents']==binding['amount_cents']
            and (prompt['sku'].startswith('[') or pool_matches(binding['sku'],prompt['sku']))):
        draft.update(topic='重新询价',text='请回复「有货吗」重新确认当前价格和到期时间，暂时别拍。')
        return
    plan=[prompt['sku']]
    if prompt['sku'].startswith('['):
        plan=json.loads(prompt['sku'])
        require(cfg.get('multi_buy') and 2<=len(plan)<=10 and all(pool_matches(binding['sku'],sku) for sku in plan),'purchase_review')
        if q.rstrip('。！!') in ('就这台','给我留一台','来一台'):
            draft.update(topic='重新询价',text='数量有变化，请回复「有货吗」重新查询单台现货。')
            return
    nc_orders.expire(db,ts)
    available = {}
    for key,opt in nc_orders.options(panel,db,now).items():
        if opt['ends']>ts+nc_orders.TTL:
            available.setdefault(key.split('/',1)[1],[]).append(key)
    slots=[]
    for sku in plan:
        if not available.get(sku):
            draft.update(topic='档期已变化',text='刚才那档已无法预留，请先别拍。回复「有货吗」可查最新现货。')
            return
        slots.append(available[sku].pop())
    order=None
    for slot in slots:
        number = 'NC-HOLD-'+secrets.token_hex(12)
        total = len(plan)*prompt['cents']
        nc_orders.create(panel,db,now,dict(channel='闲鱼',shop=shop,buyer=buyer,number=number,
                         slot=slot,amount='' if order else f"{total//100}.{total%100:02d}"))
        part = db.execute("SELECT * FROM nc_orders WHERE shop=? AND channel='闲鱼' AND number=?",
                           (shop,number)).fetchone()
        order=order or part
        if len(plan)>1:
            db.execute('INSERT INTO nc_bundle VALUES(?,?,?,?,?)',
                       (part['id'],order['id'],len(plan),prompt['cents'],item))
        db.execute('INSERT INTO nc_purchase_hold(oid,shop,chat,item,rev,prompt) VALUES(?,?,?,?,?,?)',
                   (part['id'],shop,chat,item,rev,prompt['prompt']))
    db.execute('DELETE FROM nc_purchase_prompt WHERE shop=? AND chat=?',(shop,chat))
    draft.update(topic='现货已锁定',text=notice(panel,db,order,cfg.get('split_buy')),hold_id=order['id'])


def split_target(panel,db,shop,rev,detail):
    ts=int(nc_orders.clock(panel).timestamp())
    row=db.execute(HELD,(shop,detail['buyer_id'],ts)).fetchone()
    if not row or row['item']!=detail['item_id'] or row['rev']!=rev:
        return
    group=nc_orders.members(db,row)
    if len(group)>1:
        require(row['delivered'] and row['created']<=timestamp(detail['created_at'])<row['expires'],
                'purchase_review')
        return row['number'],len(group),row['expires']


def split_numbers(db,order):
    group=nc_orders.members(db,order)
    if len(group)>1 and not group[1]['number'].startswith(('NC-PART-','NC-HOLD-')):
        return [r['number'] for r in group]
    return []


def attach(panel, db, shop, rev, order, binding):
    """Atomically convert the exact hold; a crash before bridge job insertion is replayable."""
    num,buyer,item = order['order_id'],order['buyer_id'],order['item_id']
    created = timestamp(order['created_at'])
    with db:
        db.execute('BEGIN IMMEDIATE')
        panel.nc_console.active(db,rev)
        ts = int(nc_orders.clock(panel).timestamp())
        existing = db.execute("""SELECT o.*,h.item,h.rev,c.buyer FROM nc_orders o
            JOIN nc_customers c ON c.id=o.customer_id LEFT JOIN nc_purchase_hold h ON h.oid=o.id
            WHERE o.channel='闲鱼' AND o.shop=? AND o.number=?""",(shop,num)).fetchone()
        row = existing or db.execute(HELD,(shop,buyer,ts)).fetchone()
        require(row and row['item']==item and row['rev']==rev and row['cents']==binding['amount_cents']
                and row['created']<=created<row['expires'] and created<=ts+60,'purchase_review')
        sku = row['slot'].split('/',1)[1]
        require(pool_matches(binding['sku'],sku),'purchase_review')
        group=nc_orders.members(db,row)
        require(str(len(group))==order['quantity'] and all(pool_matches(binding['sku'],r['slot'].split('/',1)[1])
                for r in group),'purchase_review')
        numbers=order.get('_split',[])
        if existing:
            require(numbers==split_numbers(db,row),'purchase_review')
            require(row['buyer']==buyer and db.execute('SELECT 1 FROM nc_yd_orders WHERE order_id=?',
                    (row['id'],)).fetchone(),'purchase_review')
            return sku
        require(row['delivered'] and not db.execute('SELECT 1 FROM nc_renewals WHERE shop=? AND number=?',
                (shop,num)).fetchone(),'purchase_review')
        require(not num.upper().startswith(('NC-HOLD-','NC-PART-')),'purchase_review')
        if numbers:
            require(len(set(numbers))==len(numbers)==len(group) and row['number']==order['_hold']
                    and numbers[0]==num,'purchase_review')
            for part in numbers:
                require(not part.upper().startswith(('NC-HOLD-','NC-PART-')) and not db.execute("""
                    SELECT 1 FROM nc_renewals WHERE shop=? AND number=? UNION ALL
                    SELECT 1 FROM nc_orders WHERE channel='闲鱼' AND shop=? AND number=?""",
                    (shop,part,shop,part)).fetchone(),'purchase_review')
        for index,r in enumerate(group):
            require(r['state']=='held' and r['number'].startswith('NC-HOLD-'),'purchase_review')
            number=num if r['id']==row['id'] else 'NC-PART-'+str(row['id'])+'-'+str(r['id'])
            if numbers:
                number=numbers[index]
            db.execute('UPDATE nc_orders SET number=? WHERE id=?',(number,r['id']))
        db.execute('INSERT INTO nc_yd_orders(order_id,updated) VALUES(?,?)',(row['id'],ts))
        return sku


def reserved(db,shop,rev,ts,ledger=None):
    # Keep units payable on the single public listing. NC still excludes them from free stock.
    counts={}
    for item,hold in db.execute("""SELECT h.item,o.number FROM nc_purchase_hold h JOIN nc_orders o ON o.id=h.oid
        WHERE h.shop=? AND h.rev=? AND o.state='held' AND o.expires>? AND h.delivered=1
        AND o.number LIKE 'NC-HOLD-%'""",(shop,rev,ts)):
        counts[item]=counts.get(item,0)+1
        if ledger is not None:
            counts[item]-=ledger.execute('SELECT count(*) FROM pieces WHERE hold=?',(hold,)).fetchone()[0]
    return {item:max(0,n) for item,n in counts.items()}
