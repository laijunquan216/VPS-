"""Dedicated renewal listings. Only extend an unambiguous, already delivered lease."""
from contextlib import closing
from datetime import datetime
from decimal import Decimal
import json, hashlib, uuid
from urllib.parse import urlencode
from flask import redirect
import re

from flask import render_template, request

import nc_ops
import nc_orders
import nc_ydisks
from ydisks_bridge import Hold, ident, require, spec, timestamp


def configure(form, settings, choices):
    settings['confirm_renew'] = form.get('confirm_renew')=='1'
    require(not settings['confirm_renew'] or (settings.get('assistant') and form.get('auto_renew')=='1'),
            '请同时启用客服和自动续租。')
    config = {}
    used = {b['item_id'] for b in settings['bindings'] + settings['calendars']}
    columns = [form.getlist(k) for k in ('renew_group', 'renew_item', 'renew_price')]
    require(len({len(c) for c in columns}) == 1, '续租商品配置不完整。')
    for values in zip(*columns):
        gid, item, price = (v.strip() for v in values)
        if not item and not price:
            continue
        require('g:' + gid in choices and gid not in config and ident(item) not in used,
                '每组只能绑定一个独立的续租商品，不能与新购或其他机型共用。')
        require(re.fullmatch(r'[0-9]{1,7}(?:\.[0-9]{1,2})?', price) and Decimal(price) > 0,
                '请填写大于零的续租单价，最多两位小数。')
        used.add(item)
        config[gid] = dict(item_id=item, amount_cents=int(Decimal(price)*100))
    settings.update(renewals=config, auto_renew=form.get('auto_renew') == '1',
                    expiry_alert=form.get('expiry_alert') == '1')
    require(not settings['auto_renew'] or config, '请先配置续租专用商品。')


def fingerprint(s):
    return hashlib.sha256(json.dumps([s[k] for k in ('id','name','ip','server_group_id',
        'renter_name','renter_email','reset_day','reset_hour','reset_minute')]).encode()).hexdigest()


def tenants(panel, db, shop, now):
    ts = int(now.timestamp())
    for s in db.execute('SELECT * FROM servers WHERE is_rented=1 ORDER BY sort_order,id'):
        owner = db.execute("""SELECT o.id,o.shop,c.buyer,l.id legacy FROM nc_orders o
            JOIN nc_customers c ON c.id=o.customer_id LEFT JOIN nc_legacy l ON l.id=o.id
            WHERE o.server_id=? AND o.state='confirmed' AND o.starts<=? AND o.ends>?""",
            (s['id'],ts,ts)).fetchone()
        end = panel.build_effective_reset_datetime(s,now)
        check = hashlib.sha256(f"{shop}/{fingerprint(s)}/{end}/{owner and owner['id']}".encode()).hexdigest()
        yield dict(s,owner=owner,end=end,check=check)


def bind(panel,db,shop,now,form):
    ts = int(now.timestamp())
    s = next((s for s in tenants(panel,db,shop,now) if str(s['id'])==form.get('sid')),None)
    require(s and s['check']==form.get('check') and shop,'stale')
    owner = s['owner']
    if form.get('remove'):
        require(owner and owner['legacy'] and owner['shop']==shop,'owner')
        require(not db.execute('SELECT 1 FROM nc_renewals WHERE order_id=? AND previous>?',(owner['id'],ts)).fetchone(),'paid')
        db.execute("UPDATE nc_orders SET state='closed',closed_at=? WHERE id=?",(ts,owner['id']))
        db.execute('DELETE FROM nc_intent WHERE oid=?',(owner['id'],))
        return
    buyer = ident(form.get('buyer','').strip())
    end = int(s['end'].timestamp())
    require(not owner and form.get('verified')=='1' and buyer!=shop and s['renter_name'].strip()
            and end>ts and not nc_orders.blocked(nc_orders.locks(db,now),s['id'],ts,end),'busy')
    group = db.execute('SELECT name FROM server_groups WHERE id=?',(s['server_group_id'],)).fetchone()
    require(group,'group')
    db.execute("INSERT OR IGNORE INTO nc_customers(channel,shop,buyer,created) VALUES('闲鱼',?,?,?)",(shop,buyer,ts))
    cid = db.execute("SELECT id FROM nc_customers WHERE channel='闲鱼' AND shop=? AND buyer=?",(shop,buyer)).fetchone()[0]
    number = 'legacy-'+uuid.uuid4().hex
    oid = db.execute("""INSERT INTO nc_orders(channel,shop,number,customer_id,label,server_id,machine,gid,
        model,kind,slot,starts,ends,created,expires,state,confirmed_at)
        VALUES('闲鱼',?,?,?,?,?,?,?,?,'stock',?,?,?,?,?,'confirmed',?)""",
        (shop,number,cid,s['renter_name'],s['id'],s['name'],s['server_group_id'],group[0],
         number,ts,end,ts,min(ts+900,end),ts)).lastrowid
    db.execute('INSERT INTO nc_legacy VALUES(?,?)',(oid,fingerprint(s)))


def leases(db,shop,buyer,ts):
    return db.execute("""SELECT o.*,l.fingerprint,y.payment,d.status delivery,d.sent FROM nc_orders o
        JOIN nc_customers c ON c.id=o.customer_id LEFT JOIN nc_legacy l ON l.id=o.id
        LEFT JOIN nc_bundle b ON b.id=o.id LEFT JOIN nc_yd_orders y ON y.order_id=coalesce(b.parent,o.id) LEFT JOIN nc_delivery d ON d.order_id=o.id
        WHERE o.channel='闲鱼' AND o.shop=? AND c.buyer=? AND o.state='confirmed'
        AND o.starts<=? AND o.ends>? ORDER BY o.id""",(shop,buyer,ts,ts)).fetchall()


def candidate(panel, db, shop, buyer, gid, now, created, oid=None):
    ts = int(now.timestamp())
    rows = [o for o in leases(db,shop,buyer,ts) if o['gid']==gid and (oid is None or oid==o['id'])]
    require(len(rows)==1,'renew_match')
    o = rows[0]
    require(max(o['starts'],o['confirmed_at'])<=created,'renew_match')
    if o['fingerprint']:
        require(oid and not o['payment'] and not o['delivery'],'renew_match')
    else:
        require(o['payment']=='paid' and o['delivery']=='sent' and o['sent'] and o['sent']<=created,'renew_match')
    require(not db.execute("""SELECT 1 FROM nc_renewals r WHERE r.order_id=? AND
        (r.previous>? OR EXISTS(SELECT 1 FROM nc_incidents i WHERE i.shop=r.shop
          AND i.ref=r.number AND i.code='renew_review' AND i.ack IS NULL))""",
        (o['id'], created)).fetchone(), 'renew_conflict')
    sid, prev = o['server_id'], o['ends']
    s = db.execute('SELECT * FROM servers WHERE id=?', (sid,)).fetchone()
    if o['fingerprint']:
        require(s and fingerprint(s)==o['fingerprint'],'renew_conflict')
    else:
        receipt = db.execute('SELECT address FROM nc_delivery WHERE order_id=?', (o['id'],)).fetchone()
        try:
            recipient = panel.decrypt_credential(receipt['address'])
        except Exception:
            raise Hold('renew_conflict') from None
        require(s and recipient and s['renter_email']==recipient,'renew_conflict')
    require(s and s['is_rented'] and s['renter_name']==o['label'] and s['name']==o['machine']
            and s['server_group_id']==gid and s['next_rent_status']=='unknown' and not s['is_renewed']
            and prev - ts > 600 and panel.build_server_reset_datetime(s, now).timestamp()==prev
            and panel.build_effective_reset_datetime(s, now).timestamp()==prev, 'renew_conflict')
    end = panel.build_server_reset_datetime(s, datetime.fromtimestamp(prev, panel.TIMEZONE))
    # Reuse the same stock query as new sales (queue, pending mail, reservations, duplicate IP, locks).
    key = f'{sid}/{gid}/future/{prev}/{int(end.timestamp())}'
    require(key in nc_orders.options(panel, db, now, renewal_sid=sid), 'renew_conflict')
    return o, end


def valid(o, cents):
    return (o['status']=='pending_ship' and not o.get('system_shipped') and not o.get('is_bargain')
            and o.get('quantity')=='1' and spec(o)==('', '') and not o.get('spec_name_2')
            and not o.get('spec_value_2') and isinstance(o.get('amount'), str)
            and re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,2})?', o['amount']) and Decimal(o['amount'])*100==cents)


def apply(panel, db, bridge, rev, gid, cents, first, last):
    shop, num, item = bridge.shop, first['order_id'], first['item_id']
    with db:
        db.execute('BEGIN IMMEDIATE')
        panel.nc_console.active(db, rev)
        now = nc_orders.clock(panel)
        ts = int(now.timestamp())
        seen = db.execute('SELECT reason FROM nc_renewals WHERE shop=? AND number=?', (shop, num)).fetchone()
        if seen:
            return seen['reason'] or 'check_platform_shipment'
        require(not db.execute("""SELECT 1 FROM nc_orders WHERE channel='闲鱼' AND shop=? AND number=?""",
                               (shop, num)).fetchone(), 'renew_detail')
        try:
            require(valid(first, cents) and valid(last, cents) and all(first[k]==last[k] for k in
                    ('item_id','buyer_id','created_at','amount')), 'renew_detail')
            created = timestamp(first['created_at'])
            require(max(bridge.since, ts-1800) <= created <= ts+60, 'renew_detail')
            buyer = first['buyer_id']
            strict = json.loads(panel.nc_console.state(db)['settings']).get('confirm_renew')
            intent = None
            if strict:
                intent = db.execute('SELECT * FROM nc_intent WHERE shop=? AND buyer=?',(shop,buyer)).fetchone()
                require(intent and intent['rev']==rev and intent['item']==item and intent['cents']==cents
                        and 0<intent['accepted']<=created<=ts and ts<intent['expires'],'renew_match')
            o, end = candidate(panel,db,shop,buyer,gid,now,created,intent['oid'] if intent else None)
            if intent:
                require(o['ends']==intent['previous'] and int(end.timestamp())==intent['until_ts'],'renew_conflict')
        except (Hold, ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
            # A rejected payment must never attach itself to a later tenant or a newly freed slot.
            reason = str(exc) if str(exc) in ('renew_match','renew_conflict') else 'renew_detail'
            db.execute("""INSERT INTO nc_renewals(shop,number,item,cents,created,reason)
                          VALUES(?,?,?,?,?,?)""", (shop,num,item,cents,ts,reason))
            return reason
        db.execute('DELETE FROM nc_intent WHERE shop=? AND buyer=?',(shop,buyer))
        nc_orders.expire(db, ts)
        ends = int(end.timestamp())
        db.execute("""INSERT INTO nc_renewals(shop,number,item,cents,created,order_id,previous,ends,reason)
                      VALUES(?,?,?,?,?,?,?,?,'')""", (shop,num,item,cents,ts,o['id'],o['ends'],ends))
        db.execute('UPDATE nc_orders SET ends=? WHERE id=?', (ends, o['id']))
        db.execute("""UPDATE servers SET renew_until_date=?,is_renewed=1,next_rent_status='confirmed',
                      renew_notice_sent_keys='' WHERE id=?""", (end.date().isoformat(),o['server_id']))
        db.execute("DELETE FROM nc_incidents WHERE kind='NC 订单' AND code='due_soon' AND shop=? AND ref=?",
                   (shop, str(o['id'])))
        return 'renewed'


def poll(panel, db, bridge, cfg, rev):
    targets = {v['item_id']: (int(k), v['amount_cents']) for k,v in cfg['renewals'].items()}
    errors = 0
    # Rotate through active receipts, including orders no longer in pending_ship.
    receipts = db.execute("""SELECT r.*,c.buyer FROM nc_renewals r JOIN nc_orders o ON o.id=r.order_id
        JOIN nc_customers c ON c.id=o.customer_id WHERE r.shop=? AND o.state='confirmed' AND o.ends>?
        ORDER BY r.id""", (bridge.shop, int(bridge.clock()))).fetchall()
    if receipts:
        r = receipts[(int(bridge.clock())//60) % len(receipts)]
        try:
            detail = bridge.detail(ident(r['number']))
            require(detail['buyer_id']==r['buyer'] and detail['item_id']==r['item']
                    and detail['status'] in ('shipped','completed','pending_ship'), 'renew_review')
            if detail['status']=='pending_ship':
                bridge.emit('check_platform_shipment', order=r['number'])
        except Hold:
            # Persist first so another payment in this very poll cannot extend the disputed lease.
            with db:
                nc_ops.issue(db, int(bridge.clock()), bridge.shop, r['number'], '平台订单', 'renew_review')
            bridge.emit('attention', order=r['number'], reason='renew_review')
            errors += 1
    for num in dict.fromkeys(bridge.discover(targets)):
        try:
            seen = db.execute('SELECT reason FROM nc_renewals WHERE shop=? AND number=?', (bridge.shop,num)).fetchone()
            if seen:
                if seen['reason']:
                    bridge.emit('attention', order=num, reason=seen['reason'])
                continue
            first = bridge.detail(num)
            require(first['item_id'] in targets, 'renew_detail')
            gid, cents = targets[first['item_id']]
            outcome = apply(panel, db, bridge, rev, gid, cents, first, bridge.detail(num))
            if outcome=='renewed':
                bridge.emit('renewed', order=num)
                bridge.emit('check_platform_shipment', order=num)
            elif outcome!='check_platform_shipment':
                raise Hold(outcome)
        except Hold as exc:
            if str(exc)=='paused':
                raise
            errors += 1
            bridge.emit('attention', order=num, reason=str(exc))
    return errors


def install(panel):
    @panel.app.route('/sales/tenants',methods=['GET','POST'])
    def sales_tenants():
        buyers, note = {}, ''
        with closing(panel.get_conn()) as db:
            with db:
                if request.method=='POST' and not request.form.get('lookup'):
                    db.execute('BEGIN IMMEDIATE')
                row = panel.nc_console.state(db)
                cfg = json.loads(row['settings'])
                shop = cfg.get('cookie_id','')
                now = nc_orders.clock(panel)
                if request.method=='POST' and not request.form.get('lookup'):
                    try:
                        require(not row['active'],'active')
                        bind(panel,db,shop,now,request.form)
                    except Hold:
                        db.rollback()
                        return '请暂停联动，核对分组、租户、买家 ID 和档期后刷新重试。',409
                    return redirect('/sales/tenants',303)
            if request.method=='POST':
                try:
                    api = panel.nc_console.Client(cfg['origin'],panel.decrypt_credential(row['secret']),'/api/v1')
                    for s in api('GET','/chat/sessions?'+urlencode(dict(account_id=shop,limit=100)))['sessions']:
                        if (s.get('account_id')==shop and s.get('account_role')=='seller'
                                and s.get('buyer_user_id')==s.get('peer_user_id') and s.get('buyer_user_id')):
                            buyers[ident(s['buyer_user_id'])]=s.get('peer_name','')
                    note = f'已读取 {len(buyers)} 位买家'
                except (Hold,KeyError,ValueError,TypeError,OSError,AttributeError):
                    note = '读取失败，请检查店铺连接和 chat:read 权限。'
            return render_template('sales_tenants.html',machines=list(tenants(panel,db,shop,now)),
                                   shop=shop,active=row['active'],buyers=buyers,note=note)

    @panel.app.get('/sales/renewals')
    def sales_renewals():
        with closing(panel.get_conn()) as db:
            db.execute('BEGIN')
            now = nc_orders.clock(panel)
            ts = int(now.timestamp())
            console = panel.nc_console.state(db)
            cfg = json.loads(console['settings'])
            shop = cfg.get('cookie_id','')
            active = bool(console['active'] and cfg.get('auto_renew'))
            notice = db.execute('SELECT renew_notice_days FROM global_config WHERE id=1').fetchone()
            page = max(1, min(100000, request.args.get('page', 1, type=int)))
            number = request.args.get('number','')[:80]
            history = db.execute('''SELECT * FROM nc_renewals WHERE ?='' OR number=?
                                    ORDER BY id DESC LIMIT 31 OFFSET ?''',
                                 (number,number,30*(page-1))).fetchall()
            rows = []
            for o in db.execute("""SELECT o.id,o.model,o.channel,o.shop,o.gid,o.ends,c.buyer
                        FROM nc_orders o JOIN nc_customers c ON c.id=o.customer_id
                        WHERE o.state IN ('confirmed','ended') AND o.starts<=? AND o.ends>?
                        ORDER BY o.ends<=?,o.ends""", (ts,ts-7*86400,ts)):
                end = None
                if o['ends'] <= ts:
                    status = '已到期'
                elif o['channel']!='闲鱼' or o['shop']!=shop or str(o['gid']) not in cfg.get('renewals',{}):
                    status = '人工续租'
                else:
                    try:
                        _, end = candidate(panel,db,shop,o['buyer'],o['gid'],now,ts,
                                           o['id'] if cfg.get('confirm_renew') else None)
                        status = '可自动续租' if active else '自动续租已停'
                    except Hold as exc:
                        status = '核对买家与交付' if str(exc)=='renew_match' else '核对档期与状态'
                rows.append(dict(id=o['id'], shop=o['shop'], model=o['model'], ends=o['ends'],
                                 left=o['ends']-ts, status=status, next_end=end))
            return render_template('sales_renewals.html', rows=rows, running=active, shop=shop,
                alerts=cfg.get('expiry_alert'), notice=notice[0] if notice else '',
                number=number, history=history[:30], more=len(history)>30, page=page, describe=panel.nc_console.describe,
                date=lambda t: datetime.fromtimestamp(t, panel.TIMEZONE).strftime('%Y-%m-%d %H:%M'))
