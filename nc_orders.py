"""Admin order ledger. Main DB transactions serialize stock checks with rental writes."""
from collections import Counter
from contextlib import closing
from decimal import Decimal
from datetime import datetime, timedelta
import re
import sqlite3

import nc_delivery as delivery

from flask import flash, redirect, render_template, request, url_for

STATES = dict(held='待确认', confirmed='已确认', cancelled='已取消', expired='超时释放', closed='已结束', ended='租期已到')
CHANNELS = ('闲鱼', '微信', '其他')
TTL = 15 * 60


class Conflict(ValueError):
    pass


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nc_customers(
        id INTEGER PRIMARY KEY AUTOINCREMENT, channel TEXT NOT NULL, shop TEXT NOT NULL,
        buyer TEXT NOT NULL, created INTEGER NOT NULL,
        UNIQUE(channel,shop,buyer), UNIQUE(id,channel,shop))""")
    db.execute("""CREATE TABLE IF NOT EXISTS nc_orders(
        id INTEGER PRIMARY KEY AUTOINCREMENT, channel TEXT NOT NULL, shop TEXT NOT NULL,
        number TEXT NOT NULL, cents INTEGER CHECK(cents>=0), customer_id INTEGER NOT NULL, label TEXT NOT NULL,
        server_id INTEGER NOT NULL, machine TEXT NOT NULL, gid INTEGER NOT NULL, model TEXT NOT NULL,
        kind TEXT NOT NULL CHECK(kind IN ('stock','future')), slot TEXT NOT NULL,
        starts INTEGER NOT NULL, ends INTEGER NOT NULL CHECK(ends>starts),
        created INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires>created AND expires<=ends),
        state TEXT NOT NULL CHECK(state IN ('held','confirmed','cancelled','expired','closed','ended')),
        confirmed_at INTEGER, closed_at INTEGER,
        UNIQUE(channel,shop,number),
        FOREIGN KEY(customer_id,channel,shop) REFERENCES nc_customers(id,channel,shop))""")
    db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS nc_active_slot ON nc_orders(server_id,ends)
                  WHERE state IN ('held','confirmed')""")
    db.execute("""CREATE TABLE IF NOT EXISTS nc_bundle(
        id INTEGER PRIMARY KEY REFERENCES nc_orders(id), parent INTEGER NOT NULL REFERENCES nc_orders(id),
        units INTEGER NOT NULL CHECK(units BETWEEN 2 AND 10), unit_price INTEGER NOT NULL CHECK(unit_price>0),
        item TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS nc_bundle_parent ON nc_bundle(parent)")
    db.execute("""CREATE TABLE IF NOT EXISTS nc_renewals(
        id INTEGER PRIMARY KEY AUTOINCREMENT, shop TEXT NOT NULL, number TEXT NOT NULL,
        item TEXT NOT NULL, cents INTEGER NOT NULL CHECK(cents>0), created INTEGER NOT NULL,
        order_id INTEGER REFERENCES nc_orders(id), previous INTEGER, ends INTEGER, reason TEXT NOT NULL,
        UNIQUE(shop,number), UNIQUE(order_id,previous),
        CHECK((order_id IS NULL AND previous IS NULL AND ends IS NULL AND reason!='')
           OR (order_id IS NOT NULL AND previous IS NOT NULL AND ends IS NOT NULL AND ends>previous AND reason='')))""")
    db.execute("""CREATE TABLE IF NOT EXISTS nc_legacy(
        id INTEGER PRIMARY KEY REFERENCES nc_orders(id), fingerprint TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS nc_intent(
        shop TEXT, buyer TEXT, chat TEXT, oid INTEGER, previous INTEGER, until_ts INTEGER,
        item TEXT, cents INTEGER, rev INTEGER, expires INTEGER, prompt INTEGER, accepted INTEGER,
        PRIMARY KEY(shop,buyer))""")
    db.execute("CREATE INDEX IF NOT EXISTS nc_history ON nc_orders(customer_id,id)")


def members(db, order):
    """Return the complete group in allocation order. Never accept a child as a payment."""
    group = db.execute('SELECT * FROM nc_bundle WHERE id=?',(order['id'],)).fetchone()
    if not group:
        return [order]
    rows = db.execute("""SELECT o.* FROM nc_orders o JOIN nc_bundle b ON b.id=o.id
        WHERE b.parent=? AND b.units=? AND b.unit_price=? AND b.item=? ORDER BY o.id""",
        (order['id'],group['units'],group['unit_price'],group['item'])).fetchall()
    if (len(rows)!=group['units'] or rows[0]['id']!=order['id']
            or order['cents']!=group['units']*group['unit_price']
            or len({r['server_id'] for r in rows})!=len(rows)
            or any(r['kind']!='stock' or r['channel']!='闲鱼' or
                   any(r[k]!=order[k] for k in ('shop','customer_id','gid','created','expires','label'))
                   for r in rows)):
        raise Conflict('多台订单不完整，请核对主单。')
    return rows


def clock(panel):
    return datetime.now(panel.TIMEZONE)


def locks(db, now):
    ts = int(now.timestamp())
    result = {}
    for r in db.execute("""SELECT server_id,starts,ends,state,kind,label FROM nc_orders
                           WHERE ends>? AND (state='confirmed' OR (state='held' AND expires>?))""", (ts, ts)):
        result.setdefault(r['server_id'], []).append(r)
    return result


def blocked(active, sid, start, end):
    return any(r['starts'] < end and start < r['ends'] for r in active.get(sid, ()))


def period(panel, row, now):
    reset = panel.build_effective_reset_datetime(row, now)
    if row['is_rented']:
        return reset, panel.build_server_reset_datetime(row, reset + timedelta(minutes=1))
    return None, reset


def rows(db, *, admin=False):
    # The read-only sales endpoints never select machine names or tenant contacts.
    extra = """s.name, s.auto_reset,
               (trim(s.renter_name)<>'' OR trim(s.renter_email)<>'') AS contact,
               lower(trim(s.ip)) AS address,""" if admin else ''
    return db.execute(f"""
            SELECT s.id,{extra} coalesce(g.id,0) AS gid, coalesce(nullif(trim(g.name),''),'未分组') AS model,
                   s.reset_day,s.reset_hour,s.reset_minute,s.is_rented,s.is_renewed,s.renew_until_date,
                   (s.next_rent_status IN ('reserved','confirmed') OR trim(s.reserved_renter_name)<>'' OR trim(s.reserved_renter_email)<>''
                    OR (s.pending_delivery_at<>'' AND s.pending_delivery_done=0)
                    OR EXISTS (SELECT 1 FROM task_queue q WHERE q.server_id=s.id
                               AND q.status IN ('queued','running','retrying'))
                    OR EXISTS (SELECT 1 FROM monitor_tasks m WHERE m.server_id=s.id
                               AND m.status IN ('queued','running','retrying'))) AS held
              FROM servers s LEFT JOIN server_groups g ON g.id=s.server_group_id
              ORDER BY g.sort_order, g.id, s.sort_order, s.id
        """).fetchall()


def unavailable(panel, row, now):
    return row['held'] or row['is_renewed'] or panel.is_before_renew_until(row, now)


def options(panel, db, now, *, checking=False, renewal_sid=None):
    servers = rows(db, admin=True)
    addresses = Counter(s['address'] for s in servers)
    active = {} if checking else locks(db, now)
    ts = int(now.timestamp())
    result = {}
    for s in servers:
        # Only the current tenant can pay again during the last protected cycle.
        extending = renewal_sid == s['id'] and s['is_rented'] and not s['held'] and not s['is_renewed']
        if (not extending and unavailable(panel, s, now)) or not s['address'] or addresses[s['address']] > 1:
            continue
        if not s['is_rented'] and s['contact']:
            continue
        since_reset = now - panel.build_current_month_reset_datetime(s, now)
        if s['auto_reset'] and 0 <= since_reset.total_seconds() <= panel.SCHEDULED_RESET_GRACE_MINUTES * 60:
            continue
        start, end = period(panel, s, now)
        a, b = int(start.timestamp()) if start else ts, int(end.timestamp())
        if blocked(active, s['id'], a, b):
            continue
        kind = 'future' if start else 'stock'
        key = f"{s['id']}/{s['gid']}/{kind}/{a if start else 0}/{b}"
        when = f'预订 {start:%Y-%m-%d %H:%M}' if start else '现货 现在'
        result[key] = dict(row=s, kind=kind, starts=a, ends=b, expires=min(ts + TTL, a if start else b),
                           title=f"{s['model']} · {s['name']} #{s['id']} · {when} 至 {end:%Y-%m-%d %H:%M}")
    return result


def field(data, name, size=80, optional=False):
    value = data.get(name, '').strip()
    if (not value and not optional) or len(value) > size or not value.isprintable():
        raise Conflict('请检查必填项、长度和特殊字符。')
    return value


def create(panel, db, now, data):
    channel, shop, number, buyer = (field(data, k) for k in ('channel', 'shop', 'number', 'buyer'))
    alias = field(data, 'alias', 36, True)
    slot = field(data, 'slot', 120)
    amount = field(data, 'amount', 11, True)
    if amount and not re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,2})?', amount):
        raise Conflict('成交金额请填写非负数，最多两位小数。')
    cents = int(Decimal(amount) * 100) if amount else None
    if channel not in CHANNELS or any(re.search(r'\s', v) for v in (shop, buyer, number)):
        raise Conflict('请选择渠道，店铺 ID、买家 ID 和订单号中不能有空格。')
    if channel == '闲鱼' and db.execute('SELECT 1 FROM nc_renewals WHERE shop=? AND number=?',
                                        (shop, number)).fetchone():
        raise Conflict('该订单号已登记为续租单，请到续租管理核对。')
    old = db.execute("""SELECT o.id,o.slot,o.cents,c.buyer FROM nc_orders o JOIN nc_customers c ON c.id=o.customer_id
                        WHERE o.channel=? AND o.shop=? AND o.number=?""", (channel, shop, number)).fetchone()
    if old:
        if old['buyer'] != buyer or old['slot'] != slot or old['cents'] != cents:
            raise Conflict('这个订单号对应的买家、档期或金额不同，无法覆盖。')
        return f"订单 #{old['id']} 已存在，未重复锁定或延长时间。"
    choice = options(panel, db, now).get(slot)
    if not choice:
        raise Conflict('该档期已锁定或状态已改变，请重新选择。')
    ts = int(now.timestamp())
    db.execute("""INSERT INTO nc_customers(channel,shop,buyer,created) VALUES(?,?,?,?)
                  ON CONFLICT(channel,shop,buyer) DO NOTHING""", (channel, shop, buyer, ts))
    cid = db.execute('SELECT id FROM nc_customers WHERE channel=? AND shop=? AND buyer=?',
                     (channel, shop, buyer)).fetchone()[0]
    s = choice['row']
    label = f"{alias or channel} · 客户#{cid}"
    oid = db.execute("""INSERT INTO nc_orders(channel,shop,number,customer_id,label,server_id,machine,gid,
                        model,kind,slot,starts,ends,created,expires,cents,state)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'held')""",
                     (channel, shop, number, cid, label, s['id'], s['name'], s['gid'], s['model'], choice['kind'],
                      slot, choice['starts'], choice['ends'], ts, choice['expires'], cents)).lastrowid
    return f'订单 #{oid} 已锁定，请核对付款后确认。'


def confirm(panel, db, now, order):
    # The active order itself occupies the slot. Revalidate live legacy state separately.
    choice = options(panel, db, now, checking=True).get(order['slot'])
    if (not choice or choice['row']['name'] != order['machine'] or choice['row']['id'] != order['server_id']
            or choice['ends'] != order['ends'] or choice['kind'] != order['kind']
            or (order['kind'] == 'future' and choice['starts'] != order['starts'])):
        raise Conflict('服务器、档期或任务状态有变，未确认。请核对后重试或取消。')
    sid, label = order['server_id'], order['label']
    if order['kind'] == 'stock':
        db.execute("""UPDATE servers SET is_rented=1,renter_name=?,renter_email='',delivery_email_sent_at=NULL,
                      renew_notice_sent_keys='',rental_rollover_key=? WHERE id=?""",
                   (label, panel._server_rental_cycle_key(choice['row'], now), sid))
    else:
        db.execute("""UPDATE servers SET reserved_renter_name=?,reserved_renter_email='',
                      next_rent_status='reserved' WHERE id=?""", (label, sid))
    db.execute("UPDATE nc_orders SET state='confirmed',confirmed_at=? WHERE id=?",
               (int(now.timestamp()), order['id']))
    return '订单已确认，已同步到出租管理。请核对交付安排。'


def expire(db, ts):
    db.execute("UPDATE nc_orders SET state='expired' WHERE state='held' AND expires<=?", (ts,))
    db.execute("UPDATE nc_orders SET state='ended' WHERE state='confirmed' AND ends<=?", (ts,))


def change(panel, data):
    with closing(panel.get_conn()) as db, db:
        db.execute('BEGIN IMMEDIATE')
        now = clock(panel)
        ts = int(now.timestamp())
        expire(db, ts)
        action = data.get('action')
        if action == 'create':
            if data.get('number','').strip().upper().startswith('NC-HOLD-'):
                raise Conflict('请勿使用系统预留编号。')
            return create(panel, db, now, data)
        oid = field(data, 'id', 18)
        order = db.execute('SELECT * FROM nc_orders WHERE id=?', (oid,)).fetchone()
        if not order or not oid.isdecimal():
            raise Conflict('未找到订单。')
        delivered = action=='close' and db.execute(
            "SELECT 1 FROM nc_delivery WHERE order_id=? AND status='sent'",(oid,)).fetchone()
        group = [order] if delivered else members(db,order)
        if order['number'].startswith('NC-HOLD-') and action!='cancel':
            raise Conflict('购买预留仅允许取消，等待平台核验付款。')
        if action != 'close' and db.execute('SELECT 1 FROM nc_legacy WHERE id=?',(oid,)).fetchone():
            raise Conflict('历史租赁绑定不支持重新发货。')
        current = order['state']
        remote = db.execute('SELECT payment FROM nc_yd_orders WHERE order_id=?', (oid,)).fetchone()
        if remote and (action == 'confirm' or (remote['payment'] != 'paid' and
                                               action not in ('cancel', 'close', 'resolve'))):
            raise Conflict('请先核对 Ydisks 付款状态，未确认付款或退款后禁止发货。')
        if action == 'confirm' and current == 'held' and data.get('paid') == '1':
            message = confirm(panel, db, now, order)
            if data.get('email') or data.get('repeat_email') or data.get('verified'):
                message = '订单已确认。' + delivery.bind(panel, db, order, ts, data)
            return message
        if action in ('bind', 'correct', 'resolve', 'retry'):
            return delivery.manage(panel, db, order, ts, data)
        if action == 'cancel' and current == 'held':
            new, message = 'cancelled', '已取消，库存锁已释放。'
        elif action == 'close' and current == 'confirmed' and data.get('ack') == '1':
            delivery.stop(db, oid, ts)
            new, message = 'closed', '已结束订单保护。出租或预订记录仍保留，请核对后在出租管理处理。'
        else:
            raise Conflict('订单状态已变化或操作不适用，请刷新核对。')
        db.executemany('UPDATE nc_orders SET state=?,closed_at=? WHERE id=? AND state=?',
                       [(new,ts,r['id'],current) for r in group])
        return message


def reset_blocked(db, sid, now, trigger, batch):
    """Only the matching scheduled handover may reset an active sales slot."""
    ts = int(now.timestamp())
    if delivery.protects(db, sid, now, 'all', None):
        return True
    rows = db.execute("""SELECT o.*,s.reserved_renter_name,y.payment FROM nc_orders o
        JOIN servers s ON s.id=o.server_id LEFT JOIN nc_yd_orders y ON y.order_id=o.id
        WHERE o.server_id=? AND o.starts<=? AND o.ends>? AND
              (o.state='confirmed' OR (o.state='held' AND o.expires>?))""", (sid, ts, ts, ts))
    for r in rows:
        start = datetime.fromtimestamp(r['starts'], now.tzinfo)
        if not (trigger == 'scheduled' and r['kind']=='future' and r['state']=='confirmed'
                and r['payment'] in (None, 'paid') and r['reserved_renter_name']==r['label']
                and (batch == start.strftime('%Y-%m-%d %H:%M') if batch else ts-r['starts'] < 3600)):
            return True
    return False


def conflicts(db, now, sid=None, *, scope='all', name=None, email=None, edits=None, group=None, address=None):
    """Called inside the legacy writer's IMMEDIATE transaction."""
    if delivery.protects(db, sid, now, scope, email):
        return True
    active = locks(db, now)
    if not active:
        return False
    if group is not None:
        return any(r[0] in active for r in db.execute('SELECT id FROM servers WHERE server_group_id=?', (group,)))
    if address is not None:
        if any(r[0] != sid and r[0] in active for r in db.execute(
                'SELECT id FROM servers WHERE lower(trim(ip))=lower(trim(?))', (address,))):
            return True
    if sid not in active:
        return False
    if edits is not None:
        s = db.execute("""SELECT name,ip,reset_day,reset_hour,reset_minute,auto_reset,
                                 coalesce(server_group_id,0) AS server_group_id,renter_name,renter_email
                          FROM servers WHERE id=?""", (sid,)).fetchone()
        if any(edits[k] != s[k] for k in edits):
            return True
        if name == s['renter_name'] and email == s['renter_email']:
            return False
        scope = 'current'
    ts = int(now.timestamp())
    if scope == 'next' and db.execute("""SELECT 1 FROM nc_renewals r JOIN nc_orders o ON o.id=r.order_id
           WHERE o.server_id=? AND o.state='confirmed' AND r.previous>?""", (sid, ts)).fetchone():
        return True
    for r in active[sid]:
        if scope == 'all':
            return True
        if r['state'] == 'held':
            if scope == 'current' and r['kind'] == 'future':
                continue
            return True
        future = r['starts'] > ts
        if scope == 'current' and not future and name != r['label']:
            return True
        if scope == 'next' and future and name != r['label']:
            return True
        if r['kind'] == 'future' and not future:
            # The scheduled reset may still be waiting for a worker.
            s = db.execute('SELECT reserved_renter_name FROM servers WHERE id=?', (sid,)).fetchone()
            if s and s[0] and scope == 'next':
                return True
    return False


def backup(db):
    return {table: [dict(r) for r in db.execute(f'SELECT * FROM {table} ORDER BY id')]
            for table in ('nc_customers', 'nc_orders', 'nc_renewals', 'nc_legacy', 'nc_bundle')}


def restore(db, data, now):
    previous = backup(db)
    if isinstance(data,dict) and 'nc_bundle' not in data:
        data = dict(data,nc_bundle=[])
    if isinstance(data, dict) and 'nc_legacy' not in data:
        data = dict(data, nc_legacy=[])
    db.execute('DELETE FROM nc_intent')
    if isinstance(data, dict) and 'nc_renewals' not in data:
        data = dict(data, nc_renewals=[])
    if any(previous.values()):
        if previous != data:
            raise Conflict('备份与现有销售记录不同。请在空库恢复并核对订单，避免丢失新订单。')
    elif data is not None:
        if not isinstance(data, dict) or set(data) != set(previous):
            raise Conflict('销售备份格式错误。')
        for table in previous:
            cols = [r[1] for r in db.execute(f'PRAGMA table_info({table})')]
            if not isinstance(data[table], list):
                raise Conflict('销售备份格式错误。')
            for row in data[table]:
                if not isinstance(row, dict) or set(row) != set(cols):
                    raise Conflict('销售记录字段不完整。')
                db.execute(f"INSERT INTO {table} VALUES({','.join('?' for _ in cols)})", tuple(row[c] for c in cols))
    if db.execute('PRAGMA foreign_key_check(nc_orders)').fetchone():
        raise Conflict('销售订单缺少对应客户。')
    if db.execute("""SELECT 1 FROM nc_renewals r LEFT JOIN nc_orders o ON o.id=r.order_id
                     WHERE (r.order_id IS NOT NULL AND (o.id IS NULL OR o.shop!=r.shop OR o.channel!='闲鱼'
                       OR o.starts>=r.previous OR o.ends<r.ends OR (o.ends!=r.ends AND NOT EXISTS
                       (SELECT 1 FROM nc_renewals n WHERE n.order_id=r.order_id AND n.previous=r.ends))))
                     OR EXISTS(SELECT 1 FROM nc_orders x WHERE x.channel='闲鱼' AND x.shop=r.shop
                             AND x.number=r.number)""").fetchone():
        raise Conflict('续租流水与原订单不一致。')
    if db.execute("PRAGMA foreign_key_check(nc_bundle)").fetchone():
        raise Conflict('多台订单缺少明细。')
    for parent, count in db.execute('SELECT parent,count(*) FROM nc_bundle GROUP BY parent'):
        order = db.execute('SELECT * FROM nc_orders WHERE id=?',(parent,)).fetchone()
        if count<2 or len(members(db,order))!=count:
            raise Conflict('多台订单数量不符。')
    for sid, spans in locks(db, now).items():
        server = db.execute('SELECT * FROM servers WHERE id=?', (sid,)).fetchone()
        seen = {}
        for r in spans:
            if not server or blocked(seen, sid, r['starts'], r['ends']):
                raise Conflict('备份缺少订单对应的服务器或存在重复档期。')
            seen.setdefault(sid, []).append(r)
            if r['state'] == 'confirmed' and not (
                    (server['is_rented'] and server['renter_name'] == r['label'] and r['starts'] <= now.timestamp())
                    or (r['kind'] == 'future' and server['reserved_renter_name'] == r['label'])):
                raise Conflict('订单与备份中的租户信息不符，请人工核对。')


def install(panel):
    @panel.app.route('/sales/orders', methods=['GET', 'POST'])
    def sales_orders():
        if request.method == 'POST':
            try:
                flash(change(panel, request.form), 'success')
            except (Conflict, delivery.Invalid) as exc:
                flash(str(exc), 'error')
            except sqlite3.Error:
                flash('订单写入失败，请刷新核对库存和订单状态。', 'error')
            return redirect(url_for('sales_orders'), code=303)
        q = request.args.get('q', '').strip()[:100]
        status = request.args.get('state', '')
        mail = request.args.get('mail', '')
        customer = request.args.get('customer', '')[:18]
        page = min(1000000, max(1, request.args.get('page', 1, type=int)))
        size = 30
        now = clock(panel)
        ts = int(now.timestamp())
        with closing(panel.get_conn()) as db:
            db.execute('BEGIN')
            choices = options(panel, db, now)
            query = """WITH ledger AS (
                SELECT o.*,c.buyer,y.payment,d.status AS delivery,d.masked,d.attempts,d.revision,d.reason,
                       d.due,d.sent,coalesce(main.message_id,d.message_id) AS message_id,
                       b.parent,b.units,b.unit_price,root.number AS platform_number,
                    CASE WHEN o.state='held' AND o.expires<=? THEN 'expired'
                         WHEN o.state='confirmed' AND o.ends<=? THEN 'ended' ELSE o.state END AS effective
                FROM nc_orders o JOIN nc_customers c ON o.customer_id=c.id
                LEFT JOIN nc_bundle b ON b.id=o.id LEFT JOIN nc_orders root ON root.id=b.parent
                LEFT JOIN nc_yd_orders y ON y.order_id=coalesce(b.parent,o.id)
                LEFT JOIN nc_delivery main ON main.order_id=b.parent
                LEFT JOIN nc_delivery d ON d.order_id=o.id)
                SELECT * FROM ledger WHERE 1=1"""
            params = [ts, ts]
            if request.args.get('oid', '').isdecimal():
                query += " AND id=?"
                params.append(request.args['oid'])
            if q:
                query += " AND (" + " OR ".join(f'instr(lower({k}),lower(?))>0' for k in
                                                 ('number','platform_number','buyer','label','machine','shop','model')) + ")"
                params.extend([q] * 7)
            if customer:
                query += " AND customer_id=?"
                params.append(customer)
            if status in STATES:
                query += " AND effective=?"
                params.append(status)
            if mail in delivery.LABELS:
                query += " AND delivery=?"
                params.append(mail)
            orders = db.execute(query + " ORDER BY id DESC LIMIT ? OFFSET ?",
                                params + [size + 1, (page-1)*size]).fetchall()

        def stamp(epoch):
            return datetime.fromtimestamp(epoch, panel.TIMEZONE).strftime('%Y-%m-%d %H:%M:%S')
        return render_template('sales_orders.html', orders=orders[:size], more=len(orders)>size,
                               choices=choices, states=STATES, channels=CHANNELS, stamp=stamp, now=ts,
                               page=page, mail_states=delivery.LABELS,
                               filters=dict(q=q, state=status, customer=customer, mail=mail))
