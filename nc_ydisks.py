"""Shop-scoped API for a trusted Ydisks adapter. No outbound network calls."""
from contextlib import closing
from hashlib import sha256
import json
import re
import secrets
import sqlite3

from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for

import nc_delivery as mail
import nc_orders as orders
import nc_support

PREFIX = '/api/v1/ydisks'
ID = re.compile(r'[A-Za-z0-9_.:@-]{1,80}')
FIELDS = {
    'inventory': (), 'results': (), 'identity': ('buyer_id',),
    'orders': ('buyer_id', 'order_no', 'sku', 'amount_cents'),
    'payment': ('buyer_id', 'order_no', 'status', 'amount_cents'),
    'email': ('buyer_id', 'order_no', 'email', 'verified'),
    'status': ('buyer_id', 'order_no'),
    'ack': ('buyer_id', 'order_no', 'revision'),
}
TERMINAL = ('sent', 'failed', 'uncertain', 'stopped')


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nc_yd_keys(
        id INTEGER PRIMARY KEY AUTOINCREMENT, shop TEXT NOT NULL,
        scope TEXT NOT NULL CHECK(scope IN ('inventory','orders')),
        digest TEXT UNIQUE NOT NULL, created INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS nc_yd_orders(
        order_id INTEGER PRIMARY KEY REFERENCES nc_orders(id),
        payment TEXT NOT NULL DEFAULT 'pending'
          CHECK(payment IN ('pending','paid','cancelled','paid_review','refunded')),
        updated INTEGER NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0 CHECK(acknowledged>=0))""")


def backup(db):
    return [dict(r) for r in db.execute('SELECT y.*,g.online FROM nc_yd_orders y LEFT JOIN nc_console_gate g USING(order_id) ORDER BY order_id')]


def restore(db, rows):
    if isinstance(rows, list):
        rows = [dict({'online': None}, **r) if isinstance(r, dict) else r for r in rows]
    old = backup(db)
    if old == rows:
        return
    if old or not isinstance(rows, list):
        raise orders.Conflict('Ydisks 记录有差异，请在空库恢复后核对。')
    cols = ('order_id', 'payment', 'updated', 'acknowledged')
    for row in rows:
        if not isinstance(row, dict) or set(row) != set(cols) | {'online'} or row['online'] not in (None, 0, 1):
            raise orders.Conflict('Ydisks 记录字段不完整。')
        db.execute('INSERT INTO nc_yd_orders VALUES(?,?,?,?)', tuple(row[k] for k in cols))
        if row['online'] is not None:
            db.execute('INSERT INTO nc_console_gate VALUES(?,?)', (row['order_id'],row['online']))
    if db.execute("""SELECT 1 FROM nc_yd_orders y LEFT JOIN nc_orders o ON o.id=y.order_id
                     LEFT JOIN nc_delivery d ON d.order_id=o.id
                     WHERE o.id IS NULL OR o.channel!='闲鱼' OR o.cents IS NULL OR o.cents<=0
                     OR y.acknowledged>coalesce(d.revision,0)
                     OR (y.payment='paid' AND o.confirmed_at IS NULL)
                     OR (y.payment NOT IN ('paid','paid_review','refunded') AND o.confirmed_at IS NOT NULL)
                     OR (y.payment IN ('refunded','paid_review') AND d.status IN ('queued','retry','waiting'))""").fetchone():
        raise orders.Conflict('Ydisks 记录与订单或发货状态不一致。')


class Rejected(Exception):
    def __init__(self, code, status=409):
        self.code, self.status = code, status


def digest(value):
    return sha256(value.encode()).hexdigest()


def check_data(action):
    if request.query_string:
        raise Rejected('unexpected_query', 400)
    if not FIELDS[action]:
        return {}
    if request.mimetype != 'application/json':
        raise Rejected('json_required', 415)
    if request.content_length is None or request.content_length > 4096:
        raise Rejected('invalid_length', 413)

    def unique_fields(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise Rejected('duplicate_field', 400)
        return obj

    try:
        data = json.loads(request.get_data().decode('utf-8'), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise Rejected('invalid_json', 400)
    return validate(action, data)


def validate(action, data):
    if not isinstance(data, dict) or set(data) != set(FIELDS[action]):
        raise Rejected('invalid_fields', 400)
    for k, value in data.items():
        if k == 'verified':
            valid = value is True
        elif k in ('amount_cents', 'revision'):
            valid = type(value) is int and 0 < value <= 9999999999
        else:
            valid = isinstance(value, str) and value.isprintable() and 0 < len(value) <= 254
            if valid and k in ('buyer_id', 'order_no'):
                valid = ID.fullmatch(value)
        if not valid:
            raise Rejected('invalid_' + k, 400)
    return data


def available(panel, db, now):
    for key, opt in orders.options(panel, db, now).items():
        if opt['kind'] == 'future' and not opt['row']['auto_reset']:
            continue
        # Never return the physical machine identifier.
        yield key.split('/', 1)[1], key, opt


def inventory(panel, db, now):
    groups = {}
    for sku, _, opt in available(panel, db, now):
        item = groups.setdefault(sku, dict(sku=sku, model=opt['row']['model'], kind=opt['kind'],
                                          starts=opt['starts'] if opt['kind'] == 'future' else None,
                                          ends=opt['ends'], quantity=0))
        item['quantity'] += 1
    items = [groups[k] for k in sorted(groups)]
    return dict(as_of=int(now.timestamp()), version=digest(json.dumps(items, sort_keys=True)), items=items)


LEDGER = """SELECT o.*,b.units,c.buyer,y.payment,y.acknowledged,d.status AS delivery,d.revision,d.sent,d.attempts
            FROM nc_orders o JOIN nc_customers c ON c.id=o.customer_id
            LEFT JOIN nc_bundle b ON b.id=o.id JOIN nc_yd_orders y ON y.order_id=o.id LEFT JOIN nc_delivery d ON d.order_id=o.id
            WHERE o.channel='闲鱼' AND o.shop=?"""


def summary(row, ts):
    state = row['state']
    if state == 'held' and row['expires'] <= ts:
        state = 'expired'
    if state == 'confirmed' and row['ends'] <= ts:
        state = 'ended'
    return dict(**({'units': row['units']} if row['units'] else {}), order_no=row['number'], buyer_id=row['buyer'], customer_id=row['customer_id'],
                sku=row['slot'].split('/', 1)[1], amount_cents=row['cents'], state=state,
                payment=row['payment'], starts=row['starts'], ends=row['ends'], expires=row['expires'],
                delivery=row['delivery'], attempts=row['attempts'] or 0, sent_at=row['sent'],
                revision=row['revision'], review=row['payment'] == 'paid_review' or
                (row['payment'] == 'refunded' and row['confirmed_at'] is not None) or
                row['delivery'] in ('failed', 'uncertain'))


def receive(panel, db, now, shop, data, row):
    sku, cents = data['sku'], data['amount_cents']
    if row:
        if row['slot'].split('/', 1)[1] != sku or row['cents'] != cents:
            raise Rejected('order_conflict')
        return
    args = (shop, data['order_no'])
    if db.execute("SELECT 1 FROM nc_renewals WHERE shop=? AND number=?", args).fetchone():
        raise Rejected('order_conflict')
    if db.execute("SELECT 1 FROM nc_orders WHERE channel='闲鱼' AND shop=? AND number=?", args).fetchone():
        raise Rejected('order_conflict')
    slot = next((key for code, key, _ in available(panel, db, now) if code == sku), None)
    if not slot:
        raise Rejected('out_of_stock')
    orders.create(panel, db, now, dict(channel='闲鱼', shop=shop, buyer=data['buyer_id'],
                                       number=data['order_no'], slot=slot,
                                       amount=f'{cents//100}.{cents%100:02d}'))
    db.execute("""INSERT INTO nc_yd_orders(order_id,updated)
                  SELECT id,? FROM nc_orders WHERE channel='闲鱼' AND shop=? AND number=?""",
               (int(now.timestamp()), *args))


def payment(panel, db, now, row, data):
    status, old = data['status'], row['payment']
    oid, ts = row['id'], int(now.timestamp())
    if status == 'review':
        if old not in ('paid', 'paid_review'):
            raise Rejected('stale_payment')
        status = 'paid_review'
    elif status not in ('pending', 'paid', 'cancelled', 'refunded'):
        raise Rejected('invalid_status', 400)
    if row['cents'] != data['amount_cents']:
        raise Rejected('amount_mismatch')
    if status == old or (old == 'paid_review' and status == 'paid'):
        return
    group = orders.members(db,row)
    if status in ('refunded', 'paid_review'):
        # Never reclaim a server or assume a message already in SMTP can be recalled.
        if row['delivery'] in ('waiting', 'queued', 'retry', 'failed'):
            mail.stop(db, oid, ts)
    elif status == 'paid' and old in ('pending', 'cancelled'):
        if row['state'] == 'held' and old == 'pending':
            try:
                db.execute('SAVEPOINT confirm_group')
                for part in group:
                    if part['state']!='held' or part['expires']<=ts:
                        raise orders.Conflict('预留已失效')
                    orders.confirm(panel, db, now, part)
            except orders.Conflict:
                db.execute('ROLLBACK TO confirm_group')
                status = 'paid_review'
            finally:
                db.execute('RELEASE confirm_group')
        else:
            status = 'paid_review'
    elif status != 'cancelled' or old != 'pending':
        raise Rejected('stale_payment')
    if status in ('cancelled', 'refunded') and row['state'] == 'held':
        db.executemany("UPDATE nc_orders SET state='cancelled',closed_at=? WHERE id=? AND state='held'",
                       [(ts,r['id']) for r in group])
    db.execute("UPDATE nc_yd_orders SET payment=?,updated=? WHERE order_id=?", (status, ts, oid))


def submit_email(panel, db, ts, row, data):
    if row['payment'] != 'paid' or row['state'] != 'confirmed':
        raise Rejected('not_payable')
    try:
        address = mail.mailbox(data['email'])
    except mail.Invalid:
        raise Rejected('invalid_email', 400)
    current = mail.record(db, row['id'])
    if current:
        if panel.decrypt_credential(current['address']) != address:
            raise Rejected('email_conflict')
        return
    mail.bind(panel, db, row, ts, dict(email=address, repeat_email=address, verified='1'))


def dispatch(panel, db, now, shop, action, data):
    ts = int(now.timestamp())
    if action == 'inventory':
        return dict(shop=shop, **inventory(panel, db, now))
    if action == 'identity':
        rows = db.execute(LEDGER + " AND c.buyer=? ORDER BY o.id DESC LIMIT 20",
                          (shop, data['buyer_id'])).fetchall()
        return dict(customer_id=rows[0]['customer_id'] if rows else None,
                    orders=[summary(r, ts) for r in rows])
    if action == 'results':
        rows = db.execute(LEDGER + """ AND d.status IN (?,?,?,?) AND d.revision>y.acknowledged
                                       ORDER BY d.updated,o.id LIMIT 50""", (shop, *TERMINAL))
        return dict(results=[summary(r, ts) for r in rows])
    if action in ('orders', 'payment', 'email'):
        orders.expire(db, ts)

    def lookup():
        return db.execute(LEDGER + " AND o.number=? AND c.buyer=?",
                          (shop, data['order_no'], data['buyer_id'])).fetchone()

    row = lookup()
    if action == 'orders':
        receive(panel, db, now, shop, data, row)
    elif not row:
        raise Rejected('order_not_found', 404)
    elif action == 'payment':
        payment(panel, db, now, row, data)
    elif action == 'email':
        submit_email(panel, db, ts, row, data)
    elif action == 'ack':
        if row['revision'] != data['revision'] or row['delivery'] not in TERMINAL:
            raise Rejected('stale_result')
        db.execute('UPDATE nc_yd_orders SET acknowledged=? WHERE order_id=?', (row['revision'], row['id']))
    return dict(order=summary(lookup(), ts))


def install(panel):
    api = Blueprint('ydisks_api', __name__, url_prefix=PREFIX)
    quota = nc_support.Quota()

    @api.after_request
    def no_store(response):
        response.headers['Cache-Control'] = 'private, no-store'
        return response

    def handle(action):
        auth = re.fullmatch(r'Bearer (yd_[a-zA-Z0-9_-]{43})', request.headers.get('Authorization', ''))
        denied = jsonify(ok=False, error='unauthorized'), 401, {'WWW-Authenticate': 'Bearer'}
        if not auth:
            return denied
        try:
            with closing(panel.get_conn()) as db, db:
                key = digest(auth[1])
                client = db.execute('SELECT id,shop,scope FROM nc_yd_keys WHERE digest=?', (key,)).fetchone()
                if not client:
                    return denied
                if client['scope'] != 'orders' and action != 'inventory':
                    raise Rejected('forbidden', 403)
                if not quota.allow((str(panel.DB_PATH), client['id']), limit=120):
                    return jsonify(ok=False, error='rate_limit'), 429, {'Retry-After': '60'}
                data = check_data(action)
                write = action in ('orders', 'payment', 'email', 'ack')
                db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
                if not db.execute('SELECT 1 FROM nc_yd_keys WHERE digest=?', (key,)).fetchone():
                    return denied
                result = dispatch(panel, db, orders.clock(panel), client['shop'], action, data)
            return jsonify(ok=True, **result)
        except Rejected as e:
            return jsonify(ok=False, error=e.code), e.status
        except (orders.Conflict, mail.Invalid):
            return jsonify(ok=False, error='manual_review'), 409
        except sqlite3.Error:
            return jsonify(ok=False, error='database_unavailable'), 503

    for action, fields in FIELDS.items():
        api.add_url_rule('/' + action, action, handle, defaults={'action': action},
                         methods=['POST' if fields else 'GET'], provide_automatic_options=False)
    panel.app.register_blueprint(api)

    @panel.app.route('/sales/ydisks', methods=['GET', 'POST'])
    def ydisks_settings():
        with closing(panel.get_conn()) as db, db:
            if request.method == 'POST':
                form = request.form
                shop, scope = form.get('shop', '').strip(), form.get('scope')
                if form.get('action') == 'revoke':
                    db.execute('DELETE FROM nc_yd_keys WHERE id=?', (form.get('id'),))
                    flash('密钥已撤销。已排队的发货不受影响。', 'success')
                elif form.get('action') == 'issue' and ID.fullmatch(shop) and scope in ('inventory', 'orders'):
                    token = 'yd_' + secrets.token_urlsafe(32)
                    db.execute('INSERT INTO nc_yd_keys(shop,scope,digest,created) VALUES(?,?,?,?)',
                               (shop, scope, digest(token), int(orders.clock(panel).timestamp())))
                    return render_template('sales_token.html', token=token, ydisks=True)
                else:
                    flash('请核对店铺 ID 和权限。', 'error')
                return redirect(url_for('ydisks_settings'), code=303)
            clients = db.execute('SELECT id,shop,scope,created FROM nc_yd_keys ORDER BY id DESC').fetchall()
        return render_template('sales_ydisks.html', clients=clients, prefix=PREFIX)
