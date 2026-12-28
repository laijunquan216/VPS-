"""Optional, single-shop Ydisks adapter. Nothing starts when imported by the panel."""
import argparse
from collections import defaultdict
from contextlib import closing
from datetime import datetime
from decimal import Decimal
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from nc_delivery import mailbox


class Hold(Exception):
    """Only constant, non-sensitive reason codes may reach the operator."""


def require(condition, reason='invalid_response'):
    if not condition:
        raise Hold(reason)


def ident(value):
    require(isinstance(value, str) and re.fullmatch(r'[a-zA-Z0-9_:@-][a-zA-Z0-9_.:@-]{0,79}', value),
            'invalid_id')
    return value


def timestamp(value):
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(dt.tzinfo is not None, 'timezone_required')
    return dt.timestamp()


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, origin, token, prefix):
        uri = urlsplit(origin)
        require(uri.hostname and uri.username is None and uri.path in ('', '/') and
                not uri.query and not uri.fragment and token and
                (uri.scheme == 'https' or (uri.scheme == 'http' and
                 uri.hostname in ('127.0.0.1', '::1'))), 'invalid_origin_or_token')
        self.root = origin.rstrip('/') + prefix
        self.token = token
        self.opener = build_opener(NoRedirect())

    def __call__(self, method, path, data=None):
        headers = {'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'}
        body = json.dumps(data).encode() if data is not None else None
        req = Request(self.root + path, body, headers, method=method)
        try:
            with self.opener.open(req, timeout=10) as response:
                raw = response.read(4_194_305)
                require(len(raw) <= 4_194_304)
                return json.loads(raw.decode())
        except HTTPError as exc:
            with exc:
                if exc.code == 409 and path == '/orders':
                    payload = json.loads(exc.read(4096))
                    if payload.get('ok') is False:
                        return payload
            raise Hold('http_%d' % exc.code) from None


def spec(row):
    return row.get('spec_name', ''), row.get('spec_value', '')


def quantity(n):
    require(type(n) is int and 0 <= n <= 999999, 'bad_quantity')
    return n


def stock_plan(item, bindings, counts):
    """Only decrease stock. Always send the full SKU list with expected quantities."""
    if item['multi_spec'] is False:
        require(len(bindings) == 1 and '' in bindings and not item['skus'], 'spec_mismatch')
        old = quantity(item['quantity'])
        new = min(old, counts.get(bindings['']['sku'], 0))
        require(new > 0, 'manual_delist')
        return dict(expected_quantity=old, quantity=new) if old != new else None
    require(item['multi_spec'] is True and '' not in bindings, 'spec_mismatch')
    seen, changes = set(), []
    for row in item['skus']:
        key, old = row['key'], quantity(row['quantity'])
        require(key and key not in seen, 'duplicate_key')
        seen.add(key)
        new = old
        if key in bindings:
            b = bindings[key]
            require(spec(row) == spec(b) and row['price_cents'] == b['amount_cents'], 'spec_mismatch')
            new = min(old, counts.get(b['sku'], 0))
        else:
            require(spec(row) not in [spec(b) for b in bindings.values()], 'ambiguous_spec')
        changes.append(dict(key=key, quantity=new, expected_quantity=old))
    require(seen.issuperset(bindings), 'missing_key')
    require(any(x['quantity'] for x in changes), 'manual_delist')
    if any(x['quantity'] != x['expected_quantity'] for x in changes):
        return dict(skus=changes)


def report(event, **fields):
    print(json.dumps(dict(event=event, **fields), ensure_ascii=False), flush=True)


class Bridge:
    def __init__(self, cfg, nc, yd, db=None, emit=report, clock=time.time):
        self.shop = ident(cfg['cookie_id'])
        self.since = timestamp(cfg['since'])
        self.nc, self.yd, self.db = nc, yd, db
        self.emit, self.clock = emit, clock
        self.bindings = defaultdict(dict)
        skus = set()
        for b in cfg['bindings']:
            group = self.bindings[ident(b['item_id'])]
            key = b.get('stock_key', '')
            require(isinstance(key, str) and key not in group and
                    all(isinstance(v, str) and bool(v.strip()) == bool(key) for v in spec(b)) and
                    all(spec(other) != spec(b) and bool(key) == bool(k) for k, other in group.items())
                    and isinstance(b['sku'], str) and b['sku'] and b['sku'] not in skus and
                    type(b['amount_cents']) is int and 0 < b['amount_cents'] <= 9999999999,
                    'invalid_binding')
            group[key] = b
            skus.add(b['sku'])
        if db is not None:
            require(self.bindings, 'bindings_required')
            db.isolation_level = None
            db.row_factory = sqlite3.Row
            db.executescript("""
                CREATE TABLE IF NOT EXISTS shop(id INTEGER PRIMARY KEY CHECK(id=1), name TEXT);
                CREATE TABLE IF NOT EXISTS jobs(
                  num TEXT PRIMARY KEY, buyer TEXT, item TEXT, sku TEXT, cents INTEGER,
                  chat TEXT, result TEXT, revision INTEGER, acked INTEGER, done INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS prompts(
                  num TEXT, stage TEXT, code TEXT, mid INTEGER, fingerprint TEXT, PRIMARY KEY(num,stage));
            """)
            db.execute('INSERT OR IGNORE INTO shop VALUES(1,?)', (self.shop,))
            require(db.execute('SELECT name FROM shop').fetchone()[0] == self.shop, 'wrong_state_file')

    def panel(self, route, body=None):
        r = self.nc('GET' if body is None else 'POST', '/' + route, body)
        if route == 'orders' and r.get('error') in ('out_of_stock', 'order_conflict', 'manual_review'):
            raise Hold('order_blocked')
        require(r.get('ok') is True, 'nc_rejected')
        return r

    def inventory(self):
        snap = self.panel('inventory')
        require(snap['shop'] == self.shop, 'wrong_shop')
        rows = snap['items']
        require(isinstance(rows, list) and abs(self.clock() - snap['as_of']) <= 120 and
                digest(json.dumps(rows, sort_keys=True)) == snap['version'], 'invalid_inventory')
        counts = {r['sku']: quantity(r['quantity']) for r in rows}
        require(len(rows) == len(counts), 'duplicate_sku')
        return counts

    def sync(self, item, counts, write):
        path = '/items/%s/%s/stock' % (self.shop, item)
        r = self.yd('GET', path)
        require(r['success'] is True and r['data']['item_id'] == item)
        if self.db is None:
            rows = [{k: row[k] for k in ('key', 'spec_name', 'spec_value', 'price_cents', 'quantity')}
                    for row in r['data']['skus']]
            self.emit('platform_stock', item=item, quantity=r['data']['quantity'], skus=rows)
        plan = stock_plan(r['data'], self.bindings[item], counts)
        if plan and write:
            require(self.db is not None)
            r = self.yd('PUT', path, plan)
            require(r['success'] is True and r['data']['item_id'] == item)
            self.emit('stock_updated', item=item)
        elif plan:
            self.emit('stock_preview', item=item, plan=plan)

    def discover(self):
        for page in range(1, 21):
            q = urlencode(dict(cookie_id=self.shop, status='pending_ship', page=page, page_size=50))
            r = self.yd('GET', '/orders?' + q)
            require(r['success'] is True and r['page'] == page and isinstance(r['data'], list))
            for row in r['data']:
                if row['cookie_id'] == self.shop and row['item_id'] in self.bindings:
                    yield ident(row['order_id'])
            if page >= r['total_pages']:
                return
        raise Hold('order_page_limit')

    def detail(self, num):
        r = self.yd('GET', '/orders/' + num)
        require(r['success'] is True)
        o = r['data']
        require(o['order_id'] == num and o['cookie_id'] == self.shop and
                o['status'] == o['order_status'] and
                (not o.get('ownership_approval') or
                 o['ownership_approval']['target_cookie_id'] == self.shop), 'ownership_or_status')
        ident(o['buyer_id'])
        return o

    def binding(self, o):
        require(o['status'] == 'pending_ship' and not o.get('system_shipped') and
                o['quantity'] == '1' and not o.get('is_bargain'), 'manual_order')
        group = self.bindings.get(o['item_id'], {})
        b = next((b for b in group.values() if spec(b) == spec(o)), None)
        require(b is not None, 'unmapped_spec')
        require(re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,2})?', o['amount']) and
                Decimal(o['amount']) * 100 == b['amount_cents'], 'price_mismatch')
        return b

    def chat(self, job):
        q = urlencode(dict(account_id=self.shop, limit=100))
        page = self.yd('GET', '/chat/sessions?' + q)
        buyer, item = job['buyer'], job['item']

        def matches(s):
            return (s['account_id'] == self.shop and s['account_role'] == 'seller' and
                    s['peer_user_id'] == s['buyer_user_id'] == buyer and
                    s['role_item_id'] == item and s.get('item_id', item) in ('', item))

        def active(s):
            h = s.get('handoff') or {}
            return h.get('explicit') is False and h.get('paused') is False

        sessions = [s for s in page['sessions'] if matches(s)]
        require(len(sessions) == 1 and active(sessions[0]), 'check_session')
        chat = ident(sessions[0]['chat_id'])
        require(job['chat'] in (None, chat), 'changed_session')
        self.db.execute('UPDATE jobs SET chat=? WHERE num=?', (chat, job['num']))
        params = dict(account_id=self.shop, chat_id=chat)
        inbox = self.yd('GET', '/chat/messages?' + urlencode(dict(params, limit=50)))
        if inbox.get('session'):
            s = inbox['session']
            require(matches(s) and ('handoff' not in s or active(s)) and s['chat_id'] == chat, 'check_session')
        incoming = [m for m in inbox['messages'] if m['account_id'] == self.shop and
                    m['chat_id'] == chat and m['sender_id'] == buyer and m['direction'] == 'incoming'
                    and m['message_type'] == 'text' and m['status'] == 'received']
        return dict(params, peer_user_id=buyer, item_id=item), incoming

    def prompt(self, num, stage, params, template, fingerprint=''):
        # A crash or timeout between reservation and receipt must never cause a resend.
        row = self.db.execute('SELECT * FROM prompts WHERE num=? AND stage=?', (num, stage)).fetchone()
        if row:
            require(row['mid'] is not None, 'message_uncertain')
            require(row['fingerprint'] == fingerprint, 'changed_address')
            return row
        code = secrets.token_hex(4).upper()
        self.db.execute('INSERT INTO prompts VALUES(?,?,?,NULL,?)', (num, stage, code, fingerprint))
        result = self.yd('POST', '/chat/messages', dict(params, text=template.replace('{code}', code)))
        m = result['message']
        require(m['account_id'] == self.shop and m['chat_id'] == params['chat_id'] and
                m['direction'] == 'outgoing' and m['status'] == 'sent' and
                type(m['id']) is int and m['id'] > 0, 'message_uncertain')
        self.db.execute('UPDATE prompts SET mid=? WHERE num=? AND stage=?', (m['id'], num, stage))

    def confirm_address(self, job):
        params, inbox = self.chat(job)
        num = job['num']
        ask = self.prompt(num, 'ask', params,
                          '订单尾号 %s，请回复「邮箱 {code} 你的邮箱地址」，用于接收发货邮件。' % num[-6:])
        if not ask:
            return
        prefix = '邮箱 ' + ask['code'] + ' '
        replies = [m for m in inbox if m['id'] > ask['mid'] and m['content'].startswith(prefix)]
        if not replies:
            require(not self.db.execute("SELECT 1 FROM prompts WHERE num=? AND stage='check'",
                                        (num,)).fetchone(), 'missing_address')
            return
        require(len(replies) == 1, 'multiple_addresses')
        msg = replies[0]
        address = mailbox(msg['content'][len(prefix):])
        check = self.prompt(num, 'check', params,
                            '订单尾号 %s，请核对刚才的邮箱 %s***@%s。无误请回复「确认 {code}」，有误请联系卖家。'
                            % (num[-6:], address[0], address.split('@')[1]),
                            digest('%s/%s/%s' % (ask['code'], msg['id'], address)))
        if check and any(m['id'] > check['mid'] and m['content'] == '确认 ' + check['code'] for m in inbox):
            return address

    def process(self, num):
        job = self.db.execute('SELECT * FROM jobs WHERE num=?', (num,)).fetchone()
        if job and job['result'] == 'blocked':
            raise Hold('order_blocked')
        if job and job['done']:
            if job['result'] == 'sent':
                o = self.detail(num)
                if o['status'] in ('shipped', 'completed') and o['buyer_id'] == job['buyer']:
                    self.db.execute("UPDATE jobs SET result='closed' WHERE num=?", (num,))
                else:
                    self.emit('check_platform_shipment' if o['status'] == 'pending_ship'
                              else 'check_after_sale', order=num)
            return
        o = self.detail(num)
        who = dict(order_no=num, buyer_id=o['buyer_id'])
        if job is None:
            require(self.since <= timestamp(o['created_at']) <= self.clock() + 60, 'outside_window')
            require(self.clock() - timestamp(o['created_at']) <= 1800, 'old_order')
            b = self.binding(o)
            self.db.execute('INSERT INTO jobs(num,buyer,item,sku,cents) VALUES(?,?,?,?,?)',
                            (num, o['buyer_id'], o['item_id'], b['sku'], b['amount_cents']))
            job = self.db.execute('SELECT * FROM jobs WHERE num=?', (num,)).fetchone()

        def order(route, **fields):
            data = self.panel(route, dict(who, **fields))['order']
            require(all(data[k] == v for k, v in who.items()) and
                    data['sku'] == job['sku'] and data['amount_cents'] == job['cents'], 'nc_mismatch')
            return data

        def payable(detail):
            require(detail['buyer_id'] == job['buyer'] and detail['item_id'] == job['item'],
                    'order_changed')
            if detail['status'] in ('refunding', 'cancelled', 'refunded'):
                current = order('status')
                if current['payment'] == 'paid':
                    order('payment', status='review', amount_cents=job['cents'])
                raise Hold('review_refund')
            b = self.binding(detail)
            require(b['sku'] == job['sku'] and b['amount_cents'] == job['cents'], 'mapping_changed')

        payable(o)
        if job['result'] is None:
            require(self.clock() - timestamp(o['created_at']) <= 1800, 'check_late_order')
            try:
                data = order('orders', sku=job['sku'], amount_cents=job['cents'])
            except Hold as exc:
                if str(exc) == 'order_blocked':
                    self.db.execute("UPDATE jobs SET result='blocked' WHERE num=?", (num,))
                raise
            if data['payment'] == 'pending':
                payable(self.detail(num))
                data = order('payment', status='paid', amount_cents=job['cents'])
            self.db.execute("UPDATE jobs SET result='tracking' WHERE num=?", (num,))
        else:
            data = order('status')
        require(data['payment'] == 'paid', 'check_payment')
        state = data['delivery']
        if state is None:
            require(data['state'] == 'confirmed', 'check_order')
            address = self.confirm_address(job)
            if address:
                payable(self.detail(num))
                order('email', email=address, verified=True)
                self.emit('email_submitted', order=num)
        elif state in ('sent', 'failed', 'uncertain', 'stopped'):
            if state == 'sent':
                params, _ = self.chat(job)
                payable(self.detail(num))
                self.prompt(num, 'receipt', params,
                            '订单尾号 %s 的发货邮件已提交发送，请查收并查看垃圾邮件文件夹。' % num[-6:])
                self.emit('check_platform_shipment', order=num)
            else:
                self.emit('check_delivery', order=num, status=state)
            if job['acked'] == data['revision']:
                return
            if job['revision'] != data['revision']:
                self.db.execute('UPDATE jobs SET result=?,revision=? WHERE num=?',
                                (state, data['revision'], num))
            order('ack', revision=data['revision'])
            if state == 'sent':
                self.db.execute('UPDATE jobs SET done=1 WHERE num=?', (num,))
            else:
                self.db.execute('UPDATE jobs SET acked=revision WHERE num=?', (num,))
        else:
            require(state in ('waiting', 'queued', 'sending', 'retry'), 'unknown_delivery')

    def run(self, write_stock=False):
        counts = self.inventory()
        if self.db is None:
            self.emit('nc_inventory', counts=counts)
        errors = 0

        def attempt(fn, **context):
            nonlocal errors
            try:
                fn()
            except (Hold, OSError, ValueError, KeyError, IndexError, TypeError) as exc:
                errors += 1
                reason = str(exc) if isinstance(exc, Hold) else type(exc).__name__
                self.emit('attention', reason=reason, **context)

        if self.db is not None:
            # Keep polling queued reservations even when they leave the paid list.
            tracked = dict.fromkeys(row[0] for row in self.db.execute(
                "SELECT num FROM jobs WHERE done=0 OR result='sent' ORDER BY done,rowid"))
            attempt(lambda: tracked.update(dict.fromkeys(self.discover())), source='orders')
            for num in tracked:
                attempt(lambda: self.process(num), order=num)
            counts = self.inventory()
        for item in self.bindings:
            attempt(lambda: self.sync(item, counts, write_stock), item=item)
        return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config')
    parser.add_argument('--apply', action='store_true', help='process orders and chat')
    parser.add_argument('--write-stock', action='store_true', help='enable downward adjustments')
    parser.add_argument('--state', help='private persistent SQLite file for one shop')
    args = parser.parse_args()
    if bool(args.state) != args.apply or (args.write_stock and not args.apply):
        parser.error('--apply requires --state, --write-stock requires --apply')
    with open(args.config, encoding='utf-8') as stream:
        cfg = json.load(stream)
    nc = Client(cfg['nc_origin'], os.environ['NC_YD_TOKEN'], '/api/v1/ydisks')
    yd = Client(cfg['ydisks_origin'], os.environ['YDISKS_TOKEN'], '/api/v1')
    if not args.apply:
        return int(bool(Bridge(cfg, nc, yd).run()))
    import fcntl
    os.umask(0o077)
    with open(args.state + '.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with closing(sqlite3.connect(args.state)) as db:
            return int(bool(Bridge(cfg, nc, yd, db).run(args.write_stock)))


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        report('stopped', reason=str(error) if isinstance(error, Hold) else type(error).__name__)
        raise SystemExit(2)
