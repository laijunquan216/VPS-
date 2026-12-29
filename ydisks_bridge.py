"""Optional, single-shop Ydisks adapter. Nothing starts when imported by the panel."""
import argparse
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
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
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from nc_delivery import Invalid, mailbox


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
        # Local Docker publishing must never transit an environment HTTP proxy.
        local = uri.hostname in ('127.0.0.1', '::1')
        self.opener = build_opener(NoRedirect(), ProxyHandler({})) if local else build_opener(NoRedirect())

    def __call__(self, method, path, data=None):
        headers = {'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'}
        background = path.endswith(('/stock', '/nc-specs', '/nc-consign'))
        if background:
            headers['X-NC-Background'] = '1'
        body = json.dumps(data).encode() if data is not None else None
        req = Request(self.root + path, body, headers, method=method)
        try:
            with self.opener.open(req, timeout=120 if background else 10) as response:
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


def day(ts):
    return 'NC·' + datetime.fromtimestamp(ts, timezone(timedelta(hours=8))).date().isoformat()


def pool_matches(pool, sku):
    return (pool.startswith('p:') and sku.startswith(pool[2:]+'/stock/0/')
            and sku.split('/')[-1].isdigit() and sku.count('/')==3)


def accepts(binding, job):
    sku = binding['sku']
    return (sku == job['sku'] or pool_matches(sku,job['sku'])) and binding['amount_cents']==job['cents']


def stock_plan(item, bindings, counts, caps=None):
    """Always submit full quantities. Increases require an explicitly approved cap."""
    def target(old, sku):
        return min(max(old, (caps or {}).get(sku, 0)), counts.get(sku, 0))

    if item['multi_spec'] is False:
        require(len(bindings) == 1 and '' in bindings and not item['skus'], 'spec_mismatch')
        old = quantity(item['quantity'])
        new = target(old, bindings['']['sku'])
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
            new = target(old, b['sku'])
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
        self.split_target = None
        self.send_guide = cfg.get('send_guide') is True
        self.follow_up = cfg.get('follow_up') is True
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
        self.multi_buy = cfg.get('multi_buy') is True and cfg.get('purchase_lock') is True
        self.checkout = self.reserved = None
        self.select_stock = None
        self.pools = set()
        for b in cfg['bindings']:
            pool = b['sku']
            if pool.startswith('p:'):
                require(re.fullmatch(r'p:[1-9][0-9]*',pool) and not b.get('stock_key')
                        and not any(pool_matches(pool,k) for k in skus),'invalid_pool')
                self.pools.add(pool)
        self.calendars = {}
        for c in cfg.get('calendars', []):
            item, gid = ident(c['item_id']), c['group_id']
            require(type(gid) is int and gid > 0 and item not in self.bindings and
                    type(c['amount_cents']) is int and 0 < c['amount_cents'] <= 10**9 and
                    all(v['group_id'] != gid for v in self.calendars.values()) and
                    not any(k.startswith('%d/future/' % gid) for k in skus), 'invalid_calendar')
            self.calendars[item] = c
            self.bindings[item] = {}
        if db is not None:
            require(self.bindings, 'bindings_required')
            db.isolation_level = None
            db.row_factory = sqlite3.Row
            db.executescript("""
                CREATE TABLE IF NOT EXISTS shop(id INTEGER PRIMARY KEY CHECK(id=1), name TEXT);
                CREATE TABLE IF NOT EXISTS stock_cursor(
                  id INTEGER PRIMARY KEY CHECK(id=1), last_item TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS jobs(
                  num TEXT PRIMARY KEY, buyer TEXT, item TEXT, sku TEXT, cents INTEGER,
                  chat TEXT, result TEXT, revision INTEGER, acked INTEGER, done INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS pieces(
                  num TEXT PRIMARY KEY, hold TEXT NOT NULL, units INTEGER NOT NULL,
                  expires INTEGER NOT NULL, created TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS piece_hold ON pieces(hold);
                CREATE TABLE IF NOT EXISTS consign(num TEXT PRIMARY KEY, state TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS date_map(
                  item TEXT,value TEXT,sku TEXT,cents INTEGER,PRIMARY KEY(item,value));
                CREATE TABLE IF NOT EXISTS pending_dates(
                  item TEXT PRIMARY KEY, wanted TEXT NOT NULL, dropped TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS observed(
                  item TEXT,sku TEXT,platform_key TEXT,base INTEGER,candidate INTEGER,since REAL,
                  PRIMARY KEY(item,sku));
                CREATE TABLE IF NOT EXISTS follow_up(num TEXT PRIMARY KEY, started INTEGER NOT NULL);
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
        for pool in self.pools:
            counts[pool] = sum(n for k,n in counts.items() if pool_matches(pool,k))
        if self.reserved:
            for item,n in self.reserved().items():
                pool = self.bindings.get(item,{}).get('',{}).get('sku')
                if pool in self.pools:
                    counts[pool] += n
        for item, c in self.calendars.items():
            self.map_dates(item, c, rows)
        return counts

    def map_dates(self, item, cfg, rows):
        # Keep sold dates for paid reservations that still await their delivery date.
        prefix = '%d/future/' % cfg['group_id']
        cents = cfg['amount_cents']
        mapped = {}
        if self.db is not None:
            for old in self.db.execute('SELECT * FROM date_map WHERE item=?', (item,)):
                require(old['sku'].startswith(prefix) and old['cents'] == cents, 'calendar_changed')
                mapped[old['value']] = old['sku']
        for row in rows:
            if not row['sku'].startswith(prefix):
                continue
            start, end = row['starts'], row['ends']
            require(row['kind'] == 'future' and type(start) is int and type(end) is int and
                    0 < start < end < 253402214400 and row['sku'] == prefix + f'{start}/{end}',
                    'invalid_date')
            value = day(start)
            require(mapped.setdefault(value, row['sku']) == row['sku'], 'ambiguous_date')
        if self.db is not None:
            self.db.executemany('INSERT OR IGNORE INTO date_map VALUES(?,?,?,?)',
                                [(item, v, sku, cents) for v, sku in mapped.items()])
        self.bindings[item] = {v: dict(sku=sku, amount_cents=cents, spec_name='起租日期',
                                       spec_value=v) for v, sku in mapped.items()}

    def calendar_plan(self, item, data, counts):
        require(data['multi_spec'] is True and len(data['skus']) >= 2, 'calendar_template')
        price = self.calendars[item]['amount_cents']
        known, group, seen, expected, remove = self.bindings[item], {}, set(), [], []
        for row in data['skus']:
            key, value, qty = row['key'], row['spec_value'], quantity(row['quantity'])
            require(row['spec_name'] == '起租日期' and row['price_cents'] == price and
                    re.fullmatch(r'NC·[0-9]{4}-[0-9]{2}-[0-9]{2}', value) and
                    datetime.strptime(value[3:], '%Y-%m-%d') and key and key not in group and
                    value not in seen, 'calendar_mismatch')
            seen.add(value)
            expected.append(dict(key=key, value=value, price_cents=price, quantity=qty))
            if value in known:
                group[key] = known[value]
            else:
                require(qty == 0, 'unknown_active_date')
                group[key] = dict(sku='', spec_name='起租日期', spec_value=value, amount_cents=price)
            if qty == 0 and value < day(self.clock()) and not counts.get(group[key]['sku']):
                remove.append(key)
        add = [dict(value=v, price_cents=price, quantity=counts[b['sku']])
               for v, b in sorted(known.items()) if v not in seen and counts.get(b['sku'])
               and int(b['sku'].split('/')[2]) > self.clock()]
        remove = remove[:len(expected) + len(add) - 2]
        return group, dict(expected=expected, add=add, remove=remove)

    def restock_caps(self, item, data, group, counts):
        # A platform-only drop can be an order not yet imported. Never refill that gap.
        caps = {}
        rows = data['skus'] if data['multi_spec'] else [dict(key='', quantity=data['quantity'])]
        for row in rows:
            key, old = row['key'], quantity(row['quantity'])
            sku = group.get(key, {}).get('sku')
            if not sku:
                continue
            n = counts.get(sku, 0)
            prev = self.db.execute('SELECT * FROM observed WHERE item=? AND sku=?', (item, sku)).fetchone()
            base, candidate, since = None, None, self.clock()
            if n == old:
                base = n
            elif n > old and prev and prev['platform_key'] == key and prev['base'] == old:
                base, candidate = old, n
                if prev['candidate'] == n:
                    since = prev['since']
                    if self.clock() - since >= 60:
                        caps[sku] = n
            elif n > old:
                self.emit('check_stock_gap', item=item, sku=sku)
            self.db.execute('INSERT OR REPLACE INTO observed VALUES(?,?,?,?,?,?)',
                            (item, sku, key, base, candidate, since))
        return caps

    def sync(self, item, counts, write):
        path = '/items/%s/%s/stock' % (self.shop, item)
        r = self.yd('GET', path)
        require(r['success'] is True and r['data']['item_id'] == item)
        if self.db is None:
            rows = [{k: row[k] for k in ('key', 'spec_name', 'spec_value', 'price_cents', 'quantity')}
                    for row in r['data']['skus']]
            self.emit('platform_stock', item=item, quantity=r['data']['quantity'], skus=rows)
        data, group = r['data'], self.bindings[item]
        if item in self.calendars:
            group, change = self.calendar_plan(item, data, counts)
            if self.db is not None:
                pending = self.db.execute('SELECT * FROM pending_dates WHERE item=?', (item,)).fetchone()
                if pending:
                    seen = {r['value'] for r in change['expected']}
                    require(seen.issuperset(json.loads(pending['wanted'])) and
                            seen.isdisjoint(json.loads(pending['dropped'])), 'dates_uncertain')
                    self.db.execute('DELETE FROM pending_dates WHERE item=?', (item,))
                    self.emit('dates_verified', item=item)
            if change['add'] or change['remove']:
                self.emit('dates_preview', item=item, plan=change)
                # Lower stale quantities before publishing more dates when possible.
                existing = [(r['quantity'], counts.get(group[r['key']]['sku'], 0))
                            for r in data['skus']]
                remaining = any(min(a, b) > 0 for a, b in existing)
                reduce_first = remaining and any(a > b for a, b in existing)
                if self.manage_dates and not reduce_first and (change['add'] or remaining):
                    require(self.inventory() == counts, 'inventory_changed')
                    wanted = [r['value'] for r in change['add']]
                    dropped = [r['value'] for r in change['expected'] if r['key'] in change['remove']]
                    self.db.execute('INSERT INTO pending_dates VALUES(?,?,?)',
                                    (item, json.dumps(wanted), json.dumps(dropped)))
                    try:
                        updated = self.yd('PUT', path[:-5] + 'nc-specs', change)
                        require(updated['success'] is True and updated['status'] == 'updated')
                    except (Hold, OSError, ValueError, KeyError, TypeError):
                        raise Hold('dates_uncertain') from None
                    self.emit('dates_updated', item=item)
                    return  # Platform allocates new keys. Reread on the next cycle.
        if self.restock:
            # Validate keys, prices and quantities before recording a baseline.
            try:
                stock_plan(data, group, counts)
            except Hold as exc:
                if str(exc) != 'manual_delist':
                    raise
            caps = self.restock_caps(item, data, group, counts)
        else:
            caps = {}
        plan = stock_plan(data, group, counts, caps)
        if plan and write:
            require(self.db is not None)
            if caps or item in self.calendars:
                require(self.inventory() == counts, 'inventory_changed')
            if caps:
                self.db.executemany('DELETE FROM observed WHERE item=? AND sku=?',
                                    [(item, sku) for sku in caps])
            r = self.yd('PUT', path, plan)
            require(r['success'] is True and r['data']['item_id'] == item)
            self.emit('stock_updated', item=item)
        elif plan:
            self.emit('stock_preview', item=item, plan=plan)

    def discover(self, items=None):
        for page in range(1, 21):
            q = urlencode(dict(cookie_id=self.shop, status='pending_ship', page=page, page_size=50))
            r = self.yd('GET', '/orders?' + q)
            require(r['success'] is True and r['page'] == page and isinstance(r['data'], list))
            for row in r['data']:
                if row['cookie_id'] == self.shop and row['item_id'] in (self.bindings if items is None else items):
                    yield ident(row['order_id'])
            if page >= r['total_pages']:
                return
        raise Hold('order_page_limit')

    def detail(self, num):
        r = self.yd('GET', '/orders/' + num)
        require(r['success'] is True)
        o = r['data']
        require('_split' not in o and '_hold' not in o,'invalid_response')
        require(o['order_id'] == num and o['cookie_id'] == self.shop and
                o['status'] == o['order_status'] and
                (not o.get('ownership_approval') or
                 o['ownership_approval']['target_cookie_id'] == self.shop), 'ownership_or_status')
        ident(o['buyer_id'])
        return o

    def binding(self, o):
        require(o['status'] == 'pending_ship' and not o.get('system_shipped') and
                not o.get('is_bargain'), 'manual_order')
        group = self.bindings.get(o['item_id'], {})
        b = next((b for b in group.values() if spec(b) == spec(o)), None)
        require(b is not None, 'unmapped_spec')
        if o['quantity']!='1':
            require(self.multi_buy and b['sku'] in self.pools and
                    o['quantity'] in tuple(map(str,range(2,11))), 'manual_order')
            b = dict(b,amount_cents=b['amount_cents']*int(o['quantity']))
        require(re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,2})?', o['amount']) and
                Decimal(o['amount']) * 100 == b['amount_cents'], 'price_mismatch')
        if b['sku'] in self.pools:
            require(not o.get('spec_name_2') and not o.get('spec_value_2'),'unmapped_spec')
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
        elapsed = 0
        if self.follow_up:
            self.db.execute('INSERT OR IGNORE INTO follow_up VALUES(?,?)', (num, int(self.clock())))
            elapsed = self.clock() - self.db.execute('SELECT started FROM follow_up WHERE num=?', (num,)).fetchone()[0]
            if elapsed >= 1800:
                self.emit('email_timeout', order=num)
                return
        ask = self.prompt(num, 'ask', params,
                          '订单尾号 %s，请回复「邮箱 {code} 你的邮箱地址」，用于接收发货邮件。' % num[-6:])
        if not ask:
            return
        prefix = '邮箱 ' + ask['code'] + ' '
        replies = [m for m in inbox if m['id'] > ask['mid'] and m['content'].startswith(prefix)]
        if replies and self.follow_up:
            replies.sort(key=lambda m: m['id'])
            valid = []
            for m in replies:
                try:
                    mailbox(m['content'][len(prefix):])
                    valid.append(m)
                except Invalid:
                    pass
            if not valid:
                self.prompt(num, 'invalid', params, '邮箱格式不正确，请按原格式重新回复「' + prefix + '你的邮箱地址」。')
                self.emit('email_invalid', order=num)
                return
            require(replies[-1] == valid[-1], 'changed_address')
            replies = valid
        if not replies:
            require(not self.db.execute("SELECT 1 FROM prompts WHERE num=? AND stage='check'",
                                        (num,)).fetchone(), 'missing_address')
            if elapsed >= 600:
                self.prompt(num, 'remind', params, '尚未收到邮箱，请回复「' + prefix + '你的邮箱地址」。')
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
        if check and elapsed >= 600:
            self.prompt(num, 'remind', params, '请核对上方邮箱，正确请回复「确认 ' + check['code'] + '」。')

    def pieces(self,num):
        return self.db.execute("""SELECT * FROM pieces WHERE hold=(
            SELECT hold FROM pieces WHERE num=?) ORDER BY rowid""",(num,)).fetchall()

    def combined(self,numbers,*,shipping=False,parts=None):
        """Rebuild an aggregate exclusively from individually rechecked orders."""
        rows=[self.detail(n) for n in numbers]
        if parts:
            require(all(timestamp(p['created'])==timestamp(r['created_at']) for p,r in zip(parts,rows)),
                    'split_changed')
        first=rows[0]
        require(2<=len(set(numbers))==len(rows)<=10,'split_changed')
        for r in rows:
            require(r['buyer_id']==first['buyer_id'] and r['item_id']==first['item_id']
                    and r['quantity']=='1','split_changed')
        cancelled=next((r for r in rows if r['status'] in ('refunding','cancelled','refunded')),None)
        if cancelled:
            return dict(first,status=cancelled['status'],order_status=cancelled['status'])
        cents=0
        for r in rows:
            check=r
            if shipping and r['status'] in ('shipped','completed'):
                check=dict(r,status='pending_ship',system_shipped=False)
            b=self.binding(check)
            require(b['sku'] in self.pools,'split_changed')
            cents+=b['amount_cents']
        return dict(first,quantity=str(len(rows)),amount=f'{cents//100}.{cents%100:02d}',
                    _split=numbers)

    def purchase_detail(self,num):
        parts=self.pieces(num)
        if not parts:
            return self.detail(num)
        require(self.split_target and len(parts)==parts[0]['units'],'split_changed')
        result=self.combined([p['num'] for p in parts],parts=parts)
        result['_hold']=parts[0]['hold']
        return result

    def collect(self,num,job):
        parts=self.pieces(num)
        if not parts and not job and self.split_target:
            detail=self.detail(num)
            if detail['item_id'] not in self.bindings or not any(
                    b['sku'] in self.pools for b in self.bindings[detail['item_id']].values()):
                return True
            target=self.split_target(detail)
            if not target:
                return True
            hold,units,expires=target
            require(detail['quantity']=='1','split_changed')
            self.binding(detail)
            created=timestamp(detail['created_at'])
            require(self.since<=created<=self.clock()+60 and self.clock()-created<=1800,'outside_window')
            require(self.db.execute('SELECT count(*) FROM pieces WHERE hold=?',(hold,)).fetchone()[0]<units,
                    'split_changed')
            self.db.execute('INSERT INTO pieces VALUES(?,?,?,?,?)',(num,hold,units,expires,detail['created_at']))
            parts=self.pieces(num)
        if not parts:
            return True
        if len(parts)<parts[0]['units']:
            require(self.split_target and self.clock()<parts[0]['expires'],'split_timeout')
            current=self.detail(num)
            require(current['status']=='pending_ship','review_refund')
            require(self.split_target(current)==(parts[0]['hold'],parts[0]['units'],parts[0]['expires']),
                    'split_timeout')
            self.emit('split_wait',order=num)
            return False
        leader=parts[0]['num']
        if leader!=num and not self.db.execute('SELECT 1 FROM jobs WHERE num=?',(leader,)).fetchone():
            self.process(leader)
        return leader==num

    def finish_shipment(self, job, detail):
        parent = job['num']
        parts=self.pieces(parent)
        num=parent
        if parts:
            require(self.split_target and len(parts)==parts[0]['units'],'split_changed')
            numbers=[p['num'] for p in parts]
            detail=self.combined(numbers,shipping=True,parts=parts)
            require(detail.get('_split')==numbers,'review_refund')
            remaining=[n for n in numbers if not self.db.execute(
                "SELECT 1 FROM consign WHERE num=? AND state='confirmed'",(n,)).fetchone()]
            if not remaining:
                self.db.execute("UPDATE jobs SET result='closed' WHERE num=?",(parent,))
                return
            num=remaining[0]
            part=self.detail(num)
            require(part['buyer_id']==job['buyer'] and part['item_id']==job['item'] and
                    part['quantity']=='1' and part['status'] in ('pending_ship','shipped','completed'),
                    'split_changed')
            detail=dict(detail,status='pending_ship',system_shipped=False)
        state = self.db.execute('SELECT state FROM consign WHERE num=?', (num,)).fetchone()
        if not state or not self.enroll:
            self.emit('check_platform_shipment', order=num)
            return
        require(state[0] == 'ready', 'shipment_uncertain')
        if not self.auto_ship:
            self.emit('shipment_deferred', order=num)
            return
        binding = self.binding(detail)
        require(detail['buyer_id'] == job['buyer'] and detail['item_id'] == job['item'] and
                accepts(binding,job), 'order_changed')
        who = dict(order_no=parent, buyer_id=job['buyer'])
        current = self.panel('status', who)['order']
        fields = dict(who, sku=job['sku'], amount_cents=job['cents'], state='confirmed',
                      delivery='sent', payment='paid', revision=job['revision'])
        require(str(current.get('units',1))==detail['quantity'] and current['review'] is False and all(current[k] == v for k, v in fields.items()),
                'check_delivery')
        # Reserve before sending. A crash or ambiguous response requires manual inspection.
        changed = self.db.execute("UPDATE consign SET state='uncertain' WHERE num=? AND state='ready'",
                                  (num,))
        require(changed.rowcount == 1, 'shipment_uncertain')
        self.auto_ship = False  # at most one remote confirmation per round
        name, value = spec(detail)
        body = dict(cookie_id=self.shop, item_id=job['item'], buyer_id=job['buyer'],
                    spec_name=name, spec_value=value, revision=job['revision'],
                    delivery='sent', amount_cents=job['cents'])
        if parts:
            body['amount_cents']=job['cents']//len(parts)
        elif detail['quantity']!='1':
            body['quantity']=detail['quantity']
        try:
            result = self.yd('POST', '/orders/' + num + '/nc-consign', body)
            require(result['success'] is True and result['status'] in ('shipped', 'already_shipped'))
        except (Hold, OSError, ValueError, KeyError, TypeError):
            raise Hold('shipment_uncertain') from None
        self.db.execute("UPDATE consign SET state='confirmed' WHERE num=?", (num,))
        if not parts or len(remaining)==1:
            self.db.execute("UPDATE jobs SET result='closed' WHERE num=?", (parent,))
        self.emit('platform_confirmed', order=num)

    def process(self, num):
        job = self.db.execute('SELECT * FROM jobs WHERE num=?', (num,)).fetchone()
        if job and job['result'] == 'blocked':
            raise Hold('order_blocked')
        if not self.collect(num,job):
            return
        if job and job['done']:
            if job['result'] == 'sent':
                if self.pieces(num):
                    self.finish_shipment(job,None)
                    return
                o = self.detail(num)
                if o['status'] in ('shipped', 'completed') and o['buyer_id'] == job['buyer']:
                    self.db.execute("UPDATE jobs SET result='closed' WHERE num=?", (num,))
                elif o['status'] == 'pending_ship':
                    self.finish_shipment(job, o)
                else:
                    self.emit('check_after_sale', order=num)
            return
        o = self.purchase_detail(num)
        who = dict(order_no=num, buyer_id=o['buyer_id'])
        if job is None:
            require(self.since <= timestamp(o['created_at']) <= self.clock() + 60, 'outside_window')
            require(self.clock() - timestamp(o['created_at']) <= 1800, 'old_order')
            b = self.binding(o)
            require(o['quantity']=='1' or self.checkout,'manual_order')
            sku = b['sku']
            if sku in self.pools:
                counts = self.inventory()
                available = sorted((k for k,n in counts.items() if n and pool_matches(sku,k)),
                                   key=lambda k:int(k.split('/')[-1]))
                try:
                    if self.checkout:
                        sku = self.checkout(o,b)
                    else:
                        require(available,'pool_empty')
                        sku = self.select_stock(o,b,available) if self.select_stock else available[0]
                        require(sku in available,'pool_changed')
                except Hold:
                    # Never attach this payment to a different slot after restocking.
                    self.db.execute('''INSERT INTO jobs(num,buyer,item,sku,cents,result,done)
                        VALUES(?,?,?,?,?,'blocked',1)''',(num,o['buyer_id'],o['item_id'],b['sku'],b['amount_cents']))
                    raise
            self.db.execute('INSERT INTO jobs(num,buyer,item,sku,cents) VALUES(?,?,?,?,?)',
                            (num, o['buyer_id'], o['item_id'], sku, b['amount_cents']))
            if self.enroll:
                self.db.executemany("INSERT INTO consign VALUES(?,'ready')", [(n,) for n in o.get('_split',[num])])
            job = self.db.execute('SELECT * FROM jobs WHERE num=?', (num,)).fetchone()

        def order(route, **fields):
            data = self.panel(route, dict(who, **fields))['order']
            require(all(data[k] == v for k, v in who.items()) and
                    data['sku'] == job['sku'] and data['amount_cents'] == job['cents'], 'nc_mismatch')
            if o['status']=='pending_ship':
                require(str(data.get('units',1))==o['quantity'],'order_changed')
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
            require(accepts(b,job) and detail['quantity']==o['quantity'], 'mapping_changed')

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
                payable(self.purchase_detail(num))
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
                payable(self.purchase_detail(num))
                order('email', email=address, verified=True)
                self.emit('email_submitted', order=num)
        elif state in ('sent', 'failed', 'uncertain', 'stopped'):
            if state == 'sent':
                params, _ = self.chat(job)
                payable(self.purchase_detail(num))
                self.prompt(num, 'receipt', params,
                            '订单尾号 %s 的发货邮件已提交发送，请查收并查看垃圾邮件文件夹。' % num[-6:]
                            + ('使用教程 https://nckc.ljq216.de/docs' if self.send_guide else ''))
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
                self.finish_shipment(dict(job, revision=data['revision']), self.purchase_detail(num))
            else:
                self.db.execute('UPDATE jobs SET acked=revision WHERE num=?', (num,))
        else:
            require(state in ('waiting', 'queued', 'sending', 'retry'), 'unknown_delivery')

    def run(self, write_stock=False, *, auto_ship=False, manage_dates=False, restock=False,
            process_orders=True, sync_stock=True, rotate_stock=False):
        require(process_orders or not auto_ship, 'orders_required')
        require(sync_stock or not write_stock, 'stock_required')
        require(self.db is not None or not (write_stock or auto_ship), 'apply_required')
        require(write_stock or not (manage_dates or restock), 'write_stock_required')
        self.enroll = self.auto_ship = auto_ship
        self.manage_dates, self.restock = manage_dates, restock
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

        if self.db is not None and process_orders:
            # Keep polling queued reservations even when they leave the paid list.
            tracked = dict.fromkeys(row[0] for row in self.db.execute(
                "SELECT num FROM jobs WHERE done=0 OR result='sent' ORDER BY done,rowid"))
            for n,expires in self.db.execute('''SELECT min(num),max(expires) FROM pieces
                    GROUP BY hold HAVING count(*)<max(units)'''):
                if expires>self.clock():
                    tracked[n]=None
                else:
                    self.emit('attention',reason='split_timeout',order=n)
            attempt(lambda: tracked.update(dict.fromkeys(self.discover())), source='orders')
            for num in tracked:
                attempt(lambda: self.process(num), order=num)
            counts = self.inventory()
        if not sync_stock:
            return errors
        targets = list(self.bindings)
        if rotate_stock and self.db is not None and targets:
            # Persist before making a call so a single invalid listing cannot starve others.
            previous = self.db.execute('SELECT last_item FROM stock_cursor WHERE id=1').fetchone()
            index = (targets.index(previous[0])+1) % len(targets) if previous and previous[0] in targets else 0
            self.db.execute('INSERT OR REPLACE INTO stock_cursor VALUES(1,?)', (targets[index],))
            self.emit('stock_turn', item=targets[index], position=index+1, total=len(targets))
            targets = [targets[index]]
        for item in targets:
            if errors:
                self.manage_dates = self.restock = False
            attempt(lambda: self.sync(item, counts, write_stock), item=item)
        return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config')
    parser.add_argument('--apply', action='store_true', help='process orders and chat')
    parser.add_argument('--write-stock', action='store_true', help='enable downward adjustments')
    parser.add_argument('--auto-ship', action='store_true', help='confirm new sent orders via nc:consign')
    parser.add_argument('--manage-dates', action='store_true', help='edit dedicated NC dates via nc:specs')
    parser.add_argument('--restock', action='store_true', help='allow verified NC stock increases')
    parser.add_argument('--state', help='private persistent SQLite file for one shop')
    args = parser.parse_args()
    if (args.manage_dates or args.restock) and not args.write_stock:
        parser.error('--manage-dates and --restock require --write-stock')
    if args.auto_ship and not args.apply:
        parser.error('--auto-ship requires --apply')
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
            return int(bool(Bridge(cfg, nc, yd, db).run(
                args.write_stock, auto_ship=args.auto_ship, rotate_stock=True,
                manage_dates=args.manage_dates, restock=args.restock)))


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        report('stopped', reason=str(error) if isinstance(error, Hold) else type(error).__name__)
        raise SystemExit(2)
