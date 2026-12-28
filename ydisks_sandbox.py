"""Offline exercise of the production Bridge using memory-only ports."""
from contextlib import closing
from datetime import datetime, timezone
import json
import sqlite3

from ydisks_bridge import Bridge, day, digest, require, spec


def sample(now):
    start = int(now) + 86400 * 3
    end = start + 86400 * 31
    cfg = dict(cookie_id='demo', since=datetime.fromtimestamp(now, timezone.utc).isoformat(),
               bindings=[], calendars=[dict(item_id='DEMO-01', amount_cents=7200, group_id=1)])
    items = [dict(sku=f'1/future/{start}/{end}', starts=start, ends=end, quantity=2, kind='future')]
    return cfg, items


class Sandbox:
    def __init__(self, cfg, items, now, scenario):
        self.shop, self.now, self.scenario = cfg['cookie_id'], now, scenario
        self.items = [dict(r) for r in items]
        self.products, self.messages, self.steps = {}, [], []
        self.order = self.remote = None
        self.selections = []

    def nc(self, method, path, data):
        if path == '/inventory':
            return dict(ok=True, shop=self.shop, as_of=int(self.now), items=self.items,
                        version=digest(json.dumps(self.items, sort_keys=True)))
        if path == '/orders':
            require(self.order is None, 'repeat_order')
            self.order = dict(data, payment='pending', state='held', delivery=None, revision=0, review=False)
            self.steps.append('模拟订单已匹配商品、规格与金额，锁定 1 台')
        elif path == '/payment':
            self.order.update(payment='paid', state='confirmed')
            self.steps.append('模拟付款已确认')
        elif path == '/email':
            require(data['email'] == 'demo@example.invalid' and data['verified'], 'wrong_demo_mail')
            self.order.update(delivery='queued', revision=1)
            self.steps.append('模拟买家已确认邮箱，进入模拟队列')
        elif path == '/ack':
            self.steps.append('适配器已确认模拟邮件结果')
        else:
            require(path == '/status')
        return dict(ok=True, order=dict(self.order))

    def yd(self, method, path, data=None):
        if path.startswith('/items/'):
            item = path.split('/')[3]
            product = self.products[item]
            if method == 'GET':
                return dict(success=True, data=product)
            if path.endswith('/nc-specs'):
                add = '、'.join(r['value'][3:] for r in data['add']) or '无'
                self.steps.append(f"{item} · 新增 {add}，移除 {len(data['remove'])} 个模拟过期档期")
                return dict(success=True, status='updated')
            self.steps.append(f"{item} · 模拟库存已按 NC 数量下调")
            return dict(success=True, data=product)
        if path.startswith('/orders?'):
            return dict(success=True, page=1, total_pages=1, data=[self.remote])
        if path == '/orders/demo-1':
            return dict(success=True, data=self.remote)
        if path == '/orders/demo-1/nc-consign':
            require(self.order['delivery'] == 'sent' and self.scenario == 'success')
            self.steps.append('模拟闲鱼已确认发货，未重复发卡')
            return dict(success=True, status='shipped')
        if path.startswith('/chat/sessions?'):
            return dict(sessions=[dict(account_id=self.shop, account_role='seller', chat_id='demo',
                         peer_user_id='buyer', buyer_user_id='buyer', role_item_id=self.remote['item_id'],
                         handoff=dict(explicit=False, paused=False))])
        require(path.startswith('/chat/messages'))
        if method == 'GET':
            return dict(messages=self.messages)
        mid = 2 * len(self.messages) + 1
        if '「' in data['text']:
            reply = data['text'].split('「')[1].split('」')[0].replace('你的邮箱地址', 'demo@example.invalid')
            self.messages.append(dict(account_id=self.shop, chat_id='demo', sender_id='buyer',
                                      direction='incoming', status='received', message_type='text',
                                      id=mid + 1, content=reply))
        return dict(message=dict(account_id=self.shop, chat_id='demo', id=mid, direction='outgoing', status='sent'))

    def prepare(self, bridge):
        counts = bridge.inventory()
        for item, group in bridge.bindings.items():
            rows = []
            for key, binding in group.items():
                name, value = spec(binding)
                if counts.get(binding['sku']):
                    self.selections.append((item, binding))
                if key and item not in bridge.calendars:
                    rows.append(dict(key=key, spec_name=name, spec_value=value, price_cents=binding['amount_cents'],
                                     quantity=counts.get(binding['sku'], 0) + 1))
            if item in bridge.calendars:
                rows = [dict(key='demo'+str(i), spec_name='起租日期', spec_value=day(self.now-i*86400),
                             quantity=0, price_cents=bridge.calendars[item]['amount_cents']) for i in (2, 1)]
            self.products[item] = dict(item_id=item, multi_spec=bool(rows), skus=rows,
                                       quantity=sum(r['quantity'] for r in rows) if rows else counts.get(group['']['sku'], 0)+1)

    def run(self, cfg, flags):
        errors = []

        def emit(event, **fields):
            if event == 'attention':
                errors.append(fields['reason'])
            if event == 'check_platform_shipment':
                self.steps.append('闲鱼确认已关闭，留给卖家处理')
            if event == 'check_delivery':
                self.steps.append('模拟邮件失败，未向闲鱼确认发货')
            if event == 'dates_preview' and not flags['manage_dates']:
                self.steps.append('档期增删已关闭，仅预览')

        with closing(sqlite3.connect(':memory:')) as state:
            bridge = Bridge(cfg, self.nc, self.yd, state, emit, lambda: self.now)
            self.prepare(bridge)
            if flags['write_stock']:
                bridge.run(process_orders=False, write_stock=True, manage_dates=flags['manage_dates'],
                           restock=flags['restock'])
            else:
                self.steps.append('库存回写已关闭')
            if flags['process_orders'] and self.selections:
                item, binding = self.selections[0]
                name, value = spec(binding)
                price = binding['amount_cents'] + int(self.scenario == 'price')
                label = f'{item} {value}'.strip()
                self.steps.append(f'模拟下单 · {label} · ¥{price//100}.{price%100:02d}')
                self.remote = dict(cookie_id=self.shop, item_id=item, order_id='demo-1', buyer_id='buyer',
                                   status='pending_ship', order_status='pending_ship', quantity='1',
                                   amount=f'{price//100}.{price%100:02d}', spec_name=name, spec_value=value,
                                   created_at=datetime.fromtimestamp(self.now, timezone.utc).isoformat())
                for _ in range(4):
                    if bridge.run(auto_ship=flags['auto_ship'], sync_stock=False):
                        if self.scenario == 'price' and errors[-1] == 'price_mismatch' and not self.order:
                            self.steps.append('成交价相差 0.01 元，已拦截，未创建订单')
                            errors.pop()
                        break
                    if self.order and self.order['delivery'] == 'queued':
                        self.order.update(delivery='failed' if self.scenario == 'failure' else 'sent', revision=2)
                        if self.scenario == 'success':
                            self.steps.append('模拟邮件已发送，适配器将通知买家查收')
            else:
                self.steps.append('自动发货已关闭' if not flags['process_orders'] else '当前没有可售档期，跳过订单')
        return self.steps, errors
