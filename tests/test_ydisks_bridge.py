from datetime import timedelta
import json
import sqlite3
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import nc_delivery as mail
import nc_ydisks as api
from test_nc_ydisks import YdisksFixture
from ydisks_bridge import Bridge, Client, Hold, stock_plan


class AdapterTests(YdisksFixture, unittest.TestCase):
    """Real NC endpoints and delivery worker, fake platform and SMTP only."""

    def setUp(self):
        super().setUp()
        self.cfg = dict(cookie_id='shop1', since=self.now.isoformat(),
                        bindings=[dict(item_id='i1', amount_cents=7200, sku=self.sku)])
        self.remote = dict(order_id='001', buyer_id='u1', item_id='i1', cookie_id='shop1',
                           status='pending_ship', order_status='pending_ship', quantity='1',
                           amount='72.00', created_at=self.now.isoformat())
        self.session = dict(account_id='shop1', chat_id='c1', peer_user_id='u1',
                            account_role='seller', buyer_user_id='u1', role_item_id='i1',
                            handoff=dict(explicit=False, paused=False))
        self.stock = dict(item_id='i1', multi_spec=False, quantity=3, skus=[])
        self.events, self.calls, self.inbox, self.writes = [], [], [], []
        self.timeout = self.lose_ack = False
        self.reopen()

    def reopen(self):
        if hasattr(self, 'db'):
            self.db.close()
        self.db = sqlite3.connect(self.a.DB_PATH + '.bridge')
        self.addCleanup(self.db.close)
        self.bridge = self.make(self.db)

    def make(self, db=None):
        return Bridge(self.cfg, self.nc, self.yd, db,
                      lambda event, **data: self.events.append((event, data)),
                      lambda: self.now.timestamp())

    def nc(self, method, path, data):
        self.calls.append((method, path))
        if self.lose_ack and path == '/ack':
            raise TimeoutError()
        r = self.a.app.test_client().open(api.PREFIX + path, method=method, json=data,
                                         headers={'Authorization': 'Bearer ' + self.key})
        return r.json

    def yd(self, method, path, data=None):
        self.calls.append((method, path))
        url = urlsplit(path)
        if url.path == '/orders':
            self.assertEqual(parse_qs(url.query), dict(cookie_id=['shop1'], status=['pending_ship'],
                                                      page=['1'], page_size=['50']))
            rows = [self.remote] if self.remote['status'] == 'pending_ship' else []
            return dict(success=True, data=rows, page=1, total_pages=1)
        if path == '/orders/001':
            return dict(success=True, data=self.remote)
        if path == '/items/shop1/i1/stock':
            if method == 'PUT':
                self.writes.append(data)
                self.stock['quantity'] = data['quantity']
            return dict(success=True, data=self.stock)
        if url.path == '/chat/sessions':
            return dict(sessions=[self.session], has_more=False)
        if url.path == '/chat/messages' and method == 'GET':
            self.assertEqual(parse_qs(url.query)['chat_id'], ['c1'])
            return dict(messages=self.inbox[::-1], has_more=False)
        self.assertEqual((method, path), ('POST', '/chat/messages'))
        self.assertEqual(data['peer_user_id'], 'u1')
        self.assertEqual(data['item_id'], 'i1')
        self.message(data['text'], direction='outgoing', sender_id='seller', status='sent')
        if self.timeout:
            raise TimeoutError()
        return dict(message=self.inbox[-1])

    def message(self, text, **overrides):
        msg = dict(account_id='shop1', chat_id='c1', id=len(self.inbox)+1, direction='incoming',
                   status='received', sender_id='u1', message_type='text', content=text)
        self.inbox.append(dict(msg, **overrides))

    def submit(self):
        self.bridge.run()
        self.message(self.inbox[-1]['content'].split('「')[1].split('」')[0].replace(
            '你的邮箱地址', 'buyer@example.org'))
        self.bridge.run()
        self.assertIn('b***@example.org', self.inbox[-1]['content'])
        self.message(self.inbox[-1]['content'].split('「')[1].split('」')[0])
        self.bridge.run()
        self.assertEqual(self.call('status', self.who)['order']['delivery'], 'queued')

    def test_preview_and_explicit_downward_write(self):
        self.assertEqual(self.make().run(), 0)
        self.assertTrue(all(method == 'GET' for method, path in self.calls))
        self.assertFalse(self.inbox)
        self.remote['status'] = 'processing'
        self.bridge.run()
        self.assertFalse(self.writes)
        self.bridge.run(write_stock=True)
        self.assertEqual(self.writes, [dict(quantity=1, expected_quantity=3)])

    def test_end_to_end_restart_and_lost_ack(self):
        self.submit()
        mail.run(self.a, self.now)
        self.lose_ack = True
        self.bridge.run()
        self.assertTrue(self.call('results')['results'])
        self.reopen()
        self.lose_ack = False
        self.bridge.run()
        self.bridge.run()
        mail.run(self.a, self.now)
        self.send.assert_called_once()
        self.assertEqual(self.send.call_args.args[1], 'buyer@example.org')
        self.assertFalse(self.call('results')['results'])
        self.assertEqual(len(self.inbox), 5)
        self.assertIn('已提交发送', self.inbox[-1]['content'])
        self.assertIn('check_platform_shipment', [e for e, _ in self.events])
        self.assertNotIn('buyer@example.org', json.dumps(self.events) + str(list(self.db.iterdump())))
        self.assertNotIn(self.key, str(list(self.db.iterdump())))
        self.assertFalse(self.writes)

    def test_unsafe_or_unmapped_orders(self):
        original = self.remote
        for bad in [dict(buyer_id=''), dict(cookie_id='other'), dict(is_bargain=1),
                    dict(quantity='2'), dict(order_status='processing'), dict(amount='71.99'),
                    dict(amount='72.001'), dict(spec_value='other'), dict(system_shipped=True),
                    dict(ownership_approval=dict(target_cookie_id='other')),
                    dict(created_at=(self.now - timedelta(minutes=1)).isoformat())]:
            self.remote = dict(original, **bad)
            self.bridge.run()
        self.assertFalse(self.inbox)
        self.assertFalse(self.call('identity', {'buyer_id': 'u1'})['orders'])

    def test_wrong_shop_and_duplicate_bindings(self):
        self.key = self.issue('other')
        with self.assertRaisesRegex(Hold, 'wrong_shop'):
            self.bridge.run()
        self.assertEqual(self.calls, [('GET', '/inventory')])
        self.cfg['bindings'].append(dict(self.cfg['bindings'][0], item_id='other'))
        with self.assertRaises(Hold):
            self.make()

    def test_session_and_sender_checks(self):
        good = self.session
        for bad in [dict(handoff={}), dict(handoff=dict(paused=True)), dict(account_role='buyer'),
                    dict(peer_user_id='u2'), dict(role_item_id='i2'), dict(account_id='other')]:
            self.session = dict(good, **bad)
            self.bridge.run()
            self.assertFalse(self.inbox)
        self.session = good
        self.bridge.run()
        msg = self.inbox[-1]['content'].split('「')[1].split('」')[0].replace(
            '你的邮箱地址', 'buyer@example.org')
        for bad in [dict(sender_id='u2'), dict(chat_id='c2'), dict(account_id='other'),
                    dict(message_type='system'), dict(direction='outgoing'), dict(id=1)]:
            self.message(msg, **bad)
        self.bridge.run()
        self.assertEqual(len(self.inbox), 7)
        self.message(msg)
        self.bridge.run()
        self.message('确认 WRONG')
        self.bridge.run()
        self.assertIsNone(self.call('status', self.who)['order']['delivery'])
        self.message(self.inbox[-2]['content'].split('「')[1].split('」')[0])
        self.inbox[-4]['content'] = msg.replace('buyer', 'another')
        self.bridge.run()
        self.assertIsNone(self.call('status', self.who)['order']['delivery'])

    def test_no_resend_after_timeout(self):
        self.timeout = True
        self.bridge.run()
        self.reopen()
        self.timeout = False
        self.bridge.run()
        self.assertEqual(len(self.inbox), 1)
        self.assertIn('message_uncertain', str(self.events))

    def test_dispute_while_queued(self):
        self.submit()
        self.remote.update(status='refunding', order_status='refunding')
        self.bridge.run()
        self.remote.update(status='pending_ship', order_status='pending_ship')
        self.bridge.run()
        mail.run(self.a, self.now)
        x = self.call('status', self.who)['order']
        self.assertEqual((x['payment'], x['delivery']), ('paid_review', 'stopped'))
        self.assertTrue(self.a.get_server(1)['is_rented'])
        self.send.assert_not_called()

    def test_review_while_sending(self):
        self.submit()
        def submit(*args):
            self.call('payment', dict(self.paid, status='review'))
            return 'retry', 'temporary'
        self.send.side_effect = submit
        mail.run(self.a, self.now)
        mail.run(self.a, self.now + timedelta(minutes=3))
        self.send.assert_called_once()
        self.assertEqual(self.call('status',self.who)['order']['delivery'], 'stopped')

    def test_uncertain_no_success_notification(self):
        self.submit()
        self.send.return_value = ('uncertain', 'lost')
        mail.run(self.a, self.now)
        self.bridge.run()
        self.assertEqual(len(self.inbox), 4)
        self.assertIn('check_delivery', str(self.events))

    def test_stock_conflict_no_blind_retry(self):
        self.remote['status'] = 'processing'
        def conflict(method, path, data=None):
            if method == 'PUT':
                self.writes.append(data)
                raise Hold('http_409')
            return self.yd(method, path, data)
        self.bridge.yd = conflict
        self.assertEqual(self.bridge.run(write_stock=True), 1)
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.stock['quantity'], 3)

    def test_interrupted_order_replays_only_same_sku(self):
        def interrupted(method, path, data=None):
            resp = self.nc(method, path, data)
            if path == '/orders':
                raise TimeoutError()
            return resp
        self.bridge.nc = interrupted
        self.bridge.run()
        self.assertEqual(self.call('status', self.who)['order']['state'], 'held')
        self.reopen()
        self.bridge.run()
        self.assertEqual(self.call('status', self.who)['order']['state'], 'confirmed')
        self.assertEqual(len(self.inbox), 1)

    def test_review_restore_and_replayed_paid(self):
        self.submit()
        review = dict(self.paid, status='review')
        self.call('payment', review)
        payload = self.a.export_backup_payload()
        with self.a.monitor.db() as db:
            db.execute('DELETE FROM nc_delivery')
            db.execute('DELETE FROM nc_yd_orders')
        self.a.restore_backup_payload(payload)
        self.assertEqual(self.call('payment', review), self.call('payment', self.paid))
        self.call('email', self.address, 409)
        self.assertTrue(self.call('payment', self.paid)['order']['review'])

    def test_changed_status_before_email_submission(self):
        self.bridge.run()
        self.message('邮箱 ' + self.db.execute("SELECT code FROM prompts").fetchone()[0]
                     + ' buyer@example.org')
        self.bridge.run()
        self.message('确认 ' + self.db.execute("SELECT code FROM prompts WHERE stage='check'").fetchone()[0])
        changed = dict(self.remote, status='cancelled', order_status='cancelled')
        with patch.object(self.bridge, 'detail', side_effect=[self.remote, changed]):
            self.bridge.run()
        self.assertEqual(self.call('status', self.who)['order']['payment'], 'paid_review')
        self.assertIsNone(self.call('status', self.who)['order']['delivery'])

    def test_sold_out_never_grabs_later_stock(self):
        self.call('orders', dict(self.order, order_no='002'))
        self.bridge.run()
        self.call('payment', dict(self.paid, order_no='002', status='cancelled'))
        self.reopen()
        self.bridge.run()
        self.assertIn('order_blocked', str(self.events))
        self.assertEqual(self.call('inventory')['items'][0]['quantity'], 1)
        self.assertFalse(self.inbox)

    def test_no_inventory_clear(self):
        self.bridge.run(write_stock=True)
        self.assertIn('manual_delist', str(self.events))
        self.assertFalse(self.writes)
        self.bridge.nc = lambda *args: dict(shop='shop1', ok=True, items=[], version='bad',
                                           as_of=int(self.now.timestamp()))
        with self.assertRaises(Hold):
            self.bridge.run(write_stock=True)
        self.assertFalse(self.writes)


class MappingTests(unittest.TestCase):
    def test_multi_spec_cas_preserves_unmapped(self):
        row = dict(key='a', spec_name='日期', spec_value='1月6日', price_cents=7200, quantity=3)
        item = dict(multi_spec=True, skus=[row, dict(row, key='b', spec_value='1月7日', quantity=2)])
        bindings = {'a': dict(row, amount_cents=7200, sku='nc-a')}
        self.assertEqual(stock_plan(item, bindings, {}), dict(skus=[
            dict(key='a', expected_quantity=3, quantity=0),
            dict(key='b', expected_quantity=2, quantity=2)]))
        self.assertIsNone(stock_plan(item, bindings, {'nc-a': 5}))
        for key, value in [('price_cents', 100), ('spec_value', 'other'), ('key','c')]:
            with self.assertRaises(Hold):
                stock_plan(dict(item, skus=[dict(row, **{key: value})]), bindings, {})

    def test_refuse_unsafe_endpoints(self):
        for host in ('http://example.org', 'https://user@host', 'https://host?x=1', 'https://host/x'):
            with self.assertRaises(Hold):
                Client(host, 'example', '/api/v1')
