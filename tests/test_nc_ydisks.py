from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import timedelta
import re
import unittest
from unittest.mock import patch

import nc_delivery as mail
import nc_orders as orders
import nc_ydisks as yd
from test_nc_sales import SalesFixture


class YdisksFixture(SalesFixture):
    def setUp(self):
        super().setUp()
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email=''")
            db.execute("""UPDATE global_config SET notify_email_enabled=1,
                          smtp_host='smtp.invalid',smtp_from='panel@example.org'""")
        self.a.save_log(1, 'success', self.a.extract_summary(self.a.get_server(1), '完成'), '完成')
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(orders, 'clock', side_effect=lambda p: self.now))
        self.send = stack.enter_context(patch.object(mail, 'smtp_submit', return_value=('sent', 'accepted')))
        self.key = self.issue()
        self.who = dict(order_no='001', buyer_id='u1')
        self.sku = self.call('inventory')['items'][0]['sku']
        self.order = dict(self.who, amount_cents=7200, sku=self.sku)
        self.paid = dict(self.who, amount_cents=7200, status='paid')
        self.address = dict(self.who, verified=True, email='buyer@example.org')

    def issue(self, shop='shop1', scope='orders'):
        r = self.client.post('/sales/ydisks', data=dict(_csrf=self.token, action='issue', shop=shop, scope=scope))
        self.assertEqual(r.status_code, 200)
        self.assertIn('no-store', r.headers['Cache-Control'])
        return re.search(r'value="(yd_[\w-]+)"', r.get_data(as_text=True))[1]

    def call(self, action, data=None, code=200, key=None):
        r = self.a.app.test_client().open(yd.PREFIX + '/' + action,
            method='GET' if data is None else 'POST', json=data,
            headers={'Authorization': 'Bearer ' + (self.key if key is None else key)})
        self.assertEqual(r.status_code, code, r.data[:300])
        self.assertIn('no-store', r.headers['Cache-Control'])
        for secret in ('secret-password','192.0.2.', 'machine-private', 'buyer@example.org', self.key):
            self.assertNotIn(secret, r.get_data(as_text=True))
        self.assertEqual(r.json['ok'], code == 200)
        return r.json

    def queue(self):
        self.call('orders', self.order)
        self.call('payment', self.paid)
        return self.call('email', self.address)['order']


class YdisksTests(YdisksFixture, unittest.TestCase):
    def test_access_controls(self):
        self.assertEqual(self.a.public_app.test_client().get(yd.PREFIX+'/inventory').status_code, 404)
        self.assertEqual(self.a.app.test_client().get('/sales/ydisks').status_code, 302)
        self.assertEqual(self.client.post('/sales/ydisks', data={'action':'issue'}).status_code, 403)
        self.assertNotIn(self.key, self.client.get('/sales/ydisks').get_data(as_text=True))
        self.call('inventory', key='', code=401)
        page = self.client.post('/sales/settings', data=dict(_csrf=self.token, action='issue',
                                                            name='reader', scope='all'))
        reader = re.search(r'ncs_[a-zA-Z0-9_-]{43}', page.get_data(as_text=True))[0]
        self.call('orders', self.order, key=reader, code=401)
        self.assertEqual(self.a.app.test_client().get('/api/v1/sales/inventory',
                         headers={'Authorization': 'Bearer ' + self.key}).status_code, 401)
        ro = self.issue(scope='inventory')
        self.call('inventory', key=ro)
        self.call('results', key=ro, code=403)
        self.call('orders', self.order, 403, ro)
        self.call('inventory?shop=1', code=400)
        self.client.post('/sales/ydisks', data=dict(_csrf=self.token, action='revoke', id=1))
        self.call('inventory', code=401)

    def test_strict_input(self):
        response = self.a.app.test_client().post(yd.PREFIX + '/identity', content_type='application/json',
            data='{"buyer_id":"u1","buyer_id":"u2"}', headers={'Authorization': 'Bearer ' + self.key})
        self.assertEqual(response.status_code, 400)
        for data in [[], {}, dict(self.order, shop='x'), dict(self.order, quantity=2),
                     dict(self.order, amount_cents=True), dict(self.order, amount_cents=9.1),
                     dict(self.order, amount_cents=0), dict(self.order,buyer_id=' nick name')]:
            self.call('orders', data, 400)
        self.call('orders', dict(self.order, sku='x'*5000), 413)
        self.call('orders', dict(self.order, sku='missing'), 409)
        self.assertIsNone(self.call('identity', dict(buyer_id='u1'))['customer_id'])

    def test_stock_and_concurrent_orders(self):
        stock = self.call('inventory')
        self.assertEqual(stock['items'][0]['quantity'], 1)
        def buy(i):
            return self.a.app.test_client().post(yd.PREFIX+'/orders', json=dict(self.order,order_no=str(i)),
                headers={'Authorization':'Bearer '+self.key}).status_code
        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(sorted(pool.map(buy, range(4))), [200,409,409,409])
        self.assertFalse(self.call('inventory')['items'])
        self.now += timedelta(minutes=16)
        self.assertEqual(stock['version'], self.call('inventory')['version'])

    def test_identity_and_other_shop(self):
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email=''")
        self.assertEqual(self.call('inventory')['items'][0]['quantity'], 2)
        self.call('orders', self.order)
        other = self.issue('other')
        self.call('status', self.who, 404, other)
        self.call('payment', dict(self.paid, buyer_id='u2'), 404)
        self.call('orders', dict(self.order, buyer_id='u2'), 409)
        self.call('orders', dict(self.order, amount_cents=1), 409)
        self.call('orders', self.order, key=other)
        self.assertNotEqual(self.call('identity', dict(buyer_id='u1'))['customer_id'],
                            self.call('identity', dict(buyer_id='u1'), key=other)['customer_id'])
        self.assertFalse(self.call('inventory')['items'])

    def test_existing_manual_order_is_not_adopted(self):
        with self.a.monitor.db() as db:
            slot = next(iter(orders.options(self.a, db, self.now)))
        orders.change(self.a, dict(action='create', channel='闲鱼', shop='shop1', buyer='u1',
                                   number='001', amount='72', slot=slot))
        self.call('orders', self.order, 409)
        self.call('payment', self.paid, 404)
        self.assertFalse(self.call('identity', dict(buyer_id='u1'))['orders'])

    def test_delivery_result_retry_ack(self):
        first = self.call('orders', self.order)
        self.now += timedelta(minutes=1)
        self.assertEqual(first, self.call('orders', self.order))
        self.call('email', self.address, 409)
        self.call('payment', dict(self.paid, amount_cents=1), 409)
        with self.assertRaises(orders.Conflict):
            orders.change(self.a, dict(action='confirm', paid='1', id='1'))
        self.assertEqual(self.call('payment', self.paid), self.call('payment', self.paid))
        self.call('payment', dict(self.paid, status='pending'), 409)
        self.call('payment', dict(self.paid, status='cancelled'), 409)
        self.call('email', dict(self.address,verified=False), 400)
        self.call('email', dict(self.address,email='a@b'), 400)
        self.call('email', dict(self.address,buyer_id='u2'), 404)
        self.assertEqual(self.queue()['delivery'], 'queued')
        self.call('email', dict(self.address,email='other@example.org'), 409)
        self.assertFalse(self.call('results')['results'])
        mail.run(self.a, self.now)
        self.assertEqual(self.queue()['delivery'], 'sent')
        mail.run(self.a, self.now)
        self.send.assert_called_once()
        self.assertEqual(self.send.call_args.args[1], self.address['email'])
        event = self.call('results')['results'][0]
        self.assertEqual(event, self.call('status', self.who)['order'])
        self.assertFalse(self.call('results', key=self.issue('other'))['results'])
        self.call('ack', dict(self.who,revision=event['revision']-1), 409)
        for _ in range(2):
            self.call('ack', dict(self.who,revision=event['revision']))
        self.assertFalse(self.call('results')['results'])
        self.assertIn('Ydisks · 已付款',self.client.get('/sales/orders').get_data(as_text=True))

    def test_cancel_and_late_payment(self):
        self.call('orders', self.order)
        self.call('payment', dict(self.paid, status='cancelled'))
        self.assertTrue(self.call('inventory')['items'])
        self.assertTrue(self.call('payment', self.paid)['order']['review'])
        self.call('email', self.address, 409)
        self.assertFalse(self.a.get_server(1)['is_rented'])

    def test_expiry_resold_safely(self):
        self.call('orders', self.order)
        self.now += timedelta(minutes=15)
        self.assertEqual(self.call('status', self.who)['order']['state'],'expired')
        self.call('orders', dict(self.order, order_no='002'))
        self.assertEqual(self.call('payment', self.paid)['order']['payment'], 'paid_review')
        self.call('email', self.address, 409)
        self.call('payment', dict(self.paid,order_no='002'))
        identity = self.call('identity',dict(buyer_id='u1'))
        self.assertEqual([o['customer_id'] for o in identity['orders']], [1,1])

    def test_refund_does_not_release_or_resend(self):
        self.queue()
        refund = dict(self.paid, status='refunded')
        result = self.call('payment',refund)
        self.assertEqual(result, self.call('payment',refund))
        self.assertEqual(result['order']['delivery'], 'stopped')
        self.call('payment', self.paid, 409)
        self.call('email', self.address, 409)
        self.assertTrue(self.a.get_server(1)['is_rented'])
        mail.run(self.a, self.now)
        self.send.assert_not_called()

    def test_refund_during_submit(self):
        self.queue()
        def submit(*args):
            self.call('payment', dict(self.paid, status='refunded'))
            return 'retry','temporary'
        self.send.side_effect = submit
        mail.run(self.a, self.now)
        mail.run(self.a, self.now + timedelta(minutes=2))
        self.send.assert_called_once()
        self.assertEqual(self.call('status',self.who)['order']['delivery'], 'stopped')

    def test_retry_revision_and_uncertain(self):
        self.queue()
        self.send.side_effect = [('failed','error'),('uncertain','check')]
        mail.run(self.a, self.now)
        failed = self.call('results')['results'][0]
        old = dict(self.who, revision=failed['revision'])
        self.call('ack', old)
        orders.change(self.a, dict(action='retry', id='1', revision=str(old['revision']), checked='1'))
        mail.run(self.a, self.now)
        self.call('ack', old, 409)
        self.assertEqual(self.call('results')['results'][0]['delivery'],'uncertain')

    def test_future_requires_auto_reset(self):
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET is_rented=1,auto_reset=0,renter_name='prev'")
        self.assertFalse(self.call('inventory')['items'])
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET auto_reset=1")
        self.order['sku'] = self.call('inventory')['items'][0]['sku']
        self.assertEqual(self.queue()['delivery'],'waiting')
        mail.run(self.a, self.now)
        self.send.assert_not_called()

    def test_backup_without_credentials_and_replay(self):
        self.queue()
        payload = self.a.export_backup_payload()
        self.assertNotIn(self.key, str(payload))
        self.assertNotIn(yd.digest(self.key), str(payload))
        with self.a.monitor.db() as db:
            db.execute('DELETE FROM nc_delivery')
            db.execute('DELETE FROM nc_yd_orders')
        self.a.restore_backup_payload(payload)
        self.assertEqual(self.call('status',self.who)['order']['delivery'], 'uncertain')
        mail.run(self.a, self.now)
        self.send.assert_not_called()
        payload = self.a.export_backup_payload()
        payload['sales_ydisks'] = []
        with self.assertRaises(orders.Conflict):
            self.a.restore_backup_payload(payload)

    def test_concurrent_replay(self):
        def replay(i):
            self.call('orders', self.order)
            self.call('payment', self.paid)
            return self.call('email', self.address)['order']

        with ThreadPoolExecutor(4) as pool:
            items = list(pool.map(replay, range(4)))
        self.assertTrue(all(row == items[0] for row in items))
        mail.run(self.a, self.now)
        self.send.assert_called_once()
        self.assertEqual(len(self.call('results')['results']), 1)

    def test_stock_changes_before_payment(self):
        self.call('orders', self.order)
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET is_renewed=1")
        result = self.call('payment', self.paid)['order']
        self.assertEqual(result['payment'], 'paid_review')
        self.call('email', self.address, 409)
        self.assertFalse(self.a.get_server(1)['is_rented'])

    def test_quota_and_output_minimization(self):
        with patch.object(yd.nc_support.Quota, 'allow', return_value=False):
            self.call('inventory', code=429)
        self.queue()
        self.send.return_value = ('failed', 'buyer@example.org')
        mail.run(self.a, self.now)
        self.assertNotIn('reason', self.call('results')['results'][0])
