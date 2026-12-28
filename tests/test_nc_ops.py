from contextlib import closing
from datetime import timedelta
import os
import unittest
from unittest.mock import patch

import nc_console
import nc_delivery
import nc_ops
from test_nc_ydisks import YdisksFixture
from ydisks_sandbox import Sandbox


class OpsTests(YdisksFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        env = patch.dict(os.environ, NC_OPS_BOT_TOKEN='', NC_OPS_CHAT_ID='')
        env.start()
        self.addCleanup(env.stop)

    def row(self):
        with closing(self.a.get_conn()) as db:
            return dict(nc_console.state(db))

    def action(self, action, **fields):
        data = dict(action=action, _csrf=self.token, rev=self.row()['rev'], **fields)
        self.assertEqual(self.client.post('/sales/console', data=data).status_code, 303)
        self.assertEqual(self.row()['rev'], data['rev']+1)

    def enable(self, **fields):
        self.action('save', shop='shop1', token='mock', origin='https://shop.invalid', item='i1',
                    price='72', target=self.sku, key='', name='', value='', process_orders=1, **fields)
        self.action('activate', confirm='yes')

    def test_page_and_explicit_ack(self):
        page = '/sales/ops'
        self.assertEqual(self.a.public_app.test_client().get(page).status_code, 404)
        self.assertEqual(self.a.app.test_client().get(page).status_code, 302)
        self.assertEqual(self.client.post(page, data=dict(action='ack')).status_code, 403)
        self.call('orders', self.order)
        self.call('payment', self.paid)
        self.now += timedelta(minutes=31)
        nc_ops.tick(self.a)
        res = self.client.get(page)
        self.assertIn('no-store', res.headers['Cache-Control'])
        self.assertIn('仍未绑定邮箱', res.get_data(as_text=True))
        data = dict(action='ack', id=1, seen=int(self.now.timestamp()), _csrf=self.token)
        self.assertEqual(self.client.post(page, data=data).status_code, 303)
        self.assertEqual(self.client.post(page, data=data).status_code, 409)
        self.assertIn('重新打开', self.client.get(page+'?history=1').get_data(as_text=True))
        self.call('email', self.address)
        nc_ops.tick(self.a)
        self.assertNotIn('重新打开', self.client.get(page+'?history=1').get_data(as_text=True))
        self.send.assert_not_called()

    def test_telegram_claim_and_failure_redaction(self):
        self.queue()
        with self.a.monitor.db() as db:
            db.execute("UPDATE job_logs SET status='failed'")
        nc_delivery.run(self.a, self.now)
        with patch.dict(os.environ, NC_OPS_BOT_TOKEN='123:abc', NC_OPS_CHAT_ID='-123'), \
             patch('nc_ops.telegram', side_effect=TimeoutError('secret')) as notify:
            nc_ops.tick(self.a)
            nc_ops.tick(self.a)
            notify.assert_called_once()
            text = notify.call_args.args[1]
            self.assertIn('部署检查失败', text)
            for secret in ['abc', 'buyer@', 'secret', '192.0.2.', 'machine-private']:
                self.assertNotIn(secret, text)
        self.send.assert_not_called()

    def test_offline_recovery_and_refund_before_mail(self):
        self.enable(check_online=1, follow_up=1)
        shop = Sandbox(dict(cookie_id='shop1'), [], self.now.timestamp(), 'success')
        self.who = dict(order_no='demo-1', buyer_id='buyer')
        shop.remote = dict(cookie_id='shop1', item_id='i1', order_id='demo-1', buyer_id='buyer', status='pending_ship',
                           order_status='pending_ship', quantity='1', amount='72.00', created_at=self.now.isoformat())
        connected = False
        def remote(method, path, data=None):
            if path == '/accounts/runtime-status':
                return {'shop1': dict(connected=connected)}
            return shop.yd(method, path, data)
        with patch.object(nc_console.Client, '__call__', side_effect=remote):
            nc_console.tick(self.a)
            self.assertIn('账号未连接', self.client.get('/sales/ops').get_data(as_text=True))
            connected = True
            for _ in range(3):
                nc_console.tick(self.a)
            self.assertEqual(self.call('status', self.who)['order']['delivery'], 'queued')
            self.assertNotIn('账号未连接', self.client.get('/sales/ops').get_data(as_text=True))
            shop.remote.update(status='refunding', order_status='refunding')
            nc_delivery.run(self.a, self.now)
            self.assertEqual(self.call('status', self.who)['order']['delivery'], 'stopped')
            self.send.assert_not_called()
