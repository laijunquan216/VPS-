from contextlib import closing
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import nc_console as console
import nc_delivery
from test_nc_ydisks import YdisksFixture
from ydisks_sandbox import Sandbox

PAGE = '/sales/console'


class ConsoleTests(YdisksFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.fields = dict(shop='shop1', origin='https://store.example.invalid', token='private-test-token',
                           item='item1', price='72.00', target=self.sku, key='', name='', value='')
        mock = patch.object(console.Client, '__call__', side_effect=AssertionError('no external requests'))
        self.remote = mock.start()
        self.addCleanup(mock.stop)

    def config(self):
        with closing(self.a.get_conn()) as db:
            return dict(console.state(db))

    def post(self, action, **changes):
        data = dict(action=action, _csrf=self.token, rev=str(self.config()['rev']))
        if action == 'save':
            data.update(self.fields)
        data.update(changes)
        r = self.client.post(PAGE, data=data, follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn('no-store', r.headers['Cache-Control'])
        return r.get_data(as_text=True)

    def activate(self):
        self.post('activate', confirm='yes')
        self.assertTrue(self.config()['active'])

    def test_connection_check(self):
        page = PAGE + '/check'
        self.assertEqual(self.a.app.config['SESSION_COOKIE_NAME'], 'nc_panel_session')
        self.assertEqual(self.client.post(page).status_code, 403)
        self.post('save', write_stock='1')
        before = self.config()
        def check(rev=before['rev']):
            return self.client.post(page, data={'rev': rev, '_csrf': self.token})
        self.assertEqual(check(-1).status_code, 409)
        self.remote.assert_not_called()
        self.remote.side_effect = [{'success':True, 'scopes':['items:read','accounts:read']},
                                   {'shop1':{'connected': True}}]
        data = check().get_json()
        self.assertTrue(data['online'])
        self.assertEqual(data['missing'], ['items:manage'])
        self.assertEqual([c.args for c in self.remote.call_args_list],
                         [('GET','/token-info'),('GET','/accounts/runtime-status')])
        self.remote.side_effect = [{'success':True,'scopes':[]}]
        self.assertIn('accounts:read', check().get_json()['missing'])
        self.remote.side_effect = ValueError('private-test-token')
        response = check()
        self.assertEqual(response.status_code,502)
        self.assertNotIn(b'private-test-token',response.data)
        self.assertEqual(before,self.config())

    def test_private_and_inert(self):
        self.assertEqual(self.a.public_app.test_client().get(PAGE).status_code, 404)
        self.assertEqual(self.a.app.test_client().get(PAGE).status_code, 302)
        for url in (PAGE, PAGE + '/specs'):
            self.assertEqual(self.client.post(url, data={'action':'save'}).status_code, 403)
        self.assertIn('自动销售', self.client.get('/sales').get_data(as_text=True))
        with patch.object(self.a.BackgroundScheduler, 'start'):
            jobs = self.a.start_scheduler().get_jobs()
            self.assertEqual(len([j for j in jobs if j.func == console.tick and j.executor == 'ydisks']), 1)
        console.tick(self.a)
        self.remote.assert_not_called()
        self.send.assert_not_called()

    def test_offline_demo_and_saved_config_do_not_touch_real_state(self):
        start = self.call('inventory')
        for case, text in [('success', '未重复发卡'), ('failure', '模拟邮件失败'), ('price', '已拦截')]:
            self.assertIn(text, self.post('simulate', scenario=case))
        self.post('save', process_orders='1', auto_ship='1', write_stock='1')
        before = self.config()
        self.assertIn('item1 · ¥72.00', self.post('simulate', scenario='success'))
        self.assertEqual(self.config(), before)
        self.assertEqual(start, self.call('inventory'))
        self.assertEqual(self.call('identity', dict(buyer_id='buyer'))['orders'], [])
        self.assertFalse(list(Path(self.a.DB_PATH).parent.glob('*.yd-*')))
        self.remote.assert_not_called()
        self.send.assert_not_called()

    def test_drafts_encryption_stale_tabs_and_restore(self):
        html = self.post('save', write_stock='1')
        row = self.config()
        self.assertTrue(self.a.is_encrypted_credential(row['secret']))
        self.assertNotIn(self.fields['token'], html + str(row))
        self.assertIn('配置已变化', self.post('save', rev=0))
        self.assertIn('重新填写', self.post('save', token='', origin='https://other.invalid'))
        self.assertIn('确认启用', self.post('activate'))
        self.assertFalse(self.config()['active'])
        self.post('save', token='', write_stock='1')
        self.assertEqual(self.config()['secret'], row['secret'])
        self.activate()
        self.assertIn('先暂停', self.post('save'))
        backup = self.a.export_backup_payload()
        self.assertNotIn(self.fields['token'], str(backup))
        self.assertNotIn(row['secret'], str(backup))
        self.a.restore_backup_payload(backup)
        self.assertFalse(self.config()['active'])
        self.post('save', token='', forget=1)
        self.assertFalse(self.config()['secret'])
        self.remote.assert_not_called()

    def test_bad_settings_never_replace_previous(self):
        self.post('save')
        old = self.config()
        for bad in [dict(forget='1'), dict(token='enc:fernet:v1:test'),
                    dict(origin='http://remote.invalid'), dict(origin='https://a@bad.invalid'),
                    dict(item='../orders'), dict(price='0'), dict(price='0.001'), dict(price='1e3'),
                    dict(restock='1'), dict(auto_ship='1'), dict(target='g:99'), dict(key='sku:aa'),
                    dict(target='invalid'), {k:[self.fields[k]]*2 for k in ('item','target','key','name','value','price')}]:
            self.post('save', **bad)
            self.assertEqual(self.config(), old, bad)

    def test_live_requires_saved_credentials_and_smtp(self):
        self.post('save', token='', process_orders='1')
        self.assertIn('请配置店铺', self.post('activate', confirm='yes'))
        self.post('save', process_orders='1')
        with self.a.monitor.db() as db:
            db.execute('UPDATE global_config SET notify_email_enabled=0')
        self.assertIn('请先配置并开启邮件通知', self.post('activate', confirm='yes'))
        self.assertFalse(self.config()['active'])
        console.tick(self.a)
        self.remote.assert_not_called()
        self.send.assert_not_called()

    def test_stock_rotates_past_unreachable_listing(self):
        self.add(2, 1)
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET auto_reset=1 WHERE id=2")
        self.post('save', write_stock='1', item=['a', 'b'], target=[self.sku, 'g:2'],
                  key=['', ''], name=['', ''], value=['', ''], price=['72', '72'], manage_dates='1')
        self.activate()
        self.remote.side_effect = TimeoutError()
        for pos, item in [(1, 'a'), (2, 'b'), (1, 'a')]:
            console.tick(self.a)
            report = json.loads(self.config()['report'])
            self.assertEqual(report['turn'], dict(position=pos, item=item, total=2))
            self.assertEqual(report['errors'], 1)
            self.assertEqual(self.remote.call_args.args, ('GET', '/items/shop1/' + item + '/stock', None))
        self.assertEqual(self.remote.call_count, 3)
        self.send.assert_not_called()

    def test_stock_only_and_pause(self):
        self.post('save', write_stock='1')
        self.activate()
        calls = []

        def platform(method, path, body=None):
            calls.append((method, path, body))
            return dict(success=True, data=dict(item_id='item1', quantity=3, multi_spec=False, skus=[]))
        self.remote.side_effect = platform
        console.tick(self.a)
        self.assertEqual(calls, [('GET', '/items/shop1/item1/stock', None),
                                 ('PUT', '/items/shop1/item1/stock', dict(quantity=1, expected_quantity=3))])
        self.assertIn('stock_updated', self.config()['report'])
        self.post('pause')
        console.tick(self.a)
        self.assertEqual(len(calls), 2)
        self.send.assert_not_called()

    def test_stop_mid_cycle(self):
        self.post('save', write_stock='1')
        self.activate()

        def stop(method, path, data=None):
            self.post('pause')
            return dict(success=True, data=dict(item_id='item1', quantity=9, multi_spec=False, skus=[]))
        self.remote.side_effect = stop
        console.tick(self.a)
        self.remote.assert_called_once()
        self.assertFalse(self.config()['active'])

    def test_order_switch_with_real_nc_and_mock_delivery(self):
        self.post('save', process_orders='1', auto_ship='1')
        self.activate()
        shop = Sandbox(dict(cookie_id='shop1'), [], self.now.timestamp(), 'success')
        shop.remote = dict(cookie_id='shop1', item_id='item1', order_id='demo-1', buyer_id='buyer',
                           status='pending_ship', order_status='pending_ship', quantity='1', amount='72.00',
                           created_at=self.now.isoformat())
        requests = []

        def platform(method, path, data=None):
            requests.append(path)
            if path.endswith('/nc-consign'):
                self.assertEqual(data['delivery'], 'sent')
                self.send.assert_called_once()
                return dict(success=True, status='shipped')
            return shop.yd(method, path, data)
        self.remote.side_effect = platform
        for _ in range(3):
            console.tick(self.a)
        self.assertEqual(self.call('status', dict(order_no='demo-1', buyer_id='buyer'))['order']['delivery'], 'queued')
        self.send.assert_not_called()
        nc_delivery.run(self.a, self.now)
        for _ in range(2):
            console.tick(self.a)
        self.assertEqual(requests.count('/orders/demo-1/nc-consign'), 1)
        self.assertFalse(any(p.startswith('/items') for p in requests))
        self.send.assert_called_once()
        self.assertNotIn('demo@example.invalid', self.config()['report'])

    def test_spec_read_is_explicit_and_minimal(self):
        self.post('save')
        self.remote.assert_not_called()
        self.remote.side_effect = None
        self.remote.return_value = dict(success=True, data=dict(item_id='item1', skus=[
            dict(key='sku:a', spec_name='类型', spec_value='A', price_cents=7200, quantity=3, private='hidden')]))
        r = self.client.post(PAGE+'/specs', data=dict(_csrf=self.token, rev=self.config()['rev'], item='item1'))
        self.assertEqual(r.json['skus'][0]['key'], 'sku:a')
        self.assertNotIn('hidden', str(r.json))
        self.remote.assert_called_once_with('GET', '/items/shop1/item1/stock')
        self.post('save', key='sku:a', name='类型', value='A')
        self.assertEqual(json.loads(self.config()['settings'])['bindings'][0]['stock_key'], 'sku:a')

    def test_calendar_switch_and_report(self):
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET is_rented=1,auto_reset=1,renter_name='prev'")
        self.post('save', target='g:1', write_stock=1, manage_dates=1)
        self.assertIn('2027-01-26', self.post('simulate', scenario='success'))
        self.activate()
        row = dict(key='sku:a', spec_name='起租日期', spec_value='NC·2026-12-01', price_cents=7200, quantity=0)
        self.remote.side_effect = [dict(success=True, data=dict(item_id='item1', multi_spec=True,
            skus=[row, dict(row, key='sku:b',spec_value='NC·2026-12-02')])), dict(success=True, status='updated')]
        console.tick(self.a)
        method, path, plan = self.remote.call_args.args
        self.assertEqual((method,path), ('PUT','/items/shop1/item1/nc-specs'))
        self.assertEqual(plan['add'][0]['value'], 'NC·2027-01-26')
        self.assertEqual(plan['remove'], ['sku:a'])
        self.assertIn('dates_updated', self.config()['report'])

    def test_pool_order(self):
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
        self.post('save',target='p:1',process_orders='1')
        self.activate()
        shop = Sandbox(dict(cookie_id='shop1'), [], self.now.timestamp(), 'success')
        shop.remote = dict(cookie_id='shop1', item_id='item1', order_id='demo-1', buyer_id='buyer',
                           status='pending_ship', order_status='pending_ship', quantity='1', amount='72.00',
                           created_at=self.now.isoformat())
        self.remote.side_effect=shop.yd
        for _ in range(2):
            console.tick(self.a)
        with closing(self.a.get_conn()) as db:
            self.assertEqual([r[0] for r in db.execute('SELECT server_id FROM nc_orders')],[2])
        self.send.assert_not_called()

    def test_pool_sync_and_conflicts(self):
        self.add()
        self.add(rented=1)
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
        self.post('save',target='p:1',key='sku:k',name='日',value='1')
        self.assertEqual(self.config()['rev'],0)
        self.post('save',target=['p:1',self.sku],item=['ii','jj'],key=['',''],name=['',''],
                  value=['',''],price=['72','72'])
        self.assertEqual(self.config()['rev'],0)
        self.post('save',target='p:1',write_stock='1')
        self.activate()
        self.remote.side_effect=lambda *args: dict(success=True,data=dict(
            item_id='item1',quantity=3,multi_spec=False,skus=[]))
        console.tick(self.a)
        self.assertEqual(self.remote.call_args.args[-1],dict(quantity=2,expected_quantity=3))

    def test_pool_sold_quote_never_reassigned(self):
        from ydisks_bridge import digest
        self.post('save',target='p:1',process_orders='1')
        self.activate()
        shop = Sandbox(dict(cookie_id='shop1'), [], self.now.timestamp(), 'success')
        shop.remote = dict(cookie_id='shop1',item_id='item1',order_id='demo-1',buyer_id='buyer',
            status='pending_ship',order_status='pending_ship',quantity='1',amount='72.00',
            created_at=self.now.isoformat())
        with self.a.monitor.db() as db:
            db.execute('INSERT INTO nc_offer VALUES(?,?,?,?,?,?,?,?)',('shop1','item1',digest('buyer'),
                '1/stock/0/111',7200,2,int(self.now.timestamp()),self.config()['rev']))
        self.remote.side_effect=shop.yd
        console.tick(self.a)
        self.assertIn('报价已变化',str(json.loads(self.config()['report'])['notes']))
        with self.a.monitor.db() as db:
            db.execute('DELETE FROM nc_offer')
        console.tick(self.a)
        with closing(self.a.get_conn()) as db:
            self.assertFalse(db.execute('SELECT 1 FROM nc_orders').fetchone())
        self.send.assert_not_called()

    def test_pool_later_quote_pins_order(self):
        from ydisks_bridge import digest
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
        self.post('save',target='p:1',process_orders='1')
        self.activate()
        with self.a.monitor.db() as db:
            db.execute('INSERT INTO nc_offer VALUES(?,?,?,?,?,?,?,?)',('shop1','item1',digest('buyer'),
                self.sku,7200,2,int(self.now.timestamp()),self.config()['rev']))
        shop=Sandbox(dict(cookie_id='shop1'),[],self.now.timestamp(),'success')
        shop.remote=dict(cookie_id='shop1',item_id='item1',order_id='demo-1',buyer_id='buyer',
            status='pending_ship',order_status='pending_ship',quantity='1',amount='72.00',
            created_at=self.now.isoformat())
        self.remote.side_effect=shop.yd
        console.tick(self.a)
        with closing(self.a.get_conn()) as db:
            self.assertEqual([r[0] for r in db.execute('SELECT server_id FROM nc_orders')],[1])
        self.send.assert_not_called()
