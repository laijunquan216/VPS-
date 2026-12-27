import re
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from unittest.mock import patch

import nc_orders as orders
import nc_sales
from test_nc_sales import SalesFixture


class OrderTests(SalesFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.sid = self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email=''")
        mock = patch.object(orders, 'clock', side_effect=lambda panel: self.now)
        mock.start()
        self.addCleanup(mock.stop)
        self.path = '/sales/orders'
        self.data = dict(channel='闲鱼', shop='001', number='00020', buyer='buyer-001',
                         slot=self.slot(), action='create', alias='老客户', amount='72.50')

    def slot(self, sid=None):
        with self.a.monitor.db() as db:
            return next(k for k in orders.options(self.a, db, self.now) if k.startswith(f'{sid or self.sid}/'))

    def one(self, table='nc_orders', pk=1):
        with self.a.monitor.db() as db:
            return dict(db.execute(f'SELECT * FROM {table} WHERE id=?', (pk,)).fetchone())

    def act(self, action='create', oid=1, **data):
        return orders.change(self.a, dict(self.data, action=action, id=str(oid), **data))

    def test_auth_csrf_and_scoped_token(self):
        remote = self.a.app.test_client()
        self.assertEqual(remote.get(self.path).status_code, 302)
        self.assertEqual(self.a.public_app.test_client().get(self.path).status_code, 404)
        self.assertEqual(self.client.post(self.path, data=self.data).status_code, 403)
        response = self.client.post('/sales/settings', data=dict(_csrf=self.token, action='issue',
                                                                name='readonly', scope='all'))
        headers = {'Authorization': 'Bearer ' + re.search(r'ncs_[a-zA-Z0-9_-]{43}', response.text)[0]}
        self.assertEqual(remote.post(self.path, data=self.data, headers=headers).status_code, 302)
        self.assertEqual(remote.post('/api/v1/sales/orders', headers=headers).status_code, 404)
        self.assertEqual(self.client.post(self.path, data=dict(self.data, _csrf=self.token)).status_code, 303)
        res = self.client.get(self.path+'?state=held&customer=1&q=buyer')
        self.assertIn('buyer-001', res.text)
        self.assertIn('72.50', res.text)
        self.assertIn('no-store', res.headers['Cache-Control'])
        with patch.object(nc_sales, 'datetime', wraps=datetime) as clock:
            clock.now.return_value = self.now
            res = remote.get('/api/v1/sales/inventory', headers=headers)
        self.assertEqual(res.json['stock'], 0)
        self.assertNotIn('buyer-001', res.text)
        self.assertNotIn('老客户', res.text)

    def test_concurrent_holds_and_replay(self):
        n = 8
        barrier = threading.Barrier(n)

        def reserve(i):
            barrier.wait(timeout=10)
            try:
                self.act(number=str(i), buyer=f'uid-{i}')
                return True
            except orders.Conflict:
                return False
        with ThreadPoolExecutor(max_workers=n) as pool:
            self.assertEqual(sum(pool.map(reserve, range(n))), 1)
        with self.a.monitor.db() as db:
            self.assertEqual(len(orders.backup(db)['nc_customers']), 1)
            self.assertEqual(len(orders.backup(db)['nc_orders']), 1)
        order = self.one()
        self.now += timedelta(minutes=2)
        self.act(number=order['number'], buyer='uid-'+order['number'])
        self.assertEqual(self.one(), order)

    def test_idempotent_buyer_binding_and_distinct_shops(self):
        self.act()
        original = self.one()
        for d in (dict(buyer='different'), dict(slot='different'), dict(amount='90')):
            with self.assertRaises(orders.Conflict):
                self.act(**d)
        self.assertEqual(self.one(), original)
        self.act('cancel')
        self.act()
        self.assertEqual(self.one()['state'], 'cancelled')
        self.act(number='21', alias='换昵称')
        self.assertEqual(self.one(pk=2)['customer_id'], original['customer_id'])
        self.act('cancel', 2)
        self.act(shop='002')
        self.assertNotEqual(self.one(pk=3)['customer_id'], original['customer_id'])

    def test_cancel_and_expiry_without_background_job(self):
        self.act()
        self.assertEqual(self.a._build_public_inventory_server_rows(self.now), ([], []))
        self.assertEqual(nc_sales.inventory(self.a, self.now, {})[1]['stock'], 0)
        self.now += timedelta(seconds=900)
        self.assertEqual(len(self.a._build_public_inventory_server_rows(self.now)[0]), 1)
        self.assertEqual(nc_sales.inventory(self.a, self.now, {})[1]['stock'], 1)
        self.assertIn('buyer-001', self.client.get(self.path+'?state=expired').text)
        self.act(number='NEW')
        with self.assertRaises(orders.Conflict):
            self.act('confirm', paid='1')
        self.assertEqual(self.one()['state'], 'expired')
        self.act('cancel', 2)
        self.assertTrue(self.slot())

    def test_current_then_adjacent_future_then_rollover(self):
        self.act()
        with self.assertRaises(orders.Conflict):
            self.act('confirm')
        self.act('confirm', paid='1')
        current = self.one()
        server = self.one('servers')
        self.assertEqual((server['is_rented'], server['renter_name']), (1, current['label']))
        self.assertEqual(nc_sales.inventory(self.a, self.now, {})[1]['future'], 1)
        self.act(slot=self.slot(), number='NEW', buyer='other')
        self.assertEqual(current['ends'], self.one(pk=2)['starts'])
        self.act('confirm', 2, paid='1')
        server = self.one('servers')
        self.assertEqual(server['renter_name'], current['label'])
        self.assertEqual(server['reserved_renter_name'], self.one(pk=2)['label'])
        self.assertEqual(self.a._build_public_inventory_server_rows(self.now), ([], []))
        self.now = datetime.fromtimestamp(current['ends'], self.a.TIMEZONE)
        with self.a.monitor.db() as db:
            self.assertEqual(len(orders.locks(db, self.now)[self.sid]), 1)
            db.execute("""UPDATE servers SET renter_name=reserved_renter_name,reserved_renter_name='',
                          next_rent_status='unknown'""")
            self.assertTrue(orders.conflicts(db, self.now, self.sid, scope='current', name='wrong'))
        self.assertIn('buyer-001', self.client.get(self.path+'?state=ended').text)

    def test_legacy_manual_and_server_edit_interlocks(self):
        self.act()
        for path in ('servers/1/toggle-rent','servers/1/delete','servers/1/renter',
                     'server-groups/1/delete','rentals/1/reserve','servers/1/toggle-renew',
                     'servers/1/renew-until','rentals/1/next-status','servers/1/update'):
            r = self.client.post('/'+path, data=dict(_csrf=self.token, name='edited', reset_day='26',
                ip='192.0.2.1', renter_name='other', reserved_renter_name='other', next_rent_status='confirmed'))
            self.assertEqual(r.location, self.path, path)
        self.assertFalse(self.one('servers')['is_rented'])
        sid = self.add()
        self.client.post(f'/servers/{sid}/toggle-rent', data=dict(_csrf=self.token))
        self.assertTrue(self.one('servers', sid)['is_rented'])
        self.act('cancel')
        self.client.post('/servers/1/toggle-rent', data=dict(_csrf=self.token))
        self.assertTrue(self.one('servers')['is_rented'])
        with self.assertRaises(orders.Conflict):
            self.act(number='different')

    def test_reservation_blocks_renewal_and_preserves_current_contact(self):
        sid = self.add(rented=1)
        self.act(slot=self.slot(sid))
        self.act('confirm', paid='1')
        for path in ('servers/2/toggle-renew', 'rentals/2/reserve', 'rentals/2/next-status'):
            r = self.client.post('/'+path, data=dict(_csrf=self.token, reserved_renter_name='someone else',
                                                       next_rent_status='confirmed'))
            self.assertEqual(r.location, self.path)
        self.assertEqual(self.one('servers', sid)['renter_email'], 'private@example.com')
        self.client.post('/rentals/2/reserve', data=dict(_csrf=self.token,reserved_renter_name=self.one()['label'],
                                                        reserved_renter_email='example@example.org'))
        self.assertEqual(self.one('servers', sid)['reserved_renter_email'], 'example@example.org')
        with self.assertRaises(orders.Conflict):
            self.act('cancel')
        self.act('close', ack='1')
        self.assertEqual(self.one('servers', sid)['reserved_renter_name'], self.one()['label'])
        self.assertEqual(nc_sales.inventory(self.a, self.now, {})[1]['future'], 0)

    def test_stale_reservation_duplicate_ip_and_invalid_amount(self):
        for value in ('-1','1.555','NaN','1e3'):
            with self.assertRaises(orders.Conflict):
                self.act(amount=value)
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET ip='192.0.2.1'")
        with self.assertRaises(orders.Conflict):
            self.act()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET ip='192.0.2.2' WHERE id=2")
        self.act()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET pending_delivery_at='pending',pending_delivery_done=0")
        with self.assertRaises(orders.Conflict):
            self.act('confirm', paid='1')
        self.assertEqual(self.one()['state'], 'held')

    def test_atomic_confirm_failure(self):
        self.act()
        with self.a.monitor.db() as db:
            db.execute("""CREATE TRIGGER fail_test BEFORE UPDATE OF state ON nc_orders
                        BEGIN SELECT RAISE(ABORT,'test'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.act('confirm', paid='1')
        self.assertEqual(self.one()['state'], 'held')
        self.assertFalse(self.one('servers')['is_rented'])

    def test_boundary_and_reset_grace(self):
        self.now = datetime(2027, 1, 26, 0, 59, tzinfo=self.a.TIMEZONE)
        self.act()
        self.assertEqual(self.one()['expires'] - self.one()['created'], 60)
        self.now += timedelta(minutes=1)
        with self.assertRaises(orders.Conflict):
            self.act('confirm', paid='1')
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET auto_reset=1")
            self.assertFalse(orders.options(self.a, db, self.now))
            self.assertTrue(orders.options(self.a, db, self.now + timedelta(minutes=6)))

    def test_backup_roundtrip_and_no_stale_overwrite(self):
        previous = self.a.export_backup_payload()
        self.act()
        self.act('confirm', paid='1')
        payload = self.a.export_backup_payload()
        with self.assertRaises(orders.Conflict):
            self.a.restore_backup_payload(previous)
        self.assertTrue(self.one('servers')['is_rented'])
        with self.a.monitor.db() as db:
            db.execute('DELETE FROM nc_orders')
            db.execute('DELETE FROM nc_customers')
        self.a.restore_backup_payload(payload)
        self.assertEqual(self.one()['state'], 'confirmed')
        self.assertEqual(self.one('nc_customers')['buyer'], self.data['buyer'])

    def test_manual_rent_racing_create(self):
        barrier = threading.Barrier(2)

        def manual():
            barrier.wait(timeout=5)
            return self.client.post('/servers/1/toggle-rent', data=dict(_csrf=self.token)).location

        with ThreadPoolExecutor(max_workers=1) as pool:
            request = pool.submit(manual)
            barrier.wait(timeout=5)
            try:
                self.act()
                held = True
            except orders.Conflict:
                held = False
            self.assertEqual(request.result() == self.path, held)
            self.assertEqual(self.one('servers')['is_rented'], int(not held))

    def test_confirm_racing_cancel(self):
        self.act()
        barrier = threading.Barrier(2)

        def submit(action):
            barrier.wait(timeout=5)
            try:
                self.act(action, paid='1')
                return True
            except orders.Conflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(submit, ['confirm', 'cancel'])), 1)
        confirmed = self.one()['state'] == 'confirmed'
        self.assertEqual(self.one('servers')['is_rented'], int(confirmed))

    def test_legacy_held_stock_can_edit_unrelated_settings(self):
        self.act()
        with self.a.monitor.db() as db:
            self.assertFalse(orders.conflicts(db, self.now, self.sid, name='', email='',
                                             edits=dict(ip='192.0.2.1', reset_day=26)))
            self.assertTrue(orders.conflicts(db, self.now, self.sid, name='', email='',
                                            edits=dict(ip='192.0.2.1', reset_day=27)))
            self.assertTrue(orders.conflicts(db, self.now, address='192.0.2.1'))

    def test_expiry_cannot_renew_from_old_form(self):
        self.act()
        expires = self.one()['expires']
        self.now += timedelta(hours=1)
        self.act()
        self.assertEqual(self.one()['expires'], expires)
        self.assertEqual(self.one()['state'], 'expired')
        with self.assertRaises(orders.Conflict):
            self.act('confirm', paid='1')
        self.assertTrue(self.slot())
