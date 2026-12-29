import os
import secrets
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

import nc_sales
import tenant_portal


class SalesFixture:

    def setUp(self):
        stack = ExitStack()
        self.enter_context = stack.enter_context
        self.addCleanup(stack.close)
        root = stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(patch.dict(os.environ, NC_PT_AUTO_SEARCH='0', NC_BRAVE_SEARCH_KEY='', FLASK_SECRET=secrets.token_hex(32),
                                      PANEL_CREDENTIAL_KEY=Fernet.generate_key().decode()))
        import app
        self.a = app
        stack.enter_context(patch.object(app, 'DB_PATH', os.path.join(root, 'panel.db')))
        stack.enter_context(patch.object(app, '_write_initial_admin_password'))
        app.init_db()
        self.guides = Path(app.DB_PATH + '.guides')
        self.client = app.app.test_client()
        self.token = secrets.token_hex(32)
        with self.client.session_transaction() as s:
            s.update(logged_in=True, _csrf=self.token)
        self.now = datetime(2026, 12, 28, 12, tzinfo=app.TIMEZONE)
        with self.a.monitor.db() as db:
            db.execute("""INSERT INTO server_groups(id,name,created_at,updated_at)
                       VALUES(1,'RS1000 G9.5','',''),(2,'VPS1000 G12','','')""")

    def add(self, model=1, rented=0, hour=1):
        with self.a.monitor.db() as db:
            return db.execute("""INSERT INTO servers(name,ip,ssh_password,server_group_id,
                is_rented,reset_day,reset_hour,renter_email) VALUES(?,?,?,?,?,26,?,'private@example.com')""",
                ('machine-private-' + secrets.token_hex(3), '192.0.2.' + str(db.execute(
                    'SELECT count(*)+1 FROM servers').fetchone()[0]),
                 self.a.encrypt_credential('secret-password'), model, rented, hour)).lastrowid

    def ask(self, q):
        r = self.client.post('/sales', data={'_csrf': self.token, 'question': q})
        self.assertEqual(r.status_code, 200)
        return r.get_data(as_text=True).split('<textarea id="answer"')[1].split('>', 1)[1].split('</textarea>')[0]


class SalesTests(SalesFixture, unittest.TestCase):
    def test_admin_only(self):
        self.assertEqual(self.a.public_app.test_client().get('/sales').status_code, 404)
        self.assertEqual(self.a.app.test_client().get('/sales').status_code, 302)
        self.assertEqual(self.client.post('/sales', data={'question': '库存'}).status_code, 403)
        for value in [' ', 'a' * 301]:
            self.assertEqual(self.client.post('/sales', data={'_csrf': self.token, 'question': value}).status_code, 400)
        self.assertIn('no-store', self.client.get('/sales').headers['Cache-Control'])

    def test_grouping_and_dates(self):
        for hour in [0, 0, 1]:
            self.add(hour=hour)
        self.add(2, 1)
        groups, totals = nc_sales.inventory(self.a, self.now, {})
        self.assertEqual(totals, dict(stock=3, future=1, held=0))
        self.assertEqual(groups[0]['stock'], [('可用至 2027-01-26 00:00', 2), ('可用至 2027-01-26 01:00', 1)])
        self.assertEqual(groups[1]['future'], [('2027-01-26 01:00 至 2027-02-26 01:00', 1)])
        self.assertIn('预订 1 台', self.ask('G12 1月26号有货吗'))
        self.assertIn('未查到', self.ask('G12 1月6号预订'))
        self.assertNotIn('VPS1000', self.ask('RS1000 有货吗？'))
        self.assertNotIn('RS1000', self.ask('G12多少钱？'))
        self.assertIn('人工确认', self.ask('RS2000还有货吗'))

    def test_exclusions_and_refresh(self):
        for _ in range(6):
            self.add()
        self.assertIn('现货 6 台', self.ask('有货吗'))
        self.assertIn('现货 6 台', self.ask('RS1000 还有两台吗'))
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET reserved_renter_name='name' WHERE id=1")
            db.execute("UPDATE servers SET reserved_renter_email='private@example.com' WHERE id=2")
            db.execute("UPDATE servers SET pending_delivery_at='2026-12-31' WHERE id=3")
            db.execute("UPDATE servers SET is_renewed=1,is_rented=1 WHERE id=4")
            db.execute("""INSERT INTO task_queue(server_id,log_id,status,next_run_at,created_at,updated_at)
                       VALUES(5,1,'retrying','','','')""")
        self.assertEqual(nc_sales.inventory(self.a, self.now, {})[1], dict(stock=1, future=0, held=5))
        self.assertIn('现货 1 台', self.ask('现在租能用到几号'))

    def test_hold_flags_and_price(self):
        for _ in range(4):
            self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET next_rent_status='reserved' WHERE id=1")
            db.execute("UPDATE servers SET next_rent_status='confirmed' WHERE id=2")
            db.execute("UPDATE servers SET renew_until_date='2099-01-01' WHERE id=3")
        self.assertEqual(nc_sales.inventory(self.a, self.now, {})[1], dict(stock=1, future=0, held=3))
        answer = self.ask('RS 多少钱')
        self.assertIn('现货 1 台', answer)
        self.assertNotIn('可用至', answer)
        self.assertIn('可用至', self.ask('现在的服务器什么时候到期'))

    def test_readonly(self):
        self.add()
        with nc_sales.readonly(self.a.DB_PATH) as db:
            before = db.execute('PRAGMA data_version').fetchone()[0]
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("UPDATE servers SET is_rented=1")
            with patch.object(self.a, 'list_servers', side_effect=AssertionError):
                page = self.client.get('/sales').get_data(as_text=True)
                for private in ('private@example.com', 'secret-password', '192.0.2.', 'machine-private-'):
                    self.assertNotIn(private, page)
                self.assertIn('十几分钟', self.ask('最长休眠时间怎么办'))
            self.assertEqual(db.execute('PRAGMA data_version').fetchone()[0], before)
        self.assertFalse(self.guides.exists())

    def test_published_only(self):
        self.add()
        with closing(tenant_portal.connect(self.a)) as db, db:
            doc = tenant_portal.read(db)[1]
            doc['prices']['1'] = '72 元/周期'
            doc['url'] = 'https://example.org/inventory'
            doc['drafts'] = [dict(slug='schedule', body='<p>private-draft</p>')]
            db.execute('UPDATE content SET doc=? WHERE id=1', (tenant_portal.pack(doc),))
        with nc_sales.readonly(self.guides) as db:
            before = db.execute('PRAGMA data_version').fetchone()[0]
            self.assertIn('72 元/周期', self.ask('有货吗'))
            a = self.ask('最长休眠时间')
            self.assertIn('https://example.org/docs/schedule', a)
            self.assertNotIn('private-draft', a)
            self.assertEqual(db.execute('PRAGMA data_version').fetchone()[0], before)

    def test_handoff_and_reference(self):
        self.add()
        for q in ['我的 G12 还有几天到期', 'RS1000 订单密码', '这台机器什么时候到期']:
            self.assertIn('原订单', self.ask(q))
        for q in ['馒头能刷吗', 'MT 支持吗', 'M-Team 盒子']:
            answer = self.ask(q)
            self.assertIn('MT 馒头', answer)
            self.assertIn('最新规则', answer)
        self.assertNotIn('MT 馒头', self.ask('SMTP'))
        self.assertIn('&lt;script&gt;', self.client.post('/sales', data={
            '_csrf': self.token, 'question': '<script>'}).get_data(as_text=True))

    def test_no_fallback_prices(self):
        self.add()
        self.guides.write_bytes(b'not a database')
        self.assertIn('价格待确认', self.ask('库存'))
        self.assertNotIn('十几分钟', self.ask('休眠'))
        with patch.object(self.a, 'DB_PATH', self.a.DB_PATH + '.missing'):
            self.assertIn('人工确认', self.ask('库存'))
            self.assertFalse(Path(self.a.DB_PATH).exists())
