"""Child process of TestNCPanelHTTP. No real marketplace or SMTP connection."""
from contextlib import closing
import json
import os
from pathlib import Path
import sys
import unittest

root = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(root), str(root / 'tests')]
os.environ.update(NO_PROXY='127.0.0.1', no_proxy='127.0.0.1')
from test_nc_ydisks import YdisksFixture
import nc_console
import nc_delivery


class EndToEnd(YdisksFixture, unittest.TestCase):
    def row(self):
        with closing(self.a.get_conn()) as db:
            return dict(nc_console.state(db))

    def action(self, action, **settings):
        data = dict(action=action, _csrf=self.token, rev=self.row()['rev'], **settings)
        r = self.client.post('/sales/console', data=data)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.row()['rev'], data['rev'] + 1, action)

    def step(self, blocked=False):
        nc_console.tick(self.a)
        report = json.loads(self.row()['report'])
        if not blocked:
            self.assertEqual(report['errors'], 0, report)
        return report

    def runTest(self):
        scenario, url = sys.argv[1:]
        self.assertRegex(url, r'^http://127[.]0[.]0[.]1:[0-9]+$')
        self.key = self.issue('acc1')
        self.add(2, 1)
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET auto_reset=1 WHERE id=2")
        self.action('save', shop='acc1', origin=url, token=sys.stdin.read(),
                    item=['item1','dates'], target=[self.sku,'g:2'], price=['72','72'],
                    key=['',''], name=['',''], value=['',''], write_stock=1, manage_dates=1)
        check = self.client.post('/sales/console/check', data={'_csrf': self.token, 'rev': self.row()['rev']})
        self.assertEqual(check.status_code, 200, check.get_json())
        self.assertEqual(check.get_json()['missing'], ['accounts:read'])
        self.action('activate', confirm='yes')
        first = self.step()
        self.assertEqual(first['totals']['stock_updated'], 1)
        self.assertEqual(self.step()['totals']['dates_updated'], 1)
        self.assertEqual(self.step()['turn']['item'], 'item1')
        self.assertEqual(self.step()['totals']['dates_verified'], 1)
        self.action('pause')
        if scenario == 'assistant':
            self.action('save', shop='acc1', origin=url, item='item1', target=self.sku,
                        price='72', key='', name='', value='', assistant=1)
            self.action('activate', confirm='yes')
            self.assertEqual(self.step()['totals'].get('service_sent'), 1, self.row()['report'])
            self.step()
            self.send.assert_not_called()
            self.action('pause')
            return
        extra = {}
        if scenario in ('multi','split'):
            sid = self.add()
            with self.a.monitor.db() as db:
                db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=?",(sid,))
            self.a.save_log(sid, 'success', self.a.extract_summary(self.a.get_server(sid), '完成'), '完成')
            if scenario=='split':
                sid=self.add()
                with self.a.monitor.db() as db:
                    db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=?",(sid,))
                self.a.save_log(sid,'success',self.a.extract_summary(self.a.get_server(sid),'完成'),'完成')
            extra = dict(assistant=1, purchase_lock=1, multi_buy=1, send_guide=1, fresh_payment=1,
                         split_buy=int(scenario=='split'))
        self.action('save', shop='acc1', origin=url, item='item1', target='p:1' if extra else self.sku, price='72',
                    key='', name='', value='', process_orders=1, auto_ship=1, **extra)
        self.action('activate', confirm='yes')
        if scenario in ('multi','split'):
            # Simulate the preceding two messages before polling the Go shop's paid order.
            import nc_purchase
            import nc_assistant
            cfg = json.loads(self.row()['settings'])
            ts, rev = int(self.now.timestamp()), self.row()['rev']
            with closing(self.a.get_conn()) as db, db:
                db.execute('BEGIN IMMEDIATE')
                draft = nc_assistant.reply(self.a,db,cfg,'item1','我要三台' if scenario=='split' else '我要两台','u1')
                nc_purchase.remember(db,'acc1','demo','u1','item1',draft,dict(id=10),rev,ts)
                draft = {}
                nc_purchase.decide(self.a,db,cfg,'demo','u1',cfg['bindings'][0],'好',10,dict(state='sent'),rev,draft)
                nc_purchase.remember(db,'acc1','demo','u1','item1',draft,dict(id=11),rev,ts)
                self.assertIn('锁定 3 台' if scenario=='split' else '锁定 2 台',draft['text'])
        if scenario in ('price', 'handoff'):
            reason = 'price_mismatch' if scenario == 'price' else 'check_session'
            report = self.step(True)
            self.assertIn(nc_console.describe(reason), ' '.join(report['notes']), report)
            self.send.assert_not_called()
            if scenario == 'price':
                self.assertEqual(self.call('identity', dict(buyer_id='u1'))['orders'], [])
            return
        for _ in range(3):
            self.step()
        if scenario=='split':
            with closing(self.a.get_conn()) as db:
                self.who['order_no']=db.execute('SELECT number FROM nc_orders ORDER BY id LIMIT 1').fetchone()[0]
        self.assertEqual(self.call('status', self.who)['order']['delivery'], 'queued')
        if scenario == 'failure':
            self.send.return_value = ('failed', 'simulated rejection')
        nc_delivery.run(self.a, self.now)
        self.assertEqual(self.send.call_args.args[1], 'demo@example.invalid')
        report = self.step()
        event = 'platform_confirmed' if scenario in ('success','renewal') else 'check_delivery'
        if scenario in ('multi','split'):
            event = 'platform_confirmed'
            body = self.send.call_args.args[2].get_content()
            for ip in ['192.0.2.1','192.0.2.3']+(['192.0.2.4'] if scenario=='split' else []):
                self.assertEqual(body.count('IP address: '+ip),1)
        self.assertEqual(report['totals'].get(event), 1, report)
        if scenario=='split':
            for _ in range(2):
                self.assertEqual(self.step()['totals'].get('platform_confirmed'),1)
        self.step()
        nc_delivery.run(self.a, self.now)
        self.send.assert_called_once()
        self.assertNotIn('demo@example.invalid', self.row()['report'])
        self.action('pause')
        if scenario == 'renewal':
            before = self.call('status', self.who)['order']['ends']
            self.action('save', shop='acc1', origin=url, item='item1', target=self.sku, price='72',
                        key='', name='', value='', auto_renew=1, renew_group='1', renew_price='72', renew_item='renew')
            self.action('activate', confirm='yes')
            result = self.step()
            self.assertEqual(result['totals'].get('renewed'), 1, result)
            self.step()
            self.assertEqual(self.call('status', self.who)['order']['ends'], before+31*86400)
            self.send.assert_called_once()
            self.action('pause')


if __name__ == '__main__':
    result = unittest.TextTestRunner().run(EndToEnd())
    sys.exit(0 if result.wasSuccessful() else 1)
