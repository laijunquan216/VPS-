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
        self.action('save', shop='acc1', origin=url, item='item1', target=self.sku, price='72',
                    key='', name='', value='', process_orders=1, auto_ship=1)
        self.action('activate', confirm='yes')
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
        self.assertEqual(self.call('status', self.who)['order']['delivery'], 'queued')
        if scenario == 'failure':
            self.send.return_value = ('failed', 'simulated rejection')
        nc_delivery.run(self.a, self.now)
        self.assertEqual(self.send.call_args.args[1], 'demo@example.invalid')
        report = self.step()
        event = 'platform_confirmed' if scenario in ('success','renewal') else 'check_delivery'
        self.assertEqual(report['totals'].get(event), 1, report)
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
