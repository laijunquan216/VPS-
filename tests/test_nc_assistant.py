from contextlib import closing
from datetime import timedelta
import json
import sqlite3
import unittest
from unittest.mock import patch

import nc_assistant as service
import nc_console as console
from test_nc_ydisks import YdisksFixture

PAGE = '/sales/assistant'


class ServiceTests(YdisksFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.sent = []
        self.stamp = int(self.now.timestamp()*1000)
        self.incoming('现在有货吗？')
        mock = patch.object(console.Client, '__call__', side_effect=self.remote)
        self.api = mock.start()
        self.addCleanup(mock.stop)

    def incoming(self, text, **changes):
        self.stamp += 1
        self.s = dict(account_id='shop1', chat_id='demo', account_role='seller', role_item_id='item1',
                      buyer_user_id='u1', peer_user_id='u1', item_id='item1', last_message=text,
                      last_message_at=self.stamp, handoff=dict(explicit=False, paused=False))
        self.s.update(changes)
        self.msg = dict(id=1, account_id='shop1', chat_id=self.s['chat_id'], sender_id=self.s['buyer_user_id'],
                        direction='incoming', status='received', message_type='text', sent_at=self.stamp, content=text)

    def remote(self, method, path, body=None):
        if path.startswith('/chat/sessions?'):
            return dict(sessions=[self.s.copy()])
        if path.startswith('/chat/messages?'):
            return dict(session=self.s.copy(), messages=[self.msg])
        self.assertEqual((method, path), ('POST', '/chat/messages'))
        self.sent.append(body['text'])
        return dict(message=dict(id=2, status='sent', direction='outgoing', account_id='shop1', chat_id=self.s['chat_id']))

    def config(self):
        with closing(self.a.get_conn()) as db:
            return dict(console.state(db))

    def action(self, action, **kwargs):
        data = dict(action=action, rev=self.config()['rev'], _csrf=self.token)
        data.update(kwargs)
        r = self.client.post('/sales/console', data=data)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.config()['rev'], data['rev']+1)

    def enable(self, target=None, **flags):
        self.action('save', shop='shop1', origin='https://store.example.invalid', token='test-token',
                    item='item1', target=target or self.sku, price='72.50', key='', name='', value='',
                    assistant=1, **flags)
        self.action('activate', confirm='yes')

    def step(self, errors=0):
        console.tick(self.a)
        report = json.loads(self.config()['report'])
        self.assertEqual(report['errors'], errors, report)
        self.send.assert_not_called()
        return report['totals']

    def chat(self):
        with closing(self.a.get_conn()) as db:
            return dict(service.current(db, 'shop1', 'demo'))

    def preview(self, q, model=0):
        res = self.client.post(PAGE, data=dict(_csrf=self.token, action='preview', question=q, model=model))
        self.assertEqual(res.status_code, 200)
        self.assertIn('no-store', res.headers['Cache-Control'])
        return res.get_data(as_text=True).split('role="status">')[1].split('</div>')[0]

    def test_admin_only_and_offline(self):
        self.assertEqual(self.a.public_app.test_client().get(PAGE).status_code, 404)
        self.assertEqual(self.a.app.test_client().get(PAGE).status_code, 302)
        self.assertEqual(self.client.post(PAGE, data={'action':'resume'}).status_code, 403)
        self.assertIn('AI 智能客服', self.client.get('/sales').get_data(as_text=True))
        self.assertIn('历史', self.preview('馒头能不能刷'))
        self.assertIn('人工', self.preview('我的租期还有多久'))
        self.assertIn('原订单', self.preview('怎么发货'))
        self.assertIn('截图', self.preview('我的VT打不开了'))
        self.assertIn('详见', self.preview('最长休眠时间怎么办'))
        console.tick(self.a)
        self.api.assert_not_called()

    def test_stock_lock_and_order_help(self):
        with self.a.monitor.db() as db:
            db.execute('UPDATE global_config SET notify_email_enabled=0')
        self.enable()
        self.assertIn('拍 1 件', self.preview('怎么买？'))
        self.assertIn('没有符合条件', self.preview('G12有货吗'))
        self.assertEqual(self.step(), {'service_sent': 1})
        self.step()
        self.assertEqual(len(self.sent), 1)
        self.assertIn('¥72.50', self.sent[0])
        self.assertIn('2027-01-26 01:00', self.sent[0])
        self.call('orders', self.order)
        self.incoming('还有多少台')
        self.step()
        self.assertIn('没有符合条件', self.sent[-1])
        self.assertNotIn('现在有货吗', str(self.chat()))
        self.assertNotIn('u1', str(self.chat()))

    def test_sale_during_final_session_check_updates_quote(self):
        self.enable()
        self.incoming('现货多少钱')
        reads = []
        def changing(method, path, body):
            if path.startswith('/chat/sessions?'):
                reads.append(path)
                if len(reads)==2:
                    self.call('orders',self.order)
            return self.remote(method,path,body)
        self.api.side_effect = changing
        self.step()
        self.assertNotIn('72.50',self.sent[0])
        self.assertIn('没有符合条件',self.sent[0])

    def test_dynamic_dates(self):
        self.add(2, 1)
        with self.a.monitor.db() as db:
            db.execute('UPDATE servers SET auto_reset=1 WHERE id=2')
        self.enable('g:2')
        self.assertIn('预订 2027-01-26', self.preview('1月26号G12有货吗'))
        self.assertIn('预订 2027-01-26', self.preview('下个月 26 号能租吗'))
        self.assertIn('预订 2027-01-26', self.preview('G12 1 月 26 号能租吗'))
        reply = self.preview('下个月 6 号能租吗？怎么买？')
        self.assertIn('2027年01月06日', reply)
        self.assertIn('2027年01月26日', reply)
        self.assertNotIn('拍 1 件', reply)
        self.assertIn('日期不存在', self.preview('2月30号怎么买'))
        self.assertIn('没有符合条件', self.preview('下下个月26号有货吗'))
        self.assertIn('没有符合条件', self.preview('1月27号有货吗'))
        self.assertIn('没有符合条件', self.preview('明天有吗'))

    def test_lease_and_progress_only_for_payer(self):
        self.enable()
        self.queue()
        self.incoming('我的服务器还有多久到期')
        self.step()
        self.assertIn('2027-01-26', self.sent[0])
        self.incoming('已付款，邮件没收到')
        self.step()
        self.assertIn('等待', self.sent[-1])
        self.incoming('订单001几号到期', buyer_user_id='u2', peer_user_id='u2', chat_id='other')
        self.step()
        self.assertEqual(self.sent[-1], service.MANUAL)
        self.assertNotIn('2027', self.sent[-1])
        self.assertNotIn('2027', self.preview('我的服务器什么时候到期'))
        for private in ['192.0.2.', 'secret-password', 'machine-private', 'buyer@example.org']:
            self.assertNotIn(private, str(self.sent))

    def test_local_takeover_and_resume(self):
        self.enable()
        self.step()
        def change(action, row, status=303):
            data = dict(action=action, id=row['id'], revision=row['revision'], _csrf=self.token)
            self.assertEqual(self.client.post(PAGE, data=data).status_code, status)
        r = self.chat()
        change('take', r)
        change('resume', r, 409)
        self.incoming('多少钱')
        self.step()
        self.assertEqual(len(self.sent), 1)
        self.now += timedelta(seconds=1)
        change('resume', self.chat())
        self.step()
        self.assertEqual(len(self.sent), 1)
        self.stamp += 1000
        self.incoming('请转人工')
        self.step()
        self.assertEqual(self.chat()['state'], 'manual')
        self.assertIn('核实后恢复', self.client.get(PAGE).get_data(as_text=True))
        self.incoming('还有吗')
        self.step()
        self.assertEqual(self.sent, [self.sent[0], service.MANUAL])

    def test_stop_on_external_takeover(self):
        self.enable()
        def intercept(method, path, body):
            response = self.remote(method, path, body)
            if path.startswith('/chat/messages?'):
                self.s['handoff'] = dict(explicit=True, paused=True)
            return response
        self.api.side_effect = intercept
        self.step()
        self.assertFalse(self.sent)
        self.incoming('多少台', handoff=dict(explicit=False, paused=True))
        self.step()
        self.assertEqual(self.chat()['state'], 'external')
        self.assertFalse(self.sent)

    def test_uncertain_no_retry(self):
        self.enable()
        def fail(method, path, body):
            response = self.remote(method, path, body)
            if method == 'POST':
                raise TimeoutError('private text')
            return response
        self.api.side_effect = fail
        self.assertEqual(self.step(1), {'service_uncertain': 1, 'attention': 1})
        self.assertNotIn('private text', self.config()['report'])
        self.step()
        self.incoming('多少钱')
        self.step()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.chat()['state'], 'unknown')

    def test_no_replay_foreign_or_unverified(self):
        self.enable()
        for values in [dict(account_id='foreign'), dict(account_role='buyer'), dict(peer_user_id='foreign'),
                       dict(role_item_id='other'), dict(last_message_at=self.stamp-1), dict(handoff=None)]:
            self.incoming('多少钱', **values)
            self.step()
        self.incoming('多少钱')
        self.msg.update(sender_id='other')
        self.step()
        self.incoming('现在有货吗')
        self.msg.update(direction='outgoing')
        self.step()
        self.assertFalse(self.sent)

    def test_email_workflow_priority(self):
        self.enable()
        for text in ('邮箱 ABCD1234 test@example.org', '确认 ABCD1234'):
            self.incoming(text)
            self.step()
        path = str(self.a.DB_PATH) + '.yd-' + service.digest('shop1')[:24]
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("INSERT INTO jobs(num,buyer,item,result) VALUES('1','u1','item1','tracking')")
        self.incoming('发货了吗')
        self.step()
        self.assertFalse(self.sent)

    def test_answer_while_waiting_for_reservation(self):
        self.add(2, 1)
        with self.a.monitor.db() as db:
            db.execute('UPDATE servers SET auto_reset=1 WHERE id=2')
        self.enable('g:2')
        self.order['sku'] = next(r['sku'] for r in self.call('inventory')['items'] if r['kind']=='future')
        self.assertEqual(self.queue()['delivery'], 'waiting')
        self.incoming('确认 FFAA1122')
        self.step()
        path = str(self.a.DB_PATH) + '.yd-' + service.digest('shop1')[:24]
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("INSERT INTO jobs(num,buyer,item,result) VALUES('001','u1','item1','tracking')")
        self.incoming('我的服务器什么时候到期')
        self.step()
        self.assertIn('预订时长', self.sent[0])
        self.assertIn('2027-02-26', self.sent[0])

    def test_faq_local_filter_and_preview_parity(self):
        self.enable()
        for n, answer in enumerate(['提供预装', '密码：不要发送']):
            res = self.client.post('/sales/settings', data=dict(_csrf=self.token, action='add',
                title='预装服务'+str(n), keywords='开箱即用'+str(n), answer=answer, published=1))
            self.assertEqual(res.status_code, 303)
            self.incoming('支持开箱即用'+str(n)+'吗')
            expected = answer if not n else service.MANUAL
            self.assertEqual(self.preview(self.s['last_message']), expected)
            self.step()
            self.assertEqual(self.sent[-1], expected)

    def test_paused_and_crash_recovery(self):
        self.enable()
        self.step()
        with self.a.monitor.db() as db:
            db.execute("UPDATE nc_service_chat SET state='sending'")
        self.incoming('在吗')
        self.step()
        self.assertEqual(self.chat()['state'], 'unknown')
        self.action('pause')
        self.api.reset_mock()
        console.tick(self.a)
        self.api.assert_not_called()
        self.assertEqual(len(self.sent), 1)

    def test_concurrent_inquiries_and_fail_closed(self):
        from urllib.parse import parse_qs, urlsplit
        self.enable()
        sessions = {}
        for i in range(6):
            self.incoming('现在有货吗', chat_id='chat'+str(i), peer_user_id='u'+str(i), buyer_user_id='u'+str(i))
            sessions[self.s['chat_id']] = (self.s, self.msg)
        def batch(method, path, body):
            if path.startswith('/chat/sessions?'):
                return dict(sessions=[s for s, m in sessions.values()])
            if method == 'GET':
                chat = parse_qs(urlsplit(path).query)['chat_id'][0]
                self.s, self.msg = sessions[chat]
                if chat == 'chat0':
                    self.msg.update(sender_id='wrong-buyer')
            return self.remote(method, path, body)
        self.api.side_effect = batch
        self.assertEqual(self.step()['service_sent'], 4)
        self.assertEqual(self.step()['service_sent'], 1)
        self.step()
        self.assertEqual(len(self.sent), 5)

    def test_live_classification_sends_only_local_answer(self):
        self.enable(service_model=1)
        self.incoming('能帮忙弄一台不')
        with patch('nc_support.settings', return_value=dict(enabled=True, faqs=[])), \
             patch('nc_support.classify', return_value='stock') as choose:
            self.step()
            choose.assert_called_once()
            self.assertIn('72.50', self.sent[0])
            self.incoming('我要退款，请人工联系 buyer@example.org')
            self.step()
            self.assertEqual(self.chat()['state'], 'manual')
            self.assertEqual(len(self.sent), 1)
            choose.assert_called_once()

    def test_ai_opt_in_and_untrusted_output(self):
        self.enable()
        with patch('nc_support.settings', return_value=dict(enabled=True, faqs=[])), \
             patch('nc_support.classify', return_value='buy') as choose:
            q = '如何拿下一台呢'
            self.preview(q)
            for secret in ['退款', '我的账号', '密码', '换邮箱', '找人工', 'https://example.org', '订单001到期']:
                self.preview(secret, 1)
            choose.assert_not_called()
            self.assertIn('拍 1 件', self.preview(q, 1))
            choose.assert_called_once()
            choose.return_value = '随意承诺免费赠送服务器'
            self.assertEqual(self.preview(q, 1), service.MANUAL)

    def ordinary_stock(self):
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
        self.enable('p:1')

    def test_ordinary_guidance(self):
        self.ordinary_stock()
        self.step()
        self.assertIn('01-24',self.sent[-1])
        self.assertNotIn('01-26',self.sent[-1])
        self.assertNotIn('满流量',self.sent[-1])
        with self.a.monitor.db() as db:
            sample=self.now.strftime('%Y-%m-%d %H:%M:%S')
            db.execute('UPDATE servers SET last_traffic_sync_at=?',(sample,))
            db.execute('INSERT INTO nc_full_sample SELECT id,ip,last_traffic_sync_at FROM servers')
        self.incoming('有没有时间长一点的？')
        self.step()
        self.assertIn('120T 满流量',self.sent[-1])
        self.assertNotIn('01-26',self.sent[-1])
        self.incoming('还是想要更长的')
        self.step()
        self.assertIn('01-26',self.sent[-1])
        self.incoming('怎么拍？')
        self.step()
        self.assertIn('01-26',self.sent[-1])
        self.assertIn('拍当前商品',self.sent[-1])
        with self.a.monitor.db() as db:
            db.execute('UPDATE servers SET period_upload_bytes=100')
        self.assertNotIn('满流量',self.preview('有货吗？'))

    def test_ordinary_multi(self):
        self.ordinary_stock()
        answer=self.preview('我要两台')
        self.assertIn('01-24',answer)
        self.assertIn('01-26',answer)
        self.assertIn('145.00',answer)
        self.assertIn('不够',self.preview('要3台'))

    def test_pool_traffic_evidence(self):
        self.ordinary_stock()
        interface=dict(rxMonthlyInMiB=0,txMonthlyInMiB=0,trafficThrottled=False)
        with patch.object(self.a,'ensure_scp_server_account_binding',return_value=({'test':1},'test')), \
             patch.object(self.a,'scp_rest_login',return_value=('mock','test')), \
             patch.object(self.a,'scp_rest_request',return_value={'serverLiveInfo':{'interfaces':[interface]}}):
            def verdict():
                self.a.refresh_server_traffic_via_scp(self.a.get_server(2))
                with self.a.monitor.db() as db:
                    return bool(db.execute('SELECT 1 FROM nc_full_sample WHERE sid=2').fetchone())
            self.assertTrue(verdict())
            del interface['rxMonthlyInMiB']
            self.assertFalse(verdict())

    def test_pool_short_reply(self):
        self.ordinary_stock()
        self.step()
        self.incoming('好')
        self.step()
        self.assertIn('拍当前商品',self.sent[-1])
        self.assertIn('01-24',self.sent[-1])
