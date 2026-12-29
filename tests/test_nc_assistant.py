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

    def lock_shop(self,**flags):
        self.enable('p:1',purchase_lock=1,process_orders=1,**flags)
        self.paid_orders=[]
        self.previous={}
        def remote(method,path,body=None):
            if path.startswith('/orders?'):
                return dict(success=True,page=1,total_pages=1,data=self.paid_orders)
            if path.startswith('/orders/'):
                return dict(success=True,data=next(o for o in self.paid_orders if path=='/orders/'+o['order_id']))
            r=self.remote(method,path,body)
            chat=self.s['chat_id']
            if path.startswith('/chat/messages?') and chat in self.previous:
                r['messages'].append(self.previous[chat])
            if method=='POST':
                r['message'].update(id=len(self.sent)+100,sent_at=self.stamp)
                self.previous[chat]=r['message']
            return r
        self.api.side_effect=remote

    def speak(self,text,buyer='u1'):
        self.incoming(text,chat_id='chat-'+buyer,buyer_user_id=buyer,peer_user_id=buyer)
        self.step()
        return self.sent[-1]

    def payment_event(self,buyer='u1',num='n1',qty='1',amount='72.50'):
        self.paid_orders=[dict(cookie_id='shop1',item_id='item1',order_id=num,buyer_id=buyer,
            status='pending_ship',order_status='pending_ship',quantity=qty,amount=amount,
            created_at=self.now.isoformat())]
        # Isolate the existing post-payment email conversation.
        with patch.object(console.Bridge,'confirm_address',return_value=None):
            console.tick(self.a)
        self.send.assert_not_called()
        return json.loads(self.config()['report'])

    def held_rows(self):
        with closing(self.a.get_conn()) as db:
            return [dict(r) for r in db.execute('SELECT * FROM nc_orders ORDER BY id')]

    def test_purchase_last_machine(self):
        self.lock_shop()
        for buyer in ('u1','u2'):
            self.assertIn('确认购买',self.speak('怎么买？',buyer))
        self.assertFalse(self.held_rows())
        self.assertIn('已为您锁定',self.speak('嗯'))
        self.assertFalse(self.call('inventory')['items'])
        self.assertIn('无法预留',self.speak('好','u2'))
        self.assertEqual(self.payment_event('u2','wrong')['errors'],1)
        before,=self.held_rows()
        self.assertEqual(before['state'],'held')
        self.assertEqual(self.payment_event()['errors'],0)
        self.payment_event()
        after,=self.held_rows()
        self.assertEqual(after['state'],'confirmed')
        self.assertEqual((before['id'],before['server_id']),(after['id'],after['server_id']))
        self.assertEqual(after['number'],'n1')
        self.assertEqual(self.payment_event(num='duplicate')['errors'],1)
        self.assertEqual(len(self.held_rows()),1)

    def test_purchase_cancel_and_repeat(self):
        self.lock_shop()
        self.speak('有货吗')
        self.speak('我要了')
        before,=self.held_rows()
        self.now+=timedelta(minutes=1)
        self.stamp=int(self.now.timestamp()*1000)
        self.assertIn('已为您锁定',self.speak('好的'))
        self.assertEqual(self.held_rows(),[before])
        self.assertIn('停止预留',self.speak('不买了'))
        self.assertEqual(self.held_rows()[0]['state'],'cancelled')
        self.assertTrue(self.call('inventory')['items'])
        self.assertEqual(self.payment_event()['errors'],1)

    def test_purchase_expire_and_late(self):
        self.lock_shop()
        self.speak('有货吗')
        self.speak('好')
        self.now+=timedelta(minutes=15)
        self.stamp=int(self.now.timestamp()*1000)
        self.assertTrue(self.call('inventory')['items'])
        self.assertEqual(self.payment_event()['errors'],1)
        self.paid_orders=[]
        self.speak('有货吗','u2')
        self.speak('是的','u2')
        self.assertEqual([r['state'] for r in self.held_rows()],['expired','held'])

    def test_purchase_context_and_pause(self):
        self.lock_shop()
        self.speak('有货吗')
        self.previous['chat-u1']['id']+=99
        self.assertIn('重新确认',self.speak('好'))
        self.assertFalse(self.held_rows())
        self.speak('有货吗')
        self.speak('确认购买')
        self.assertFalse(self.call('inventory')['items'])
        self.action('pause')
        self.assertTrue(self.call('inventory')['items'])

    def test_purchase_concurrent_transactions(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        import nc_purchase
        self.lock_shop()
        for uid in ('u1','u2'):
            self.speak('有货吗',uid)
        barrier=threading.Barrier(2)
        row=self.config()
        cfg=json.loads(row['settings'])
        def race(uid):
            chat='chat-'+uid
            draft={}
            with closing(self.a.get_conn()) as db,db:
                barrier.wait(timeout=5)
                db.execute('BEGIN IMMEDIATE')
                nc_purchase.decide(self.a,db,cfg,chat,uid,cfg['bindings'][0],'好',
                    self.previous[chat]['id'],service.current(db,'shop1',chat),row['rev'],draft)
            return draft['topic']
        with ThreadPoolExecutor(max_workers=2) as executor:
            self.assertCountEqual(list(executor.map(race,('u1','u2'))),['现货已锁定','档期已变化'])
        self.assertEqual(len(self.held_rows()),1)

    def test_purchase_manual_and_checkout_inventory(self):
        import nc_purchase
        self.lock_shop()
        self.speak('有货吗')
        self.speak('就这台')
        self.assertIn('已为您锁定',self.speak('怎么拍？'))
        with closing(self.a.get_conn()) as db:
            self.assertEqual(nc_purchase.reserved(db,'shop1',self.config()['rev'],self.now.timestamp()),{'item1':1})
            row=service.current(db,'shop1','chat-u1')
        self.assertIn('购买预留',self.client.get('/sales/orders').get_data(as_text=True))
        self.assertEqual(self.client.post('/sales/assistant',data=dict(_csrf=self.token,id=row['id'],
            revision=row['revision'],action='take')).status_code,303)
        self.assertEqual(self.held_rows()[0]['state'],'cancelled')
        self.assertTrue(self.call('inventory')['items'])

    def test_decline_then_restart(self):
        self.lock_shop()
        for phrase in ('好，先不要','好的，先不买了','嗯 先不租'):
            self.assertIn('确认购买',self.speak('有货吗'))
            self.assertIn('需要的时候',self.speak(phrase))
            self.speak('嗯')
            self.assertFalse(self.held_rows())
            self.assertEqual(self.chat_for_buyer()['state'],'sent')
        self.assertIn('确认购买',self.speak('算了，还是来一台吧'))
        self.assertIn('锁定',self.speak('对'))
        self.assertEqual(len(self.held_rows()),1)

    def chat_for_buyer(self):
        with closing(self.a.get_conn()) as db:
            return dict(service.current(db,'shop1','chat-u1'))

    def test_ordinary_date_context(self):
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
        self.lock_shop()
        self.assertIn('01-24',self.speak('有货吗'))
        self.assertIn('开始租',self.speak('1月25号有机器吗？'))
        self.assertIn('1月25日暂无起租',self.speak('开始用'))
        self.assertNotIn('01-26',self.sent[-1])
        self.assertIn('日期不存在',self.speak('2月30号有吗'))
        self.assertIn('暂无能用到',self.speak('租到1月30号'))
        self.assertIn('开始租',self.speak('1月25号能租吗'))
        self.assertIn('01-26',self.speak('用到'))
        self.assertFalse(self.held_rows())
        self.speak('是的')
        self.assertEqual(self.held_rows()[0]['server_id'],1)

    def test_ordinary_future_uses_start(self):
        self.lock_shop()
        items=self.call('inventory')['items']
        start=self.now.replace(year=2027,month=1,day=27)
        future=dict(items[0],sku='1/future/1/2',kind='future',starts=int(start.timestamp()))
        other=dict(future,sku='2/future/1/2',starts=int(start.replace(day=26).timestamp()))
        with patch.object(service.nc_ydisks,'inventory',return_value={'items':items+[future,other]}):
            answer=self.preview('1月25日开始用')
            self.assertIn('01-27',answer)
            self.assertNotIn('01-26',answer)
            self.assertIn('有预订档期',self.preview('1月27日起租'))
            self.assertNotIn('确认购买',self.preview('1月25日到1月27日'))
            self.assertIn('日期已过',self.preview('2026-01-25起租'))

    def test_purchase_later(self):
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
        self.lock_shop()
        self.assertIn('01-24',self.speak('有货吗'))
        self.assertIn('01-24',self.speak('有没有久一点的'))
        self.assertIn('01-26',self.speak('还是要长一点的'))
        self.speak('就这台')
        self.assertEqual(self.held_rows()[0]['server_id'],1)
        self.assertEqual(self.payment_event()['errors'],0)
        self.assertEqual(self.held_rows()[0]['server_id'],1)

    def multi_shop(self,**flags):
        for _ in range(2):
            sid=self.add()
            with self.a.monitor.db() as db:
                db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=?",(sid,))
            self.a.save_log(sid,'success',self.a.extract_summary(self.a.get_server(sid),'完成'),'完成')
        self.lock_shop(multi_buy=1,**flags)
        quote=self.speak('我要三台')
        self.assertIn('2 台到',quote)
        self.assertIn('01-26',quote)
        self.assertIn('217.50',quote)
        self.assertIn('锁定 3 台',self.speak('好'))

    def partial(self,**flags):
        self.multi_shop(split_buy=1,**flags)
        self.assertIn('split_wait',self.payment_event()['totals'])
        self.paid_orders.append(dict(self.paid_orders[0],order_id='n2'))
        self.step()
        self.step()
        self.assertTrue(all(r['number'].startswith('NC-HOLD-') for r in self.held_rows()))

    def split_queue(self,**flags):
        self.partial(**flags)
        self.paid_orders.append(dict(self.paid_orders[0],order_id='n3'))
        with patch.object(console.Bridge,'confirm_address',return_value=self.address['email']):
            self.step()
        self.assertEqual([r['number'] for r in self.held_rows()],['n1','n2','n3'])
        self.assertEqual(self.call('status',dict(self.who,order_no='n1'))['order']['delivery'],'queued')

    def test_split_restart_and_detail(self):
        import multiprocessing
        import nc_delivery
        self.partial()
        self.paid_orders.append(dict(self.paid_orders[0],order_id='n3'))
        # A separate worker opens both ledgers after two receipts. The parent resumes after it exits.
        if 'fork' not in multiprocessing.get_all_start_methods():
            self.skipTest('Linux worker regression')
        with patch.object(console.Bridge,'confirm_address',return_value=self.address['email']):
            worker=multiprocessing.get_context('fork').Process(target=self.step)
            worker.start()
            worker.join(15)
            if worker.is_alive():
                worker.terminate()
                worker.join()
                self.fail('worker timeout')
            self.assertEqual(worker.exitcode,0)
        self.assertEqual(self.call('status',dict(self.who,order_no='n1'))['order']['delivery'],'queued')
        self.step()
        root=self.held_rows()[0]['id']
        for n in ('n2','n3'):
            html=self.client.get('/sales/orders?q='+n).get_data(as_text=True)
            self.assertIn('<strong>'+n,html)
            self.assertIn(f'href="?oid={root}"',html)
        self.assertIn('<strong>n1',self.client.get(f'/sales/orders?oid={root}').get_data(as_text=True))
        for _ in range(2):
            nc_delivery.run(self.a,self.now)
        self.send.assert_called_once()
        for r in self.held_rows():
            self.assertIn(r['machine'],self.send.call_args.args[2].get_content())

    def test_split_disconnect_and_refund_after_send(self):
        import nc_delivery
        self.split_queue(check_online=0)
        remote=self.api.side_effect
        def offline(method,path,body=None):
            if path=='/orders/n2':
                raise TimeoutError()
            return remote(method,path,body)
        self.api.side_effect=offline
        nc_delivery.run(self.a,self.now)
        self.send.assert_not_called()
        self.api.side_effect=remote
        self.now+=timedelta(minutes=2)
        nc_delivery.run(self.a,self.now)
        self.send.assert_called_once()
        self.paid_orders[2].update(status='refunding',order_status='refunding')
        console.tick(self.a)
        nc_delivery.run(self.a,self.now)
        self.send.assert_called_once()
        self.assertEqual(self.call('status',dict(self.who,order_no='n1'))['order']['payment'],'paid_review')
        self.assertTrue(all(self.a.get_server(r['server_id'])['renter_email'] for r in self.held_rows()))

    def test_split_refund(self):
        import nc_delivery
        self.split_queue()
        self.paid_orders[1].update(status='refunding',order_status='refunding')
        nc_delivery.run(self.a,self.now)
        self.send.assert_not_called()
        self.assertEqual(self.call('status',dict(self.who,order_no='n1'))['order']['payment'],'paid_review')

    def test_split_fresh_check(self):
        import nc_delivery
        self.split_queue(fresh_payment=1)
        calls=[]
        remote=self.api.side_effect
        def check(method,path,body=None):
            if path.endswith('/nc-check'):
                calls.append(path)
                return dict(success=True,status='payable' if len(calls)==1 else 'unknown')
            return remote(method,path,body)
        self.api.side_effect=check
        nc_delivery.run(self.a,self.now)
        self.send.assert_not_called()
        self.assertEqual(calls,['/orders/n1/nc-check','/orders/n2/nc-check'])

    def test_split_price(self):
        self.partial()
        self.paid_orders.append(dict(self.paid_orders[0],order_id='n3',amount='72.49'))
        self.step(1)
        self.assertFalse(self.call('identity',dict(buyer_id='u1'))['orders'])

    def test_split_expiry(self):
        self.partial()
        self.now+=timedelta(minutes=16)
        self.paid_orders=[]
        self.step()
        with closing(self.a.get_conn()) as db:
            self.assertTrue(db.execute("SELECT 1 FROM nc_incidents WHERE code='split_timeout'").fetchone())

    def multi_mail(self):
        self.multi_shop()
        self.assertEqual(self.payment_event(qty='3',amount='217.50')['errors'],0)
        self.assertEqual(self.payment_event(qty='3',amount='217.50')['errors'],0)
        for _ in range(2):
            self.call('email',dict(self.address,order_no='n1'))

    def test_multi_delivery(self):
        self.multi_mail()
        import nc_delivery
        for _ in range(2):
            nc_delivery.run(self.a,self.now)
        self.send.assert_called_once()
        msg=self.send.call_args.args[2]
        self.assertIn('3 台',msg['Subject'])
        for r in self.held_rows():
            self.assertIn(r['machine'],msg.get_content())
            self.assertEqual(self.a.get_server(r['server_id'])['renter_email'],self.address['email'])
        self.assertIn('01-24',msg.get_content())
        self.assertIn('01-26',msg.get_content())
        self.assertEqual(len(self.call('results')['results']),1)
        self.assertIn('合单',self.client.get('/sales/orders?q=n1').get_data(as_text=True))

    def test_multi_mismatch_cancel(self):
        self.multi_shop()
        self.assertEqual(self.payment_event(qty='2',amount='145')['errors'],1)
        self.assertEqual(self.payment_event(num='wrong',qty='3',amount='217.49')['errors'],1)
        self.assertEqual([r['state'] for r in self.held_rows()],['held']*3)
        self.paid_orders=[]
        self.speak('取消预留')
        self.assertEqual([r['state'] for r in self.held_rows()],['cancelled']*3)

    def test_multi_invalid_install(self):
        self.multi_mail()
        import nc_delivery
        self.a.save_log(1,'failed','bad','bad')
        nc_delivery.run(self.a,self.now)
        self.send.assert_not_called()
        self.assertEqual(self.call('results')['results'][0]['delivery'],'failed')

    def test_multi_conflict_rolls_back_all(self):
        self.multi_shop()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET reset_day=25 WHERE id=1")
        self.assertEqual(self.payment_event(qty='3',amount='217.50')['errors'],1)
        self.assertEqual([r['state'] for r in self.held_rows()],['held']*3)
        self.assertEqual(self.call('status',dict(self.who,order_no='n1'))['order']['payment'],'paid_review')
        self.assertFalse(any(self.a.get_server(i)['is_rented'] for i in (1,2,3)))

    def test_multi_refund_gate(self):
        self.multi_mail()
        self.paid_orders[0].update(status='refunding',order_status='refunding')
        import nc_delivery
        nc_delivery.run(self.a,self.now)
        self.send.assert_not_called()
        with self.a.monitor.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM nc_delivery WHERE status='stopped'").fetchone()[0],3)

    def test_multi_uncertain_and_resolve(self):
        import nc_delivery
        import nc_orders
        self.multi_mail()
        self.send.return_value=('uncertain','check')
        nc_delivery.run(self.a,self.now)
        nc_delivery.run(self.a,self.now+timedelta(minutes=30))
        self.send.assert_called_once()
        with self.a.monitor.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM nc_delivery WHERE status='uncertain'").fetchone()[0],3)
            backup=nc_orders.backup(db)
            self.assertEqual(len(backup['nc_bundle']),3)
            nc_orders.restore(db,backup,self.now)
        rev=self.call('results')['results'][0]['revision']
        data=dict(action='resolve',checked='1',result='accepted',revision=str(rev))
        with self.assertRaises(nc_orders.Conflict):
            nc_orders.change(self.a,dict(data,id='2'))
        nc_orders.change(self.a,dict(data,id='1'))
        with self.a.monitor.db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM nc_delivery WHERE status='sent'").fetchone()[0],3)
        nc_orders.change(self.a,dict(action='close',id='2',ack='1'))
        self.assertEqual([r['state'] for r in self.held_rows()],['confirmed','closed','confirmed'])

    def test_multi_shortage_and_race(self):
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
        self.lock_shop(multi_buy=1)
        self.assertIn('不够',self.speak('我要3台'))
        self.assertIn('145.00',self.speak('要 2 台'))
        self.speak('有货吗','u2')
        self.speak('好','u2')
        self.assertIn('无法预留',self.speak('嗯'))
        self.assertEqual(len(self.held_rows()),1)
