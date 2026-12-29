from contextlib import closing
from datetime import datetime, timedelta
import json
import os
import unittest
from unittest.mock import patch

import nc_assistant
import nc_console
import nc_delivery
import nc_ops
import nc_orders
from test_nc_ydisks import YdisksFixture


class RenewalTests(YdisksFixture, unittest.TestCase):
    page = '/sales/renewals'

    def setUp(self):
        super().setUp()
        env = patch.dict(os.environ, NC_OPS_BOT_TOKEN='', NC_OPS_CHAT_ID='')
        env.start()
        self.addCleanup(env.stop)
        self.detail = dict(cookie_id='shop1', item_id='r1', order_id='renew-1', buyer_id='u1',
                           status='pending_ship', order_status='pending_ship', quantity='1',
                           amount='72.00', created_at=self.now.isoformat())
        self.settings = dict(shop='shop1', token='mock', origin='https://shop.invalid', item='i1',
                    price='72', target=self.sku, key='', name='', value='', auto_renew=1,
                    renew_group='1', renew_item='r1', renew_price='72', expiry_alert=1)

    def state(self):
        with closing(self.a.get_conn()) as db:
            return dict(nc_console.state(db))

    def change(self, action, **kw):
        return self.client.post('/sales/console', data=dict(_csrf=self.token,rev=self.state()['rev'],
                                action=action,**kw))

    def start(self):
        self.assertEqual(self.change('save', **self.settings).status_code,303)
        self.change('activate', confirm='yes')
        self.assertEqual(self.state()['active'],1)
        self.queue()
        nc_delivery.run(self.a,self.now)
        self.send.assert_called_once()
        self.assertEqual(self.status()['delivery'],'sent')
        self.before = self.status()['ends']

    def status(self):
        return self.call('status',self.who)['order']

    def run_shop(self, second=None):
        hits = []
        def remote(method,path,data=None):
            self.assertEqual(method,'GET')
            if path.startswith('/orders?'):
                return dict(success=True,page=1,total_pages=1,data=[self.detail,self.detail])
            if path == '/orders/renew-1' and self.detail['order_id'] != 'renew-1':
                return dict(success=True,data=dict(self.detail,order_id='renew-1'))
            self.assertEqual(path,'/orders/'+self.detail['order_id'])
            hits.append(path)
            return dict(success=True,data=dict(self.detail, **(second or {}) if len(hits)>1 else {}))
        with patch.object(nc_console.Client,'__call__',side_effect=remote):
            nc_console.tick(self.a)
        return json.loads(self.state()['report'])

    def records(self):
        with closing(self.a.get_conn()) as db:
            return nc_orders.backup(db)['nc_renewals']

    def test_access_switch_and_overlap(self):
        self.assertEqual(self.a.app.test_client().get(self.page).status_code,302)
        self.assertEqual(self.a.public_app.test_client().get(self.page).status_code,404)
        self.assertIn('no-store', self.client.get(self.page).headers['Cache-Control'])
        self.assertIn('续租专用商品', self.client.get('/sales/console').get_data(as_text=True))
        for fields in (dict(renew_item='i1'),dict(renew_price='0'),dict(renew_item='',renew_price='')):
            self.change('save',**dict(self.settings,**fields))
            self.assertEqual(self.state()['rev'],0)
        with patch.object(nc_console.Client,'__call__') as call:
            nc_console.tick(self.a)
            call.assert_not_called()

    def test_paid_replay_backup_and_rollover(self):
        self.start()
        with self.a.monitor.db() as db:
            db.execute('UPDATE servers SET auto_reset=1')
        s = self.a.get_server(1)
        self.assertIn('可自动续租',self.client.get(self.page).get_data(as_text=True))
        self.assertEqual(self.run_shop()['errors'],0)
        self.assertEqual(self.run_shop()['errors'],0)
        self.assertEqual(len(self.records()),1)
        self.assertIn('已延期', self.client.get(self.page).get_data(as_text=True))
        expected = datetime(2027,2,26,1,tzinfo=self.a.TIMEZONE)
        self.assertEqual(self.status()['ends'],int(expected.timestamp()))
        self.assertEqual(self.status()['sku'],self.sku)
        self.assertEqual(self.call('orders', self.order)['order']['ends'],int(expected.timestamp()))
        self.call('orders',dict(self.order,order_no='renew-1'),409)
        old = datetime.fromtimestamp(self.before,self.a.TIMEZONE)
        with patch.object(self.a,'maybe_send_batch_email'),patch.object(self.a,'run_for_server') as reset:
            self.a.check_scheduled_reset_jobs(old)
            self.a.apply_monthly_rental_rollover_if_needed(old+timedelta(hours=1))
            reset.assert_not_called()
        after = self.a.get_server(1)
        self.assertEqual(after['renew_until_date'],'2027-02-26')
        for attr in ('renter_name','renter_email','ssh_password'):
            self.assertEqual(after[attr],s[attr])
        self.assertEqual(self.a.build_effective_reset_datetime(after,old),expected)
        self.send.assert_called_once()
        payload = self.a.export_backup_payload()
        self.assertEqual(len(payload['sales_orders']['nc_renewals']),1)
        # Restore into an empty sales ledger, not just an unchanged database.
        with self.a.monitor.db() as db:
            for table in ('nc_renewals','nc_delivery','nc_yd_orders','nc_orders','nc_customers'):
                db.execute('DELETE FROM '+table)
        self.a.restore_backup_payload(payload)
        self.assertFalse(self.state()['active'])
        self.assertEqual(self.records(),payload['sales_orders']['nc_renewals'])
        self.assertEqual(self.status()['ends'],int(expected.timestamp()))
        payload['sales_orders']['nc_renewals']=[]
        with self.assertRaises(nc_orders.Conflict):
            self.a.restore_backup_payload(payload)

    def test_decline_wrong_buyer_amount_refund_and_stale(self):
        self.start()
        original = self.detail.copy()
        for n, fields in enumerate((dict(buyer_id='other'),dict(amount='70'),dict(quantity='2'),
                         dict(spec_value='abc'),dict(created_at=(self.now-timedelta(hours=1)).isoformat()),{})):
            self.detail = dict(original,order_id=f'bad{n}',**fields)
            refund = dict(status='refunding',order_status='refunding') if not fields else None
            self.assertEqual(self.run_shop(refund)['errors'],1)
        self.assertEqual(self.status()['ends'],self.before)
        self.assertEqual(len(self.records()),6)
        self.assertTrue(all(r['reason'] for r in self.records()))
        self.send.assert_called_once()

    def test_conflicting_lock_never_reassigned(self):
        self.start()
        with self.a.monitor.db() as db:
            db.execute('UPDATE servers SET auto_reset=1')
        sku = self.call('inventory')['items'][0]['sku']
        other = dict(order_no='002',buyer_id='u2')
        self.call('orders', dict(other,sku=sku,amount_cents=7200))
        self.run_shop()
        self.assertEqual(self.records()[0]['reason'],'renew_conflict')
        self.now += timedelta(minutes=20)
        self.run_shop()
        self.assertEqual(self.status()['ends'],self.before)

    def test_due_and_refund_review(self):
        self.start()
        self.now = datetime.fromtimestamp(self.before,self.a.TIMEZONE)-timedelta(hours=20)
        nc_ops.tick(self.a)
        self.assertIn('24 小时内结束', self.client.get('/sales/ops').get_data(as_text=True))
        self.detail.update(created_at=self.now.isoformat())
        self.run_shop()
        self.assertNotIn('24 小时内结束', self.client.get('/sales/ops').get_data(as_text=True))
        end = self.status()['ends']
        self.assertGreater(end,self.before)
        self.detail.update(status='refunded',order_status='refunded')
        self.run_shop()
        self.assertIn('续租后发现退款', self.client.get('/sales/ops').get_data(as_text=True))
        self.assertEqual(self.status()['ends'],end)
        self.send.assert_called_once()

    def test_disputed_previous_payment_blocks_next_period(self):
        self.start()
        self.run_shop()
        extended = self.status()['ends']
        with self.a.monitor.db() as db:
            self.assertTrue(nc_orders.conflicts(db,self.now,1,scope='next',name=''))
        self.detail.update(status='refunded',order_status='refunded')
        self.run_shop()
        self.now = datetime.fromtimestamp(self.before,self.a.TIMEZONE)+timedelta(days=1)
        self.a.apply_monthly_rental_rollover_if_needed(self.now)
        self.detail.update(order_id='new',status='pending_ship',order_status='pending_ship',
                           created_at=self.now.isoformat())
        self.run_shop()
        self.assertEqual(self.status()['ends'],extended)
        self.assertEqual(self.records()[-1]['reason'],'renew_conflict')
        self.send.assert_called_once()

    def test_same_buyer_two_machines_and_chat(self):
        self.start()
        cfg = json.loads(self.state()['settings'])
        def ask(buyer):
            with closing(self.a.get_conn()) as db:
                return nc_assistant.reply(self.a, db, cfg, 'i1', '我的服务器怎么续租', buyer)['text']
        self.assertIn('商品 ID r1',ask('u1'))
        self.assertNotIn('商品 ID r1',ask('other'))
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='' WHERE id=2")
        second = dict(self.who,order_no='other')
        self.call('orders',dict(self.order,**second))
        self.call('payment',dict(self.paid,**second))
        self.assertNotIn('商品 ID r1',ask('u1'))
        self.run_shop()
        self.assertEqual(self.records()[0]['reason'],'renew_match')
        self.assertEqual(self.status()['ends'],self.before)

    def test_second_payment_and_next_month(self):
        self.start()
        self.run_shop()
        self.detail['order_id']='repeat'
        self.run_shop()
        self.assertEqual(self.records()[-1]['reason'],'renew_conflict')
        self.now = datetime.fromtimestamp(self.before,self.a.TIMEZONE)+timedelta(days=1)
        self.a.apply_monthly_rental_rollover_if_needed(self.now)
        self.detail.update(order_id='next',created_at=self.now.isoformat())
        self.run_shop()
        self.assertEqual(self.status()['ends'],int(datetime(2027,3,26,1,tzinfo=self.a.TIMEZONE).timestamp()))
        self.send.assert_called_once()

    def test_leap_day_and_last_minute(self):
        self.now = datetime(2028,1,10,12,tzinfo=self.a.TIMEZONE)
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET reset_day=31")
        self.sku = self.call('inventory')['items'][0]['sku']
        self.order.update(sku=self.sku)
        self.settings.update(target=self.sku)
        self.detail.update(created_at=self.now.isoformat())
        self.start()
        self.run_shop()
        self.assertEqual(self.status()['ends'],int(datetime(2028,2,29,1,tzinfo=self.a.TIMEZONE).timestamp()))
        self.now = datetime(2028,2,29,0,55,tzinfo=self.a.TIMEZONE)
        self.a.apply_monthly_rental_rollover_if_needed(self.now)
        self.detail.update(order_id='late',created_at=self.now.isoformat())
        self.run_shop()
        self.assertEqual(self.records()[-1]['reason'],'renew_conflict')

    def legacy(self, count=1):
        import nc_renewal
        self.settings.update(assistant=1,confirm_renew=1)
        self.assertEqual(self.change('save',**self.settings).status_code,303)
        self.assertEqual(self.client.get('/sales/tenants').status_code,200)
        for _ in range(count):
            sid = self.add(rented=1)
            with self.a.monitor.db() as db:
                db.execute("UPDATE servers SET renter_name='old' WHERE id=?",(sid,))
                s = list(nc_renewal.tenants(self.a,db,'shop1',self.now))[-1]
            form=dict(sid=str(sid),buyer='u1',verified='1',check=s['check'],_csrf=self.token)
            self.assertEqual(self.client.post('/sales/tenants',data=form).status_code,303)
            self.assertEqual(self.client.post('/sales/tenants',data=form).status_code,409)
        self.change('activate',confirm='yes')
        self.assertEqual(self.state()['active'],1)
        self.messages=[]
        return sid

    def say(self,q):
        from unittest.mock import Mock
        stamp=int(self.now.timestamp()*1000)+len(self.messages)+1
        s=dict(account_id='shop1',chat_id='chat',account_role='seller',role_item_id='i1',
               buyer_user_id='u1',peer_user_id='u1',last_message=q,last_message_at=stamp,
               handoff=dict(explicit=False,paused=False))
        self.messages.append(dict(account_id='shop1',chat_id='chat',sender_id='u1',content=q,
            direction='incoming',status='received',sent_at=stamp,message_type='text'))
        def remote(method,path,data=None):
            if method=='POST':
                self.messages.append(dict(account_id='shop1',chat_id='chat',direction='outgoing',
                    id=stamp,status='sent',sent_at=stamp+1,content=data['text']))
                return dict(message=self.messages[-1])
            return dict(session=s,sessions=[s],messages=self.messages)
        with closing(self.a.get_conn()) as db:
            nc_assistant.handle(self.a,db,json.loads(self.state()['settings']),remote,Mock(),
                                '/chat/sessions',(stamp,'chat','i1','u1',s,False))
        return self.messages[-1]['content']

    def test_bound_multi(self):
        sid=self.legacy(2)
        self.assertIn('哪台',self.say('老板，续租'))
        self.assertIn('编号',self.say('好'))
        self.assertIn('确认续租',self.say('#'+str(sid)))
        self.assertIn('商品 ID r1',self.say('嗯'))
        self.assertFalse(self.records())
        with patch.object(nc_assistant,'poll',return_value=0):
            self.run_shop()
            self.run_shop()
        self.assertEqual(len(self.records()),1)
        self.assertEqual(self.records()[0]['reason'],'')
        with closing(self.a.get_conn()) as db:
            self.assertEqual([r[0] for r in db.execute('SELECT id FROM servers WHERE is_renewed=1')],[sid])
        self.send.assert_not_called()

    def test_bound_negative(self):
        self.legacy()
        self.assertIn('确认续租',self.say('续费'))
        self.assertIn('暂不',self.say('嗯，先不续了'))
        with patch.object(nc_assistant,'poll',return_value=0):
            self.run_shop()
        self.assertEqual(self.records()[0]['reason'],'renew_match')

    def test_context_required(self):
        self.legacy()
        self.assertNotIn('商品 ID',self.say('好'))
        self.say('续租')
        self.messages[-1]['id']+=1
        self.assertNotIn('商品 ID',self.say('是的'))
        for q in ('嗯','对','好','是的','OK','那就续一个月吧'):
            self.assertTrue(nc_assistant.YES.fullmatch(q))
        for q in ('好贵啊','好，另一台也续','好？','不对'):
            self.assertFalse(nc_assistant.YES.fullmatch(q))

    def test_legacy_contact_changed(self):
        sid=self.legacy()
        self.say('续租')
        self.say('对')
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='changed@example.invalid' WHERE id=?",(sid,))
        with patch.object(nc_assistant,'poll',return_value=0):
            self.run_shop()
        self.assertEqual(self.records()[0]['reason'],'renew_conflict')

    def test_expired_acceptance(self):
        self.legacy()
        self.say('续租')
        self.say('是的')
        self.now+=timedelta(minutes=16)
        self.detail.update(created_at=self.now.isoformat())
        with patch.object(nc_assistant,'poll',return_value=0):
            self.run_shop()
        self.assertEqual(self.records()[0]['reason'],'renew_match')

    def test_takeover_cancels(self):
        self.legacy()
        self.say('续租')
        self.say('好')
        with closing(self.a.get_conn()) as db:
            row=nc_assistant.current(db,'shop1','chat')
            self.assertTrue(db.execute('SELECT accepted FROM nc_intent').fetchone()[0])
            r=self.client.post('/sales/assistant',data=dict(_csrf=self.token,id=row['id'],
                revision=row['revision'],action='take'))
            self.assertEqual(r.status_code,303)
            self.assertIsNone(db.execute('SELECT 1 FROM nc_intent').fetchone())

    def test_lookup_and_release(self):
        self.legacy()
        self.change('pause')
        from nc_renewal import tenants
        with patch.object(nc_console.Client,'__call__',return_value=dict(sessions=[
            dict(account_id='shop1',account_role='seller',buyer_user_id='u1',peer_user_id='u1',peer_name='买家甲'),
            dict(account_id='other',account_role='seller',buyer_user_id='u2',peer_user_id='u2',peer_name='买家乙')])):
            page=self.client.post('/sales/tenants',data=dict(_csrf=self.token,lookup=1)).get_data(as_text=True)
            self.assertIn('买家甲',page)
            self.assertNotIn('买家乙',page)
        with closing(self.a.get_conn()) as db:
            s=list(tenants(self.a,db,'shop1',self.now))[-1]
            self.assertEqual(self.client.post('/sales/tenants',data=dict(_csrf=self.token,
                sid=s['id'],check=s['check'],remove=1)).status_code,303)
            self.assertEqual(db.execute('SELECT state FROM nc_orders').fetchone()[0],'closed')
            self.assertEqual(db.execute('SELECT is_rented FROM servers WHERE id=?',(s['id'],)).fetchone()[0],1)

    def test_model_cannot_approve(self):
        self.settings.update(service_model=1)
        self.legacy()
        self.say('续租')
        with patch.object(nc_assistant.nc_support,'classify',return_value='clarify') as model:
            self.assertIn('确认续租',self.say('这样也成吧'))
            model.assert_called_once()
        with closing(self.a.get_conn()) as db:
            self.assertEqual(db.execute('SELECT accepted FROM nc_intent').fetchone()[0],0)
