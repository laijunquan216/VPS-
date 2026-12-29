import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

import nc_dialogue as dialog
import test_nc_assistant as base


class DialogueTests(base.YdisksFixture, base.unittest.TestCase):
    # Reuse the real console tick and the existing seller-session simulator.
    incoming = base.ServiceTests.incoming
    remote = base.ServiceTests.remote
    config = base.ServiceTests.config
    action = base.ServiceTests.action
    step = base.ServiceTests.step
    chat = base.ServiceTests.chat

    def setUp(self):
        super().setUp()
        self.sent = []
        self.stamp = int(self.now.timestamp()*1000)
        self.incoming('现在有货吗？')
        self.api = self.enterContext(patch.object(base.console.Client,'__call__',side_effect=self.remote))
        self.add()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET renter_email='',reset_day=24 WHERE id=2")
            db.execute('UPDATE servers SET last_traffic_sync_at=?',(self.now.strftime('%Y-%m-%d %H:%M:%S'),))
            db.execute('INSERT INTO nc_full_sample SELECT id,ip,last_traffic_sync_at FROM servers')
        self.form = dict(shop='shop1', origin='https://store.example.invalid',token='test-token',
                         item='item1',target='p:1',price='72',key='',name='',value='',
                         assistant=1,generative=1,test_buyers='u1')
        self.enterContext(patch.dict(os.environ,NC_SALES_AI_URL='http://127.0.0.1:1/v1/chat/completions'))

    def start(self):
        self.client.post('/sales/settings',data=dict(_csrf=self.token,action='model',model='qwen-plus',
                                                       secret='private-test-key',enabled=1))
        self.action('save',**self.form)
        self.action('activate',confirm='yes')

    def test_wire_and_preview(self):
        calls = []
        class Server(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass

            def do_POST(self):
                calls.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
                msg = json.dumps(dict(intent='stock',text='我刚查了下，{事实}'))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(dict(choices=[dict(message=dict(content=msg))])).encode())
        http = HTTPServer(('127.0.0.1',0),Server)
        thread = threading.Thread(target=http.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(http.server_close)
        self.addCleanup(http.shutdown)
        os.environ['NC_SALES_AI_URL']=f'http://127.0.0.1:{http.server_port}/v1/chat/completions'
        self.start()
        response=self.client.post('/sales/assistant',data=dict(_csrf=self.token,action='preview',
                                    item='item1',question='我想了解下还有现货吗',generate=1))
        self.assertIn('AI 识别，NC 核验',response.get_data(as_text=True))
        self.assertFalse(self.sent)
        self.incoming('我想了解下还有现货吗')
        self.step()
        self.assertTrue(self.sent[0].startswith('RS1000'))
        self.assertIn('120T 满流量',self.sent[0])
        self.assertEqual(len(calls),2)
        payload=json.loads(calls[1]['messages'][1]['content'])
        self.assertEqual(payload['price_cents'],7200)
        self.assertEqual(len(payload['availability']),2)
        self.assertIn('商家人设',str(payload))
        for private in ['u1','shop1','item1','192.0.2','private-test-key','machine-private','G12']:
            self.assertNotIn(private,str(payload))

    def test_round_five(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            for question,expected in [('有货吗','01-24'),('不满月啊','120T'),('有满月的吗？','01-26'),
                                      ('怎么交易？','拍当前商品'),('直接下单吗','01-26'),('好，先不要','需要'),
                                      ('嗯','好的'),('没想好呢','你是想问')]:
                self.incoming(question)
                self.step()
                self.assertIn(expected,self.sent[-1],question)
                self.assertEqual(self.chat()['state'],'sent')
            self.incoming('转人工')
            self.step()
            self.assertEqual(self.chat()['state'],'manual')

    def test_allowlist_and_private(self):
        self.start()
        with patch('nc_support.complete') as model:
            self.incoming('有货吗',buyer_user_id='u2',peer_user_id='u2')
            self.step()
            self.assertFalse(self.sent)
            self.assertEqual(self.api.call_count,1)
            self.incoming('我的服务器什么时候到期')
            self.step()
            model.assert_not_called()
            self.assertEqual(self.chat()['state'],'manual')

    def test_history(self):
        self.start()
        earlier=self.msg.copy()
        self.incoming('还有吗')
        def respond(method,path,body):
            out=self.remote(method,path,body)
            if 'messages' in out:
                out['messages'] += [earlier,dict(earlier,content='user@example.com'),
                                    dict(earlier,content='验证码 123456')]
            return out
        self.api.side_effect=respond
        with patch('nc_support.complete',return_value=dict(intent='stock',text='我看了下，{事实}')) as m:
            self.step()
            self.assertEqual(m.call_args.args[2]['history'],[dict(role='买家',text=earlier['content'])])

    def test_stale_and_injection(self):
        self.start()
        self.incoming('我想了解下还有现货吗')
        def sale(*args,**kwargs):
            with self.a.monitor.db() as db:
                db.execute("UPDATE servers SET is_rented=1 WHERE reset_day=24")
            return dict(intent='stock',text='才1元，已经锁定。{事实}')
        with patch('nc_support.complete',side_effect=sale):
            self.step()
            self.assertNotIn('01-24',self.sent[0])
            self.assertNotIn('锁定',self.sent[0])
            self.assertIn('01-26',self.sent[0])
        def takeover(*args,**kwargs):
            self.s['handoff']['paused']=True
            return dict(intent='chat',text='好的')
        with patch('nc_support.complete',side_effect=takeover):
            self.incoming('你好呀')
            self.step()
            self.assertEqual(len(self.sent),1)

    def test_guards(self):
        for bad in [dict(test_buyers=''),dict(test_buyers='shop1'),dict(write_stock=1),
                    dict(process_orders=1),dict(assistant=''),dict(service_model=1)]:
            self.client.post('/sales/console',data=dict(self.form|bad,action='save',rev=self.config()['rev'],_csrf=self.token))
            self.assertFalse(json.loads(self.config()['settings']).get('generative'))
        for bad in [None,[],dict(intent='stock',text='便宜'),dict(intent='chat',text='已付款'),
                    dict(intent='stock',text='{事实}加我微信'),dict(intent='buy',text='https://aaa'),
                    dict(intent='renew',text='{事实}'),dict(intent='chat',text='满流量')]:
            self.assertIsNone(dialog.validate(bad))

    def test_conversation_and_nonstandard_intent(self):
        self.start()
        with patch('nc_support.complete',side_effect=[dict(intent='clarify',text='你更在意使用时长，还是流量呢？'),
                                                      dict(intent='spec',text='这款的配置是，{事实}')]):
            self.incoming('有点纠结')
            self.step()
            self.assertIn('你更在意',self.sent[-1])
            self.incoming('带多大的盘呀')
            self.step()
            self.assertIn('320 GB',self.sent[-1])

    def test_billing_and_full_month_boundary(self):
        self.start()
        with self.a.monitor.db() as db:
            db.execute("UPDATE servers SET reset_day=28,reset_hour=1 WHERE id=1")
        with patch('nc_support.complete',return_value=None):
            self.incoming('有满月的吗？')
            self.step()
            self.assertIn('没有满月',self.sent[-1])
            self.assertIn('01-28',self.sent[-1])
            with self.a.monitor.db() as db:
                db.execute("UPDATE server_groups SET name='VPS1000 G12' WHERE id=1")
            self.incoming('怎么交易？')
            self.step()
            self.assertIn('20 天起租',self.sent[-1])
            self.assertNotIn('72 元',self.sent[-1])

    def test_ordinary_private_and_guidance(self):
        self.start()
        with patch('nc_support.complete',return_value=None) as m:
            self.incoming('直接下单吗')
            self.step()
            self.assertIn('请勿下单',self.sent[-1])
            self.incoming('嗯')
            self.step()
            self.assertEqual(self.chat()['state'],'sent')
            self.assertNotIn('下单',self.sent[-1])
            self.incoming('怎么交易？这是我的电话13800000000')
            self.step()
            m.assert_not_called()

    def test_round_six(self):
        self.start()
        transcript=[]
        def respond(method,path,body=None):
            packet=self.remote(method,path,body)
            if 'messages' in packet:
                packet['messages']+=transcript
            return packet
        self.api.side_effect=respond
        cases=[
            ('有货吗','stock','','120T'),
            ('只能用到24号是吗','confirm','','01-24'),
            ('只有这个吗','longer','','01-26'),
            ('有满月的吗','month','','没有满月'),
            ('没试过','guide','有的，可以预装 Vertex，发货后会提供图文教程。','预装'),
            ('都没','guide','第一次用没关系，后续会提供 RSS 教程。','第一次'),
            ('不会用，有教程吗','guide','有的，发货后会提供图文教程。','图文'),
            ('刷流','clarify','你想了解什么？','Vertex'),
            ('会教我怎么用吗','guide','可以问我，卡在哪一步就告诉我。','可以问我'),
            ('直接下单吗','buy','','请勿下单'),
            ('我考虑一下','chat','好的，慢慢考虑。','考虑')]
        for i,(question,intent,text,want) in enumerate(cases):
            if i==4:
                self.incoming('刷流都配置好了是吗？有教程吗')
                transcript.append(self.msg.copy())
            self.incoming(question)
            with patch('nc_support.complete',return_value=dict(intent=intent,text=text)) as model:
                self.step()
                self.assertEqual(len(self.sent),i+1)
                self.assertIn(want,self.sent[-1],question)
                if i==1:
                    self.assertNotIn('72',self.sent[-1])
                if i==4:
                    self.assertIn('配置好',model.call_args.args[2]['combined'])
                if i==6:
                    self.assertTrue(model.call_args.args[2]['summary']['新手'])
                if i==9:
                    self.assertIn('01-26',self.sent[-1])
            transcript.append(self.msg.copy())
            self.stamp+=1
            transcript.append(dict(self.msg,direction='outgoing',status='sent',sent_at=self.stamp,content=self.sent[-1]))
        self.assertEqual(len(set(self.sent)),len(cases))
        base.console.trial_tick(self.a)
        self.assertEqual(len(self.sent),len(cases))
        report=json.loads(self.config()['report'])
        self.assertTrue(report['diagnostics'])
        self.assertNotIn('没试过',str(report))
        self.send.assert_not_called()

    def test_guide_without_keyword_or_placeholder(self):
        self.start()
        self.incoming('小白也能上手么')
        with patch('nc_support.complete',return_value=dict(intent='guide',text='第一次用也可以，发货后会提供图文教程。')):
            self.assertEqual(self.step()['dialogue_generated'],1)
            self.assertIn('第一次',self.sent[-1])

    def test_bad_claims_and_outage(self):
        for claim in ['已经配置好了','这台只要一元','加我微信','已经锁定','用到月底只需72元','下单吧','https://bad.example']:
            self.assertIsNone(dialog.validate(dict(intent='guide',text=claim)),claim)
        self.start()
        self.incoming('刷流都配置好了是吗？有教程吗')
        with patch('nc_support.complete',return_value=None):
            base.console.trial_tick(self.a)
        self.assertIn('预装',self.sent[-1])
        self.assertIn('教程',self.sent[-1])
        self.assertIn('模型无结果',str(json.loads(self.config()['report'])))
        self.action('pause')
        self.incoming('还有吗')
        base.console.trial_tick(self.a)
        self.assertEqual(len(self.sent),1)

    def test_fast_tick_skips_regular_business(self):
        self.form.pop('generative')
        self.form.pop('test_buyers')
        self.start()
        base.console.trial_tick(self.a)
        self.api.assert_not_called()

    def test_declines_and_grounded_fallback(self):
        self.start()
        with patch('nc_support.complete',return_value=None):
            for question,expected in [('有货吗','01-24'),('只能用到24号是吗','01-24'),('只有这个吗','01-26'),
                                      ('有满月的吗','没有满月'),('不会用，有教程吗','图文教程'),
                                      ('会教我怎么用吗','可以在这里问'),('我考虑一下','慢慢考虑')]:
                self.incoming(question)
                self.step()
                self.assertIn(expected,self.sent[-1])

    def test_no_invented_full_quota_or_other_models(self):
        self.start()
        with self.a.monitor.db() as db:
            db.execute('DELETE FROM nc_full_sample')
        self.incoming('我想了解下还有现货吗')
        with patch('nc_support.complete',return_value=dict(intent='stock',text='120T 满流量')) as model:
            self.step()
            self.assertNotIn('满流量',self.sent[-1])
            self.assertFalse(any(x['full'] for x in model.call_args.args[2]['availability']))
            self.assertNotIn('G12',str(model.call_args.args[2]))

    def test_vip_continuity_recall_and_buyer_isolation(self):
        self.form['test_buyers']='u1,u2'
        self.start()
        with patch('nc_support.complete',return_value=dict(text='你馒头开 VIP 了吗？')) as model:
            self.incoming('我就想刷馒头，这个合适吗？')
            self.step()
            self.assertIn('VIP',self.sent[-1])
            model.return_value=dict(text='明白了，按会员权益看站内的盒子规则就行。')
            self.incoming('开了')
            self.step()
            data=model.call_args.args[2]
            self.assertEqual(data['profile'],{'站点':'馒头','会员':'已开通 VIP'})
            self.assertIn('VIP',data['history'][-1]['text'])
            self.assertIn('MT',data['site_reference'])
            self.assertNotIn('VIP',self.sent[-1])
            self.incoming('你好呀',buyer_user_id='u2',peer_user_id='u2',chat_id='else')
            self.step()
            data=model.call_args.args[2]
            self.assertFalse(data['profile'] or data['history'])
            self.incoming('有货吗')
            model.return_value=dict(intent='stock',text='')
            self.step()
            self.assertIn('01-24',self.sent[-1])
            self.now+=base.timedelta(days=1)
            self.stamp=int(self.now.timestamp()*1000)
            self.incoming('昨天那台还在吗')
            self.step()
            self.assertIn('01-24',self.sent[-1])
            with self.a.monitor.db() as db:
                db.execute('UPDATE servers SET is_rented=1 WHERE reset_day=24')
            self.incoming('之前那台还有吗')
            self.step()
            self.assertIn('没有现货',self.sent[-1])
            self.assertNotIn('01-26',self.sent[-1])

    def test_memory_admin_clear_and_diagnostics(self):
        self.start()
        url='/sales/memory'
        self.assertEqual(self.a.public_app.test_client().get(url).status_code,404)
        self.assertEqual(self.a.app.test_client().get(url).status_code,302)
        self.assertEqual(self.client.post(url,data=dict(action='config')).status_code,403)
        form=dict(_csrf=self.token,action='config',timeout=18,days=90,debug=1)
        self.assertEqual(self.client.post(url,data=form).status_code,303)
        self.incoming('我想了解下还有现货吗')
        with patch('nc_support.complete',side_effect=[dict(text='访问 foo.example'),dict(text='我查一下。')]) as m:
            self.step()
            self.assertEqual(m.call_count,2)
            self.assertEqual(m.call_args.kwargs['timeout'],18)
            self.assertIn('correction',m.call_args.args[2])
        url+='?id='+str(self.chat()['id'])
        page=self.client.get(url)
        self.assertEqual(page.status_code,200)
        html=page.get_data(as_text=True)
        self.assertIn('草稿 1',html)
        self.assertIn('疑似网址或网络地址',html)
        self.assertIn(' ms）',html)
        self.assertIn('采纳或纠正',html)
        self.assertIn('已隐藏',html)
        self.assertNotIn('foo.example',html)
        self.assertIn('2027-01-24',html)
        with self.a.monitor.db() as db:
            self.assertTrue(all(self.a.is_encrypted_credential(r[0]) for r in db.execute('SELECT payload FROM nc_memory')))
        edit=dict(_csrf=self.token,action='edit',rev=self.chat()['revision'],note='客户熟悉刷流')
        self.assertEqual(self.client.post(url,data=edit).status_code,303)
        self.assertEqual(self.client.post(url,data=edit).status_code,409)
        with patch('nc_support.complete',return_value=dict(text='没问题。')) as m:
            self.incoming('我是新手')
            self.step()
            self.assertEqual(m.call_args.args[2]['profile'],{'manual':'客户熟悉刷流'})
            old=self.msg.copy()
            self.assertEqual(self.client.post(url,data=dict(_csrf=self.token,action='clear',rev=self.chat()['revision'])).status_code,303)
            def replay(method,path,body=None):
                result=self.remote(method,path,body)
                if 'messages' in result:
                    result['messages'].append(old)
                return result
            self.api.side_effect=replay
            self.incoming('您好')
            self.step()
            data=m.call_args.args[2]
            self.assertFalse(data['history'] or data['profile'] or data['summary']['上次主题'])

    def test_debounce_and_expiry(self):
        import nc_memory as memo
        self.start()
        with patch('nc_support.complete',return_value=dict(text='可以预装。')) as m:
            self.incoming('我是新手')
            self.now+=base.timedelta(seconds=2)
            self.step()
            m.assert_not_called()
            self.now+=base.timedelta(seconds=2)
            self.step()
            self.assertEqual(len(self.sent),1)
        with self.a.monitor.db() as db:
            key=('shop1',self.chat()['buyer_hash'],'item1')
            now=int(self.now.timestamp()*1000)
            for days,kinds in [(8,{'summary','profile'}),(91,{'profile'}),(181,set())]:
                memo.expire(db,now+days*memo.DAY)
                self.assertEqual({r[0] for r in db.execute('SELECT kind FROM nc_memory WHERE shop=? AND buyer=? AND item=?',key)},kinds)

    def test_free_prose_and_no_links(self):
        self.assertIsNotNone(dialog.validate(dict(text='可预装 Vertex、qBittorrent 和 FileBrowser。发货后会提供图文教程。')))
        for text in ('上 www . example . com 看','加 微 信','看看 abc.cn','点击使用教程','买了就已锁定','发你邮箱'):
            self.assertIsNone(dialog.validate(dict(text=text)),text)
        self.start()
        with patch('nc_support.complete',return_value=dict(text='打开 https://example.com')) as model:
            self.incoming('有教程吗')
            self.step()
            self.assertEqual(model.call_count,2)
            self.assertIn('发货后',self.sent[-1])
            self.assertNotIn('http',self.sent[-1])

    def test_bounded_history_and_changed_membership(self):
        import nc_memory as memo
        self.start()
        earlier=[]
        for i in range(70):
            self.incoming(f'第{i}次问候')
            earlier.append(self.msg.copy())
        self.incoming('我来了')
        turns=memo.merge(base.service,[],earlier,'u1',self.stamp,0,0)
        self.assertEqual(len(turns),60)
        self.assertEqual(turns[0]['text'],'第10次问候')
        def buy(q):
            return dict(role='买家',text=q)
        facts=memo.learn([buy('我是馒头 VIP，开了'),buy('一直没开 VIP')],{})
        self.assertEqual(facts['会员'],'未开通')
        facts=memo.learn([buy('那猫站呢')],facts)
        self.assertNotIn('会员',facts)
        self.assertEqual(facts['站点'],'猫站')

    def test_seller_correction_during_generation_discards_draft(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='stock',text='')):
            self.step()
        current=self.chat()
        def edit(*args,**kwargs):
            url='/sales/memory?id='+str(current['id'])
            self.assertEqual(self.client.post(url,data=dict(action='edit',_csrf=self.token,
                rev=current['revision'],note='买家已经会用')).status_code,303)
            return dict(text='你好呀。')
        self.incoming('你好')
        with patch('nc_support.complete',side_effect=edit):
            self.step()
        self.assertEqual(len(self.sent),1)

    def test_direct_answers_bypass_model_and_keep_single_fact(self):
        self.start()
        with patch('nc_support.complete') as provider:
            for question,expected in [('多少钱','72 元一台。'),('能用到几号','可以用到 2027-01-24 01:00（北京时间）。'),
                ('这个硬盘多大呀','320 GB SSD。'),('内存呢','8 GB 内存。'),('带宽呢','2.5 Gbps。'),
                ('在哪里的机房','德国机房。'),('怎么计算双向流量','上传和下载加起来算，共用同一份额度。'),
                ('那超了会怎样','超额限速至 200 Mbps。'),('午夜就恢复吗','按月重置，具体看这台机器的流量重置时间。')]:
                self.incoming(question)
                self.assertEqual(self.step().get('dialogue_local'),1,question)
                self.assertEqual(self.sent[-1],expected,question)
            provider.assert_not_called()

    def test_direct_stock_rechecked_after_session_read(self):
        self.start()
        def sold(method,path,body=None):
            if path.startswith('/chat/sessions?') and self.api.call_count>1:
                with self.a.monitor.db() as db:
                    db.execute('UPDATE servers SET is_rented=1 WHERE reset_day=24')
            return self.remote(method,path,body)
        self.api.side_effect=sold
        with patch('nc_support.complete') as provider:
            self.step()
            provider.assert_not_called()
            self.assertNotIn('01-24',self.sent[0])
            self.assertIn('01-26',self.sent[0])

    def test_site_limits_do_not_use_server_limits(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(intent='traffic',text='')) as model:
            self.incoming('馒头单种限速多少？')
            self.step()
            self.assertEqual(model.call_count,2)
            self.assertNotIn('200 Mbps',self.sent[-1])
            model.return_value=dict(text='单种速度要看站内公告。')
            self.incoming('那限速多少？')
            self.step()
            self.assertIn('单种速度',self.sent[-1])
            self.assertNotIn('200 Mbps',self.sent[-1])

    def test_seller_reminders_are_contextual(self):
        self.start()
        with patch('nc_support.complete',return_value=dict(text='发货后会提供图文教程。')) as m:
            self.incoming('有教程吗')
            self.step()
            m.return_value=dict(text='下载做种还是用 qB，订阅交给 Vertex，发货后会提供图文教程，不懂的在闲鱼问我就行。')
            self.incoming('之前只用过 qB')
            self.step()
            self.assertIn('教程',m.call_args.args[2]['summary']['已说明'])
            self.assertEqual(self.sent[-1],'下载做种还是用 qB，订阅交给 Vertex。')
            m.return_value=dict(text='发货后会在闲鱼聊天里提供图文教程。')
            self.incoming('那教程在哪看')
            self.step()
            self.assertEqual(self.sent[-1],dialog.TUTORIAL)
        reminder='以前用过就好，不过还是要以馒头最新公告为准。'
        self.assertEqual(dialog.trim_repeats(reminder,{'已说明':['备案']},'用过了'),'以前用过就好。')
        self.assertEqual(dialog.trim_repeats(reminder,{'已说明':['备案']},'要备案吗'),reminder)

    def test_custom_product_facts_do_not_inherit_seed_values(self):
        data=dict(spec='英国，6 核、16 GB、1 TB SSD。',traffic='滚动过去 24 小时，午夜不清零。')
        self.assertEqual(dialog.product_answer(data,'spec','硬盘呢'),'1 TB SSD。')
        self.assertEqual(dialog.product_answer(data,'spec','内存呢'),'16 GB 内存。')
        self.assertEqual(dialog.product_answer(data,'traffic','午夜就恢复吗'),data['traffic'])
        self.assertEqual(dialog.product_answer(data,'spec','带宽呢'),data['spec'])
